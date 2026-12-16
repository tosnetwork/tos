/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::providers::{ElectionsProvider, ValidatorConfig, ValidatorEntry};
use anyhow::Context as _;
use chain_block::{
    Cell, ConfigParam15, MsgAddressInt, UnixTime, ValidatorDescr, ValidatorSet, write_boc,
};
use common::{
    app_config::{
        BindingStatus, ElectionsConfig, NodeBinding, StakePolicy, max_factor_to_raw,
        validate_max_factor_raw,
    },
    chain_utils::nanotos_to_dec_string,
    snapshot::{
        ElectionsParticipantSnapshot, ElectionsSnapshot, ElectionsStatus, OurElectionParticipant,
        ParticipationStatus, SnapshotStore, StakeSubmission, TimeRange, ValidatorNodeSnapshot,
        ValidatorsSnapshot,
    },
    task_cancellation::CancellationCtx,
    time_format,
};
use contracts::{
    ElectionsInfo, ElectorWrapper, NominatorWrapper, Participant, Wallet,
    control_reads::ElectorSnapshot, elector::PastElections, nominator,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

#[cfg(test)]
#[path = "runner_tests.rs"]
mod runner_tests;

/// Value the elector keeps from a stake message to pay for its confirmation.
const ELECTOR_STAKE_FEE: u64 = 1_000_000_000;
/// Gas fee consumed by nominator pool.
const NPOOL_COMPUTE_FEE: u64 = 200_000_000;
/// Caller funds for a direct, owner-authorized recovery.
const RECOVER_FEE: u64 = 200_000_000;
/// Gas fee consumed by validator wallet.
const WALLET_COMPUTE_FEE: u64 = 200_000_000;
/// Reserved minimum balance on the wallet (or pool) for stake calculations.
const MIN_NANOTOS_FOR_STORAGE: u64 = 1_000_000_000;

pub(crate) type OnStatusChange =
    Arc<dyn Fn(&HashMap<String, BindingStatus>) -> anyhow::Result<()> + Send + Sync>;

/// Record of a single stake submission (internal).
#[derive(Clone, Debug)]
struct StakeSubmissionRecord {
    stake: u64,
    max_factor: u32,
    submission_time: u64,
}

/// Maximum number of stake submissions to keep per election cycle.
const MAX_STAKE_SUBMISSIONS: usize = 10;

struct Node {
    api: Box<dyn ElectionsProvider>,
    /// Current validator key id.
    /// Changed every time when new elections started.
    key_id: Vec<u8>,
    /// Current participant info.
    /// Set when new election bid is generated. Reset after new elections started.
    participant: Option<Participant>,
    /// Last successful stake submission timestamp.
    submission_time: Option<u64>,
    /// True if stake was accepted by the elector. Reset after new elections started.
    stake_accepted: bool,
    /// Stake amount accepted by the elector (nanotos).
    accepted_stake_amount: Option<u64>,
    /// History of stake submissions for current election cycle (capped to MAX_STAKE_SUBMISSIONS).
    stake_submissions: Vec<StakeSubmissionRecord>,
    /// True if node is in current validator set (p34).
    /// Computed in build_validators_snapshot, used by build_our_participants_snapshot.
    is_validator: bool,
    /// True if node is elected in next validator set (p36).
    /// Computed in build_validators_snapshot, used by build_our_participants_snapshot.
    is_next_validator: bool,
    wallet: Arc<dyn Wallet>,
    /// Nominator pool instance. Optional.
    pool: Option<Arc<dyn NominatorWrapper>>,
    /// Address to which to send commands: stake & recover.
    /// It can be an elector address or a nominator pool address.
    elections_address: MsgAddressInt,
    /// Last error observed for this node during the current/previous tick (stringified).
    last_error: Option<String>,
    /// Excluded from elections (enable = false).
    excluded: bool,
    /// Effective stake policy for this node.
    stake_policy: StakePolicy,
    /// Last validator config.
    validator_config: ValidatorConfig,
    /// A failed read is unknown, not evidence that no election key exists.
    validator_config_read_failed: bool,
    /// Current binding lifecycle status, computed each tick.
    binding_status: BindingStatus,
    /// Read from the same Elector snapshot on every tick, including closed elections.
    obligations: StakeObligations,
}

impl Node {
    fn wallet_addr(&self) -> Vec<u8> {
        self.pool
            .as_ref()
            .map(|p| p.address())
            .unwrap_or_else(|| self.wallet.address())
            .address()
            .clone()
            .storage()
            .to_vec()
    }
    fn staking_account(&self) -> anyhow::Result<[u8; 32]> {
        self.wallet_addr().try_into().map_err(|_| anyhow::anyhow!("invalid staking account"))
    }
    fn elections_addr(&self) -> MsgAddressInt {
        self.elections_address.clone()
    }
    fn reset_participation(&mut self) {
        self.participant = None;
        self.submission_time = None;
        self.stake_accepted = false;
        self.accepted_stake_amount = None;
        self.stake_submissions.clear();
    }
    async fn stake_balance(&mut self, gas_fee: u64) -> anyhow::Result<u64> {
        match self.pool.as_ref() {
            Some(pool) => self.api.account(&pool.address().to_string()).await.map(|x| {
                x.balance()
                    .saturating_sub(pool.stake_storage_reserve())
                    .saturating_sub(pool.stake_confirmation_fee())
            }),
            None => self.api.account(&self.wallet.address().to_string()).await.map(|x| {
                x.balance().saturating_sub(gas_fee).saturating_sub(MIN_NANOTOS_FOR_STORAGE)
            }),
        }
    }
    async fn wallet_balance(&mut self) -> anyhow::Result<u64> {
        self.api.account(&self.wallet.address().to_string()).await.map(|x| x.balance())
    }
    async fn find_election_key(
        &mut self,
        election_id: u64,
    ) -> anyhow::Result<Option<ValidatorEntry>> {
        let mut validator_entry = self.validator_config.find(election_id);
        if let Some(entry) = validator_entry.as_mut() {
            let pubkey = self
                .api
                .export_public_key(entry.key_id.as_slice())
                .await
                .context("export existing election public key")?;
            entry.public_key = pubkey;
        }
        Ok(validator_entry)
    }
}

/// Election runner manages the full election lifecycle for TOS validator nodes.
///
/// TOS compatibility mode: This runner operates on TOS networks.
/// The elector contract interface, config params (15, 34, 36), ADNL control protocol,
/// and stake message format are compatible with TOS.
/// The only requirement is that the TOS network deploys a compatible elector contract.
pub(crate) struct ElectionRunner {
    nodes: HashMap<String, Node>,
    default_max_factor: f64,
    default_stake_policy: StakePolicy,
    past_elections: Vec<PastElections>,
    // Snapshot cache updated during tick execution and published to SnapshotStore in run_loop().
    snapshot_cache: SnapshotCache,
}

#[derive(Default)]
struct SnapshotCache {
    last_elections: Option<ElectionsSnapshot>,
    last_elections_status: ElectionsStatus,
    last_max_factor: Option<f64>,
    next_elections_range: Option<TimeRange>,
    // Current validator set (config param 34), cached for is_validator/index calculation.
    last_validator_set: Option<ValidatorSet>,
    // Next validator set (config param 36), if exists.
    last_next_validator_set: Option<ValidatorSet>,
    next_set_read_failed: bool,
    /// Last binding statuses, cached for comparison in run_loop().
    last_binding_statuses: HashMap<String, BindingStatus>,
}

impl SnapshotCache {
    fn update_next_elections_range(&mut self, cfg15: &ConfigParam15) {
        if let Some(vset) = &self.last_validator_set {
            let next_elections_start = if time_format::now()
                > vset.utime_until().saturating_sub(cfg15.elections_start_before) as u64
            {
                vset.utime_until().saturating_add(cfg15.elections_start_before)
            } else {
                vset.utime_since().saturating_add(cfg15.elections_start_before)
            };
            let next_elections_end = next_elections_start
                .saturating_add(cfg15.elections_start_before + cfg15.elections_end_before);
            self.next_elections_range = Some(TimeRange {
                start: next_elections_start as u64,
                start_utc: time_format::format_ts(next_elections_start as u64),
                end: next_elections_end as u64,
                end_utc: time_format::format_ts(next_elections_end as u64),
            });
        }
    }
}

impl ElectionRunner {
    pub(crate) fn new(
        elections_config: &ElectionsConfig,
        bindings: &HashMap<String, NodeBinding>,
        elector: Arc<dyn ElectorWrapper>,
        providers: HashMap<String, Box<dyn ElectionsProvider>>,
        wallets: Arc<HashMap<String, Arc<dyn Wallet>>>,
        pools: Arc<HashMap<String, Arc<dyn NominatorWrapper>>>,
    ) -> Self {
        Self {
            default_max_factor: elections_config.max_factor,
            default_stake_policy: elections_config.policy.clone(),
            nodes: providers
                .into_iter()
                .filter_map(|(node_id, provider)| {
                    let wallet = match wallets.get(&node_id) {
                        Some(wallet) => wallet.clone(),
                        None => {
                            tracing::error!("node [{}] skipped: wallet not found", node_id);
                            return None;
                        }
                    };
                    let pool = pools.get(&node_id).map(|p| p.clone());
                    let binding = bindings.get(&node_id);
                    let excluded = !binding.map(|b| b.enable).unwrap_or(false);
                    let binding_status = binding.map(|b| b.status).unwrap_or(BindingStatus::Idle);
                    let stake_policy = elections_config.stake_policy(&node_id).clone();
                    Some((
                        node_id,
                        Node {
                            api: provider,
                            elections_address: pool
                                .as_ref()
                                .map(|p| p.address())
                                .unwrap_or_else(|| elector.address()),
                            wallet,
                            pool,
                            excluded,
                            stake_policy,
                            key_id: vec![],
                            participant: None,
                            submission_time: None,
                            stake_accepted: false,
                            accepted_stake_amount: None,
                            stake_submissions: Vec::new(),
                            is_validator: false,
                            is_next_validator: false,
                            last_error: None,
                            validator_config: ValidatorConfig::new(),
                            validator_config_read_failed: false,
                            binding_status,
                            obligations: StakeObligations::default(),
                        },
                    ))
                })
                .collect::<HashMap<String, Node>>(),
            snapshot_cache: SnapshotCache {
                last_binding_statuses: bindings
                    .iter()
                    .map(|(id, b)| (id.clone(), b.status))
                    .collect(),
                ..Default::default()
            },
            past_elections: vec![],
        }
    }

    pub async fn run_loop(
        &mut self,
        tick_interval: Duration,
        cancellation_ctx: CancellationCtx,
        store: Arc<SnapshotStore>,
        on_status_change: Option<OnStatusChange>,
    ) -> anyhow::Result<()> {
        self.run_loop_with_clock(
            tick_interval,
            cancellation_ctx,
            store,
            on_status_change,
            &crate::tick_clock::TokioClock,
        )
        .await
    }

    pub(crate) async fn run_loop_with_clock<C: crate::tick_clock::TickClock>(
        &mut self,
        tick_interval: Duration,
        cancellation_ctx: CancellationCtx,
        store: Arc<SnapshotStore>,
        on_status_change: Option<OnStatusChange>,
        clock: &C,
    ) -> anyhow::Result<()> {
        use crate::tick_clock::Ticks as _;
        let mut cancellation_rx = cancellation_ctx.subscribe();
        tracing::info!("tick interval: {} seconds", tick_interval.as_secs());
        let mut interval = clock.ticks(tick_interval);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    tracing::info!("TICK");

                    // A failed or unsupported read leaves the last accepted snapshot
                    // and participation state intact; public getters are not a fallback.
                    let snapshot = match self.read_elector_snapshot().await {
                        Ok(snapshot) => snapshot,
                        Err(error) => {
                            tracing::error!("runner elector snapshot error: {error:#}");
                            // Publish operator uncertainty even before the first accepted tick.
                            // Do not replace the accepted chain snapshot or participation state.
                            self.report_binding_statuses(&on_status_change, false);
                            if error.downcast_ref::<control_client::UnsupportedControlQuery>().is_some() {
                                return Err(error);
                            }
                            continue;
                        }
                    };

                    // Clear per-node last_error at the start of the tick (best-effort).
                    for node in self.nodes.values_mut() {
                        node.last_error = None;
                    }
                    self.refresh_validator_set().await;
                    self.refresh_next_validator_set().await;
                    self.refresh_validator_configs().await;

                    if let Err(e) = &self.run_with_snapshot(snapshot).await {
                        tracing::error!("runner tick error: {:#}", e);
                    }

                    // Fee alerts run even with no active election; they never send or refill.
                    self.check_fee_runway().await;

                    // Publish snapshot after each tick (also computes binding statuses).
                    self.publish_snapshot(&store).await;

                    self.report_binding_statuses(&on_status_change, true);

                    tracing::info!("SLEEP");
                }
                _ = cancellation_rx.changed() => {
                    tracing::info!("cancel received");
                    if let Err(e) = self.shutdown().await {
                        tracing::error!("runner failed to shutdown: {}", e);
                    }
                    return Ok(());
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn run(&mut self) -> anyhow::Result<()> {
        let snapshot = self.read_elector_snapshot().await?;
        self.run_with_snapshot(snapshot).await
    }

    async fn check_fee_runway(&mut self) {
        for (node_id, node) in &mut self.nodes {
            if node.excluded {
                continue;
            }
            let warning = match node.wallet_balance().await {
                Ok(balance) => match fee_runway_warning(balance) {
                    Ok(warning) => warning,
                    Err(error) => Some(format!("ELECTION_FEE_BUDGET_UNAVAILABLE: {error:#}")),
                },
                Err(error) => Some(format!("ELECTION_FEE_BALANCE_UNAVAILABLE: {error:#}")),
            };
            if let Some(warning) = warning {
                tracing::warn!("node [{node_id}] {warning}");
                node.last_error.get_or_insert(warning);
            }
        }
    }

    async fn read_elector_snapshot(&mut self) -> anyhow::Result<ElectorSnapshot> {
        let wallets = self
            .nodes
            .values()
            .map(|node| {
                <[u8; 32]>::try_from(node.wallet_addr())
                    .map_err(|_| anyhow::anyhow!("returned-stake wallet is not a 256-bit address"))
            })
            .collect::<anyhow::Result<BTreeSet<_>>>()?;
        let wallets = wallets.into_iter().collect::<Vec<_>>();
        anyhow::ensure!(
            wallets.len() <= control_client::operator_reads::MAX_RETURNED_WALLETS,
            "more than 16 distinct returned-stake wallets; reduce the configured wallet set"
        );
        let node_id = self.nodes.keys().min().cloned().context("no configured election nodes")?;
        let node = self.nodes.get_mut(&node_id).context("election node disappeared")?;
        let snapshot = node.api.elector_snapshot(&wallets).await?;
        anyhow::ensure!(
            snapshot.block.shard().is_masterchain(),
            "elector snapshot is not masterchain"
        );
        anyhow::ensure!(
            snapshot.returned.len() == wallets.len()
                && snapshot
                    .returned
                    .iter()
                    .zip(&wallets)
                    .all(|((actual, _), expected)| actual == expected),
            "returned wallet count, order or address does not match request"
        );
        Ok(snapshot)
    }

    async fn run_with_snapshot(&mut self, snapshot: ElectorSnapshot) -> anyhow::Result<()> {
        // Refresh even when the election is closed, finished or registration fails.
        // This is read-only. Recovery sends retain their existing schedule.
        for node in self.nodes.values_mut() {
            let account = node.staking_account()?;
            node.obligations = stake_obligations(&snapshot, account)?;
        }
        let elections_info = snapshot.elections;
        let returned = snapshot.returned.into_iter().collect::<HashMap<_, _>>();
        let election_id = elections_info.election_id;
        let cfg15 = self.election_parameters().await?;
        // One unavailable control socket must not suppress another node's elections.
        let mut registration_failed = HashSet::<String>::new();
        for (node_id, node) in &mut self.nodes {
            let retained: anyhow::Result<()> = async {
                anyhow::ensure!(
                    !node.validator_config_read_failed,
                    "validator configuration unavailable"
                );
                let plans = crate::registration::duty_renewals(
                    &node.validator_config,
                    self.snapshot_cache.last_validator_set.as_ref(),
                    self.snapshot_cache.last_next_validator_set.as_ref(),
                    time_format::now(),
                )?;
                for plan in plans {
                    node.api
                        .retain_validator_registration(
                            plan.election_id,
                            &plan.key_id,
                            &plan.adnl,
                            plan.until,
                        )
                        .await
                        .with_context(|| {
                            format!("node [{node_id}] retain installed election duty")
                        })?;
                    crate::registration::mark_retained(&mut node.validator_config, &plan)?;
                }
                Ok(())
            }
            .await;
            if let Err(error) = retained {
                node.last_error = Some(format!("registration retention failed: {error:#}"));
                registration_failed.insert(node_id.clone());
                tracing::error!(
                    "node [{node_id}] registration retention failed; skipping its value operations: {error:#}"
                );
            }
        }
        self.snapshot_cache.update_next_elections_range(&cfg15);
        self.past_elections = snapshot.past_elections;
        if election_id == 0 {
            self.build_elections_snapshot(election_id, &cfg15, &elections_info);
            self.snapshot_cache.last_elections_status = ElectionsStatus::Closed;
            tracing::info!("no active elections");
            return Ok(());
        }
        tracing::info!(
            "elections parameters: validators_elected_for={}, elections_start_before={}, elections_end_before={}, stake_held_for={}",
            cfg15.validators_elected_for,
            cfg15.elections_start_before,
            cfg15.elections_end_before,
            cfg15.stake_held_for
        );
        tracing::info!(
            "elections are open: id={} time={}",
            election_id,
            time_format::format_ts(election_id)
        );

        Self::print_election_cycle(&cfg15, election_id);

        tracing::info!(
            "elections: close={}({}), min_stake={} TOS, total_stake={} TOS, failed={}, finished={}, participants={}",
            time_format::format_ts(elections_info.elect_close),
            elections_info.elect_close,
            elections_info.min_stake as f64 / 1_000_000_000.0,
            elections_info.total_stake as f64 / 1_000_000_000.0,
            elections_info.failed,
            elections_info.finished,
            elections_info.participants.len()
        );

        self.build_elections_snapshot(election_id, &cfg15, &elections_info);

        if elections_info.finished {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Finished;
            tracing::warn!("elections are finished");
            // check if node stakes are accepted by the elector
            for node in self.nodes.values_mut() {
                // Reset previous state; only mark as accepted if present in current participants
                node.stake_accepted = false;
                node.accepted_stake_amount = None;
                let validator_id = node.wallet_addr();
                if let Some(p) =
                    elections_info.participants.iter().find(|p| p.wallet_addr == validator_id)
                {
                    node.stake_accepted = true;
                    node.accepted_stake_amount = Some(p.stake);
                }
            }
            return Ok(());
        }
        if elections_info.failed {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Failed;
            tracing::warn!("elections marked as failed");
        }

        if time_format::now() < elections_info.elect_close {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Active;
        } else {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Postponed;
        }

        // walk through the nodes and try to participate in the elections
        let mut nodes = self.nodes.keys().cloned().collect::<Vec<String>>();
        nodes.sort();
        // Give every pool the messages it needs before asking it to recover or
        // stake. Both of those refuse outright when the pool has not been kept
        // current, so doing this afterwards would just log the same failure
        // every tick.
        for node_id in &nodes {
            if registration_failed.contains(node_id) {
                continue;
            }
            if let Err(e) = self.maintain_pool(node_id).await {
                self.nodes.get_mut(node_id).map(|node| node.last_error = Some(format!("{:#}", e)));
                tracing::error!("node [{}] pool maintenance error: {:#}", node_id, e);
            }
        }
        for node_id in nodes {
            if registration_failed.contains(&node_id) {
                continue;
            }
            tracing::info!("node [{}] recover stake", node_id);
            let excluded = self.nodes.get(&node_id).map(|node| node.excluded).unwrap_or(true);
            let recover_amount = match self.recover_stake(&node_id, &returned).await {
                Ok(amount) => amount,
                Err(e) => {
                    self.nodes.get_mut(&node_id).map(|node| node.last_error = Some(e.to_string()));
                    tracing::error!("node [{}] recover stake error: {}", node_id, e);
                    continue;
                }
            };
            if excluded || recover_amount > 0 {
                // skip elections for this node in two cases:
                // 1) the node is excluded from elections by config
                // 2) there is some amount to recover so wait until recovered amount will be returned
                tracing::info!(
                    "node [{}] skip elections: excluded={}, recover_amount={} TOS",
                    node_id,
                    excluded,
                    recover_amount as f64 / 1_000_000_000.0
                );
                continue;
            }

            tracing::info!("node [{}] participate in elections: id={}", node_id, election_id);
            if let Err(e) = self.participate(&node_id, election_id, &elections_info, &cfg15).await {
                self.nodes.get_mut(&node_id).map(|node| node.last_error = Some(format!("{:#}", e)));
                tracing::error!("node [{}] participate error: {:#}", node_id, e);
            }
        }
        Ok(())
    }

    fn build_elections_snapshot(
        &mut self,
        election_id: u64,
        cfg15: &ConfigParam15,
        elections_info: &ElectionsInfo,
    ) {
        self.snapshot_cache.last_max_factor = Some(self.calc_max_factor());

        // It can be a validator wallet or nominator pool address.
        let wallet_addrs: HashSet<Vec<u8>> =
            self.nodes.values().map(|node| node.wallet_addr()).collect();

        let participants = Self::build_participants_snapshot(elections_info, &wallet_addrs);
        let participant_min_stake =
            elections_info.participants.iter().map(|p| p.stake).min().map(nanotos_to_dec_string);
        let participant_max_stake =
            elections_info.participants.iter().map(|p| p.stake).max().map(nanotos_to_dec_string);

        let validation_start = election_id;
        let validation_end = election_id + cfg15.validators_elected_for as u64;
        let elections_start = election_id.saturating_sub(cfg15.elections_start_before as u64);
        let elections_end = election_id.saturating_sub(cfg15.elections_end_before as u64);
        let validation_start_utc = time_format::format_ts(validation_start);
        let validation_end_utc = time_format::format_ts(validation_end);
        let elections_start_utc = time_format::format_ts(elections_start);
        let elections_end_utc = time_format::format_ts(elections_end);
        let next_validation_range = TimeRange {
            start: validation_start,
            start_utc: validation_start_utc,
            end: validation_end,
            end_utc: validation_end_utc,
        };
        let elections_range = TimeRange {
            start: elections_start,
            start_utc: elections_start_utc,
            end: elections_end,
            end_utc: elections_end_utc,
        };

        let snapshot = ElectionsSnapshot {
            election_id,
            elect_close: elections_info.elect_close,
            elect_close_utc: time_format::format_ts(elections_info.elect_close),
            finished: elections_info.finished,
            failed: elections_info.failed,
            participants_count: elections_info.participants.len() as u32,
            min_stake: nanotos_to_dec_string(elections_info.min_stake),
            participant_min_stake,
            participant_max_stake,
            total_stake: nanotos_to_dec_string(elections_info.total_stake),
            next_validation_range,
            elections_range,
            participants,
        };
        self.snapshot_cache.last_elections = Some(snapshot);
    }

    async fn participate(
        &mut self,
        node_id: &str,
        election_id: u64,
        elections_info: &ElectionsInfo,
        cfg15: &ConfigParam15,
    ) -> anyhow::Result<()> {
        let max_factor = max_factor_to_raw(self.calc_max_factor())?;
        let mut node = self.nodes.get_mut(node_id).expect("node not found");
        // Find validator key for current elections in the validator config
        let validator_key = node.find_election_key(election_id).await?;
        // A member is named by the account that sends its stake: the pool when
        // there is one, otherwise the wallet.
        let validator_id = node.wallet_addr();
        let participant = validator_key.as_ref().and_then(|_| {
            elections_info.participants.iter().find(|p| p.wallet_addr == validator_id).cloned()
        });
        let stake = Self::calc_stake(
            &mut node,
            &node_id,
            &self.past_elections,
            participant.as_ref().map(|p| p.stake).unwrap_or(0),
            elections_info.min_stake,
        )
        .await
        .context("stake calculation error")?;

        tracing::info!(
            "node [{}] max_factor={}, stake={} TOS, strategy={}",
            node_id,
            max_factor,
            stake as f64 / 1_000_000_000.0,
            serde_json::to_string(&node.stake_policy).unwrap_or_default()
        );

        match validator_key {
            None => {
                node.reset_participation();
                tracing::warn!(
                    "node [{}] validator key not found: election_id={}",
                    node_id,
                    election_id
                );
                let key_expired_at =
                    crate::registration::pending_until(election_id, time_format::now(), cfg15)?;
                let (key_id, pub_key) = node
                    .api
                    .new_validator_key(election_id, key_expired_at)
                    .await
                    .map_err(|e| anyhow::anyhow!("new validator key error: {}", e))?;
                tracing::info!(
                    "node [{}] generate new validator key: id={}, expired_at={}",
                    node_id,
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        key_id.as_slice()
                    ),
                    key_expired_at
                );
                let adnl_addr = node
                    .api
                    .new_adnl_addr(key_id.clone(), key_expired_at)
                    .await
                    .map_err(|e| anyhow::anyhow!("new adnl address error: {}", e))?;
                tracing::info!(
                    "node [{}] generate new adnl address: {}",
                    node_id,
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        adnl_addr.as_slice()
                    )
                );
                node.participant = Some(Participant {
                    stake_message_boc: None,
                    pub_key,
                    adnl_addr,
                    election_id,
                    wallet_addr: node.wallet_addr(),
                    stake,
                    max_factor,
                });
                node.key_id = key_id;
                Self::send_stake(node_id, node, stake).await?;
                Ok(())
            }
            Some(mut entry) => {
                let adnl = entry.adnl_addr().context("existing election registration lost its ADNL; reconcile original keys before participating")?;
                let until =
                    crate::registration::pending_until(election_id, time_format::now(), cfg15)?;
                if entry.expired_at < until
                    || entry.adnl_addrs.iter().any(|(_, expiry)| *expiry < until)
                {
                    let until = until
                        .max(entry.expired_at)
                        .max(entry.adnl_addrs.iter().map(|(_, expiry)| *expiry).max().unwrap_or(0));
                    node.api
                        .retain_validator_registration(election_id, &entry.key_id, &adnl, until)
                        .await?;
                    entry.expired_at = until;
                }
                node.key_id = entry.key_id.clone();
                tracing::info!(
                    "node [{}] validator key found: election_id={} key_id={}, pubkey={}",
                    node_id,
                    election_id,
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        entry.key_id.as_slice()
                    ),
                    hex::encode(entry.public_key.as_slice())
                );
                match participant {
                    Some(participant) => {
                        tracing::info!(
                            "node [{}] stake found in elector: stake={} TOS, sender_addr=-1:{}, pubkey={}, adnl={}, election_id={}",
                            node_id,
                            participant.stake as f64 / 1_000_000_000.0,
                            hex::encode(&participant.wallet_addr),
                            hex::encode(participant.pub_key.as_slice()),
                            base64::Engine::encode(
                                &base64::engine::general_purpose::STANDARD,
                                participant.adnl_addr.as_slice(),
                            ),
                            participant.election_id
                        );
                        node.participant = Some(participant.clone());
                        node.stake_accepted = true;
                        node.accepted_stake_amount = Some(participant.stake);
                    }
                    None => {
                        tracing::warn!("node [{}] stake not found in elector", node_id);
                        // Refresh participant if missing or stale (different election cycle)
                        let needs_refresh = match node.participant.as_ref() {
                            Some(existing) => existing.election_id != election_id,
                            None => true,
                        };
                        if needs_refresh {
                            // Reset participation-related state for the new election cycle
                            node.stake_accepted = false;
                            node.accepted_stake_amount = None;
                            node.submission_time = None;
                            node.stake_submissions.clear();
                            node.participant = Some(Participant {
                                stake_message_boc: None,
                                adnl_addr: entry
                                    .adnl_addr()
                                    .ok_or_else(|| anyhow::anyhow!("no adnl address"))?,
                                pub_key: entry.public_key,
                                election_id,
                                wallet_addr: node.wallet_addr(),
                                stake,
                                max_factor,
                            });
                            node.key_id = entry.key_id;
                        }
                        if let Some(p) = node.participant.as_mut() {
                            p.stake = stake;
                        }
                        Self::send_stake(node_id, node, stake).await?;
                    }
                }
                Ok(())
            }
        }
    }

    async fn send_stake(node_id: &str, node: &mut Node, stake: u64) -> anyhow::Result<()> {
        tracing::info!("node [{}] build stake message", node_id);
        let payload = Self::build_new_stake_payload(node_id, node).await?;
        let fee = ELECTOR_STAKE_FEE.checked_add(NPOOL_COMPUTE_FEE).context("stake fee overflow")?;
        let stake_balance = node.stake_balance(fee).await?;
        if stake_balance < stake {
            anyhow::bail!(
                "low stake balance: required={} TOS, available={} TOS",
                stake as f64 / 1_000_000_000.0,
                stake_balance as f64 / 1_000_000_000.0
            );
        }
        // A pool holds the stake and the wallet sends only the fees; without a pool
        // the wallet sends the stake itself.
        let send_value = match node.pool {
            Some(_) => fee,
            None => stake.checked_add(fee).context("stake value overflow")?,
        };
        let required =
            send_value.checked_add(WALLET_COMPUTE_FEE).context("stake value overflow")?;
        let wallet_balance = node.wallet_balance().await?;
        if wallet_balance < required {
            anyhow::bail!(
                "low wallet balance: required={} TOS, available={} TOS",
                required as f64 / 1_000_000_000.0,
                wallet_balance as f64 / 1_000_000_000.0
            );
        }

        let msg_boc =
            write_boc(&node.wallet.message(node.elections_addr(), send_value, payload).await?)?;
        tracing::debug!("wallet external message: boc={}", hex::encode(&msg_boc));
        tracing::info!("node [{}] send stake", node_id);
        node.api.send_boc(&msg_boc).await?;
        let submission_time = time_format::now();
        let max_factor = node.participant.as_ref().map(|p| p.max_factor).unwrap_or(0);
        if let Some(participant) = &mut node.participant {
            participant.stake_message_boc = Some(msg_boc);
        }
        node.submission_time = Some(submission_time);
        node.stake_submissions.push(StakeSubmissionRecord { stake, max_factor, submission_time });
        // Cap submissions to avoid unbounded growth
        if node.stake_submissions.len() > MAX_STAKE_SUBMISSIONS {
            node.stake_submissions.remove(0);
        }
        Ok(())
    }

    async fn build_new_stake_payload(node_id: &str, node: &mut Node) -> anyhow::Result<Cell> {
        // The elector checks the signature against the account the stake arrives
        // from, so the node signs for the pool when there is one.
        let src_addr = node.wallet_addr();
        let Some(participant) = &mut node.participant else {
            anyhow::bail!("node [{}] no participant info", node_id);
        };
        tracing::info!(
            "node [{}] build stake: election_id={}, max_factor={}, stake={} TOS, pubkey={}, adnl={}",
            node_id,
            participant.election_id,
            participant.max_factor,
            participant.stake as f64 / 1_000_000_000.0,
            hex::encode(participant.pub_key.as_slice()),
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                participant.adnl_addr.as_slice()
            )
        );
        validate_max_factor_raw(participant.max_factor)?;
        let authorization = node
            .api
            .create_pq_stake_authorization(
                participant.election_id as u32,
                participant.max_factor,
                &participant.adnl_addr,
                &src_addr,
            )
            .await?;
        anyhow::ensure!(
            authorization.validator_id == src_addr,
            "node [{node_id}] signs as validator {} but stakes from {}; set the node's validator id to the staking account",
            hex::encode(&authorization.validator_id),
            hex::encode(&src_addr)
        );
        let params = nominator::NewStakeParams {
            algorithm_id: u16::try_from(authorization.algorithm_id)
                .context("PQ stake algorithm is outside uint16")?,
            query_id: UnixTime::now(),
            stake_amount: match &node.pool {
                Some(pool) => participant
                    .stake
                    .checked_add(pool.stake_confirmation_fee())
                    .context("pool stake value overflow")?,
                None => participant.stake,
            },
            validator_pubkey: authorization.public_key.as_slice(),
            stake_at: participant.election_id as u32,
            max_factor: participant.max_factor,
            adnl_addr: participant.adnl_addr.as_slice(),
            signature: authorization.signature.as_slice(),
        };
        let body = match node.pool {
            Some(_) => nominator::new_stake(&params)?,
            None => nominator::elector_new_stake(&params)?,
        };

        tracing::debug!("message body {}", body);
        Ok(body)
    }

    /// Send whatever a node's pool needs to stay usable this round.
    ///
    /// Nothing here belongs to any one participant: keeping a pool's view of
    /// the validator set current, and draining a withdrawal queue that would
    /// otherwise block the whole pool from staking, are things the contract
    /// deliberately lets anyone do. It is done from the validator's wallet
    /// because that wallet is already here, not because it is privileged.
    async fn maintain_pool(&mut self, node_id: &str) -> anyhow::Result<()> {
        let Some(node) = self.nodes.get_mut(node_id) else {
            return Ok(());
        };
        let Some(pool) = node.pool.clone() else {
            return Ok(());
        };

        let Some(vset_hash) = node.api.get_current_vset_hash().await? else {
            tracing::trace!("node [{}] no validator set hash available", node_id);
            return Ok(());
        };

        let actions = pool.maintenance(&vset_hash).await?;
        if actions.is_empty() {
            return Ok(());
        }

        let wallet_balance = node.wallet_balance().await?;
        let required: u64 =
            actions.iter().map(|action| action.value.saturating_add(WALLET_COMPUTE_FEE)).sum();
        if wallet_balance < required {
            anyhow::bail!(
                "low wallet balance for pool maintenance: required={} TOS, available={} TOS",
                required as f64 / 1_000_000_000.0,
                wallet_balance as f64 / 1_000_000_000.0
            );
        }

        let pool_addr = pool.address();
        for action in actions {
            tracing::info!(
                "node [{}] pool maintenance: {} ({} TOS)",
                node_id,
                action.reason,
                action.value as f64 / 1_000_000_000.0
            );
            let msg = node.wallet.message(pool_addr.clone(), action.value, action.body).await?;
            node.api.send_boc(&write_boc(&msg)?).await?;
        }
        Ok(())
    }

    async fn build_recover_stake_payload() -> anyhow::Result<Cell> {
        let body = nominator::recover_stake(UnixTime::now())?;
        tracing::trace!("message body {}", body);
        Ok(body)
    }

    async fn recover_stake(
        &mut self,
        node_id: &str,
        returned: &HashMap<[u8; 32], u64>,
    ) -> anyhow::Result<u64> {
        let node = self.nodes.get_mut(node_id).context("recovery node not found")?;
        let wallet = <[u8; 32]>::try_from(node.wallet_addr())
            .map_err(|_| anyhow::anyhow!("recovery wallet is not 256 bits"))?;
        let amount =
            *returned.get(&wallet).context("recovery wallet absent from elector snapshot")?;

        if amount > 0 {
            tracing::info!(
                "node [{}] send recover stake: amount={} TOS",
                node_id,
                amount as f64 / 1_000_000_000.0
            );
            let fee =
                RECOVER_FEE.checked_add(WALLET_COMPUTE_FEE).context("recovery fee overflow")?;
            let wallet_balance = node.wallet_balance().await?;
            if wallet_balance < fee {
                anyhow::bail!(
                    "node [{}] low wallet balance: required={} TOS, available={} TOS",
                    node_id,
                    fee as f64 / 1_000_000_000.0,
                    wallet_balance as f64 / 1_000_000_000.0
                );
            }
            let msg_boc = write_boc(
                &node
                    .wallet
                    .message(
                        node.elections_addr(),
                        RECOVER_FEE,
                        Self::build_recover_stake_payload().await?,
                    )
                    .await?,
            )?;
            node.api.send_boc(&msg_boc).await?;
        }
        Ok(amount)
    }

    pub(crate) async fn shutdown(&mut self) -> anyhow::Result<()> {
        for (node_id, node) in self.nodes.iter_mut() {
            tracing::info!("node [{}] shutdown provider", node_id);
            node.reset_participation();
            if let Err(e) = node.api.shutdown().await {
                tracing::error!("node [{}] shutdown error: {}", node_id, e);
            }
        }
        Ok(())
    }

    async fn election_parameters(&mut self) -> anyhow::Result<ConfigParam15> {
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.election_parameters().await {
                Ok(cfg) => return Ok(cfg),
                Err(e) => {
                    tracing::warn!("node [{}] get election parameters error: {}", node_id, e)
                }
            }
        }
        anyhow::bail!("get election parameters: all nodes failed");
    }

    fn print_election_cycle(cfg15: &ConfigParam15, election_id: u64) {
        let validation_start =
            time_format::format_ts(election_id - cfg15.validators_elected_for as u64);
        let validation_end = time_format::format_ts(election_id);
        tracing::info!("validation: start={}, end={}", validation_start, validation_end);
        let elections_start =
            time_format::format_ts(election_id - cfg15.elections_start_before as u64);
        let elections_end = time_format::format_ts(election_id - cfg15.elections_end_before as u64);
        tracing::info!("elections: start={}, end={}", elections_start, elections_end);
    }

    fn calc_max_factor(&self) -> f64 {
        self.default_max_factor
    }

    /// Calculate stake for a node according to the stake policy.
    async fn calc_stake(
        node: &mut Node,
        node_id: &str,
        past_elections: &[PastElections],
        elections_stake: u64, // stake sent to the elections but not yet accepted by the elector
        min_stake: u64,
    ) -> anyhow::Result<u64> {
        tracing::info!("node [{}] calc stake", node_id);
        let fee = ELECTOR_STAKE_FEE.checked_add(NPOOL_COMPUTE_FEE).context("stake fee overflow")?;
        // Frozen stake from past elections, which the elector keys by the staking account
        let validator_id = <[u8; 32]>::try_from(node.wallet_addr())
            .map_err(|_| anyhow::anyhow!("staking account is not 256 bits"))?;
        let mut frozen_stake: u64 = 0;
        for election in past_elections {
            let frozen = election.frozen_map.get(&validator_id).map(|f| f.stake).unwrap_or(0);
            frozen_stake = frozen_stake.checked_add(frozen).context("frozen stake overflow")?;
        }

        // Get pool free balance
        let pool_free_balance = node.stake_balance(fee).await?;
        let total_balance = frozen_stake
            .checked_add(pool_free_balance)
            .and_then(|sum| sum.checked_add(elections_stake))
            .context("stake balance overflow")?;
        tracing::info!(
            "node [{}] frozen_stake={} TOS, pool_balance={} TOS, elections_stake={} TOS, total_balance={} TOS",
            node_id,
            frozen_stake as f64 / 1_000_000_000.0,
            pool_free_balance as f64 / 1_000_000_000.0,
            elections_stake as f64 / 1_000_000_000.0,
            total_balance as f64 / 1_000_000_000.0
        );
        if total_balance < min_stake {
            anyhow::bail!(
                "not enough funds: available={} TOS, min_stake={} TOS",
                total_balance as f64 / 1_000_000_000.0,
                min_stake as f64 / 1_000_000_000.0
            );
        }
        node.stake_policy.calculate_stake(min_stake, total_balance)
    }

    fn build_participants_snapshot(
        elections_info: &ElectionsInfo,
        wallet_addrs: &HashSet<Vec<u8>>,
    ) -> Vec<ElectionsParticipantSnapshot> {
        elections_info
            .participants
            .iter()
            .map(|p| ElectionsParticipantSnapshot {
                pubkey: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.pub_key.as_slice(),
                ),
                adnl: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.adnl_addr.as_slice(),
                ),
                sender_addr: format!("-1:{}", hex::encode(&p.wallet_addr)),
                is_controlled: wallet_addrs.contains(&p.wallet_addr),
                stake: nanotos_to_dec_string(p.stake),
                max_factor: p.max_factor as f32 / 65536.0,
                election_id: p.election_id,
            })
            .collect()
    }

    async fn refresh_validator_set(&mut self) {
        tracing::trace!("fetch validator set");
        let mut last_err: Option<anyhow::Error> = None;
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.get_current_vset().await {
                Ok(vset) => {
                    self.snapshot_cache.last_validator_set = Some(vset);
                    return;
                }
                Err(e) => {
                    tracing::warn!("node [{}] get vset error: {}", node_id, e);
                    last_err = Some(e);
                }
            }
        }

        if self.nodes.is_empty() {
            tracing::warn!("get vset: no nodes configured");
        } else if let Some(e) = last_err {
            tracing::warn!("get vset: all nodes failed (last error: {})", e);
        }
        self.snapshot_cache.last_validator_set = None;
    }

    async fn refresh_next_validator_set(&mut self) {
        tracing::trace!("fetch next validator set (p36)");
        self.snapshot_cache.next_set_read_failed = true;
        for (_node_id, node) in self.nodes.iter_mut() {
            match node.api.get_next_vset().await {
                Ok(Some(vset)) => {
                    self.snapshot_cache.next_set_read_failed = false;
                    self.snapshot_cache.last_next_validator_set = Some(vset);
                    return;
                }
                Ok(None) => {
                    self.snapshot_cache.next_set_read_failed = false;
                    tracing::trace!("get next vset: node returned no next validator set (None)");
                }
                Err(e) => {
                    tracing::trace!("get next vset error: {}", e);
                }
            }
        }
        self.snapshot_cache.last_next_validator_set = None;
    }

    async fn refresh_validator_configs(&mut self) {
        tracing::trace!("fetch validator configs");
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.validator_config().await {
                Ok(cfg) => {
                    node.validator_config = cfg;
                    node.validator_config_read_failed = false;
                }
                Err(e) => {
                    node.validator_config_read_failed = true;
                    node.last_error = Some(format!("validator configuration unavailable: {e:#}"));
                    tracing::error!("node [{}] get validator config error: {}", node_id, e);
                }
            }
        }
    }

    async fn build_validators_snapshot(&mut self) -> ValidatorsSnapshot {
        let current_election_id =
            self.snapshot_cache.last_elections.as_ref().map(|snapshot| snapshot.election_id);

        let mut node_ids = self.nodes.keys().cloned().collect::<Vec<String>>();
        node_ids.sort_by(|a, b| a.cmp(b));

        let mut controlled_nodes = Vec::new();
        for node_id in node_ids {
            let node = self.nodes.get_mut(&node_id).expect("node not found");
            let current_cycle_key =
                current_election_id.and_then(|election_id| node.validator_config.find(election_id));

            let account = node.wallet_addr();
            let membership = find_validator_entries(
                node.api.as_mut(),
                &node.validator_config,
                &account,
                self.snapshot_cache.last_validator_set.as_ref(),
                self.snapshot_cache.last_next_validator_set.as_ref(),
            )
            .await
            .map_err(|e| {
                let error =
                    anyhow::anyhow!("node [{}] find validator entry error: {:#}", node_id, e);
                tracing::error!("{:#}", error);
                node.last_error = Some(format!("{:#}", error))
            });
            let unknown = membership.is_err()
                || self.snapshot_cache.last_validator_set.is_none()
                || self.snapshot_cache.next_set_read_failed
                || node.validator_config_read_failed;
            let (validator_entry, is_next_validator) = membership.unwrap_or((None, false));

            let is_validator = validator_entry.is_some();
            node.is_validator = is_validator;
            node.is_next_validator = is_next_validator;

            let participant = node.participant.as_ref();
            let wallet_addr = Some(node.wallet.address().to_string());
            let pool_addr = node.pool.as_ref().map(|p| p.address().to_string());
            let pubkey = validator_entry
                .as_ref()
                .map(|(_, entry)| match entry.public_key() {
                    Ok(pk) => base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        pk.as_bytes(),
                    ),
                    // A post-quantum descriptor has no Ed25519 key to report; say so
                    // rather than presenting some other value as if it were one.
                    Err(_) => "post-quantum".to_string(),
                })
                .or_else(|| {
                    participant.map(|p| {
                        base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            p.pub_key.as_slice(),
                        )
                    })
                });
            let adnl = current_cycle_key
                .as_ref()
                .and_then(|entry| entry.adnl_addr())
                .as_deref()
                .or_else(|| {
                    validator_entry.as_ref().and_then(|(_, entry)| {
                        entry.adnl_addr.as_ref().map(|x| x.as_slice().as_slice())
                    })
                })
                .or_else(|| participant.map(|p| p.adnl_addr.as_slice()))
                .map(|x| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, x));
            let key_id = current_cycle_key
                .as_ref()
                .map(|entry| {
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &entry.key_id,
                    )
                })
                .or_else(|| {
                    if node.key_id.is_empty() {
                        None
                    } else {
                        Some(base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            &node.key_id,
                        ))
                    }
                });
            let (key_election_id, key_expires_at, key_expires_at_utc, is_key_active) =
                current_cycle_key
                    .as_ref()
                    .map(|entry| {
                        let expires = entry.expired_at;
                        let now = time_format::now();
                        (
                            current_election_id,
                            Some(expires),
                            Some(time_format::format_ts(expires)),
                            Some(expires > now),
                        )
                    })
                    .unwrap_or((None, None, None, None));
            let stake = participant.map(|p| nanotos_to_dec_string(p.stake));

            let validator_index = validator_entry.as_ref().map(|(idx, _)| *idx);
            let weight = validator_entry.as_ref().map(|(_, entry)| entry.weight);

            // Compute and update binding status
            // The local attempt exists before submission. Only chain evidence confirms it.
            let new_status = Self::compute_node_status(
                node.excluded,
                is_validator,
                node.obligations.pending() || is_next_validator || unknown,
                node.obligations.submitted || is_next_validator,
            );
            if new_status != node.binding_status {
                tracing::info!(
                    "node [{}] binding status: {} → {}",
                    node_id,
                    node.binding_status,
                    new_status
                );
                node.binding_status = new_status;
            }

            controlled_nodes.push(ValidatorNodeSnapshot {
                node_id,
                is_validator,
                validator_index,
                weight,
                wallet_addr,
                pool_addr,
                pubkey,
                adnl,
                key_id,
                key_election_id,
                key_expires_at,
                key_expires_at_utc,
                is_key_active,
                stake,
                stake_accepted: node.stake_accepted,
                last_error: node.last_error.clone(),
                binding_status: node.binding_status,
            });
        }

        let validation_range =
            self.snapshot_cache.last_validator_set.as_ref().map(|vset| TimeRange {
                start: vset.utime_since() as u64,
                start_utc: time_format::format_ts(vset.utime_since() as u64),
                end: vset.utime_until() as u64,
                end_utc: time_format::format_ts(vset.utime_until() as u64),
            });

        ValidatorsSnapshot {
            controlled_nodes,
            default_stake_policy: self.default_stake_policy.clone(),
            validation_range,
        }
    }

    fn build_our_participants_snapshot(&self) -> Vec<OurElectionParticipant> {
        let elections_snapshot = self.snapshot_cache.last_elections.as_ref();

        // Build ranked list of participants by stake (descending) for position calculation
        let ranked_participants: Vec<&ElectionsParticipantSnapshot> =
            if let Some(snapshot) = elections_snapshot {
                let mut sorted: Vec<_> = snapshot.participants.iter().collect();
                sorted.sort_by(|a, b| {
                    let stake_a: u128 = a.stake.parse().unwrap_or(0);
                    let stake_b: u128 = b.stake.parse().unwrap_or(0);
                    stake_b.cmp(&stake_a)
                });
                sorted
            } else {
                Vec::new()
            };

        let mut node_ids = self.nodes.keys().cloned().collect::<Vec<String>>();
        node_ids.sort();

        let mut our_participants = Vec::new();
        for node_id in node_ids {
            let node = self.nodes.get(&node_id).expect("node not found");
            let participant = node.participant.as_ref();
            let wallet_addr = Some(node.wallet.address().to_string());
            let pool_addr = node.pool.as_ref().map(|p| p.address().to_string());

            let pubkey = participant.map(|p| {
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.pub_key.as_slice(),
                )
            });
            let adnl = participant.map(|p| {
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.adnl_addr.as_slice(),
                )
            });
            let key_id = if node.key_id.is_empty() {
                None
            } else {
                Some(base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    node.key_id.as_slice(),
                ))
            };

            let stake_submissions: Vec<StakeSubmission> = node
                .stake_submissions
                .iter()
                .map(|s| StakeSubmission {
                    stake: nanotos_to_dec_string(s.stake),
                    max_factor: s.max_factor as f32 / 65536.0,
                    submission_time: s.submission_time,
                    submission_time_utc: time_format::format_ts(s.submission_time),
                })
                .collect();

            let fallback_sender_addr = format!("-1:{}", hex::encode(node.wallet_addr()));
            let accepted_stake = if node.stake_accepted {
                node.accepted_stake_amount.map(nanotos_to_dec_string).or_else(|| {
                    node.stake_submissions.last().map(|s| nanotos_to_dec_string(s.stake))
                })
            } else {
                None
            };

            // Find position in ranked list (1-based)
            let position = ranked_participants
                .iter()
                .position(|p| p.sender_addr == fallback_sender_addr)
                .map(|pos| (pos + 1) as u32);

            let elections_running = matches!(
                self.snapshot_cache.last_elections_status,
                ElectionsStatus::Active | ElectionsStatus::Finished | ElectionsStatus::Postponed
            );
            let status = if node.is_next_validator {
                ParticipationStatus::Elected
            } else if elections_running && node.stake_accepted {
                ParticipationStatus::Accepted
            } else if elections_running && !node.stake_submissions.is_empty() {
                ParticipationStatus::Submitted
            } else if elections_running && node.participant.is_some() {
                ParticipationStatus::Participating
            } else if node.is_validator {
                ParticipationStatus::Validating
            } else {
                ParticipationStatus::Idle
            };

            our_participants.push(OurElectionParticipant {
                node_id,
                status,
                pubkey,
                key_id,
                adnl,
                stake_submissions,
                accepted_stake,
                stake_accepted: node.stake_accepted,
                elected: node.is_validator || node.is_next_validator,
                position,
                wallet_addr,
                pool_addr,
                last_error: node.last_error.clone(),
            });
        }

        our_participants
    }

    async fn publish_snapshot(&mut self, store: &SnapshotStore) {
        tracing::trace!("update snapshot");
        let elections = self.snapshot_cache.last_elections.clone();
        let elections_status = self.snapshot_cache.last_elections_status.clone();
        let next_elections_range = self.snapshot_cache.next_elections_range.clone();
        let validators = self.build_validators_snapshot().await;
        let our_participants = self.build_our_participants_snapshot();
        store.update_with(|s| {
            s.elections = elections;
            s.elections_status = elections_status;
            s.next_elections_range = next_elections_range;
            s.our_participants = our_participants;
            s.validators = validators;
        });
    }

    pub(crate) fn compute_node_status(
        excluded: bool,
        is_validator: bool,
        pending: bool,
        is_participating: bool,
    ) -> BindingStatus {
        if is_validator {
            return BindingStatus::Validating;
        }

        if excluded {
            if pending { BindingStatus::Draining } else { BindingStatus::Idle }
        } else if is_participating {
            BindingStatus::Participating
        } else if pending {
            BindingStatus::Draining
        } else {
            BindingStatus::Idle
        }
    }

    fn report_binding_statuses(&mut self, callback: &Option<OnStatusChange>, available: bool) {
        let Some(callback) = callback else { return };
        let last = &mut self.snapshot_cache.last_binding_statuses;
        let mut changes = HashMap::new();
        for (id, node) in &self.nodes {
            let status = match (available, node.binding_status) {
                (false, BindingStatus::Idle) => BindingStatus::Draining,
                (_, status) => status,
            };
            if last.get(id) != Some(&status) {
                changes.insert(id.clone(), status);
            }
        }
        if !changes.is_empty() {
            match callback(&changes) {
                Ok(()) => last.extend(changes),
                Err(error) => {
                    // A rename may have succeeded even if sync failed. Reconcile on the next tick.
                    for id in changes.keys() {
                        last.remove(id);
                    }
                    tracing::error!("could not persist binding status: {error:#}");
                }
            }
        }
    }
}

#[derive(Default)]
struct StakeObligations {
    credit: u64,
    frozen: bool,
    submitted: bool,
}

impl StakeObligations {
    fn pending(&self) -> bool {
        self.credit > 0 || self.frozen || self.submitted
    }
}

fn stake_obligations(
    snapshot: &ElectorSnapshot,
    account: [u8; 32],
) -> anyhow::Result<StakeObligations> {
    let credit = snapshot
        .returned
        .iter()
        .find(|(id, _)| *id == account)
        .context("missing returned stake for binding")?
        .1;
    let submitted = snapshot.elections.participants.iter().any(|p| p.wallet_addr == account);
    let frozen = snapshot.past_elections.iter().any(|term| {
        term.frozen_map
            .iter()
            .any(|(id, f)| (*id == account || f.wallet_addr == account) && f.stake > 0)
    });
    Ok(StakeObligations { credit, submitted, frozen })
}

async fn find_validator_entries(
    api: &mut dyn ElectionsProvider,
    config: &ValidatorConfig,
    account: &[u8],
    current_vset: Option<&ValidatorSet>,
    next_vset: Option<&ValidatorSet>,
) -> anyhow::Result<(Option<(u16, ValidatorDescr)>, bool)> {
    // A PQ validator keeps its staking identity across consensus key changes.
    // The legacy registration key need not exist on a newly restored node.
    let mut legacy = Vec::new();
    if current_vset
        .into_iter()
        .chain(next_vset)
        .any(|set| set.list().iter().any(|d| d.pq_key().is_none()))
    {
        let mut entries = config.keys.iter().collect::<Vec<_>>();
        entries.sort_unstable_by_key(|(term, _)| **term);
        for (_, entry) in entries.into_iter().rev().take(3) {
            let key = api.export_public_key(&entry.key_id).await?;
            anyhow::ensure!(key.len() == 32, "invalid election public key");
            legacy.push(key);
        }
    }
    let matches = |item: &ValidatorDescr| {
        if item.pq_key().is_some() {
            item.validator_id().is_ok_and(|id| id.as_slice() == account)
        } else {
            item.public_key()
                .is_ok_and(|pk| legacy.iter().any(|key| pk.as_slice() == key.as_slice()))
        }
    };
    let current_entry = match current_vset
        .and_then(|set| set.list().iter().enumerate().find(|(_, d)| matches(d)))
    {
        Some((index, entry)) => Some((u16::try_from(index)?, entry.clone())),
        None => None,
    };
    let is_in_next = next_vset.is_some_and(|set| set.list().iter().any(matches));
    Ok((current_entry, is_in_next))
}

/// Advisory reserve for three stake submissions plus storage, not a time guarantee.
/// Recovery/maintenance and live gas prices can consume additional fees.
fn fee_runway_warning(balance: u64) -> anyhow::Result<Option<String>> {
    let minimum = ELECTOR_STAKE_FEE
        .checked_add(NPOOL_COMPUTE_FEE)
        .and_then(|value| value.checked_add(WALLET_COMPUTE_FEE))
        .context("stake fee budget overflow")?;
    let warning = minimum
        .checked_mul(3)
        .and_then(|value| value.checked_add(MIN_NANOTOS_FOR_STORAGE))
        .context("fee warning threshold overflow")?;
    Ok((balance < warning).then(|| format!(
        "ELECTION_FEE_RUNWAY_LOW: balance_nanotos={balance}, next_stake_fee_nanotos={minimum}, warning_threshold_nanotos={warning}, advisory_stake_cycles=3; maintenance and recovery cost extra"
    )))
}

/// Read-only removal gate. The caller must pin the validator sets to the Elector block.
pub async fn ensure_binding_clear(
    api: &mut dyn ElectionsProvider,
    account: [u8; 32],
    snapshot: &ElectorSnapshot,
    current: &ValidatorSet,
    next: Option<&ValidatorSet>,
) -> anyhow::Result<()> {
    anyhow::ensure!(snapshot.block.shard().is_masterchain(), "expected masterchain Elector state");
    let stake = stake_obligations(snapshot, account)?;
    anyhow::ensure!(!stake.pending(), "submitted, frozen or returned stake remains in the Elector");
    let config = api.validator_config().await?;
    let (active, upcoming) =
        find_validator_entries(api, &config, &account, Some(current), next).await?;
    anyhow::ensure!(
        active.is_none() && !upcoming,
        "binding is in the current or next validator set"
    );
    Ok(())
}
