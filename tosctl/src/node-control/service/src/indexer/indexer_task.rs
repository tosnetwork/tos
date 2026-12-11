/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Chain-wide contract indexer background task.
//!
//! There is no chain primitive to "list every Task Escrow"; the only
//! enumeration primitive is per-block ("which accounts had a transaction in
//! this block"). This task walks masterchain blocks sequentially and follows
//! each referenced shard head's proof-derived predecessor IDs back to the
//! exact shard heads of the previously published masterchain block --
//! including split and merge branches. Each masterchain height is assembled
//! as a durable batch and published atomically; nothing it writes is public
//! before that. It covers the
//! masterchain itself (some actors deploy there directly)
//! plus every other workchain's current shard(s), since that is where
//! almost every contract actually lives -- and for every account it hasn't
//! seen before, checks its code hash against the recognized contract codes
//! (Agent Account, Task Escrow, Dispute, Service Actor and Capability Registry).
//! A match is
//! decoded via that contract's own `decode_data` -- no new decode logic --
//! and stored in [`IndexerStore`]. Every block/transaction identity is also
//! recorded for explorer search and pagination. An address already known to be one of
//! these kinds is *always* re-decoded when it reappears in a later block,
//! since that is exactly how a status change (accept/settle/rule/...)
//! becomes visible.
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use chain_block::{
    Cell, Deserializable, MsgAddressInt, SliceData, UInt256, read_single_root_boc, write_boc,
};
use chain_rpc_client::v2::data_models::BlockIdExt;
use common::app_config::{
    AppConfig, DEFAULT_INDEXER_READ_AHEAD_HEIGHTS, DEFAULT_INDEXER_READ_CONCURRENCY,
    IndexerScanConfig,
};
use common::{task_cancellation::CancellationCtx, time_format};
use contracts::contract_codes::NOMINATOR_POOL_CODE;
use contracts::{
    AgentAccountContract, CapabilityRegistryContract, ChainProvider, DisputeContract,
    MasterchainCheckpoint, PoolSnapshotSource, ProvenGetterProvider, ReadPolicy,
    ServiceActorContract, TaskEscrowContract,
};

// The Domain Item code is the same for every `.tos` deployment, so its hash
// and depth are pinned here. The Collection address is not: it depends on the
// auction start time chosen at deployment, and is taken from chain state for
// the checkpoint being indexed (see `dns_zone`).
const DNS_ITEM_CODE_HASH: &str = "1192a0cbe8c81e4b60a9b1ef3b37f3a3cc0edd31e7b83da1ecaba9fad7a4ff16";
const DNS_ITEM_CODE_DEPTH: u16 = 12;

use crate::indexer::paced_provider::PacedChainProvider;
use crate::indexer::read_ahead::ReadAhead;
use crate::indexer::store::{
    AddressRefresh, AddressTouch, BatchPhase, BlockFullId, DnsDomainHistoryRecord,
    ExplorerBlockRecord, ExplorerTransactionRecord, IndexedRecord, IndexerStore, LedgerStatus,
    ScannedTarget, ServiceRequestRecord, ShardStep,
};
use crate::runtime_config::RuntimeConfig;

/// Upper bound on how many masterchain blocks a single tick will publish, so
/// a long-idle indexer catching up on history doesn't stall the tick loop
/// indefinitely -- the next tick picks up where this one left off.
const MAX_BLOCKS_PER_TICK: u32 = 200;
/// Shard-ancestry work units (a parent lookup or an exact block scan) one
/// tick may spend. Reaching it is a normal yield: the pending batch resumes
/// from durable state next tick, however deep the unindexed ancestry is.
const MAX_SHARD_WORK_PER_TICK: usize = 4096;
/// Published addresses selected per drain.
const MAX_ADDRESS_REFRESH_PER_DRAIN: usize = 4096;
/// Successive queued heights one address may be observed at in one drain.
const ADDRESS_REFRESH_QUANTUM: usize = 32;
/// Observations (one address at one height) one drain may make in total,
/// across every address it selected.
const MAX_ADDRESS_REFRESH_WORK_PER_DRAIN: usize = 4096;
const NOMINATOR_POOL_KIND: &str = "contract.pool.nominator";
/// Max transactions requested per `getBlockTransactions` page.
const TRANSACTIONS_PAGE_SIZE: u32 = 256;
/// Upper bound on the transaction pages read for one block: far above any
/// block the chain can produce, and a hard stop for a node that keeps
/// answering "incomplete". With the cursor check it bounds the rows one scan
/// can accumulate at `MAX_TRANSACTION_PAGES_PER_BLOCK * TRANSACTIONS_PAGE_SIZE`.
const MAX_TRANSACTION_PAGES_PER_BLOCK: u32 = 1024;
/// Upper bound on how many *new* service-request ids one visit to a Service
/// Actor may materialise. `next_request_id` is read from an arbitrary deployed
/// contract's own state, so it is untrusted input: without a cap a contract
/// reporting a huge counter would make the indexer allocate and probe the
/// whole id range in a single tick. Later visits resume from the stored
/// high-water mark, so progress stays monotonic while per-tick work is bounded.
const MAX_SERVICE_REQUEST_IDS_PER_TICK: u64 = 4096;

/// Hard bound on how many request rows one service contract may ever occupy
/// in the index. The per-tick cap alone only bounds each visit: a contract
/// reporting an absurd `next_request_id` would still grow the database by one
/// capped batch of not-found rows per visit, forever. Beyond this bound the
/// indexer stops extending into new ids for the service (already-stored rows
/// keep refreshing) and says so once per visit; a legitimate service that
/// outgrows it needs an operator decision, not silent unbounded disk growth.
const MAX_TRACKED_REQUESTS_PER_SERVICE: u64 = 65_536;

/// Process-wide budget for probing NEW service-request ids, refilled on a
/// time basis. Per-service and per-visit caps alone still let a third party
/// multiply the work by deploying many service contracts with fabricated
/// counters; every not-found probe costs two chain reads, so the total
/// probe rate must be bounded no matter how many contracts exist. Real,
/// already-stored requests are refreshed outside this budget: each of those
/// rows corresponds to a request somebody paid chain fees to create.
const GLOBAL_SERVICE_PROBE_BUDGET: u64 = 16_384;
const PROBE_BUDGET_REFILL_SECS: u64 = 60;

/// Token bucket for new-id probes, owned by the indexer run loop and passed
/// down the scan call chain (tests construct their own, so nothing is
/// process-global).
pub(crate) struct ProbeBudget {
    // One lock holds both the window stamp and the remaining tokens: with
    // two separate atomics, a concurrent taker between the window publish
    // and the refill store could drain leftover tokens that the refill then
    // overwrote, over-granting across the boundary. take() runs at most
    // once per service visit, so contention is irrelevant.
    state: std::sync::Mutex<ProbeBudgetState>,
}

struct ProbeBudgetState {
    remaining: u64,
    window_start: u64,
}

impl ProbeBudget {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(ProbeBudgetState {
                remaining: GLOBAL_SERVICE_PROBE_BUDGET,
                window_start: 0,
            }),
        }
    }

    fn take(&self, want: u64, now: u64) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if now.saturating_sub(state.window_start) >= PROBE_BUDGET_REFILL_SECS {
            state.window_start = now;
            state.remaining = GLOBAL_SERVICE_PROBE_BUDGET;
        }
        let granted = state.remaining.min(want);
        state.remaining -= granted;
        granted
    }
}

/// Pure range computation for the new-id scan, so the bounds are unit
/// testable: resumes after the scanned high-water mark, takes at most one
/// per-visit batch, and never extends past the per-service row budget or
/// the granted share of the global probe budget.
fn new_service_request_id_range(
    max_indexed: Option<u64>,
    stored_rows: u64,
    claimed_next_request_id: u64,
    granted_probes: u64,
) -> std::ops::Range<u64> {
    let first_new = max_indexed.map_or(0, |id| id.saturating_add(1));
    let remaining_budget = MAX_TRACKED_REQUESTS_PER_SERVICE.saturating_sub(stored_rows);
    let batch = MAX_SERVICE_REQUEST_IDS_PER_TICK.min(remaining_budget).min(granted_probes);
    let new_end = claimed_next_request_id.min(first_new.saturating_add(batch));
    first_new..new_end
}

pub async fn run(
    cancellation_ctx: CancellationCtx,
    app_config: Arc<AppConfig>,
    runtime_cfg: Arc<dyn RuntimeConfig>,
    indexer_store: Arc<IndexerStore>,
) -> anyhow::Result<()> {
    // Every read the indexer makes, read-ahead included, is paced below the
    // node's per-source budget rather than being refused by it.
    let chain_provider: Arc<dyn ChainProvider> = Arc::new(PacedChainProvider::new(
        runtime_cfg.chain_provider(),
        app_config.indexer_scan.max_requests_per_second,
    ));
    let limits = ScanLimits::from_config(&app_config.indexer_scan);
    let pool_snapshots = pool_snapshot_source(&app_config);
    let dns_root = app_config.indexer_scan.dns_root_address()?;
    if let Some(root) = &dns_root {
        tracing::info!(target: "indexer", %root, "the .tos root resolver is configured; ConfigParam 4 is not read for it");
    }
    let known = KnownCodeHashes::compute()?.with_configured_dns_root(dns_root);
    let probe_budget = ProbeBudget::new();
    let mut interval = tokio::time::interval(Duration::from_secs(app_config.tick_interval));
    let mut cancel = cancellation_ctx.subscribe();
    let retention_blocks = app_config.indexer_retention_blocks;
    // Only prune once the published watermark has advanced by this much past
    // the last prune, so the referential transaction sweep does not run every
    // tick.
    let mut prune = PruneState::new((retention_blocks / 10).max(1000));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                // A paced pass can outlast the shutdown grace period, so it
                // is cancelled at its next await point. Every await in a pass
                // is already a point where a failed read ends it, and every
                // store write is its own durable step, so the next start
                // resumes from what was written.
                let outcome = tokio::select! {
                    outcome = tick(
                        &chain_provider,
                        pool_snapshots.as_ref(),
                        &indexer_store,
                        &known,
                        &probe_budget,
                        &limits,
                        retention_blocks,
                        &mut prune,
                    ) => outcome,
                    _ = cancel.changed() => {
                        tracing::info!(target: "indexer", "cancel received during a scan pass");
                        return Ok(());
                    }
                };
                if let Err(e) = &outcome {
                    tracing::error!(target: "indexer", "scan error: {:#}", e);
                }
                schedule_next_pass(&mut interval, &outcome);
            }
            _ = cancel.changed() => {
                tracing::info!(target: "indexer", "cancel received");
                return Ok(());
            }
        }
    }
}

/// Still behind after a pass that made progress: the next pass starts now.
/// The per-pass bounds keep each pass short; waiting a whole interval
/// between them would cap how fast a lagging index can catch up. Any other
/// outcome waits a full interval from now, even when the pass took longer
/// than the interval, so a failing or idle pass is never retried at once.
fn schedule_next_pass(interval: &mut tokio::time::Interval, outcome: &anyhow::Result<ScanOutcome>) {
    match outcome {
        Ok(outcome) if outcome.keep_going() => interval.reset_immediately(),
        _ => interval.reset(),
    }
}

/// Pool snapshots when no proof verifier is usable: there are none. Every
/// pool refresh then stays pending rather than folding in an observation the
/// indexer cannot prove.
struct UnprovisionedPoolSnapshots {
    reason: String,
}

#[async_trait::async_trait]
impl PoolSnapshotSource for UnprovisionedPoolSnapshots {
    async fn nominator_pool_snapshot(
        &self,
        _address: &MsgAddressInt,
        _policy: &ReadPolicy,
    ) -> anyhow::Result<contracts::NominatorPoolSnapshot> {
        anyhow::bail!("no authoritative pool snapshot: {}", self.reason)
    }
}

/// The only production source of pool snapshots: the locally configured
/// proof verifier. The chain RPC endpoint is never one.
fn pool_snapshot_source(app_config: &AppConfig) -> Arc<dyn PoolSnapshotSource> {
    let Some(config) = &app_config.proof_verifier else {
        return Arc::new(UnprovisionedPoolSnapshots {
            reason: "no proof_verifier is configured".to_owned(),
        });
    };
    match ProvenGetterProvider::new(config) {
        Ok(provider) => Arc::new(provider),
        Err(e) => {
            tracing::error!(target: "indexer", "proof verifier unusable: {:#}", e);
            Arc::new(UnprovisionedPoolSnapshots { reason: format!("{e:#}") })
        }
    }
}

/// The contract codes the indexer recognizes, keyed by their
/// representation hash (`Cell::repr_hash`, the same value `HASHCU` computes
/// on-chain).
struct KnownCodeHashes {
    by_hash: std::collections::HashMap<UInt256, &'static str>,
    /// Where the `.tos` root resolver is taken from, which decides the one
    /// Collection whose Domain Items are recognized.
    dns_root: super::dns_zone::RootSource,
}

impl KnownCodeHashes {
    fn compute() -> anyhow::Result<Self> {
        let mut by_hash = std::collections::HashMap::new();
        by_hash.insert(TaskEscrowContract::code()?.repr_hash(), "task_escrow");
        by_hash.insert(AgentAccountContract::code()?.repr_hash(), "agent_account");
        by_hash.insert(DisputeContract::code()?.repr_hash(), "dispute");
        by_hash.insert(ServiceActorContract::code()?.repr_hash(), "service_actor");
        by_hash.insert(CapabilityRegistryContract::code()?.repr_hash(), "capability_registry");
        by_hash.insert(contracts::relayer_bond::RelayerBond::code()?.repr_hash(), "relayer_bond");
        by_hash.insert(UInt256::from_slice(&hex::decode(DNS_ITEM_CODE_HASH)?), "dns_domain");
        let nominator_pool_code = read_single_root_boc(hex::decode(NOMINATOR_POOL_CODE)?)?;
        by_hash.insert(nominator_pool_code.repr_hash(), "contract.pool.nominator");
        Ok(Self { by_hash, dns_root: super::dns_zone::RootSource::ConfigParam })
    }

    /// Recognizes the `.tos` zone through `root` instead of ConfigParam 4.
    fn with_configured_dns_root(mut self, root: Option<MsgAddressInt>) -> Self {
        self.dns_root = root.map_or(super::dns_zone::RootSource::ConfigParam, |root| {
            super::dns_zone::RootSource::Configured(Box::new(root))
        });
        self
    }

    fn classify(&self, code: &Cell) -> Option<&'static str> {
        self.by_hash.get(&code.repr_hash()).copied()
    }
}

/// How much work one tick may do. Every bound yields a normal, resumable
/// return rather than an error: the next tick continues from durable state.
#[derive(Clone, Debug)]
struct ScanLimits {
    archive_db: Option<std::path::PathBuf>,
    archive_checkpoints: Option<std::path::PathBuf>,
    /// Masterchain heights published per tick.
    max_batches: u32,
    /// Shard-ancestry work units per tick.
    max_shard_work: usize,
    /// Bounds of one drain of the address refresh queue.
    refresh: RefreshBudget,
    /// Masterchain heights read ahead of the one being applied; 0 is off.
    read_ahead_heights: u32,
    /// Read-ahead reads in flight at once.
    read_concurrency: u32,
    /// Let test fixtures choose exactly when speculative results become ready.
    #[cfg(test)]
    settle_read_ahead: bool,
}

/// Bounds of one drain of the address refresh queue.
#[derive(Clone, Debug)]
struct RefreshBudget {
    replay_each_height: bool,
    /// Addresses selected from the queue.
    addresses: usize,
    /// Successive heights one selected address may be observed at.
    per_address: usize,
    /// Observations the whole drain may make.
    work: usize,
}

impl RefreshBudget {
    fn production() -> Self {
        Self {
            replay_each_height: false,
            addresses: MAX_ADDRESS_REFRESH_PER_DRAIN,
            per_address: ADDRESS_REFRESH_QUANTUM,
            work: MAX_ADDRESS_REFRESH_WORK_PER_DRAIN,
        }
    }
}

impl ScanLimits {
    fn production() -> Self {
        Self {
            archive_db: None,
            archive_checkpoints: None,
            max_batches: MAX_BLOCKS_PER_TICK,
            max_shard_work: MAX_SHARD_WORK_PER_TICK,
            refresh: RefreshBudget::production(),
            read_ahead_heights: DEFAULT_INDEXER_READ_AHEAD_HEIGHTS,
            read_concurrency: DEFAULT_INDEXER_READ_CONCURRENCY,
            #[cfg(test)]
            settle_read_ahead: false,
        }
    }

    fn from_config(config: &IndexerScanConfig) -> Self {
        Self {
            archive_db: config.archive_db.clone(),
            archive_checkpoints: config.archive_checkpoints.clone(),
            refresh: RefreshBudget {
                replay_each_height: config.archive_db.is_some(),
                ..RefreshBudget::production()
            },
            read_ahead_heights: config.read_ahead_heights,
            read_concurrency: config.read_concurrency,
            ..Self::production()
        }
    }
}

/// What one scan pass achieved. `published_mc_seqno` is the only value any
/// retention decision may be derived from; `remote_tip` is informational.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ScanOutcome {
    remote_tip: u32,
    published_mc_seqno: u32,
    /// Masterchain heights this pass published.
    published_now: u32,
}

impl ScanOutcome {
    /// Whether another pass should start without waiting: this one made
    /// progress and the index is still behind the tip it observed. A pass
    /// that published nothing waits, so a stuck height cannot spin.
    fn keep_going(&self) -> bool {
        self.published_now > 0 && self.published_mc_seqno < self.remote_tip
    }
}

/// Retention bookkeeping carried across ticks.
struct PruneState {
    last_prune_seqno: u32,
    step: u32,
}

impl PruneState {
    fn new(step: u32) -> Self {
        Self { last_prune_seqno: 0, step: step.max(1) }
    }
}

/// One indexer tick: scan, then prune strictly below the published
/// watermark.
#[allow(clippy::too_many_arguments)]
async fn tick(
    chain_provider: &Arc<dyn ChainProvider>,
    pool_snapshots: &dyn PoolSnapshotSource,
    store: &IndexerStore,
    known: &KnownCodeHashes,
    probe_budget: &ProbeBudget,
    limits: &ScanLimits,
    retention_blocks: u32,
    prune: &mut PruneState,
) -> anyhow::Result<ScanOutcome> {
    let outcome =
        scan_new_blocks(chain_provider, pool_snapshots, store, known, probe_budget, limits).await?;
    if let Err(e) = prune_after_scan(store, retention_blocks, outcome.published_mc_seqno, prune) {
        tracing::error!(target: "indexer", "prune error: {:#}", e);
    }
    // Keeps the reported `.tos` zone status at the published checkpoint,
    // whether or not a Domain Item was touched in this pass and whatever the
    // queued Items above ran into at older checkpoints.
    if let Err(e) = super::dns_zone::refresh_published(chain_provider, store, &known.dns_root).await
    {
        tracing::error!(target: "indexer", "DNS zone status error: {:#}", e);
    }
    // Items judged while the zone was unavailable are observed again once it
    // resolves, without waiting for their next transaction.
    if let Err(e) = super::dns_zone::catch_up_with_zone(store, super::dns_zone::CATCH_UP_BATCH) {
        tracing::error!(target: "indexer", "DNS zone catch-up error: {:#}", e);
    }
    // Verdicts recorded by this pass's drain, which ran before the status
    // above was refreshed, are settled against it here.
    if let Err(e) = super::dns_zone::recheck_rejected_items(store, super::dns_zone::RECHECK_BATCH) {
        tracing::error!(target: "indexer", "DNS zone recheck error: {:#}", e);
    }
    Ok(outcome)
}

/// Retention is measured from what is published, never from the remote tip:
/// `keep_from = published - retention`.
fn prune_after_scan(
    store: &IndexerStore,
    retention_blocks: u32,
    published_mc_seqno: u32,
    prune: &mut PruneState,
) -> anyhow::Result<()> {
    if retention_blocks == 0 || published_mc_seqno <= retention_blocks {
        return Ok(());
    }
    let keep_from = published_mc_seqno.saturating_sub(retention_blocks);
    if keep_from < prune.last_prune_seqno.saturating_add(prune.step) {
        return Ok(());
    }
    let removed = store.prune_history(keep_from)?;
    prune.last_prune_seqno = keep_from;
    if removed > 0 {
        tracing::info!(
            target: "indexer",
            "pruned {removed} history rows older than published mc seqno {keep_from}"
        );
    }
    Ok(())
}

fn prepare_ledger_replay(store: &IndexerStore) -> anyhow::Result<()> {
    // Lifetime ledger totals without canonical provenance are rebuilt by a
    // replay of the whole index from genesis; they stay unavailable until it
    // completes.
    if store.nominator_ledger_state()?.status == LedgerStatus::RebuildRequired {
        if store.canonical_state()?.is_some() || store.pending_batch()?.is_some() {
            tracing::warn!(
                target: "indexer",
                "nominator ledger lacks canonical provenance; replaying the index from genesis",
            );
            store.reset_canonical_index()?;
        }
        store.begin_nominator_ledger_rebuild()?;
    }
    Ok(())
}

async fn scan_new_blocks(
    chain_provider: &Arc<dyn ChainProvider>,
    pool_snapshots: &dyn PoolSnapshotSource,
    store: &IndexerStore,
    known: &KnownCodeHashes,
    probe_budget: &ProbeBudget,
    limits: &ScanLimits,
) -> anyhow::Result<ScanOutcome> {
    let mc_info = chain_provider.get_masterchain_info().await?;
    let master_shard = mc_info.last.shard;
    let target = mc_info.last.seqno;
    store.set_remote_mc_tip(target)?;

    if let Some(archive_db) = &limits.archive_db
        && let Some(index_db) = store.database_path()?
    {
        prepare_ledger_replay(store)?;
        let published = store.published_mc_seqno()?;
        if let Some(end) = super::archive_replay::try_window(
            chain_provider,
            archive_db,
            limits.archive_checkpoints.as_deref(),
            index_db,
            published,
            &mc_info,
            limits.max_batches,
        )
        .await?
        {
            for _ in published..end {
                drain_address_refresh(
                    chain_provider,
                    pool_snapshots,
                    store,
                    known,
                    probe_budget,
                    &limits.refresh,
                )
                .await?;
                // Match the RPC scanner's per-height allowance under load.
                // A failed address must not hold up unrelated blocks.
                if !store.address_refresh_queue(1)?.first().is_some_and(|row| row.attempts == 0) {
                    break;
                }
            }
            return Ok(ScanOutcome {
                remote_tip: target,
                published_mc_seqno: end,
                published_now: end - published,
            });
        }
    }
    // Published history is only trusted while the chain still reports the
    // exact published masterchain block; otherwise everything derived from
    // it is replayed.
    if let Some(published) = store.canonical_state()? {
        let actual = masterchain_block_id(chain_provider, master_shard, published.seqno).await?;
        if !is_anchor(&actual, &published) {
            tracing::warn!(
                target: "indexer",
                seqno = published.seqno,
                "published masterchain block changed; rebuilding canonical explorer index",
            );
            store.reset_canonical_index()?;
        }
    }
    prepare_ledger_replay(store)?;
    // A batch left pending by an earlier tick or process is resumed only if
    // its anchor is still the chain's block at that height.
    if let Some(batch) = store.pending_batch()? {
        let expected = store.published_mc_seqno()?.saturating_add(1);
        let actual = masterchain_block_id(chain_provider, master_shard, batch.anchor.seqno).await?;
        if batch.anchor.seqno != expected || !is_anchor(&actual, &batch.anchor) {
            tracing::warn!(
                target: "indexer",
                seqno = batch.anchor.seqno,
                "pending masterchain block changed; discarding its hidden rows",
            );
            store.discard_pending_batch()?;
        }
    }
    // Touches published before an interruption are refreshed first.
    drain_address_refresh(
        chain_provider,
        pool_snapshots,
        store,
        known,
        probe_budget,
        &limits.refresh,
    )
    .await?;

    let mut published_now = 0u32;
    let mut work_left = limits.max_shard_work;
    // Lives for this pass only: nothing read ahead outlives the checks above.
    let mut ahead = ReadAhead::new(
        chain_provider.clone(),
        master_shard,
        limits.read_ahead_heights,
        limits.read_concurrency,
        store.canonical_shard_frontier()?,
    );
    loop {
        let Some(batch) = store.pending_batch()? else {
            if published_now >= limits.max_batches {
                break;
            }
            let next = store.published_mc_seqno()?.saturating_add(1);
            if next > target {
                break;
            }
            let ready = ahead.master_id(next, target);
            #[cfg(test)]
            let ready = if limits.settle_read_ahead {
                ahead.settle().await;
                ahead.master_id(next, target)
            } else {
                ready
            };
            let id = match ready {
                Some(id) => id,
                None => masterchain_block_id(chain_provider, master_shard, next).await?,
            };
            store.begin_batch(&checkpoint_of(&id))?;
            continue;
        };
        match advance_batch(
            chain_provider,
            store,
            &batch.anchor,
            master_shard,
            &mut work_left,
            &mut ahead,
        )
        .await?
        {
            BatchProgress::Pending => break,
            BatchProgress::Assembled => {
                let actual =
                    masterchain_block_id(chain_provider, master_shard, batch.anchor.seqno).await?;
                if !is_anchor(&actual, &batch.anchor) {
                    tracing::warn!(
                        target: "indexer",
                        seqno = batch.anchor.seqno,
                        "masterchain block changed while its batch was assembled; discarding it",
                    );
                    store.discard_pending_batch()?;
                    // Whatever was read ahead may belong to the replaced block.
                    ahead.clear();
                    continue;
                }
                store.publish_batch(master_shard, &batch.anchor)?;
                published_now = published_now.saturating_add(1);
                drain_address_refresh(
                    chain_provider,
                    pool_snapshots,
                    store,
                    known,
                    probe_budget,
                    &limits.refresh,
                )
                .await?;
            }
        }
    }
    Ok(ScanOutcome {
        remote_tip: target,
        published_mc_seqno: store.published_mc_seqno()?,
        published_now,
    })
}

pub(super) fn is_anchor(actual: &BlockFullId, anchor: &MasterchainCheckpoint) -> bool {
    actual.workchain == -1
        && actual.seqno == anchor.seqno
        && actual.root_hash == anchor.root_hash
        && actual.file_hash == anchor.file_hash
}

pub(super) fn checkpoint_of(id: &BlockFullId) -> MasterchainCheckpoint {
    MasterchainCheckpoint {
        seqno: id.seqno,
        root_hash: id.root_hash.clone(),
        file_hash: id.file_hash.clone(),
    }
}

enum BatchProgress {
    /// The work budget ran out; the batch resumes from durable state.
    Pending,
    /// Every shard block the height references is indexed or at the frontier.
    Assembled,
}

/// Advances the pending batch as far as the work budget allows. Each unit
/// of work is one durable step, so stopping anywhere is safe.
async fn advance_batch(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    anchor: &MasterchainCheckpoint,
    master_shard: i64,
    work_left: &mut usize,
    ahead: &mut ReadAhead,
) -> anyhow::Result<BatchProgress> {
    loop {
        let batch = store
            .pending_batch()?
            .ok_or_else(|| anyhow::anyhow!("pending masterchain batch disappeared"))?;
        anyhow::ensure!(batch.anchor == *anchor, "pending masterchain batch was replaced");
        match batch.phase {
            BatchPhase::ScanMaster => {
                if *work_left == 0 {
                    return Ok(BatchProgress::Pending);
                }
                *work_left = work_left.saturating_sub(1);
                let id = BlockFullId {
                    workchain: -1,
                    shard: master_shard,
                    seqno: anchor.seqno,
                    root_hash: anchor.root_hash.clone(),
                    file_hash: anchor.file_hash.clone(),
                };
                let scanned = match ahead.take_master_scan(anchor) {
                    Some(scanned) => scanned,
                    None => scan_exact_block(chain_provider, &id, anchor.seqno).await?,
                };
                store.commit_scanned_block(
                    anchor.seqno,
                    &ScannedTarget::Master,
                    &scanned.block,
                    &scanned.transactions,
                    &scanned.touches,
                )?;
            }
            BatchPhase::SeedShards => {
                // Always read here: the answer does not name the masterchain
                // block it was read from, so only a read made now, for the
                // anchor this batch already holds, can be trusted for it.
                let shards = chain_provider.get_shards(anchor.seqno).await?.shards;
                let heads = shards.iter().map(full_id).collect::<anyhow::Result<Vec<_>>>()?;
                store.seed_batch_heads(anchor.seqno, &heads)?;
            }
            BatchPhase::Traverse => loop {
                let step = store.next_shard_step(anchor.seqno)?;
                if step == ShardStep::Done {
                    return Ok(BatchProgress::Assembled);
                }
                if *work_left == 0 {
                    return Ok(BatchProgress::Pending);
                }
                *work_left = work_left.saturating_sub(1);
                match step {
                    ShardStep::Resolve(id) => {
                        if store.resolve_at_frontier(anchor.seqno, &id)? {
                            continue;
                        }
                        let parents = match ahead.take_parents(&id) {
                            Some(parents) => parents,
                            None => chain_provider.get_block_parents(&rpc_block_id(&id)?).await?,
                        };
                        let parents = proof_parents(&id, &parents)?;
                        store.record_parents(anchor.seqno, &id, &parents)?;
                    }
                    ShardStep::Scan(id) => {
                        let scanned = match ahead.take_scan(&id, anchor.seqno) {
                            Some(scanned) => scanned,
                            None => scan_exact_block(chain_provider, &id, anchor.seqno).await?,
                        };
                        store.commit_scanned_block(
                            anchor.seqno,
                            &ScannedTarget::Shard(id),
                            &scanned.block,
                            &scanned.transactions,
                            &scanned.touches,
                        )?;
                    }
                    ShardStep::Done => return Ok(BatchProgress::Assembled),
                }
            },
        }
    }
}

fn rpc_block_id(id: &BlockFullId) -> anyhow::Result<BlockIdExt> {
    Ok(BlockIdExt {
        r#type: "tos.blockIdExt".to_owned(),
        workchain: id.workchain,
        shard: id.shard,
        seqno: id.seqno,
        root_hash: hex::decode(&id.root_hash)?,
        file_hash: hex::decode(&id.file_hash)?,
    })
}

/// Shard prefix one level up, if `shard` is not the whole workchain.
fn shard_parent(shard: i64) -> Option<i64> {
    let value = shard as u64;
    let low = value & value.wrapping_neg();
    if low == 0 || low == 1 << 63 {
        return None;
    }
    let parent = value.checked_sub(low)? | low.checked_shl(1)?;
    Some(parent as i64)
}

/// The two halves `shard` splits into, if it can split further.
fn shard_children(shard: i64) -> Option<(i64, i64)> {
    let value = shard as u64;
    let low = value & value.wrapping_neg();
    if low <= 1 {
        return None;
    }
    let half = low >> 1;
    Some((value.checked_sub(half)? as i64, value.checked_add(half)? as i64))
}

/// Validates proof-derived parents before they become durable edges: one or
/// two of them, full identities, same workchain, strictly lower seqno, and
/// the shard shape of a continuation, split or merge.
fn proof_parents(child: &BlockFullId, raw: &[BlockIdExt]) -> anyhow::Result<Vec<BlockFullId>> {
    anyhow::ensure!(raw.len() <= 2, "a shard block has at most two parents");
    let parents = raw.iter().map(full_id).collect::<anyhow::Result<Vec<_>>>()?;
    validate_parents(child, &parents)?;
    Ok(parents)
}

pub(super) fn validate_parents(child: &BlockFullId, parents: &[BlockFullId]) -> anyhow::Result<()> {
    anyhow::ensure!(
        !parents.is_empty() && parents.len() <= 2,
        "shard block {}:{}:{} has {} parents",
        child.workchain,
        child.shard,
        child.seqno,
        parents.len()
    );
    anyhow::ensure!(child.workchain != -1, "masterchain blocks are not shard ancestry");
    for parent in parents {
        anyhow::ensure!(
            parent.workchain == child.workchain && parent.shard != 0 && parent.seqno < child.seqno,
            "shard block {}:{}:{} names an invalid parent {}:{}:{}",
            child.workchain,
            child.shard,
            child.seqno,
            parent.workchain,
            parent.shard,
            parent.seqno
        );
    }
    let shape_ok = match parents {
        [only] => only.shard == child.shard || shard_parent(child.shard) == Some(only.shard),
        [left, right] => shard_children(child.shard).is_some_and(|(low, high)| {
            (left.shard == low && right.shard == high) || (left.shard == high && right.shard == low)
        }),
        _ => false,
    };
    anyhow::ensure!(
        shape_ok,
        "parents of shard block {}:{}:{} are not a continuation, split or merge",
        child.workchain,
        child.shard,
        child.seqno
    );
    Ok(())
}

/// One exact block's explorer rows and per-address touch counts.
pub(super) struct ScannedBlock {
    pub(super) block: ExplorerBlockRecord,
    pub(super) transactions: Vec<ExplorerTransactionRecord>,
    pub(super) touches: Vec<AddressTouch>,
}

/// Reads every transaction page of one exact block. Every page must report
/// exactly the requested identity; nothing is written here.
pub(super) async fn scan_exact_block(
    chain_provider: &Arc<dyn ChainProvider>,
    id: &BlockFullId,
    observed_mc_seqno: u32,
) -> anyhow::Result<ScannedBlock> {
    let (workchain, shard, seqno) = (id.workchain, id.shard, id.seqno);
    let mut touches: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    let mut explorer_transactions: Vec<ExplorerTransactionRecord> = Vec::new();
    let indexed_at = time_format::now();
    let mut observed_gen_utime = 0;
    let mut after_lt: Option<u64> = None;
    let mut after_account: Option<String> = None;
    let mut pages = 0u32;
    let check_page_size = |size: usize| -> anyhow::Result<()> {
        anyhow::ensure!(
            size <= TRANSACTIONS_PAGE_SIZE as usize,
            "block {workchain}:{shard}:{seqno} returned {size} transactions in a page of at most \
             {TRANSACTIONS_PAGE_SIZE}"
        );
        Ok(())
    };
    loop {
        pages = pages.saturating_add(1);
        anyhow::ensure!(
            pages <= MAX_TRANSACTION_PAGES_PER_BLOCK,
            "block {workchain}:{shard}:{seqno} reported more than \
             {MAX_TRANSACTION_PAGES_PER_BLOCK} transaction pages"
        );
        let extended = chain_provider
            .get_block_transactions_ext_page(
                workchain,
                shard,
                seqno,
                after_lt,
                after_account.as_deref(),
                TRANSACTIONS_PAGE_SIZE,
            )
            .await;
        let (page_id, incomplete, transactions) = match extended {
            Ok(page) => {
                check_page_size(page.transactions.len())?;
                (
                    page.id,
                    page.incomplete,
                    page.transactions
                        .into_iter()
                        .map(|tx| {
                            (
                                tx.account,
                                tx.lt,
                                tx.hash,
                                (!tx.fee.is_empty()).then_some(tx.fee),
                                (!tx.in_msg_hash.is_empty()).then_some(tx.in_msg_hash),
                                tx.utime,
                            )
                        })
                        .collect::<Vec<_>>(),
                )
            }
            Err(error) => {
                tracing::debug!(
                    target: "indexer",
                    workchain,
                    shard,
                    seqno,
                    error = %error,
                    "extended transaction page unavailable; using identity-only page",
                );
                let page = chain_provider
                    .get_block_transactions_page(
                        workchain,
                        shard,
                        seqno,
                        after_lt,
                        after_account.as_deref(),
                        TRANSACTIONS_PAGE_SIZE,
                    )
                    .await?;
                check_page_size(page.transactions.len())?;
                (
                    page.id,
                    page.incomplete,
                    page.transactions
                        .into_iter()
                        .map(|tx| (tx.account, tx.lt, tx.hash, None, None, 0))
                        .collect::<Vec<_>>(),
                )
            }
        };
        let actual = page_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("block transaction page omitted exact block id"))?;
        anyhow::ensure!(
            full_id(actual)? == *id,
            "block transaction page for {workchain}:{shard}:{seqno} reports a different block"
        );
        for (account, lt, hash, fee, in_msg_hash, utime) in &transactions {
            if account.is_empty() {
                continue;
            }
            // Normalize through `MsgAddressInt` rather than storing the raw
            // (RPC-cased) hex string directly: `getBlockTransactions`
            // returns the account hash in whatever case the node chose,
            // which need not match `MsgAddressInt::to_string()`'s canonical
            // form -- and every other lookup (direct `/x/{address}` HTTP
            // routes, CLI address args) goes through that canonical form.
            let Ok(addr) = MsgAddressInt::from_str(&format!("{workchain}:{account}")) else {
                continue;
            };
            let address = addr.to_string();
            let count = touches.entry(address.clone()).or_insert(0);
            *count = count.saturating_add(1);
            if observed_gen_utime == 0 {
                observed_gen_utime = *utime;
            }
            if !hash.is_empty() {
                explorer_transactions.push(ExplorerTransactionRecord {
                    hash: hash.clone(),
                    account: address,
                    lt: *lt,
                    workchain,
                    shard,
                    seqno,
                    gen_utime: 0,
                    fee: fee.clone(),
                    in_msg_hash: in_msg_hash.clone(),
                    indexed_at,
                });
            }
        }
        if !incomplete {
            break;
        }
        let Some(last) = transactions.last() else { break };
        // An incomplete page must move the cursor; one that repeats it would
        // be read again forever.
        anyhow::ensure!(
            after_lt != Some(last.1) || after_account.as_deref() != Some(last.0.as_str()),
            "block {workchain}:{shard}:{seqno} returned a page that does not advance its cursor"
        );
        after_lt = Some(last.1);
        after_account = Some(last.0.clone());
    }

    let gen_utime = if observed_gen_utime > 0 {
        observed_gen_utime
    } else {
        // Read for the exact block: the same coordinate can be another
        // block on another endpoint, or later on the same one.
        chain_provider.get_exact_block_timestamp(&rpc_block_id(id)?).await?
    };
    for transaction in &mut explorer_transactions {
        transaction.gen_utime = gen_utime;
    }
    let block = ExplorerBlockRecord {
        workchain,
        shard,
        seqno,
        root_hash: id.root_hash.clone(),
        file_hash: id.file_hash.clone(),
        gen_utime,
        tx_count: explorer_transactions.len(),
        indexed_at,
        observed_mc_seqno,
    };
    let touches = touches
        .into_iter()
        .map(|(address, count)| AddressTouch { address, count, block_seqno: seqno, gen_utime })
        .collect();
    Ok(ScannedBlock { block, transactions: explorer_transactions, touches })
}

/// Refreshes contract state for addresses touched by published history,
/// each bound to the exact published masterchain block that made its
/// touches canonical. A failure that could hide a nominator-pool
/// observation keeps the row for another attempt; other contract kinds are
/// best-effort, as before.
///
/// The queue selects each address at its lowest pending height, with rows
/// that keep failing held to a fixed share so they cannot hold fresh work
/// back. Selected addresses are then drained through their successive queued
/// heights in order, in rounds: every selected address gets its next height
/// before any gets one more, an address leaves the rotation at its first
/// failure or once it has used `per_address` heights, and the drain stops
/// once it has made `work` observations. A pool touched every block thus
/// works its backlog down whenever the pass has room, and no address can
/// take the whole pass.
async fn drain_address_refresh(
    chain_provider: &Arc<dyn ChainProvider>,
    pool_snapshots: &dyn PoolSnapshotSource,
    store: &IndexerStore,
    known: &KnownCodeHashes,
    probe_budget: &ProbeBudget,
    budget: &RefreshBudget,
) -> anyhow::Result<()> {
    let mut work_left = budget.work;
    let mut rotation = store.address_refresh_queue(budget.addresses)?;
    let mut round = 0usize;
    'pass: while !rotation.is_empty() && round < budget.per_address {
        round = round.saturating_add(1);
        let mut next_round = Vec::with_capacity(rotation.len());
        for refresh in rotation {
            let Some(remaining) = work_left.checked_sub(1) else {
                break 'pass;
            };
            work_left = remaining;
            let address = refresh.address.clone();
            if refresh_one_height(
                chain_provider,
                pool_snapshots,
                store,
                known,
                probe_budget,
                refresh,
                budget.replay_each_height,
            )
            .await?
                == HeightOutcome::Observed
                && let Some(next) = store.next_address_refresh(&address)?
            {
                next_round.push(next);
            }
        }
        rotation = next_round;
    }
    store.settle_nominator_ledger()?;
    Ok(())
}

/// Whether a drain may move on to the address's next queued height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeightOutcome {
    /// The height was observed and removed; the next one may follow.
    Observed,
    /// The address is done for this pass: its height failed and stays
    /// queued, or one visit stood for every height it had queued.
    Stop,
}

/// Marks a failed observation of an address recognized as a Domain Item,
/// whether its kind was stored before or it was classified in this visit.
#[derive(Debug)]
struct DomainObservationFailed;

impl std::fmt::Display for DomainObservationFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DNS Domain Item observation failed")
    }
}

/// Settles the queue after a failed observation of a Domain Item at the
/// queued height `visited`. A domain keeps no per-height history, so only its
/// newest queued height matters and everything below it is dropped.
///
/// When a newer height than `visited` is queued (an Item with no stored kind
/// is visited at its oldest height), the outcome says nothing about that
/// newer height: it stays queued, untouched, and is the next one visited.
/// Otherwise `visited` is the newest height and the error decides:
///
/// - the zone could not be read: no fact about the Item, so the height is
///   kept and tried again;
/// - the Item is not in the zone at that checkpoint (no zone there, or
///   another Collection's Item): a verdict, which consumes the height. In the
///   same transaction the Item is kept as unclassified if it has no kind, and
///   the verdict is recorded, so the Item is judged again once the zone
///   resolves to another Collection than the one that judged it;
/// - anything else (a failed read of the Item, an Item that does not decode):
///   as before for either kind of address. One already indexed as a domain
///   has the height consumed and is observed again at its next transaction.
///   One never indexed keeps the height, so its discovery is not lost.
///
/// With `each_height` (a replay that visits every height in order) nothing is
/// coalesced: the outcome applies to `visited` alone.
fn settle_failed_domain_observation(
    store: &IndexerStore,
    visited: &AddressRefresh,
    error: &anyhow::Error,
    each_height: bool,
    indexed_before: bool,
) -> anyhow::Result<HeightOutcome> {
    let newest = if each_height {
        visited.checkpoint.seqno
    } else {
        store
            .latest_address_refresh(&visited.address)?
            .map_or(visited.checkpoint.seqno, |latest| latest.checkpoint.seqno)
    };
    if !each_height && let Some(below) = newest.checked_sub(1) {
        store.complete_address_refresh_through(&visited.address, below)?;
    }
    let not_in_zone = error.downcast_ref::<super::dns_zone::NotInZone>();
    let keep =
        error.is::<super::dns_zone::ZoneReadFailed>() || !(indexed_before || not_in_zone.is_some());
    tracing::warn!(
        target: "indexer",
        address = %visited.address,
        mc_seqno = visited.checkpoint.seqno,
        newest_queued = newest,
        error = %format!("{error:#}"),
        "{}",
        if keep {
            "failed to index domain; keeping it for another attempt"
        } else {
            "failed to index domain"
        }
    );
    if newest != visited.checkpoint.seqno {
        return Ok(HeightOutcome::Stop);
    }
    if !keep {
        match not_in_zone {
            // The verdict is recorded with the height it consumes, so the
            // Item is judged again if the zone later resolves differently.
            Some(verdict) => store.consume_not_in_zone(
                visited,
                verdict.judged_collection.as_deref(),
                time_format::now(),
            )?,
            None => store.complete_address_refresh(visited)?,
        }
        return Ok(if each_height { HeightOutcome::Observed } else { HeightOutcome::Stop });
    }
    store.defer_address_refresh(visited)?;
    Ok(HeightOutcome::Stop)
}

/// Observes one address at one queued height.
async fn refresh_one_height(
    chain_provider: &Arc<dyn ChainProvider>,
    pool_snapshots: &dyn PoolSnapshotSource,
    store: &IndexerStore,
    known: &KnownCodeHashes,
    probe_budget: &ProbeBudget,
    refresh: AddressRefresh,
    replay_each_height: bool,
) -> anyhow::Result<HeightOutcome> {
    let kind_before = store.kind_of(&refresh.address)?;
    let needs_each_height = match kind_before.as_deref() {
        None | Some("unclassified") => true,
        Some(kind) => kind == NOMINATOR_POOL_KIND,
    };
    // Other contract kinds keep no per-height history: visit them once, at
    // their highest queued height (some read state at that height), and drop
    // the heights below it.
    if !needs_each_height {
        let latest = if replay_each_height {
            refresh
        } else {
            store.latest_address_refresh(&refresh.address)?.unwrap_or(refresh)
        };
        if let Err(e) =
            visit_address(chain_provider, pool_snapshots, store, known, &latest, probe_budget).await
        {
            if e.downcast_ref::<DomainObservationFailed>().is_some() {
                return settle_failed_domain_observation(
                    store,
                    &latest,
                    &e,
                    replay_each_height,
                    true,
                );
            }
            tracing::warn!(
                target: "indexer",
                address = %latest.address,
                error = %format!("{e:#}"),
                "failed to index account"
            );
        }
        store.complete_address_refresh_through(&latest.address, latest.checkpoint.seqno)?;
        return Ok(if replay_each_height { HeightOutcome::Observed } else { HeightOutcome::Stop });
    }
    // A pool is folded in strictly in height order: an unreadable height
    // keeps it (and the ledger) waiting rather than being skipped. An address
    // with no kind yet is visited at its oldest height for the same reason,
    // as it may turn out to be a pool.
    match visit_address(chain_provider, pool_snapshots, store, known, &refresh, probe_budget).await
    {
        Ok(()) => {
            store.complete_address_refresh(&refresh)?;
            Ok(HeightOutcome::Observed)
        }
        // It turned out to be a Domain Item, which keeps no per-height
        // history: its failure is settled as a domain's, not as a pool's.
        Err(e) if e.downcast_ref::<DomainObservationFailed>().is_some() => {
            settle_failed_domain_observation(store, &refresh, &e, replay_each_height, false)
        }
        Err(e) => {
            tracing::warn!(
                target: "indexer",
                address = %refresh.address,
                mc_seqno = refresh.checkpoint.seqno,
                error = %format!("{e:#}"),
                "failed to index account; keeping it for another attempt"
            );
            store.defer_address_refresh(&refresh)?;
            Ok(HeightOutcome::Stop)
        }
    }
}

async fn visit_address(
    chain_provider: &Arc<dyn ChainProvider>,
    pool_snapshots: &dyn PoolSnapshotSource,
    store: &IndexerStore,
    known: &KnownCodeHashes,
    refresh: &AddressRefresh,
    probe_budget: &ProbeBudget,
) -> anyhow::Result<()> {
    let address = refresh.address.as_str();
    let seqno = refresh.last_block_seqno;
    let existing_kind = store.kind_of(address)?;
    let kind = match existing_kind {
        // A funded address can be observed while it is still uninitialized;
        // Nominator Pools intentionally use that fund-then-activate flow.
        // Re-check an unclassified address whenever later activity touches it
        // so StateInit activation can promote it to a known contract kind.
        Some(kind) if kind == "unclassified" => {
            let Some(kind) = classify_address(chain_provider, known, address).await? else {
                return Ok(());
            };
            kind
        }
        Some(kind) => kind,
        None => {
            let Some(kind) = classify_address(chain_provider, known, address).await? else {
                store.upsert(&IndexedRecord {
                    address: address.to_owned(),
                    kind: "unclassified".to_owned(),
                    creator: None,
                    counterparty: None,
                    status: None,
                    deadline: None,
                    last_seqno: seqno,
                    updated_at: time_format::now(),
                    dto_json: "{}".to_owned(),
                })?;
                return Ok(());
            };
            kind
        }
    };

    if kind == NOMINATOR_POOL_KIND {
        return refresh_nominator_pool(pool_snapshots, store, address, refresh).await;
    }
    if kind == "dns_domain" {
        // Marked so the caller applies the domain refresh policy to a failure
        // even when the Item was recognized only now and has no stored kind.
        return decode_dns_domain(
            chain_provider,
            store,
            &known.dns_root,
            address,
            seqno,
            refresh.checkpoint.seqno,
            u64::from(refresh.last_gen_utime),
            &refresh.checkpoint,
        )
        .await
        .map_err(|e| e.context(DomainObservationFailed));
    }
    decode_and_store(chain_provider, store, address, &kind, seqno, time_format::now(), probe_budget)
        .await
}

/// Converts an RPC block id into a full identity, refusing ids whose hashes
/// are not 32 bytes: a truncated hash is not an identity.
pub(super) fn full_id(id: &BlockIdExt) -> anyhow::Result<BlockFullId> {
    anyhow::ensure!(
        id.root_hash.len() == 32 && id.file_hash.len() == 32,
        "block id {}:{}:{} lacks full 32-byte hashes",
        id.workchain,
        id.shard,
        id.seqno
    );
    Ok(BlockFullId {
        workchain: id.workchain,
        shard: id.shard,
        seqno: id.seqno,
        root_hash: hex::encode(&id.root_hash),
        file_hash: hex::encode(&id.file_hash),
    })
}

/// The exact identity the chain currently reports for one masterchain seqno.
pub(super) async fn masterchain_block_id(
    chain_provider: &Arc<dyn ChainProvider>,
    master_shard: i64,
    seqno: u32,
) -> anyhow::Result<BlockFullId> {
    let page =
        chain_provider.get_block_transactions_page(-1, master_shard, seqno, None, None, 1).await?;
    let id = page
        .id
        .ok_or_else(|| anyhow::anyhow!("masterchain block {seqno} lookup omitted its id"))?;
    let id = full_id(&id)?;
    anyhow::ensure!(
        id.workchain == -1 && id.shard == master_shard && id.seqno == seqno,
        "masterchain block lookup for {seqno} returned {}:{}:{}",
        id.workchain,
        id.shard,
        id.seqno
    );
    Ok(id)
}

async fn classify_address(
    chain_provider: &Arc<dyn ChainProvider>,
    known: &KnownCodeHashes,
    address: &str,
) -> anyhow::Result<Option<String>> {
    let addr = address.parse::<MsgAddressInt>()?;
    let info = chain_provider.get_address_info(&addr).await?;
    let Some(code_bytes) = info.code else {
        return Ok(None);
    };
    if code_bytes.is_empty() {
        return Ok(None);
    }
    let code = read_single_root_boc(code_bytes)?;
    Ok(known.classify(&code).map(str::to_owned))
}

async fn decode_and_store(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    address: &str,
    kind: &str,
    seqno: u32,
    now: u64,
    probe_budget: &ProbeBudget,
) -> anyhow::Result<()> {
    match kind {
        "agent_account" => {
            let stack = chain_provider
                .run_get_method(address.to_owned(), "get_agent_account_data", vec![])
                .await?;
            let data = AgentAccountContract::decode_data(&stack)?;
            store.upsert(&IndexedRecord {
                address: address.to_owned(),
                kind: kind.to_owned(),
                creator: Some(data.owner.to_string()),
                counterparty: None,
                status: Some("active".to_owned()),
                deadline: None,
                last_seqno: seqno,
                updated_at: now,
                dto_json: serde_json::to_string(&AgentAccountRecordDto::from(&data))?,
            })
        }
        "task_escrow" => {
            let stack =
                chain_provider.run_get_method(address.to_owned(), "get_task_data", vec![]).await?;
            let data = TaskEscrowContract::decode_data(&stack)?;
            store.upsert(&IndexedRecord {
                address: address.to_owned(),
                kind: kind.to_owned(),
                creator: Some(data.creator.to_string()),
                counterparty: data.assigned_agent.as_ref().map(|a| a.to_string()),
                status: Some(task_status_name(data.status).to_owned()),
                deadline: Some(data.deadline),
                last_seqno: seqno,
                updated_at: now,
                dto_json: serde_json::to_string(&TaskEscrowRecordDto::from(&data))?,
            })
        }
        "dispute" => {
            let stack = chain_provider
                .run_get_method(address.to_owned(), "get_dispute_data", vec![])
                .await?;
            let data = DisputeContract::decode_data(&stack)?;
            store.upsert(&IndexedRecord {
                address: address.to_owned(),
                kind: kind.to_owned(),
                creator: Some(data.claimant.to_string()),
                counterparty: Some(data.respondent.to_string()),
                status: Some(dispute_status_name(data.status).to_owned()),
                deadline: Some(data.deadline),
                last_seqno: seqno,
                updated_at: now,
                dto_json: serde_json::to_string(&DisputeRecordDto::from(&data))?,
            })
        }
        "service_actor" => {
            let stack = chain_provider
                .run_get_method(address.to_owned(), "get_service_data", vec![])
                .await?;
            let data = ServiceActorContract::decode_data(&stack)?;
            refresh_service_request_lifecycle(
                chain_provider,
                store,
                address,
                &data,
                now,
                probe_budget,
            )
            .await?;
            store.upsert(&IndexedRecord {
                address: address.to_owned(),
                kind: kind.to_owned(),
                creator: Some(data.owner.to_string()),
                counterparty: data.authorized_caller.as_ref().map(|a| a.to_string()),
                status: Some(if data.active { "active" } else { "inactive" }.to_owned()),
                deadline: None,
                last_seqno: seqno,
                updated_at: now,
                dto_json: serde_json::to_string(&ServiceActorRecordDto::from(&data))?,
            })
        }
        "relayer_bond" => {
            // Discovery is deliberately untrusted. Parse the exact code/data
            // identity, but do not turn this indexed observation into a fresh
            // proof or signing authority; clients re-read through their verifier.
            let addr = address.parse::<MsgAddressInt>()?;
            let info = chain_provider.get_address_info(&addr).await?;
            let code = read_single_root_boc(
                info.code.ok_or_else(|| anyhow::anyhow!("bond code missing"))?,
            )?;
            anyhow::ensure!(
                code.repr_hash() == contracts::relayer_bond::RelayerBond::code()?.repr_hash(),
                "bond code changed during discovery"
            );
            let data = read_single_root_boc(
                info.data.ok_or_else(|| anyhow::anyhow!("bond data missing"))?,
            )?;
            let bond = contracts::relayer_bond::RelayerBond::decode(&addr, &data)?;
            let dto = crate::http::agent_query_api::RelayerDto {
                address: address.to_owned(),
                owner: bond.init.owner.to_string(),
                worker: bond.init.worker.to_string(),
                endpoint: bond.init.endpoint.clone(),
                status: bond.status().to_owned(),
                principal: bond.principal.to_string(),
                observed_backing: bond.backed(u128::from(info.balance)).to_string(),
                code_hash: code.repr_hash().to_hex_string(),
                config_hash: bond.config.repr_hash().to_hex_string(),
                policy_hash: contracts::relayer_bond::RelayerBond::policy(&bond.init)?
                    .repr_hash()
                    .to_hex_string(),
                worker_key_hash: hex::encode(
                    contracts::relayer_bond::RelayerBond::worker_key_hash(&bond.init.worker_key)?,
                ),
                global_id: bond.init.global_id,
                genesis_root: hex::encode(bond.init.genesis_root),
                genesis_file: hex::encode(bond.init.genesis_file),
                metadata_hash: hex::encode(bond.metadata_hash),
                exit_after: bond.exit_after,
                observed_at: now,
                requires_live_verification: true,
            };
            store.upsert(&IndexedRecord {
                address: address.to_owned(),
                kind: kind.to_owned(),
                creator: Some(bond.init.owner.to_string()),
                counterparty: Some(bond.init.worker.to_string()),
                status: Some(bond.status().to_owned()),
                deadline: Some(u64::from(bond.exit_after)),
                last_seqno: seqno,
                updated_at: now,
                dto_json: serde_json::to_string(&dto)?,
            })
        }
        "capability_registry" => {
            let stack = chain_provider
                .run_get_method(address.to_owned(), "get_capability_registry_data", vec![])
                .await?;
            let data = CapabilityRegistryContract::decode_data(&stack)?;
            store.upsert(&IndexedRecord {
                address: address.to_owned(),
                kind: kind.to_owned(),
                creator: Some(data.owner.to_string()),
                counterparty: data.verifier.as_ref().map(|a| a.to_string()),
                status: Some(if data.active { "active" } else { "inactive" }.to_owned()),
                deadline: None,
                last_seqno: seqno,
                updated_at: now,
                dto_json: serde_json::to_string(&CapabilityRegistryRecordDto::from(&data))?,
            })
        }
        NOMINATOR_POOL_KIND => {
            anyhow::bail!("nominator pools are only refreshed at an exact published checkpoint")
        }
        other => anyhow::bail!("unknown indexed contract kind: {other}"),
    }
}

/// Refreshes one nominator pool from a proven snapshot taken explicitly at
/// the exact published masterchain block its touches became canonical in,
/// and folds that snapshot into the lifetime ledger. The snapshot comes only
/// from `pool_snapshots`, which computes both get-methods locally on the
/// pool's proven state; the chain RPC endpoint is not consulted for it.
/// Before the first pool snapshot, a proven uninitialized account can
/// complete a funding height without writing any pool ledger state. An
/// unproven height stays pending.
async fn refresh_nominator_pool(
    pool_snapshots: &dyn PoolSnapshotSource,
    store: &IndexerStore,
    address: &str,
    refresh: &AddressRefresh,
) -> anyhow::Result<()> {
    let address_value = address.parse::<MsgAddressInt>()?;
    let snapshot = match pool_snapshots
        .nominator_pool_snapshot(
            &address_value,
            &ReadPolicy::Historical(refresh.checkpoint.clone()),
        )
        .await
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            if store.kind_of(address)?.as_deref() != Some(NOMINATOR_POOL_KIND)
                && pool_snapshots.is_proven_uninitialized(&address_value, &refresh.checkpoint).await
            {
                return Ok(());
            }
            return Err(error);
        }
    };
    anyhow::ensure!(
        snapshot.checkpoint == refresh.checkpoint,
        "pool snapshot answers for masterchain {} instead of {}",
        snapshot.checkpoint.seqno,
        refresh.checkpoint.seqno
    );
    let data = snapshot.pool;
    let nominators = snapshot.nominators;
    let nominator_stake = nominators.iter().fold(0u64, |total, position| {
        total.saturating_add(position.amount.saturating_add(position.pending_deposit))
    });

    // What guard 68 would compare against for the next new depositor:
    // the depth of the dictionary as it stands now, against the bound
    // derived from a count that has already been incremented.
    let addresses: Vec<[u8; 32]> = nominators
        .iter()
        .filter_map(|position| {
            let hex_part = position.address.split(':').nth(1)?;
            let bytes = hex::decode(hex_part).ok()?;
            <[u8; 32]>::try_from(bytes.as_slice()).ok()
        })
        .collect();
    let depth_headroom = deposit_depth_bound(data.nominators_count.saturating_add(1))
        .saturating_sub(nominator_dictionary_depth(&addresses))
        .saturating_sub(1);
    let status = match data.state {
        0 => "idle",
        1 => "staking",
        2 => "staked",
        _ => "unknown",
    };
    let dto = NominatorPoolRecordDto {
        state: data.state,
        nominators_count: data.nominators_count,
        stake_amount_sent: data.stake_amount_sent.to_string(),
        validator_amount: data.validator_amount.to_string(),
        nominator_stake: nominator_stake.to_string(),
        total_balance_at_risk: data.validator_amount.saturating_add(nominator_stake).to_string(),
        validator_address: format!("0:{}", hex::encode(data.validator_address)),
        validator_reward_share_bps: data.validator_reward_share,
        max_nominators_count: data.max_nominators_count,
        min_validator_stake: data.min_validator_stake.to_string(),
        min_nominator_stake: data.min_nominator_stake.to_string(),
        stake_at: data.stake_at,
        saved_validator_set_hash: hex::encode(data.saved_validator_set_hash),
        validator_set_changes_count: data.validator_set_changes_count,
        validator_set_change_time: data.validator_set_change_time,
        stake_held_for: data.stake_held_for,
        capacity_headroom: data
            .max_nominators_count
            .saturating_sub(u16::try_from(data.nominators_count).unwrap_or(u16::MAX)),
        deposit_depth_headroom: depth_headroom,
        accepting_deposits: u32::from(data.max_nominators_count) > data.nominators_count
            && depth_headroom > 0,
        nominators,
    };

    // Attribute this observation before the record is overwritten: the
    // contract's ledger says what a depositor is owed now, and the
    // difference from the last observation is the only place the reason
    // for the change is still visible. A withdrawal deletes the entry
    // outright, so the ledger zeroes whoever is missing.
    let observed_positions: Vec<(String, u64, u64)> = dto
        .nominators
        .iter()
        .map(|position| (position.address.clone(), position.amount, position.pending_deposit))
        .collect();
    let now = time_format::now();
    store.observe_nominator_snapshot(
        address,
        dto.state,
        now,
        &observed_positions,
        &refresh.checkpoint,
        refresh.touch_count,
    )?;
    store.upsert(&IndexedRecord {
        address: address.to_owned(),
        kind: NOMINATOR_POOL_KIND.to_owned(),
        creator: Some(dto.validator_address.clone()),
        counterparty: None,
        status: Some(status.to_owned()),
        deadline: (data.stake_at > 0 && data.stake_held_for > 0)
            .then_some(u64::from(data.stake_at).saturating_add(data.stake_held_for)),
        last_seqno: refresh.last_block_seqno,
        updated_at: now,
        dto_json: serde_json::to_string(&dto)?,
    })
}

#[allow(clippy::too_many_arguments)]
async fn decode_dns_domain(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    dns_root: &super::dns_zone::RootSource,
    address: &str,
    account_seqno: u32,
    mc_seqno: u32,
    now: u64,
    checkpoint: &MasterchainCheckpoint,
) -> anyhow::Result<()> {
    anyhow::ensure!(mc_seqno > 0, "DNS observation lacks a masterchain checkpoint");
    anyhow::ensure!(checkpoint.seqno == mc_seqno, "DNS checkpoint seqno mismatch");
    // While a failed zone read is being waited out the zone would not be read
    // for this Item either, so nothing is read for it at all.
    if let Some(waiting) =
        super::dns_zone::held_back(store, dns_root, checkpoint, time_format::now())?
    {
        return Err(waiting.into());
    }
    let nft = chain_provider
        .run_get_method_at_unverified(address.to_owned(), "get_nft_data", vec![], checkpoint)
        .await?;
    anyhow::ensure!(nft.bool(0)?, "DNS Domain Item is not initialized");
    let index = nft.decimal_string(1)?.to_owned();
    let mut collection_slice = nft.slice(2)?;
    let collection = MsgAddressInt::construct_from(&mut collection_slice)?;
    // Sharing the Item code proves nothing about which Collection deployed
    // the Item: only the one the network's root resolver delegates `.tos` to
    // at this checkpoint is indexed, and with no such Collection, nothing is.
    // A zone that could not be read is not a verdict on this Item: that comes
    // back as an error the caller keeps the observation for. An unavailable
    // zone is a verdict, and fails the Item below.
    let zone = super::dns_zone::zone_for_item(chain_provider, store, dns_root, checkpoint).await?;
    if collection.to_string() != zone.canonical_collection()? {
        return Err(super::dns_zone::NotInZone {
            reason: "DNS Item belongs to a non-canonical Collection".to_owned(),
            judged_collection: Some(zone.canonical_collection()?.to_owned()),
        }
        .into());
    }
    anyhow::ensure!(
        collection_slice.remaining_bits() == 0 && collection_slice.remaining_references() == 0,
        "trailing Collection address data"
    );
    let owner = parse_optional_dns_address(nft.slice(3)?)?.map(|value| value.to_string());
    let content = nft.cell(4)?;

    let domain_stack = chain_provider
        .run_get_method_at_unverified(address.to_owned(), "get_domain", vec![], checkpoint)
        .await?;
    let domain_slice = domain_stack.slice(0)?;
    anyhow::ensure!(
        domain_slice.remaining_bits() % 8 == 0 && domain_slice.remaining_references() == 0,
        "DNS label is not one refless byte string"
    );
    let domain_bytes = domain_slice.get_bytestring(0);
    let label = String::from_utf8(domain_bytes)?;
    anyhow::ensure!(
        contracts::dns::label_contract_error(&label).is_none(),
        "on-chain DNS label is invalid"
    );
    let expected_index = contracts::dns::label_slice_hash(&label)?;
    anyhow::ensure!(
        nft.number_bytes(1, 32)? == expected_index,
        "DNS Item index differs from label slice hash"
    );
    let item_hash: [u8; 32] = hex::decode(DNS_ITEM_CODE_HASH)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("the pinned DNS item code hash is not 32 bytes"))?;
    let derived = contracts::dns::derive_item_address(
        &contracts::dns::CollectionConfig {
            collection: collection.clone(),
            item_code_hash: item_hash,
            item_code_depth: DNS_ITEM_CODE_DEPTH,
            item_workchain: 0,
        },
        &label,
    )?;
    anyhow::ensure!(
        derived.to_string() == address,
        "DNS Item address is not canonical for its label"
    );

    let auction_stack = chain_provider
        .run_get_method_at_unverified(address.to_owned(), "get_auction_info", vec![], checkpoint)
        .await?;
    let auction_end_time = auction_stack.i64(2)?;
    let max_bid_amount = auction_stack.decimal_string(1)?.parse::<u128>()?;
    anyhow::ensure!(auction_end_time >= 0, "negative DNS auction end time");
    // With no auction, the Item answers `(null, 0, 0)`: no bidder is a TVM
    // `null`, not an `addr_none` slice. A `null` bidder with a bid or an end
    // time is not an answer the Item gives.
    let max_bid_address = if auction_stack.is_null(0)? {
        anyhow::ensure!(
            auction_end_time == 0 && max_bid_amount == 0,
            "DNS auction has a bid or an end time but no bidder"
        );
        None
    } else {
        parse_optional_dns_address(auction_stack.slice(0)?)?.map(|value| value.to_string())
    };
    let auction = (auction_end_time != 0).then_some(contracts::dns::AuctionInfo {
        max_bid_address: max_bid_address.as_deref().map(str::parse).transpose()?,
        max_bid_amount,
        auction_end_time,
    });
    let fill_stack = chain_provider
        .run_get_method_at_unverified(
            address.to_owned(),
            "get_last_fill_up_time",
            vec![],
            checkpoint,
        )
        .await?;
    let last_fill_up_time = fill_stack.i64(0)?;
    anyhow::ensure!(last_fill_up_time > 0, "DNS Domain Item lacks a renewal clock");
    let lifecycle =
        contracts::dns::classify_domain(auction.as_ref(), last_fill_up_time, now as i64);
    let dto = DnsDomainRecordDto {
        name: format!("{label}.tos"),
        label,
        index,
        collection: collection.to_string(),
        owner,
        max_bid_address,
        max_bid_amount: max_bid_amount.to_string(),
        auction_end_time,
        last_fill_up_time,
        renewal_deadline: lifecycle.renewal_deadline,
        safe_to_resolve: lifecycle.safe_to_resolve,
        content_boc_base64: base64::engine::general_purpose::STANDARD.encode(write_boc(&content)?),
        content_hash: hex::encode(content.repr_hash()),
    };
    let dto_json = serde_json::to_string(&dto)?;
    store.record_dns_domain_history(&DnsDomainHistoryRecord {
        address: address.to_owned(),
        account_seqno,
        observed_mc_seqno: mc_seqno,
        observed_at: now,
        dto_json: dto_json.clone(),
        root_hash: Some(checkpoint.root_hash.clone()),
        file_hash: Some(checkpoint.file_hash.clone()),
    })?;
    store.upsert(&IndexedRecord {
        address: address.to_owned(),
        kind: "dns_domain".to_owned(),
        creator: dto.owner.clone(),
        counterparty: dto.max_bid_address.clone(),
        status: Some(lifecycle.state.as_str().to_owned()),
        deadline: lifecycle.renewal_deadline.and_then(|value| u64::try_from(value).ok()),
        last_seqno: account_seqno,
        updated_at: now,
        dto_json,
    })
}

fn parse_optional_dns_address(mut value: SliceData) -> anyhow::Result<Option<MsgAddressInt>> {
    let mut tag = value.clone();
    let prefix = tag.get_next_int(2)?;
    if prefix == 0 {
        anyhow::ensure!(
            value.remaining_bits() == 2 && value.remaining_references() == 0,
            "trailing data after addr_none"
        );
        return Ok(None);
    }
    let address = MsgAddressInt::construct_from(&mut value)?;
    anyhow::ensure!(
        value.remaining_bits() == 0 && value.remaining_references() == 0,
        "trailing internal-address data"
    );
    Ok(Some(address))
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct DnsDomainRecordDto {
    name: String,
    label: String,
    index: String,
    collection: String,
    owner: Option<String>,
    max_bid_address: Option<String>,
    max_bid_amount: String,
    auction_end_time: i64,
    last_fill_up_time: i64,
    renewal_deadline: Option<i64>,
    safe_to_resolve: bool,
    content_boc_base64: String,
    content_hash: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct NominatorPoolRecordDto {
    state: i32,
    nominators_count: u32,
    stake_amount_sent: String,
    validator_amount: String,
    nominator_stake: String,
    total_balance_at_risk: String,
    validator_address: String,
    validator_reward_share_bps: u16,
    max_nominators_count: u16,
    min_validator_stake: String,
    min_nominator_stake: String,
    stake_at: u32,
    saved_validator_set_hash: String,
    validator_set_changes_count: i32,
    validator_set_change_time: u64,
    stake_held_for: u64,
    /// Free slots under max_nominators_count.
    capacity_headroom: u16,
    /// Fork levels the nominator dictionary is below pool.fc's depth guard.
    ///
    /// Guard 68 refuses a deposit when the dictionary is already this deep,
    /// and the depositor is told nothing beyond a failed transaction. The
    /// bound grows with the logarithm of the depositor count while the depth
    /// grows with how the admitted addresses happen to branch, so a pool can
    /// stop accepting deposits well below its stated capacity. Zero here means
    /// the next new depositor is refused.
    deposit_depth_headroom: i32,
    /// Whether a new address can currently deposit at all: both limits clear.
    accepting_deposits: bool,
    nominators: Vec<contracts::NominatorPosition>,
}

/// Cell depth of the dictionary holding these nominator addresses.
///
/// A hashmap node is a leaf or a two-way fork, so depth is the number of fork
/// levels on the deepest path; a shared prefix is absorbed into a label and
/// costs nothing. Recomputed here rather than read from the contract because
/// what matters is whether the *next* deposit would be refused, which the
/// contract only reveals by refusing it.
fn nominator_dictionary_depth(addresses: &[[u8; 32]]) -> i32 {
    fn split(keys: &[&[u8; 32]], bit: i32) -> i32 {
        if keys.len() <= 1 || bit < 0 {
            return 0;
        }
        let index = (255 - bit) as usize / 8;
        let mask = 1u8 << (bit % 8);
        let (ones, zeros): (Vec<_>, Vec<_>) = keys.iter().partition(|key| key[index] & mask != 0);
        if ones.is_empty() || zeros.is_empty() {
            return split(keys, bit - 1);
        }
        1 + split(&ones, bit - 1).max(split(&zeros, bit - 1))
    }
    if addresses.len() <= 1 {
        return 0;
    }
    let refs: Vec<&[u8; 32]> = addresses.iter().collect();
    split(&refs, 255)
}

/// pool.fc's `max(5, binary_log_ceil(count) * 2)`, where binary_log_ceil is
/// TVM's UBITSIZE.
fn deposit_depth_bound(nominators_count: u32) -> i32 {
    let bits = 32 - nominators_count.leading_zeros() as i32;
    (bits * 2).max(5)
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ServiceRequestLifecycleRecordDto {
    service_address: String,
    request_id: u64,
    status: String,
    caller: Option<String>,
    price: Option<u64>,
    storage_fee: Option<u64>,
    cleanup_bounty: Option<u64>,
    response_deadline: Option<u64>,
    refund_claim_deadline: Option<u64>,
    policy_version: Option<u32>,
    request_hash: Option<String>,
    terms_hash: Option<String>,
}

async fn refresh_service_request_lifecycle(
    provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    address: &str,
    data: &contracts::ServiceActorData,
    now: u64,
    probe_budget: &ProbeBudget,
) -> anyhow::Result<()> {
    let (max_indexed, stored_rows, active) = store.service_requests_for_refresh(address)?;
    // `active` is bounded by rows this indexer itself stored (non-terminal
    // statuses only); the contract cannot inflate it. The *new* id range, by
    // contrast, comes straight from the contract's own counter, so it is
    // capped per visit AND by a per-service row budget -- otherwise a
    // fabricated counter would still grow the database by one capped batch
    // of not-found rows per visit, forever.
    let mut ids: HashSet<u64> = active.into_iter().map(|r| r.request_id).collect();
    let first_new = max_indexed.map_or(0, |id| id.saturating_add(1));
    let want = MAX_SERVICE_REQUEST_IDS_PER_TICK
        .min(data.next_request_id.saturating_sub(first_new))
        .min(MAX_TRACKED_REQUESTS_PER_SERVICE.saturating_sub(stored_rows));
    let granted = if want > 0 { probe_budget.take(want, now) } else { 0 };
    let new_range =
        new_service_request_id_range(max_indexed, stored_rows, data.next_request_id, granted);
    if want > 0 && new_range.is_empty() {
        tracing::debug!(
            service = %address,
            stored_rows,
            claimed_next_request_id = data.next_request_id,
            "service request scan deferred: per-service or global probe budget exhausted"
        );
    }
    let scanned_high_water = if new_range.is_empty() { None } else { Some(new_range.end - 1) };
    ids.extend(new_range);
    for request_id in ids {
        let old = store.service_request(address, request_id)?;
        let arg = vec![contracts::stack_utils::u64_to_stack_entry(request_id)];
        let pending = ServiceActorContract::decode_request(
            &provider.run_get_method(address.to_owned(), "get_request", arg.clone()).await?,
        )?;
        let refund = if pending.is_none() {
            ServiceActorContract::decode_refund(
                &provider.run_get_method(address.to_owned(), "get_refund", arg).await?,
            )?
        } else {
            None
        };
        let dto = if let Some(r) = pending {
            ServiceRequestLifecycleRecordDto {
                service_address: address.to_owned(),
                request_id,
                status: "pending".into(),
                caller: Some(r.caller.to_string()),
                price: Some(r.price),
                storage_fee: Some(r.storage_fee),
                cleanup_bounty: Some(r.cleanup_bounty),
                response_deadline: Some(r.response_deadline),
                refund_claim_deadline: Some(r.refund_claim_deadline),
                policy_version: Some(r.policy_version),
                request_hash: Some(hex::encode(r.request_hash)),
                terms_hash: Some(hex::encode(r.terms_hash)),
            }
        } else if let Some(r) = refund {
            ServiceRequestLifecycleRecordDto {
                service_address: address.to_owned(),
                request_id,
                status: "refundable".into(),
                caller: Some(r.caller.to_string()),
                price: Some(r.price),
                storage_fee: Some(r.storage_fee),
                cleanup_bounty: Some(r.cleanup_bounty),
                response_deadline: None,
                refund_claim_deadline: Some(r.refund_claim_deadline),
                policy_version: None,
                request_hash: None,
                terms_hash: None,
            }
        } else if let Some(old) = old {
            // This is a snapshot diff, not an event log: `run_get_method`
            // always answers with *current* chain state, so an observation
            // gap of even one missed tick can hide an entire intermediate
            // transition (e.g. pending -> expire -> refundable -> claim_refund,
            // collapsed into a single "it's gone now" if the indexer never
            // caught the refundable state in between). The only sound
            // conclusions are the ones an unbroken observation window
            // actually supports:
            //  - a `pending` entry can only disappear via `respond` while
            //    `now() < response_deadline` on chain (expire requires
            //    `now() >= response_deadline`) -- so if *our* observation is
            //    still strictly before `response_deadline`, no expire could
            //    have happened yet and disappearing here can only be
            //    `respond`.
            //  - a `refundable` entry can only disappear via `claim_refund`
            //    while `now() < refund_claim_deadline` (sweep requires
            //    `now() >= refund_claim_deadline`) -- so if our observation is
            //    still strictly before that deadline, disappearing here can
            //    only be `claim_refund`.
            //  - past either respective deadline, or when the entry's last
            //    known status could have already transitioned again before we
            //    looked (e.g. `pending` observed, but `response_deadline` has
            //    since passed -- it may have quietly gone
            //    pending->expire->refundable->claim_refund entirely between
            //    ticks), the disappearance is ambiguous *unless* the last
            //    observation (`old.updated_at`) was already at or past
            //    `refund_claim_deadline`, which proves the entry survived to
            //    become sweepable and only `sweep_expired_request` remains.
            //  - otherwise: report `resolved_unknown` rather than guess.
            //    Disambiguating this for real needs per-transaction event
            //    indexing, not periodic full-state scans.
            let mut prior: ServiceRequestLifecycleRecordDto = serde_json::from_str(&old.dto_json)?;
            let claim_deadline = prior.refund_claim_deadline.unwrap_or(u64::MAX);
            let response_deadline = prior.response_deadline.unwrap_or(0);
            prior.status = match old.status.as_str() {
                "pending" if now < response_deadline => "responded",
                "refundable" if now < claim_deadline => "refunded",
                "pending" | "refundable" if old.updated_at >= claim_deadline => "swept",
                "pending" | "refundable" => "resolved_unknown",
                _ => "resolved_unknown",
            }
            .into();
            prior
        } else {
            // Never seen before and absent on chain: either it resolved
            // before we ever observed it, or the contract's counter is
            // fabricated. Either way a durable row records nothing useful,
            // and storing one per probed id would let a fabricated counter
            // grow the table without limit; the scan high-water mark alone
            // carries the resume position.
            continue;
        };
        store.upsert_service_request(&ServiceRequestRecord {
            service_address: address.to_owned(),
            request_id,
            status: dto.status.clone(),
            updated_at: now,
            dto_json: serde_json::to_string(&dto)?,
        })?;
    }
    if let Some(high_water) = scanned_high_water {
        store.set_service_scan_high_water(address, high_water)?;
    }
    Ok(())
}

/// A source that never yields a pool snapshot, for tests that index no pool.
#[cfg(test)]
fn no_pool_snapshots() -> UnprovisionedPoolSnapshots {
    UnprovisionedPoolSnapshots { reason: "not provisioned in this test".to_owned() }
}

#[cfg(test)]
mod new_id_range_tests {
    use super::*;

    #[test]
    fn resumes_after_the_high_water_mark_in_per_tick_batches() {
        assert_eq!(new_service_request_id_range(None, 0, 10, u64::MAX), 0..10);
        assert_eq!(
            new_service_request_id_range(None, 0, u64::MAX, u64::MAX),
            0..MAX_SERVICE_REQUEST_IDS_PER_TICK
        );
        assert_eq!(
            new_service_request_id_range(Some(4095), 4096, u64::MAX, u64::MAX),
            4096..4096 + MAX_SERVICE_REQUEST_IDS_PER_TICK
        );
    }

    #[test]
    fn a_fabricated_counter_cannot_grow_the_index_past_the_service_budget() {
        // At the budget: no new ids at all, however large the claim.
        let r = new_service_request_id_range(
            Some(MAX_TRACKED_REQUESTS_PER_SERVICE - 1),
            MAX_TRACKED_REQUESTS_PER_SERVICE,
            u64::MAX,
            u64::MAX,
        );
        assert!(r.is_empty());
        // Near the budget: only the remainder is scanned.
        let r = new_service_request_id_range(
            Some(MAX_TRACKED_REQUESTS_PER_SERVICE - 11),
            MAX_TRACKED_REQUESTS_PER_SERVICE - 10,
            u64::MAX,
            u64::MAX,
        );
        assert_eq!(r.end - r.start, 10);
    }

    #[test]
    fn the_granted_probe_share_caps_the_batch() {
        let r = new_service_request_id_range(None, 0, u64::MAX, 7);
        assert_eq!(r, 0..7);
        let r = new_service_request_id_range(None, 0, u64::MAX, 0);
        assert!(r.is_empty());
    }

    #[test]
    fn the_global_probe_bucket_grants_at_most_its_refill_per_window() {
        let bucket = ProbeBudget::new();
        let a = bucket.take(GLOBAL_SERVICE_PROBE_BUDGET - 100, 1_000_000);
        assert_eq!(a, GLOBAL_SERVICE_PROBE_BUDGET - 100);
        let b = bucket.take(4_096, 1_000_000);
        assert_eq!(b, 100);
        let c = bucket.take(4_096, 1_000_000);
        assert_eq!(c, 0);
        // A later window refills.
        let d = bucket.take(4_096, 1_000_000 + PROBE_BUDGET_REFILL_SECS);
        assert_eq!(d, 4_096);
    }

    #[test]
    fn high_water_at_max_yields_an_empty_range_instead_of_wrapping() {
        let r = new_service_request_id_range(Some(u64::MAX), 100, u64::MAX, u64::MAX);
        assert!(r.is_empty());
    }
}

fn task_status_name(status: u8) -> &'static str {
    match status {
        0 => "open",
        1 => "accepted",
        2 => "result_submitted",
        3 => "settled",
        4 => "cancelled",
        5 => "expired",
        6 => "rejected",
        7 => "disputed",
        _ => "unknown",
    }
}

fn dispute_status_name(status: u8) -> &'static str {
    match status {
        0 => "open",
        1 => "evidence_submitted",
        2 => "resolved",
        _ => "unknown",
    }
}

// ─── Minimal JSON shapes stored in `dto_json` ──────────────────────────────
//
// These mirror the HTTP query API's own DTOs (see `http::agent_query_api`)
// closely enough to be re-served directly; kept private to this module since
// they exist purely as the indexer's storage format.

#[derive(serde::Serialize, serde::Deserialize)]
struct AgentAccountRecordDto {
    owner: String,
    controller_pubkey: String,
    deployment_id: String,
    controller_epoch: u64,
    seqno: u32,
    spend_day: u32,
    spent_today: u64,
    max_per_tx: u64,
    daily_limit: u64,
    default_task_timeout_secs: u64,
    metadata_hash: Option<String>,
    service_endpoint_hash: Option<String>,
}

impl From<&contracts::AgentAccountData> for AgentAccountRecordDto {
    fn from(data: &contracts::AgentAccountData) -> Self {
        Self {
            owner: data.owner.to_string(),
            controller_pubkey: hex::encode(data.controller_pubkey),
            deployment_id: hex::encode(data.deployment_id),
            controller_epoch: data.controller_epoch,
            seqno: data.seqno,
            spend_day: data.spend_day,
            spent_today: data.spent_today,
            max_per_tx: data.max_per_tx,
            daily_limit: data.daily_limit,
            default_task_timeout_secs: data.default_task_timeout_secs,
            metadata_hash: data.metadata_hash.map(hex::encode),
            service_endpoint_hash: data.service_endpoint_hash.map(hex::encode),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct TaskEscrowRecordDto {
    creator: String,
    assigned_agent: Option<String>,
    verifier: Option<String>,
    budget: u64,
    deadline: u64,
    review_period: u32,
    review_deadline: u64,
    status: String,
    result_hash: String,
    evidence_hash: String,
    settlement_policy_hash: String,
    permission_hash: String,
    dispute_hash: String,
}

impl From<&contracts::TaskEscrowData> for TaskEscrowRecordDto {
    fn from(data: &contracts::TaskEscrowData) -> Self {
        Self {
            creator: data.creator.to_string(),
            assigned_agent: data.assigned_agent.as_ref().map(|a| a.to_string()),
            verifier: data.verifier.as_ref().map(|a| a.to_string()),
            budget: data.budget,
            deadline: data.deadline,
            review_period: data.review_period,
            review_deadline: data.review_deadline,
            status: task_status_name(data.status).to_owned(),
            result_hash: hex::encode(data.result_hash),
            evidence_hash: hex::encode(data.evidence_hash),
            settlement_policy_hash: hex::encode(data.settlement_policy_hash),
            permission_hash: hex::encode(data.permission_hash),
            dispute_hash: hex::encode(data.dispute_hash),
        }
    }
}

#[derive(serde::Serialize)]
struct DisputeRecordDto {
    claimant: String,
    respondent: String,
    reviewer: String,
    status: String,
    ruling: u8,
    split_bps: u16,
    deadline: u64,
    subject_hash: String,
}

impl From<&contracts::DisputeData> for DisputeRecordDto {
    fn from(data: &contracts::DisputeData) -> Self {
        Self {
            claimant: data.claimant.to_string(),
            respondent: data.respondent.to_string(),
            reviewer: data.reviewer.to_string(),
            status: dispute_status_name(data.status).to_owned(),
            ruling: data.ruling,
            split_bps: data.split_bps,
            deadline: data.deadline,
            subject_hash: hex::encode(data.subject_hash),
        }
    }
}

#[derive(serde::Serialize)]
struct ServiceActorRecordDto {
    owner: String,
    authorized_caller: Option<String>,
    open_access: bool,
    // Field name (and "active"/"inactive" values) must match the HTTP
    // query API's `ServiceActorDto::status`, which this JSON blob is
    // deserialized directly into (see `agent_query_api::indexed_dto`).
    status: String,
    price_per_call: u64,
    rate_limit_per_day: u32,
    withdrawable_revenue: u64,
    pending_count: u32,
    live_count: u32,
}

impl From<&contracts::ServiceActorData> for ServiceActorRecordDto {
    fn from(data: &contracts::ServiceActorData) -> Self {
        Self {
            owner: data.owner.to_string(),
            authorized_caller: data.authorized_caller.as_ref().map(|a| a.to_string()),
            open_access: data.open_access,
            status: if data.active { "active" } else { "inactive" }.to_owned(),
            price_per_call: data.price_per_call,
            rate_limit_per_day: data.rate_limit_per_day,
            withdrawable_revenue: data.withdrawable_revenue,
            pending_count: data.pending_count,
            live_count: data.live_count,
        }
    }
}

#[derive(serde::Serialize)]
struct CapabilityRegistryRecordDto {
    owner: String,
    verifier: Option<String>,
    // Field name (and "active"/"inactive" values) must match the HTTP
    // query API's `RegistryDto::status`, which this JSON blob is
    // deserialized directly into (see `agent_query_api::indexed_dto`).
    status: String,
    registered_at: u64,
    bond: u64,
    reputation_score: i64,
}

impl From<&contracts::CapabilityRegistryData> for CapabilityRegistryRecordDto {
    fn from(data: &contracts::CapabilityRegistryData) -> Self {
        Self {
            owner: data.owner.to_string(),
            verifier: data.verifier.as_ref().map(|a| a.to_string()),
            status: if data.active { "active" } else { "inactive" }.to_owned(),
            registered_at: data.registered_at,
            bond: data.bond,
            reputation_score: data.reputation_score,
        }
    }
}

#[cfg(test)]
mod tests {
    //! Each `*RecordDto` here is the storage format `IndexerStore` persists
    //! (see `decode_and_store`), and the HTTP query API (`agent_query_api`)
    //! deserializes it *directly* into its own public DTO type via
    //! `indexed_dto` -- no field-by-field mapping in between. These tests
    //! exist because that coupling is invisible to the type checker (it's a
    //! JSON-shape contract between two independently-defined struct types,
    //! not a shared type): a field renamed on one side but not the other
    //! compiles cleanly and fails only by silently dropping rows out of a
    //! list response at runtime (`filter_map` swallows the decode error).
    use super::*;
    mod archive_tests {
        include!("archive_tests.rs");
    }
    use crate::http::agent_query_api::{
        AgentAccountDto, DisputeDto, RegistryDto, ServiceActorDto, TaskDto,
    };

    fn addr(byte: u8) -> MsgAddressInt {
        MsgAddressInt::with_standart(None, 0, [byte; 32].into()).unwrap()
    }

    #[test]
    fn canonical_dns_item_code_hash_is_classified() {
        let known = KnownCodeHashes::compute().expect("known code hashes");
        let hash = UInt256::from_slice(&hex::decode(DNS_ITEM_CODE_HASH).expect("DNS hash"));
        assert_eq!(known.by_hash.get(&hash), Some(&"dns_domain"));
    }

    #[test]
    fn agent_account_record_dto_deserializes_into_the_http_agent_dto() {
        let data = contracts::AgentAccountData {
            owner: addr(1),
            controller_pubkey: [2; 32],
            deployment_id: [11; 32],
            controller_epoch: 12,
            seqno: 3,
            spend_day: 4,
            spent_today: 5,
            max_per_tx: 6,
            daily_limit: 7,
            default_task_timeout_secs: 8,
            metadata_hash: Some([9; 32]),
            service_endpoint_hash: Some([10; 32]),
        };
        let stored = serde_json::to_string(&AgentAccountRecordDto::from(&data)).unwrap();
        let dto = crate::http::agent_query_api::indexed_dto::<AgentAccountDto>(
            &stored,
            &addr(11).to_string(),
            false,
        )
        .expect("agent storage and HTTP DTO shapes must remain compatible");
        assert_eq!(dto.owner, data.owner.to_string());
        assert_eq!(dto.controller_pubkey, hex::encode(data.controller_pubkey));
        assert_eq!(dto.spent_today, 5);
        assert_eq!(dto.daily_limit, 7);
    }

    #[test]
    fn task_escrow_record_dto_deserializes_into_the_http_task_dto() {
        let data = contracts::TaskEscrowData {
            creator: addr(1),
            assigned_agent: Some(addr(2)),
            verifier: Some(addr(3)),
            budget: 100,
            deadline: 200,
            review_period: 10,
            review_deadline: 210,
            status: 0,
            result_hash: [0; 32],
            evidence_hash: [0; 32],
            settlement_policy_hash: [0; 32],
            permission_hash: [0; 32],
            dispute_hash: [0; 32],
            attestor_pubkey: None,
            dispute_fallback_agent_bps:
                contracts::TaskEscrowContract::DEFAULT_DISPUTE_FALLBACK_AGENT_BPS,
            dispute_deadline: 0,
        };
        let json = serde_json::to_string(&TaskEscrowRecordDto::from(&data)).unwrap();
        let dto = crate::http::agent_query_api::indexed_dto::<TaskDto>(&json, "0:aa", true);
        assert!(dto.is_some(), "TaskEscrowRecordDto JSON must decode into TaskDto: {json}");
    }

    #[test]
    fn dispute_record_dto_deserializes_into_the_http_dispute_dto() {
        let data = contracts::DisputeData {
            claimant: addr(1),
            respondent: addr(2),
            reviewer: addr(3),
            status: 0,
            ruling: 0,
            split_bps: 0,
            deadline: 100,
            subject_hash: [0; 32],
            claimant_evidence_hash: [0; 32],
            respondent_evidence_hash: [0; 32],
            ruling_hash: [0; 32],
            attestor_pubkey: None,
        };
        let json = serde_json::to_string(&DisputeRecordDto::from(&data)).unwrap();
        let dto = crate::http::agent_query_api::indexed_dto::<DisputeDto>(&json, "0:aa", false);
        assert!(dto.is_some(), "DisputeRecordDto JSON must decode into DisputeDto: {json}");
    }

    #[test]
    fn service_actor_record_dto_deserializes_into_the_http_service_actor_dto() {
        let data = contracts::ServiceActorData {
            owner: addr(1),
            active: true,
            policy_version: 0,
            price_per_call: 10,
            storage_fee: 100_000_000,
            cleanup_bounty: 100_000_000,
            response_sla: 3_600,
            refund_claim_window: 3_600,
            open_access: false,
            authorized_caller: Some(addr(2)),
            rate_limit_per_day: 100,
            metadata_hash: [0; 32],
            proof_scheme_hash: [0; 32],
            attestor_key_id: None,
            next_request_id: 0,
            pending_count: 0,
            live_count: 0,
            withdrawable_revenue: 0,
            locked_storage_fees: 0,
            pending_liability: 0,
            refundable_liability: 0,
            call_day: 0,
            calls_today: 0,
        };
        let json = serde_json::to_string(&ServiceActorRecordDto::from(&data)).unwrap();
        let dto =
            crate::http::agent_query_api::indexed_dto::<ServiceActorDto>(&json, "0:aa", false);
        assert!(
            dto.is_some(),
            "ServiceActorRecordDto JSON must decode into ServiceActorDto: {json}"
        );
    }

    #[test]
    fn capability_registry_record_dto_deserializes_into_the_http_registry_dto() {
        let data = contracts::CapabilityRegistryData {
            owner: addr(1),
            verifier: Some(addr(2)),
            active: true,
            registered_at: 100,
            bond: 10,
            reputation_score: 0,
            verification_method_hash: [0; 32],
            task_categories_hash: [0; 32],
            pricing_hash: [0; 32],
            metadata_hash: [0; 32],
        };
        let json = serde_json::to_string(&CapabilityRegistryRecordDto::from(&data)).unwrap();
        let dto = crate::http::agent_query_api::indexed_dto::<RegistryDto>(&json, "0:aa", false);
        assert!(
            dto.is_some(),
            "CapabilityRegistryRecordDto JSON must decode into RegistryDto: {json}"
        );
    }

    // ─── Reorg detection ───────────────────────────────────────────────────

    /// A [`ChainProvider`] whose `get_block_transactions_page` answers are
    /// scripted per-seqno and can be mutated mid-test, so a reorg (the same
    /// seqno later reporting a different block hash) can be simulated
    /// without a real chain. Methods the scanner never calls are stubbed.
    struct ScriptedBlocksProvider {
        // Keyed by (workchain, shard, seqno): `scan_new_blocks` scans the
        // masterchain and every other shard in the same call, so a mock
        // keyed by seqno alone would silently hand one shard's block to
        // another shard's query whenever their seqnos happened to collide.
        by_seqno: std::sync::Mutex<
            std::collections::HashMap<
                (i32, i64, u32),
                contracts::chain_provider::BlockTransactionsPage,
            >,
        >,
        archive_pages: std::sync::Mutex<
            std::collections::HashMap<
                (i32, i64, u32),
                contracts::chain_provider::BlockTransactionsExtPage,
            >,
        >,
        extended_page:
            std::sync::Mutex<Option<contracts::chain_provider::BlockTransactionsExtPage>>,
        /// Total `get_block_transactions_page` calls made so far.
        call_count: std::sync::Mutex<usize>,
        masterchain_info: std::sync::Mutex<Option<contracts::chain_provider::MasterchainInfo>>,
        shards: std::sync::Mutex<Option<contracts::chain_provider::ShardsInfo>>,
        shards_by_mc:
            std::sync::Mutex<std::collections::HashMap<u32, contracts::chain_provider::ShardsInfo>>,
        parents: std::sync::Mutex<std::collections::HashMap<(i32, i64, u32), Vec<BlockIdExt>>>,
        /// Simulated node latency of every block, shard and parent read.
        delay: std::sync::Mutex<Duration>,
        /// Reads in flight now, and the most ever in flight at once.
        in_flight: std::sync::Mutex<(usize, usize)>,
        /// Page reads per block, and a block to swap in just before its n-th read.
        page_reads: std::sync::Mutex<std::collections::HashMap<(i32, i64, u32), usize>>,
        swap_before_read: std::sync::Mutex<
            Option<((i32, i64, u32), usize, contracts::chain_provider::BlockTransactionsPage)>,
        >,
        /// A shard list some other block reported at this height, answered
        /// to the next `n` reads before the real one.
        stale_shards: std::sync::Mutex<
            std::collections::HashMap<u32, (usize, contracts::chain_provider::ShardsInfo)>,
        >,
        /// When set, asking for the chain tip never returns.
        hang_masterchain_info: std::sync::Mutex<bool>,
        /// Blocks whose next page read never returns.
        hang_next_read: std::sync::Mutex<std::collections::HashSet<(i32, i64, u32)>>,
        /// Blocks whose pages never end: each is incomplete, with one
        /// transaction past the cursor.
        endless_pages: std::sync::Mutex<std::collections::HashSet<(i32, i64, u32)>>,
    }

    impl ScriptedBlocksProvider {
        fn new() -> Self {
            Self {
                delay: std::sync::Mutex::new(Duration::ZERO),
                in_flight: std::sync::Mutex::new((0, 0)),
                page_reads: std::sync::Mutex::new(std::collections::HashMap::new()),
                swap_before_read: std::sync::Mutex::new(None),
                stale_shards: std::sync::Mutex::new(std::collections::HashMap::new()),
                hang_next_read: std::sync::Mutex::new(std::collections::HashSet::new()),
                hang_masterchain_info: std::sync::Mutex::new(false),
                endless_pages: std::sync::Mutex::new(std::collections::HashSet::new()),
                by_seqno: std::sync::Mutex::new(std::collections::HashMap::new()),
                archive_pages: Default::default(),
                extended_page: std::sync::Mutex::new(None),
                call_count: std::sync::Mutex::new(0),
                masterchain_info: std::sync::Mutex::new(None),
                shards: std::sync::Mutex::new(None),
                shards_by_mc: std::sync::Mutex::new(std::collections::HashMap::new()),
                parents: std::sync::Mutex::new(std::collections::HashMap::new()),
            }
        }

        /// Scripts a block on an explicit (workchain, shard) -- needed once
        /// a test scans more than one shard in the same call (e.g. via
        /// `scan_new_blocks`, which walks the masterchain and every entry
        /// `get_shards` reports).
        fn set_on(&self, workchain: i32, shard: i64, seqno: u32, block_hash: &str) {
            let page = contracts::chain_provider::BlockTransactionsPage {
                r#type: None,
                id: Some(chain_rpc_client::v2::data_models::BlockIdExt {
                    r#type: "tos.blockIdExt".to_owned(),
                    workchain,
                    shard,
                    seqno,
                    root_hash: hex::decode(block_hash).unwrap(),
                    file_hash: vec![0; 32],
                }),
                req_count: Some(1),
                incomplete: false,
                transactions: vec![],
            };
            self.by_seqno.lock().unwrap().insert((workchain, shard, seqno), page);
        }

        fn calls_made(&self) -> usize {
            *self.call_count.lock().unwrap()
        }

        /// From the `nth` page read of `key` on (counting from now), the
        /// chain reports the block tagged `block_hash` there instead.
        fn swap_before_read(&self, key: (i32, i64, u32), nth: usize, block_hash: &str) {
            let mut page = self.by_seqno.lock().unwrap()[&key].clone();
            if let Some(id) = page.id.as_mut() {
                id.root_hash = hex::decode(block_hash).unwrap();
            }
            self.page_reads.lock().unwrap().insert(key, 0);
            *self.swap_before_read.lock().unwrap() = Some((key, nth, page));
        }

        /// The next `reads` shard reads at `mc_seqno` report `entries`, as
        /// an endpoint still on another block at that height would.
        fn stale_shards_at(&self, mc_seqno: u32, reads: usize, entries: &[(i32, i64, u32)]) {
            let real = self.shards.lock().unwrap().clone();
            self.set_shards(entries);
            let stale = self.shards.lock().unwrap().clone().unwrap();
            *self.shards.lock().unwrap() = real;
            self.stale_shards.lock().unwrap().insert(mc_seqno, (reads, stale));
        }

        fn set_delay(&self, delay: Duration) {
            *self.delay.lock().unwrap() = delay;
        }

        fn max_in_flight(&self) -> usize {
            self.in_flight.lock().unwrap().1
        }

        /// One simulated node round trip. A read abandoned mid-flight (its
        /// task aborted) stops counting as in flight when it is dropped.
        async fn round_trip(&self) {
            struct InFlight<'a>(&'a std::sync::Mutex<(usize, usize)>);
            impl Drop for InFlight<'_> {
                fn drop(&mut self) {
                    self.0.lock().unwrap().0 -= 1;
                }
            }
            {
                let mut in_flight = self.in_flight.lock().unwrap();
                in_flight.0 += 1;
                in_flight.1 = in_flight.1.max(in_flight.0);
            }
            let _in_flight = InFlight(&self.in_flight);
            let delay = *self.delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }

        /// A chain of `heights` masterchain blocks, each referencing one new
        /// basechain block whose parent is the previous one, with a
        /// transaction in every third basechain block.
        fn linear_chain(heights: u32) -> Self {
            let provider = Self::new();
            let shard = i64::MIN;
            for seqno in 1..=heights {
                provider.set_on(-1, shard, seqno, &format!("a{seqno:063x}"));
                provider.set_on(0, shard, seqno, &format!("b{seqno:063x}"));
                if seqno > 1 {
                    provider.set_parents((0, shard, seqno), vec![(0, shard, seqno - 1)]);
                }
                if seqno % 3 == 0 {
                    provider.set_transaction_on(
                        (0, shard, seqno),
                        &format!("{seqno:064x}"),
                        &format!("c{seqno:063x}"),
                    );
                }
                provider.set_shards_at(seqno, &[(0, shard, seqno)]);
            }
            provider.set_masterchain_info(heights, shard);
            provider
        }

        fn set_masterchain_info(&self, seqno: u32, shard: i64) {
            *self.masterchain_info.lock().unwrap() =
                Some(contracts::chain_provider::MasterchainInfo {
                    r#type: None,
                    last: chain_rpc_client::v2::data_models::BlockIdExt {
                        r#type: "tos.blockIdExt".to_owned(),
                        workchain: -1,
                        shard,
                        seqno,
                        root_hash: vec![0; 32],
                        file_hash: vec![0; 32],
                    },
                    state_root_hash: String::new(),
                    init: None,
                });
        }

        fn set_shards(&self, entries: &[(i32, i64, u32)]) {
            let blocks = self.by_seqno.lock().unwrap();
            *self.shards.lock().unwrap() = Some(contracts::chain_provider::ShardsInfo {
                r#type: None,
                shards: entries
                    .iter()
                    .map(|&(workchain, shard, seqno)| {
                        blocks
                            .get(&(workchain, shard, seqno))
                            .and_then(|page| page.id.clone())
                            .unwrap_or_else(|| BlockIdExt {
                                r#type: "tos.blockIdExt".to_owned(),
                                workchain,
                                shard,
                                seqno,
                                root_hash: vec![0; 32],
                                file_hash: vec![0; 32],
                            })
                    })
                    .collect(),
            });
        }

        fn set_shards_at(&self, mc_seqno: u32, entries: &[(i32, i64, u32)]) {
            self.set_shards(entries);
            self.shards_by_mc
                .lock()
                .unwrap()
                .insert(mc_seqno, self.shards.lock().unwrap().clone().unwrap());
        }

        fn set_transaction_on(&self, key: (i32, i64, u32), account: &str, hash: &str) {
            self.by_seqno.lock().unwrap().get_mut(&key).unwrap().transactions.push(
                chain_rpc_client::v2::data_models::ShortTxId {
                    r#type: None,
                    account: account.to_owned(),
                    lt: 4000003,
                    hash: hash.to_owned(),
                },
            );
        }

        fn set_parents(&self, id: (i32, i64, u32), parents: Vec<(i32, i64, u32)>) {
            let blocks = self.by_seqno.lock().unwrap();
            let ids = parents
                .into_iter()
                .map(|key| blocks.get(&key).unwrap().id.clone().unwrap())
                .collect();
            self.parents.lock().unwrap().insert(id, ids);
        }
    }

    const COORDINATE_TIME: u32 = 111;
    const EXACT_TIME_BASE: u32 = 1_700_000_000;

    #[async_trait::async_trait]
    impl ChainProvider for ScriptedBlocksProvider {
        async fn run_get_method(
            &self,
            _address: String,
            _method: &str,
            _stack: Vec<tl_api::tos::tvm::StackEntry>,
        ) -> anyhow::Result<common::tvm_stack_parser::TvmStackParser> {
            anyhow::bail!("not exercised by the scanner tests")
        }
        async fn get_balance(&self, _address: &MsgAddressInt) -> anyhow::Result<u64> {
            anyhow::bail!("not exercised by the scanner tests")
        }
        async fn send_boc(&self, _boc: &[u8]) -> anyhow::Result<()> {
            anyhow::bail!("not exercised by the scanner tests")
        }
        async fn get_config_param(
            &self,
            _param_id: u32,
        ) -> anyhow::Result<chain_block::ConfigParamEnum> {
            anyhow::bail!("not exercised by the scanner tests")
        }
        async fn get_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::AddressInfo> {
            anyhow::bail!("no scripted account state")
        }
        async fn get_extended_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::ExtendedAddressInfo> {
            anyhow::bail!("not exercised by the scanner tests")
        }
        async fn get_wallet_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::WalletInfo> {
            anyhow::bail!("not exercised by the scanner tests")
        }
        async fn get_masterchain_info(
            &self,
        ) -> anyhow::Result<contracts::chain_provider::MasterchainInfo> {
            let hang = *self.hang_masterchain_info.lock().unwrap();
            if hang {
                std::future::pending::<()>().await;
            }
            self.masterchain_info
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no scripted masterchain info"))
        }
        async fn get_shards(
            &self,
            seqno: u32,
        ) -> anyhow::Result<contracts::chain_provider::ShardsInfo> {
            self.round_trip().await;
            if let Some((left, stale)) = self.stale_shards.lock().unwrap().get_mut(&seqno) {
                if *left > 0 {
                    *left -= 1;
                    return Ok(stale.clone());
                }
            }
            if let Some(shards) = self.shards_by_mc.lock().unwrap().get(&seqno) {
                return Ok(shards.clone());
            }
            self.shards.lock().unwrap().clone().ok_or_else(|| anyhow::anyhow!("no scripted shards"))
        }
        /// A coordinate lookup answers a time no scripted block has, so a scan
        /// that used it instead of the exact lookup is visible.
        async fn get_block_timestamp(
            &self,
            _workchain: i32,
            _shard: i64,
            _seqno: u32,
        ) -> anyhow::Result<u32> {
            Ok(COORDINATE_TIME)
        }
        async fn get_exact_block_timestamp(&self, id: &BlockIdExt) -> anyhow::Result<u32> {
            Ok(EXACT_TIME_BASE.saturating_add(id.seqno))
        }
        async fn get_block_parents(&self, id: &BlockIdExt) -> anyhow::Result<Vec<BlockIdExt>> {
            self.round_trip().await;
            if let Some(parents) =
                self.parents.lock().unwrap().get(&(id.workchain, id.shard, id.seqno))
            {
                return Ok(parents.clone());
            }
            if id.seqno == 1 {
                return Ok(vec![BlockIdExt {
                    r#type: "tos.blockIdExt".to_owned(),
                    workchain: id.workchain,
                    shard: id.shard,
                    seqno: 0,
                    root_hash: vec![0; 32],
                    file_hash: vec![0; 32],
                }]);
            }
            anyhow::bail!("no proof-derived predecessor for scripted block")
        }
        async fn get_block_transactions_ext_page(
            &self,
            workchain: i32,
            shard: i64,
            seqno: u32,
            _after_lt: Option<u64>,
            _after_account: Option<&str>,
            _count: u32,
        ) -> anyhow::Result<contracts::chain_provider::BlockTransactionsExtPage> {
            if let Some(page) = self.archive_pages.lock().unwrap().get(&(workchain, shard, seqno)) {
                return Ok(page.clone());
            }
            self.extended_page
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no scripted extended page"))
        }

        async fn get_block_transactions_page(
            &self,
            workchain: i32,
            shard: i64,
            seqno: u32,
            after_lt: Option<u64>,
            _after_hash: Option<&str>,
            _count: u32,
        ) -> anyhow::Result<contracts::chain_provider::BlockTransactionsPage> {
            *self.call_count.lock().unwrap() += 1;
            let key = (workchain, shard, seqno);
            if self.hang_next_read.lock().unwrap().remove(&key) {
                std::future::pending::<()>().await;
            }
            self.round_trip().await;
            if self.endless_pages.lock().unwrap().contains(&key) {
                let mut page = self.by_seqno.lock().unwrap()[&key].clone();
                page.incomplete = true;
                page.transactions = vec![chain_rpc_client::v2::data_models::ShortTxId {
                    r#type: None,
                    account: format!("{:064x}", 1),
                    lt: after_lt.unwrap_or(0).saturating_add(1),
                    hash: String::new(),
                }];
                return Ok(page);
            }
            let reads = {
                let mut reads = self.page_reads.lock().unwrap();
                let count = reads.entry(key).or_insert(0);
                *count += 1;
                *count
            };
            let mut swap = self.swap_before_read.lock().unwrap();
            if swap.as_ref().is_some_and(|(at, nth, _)| *at == key && *nth == reads) {
                if let Some((_, _, page)) = swap.take() {
                    self.by_seqno.lock().unwrap().insert(key, page);
                }
            }
            drop(swap);
            self.by_seqno.lock().unwrap().get(&(workchain, shard, seqno)).cloned().ok_or_else(
                || anyhow::anyhow!("no scripted block for ({workchain}, {shard}, {seqno})"),
            )
        }
    }

    fn known_code_hashes_for_test() -> KnownCodeHashes {
        KnownCodeHashes::compute().unwrap()
    }

    // ─── Read-ahead ────────────────────────────────────────────────────────

    fn reading(read_ahead_heights: u32, read_concurrency: u32) -> ScanLimits {
        ScanLimits { read_ahead_heights, read_concurrency, ..ScanLimits::production() }
    }

    async fn scan_with(
        provider: &Arc<ScriptedBlocksProvider>,
        store: &IndexerStore,
        limits: &ScanLimits,
    ) {
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            store,
            &known_code_hashes_for_test(),
            &ProbeBudget::new(),
            limits,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn read_ahead_indexes_exactly_what_step_by_step_reading_indexes() {
        let heights = 30;
        let stepwise = IndexerStore::open_in_memory().unwrap();
        scan_with(
            &Arc::new(ScriptedBlocksProvider::linear_chain(heights)),
            &stepwise,
            &reading(0, 1),
        )
        .await;
        let ahead = IndexerStore::open_in_memory().unwrap();
        let ahead_provider = Arc::new(ScriptedBlocksProvider::linear_chain(heights));
        let limits = ScanLimits { settle_read_ahead: true, ..reading(8, 4) };
        scan_with(&ahead_provider, &ahead, &limits).await;
        // The height lookup, prefetched transaction scan and live pre-publish recheck
        // are three page reads. A foreground scan in addition would make four.
        assert_eq!(ahead_provider.page_reads.lock().unwrap()[&(-1, i64::MIN, 1)], 3);

        assert_eq!(stepwise.published_mc_seqno().unwrap(), heights);
        assert_eq!(ahead.published_mc_seqno().unwrap(), heights);
        let shard = i64::MIN;
        assert_eq!(
            stepwise.checkpoint(&format!("0:{shard}")).unwrap(),
            ahead.checkpoint(&format!("0:{shard}")).unwrap()
        );
        for seqno in 1..=heights {
            for workchain in [-1, 0] {
                let expected = stepwise.explorer_block_root(workchain, shard, seqno).unwrap();
                assert!(expected.is_some(), "step-by-step missed {workchain}:{seqno}");
                assert_eq!(
                    ahead.explorer_block_root(workchain, shard, seqno).unwrap(),
                    expected,
                    "block {workchain}:{seqno}"
                );
            }
            assert_eq!(
                ahead.masterchain_block(seqno).unwrap().is_some(),
                stepwise.masterchain_block(seqno).unwrap().is_some()
            );
            if seqno % 3 == 0 {
                let hash = format!("c{seqno:063x}");
                let expected = stepwise.explorer_transaction(&hash).unwrap().unwrap();
                let actual = ahead.explorer_transaction(&hash).unwrap().unwrap();
                assert_eq!((actual.seqno, actual.account), (expected.seqno, expected.account));
            }
        }
        assert_eq!(
            ahead.canonical_shard_frontier().unwrap()[0].root_hash,
            stepwise.canonical_shard_frontier().unwrap()[0].root_hash
        );
    }

    #[tokio::test(start_paused = true)]
    async fn read_ahead_overlaps_node_reads_that_stepwise_reading_waits_for() {
        let heights = 24;
        let delay = Duration::from_millis(20);

        let stepwise_provider = Arc::new(ScriptedBlocksProvider::linear_chain(heights));
        stepwise_provider.set_delay(delay);
        let started = tokio::time::Instant::now();
        scan_with(&stepwise_provider, &IndexerStore::open_in_memory().unwrap(), &reading(0, 1))
            .await;
        let stepwise = started.elapsed();
        assert_eq!(stepwise_provider.max_in_flight(), 1, "stepwise reading has one read at a time");

        let ahead_provider = Arc::new(ScriptedBlocksProvider::linear_chain(heights));
        ahead_provider.set_delay(delay);
        let started = tokio::time::Instant::now();
        scan_with(&ahead_provider, &IndexerStore::open_in_memory().unwrap(), &reading(8, 8)).await;
        let ahead = started.elapsed();

        // Two reads per height are always made by the step itself: the shard
        // list, and the pre-publish identity re-check. Of the six round trips
        // a height takes step by step, those two are the floor.
        assert!(
            ahead * 2 < stepwise,
            "read-ahead should hide most of the latency: {ahead:?} vs {stepwise:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn read_ahead_keeps_its_reads_in_flight_within_the_concurrency() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(40));
        provider.set_delay(Duration::from_millis(5));
        scan_with(&provider, &IndexerStore::open_in_memory().unwrap(), &reading(16, 3)).await;
        // Three read-ahead permits plus the one step that reads for itself
        // (the pre-publish identity re-check is never read ahead).
        assert!(provider.max_in_flight() <= 4, "{} reads in flight", provider.max_in_flight());
        assert!(provider.max_in_flight() >= 2, "read-ahead should overlap reads");
    }

    /// Opens `seqno` once read-ahead has finished every read it started.
    async fn opened(ahead: &mut ReadAhead, seqno: u32, target: u32) -> Option<BlockFullId> {
        let _ = ahead.master_id(seqno, target);
        ahead.settle().await;
        ahead.master_id(seqno, target)
    }

    fn checkpoint_for(seqno: u32, tag: &str) -> MasterchainCheckpoint {
        MasterchainCheckpoint { seqno, root_hash: tag.repeat(32), file_hash: "00".repeat(32) }
    }

    #[tokio::test]
    async fn cleared_read_ahead_reads_the_chain_again() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(3));
        let shard = i64::MIN;
        provider.set_on(-1, shard, 1, &"a1".repeat(32));
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let mut ahead = ReadAhead::new(dyn_provider, shard, 4, 2, Vec::new());
        assert_eq!(opened(&mut ahead, 1, 3).await.unwrap().root_hash, "a1".repeat(32));

        // The chain now reports another block at height 1.
        provider.set_on(-1, shard, 1, &"f1".repeat(32));
        assert_eq!(
            opened(&mut ahead, 1, 3).await.unwrap().root_hash,
            "a1".repeat(32),
            "until cleared, what was read stays"
        );
        ahead.clear();
        assert_eq!(ahead.master_id(1, 3), None, "a cleared read-ahead has nothing ready");
        assert_eq!(opened(&mut ahead, 1, 3).await.unwrap().root_hash, "f1".repeat(32));
    }

    #[tokio::test]
    async fn reads_for_another_block_at_the_same_height_are_not_served() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(3));
        let shard = i64::MIN;
        provider.set_on(-1, shard, 1, &"a1".repeat(32));
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let mut ahead = ReadAhead::new(dyn_provider, shard, 4, 2, Vec::new());
        assert!(opened(&mut ahead, 1, 3).await.is_some());

        let other = checkpoint_for(1, "e1");
        assert!(ahead.take_master_scan(&other).is_none());

        let read = checkpoint_for(1, "a1");
        let scanned = ahead.take_master_scan(&read).expect("read for this block");
        assert_eq!(scanned.block.observed_mc_seqno, 1);
        assert!(ahead.take_master_scan(&read).is_none(), "a read is served once");
    }

    #[tokio::test]
    async fn read_ahead_drops_heights_below_the_one_opened() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(12));
        let shard = i64::MIN;
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let mut ahead = ReadAhead::new(dyn_provider, shard, 4, 4, Vec::new());

        assert!(opened(&mut ahead, 1, 12).await.is_some());
        let (started, ready, _) = ahead.held();
        assert!(started <= 4 && ready <= 4, "at most four heights are held: {started}, {ready}");

        assert!(opened(&mut ahead, 9, 12).await.is_some());
        let (started, ready, _) = ahead.held();
        assert!(started <= 4 && ready <= 4, "at most four heights are held: {started}, {ready}");
        // Open 12: only 12 is left.
        for seqno in 10..=12 {
            assert!(opened(&mut ahead, seqno, 12).await.is_some());
        }
        let (started, ready, blocks) = ahead.held();
        assert_eq!((started, ready), (1, 1));
        assert!(blocks <= 1, "shard reads for passed heights are dropped: {blocks}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_shard_read_releases_the_only_read_ahead_permit() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(2));
        let key = (0, i64::MIN, 1);
        provider.hang_next_read.lock().unwrap().insert(key);
        let mut ahead = ReadAhead::new(provider.clone(), i64::MIN, 1, 1, Vec::new());
        ahead.master_id(1, 2);
        tokio::time::timeout(Duration::from_secs(1), async {
            while provider.hang_next_read.lock().unwrap().contains(&key) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("shard page read was started");
        let next = tokio::time::timeout(Duration::from_secs(1), opened(&mut ahead, 2, 2))
            .await
            .expect("advancing the window releases the blocked permit");
        assert_eq!(next.unwrap().seqno, 2);
    }

    #[tokio::test]
    async fn read_ahead_never_fetches_a_zerostate_descriptor() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let shard = i64::MIN;
        provider.set_on(-1, shard, 1, &"aa".repeat(32));
        provider.set_shards(&[(0, shard, 0)]);
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let mut ahead = ReadAhead::new(dyn_provider, shard, 4, 4, Vec::new());
        assert!(opened(&mut ahead, 1, 1).await.is_some());
        assert_eq!(provider.page_reads.lock().unwrap().get(&(0, shard, 0)), None);
        assert_eq!(ahead.held().2, 0, "nothing was read for the descriptor");
    }

    #[tokio::test]
    async fn a_scanned_shard_block_is_stamped_with_the_height_that_applies_it() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(3));
        let shard = i64::MIN;
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let mut ahead = ReadAhead::new(dyn_provider, shard, 1, 1, Vec::new());
        assert!(opened(&mut ahead, 2, 3).await.is_some());
        let id = full_id(&provider.by_seqno.lock().unwrap()[&(0, shard, 2)].id.clone().unwrap())
            .unwrap();
        let scanned = ahead.take_scan(&id, 7).expect("head of height 2 was read");
        assert_eq!(scanned.block.observed_mc_seqno, 7);
        assert!(ahead.take_scan(&id, 7).is_none(), "a read is served once");
        assert!(ahead.take_parents(&id).is_some());
    }

    #[tokio::test]
    async fn a_height_replaced_before_publish_is_read_again_not_served_from_read_ahead() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(2));
        let shard = i64::MIN;
        let store = IndexerStore::open_in_memory().unwrap();
        let limits = ScanLimits { settle_read_ahead: true, ..reading(8, 4) };
        provider.set_masterchain_info(1, shard);
        scan_with(&provider, &store, &limits).await;
        assert_eq!(store.published_mc_seqno().unwrap(), 1);

        // Height 2 is read ahead (its identity, then its own page), and the
        // chain replaces it just before the pre-publish re-check reads it.
        provider.set_masterchain_info(2, shard);
        provider.swap_before_read((-1, shard, 2), 3, &"f2".repeat(32));
        scan_with(&provider, &store, &limits).await;

        assert_eq!(store.published_mc_seqno().unwrap(), 2);
        assert_eq!(store.canonical_state().unwrap().unwrap().root_hash, "f2".repeat(32));
        assert_eq!(provider.page_reads.lock().unwrap()[&(-1, shard, 2)], 6);
    }

    #[tokio::test(start_paused = true)]
    async fn a_published_shard_head_is_not_read_ahead_again() {
        // The basechain stalls: heights 2..=6 all reference the head height 1
        // published, which the step settles without a read. Node latency
        // gives read-ahead time to run while the steps work.
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(6));
        provider.set_delay(Duration::from_millis(5));
        let shard = i64::MIN;
        for seqno in 2..=6 {
            provider.set_shards_at(seqno, &[(0, shard, 1)]);
        }
        let store = IndexerStore::open_in_memory().unwrap();
        provider.set_masterchain_info(1, shard);
        scan_with(&provider, &store, &reading(8, 4)).await;
        let reads_of_head = || provider.page_reads.lock().unwrap().get(&(0, shard, 1)).copied();
        assert_eq!(reads_of_head(), Some(1));

        provider.set_masterchain_info(6, shard);
        scan_with(&provider, &store, &reading(8, 4)).await;
        assert_eq!(store.published_mc_seqno().unwrap(), 6);
        assert_eq!(reads_of_head(), Some(1), "the published head was read again");
    }

    #[test]
    fn another_pass_starts_at_once_only_after_progress_while_behind() {
        let outcome = |published_now, published_mc_seqno, remote_tip| ScanOutcome {
            remote_tip,
            published_mc_seqno,
            published_now,
        };
        assert!(outcome(200, 300, 1000).keep_going());
        assert!(!outcome(0, 300, 1000).keep_going(), "no progress: wait for the interval");
        assert!(!outcome(5, 1000, 1000).keep_going(), "caught up: wait for the interval");
    }

    /// Just enough runtime configuration to start the indexer task.
    struct ScannerRuntime {
        app_config: Arc<AppConfig>,
        provider: Arc<dyn ChainProvider>,
    }

    impl crate::runtime_config::RuntimeConfig for ScannerRuntime {
        fn get(&self) -> Arc<AppConfig> {
            self.app_config.clone()
        }
        fn master_wallet(&self) -> Arc<dyn contracts::Wallet> {
            panic!("the indexer does not use the master wallet")
        }
        fn pools(
            &self,
        ) -> Arc<std::collections::HashMap<String, Arc<dyn contracts::NominatorWrapper>>> {
            Arc::new(std::collections::HashMap::new())
        }
        fn wallets(&self) -> Arc<std::collections::HashMap<String, Arc<dyn contracts::Wallet>>> {
            Arc::new(std::collections::HashMap::new())
        }
        fn rpc_client(&self) -> Arc<chain_rpc_client::v2::client_json_rpc::ClientJsonRpc> {
            panic!("the indexer reads through the chain provider")
        }
        fn chain_provider(&self) -> Arc<dyn ChainProvider> {
            self.provider.clone()
        }
        fn vault(&self) -> Option<Arc<secrets_vault::vault::SecretVault>> {
            None
        }
        fn update_config(&self, _f: Box<dyn FnOnce(&mut AppConfig) + Send>) -> anyhow::Result<()> {
            anyhow::bail!("not supported")
        }
        fn save_to_file(&self) {}
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_stops_a_scan_pass_that_is_still_running() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(1));
        // The pass never gets past its first read.
        *provider.hang_masterchain_info.lock().unwrap() = true;
        let app_config: Arc<AppConfig> = Arc::new(
            serde_json::from_value(serde_json::json!({
                "nodes": {},
                "chain_rpc": common::app_config::ChainRpcConfig::default(),
                "http": common::app_config::HttpConfig::default(),
                "tick_interval": 10,
            }))
            .unwrap(),
        );
        let runtime: Arc<dyn crate::runtime_config::RuntimeConfig> =
            Arc::new(ScannerRuntime { app_config: app_config.clone(), provider: provider.clone() });
        let mut cancellation = CancellationCtx::new();
        let task = tokio::spawn(run(
            cancellation.clone(),
            app_config,
            runtime,
            Arc::new(IndexerStore::open_in_memory().unwrap()),
        ));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!task.is_finished(), "the pass is still running");
        cancellation.cancel(common::task_cancellation::CancellationReason::GracefullyShutdown());
        let stopped = tokio::time::timeout(Duration::from_secs(1), task).await;
        assert!(
            matches!(stopped, Ok(Ok(Ok(())))),
            "the task stops on cancel without waiting for the pass"
        );
    }

    async fn wait_for_tick(interval: &mut tokio::time::Interval) -> Duration {
        let started = tokio::time::Instant::now();
        interval.tick().await;
        started.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn a_pass_that_overran_the_interval_waits_a_full_interval_unless_it_should_keep_going() {
        let outcome = |published_now, published_mc_seqno| {
            Ok(ScanOutcome { remote_tip: 1000, published_mc_seqno, published_now })
        };
        let period = Duration::from_secs(10);
        let mut interval = tokio::time::interval(period);
        interval.tick().await;
        for (what, result) in [
            ("no progress", outcome(0, 300)),
            ("failed", Err(anyhow::anyhow!("node unreachable"))),
            ("caught up", outcome(5, 1000)),
        ] {
            // The pass took longer than the interval.
            tokio::time::advance(period * 3).await;
            schedule_next_pass(&mut interval, &result);
            assert_eq!(wait_for_tick(&mut interval).await, period, "{what}: wait a full interval");
        }
        tokio::time::advance(period * 3).await;
        schedule_next_pass(&mut interval, &outcome(200, 300));
        assert_eq!(
            wait_for_tick(&mut interval).await,
            Duration::ZERO,
            "progress while behind: at once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_ahead_read_that_never_returns_does_not_hold_up_the_scan() {
        let heights = 6;
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(heights));
        provider.set_delay(Duration::from_millis(5));
        // Read-ahead looks up the identities of heights 1..=6 first, long
        // before the step opens height 6, and its lookup of height 6 hangs,
        // holding the only read-ahead permit for good. Every read-ahead read
        // behind it stalls; the steps must read for themselves.
        provider.hang_next_read.lock().unwrap().insert((-1, i64::MIN, heights));
        let store = IndexerStore::open_in_memory().unwrap();
        let scanned = tokio::time::timeout(
            Duration::from_secs(60),
            scan_with(&provider, &store, &reading(8, 1)),
        )
        .await;
        assert!(scanned.is_ok(), "the scan waited for a read-ahead read");
        assert_eq!(store.published_mc_seqno().unwrap(), heights);
        assert!(store.explorer_block_root(0, i64::MIN, 4).unwrap().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_shard_list_read_ahead_from_another_block_never_reaches_the_batch() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(3));
        let shard = i64::MIN;
        provider.set_delay(Duration::from_millis(5));
        let store = IndexerStore::open_in_memory().unwrap();
        provider.set_masterchain_info(1, shard);
        scan_with(&provider, &store, &reading(8, 4)).await;

        // Read-ahead's shard read for height 2 comes first and is answered as
        // by an endpoint on another block that still has height 1's head.
        provider.stale_shards_at(2, 1, &[(0, shard, 1)]);
        provider.set_masterchain_info(3, shard);
        scan_with(&provider, &store, &reading(8, 4)).await;

        assert_eq!(store.published_mc_seqno().unwrap(), 3);
        // Height 3 would still reach block 2 through its ancestry; what a
        // stale list changes is the height that committed it.
        let block = store.explorer_block_by_hash(&format!("b{:063x}", 2)).unwrap().unwrap();
        assert_eq!(block.observed_mc_seqno, 2, "block 2 is committed by height 2");
    }

    #[tokio::test]
    async fn an_empty_block_takes_its_time_from_the_exact_block_not_the_coordinate() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(2));
        let key = (0, i64::MIN, 2);
        let id = full_id(&provider.by_seqno.lock().unwrap()[&key].id.clone().unwrap()).unwrap();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let scanned = scan_exact_block(&dyn_provider, &id, 2).await.unwrap();
        assert!(scanned.transactions.is_empty(), "block 2 carries no transaction time");
        assert_eq!(scanned.block.gen_utime, EXACT_TIME_BASE + 2);
    }

    #[tokio::test]
    async fn a_page_that_does_not_move_the_cursor_ends_the_scan_with_an_error() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(3));
        let key = (0, i64::MIN, 3);
        provider.by_seqno.lock().unwrap().get_mut(&key).unwrap().incomplete = true;
        let id = full_id(&provider.by_seqno.lock().unwrap()[&key].id.clone().unwrap()).unwrap();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let error = scan_exact_block(&dyn_provider, &id, 3).await.err().expect("refused");
        assert!(error.to_string().contains("does not advance"), "{error:#}");
        assert_eq!(provider.page_reads.lock().unwrap()[&key], 2);
    }

    #[tokio::test]
    async fn a_block_whose_pages_never_end_is_refused_at_the_page_bound() {
        let provider = Arc::new(ScriptedBlocksProvider::linear_chain(3));
        let key = (0, i64::MIN, 3);
        provider.endless_pages.lock().unwrap().insert(key);
        let id = full_id(&provider.by_seqno.lock().unwrap()[&key].id.clone().unwrap()).unwrap();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let error = scan_exact_block(&dyn_provider, &id, 3).await.err().expect("refused");
        assert!(error.to_string().contains("transaction pages"), "{error:#}");
        assert_eq!(
            provider.calls_made(),
            usize::try_from(MAX_TRANSACTION_PAGES_PER_BLOCK).unwrap(),
            "reading stops at the bound"
        );
    }

    #[tokio::test]
    async fn refuses_actual_page_lengths_above_the_requested_limit() {
        let key = (0, i64::MIN, 1);
        for extended in [false, true] {
            let provider = Arc::new(ScriptedBlocksProvider::linear_chain(1));
            let mut page = provider.by_seqno.lock().unwrap()[&key].clone();
            let id = full_id(page.id.as_ref().unwrap()).unwrap();
            let limit = TRANSACTIONS_PAGE_SIZE as usize;
            let short = chain_rpc_client::v2::data_models::ShortTxId {
                r#type: None,
                account: String::new(),
                lt: 0,
                hash: String::new(),
            };
            let rich: chain_rpc_client::v2::data_models::BlockTransactionExt =
                serde_json::from_str("{}").unwrap();
            let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
            for size in [limit, limit + 1] {
                if extended {
                    *provider.extended_page.lock().unwrap() =
                        Some(contracts::chain_provider::BlockTransactionsExtPage {
                            r#type: None,
                            id: page.id.clone(),
                            req_count: Some(TRANSACTIONS_PAGE_SIZE),
                            incomplete: false,
                            transactions: vec![rich.clone(); size],
                        });
                } else {
                    page.req_count = Some(TRANSACTIONS_PAGE_SIZE);
                    page.transactions = vec![short.clone(); size];
                    provider.by_seqno.lock().unwrap().insert(key, page.clone());
                }
                let result = scan_exact_block(&dyn_provider, &id, 1).await;
                if size == limit {
                    assert!(result.is_ok());
                } else {
                    let error = result.err().expect("refuse the oversized response");
                    assert!(error.to_string().contains("returned 257 transactions"), "{error:#}");
                }
            }
        }
    }

    #[tokio::test]
    async fn shard_set_changes_between_ticks_do_not_error_or_lose_the_new_shard() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let mc_shard = -9223372036854775808i64;
        let shard_a: i64 = 4611686018427387904; // an arbitrary distinct shard id
        let shard_b: i64 = -4611686018427387904; // a different one entirely

        provider.set_on(-1, mc_shard, 1, &"aa".repeat(32));
        provider.set_masterchain_info(1, mc_shard);
        provider.set_on(0, shard_a, 1, &"bb".repeat(32));
        provider.set_shards(&[(0, shard_a, 1)]);

        let store = IndexerStore::open_in_memory().unwrap();
        let known = known_code_hashes_for_test();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();

        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known,
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap();
        assert_eq!(store.checkpoint(&format!("0:{shard_a}")).unwrap(), 1);
        assert_eq!(store.checkpoint("-1:-9223372036854775808").unwrap(), 1);

        // Simulate a shard-set change (e.g. a split/merge): shard_a is
        // gone, shard_b appears instead (starting from its own seqno 1,
        // like a genuinely new shard), and the masterchain advances.
        provider.set_on(-1, mc_shard, 2, &"cc".repeat(32));
        provider.set_masterchain_info(2, mc_shard);
        provider.set_on(0, shard_b, 1, &"dd".repeat(32));
        provider.set_shards(&[(0, shard_b, 1)]);

        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known,
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap();

        // The new shard is scanned from its own reported head with no
        // prior checkpoint -- it starts fresh, exactly as a genuinely new
        // shard should.
        assert_eq!(store.checkpoint(&format!("0:{shard_b}")).unwrap(), 1);
        // The retired shard's checkpoint is simply never advanced again;
        // it is not an error for `get_shards` to stop reporting it.
        assert_eq!(store.checkpoint(&format!("0:{shard_a}")).unwrap(), 1);
        // The masterchain itself keeps advancing normally throughout.
        assert_eq!(store.checkpoint("-1:-9223372036854775808").unwrap(), 2);
    }

    #[tokio::test]
    async fn newly_reported_shard_is_indexed_from_its_exact_parent() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let mc_shard = i64::MIN;
        let child_shard = 4_611_686_018_427_387_904i64;

        provider.set_on(-1, mc_shard, 1, &"aa".repeat(32));
        provider.set_on(0, child_shard, 1, &"bb".repeat(32));
        provider.set_masterchain_info(1, mc_shard);
        provider.set_shards(&[(0, child_shard, 1)]);

        let store = IndexerStore::open_in_memory().unwrap();
        let known = known_code_hashes_for_test();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known,
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap();

        assert_eq!(store.checkpoint(&format!("0:{child_shard}")).unwrap(), 1);
        assert!(store.explorer_block_root(0, child_shard, 1).unwrap().is_some());
        assert_eq!(
            provider.calls_made(),
            4,
            "two exact-identity lookups of the masterchain block (open and pre-publish), \
             then one transaction page each for it and its child head"
        );
    }

    #[tokio::test]
    async fn masterchain_head_jump_indexes_intermediate_deployment_block() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let shard = i64::MIN;
        provider.set_on(-1, shard, 1, &"a1".repeat(32));
        provider.set_on(-1, shard, 2, &"a2".repeat(32));
        for seqno in 1..=5 {
            provider.set_on(0, shard, seqno, &format!("{seqno:064x}"));
            if seqno > 1 {
                provider.set_parents((0, shard, seqno), vec![(0, shard, seqno - 1)]);
            }
        }
        let deployment = "de".repeat(32);
        provider.set_transaction_on((0, shard, 4), &"ab".repeat(32), &deployment);
        provider.set_shards_at(1, &[(0, shard, 2)]);
        provider.set_shards_at(2, &[(0, shard, 5)]);
        provider.set_masterchain_info(2, shard);
        let store = IndexerStore::open_in_memory().unwrap();
        let known = known_code_hashes_for_test();
        let dyn_provider: Arc<dyn ChainProvider> = provider;
        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known,
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap();
        assert_eq!(store.checkpoint(&format!("0:{shard}")).unwrap(), 5);
        assert!(store.explorer_block_root(0, shard, 3).unwrap().is_some());
        assert!(store.explorer_block_root(0, shard, 4).unwrap().is_some());
        assert_eq!(store.explorer_transaction(&deployment).unwrap().unwrap().seqno, 4);
    }

    #[tokio::test]
    async fn shard_ancestry_follows_split_and_both_merge_parents() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let root = i64::MIN;
        let left = 4_611_686_018_427_387_904i64;
        let right = -4_611_686_018_427_387_904i64;
        provider.set_on(-1, root, 1, &"a1".repeat(32));
        for (shard, seqno, tag) in
            [(root, 1, "11"), (root, 2, "22"), (left, 3, "33"), (right, 3, "44"), (root, 4, "55")]
        {
            provider.set_on(0, shard, seqno, &tag.repeat(32));
        }
        provider.set_parents((0, root, 2), vec![(0, root, 1)]);
        provider.set_parents((0, left, 3), vec![(0, root, 2)]);
        provider.set_parents((0, right, 3), vec![(0, root, 2)]);
        provider.set_parents((0, root, 4), vec![(0, left, 3), (0, right, 3)]);
        provider.set_masterchain_info(1, root);
        provider.set_shards(&[(0, root, 4)]);
        let store = IndexerStore::open_in_memory().unwrap();
        let dyn_provider: Arc<dyn ChainProvider> = provider;
        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known_code_hashes_for_test(),
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap();
        for (shard, seqno) in [(root, 1), (root, 2), (left, 3), (right, 3), (root, 4)] {
            assert!(
                store.explorer_block_root(0, shard, seqno).unwrap().is_some(),
                "missing exact ancestor {shard}:{seqno}"
            );
        }
    }

    #[tokio::test]
    async fn changed_shard_head_at_a_published_coordinate_fails_closed() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let shard = i64::MIN;
        provider.set_on(-1, shard, 1, &"a1".repeat(32));
        provider.set_on(0, shard, 1, &"11".repeat(32));
        provider.set_on(0, shard, 2, &"22".repeat(32));
        provider.set_parents((0, shard, 2), vec![(0, shard, 1)]);
        provider.set_masterchain_info(1, shard);
        provider.set_shards_at(1, &[(0, shard, 2)]);
        let store = IndexerStore::open_in_memory().unwrap();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known_code_hashes_for_test(),
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap();
        provider.set_on(-1, shard, 2, &"a2".repeat(32));
        provider.set_on(0, shard, 2, &"99".repeat(32));
        provider.set_shards_at(2, &[(0, shard, 2)]);
        provider.set_masterchain_info(2, shard);
        let err = scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known_code_hashes_for_test(),
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap_err();
        // Masterchain block 1 is unchanged, yet block 2 claims a different
        // block at the coordinate block 1 published. That is conflicting
        // evidence, not progress: nothing of height 2 may be published.
        assert!(err.to_string().contains("published frontier holds"), "{err}");
        assert_eq!(store.published_mc_seqno().unwrap(), 1);
        assert_eq!(store.explorer_block_root(0, shard, 2).unwrap(), Some("22".repeat(32)));
        assert_eq!(store.canonical_shard_frontier().unwrap()[0].root_hash, "22".repeat(32));
        assert!(store.masterchain_block(2).unwrap().is_none());
    }

    /// A remote tip far ahead of what is published, a small retention
    /// window, and a scanner that publishes a bounded number of heights per
    /// tick. Retention must be measured from the published watermark: the
    /// freshly published window stays, progress is monotone, and the scanner
    /// catches up.
    #[tokio::test]
    async fn retention_is_measured_from_the_published_watermark_not_the_remote_tip() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let mc_shard = i64::MIN;
        let tip = 600u32;
        for seqno in 1..=tip {
            provider.set_on(-1, mc_shard, seqno, &format!("{seqno:064x}"));
        }
        provider.set_masterchain_info(tip, mc_shard);
        provider.set_shards(&[]);
        let store = IndexerStore::open_in_memory().unwrap();
        let known = known_code_hashes_for_test();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        let retention = 50u32;
        let limits = ScanLimits { max_batches: 200, ..ScanLimits::production() };
        let mut prune = PruneState::new(1);
        let mut previous = 0u32;
        for _ in 0..4 {
            let outcome = tick(
                &dyn_provider,
                &no_pool_snapshots(),
                &store,
                &known,
                &ProbeBudget::new(),
                &limits,
                retention,
                &mut prune,
            )
            .await
            .unwrap();
            assert_eq!(outcome.remote_tip, tip);
            assert!(outcome.published_mc_seqno >= previous, "published watermark regressed");
            previous = outcome.published_mc_seqno;
            let keep_from = previous.saturating_sub(retention);
            for seqno in keep_from.max(1)..=previous {
                assert!(
                    store.masterchain_block(seqno).unwrap().is_some(),
                    "published height {seqno} inside the retention window was pruned \
                     (published {previous}, remote tip {tip})"
                );
            }
            if keep_from > 1 {
                assert!(store.explorer_block_root(-1, mc_shard, keep_from - 1).unwrap().is_none());
            }
        }
        assert_eq!(previous, tip, "the scanner must catch up to the remote tip");
    }

    #[tokio::test]
    async fn shard_zerostate_descriptors_are_not_fetched_as_blocks() {
        let provider = Arc::new(ScriptedBlocksProvider::new());
        let mc_shard = i64::MIN;
        provider.set_on(-1, mc_shard, 1, &"aa".repeat(32));
        provider.set_masterchain_info(1, mc_shard);
        provider.set_shards(&[(0, i64::MIN, 0)]);

        let store = IndexerStore::open_in_memory().unwrap();
        let known = known_code_hashes_for_test();
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        scan_new_blocks(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known,
            &ProbeBudget::new(),
            &ScanLimits::production(),
        )
        .await
        .unwrap();

        assert_eq!(
            provider.calls_made(),
            3,
            "two identity lookups and one page of the masterchain block; the zerostate \
             descriptor is never fetched as a block"
        );
        assert_eq!(store.checkpoint(&format!("0:{}", i64::MIN)).unwrap(), 0);
        assert_eq!(store.checkpoint(&format!("-1:{mc_shard}")).unwrap(), 1);
    }

    // ─── Service Actor request-lifecycle classification (real sandbox contract) ───
    //
    // These drive `refresh_service_request_lifecycle` (via `decode_and_store`)
    // against a genuine, compiled Service Actor contract executing in
    // `tos_sandbox`, not a hand-crafted stack fixture -- the classification
    // logic only matters if it agrees with what the real contract's
    // get-methods actually return once a request has left `pending`/
    // `refundable`. `decode_and_store` takes `now` as an explicit parameter
    // (threaded through from `time_format::now()` in production) precisely so
    // these tests can supply a `now` that is consistent with the sandbox's
    // own virtual clock (`Blockchain::set_now`), instead of racing real wall
    // time against a deadline computed from the sandbox's fixed default
    // clock (1.7bn, i.e. already in the past relative to real time).

    use common::tvm_stack_parser::TvmStackParser;
    use contracts::ServiceActorInit;
    use std::sync::Mutex as StdMutex;
    use tos_sandbox::{Blockchain, MessageBuilder, Treasury};

    struct SandboxChainProvider {
        bc: StdMutex<Blockchain>,
    }

    #[async_trait::async_trait]
    impl ChainProvider for SandboxChainProvider {
        async fn run_get_method(
            &self,
            address: String,
            method: &str,
            stack: Vec<tl_api::tos::tvm::StackEntry>,
        ) -> anyhow::Result<TvmStackParser> {
            let addr = MsgAddressInt::from_str(&address)?;
            let vm_stack = stack
                .into_iter()
                .map(|entry| match entry {
                    tl_api::tos::tvm::StackEntry::Tvm_StackEntryNumber(n) => {
                        let tl_api::tos::tvm::Number::Tvm_NumberDecimal(v) = n.number;
                        v.number
                            .parse::<u64>()
                            .map(tos_vm::stack::StackItem::int)
                            .map_err(Into::into)
                    }
                    _ => anyhow::bail!("unsupported sandbox input stack entry"),
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let result = {
                let bc = self.bc.lock().expect("sandbox lock poisoned");
                bc.run_get_method(&addr, method, vm_stack)
                    .map_err(|e| anyhow::anyhow!("get-method {method} error: {e}"))?
            };
            if result.exit_code != 0 {
                anyhow::bail!("get-method {method} error: exit_code={}", result.exit_code);
            }
            let entries = result
                .stack
                .iter()
                .map(lifecycle_stack_item_to_entry)
                .collect::<anyhow::Result<Vec<_>>>()?;
            Ok(TvmStackParser::new(entries))
        }

        async fn get_balance(&self, _address: &MsgAddressInt) -> anyhow::Result<u64> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn send_boc(&self, _boc: &[u8]) -> anyhow::Result<()> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn get_config_param(
            &self,
            _param_id: u32,
        ) -> anyhow::Result<chain_block::ConfigParamEnum> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn get_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::AddressInfo> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn get_extended_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::ExtendedAddressInfo> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn get_wallet_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::WalletInfo> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn get_masterchain_info(
            &self,
        ) -> anyhow::Result<contracts::chain_provider::MasterchainInfo> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn get_shards(
            &self,
            _seqno: u32,
        ) -> anyhow::Result<contracts::chain_provider::ShardsInfo> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }

        async fn get_block_transactions_page(
            &self,
            _workchain: i32,
            _shard: i64,
            _seqno: u32,
            _after_lt: Option<u64>,
            _after_hash: Option<&str>,
            _count: u32,
        ) -> anyhow::Result<contracts::chain_provider::BlockTransactionsPage> {
            anyhow::bail!("not supported by SandboxChainProvider")
        }
    }

    fn lifecycle_stack_item_to_entry(
        item: &tos_vm::stack::StackItem,
    ) -> anyhow::Result<tl_api::tos::tvm::StackEntry> {
        use tl_api::tos::tvm::{
            Number, StackEntry,
            numberdecimal::NumberDecimal,
            slice,
            stackentry::{StackEntryNumber, StackEntrySlice},
        };
        if matches!(item, tos_vm::stack::StackItem::None) {
            // The "not found" branch of get_request/get_refund returns
            // null() for the caller slice; its value is never read
            // (decode_request/decode_refund check the `found` flag first),
            // but TvmStackParser still needs *some* entry here.
            return Ok(StackEntry::Tvm_StackEntrySlice(StackEntrySlice {
                slice: slice::Slice { bytes: vec![] },
            }));
        }
        if let Ok(int) = item.as_integer() {
            return Ok(StackEntry::Tvm_StackEntryNumber(StackEntryNumber {
                number: Number::Tvm_NumberDecimal(NumberDecimal { number: int.to_string() }),
            }));
        }
        if let Ok(slice) = item.as_slice() {
            let bytes = slice.clone().get_bytestring(0);
            return Ok(StackEntry::Tvm_StackEntrySlice(StackEntrySlice {
                slice: slice::Slice { bytes },
            }));
        }
        if let Ok(cell) = item.as_cell() {
            let bytes = chain_block::SliceData::load_cell(cell.clone())?.get_bytestring(0);
            return Ok(StackEntry::Tvm_StackEntrySlice(StackEntrySlice {
                slice: slice::Slice { bytes },
            }));
        }
        anyhow::bail!("unsupported sandbox stack item for lifecycle tests")
    }

    struct LifecycleFixture {
        provider: Arc<SandboxChainProvider>,
        provider_dyn: Arc<dyn ChainProvider>,
        owner: Treasury,
        caller: Treasury,
        service: MsgAddressInt,
        init: ServiceActorInit,
        base_now: u64,
        response_sla: u32,
        refund_claim_window: u32,
    }

    impl LifecycleFixture {
        fn new() -> Self {
            let base_now = time_format::now();
            let mut bc = Blockchain::new().expect("blockchain");
            bc.set_workchain(-1);
            bc.set_now(base_now as u32);
            let owner = bc.treasury("lifecycle-owner", 100_000_000_000).expect("owner");
            let caller = bc.treasury("lifecycle-caller", 100_000_000_000).expect("caller");
            let response_sla = 3_600;
            let refund_claim_window = 3_600;
            let init = ServiceActorInit {
                owner: owner.address().clone(),
                authorized_caller: None,
                open_access: true,
                price_per_call: 100_000_000,
                storage_fee: 200_000_000,
                cleanup_bounty: 100_000_000,
                rate_limit_per_day: 0,
                response_sla,
                refund_claim_window,
                metadata_hash: [0x11; 32],
                proof_scheme_hash: [0x22; 32],
                attestor_pubkey: None,
            };
            let service = ServiceActorContract::calculate_address(-1, &init).expect("address");
            let deploy = MessageBuilder::internal(owner.address(), &service, 20_000_000_000)
                .bounce(false)
                .state_init(ServiceActorContract::build_state_init(&init).expect("state init"))
                .body(Cell::default())
                .build();
            bc.send_message(deploy).expect("deploy").expect_success();
            let provider = Arc::new(SandboxChainProvider { bc: StdMutex::new(bc) });
            Self {
                provider_dyn: provider.clone(),
                provider,
                owner,
                caller,
                service,
                init,
                base_now,
                response_sla,
                refund_claim_window,
            }
        }

        fn send(&self, from: &MsgAddressInt, body: chain_block::Cell) {
            let msg = MessageBuilder::internal(from, &self.service, 500_000_000).body(body).build();
            self.provider.bc.lock().unwrap().send_message(msg).unwrap().expect_success();
        }

        /// A `call` committing to the terms the service was deployed with.
        fn call_body(&self, query_id: u64, request_hash: [u8; 32]) -> chain_block::Cell {
            ServiceActorContract::call(
                query_id,
                request_hash,
                ServiceActorContract::terms_hash_of_init(&self.init).unwrap(),
            )
            .unwrap()
        }

        fn set_now(&self, t: u64) {
            self.provider.bc.lock().unwrap().set_now(t as u32);
        }

        async fn refresh(&self, store: &IndexerStore, now: u64) {
            decode_and_store(
                &self.provider_dyn,
                store,
                &self.service.to_string(),
                "service_actor",
                1,
                now,
                &ProbeBudget::new(),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn indexer_classifies_a_responded_request_after_respond() {
        let f = LifecycleFixture::new();
        let store = IndexerStore::open_in_memory().unwrap();
        let caller = f.caller.address().clone();

        f.send(&caller, f.call_body(1, [0xAA; 32]));
        f.refresh(&store, f.base_now).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(record.status, "pending");

        let owner = f.owner.address().clone();
        f.send(&owner, ServiceActorContract::respond(2, 0, [0xBB; 32]).unwrap());
        f.refresh(&store, f.base_now).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(
            record.status, "responded",
            "a request answered before its deadline must be classified responded, not swept"
        );
    }

    #[tokio::test]
    async fn indexer_classifies_a_refunded_request_after_expire_and_claim() {
        let f = LifecycleFixture::new();
        let store = IndexerStore::open_in_memory().unwrap();
        let caller = f.caller.address().clone();

        f.send(&caller, f.call_body(1, [0xCC; 32]));
        f.refresh(&store, f.base_now).await;

        let past_response_deadline = f.base_now + f.response_sla as u64 + 1;
        f.set_now(past_response_deadline);
        f.send(&caller, ServiceActorContract::expire(2, 0).unwrap());
        f.refresh(&store, past_response_deadline).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(record.status, "refundable");

        f.send(&caller, ServiceActorContract::claim_refund(3, 0, &caller).unwrap());
        f.refresh(&store, past_response_deadline).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(
            record.status, "refunded",
            "a refund claimed before its claim window closes must be classified refunded, not swept"
        );
    }

    #[tokio::test]
    async fn indexer_reports_resolved_unknown_when_it_misses_the_refundable_transition() {
        // `run_get_method` always answers with *current* chain state, so an
        // indexer that is merely running one tick behind (not necessarily
        // down for a long outage) can miss the entire pending->refundable
        // window if expire and claim_refund land close together in real
        // time. The last stored status would then still be "pending" even
        // though the request was genuinely refunded, not responded to.
        let f = LifecycleFixture::new();
        let store = IndexerStore::open_in_memory().unwrap();
        let caller = f.caller.address().clone();

        f.send(&caller, f.call_body(1, [0x12; 32]));
        f.refresh(&store, f.base_now).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(record.status, "pending");

        let past_response_deadline = f.base_now + f.response_sla as u64 + 1;
        f.set_now(past_response_deadline);
        f.send(&caller, ServiceActorContract::expire(2, 0).unwrap());
        f.send(&caller, ServiceActorContract::claim_refund(3, 0, &caller).unwrap());
        // No refresh between expire and claim_refund -- the indexer's stored
        // record for this id is still "pending" from the very first refresh.
        f.refresh(&store, past_response_deadline).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(
            record.status, "resolved_unknown",
            "a genuinely refunded request must not be mislabeled responded just because the \
             indexer's only prior observation of it predates response_deadline and never saw \
             the intermediate refundable state"
        );
    }

    #[tokio::test]
    async fn indexer_classifies_a_swept_request() {
        let f = LifecycleFixture::new();
        let store = IndexerStore::open_in_memory().unwrap();
        let caller = f.caller.address().clone();

        f.send(&caller, f.call_body(1, [0xDD; 32]));
        f.refresh(&store, f.base_now).await;

        let past_claim_deadline =
            f.base_now + f.response_sla as u64 + f.refund_claim_window as u64 + 1;
        f.set_now(past_claim_deadline);
        // The indexer must observe the entry *still live at or past the
        // deadline* before the sweep -- only then is a subsequent
        // disappearance provably a sweep (see the classification comment
        // above `refresh_service_request_lifecycle`'s match arms). Without
        // this intermediate refresh, the indexer's last observation would
        // predate the deadline and the correct label would be
        // `resolved_unknown`, not `swept` -- exercised separately below.
        f.refresh(&store, past_claim_deadline).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(record.status, "pending", "still live and unswept just past the deadline");

        // A third party (not the caller, not the owner) sweeps -- permissionless.
        let sweeper = {
            let mut bc = f.provider.bc.lock().unwrap();
            bc.treasury("lifecycle-sweeper", 10_000_000_000).unwrap()
        };
        f.send(
            &sweeper.address().clone(),
            ServiceActorContract::sweep_expired_request(4, 0).unwrap(),
        );
        f.refresh(&store, past_claim_deadline).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(
            record.status, "swept",
            "a request only reclaimed via sweep_expired_request after its claim window closed must be classified swept"
        );
    }

    #[tokio::test]
    async fn indexer_reports_resolved_unknown_when_it_missed_the_deadline_crossing() {
        // If the indexer's last observation of a still-pending/refundable
        // entry predates the deadline, and the *next* observation is already
        // past the deadline with the entry gone, a periodic snapshot cannot
        // tell whether it resolved (respond/claim_refund, in the gap before
        // the deadline) or was swept (in the gap after it). It must not guess
        // either way.
        let f = LifecycleFixture::new();
        let store = IndexerStore::open_in_memory().unwrap();
        let caller = f.caller.address().clone();

        f.send(&caller, f.call_body(1, [0xEE; 32]));
        f.refresh(&store, f.base_now).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(record.status, "pending");

        // Actually respond (a real, legitimate resolution before the
        // deadline) -- but the indexer's *next* observation only happens
        // after the deadline has passed, simulating a missed tick/outage.
        let owner = f.owner.address().clone();
        f.send(&owner, ServiceActorContract::respond(2, 0, [0xFF; 32]).unwrap());
        let past_claim_deadline =
            f.base_now + f.response_sla as u64 + f.refund_claim_window as u64 + 1;
        f.refresh(&store, past_claim_deadline).await;
        let record = store.service_request(&f.service.to_string(), 0).unwrap().unwrap();
        assert_eq!(
            record.status, "resolved_unknown",
            "a genuinely responded request must not be mislabeled swept just because the only \
             observation after it disappeared happened past the deadline"
        );
    }

    // ─── Hostile contract state must not translate into unbounded work ─────

    /// A [`ChainProvider`] whose `run_get_method` answers "not found" for
    /// every `get_request`/`get_refund` probe, counting the calls. The
    /// contract state itself (including `next_request_id`) is supplied
    /// directly to `refresh_service_request_lifecycle`, so this is enough to
    /// prove the refresh bounds its own work when the contract's counter is
    /// arbitrary.
    struct NotFoundLifecycleProvider {
        get_method_calls: StdMutex<usize>,
        /// Heights of checkpoint-pinned reads, which then fail.
        pinned_reads: StdMutex<Vec<u32>>,
    }

    #[tokio::test]
    async fn a_kind_without_height_history_is_visited_once_at_its_highest_height() {
        let store = IndexerStore::open_in_memory().unwrap();
        let address = "0:".to_owned() + &"ab".repeat(32);
        store
            .upsert(&IndexedRecord {
                address: address.clone(),
                kind: "dns_domain".to_owned(),
                creator: None,
                counterparty: None,
                status: None,
                deadline: None,
                last_seqno: 1,
                updated_at: time_format::now(),
                dto_json: "{}".to_owned(),
            })
            .unwrap();
        for height in [5, 6, 7] {
            store.queue_address_refresh_for_test(&address, height, 0).unwrap();
        }
        let provider = Arc::new(NotFoundLifecycleProvider {
            get_method_calls: StdMutex::new(0),
            pinned_reads: StdMutex::new(Vec::new()),
        });
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        drain_address_refresh(
            &dyn_provider,
            &no_pool_snapshots(),
            &store,
            &known_code_hashes_for_test(),
            &ProbeBudget::new(),
            &RefreshBudget { addresses: 10, ..RefreshBudget::production() },
        )
        .await
        .unwrap();
        // A DNS domain is read at a checkpoint: the visit that stands for all
        // three heights reads the newest one, and only once.
        assert_eq!(*provider.pinned_reads.lock().unwrap(), vec![7]);
        assert!(store.address_refresh_queue(10).unwrap().is_empty());

        // A height published after the visit is not dropped with the others.
        store.queue_address_refresh_for_test(&address, 9, 0).unwrap();
        store.complete_address_refresh_through(&address, 7).unwrap();
        assert_eq!(store.address_refresh_queue(10).unwrap().len(), 1);
    }

    #[async_trait::async_trait]
    impl ChainProvider for NotFoundLifecycleProvider {
        async fn run_get_method_at_unverified(
            &self,
            _address: String,
            _method: &str,
            _stack: Vec<tl_api::tos::tvm::StackEntry>,
            checkpoint: &contracts::chain_provider::MasterchainCheckpoint,
        ) -> anyhow::Result<TvmStackParser> {
            self.pinned_reads.lock().unwrap().push(checkpoint.seqno);
            anyhow::bail!("pinned read recorded")
        }
        async fn run_get_method(
            &self,
            _address: String,
            method: &str,
            _stack: Vec<tl_api::tos::tvm::StackEntry>,
        ) -> anyhow::Result<TvmStackParser> {
            anyhow::ensure!(
                matches!(method, "get_request" | "get_refund"),
                "unexpected get-method {method}"
            );
            *self.get_method_calls.lock().unwrap() += 1;
            use tl_api::tos::tvm::{
                Number, StackEntry, numberdecimal::NumberDecimal, stackentry::StackEntryNumber,
            };
            // `found = 0`: decode_request/decode_refund both stop at the flag.
            Ok(TvmStackParser::new(vec![StackEntry::Tvm_StackEntryNumber(StackEntryNumber {
                number: Number::Tvm_NumberDecimal(NumberDecimal { number: "0".to_owned() }),
            })]))
        }
        async fn get_balance(&self, _address: &MsgAddressInt) -> anyhow::Result<u64> {
            anyhow::bail!("not exercised")
        }
        async fn send_boc(&self, _boc: &[u8]) -> anyhow::Result<()> {
            anyhow::bail!("not exercised")
        }
        async fn get_config_param(
            &self,
            _param_id: u32,
        ) -> anyhow::Result<chain_block::ConfigParamEnum> {
            anyhow::bail!("not exercised")
        }
        async fn get_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::AddressInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_extended_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::ExtendedAddressInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_wallet_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::WalletInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_masterchain_info(
            &self,
        ) -> anyhow::Result<contracts::chain_provider::MasterchainInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_shards(
            &self,
            _seqno: u32,
        ) -> anyhow::Result<contracts::chain_provider::ShardsInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_block_transactions_page(
            &self,
            _workchain: i32,
            _shard: i64,
            _seqno: u32,
            _after_lt: Option<u64>,
            _after_hash: Option<&str>,
            _count: u32,
        ) -> anyhow::Result<contracts::chain_provider::BlockTransactionsPage> {
            anyhow::bail!("not exercised")
        }
    }

    fn service_actor_data_with_next_request_id(
        next_request_id: u64,
    ) -> contracts::ServiceActorData {
        contracts::ServiceActorData {
            owner: addr(1),
            active: true,
            policy_version: 0,
            price_per_call: 10,
            storage_fee: 100_000_000,
            cleanup_bounty: 100_000_000,
            response_sla: 3_600,
            refund_claim_window: 3_600,
            open_access: true,
            authorized_caller: None,
            rate_limit_per_day: 0,
            metadata_hash: [0; 32],
            proof_scheme_hash: [0; 32],
            attestor_key_id: None,
            next_request_id,
            pending_count: 0,
            live_count: 0,
            withdrawable_revenue: 0,
            locked_storage_fees: 0,
            pending_liability: 0,
            refundable_liability: 0,
            call_day: 0,
            calls_today: 0,
        }
    }

    #[tokio::test]
    async fn a_hostile_next_request_id_only_materialises_a_bounded_batch_per_visit() {
        let provider = Arc::new(NotFoundLifecycleProvider {
            get_method_calls: StdMutex::new(0),
            pinned_reads: StdMutex::new(Vec::new()),
        });
        let provider_dyn: Arc<dyn ChainProvider> = provider.clone();
        let store = IndexerStore::open_in_memory().unwrap();
        // The counter is contract-controlled state: a deployer can report any
        // value, so the largest possible one must still yield a bounded tick.
        let data = service_actor_data_with_next_request_id(u64::MAX);

        let probe_budget = ProbeBudget::new();
        refresh_service_request_lifecycle(
            &provider_dyn,
            &store,
            "-1:service",
            &data,
            1_000,
            &probe_budget,
        )
        .await
        .unwrap();

        let cap = MAX_SERVICE_REQUEST_IDS_PER_TICK as usize;
        assert_eq!(
            *provider.get_method_calls.lock().unwrap(),
            cap * 2,
            "each id in the capped batch is probed once with get_request and once with \
             get_refund; nothing beyond the cap may be touched"
        );
        let (max_indexed, stored, active) =
            store.service_requests_for_refresh("-1:service").unwrap();
        assert_eq!(
            max_indexed,
            Some(MAX_SERVICE_REQUEST_IDS_PER_TICK - 1),
            "the scan high-water mark advances to the end of the capped batch"
        );
        assert_eq!(
            stored, 0,
            "ids probed and found absent must not become durable rows: a fabricated \
             counter would otherwise grow the table by one batch per visit forever"
        );
        assert!(active.is_empty());

        // A later visit resumes from the persisted high-water mark: progress
        // stays monotonic across capped batches, still without storing rows.
        refresh_service_request_lifecycle(
            &provider_dyn,
            &store,
            "-1:service",
            &data,
            1_001,
            &probe_budget,
        )
        .await
        .unwrap();
        let (max_indexed, stored, _) = store.service_requests_for_refresh("-1:service").unwrap();
        assert_eq!(max_indexed, Some(2 * MAX_SERVICE_REQUEST_IDS_PER_TICK - 1));
        assert_eq!(stored, 0);
        assert_eq!(*provider.get_method_calls.lock().unwrap(), cap * 4);

        // Once the global probe bucket is drained, further visits do no
        // chain reads at all until the next refill window.
        let _ = probe_budget.take(u64::MAX, 1_001);
        refresh_service_request_lifecycle(
            &provider_dyn,
            &store,
            "-1:service",
            &data,
            1_002,
            &probe_budget,
        )
        .await
        .unwrap();
        assert_eq!(*provider.get_method_calls.lock().unwrap(), cap * 4);
    }
}

#[cfg(test)]
mod refresh_drain_tests {
    //! Scheduling of the address refresh drain: per-address quantum, pass
    //! budget, rotation, and failure isolation. Addresses here are
    //! unclassified accounts, which the drain treats like pools: each queued
    //! height is observed in order and a failure keeps the height queued.
    use super::*;
    use chain_rpc_client::v2::data_models::{AccountState, TransactionId};
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex as StdMutex;

    /// Answers every account lookup with an uninitialized account, except
    /// for addresses scripted to fail, and records each lookup.
    #[derive(Default)]
    struct ScriptedVisits {
        visits: StdMutex<Vec<String>>,
        always_fail: HashSet<String>,
        /// Fail only the n-th (1-based) lookup of an address.
        fail_on_visit: HashMap<String, usize>,
    }

    impl ScriptedVisits {
        fn visits_of(&self, address: &str) -> usize {
            self.visits.lock().unwrap().iter().filter(|visited| *visited == address).count()
        }

        fn total_visits(&self) -> usize {
            self.visits.lock().unwrap().len()
        }
    }

    #[async_trait::async_trait]
    impl ChainProvider for ScriptedVisits {
        async fn run_get_method(
            &self,
            _address: String,
            _method: &str,
            _stack: Vec<tl_api::tos::tvm::StackEntry>,
        ) -> anyhow::Result<common::tvm_stack_parser::TvmStackParser> {
            anyhow::bail!("not exercised")
        }
        async fn get_balance(&self, _address: &MsgAddressInt) -> anyhow::Result<u64> {
            anyhow::bail!("not exercised")
        }
        async fn send_boc(&self, _boc: &[u8]) -> anyhow::Result<()> {
            anyhow::bail!("not exercised")
        }
        async fn get_config_param(
            &self,
            _param_id: u32,
        ) -> anyhow::Result<chain_block::ConfigParamEnum> {
            anyhow::bail!("not exercised")
        }
        async fn get_address_info(
            &self,
            address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::AddressInfo> {
            let address = address.to_string();
            let visit = {
                let mut visits = self.visits.lock().unwrap();
                visits.push(address.clone());
                visits.iter().filter(|visited| **visited == address).count()
            };
            anyhow::ensure!(!self.always_fail.contains(&address), "scripted failure");
            anyhow::ensure!(
                self.fail_on_visit.get(&address) != Some(&visit),
                "scripted failure on visit {visit}"
            );
            Ok(contracts::chain_provider::AddressInfo {
                r#type: "raw.fullAccountState".to_owned(),
                balance: 0,
                code: None,
                data: None,
                last_transaction_id: TransactionId {
                    r#type: "internal.transactionId".to_owned(),
                    lt: 0,
                    hash: vec![0; 32],
                },
                block_id: BlockIdExt {
                    r#type: "tos.blockIdExt".to_owned(),
                    workchain: -1,
                    shard: i64::MIN,
                    seqno: 0,
                    root_hash: vec![0; 32],
                    file_hash: vec![0; 32],
                },
                sync_utime: 0,
                extra_currencies: Vec::new(),
                state: AccountState::default(),
                frozen_hash: String::new(),
                storage_stat: None,
            })
        }
        async fn get_extended_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::ExtendedAddressInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_wallet_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::WalletInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_masterchain_info(
            &self,
        ) -> anyhow::Result<contracts::chain_provider::MasterchainInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_shards(
            &self,
            _seqno: u32,
        ) -> anyhow::Result<contracts::chain_provider::ShardsInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_block_transactions_page(
            &self,
            _workchain: i32,
            _shard: i64,
            _seqno: u32,
            _after_lt: Option<u64>,
            _after_hash: Option<&str>,
            _count: u32,
        ) -> anyhow::Result<contracts::chain_provider::BlockTransactionsPage> {
            anyhow::bail!("not exercised")
        }
    }

    fn account(n: u8) -> String {
        format!("0:{}", format!("{n:02x}").repeat(32))
    }

    fn budget(addresses: usize, per_address: usize, work: usize) -> RefreshBudget {
        RefreshBudget { replay_each_height: false, addresses, per_address, work }
    }

    fn queue(store: &IndexerStore, address: &str, heights: impl IntoIterator<Item = u32>) {
        for height in heights {
            store.queue_address_refresh_for_test(address, height, 0).unwrap();
        }
    }

    fn heights(store: &IndexerStore, address: &str) -> Vec<u32> {
        store.queued_heights_for_test(address).unwrap().into_iter().map(|(h, _)| h).collect()
    }

    async fn drain(provider: &Arc<ScriptedVisits>, store: &IndexerStore, budget: &RefreshBudget) {
        let dyn_provider: Arc<dyn ChainProvider> = provider.clone();
        drain_address_refresh(
            &dyn_provider,
            &no_pool_snapshots(),
            store,
            &KnownCodeHashes::compute().unwrap(),
            &ProbeBudget::new(),
            budget,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_backlog_shrinks_while_one_new_height_arrives_each_block() {
        let store = IndexerStore::open_in_memory().unwrap();
        let provider = Arc::new(ScriptedVisits::default());
        let pool = account(1);
        let neighbours = [account(2), account(3), account(4)];
        // Twenty heights owed from before, e.g. while the node could not
        // serve them.
        queue(&store, &pool, 1..=20);
        let limits = budget(16, 4, 64);
        let mut backlog = vec![heights(&store, &pool).len()];
        for block in 21..=40 {
            // The pool and its neighbours are touched in every block.
            queue(&store, &pool, [block]);
            for neighbour in &neighbours {
                queue(&store, neighbour, [block]);
            }
            drain(&provider, &store, &limits).await;
            backlog.push(heights(&store, &pool).len());
        }
        // Four heights per pass against one arriving: the backlog falls by
        // three each block until it is gone, and stays gone.
        assert_eq!(&backlog[..8], &[20, 17, 14, 11, 8, 5, 2, 0], "{backlog:?}");
        assert!(backlog[8..].iter().all(|owed| *owed == 0), "{backlog:?}");
        for neighbour in &neighbours {
            assert!(heights(&store, neighbour).is_empty());
        }
    }

    #[tokio::test]
    async fn a_failing_address_cannot_block_others() {
        let store = IndexerStore::open_in_memory().unwrap();
        let bad = account(1);
        let provider = Arc::new(ScriptedVisits {
            always_fail: HashSet::from([bad.clone()]),
            ..Default::default()
        });
        // The failing address owes the oldest heights, so it is selected first.
        queue(&store, &bad, 1..=50);
        let good = [account(2), account(3), account(4)];
        for address in &good {
            queue(&store, address, 10..=14);
        }
        let limits = budget(16, 8, 64);
        for pass in 1..=3u32 {
            drain(&provider, &store, &limits).await;
            // One attempt per pass, nothing skipped, nothing dropped.
            assert_eq!(provider.visits_of(&bad), usize::try_from(pass).unwrap());
            let owed = store.queued_heights_for_test(&bad).unwrap();
            assert_eq!(owed.len(), 50);
            assert_eq!(owed[0], (1, pass));
            for address in &good {
                assert!(heights(&store, address).is_empty(), "pass {pass}");
                queue(&store, address, [100 + pass]);
            }
        }
    }

    #[tokio::test]
    async fn a_drain_stops_at_the_first_failure_and_skips_no_height() {
        let store = IndexerStore::open_in_memory().unwrap();
        let address = account(1);
        let provider = Arc::new(ScriptedVisits {
            fail_on_visit: HashMap::from([(address.clone(), 2)]),
            ..Default::default()
        });
        queue(&store, &address, 1..=5);
        let limits = budget(16, 8, 64);
        drain(&provider, &store, &limits).await;
        assert_eq!(provider.visits_of(&address), 2, "nothing after the failed height");
        assert_eq!(store.queued_heights_for_test(&address).unwrap()[0], (2, 1));
        assert_eq!(heights(&store, &address), vec![2, 3, 4, 5]);
        // The next pass resumes at the failed height and drains the rest.
        drain(&provider, &store, &limits).await;
        assert_eq!(provider.visits_of(&address), 6);
        assert!(heights(&store, &address).is_empty());
    }

    #[tokio::test]
    async fn the_quantum_bounds_one_address_in_one_pass() {
        let store = IndexerStore::open_in_memory().unwrap();
        let provider = Arc::new(ScriptedVisits::default());
        let address = account(1);
        queue(&store, &address, 1..=10);
        drain(&provider, &store, &budget(16, 3, 100)).await;
        assert_eq!(provider.visits_of(&address), 3);
        assert_eq!(heights(&store, &address), (4..=10).collect::<Vec<u32>>());
    }

    #[tokio::test]
    async fn the_pass_budget_bounds_total_work_and_rotation_shares_it() {
        let store = IndexerStore::open_in_memory().unwrap();
        let provider = Arc::new(ScriptedVisits::default());
        let addresses = [account(1), account(2), account(3)];
        for address in &addresses {
            queue(&store, address, 1..=10);
        }
        drain(&provider, &store, &budget(16, 5, 7)).await;
        assert_eq!(provider.total_visits(), 7, "the pass budget is the whole pass's work");
        // Round by round: every address gets its next height before any gets
        // one more, so seven observations split three, two, two.
        let visits: Vec<usize> =
            addresses.iter().map(|address| provider.visits_of(address)).collect();
        assert_eq!(visits, vec![3, 2, 2]);
        for (address, observed) in addresses.iter().zip(&visits) {
            let next = u32::try_from(*observed).unwrap() + 1;
            assert_eq!(heights(&store, address), (next..=10).collect::<Vec<u32>>());
        }
    }

    #[tokio::test]
    async fn rows_that_failed_before_still_drain_once_they_succeed() {
        // A retried address is selected through the reserved share and,
        // once its head succeeds, drains on like any other.
        let store = IndexerStore::open_in_memory().unwrap();
        let provider = Arc::new(ScriptedVisits::default());
        let retried = account(1);
        store.queue_address_refresh_for_test(&retried, 1, 3).unwrap();
        queue(&store, &retried, 2..=4);
        for n in 0..20u8 {
            queue(&store, &account(10 + n), [100 + u32::from(n)]);
        }
        drain(&provider, &store, &budget(8, 4, 64)).await;
        assert!(heights(&store, &retried).is_empty());
    }
}

#[cfg(test)]
#[path = "canonical_scan_tests.rs"]
mod canonical_scan_tests;

#[cfg(test)]
mod deposit_capacity_tests {
    use super::{deposit_depth_bound, nominator_dictionary_depth};

    /// pool.fc: max(5, binary_log_ceil(count) * 2), binary_log_ceil = UBITSIZE.
    #[test]
    fn bound_matches_the_contract_expression() {
        for (count, expected) in [(1, 5), (2, 5), (3, 5), (4, 6), (8, 8), (16, 10), (40, 12)] {
            assert_eq!(deposit_depth_bound(count), expected, "count {count}");
        }
    }

    #[test]
    fn an_empty_or_single_entry_dictionary_has_no_forks() {
        assert_eq!(nominator_dictionary_depth(&[]), 0);
        assert_eq!(nominator_dictionary_depth(&[[0xAB; 32]]), 0);
    }

    #[test]
    fn a_shared_prefix_costs_no_depth() {
        // Two keys differing only in the last bit fork once, however long the
        // prefix they share.
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[31] = 0b0;
        b[31] = 0b1;
        assert_eq!(nominator_dictionary_depth(&[a, b]), 1);
    }

    #[test]
    fn keys_that_branch_early_fork_once_per_pair() {
        // Four keys splitting on the top two bits: two levels.
        let keys: Vec<[u8; 32]> = (0..4u8)
            .map(|i| {
                let mut key = [0u8; 32];
                key[0] = i << 6;
                key
            })
            .collect();
        assert_eq!(nominator_dictionary_depth(&keys), 2);
    }

    #[test]
    fn a_chain_of_prefixes_deepens_linearly() {
        // Each key extends the previous one's prefix by a bit, so every key
        // adds a level rather than sharing one. This is the shape the guard
        // exists to refuse.
        let keys: Vec<[u8; 32]> = (0..12usize)
            .map(|i| {
                let mut key = [0u8; 32];
                for bit in 0..i {
                    key[bit / 8] |= 1 << (7 - (bit % 8));
                }
                key
            })
            .collect();
        let depth = nominator_dictionary_depth(&keys);
        assert_eq!(depth, keys.len() as i32 - 1, "one fork level per key");
        // Depth grows linearly while the bound grows logarithmically, so they
        // cross -- which is what makes the guard reachable at all.
        assert!(
            depth >= deposit_depth_bound(keys.len() as u32 + 1),
            "depth {depth} should have passed bound {}",
            deposit_depth_bound(keys.len() as u32 + 1)
        );
    }
}

/// Which Domain Items the indexer accepts, given what the chain says about
/// the `.tos` zone at the checkpoint.
#[cfg(test)]
mod dns_item_tests {
    use std::collections::HashMap;

    use chain_block::{BuilderData, Cell};

    use super::*;
    use crate::indexer::dns_zone::testing::{
        RootParam, ZoneChain, address, address_slice, cell_entry, checkpoint, number,
    };
    use crate::indexer::dns_zone::{self, CODE_ROOT_ANSWER_INVALID, CODE_ROOT_NOT_CONFIGURED};

    const LABEL: &str = "alice";
    const SEQNO: u32 = 7;

    fn bits(bytes: &[u8], bit_len: usize) -> Cell {
        let mut b = BuilderData::new();
        b.append_raw(bytes, bit_len).unwrap();
        b.into_cell().unwrap()
    }

    /// The address the pinned Item code gives `label` under `collection`.
    fn item_address_of(collection: &MsgAddressInt, label: &str) -> String {
        let item_code_hash: [u8; 32] = hex::decode(DNS_ITEM_CODE_HASH).unwrap().try_into().unwrap();
        contracts::dns::derive_item_address(
            &contracts::dns::CollectionConfig {
                collection: collection.clone(),
                item_code_hash,
                item_code_depth: DNS_ITEM_CODE_DEPTH,
                item_workchain: 0,
            },
            label,
        )
        .unwrap()
        .to_string()
    }

    /// Scripts an initialized, owned Item of `collection` holding `LABEL`.
    /// Everything about it is consistent with `collection`: only the zone
    /// decides whether it is indexed.
    fn script_item(chain: &ZoneChain, collection: &MsgAddressInt) -> String {
        script_item_named(chain, collection, LABEL)
    }

    fn script_item_named(chain: &ZoneChain, collection: &MsgAddressInt, name: &str) -> String {
        let item = item_address_of(collection, name);
        let index = contracts::dns::label_slice_hash(name).unwrap();
        let none = contracts::dns::slice_stack_entry(&bits(&[0], 2)).unwrap();
        let label = contracts::dns::slice_stack_entry(&bits(name.as_bytes(), name.len() * 8));
        let methods = HashMap::from([
            (
                "get_nft_data".to_owned(),
                vec![
                    number("-1"),
                    number(format!("0x{}", hex::encode(index))),
                    address_slice(collection),
                    address_slice(&address(0, 0x77)),
                    cell_entry(&Cell::default()),
                ],
            ),
            ("get_domain".to_owned(), vec![label.unwrap()]),
            ("get_auction_info".to_owned(), vec![none, number("0"), number("0")]),
            ("get_last_fill_up_time".to_owned(), vec![number("1800000000")]),
        ]);
        chain.items.lock().unwrap().insert(item.clone(), methods);
        item
    }

    async fn observe(chain: ZoneChain, item: &str) -> (anyhow::Result<()>, IndexerStore) {
        let store = IndexerStore::open_in_memory().unwrap();
        let chain: Arc<dyn ChainProvider> = Arc::new(chain);
        let outcome = decode_dns_domain(
            &chain,
            &store,
            &dns_zone::RootSource::ConfigParam,
            item,
            1,
            SEQNO,
            1_800_000_100,
            &checkpoint(SEQNO),
        )
        .await;
        (outcome, store)
    }

    fn assert_nothing_indexed(store: &IndexerStore, item: &str) {
        assert!(store.get(item).unwrap().is_none(), "the Item must not be indexed");
        assert!(store.dns_domain_history(0, "", 10).unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_item_of_the_delegated_collection_is_indexed_whatever_its_address() {
        // Two deployments with different start times have different
        // addresses; whichever one the root names is the one indexed.
        for byte in [0x5a, 0x6b] {
            let collection = address(0, byte);
            let chain = ZoneChain::delegating(&address(-1, 0x11), &collection);
            let item = script_item(&chain, &collection);
            let (outcome, store) = observe(chain, &item).await;
            outcome.unwrap();
            let record = store.get(&item).unwrap().expect("indexed");
            assert_eq!(record.kind, "dns_domain");
            let dto: serde_json::Value = serde_json::from_str(&record.dto_json).unwrap();
            assert_eq!(dto["collection"], collection.to_string());
            assert_eq!(dto["name"], "alice.tos");
            assert_eq!(store.dns_domain_history(0, "", 10).unwrap().len(), 1);
        }
    }

    fn null_entry() -> tl_api::tos::tvm::StackEntry {
        use tl_api::tos::tvm::{List, list, stackentry::StackEntryList};
        tl_api::tos::tvm::StackEntry::Tvm_StackEntryList(StackEntryList {
            list: List::Tvm_List(list::List { elements: Vec::new() }),
        })
    }

    fn set_auction_info(chain: &ZoneChain, item: &str, stack: Vec<tl_api::tos::tvm::StackEntry>) {
        *chain.items.lock().unwrap().get_mut(item).unwrap().get_mut("get_auction_info").unwrap() =
            stack;
    }

    #[tokio::test]
    async fn an_item_with_no_auction_answers_a_null_bidder_and_is_indexed() {
        let collection = address(0, 0x5a);
        let chain = ZoneChain::delegating(&address(-1, 0x11), &collection);
        let item = script_item(&chain, &collection);
        // What a deployed Item answers once its auction is over.
        set_auction_info(&chain, &item, vec![null_entry(), number("0"), number("0")]);
        let (outcome, store) = observe(chain, &item).await;
        outcome.unwrap();
        let record = store.get(&item).unwrap().expect("indexed");
        assert_eq!(record.kind, "dns_domain");
        let dto: serde_json::Value = serde_json::from_str(&record.dto_json).unwrap();
        assert_eq!(dto["max_bid_address"], serde_json::Value::Null);
        assert_eq!(dto["max_bid_amount"], "0");
        assert_eq!(store.dns_domain_history(0, "", 10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_null_bidder_with_a_bid_or_an_end_time_is_refused() {
        for (amount, end) in [("5", "0"), ("0", "1800000500")] {
            let collection = address(0, 0x5a);
            let chain = ZoneChain::delegating(&address(-1, 0x11), &collection);
            let item = script_item(&chain, &collection);
            set_auction_info(&chain, &item, vec![null_entry(), number(amount), number(end)]);
            let (outcome, store) = observe(chain, &item).await;
            let error = format!("{:#}", outcome.expect_err("refused"));
            assert!(
                error.contains("a bid or an end time but no bidder"),
                "{amount} {end}: {error}"
            );
            assert_nothing_indexed(&store, &item);
        }
    }

    #[tokio::test]
    async fn an_item_of_another_collection_is_not_indexed() {
        let (canonical, other) = (address(0, 0x5a), address(0, 0x6b));
        let chain = ZoneChain::delegating(&address(-1, 0x11), &canonical);
        let item = script_item(&chain, &other);
        let (outcome, store) = observe(chain, &item).await;
        let error = format!("{:#}", outcome.unwrap_err());
        assert!(error.contains("non-canonical Collection"), "{error}");
        assert_nothing_indexed(&store, &item);
    }

    #[tokio::test]
    async fn nothing_is_indexed_while_the_root_parameter_is_absent() {
        let collection = address(0, 0x5a);
        let chain = ZoneChain::delegating(&address(-1, 0x11), &collection);
        *chain.param.lock().unwrap() = RootParam::Absent;
        let item = script_item(&chain, &collection);
        let (outcome, store) = observe(chain, &item).await;
        let error = format!("{:#}", outcome.unwrap_err());
        assert!(error.contains(CODE_ROOT_NOT_CONFIGURED), "{error}");
        assert_nothing_indexed(&store, &item);
        let status = dns_zone::testing::item_status(&store).expect("evaluation recorded");
        assert_eq!(status.code.as_deref(), Some(CODE_ROOT_NOT_CONFIGURED));
    }

    #[tokio::test]
    async fn nothing_is_indexed_while_the_root_answer_does_not_parse() {
        let collection = address(0, 0x5a);
        let chain = ZoneChain::delegating(&address(-1, 0x11), &collection);
        // a cell that is not a DNS record where the delegation belongs
        *chain.answer.lock().unwrap() = dns_zone::testing::RootAnswer::Stack(vec![
            number("24"),
            cell_entry(&bits(&[0xde, 0xad], 16)),
        ]);
        let item = script_item(&chain, &collection);
        let (outcome, store) = observe(chain, &item).await;
        let error = format!("{:#}", outcome.unwrap_err());
        assert!(error.contains(CODE_ROOT_ANSWER_INVALID), "{error}");
        assert_nothing_indexed(&store, &item);
    }

    #[tokio::test]
    async fn the_published_checkpoint_gets_a_zone_status_without_any_item() {
        let store = IndexerStore::open_in_memory().unwrap();
        let chain = ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a));
        *chain.param.lock().unwrap() = RootParam::Absent;
        let chain: Arc<dyn ChainProvider> = Arc::new(chain);
        // nothing published: nothing to evaluate
        dns_zone::refresh_published(&chain, &store, &dns_zone::RootSource::ConfigParam)
            .await
            .unwrap();
        assert!(dns_zone::stored_status(&store).unwrap().is_none());
        store.publish_through_for_tests(SEQNO).unwrap();
        dns_zone::refresh_published(&chain, &store, &dns_zone::RootSource::ConfigParam)
            .await
            .unwrap();
        let status = dns_zone::stored_status(&store).unwrap().expect("status recorded");
        assert_eq!(status.mc_seqno, SEQNO);
        assert_eq!(status.code.as_deref(), Some(CODE_ROOT_NOT_CONFIGURED));
    }

    /// An Item already classified as a domain, queued for a refresh at `height`.
    fn queue_domain(store: &IndexerStore, item: &str, height: u32) {
        record_kind(store, item, "dns_domain");
        store.queue_address_refresh_for_test(item, height, 0).unwrap();
    }

    /// Records `address` as a contract of `kind` with nothing decoded yet.
    fn record_kind(store: &IndexerStore, address: &str, kind: &str) {
        store
            .upsert(&IndexedRecord {
                address: address.to_owned(),
                kind: kind.to_owned(),
                creator: None,
                counterparty: None,
                status: None,
                deadline: None,
                last_seqno: 1,
                updated_at: time_format::now(),
                dto_json: "{}".to_owned(),
            })
            .unwrap();
    }

    /// Code standing in for the Item code, which no test here can assemble:
    /// `drain` registers its hash as a Domain Item's, so an address carrying
    /// it is recognized through the same classification as a real Item.
    fn stand_in_item_code() -> Cell {
        bits(&[0xd0, 0x5e], 16)
    }

    /// Gives `item` the code the indexer recognizes a Domain Item by, as the
    /// chain would report it for an address with no stored kind.
    fn script_item_code(chain: &ZoneChain, item: &str) {
        let code = chain_block::write_boc(&stand_in_item_code()).unwrap();
        chain.codes.lock().unwrap().insert(item.to_owned(), code);
    }

    /// How an Item that was never indexed as a domain is known beforehand.
    #[derive(Clone, Copy, Debug)]
    enum Unknown {
        /// Never seen: no stored record at all.
        FirstSeen,
        /// Seen before it carried code, and recorded as unclassified.
        Unclassified,
    }

    const UNKNOWN: [Unknown; 2] = [Unknown::FirstSeen, Unknown::Unclassified];

    /// A scripted Item of `collection` the store knows only as `unknown`,
    /// touched at each of `heights`.
    fn queue_unknown_item(
        chain: &ZoneChain,
        store: &IndexerStore,
        collection: &MsgAddressInt,
        unknown: Unknown,
        heights: std::ops::RangeInclusive<u32>,
    ) -> String {
        let item = script_item(chain, collection);
        script_item_code(chain, &item);
        if matches!(unknown, Unknown::Unclassified) {
            store
                .upsert(&IndexedRecord {
                    address: item.clone(),
                    kind: "unclassified".to_owned(),
                    creator: None,
                    counterparty: None,
                    status: None,
                    deadline: None,
                    last_seqno: 1,
                    updated_at: time_format::now(),
                    dto_json: "{}".to_owned(),
                })
                .unwrap();
        }
        for height in heights {
            store.queue_address_refresh_for_test(&item, height, 0).unwrap();
        }
        item
    }

    fn stored_kind(store: &IndexerStore, item: &str, unknown: Unknown) {
        let expected = matches!(unknown, Unknown::Unclassified).then(|| "unclassified".to_owned());
        assert_eq!(store.kind_of(item).unwrap(), expected, "no domain record without a zone");
    }

    async fn drain(chain: &Arc<ZoneChain>, store: &IndexerStore) {
        drain_with(chain, store, false).await;
    }

    async fn drain_with(chain: &Arc<ZoneChain>, store: &IndexerStore, replay_each_height: bool) {
        let budget =
            RefreshBudget { addresses: 10, replay_each_height, ..RefreshBudget::production() };
        drain_within(chain, store, &budget).await;
    }

    async fn drain_within(chain: &Arc<ZoneChain>, store: &IndexerStore, budget: &RefreshBudget) {
        let provider: Arc<dyn ChainProvider> = chain.clone();
        let mut known = KnownCodeHashes::compute().unwrap();
        known.by_hash.insert(stand_in_item_code().repr_hash(), "dns_domain");
        drain_address_refresh(
            &provider,
            &no_pool_snapshots(),
            store,
            &known,
            &ProbeBudget::new(),
            budget,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_domain_touched_while_the_zone_is_unreadable_is_refreshed_once_it_reads() {
        const H: u32 = 7;
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let item = script_item(&chain, &collection);
        let store = IndexerStore::open_in_memory().unwrap();
        queue_domain(&store, &item, H);

        *chain.param.lock().unwrap() = RootParam::Unreadable;
        drain(&chain, &store).await;
        assert_eq!(store.get(&item).unwrap().unwrap().dto_json, "{}", "nothing to index yet");
        // the touch at H is still queued, marked as having failed once
        assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(H, 1)]);

        // the read works again and the interval has passed; no new touch
        *chain.param.lock().unwrap() =
            RootParam::Value(dns_zone::testing::root_param(&address(-1, 0x11)));
        dns_zone::testing::end_read_wait(&store);
        drain(&chain, &store).await;
        let record = store.get(&item).unwrap().unwrap();
        let dto: serde_json::Value = serde_json::from_str(&record.dto_json).unwrap();
        assert_eq!(dto["name"], "alice.tos");
        let history = store.dns_domain_history(0, "", 10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].observed_mc_seqno, H, "observed at the height it was touched");
        assert!(store.queued_heights_for_test(&item).unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_unavailable_zone_still_consumes_the_queued_refresh() {
        // A fact about the chain is a verdict: the Item is not indexed and is
        // not kept waiting for a zone that does not exist.
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let item = script_item(&chain, &collection);
        let store = IndexerStore::open_in_memory().unwrap();
        queue_domain(&store, &item, 7);
        *chain.param.lock().unwrap() = RootParam::Absent;
        drain(&chain, &store).await;
        assert_eq!(store.get(&item).unwrap().unwrap().dto_json, "{}");
        assert!(store.queued_heights_for_test(&item).unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_checkpoint_is_asked_once_however_many_domains_wait_on_it() {
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        *chain.answer.lock().unwrap() = dns_zone::testing::RootAnswer::Unreadable;
        let store = IndexerStore::open_in_memory().unwrap();
        // five domains touched at three checkpoints
        let item = script_item(&chain, &collection);
        let mut items = vec![item.clone()];
        for byte in 1..5u8 {
            let other = address(0, byte).to_string();
            let methods = chain.items.lock().unwrap().get(&item).unwrap().clone();
            chain.items.lock().unwrap().insert(other.clone(), methods);
            items.push(other);
        }
        let heights = [7u32, 7, 8, 9, 9];
        for (height, address) in heights.iter().zip(&items) {
            queue_domain(&store, address, *height);
        }
        for _pass in 0..3 {
            drain(&chain, &store).await;
        }
        // one evaluation per checkpoint in all: a second domain at the same
        // checkpoint, and every visit in the passes after, read neither the
        // zone nor the Item
        assert_eq!(*chain.param_reads.lock().unwrap(), vec![7, 8, 9]);
        assert_eq!(*chain.item_reads.lock().unwrap(), 3);
        // and none of the touches was lost
        for (height, address) in heights.iter().zip(&items) {
            let queued = store.queued_heights_for_test(address).unwrap();
            assert_eq!(queued.len(), 1);
            assert_eq!(queued[0].0, *height);
        }

        // a later touch replaces the kept height instead of piling up, and is
        // read at its own checkpoint without waiting for the others
        store.queue_address_refresh_for_test(&item, 20, 0).unwrap();
        drain(&chain, &store).await;
        let queued = store.queued_heights_for_test(&item).unwrap();
        assert_eq!(queued.iter().map(|row| row.0).collect::<Vec<_>>(), vec![20]);
        assert_eq!(*chain.param_reads.lock().unwrap(), vec![7, 8, 9, 20]);
    }

    #[tokio::test]
    async fn an_indexed_domains_update_survives_an_unreadable_zone() {
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let item = script_item(&chain, &collection);
        let store = IndexerStore::open_in_memory().unwrap();
        let owner_of = |store: &IndexerStore| {
            let record = store.get(&item).unwrap().unwrap();
            serde_json::from_str::<serde_json::Value>(&record.dto_json).unwrap()["owner"].clone()
        };

        // indexed at 7
        queue_domain(&store, &item, 7);
        drain(&chain, &store).await;
        assert_eq!(owner_of(&store), address(0, 0x77).to_string());

        // a transaction at 8 changes the owner; the Item itself reads fine, the
        // root does not. An unrelated account is queued in the same pass.
        chain.items.lock().unwrap().get_mut(&item).unwrap().get_mut("get_nft_data").unwrap()[3] =
            address_slice(&address(0, 0x88));
        store.queue_address_refresh_for_test(&item, 8, 0).unwrap();
        let unrelated = address(0, 0x33).to_string();
        store
            .upsert(&IndexedRecord {
                address: unrelated.clone(),
                kind: "task_escrow".to_owned(),
                creator: None,
                counterparty: None,
                status: None,
                deadline: None,
                last_seqno: 1,
                updated_at: time_format::now(),
                dto_json: "{}".to_owned(),
            })
            .unwrap();
        store.queue_address_refresh_for_test(&unrelated, 8, 0).unwrap();
        *chain.answer.lock().unwrap() = dns_zone::testing::RootAnswer::Unreadable;
        drain(&chain, &store).await;
        // the domain still shows its state at 7 and its update is still queued
        assert_eq!(owner_of(&store), address(0, 0x77).to_string());
        assert_eq!(store.dns_domain_history(0, "", 10).unwrap().len(), 1);
        assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(8, 1)]);
        // the pass went on: the unrelated account was visited and left the queue
        assert!(store.queued_heights_for_test(&unrelated).unwrap().is_empty());

        // the root reads again; no new transaction touches the Item
        *chain.answer.lock().unwrap() = dns_zone::testing::delegation(&collection);
        dns_zone::testing::end_read_wait(&store);
        drain(&chain, &store).await;
        assert_eq!(owner_of(&store), address(0, 0x88).to_string());
        let heights: Vec<u32> = store
            .dns_domain_history(0, "", 10)
            .unwrap()
            .iter()
            .map(|row| row.observed_mc_seqno)
            .collect();
        assert_eq!(heights, vec![7, 8]);
        assert!(store.queued_heights_for_test(&item).unwrap().is_empty());
    }

    #[tokio::test]
    async fn unreadable_history_does_not_keep_the_current_zone_from_being_published() {
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let provider: Arc<dyn ChainProvider> = chain.clone();
        let store = IndexerStore::open_in_memory().unwrap();
        // The state of blocks up to 7 is no longer served, and never will be.
        // One domain has a touch queued there; another was touched at 8. The
        // published checkpoint is 9, where the zone reads fine.
        *chain.unreadable_through.lock().unwrap() = 7;
        let stuck = script_item(&chain, &collection);
        queue_domain(&store, &stuck, 7);
        let healthy = script_item_named(&chain, &collection, "carol");
        queue_domain(&store, &healthy, 8);
        store.publish_through_for_tests(9).unwrap();

        let mut reads_per_pass = Vec::new();
        for pass in 1..=5usize {
            // a pass starts more than the retry interval after the one before
            if pass > 1 {
                dns_zone::testing::end_read_wait(&store);
            }
            let before = chain.param_reads.lock().unwrap().len();
            // the order of an indexer pass: queued work, then the published zone
            drain(&chain, &store).await;
            dns_zone::refresh_published(&provider, &store, &dns_zone::RootSource::ConfigParam)
                .await
                .unwrap();
            reads_per_pass.push(chain.param_reads.lock().unwrap()[before..].to_vec());

            // from the first pass on, the status is the zone at the published
            // checkpoint, not the failure at 7
            let status = dns_zone::stored_status(&store).unwrap().expect("a status");
            assert_eq!((status.state.as_str(), status.mc_seqno), ("resolved", 9), "pass {pass}");
            assert_eq!(status.collection.as_deref(), Some(collection.to_string().as_str()));
            // the touch at 7 is kept, however often it fails
            let queued = store.queued_heights_for_test(&stuck).unwrap();
            assert_eq!(queued, vec![(7, pass as u32)], "pass {pass}");
        }
        // The published zone cost one read in all, and the failure at 7 costs
        // one read per pass and no more. The domain at the readable checkpoint
        // 8 was read in the first pass: the failure at 7 is not its concern.
        assert_eq!(reads_per_pass, vec![vec![7, 8, 9], vec![7], vec![7], vec![7], vec![7]]);
        let record = store.get(&healthy).unwrap().unwrap();
        let dto: serde_json::Value = serde_json::from_str(&record.dto_json).unwrap();
        assert_eq!(dto["name"], "carol.tos");
        assert!(store.queued_heights_for_test(&healthy).unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_unknown_item_refused_by_the_zone_leaves_nothing_queued() {
        for unknown in UNKNOWN {
            let collection = address(0, 0x5a);
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            let item = queue_unknown_item(&chain, &store, &collection, unknown, 7..=20);
            *chain.param.lock().unwrap() = RootParam::Absent;

            // Visited at its oldest height, it turns out to be a Domain Item:
            // the heights below its newest are dropped, and the newest is left
            // untouched for the next pass, which gets the verdict about it.
            drain(&chain, &store).await;
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(20, 0)], "{unknown:?}");
            let status = dns_zone::testing::item_status(&store).expect("the zone was evaluated");
            assert_eq!(status.code.as_deref(), Some(CODE_ROOT_NOT_CONFIGURED));
            drain(&chain, &store).await;
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");

            // a later touch is consumed the same way instead of piling up
            store.queue_address_refresh_for_test(&item, 21, 0).unwrap();
            drain(&chain, &store).await;
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
            // none of it published a domain, and the Item is kept as
            // unclassified so a later resolution can find it
            assert_eq!(
                store.kind_of(&item).unwrap().as_deref(),
                Some("unclassified"),
                "{unknown:?}"
            );
            assert!(store.dns_domain_history(0, "", 10).unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn an_item_refused_by_an_unavailable_zone_is_indexed_once_the_zone_resolves() {
        for unknown in UNKNOWN {
            let (root, collection) = (address(-1, 0x11), address(0, 0x5a));
            let chain = Arc::new(ZoneChain::delegating(&root, &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            let item = queue_unknown_item(&chain, &store, &collection, unknown, 7..=20);
            *chain.param.lock().unwrap() = RootParam::Absent;
            drain(&chain, &store).await;
            drain(&chain, &store).await;
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
            assert_eq!(
                store.kind_of(&item).unwrap().as_deref(),
                Some("unclassified"),
                "{unknown:?}"
            );

            // The root is deployed and the Item has no further transaction.
            *chain.param.lock().unwrap() = RootParam::Value(dns_zone::testing::root_param(&root));
            store.publish_through_for_tests(30).unwrap();
            store.record_published_block_for_tests(30, 1_800_000_000).unwrap();
            let provider: Arc<dyn ChainProvider> = chain.clone();
            dns_zone::refresh_published(&provider, &store, &dns_zone::RootSource::ConfigParam)
                .await
                .unwrap();
            dns_zone::catch_up_with_zone(&store, dns_zone::CATCH_UP_BATCH).unwrap();
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(30, 0)], "{unknown:?}");
            drain(&chain, &store).await;
            assert_eq!(store.kind_of(&item).unwrap().as_deref(), Some("dns_domain"), "{unknown:?}");
            let history = store.dns_domain_history(0, "", 10).unwrap();
            assert_eq!(history.iter().map(|row| row.observed_mc_seqno).collect::<Vec<_>>(), [30]);
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
        }
    }

    #[tokio::test]
    async fn an_item_refused_after_the_catch_up_passed_it_is_still_indexed() {
        // The catch-up has finished, or its cursor is already past the Item.
        let past = format!("0:{}", "f".repeat(64));
        let states = [
            serde_json::json!({ "collection": "", "after": null, "done": true }),
            serde_json::json!({ "collection": "", "after": past, "done": false }),
        ];
        for state in states {
            for unknown in UNKNOWN {
                let (root, collection) = (address(-1, 0x11), address(0, 0x5a));
                let chain = Arc::new(ZoneChain::delegating(&root, &collection));
                let store = IndexerStore::open_in_memory().unwrap();
                let item = queue_unknown_item(&chain, &store, &collection, unknown, 7..=20);
                store.publish_through_for_tests(30).unwrap();
                store.record_published_block_for_tests(30, 1_800_000_000).unwrap();
                let provider: Arc<dyn ChainProvider> = chain.clone();
                dns_zone::refresh_published(&provider, &store, &dns_zone::RootSource::ConfigParam)
                    .await
                    .unwrap();
                let mut state = state.clone();
                state["collection"] = serde_json::json!(collection.to_string());
                store.set_dns_zone_catch_up_json(&state.to_string()).unwrap();
                dns_zone::catch_up_with_zone(&store, dns_zone::CATCH_UP_BATCH).unwrap();

                // Its old heights are visited only now, where the root was absent.
                *chain.param.lock().unwrap() = RootParam::Absent;
                for _ in 0..4 {
                    indexer_pass(&chain, &store).await;
                }
                assert_eq!(
                    store.kind_of(&item).unwrap().as_deref(),
                    Some("dns_domain"),
                    "{unknown:?} {state}"
                );
                let history = store.dns_domain_history(0, "", 10).unwrap();
                assert_eq!(
                    history.iter().map(|row| row.observed_mc_seqno).collect::<Vec<_>>(),
                    [30]
                );
                assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
            }
        }
    }

    /// What one indexer pass does after publishing: the drain, then the
    /// published status, the catch-up and the recorded verdicts, in `tick`'s order.
    async fn indexer_pass(chain: &Arc<ZoneChain>, store: &IndexerStore) {
        drain(chain, store).await;
        let provider: Arc<dyn ChainProvider> = chain.clone();
        dns_zone::refresh_published(&provider, store, &dns_zone::RootSource::ConfigParam)
            .await
            .unwrap();
        dns_zone::catch_up_with_zone(store, dns_zone::CATCH_UP_BATCH).unwrap();
        dns_zone::recheck_rejected_items(store, dns_zone::RECHECK_BATCH).unwrap();
    }

    fn publish(store: &IndexerStore, seqno: u32) {
        store.publish_through_for_tests(seqno).unwrap();
        store.record_published_block_for_tests(seqno, 1_800_000_000 + seqno).unwrap();
    }

    #[tokio::test]
    async fn an_item_of_another_collection_is_judged_once_while_the_chain_advances() {
        for unknown in UNKNOWN {
            let (canonical, other) = (address(0, 0x5a), address(0, 0x6b));
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &canonical));
            let store = IndexerStore::open_in_memory().unwrap();
            let item = queue_unknown_item(&chain, &store, &other, unknown, 7..=9);
            // The first resolution at 30 may queue it once there (the catch-up
            // of unclassified addresses); judged by the Collection the zone
            // still resolves to, it is never queued at a later checkpoint.
            let mut queued_later = Vec::new();
            for seqno in 30..=36 {
                publish(&store, seqno);
                indexer_pass(&chain, &store).await;
                queued_later.extend(
                    store
                        .queued_heights_for_test(&item)
                        .unwrap()
                        .into_iter()
                        .filter(|row| row.0 > 30),
                );
            }
            assert!(queued_later.is_empty(), "{unknown:?} {queued_later:?}");
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
            assert!(store.dns_rechecks_for_test().unwrap().is_empty(), "{unknown:?}");
            assert_eq!(store.kind_of(&item).unwrap().as_deref(), Some("unclassified"));
            assert!(store.dns_domain_history(0, "", 10).unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_rejection_drained_before_the_status_refresh_is_indexed() {
        for unknown in UNKNOWN {
            let (root, collection) = (address(-1, 0x11), address(0, 0x5a));
            let chain = Arc::new(ZoneChain::delegating(&root, &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            // Resolved at 30, and caught up with before the Item is discovered.
            publish(&store, 30);
            indexer_pass(&chain, &store).await;
            let item = queue_unknown_item(&chain, &store, &collection, unknown, 20..=20);

            // 31 is published; this pass's drain visits the Item at 20, where
            // the root was absent, before the status at 31 is evaluated.
            publish(&store, 31);
            *chain.param.lock().unwrap() = RootParam::Absent;
            drain(&chain, &store).await;
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
            let recorded = store.dns_rechecks_for_test().unwrap();
            assert_eq!(recorded, vec![(item.clone(), 20, None)], "{unknown:?}");
            *chain.param.lock().unwrap() = RootParam::Value(dns_zone::testing::root_param(&root));
            let provider: Arc<dyn ChainProvider> = chain.clone();
            dns_zone::refresh_published(&provider, &store, &dns_zone::RootSource::ConfigParam)
                .await
                .unwrap();
            dns_zone::catch_up_with_zone(&store, dns_zone::CATCH_UP_BATCH).unwrap();
            dns_zone::recheck_rejected_items(&store, dns_zone::RECHECK_BATCH).unwrap();
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(31, 0)], "{unknown:?}");
            assert!(store.dns_rechecks_for_test().unwrap().is_empty());

            indexer_pass(&chain, &store).await;
            assert_eq!(store.kind_of(&item).unwrap().as_deref(), Some("dns_domain"), "{unknown:?}");
            let history = store.dns_domain_history(0, "", 10).unwrap();
            assert_eq!(history.iter().map(|row| row.observed_mc_seqno).collect::<Vec<_>>(), [31]);
        }
    }

    #[tokio::test]
    async fn a_failed_verdict_record_leaves_the_height_queued_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("indexer.db");
        let (root, collection) = (address(-1, 0x11), address(0, 0x5a));
        let chain = Arc::new(ZoneChain::delegating(&root, &collection));
        let item = {
            let store = IndexerStore::open_for_tests(&path).unwrap();
            publish(&store, 30);
            indexer_pass(&chain, &store).await;
            let item = queue_unknown_item(&chain, &store, &collection, Unknown::FirstSeen, 20..=20);
            store
                .execute_batch_for_test(
                    "CREATE TRIGGER fail_verdict BEFORE INSERT ON indexer_dns_recheck
                     BEGIN SELECT RAISE(ABORT, 'injected'); END;",
                )
                .unwrap();
            *chain.param.lock().unwrap() = RootParam::Absent;
            let provider: Arc<dyn ChainProvider> = chain.clone();
            let mut known = KnownCodeHashes::compute().unwrap();
            known.by_hash.insert(stand_in_item_code().repr_hash(), "dns_domain");
            let budget = RefreshBudget { addresses: 10, ..RefreshBudget::production() };
            let failed = drain_address_refresh(
                &provider,
                &no_pool_snapshots(),
                &store,
                &known,
                &ProbeBudget::new(),
                &budget,
            )
            .await;
            assert!(format!("{:#}", failed.expect_err("the record fails")).contains("injected"));
            // Nothing of the verdict was written: the height is still queued.
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(20, 0)]);
            assert_eq!(store.kind_of(&item).unwrap(), None);
            assert!(store.dns_rechecks_for_test().unwrap().is_empty());
            store.execute_batch_for_test("DROP TRIGGER fail_verdict;").unwrap();
            item
        };
        // Restarted, the height is judged again and the Item is indexed.
        let store = IndexerStore::open_for_tests(&path).unwrap();
        *chain.param.lock().unwrap() = RootParam::Absent;
        drain(&chain, &store).await;
        assert_eq!(store.dns_rechecks_for_test().unwrap(), vec![(item.clone(), 20, None)]);
        *chain.param.lock().unwrap() = RootParam::Value(dns_zone::testing::root_param(&root));
        publish(&store, 31);
        indexer_pass(&chain, &store).await;
        indexer_pass(&chain, &store).await;
        assert_eq!(store.kind_of(&item).unwrap().as_deref(), Some("dns_domain"));
    }

    #[tokio::test]
    async fn an_unknown_item_of_another_collection_leaves_nothing_queued() {
        for unknown in UNKNOWN {
            let (canonical, other) = (address(0, 0x5a), address(0, 0x6b));
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &canonical));
            let store = IndexerStore::open_in_memory().unwrap();
            let item = queue_unknown_item(&chain, &store, &other, unknown, 7..=7);
            drain(&chain, &store).await;
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
            assert_eq!(
                store.kind_of(&item).unwrap().as_deref(),
                Some("unclassified"),
                "{unknown:?}"
            );
            assert!(store.dns_domain_history(0, "", 10).unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn an_unknown_item_keeps_only_its_newest_height_while_the_zone_is_unreadable() {
        for unknown in UNKNOWN {
            let collection = address(0, 0x5a);
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            let item = queue_unknown_item(&chain, &store, &collection, unknown, 7..=20);
            *chain.answer.lock().unwrap() = dns_zone::testing::RootAnswer::Unreadable;

            drain(&chain, &store).await;
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(20, 0)], "{unknown:?}");
            // the newest height is another checkpoint: it is read, and fails too
            drain(&chain, &store).await;
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(20, 1)], "{unknown:?}");
            // A later touch replaces it. With no stored kind the Item is
            // visited at 20, which is still being waited out: no read, and
            // the touch at 21 is left for the next pass.
            store.queue_address_refresh_for_test(&item, 21, 0).unwrap();
            drain(&chain, &store).await;
            let queued = store.queued_heights_for_test(&item).unwrap();
            assert_eq!(queued.iter().map(|row| row.0).collect::<Vec<_>>(), vec![21], "{unknown:?}");
            stored_kind(&store, &item, unknown);
            assert_eq!(*chain.param_reads.lock().unwrap(), vec![7, 20], "one per checkpoint");

            // the root reads again: the Item is indexed at its newest height
            *chain.answer.lock().unwrap() = dns_zone::testing::delegation(&collection);
            dns_zone::testing::end_read_wait(&store);
            drain(&chain, &store).await;
            assert_eq!(store.kind_of(&item).unwrap().as_deref(), Some("dns_domain"));
            let history = store.dns_domain_history(0, "", 10).unwrap();
            assert_eq!(history.iter().map(|row| row.observed_mc_seqno).collect::<Vec<_>>(), [21]);
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
        }
    }

    #[tokio::test]
    async fn an_item_that_cannot_be_read_is_kept_only_if_it_was_never_indexed() {
        let collection = address(0, 0x5a);
        // Never indexed: the newest touch is kept, so the discovery is not lost.
        for unknown in UNKNOWN {
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            let item = queue_unknown_item(&chain, &store, &collection, unknown, 7..=9);
            chain.items.lock().unwrap().remove(&item);
            drain(&chain, &store).await;
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(9, 0)], "{unknown:?}");
            drain(&chain, &store).await;
            assert_eq!(store.queued_heights_for_test(&item).unwrap(), vec![(9, 1)], "{unknown:?}");
            // the Item's own failure is not a failed zone read: nothing waits on it
            assert!(dns_zone::testing::item_status(&store).is_none());
        }
        // Indexed before: consumed, and observed again at its next transaction.
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let store = IndexerStore::open_in_memory().unwrap();
        let item = script_item(&chain, &collection);
        chain.items.lock().unwrap().remove(&item);
        queue_domain(&store, &item, 7);
        store.queue_address_refresh_for_test(&item, 8, 0).unwrap();
        drain(&chain, &store).await;
        assert!(store.queued_heights_for_test(&item).unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_address_not_recognized_as_an_item_keeps_every_queued_height() {
        // Its code cannot be read, so it may yet be a pool, whose heights are
        // folded in one by one: nothing is coalesced and the oldest is retried.
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a)));
        let store = IndexerStore::open_in_memory().unwrap();
        let unknown = address(0, 0x33).to_string();
        for height in 7..=9 {
            store.queue_address_refresh_for_test(&unknown, height, 0).unwrap();
        }
        drain(&chain, &store).await;
        assert_eq!(store.queued_heights_for_test(&unknown).unwrap(), vec![(7, 1), (8, 0), (9, 0)]);
    }

    #[tokio::test]
    async fn a_replay_of_every_height_settles_a_domain_one_height_at_a_time() {
        let collection = address(0, 0x5a);
        for unknown in [None, Some(Unknown::FirstSeen), Some(Unknown::Unclassified)] {
            // the zone cannot be read: the height visited is kept, and so are
            // the heights above it, which a replay still has to observe
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            let item = match unknown {
                Some(unknown) => queue_unknown_item(&chain, &store, &collection, unknown, 7..=9),
                None => {
                    let item = script_item(&chain, &collection);
                    for height in 7..=9 {
                        queue_domain(&store, &item, height);
                    }
                    item
                }
            };
            *chain.answer.lock().unwrap() = dns_zone::testing::RootAnswer::Unreadable;
            drain_with(&chain, &store, true).await;
            assert_eq!(
                store.queued_heights_for_test(&item).unwrap(),
                vec![(7, 1), (8, 0), (9, 0)],
                "{unknown:?}"
            );
            assert_eq!(dns_zone::testing::unread_checkpoints(&store), [7]);

            // no zone at any of them: each height is a verdict of its own, and
            // the replay goes through all three in the one pass
            *chain.param.lock().unwrap() = RootParam::Absent;
            *chain.answer.lock().unwrap() = dns_zone::testing::delegation(&collection);
            dns_zone::testing::end_read_wait(&store);
            drain_with(&chain, &store, true).await;
            assert!(store.queued_heights_for_test(&item).unwrap().is_empty(), "{unknown:?}");
            assert_eq!(chain.param_reads.lock().unwrap()[1..], [7, 8, 9], "{unknown:?}");
            assert!(store.dns_domain_history(0, "", 10).unwrap().is_empty());
        }
    }

    /// An indexed domain with an update queued at `height` that already
    /// failed `attempts` times.
    fn queue_retry(store: &IndexerStore, item: &str, height: u32, attempts: u32) {
        queue_domain(store, item, height);
        let conn_row = store.next_address_refresh(item).unwrap().unwrap();
        for _ in 0..attempts {
            store.defer_address_refresh(&conn_row).unwrap();
        }
    }

    fn name_of(store: &IndexerStore, item: &str) -> serde_json::Value {
        let record = store.get(item).unwrap().expect("a record");
        serde_json::from_str::<serde_json::Value>(&record.dto_json).unwrap()["name"].clone()
    }

    #[tokio::test]
    async fn a_readable_domain_is_read_in_the_first_pass_behind_256_failing_ones() {
        const FAILING: usize = 256;
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let store = IndexerStore::open_in_memory().unwrap();
        // the zone cannot be read at 7 and reads at 8
        *chain.unreadable_through.lock().unwrap() = 7;
        let failing: Vec<String> = (0..FAILING)
            .map(|n| {
                let item = script_item_named(&chain, &collection, &format!("stuck{n:03}"));
                queue_domain(&store, &item, 7);
                item
            })
            .collect();
        let readable = script_item_named(&chain, &collection, "carol");
        queue_domain(&store, &readable, 8);

        // every address can be visited in the pass
        let budget = RefreshBudget { addresses: 300, ..RefreshBudget::production() };
        drain_within(&chain, &store, &budget).await;
        assert_eq!(name_of(&store, &readable), "carol.tos");
        assert!(store.queued_heights_for_test(&readable).unwrap().is_empty());
        // one failed evaluation for all 256, and the readable domain's own
        assert_eq!(*chain.param_reads.lock().unwrap(), vec![7, 8]);
        for item in &failing {
            assert_eq!(store.queued_heights_for_test(item).unwrap(), vec![(7, 1)]);
        }
        // and so it stays in the passes after: nothing but the retry at 7
        for _ in 0..3 {
            dns_zone::testing::end_read_wait(&store);
            drain_within(&chain, &store, &budget).await;
        }
        assert_eq!(*chain.param_reads.lock().unwrap(), vec![7, 8, 7, 7, 7]);
    }

    #[tokio::test]
    async fn a_new_failing_item_every_pass_does_not_delay_a_readable_retry() {
        for unknown in UNKNOWN {
            let collection = address(0, 0x5a);
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            // the zone reads up to 8 and fails from 9 on
            *chain.unreadable_from.lock().unwrap() = 9;
            let readable = script_item_named(&chain, &collection, "carol");
            for pass in 1..=4u32 {
                // A first-seen Item appears at a checkpoint that cannot be
                // read; as a fresh row it is visited before any retry. The
                // readable domain has an update that failed three times.
                let label = format!("fresh{pass}");
                let fresh = script_item_named(&chain, &collection, &label);
                script_item_code(&chain, &fresh);
                if matches!(unknown, Unknown::Unclassified) {
                    record_kind(&store, &fresh, "unclassified");
                }
                store.queue_address_refresh_for_test(&fresh, 8 + pass, 0).unwrap();
                queue_retry(&store, &readable, 3 + pass, 3);

                dns_zone::testing::end_read_wait(&store);
                let before = chain.param_reads.lock().unwrap().len();
                drain(&chain, &store).await;
                // the readable update is observed in this very pass
                assert!(store.queued_heights_for_test(&readable).unwrap().is_empty(), "{pass}");
                let history = store.dns_domain_history(0, "", 10).unwrap();
                assert!(
                    history.iter().any(|row| row.observed_mc_seqno == 3 + pass),
                    "{unknown:?} pass {pass}"
                );
                // every failing checkpoint is asked once, and the readable one
                let mut reads = chain.param_reads.lock().unwrap()[before..].to_vec();
                reads.sort_unstable();
                let mut expected = vec![3 + pass];
                expected.extend(9..=8 + pass);
                assert_eq!(reads, expected, "{unknown:?} pass {pass}");
                // the failing Items stay queued, and none became a domain
                assert_eq!(store.queued_heights_for_test(&fresh).unwrap().len(), 1);
                stored_kind(&store, &fresh, unknown);
            }
        }
    }

    #[tokio::test]
    async fn a_busy_item_at_unreadable_checkpoints_does_not_delay_a_readable_retry() {
        let collection = address(0, 0x5a);
        // an Item never indexed, touched at 9 and 10 and again every pass,
        // against a readable update at 8 that failed once
        for unknown in UNKNOWN {
            let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
            let store = IndexerStore::open_in_memory().unwrap();
            *chain.unreadable_from.lock().unwrap() = 9;
            let readable = script_item_named(&chain, &collection, "carol");
            queue_retry(&store, &readable, 8, 1);
            let busy = queue_unknown_item(&chain, &store, &collection, unknown, 9..=10);
            drain(&chain, &store).await;
            assert!(store.queued_heights_for_test(&readable).unwrap().is_empty(), "{unknown:?}");
            assert_eq!(*chain.param_reads.lock().unwrap(), vec![9, 8], "{unknown:?}");
            assert_eq!(name_of(&store, &readable), "carol.tos");
            // the busy Item keeps its newest touch through every replacement
            for pass in 1..=3u32 {
                store.queue_address_refresh_for_test(&busy, 10 + pass, 0).unwrap();
                dns_zone::testing::end_read_wait(&store);
                drain(&chain, &store).await;
            }
            let queued = store.queued_heights_for_test(&busy).unwrap();
            assert_eq!(queued.iter().map(|row| row.0).collect::<Vec<_>>(), vec![13]);
        }

        // an indexed domain whose queued update at 9 failed twice, touched
        // again every pass, against a readable update at 8 that failed three
        // times: the queue's own order puts the busy domain first every pass
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let store = IndexerStore::open_in_memory().unwrap();
        *chain.unreadable_from.lock().unwrap() = 9;
        let busy = script_item(&chain, &collection);
        let readable = script_item_named(&chain, &collection, "carol");
        queue_retry(&store, &busy, 9, 2);
        queue_retry(&store, &readable, 8, 3);
        drain(&chain, &store).await;
        assert!(store.queued_heights_for_test(&readable).unwrap().is_empty());
        assert_eq!(*chain.param_reads.lock().unwrap(), vec![9, 8]);
        assert_eq!(name_of(&store, &readable), "carol.tos");
        assert_eq!(store.queued_heights_for_test(&busy).unwrap(), vec![(9, 3)]);
    }

    #[tokio::test]
    async fn failed_evaluations_are_bounded_by_checkpoints_and_by_the_work_budget() {
        const STUCK: u32 = 20;
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        let store = IndexerStore::open_in_memory().unwrap();
        *chain.unreadable_from.lock().unwrap() = 10;
        // twenty checkpoints that cannot be read, two domains at each, and
        // one readable domain last in the queue's order by far
        for n in 0..STUCK {
            for twin in ["a", "b"] {
                let item = script_item_named(&chain, &collection, &format!("stuck{n:02}{twin}"));
                queue_domain(&store, &item, 10 + n);
            }
        }
        let readable = script_item_named(&chain, &collection, "carol");
        queue_retry(&store, &readable, 8, 50);
        let reads = || chain.param_reads.lock().unwrap().clone();
        let wide = RefreshBudget { addresses: 100, ..RefreshBudget::production() };

        // a pass with room for everything: one evaluation per checkpoint
        drain_within(&chain, &store, &wide).await;
        let mut expected: Vec<u32> = (10..10 + STUCK).collect();
        expected.push(8);
        assert_eq!(reads(), expected);
        assert!(store.queued_heights_for_test(&readable).unwrap().is_empty());
        // within the interval: none at all, pass after pass
        drain_within(&chain, &store, &wide).await;
        drain_within(&chain, &store, &wide).await;
        assert_eq!(reads().len(), STUCK as usize + 1);
        // after it: one per checkpoint again
        dns_zone::testing::end_read_wait(&store);
        drain_within(&chain, &store, &wide).await;
        assert_eq!(reads().len(), 2 * STUCK as usize + 1);

        // A pass allowed five observations cannot evaluate more than five
        // times. These five are at three checkpoints (both domains at 10 and
        // at 11, one at 12), so it evaluates three times.
        dns_zone::testing::end_read_wait(&store);
        let narrow = RefreshBudget { addresses: 100, work: 5, ..RefreshBudget::production() };
        drain_within(&chain, &store, &narrow).await;
        assert_eq!(reads()[2 * STUCK as usize + 1..], [10, 11, 12]);

        // With one domain per checkpoint the work budget is the bound itself.
        let store = IndexerStore::open_in_memory().unwrap();
        for n in 0..STUCK {
            let item = script_item_named(&chain, &collection, &format!("stuck{n:02}a"));
            queue_domain(&store, &item, 10 + n);
        }
        let before = reads().len();
        drain_within(&chain, &store, &narrow).await;
        assert_eq!(reads()[before..], [10, 11, 12, 13, 14]);
    }

    #[tokio::test]
    async fn a_remembered_failure_survives_a_restart_and_an_old_turns_row_does_not() {
        let collection = address(0, 0x5a);
        let chain = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &collection));
        *chain.unreadable_through.lock().unwrap() = 7;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("indexer.db");
        let stuck = script_item(&chain, &collection);
        let readable = script_item_named(&chain, &collection, "carol");
        {
            let store = IndexerStore::open(&path).unwrap();
            queue_domain(&store, &stuck, 7);
            drain(&chain, &store).await;
            assert_eq!(*chain.param_reads.lock().unwrap(), vec![7]);
            // what a build with the ordering of Item reads left behind: a line
            // of addresses the readable domain is not in, and a turn under way
            let turns = serde_json::json!({"turn": stuck, "waiting": [stuck, "0:00"]}).to_string();
            store.set_meta_for_test("dns_zone_item_turns", &turns).unwrap();
            queue_domain(&store, &readable, 8);
        }

        let store = IndexerStore::open(&path).unwrap();
        assert_eq!(store.meta_for_test("dns_zone_item_turns").unwrap(), None);
        // the failure at 7 is still being waited out, the queue is as it was,
        // and the readable domain is read at once
        drain(&chain, &store).await;
        assert_eq!(*chain.param_reads.lock().unwrap(), vec![7, 8]);
        assert_eq!(store.queued_heights_for_test(&stuck).unwrap(), vec![(7, 2)]);
        assert_eq!(name_of(&store, &readable), "carol.tos");
        // and once the interval is over the checkpoint is asked again
        dns_zone::testing::end_read_wait(&store);
        drain(&chain, &store).await;
        assert_eq!(*chain.param_reads.lock().unwrap(), vec![7, 8, 7]);
    }
}
