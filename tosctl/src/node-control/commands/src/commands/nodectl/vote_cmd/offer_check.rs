// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! `tosctl vote offer check`: whether a proposal sets configuration parameter 46 to a validator
//! registry that every node of this release accepts.
//!
//! It reads only: no wallet, no key, no message. Everything but the clock comes from one
//! masterchain block. What cannot be read counts as a failed check, and every check is shown,
//! also after one has failed.
use super::{decode_exact_value, offer_detail, operator_control_client, parse_proposal_hash};
use crate::commands::nodectl::output_format::OutputFormat;
use anyhow::{Context, anyhow, ensure};
use chain_block::{
    BlockIdExt, Cell, ConfigParamEnum, MsgAddressInt, ShardIdent, UInt256, read_single_root_boc,
};
use chain_rpc_client::v2::{client_json_rpc::ClientJsonRpc, data_models::AccountState};
use common::{
    app_config::AppConfig,
    chain_utils::display_tos,
    time_format::{format_ts, now},
};
use contracts::{
    ChainProvider, ConfigProposal, DefaultChainProvider,
    chain_provider::MasterchainCheckpoint,
    config_contract::messages::proposal::proposal_cell,
    validator_registry::{CODE_HASH, known_deployments, registry_salt},
};
use std::{fmt::Write, future::Future, path::Path, sync::Arc};

const PARAMETER: u32 = chain_block::VALIDATOR_REGISTRY_CONFIG_PARAM;
/// Pays the rent of a full registry for at least half a year.
const LEAST_BALANCE: u64 = 50_000_000_000;
/// An older block says nothing about the present state of the account, in seconds.
const OLDEST_BLOCK: u64 = 600;
const NOT_CHECKED: &str = "The block, the account, the global_id and the present value are taken \
    on the word of the endpoints in `chain_rpc` of the configuration, and the proposal on that of \
    the node's control server. Both have to be your own node, never a public one. This command \
    cannot see which release the validators run. Before voting, run `show-registry` in the console \
    of every node: a release that does not know parameter 46 does not know that command either, \
    and stops validating once the parameter is set.";

#[derive(clap::Args, Clone)]
#[command(
    about = "Check a proposal for the validator registry (ConfigParam 46) before voting on it",
    long_about = "Check a proposal for the validator registry (ConfigParam 46) before voting on \
        it.\n\n\
        Succeeds only if every check passes: the parameter and its value, the address and the \
        contract there, its balance, the network, and the value the proposal replaces. Repeat it \
        before every vote, because the state of the contract can change. It sends nothing and \
        needs no wallet."
)]
pub struct VoteOfferCheckCmd {
    #[arg(long, help = "Proposal hash (hex)")]
    hash: String,
    /// The network's global_id, from the release notes or the announcement of the network. Do not
    /// take it from the node that is asked
    #[arg(long, allow_hyphen_values = true)]
    global_id: i32,
    /// Output format: table or json
    #[arg(short, long, default_value = "table")]
    format: OutputFormat,
}

impl VoteOfferCheckCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let hash = parse_proposal_hash(&self.hash)?;
        let config = AppConfig::load(Path::new(config_path))?;
        let endpoints = config.chain_rpc.resolved_endpoints();
        let rpc = ClientJsonRpc::connect_many(endpoints, config.chain_rpc.api_key.clone())?;
        let chain = DefaultChainProvider::new(Arc::new(rpc));
        let reading = read(&chain, now, |block| async {
            let mut client = operator_control_client(&config, None).await?;
            offer_detail(&mut client, hash, Some(block)).await
        })
        .await?;
        let report = judge(hash, self.global_id, &reading)?;
        print!("{}", report.render(self.format == OutputFormat::Json)?);
        report.result()
    }
}

/// What was read, each part with the reason if it could not be.
struct Reading {
    /// The local time after everything was read. What runs out during slow reads has run out.
    now: u64,
    block_seqno: Option<u32>,
    block_time: anyhow::Result<u64>,
    proposal: anyhow::Result<Option<ConfigProposal>>,
    global_id: anyhow::Result<i32>,
    /// The hash of the value that parameter 46 has now.
    current: anyhow::Result<Option<[u8; 32]>>,
    /// The account of [`Target`].
    account: anyhow::Result<Account>,
}

struct Account {
    state: AccountState,
    balance: u64,
    code_hash: anyhow::Result<[u8; 32]>,
    data: anyhow::Result<Cell>,
}

/// The deployment that the checks of the account are about.
struct Target {
    salt: u32,
    address: MsgAddressInt,
    /// Whether the proposal names it. Else it is the newest one that this release knows.
    named: bool,
}

/// The address in the proposal's value.
fn proposed_address(proposal: &anyhow::Result<Option<ConfigProposal>>) -> anyhow::Result<UInt256> {
    let proposal = match proposal {
        Ok(Some(proposal)) => proposal,
        _ => anyhow::bail!("not checked: there is no proposal to look at"),
    };
    let id = proposal.param.id;
    ensure!(u32::try_from(id) == Ok(PARAMETER), "not checked: the proposal is for parameter {id}");
    let value = proposal.param.cell.as_ref().context("the proposal removes the parameter")?;
    match decode_exact_value(PARAMETER, value)? {
        ConfigParamEnum::ConfigParam46(registry) => Ok(registry.contract_address),
        other => anyhow::bail!("the value is not an address: {other:?}"),
    }
}

fn target(proposal: &anyhow::Result<Option<ConfigProposal>>) -> anyhow::Result<Target> {
    let named = proposed_address(proposal).ok();
    let mut newest = None;
    for (salt, address) in known_deployments()? {
        if named.as_ref().is_some_and(|id| address.address().get_bytestring(0) == id.as_slice()) {
            return Ok(Target { salt, address, named: true });
        }
        newest = Some(Target { salt, address, named: false });
    }
    newest.context("this release knows no validator registry")
}

/// Reads everything at the newest masterchain block. The node is asked for the proposal at the
/// same block, so an endpoint of another network than the node's is noticed.
async fn read<F, A>(
    chain: &dyn ChainProvider,
    clock: impl FnOnce() -> u64,
    ask_node: F,
) -> anyhow::Result<Reading>
where
    F: FnOnce(BlockIdExt) -> A,
    A: Future<Output = anyhow::Result<Option<ConfigProposal>>>,
{
    let head = async {
        let last = chain.get_masterchain_info().await?.last;
        ensure!(last.workchain == -1, "the masterchain head is not a masterchain block");
        let hash = |bytes: &[u8]| -> anyhow::Result<UInt256> {
            Ok(<[u8; 32]>::try_from(bytes).context("a block hash is not 32 bytes long")?.into())
        };
        let block = BlockIdExt::with_params(
            ShardIdent::masterchain(),
            last.seqno,
            hash(&last.root_hash)?,
            hash(&last.file_hash)?,
        );
        Ok::<_, anyhow::Error>((last, block))
    };
    let (last, block) = match head.await {
        Ok(head) => head,
        Err(error) => {
            let why = || anyhow!("the newest masterchain block cannot be read: {error:#}");
            return Ok(Reading {
                now: clock(),
                block_seqno: None,
                block_time: Err(why()),
                proposal: Err(why()),
                global_id: Err(why()),
                current: Err(why()),
                account: Err(why()),
            });
        }
    };
    let checkpoint = MasterchainCheckpoint {
        seqno: last.seqno,
        root_hash: hex::encode(&last.root_hash),
        file_hash: hex::encode(&last.file_hash),
    };
    let proposal = ask_node(block).await.with_context(|| {
        format!("asked at block {}; if the node has just not reached it, repeat", last.seqno)
    });
    let target = target(&proposal)?;
    let global_id = match chain.get_config_param_at_unverified(19, &checkpoint).await {
        Ok(ConfigParamEnum::ConfigParam19(id)) => Ok(id as i32),
        Ok(other) => Err(anyhow!("parameter 19 is not a global_id: {other:?}")),
        Err(error) => Err(error),
    };
    let account = chain.get_address_info_at_unverified(&target.address, &checkpoint).await;
    let account = account.map(|account| Account {
        state: account.state,
        balance: account.balance,
        code_hash: root(account.code, "code").map(|code| *code.repr_hash().as_array()),
        data: root(account.data, "data"),
    });
    let current = chain.get_optional_config_param_cell_at_unverified(PARAMETER, &checkpoint).await;
    let block_time = chain.get_exact_block_timestamp(&last).await.map(u64::from);
    Ok(Reading {
        now: clock(),
        block_time,
        proposal,
        global_id,
        current: current.map(|cell| cell.map(|cell| *cell.repr_hash().as_array())),
        account,
        block_seqno: Some(last.seqno),
    })
}

fn root(boc: Option<Vec<u8>>, what: &str) -> anyhow::Result<Cell> {
    let boc = boc.filter(|boc| !boc.is_empty()).with_context(|| format!("there is no {what}"))?;
    read_single_root_boc(&boc).with_context(|| format!("the {what} cannot be read"))
}

/// One line of the report. `detail` says what was found, or why the check failed.
#[derive(Debug, serde::Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

#[derive(serde::Serialize)]
struct Report {
    ok: bool,
    proposal_hash: String,
    param_id: Option<i32>,
    block_seqno: Option<u32>,
    /// Computed by this command from the code it knows, never taken from the proposal.
    registry_address: String,
    registry_salt: u32,
    checks: Vec<Check>,
    not_checked: &'static str,
}

fn judge(hash: [u8; 32], expected_global_id: i32, read: &Reading) -> anyhow::Result<Report> {
    let target = target(&read.proposal)?;
    let mut checks = Vec::new();
    let mut check = |name, found: anyhow::Result<String>| {
        checks.push(match found {
            Ok(detail) => Check { name, ok: true, detail },
            Err(error) => Check { name, ok: false, detail: format!("{error:#}") },
        });
    };
    // One reading is behind several checks, and each of them states why it could not be made.
    let proposal = || match &read.proposal {
        Ok(Some(proposal)) => Ok(proposal),
        Ok(None) => Err(anyhow!("the configuration contract holds no such proposal")),
        Err(error) => Err(anyhow!("the proposal cannot be read: {error:#}")),
    };
    let account = || match &read.account {
        Ok(account) => Ok(account),
        Err(error) => Err(anyhow!("the account cannot be read: {error:#}")),
    };
    let block_time = || match &read.block_time {
        Ok(time) => Ok(*time),
        Err(error) => Err(anyhow!("the time of the block cannot be read: {error:#}")),
    };

    check("block", block_time().and_then(|time| fresh_block(time, read.now)));
    check("proposal", proposal().and_then(|proposal| same_content(proposal, hash)));
    check(
        "not_expired",
        proposal().and_then(|proposal| {
            let expires = u64::from(proposal.expires);
            let shown = format_ts(expires);
            ensure!(expires > read.now.max(block_time()?), "the proposal expired at {shown}");
            Ok(format!("open until {shown}"))
        }),
    );
    check(
        "parameter",
        proposal().and_then(|proposal| {
            let id = proposal.param.id;
            ensure!(
                u32::try_from(id) == Ok(PARAMETER),
                "the proposal is for parameter {id}; this command checks only parameter \
                 {PARAMETER} and says nothing about any other"
            );
            Ok(format!("the proposal is for parameter {id}"))
        }),
    );
    check(
        "not_critical",
        proposal().and_then(|proposal| {
            ensure!(!proposal.is_critical, "the proposal is critical; parameter 46 needs none");
            Ok("an ordinary proposal".to_owned())
        }),
    );
    let named = proposed_address(&read.proposal);
    check(
        "value",
        named
            .as_ref()
            .map(|_| "exactly one address in the known form".to_owned())
            .map_err(|error| anyhow!("{error:#}")),
    );
    check(
        "address",
        named.and_then(|named| {
            ensure!(
                named != UInt256::default(),
                "the value is the zero address, which nodes treat like no registry"
            );
            ensure!(
                target.named,
                "the value names -1:{}, which is not a registry that this release computes",
                hex::encode(named.as_slice())
            );
            Ok(format!("the computed address of salt {}", target.salt))
        }),
    );
    check(
        "account_active",
        account().and_then(|account| {
            ensure!(
                account.state == AccountState::Active,
                "{} is not active but {}; the contract has to be deployed first",
                target.address,
                account.state
            );
            Ok("the account is active".to_owned())
        }),
    );
    check(
        "account_code",
        account().and_then(|account| {
            let hash = account.code_hash.as_ref().map_err(|error| anyhow!("{error:#}"))?;
            ensure!(
                hash == &CODE_HASH,
                "the code is not that of the validator registry; its hash is {}",
                hex::encode(hash)
            );
            Ok("the code is that of the validator registry".to_owned())
        }),
    );
    check(
        "account_data",
        account().and_then(|account| {
            let data = account.data.as_ref().map_err(|error| anyhow!("{error:#}"))?;
            let salt = registry_salt(data.clone())?;
            ensure!(salt == target.salt, "the data has salt {salt}, not {}", target.salt);
            Ok(format!("a table of the known version with salt {salt}"))
        }),
    );
    check(
        "balance",
        account().and_then(|account| {
            let (has, least) = (display_tos(account.balance), display_tos(LEAST_BALANCE));
            // The rounded amount alone can read 50 when a little is missing.
            ensure!(
                account.balance >= LEAST_BALANCE,
                "{has} TOS ({} nanoTOS), less than {least} TOS",
                account.balance
            );
            Ok(format!("{has} TOS, at least {least} TOS"))
        }),
    );
    check(
        "global_id",
        match &read.global_id {
            Ok(id) if *id == expected_global_id => Ok(format!("network {id}")),
            Ok(id) => Err(anyhow!("this is network {id}, not {expected_global_id}")),
            Err(error) => Err(anyhow!("the global_id cannot be read: {error:#}")),
        },
    );
    check(
        "replaced_value",
        proposal().and_then(|proposal| {
            let Some(bound) = proposal.param.hash else {
                return Ok("the proposal is not bound to a present value".to_owned());
            };
            let current = match &read.current {
                // The contract takes zero for a parameter that is absent.
                Ok(current) => current.unwrap_or_default(),
                Err(error) => anyhow::bail!("the present value cannot be read: {error:#}"),
            };
            ensure!(
                bound == current,
                "the proposal replaces the value with hash {}, but the present one has {}; it \
                 would win without any effect",
                hex::encode(bound),
                hex::encode(current)
            );
            Ok("the proposal is bound to the present value".to_owned())
        }),
    );
    Ok(Report {
        ok: checks.iter().all(|check| check.ok),
        proposal_hash: hex::encode(hash),
        param_id: proposal().ok().map(|proposal| proposal.param.id),
        block_seqno: read.block_seqno,
        registry_address: target.address.to_string(),
        registry_salt: target.salt,
        checks,
        not_checked: NOT_CHECKED,
    })
}

fn fresh_block(time: u64, now: u64) -> anyhow::Result<String> {
    let shown = format_ts(time);
    ensure!(
        now.saturating_sub(time) <= OLDEST_BLOCK,
        "the newest block is from {shown}, more than {OLDEST_BLOCK} s ago by the clock of this \
         machine; the node may be behind"
    );
    Ok(format!("read at a block from {shown}"))
}

/// The hash that a validator signs covers the parameter, the value and what it replaces. So the
/// proposal that is looked at here is the one that is voted for.
fn same_content(proposal: &ConfigProposal, hash: [u8; 32]) -> anyhow::Result<String> {
    let param = &proposal.param;
    let content = proposal_cell(param.id, param.cell.clone(), param.hash)?.repr_hash();
    ensure!(
        content.as_array() == &hash,
        "the content that the node gave has another hash: {}",
        hex::encode(content.as_slice())
    );
    Ok("the content has the hash that is voted for".to_owned())
}

impl Report {
    fn render(&self, json: bool) -> anyhow::Result<String> {
        use colored::Colorize;
        if json {
            return Ok(format!("{}\n", serde_json::to_string_pretty(self)?));
        }
        let mut out = String::new();
        writeln!(out, "\n{} {}", "Proposal".bold(), self.proposal_hash)?;
        let block = self.block_seqno.map_or("not read".to_owned(), |seqno| seqno.to_string());
        writeln!(out, "  {:<18} {block}", "Masterchain block:")?;
        writeln!(out, "  {:<18} {}", "Computed address:", self.registry_address)?;
        writeln!(out, "  {:<18} {}\n", "Salt:", self.registry_salt)?;
        for check in &self.checks {
            let mark = if check.ok { "ok    ".green() } else { "FAILED".red().bold() };
            writeln!(out, "  {mark} {:<15} {}", check.name, check.detail)?;
        }
        writeln!(out, "\n{}\n", self.not_checked)?;
        Ok(out)
    }

    /// Only a proposal that passes every check is a success.
    fn result(&self) -> anyhow::Result<()> {
        let failed: Vec<_> =
            self.checks.iter().filter(|check| !check.ok).map(|check| check.name).collect();
        ensure!(self.ok && failed.is_empty(), "do not vote: failed checks: {}", failed.join(", "));
        Ok(())
    }
}

#[cfg(test)]
#[path = "offer_check_tests.rs"]
mod tests;
