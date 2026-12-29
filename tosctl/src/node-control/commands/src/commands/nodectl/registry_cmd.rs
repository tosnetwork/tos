// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! `tosctl registry`: the operator's own address in the validator registry.
//!
//! One run sends at most one message and never repeats it. What became of it is read from the
//! chain; when that is not possible, the next run looks at the old message first, because it
//! could still arrive and undo the new one. Two runs for one account exclude each other.
mod live;
#[cfg(test)]
mod tests;

use super::config_wallet_cmd::resolve_pool_address;
use anyhow::{Context, ensure};
use chain_block::{Cell, MsgAddressInt, TrComputePhase, Transaction, TransactionDescr};
use common::{
    app_config::{AppConfig, PoolConfig},
    chain_utils::display_tos,
};
use contracts::{
    WalletContract,
    validator_registry::{
        RegistryRow, known_registry, refusal, registration_body, registry_data, registry_row,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    net::SocketAddrV4,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// The most a registration may carry. The contract asks for about a quarter of it at the
/// genesis prices and returns the rest.
const MAX_VALUE: u64 = 1_000_000_000;
/// Together with the pauses this is longer than a message lives.
const POLLS: usize = 100;
/// Transactions of one account that are searched for a message.
const HISTORY_PAGES: usize = 32;

#[derive(clap::Args, Clone)]
#[command(about = "Register this validator's address")]
pub struct RegistryCmd {
    #[arg(
        short = 'c',
        long = "config",
        help = "Path to the configuration file",
        default_value = "tosctl-config.json",
        env = "CONFIG_PATH",
        global = true
    )]
    config: String,
    #[command(subcommand)]
    action: RegistryAction,
}

#[derive(clap::Subcommand, Clone)]
pub enum RegistryAction {
    /// Set or clear the address other validators reach this node at
    SetAddress(SetAddressCmd),
}

#[derive(clap::Args, Clone)]
#[command(group(clap::ArgGroup::new("what").required(true).args(["address", "clear"])))]
pub struct SetAddressCmd {
    /// Node whose binding names the wallet and the pool
    #[arg(short = 'n', long = "node")]
    node: String,
    /// Public IPv4 address and QUIC port, as <ip>:<port>
    #[arg(long)]
    address: Option<SocketAddrV4>,
    /// Remove the address and keep the right to set one again
    #[arg(long)]
    clear: bool,
    /// Do not ask before sending
    #[arg(long)]
    yes: bool,
    /// Give up on an earlier message whose result cannot be read any more. Always asks
    #[arg(long, conflicts_with = "yes")]
    forget_earlier: bool,
}

impl RegistryCmd {
    pub async fn run(&self) -> anyhow::Result<()> {
        let RegistryAction::SetAddress(cmd) = &self.action;
        let path = Path::new(&self.config);
        let (chain, account) = live::LiveChain::open(path, &cmd.node).await?;
        let order =
            Order { address: cmd.address, yes: cmd.yes, forget_earlier: cmd.forget_earlier };
        // One name for one file, so that two paths to it do not have two records.
        let config = std::fs::canonicalize(path)?;
        let outcome = set_address(&chain, &account, &order, &config, &mut live::Terminal).await?;
        outcome.report()
    }
}

/// Whose row it is and who writes it. Both come from the local configuration, never from an
/// answer of the node or the chain.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Account {
    validator_id: MsgAddressInt,
    wallet: MsgAddressInt,
}

impl Account {
    fn from_config(config: &AppConfig, node: &str, wallet: MsgAddressInt) -> anyhow::Result<Self> {
        let binding = config
            .bindings
            .get(node)
            .with_context(|| format!("node '{node}' has no binding; see `tosctl config bind`"))?;
        let validator_id = match &binding.pool {
            None => wallet.clone(),
            Some(name) => {
                let pool = config
                    .pools
                    .get(name)
                    .with_context(|| format!("pool '{name}' is not configured"))?;
                ensure!(
                    matches!(pool, PoolConfig::SNP { .. }),
                    "pool '{name}' is not a single-nominator pool; other pools cannot authorize \
                     an operator in the validator registry"
                );
                resolve_pool_address(pool, &wallet)?
            }
        };
        for account in [&wallet, &validator_id] {
            ensure!(account.workchain_id() == -1, "{account} is not on the masterchain");
        }
        Ok(Self { validator_id, wallet })
    }

    fn wallet_id(&self) -> Vec<u8> {
        self.wallet.address().get_bytestring(0)
    }
}

struct Order {
    /// Empty to clear the row.
    address: Option<SocketAddrV4>,
    yes: bool,
    forget_earlier: bool,
}

/// A transaction as far as following a message needs it.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Step {
    position: Position,
    previous: Position,
    inbound: Option<[u8; 32]>,
    outbound: Vec<[u8; 32]>,
    /// The exit code when it failed.
    failure: Option<i32>,
}

/// Where a transaction is in the history of its account.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Position {
    lt: u64,
    hash: [u8; 32],
}

/// An account at one block.
#[derive(Clone, Debug)]
struct AccountView {
    active: bool,
    code: Vec<u8>,
    data: Vec<u8>,
    last: Position,
}

/// The wallet at one block.
#[derive(Clone, Copy, Debug)]
struct WalletView {
    seqno: u32,
    balance: u64,
    /// The time of the block, not of this machine.
    time: u64,
    last_lt: u64,
}

struct Signed {
    boc: Vec<u8>,
    hash: [u8; 32],
}

/// The one message of an order.
#[derive(Clone, Debug)]
struct Payment {
    destination: MsgAddressInt,
    value: u64,
    body: Cell,
    seqno: u32,
    valid_until: u32,
}

#[async_trait::async_trait]
trait RegistryChain: Sync {
    async fn network_id(&self) -> anyhow::Result<i32>;
    /// Configuration parameter 46, empty when it is absent.
    async fn named_registry(&self) -> anyhow::Result<Option<[u8; 32]>>;
    async fn account(&self, address: &MsgAddressInt) -> anyhow::Result<AccountView>;
    async fn wallet(&self, address: &MsgAddressInt) -> anyhow::Result<WalletView>;
    /// The contract's own price of a message, with or without a sweep of old rows.
    async fn min_value(&self, registry: &MsgAddressInt, sweep: bool) -> anyhow::Result<u64>;
    /// Transactions from `from` on, the newest first.
    async fn history(&self, address: &MsgAddressInt, from: &Position) -> anyhow::Result<Vec<Step>>;
    /// The accounts that have staked in the open election; empty when none is open.
    async fn open_election(&self) -> anyhow::Result<Option<Vec<Vec<u8>>>>;
    /// The one QUIC address the node itself advertises.
    async fn advertised(&self) -> anyhow::Result<Option<SocketAddrV4>>;
    /// What the wallet needs beside the value.
    async fn wallet_fees(&self, body: &Cell) -> anyhow::Result<u128>;
    async fn sign(&self, payment: &Payment) -> anyhow::Result<Signed>;
    async fn send(&self, signed: &Signed) -> anyhow::Result<()>;
    async fn pause(&self);
}

trait Ui: Send {
    fn show(&mut self, line: &str);
    fn confirm(&mut self, question: &str) -> anyhow::Result<bool>;
}

/// A message that was handed to the network, written down before it is sent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    wallet: String,
    registry: String,
    address: Option<SocketAddrV4>,
    seqno: u32,
    valid_until: u32,
    message_hash: String,
    /// The wallet's last transaction before it.
    after_lt: u64,
    /// Whether its fate is known.
    settled: bool,
}

/// The last attempt for one staking account, in a file beside the configuration.
#[derive(Debug)]
struct Journal {
    path: PathBuf,
    /// Held for as long as this value lives. The system releases it when the process ends.
    _lock: File,
}

impl Journal {
    /// Opens the record and keeps every other run for this account out. Without that, a second
    /// run could read the record before the first one writes it, and pay as well.
    fn open(config: &Path, validator_id: &MsgAddressInt) -> anyhow::Result<Self> {
        let id = hex::encode(validator_id.address().get_bytestring(0));
        let name = config.file_name().context("the configuration path names no file")?;
        let beside = |suffix: &str| {
            let mut file = name.to_os_string();
            file.push(format!(".registry-{id}.{suffix}"));
            config.with_file_name(file)
        };
        let path = beside("json");
        secrets_vault::private_file::prepare_parent(&path)?;
        let lock_path = beside("lock");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .with_context(|| format!("cannot open the lock file {}", lock_path.display()))?;
        fs2::FileExt::try_lock_exclusive(&lock).with_context(|| {
            format!(
                "another run of this command for {validator_id} is not finished; nothing is sent. \
                 Wait for its result"
            )
        })?;
        Ok(Self { path, _lock: lock })
    }

    fn load(&self) -> anyhow::Result<Option<Attempt>> {
        if !self.path.try_exists()? {
            return Ok(None);
        }
        let text = secrets_vault::private_file::read_regular(&self.path)?;
        serde_json::from_str(&text).map(Some).with_context(|| {
            format!(
                "{} is damaged, so an earlier message may be forgotten. Compare the last \
                     messages of the wallet with the registry in an explorer, then move the file \
                     away",
                self.path.display()
            )
        })
    }

    fn save(&self, attempt: &Attempt) -> anyhow::Result<()> {
        let text = serde_json::to_vec_pretty(attempt)?;
        secrets_vault::private_file::write_private_atomic(&self.path, &text)
            .with_context(|| format!("cannot write {}", self.path.display()))
    }
}

/// What the chain shows about a message.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Fate {
    /// The wallet can still take it.
    Waiting,
    /// The wallet has sent it on, and the registry has not shown it yet.
    OnTheWay,
    Executed,
    Refused(i32),
    NotSent(&'static str),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Outcome {
    NothingToDo,
    Cancelled,
    Done,
    Refused(i32),
    NotSent(&'static str),
    Unknown(String),
}

impl Outcome {
    fn report(&self) -> anyhow::Result<()> {
        match self {
            Self::NothingToDo => println!("Nothing to do: the registry already holds this."),
            Self::Cancelled => println!("Cancelled: nothing was sent."),
            Self::Done => println!("Done: the registry holds the new entry."),
            Self::Refused(code) => {
                anyhow::bail!("refused by the registry with code {code}: {}", refusal(*code))
            }
            Self::NotSent(why) => anyhow::bail!("not sent: {why}. Nothing was changed"),
            Self::Unknown(why) => anyhow::bail!(
                "unknown: {why}. The message may still take effect. Run the same command again \
                 later, with the same address"
            ),
        }
        Ok(())
    }
}

/// The transaction that `matches`, going back from the newest one, which is not older than
/// `at_least`, down to `after_lt`.
async fn find(
    chain: &dyn RegistryChain,
    address: &MsgAddressInt,
    after_lt: u64,
    at_least: u64,
    matches: impl Fn(&Step) -> bool + Send,
) -> anyhow::Result<Option<Step>> {
    let mut next = chain.account(address).await?.last;
    // An older state would hide the transaction, and the search would miss it in silence.
    ensure!(next.lt >= at_least, "an older state of {address} was read than before");
    for _ in 0..HISTORY_PAGES {
        if next.lt <= after_lt {
            return Ok(None);
        }
        let page = chain.history(address, &next).await?;
        ensure!(!page.is_empty(), "the history of {address} is not available");
        for step in page {
            // An answer with a gap could hide the transaction that is looked for.
            ensure!(step.position == next, "the history of {address} is not complete");
            if matches(&step) {
                return Ok(Some(step));
            }
            next = step.previous;
            if next.lt <= after_lt {
                return Ok(None);
            }
        }
    }
    anyhow::bail!("the history of {address} is too long to search")
}

async fn fate(chain: &dyn RegistryChain, attempt: &Attempt) -> anyhow::Result<Fate> {
    let address = attempt.wallet.parse::<MsgAddressInt>()?;
    let wallet = chain.wallet(&address).await?;
    ensure!(
        wallet.seqno >= attempt.seqno,
        "the wallet has a lower sequence number than before; this may be an old state"
    );
    if wallet.seqno == attempt.seqno {
        // Both are of the same block, so the wallet has refused the message from here on.
        let expired = wallet.time > u64::from(attempt.valid_until);
        return Ok(if expired {
            Fate::NotSent("the message expired before a validator took it")
        } else {
            Fate::Waiting
        });
    }
    let hash = &attempt.message_hash;
    let sent = find(chain, &address, attempt.after_lt, wallet.last_lt, |step| {
        step.inbound.is_some_and(|inbound| hex::encode(inbound) == *hash)
    })
    .await?;
    let Some(sent) = sent else {
        return Ok(Fate::NotSent(
            "the wallet used its sequence number for another message, for example a stake",
        ));
    };
    // The wallet skips a transfer it cannot pay for, and goes on.
    let Some(order) = sent.outbound.first().copied() else {
        return Ok(Fate::NotSent("the wallet accepted the message but did not pay for it"));
    };
    let registry = attempt.registry.parse::<MsgAddressInt>()?;
    let received =
        find(chain, &registry, sent.position.lt, 0, |step| step.inbound == Some(order)).await?;
    Ok(match received {
        None => Fate::OnTheWay,
        Some(Step { failure: None, .. }) => Fate::Executed,
        Some(Step { failure: Some(code), .. }) => Fate::Refused(code),
    })
}

/// An earlier message that could still arrive would undo what this run writes. Its result comes
/// from the chain; no length of time stands for it, because what the wallet has sent on has no
/// expiry. Returns whether this run may go on.
async fn settle_earlier(
    chain: &dyn RegistryChain,
    account: &Account,
    order: &Order,
    journal: &Journal,
    ui: &mut dyn Ui,
) -> anyhow::Result<bool> {
    let Some(mut attempt) = journal.load()? else {
        return Ok(true);
    };
    if attempt.settled {
        return Ok(true);
    }
    let undecided = "an earlier message of this command may still take effect, and its result \
                     cannot be read; nothing is sent";
    let now = chain.wallet(&account.wallet).await.context(undecided)?.time;
    let (reason, waiting) = match fate(chain, &attempt).await {
        Ok(Fate::Executed | Fate::Refused(_) | Fate::NotSent(_)) => {
            attempt.settled = true;
            journal.save(&attempt)?;
            return Ok(true);
        }
        Ok(Fate::Waiting) => ("the wallet can still take it".to_owned(), true),
        Ok(Fate::OnTheWay) => {
            ("the wallet has sent it, and the registry does not show it yet".to_owned(), false)
        }
        Err(error) => (format!("{error:#}"), false),
    };
    let valid_until = u64::from(attempt.valid_until);
    if waiting || now <= valid_until {
        anyhow::bail!(
            "an earlier message of this command may still take effect: {reason}. Nothing is \
             sent. Repeat the command in {} seconds",
            valid_until.saturating_sub(now).saturating_add(1)
        );
    }
    let earlier = format!(
        "address {}, wallet {}, sequence number {}, expired at {valid_until} (Unix time), \
         message {}",
        shown(attempt.address),
        attempt.wallet,
        attempt.seqno,
        attempt.message_hash
    );
    if !order.forget_earlier {
        anyhow::bail!(
            "the result of an earlier message is unknown: {reason}. Nothing is sent, because it \
             may still take effect ({earlier}). Repeat the command in a minute. If the result \
             stays unknown, for example because the node no longer keeps that history, look the \
             message up in an explorer. When it has reached the registry {}, or cannot reach it \
             any more, repeat the command with --forget-earlier",
            attempt.registry
        );
    }
    ui.show(&format!("earlier message: {earlier}"));
    ui.show(&format!("its result is unknown: {reason}"));
    ui.show("If it still arrives, it replaces the address that this command sets now.");
    if !ui.confirm("Have you seen in an explorer that it cannot arrive any more?")? {
        return Ok(false);
    }
    attempt.settled = true;
    journal.save(&attempt)?;
    Ok(true)
}

async fn read_row(
    chain: &dyn RegistryChain,
    registry: &MsgAddressInt,
    validator_id: &MsgAddressInt,
) -> anyhow::Result<Option<RegistryRow>> {
    let view = chain.account(registry).await?;
    ensure!(view.active, "the validator registry {registry} is not deployed, or is frozen");
    registry_row(registry_data(&view.code, &view.data)?, validator_id)
}

/// A fifth more than the contract asks for, because prices can change before it arrives.
fn attached_value(min_value: u64) -> anyhow::Result<u64> {
    let value = min_value
        .checked_mul(6)
        .map(|value| value.div_ceil(5))
        .filter(|value| (1..=MAX_VALUE).contains(value));
    value.with_context(|| {
        format!(
            "the registry asks for {} TOS, and this command sends at most {} TOS",
            display_tos(min_value),
            display_tos(MAX_VALUE)
        )
    })
}

fn shown(address: Option<SocketAddrV4>) -> String {
    address.map_or_else(|| "none".to_owned(), |address| address.to_string())
}

/// The seqno and expiry make it unique for this wallet.
fn query_id(seqno: u32, valid_until: u32) -> u64 {
    (u64::from(valid_until) << 32) | u64::from(seqno)
}

async fn set_address(
    chain: &dyn RegistryChain,
    account: &Account,
    order: &Order,
    config: &Path,
    ui: &mut dyn Ui,
) -> anyhow::Result<Outcome> {
    // Refuses an address the contract would refuse, before anything is read.
    registration_body(0, &account.validator_id, &account.wallet, order.address)?;
    let named = chain
        .named_registry()
        .await?
        .filter(|named| named != &[0; 32])
        .context("this network has no validator registry: configuration parameter 46 is absent or zero")?;
    let registry = known_registry(&named)?;
    // Kept until this function returns: over reading, signing, sending and the record.
    let journal = Journal::open(config, &account.validator_id)?;
    // First, because it could change the row that is read next.
    if !settle_earlier(chain, account, order, &journal, ui).await? {
        return Ok(Outcome::Cancelled);
    }

    let direct = account.validator_id == account.wallet;
    let row = read_row(chain, &registry, &account.validator_id).await?;
    let is_operator = row.is_some_and(|row| row.operator[..] == account.wallet_id()[..]);
    match row {
        Some(row) if !is_operator && !direct => anyhow::bail!(
            "wallet {} may not write this row: the owner of {} has named the operator -1:{}",
            account.wallet,
            account.validator_id,
            hex::encode(row.operator)
        ),
        None if !direct => anyhow::bail!(
            "the owner of {} has to name {} as the operator first",
            account.validator_id,
            account.wallet
        ),
        Some(_) | None => {}
    }
    let current = row.and_then(|row| row.address);
    if is_operator && current == order.address {
        return Ok(Outcome::NothingToDo);
    }

    if let Some(staked) = chain.open_election().await? {
        let id = account.validator_id.address().get_bytestring(0);
        ensure!(
            staked.contains(&id),
            "an election is open and {} has not staked yet. Both messages would use the same \
             sequence number of the wallet, and the stake is more important: repeat the command \
             once the stake is accepted",
            account.validator_id
        );
    }

    // Before a new row is written the table may have filled up, so it has to pay for a sweep.
    let value = attached_value(chain.min_value(&registry, row.is_none()).await?)?;
    let wallet = chain.wallet(&account.wallet).await?;
    // The time of the chain: a wrong clock of this machine must not make a message that lives long.
    let valid_until = u32::try_from(wallet.time)
        .ok()
        .and_then(|time| time.checked_add(WalletContract::LIFETIME))
        .context("the time of the chain does not fit an expiry")?;
    let body = registration_body(
        query_id(wallet.seqno, valid_until),
        &account.validator_id,
        &account.wallet,
        order.address,
    )?;
    let needed = u128::from(value)
        .checked_add(chain.wallet_fees(&body).await?)
        .context("the required balance overflows")?;
    ensure!(
        u128::from(wallet.balance) >= needed,
        "wallet {} holds {} TOS, and {needed} nanoTOS are needed with the fees",
        account.wallet,
        display_tos(wallet.balance)
    );

    ui.show(&format!("network:  {}", chain.network_id().await?));
    ui.show(&format!("registry: {registry}"));
    ui.show(&format!("account:  {}", account.validator_id));
    ui.show(&format!("wallet:   {}", account.wallet));
    ui.show(&format!("address:  {} -> {}", shown(current), shown(order.address)));
    ui.show(&format!("value:    {} TOS, the unused part returns", display_tos(value)));
    if let Some(address) = order.address {
        match chain.advertised().await {
            Ok(Some(advertised)) if advertised == address => {}
            Ok(advertised) => ui.show(&format!(
                "warning: the node itself advertises {}, not this address",
                shown(advertised)
            )),
            Err(error) => {
                ui.show(&format!("warning: the node's own address is unknown: {error:#}"));
            }
        }
    }
    if !order.yes && !ui.confirm("Send it?")? {
        return Ok(Outcome::Cancelled);
    }

    let payment =
        Payment { destination: registry.clone(), value, body, seqno: wallet.seqno, valid_until };
    let signed = chain.sign(&payment).await?;
    let mut attempt = Attempt {
        wallet: account.wallet.to_string(),
        registry: registry.to_string(),
        address: order.address,
        seqno: payment.seqno,
        valid_until,
        message_hash: hex::encode(signed.hash),
        after_lt: wallet.last_lt,
        settled: false,
    };
    // Written before it is sent: afterwards a crash must not forget it.
    journal.save(&attempt)?;
    let mut last = match chain.send(&signed).await {
        Ok(()) => "the message was handed over, and nothing has been seen of it".to_owned(),
        // It may have been forwarded before the answer was lost.
        Err(error) => format!("the node did not confirm that it took the message: {error:#}"),
    };
    for _ in 0..POLLS {
        chain.pause().await;
        let outcome = match fate(chain, &attempt).await {
            Ok(Fate::Waiting | Fate::OnTheWay) => continue,
            Ok(Fate::Refused(code)) => Outcome::Refused(code),
            Ok(Fate::NotSent(why)) => Outcome::NotSent(why),
            Ok(Fate::Executed) => match read_row(chain, &registry, &account.validator_id).await {
                Ok(Some(row))
                    if row.address == order.address
                        && row.operator[..] == account.wallet_id()[..] =>
                {
                    Outcome::Done
                }
                Ok(row) => {
                    last = format!(
                        "the registry accepted the message, but shows {}",
                        shown(row.and_then(|row| row.address))
                    );
                    continue;
                }
                Err(error) => {
                    last = format!("{error:#}");
                    continue;
                }
            },
            Err(error) => {
                last = format!("{error:#}");
                continue;
            }
        };
        attempt.settled = true;
        journal.save(&attempt)?;
        return Ok(outcome);
    }
    Ok(Outcome::Unknown(last))
}

/// Reads what following a message needs out of a transaction. `hash` is the one it was asked
/// for by, or the previous transaction named.
fn step(cell: &Cell) -> anyhow::Result<Step> {
    use chain_block::Deserializable;
    let transaction = Transaction::construct_from_cell(cell.clone())?;
    let mut outbound = Vec::new();
    transaction.iterate_out_msgs_with_cells(|_, message| {
        outbound.push(*message.repr_hash().as_array());
        Ok(true)
    })?;
    let TransactionDescr::Ordinary(description) = transaction.read_description()? else {
        anyhow::bail!("unexpected kind of transaction");
    };
    let failure = match &description.compute_ph {
        TrComputePhase::Vm(compute) if !compute.success => Some(compute.exit_code),
        TrComputePhase::Vm(_) => description
            .action
            .as_ref()
            .filter(|action| !action.success)
            .map(|action| action.result_code),
        TrComputePhase::Skipped(_) => Some(-1),
    };
    // Aborted for a reason that is in neither phase.
    let failure = failure.or(description.aborted.then_some(-1));
    Ok(Step {
        position: Position { lt: transaction.logical_time(), hash: *cell.repr_hash().as_array() },
        previous: Position {
            lt: transaction.prev_trans_lt(),
            hash: *transaction.prev_trans_hash().as_array(),
        },
        inbound: transaction.in_msg_cell().map(|message| *message.repr_hash().as_array()),
        outbound,
        failure,
    })
}
