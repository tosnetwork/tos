// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! `tosctl registry`: the operator's own address in the validator registry, and its list of
//! relays.
//!
//! One run sends at most one message and never repeats it. What became of it is read from the
//! chain; when that is not possible, the next run looks at the old message first, because it
//! could still arrive and undo the new one. Two runs for one row exclude each other. Other uses
//! of the wallet that pays are not held back: when two messages of it take the same sequence
//! number, one of them is not sent, and its run says so.
mod live;
mod relay;
#[cfg(all(test, unix))]
mod tests;

use super::config_wallet_cmd::resolve_pool_address;
use anyhow::{Context, ensure};
use chain_block::{
    Cell, MsgAddressInt, TrComputePhase, Transaction, TransactionDescr, UInt256, ValidatorSet,
};
use common::{
    app_config::{AppConfig, PoolConfig},
    chain_utils::display_tos,
};
use contracts::{
    WalletContract,
    validator_registry::{
        RegistryRow, known_registry, refusal, registration_body, registry_data, registry_row,
        relay_address_body, relay_rows,
    },
};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    net::SocketAddrV4,
    path::{Path, PathBuf},
};

/// The most a message may carry. The contract asks for about a quarter of it for a registration
/// and for half of it for a relay change with 21 signatures at the genesis prices, and returns
/// the rest.
const MAX_VALUE: u64 = 1_000_000_000;
/// Together with the pauses this is longer than a message lives.
const POLLS: usize = 100;
/// How often an answer that is older than what is known already is asked for again. The endpoints
/// take turns, and one that lags a little catches up in the pauses.
const OLDER_ANSWERS: usize = 15;
const NOTHING_SENT: &str = "nothing is sent";
/// Transactions of one account that are searched for a message.
const HISTORY_PAGES: usize = 32;
/// Accounts whose newest state one record keeps: registries, and wallets that have paid for the
/// row. None is dropped for another one; a command that needs one more stops.
const MAX_ACCOUNTS: usize = 64;

#[derive(clap::Args, Clone)]
#[command(about = "The validator registry: this validator's address, and the relays")]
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
    /// The relays that carry messages between the public and isolated validators
    Relay(relay::RelayCmd),
}

#[derive(clap::Args, Clone)]
#[command(group(clap::ArgGroup::new("what").required(true).args(["address", "clear"])))]
#[command(group(clap::ArgGroup::new("who").required(true).args(["node", "wallet"])))]
pub struct SetAddressCmd {
    /// Node whose binding names the wallet and the pool
    #[arg(short = 'n', long = "node")]
    node: Option<String>,
    /// The wallet itself, in place of a node. Only with --relay: a relay needs no validator
    #[arg(short = 'w', long = "wallet", requires = "relay")]
    wallet: Option<String>,
    /// Change the address of this relay instead, by its ADNL id in hexadecimal. The wallet has to
    /// be the operator the validators have named
    #[arg(long, value_parser = relay::parse_id)]
    relay: Option<relay::Id>,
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
        let path = Path::new(&self.config);
        let cmd = match &self.action {
            RegistryAction::SetAddress(cmd) => cmd,
            RegistryAction::Relay(cmd) => return cmd.run(path).await,
        };
        let chain = live::LiveChain::open(path).await?;
        // The row of a relay belongs to no staking account, and no node is asked for its address.
        let of_relay = |(chain, wallet): (live::LiveChain, MsgAddressInt)| {
            (Account { validator_id: wallet.clone(), wallet }, chain)
        };
        let (account, chain) = match (&cmd.node, &cmd.wallet, cmd.relay) {
            (Some(node), None, None) => {
                let (chain, wallet) = chain.with_wallet_of(node).await?;
                let account = Account::from_config(chain.config(), node, wallet)?;
                (account, chain.with_node(node).await?)
            }
            (Some(node), None, Some(_)) => of_relay(chain.with_wallet_of(node).await?),
            (None, Some(name), Some(_)) => of_relay(chain.with_wallet(name).await?),
            (_, Some(_), None) | (Some(_), Some(_), _) | (None, None, _) => {
                anyhow::bail!("give --node, or --wallet together with --relay")
            }
        };
        let order = Order {
            relay: cmd.relay.map(|id| id.0),
            address: cmd.address,
            yes: cmd.yes,
            forget_earlier: cmd.forget_earlier,
        };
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
    /// The relay to change. Empty for the row of the staking account.
    relay: Option<[u8; 32]>,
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
    /// The time of the block.
    time: u64,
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
    /// The one network that all other answers come from and that the message goes to.
    async fn network_id(&self) -> anyhow::Result<i32>;
    /// Configuration parameter 46, empty when it is absent.
    async fn named_registry(&self) -> anyhow::Result<Option<[u8; 32]>>;
    async fn account(&self, address: &MsgAddressInt) -> anyhow::Result<AccountView>;
    /// The newest time that the answers about the wallet show, and the wallet, if they agree.
    async fn wallet(
        &self,
        address: &MsgAddressInt,
    ) -> anyhow::Result<(u64, anyhow::Result<WalletView>)>;
    /// The contract's own price of a message, from one of its getters.
    async fn price(
        &self,
        registry: &MsgAddressInt,
        getter: &str,
        arguments: &[i64],
    ) -> anyhow::Result<u64>;
    /// Parameter 34 with the hash of its cell, which is what a vote names it by.
    async fn validators(&self) -> anyhow::Result<(UInt256, ValidatorSet)>;
    /// Parameter 36, empty when it is absent: only between an election and the change of the set
    /// is there a next one.
    async fn next_validators(&self) -> anyhow::Result<Option<ValidatorSet>>;
    /// The most bytes an external message may have, from parameter 43.
    async fn message_limit(&self) -> anyhow::Result<usize>;
    /// Lets the node vote for a hash. Returns the identity of its validator and the vote.
    async fn vote(&self, hash: &UInt256) -> anyhow::Result<(UInt256, Vec<u8>)>;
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
    /// What it writes, for a person to read.
    entry: String,
    seqno: u32,
    valid_until: u32,
    message_hash: String,
    /// The wallet's last transaction before it.
    after_lt: u64,
    /// Whether its fate is known.
    settled: bool,
}

impl Attempt {
    /// For a person to find it in an explorer.
    fn described(&self) -> String {
        format!(
            "{}, wallet {}, sequence number {}, expired at {} (Unix time), message {}",
            self.entry, self.wallet, self.seqno, self.valid_until, self.message_hash
        )
    }
}

/// What is known about one row on one network. The two parts are independent: what has been seen
/// counts whatever the last message was, and also without one.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    /// The global id of the network.
    network: i32,
    /// The newest state of each account that the chain has shown to this command: the logical
    /// time of its last transaction. An older answer decides nothing.
    seen: BTreeMap<String, u64>,
    /// The last message. The file has to say so when there is none.
    #[serde(deserialize_with = "Option::deserialize")]
    last: Option<Attempt>,
}

/// The record in a file beside the configuration. The same accounts exist on every network, and
/// another one says nothing about the message. The default one has no file: it is for a command
/// that sends nothing, and lasts as long as the command.
#[derive(Debug, Default)]
struct Journal {
    /// As it is in the file, except for a time that could not be written.
    record: Record,
    unwritten: bool,
    /// Times below the recorded ones, to which a person has not agreed yet. They count for this
    /// run and are not written.
    lowered: BTreeMap<String, u64>,
    file: Option<RecordFile>,
}

#[derive(Debug)]
struct RecordFile {
    path: PathBuf,
    /// Held for as long as this value lives. The system releases it when the process ends.
    lock: File,
}

impl Drop for RecordFile {
    /// Closing the file is not enough while a child process that was just started has a copy.
    fn drop(&mut self) {
        // The system still does it at the end of this process.
        let _ = fs2::FileExt::unlock(&self.lock);
    }
}

impl Journal {
    /// Opens the record of this network and keeps every other run for this row out. Without that, a
    /// second run could read the record before the first one writes it, and pay as well.
    fn open(config: &Path, network: i32, key: &[u8; 32]) -> anyhow::Result<Self> {
        let id = hex::encode(key);
        let name = config.file_name().context("the configuration path names no file")?;
        let beside = |suffix: &str| {
            let mut file = name.to_os_string();
            file.push(format!(".registry-{id}.{suffix}"));
            config.with_file_name(file)
        };
        // Whether its message was settled, and where, is not known, whatever it says itself.
        let unnamed = beside("json");
        ensure!(
            !unnamed.try_exists()?,
            "{} is the record of an earlier version and does not say on which network its message \
             was sent. That message may still take effect, so nothing is sent. Compare the last \
             messages of the wallet with the registry in an explorer, then move the file away",
            unnamed.display()
        );
        let path = beside(&format!("network{network}.json"));
        secrets_vault::private_file::prepare_parent(&path)?;
        let lock_path = beside(&format!("network{network}.lock"));
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let lock = options
            .open(&lock_path)
            .with_context(|| format!("cannot open the lock file {}", lock_path.display()))?;
        fs2::FileExt::try_lock_exclusive(&lock).with_context(|| {
            format!(
                "another run of this command for {id} is not finished; nothing is sent. \
                 Wait for its result"
            )
        })?;
        let record = if path.try_exists()? {
            let text = secrets_vault::private_file::read_regular(&path)?;
            serde_json::from_str(&text).with_context(|| {
                format!(
                    "{} is damaged, so an earlier message may be forgotten. Compare the last \
                     messages of the wallet with the registry in an explorer, then move the file \
                     away",
                    path.display()
                )
            })?
        } else {
            Record { network, ..Record::default() }
        };
        ensure!(
            record.network == network,
            "{} is about a message on network {}, and this is network {network}; nothing is sent",
            path.display(),
            record.network
        );
        Ok(Self { record, file: Some(RecordFile { path, lock }), ..Self::default() })
    }

    fn path(&self) -> &Path {
        self.file.as_ref().map_or(Path::new(""), |file| &file.path)
    }

    /// `record` takes effect only when it can be written.
    fn save(&mut self, record: Record) -> anyhow::Result<()> {
        if self.file.is_some() {
            write_record(self.path(), &record)?;
        }
        self.record = record;
        self.unwritten = false;
        Ok(())
    }

    /// Writes a copy beside the record, under a name that no other one has.
    fn keep(&self) -> anyhow::Result<PathBuf> {
        for number in 1..u32::MAX {
            let path = self.path().with_extension(format!("earlier-{number}.json"));
            if !path.try_exists()? {
                write_record(&path, &self.record)?;
                return Ok(path);
            }
        }
        anyhow::bail!("too many earlier records beside {}", self.path().display())
    }

    fn known(&self, account: &str) -> u64 {
        let known = self.lowered.get(account).or_else(|| self.record.seen.get(account));
        known.copied().unwrap_or_default()
    }

    /// Every state of an account passes here before anything is decided on it. An older one than
    /// before is refused. A newer one takes its place, also when it then shows something else than
    /// what is wanted, and it is in the file when this returns.
    fn see(&mut self, account: &MsgAddressInt, shown: u64) -> anyhow::Result<()> {
        // A time that could not be written comes first, whatever is shown now.
        if self.unwritten {
            self.save(self.record.clone())?;
        }
        let name = account.to_string();
        let known = self.known(&name);
        ensure!(
            shown >= known,
            "the RPC endpoints show an older state of {account} than this command has seen before: \
             its last transaction there has the logical time {shown}, and {known} is known. Repeat \
             the command later, or take the endpoint that lags out of the configuration. If the \
             known time came from a wrong endpoint, take that one out and repeat the command with \
             --forget-earlier: it shows both times and asks before it starts from the present state"
        );
        if let Some(lowered) = self.lowered.get_mut(&name) {
            *lowered = shown;
        }
        ensure!(
            self.file.is_none()
                || self.record.seen.len() < MAX_ACCOUNTS
                || self.record.seen.contains_key(&name),
            "{} already has the states of {MAX_ACCOUNTS} accounts, and this command needs one \
             more; nothing is sent. Compare the last messages of the wallet with the registry \
             in an explorer, then move the file away",
            self.path().display()
        );
        let seen = self.record.seen.entry(name).or_default();
        if *seen < shown {
            *seen = shown;
            // Should that fail, the time counts all the same, and the next look writes it.
            self.unwritten = true;
            self.save(self.record.clone())?;
        }
        Ok(())
    }

    fn sending(&mut self, attempt: Attempt) -> anyhow::Result<()> {
        self.save(Record { last: Some(attempt), ..self.record.clone() })
    }

    /// The fate of the last message is known, or a person has given up on it. The lowered times,
    /// which only a person allows, are written with it.
    fn settle(&mut self) -> anyhow::Result<()> {
        let mut record = self.record.clone();
        record.seen.extend(std::mem::take(&mut self.lowered));
        if let Some(last) = &mut record.last {
            last.settled = true;
        }
        self.save(record)
    }
}

fn write_record(path: &Path, record: &Record) -> anyhow::Result<()> {
    let text = serde_json::to_vec_pretty(record)?;
    secrets_vault::private_file::write_private_atomic(path, &text)
        .with_context(|| format!("cannot write {}", path.display()))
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
                 later"
            ),
        }
        Ok(())
    }
}

/// Asks for the state of an account, and `again` as often while the answer is older than what is
/// known: the endpoints take turns, and one that lags catches up.
async fn newest<'a, T: Send>(
    chain: &dyn RegistryChain,
    journal: &mut Journal,
    address: &MsgAddressInt,
    again: usize,
    ask: impl Fn() -> BoxFuture<'a, anyhow::Result<T>> + Send + Sync,
    lt: fn(&T) -> u64,
) -> anyhow::Result<T> {
    let mut state = ask().await?;
    for _ in 0..again {
        if lt(&state) >= journal.known(&address.to_string()) {
            break;
        }
        chain.pause().await;
        state = ask().await?;
    }
    journal.see(address, lt(&state))?;
    Ok(state)
}

async fn read_account(
    chain: &dyn RegistryChain,
    journal: &mut Journal,
    address: &MsgAddressInt,
    again: usize,
) -> anyhow::Result<AccountView> {
    newest(chain, journal, address, again, || chain.account(address), |view| view.last.lt).await
}

/// An older state of the wallet shows a sequence number that is used up.
async fn read_wallet(
    chain: &dyn RegistryChain,
    journal: &mut Journal,
    address: &MsgAddressInt,
    again: usize,
) -> anyhow::Result<WalletView> {
    newest(chain, journal, address, again, || chain.wallet(address), |(lt, _)| *lt).await?.1
}

/// The transaction that `matches`, going back from the newest one down to `after_lt`.
async fn find(
    chain: &dyn RegistryChain,
    journal: &mut Journal,
    address: &MsgAddressInt,
    after_lt: u64,
    matches: impl Fn(&Step) -> bool + Send,
) -> anyhow::Result<Option<Step>> {
    // An older state would hide the transaction, and the search would miss it in silence.
    let mut next = read_account(chain, journal, address, 0).await?.last;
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

async fn fate(
    chain: &dyn RegistryChain,
    journal: &mut Journal,
    attempt: &Attempt,
) -> anyhow::Result<Fate> {
    let address = attempt.wallet.parse::<MsgAddressInt>()?;
    let wallet = read_wallet(chain, journal, &address, 0).await?;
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
    let sent = find(chain, journal, &address, attempt.after_lt, |step| {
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
        find(chain, journal, &registry, sent.position.lt, |step| step.inbound == Some(order))
            .await?;
    Ok(match received {
        None => Fate::OnTheWay,
        Some(Step { failure: None, .. }) => Fate::Executed,
        Some(Step { failure: Some(code), .. }) => Fate::Refused(code),
    })
}

/// Lowers a time that the endpoints no longer reach to what they show at most, and says so. It is
/// not written before a person has agreed.
async fn lower(
    chain: &dyn RegistryChain,
    journal: &mut Journal,
    what: &str,
    account: &str,
) -> anyhow::Result<Option<String>> {
    let address = account.parse::<MsgAddressInt>()?;
    let known = journal.known(account);
    let mut newest = None;
    for _ in 0..OLDER_ANSWERS {
        // A read that fails says nothing about the time.
        newest = newest.max(chain.account(&address).await.ok().map(|view| view.last.lt));
        if let Some(present) = newest.filter(|newest| *newest >= known) {
            // Nothing to lower. What has been seen counts all the same.
            journal.see(&address, present)?;
            return Ok(None);
        }
        chain.pause().await;
    }
    Ok(newest.map(|newest| {
        journal.lowered.insert(account.to_owned(), newest);
        format!(
            "{what} {account}: the logical time {known} is known, and the endpoints now show at \
             most {newest}"
        )
    }))
}

/// An earlier message that could still arrive would undo what this run writes. Its result comes
/// from the chain; no length of time stands for it, because what the wallet has sent on has no
/// expiry. Returns whether this run may go on.
async fn settle_earlier(
    chain: &dyn RegistryChain,
    registry: &MsgAddressInt,
    wallet: &MsgAddressInt,
    forget_earlier: bool,
    journal: &mut Journal,
    ui: &mut dyn Ui,
) -> anyhow::Result<bool> {
    let last = journal.record.last.clone();
    let mut lowered = Vec::new();
    if forget_earlier {
        let mut accounts =
            BTreeSet::from([("registry", registry.to_string()), ("wallet", wallet.to_string())]);
        if let Some(last) = &last {
            accounts.insert(("registry", last.registry.clone()));
            accounts.insert(("wallet", last.wallet.clone()));
        }
        accounts.retain(|(_, account)| journal.record.seen.contains_key(account));
        for (what, account) in &accounts {
            lowered.extend(lower(chain, journal, what, account).await?);
        }
    }
    let unsettled = last.as_ref().filter(|last| !last.settled);
    if unsettled.is_none() && lowered.is_empty() {
        return Ok(true);
    }
    let undecided = "an earlier message of this command may still take effect, and its result \
                     cannot be read; nothing is sent";
    let present = read_wallet(chain, journal, wallet, OLDER_ANSWERS).await;
    let now = present.context(undecided)?.time;
    let mut reason = "its result was known".to_owned();
    if let Some(attempt) = unsettled {
        let waiting;
        (reason, waiting) = match fate(chain, journal, attempt).await {
            Ok(Fate::Executed | Fate::Refused(_) | Fate::NotSent(_)) if lowered.is_empty() => {
                journal.settle()?;
                return Ok(true);
            }
            Ok(fate @ (Fate::Executed | Fate::Refused(_) | Fate::NotSent(_))) => {
                (format!("by what the endpoints show now: {fate:?}"), false)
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
        if !forget_earlier {
            anyhow::bail!(
                "the result of an earlier message is unknown: {reason}. Nothing is sent, because \
                 it may still take effect ({}). Repeat the command in a minute. If the result \
                 stays unknown, for example because the node no longer keeps that history, look \
                 the message up in an explorer. When it has reached the registry {}, or cannot \
                 reach it any more, repeat the command with --forget-earlier",
                attempt.described(),
                attempt.registry
            );
        }
    }
    let question = match &last {
        None => {
            ui.show("no message was sent from here before");
            "Have you seen in an explorer that the endpoints show the present state?"
        }
        Some(last) => {
            ui.show(&format!("earlier message: {}", last.described()));
            ui.show(&format!("its state: {reason}"));
            ui.show("If it still arrives, it replaces what this command writes now.");
            if lowered.is_empty() {
                "Have you seen in an explorer that it cannot arrive any more?"
            } else {
                "Have you seen in an explorer that it cannot arrive any more, and that the \
                 endpoints show the present state?"
            }
        }
    };
    lowered.iter().for_each(|line| ui.show(line));
    if !ui.confirm(question)? {
        return Ok(false);
    }
    ui.show(&format!("the old record is kept: {}", journal.keep()?.display()));
    journal.settle()?;
    Ok(true)
}

/// The registry of this network. Only a deployment this release knows is accepted.
async fn find_registry(chain: &dyn RegistryChain) -> anyhow::Result<MsgAddressInt> {
    let named = chain.named_registry().await?.filter(|named| named != &[0; 32]).context(
        "this network has no validator registry: configuration parameter 46 is absent or zero",
    )?;
    known_registry(&named)
}

/// The registry at one block.
struct RegistryView {
    data: Cell,
    /// The time of the block.
    time: u64,
}

async fn read_registry(
    chain: &dyn RegistryChain,
    journal: &mut Journal,
    registry: &MsgAddressInt,
    again: usize,
) -> anyhow::Result<RegistryView> {
    let view = read_account(chain, journal, registry, again).await?;
    ensure!(view.active, "the validator registry {registry} is not deployed, or is frozen");
    let data = registry_data(&view.code, &view.data)?;
    Ok(RegistryView { data, time: view.time })
}

/// The row an order changes. A relay that was removed has none.
fn row_of(data: Cell, account: &Account, order: &Order) -> anyhow::Result<Option<RegistryRow>> {
    let Some(relay) = &order.relay else {
        return registry_row(data, &account.validator_id);
    };
    let row = relay_rows(data)?.remove(relay);
    Ok(row.and_then(|row| Some(RegistryRow { address: row.address, operator: row.operator? })))
}

/// The rule of the contract for a row that does not exist yet: its account is in the current or
/// the next validator set. Otherwise the message would be refused after the wallet has paid.
async fn ensure_elected(
    chain: &dyn RegistryChain,
    validator_id: &MsgAddressInt,
) -> anyhow::Result<()> {
    let unread = "cannot read the validator sets (configuration parameters 34 and 36), so it is \
                  unknown whether the registry would accept a first row; nothing is sent";
    let (_, present) = chain.validators().await.context(unread)?;
    let next = chain.next_validators().await.context(unread)?;
    let id = validator_id.address().get_bytestring(0);
    for validator in present.list().iter().chain(next.iter().flat_map(|set| set.list())) {
        if validator.validator_id().context(unread)?.as_slice()[..] == id[..] {
            return Ok(());
        }
    }
    anyhow::bail!(
        "{validator_id} has no row yet, and the registry opens one only for an account in the \
         current or the next validator set. It is in neither (configuration parameters 34 and \
         36). Nothing is sent. Repeat the command once an election has chosen it: it is in the \
         next set from the end of that election on"
    )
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
    let body = |query_id| match &order.relay {
        None => registration_body(query_id, &account.validator_id, &account.wallet, order.address),
        Some(relay) => relay_address_body(query_id, relay, order.address),
    };
    // Refuses an address the contract would refuse, before anything is read.
    body(0)?;
    let registry = find_registry(chain).await?;
    let staking_id = account.validator_id.address().get_bytestring(0);
    let (key, name, authority) = match order.relay {
        None => (
            staking_id.as_slice().try_into()?,
            account.validator_id.to_string(),
            format!("the owner of {}", account.validator_id),
        ),
        Some(id) => (id, format!("relay {}", hex::encode(id)), "the validators".to_owned()),
    };
    // Kept until this function returns: over reading, signing, sending and the record.
    let mut journal = Journal::open(config, chain.network_id().await?, &key)?;
    // First, because it could change the row that is read next.
    let forget = order.forget_earlier;
    if !settle_earlier(chain, &registry, &account.wallet, forget, &mut journal, ui).await? {
        return Ok(Outcome::Cancelled);
    }

    let direct = order.relay.is_none() && account.validator_id == account.wallet;
    let view = read_registry(chain, &mut journal, &registry, OLDER_ANSWERS).await;
    let view = view.context(NOTHING_SENT)?;
    let row = row_of(view.data, account, order)?;
    // Nothing to clear. A message would only open an empty row and pay for it.
    if order.relay.is_none() && row.is_none() && order.address.is_none() {
        return Ok(Outcome::NothingToDo);
    }
    let is_operator = row.is_some_and(|row| row.operator[..] == account.wallet_id()[..]);
    match row {
        Some(row) if !is_operator && !direct => anyhow::bail!(
            "wallet {} may not write this row: {authority} named the operator -1:{} for {name}",
            account.wallet,
            hex::encode(row.operator)
        ),
        None if !direct => {
            anyhow::bail!(
                "{name} has no row: {authority} must name {} as the operator first",
                account.wallet
            )
        }
        Some(_) | None => {}
    }
    let current = row.and_then(|row| row.address);
    if is_operator && current == order.address {
        return Ok(Outcome::NothingToDo);
    }
    if row.is_none() {
        ensure_elected(chain, &account.validator_id).await?;
    }

    let election = chain.open_election().await?;
    if let (None, Some(staked)) = (order.relay, &election) {
        ensure!(
            staked.contains(&staking_id),
            "an election is open and {} has not staked yet. Both messages would use the same \
             sequence number of the wallet, and the stake is more important: repeat the command \
             once the stake is accepted",
            account.validator_id
        );
    }

    let mut lines = vec![
        format!("account:  {name}"),
        format!("address:  {} -> {}", shown(current), shown(order.address)),
    ];
    // Also with an unchanged address: the staking account takes its row back.
    if let (Some(row), false) = (row, is_operator) {
        lines.push(format!(
            "operator: -1:{} -> -1:{}",
            hex::encode(row.operator),
            hex::encode(account.wallet_id())
        ));
    }
    if order.relay.is_some() && election.is_some() {
        lines.push(relay::ELECTION_WARNING.to_owned());
    }
    if let (None, Some(address)) = (order.relay, order.address) {
        match chain.advertised().await {
            Ok(Some(advertised)) if advertised == address => {}
            Ok(advertised) => lines.push(format!(
                "warning: the node itself advertises {}, not this address",
                shown(advertised)
            )),
            Err(error) => {
                lines.push(format!("warning: the node's own address is unknown: {error:#}"));
            }
        }
    }
    // Before a new row is written the table may have filled up, so it has to pay for a sweep.
    let sweep = if row.is_none() { -1 } else { 0 };
    let entry = Entry {
        registry: &registry,
        wallet: &account.wallet,
        name: format!("address {}", shown(order.address)),
        price: chain.price(&registry, "get_min_value", &[sweep]).await?,
        body: &body,
        missing: &|data| {
            let row = row_of(data, account, order)?;
            let written = row.is_some_and(|row| {
                row.address == order.address && row.operator[..] == account.wallet_id()[..]
            });
            Ok((!written).then(|| shown(row.and_then(|row| row.address))))
        },
    };
    entry.write(chain, &lines, order.yes, &mut journal, ui).await
}

/// One entry of the registry and the message that writes it.
struct Entry<'a> {
    registry: &'a MsgAddressInt,
    wallet: &'a MsgAddressInt,
    /// For the record, so that a person can recognise the message.
    name: String,
    /// What the contract asks for.
    price: u64,
    /// The body with a query id.
    body: &'a (dyn Fn(u64) -> anyhow::Result<Cell> + Sync),
    /// What the registry's data shows instead of the entry; empty when the entry is there.
    missing: &'a (dyn Fn(Cell) -> anyhow::Result<Option<String>> + Sync),
}

impl Entry<'_> {
    /// Shows the message, asks, sends it once and follows it.
    async fn write(
        &self,
        chain: &dyn RegistryChain,
        lines: &[String],
        yes: bool,
        journal: &mut Journal,
        ui: &mut dyn Ui,
    ) -> anyhow::Result<Outcome> {
        let value = attached_value(self.price)?;
        let wallet = read_wallet(chain, journal, self.wallet, OLDER_ANSWERS).await;
        let wallet = wallet.context(NOTHING_SENT)?;
        // The time of the chain: a wrong clock of this machine must not make a message that lives
        // long.
        let valid_until = u32::try_from(wallet.time)
            .ok()
            .and_then(|time| time.checked_add(WalletContract::LIFETIME))
            .context("the time of the chain does not fit an expiry")?;
        let body = (self.body)(query_id(wallet.seqno, valid_until))?;
        let needed = u128::from(value)
            .checked_add(chain.wallet_fees(&body).await?)
            .context("the required balance overflows")?;
        ensure!(
            u128::from(wallet.balance) >= needed,
            "wallet {} holds {} TOS, and {needed} nanoTOS are needed with the fees",
            self.wallet,
            display_tos(wallet.balance)
        );

        ui.show(&format!("network:  {}", journal.record.network));
        ui.show(&format!("registry: {}", self.registry));
        ui.show(&format!("wallet:   {}", self.wallet));
        for line in lines {
            ui.show(line);
        }
        ui.show(&format!("value:    {} TOS, the unused part returns", display_tos(value)));
        if !yes && !ui.confirm("Send it?")? {
            return Ok(Outcome::Cancelled);
        }

        let payment = Payment {
            destination: self.registry.clone(),
            value,
            body,
            seqno: wallet.seqno,
            valid_until,
        };
        let signed = chain.sign(&payment).await?;
        let limit = chain.message_limit().await?;
        ensure!(
            signed.boc.len() <= limit,
            "the message has {} bytes, and this network takes at most {limit}; nothing is sent. For \
             a change of the relays, collect more signatures: of validators with more weight, or \
             with the shorter ones of ML-DSA-44",
            signed.boc.len()
        );
        let attempt = Attempt {
            wallet: self.wallet.to_string(),
            registry: self.registry.to_string(),
            entry: self.name.clone(),
            seqno: payment.seqno,
            valid_until,
            message_hash: hex::encode(signed.hash),
            after_lt: wallet.last_lt,
            settled: false,
        };
        // Written before it is sent: afterwards a crash must not forget it.
        journal.sending(attempt.clone())?;
        let mut last = match chain.send(&signed).await {
            Ok(()) => "the message was handed over, and nothing has been seen of it".to_owned(),
            // It may have been forwarded before the answer was lost.
            Err(error) => format!("the node did not confirm that it took the message: {error:#}"),
        };
        for _ in 0..POLLS {
            chain.pause().await;
            match self.poll(chain, journal, &attempt).await {
                Ok(None) => {}
                Ok(Some(outcome)) => {
                    journal.settle()?;
                    return Ok(outcome);
                }
                Err(error) => last = format!("{error:#}"),
            }
        }
        Ok(Outcome::Unknown(last))
    }

    /// One look at the message; empty while it is under way.
    async fn poll(
        &self,
        chain: &dyn RegistryChain,
        journal: &mut Journal,
        attempt: &Attempt,
    ) -> anyhow::Result<Option<Outcome>> {
        Ok(match fate(chain, journal, attempt).await? {
            Fate::Waiting | Fate::OnTheWay => None,
            Fate::Refused(code) => Some(Outcome::Refused(code)),
            Fate::NotSent(why) => Some(Outcome::NotSent(why)),
            Fate::Executed => {
                // The caller asks again by itself.
                let view = read_registry(chain, journal, self.registry, 0).await?;
                if let Some(found) = (self.missing)(view.data)? {
                    anyhow::bail!("the registry accepted the message, but shows {found}");
                }
                Some(Outcome::Done)
            }
        })
    }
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
