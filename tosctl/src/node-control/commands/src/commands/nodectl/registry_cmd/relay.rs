// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! `tosctl registry relay`: the list of relays, which the validators decide on.
//!
//! One person writes a change into a file. Validators sign it with the consensus key of their
//! node, without a wallet, and anyone who has enough signatures submits it. The files come from
//! other people, so nothing in them is trusted: they are read with limits, and each signature is
//! checked against the present validator set.
use super::{
    Entry, Journal, NOTHING_SENT, OLDER_ANSWERS, Outcome, RegistryChain, Ui, find_registry, live,
    read_registry, shown,
};
use anyhow::{Context, ensure};
use chain_block::{
    MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID, MsgAddressInt, write_boc,
};
use common::time_format::format_ts;
use contracts::validator_registry::{
    MAX_RELAY_ROWS, MAX_RELAYS, RELAY_CHANGE_LIFETIME, RelayChange, RelayRow, RelaySignature,
    relay_rows, relay_submission_body,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    net::SocketAddrV4,
    path::{Path, PathBuf},
};

/// More than a file of either kind can need.
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_SIGNATURE_FILES: usize = 256;
/// How far the clock of whoever wrote a change may be ahead of the chain when it is signed.
const MAX_AHEAD: u64 = 5 * 60;
/// The validator set can change between the signature of the node and the reading of the set.
const SIGN_ATTEMPTS: usize = 3;
pub(super) const ELECTION_WARNING: &str = "warning: an election is open. If this wallet also \
                                           stakes, send the stake first: both would use the \
                                           same sequence number";

/// The ADNL id of a relay.
#[derive(Clone, Copy)]
pub(super) struct Id(pub(super) [u8; 32]);

pub(super) fn parse_id(text: &str) -> Result<Id, String> {
    let mut id = [0; 32];
    hex::decode_to_slice(text, &mut id).map_err(|_| "expected 64 hexadecimal digits")?;
    Ok(Id(id))
}

fn parse_account(text: &str) -> anyhow::Result<Id> {
    let account = text.parse::<MsgAddressInt>()?;
    ensure!(account.workchain_id() == -1, "{account} is not on the masterchain");
    Ok(Id(account.address().get_bytestring(0).as_slice().try_into()?))
}

#[derive(clap::Args, Clone)]
pub struct RelayCmd {
    #[command(subcommand)]
    action: RelayAction,
}

#[derive(clap::Subcommand, Clone)]
enum RelayAction {
    /// Show the relays
    List,
    /// Write a change into a file for the validators to sign. Sends nothing
    Propose(ProposeCmd),
    /// Show a change, ask, and sign it with the consensus key of this validator. Uses no wallet.
    /// There is no --yes: the node sees only a hash, so a person has to read what it stands for
    Sign(SignCmd),
    /// Send a change that enough validators have signed
    Submit(SubmitCmd),
}

#[derive(clap::Args, Clone)]
struct ProposeCmd {
    /// ADNL id of the relay, in hexadecimal
    #[arg(long, value_parser = parse_id)]
    adnl: Id,
    /// Masterchain account that may change the address of the relay later
    #[arg(
        long,
        value_parser = parse_account,
        allow_hyphen_values = true,
        required_unless_present = "remove"
    )]
    operator: Option<Id>,
    /// Public IPv4 address and QUIC port, as <ip>:<port>
    #[arg(long, required_unless_present = "remove")]
    address: Option<SocketAddrV4>,
    /// Remove the relay
    #[arg(long, conflicts_with_all = ["operator", "address"])]
    remove: bool,
    /// The file to write; by default its name contains the hash
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(clap::Args, Clone)]
struct SignCmd {
    /// The file with the change
    file: PathBuf,
    /// The validator node that signs
    #[arg(short = 'n', long = "node")]
    node: String,
    /// The file to write; by default its name contains the hash and the validator
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(clap::Args, Clone)]
struct SubmitCmd {
    /// The file with the change
    file: PathBuf,
    /// The files with the signatures
    #[arg(required = true)]
    signatures: Vec<PathBuf>,
    /// The wallet that sends and pays
    #[arg(short = 'w', long = "wallet")]
    wallet: String,
    /// Do not ask before sending
    #[arg(long)]
    yes: bool,
    /// Give up on an earlier message whose result cannot be read any more. Always asks
    #[arg(long, conflicts_with = "yes")]
    forget_earlier: bool,
}

impl RelayCmd {
    pub(super) async fn run(&self, config: &Path) -> anyhow::Result<()> {
        let ui = &mut live::Terminal;
        match &self.action {
            RelayAction::List => list(&live::LiveChain::open(config).await?, ui).await,
            RelayAction::Propose(cmd) => {
                let chain = live::LiveChain::open(config).await?;
                let operator = cmd.operator.map(|id| id.0);
                let change = propose(&chain, cmd.adnl.0, operator, cmd.address, ui).await?;
                let name = format!("relay-change-{:.8}.boc", hex::encode(change.hash()?));
                write_new(cmd.out.as_deref().unwrap_or(Path::new(&name)), &change.to_boc()?)
            }
            RelayAction::Sign(cmd) => {
                let change = read_change(&cmd.file)?;
                let chain = live::LiveChain::open(config).await?.with_node(&cmd.node).await?;
                let Some(signature) = sign(&chain, &change, ui).await? else {
                    println!("Cancelled: nothing was signed.");
                    return Ok(());
                };
                let name = format!(
                    "relay-change-{:.8}-{:.8}.sig",
                    hex::encode(&signature.change),
                    hex::encode(&signature.validator_id)
                );
                write_new(cmd.out.as_deref().unwrap_or(Path::new(&name)), &signature.to_boc()?)
            }
            RelayAction::Submit(cmd) => {
                let change = read_change(&cmd.file)?;
                let (chain, wallet) =
                    live::LiveChain::open(config).await?.with_wallet(&cmd.wallet).await?;
                let submission = Submission {
                    change,
                    signatures: &cmd.signatures,
                    wallet,
                    yes: cmd.yes,
                    forget_earlier: cmd.forget_earlier,
                };
                // One name for one file, so that two paths to it do not have two records.
                let config = std::fs::canonicalize(config)?;
                submit(&chain, &submission, &config, ui).await?.report()
            }
        }
    }
}

/// Reads a file of somebody else.
fn read_small(path: &Path) -> anyhow::Result<Vec<u8>> {
    let read = || -> anyhow::Result<Vec<u8>> {
        // Opening a pipe would wait for its other end.
        ensure!(std::fs::metadata(path)?.is_file(), "not a file");
        let mut bytes = Vec::new();
        File::open(path)?.take(MAX_FILE_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
        ensure!(
            u64::try_from(bytes.len())? <= MAX_FILE_BYTES,
            "longer than the {MAX_FILE_BYTES} bytes it can need"
        );
        Ok(bytes)
    };
    read().with_context(|| format!("cannot read {}", path.display()))
}

pub(super) fn read_change(path: &Path) -> anyhow::Result<RelayChange> {
    RelayChange::from_boc(&read_small(path)?).with_context(|| path.display().to_string())
}

fn write_new(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    File::create_new(path)
        .and_then(|mut file| file.write_all(bytes))
        .with_context(|| format!("cannot write {}", path.display()))?;
    println!("Written: {}", path.display());
    Ok(())
}

fn operator(id: Option<[u8; 32]>) -> String {
    id.map_or_else(|| "none".to_owned(), |id| format!("-1:{}", hex::encode(id)))
}

/// When a change that was written at `created_at` can no longer be carried out.
fn end(created_at: u32) -> u64 {
    u64::from(created_at).saturating_add(u64::from(RELAY_CHANGE_LIFETIME))
}

pub(super) async fn list(chain: &dyn RegistryChain, ui: &mut dyn Ui) -> anyhow::Result<()> {
    let registry = find_registry(chain).await?;
    let view = read_registry(chain, &registry, &mut 0, 0).await?;
    let (now, rows) = (view.time, relay_rows(view.data)?);
    let in_use = rows.values().filter(|row| row.operator.is_some()).count();
    ui.show(&format!("registry: {registry}"));
    ui.show(&format!("relays:   {in_use} of at most {MAX_RELAYS}"));
    for (id, row) in rows {
        let changed = format_ts(row.changed_at.into());
        if row.operator.is_some() {
            ui.show(&format!(
                "{}  {}  operator {}  signed change of {changed}",
                hex::encode(id),
                shown(row.address),
                operator(row.operator)
            ));
        } else if now < end(row.changed_at) {
            ui.show(&format!("{}  removed by the change of {changed}", hex::encode(id)));
        }
    }
    Ok(())
}

/// Refuses a change that the registry would refuse, and describes the others: what the change
/// says, beside what the list says now. `known` is a state that the list may not be older than,
/// and becomes the one it was read at.
async fn examine(
    chain: &dyn RegistryChain,
    registry: &MsgAddressInt,
    change: &RelayChange,
    ahead: u64,
    known: &mut u64,
) -> anyhow::Result<(Vec<String>, Option<RelayRow>)> {
    ensure!(
        registry.address().get_bytestring(0)[..] == change.registry[..],
        "the change is for the registry -1:{}, and the one of this network is {registry}",
        hex::encode(change.registry)
    );
    let view = read_registry(chain, registry, known, OLDER_ANSWERS).await;
    let view = view.context(NOTHING_SENT)?;
    let now = view.time;
    let (written, end) = (u64::from(change.created_at), end(change.created_at));
    ensure!(now < end, "the change has expired: it was good until {}", format_ts(end));
    ensure!(
        written <= now.saturating_add(ahead),
        "the change is from the future: it was written at {}, and the chain has {}",
        format_ts(written),
        format_ts(now)
    );
    let rows = relay_rows(view.data)?;
    let row = rows.get(&change.adnl_id).copied();
    let present = row.filter(|row| row.operator.is_some());
    let what = match (change.operator, present) {
        (None, Some(_)) => "remove this relay",
        (None, None) => "keep this relay out; it is not in the list now",
        (Some(_), Some(_)) => "replace the entry of this relay",
        (Some(_), None) => "add this relay",
    };
    let lines = vec![
        format!("change:   {what}"),
        format!("relay:    {}", hex::encode(change.adnl_id)),
        format!(
            "operator: {} -> {}",
            operator(present.and_then(|row| row.operator)),
            operator(change.operator)
        ),
        format!(
            "address:  {} -> {}",
            shown(present.and_then(|row| row.address)),
            shown(change.address)
        ),
        format!("written:  {}", format_ts(written)),
        format!("good until: {}", format_ts(end)),
        format!("hash:     {}", hex::encode(change.hash()?)),
    ];
    // Left to the caller when it is this very change: then there is nothing more to do.
    if row != Some(row_after(change)) {
        ensure!(
            row.is_none_or(|row| row.changed_at < change.created_at),
            "a change of this relay that is as new or newer has already been carried out"
        );
        check_limits(rows, change, now)?;
    }
    Ok((lines, row))
}

/// As the registry does it: the change takes its place in the list, removed relays whose time is
/// over are forgotten, and the rest is counted.
fn check_limits(
    mut rows: BTreeMap<[u8; 32], RelayRow>,
    change: &RelayChange,
    now: u64,
) -> anyhow::Result<()> {
    rows.insert(change.adnl_id, row_after(change));
    rows.retain(|_, row| row.operator.is_some() || now < end(row.changed_at));
    let in_use = rows.values().filter(|row| row.operator.is_some()).count();
    ensure!(
        in_use <= MAX_RELAYS,
        "the list already has {MAX_RELAYS} relays; one has to be removed first"
    );
    if rows.len() > MAX_RELAY_ROWS {
        let next = rows
            .iter()
            .filter(|(id, row)| **id != change.adnl_id && row.operator.is_none())
            .map(|(_, row)| end(row.changed_at))
            .min()
            .context("the list has too many rows and no removed relay")?;
        anyhow::bail!(
            "the list already has {MAX_RELAY_ROWS} rows, with those of removed relays. The oldest \
             removed one is forgotten at {}, and then there is room",
            format_ts(next)
        );
    }
    Ok(())
}

fn row_after(change: &RelayChange) -> RelayRow {
    RelayRow { address: change.address, operator: change.operator, changed_at: change.created_at }
}

pub(super) async fn propose(
    chain: &dyn RegistryChain,
    adnl_id: [u8; 32],
    operator: Option<[u8; 32]>,
    address: Option<SocketAddrV4>,
    ui: &mut dyn Ui,
) -> anyhow::Result<RelayChange> {
    let registry = find_registry(chain).await?;
    // The time of the chain: a wrong clock of this machine must not spoil the signatures.
    let mut known = 0;
    let view = read_registry(chain, &registry, &mut known, 0).await?;
    let change = RelayChange {
        registry: registry.address().get_bytestring(0).as_slice().try_into()?,
        created_at: u32::try_from(view.time).context("the time of the chain does not fit")?,
        adnl_id,
        operator,
        address,
    };
    let (lines, row) = examine(chain, &registry, &change, 0, &mut known).await?;
    ensure!(row != Some(row_after(&change)), "this change has just been carried out");
    lines.iter().for_each(|line| ui.show(line));
    Ok(change)
}

/// The node sees nothing but a hash, so the content is shown here, before it is asked.
pub(super) async fn sign(
    chain: &dyn RegistryChain,
    change: &RelayChange,
    ui: &mut dyn Ui,
) -> anyhow::Result<Option<RelaySignature>> {
    let registry = find_registry(chain).await?;
    let (lines, row) = examine(chain, &registry, change, MAX_AHEAD, &mut 0).await?;
    ensure!(row != Some(row_after(change)), "this change has already been carried out");
    let network = chain.network_id().await?;
    ui.show(&format!("network:  {network}"));
    ui.show(&format!("registry: {registry}"));
    lines.iter().for_each(|line| ui.show(line));
    if !ui.confirm("Sign this change as a validator?")? {
        return Ok(None);
    }
    let hash = change.hash()?;
    for _ in 0..SIGN_ATTEMPTS {
        let (validator_id, vote) = chain.vote(&hash).await?;
        let (set, validators) = chain.validators().await?;
        let signature = RelaySignature::from_vote(&vote, validator_id, set)
            .context("the node's answer cannot be read")?;
        ensure!(signature.change == hash, "the node signed something else");
        for validator in validators.list() {
            if validator.validator_id()? == signature.validator_id
                && validator.pq_key().is_some_and(|key| signature.is_right(network, key))
            {
                return Ok(Some(signature));
            }
        }
        chain.pause().await;
    }
    anyhow::bail!(
        "the node's signature does not fit the present validator set, so nothing was written. If \
         the set has just changed, repeat the command in a minute"
    )
}

pub(super) struct Submission<'a> {
    pub(super) change: RelayChange,
    pub(super) signatures: &'a [PathBuf],
    pub(super) wallet: MsgAddressInt,
    pub(super) yes: bool,
    pub(super) forget_earlier: bool,
}

/// The signatures to send, by the present position of the validators, and how many of them are
/// of the smallest suite and of the others.
struct Chosen {
    signatures: BTreeMap<u16, RelaySignature>,
    narrow: i64,
    wide: i64,
}

/// Takes enough signatures and keeps the message short. Those that do not count are named.
async fn choose(
    chain: &dyn RegistryChain,
    change: &RelayChange,
    files: &[PathBuf],
    ui: &mut dyn Ui,
) -> anyhow::Result<Chosen> {
    ensure!(files.len() <= MAX_SIGNATURE_FILES, "more than {MAX_SIGNATURE_FILES} signatures");
    let network = chain.network_id().await?;
    let hash = change.hash()?;
    let (_, validators) = chain.validators().await?;
    let mut present = BTreeMap::new();
    for (position, validator) in validators.list().iter().enumerate() {
        present.insert(validator.validator_id()?, (u16::try_from(position)?, validator));
    }
    let check = |file: &Path| -> anyhow::Result<RelaySignature> {
        let signature = RelaySignature::from_boc(&read_small(file)?)?;
        ensure!(signature.change == hash, "it is for another change");
        let id = &signature.validator_id;
        let (_, validator) = present
            .get(id)
            .with_context(|| format!("{} is not in the present set", hex::encode(id)))?;
        ensure!(
            validator.pq_key().is_some_and(|key| signature.is_right(network, key)),
            "it is wrong under the present key of {}",
            hex::encode(id)
        );
        Ok(signature)
    };
    let mut signed = BTreeMap::new();
    for file in files {
        match check(file) {
            Ok(signature) => {
                signed.insert(signature.validator_id.clone(), signature);
            }
            Err(error) => ui.show(&format!("not counted: {}: {error:#}", file.display())),
        }
    }
    let (part, of) = if change.operator.is_some() { (2, 3) } else { (1, 2) };
    let total = u128::from(validators.total_weight());
    let needed = total
        .checked_mul(part)
        .and_then(|weight| weight.checked_div(of))
        .and_then(|weight| weight.checked_add(1))
        .context("the weight of the validator set overflows")?;

    // The heaviest first, for the names of the missing ones and for the choice in each suite.
    let mut order = present.iter().collect::<Vec<_>>();
    order.sort_by_key(|(_, (position, validator))| (u64::MAX - validator.weight, *position));
    let mut suites = [MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID]
        .map(|algorithm| (algorithm, Suite { size: 0, sums: vec![0], signatures: Vec::new() }));
    let mut weight = 0u128;
    let mut absent = Vec::new();
    for (id, (position, validator)) in order {
        let Some(signature) = signed.remove(id) else {
            absent.push(hex::encode(id));
            continue;
        };
        weight = weight.saturating_add(validator.weight.into());
        for (algorithm, suite) in &mut suites {
            if validator.pq_key().is_some_and(|key| key.algorithm_id == *algorithm) {
                suite.add(change, *position, validator.weight, signature.clone())?;
            }
        }
    }
    let [(_, narrow), (_, middle), (_, wide)] = suites;
    let counts = numbers_to_send([&narrow, &middle, &wide], needed).with_context(|| {
        format!(
            "not enough signatures, so nothing is sent. They have a weight of {weight} of \
             {total}, and {needed} are needed. Missing are the signatures of {}",
            absent.join(", ")
        )
    })?;
    let chosen = Chosen {
        narrow: i64::try_from(counts[0])?,
        wide: i64::try_from(counts[1].saturating_add(counts[2]))?,
        signatures: [narrow, middle, wide]
            .into_iter()
            .zip(counts)
            .flat_map(|(suite, count)| suite.signatures.into_iter().take(count))
            .collect(),
    };
    ui.show(&format!(
        "signed:   weight {weight} of {total}, and {needed} are needed; {} signatures are sent",
        chosen.signatures.len()
    ));
    Ok(chosen)
}

/// The signatures of one suite, the heaviest first. All have the same size.
struct Suite {
    /// What one of them adds to the message.
    size: usize,
    /// The weight of the first ones together, for every number of them from none to all.
    sums: Vec<u128>,
    signatures: Vec<(u16, RelaySignature)>,
}

impl Suite {
    fn add(
        &mut self,
        change: &RelayChange,
        position: u16,
        weight: u64,
        signature: RelaySignature,
    ) -> anyhow::Result<()> {
        if self.signatures.is_empty() {
            let size = |signatures: &BTreeMap<_, _>| -> anyhow::Result<usize> {
                Ok(write_boc(&relay_submission_body(0, change, signatures)?)?.len())
            };
            let one = BTreeMap::from([(position, signature.clone())]);
            self.size = size(&one)?.saturating_sub(size(&BTreeMap::new())?);
        }
        let sum = self.sums.last().copied().unwrap_or_default();
        self.sums.push(sum.saturating_add(weight.into()));
        self.signatures.push((position, signature));
        Ok(())
    }
}

/// How many signatures of each suite are sent: enough weight in a message that is as short as can
/// be by an estimate. In one suite the heaviest go first, so only the numbers have to be tried.
///
/// The choice goes by an estimate of the length. In 2300 random sets the estimate was up to 450
/// bytes off, and no other choice of the numbers per suite was shorter. The complete message is
/// measured afterwards, so in a rare case it may be refused although another choice would fit.
fn numbers_to_send([first, second, third]: [&Suite; 3], needed: u128) -> Option<[usize; 3]> {
    let mut best = None;
    for (a, sum_a) in first.sums.iter().enumerate() {
        for (b, sum_b) in second.sums.iter().enumerate() {
            let rest = needed.saturating_sub(sum_a.saturating_add(*sum_b));
            let c = third.sums.partition_point(|sum| *sum < rest);
            if c == third.sums.len() {
                continue;
            }
            let size = [(a, first), (b, second), (c, third)]
                .iter()
                .fold(0usize, |size, (count, suite)| {
                    size.saturating_add(count.saturating_mul(suite.size))
                });
            if best.is_none_or(|(least, _)| size < least) {
                best = Some((size, [a, b, c]));
            }
        }
    }
    best.map(|(_, counts)| counts)
}

pub(super) async fn submit(
    chain: &dyn RegistryChain,
    submission: &Submission<'_>,
    config: &Path,
    ui: &mut dyn Ui,
) -> anyhow::Result<Outcome> {
    let change = &submission.change;
    let registry = find_registry(chain).await?;
    // Of the relay: also its operator's own change of the address waits for this one.
    let journal = Journal::open(config, chain.network_id().await?, &change.adnl_id)?;
    let forget = submission.forget_earlier;
    let wallet = &submission.wallet;
    let earlier = super::settle_earlier(chain, &registry, wallet, forget, &journal, ui).await?;
    let Some(mut seen) = earlier else {
        return Ok(Outcome::Cancelled);
    };
    // The registry accepts no change from the future at all.
    let examined = examine(chain, &registry, change, 0, &mut seen.registry).await;
    journal.note(&registry, seen.registry)?;
    let (mut lines, row) = examined?;
    if row == Some(row_after(change)) {
        return Ok(Outcome::NothingToDo);
    }
    let chosen = choose(chain, change, submission.signatures, ui).await?;
    if chain.open_election().await?.is_some() {
        lines.push(ELECTION_WARNING.to_owned());
    }
    let entry = Entry {
        registry: &registry,
        wallet,
        seen,
        name: format!("relay change {}", hex::encode(change.hash()?)),
        price: chain
            .price(&registry, "get_min_relay_change_value", &[chosen.narrow, chosen.wide])
            .await?,
        body: &|query_id| relay_submission_body(query_id, change, &chosen.signatures),
        missing: &|data| {
            let row = relay_rows(data)?.remove(&change.adnl_id);
            // Its operator may already have changed the address.
            let written = row.is_some_and(|row| {
                row.operator == change.operator && row.changed_at == change.created_at
            });
            Ok((!written).then(|| "another entry for this relay".to_owned()))
        },
    };
    entry.write(chain, &lines, submission.yes, &journal, ui).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::{UInt256, consensus_suite_lengths};
    use rand::{Rng, SeedableRng, rngs::StdRng};

    /// The choice goes by an estimate of the length: how far off that is, and that no other choice
    /// of the numbers makes a shorter message.
    #[test]
    fn no_other_numbers_of_signatures_make_a_shorter_message() {
        let change = RelayChange {
            registry: [1; 32],
            created_at: 1,
            adnl_id: [2; 32],
            operator: Some([3; 32]),
            address: Some("203.0.113.7:30303".parse().unwrap()),
        };
        let mut random = StdRng::seed_from_u64(1);
        let length = |suites: &[Suite; 3], counts: [usize; 3]| {
            let signatures = suites
                .iter()
                .zip(counts)
                .flat_map(|(suite, count)| suite.signatures[..count].iter().cloned())
                .collect();
            write_boc(&relay_submission_body(0, &change, &signatures).unwrap()).unwrap().len()
        };
        let empty = length(&suites_of(&change, &mut random, 0).0, [0; 3]);
        let (mut off, mut lost) = (0, 0);
        for _ in 0..300 {
            let validators = random.gen_range(2..=21);
            let (suites, total) = suites_of(&change, &mut random, validators);
            let needed = total * 2 / 3 + 1;
            let [a, b, c] = &suites;
            let counts = numbers_to_send([a, b, c], needed).unwrap();
            let estimate = |counts: [usize; 3]| {
                suites.iter().zip(counts).map(|(suite, count)| suite.size * count).sum::<usize>()
            };
            let real = length(&suites, counts);
            off = off.max(real.abs_diff(empty + estimate(counts)));
            // Every other choice that could be shorter after all.
            for i in 0..a.sums.len() {
                for j in 0..b.sums.len() {
                    for k in 0..c.sums.len() {
                        let near = estimate([i, j, k]) < estimate(counts) + 1000;
                        if a.sums[i] + b.sums[j] + c.sums[k] >= needed && near {
                            lost = lost.max(real.saturating_sub(length(&suites, [i, j, k])));
                        }
                    }
                }
            }
        }
        assert!(off <= 450, "the estimate is {off} bytes off");
        assert_eq!(lost, 0, "another choice is shorter by so many bytes");
    }

    fn suites_of(change: &RelayChange, random: &mut StdRng, count: u16) -> ([Suite; 3], u128) {
        let mut suites = [0; 3].map(|size| Suite { size, sums: vec![0], signatures: Vec::new() });
        let mut weights = (0..count).map(|_| random.gen_range(80..=120)).collect::<Vec<u64>>();
        weights.sort_by_key(|weight| std::cmp::Reverse(*weight));
        for (position, weight) in weights.iter().enumerate() {
            let suite = random.gen_range(0..3);
            let algorithm =
                [MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID][suite];
            let mut signature = vec![0; consensus_suite_lengths(algorithm).unwrap().1];
            random.fill(&mut signature[..]);
            let signature = RelaySignature {
                change: change.hash().unwrap(),
                validator_id: UInt256::from(random.r#gen::<[u8; 32]>()),
                signed_set: UInt256::from([4; 32]),
                signed_idx: position as u16,
                signature,
            };
            suites[suite].add(change, position as u16, *weight, signature).unwrap();
        }
        (suites, weights.iter().map(|weight| u128::from(*weight)).sum())
    }
}
