// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
mod endpoints;
mod relays;

use super::*;
use chain_block::{BuilderData, HashmapE, HashmapType, IBitstring, write_boc};
use contracts::validator_registry::registry_address;
use std::sync::Mutex;

const WALLET: u8 = 0x66;
const POOL: u8 = 0x55;
const OTHER: u8 = 0x77;
const NOW: u64 = 1_800_000_000;
const MIN: u64 = 30_500_000;
const MIN_SWEEP: u64 = 250_500_000;

fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn masterchain(byte: u8) -> MsgAddressInt {
    MsgAddressInt::with_params(-1, id(byte)).unwrap()
}

fn address(text: &str) -> SocketAddrV4 {
    text.parse().unwrap()
}

/// What happens to the next message the wallet signs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Next {
    Executes,
    /// Executes, and another message changes the row before it is read.
    IsUndone,
    /// The wallet has sent it, and the registry has not received it.
    IsOnTheWay,
    IsRefused(i32),
    IsNotPaid,
    LosesItsSeqno,
    Expires,
    IsNeverSeen,
}

struct State {
    network: i32,
    named: Option<[u8; 32]>,
    row: Option<RegistryRow>,
    seqno: u32,
    balance: u64,
    time: u64,
    wallet_steps: Vec<Step>,
    registry_steps: Vec<Step>,
    election: Option<Vec<Vec<u8>>>,
    advertised: Option<SocketAddrV4>,
    next: Next,
    unreadable: bool,
    /// Only the state of the wallet is not told; its transactions are.
    wallet_unreadable: bool,
    /// The two answers about the wallet do not agree.
    wallet_changes: bool,
    /// An endpoint that lags.
    late: Late,
    /// The node has thrown the old transactions away.
    history_gone: bool,
    /// The same for the account whose newest transaction has this time.
    history_gone_at: Option<u64>,
    signed: Vec<Payment>,
    sent: usize,
    pauses: usize,
    /// The process is ended in this pause.
    ends_in_pause: Option<usize>,
    /// Another message reaches the registry at this time, right after the one of the wallet.
    change_after: Option<u64>,
    /// The real contract, for the tests that need its rules.
    contract: Option<tos_sandbox::Blockchain>,
    /// The validators, and those that follow them once the node has signed.
    validators: (UInt256, ValidatorSet),
    next_validators: Option<(UInt256, ValidatorSet)>,
    /// Parameter 36, and whether an answer about it comes.
    next_set: Option<ValidatorSet>,
    next_set_unreadable: bool,
    /// The validator of the node, and how often it has signed.
    voter: Option<relays::Voter>,
    votes: usize,
    message_limit: usize,
}

/// Answers of an endpoint that is behind: after `current` reads of the account, the next `old`
/// ones show it as it was.
#[derive(Default)]
struct Late {
    registry: Option<(usize, usize, Vec<u8>, Position)>,
    wallet: Option<(usize, WalletView)>,
}

/// A network with one registry, one wallet and nobody else.
struct FakeChain(Mutex<State>);

fn append(
    steps: &mut Vec<Step>,
    lt: u64,
    inbound: [u8; 32],
    outbound: Vec<[u8; 32]>,
    failure: Option<i32>,
) {
    let previous = steps.last().map(|step| step.position.clone()).unwrap_or_default();
    let mut hash = inbound;
    hash[0] ^= 0xff;
    steps.push(Step {
        position: Position { lt, hash },
        previous,
        inbound: Some(inbound),
        outbound,
        failure,
    });
}

impl FakeChain {
    fn new(row: Option<RegistryRow>) -> Self {
        let mut wallet_steps = Vec::new();
        append(&mut wallet_steps, 100, id(1), vec![], None);
        let mut registry_steps = Vec::new();
        append(&mut registry_steps, 90, id(2), vec![], None);
        Self(Mutex::new(State {
            network: -7,
            named: Some(
                registry_address(0).unwrap().address().get_bytestring(0).try_into().unwrap(),
            ),
            row,
            seqno: 7,
            balance: 10_000_000_000,
            time: NOW,
            wallet_steps,
            registry_steps,
            election: None,
            advertised: None,
            next: Next::Executes,
            unreadable: false,
            wallet_unreadable: false,
            wallet_changes: false,
            late: Late::default(),
            history_gone: false,
            history_gone_at: None,
            signed: Vec::new(),
            sent: 0,
            pauses: 0,
            ends_in_pause: None,
            change_after: None,
            contract: None,
            validators: Default::default(),
            next_validators: None,
            next_set: None,
            next_set_unreadable: false,
            voter: None,
            votes: 0,
            message_limit: 65_535,
        }))
    }

    fn with(self, change: impl FnOnce(&mut State)) -> Self {
        change(&mut self.0.lock().unwrap());
        self
    }

    fn change(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.0.lock().unwrap());
    }

    /// The registry as it is now, for a later [`Late`].
    fn registry_now(&self) -> (Vec<u8>, Position) {
        let state = self.0.lock().unwrap();
        (state.table_now(), state.registry_steps.last().unwrap().position.clone())
    }

    /// After `current` reads the next `old` ones of the registry show `then`.
    fn show_later(&self, current: usize, old: usize, then: &(Vec<u8>, Position)) {
        let late = Some((current, old, then.0.clone(), then.1.clone()));
        self.change(|state| state.late.registry = late);
    }

    fn signed(&self) -> Vec<Payment> {
        self.0.lock().unwrap().signed.clone()
    }

    fn sent(&self) -> usize {
        self.0.lock().unwrap().sent
    }

    fn table(row: Option<RegistryRow>) -> Vec<u8> {
        let mut rows = HashmapE::with_bit_len(256);
        if let Some(row) = row {
            let mut value = BuilderData::new();
            let (ip, port) = row.address.map_or((0, 0), |a| (u32::from(*a.ip()), a.port()));
            value.append_u32(ip).unwrap();
            value.append_u16(port).unwrap();
            value.append_raw(&row.operator, 256).unwrap();
            for key in [POOL, WALLET] {
                rows.set_builder(masterchain(key).address().clone(), &value).unwrap();
            }
        }
        let mut data = BuilderData::new();
        data.append_u8(2).unwrap();
        data.append_u32(0).unwrap();
        data.append_u16(u16::from(row.is_some())).unwrap();
        data.append_bit_bool(row.is_some()).unwrap();
        data.append_bit_zero().unwrap(); // no relays
        if let Some(root) = rows.data() {
            data.checked_append_reference(root.clone()).unwrap();
        }
        write_boc(&data.into_cell().unwrap()).unwrap()
    }
}

impl State {
    fn table_now(&self) -> Vec<u8> {
        match &self.contract {
            Some(contract) => relays::data(contract),
            None => FakeChain::table(self.row),
        }
    }

    /// The old registry, when this read is one of the late ones.
    fn late_registry(&mut self) -> Option<(Vec<u8>, Position)> {
        match &mut self.late.registry {
            Some((0, 0, ..)) | None => None,
            Some((0, old, data, position)) => {
                *old -= 1;
                Some((data.clone(), position.clone()))
            }
            Some((current, ..)) => {
                *current -= 1;
                None
            }
        }
    }

    /// Runs the last signed message as a validator would.
    fn run(&mut self) {
        let payment = self.signed.last().unwrap().clone();
        let external = external_hash(&payment);
        let order = id(0xa0);
        if self.next != Next::Expires && self.next != Next::IsNeverSeen {
            self.seqno += 1;
        }
        // Later than all that has happened, as the chain counts.
        let newest = |steps: &[Step]| steps.last().unwrap().position.lt;
        let lt = newest(&self.wallet_steps).max(newest(&self.registry_steps)).max(1000) + 1;
        match self.next {
            Next::Expires => self.time = u64::from(payment.valid_until) + 1,
            Next::IsNeverSeen => {}
            Next::LosesItsSeqno => append(&mut self.wallet_steps, lt, id(9), vec![id(8)], None),
            Next::IsNotPaid => append(&mut self.wallet_steps, lt, external, vec![], None),
            Next::IsOnTheWay => {
                append(&mut self.wallet_steps, lt, external, vec![order], None);
                if let Some(lt) = self.change_after.take() {
                    append(&mut self.registry_steps, lt, id(3), vec![], None);
                }
            }
            Next::Executes | Next::IsUndone | Next::IsRefused(_) => {
                append(&mut self.wallet_steps, lt, external, vec![order], None);
                if let Some(contract) = &mut self.contract {
                    let failure = relays::execute(contract, &payment, self.time);
                    append(&mut self.registry_steps, lt + 1, order, vec![], failure);
                    return;
                }
                let failure = match self.next {
                    Next::IsRefused(code) => Some(code),
                    _ => None,
                };
                append(&mut self.registry_steps, lt + 1, order, vec![], failure);
                if let Some(lt) = self.change_after.take() {
                    append(&mut self.registry_steps, lt, id(3), vec![], None);
                }
                if self.next == Next::Executes {
                    let mut body = chain_block::SliceData::load_cell(payment.body).unwrap();
                    body.move_by(32 + 64 + 256).unwrap();
                    let operator = body.get_next_u256().unwrap();
                    let ip = std::net::Ipv4Addr::from(body.get_next_u32().unwrap());
                    let port = body.get_next_u16().unwrap();
                    let address = (port != 0).then(|| SocketAddrV4::new(ip, port));
                    self.row = Some(RegistryRow { address, operator });
                }
            }
        }
    }
}

fn external_hash(payment: &Payment) -> [u8; 32] {
    let mut hash = id(0xe0);
    hash[..4].copy_from_slice(&payment.seqno.to_be_bytes());
    hash
}

#[async_trait::async_trait]
impl RegistryChain for FakeChain {
    async fn network_id(&self) -> anyhow::Result<i32> {
        Ok(self.0.lock().unwrap().network)
    }
    async fn named_registry(&self) -> anyhow::Result<Option<[u8; 32]>> {
        Ok(self.0.lock().unwrap().named)
    }
    async fn account(&self, address: &MsgAddressInt) -> anyhow::Result<AccountView> {
        let mut state = self.0.lock().unwrap();
        ensure!(!state.unreadable, "no answer");
        let registry = *address == registry_address(0).unwrap();
        let late = if registry { state.late_registry() } else { None };
        let steps = if registry { &state.registry_steps } else { &state.wallet_steps };
        let (data, last) =
            late.unwrap_or_else(|| (state.table_now(), steps.last().unwrap().position.clone()));
        Ok(AccountView {
            active: true,
            // The compiled contract; its hash is compared with the one of the build.
            code: chain_block::base64_decode(include_str!(
                "../fixtures/validator_registry_code.b64"
            ))
            .unwrap(),
            data,
            time: state.time,
            last,
        })
    }
    async fn wallet(
        &self,
        address: &MsgAddressInt,
    ) -> anyhow::Result<(u64, anyhow::Result<WalletView>)> {
        // Both wallets have the same history.
        assert!([WALLET, OTHER].map(masterchain).contains(address));
        let mut state = self.0.lock().unwrap();
        ensure!(!state.unreadable && !state.wallet_unreadable, "no answer");
        if let Some((old, view)) = &mut state.late.wallet
            && *old > 0
        {
            *old -= 1;
            return Ok((view.last_lt, Ok(*view)));
        }
        let last_lt = state.wallet_steps.last().unwrap().position.lt;
        if state.wallet_changes {
            return Ok((last_lt, Err(anyhow::anyhow!("changed while it was read"))));
        }
        let (seqno, balance, time) = (state.seqno, state.balance, state.time);
        Ok((last_lt, Ok(WalletView { seqno, balance, time, last_lt })))
    }
    async fn price(
        &self,
        registry: &MsgAddressInt,
        getter: &str,
        arguments: &[i64],
    ) -> anyhow::Result<u64> {
        assert_eq!(*registry, registry_address(0).unwrap());
        if let Some(contract) = &self.0.lock().unwrap().contract {
            return Ok(relays::price(contract, getter, arguments));
        }
        assert_eq!(getter, "get_min_value");
        Ok(if arguments == [-1] { MIN_SWEEP } else { MIN })
    }
    async fn validators(&self) -> anyhow::Result<(UInt256, ValidatorSet)> {
        Ok(self.0.lock().unwrap().validators.clone())
    }
    async fn next_validators(&self) -> anyhow::Result<Option<ValidatorSet>> {
        let state = self.0.lock().unwrap();
        ensure!(!state.next_set_unreadable, "no answer");
        Ok(state.next_set.clone())
    }
    async fn message_limit(&self) -> anyhow::Result<usize> {
        Ok(self.0.lock().unwrap().message_limit)
    }
    async fn vote(&self, hash: &UInt256) -> anyhow::Result<(UInt256, Vec<u8>)> {
        let mut state = self.0.lock().unwrap();
        state.votes += 1;
        let (set, validators) = state.validators.clone();
        if let Some(next) = state.next_validators.take() {
            state.validators = next;
        }
        state.voter.as_ref().context("the node is not a validator")?.vote(&set, &validators, hash)
    }
    async fn history(&self, address: &MsgAddressInt, from: &Position) -> anyhow::Result<Vec<Step>> {
        let state = self.0.lock().unwrap();
        ensure!(
            !state.history_gone && state.history_gone_at != Some(from.lt),
            "cannot find the block"
        );
        let registry = *address == registry_address(0).unwrap();
        let steps = if registry { &state.registry_steps } else { &state.wallet_steps };
        // Two at a time, so that a search has to go on.
        Ok(steps.iter().rev().skip_while(|step| step.position != *from).take(2).cloned().collect())
    }
    async fn open_election(&self) -> anyhow::Result<Option<Vec<Vec<u8>>>> {
        Ok(self.0.lock().unwrap().election.clone())
    }
    async fn advertised(&self) -> anyhow::Result<Option<SocketAddrV4>> {
        Ok(self.0.lock().unwrap().advertised)
    }
    async fn wallet_fees(&self, _body: &Cell) -> anyhow::Result<u128> {
        Ok(20_000_000)
    }
    async fn sign(&self, payment: &Payment) -> anyhow::Result<Signed> {
        self.0.lock().unwrap().signed.push(payment.clone());
        // Lets another run take its turn between reading and sending.
        tokio::task::yield_now().await;
        // A real one has the envelope of the wallet around it.
        Ok(Signed { boc: write_boc(&payment.body)?, hash: external_hash(payment) })
    }
    async fn send(&self, _signed: &Signed) -> anyhow::Result<()> {
        let mut state = self.0.lock().unwrap();
        state.sent += 1;
        state.run();
        // The answer is lost although the message went out.
        anyhow::bail!("connection reset")
    }
    async fn pause(&self) {
        let ends = {
            let mut state = self.0.lock().unwrap();
            state.pauses += 1;
            state.ends_in_pause == Some(state.pauses)
        };
        if ends {
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Default)]
struct Script {
    lines: Vec<String>,
    refuse: bool,
    asked: Vec<String>,
}

impl Ui for Script {
    fn show(&mut self, line: &str) {
        self.lines.push(line.to_owned());
    }
    fn confirm(&mut self, question: &str) -> anyhow::Result<bool> {
        self.asked.push(question.to_owned());
        Ok(!self.refuse)
    }
}

struct Desk {
    _dir: tempfile::TempDir,
    config: PathBuf,
    ui: Script,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config = dir.path().join("tosctl-config.json");
        Self { _dir: dir, config, ui: Script::default() }
    }

    fn record(&self) -> Record {
        Journal::open(&self.config, -7, &id(POOL)).unwrap().record.clone()
    }

    fn save(&self, record: &Record) {
        Journal::open(&self.config, -7, &id(POOL)).unwrap().save(record.clone()).unwrap();
    }

    fn attempt(&self) -> Option<Attempt> {
        self.record().last
    }

    fn registry_lt(&self) -> u64 {
        self.record().seen[&registry_address(0).unwrap().to_string()]
    }

    fn wallet_lt(&self) -> u64 {
        self.record().seen[&masterchain(WALLET).to_string()]
    }

    /// Records a time of the wallet or of the registry. Returns the record.
    fn know(&self, of_wallet: bool, lt: u64) -> Record {
        let mut record = self.record();
        let account = if of_wallet { masterchain(WALLET) } else { registry_address(0).unwrap() };
        record.seen.insert(account.to_string(), lt);
        self.save(&record);
        record
    }

    async fn run(
        &mut self,
        chain: &FakeChain,
        account: &Account,
        to: Option<&str>,
    ) -> anyhow::Result<Outcome> {
        let order =
            Order { relay: None, address: to.map(address), yes: false, forget_earlier: false };
        set_address(chain, account, &order, &self.config, &mut self.ui).await
    }

    async fn forget(&mut self, chain: &FakeChain, to: Option<&str>) -> anyhow::Result<Outcome> {
        let order =
            Order { relay: None, address: to.map(address), yes: false, forget_earlier: true };
        set_address(chain, &pooled(), &order, &self.config, &mut self.ui).await
    }
}

fn pooled() -> Account {
    Account { validator_id: masterchain(POOL), wallet: masterchain(WALLET) }
}

fn direct() -> Account {
    Account { validator_id: masterchain(WALLET), wallet: masterchain(WALLET) }
}

fn row(operator: u8, to: Option<&str>) -> Option<RegistryRow> {
    Some(RegistryRow { address: to.map(address), operator: id(operator) })
}

const OLD: &str = "8.8.8.8:30303";
const NEW: &str = "9.9.9.9:30304";

#[tokio::test]
async fn the_address_is_changed_with_one_message() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
    let signed = chain.signed();
    assert_eq!((signed.len(), chain.sent()), (1, 1));
    assert_eq!(signed[0].destination, registry_address(0).unwrap());
    // A fifth above the price without a sweep.
    assert_eq!(signed[0].value, 36_600_000);
    assert_eq!(u64::from(signed[0].valid_until), NOW + 120);
    let expected = registration_body(
        query_id(7, signed[0].valid_until),
        &masterchain(POOL),
        &masterchain(WALLET),
        Some(address(NEW)),
    )
    .unwrap();
    assert_eq!(signed[0].body.repr_hash(), expected.repr_hash());
    assert!(desk.attempt().unwrap().settled);
    assert!(desk.ui.lines.iter().any(|line| line.contains(OLD) && line.contains(NEW)));
    // The same again: there is nothing left to do.
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    assert_eq!(chain.sent(), 1);
    // And back to no address at all.
    assert_eq!(desk.run(&chain, &pooled(), None).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 2);
}

#[tokio::test]
async fn nothing_is_paid_to_an_address_the_chain_only_names() {
    let chain = FakeChain::new(row(WALLET, None)).with(|state| state.named = Some(id(OTHER)));
    let error = Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap_err().to_string();
    assert!(error.contains("not a validator registry"), "{error}");
    // The node reads zero like an absent parameter.
    for unset in [None, Some([0; 32])] {
        chain.change(|state| state.named = unset);
        let error = Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap_err().to_string();
        assert!(error.contains("no validator registry"), "{error}");
    }
    assert!(chain.signed().is_empty());
}

#[tokio::test]
async fn only_the_named_operator_writes_the_row_of_a_pool() {
    let chain = FakeChain::new(row(OTHER, Some(OLD)));
    let error = Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap_err().to_string();
    assert!(error.contains("may not write"), "{error}");
    let chain = FakeChain::new(None);
    let error = Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap_err().to_string();
    assert!(error.contains("as the operator first"), "{error}");
    assert!(chain.signed().is_empty());
}

#[tokio::test]
async fn a_wallet_that_stakes_itself_opens_its_own_row() {
    let chain = FakeChain::new(None).with(|state| state.validators = relays::set_of(&[WALLET]));
    assert_eq!(Desk::new().run(&chain, &direct(), Some(NEW)).await.unwrap(), Outcome::Done);
    // A new row can need a sweep of the table.
    assert_eq!(chain.signed()[0].value, 300_600_000);
    // It also takes its row back from an operator it had named, even for the same address.
    let chain = FakeChain::new(row(OTHER, Some(OLD)));
    assert_eq!(Desk::new().run(&chain, &direct(), Some(OLD)).await.unwrap(), Outcome::Done);
}

#[tokio::test]
async fn a_first_row_needs_a_place_in_the_current_or_the_next_set() {
    let present = relays::set_of(&[POOL, OTHER]);
    let chain = FakeChain::new(None).with(|state| state.validators = present.clone());
    let others = relays::set_of(&[OTHER]).1;
    for next in [None, Some(others.clone())] {
        chain.change(|state| state.next_set = next);
        let mut desk = Desk::new();
        let error = desk.run(&chain, &direct(), Some(NEW)).await.unwrap_err().to_string();
        assert!(error.contains("parameters 34 and 36"), "{error}");
        assert!(error.contains("once an election has chosen it"), "{error}");
        assert!(desk.ui.asked.is_empty() && chain.signed().is_empty());
    }
    // An answer that does not come is not an absent set.
    chain.change(|state| state.next_set_unreadable = true);
    let mut desk = Desk::new();
    let error = desk.run(&chain, &direct(), Some(NEW)).await.unwrap_err();
    assert!(format!("{error:#}").contains("cannot read the validator sets"), "{error:#}");
    assert!(desk.ui.asked.is_empty() && chain.signed().is_empty());
    // Elected for the next round, it has its place already.
    chain.change(|state| {
        state.next_set_unreadable = false;
        state.next_set = Some(relays::set_of(&[OTHER, WALLET]).1);
    });
    assert_eq!(Desk::new().run(&chain, &direct(), Some(NEW)).await.unwrap(), Outcome::Done);
    // A row that is there can be changed also by an account that is in neither set.
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.validators = present);
    assert_eq!(Desk::new().run(&chain, &direct(), Some(NEW)).await.unwrap(), Outcome::Done);
}

#[tokio::test]
async fn there_is_nothing_to_clear_without_a_row() {
    let chain = FakeChain::new(None).with(|state| state.validators = relays::set_of(&[WALLET]));
    for account in [direct(), pooled()] {
        let mut desk = Desk::new();
        assert_eq!(desk.run(&chain, &account, None).await.unwrap(), Outcome::NothingToDo);
        assert!(desk.ui.asked.is_empty());
    }
    assert_eq!((chain.signed().len(), chain.sent()), (0, 0));
    // An earlier message that could still open the row comes first.
    chain.change(|state| state.next = Next::IsNeverSeen);
    let mut desk = Desk::new();
    let outcome = desk.run(&chain, &direct(), Some(NEW)).await.unwrap();
    assert!(matches!(outcome, Outcome::Unknown(_)), "{outcome:?}");
    let error = desk.run(&chain, &direct(), None).await.unwrap_err().to_string();
    assert!(error.contains("still take effect"), "{error}");
    chain.change(|state| state.time = NOW + 121);
    assert_eq!(desk.run(&chain, &direct(), None).await.unwrap(), Outcome::NothingToDo);
    assert_eq!(chain.sent(), 1);
}

#[tokio::test]
async fn a_new_operator_is_shown_before_the_question() {
    let of_operator = |desk: &Desk| {
        desk.ui.lines.iter().filter(|line| line.starts_with("operator:")).cloned().collect()
    };
    let hexadecimal = |byte: u8| hex::encode(id(byte));
    let expected = format!("operator: -1:{} -> -1:{}", hexadecimal(OTHER), hexadecimal(WALLET));
    for to in [OLD, NEW] {
        let chain = FakeChain::new(row(OTHER, Some(OLD)));
        let mut desk = Desk::new();
        desk.ui.refuse = true;
        assert_eq!(desk.run(&chain, &direct(), Some(to)).await.unwrap(), Outcome::Cancelled);
        let shown: Vec<String> = of_operator(&desk);
        assert_eq!((shown, desk.ui.asked.len()), (vec![expected.clone()], 1));
    }
    // The operator stays, or there was none.
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let first = FakeChain::new(None).with(|state| state.validators = relays::set_of(&[WALLET]));
    for chain in [chain, first] {
        let mut desk = Desk::new();
        desk.run(&chain, &direct(), Some(NEW)).await.unwrap();
        let shown: Vec<String> = of_operator(&desk);
        assert!(shown.is_empty(), "{shown:?}");
    }
}

#[tokio::test]
async fn a_refusal_is_told_apart_from_a_message_that_was_not_sent() {
    for (next, expected) in [
        (Next::IsRefused(110), Outcome::Refused(110)),
        (
            Next::IsNotPaid,
            Outcome::NotSent("the wallet accepted the message but did not pay for it"),
        ),
        (
            Next::LosesItsSeqno,
            Outcome::NotSent(
                "the wallet used its sequence number for another message, for example a stake",
            ),
        ),
        (Next::Expires, Outcome::NotSent("the message expired before a validator took it")),
    ] {
        let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = next);
        let mut desk = Desk::new();
        assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), expected, "{next:?}");
        assert!(expected.report().is_err());
        assert_eq!(chain.sent(), 1, "{next:?}");
        assert!(desk.attempt().unwrap().settled);
    }
}

#[tokio::test]
async fn an_unknown_message_stops_the_next_one_until_it_cannot_arrive() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsNeverSeen);
    let mut desk = Desk::new();
    let outcome = desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    assert!(matches!(&outcome, Outcome::Unknown(why) if why.contains("connection reset")));
    assert!(outcome.report().is_err());
    assert!(!desk.attempt().unwrap().settled);
    let sent = chain.sent();
    assert_eq!(sent, 1);

    // It could still execute, and change the row back after a second message. Not even an address
    // the registry shows now is safe.
    for to in [Some(OLD), Some("1.1.1.1:5"), None] {
        let error = desk.run(&chain, &pooled(), to).await.unwrap_err().to_string();
        assert!(error.contains("still take effect"), "{error}");
    }
    chain.change(|state| state.unreadable = true);
    let error = desk.run(&chain, &pooled(), Some("1.1.1.1:5")).await.unwrap_err();
    assert!(format!("{error:#}").contains("cannot be read"), "{error:#}");
    assert_eq!(chain.sent(), sent);

    // Its time is over on the chain, so the next one is safe.
    chain.change(|state| {
        state.unreadable = false;
        state.time = NOW + 121;
        state.next = Next::Executes;
    });
    let outcome = desk.run(&chain, &pooled(), Some("1.1.1.1:5")).await.unwrap();
    assert_eq!((outcome, chain.sent()), (Outcome::Done, sent + 1));
}

#[tokio::test]
async fn an_earlier_message_that_has_executed_does_not_stop_the_next_one() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsNeverSeen);
    let mut desk = Desk::new();
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    // It arrives late, after the command has given up.
    chain.change(|state| {
        state.next = Next::Executes;
        state.run();
    });
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    assert_eq!(desk.run(&chain, &pooled(), Some(OLD)).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 2);
}

/// The endpoints take turns, and one of them can be behind the state that has settled a message.
#[tokio::test]
async fn an_endpoint_that_lags_does_not_make_it_pay_again() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsNeverSeen);
    let mut desk = Desk::new();
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    let before = chain.registry_now();
    chain.change(|state| {
        state.next = Next::Executes;
        state.run();
    });
    // One read finds the transaction, and every later one shows the old row.
    chain.show_later(1, usize::MAX, &before);
    let error = desk.run(&chain, &pooled(), Some(NEW)).await.unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("older state") && error.contains("nothing is sent"), "{error}");
    assert_eq!((chain.signed().len(), chain.sent()), (1, 1));
    // Its position is kept, also when the message has been settled and the endpoint still lags.
    chain.show_later(0, 1, &before);
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    // And also after a message that has changed nothing.
    chain.change(|state| state.next = Next::Expires);
    let outcome = desk.run(&chain, &pooled(), None).await.unwrap();
    assert!(matches!(outcome, Outcome::NotSent(_)), "{outcome:?}");
    chain.show_later(0, 1, &before);
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    assert_eq!(chain.sent(), 2);
}

/// The same addresses exist on every network, so another one says nothing about the message.
#[tokio::test]
async fn another_network_does_not_settle_a_message() {
    let first = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsOnTheWay);
    let mut desk = Desk::new();
    let outcome = desk.run(&first, &pooled(), Some(NEW)).await.unwrap();
    assert!(matches!(outcome, Outcome::Unknown(_)), "{outcome:?}");
    // There the wallet still has the old sequence number after the expiry.
    let second = FakeChain::new(row(WALLET, Some(NEW))).with(|state| {
        state.network = -8;
        state.time = NOW + 1000;
    });
    assert_eq!(desk.run(&second, &pooled(), Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    assert_eq!(desk.run(&second, &pooled(), Some(OLD)).await.unwrap(), Outcome::Done);
    // Back on the first one the message can still arrive.
    first.change(|state| state.time = NOW + 1000);
    let error = desk.run(&first, &pooled(), None).await.unwrap_err().to_string();
    assert!(error.contains("has sent it"), "{error}");
    assert_eq!((first.sent(), second.sent()), (1, 1));
}

/// A record of the earlier form, which does not name the network, is left to a person.
#[tokio::test]
async fn a_record_without_a_network_settles_nothing() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    let name = format!("tosctl-config.json.registry-{}.json", hex::encode(id(POOL)));
    let record = desk.config.with_file_name(name);
    for settled in [false, true] {
        let text = serde_json::json!({
            "wallet": masterchain(WALLET).to_string(),
            "registry": registry_address(0).unwrap().to_string(),
            "entry": format!("address {NEW}"),
            "seqno": 6,
            "valid_until": 1,
            "message_hash": hex::encode(id(1)),
            "after_lt": 0,
            "settled": settled,
        });
        secrets_vault::private_file::write_private_atomic(&record, text.to_string().as_bytes())
            .unwrap();
        let error = desk.run(&chain, &pooled(), Some(NEW)).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("does not say on which network"), "{error}");
        assert!(error.contains(record.to_str().unwrap()), "{error}");
        assert!(chain.signed().is_empty());
    }
    std::fs::rename(&record, desk.config.with_file_name("looked-at")).unwrap();
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
}

#[tokio::test]
async fn an_older_state_is_no_success() {
    // An endpoint still shows the address from before the owner took it away.
    let chain = FakeChain::new(row(WALLET, Some(NEW)));
    let before = chain.registry_now();
    chain.change(|state| {
        state.row = row(WALLET, Some(OLD));
        append(&mut state.registry_steps, 95, id(3), vec![], None);
        state.next = Next::IsUndone;
    });
    // Read for the decision, for the transaction, and then for the result.
    chain.show_later(2, 1, &before);
    let outcome = Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap();
    assert!(matches!(&outcome, Outcome::Unknown(why) if why.contains(OLD)), "{outcome:?}");
}

/// The table with the wanted row, as it was right after the message of [`Next::IsUndone`].
fn right_after_the_message() -> (Vec<u8>, Position) {
    (FakeChain::table(row(WALLET, Some(NEW))), Position { lt: 1002, hash: id(4) })
}

/// Somebody changes the row right after the message, and an endpoint does not know that yet.
#[tokio::test]
async fn a_newer_state_counts_against_an_older_one_that_matches() {
    // The older state comes after a look at the row, or only after the search for the message.
    for current in [4, 2] {
        let chain = FakeChain::new(row(WALLET, Some(OLD)));
        chain.change(|state| {
            state.next = Next::IsUndone;
            state.change_after = Some(2000);
        });
        chain.show_later(current, 1, &right_after_the_message());
        let mut desk = Desk::new();
        let outcome = desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
        assert!(matches!(&outcome, Outcome::Unknown(why) if why.contains(OLD)), "{outcome:?}");
        assert_eq!(desk.registry_lt(), 2000);
        // The next run knows it too, and writes the address again.
        chain.change(|state| state.next = Next::Executes);
        chain.show_later(1, 1, &right_after_the_message());
        assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
        assert_eq!(chain.sent(), 2);
    }
}

/// Also what a run sees that sends nothing, or that is told to wait.
#[tokio::test]
async fn what_a_run_has_seen_counts_for_the_next_one() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
    let before = chain.registry_now();
    chain.change(|state| {
        state.row = row(WALLET, Some(OLD));
        append(&mut state.registry_steps, 2000, id(3), vec![], None);
    });
    assert_eq!(desk.run(&chain, &pooled(), Some(OLD)).await.unwrap(), Outcome::NothingToDo);
    chain.show_later(0, 1, &before);
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 2);

    chain.change(|state| state.next = Next::IsOnTheWay);
    let outcome = desk.run(&chain, &pooled(), Some(OLD)).await.unwrap();
    assert!(matches!(outcome, Outcome::Unknown(_)), "{outcome:?}");
    chain.change(|state| append(&mut state.registry_steps, 5000, id(5), vec![], None));
    desk.run(&chain, &pooled(), Some(OLD)).await.unwrap_err();
    assert_eq!(desk.registry_lt(), 5000);
}

/// The process ends in the pause after a look that has shown a newer state.
#[tokio::test]
async fn what_a_poll_has_seen_survives_the_end_of_the_process() {
    // The row shows something else; the message is not there yet; its result cannot be read.
    for (next, unreadable) in
        [(Next::IsUndone, false), (Next::IsOnTheWay, false), (Next::IsOnTheWay, true)]
    {
        let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| {
            state.next = next;
            state.change_after = Some(2000);
            state.history_gone_at = unreadable.then_some(2000);
            state.ends_in_pause = Some(2);
        });
        let mut desk = Desk::new();
        let (account, wait) = (pooled(), std::time::Duration::from_millis(300));
        let run = desk.run(&chain, &account, Some(NEW));
        assert!(tokio::time::timeout(wait, run).await.is_err(), "the pause has an end");
        assert_eq!(desk.registry_lt(), 2000, "{next:?}, {unreadable}");
        if next == Next::IsUndone {
            chain.change(|state| state.next = Next::Executes);
            chain.show_later(1, 1, &right_after_the_message());
            assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
        }
    }
}

#[tokio::test]
async fn an_older_state_of_the_wallet_makes_no_message() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    let before = chain.wallet(&masterchain(WALLET)).await.unwrap().1.unwrap();
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
    chain.change(|state| state.late.wallet = Some((usize::MAX, before)));
    let error = desk.run(&chain, &pooled(), Some(OLD)).await.unwrap_err();
    assert!(format!("{error:#}").contains("older state"), "{error:#}");
    assert_eq!(chain.signed().len(), 1);
    chain.change(|state| state.late.wallet = Some((1, before)));
    assert_eq!(desk.run(&chain, &pooled(), Some(OLD)).await.unwrap(), Outcome::Done);
    let numbers = chain.signed().iter().map(|payment| payment.seqno).collect::<Vec<_>>();
    assert_eq!(numbers, [7, 8]);
}

#[tokio::test]
async fn a_message_between_the_wallet_and_the_registry_is_waited_for() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsOnTheWay);
    let mut desk = Desk::new();
    let outcome = desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    assert!(matches!(outcome, Outcome::Unknown(_)), "{outcome:?}");
    // The wallet can no longer take the message, but what it has sent has no expiry.
    for later in [121, 181, 1_000_000] {
        chain.change(|state| {
            state.time = NOW + later;
            state.next = Next::Executes;
        });
        let error = desk.run(&chain, &pooled(), None).await.unwrap_err().to_string();
        assert!(error.contains("has sent it") && error.contains("--forget-earlier"), "{error}");
    }
    assert_eq!(chain.sent(), 1);
    // It arrives at last, and is seen.
    chain.change(|state| append(&mut state.registry_steps, 5000, id(0xa0), vec![], None));
    assert_eq!(desk.run(&chain, &pooled(), None).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 2);
}

#[tokio::test]
async fn a_history_that_is_gone_needs_a_person() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsOnTheWay);
    let mut desk = Desk::new();
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    chain.change(|state| {
        state.next = Next::Executes;
        state.history_gone = true;
    });
    // Too early to give up on it, whoever asks.
    desk.ui.asked.clear();
    let error = desk.forget(&chain, None).await.unwrap_err().to_string();
    assert!(error.contains("in 121 seconds") && desk.ui.asked.is_empty(), "{error}");

    chain.change(|state| state.time = NOW + 1_000_000);
    let error = desk.run(&chain, &pooled(), None).await.unwrap_err().to_string();
    for part in ["cannot find the block", NEW, "--forget-earlier"] {
        assert!(error.contains(part), "{error}");
    }
    desk.ui.refuse = true;
    assert_eq!(desk.forget(&chain, None).await.unwrap(), Outcome::Cancelled);
    assert_eq!((desk.ui.asked.len(), chain.sent()), (1, 1));
    assert!(desk.ui.asked[0].contains("explorer"), "{:?}", desk.ui.asked);
    assert!(!desk.attempt().unwrap().settled);

    // One answer is enough, also when that run then has nothing to send.
    let mut other = Desk::new();
    other.config = desk.config.clone();
    assert_eq!(other.forget(&chain, Some(OLD)).await.unwrap(), Outcome::NothingToDo);
    assert!(desk.attempt().unwrap().settled);
    let mut record = desk.record();
    record.last.as_mut().unwrap().settled = false;
    desk.save(&record);

    // The new message is followed on its own, so the old history is not needed any more.
    desk.ui.refuse = false;
    let outcome = desk.forget(&chain, None).await.unwrap();
    assert!(matches!(outcome, Outcome::Unknown(_)), "{outcome:?}");
    assert_eq!((desk.ui.asked.len(), chain.sent()), (3, 2));
    chain.change(|state| state.history_gone = false);
    assert_eq!(desk.run(&chain, &pooled(), None).await.unwrap(), Outcome::NothingToDo);
}

/// A wrong endpoint has shown a time that no other one reaches, and it is in the record.
#[tokio::test]
async fn a_person_can_take_back_a_time_that_is_too_high() {
    const WRONG: u64 = 9_000_000;
    for (of_wallet, settled) in [(false, true), (false, false), (true, true), (true, false)] {
        let what = format!("wallet {of_wallet}, settled {settled}");
        let next = if settled { Next::Executes } else { Next::IsOnTheWay };
        let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = next);
        let mut desk = Desk::new();
        desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
        chain.change(|state| {
            state.next = Next::Executes;
            state.time = NOW + 1000;
        });
        let attempt = desk.attempt().unwrap();
        assert_eq!(attempt.settled, settled);
        let record = desk.know(of_wallet, WRONG);

        // The error names the way out, and nothing is lowered without it.
        for _ in 0..2 {
            let error = desk.run(&chain, &pooled(), None).await.unwrap_err();
            let error = format!("{error:#}");
            assert!(error.contains("older state"), "{what}: {error}");
            assert!(error.contains("--forget-earlier"), "{what}: {error}");
        }
        desk.ui = Script { refuse: true, ..Script::default() };
        assert_eq!(desk.forget(&chain, None).await.unwrap(), Outcome::Cancelled, "{what}");
        assert_eq!(desk.record(), record, "{what}");
        assert_eq!((desk.ui.asked.len(), chain.sent()), (1, 1), "{what}");
        let shown = desk.ui.lines.join("\n");
        let now = if of_wallet { 1001 } else { if settled { 1002 } else { 90 } };
        for part in [NEW, &attempt.message_hash, &WRONG.to_string(), &format!("at most {now}")] {
            assert!(shown.contains(part), "{what}: {part} is not in {shown}");
        }

        // It goes on from the present state, and the old record stays beside the new one.
        desk.ui = Script::default();
        assert_eq!(desk.forget(&chain, None).await.unwrap(), Outcome::Done, "{what}");
        assert_eq!((desk.ui.asked.len(), chain.sent()), (2, 2), "{what}");
        let name = format!(
            "tosctl-config.json.registry-{}.network-7.earlier-1.json",
            hex::encode(id(POOL))
        );
        let kept = std::fs::read_to_string(desk.config.with_file_name(name)).unwrap();
        assert_eq!(serde_json::from_str::<Record>(&kept).unwrap(), record, "{what}");
        let settled = desk.attempt().unwrap().settled;
        assert!(settled && desk.registry_lt().max(desk.wallet_lt()) < WRONG, "{what}");
        assert_eq!(desk.run(&chain, &pooled(), Some(OLD)).await.unwrap(), Outcome::Done);
    }
}

/// The way out looks at the present state first. That look counts, also when nothing is lowered.
#[tokio::test]
async fn what_the_way_out_has_seen_counts() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
    let before = chain.registry_now();
    chain.change(|state| {
        state.row = row(WALLET, Some(OLD));
        append(&mut state.registry_steps, 2000, id(3), vec![], None);
    });
    chain.show_later(1, 1, &before);
    assert_eq!(desk.forget(&chain, Some(NEW)).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 2);
}

/// Only a lower time needs a person. A newer one of the other account counts without an answer.
#[tokio::test]
async fn a_refusal_keeps_what_has_been_seen() {
    const WRONG: u64 = 9_000_000;
    for of_wallet in [true, false] {
        // The person refuses, or the wallet cannot be read before there is a question.
        for asked in [true, false] {
            let what = format!("wallet {of_wallet}, asked {asked}");
            let chain = FakeChain::new(row(WALLET, Some(OLD)));
            let mut desk = Desk::new();
            assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
            let before = chain.registry_now();
            chain.change(|state| {
                state.row = row(WALLET, Some(OLD));
                append(&mut state.registry_steps, 2000, id(3), vec![], None);
                append(&mut state.wallet_steps, 3000, id(4), vec![], None);
            });
            desk.know(of_wallet, WRONG);
            if !asked {
                chain.change(|state| state.wallet_unreadable = true);
            }
            desk.ui = Script { refuse: true, ..Script::default() };
            let outcome = desk.forget(&chain, Some(NEW)).await;
            assert_eq!(outcome.is_ok(), asked, "{what}: {outcome:?}");
            assert_eq!(desk.ui.asked.len(), usize::from(asked), "{what}");
            let expected = if of_wallet { (2000, WRONG) } else { (WRONG, 3000) };
            assert_eq!((desk.registry_lt(), desk.wallet_lt()), expected, "{what}");
            // The older state that shows the wanted address no longer counts.
            chain.show_later(0, 1, &before);
            desk.run(&chain, &pooled(), Some(NEW)).await.unwrap_err();
            assert_eq!(chain.sent(), 1, "{what}");
        }
    }
}

/// The same when the older state shows just what is wanted, or an address where none is wanted.
#[tokio::test]
async fn an_older_state_does_not_match_after_a_run_without_a_message() {
    for (older, now, then, outcome, sent) in [
        (Some(NEW), Some(OLD), Some(NEW), Outcome::Done, 1),
        (Some(OLD), None, None, Outcome::NothingToDo, 0),
        (None, Some(OLD), None, Outcome::Done, 1),
    ] {
        let chain = FakeChain::new(row(WALLET, older));
        let before = chain.registry_now();
        chain.change(|state| {
            state.row = row(WALLET, now);
            append(&mut state.registry_steps, 2000, id(3), vec![], None);
        });
        let mut desk = Desk::new();
        assert_eq!(desk.run(&chain, &pooled(), now).await.unwrap(), Outcome::NothingToDo);
        chain.show_later(0, 1, &before);
        let what = format!("{older:?} before, {now:?} now, {then:?} wanted");
        assert_eq!(desk.run(&chain, &pooled(), then).await.unwrap(), outcome, "{what}");
        assert_eq!(chain.sent(), sent, "{what}");
    }
}

/// A run that sends nothing has no message to record, but what it has seen counts as well.
#[tokio::test]
async fn what_a_run_without_a_message_has_seen_counts() {
    const WRONG: u64 = 9_000_000;
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let before = chain.registry_now();
    chain.change(|state| {
        state.row = row(WALLET, Some(NEW));
        append(&mut state.registry_steps, 2000, id(3), vec![], None);
    });
    let mut desk = Desk::new();
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    chain.show_later(0, 1, &before);
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    assert_eq!((desk.ui.asked.len(), chain.sent()), (0, 0));

    // A time that is too high has the same way out as after a message.
    desk.know(false, WRONG);
    let error = desk.run(&chain, &pooled(), Some(NEW)).await.unwrap_err();
    assert!(format!("{error:#}").contains("--forget-earlier"), "{error:#}");
    assert_eq!(desk.forget(&chain, Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    assert_eq!((desk.ui.asked.len(), chain.sent()), (1, 0));
    let shown = desk.ui.lines.join("\n");
    assert!(shown.contains("no message was sent") && !shown.contains("sequence number"), "{shown}");
    assert_eq!(desk.registry_lt(), 2000);
    // The first message starts from there.
    assert_eq!(desk.run(&chain, &pooled(), Some(OLD)).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 1);
}

/// An account whose operator is another wallet than the one that has paid before.
fn other_wallet() -> Account {
    Account { validator_id: masterchain(POOL), wallet: masterchain(OTHER) }
}

/// What a run sees of its wallet counts also when the last message came from another one, and
/// however the run ends.
#[tokio::test]
async fn what_is_seen_of_another_wallet_counts() {
    // The person refuses, the wallet cannot pay, or it changes while it is read.
    for (refuses, balance, changes) in
        [(true, 10_000_000_000, false), (false, 1, false), (false, 10_000_000_000, true)]
    {
        let chain = FakeChain::new(row(WALLET, Some(OLD)));
        let mut desk = Desk::new();
        assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
        let before = chain.wallet(&masterchain(OTHER)).await.unwrap().1.unwrap();
        chain.change(|state| {
            state.row = row(OTHER, Some(NEW));
            append(&mut state.wallet_steps, 3000, id(4), vec![], None);
            state.seqno += 1;
            (state.balance, state.wallet_changes) = (balance, changes);
        });
        desk.ui.refuse = true;
        let outcome = desk.run(&chain, &other_wallet(), Some(OLD)).await;
        assert_eq!(outcome.ok(), refuses.then_some(Outcome::Cancelled));

        // The sequence number of the older state is used up.
        desk.ui.refuse = false;
        chain.change(|state| {
            state.balance = 10_000_000_000;
            state.late.wallet = Some((usize::MAX, before));
        });
        let error = desk.run(&chain, &other_wallet(), Some(OLD)).await.unwrap_err();
        assert!(format!("{error:#}").contains("older state"), "{error:#}");
        assert_eq!((chain.signed().len(), chain.sent()), (1, 1));
    }
}

/// The last message went to another registry than the one that the network names now.
#[tokio::test]
async fn what_is_seen_of_another_registry_counts() {
    // The person refuses, there is nothing to do, or the pool has not staked yet.
    for (to, staked) in [(OLD, true), (NEW, true), (OLD, false)] {
        let chain = FakeChain::new(row(WALLET, Some(OLD)));
        let mut desk = Desk::new();
        assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
        let name = format!("tosctl-config.json.registry-{}.network-7.json", hex::encode(id(POOL)));
        let file = desk.config.with_file_name(name);
        let text = std::fs::read_to_string(&file).unwrap();
        let [here, elsewhere] = [0, 1].map(|salt| registry_address(salt).unwrap().to_string());
        assert!(text.contains(&here));
        let text = text.replace(&here, &elsewhere);
        secrets_vault::private_file::write_private_atomic(&file, text.as_bytes()).unwrap();

        let before = (FakeChain::table(row(WALLET, Some(OLD))), chain.registry_now().1);
        chain.change(|state| {
            append(&mut state.registry_steps, 2000, id(3), vec![], None);
            state.election = (!staked).then(Vec::new);
        });
        desk.ui.refuse = true;
        let outcome = desk.run(&chain, &pooled(), Some(to)).await;
        assert_eq!(outcome.is_ok(), staked, "{outcome:?}");
        // The older state shows the address that is asked for now.
        chain.change(|state| state.election = None);
        chain.show_later(0, usize::MAX, &before);
        let error = desk.run(&chain, &pooled(), Some(OLD)).await.unwrap_err();
        assert!(format!("{error:#}").contains("older state"), "{error:#}");
        assert_eq!(chain.sent(), 1);
    }
}

/// The disk is full for a moment while a message is followed. The next look must not take an older
/// state for the present one.
#[test]
fn a_time_counts_also_when_it_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    let desk = Desk::new();
    let directory = desk.config.parent().unwrap();
    let writable =
        |mode| std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode)).unwrap();
    let wallet = masterchain(WALLET);
    let mut journal = Journal::open(&desk.config, -7, &id(POOL)).unwrap();
    journal.see(&wallet, 5).unwrap();
    writable(0o500);
    let error = journal.see(&wallet, 9);
    writable(0o700);
    assert!(format!("{:#}", error.unwrap_err()).contains("cannot write"));
    let error = journal.see(&wallet, 5).unwrap_err().to_string();
    assert!(error.contains("older state"), "{error}");
    // That look has written it, although it was refused itself.
    drop(journal);
    let journal = Journal::open(&desk.config, -7, &id(POOL)).unwrap();
    assert_eq!(journal.known(&wallet.to_string()), 9);
}

/// What has been seen is in the file before anything else happens, and only rises.
#[test]
fn a_time_is_written_when_it_is_seen() {
    let desk = Desk::new();
    let [wallet, other] = [WALLET, OTHER].map(masterchain);
    let written = || {
        let name = format!("tosctl-config.json.registry-{}.network-7.json", hex::encode(id(POOL)));
        let text = std::fs::read_to_string(desk.config.with_file_name(name)).unwrap();
        serde_json::from_str::<Record>(&text).unwrap()
    };
    let mut journal = Journal::open(&desk.config, -7, &id(POOL)).unwrap();
    journal.see(&wallet, 5).unwrap();
    journal.see(&other, 3).unwrap();
    assert!(journal.see(&wallet, 4).is_err());
    let expected = [(wallet.to_string(), 5), (other.to_string(), 3)];
    assert_eq!(written().seen, expected.into());
    // A lower time counts at once, and is written when a person has agreed.
    journal.lowered.insert(wallet.to_string(), 2);
    journal.see(&wallet, 3).unwrap();
    assert!(journal.see(&wallet, 2).is_err());
    assert_eq!(written().seen[&wallet.to_string()], 5);
    journal.settle().unwrap();
    assert_eq!(written().seen[&wallet.to_string()], 3);
}

/// A state that would be forgotten could hide a message, so the last place is the last.
#[test]
fn a_record_that_is_full_forgets_nothing() {
    let desk = Desk::new();
    let mut journal = Journal::open(&desk.config, -7, &id(POOL)).unwrap();
    for account in 0..MAX_ACCOUNTS {
        journal.see(&masterchain(account as u8), 1).unwrap();
    }
    let one_more = masterchain(MAX_ACCOUNTS as u8);
    let error = journal.see(&one_more, 1).unwrap_err().to_string();
    assert!(error.contains("nothing is sent") && error.contains("move the file away"), "{error}");
    // Those that are known go on.
    journal.see(&masterchain(0), 2).unwrap();
    drop(journal);
    let record = desk.record();
    assert_eq!((record.seen.len(), record.seen[&masterchain(0).to_string()]), (MAX_ACCOUNTS, 2));
    assert!(!record.seen.contains_key(&one_more.to_string()));
}

#[tokio::test]
async fn a_damaged_record_stops_the_command() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    let name = format!("tosctl-config.json.registry-{}.network-7.json", hex::encode(id(POOL)));
    let file = desk.config.with_file_name(name);
    let whole: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    // Without the part about the message it does not say that there was none.
    for part in ["network", "seen", "last"] {
        let mut damaged = whole.clone();
        damaged.as_object_mut().unwrap().remove(part);
        let text = damaged.to_string();
        secrets_vault::private_file::write_private_atomic(&file, text.as_bytes()).unwrap();
        let error = desk.run(&chain, &pooled(), Some(OLD)).await.unwrap_err();
        assert!(format!("{error:#}").contains("is damaged"), "{part}: {error:#}");
    }
    assert_eq!(chain.sent(), 1);
}

/// The way out does not give up what the chain still settles by itself.
#[tokio::test]
async fn a_message_that_can_still_be_taken_is_not_given_up() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsNeverSeen);
    let mut desk = Desk::new();
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    let record = desk.know(true, 9_000_000);
    desk.ui.asked.clear();
    let error = desk.forget(&chain, None).await.unwrap_err().to_string();
    assert!(error.contains("in 121 seconds") && desk.ui.asked.is_empty(), "{error}");
    assert_eq!(desk.record(), record);
    // Without a record, or with one that holds nothing back, there is nothing to ask.
    let mut other = Desk::new();
    assert_eq!(other.forget(&chain, Some(OLD)).await.unwrap(), Outcome::NothingToDo);
    assert!(other.ui.asked.is_empty());
}

#[test]
fn giving_up_on_a_message_cannot_be_scripted() {
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Line {
        #[command(flatten)]
        cmd: SetAddressCmd,
    }
    let parse = |extra: &[&str]| {
        Line::try_parse_from([&["x", "-n", "a", "--clear"], extra].concat()).map(|line| line.cmd)
    };
    assert!(parse(&["--forget-earlier"]).unwrap().forget_earlier);
    assert!(parse(&["--yes"]).unwrap().yes);
    assert!(parse(&["--yes", "--forget-earlier"]).is_err());
}

#[tokio::test]
async fn of_two_runs_at_once_one_pays() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    let mut other = Script::default();
    let order = Order {
        relay: None,
        address: Some(address("1.1.1.1:5")),
        yes: true,
        forget_earlier: false,
    };
    let config = desk.config.clone();
    let account = pooled();
    let (first, second) = tokio::join!(
        desk.run(&chain, &account, Some(NEW)),
        set_address(&chain, &account, &order, &config, &mut other),
    );
    assert_eq!(first.unwrap(), Outcome::Done);
    let error = second.unwrap_err().to_string();
    assert!(error.contains("another run"), "{error}");
    assert_eq!((chain.signed().len(), chain.sent()), (1, 1));
    // The end of the first run lets the next one in.
    let outcome = set_address(&chain, &account, &order, &config, &mut other).await;
    assert_eq!((outcome.unwrap(), chain.sent()), (Outcome::Done, 2));
}

#[test]
fn the_lock_file_is_not_a_link() {
    let desk = Desk::new();
    let lock = desk.config.with_file_name(format!(
        "tosctl-config.json.registry-{}.network-7.lock",
        hex::encode(id(POOL))
    ));
    std::os::unix::fs::symlink(desk.config.with_file_name("elsewhere"), &lock).unwrap();
    assert!(Journal::open(&desk.config, -7, &id(POOL)).is_err());
    assert!(!desk.config.with_file_name("elsewhere").exists());
}

#[tokio::test]
async fn a_search_from_an_older_state_decides_nothing() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let wallet = masterchain(WALLET);
    let mut journal = Journal::default();
    journal.see(&wallet, 100).unwrap();
    assert!(find(&chain, &mut journal, &wallet, 0, |_| false).await.unwrap().is_none());
    journal.see(&wallet, 101).unwrap();
    let step = find(&chain, &mut journal, &wallet, 0, |_| false).await;
    assert!(step.unwrap_err().to_string().contains("older state"));
}

#[tokio::test]
async fn it_is_done_only_when_the_row_shows_it() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsUndone);
    let mut desk = Desk::new();
    let outcome = desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    assert!(matches!(&outcome, Outcome::Unknown(why) if why.contains(OLD)), "{outcome:?}");
    assert!(!desk.attempt().unwrap().settled);
}

#[tokio::test]
async fn an_older_state_decides_nothing() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.next = Next::IsNeverSeen);
    let mut desk = Desk::new();
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    chain.change(|state| state.seqno -= 1);
    let attempt = desk.attempt().unwrap();
    let error = fate(&chain, &mut Journal::default(), &attempt).await.unwrap_err().to_string();
    assert!(error.contains("old state"), "{error}");
}

#[tokio::test]
async fn an_incomplete_history_decides_nothing() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    let mut attempt = desk.attempt().unwrap();
    let journal = &mut Journal::default();
    assert_eq!(fate(&chain, journal, &attempt).await.unwrap(), Fate::Executed);
    chain.change(|state| {
        // Two later transactions, and the one between them and ours is left out.
        append(&mut state.wallet_steps, 2000, id(3), vec![], None);
        append(&mut state.wallet_steps, 3000, id(4), vec![], None);
        state.wallet_steps.remove(2);
    });
    attempt.message_hash = hex::encode(id(5));
    let error = fate(&chain, journal, &attempt).await.unwrap_err().to_string();
    assert!(error.contains("history"), "{error}");
}

#[tokio::test]
async fn a_stake_comes_first() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)))
        .with(|state| state.election = Some(vec![id(OTHER).to_vec()]));
    let error = Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap_err().to_string();
    assert!(error.contains("has not staked"), "{error}");
    assert!(chain.signed().is_empty());
    chain.change(|state| state.election = Some(vec![id(OTHER).to_vec(), id(POOL).to_vec()]));
    assert_eq!(Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
}

#[tokio::test]
async fn nothing_is_signed_before_the_operator_agrees() {
    let chain = FakeChain::new(row(WALLET, Some(OLD)));
    let mut desk = Desk::new();
    desk.ui.refuse = true;
    assert_eq!(desk.run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Cancelled);
    assert_eq!((desk.ui.asked.len(), chain.signed().len()), (1, 0));
    assert!(desk.attempt().is_none());
    let order =
        Order { relay: None, address: Some(address(NEW)), yes: true, forget_earlier: false };
    let outcome = set_address(&chain, &pooled(), &order, &desk.config, &mut desk.ui).await;
    assert_eq!((outcome.unwrap(), desk.ui.asked.len()), (Outcome::Done, 1));
}

#[tokio::test]
async fn an_address_the_node_does_not_advertise_is_pointed_out() {
    let chain =
        FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.advertised = Some(address(NEW)));
    let warnings = |desk: &Desk| {
        desk.ui.lines.iter().filter(|line| line.starts_with("warning")).cloned().collect::<Vec<_>>()
    };
    let mut desk = Desk::new();
    desk.ui.refuse = true;
    desk.run(&chain, &pooled(), Some(NEW)).await.unwrap();
    assert!(warnings(&desk).is_empty(), "{:?}", warnings(&desk));
    desk.run(&chain, &pooled(), Some("10.1.2.3:4")).await.unwrap();
    let shown = warnings(&desk);
    assert!(shown.len() == 1 && shown[0].contains(NEW), "{shown:?}");
    // What the contract refuses is not sent.
    assert!(desk.run(&chain, &pooled(), Some("0.0.0.0:4")).await.is_err());
    assert!(desk.run(&chain, &pooled(), Some("9.9.9.9:0")).await.is_err());
}

#[tokio::test]
async fn a_wallet_that_cannot_pay_sends_nothing() {
    let chain = FakeChain::new(row(WALLET, Some(OLD))).with(|state| state.balance = 56_599_999);
    let error = Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap_err().to_string();
    assert!(error.contains("56600000 nanoTOS are needed"), "{error}");
    assert!(chain.signed().is_empty());
    chain.change(|state| state.balance = 56_600_000);
    assert_eq!(Desk::new().run(&chain, &pooled(), Some(NEW)).await.unwrap(), Outcome::Done);
}

#[test]
fn the_attached_value_has_a_limit() {
    assert_eq!(attached_value(1).unwrap(), 2);
    assert_eq!(attached_value(833_333_333).unwrap(), 1_000_000_000);
    for refused in [0, 833_333_334, u64::MAX] {
        assert!(attached_value(refused).is_err(), "{refused}");
    }
}

#[test]
fn a_transaction_is_read_for_its_messages_and_its_exit_code() {
    use chain_block::{
        AccountId, Message, Serializable, TrComputePhaseVm, TransactionDescrOrdinary,
    };
    let mut transaction = Transaction::with_address_and_status(
        AccountId::from(id(POOL)),
        chain_block::AccountStatus::AccStateActive,
    );
    transaction.set_logical_time(5);
    transaction.set_prev_trans_lt(3);
    transaction.set_prev_trans_hash(id(4).into());
    let message = Message::with_int_header(chain_block::InternalMessageHeader::default());
    let inbound = message.serialize().unwrap();
    transaction.set_in_msg_cell(inbound.clone());
    transaction.add_out_message(&message).unwrap();
    let mut describe = |success: bool, exit_code: i32, aborted: bool| {
        let compute_ph =
            TrComputePhase::Vm(TrComputePhaseVm { success, exit_code, ..Default::default() });
        let description = TransactionDescrOrdinary { compute_ph, aborted, ..Default::default() };
        transaction.write_description(&TransactionDescr::Ordinary(description)).unwrap();
        step(&transaction.serialize().unwrap()).unwrap()
    };
    let good = describe(true, 0, false);
    assert_eq!((good.position.lt, good.previous.lt, good.previous.hash), (5, 3, id(4)));
    assert_eq!(good.inbound, Some(*inbound.repr_hash().as_array()));
    assert_eq!(good.outbound, vec![*inbound.repr_hash().as_array()]);
    assert_eq!(good.failure, None);
    assert_eq!(describe(false, 110, true).failure, Some(110));
    assert_eq!(describe(true, 0, true).failure, Some(-1));
}

#[test]
fn the_account_comes_from_the_configuration() {
    let mut config: AppConfig = serde_json::from_value(serde_json::json!({
        "nodes": {}, "http": {}, "chain_rpc": {"urls": ["http://127.0.0.1:0/"]}
    }))
    .unwrap();
    let bind = |pool: Option<&str>| common::app_config::NodeBinding {
        wallet: "w".to_owned(),
        pool: pool.map(str::to_owned),
        enable: true,
        status: Default::default(),
    };
    let wallet = masterchain(WALLET);
    assert!(Account::from_config(&config, "n", wallet.clone()).is_err());
    config.bindings.insert("n".to_owned(), bind(None));
    assert_eq!(Account::from_config(&config, "n", wallet.clone()).unwrap(), direct());
    let elsewhere = MsgAddressInt::with_params(0, id(WALLET)).unwrap();
    assert!(Account::from_config(&config, "n", elsewhere).is_err());
    config.bindings.insert("n".to_owned(), bind(Some("p")));
    assert!(Account::from_config(&config, "n", wallet.clone()).is_err());
    let pool = PoolConfig::SNP { address: Some(masterchain(POOL).to_string()), owner: None };
    config.pools.insert("p".to_owned(), pool);
    assert_eq!(Account::from_config(&config, "n", wallet.clone()).unwrap(), pooled());
    let pool = PoolConfig::CorePool {
        addresses: [masterchain(1).to_string(), masterchain(2).to_string()],
        validator_share: 1,
    };
    config.pools.insert("p".to_owned(), pool);
    let error = Account::from_config(&config, "n", wallet).unwrap_err().to_string();
    assert!(error.contains("not a single-nominator pool"), "{error}");
}

#[test]
fn a_copy_of_the_lock_in_a_child_process_holds_nobody_out() {
    let desk = Desk::new();
    let journal = Journal::open(&desk.config, -7, &id(POOL)).unwrap();
    // A child has the same open file until it starts its own program.
    let copy = journal.file.as_ref().unwrap().lock.try_clone().unwrap();
    assert!(Journal::open(&desk.config, -7, &id(POOL)).is_err());
    drop(journal);
    assert!(Journal::open(&desk.config, -7, &id(POOL)).is_ok());
    drop(copy);
}
