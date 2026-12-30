// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The commands for the list of relays, against the compiled contract.
use super::{super::relay::*, *};
use chain_block::{
    Account as ChainAccount, ConfigParam34, ConfigParamEnum, CurrencyCollection,
    MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID, PqConsensusKey, Serializable,
    StateInit, ValidatorDescr, derive_consensus_key_id, pq_bytes::pack_pq_bytes, pq_elector,
    read_single_root_boc,
};
use common::time_format::format_ts;
use contracts::validator_registry::{RelayChange, RelayRow, RelaySignature, relay_submission_body};
use fips204::traits::{KeyGen, SerDes, Signer};
use std::sync::Arc;
use tos_sandbox::{Blockchain, MessageBuilder};
use tos_vm::stack::{StackItem, integer::IntegerData};

const RELAY: u8 = 0x31;
const TOS: u64 = 1_000_000_000;

#[derive(Clone)]
enum Secret {
    Mldsa44(Arc<fips204::ml_dsa_44::PrivateKey>),
    Mldsa65(Arc<fips204::ml_dsa_65::PrivateKey>),
    Mldsa87(Arc<fips204::ml_dsa_87::PrivateKey>),
}

/// A validator with the key of its node.
#[derive(Clone)]
pub(super) struct Voter {
    id: u8,
    weight: u64,
    key: PqConsensusKey,
    secret: Secret,
}

fn voter(id: u8, algorithm: u16, weight: u64) -> Voter {
    macro_rules! key {
        ($suite:ident, $secret:ident) => {{
            let (public, secret) = fips204::$suite::KG::keygen_from_seed(&[id; 32]);
            (public.into_bytes().to_vec(), Secret::$secret(Arc::new(secret)))
        }};
    }
    let (public_key, secret) = match algorithm {
        MLDSA44_ALGORITHM_ID => key!(ml_dsa_44, Mldsa44),
        MLDSA65_ALGORITHM_ID => key!(ml_dsa_65, Mldsa65),
        _ => key!(ml_dsa_87, Mldsa87),
    };
    let key_id = derive_consensus_key_id(algorithm, &public_key);
    Voter {
        id,
        weight,
        key: PqConsensusKey { algorithm_id: algorithm, key_id, public_key },
        secret,
    }
}

impl Voter {
    /// As the node does it: the vote for a hash at its position in the set it knows.
    pub(super) fn vote(
        &self,
        set: &UInt256,
        validators: &ValidatorSet,
        hash: &UInt256,
    ) -> anyhow::Result<(UInt256, Vec<u8>)> {
        let me = UInt256::from(id(self.id));
        let position = validators
            .list()
            .iter()
            .position(|validator| validator.validator_id().unwrap() == me)
            .context("not a validator")?;
        let position = u16::try_from(position)?;
        let signed = pq_elector::config_vote_preimage(-7, set, &me, position, hash);
        let context = b"TOS-VALIDATOR-CONFIG-VOTE-v1";
        macro_rules! sign {
            ($secret:expr) => {
                $secret.try_sign_with_seed(&[0; 32], &signed, context).unwrap().to_vec()
            };
        }
        let signature = match &self.secret {
            Secret::Mldsa44(secret) => sign!(secret),
            Secret::Mldsa65(secret) => sign!(secret),
            Secret::Mldsa87(secret) => sign!(secret),
        };
        let mut vote = BuilderData::new();
        vote.append_u32(pq_elector::CONFIG_PQ_VOTE_OP)?;
        vote.append_u64(1)?;
        vote.append_u16(position)?;
        vote.append_raw(hash.as_slice(), 256)?;
        vote.checked_append_reference(pack_pq_bytes(&signature, signature.len())?)?;
        Ok((me, write_boc(&vote.into_cell()?)?))
    }
}

fn elected(voters: &[Voter]) -> (UInt256, ValidatorSet) {
    let list = voters
        .iter()
        .map(|voter| {
            let adnl = id(voter.id ^ 0xff).into();
            ValidatorDescr::with_pq_params(
                id(voter.id).into(),
                voter.key.clone(),
                voter.weight,
                adnl,
            )
        })
        .collect();
    let set = ValidatorSet::new(1, u32::MAX, u16::try_from(voters.len()).unwrap(), list).unwrap();
    (set.write_to_new_cell().unwrap().into_cell().unwrap().repr_hash(), set)
}

/// A validator set of these accounts.
pub(super) fn set_of(ids: &[u8]) -> (UInt256, ValidatorSet) {
    let voters: Vec<_> = ids.iter().map(|id| voter(*id, MLDSA44_ALGORITHM_ID, 10)).collect();
    elected(&voters)
}

fn four() -> Vec<Voter> {
    vec![
        voter(1, MLDSA44_ALGORITHM_ID, 10),
        voter(2, MLDSA44_ALGORITHM_ID, 10),
        voter(3, MLDSA65_ALGORITHM_ID, 10),
        voter(4, MLDSA87_ALGORITHM_ID, 10),
    ]
}

/// A network whose registry is the compiled contract.
fn network(voters: &[Voter]) -> FakeChain {
    let code =
        chain_block::base64_decode(include_str!("../../fixtures/validator_registry_code.b64"))
            .unwrap();
    let state = StateInit::with_code_and_data(
        read_single_root_boc(&code).unwrap(),
        read_single_root_boc(&FakeChain::table(None)).unwrap(),
    );
    let registry = registry_address(0).unwrap();
    let balance = CurrencyCollection::with_coins(100 * TOS);
    let account = ChainAccount::active(registry.clone(), balance, 0, NOW as u32, state, 0).unwrap();
    let mut contract = Blockchain::with_global_version(chain_block::SUPPORTED_VERSION).unwrap();
    contract.set_workchain(-1);
    contract.set_account(registry, account);
    let chain = FakeChain::new(None).with(|state| {
        state.contract = Some(contract);
        state.voter = voters.first().cloned();
    });
    elect(&chain, voters);
    chain
}

fn elect(chain: &FakeChain, voters: &[Voter]) {
    let (hash, set) = elected(voters);
    chain.change(|state| {
        let contract = state.contract.as_mut().unwrap();
        let mut config = contract.config_params().clone();
        config.set_config(ConfigParamEnum::ConfigParam19(-7i32 as u32)).unwrap();
        config.set_config(ConfigParamEnum::ConfigParam31(Default::default())).unwrap();
        let cur_validators = set.clone();
        config
            .set_config(ConfigParamEnum::ConfigParam34(ConfigParam34 { cur_validators }))
            .unwrap();
        contract.set_config(config).unwrap();
        state.validators = (hash, set);
    });
}

pub(super) fn execute(contract: &mut Blockchain, payment: &Payment, now: u64) -> Option<i32> {
    contract.set_now(u32::try_from(now).unwrap());
    let message =
        MessageBuilder::internal(&masterchain(WALLET), &payment.destination, payment.value)
            .bounce(true)
            .body(payment.body.clone())
            .build();
    let result = contract.send_message(message).unwrap();
    let description = result.read_primary_description();
    match description.compute_ph {
        TrComputePhase::Vm(phase) if !description.aborted => {
            assert_eq!(phase.exit_code, 0);
            None
        }
        TrComputePhase::Vm(phase) => Some(phase.exit_code),
        TrComputePhase::Skipped(skipped) => panic!("{skipped:?}"),
    }
}

pub(super) fn data(contract: &Blockchain) -> Vec<u8> {
    let account = contract.get_account(&registry_address(0).unwrap()).unwrap();
    write_boc(&account.get_data().unwrap()).unwrap()
}

pub(super) fn price(contract: &Blockchain, getter: &str, arguments: &[i64]) -> u64 {
    let arguments = arguments
        .iter()
        .map(|number| StackItem::int(IntegerData::from_i64(*number)))
        .collect::<Vec<_>>();
    let answer = contract.run_get_method(&registry_address(0).unwrap(), getter, arguments).unwrap();
    assert_eq!(answer.exit_code, 0);
    u64::try_from(answer.int_at(0)).unwrap()
}

fn rows(chain: &FakeChain) -> std::collections::BTreeMap<[u8; 32], RelayRow> {
    let state = chain.0.lock().unwrap();
    relay_rows(read_single_root_boc(&data(state.contract.as_ref().unwrap())).unwrap()).unwrap()
}

const TOO_MANY_RELAYS: i32 = 117;

/// What the contract says to a change that these commands do not send.
fn answer(chain: &FakeChain, change: &RelayChange, voter: &Voter) -> Option<i32> {
    let mut state = chain.0.lock().unwrap();
    let (set, validators) = state.validators.clone();
    let (validator, vote) = voter.vote(&set, &validators, &change.hash().unwrap()).unwrap();
    let signature = RelaySignature::from_vote(&vote, validator, set).unwrap();
    let payment = Payment {
        destination: registry_address(0).unwrap(),
        value: TOS,
        body: relay_submission_body(1, change, &[(0, signature)].into()).unwrap(),
        seqno: 0,
        valid_until: 0,
    };
    let time = state.time;
    execute(state.contract.as_mut().unwrap(), &payment, time)
}

fn an_hour_later(chain: &FakeChain) {
    chain.change(|state| state.time += 3600);
}

fn votes(chain: &FakeChain) -> usize {
    chain.0.lock().unwrap().votes
}

async fn addition(chain: &FakeChain, relay: u8) -> RelayChange {
    let to = Some(address(OLD));
    propose(chain, id(relay), Some(id(WALLET)), to, &mut Script::default()).await.unwrap()
}

async fn removal(chain: &FakeChain, relay: u8) -> RelayChange {
    propose(chain, id(relay), None, None, &mut Script::default()).await.unwrap()
}

impl Desk {
    /// Lets each of these validators sign on its own node and write its file here.
    async fn signed_by(
        &self,
        chain: &FakeChain,
        change: &RelayChange,
        voters: &[Voter],
    ) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for voter in voters {
            chain.change(|state| state.voter = Some(voter.clone()));
            let signature =
                sign(chain, change, &mut Script::default()).await.unwrap().expect("signed");
            let hash = hex::encode(change.hash().unwrap());
            files.push(
                self.file(&format!("{hash:.8}-{}.sig", voter.id), &signature.to_boc().unwrap()),
            );
        }
        files
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.config.with_file_name(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    async fn submit(
        &mut self,
        chain: &FakeChain,
        change: &RelayChange,
        signatures: &[PathBuf],
    ) -> anyhow::Result<Outcome> {
        let submission = Submission {
            change: *change,
            signatures,
            wallet: masterchain(WALLET),
            yes: false,
            forget_earlier: false,
        };
        submit(chain, &submission, &self.config, &mut self.ui).await
    }

    /// The operator's own change of the address.
    async fn move_relay(
        &mut self,
        chain: &FakeChain,
        relay: u8,
        to: Option<&str>,
    ) -> anyhow::Result<Outcome> {
        let order = Order {
            relay: Some(id(relay)),
            address: to.map(address),
            yes: false,
            forget_earlier: false,
        };
        set_address(chain, &direct(), &order, &self.config, &mut self.ui).await
    }
}

async fn listed(chain: &FakeChain) -> String {
    let mut ui = Script::default();
    list(chain, &mut ui).await.unwrap();
    ui.lines.join("\n")
}

/// The positions of the signatures in the last message.
fn positions(chain: &FakeChain) -> Vec<u16> {
    let body = chain.signed().last().unwrap().body.clone();
    let mut body = chain_block::SliceData::load_cell(body).unwrap();
    body.move_by(32 + 64).unwrap();
    body.checked_drain_reference().unwrap();
    let entries = HashmapE::with_hashmap(16, body.get_next_dictionary().unwrap());
    let mut positions = Vec::new();
    entries
        .iterate_slices(|mut key, _| {
            positions.push(key.get_next_u16()?);
            Ok(true)
        })
        .unwrap();
    positions
}

/// The command stops where the contract would refuse, and only there.
#[tokio::test]
async fn a_first_row_is_sent_when_the_contract_takes_it() {
    for (elected, outcome) in [(WALLET, None), (OTHER, Some(113))] {
        let chain = network(&[voter(elected, MLDSA44_ALGORITHM_ID, 10)]);
        let body = registration_body(1, &masterchain(WALLET), &masterchain(WALLET), None);
        let payment = Payment {
            destination: registry_address(0).unwrap(),
            value: TOS,
            body: body.unwrap(),
            seqno: 0,
            valid_until: 0,
        };
        // Tried on a contract of its own: the command starts from an empty table.
        let trial = network(&[voter(elected, MLDSA44_ALGORITHM_ID, 10)]);
        let refused = execute(trial.0.lock().unwrap().contract.as_mut().unwrap(), &payment, NOW);
        assert_eq!(refused, outcome);
        let result = Desk::new().run(&chain, &direct(), Some(NEW)).await;
        assert_eq!(result.ok(), outcome.is_none().then_some(Outcome::Done));
        assert_eq!(chain.sent(), usize::from(outcome.is_none()));
    }
}

#[tokio::test]
async fn a_relay_is_added_moved_and_removed() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    // Through a file, as it travels between people.
    let file = desk.file("change.boc", &change.to_boc().unwrap());
    assert_eq!(read_change(&file).unwrap(), change);
    let signatures = desk.signed_by(&chain, &change, &voters[1..]).await;
    an_hour_later(&chain);
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    let row = RelayRow {
        address: Some(address(OLD)),
        operator: Some(id(WALLET)),
        changed_at: change.created_at,
    };
    assert_eq!(rows(&chain), [(id(RELAY), row)].into());
    let text = listed(&chain).await;
    assert!(text.contains("1 of at most 16") && text.contains(OLD), "{text}");
    assert!(text.contains(&hex::encode(id(RELAY))), "{text}");
    // The same again is no message, and no second signature.
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::NothingToDo);
    let error = sign(&chain, &change, &mut Script::default()).await.unwrap_err().to_string();
    assert!(error.contains("already been carried out"), "{error}");
    assert_eq!(chain.sent(), 1);

    // Its operator moves it without the validators.
    assert_eq!(desk.move_relay(&chain, RELAY, Some(NEW)).await.unwrap(), Outcome::Done);
    assert_eq!(desk.move_relay(&chain, RELAY, Some(NEW)).await.unwrap(), Outcome::NothingToDo);
    assert_eq!(rows(&chain)[&id(RELAY)], RelayRow { address: Some(address(NEW)), ..row });

    an_hour_later(&chain);
    let removal = removal(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &removal, &voters[..3]).await;
    assert_eq!(desk.submit(&chain, &removal, &signatures).await.unwrap(), Outcome::Done);
    assert_eq!(rows(&chain)[&id(RELAY)].operator, None);
    let text = listed(&chain).await;
    assert!(text.contains("0 of at most 16") && text.contains("removed by"), "{text}");
    let error = desk.move_relay(&chain, RELAY, Some(OLD)).await.unwrap_err().to_string();
    assert!(error.contains("has no row"), "{error}");
    // The older file does not bring it back.
    let error = desk.submit(&chain, &change, &[]).await.unwrap_err().to_string();
    assert!(error.contains("as new or newer"), "{error}");
    assert_eq!(chain.sent(), 3);
    // The mark is not shown any more once every older file has expired.
    chain.change(|state| state.time += 7 * 86400);
    assert!(!listed(&chain).await.contains("removed by"));
}

#[tokio::test]
async fn the_content_is_shown_before_the_node_signs() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters[..3]).await;
    desk.submit(&chain, &change, &signatures).await.unwrap();
    an_hour_later(&chain);
    let to = Some(address(NEW));
    let change = propose(&chain, id(RELAY), Some(id(OTHER)), to, &mut desk.ui).await.unwrap();
    let before = votes(&chain);
    let mut ui = Script { refuse: true, ..Default::default() };
    assert_eq!(sign(&chain, &change, &mut ui).await.unwrap(), None);
    assert_eq!((votes(&chain), ui.asked.len()), (before, 1));
    let shown = ui.lines.join("\n");
    for part in [
        "replace the entry".to_owned(),
        hex::encode(id(RELAY)),
        format!("-1:{} -> -1:{}", hex::encode(id(WALLET)), hex::encode(id(OTHER))),
        format!("{OLD} -> {NEW}"),
        "good until".to_owned(),
        hex::encode(change.hash().unwrap()),
    ] {
        assert!(shown.contains(&part), "{part} is not in {shown}");
    }
}

#[tokio::test]
async fn only_a_change_the_registry_would_accept_is_signed_or_sent() {
    let chain = network(&four());
    let change = addition(&chain, RELAY).await;
    let at = |created_at: u64| RelayChange { created_at: created_at as u32, ..change };
    let week = 7 * 86400;
    for (change, reason) in [
        (RelayChange { registry: id(9), ..change }, "is for the registry"),
        (at(NOW - week), "has expired"),
        (at(NOW + 5 * 60 + 1), "from the future"),
    ] {
        let error = sign(&chain, &change, &mut Script::default()).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        let error = Desk::new().submit(&chain, &change, &[]).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }
    assert_eq!(votes(&chain), 0);
    // The last moments at which each is still good.
    for change in [at(NOW - week + 1), at(NOW + 5 * 60)] {
        assert!(sign(&chain, &change, &mut Script::default()).await.unwrap().is_some());
    }
    // It can be signed a little early, and not sent.
    let error = Desk::new().submit(&chain, &at(NOW + 1), &[]).await.unwrap_err().to_string();
    assert!(error.contains("from the future"), "{error}");
    chain.change(|state| state.named = None);
    assert!(sign(&chain, &change, &mut Script::default()).await.is_err());
}

#[tokio::test]
async fn a_seventeenth_relay_waits_for_a_removal() {
    let voters = [voter(1, MLDSA44_ALGORITHM_ID, 1)];
    let chain = network(&voters);
    let mut desk = Desk::new();
    let extra = addition(&chain, 100).await;
    for relay in 1..=16 {
        let change = addition(&chain, relay).await;
        let signatures = desk.signed_by(&chain, &change, &voters).await;
        assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    }
    let error = sign(&chain, &extra, &mut Script::default()).await.unwrap_err().to_string();
    assert!(error.contains("already has 16"), "{error}");
    let error = desk.submit(&chain, &extra, &[]).await.unwrap_err().to_string();
    assert!(error.contains("already has 16"), "{error}");
    assert_eq!(answer(&chain, &extra, &voters[0]), Some(TOO_MANY_RELAYS));
    an_hour_later(&chain);
    // One that is in the list can be replaced, and any can be removed.
    addition(&chain, 16).await;
    let change = removal(&chain, 16).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    assert!(sign(&chain, &extra, &mut Script::default()).await.unwrap().is_some());
}

/// Removed relays keep their rows for a week. The removal of one that is not in the list, which
/// makes older files for it worthless, takes a row as well.
#[tokio::test]
async fn a_thirty_third_row_waits_until_the_oldest_is_forgotten() {
    let voters = [voter(1, MLDSA44_ALGORITHM_ID, 1)];
    let chain = network(&voters);
    let mut desk = Desk::new();
    for relay in 1..=32 {
        // One in use among them. The first is the oldest, by an hour.
        let change = match relay {
            32 => addition(&chain, relay).await,
            _ => removal(&chain, relay).await,
        };
        let signatures = desk.signed_by(&chain, &change, &voters).await;
        assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
        if relay == 1 {
            an_hour_later(&chain);
        }
    }
    assert_eq!(rows(&chain).len(), 32);
    an_hour_later(&chain);
    // Every relay that has a row can be changed: it takes no other one.
    let back = addition(&chain, 2).await;
    let signatures = desk.signed_by(&chain, &back, &voters).await;
    assert_eq!(desk.submit(&chain, &back, &signatures).await.unwrap(), Outcome::Done);
    let gone = removal(&chain, 32).await;
    let signatures = desk.signed_by(&chain, &gone, &voters).await;
    assert_eq!(desk.submit(&chain, &gone, &signatures).await.unwrap(), Outcome::Done);
    assert_eq!(rows(&chain).len(), 32);

    // Until the last second before the first row is forgotten there is no room for a new one.
    let forgotten = NOW + 7 * 86400;
    for time in [NOW + 3 * 3600, forgotten - 1] {
        chain.change(|state| state.time = time);
        for operator in [Some(id(WALLET)), None] {
            let to = operator.map(|_| address(OLD));
            let change = RelayChange {
                created_at: time as u32,
                adnl_id: id(33),
                operator,
                address: to,
                ..back
            };
            let refusals = [
                propose(&chain, id(33), operator, to, &mut desk.ui).await.unwrap_err(),
                sign(&chain, &change, &mut desk.ui).await.unwrap_err(),
                desk.submit(&chain, &change, &[]).await.unwrap_err(),
            ];
            for error in refusals.map(|error| error.to_string()) {
                assert!(error.contains("already has 32 rows"), "{error}");
                assert!(error.contains(&format_ts(forgotten)), "{error}");
            }
            assert_eq!(answer(&chain, &change, &voters[0]), Some(TOO_MANY_RELAYS));
        }
    }
    chain.change(|state| state.time = forgotten);
    let change = addition(&chain, 33).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    let rows = rows(&chain);
    assert_eq!(rows.len(), 32);
    assert!(rows.contains_key(&id(33)) && !rows.contains_key(&id(1)));
}

#[tokio::test]
async fn a_signature_that_does_not_fit_the_set_is_not_written() {
    let voters = four();
    let chain = network(&voters);
    let change = addition(&chain, RELAY).await;
    // The set changes between the signature and the reading of the set.
    let turned = voters.iter().rev().cloned().collect::<Vec<_>>();
    chain.change(|state| state.next_validators = Some(elected(&turned)));
    let signature =
        sign(&chain, &change, &mut Script::default()).await.unwrap().expect("a signature");
    assert_eq!((votes(&chain), signature.signed_idx), (2, 3));
    assert_eq!(signature.signed_set, elected(&turned).0);
    // The node has another key than the one in the set.
    let mut stranger = voter(9, MLDSA44_ALGORITHM_ID, 10);
    stranger.id = 1;
    chain.change(|state| state.voter = Some(stranger));
    let error = sign(&chain, &change, &mut Script::default()).await.unwrap_err().to_string();
    assert!(error.contains("nothing was written"), "{error}");
    assert_eq!(votes(&chain), 5);
}

#[tokio::test]
async fn signatures_are_counted_before_anything_is_sent() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let other = addition(&chain, RELAY + 1).await;
    let for_other = desk.signed_by(&chain, &other, &voters[2..3]).await;
    let change = addition(&chain, RELAY).await;
    let good = desk.signed_by(&chain, &change, &voters).await;
    let boc = std::fs::read(&good[2]).unwrap();
    let signature = RelaySignature::from_boc(&boc).unwrap();
    let write =
        |name: &str, signature: RelaySignature| desk.file(name, &signature.to_boc().unwrap());
    let mut damaged = signature.clone();
    damaged.signature[100] ^= 1;
    let damaged = write("damaged", damaged);
    let moved = write("moved", RelaySignature { signed_idx: 0, ..signature.clone() });
    let gone = write("gone", RelaySignature { validator_id: id(9).into(), ..signature });
    let garbage = desk.file("garbage", b"nothing");
    let long = desk.file("long", &[0; 16 * 1024 + 1]);
    let absent = desk.config.with_file_name("absent");
    let directory = desk.config.parent().unwrap().to_path_buf();
    let mut files = good[..2].to_vec();
    // The same one twice is one.
    files.push(good[0].clone());
    files.extend(for_other);
    files.extend([damaged, moved, gone, garbage, long, absent, directory]);
    let error = desk.submit(&chain, &change, &files).await.unwrap_err().to_string();
    assert!(error.contains("weight of 20 of 40, and 27 are needed"), "{error}");
    for missing in [3, 4] {
        assert!(error.contains(&hex::encode(id(missing))), "{error}");
    }
    assert!(!error.contains(&hex::encode(id(1))), "{error}");
    let named = desk.ui.lines.iter().filter(|line| line.starts_with("not counted")).count();
    assert_eq!(named, 8, "{:?}", desk.ui.lines);
    for reason in ["another change", "is wrong under", "not in the present set", "longer than"] {
        assert!(desk.ui.lines.iter().any(|line| line.contains(reason)), "{reason}");
    }
    assert!(chain.signed().is_empty() && desk.ui.asked.is_empty());
    let error = desk.submit(&chain, &change, &vec![good[0].clone(); 257]).await.unwrap_err();
    assert!(error.to_string().contains("more than 256"), "{error}");

    // With one good one more it is sent, and the wrong ones stay out.
    files.insert(0, good[3].clone());
    assert_eq!(desk.submit(&chain, &change, &files).await.unwrap(), Outcome::Done);
    assert_eq!(positions(&chain), [0, 1, 3]);
}

#[tokio::test]
async fn only_as_many_signatures_as_needed_are_sent() {
    // An addition needs 41 of 60, a removal 31. The two heaviest and any third are enough too, but
    // two of the short ones make a shorter message.
    let mut voters = four();
    for (voter, weight) in voters.iter_mut().zip([10, 10, 21, 19]) {
        voter.weight = weight;
    }
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    assert_eq!(positions(&chain), [0, 1, 2]);
    // The price of the contract for two narrow and one wide signatures, and a fifth more.
    let price = {
        let state = chain.0.lock().unwrap();
        price(state.contract.as_ref().unwrap(), "get_min_relay_change_value", &[2, 1])
    };
    assert_eq!(chain.signed()[0].value, attached_value(price).unwrap());
    an_hour_later(&chain);
    let change = removal(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters[1..3]).await;
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    assert_eq!(positions(&chain), [1, 2]);

    // In one suite the heaviest go first: 15 of 21 are needed.
    let voters = [(1, 1), (2, 5), (3, 5), (4, 10)]
        .map(|(id, weight)| voter(id, MLDSA44_ALGORITHM_ID, weight));
    let chain = network(&voters);
    let change = addition(&chain, RELAY + 1).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    assert_eq!(positions(&chain), [1, 3]);
}

/// The fewest signatures would be fourteen long ones, which no message can carry.
#[tokio::test]
async fn a_quorum_that_fits_is_found_among_mixed_suites() {
    let mut voters = (1..=14).map(|id| voter(id, MLDSA87_ALGORITHM_ID, 100)).collect::<Vec<_>>();
    voters.extend((15..=21).map(|id| voter(id, MLDSA44_ALGORITHM_ID, 99)));
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    let error = desk.submit(&chain, &change, &signatures[..14]).await.unwrap_err().to_string();
    assert!(error.contains("takes at most 65535"), "{error}");
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    // 1396 of 2093 are needed. With all seven short ones, eight long ones are enough.
    let expected = (0..8).chain(14..21).collect::<Vec<u16>>();
    assert_eq!(positions(&chain), expected);
}

/// Exactly two thirds are not enough to add, and exactly half is not enough to remove.
#[tokio::test]
async fn the_least_weight_is_that_of_the_contract() {
    let mut voters = four();
    voters.truncate(3);
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters[..2]).await;
    let error = desk.submit(&chain, &change, &signatures).await.unwrap_err().to_string();
    assert!(error.contains("weight of 20 of 30, and 21 are needed"), "{error}");
    elect(&chain, &four());
    let change = removal(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters[..2]).await;
    let error = desk.submit(&chain, &change, &signatures).await.unwrap_err().to_string();
    assert!(error.contains("weight of 20 of 40, and 21 are needed"), "{error}");
    assert!(chain.signed().is_empty());
}

#[tokio::test]
async fn signatures_stay_good_through_an_election() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    // Another order, one has left, and one has another key.
    let mut second = voter(12, MLDSA44_ALGORITHM_ID, 10);
    second.id = 2;
    let present = [voters[3].clone(), voters[2].clone(), second, voters[0].clone(), voter(5, 1, 1)];
    elect(&chain, &present);
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    assert_eq!(positions(&chain), [0, 1, 3]);

    // The set changes after the signatures were counted: the contract refuses, here because a
    // signature is longer than one of the validator now at that position, and the same command
    // counts again.
    an_hour_later(&chain);
    let change = removal(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &present[..3]).await;
    let counted = chain.0.lock().unwrap().validators.clone();
    elect(&chain, &[&present[1..], &present[..1]].concat());
    let now = chain.0.lock().unwrap().validators.clone();
    chain.change(|state| state.validators = counted);
    let outcome = desk.submit(&chain, &change, &signatures).await.unwrap();
    assert_eq!(outcome, Outcome::Refused(9));
    assert!(outcome.report().unwrap_err().to_string().contains("may just have changed"));
    chain.change(|state| state.validators = now);
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
}

#[tokio::test]
async fn a_message_that_is_too_long_is_not_sent() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    chain.change(|state| state.message_limit = 0);
    assert!(desk.submit(&chain, &change, &signatures).await.is_err());
    let length = write_boc(&chain.signed()[0].body).unwrap().len();
    chain.change(|state| state.message_limit = length - 1);
    let error = desk.submit(&chain, &change, &signatures).await.unwrap_err().to_string();
    assert!(error.contains(&format!("{length} bytes, and this network takes")), "{error}");
    assert!(error.contains("collect more signatures"), "{error}");
    assert_eq!(chain.sent(), 0);
    // Nothing was written down either, and a message of just the limit goes out.
    chain.change(|state| state.message_limit = length);
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
}

#[tokio::test]
async fn an_unknown_submission_holds_back_every_message_for_that_relay() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    chain.change(|state| state.next = Next::IsNeverSeen);
    let outcome = desk.submit(&chain, &change, &signatures).await.unwrap();
    assert!(matches!(outcome, Outcome::Unknown(_)), "{outcome:?}");
    for error in [
        desk.submit(&chain, &change, &signatures).await.unwrap_err(),
        desk.move_relay(&chain, RELAY, Some(NEW)).await.unwrap_err(),
    ] {
        assert!(error.to_string().contains("may still take effect"), "{error}");
    }
    assert_eq!(chain.sent(), 1);
    // Another relay has nothing to do with it, and once it has expired it is sent again.
    chain.change(|state| state.next = Next::Executes);
    let error = desk.move_relay(&chain, RELAY + 1, Some(NEW)).await.unwrap_err().to_string();
    assert!(error.contains("has no row"), "{error}");
    chain.change(|state| state.time += 121);
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 2);
}

#[tokio::test]
async fn a_change_is_not_submitted_again_when_an_endpoint_lags() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    let before = chain.registry_now();
    chain.change(|state| state.next = Next::IsNeverSeen);
    desk.submit(&chain, &change, &signatures).await.unwrap();
    chain.change(|state| {
        state.next = Next::Executes;
        state.run();
    });
    chain.show_later(1, usize::MAX, &before);
    let error = desk.submit(&chain, &change, &signatures).await.unwrap_err();
    assert!(format!("{error:#}").contains("older state"), "{error:#}");
    chain.show_later(0, 1, &before);
    let outcome = desk.submit(&chain, &change, &signatures).await.unwrap();
    assert_eq!((outcome, chain.signed().len()), (Outcome::NothingToDo, 1));
    // The operator's change of the address goes by the same record: the relay is there.
    chain.show_later(0, 1, &before);
    assert_eq!(desk.move_relay(&chain, RELAY, Some(NEW)).await.unwrap(), Outcome::Done);
    assert_eq!(chain.sent(), 2);
}

/// Somebody else removes the relay again, and an endpoint does not know that yet.
#[tokio::test]
async fn a_removed_relay_is_not_taken_for_present() {
    let voters = four();
    let chain = network(&voters);
    let (mut desk, mut other) = (Desk::new(), Desk::new());
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    let before = chain.registry_now();
    chain.change(|state| state.time += 10);
    let removal = removal(&chain, RELAY).await;
    let removed = other.signed_by(&chain, &removal, &voters).await;
    assert_eq!(other.submit(&chain, &removal, &removed).await.unwrap(), Outcome::Done);
    for late in [0, 1] {
        chain.show_later(0, late, &before);
        let error = desk.submit(&chain, &change, &signatures).await.unwrap_err();
        assert!(format!("{error:#}").contains("already been carried out"), "{error:#}");
    }
    assert_eq!(chain.sent(), 2);
}

/// The way out from a wrong time is the same for a change of the list.
#[tokio::test]
async fn a_person_can_take_back_a_time_for_a_relay() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let change = addition(&chain, RELAY).await;
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    let journal = Journal::open(&desk.config, -7, &change.adnl_id).unwrap();
    let mut attempt = journal.load().unwrap().unwrap();
    attempt.registry_lt = 9_000_000;
    journal.save(&attempt).unwrap();
    drop(journal);
    let error = desk.submit(&chain, &change, &signatures).await.unwrap_err();
    assert!(format!("{error:#}").contains("--forget-earlier"), "{error:#}");
    desk.ui.asked.clear();
    let submission = Submission {
        change,
        signatures: &signatures,
        wallet: masterchain(WALLET),
        yes: true,
        forget_earlier: true,
    };
    let outcome = submit(&chain, &submission, &desk.config, &mut desk.ui).await.unwrap();
    assert_eq!((outcome, chain.sent(), desk.ui.asked.len()), (Outcome::NothingToDo, 1, 1));
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::NothingToDo);
}

#[tokio::test]
async fn only_its_operator_moves_a_relay() {
    let voters = four();
    let chain = network(&voters);
    let mut desk = Desk::new();
    let to = Some(address(OLD));
    let change = propose(&chain, id(RELAY), Some(id(OTHER)), to, &mut desk.ui).await.unwrap();
    let signatures = desk.signed_by(&chain, &change, &voters).await;
    // An open election stops neither; the wallet need not be that of a validator.
    chain.change(|state| state.election = Some(vec![]));
    assert_eq!(desk.submit(&chain, &change, &signatures).await.unwrap(), Outcome::Done);
    assert!(desk.ui.lines.iter().any(|line| line.contains("an election is open")));
    let error = desk.move_relay(&chain, RELAY, Some(NEW)).await.unwrap_err().to_string();
    assert!(error.contains("may not write this row"), "{error}");
    assert_eq!(chain.sent(), 1);
}

#[test]
fn a_command_line_names_a_node_or_the_wallet_of_a_relay() {
    use clap::Parser;
    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        order: SetAddressCmd,
    }
    let hex = hex::encode(id(7));
    let hex = hex.as_str();
    let parsed = |who: &[&str]| {
        let line = ["tosctl", "--address", OLD].into_iter().chain(who.iter().copied());
        Line::try_parse_from(line).map(|line| (line.order.node, line.order.wallet))
    };
    let refused = |who: &[&str]| parsed(who).unwrap_err().to_string();
    let name = |name: &str| Some(name.to_owned());
    assert_eq!(parsed(&["--node", "n"]).unwrap(), (name("n"), None));
    assert_eq!(parsed(&["--node", "n", "--relay", hex]).unwrap(), (name("n"), None));
    assert_eq!(parsed(&["--wallet", "w", "--relay", hex]).unwrap(), (None, name("w")));
    // The row of a validator belongs to the account that its node is bound to.
    let error = refused(&["--wallet", "w"]);
    assert!(error.contains("--relay"), "{error}");
    let error = refused(&["--node", "n", "--wallet", "w", "--relay", hex]);
    assert!(error.contains("cannot be used with"), "{error}");
    let error = refused(&["--relay", hex]);
    assert!(error.contains("--node") && error.contains("--wallet"), "{error}");
}

#[test]
fn a_command_line_says_all_of_an_entry_or_nothing() {
    use clap::Parser;
    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        relay: RelayCmd,
    }
    let hex = hex::encode(id(7));
    let account = format!("-1:{hex}");
    let accepted = |arguments: &[&str]| {
        let line =
            ["tosctl", "propose", "--adnl", &hex].into_iter().chain(arguments.iter().copied());
        Line::try_parse_from(line).map(|line| line.relay).is_ok()
    };
    let operator = format!("--operator={account}");
    assert!(accepted(&[&operator, "--address", OLD]));
    assert!(accepted(&["--operator", &account, "--address", OLD]));
    assert!(accepted(&["--remove"]));
    assert!(!accepted(&[]));
    assert!(!accepted(&[&operator]));
    assert!(!accepted(&["--address", OLD]));
    assert!(!accepted(&["--remove", "--address", OLD]));
    assert!(!accepted(&[&format!("--operator=0:{hex}"), "--address", OLD]));
    assert!(parse_id("77").is_err() && parse_id(&account).is_err());
}
