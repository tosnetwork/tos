/*
 * Copyright (C) 2025-2026  TOS Network.
 *
 * Licensed under the GNU General Public License v3.0.
 */

//! Sandbox (offline TVM) tests for the `.tos` contracts: compiles the actual
//! contract sources from `crypto/smartcont/dns/func` with the live toolchain.
//!
//! Root: the `dnsresolve` consumed-bit ABI against the client-side validator
//! in `contracts::dns`.
//!
//! Collection and Domain Item, with a real action phase between them: the
//! auction start time is Collection storage chosen at deployment, the
//! Collection hands it to each Item it deploys, and the Item uses it for the
//! first-auction duration and for the re-auction price after a release.

use chain_block::{
    AccountStatus, BuilderData, Cell, IBitstring, MsgAddressInt, Serializable, SliceData,
    StateInit, TrComputePhase, Transaction, TransactionDescr,
};
use contracts::dns::{self, CollectionConfig, DnsRecord, HopOutcome, HopResult};
use tos_sandbox::{
    Blockchain, GetMethodResult, MessageBuilder, SendResult, Treasury, compile_func,
};
use tos_vm::stack::StackItem;

#[path = "fixtures/current_network.rs"]
mod current_network;

const TOS: u64 = 1_000_000_000;

fn compile_dns(sources: &[&str]) -> Cell {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../crypto/smartcont/dns/func");
    let sources: Vec<_> = sources.iter().map(|f| dir.join(f)).collect();
    compile_func(&sources).expect("compile the .tos contracts (needs build/crypto/func and fift)")
}

fn root_code() -> Cell {
    compile_dns(&["stdlib.fc", "dns-utils.fc", "root-dns.fc"])
}

struct Fixture {
    bc: Blockchain,
    root: MsgAddressInt,
    collection: MsgAddressInt,
}

impl Fixture {
    fn new() -> Self {
        let mut bc = Blockchain::new().expect("blockchain");
        bc.set_workchain(-1);
        let deployer = bc.treasury("dns-deployer", 1_000 * TOS).expect("deployer");
        let collection =
            MsgAddressInt::with_standart(None, 0, [0xAB; 32].into()).expect("collection");
        let mut data = BuilderData::new();
        collection.write_to(&mut data).expect("data");
        let si = StateInit::with_code_and_data(root_code(), data.into_cell().expect("data cell"));
        let hash = si.write_to_new_cell().expect("cell").into_cell().expect("cell").hash(0);
        let root = MsgAddressInt::with_params(-1, hash).expect("root address");
        let deploy = MessageBuilder::internal(deployer.address(), &root, 2 * TOS)
            .bounce(false)
            .state_init(si)
            .body(Cell::default())
            .build();
        bc.send_message(deploy).expect("deploy").expect_success();
        Fixture { bc, root, collection }
    }

    fn dnsresolve(&self, query: &[u8]) -> GetMethodResult {
        let mut b = BuilderData::new();
        b.append_raw(query, query.len() * 8).expect("query bits");
        let slice = SliceData::load_cell(b.into_cell().expect("query cell")).expect("slice");
        self.bc
            .run_get_method(
                &self.root,
                "dnsresolve",
                vec![StackItem::Slice(slice), StackItem::int(0)],
            )
            .expect("dnsresolve")
    }
}

/// Convert a sandbox `(int, cell|null)` result into the client `HopResult`.
fn hop_result(res: &GetMethodResult) -> HopResult {
    res.expect_success();
    assert!(res.stack.len() >= 2, "dnsresolve must return (int, cell)");
    let used_bits = i64::try_from(res.int_at(res.stack.len() - 2)).expect("used_bits range");
    let value_item = &res.stack[res.stack.len() - 1];
    let value = if value_item.is_null() {
        None
    } else {
        Some(value_item.as_cell().expect("value cell").clone())
    };
    HopResult { used_bits, value }
}

#[test]
fn root_delegates_the_tos_zone() {
    let fx = Fixture::new();
    let query = b"tos\0alice\0";
    let hop = hop_result(&fx.dnsresolve(query));
    // "tos" is consumed up to the component boundary and the answer is the
    // delegated Collection, exactly as the client validator expects.
    match dns::validate_hop(query, &hop, 8).expect("hop must validate") {
        HopOutcome::Continue { next_resolver, remaining } => {
            assert_eq!(next_resolver, fx.collection);
            assert_eq!(remaining, b"\0alice\0");
        }
        other => panic!("expected delegation to the collection, got {other:?}"),
    }
    // and the raw record parses as dns_next_resolver
    let record = dns::parse_record(hop.value.as_ref().expect("record")).expect("parse");
    assert_eq!(record, DnsRecord::NextResolver { resolver: fx.collection.clone() });
}

#[test]
fn root_names_the_collection_for_the_zone_query() {
    // The query an indexer or client sends to learn which Collection serves
    // `.tos` on this network: the deployed root must answer it with the
    // Collection it was deployed with.
    let fx = Fixture::new();
    let hop = hop_result(&fx.dnsresolve(dns::TOS_ZONE_QUERY));
    assert_eq!(hop.used_bits, 24);
    assert_eq!(dns::zone_collection_from_root_answer(&hop).expect("zone"), fx.collection);
}

#[test]
fn root_rejects_foreign_and_prefix_sharing_suffixes() {
    let fx = Fixture::new();
    for query in [&b"toz\0alice\0"[..], &b"tosx\0alice\0"[..], &b"me\0t\0"[..]] {
        let hop = hop_result(&fx.dnsresolve(query));
        assert_eq!(hop.used_bits, 0, "foreign suffix {query:?} must not resolve");
        assert!(hop.value.is_none());
        assert!(matches!(dns::validate_hop(query, &hop, 8).expect("hop"), HopOutcome::NotFound));
    }
}

#[test]
fn root_answers_the_self_query() {
    let fx = Fixture::new();
    // "." (a lone terminator) resolves to the root itself: 8 bits, no value
    let hop = hop_result(&fx.dnsresolve(b"\0"));
    assert_eq!(hop.used_bits, 8);
    assert!(hop.value.is_none());
    assert!(matches!(dns::validate_hop(b"\0", &hop, 8).expect("hop"), HopOutcome::Terminal(None)));
}

// ─── Collection and Domain Item: deployment-time auction start ─────────────

/// The mainnet candidate start time; here it is only deployment data.
const START: u32 = 1_798_761_600;
const MONTH: u32 = 2_592_000;
/// A second deployment, seven 30-day months earlier.
const START_EARLY: u32 = START - 7 * MONTH;
const LABEL: &str = "alice";

fn collection_code() -> Cell {
    compile_dns(&["stdlib.fc", "params.fc", "op-codes.fc", "dns-utils.fc", "nft-collection.fc"])
}

fn item_code() -> Cell {
    compile_dns(&["stdlib.fc", "params.fc", "op-codes.fc", "dns-utils.fc", "nft-item.fc"])
}

fn content_cell() -> Cell {
    let url = b"https://tos.network/dns/collection.json";
    let mut b = BuilderData::new();
    b.append_u8(1).expect("offchain tag");
    b.append_raw(url, url.len() * 8).expect("url");
    b.into_cell().expect("content cell")
}

/// Whether the transaction aborted, and the exit code of its compute phase.
fn outcome(tx: &Transaction) -> (bool, Option<i32>) {
    match tx.read_description().expect("a description") {
        TransactionDescr::Ordinary(d) => match &d.compute_ph {
            TrComputePhase::Vm(vm) => (d.aborted, Some(vm.exit_code)),
            TrComputePhase::Skipped(_) => (d.aborted, None),
        },
        other => panic!("not an ordinary transaction: {other:?}"),
    }
}

/// The single transaction the cascade ran on `address`.
fn only_tx<'a>(res: &'a SendResult, address: &MsgAddressInt, what: &str) -> &'a Transaction {
    let txs = res.transactions_for(address);
    assert_eq!(txs.len(), 1, "{what}: expected one transaction on {address}");
    txs[0]
}

struct Zone {
    bc: Blockchain,
    user: Treasury,
    item_code: Cell,
    collection_code: Cell,
}

impl Zone {
    fn new() -> Self {
        let mut bc =
            Blockchain::with_global_version_and_base_workchain(current_network::global_version())
                .expect("a chain with the base workchain");
        let user = bc.treasury("dns-user", 1_000_000 * TOS).expect("user");
        Zone { bc, user, item_code: item_code(), collection_code: collection_code() }
    }

    fn collection_state_init(&self, data: Cell) -> (StateInit, MsgAddressInt) {
        let si = StateInit::with_code_and_data(self.collection_code.clone(), data);
        let hash = si.write_to_new_cell().expect("cell").into_cell().expect("cell").hash(0);
        (si, MsgAddressInt::with_params(0, hash).expect("collection address"))
    }

    /// Deploy a Collection whose storage carries `start`, with the fill-up
    /// message the deployment tooling uses.
    fn deploy_collection(&mut self, start: u32) -> MsgAddressInt {
        let data = dns::collection_data_cell(&content_cell(), &self.item_code, i64::from(start))
            .expect("collection data");
        let (si, address) = self.collection_state_init(data);
        let res = self.send_deploy(&address, si);
        let (aborted, exit) = outcome(only_tx(&res, &address, "collection deploy"));
        assert!(!aborted, "collection deploy failed with exit code {exit:?}");
        address
    }

    fn send_deploy(&mut self, address: &MsgAddressInt, si: StateInit) -> SendResult {
        let msg = MessageBuilder::internal(self.user.address(), address, 5 * TOS)
            .bounce(true)
            .state_init(si)
            .body(dns::fill_up_body(0).expect("fill-up body"))
            .build();
        self.bc.send_message(msg).expect("deploy cascade")
    }

    fn register(&mut self, collection: &MsgAddressInt, amount: u128) -> SendResult {
        let amount = u64::try_from(amount).expect("amount fits in u64");
        let msg = MessageBuilder::internal(self.user.address(), collection, amount)
            .bounce(true)
            .body(dns::register_body(LABEL).expect("register body"))
            .build();
        self.bc.send_message(msg).expect("register cascade")
    }

    fn item_config(&self, collection: &MsgAddressInt) -> CollectionConfig {
        CollectionConfig {
            collection: collection.clone(),
            item_code_hash: self
                .item_code
                .repr_hash()
                .as_slice()
                .to_vec()
                .try_into()
                .expect("a code hash is 32 bytes"),
            item_code_depth: self.item_code.depth(0),
            item_workchain: 0,
        }
    }

    /// The Item address the client derives; checked against the Collection.
    fn item_address(&self, collection: &MsgAddressInt) -> MsgAddressInt {
        let derived =
            dns::derive_item_address(&self.item_config(collection), LABEL).expect("derive");
        let index = dns::label_slice_hash(LABEL).expect("index");
        let res = self
            .bc
            .run_get_method(
                collection,
                "get_nft_address_by_index",
                vec![StackItem::int(tos_vm::stack::integer::IntegerData::from_unsigned_bytes_be(
                    index,
                ))],
            )
            .expect("get_nft_address_by_index");
        res.expect_success();
        let mut slice = res.slice_at(0);
        let on_chain: MsgAddressInt =
            chain_block::Deserializable::construct_from(&mut slice).expect("item address");
        assert_eq!(derived, on_chain, "client derivation must match the Collection");
        derived
    }

    fn auction_start_time(&self, address: &MsgAddressInt) -> i128 {
        let res =
            self.bc.run_get_method(address, "get_auction_start_time", vec![]).expect("getter");
        res.expect_success();
        assert_eq!(res.stack.len(), 1, "get_auction_start_time returns one integer");
        res.int_at(0)
    }

    fn last_fill_up_time(&self, item: &MsgAddressInt) -> i128 {
        let res = self.bc.run_get_method(item, "get_last_fill_up_time", vec![]).expect("getter");
        res.expect_success();
        res.int_at(0)
    }

    /// `(max_bid_amount, auction_end_time)` of an Item.
    fn auction(&self, item: &MsgAddressInt) -> (i128, i128) {
        let res = self.bc.run_get_method(item, "get_auction_info", vec![]).expect("getter");
        res.expect_success();
        assert_eq!(res.stack.len(), 3, "get_auction_info returns three values");
        (res.int_at(1), res.int_at(2))
    }

    fn is_active(&self, address: &MsgAddressInt) -> bool {
        self.bc.get_account(address).is_some_and(|a| a.status() == AccountStatus::AccStateActive)
    }
}

#[test]
fn registration_opens_strictly_after_the_collection_start() {
    let mut zone = Zone::new();
    zone.bc.set_now(START - 10);
    let collection = zone.deploy_collection(START);
    let item = zone.item_address(&collection);
    assert_eq!(zone.auction_start_time(&collection), i128::from(START));

    // up to and including the start instant: refused, nothing deployed
    for now in [START - 1, START] {
        zone.bc.set_now(now);
        let res = zone.register(&collection, 1_000 * u128::from(TOS));
        let (aborted, exit) = outcome(only_tx(&res, &collection, "early registration"));
        assert!(aborted && exit == Some(199), "at {now}: expected 199, got {exit:?}");
        assert!(!zone.is_active(&item), "at {now}: no Item may exist before the start");
    }

    // one second later: the Item is deployed and carries the Collection's start
    zone.bc.set_now(START + 1);
    let bid = 500 * u128::from(TOS);
    let res = zone.register(&collection, bid);
    let (aborted, exit) = outcome(only_tx(&res, &collection, "registration"));
    assert!(!aborted, "registration failed with exit code {exit:?}");
    let (aborted, exit) = outcome(only_tx(&res, &item, "item deployment"));
    assert!(!aborted, "item deployment failed with exit code {exit:?}");
    assert!(zone.is_active(&item));
    assert_eq!(zone.auction_start_time(&item), i128::from(START));
    let (max_bid, end) = zone.auction(&item);
    assert!(max_bid > 0 && max_bid <= i128::try_from(bid).expect("bid"), "bid {max_bid}");
    let duration =
        dns::initial_auction_duration(i64::from(START) + 1, i64::from(START)).expect("duration");
    assert_eq!(duration, dns::AUCTION_START_DURATION);
    assert_eq!(end, i128::from(START) + 1 + i128::from(duration));
}

#[test]
fn two_collections_price_and_time_the_same_label_differently() {
    let mut zone = Zone::new();
    zone.bc.set_now(START_EARLY - 10);
    let early = zone.deploy_collection(START_EARLY);
    let late = zone.deploy_collection(START);
    assert_ne!(early, late, "the start time is part of the Collection's identity");
    let early_item = zone.item_address(&early);
    let late_item = zone.item_address(&late);
    assert_ne!(early_item, late_item);

    let now = START + 1;
    zone.bc.set_now(now);
    let early_price =
        dns::min_price(LABEL.len(), i64::from(now), i64::from(START_EARLY)).expect("price");
    let late_price = dns::min_price(LABEL.len(), i64::from(now), i64::from(START)).expect("price");
    assert_eq!(early_price, 239_148_450_000);
    assert_eq!(late_price, 500 * u128::from(TOS));

    // the early Collection's price does not open an auction at the late one
    let res = zone.register(&late, early_price);
    let (aborted, exit) = outcome(only_tx(&res, &late, "underpriced registration"));
    assert!(aborted && exit == Some(204), "expected 204, got {exit:?}");
    assert!(!zone.is_active(&late_item));

    // and one nanoTOS less is refused by the early Collection too
    let res = zone.register(&early, early_price - 1);
    let (aborted, exit) = outcome(only_tx(&res, &early, "underpriced registration"));
    assert!(aborted && exit == Some(204), "expected 204, got {exit:?}");

    let res = zone.register(&early, early_price);
    let (aborted, exit) = outcome(only_tx(&res, &early, "early registration"));
    assert!(!aborted, "early registration failed with exit code {exit:?}");
    let res = zone.register(&late, late_price);
    let (aborted, exit) = outcome(only_tx(&res, &late, "late registration"));
    assert!(!aborted, "late registration failed with exit code {exit:?}");

    // each Item holds the start of its own Collection and ramps from it
    assert_eq!(zone.auction_start_time(&early_item), i128::from(START_EARLY));
    assert_eq!(zone.auction_start_time(&late_item), i128::from(START));
    let (_, early_end) = zone.auction(&early_item);
    let (_, late_end) = zone.auction(&late_item);
    assert_eq!(early_end - i128::from(now), 254_100, "seven months into the ramp");
    assert_eq!(late_end - i128::from(now), 604_800, "month zero");
}

#[test]
fn a_released_item_is_reauctioned_at_its_collection_start() {
    let mut zone = Zone::new();
    zone.bc.set_now(START_EARLY - 10);
    let early = zone.deploy_collection(START_EARLY);
    let late = zone.deploy_collection(START);
    let early_item = zone.item_address(&early);
    let late_item = zone.item_address(&late);

    let registered = START + 1;
    zone.bc.set_now(registered);
    for collection in [&early, &late] {
        let res = zone.register(collection, 500 * u128::from(TOS));
        let (aborted, exit) = outcome(only_tx(&res, collection, "registration"));
        assert!(!aborted, "registration failed with exit code {exit:?}");
    }

    // Close both auctions after they end. The close is its own transaction
    // here, so the release below reads the start time back from storage.
    zone.bc.set_now(registered + u32::try_from(dns::AUCTION_START_DURATION).expect("week") + 1);
    for (item, start) in [(&early_item, START_EARLY), (&late_item, START)] {
        let msg = MessageBuilder::internal(zone.user.address(), item, TOS)
            .bounce(true)
            .body(dns::finish_auction_body(3).expect("finish body"))
            .build();
        let res = zone.bc.send_message(msg).expect("finish cascade");
        let (aborted, exit) = outcome(only_tx(&res, item, "auction close"));
        assert!(!aborted, "auction close failed with exit code {exit:?}");
        let (_, end) = zone.auction(item);
        assert_eq!(end, 0, "the auction is closed");
        assert_eq!(zone.auction_start_time(item), i128::from(start));
    }

    // more than a year without a fill-up: anyone may release and re-auction.
    let release_at = registered + u32::try_from(dns::ONE_YEAR).expect("year") + 1;
    zone.bc.set_now(release_at);
    let early_price =
        dns::min_price(LABEL.len(), i64::from(release_at), i64::from(START_EARLY)).expect("price");
    let late_price =
        dns::min_price(LABEL.len(), i64::from(release_at), i64::from(START)).expect("price");
    assert!(early_price < late_price, "the earlier deployment has decayed further");

    let release = |zone: &mut Zone, item: &MsgAddressInt, amount: u128| {
        let msg = MessageBuilder::internal(
            zone.user.address(),
            item,
            u64::try_from(amount).expect("amount fits in u64"),
        )
        .bounce(true)
        .body(dns::release_body(7).expect("release body"))
        .build();
        let res = zone.bc.send_message(msg).expect("release cascade");
        outcome(only_tx(&res, item, "release"))
    };

    // the price each Item asks is the one of the Collection that minted it
    let snapshot = zone.bc.snapshot();
    let (aborted, exit) = release(&mut zone, &early_item, early_price - 1);
    assert!(aborted && exit == Some(407), "expected 407, got {exit:?}");
    zone.bc.restore(snapshot);
    let snapshot = zone.bc.snapshot();
    let (aborted, exit) = release(&mut zone, &late_item, early_price);
    assert!(aborted && exit == Some(407), "expected 407, got {exit:?}");
    zone.bc.restore(snapshot);

    let (aborted, exit) = release(&mut zone, &early_item, early_price);
    assert!(!aborted, "release failed with exit code {exit:?}");
    let (aborted, exit) = release(&mut zone, &late_item, late_price);
    assert!(!aborted, "release failed with exit code {exit:?}");

    for (item, start) in [(&early_item, START_EARLY), (&late_item, START)] {
        // the stored start survived the auction close and the release
        assert_eq!(zone.auction_start_time(item), i128::from(start));
        let (max_bid, end) = zone.auction(item);
        assert!(max_bid > 0);
        // a re-auction always lasts seven days, whatever the ramp says
        assert_eq!(end - i128::from(release_at), i128::from(dns::AUCTION_START_DURATION));
    }
}

#[test]
fn only_an_empty_message_from_the_owner_renews_a_lease() {
    let mut zone = Zone::new();
    zone.bc.set_now(START - 10);
    let collection = zone.deploy_collection(START);
    let item = zone.item_address(&collection);
    let stranger = zone.bc.treasury("dns-stranger", 1_000 * TOS).expect("stranger");

    let registered = START + 1;
    zone.bc.set_now(registered);
    let res = zone.register(&collection, 500 * u128::from(TOS));
    let (aborted, exit) = outcome(only_tx(&res, &collection, "registration"));
    assert!(!aborted, "registration failed with exit code {exit:?}");

    // Close the auction: the bidder becomes the owner, and the clock still
    // shows the bid.
    zone.bc.set_now(registered + u32::try_from(dns::AUCTION_START_DURATION).expect("week") + 1);
    let msg = MessageBuilder::internal(zone.user.address(), &item, TOS)
        .bounce(true)
        .body(dns::finish_auction_body(3).expect("finish body"))
        .build();
    let res = zone.bc.send_message(msg).expect("finish cascade");
    let (aborted, exit) = outcome(only_tx(&res, &item, "auction close"));
    assert!(!aborted, "auction close failed with exit code {exit:?}");
    assert_eq!(zone.last_fill_up_time(&item), i128::from(registered));

    let later = registered + 30 * 86_400;
    zone.bc.set_now(later);
    let send = |zone: &mut Zone, from: &MsgAddressInt, body: Cell| {
        let msg = MessageBuilder::internal(from, &item, TOS / 20).bounce(true).body(body).build();
        let res = zone.bc.send_message(msg).expect("renewal cascade");
        outcome(only_tx(&res, &item, "renewal"))
    };
    let owner = zone.user.address().clone();

    // The top-up operation is not a renewal: the Item does not know it.
    let (aborted, exit) = send(&mut zone, &owner, dns::fill_up_body(1).expect("fill-up body"));
    assert!(aborted && exit == Some(0xffff), "expected 0xffff, got {exit:?}");
    assert_eq!(zone.last_fill_up_time(&item), i128::from(registered));

    // An empty message from anyone but the owner is refused.
    let (aborted, exit) =
        send(&mut zone, stranger.address(), dns::renew_body().expect("renew body"));
    assert!(aborted && exit == Some(406), "expected 406, got {exit:?}");
    assert_eq!(zone.last_fill_up_time(&item), i128::from(registered));

    // The body the client sends for a renewal, from the owner, restarts the clock.
    let (aborted, exit) = send(&mut zone, &owner, dns::renew_body().expect("renew body"));
    assert!(!aborted, "renewal failed with exit code {exit:?}");
    assert_eq!(zone.last_fill_up_time(&item), i128::from(later));
}

#[test]
fn a_forged_deployment_cannot_set_an_item_start() {
    let mut zone = Zone::new();
    zone.bc.set_now(START - 10);
    let collection = zone.deploy_collection(START);
    let item = zone.item_address(&collection);
    zone.bc.set_now(START + 1);

    // Anyone can compute the Item's StateInit and address. A stranger sends
    // it with a deployment body naming another start time.
    let index = dns::label_slice_hash(LABEL).expect("index");
    let item_init = StateInit::with_code_and_data(
        zone.item_code.clone(),
        dns::item_data_cell(&index, &collection).expect("item data"),
    );
    let registrant = zone.user.address().clone();
    let forged_body = |start: u32| {
        let mut domain = BuilderData::new();
        domain.append_raw(LABEL.as_bytes(), LABEL.len() * 8).expect("label");
        let mut b = BuilderData::new();
        registrant.write_to(&mut b).expect("registrant");
        b.append_u64(u64::from(start)).expect("start");
        b.checked_append_reference(domain.into_cell().expect("domain")).expect("ref");
        b.into_cell().expect("body")
    };
    for bounce in [true, false] {
        let msg = MessageBuilder::internal(zone.user.address(), &item, 1_000 * TOS)
            .bounce(bounce)
            .state_init(item_init.clone())
            .body(forged_body(START_EARLY))
            .build();
        let res = zone.bc.send_message(msg).expect("forged deploy cascade");
        let (aborted, exit) = outcome(only_tx(&res, &item, "forged deployment"));
        assert!(aborted && exit == Some(405), "expected 405, got {exit:?}");
        assert!(!zone.is_active(&item), "a stranger must not be able to activate the Item");
    }

    // The Collection still deploys the Item, with its own start time.
    let res = zone.register(&collection, 500 * u128::from(TOS));
    let (aborted, exit) = outcome(only_tx(&res, &collection, "registration"));
    assert!(!aborted, "registration failed with exit code {exit:?}");
    let (aborted, exit) = outcome(only_tx(&res, &item, "item deployment"));
    assert!(!aborted, "item deployment failed with exit code {exit:?}");
    assert_eq!(zone.auction_start_time(&item), i128::from(START));

    // Once initialized, the same forged body is an unknown operation and a
    // second registration through the Collection is only refunded.
    let before = zone.bc.get_account(&item).and_then(|a| a.get_data_hash());
    let msg = MessageBuilder::internal(zone.user.address(), &item, 1_000 * TOS)
        .bounce(true)
        .body(forged_body(START_EARLY))
        .build();
    let res = zone.bc.send_message(msg).expect("forged message cascade");
    let (aborted, exit) = outcome(only_tx(&res, &item, "forged message"));
    assert!(aborted && exit == Some(0xffff), "expected 0xffff, got {exit:?}");
    let res = zone.register(&collection, 1_000 * u128::from(TOS));
    let (aborted, exit) = outcome(only_tx(&res, &item, "duplicate registration"));
    assert!(!aborted, "duplicate registration failed with exit code {exit:?}");
    assert_eq!(zone.bc.get_account(&item).and_then(|a| a.get_data_hash()), before);
    assert_eq!(zone.auction_start_time(&item), i128::from(START));
}

#[test]
fn a_collection_with_an_impossible_start_cannot_be_deployed() {
    let mut zone = Zone::new();
    zone.bc.set_now(START + 1);
    let item_code = zone.item_code.clone();
    let raw_data = |start: u64, trailing_bit: bool| {
        let mut b = BuilderData::new();
        b.checked_append_reference(content_cell()).expect("content");
        b.checked_append_reference(item_code.clone()).expect("item code");
        b.append_u64(start).expect("start");
        if trailing_bit {
            b.append_bit_one().expect("bit");
        }
        b.into_cell().expect("data")
    };
    let min = u64::try_from(dns::MIN_AUCTION_START_TIME).expect("min");
    let max = u64::try_from(dns::MAX_AUCTION_START_TIME).expect("max");
    let cases = [
        (raw_data(0, false), 198, "an unset start time"),
        (raw_data(min - 1, false), 198, "one second before the lower bound"),
        (raw_data(max + 1, false), 198, "one second after the upper bound"),
        (raw_data(u64::from(START) * 1000, false), 198, "milliseconds"),
        (raw_data(u64::from(START), true), 9, "data after the start time"),
    ];
    for (data, code, what) in cases {
        let (si, address) = zone.collection_state_init(data);
        let res = zone.send_deploy(&address, si);
        let (aborted, exit) = outcome(only_tx(&res, &address, what));
        assert!(aborted && exit == Some(code), "{what}: expected {code}, got {exit:?}");
        assert!(!zone.is_active(&address), "{what}: the Collection must not become active");
    }
    // both bounds deploy
    for start in [min, max] {
        let (si, address) = zone.collection_state_init(raw_data(start, false));
        let res = zone.send_deploy(&address, si);
        let (aborted, exit) = outcome(only_tx(&res, &address, "bound"));
        assert!(!aborted, "start {start}: deploy failed with exit code {exit:?}");
        assert!(zone.is_active(&address));
        assert_eq!(zone.auction_start_time(&address), i128::from(start));
    }
}
