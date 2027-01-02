// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The rules of the signing ledger, on files as they are in use.
#![cfg(feature = "native-wallet-vault")]

use contracts::{
    owner_orders::OwnerOrder,
    signing_ledger::{
        Accepted, Fate, Gap, KeptState, LedgerWallet, Mark, SignedRecord, SigningLedger, Slot,
        SlotRole, WalletObservation, fate,
    },
};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

/// A machine that holds both keys of the wallet.
const BOTH: [SlotRole; 2] = [SlotRole::Daily, SlotRole::Rescue];

fn wallet() -> LedgerWallet {
    LedgerWallet {
        address: format!("0:{}", "01".repeat(32)),
        global_id: 42,
        namespace: "42".repeat(32),
    }
}

fn state(seqno: u32, utime: u32, nonces: (u64, u64)) -> WalletObservation {
    WalletObservation {
        seqno,
        root_hash: format!("{seqno:064x}"),
        file_hash: "77".repeat(32),
        account_utime: utime,
        active: true,
        authority_hash: "aa".repeat(32),
        epoch: 0,
        primary_nonce: nonces.0,
        rescue_nonce: nonces.1,
    }
}

fn pay(amount_nanotos: u64) -> OwnerOrder {
    OwnerOrder::Transfer { recipient: format!("0:{}", "02".repeat(32)), amount_nanotos }
}

fn record(operation: &str, order: OwnerOrder, slot: Slot, deadline: u32) -> SignedRecord {
    let request_hash = format!("{operation}-{:?}-{}-{deadline}", slot.role, slot.nonce);
    SignedRecord {
        operation: operation.to_owned(),
        order,
        slot,
        deadline,
        request_hash,
        message_boc: "AAAA".to_owned(),
        proven_expired: false,
        adopted: false,
        relayed: false,
        before: None,
    }
}

struct Scratch {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn scratch() -> Scratch {
    #[cfg(unix)]
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    #[cfg(not(unix))]
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.json");
    Scratch { _dir: dir, path }
}

fn new_ledger(path: &Path) -> SigningLedger {
    SigningLedger::open(path, &wallet(), true).unwrap()
}

#[track_caller]
fn assert_refused<T: std::fmt::Debug>(result: anyhow::Result<T>, reason: &str) {
    let error = format!("{:#}", result.expect_err("it was accepted"));
    assert!(error.contains(reason), "{error}");
}

#[test]
fn a_missing_ledger_is_not_silently_replaced() {
    let at = scratch();
    assert_refused(SigningLedger::open(&at.path, &wallet(), false), "there is no signing ledger");
    assert!(!at.path.exists());
    drop(new_ledger(&at.path));
    #[cfg(unix)]
    assert_eq!(at.path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    // Repeating the first command is harmless until something was signed.
    let mut ledger = new_ledger(&at.path);
    ledger.observe(&state(10, 1_000, (0, 0))).unwrap();
    drop(ledger);
    let mut ledger = new_ledger(&at.path);
    assert_eq!(ledger.latest(), Some(&state(10, 1_000, (0, 0))));
    let slot = state(10, 1_000, (0, 0)).slot(SlotRole::Daily);
    ledger.record(record("pay-1", pay(1), slot, 2_000)).unwrap();
    drop(ledger);
    assert_refused(SigningLedger::open(&at.path, &wallet(), true), "already has signed orders");
    drop(SigningLedger::open(&at.path, &wallet(), false).unwrap());

    for other in [
        LedgerWallet { address: format!("0:{}", "03".repeat(32)), ..wallet() },
        LedgerWallet { global_id: 43, ..wallet() },
        LedgerWallet { namespace: "43".repeat(32), ..wallet() },
    ] {
        assert_refused(SigningLedger::open(&at.path, &other, false), "another wallet or network");
    }
    std::fs::write(&at.path, b"{\"seed\": \"private words\"}").unwrap();
    let error = SigningLedger::open(&at.path, &wallet(), false).unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("is damaged") && !error.contains("private"), "{error}");
}

/// Two processes hold two descriptions of the lock file, exactly as two opens here do.
#[test]
fn a_second_user_is_locked_out() {
    let at = scratch();
    let first = new_ledger(&at.path);
    assert_refused(SigningLedger::open(&at.path, &wallet(), false), "another process");
    drop(first);
    drop(SigningLedger::open(&at.path, &wallet(), false).unwrap());
}

#[cfg(unix)]
#[test]
fn links_are_not_followed() {
    let at = scratch();
    drop(new_ledger(&at.path));
    let moved = at.path.with_file_name("elsewhere.json");
    std::fs::rename(&at.path, &moved).unwrap();
    symlink(&moved, &at.path).unwrap();
    assert!(SigningLedger::open(&at.path, &wallet(), false).is_err());

    let at = scratch();
    symlink(at.path.with_file_name("target"), at.path.with_file_name("ledger.json.lock")).unwrap();
    assert!(SigningLedger::open(&at.path, &wallet(), true).is_err());
    assert!(!at.path.exists());
}

#[test]
fn the_state_only_moves_forward() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let seen = WalletObservation { epoch: 3, ..state(100, 1_000, (4, 2)) };
    ledger.observe(&seen).unwrap();
    ledger.observe(&seen).unwrap();
    let next = |change: fn(&mut WalletObservation)| {
        let mut next = WalletObservation { epoch: 3, ..state(101, 1_005, (4, 2)) };
        change(&mut next);
        next
    };
    for (state, reason) in [
        (next(|s| s.seqno = 99), "older than one this ledger has seen"),
        (next(|s| s.seqno = 100), "another block at a height"),
        (next(|s| s.account_utime = 999), "went back"),
        (next(|s| s.epoch = 2), "went back"),
        (next(|s| s.primary_nonce = 3), "went back"),
        (next(|s| s.rescue_nonce = 1), "went back"),
        (next(|s| s.authority_hash = "bb".repeat(32)), "went back"),
        (next(|s| s.active = false), "was active and is not initialized now"),
    ] {
        assert_refused(ledger.observe(&state), reason);
        assert_eq!(ledger.latest(), Some(&seen));
    }
    // A new authority starts both nonces again.
    ledger
        .observe(&next(|s| {
            s.epoch = 4;
            s.primary_nonce = 0;
            s.rescue_nonce = 0;
            s.authority_hash = "bb".repeat(32);
        }))
        .unwrap();
    drop(ledger);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert_eq!(ledger.latest().unwrap().epoch, 4);
}

#[test]
fn a_request_is_open_until_a_state_proves_the_opposite() {
    let slot = state(1, 0, (5, 5)).slot(SlotRole::Daily);
    let signed = record("one", pay(1), slot, 2_000);
    let changed = |epoch: u64, authority: &str| WalletObservation {
        epoch,
        authority_hash: authority.repeat(32),
        ..state(2, 3_000, (5, 0))
    };
    for (state, expected) in [
        (state(2, 1_999, (5, 9)), Fate::Open),
        (state(2, 2_000, (5, 0)), Fate::Expired),
        (state(2, 9_000, (4, 0)), Fate::Open),
        (state(2, 1_000, (6, 0)), Fate::Used),
        (state(2, 9_000, (6, 0)), Fate::Used),
        (changed(1, "aa"), Fate::Superseded),
        (changed(0, "bb"), Fate::Superseded),
    ] {
        assert_eq!(fate(&signed, &state), expected, "{state:?}");
    }
}

#[test]
fn one_operation_is_never_signed_twice_while_it_may_execute() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let now = state(100, 1_000, (0, 0));
    assert_refused(
        ledger.admit("one", &pay(1), &now.slot(SlotRole::Daily)),
        "has seen no wallet state",
    );
    ledger.observe(&now).unwrap();
    let daily = now.slot(SlotRole::Daily);
    let rescue = now.slot(SlotRole::Rescue);
    let first = record("one", pay(1), daily.clone(), 2_000);
    ledger.record(first.clone()).unwrap();
    assert_refused(ledger.record(first.clone()), "already in the signing ledger");
    assert_eq!(ledger.stored(&first.request_hash, "one", &pay(1)).unwrap(), Some(&first));
    // The same request belongs to its operation and order only.
    let now = state(10, 1_000, (0, 0));
    for (operation, order) in [("two", pay(1)), ("one", pay(2))] {
        let reason = "already signed as the operation one";
        assert_refused(ledger.stored(&first.request_hash, operation, &order), reason);
        assert_refused(ledger.admitted(&first.request_hash, operation, &order), reason);
        let renamed = SignedRecord { operation: operation.to_owned(), order, ..first.clone() };
        assert_refused(ledger.adopt(renamed, &now), reason);
    }
    ledger.adopt(first.clone(), &now).unwrap();
    assert_eq!(ledger.admitted(&first.request_hash, "one", &pay(1)).unwrap(), Some(&first));

    // The same slot, the same operation, and the same order under a new name.
    assert_refused(ledger.admit("two", &pay(2), &daily), "next nonce is signed");
    assert_refused(ledger.admit("one", &pay(1), &rescue), "its result is not known");
    assert_refused(ledger.admit("two", &pay(1), &rescue), "the same order is signed");
    // The name alone is enough: another amount through the other key is the same business.
    assert_refused(ledger.admit("one", &pay(3), &rescue), "the operation one is signed");
    // `record` applies the same rules by itself.
    assert_refused(ledger.record(record("one", pay(1), rescue.clone(), 3_000)), "not known");
    // Other business may go through the other key meanwhile.
    ledger.admit("two", &pay(2), &rescue).unwrap();
    // A nonce the wallet is not at.
    let ahead = Slot { nonce: 1, ..daily.clone() };
    assert_refused(ledger.admit("two", &pay(2), &ahead), "not for the wallet's next nonce");

    // It was used: the operation is over, the order may be given again under a new name.
    drop(ledger);
    let mut ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    let used = state(101, 1_100, (1, 0));
    ledger.observe(&used).unwrap();
    assert_refused(
        ledger.admit("one", &pay(1), &used.slot(SlotRole::Daily)),
        "already executed by the wallet",
    );
    ledger.admit("two", &pay(1), &used.slot(SlotRole::Daily)).unwrap();
}

#[test]
fn an_expired_request_stays_expired_when_its_nonce_is_used_later() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let now = state(100, 1_000, (0, 0));
    ledger.observe(&now).unwrap();
    let slot = now.slot(SlotRole::Daily);
    ledger.record(record("one", pay(1), slot.clone(), 2_000)).unwrap();
    ledger.observe(&state(101, 2_000, (0, 0))).unwrap();
    ledger.record(record("two", pay(2), slot, 4_000)).unwrap();
    let used = state(102, 2_100, (1, 0));
    ledger.observe(&used).unwrap();
    // The first operation never happened, so it can be asked for again.
    ledger.admit("one", &pay(1), &used.slot(SlotRole::Daily)).unwrap();
    assert_refused(ledger.admit("two", &pay(2), &used.slot(SlotRole::Daily)), "already executed");
}

#[test]
fn a_changed_authority_does_not_prove_that_nothing_happened() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let now = state(100, 1_000, (0, 0));
    ledger.observe(&now).unwrap();
    ledger.record(record("one", pay(1), now.slot(SlotRole::Daily), 2_000)).unwrap();
    let new = WalletObservation {
        epoch: 1,
        authority_hash: "bb".repeat(32),
        ..state(101, 3_000, (0, 0))
    };
    ledger.observe(&new).unwrap();
    let slot = new.slot(SlotRole::Daily);
    assert_refused(ledger.admit("one", &pay(1), &slot), "may have been executed");
    ledger.admit("two", &pay(2), &slot).unwrap();
}

/// A pause, a lock and a migration are requests of the rescue key like any other.
#[test]
fn a_control_operation_follows_the_rules_of_an_order_and_voids_what_was_open() {
    let migrate = |key: &str| OwnerOrder::Migrate {
        primary_key: key.repeat(4),
        rescue_key: key.repeat(32),
        policy: 1,
    };
    for control in [OwnerOrder::Pause, OwnerOrder::Lock, migrate("0c")] {
        let at = scratch();
        let mut ledger = new_ledger(&at.path);
        let now = state(100, 1_000, (3, 5));
        ledger.observe(&now).unwrap();
        let daily = now.slot(SlotRole::Daily);
        let rescue = now.slot(SlotRole::Rescue);
        let signed = record("change-1", control.clone(), rescue.clone(), 2_000);
        ledger.record(signed.clone()).unwrap();
        // The daily key's slot is free beside it.
        ledger.record(record("pay-1", pay(1), daily.clone(), 2_000)).unwrap();
        // While it may execute: no second request in its slot, no second name for the
        // same operation, and no second request under its name, through either key.
        assert_refused(ledger.admit("pay-2", &pay(2), &rescue), "next nonce is signed");
        assert_refused(ledger.admit("change-2", &control, &daily), "the same order is signed");
        assert_refused(ledger.admit("change-1", &pay(2), &daily), "its result is not known");
        // One signed request has one name.
        let reason = "already signed as the operation change-1";
        assert_refused(ledger.stored(&signed.request_hash, "change-2", &control), reason);
        assert_refused(ledger.stored(&signed.request_hash, "change-1", &migrate("0d")), reason);
        let renamed = SignedRecord { operation: "change-2".to_owned(), ..signed.clone() };
        assert_refused(ledger.adopt(renamed, &now), reason);
        assert_eq!(fate(&signed, &now), Fate::Open);

        // The wallet moved to the next epoch: the operation was used, or another one was.
        // Every earlier request is void, whatever key it was for.
        let next = WalletObservation { epoch: 1, ..state(101, 1_100, (0, 0)) };
        ledger.observe(&next).unwrap();
        let open = record("pay-1", pay(1), daily.clone(), 2_000);
        assert_eq!(fate(&open, &next), Fate::Superseded);
        assert_eq!(fate(&signed, &next), Fate::Superseded);
        // Neither name is free: both may have executed before the change.
        for name in ["pay-1", "change-1"] {
            assert_refused(
                ledger.admit(name, &pay(1), &next.slot(SlotRole::Rescue)),
                "may have been executed",
            );
        }
        // The void requests block nothing else: the same order under a new name, in the
        // slots of the new epoch.
        ledger.admit("pay-3", &pay(1), &next.slot(SlotRole::Daily)).unwrap();
        ledger.admit("change-3", &control, &next.slot(SlotRole::Rescue)).unwrap();
        // The old slot is not one of the new epoch.
        assert_refused(ledger.admit("pay-3", &pay(1), &daily), "not for the wallet's next nonce");

        // A control request that this ledger first sees after the change is history.
        let foreign = record("change-9", control.clone(), rescue.clone(), 2_500);
        ledger.adopt(foreign.clone(), &next).unwrap();
        assert_refused(
            ledger.admitted(&foreign.request_hash, "change-9", &control),
            "history only",
        );
        // And one that never executed leaves its name free once that is proven.
        let late = next.slot(SlotRole::Rescue);
        ledger.record(record("change-4", control.clone(), late.clone(), 1_200)).unwrap();
        let expired = WalletObservation { epoch: 1, ..state(102, 1_300, (0, 0)) };
        ledger.observe(&expired).unwrap();
        ledger.admit("change-4", &control, &late).unwrap();
    }
}

#[test]
fn the_state_before_a_control_operation_is_kept_once() {
    use contracts::owner_orders::ProvenBefore;
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let now = state(100, 1_000, (0, 0));
    ledger.observe(&now).unwrap();
    let signed = record("lock-1", OwnerOrder::Lock, now.slot(SlotRole::Rescue), 2_000);
    ledger.record(signed.clone()).unwrap();
    let first = ProvenBefore { state_hash: "b1".repeat(32), seqno: 4, retired: 0 };
    let second = ProvenBefore { state_hash: "b2".repeat(32), seqno: 6, retired: 0 };
    assert_refused(ledger.keep_before("unknown", first.clone()), "not in the signing ledger");
    ledger.keep_before(&signed.request_hash, first.clone()).unwrap();
    ledger.keep_before(&signed.request_hash, second).unwrap();
    drop(ledger);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    let stored = ledger.stored(&signed.request_hash, "lock-1", &OwnerOrder::Lock).unwrap();
    assert_eq!(stored.and_then(|record| record.before.clone()), Some(first));
}

#[test]
fn a_prepared_request_binds_its_name_and_blocks_nothing() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let now = state(100, 1_000, (0, 0));
    ledger.observe(&now).unwrap();
    let (one, two) = ("11".repeat(32), "22".repeat(32));
    assert_refused(ledger.note_prepared("pay 1", &one, 2_000), "the operation id");
    assert_refused(ledger.note_prepared("pay-1", "AB", 2_000), "64 lowercase hex digits");
    ledger.note_prepared("pay-1", &one, 2_000).unwrap();
    // A request without an entry was prepared elsewhere, and passes under any name.
    ledger.require_prepared_name("anything", &two).unwrap();
    ledger.require_prepared_name("pay-1", &one).unwrap();
    assert_refused(
        ledger.require_prepared_name("pay-9", &one),
        "prepared on this machine as the operation pay-1",
    );
    // Prepared twice under two names, as two orders of the same content are: both hold.
    ledger.note_prepared("pay-2", &one, 2_000).unwrap();
    ledger.require_prepared_name("pay-2", &one).unwrap();
    ledger.require_prepared_name("pay-1", &one).unwrap();
    assert_refused(ledger.require_prepared_name("pay-9", &one), "prepared on this machine");
    // It is no signature: the slot and the names are free.
    let slot = now.slot(SlotRole::Daily);
    ledger.admit("pay-1", &pay(1), &slot).unwrap();
    ledger.admit("pay-3", &pay(1), &slot).unwrap();
    ledger.record(record("pay-3", pay(1), slot, 2_000)).unwrap();
    // A second preparation of a name replaces the first.
    ledger.note_prepared("pay-1", &two, 2_500).unwrap();
    ledger.require_prepared_name("pay-1", &two).unwrap();
    assert_refused(ledger.require_prepared_name("pay-1", &one), "as the operation pay-2");
    drop(ledger);
    // The entries are on disk, and a proven state past their deadline lets them go.
    let mut ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert_refused(ledger.require_prepared_name("pay-9", &two), "as the operation pay-1");
    ledger.observe(&state(101, 2_200, (0, 0))).unwrap();
    ledger.note_prepared("pay-4", &"44".repeat(32), 4_000).unwrap();
    ledger.require_prepared_name("pay-9", &one).unwrap();
    assert_refused(ledger.require_prepared_name("pay-9", &two), "as the operation pay-1");
    drop(ledger);

    // A ledger without the list, as it was written before, opens and says nothing.
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&at.path).unwrap()).unwrap();
    assert!(file.as_object_mut().unwrap().remove("prepared").is_some());
    std::fs::write(&at.path, serde_json::to_vec(&file).unwrap()).unwrap();
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    ledger.require_prepared_name("pay-9", &two).unwrap();
    // And a ledger that prepared nothing is written without it.
    let fresh = scratch();
    drop(new_ledger(&fresh.path));
    let text = std::fs::read_to_string(&fresh.path).unwrap();
    assert!(!text.contains("prepared"), "{text}");
}

#[test]
fn an_operation_that_went_on_with_another_request_is_known() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let now = state(100, 1_000, (0, 0));
    ledger.observe(&now).unwrap();
    let slot = now.slot(SlotRole::Daily);
    let first = record("one", pay(1), slot.clone(), 2_000);
    ledger.record(first.clone()).unwrap();
    assert!(!ledger.continued_elsewhere("one", &first.request_hash));
    ledger.observe(&state(101, 2_000, (0, 0))).unwrap();
    assert!(!ledger.continued_elsewhere("one", &first.request_hash));
    let second = record("one", pay(1), slot, 4_000);
    ledger.record(second.clone()).unwrap();
    assert!(ledger.continued_elsewhere("one", &first.request_hash));
    assert!(!ledger.continued_elsewhere("one", &second.request_hash));
    assert!(!ledger.continued_elsewhere("two", &first.request_hash));
}

#[test]
fn a_record_that_cannot_be_stored_is_not_accepted() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let now = state(100, 1_000, (0, 0));
    ledger.observe(&now).unwrap();
    let signed = record("one", pay(1), now.slot(SlotRole::Daily), 2_000);
    let kept = at.path.with_file_name("kept.json");
    std::fs::rename(&at.path, &kept).unwrap();
    std::fs::create_dir(&at.path).unwrap();
    assert_refused(ledger.record(signed.clone()), "cannot store the signing ledger");
    assert!(
        ledger.stored(&signed.request_hash, &signed.operation, &signed.order).unwrap().is_none()
    );
    std::fs::remove_dir(&at.path).unwrap();
    std::fs::rename(&kept, &at.path).unwrap();
    ledger.record(signed).unwrap();
}

/// A request of another machine, as `submit` sees it first: the wallet has moved past it.
fn foreign(operation: &str, order: OwnerOrder, slot: Slot, deadline: u32) -> SignedRecord {
    let request_hash = format!("foreign-{operation}-{:?}-{}", slot.role, slot.nonce);
    SignedRecord { request_hash, ..record(operation, order, slot, deadline) }
}

#[test]
fn an_adopted_request_is_history_and_never_shares_a_name_that_may_have_executed() {
    let at = scratch();
    let mut ledger = SigningLedger::open(&at.path, &wallet(), true).unwrap();
    let start = state(10, 1_000, (0, 0));
    ledger.observe(&start).unwrap();
    let paid = record("paid", pay(1), start.slot(SlotRole::Daily), 2_000);
    ledger.record(paid.clone()).unwrap();

    // A request that can still execute goes through `record`, which admits it or refuses.
    let open = foreign("fresh", pay(9), start.slot(SlotRole::Daily), 2_000);
    assert_refused(ledger.adopt(open, &start), "is recorded, not adopted");

    // The second payment was signed and sent from elsewhere. Whatever became of the first
    // one, short of a proven expiry, the second is refused under its name and not stored.
    let later = state(11, 1_500, (2, 0));
    let second_slot = Slot { nonce: 1, ..start.slot(SlotRole::Daily) };
    let elsewhere = foreign("paid", pay(2), second_slot, 2_000);
    let by_rescue = foreign("paid", pay(2), start.slot(SlotRole::Rescue), 2_000);
    let replaced =
        WalletObservation { epoch: 1, authority_hash: "bb".repeat(32), ..state(11, 1_500, (0, 0)) };
    let base = std::fs::read(&at.path).unwrap();
    for (theirs, seen, first) in [
        (&elsewhere, &later, Fate::Used),
        (&by_rescue, &state(11, 1_500, (0, 1)), Fate::Open),
        (&elsewhere, &replaced, Fate::Superseded),
    ] {
        let copy = scratch();
        std::fs::write(&copy.path, &base).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&copy.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut ledger = SigningLedger::open(&copy.path, &wallet(), false).unwrap();
        assert_eq!(fate(&paid, seen), first);
        assert_refused(
            ledger.adopt(theirs.clone(), seen),
            "the operation paid already names another request",
        );
        assert!(ledger.stored(&theirs.request_hash, "paid", &pay(2)).unwrap().is_none());
    }

    // Under its own name it is taken in, marked, and found again.
    let own = SignedRecord { operation: "other".to_owned(), ..elsewhere.clone() };
    ledger.adopt(own.clone(), &later).unwrap();
    let kept = ledger.stored(&own.request_hash, "other", &pay(2)).unwrap().unwrap().clone();
    assert!(kept.adopted && !kept.proven_expired);
    ledger.adopt(own.clone(), &later).unwrap();
    assert_refused(ledger.adopt(elsewhere, &later), "already signed as the operation other");
    // It was never admitted: it gives no leave to send, and its name is used up.
    assert_refused(ledger.admitted(&own.request_hash, "other", &pay(2)), "as history only");
    assert_refused(
        ledger.admit("other", &pay(3), &later.slot(SlotRole::Daily)),
        "was already executed",
    );
    drop(ledger);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert!(ledger.stored(&own.request_hash, "other", &pay(2)).unwrap().unwrap().adopted);
}

#[test]
fn an_expired_attempt_leaves_its_name_to_a_request_adopted_later() {
    let at = scratch();
    let mut ledger = SigningLedger::open(&at.path, &wallet(), true).unwrap();
    let start = state(10, 1_000, (0, 0));
    ledger.observe(&start).unwrap();
    let attempt = record("pay", pay(1), start.slot(SlotRole::Daily), 2_000);
    ledger.record(attempt.clone()).unwrap();
    // Proven expired and unused: nonce 0 is free again and the deadline has passed.
    ledger.observe(&state(11, 2_000, (0, 0))).unwrap();

    // The second attempt was signed and sent elsewhere; here it is seen after it executed.
    let used = state(12, 2_500, (1, 0));
    let second = SignedRecord {
        request_hash: "second".to_owned(),
        ..record("pay", pay(1), start.slot(SlotRole::Daily), 3_000)
    };
    ledger.adopt(second.clone(), &used).unwrap();
    assert!(ledger.stored("second", "pay", &pay(1)).unwrap().unwrap().adopted);
    assert_refused(ledger.admit("pay", &pay(1), &used.slot(SlotRole::Daily)), "already executed");

    // An adopted request that expired unused frees its name at once.
    let third_slot = used.slot(SlotRole::Daily);
    let third = SignedRecord {
        request_hash: "third".to_owned(),
        ..record("late", pay(4), third_slot.clone(), 2_600)
    };
    let after = state(13, 2_600, (1, 0));
    ledger.adopt(third, &after).unwrap();
    assert!(ledger.stored("third", "late", &pay(4)).unwrap().unwrap().proven_expired);
    ledger.admit("late", &pay(4), &third_slot).unwrap();
}

#[test]
fn a_ledger_with_another_spelling_of_an_authority_hash_is_refused() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (0, 0));
    ledger.observe(&start).unwrap();
    ledger.record(record("pay", pay(1), start.slot(SlotRole::Daily), 2_000)).unwrap();
    drop(ledger);
    SigningLedger::open(&at.path, &wallet(), false).unwrap();
    let text = std::fs::read_to_string(&at.path).unwrap();
    let lowercase = format!("\"authority_hash\": \"{}\"", "aa".repeat(32));
    for other in ["AA".repeat(32), "aa".repeat(31), format!("{}0x", "aa".repeat(31))] {
        let changed = text.replace(&lowercase, &format!("\"authority_hash\": \"{other}\""));
        assert_ne!(changed, text);
        std::fs::write(&at.path, changed).unwrap();
        assert_refused(SigningLedger::open(&at.path, &wallet(), false), "not 64 lowercase hex");
    }
}

/// A request hash as the tool writes it.
fn hash(digit: char) -> String {
    digit.to_string().repeat(64)
}

fn expired_entries(path: &Path) -> Vec<serde_json::Value> {
    let ledger: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    ledger.get("expired").and_then(|list| list.as_array()).cloned().unwrap_or_default()
}

#[test]
fn an_expiry_is_kept_without_a_signature_only_when_the_state_proves_it() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(100, 1_000, (3, 0));
    ledger.observe(&start).unwrap();
    let slot = start.slot(SlotRole::Daily);
    let before = std::fs::read(&at.path).unwrap();
    let note = |ledger: &mut SigningLedger, state: &WalletObservation| {
        ledger.note_expired("one", &pay(1), &slot, 2_000, &hash('1'), state)
    };

    // One second before the deadline, a used nonce, an earlier nonce and another authority
    // prove no expiry, and nothing is written.
    let other = WalletObservation {
        epoch: 1,
        authority_hash: "bb".repeat(32),
        ..state(101, 3_000, (0, 0))
    };
    let renamed =
        WalletObservation { authority_hash: "bb".repeat(32), ..state(101, 3_000, (3, 0)) };
    for unproven in [
        state(101, 1_999, (3, 0)),
        state(101, 3_000, (4, 0)),
        state(101, 3_000, (2, 0)),
        other,
        renamed,
    ] {
        assert_refused(note(&mut ledger, &unproven), "does not prove that the request expired");
        assert_eq!(std::fs::read(&at.path).unwrap(), before);
    }
    assert!(ledger.proven_expiry(&hash('1'), "one").unwrap().is_none());
    // Names and hashes are checked like everywhere else.
    let late = state(101, 2_000, (3, 0));
    assert_refused(
        ledger.note_expired("one", &pay(1), &slot, 2_000, &"1".repeat(63), &late),
        "64 lowercase hex",
    );
    assert_refused(
        ledger.note_expired("no name", &pay(1), &slot, 2_000, &hash('1'), &late),
        "the operation id",
    );
    assert_eq!(std::fs::read(&at.path).unwrap(), before);

    // At the deadline the wallet refuses the request for good.
    note(&mut ledger, &late).unwrap();
    let kept = expired_entries(&at.path);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0]["request_hash"], hash('1'));
    assert_eq!(kept[0]["operation"], "one");
    assert_eq!(kept[0]["deadline"], 2_000);
    assert_eq!(kept[0]["slot"]["nonce"], 3);
    assert_eq!(kept[0]["proven_by"]["seqno"], 101);
    // It is no signed record and no newer state: nothing else in the file changed.
    let mut now: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&at.path).unwrap()).unwrap();
    now.as_object_mut().unwrap().remove("expired");
    let then: serde_json::Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(now, then);
    assert_eq!(ledger.latest().unwrap().seqno, 100);

    // A second proof of the same expiry adds nothing; another name for the request is refused.
    let stored = std::fs::read(&at.path).unwrap();
    note(&mut ledger, &state(102, 2_500, (3, 0))).unwrap();
    assert_eq!(std::fs::read(&at.path).unwrap(), stored);
    assert_refused(ledger.proven_expiry(&hash('1'), "two"), "expired under the operation one");
    assert_refused(
        ledger.note_expired("two", &pay(1), &slot, 2_000, &hash('1'), &late),
        "expired under the operation one",
    );

    // It takes no slot and no name: the operation is signed again, in the same slot.
    ledger.observe(&late).unwrap();
    ledger.record(record("one", pay(1), slot.clone(), 4_000)).unwrap();
    // The nonce is used by that request, and prepared requests come and go. The proof stays.
    ledger.observe(&state(103, 2_600, (4, 0))).unwrap();
    for round in 0..3 {
        ledger.note_prepared(&format!("later-{round}"), &hash('2'), 2_700).unwrap();
    }
    drop(ledger);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    let entry = ledger.proven_expiry(&hash('1'), "one").unwrap().unwrap();
    assert_eq!((entry.deadline, entry.proven_by.account_utime), (2_000, 2_000));
}

#[test]
fn a_request_that_is_signed_under_another_name_gets_no_expiry_of_its_own() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(100, 1_000, (0, 0));
    ledger.observe(&start).unwrap();
    let slot = start.slot(SlotRole::Daily);
    let signed =
        SignedRecord { request_hash: hash('3'), ..record("one", pay(1), slot.clone(), 2_000) };
    ledger.record(signed).unwrap();
    let late = state(101, 2_000, (0, 0));
    let before = std::fs::read(&at.path).unwrap();
    assert_refused(
        ledger.note_expired("two", &pay(1), &slot, 2_000, &hash('3'), &late),
        "already signed as the operation one",
    );
    assert_refused(
        ledger.note_expired("one", &pay(2), &slot, 2_000, &hash('3'), &late),
        "already signed as the operation one",
    );
    assert_eq!(std::fs::read(&at.path).unwrap(), before);
    // Under its own name the proof is kept, and the signed record is left as it is.
    ledger.note_expired("one", &pay(1), &slot, 2_000, &hash('3'), &late).unwrap();
    assert!(!ledger.stored(&hash('3'), "one", &pay(1)).unwrap().unwrap().proven_expired);
    assert!(ledger.proven_expiry(&hash('3'), "one").unwrap().is_some());
}

#[test]
fn a_ledger_written_before_expiries_were_kept_is_read() {
    let at = scratch();
    // A file as the previous version wrote it: signed records, prepared requests, and no
    // list of expiries.
    let previous = serde_json::json!({
        "schema": "tos-owner-ledger-v1",
        "wallet": {
            "address": format!("0:{}", "01".repeat(32)),
            "global_id": 42,
            "namespace": "42".repeat(32),
        },
        "latest": {
            "seqno": 100, "root_hash": format!("{:064x}", 100), "file_hash": "77".repeat(32),
            "account_utime": 1_000, "active": true, "authority_hash": "aa".repeat(32),
            "epoch": 0, "primary_nonce": 1, "rescue_nonce": 0,
        },
        "records": [{
            "operation": "one",
            "order": {"transfer": {
                "recipient": format!("0:{}", "02".repeat(32)), "amount_nanotos": 1,
            }},
            "slot": {
                "authority_hash": "aa".repeat(32), "epoch": 0, "role": "daily", "nonce": 0,
            },
            "deadline": 2_000,
            "request_hash": hash('4'),
            "message_boc": "AAAA",
            "proven_expired": false,
        }],
        "prepared": [{"operation": "two", "request_hash": hash('5'), "deadline": 2_500}],
    });
    std::fs::write(&at.path, serde_json::to_vec_pretty(&previous).unwrap()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&at.path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert!(ledger.stored(&hash('4'), "one", &pay(1)).unwrap().is_some());
    assert_refused(ledger.require_prepared_name("other", &hash('5')), "as the operation two");
    assert!(ledger.proven_expiry(&hash('5'), "two").unwrap().is_none());

    // What this version writes without an expiry is still a file of that format.
    ledger.observe(&state(101, 1_100, (1, 0))).unwrap();
    let text = std::fs::read_to_string(&at.path).unwrap();
    assert!(!text.contains("\"expired\""), "{text}");
    // With one, the list is there and the file is read again.
    let slot = state(101, 1_100, (1, 0)).slot(SlotRole::Daily);
    ledger
        .note_expired("two", &pay(2), &slot, 2_500, &hash('5'), &state(102, 2_500, (1, 0)))
        .unwrap();
    drop(ledger);
    assert_eq!(expired_entries(&at.path).len(), 1);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert!(ledger.proven_expiry(&hash('5'), "two").unwrap().is_some());
    assert!(ledger.stored(&hash('4'), "one", &pay(1)).unwrap().is_some());
}

#[test]
fn a_state_behind_the_ledger_is_recognized_without_writing() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    // A ledger that has seen nothing has nothing to compare with.
    ledger.require_not_behind(&state(1, 1, (0, 0))).unwrap();
    let newest = state(100, 1_000, (3, 1));
    ledger.observe(&newest).unwrap();
    let before = std::fs::read(&at.path).unwrap();

    ledger.require_not_behind(&newest).unwrap();
    ledger.require_not_behind(&state(101, 1_000, (3, 1))).unwrap();
    ledger.require_not_behind(&state(101, 1_100, (4, 2))).unwrap();
    // A new epoch starts its nonces again.
    let next = WalletObservation {
        epoch: 1,
        authority_hash: "bb".repeat(32),
        ..state(101, 1_100, (0, 0))
    };
    ledger.require_not_behind(&next).unwrap();

    assert_refused(ledger.require_not_behind(&state(99, 900, (2, 1))), "older than one");
    // A later block cannot show an earlier wallet.
    assert_refused(ledger.require_not_behind(&state(101, 1_100, (2, 1))), "went back");
    assert_refused(ledger.require_not_behind(&state(101, 1_100, (3, 0))), "went back");
    assert_refused(ledger.require_not_behind(&state(101, 999, (3, 1))), "went back");
    let renamed =
        WalletObservation { authority_hash: "bb".repeat(32), ..state(101, 1_100, (3, 1)) };
    assert_refused(ledger.require_not_behind(&renamed), "went back");
    let other = WalletObservation { root_hash: "ee".repeat(32), ..newest.clone() };
    assert_refused(ledger.require_not_behind(&other), "another block");
    let gone = WalletObservation { active: false, ..state(101, 1_100, (3, 1)) };
    assert_refused(ledger.require_not_behind(&gone), "not initialized now");

    // Neither an accepted nor a refused state was taken over.
    assert_eq!(std::fs::read(&at.path).unwrap(), before);
    assert_eq!(ledger.latest().unwrap().seqno, 100);
}

/// A state of a later epoch, under the authority that a control operation installed.
fn later(seqno: u32, utime: u32, epoch: u64, nonces: (u64, u64)) -> WalletObservation {
    WalletObservation {
        authority_hash: format!("{:02x}", 0xaa + epoch).repeat(32),
        epoch,
        ..state(seqno, utime, nonces)
    }
}

/// A ledger that answers for the wallet from `start` on with both keys, as the first
/// signature of a machine leaves it.
fn begin(ledger: &mut SigningLedger, start: &WalletObservation) {
    if ledger.unaccounted(start, &BOTH).is_empty() {
        ledger.observe_accounted(start, &BOTH).unwrap();
    } else {
        ledger.adopt_state(start, 1, true, &BOTH).unwrap();
    }
}

#[test]
fn every_nonce_the_wallet_used_needs_a_request_signed_here() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    // A wallet that was never used has no history to account for.
    let unused = WalletObservation { active: false, ..state(9, 900, (0, 0)) };
    assert!(ledger.unaccounted(&unused, &BOTH).is_empty());
    // One that was used has, when the ledger is empty.
    let start = state(10, 1_000, (3, 1));
    let history = Gap::History { epoch: 0, primary_nonce: 3, rescue_nonce: 1 };
    assert_eq!(ledger.unaccounted(&start, &BOTH), [history.clone()]);
    assert_refused(ledger.observe_accounted(&start, &BOTH), "were not signed with this ledger");
    assert_refused(ledger.observe_accounted(&start, &BOTH), "--adopt-chain-state");
    // A machine that holds no key at all is asked about that all the same.
    assert_eq!(ledger.unaccounted(&start, &[]), [history.clone()]);
    assert_eq!(ledger.latest(), None);
    ledger.adopt_state(&start, 5_000, true, &BOTH).unwrap();
    assert_eq!(ledger.latest(), Some(&start));
    let adoption = &ledger.adoptions()[0];
    assert_eq!((adoption.at, adoption.new_ledger, &adoption.before), (5_000, true, &None));
    assert_eq!((&adoption.after, &adoption.gaps[..]), (&start, &[history][..]));

    // The same state again, and a later block without a request: nothing to decide, and
    // the decision is not taken as a habit.
    assert!(ledger.unaccounted(&start, &BOTH).is_empty());
    let quiet = state(11, 1_100, (3, 1));
    assert!(ledger.unaccounted(&quiet, &BOTH).is_empty());
    assert_refused(ledger.adopt_state(&quiet, 5_100, false, &BOTH), "there is nothing to adopt");
    ledger.observe_accounted(&quiet, &BOTH).unwrap();
    assert_eq!(ledger.adoptions().len(), 1);

    // A request signed here accounts for its nonce, whether or not its result was seen.
    ledger.record(record("pay-1", pay(1), quiet.slot(SlotRole::Daily), 2_000)).unwrap();
    let used = state(12, 1_200, (4, 1));
    assert!(ledger.unaccounted(&used, &BOTH).is_empty());
    // The other key's nonce is not explained by it, and neither is a second daily nonce.
    let rescue = Gap::Nonces { epoch: 0, role: SlotRole::Rescue, from: 1, to: 2, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&state(12, 1_200, (4, 2)), &BOTH), [rescue.clone()]);
    let daily = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 3, to: 5, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&state(12, 1_200, (5, 1)), &BOTH), [daily.clone()]);
    assert_eq!(ledger.unaccounted(&state(12, 1_200, (5, 2)), &BOTH), [daily, rescue.clone()]);
    let foreign_use = state(12, 1_200, (4, 2));
    assert_refused(
        ledger.observe_accounted(&foreign_use, &BOTH),
        "the rescue key's nonce went from 1 to 2",
    );
    assert_eq!(ledger.latest(), Some(&quiet));

    // The decision and the new state are one write: the file has both or neither.
    ledger.adopt_state(&foreign_use, 6_000, false, &BOTH).unwrap();
    drop(ledger);
    let mut ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert_eq!(ledger.latest(), Some(&foreign_use));
    let adoption = &ledger.adoptions()[1];
    assert_eq!((adoption.at, adoption.new_ledger), (6_000, false));
    assert_eq!((&adoption.before, &adoption.gaps[..]), (&Some(quiet), &[rescue][..]));
    // An older state is refused as before, with or without the decision.
    assert_refused(ledger.adopt_state(&start, 7_000, false, &BOTH), "nothing to adopt");
    assert_refused(ledger.observe_accounted(&start, &BOTH), "older than one this ledger has seen");
}

#[test]
fn a_request_that_did_not_execute_accounts_for_nothing() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (0, 0));
    begin(&mut ledger, &start);
    let slot = start.slot(SlotRole::Daily);
    ledger.record(record("pay-1", pay(1), slot.clone(), 2_000)).unwrap();
    // Proven expired: the nonce was free after the deadline.
    ledger.observe_accounted(&state(11, 2_000, (0, 0)), &BOTH).unwrap();
    let expired = ledger.stored("pay-1-Daily-0-2000", "pay-1", &pay(1)).unwrap().unwrap();
    assert!(expired.proven_expired);
    let used = state(12, 2_100, (1, 0));
    let gap = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&used, &BOTH), [gap]);
    // A second request for the nonce, signed here, does account for it.
    let again = SignedRecord {
        request_hash: "second".to_owned(),
        ..record("pay-1", pay(1), slot.clone(), 3_000)
    };
    ledger.record(again).unwrap();
    assert!(ledger.unaccounted(&used, &BOTH).is_empty());
}

/// The same state two epochs on.
fn far_epoch(state: &WalletObservation) -> WalletObservation {
    later(state.seqno + 5, state.account_utime + 500, state.epoch + 2, (0, 0))
}

#[test]
fn an_epoch_ends_only_with_a_control_operation_signed_here() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (2, 0));
    begin(&mut ledger, &start);
    let next = later(11, 1_100, 1, (0, 0));
    let step = Gap::Epochs { from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&next, &BOTH), [step.clone()]);
    assert_refused(ledger.observe_accounted(&next, &BOTH), "went from epoch 0 to epoch 1");

    // A payment of the rescue key ends no epoch, and neither does a control operation of
    // an epoch that is not between the two states.
    let rescue = start.slot(SlotRole::Rescue);
    ledger.record(record("pay-1", pay(1), rescue.clone(), 2_000)).unwrap();
    assert_eq!(ledger.unaccounted(&next, &BOTH), [step.clone()]);
    drop(ledger);

    let other = scratch();
    let mut ledger = new_ledger(&other.path);
    begin(&mut ledger, &start);
    ledger.record(record("pause-1", OwnerOrder::Pause, rescue, 2_000)).unwrap();
    assert!(ledger.unaccounted(&next, &BOTH).is_empty());
    // What the new epoch shows is counted from zero.
    let busy = later(12, 1_200, 1, (1, 0));
    let gap = Gap::Nonces { epoch: 1, role: SlotRole::Daily, from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&busy, &BOTH), [gap]);
    // A machine without the rescue key did not make that change, and is not asked about it;
    // nor about the rescue key's nonces. It answers for the daily key.
    let moved = later(12, 1_200, 1, (1, 1));
    assert!(ledger.unaccounted(&far_epoch(&next), &[SlotRole::Daily]).is_empty());
    let daily = Gap::Nonces { epoch: 1, role: SlotRole::Daily, from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&moved, &[SlotRole::Daily]), [daily]);
    assert_eq!(ledger.unaccounted(&moved, &BOTH).len(), 2);
    // Two steps with one control operation leave one unexplained.
    let far = later(13, 1_300, 2, (0, 0));
    assert_eq!(ledger.unaccounted(&far, &BOTH), [Gap::Epochs { from: 0, to: 2, unsigned: 1 }]);
    ledger.observe_accounted(&next, &BOTH).unwrap();
    ledger.record(record("pay-2", pay(1), next.slot(SlotRole::Daily), 3_000)).unwrap();
    ledger.observe_accounted(&busy, &BOTH).unwrap();
    // Nothing but the start of this ledger was a decision.
    assert_eq!(ledger.adoptions().len(), 1);
}

/// Looking at the wallet, as `prepare` and `submit` do and as a signing run does that
/// ends in a refusal, answers for nothing: what a proof showed stays unexplained until a
/// request signed here explains it or the owner decides.
#[test]
fn looking_at_the_wallet_answers_for_nothing() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (3, 1));
    begin(&mut ledger, &start);
    // Another machine uses the daily nonce 3, and this ledger sees the result.
    let used = state(11, 1_100, (4, 1));
    ledger.observe(&used).unwrap();
    assert_eq!(ledger.latest(), Some(&used));
    let daily = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 3, to: 4, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&used, &BOTH), [daily.clone()]);
    // Neither time nor a second look nor closing the file changes that.
    drop(ledger);
    let mut ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    let quiet = state(12, 1_200, (4, 1));
    ledger.observe(&quiet).unwrap();
    assert_eq!(ledger.unaccounted(&quiet, &BOTH), [daily.clone()]);
    assert_refused(
        ledger.observe_accounted(&quiet, &BOTH),
        "the daily key's nonce went from 3 to 4",
    );

    // A signing run without the daily key is not asked about it, answers for the rescue
    // key alone, and leaves the question for the run that has the daily key.
    assert!(ledger.unaccounted(&quiet, &[SlotRole::Rescue]).is_empty());
    ledger.observe_accounted(&quiet, &[SlotRole::Rescue]).unwrap();
    let next = state(13, 1_300, (4, 1));
    assert_eq!(ledger.unaccounted(&next, &BOTH), [daily.clone()]);
    assert_eq!(ledger.unaccounted(&next, &[SlotRole::Daily]), [daily.clone()]);
    assert_eq!(ledger.adoptions().len(), 1);
    // The owner's decision answers it.
    ledger.adopt_state(&next, 9_000, false, &BOTH).unwrap();
    assert_eq!(ledger.adoptions()[1].gaps, [daily]);
    assert!(ledger.unaccounted(&state(14, 1_400, (4, 1)), &BOTH).is_empty());

    // The same for an epoch that ended while this machine had the daily key only.
    let moved = later(15, 1_500, 1, (0, 0));
    ledger.observe_accounted(&moved, &[SlotRole::Daily]).unwrap();
    let step = Gap::Epochs { from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&later(16, 1_600, 1, (0, 0)), &BOTH), [step]);
}

/// A ledger with every list of the newer formats at once is written and read, and neither
/// a kept expiry nor a look that takes nothing over answers for the wallet's use.
#[test]
fn a_ledger_holds_every_newer_field_at_once() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(100, 1_000, (3, 0));
    begin(&mut ledger, &start);
    let kept = KeptState {
        state_hash: "0a".repeat(32),
        data_boc: "data".to_owned(),
        seqno: 100,
        account_utime: 1_000,
    };
    ledger.keep_state(kept.clone()).unwrap();
    let late = state(101, 2_000, (3, 0));
    let slot = start.slot(SlotRole::Daily);
    ledger.note_expired("one", &pay(1), &slot, 2_000, &hash('1'), &late).unwrap();
    let text = std::fs::read_to_string(&at.path).unwrap();
    for field in ["\"states\"", "\"adoptions\"", "\"accounted\"", "\"expired\""] {
        assert!(text.contains(field), "{field} is missing in {text}");
    }
    drop(ledger);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert!(ledger.proven_expiry(&hash('1'), "one").unwrap().is_some());
    assert_eq!(ledger.kept_state(&"0a".repeat(32)), Some(&kept));
    assert_eq!(ledger.adoptions().len(), 1);
    // The expiry was kept without taking its state over, and it explains no nonce: the
    // nonce it left free was used by a request that this ledger does not hold.
    assert_eq!(ledger.latest(), Some(&start));
    let used = state(102, 2_100, (4, 0));
    ledger.require_not_behind(&used).unwrap();
    let daily = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 3, to: 4, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&used, &BOTH), [daily]);
    assert_eq!(std::fs::read_to_string(&at.path).unwrap(), text);
}

/// A request that came in a signed file explains no use of the wallet: neither one that
/// was taken in after the wallet had moved past it, nor one that was recorded to be sent.
/// Whoever holds a key can make such a file.
#[test]
fn a_request_from_a_signed_file_explains_nothing() {
    let start = state(10, 1_000, (3, 0));
    let used = state(11, 1_100, (4, 0));
    let daily = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 3, to: 4, unsigned: 1 };
    let payment = || foreign("pay-9", pay(1), start.slot(SlotRole::Daily), 2_000);

    // Taken in as history.
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    begin(&mut ledger, &start);
    ledger.adopt(payment(), &used).unwrap();
    assert!(ledger.stored(&payment().request_hash, "pay-9", &pay(1)).unwrap().unwrap().adopted);
    assert_eq!(ledger.unaccounted(&used, &BOTH), [daily.clone()]);
    assert_refused(ledger.observe_accounted(&used, &BOTH), "--adopt-chain-state");

    // Recorded to be sent, before the wallet used it.
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    begin(&mut ledger, &start);
    ledger.record(SignedRecord { relayed: true, ..payment() }).unwrap();
    assert_eq!(ledger.unaccounted(&used, &BOTH), [daily.clone()]);
    // The same request signed with this ledger does explain it.
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    begin(&mut ledger, &start);
    ledger.record(payment()).unwrap();
    assert!(ledger.unaccounted(&used, &BOTH).is_empty());

    // A pause from a signed file ends no epoch for this ledger.
    let next = later(11, 1_100, 1, (0, 0));
    let step = Gap::Epochs { from: 0, to: 1, unsigned: 1 };
    let pause = || foreign("pause-9", OwnerOrder::Pause, start.slot(SlotRole::Rescue), 2_000);
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    begin(&mut ledger, &start);
    ledger.adopt(pause(), &next).unwrap();
    assert_eq!(ledger.unaccounted(&next, &BOTH), [step.clone()]);
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    begin(&mut ledger, &start);
    ledger.record(SignedRecord { relayed: true, ..pause() }).unwrap();
    assert_eq!(ledger.unaccounted(&next, &BOTH), [step]);

    // A file without marks does not start from such a request either: it holds nothing
    // that was signed with it.
    let history = Gap::History { epoch: 0, primary_nonce: 4, rescue_nonce: 0 };
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    ledger.adopt(payment(), &used).unwrap();
    assert_eq!(ledger.unaccounted(&used, &[SlotRole::Daily]), [history.clone()]);
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    ledger.observe(&start).unwrap();
    ledger.record(SignedRecord { relayed: true, ..payment() }).unwrap();
    assert_eq!(ledger.unaccounted(&used, &[SlotRole::Daily]), [history]);
}

/// A decision says for which keys it was made, and from where to where: two decisions
/// about the same state with different keys are told apart in the file.
#[test]
fn a_decision_names_the_keys_it_was_made_for() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (3, 1));
    ledger.adopt_state(&start, 100, true, &[SlotRole::Daily]).unwrap();
    ledger.adopt_state(&start, 200, false, &[SlotRole::Rescue]).unwrap();
    // Later the daily key is used elsewhere, and a machine with both keys decides.
    let used = state(11, 1_100, (5, 1));
    ledger.adopt_state(&used, 300, false, &BOTH).unwrap();
    drop(ledger);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    let [first, second, third] = ledger.adoptions() else { panic!("three decisions") };
    let at_start = |role: SlotRole, nonce: u64| Accepted {
        role,
        before: None,
        after: Mark { epoch: 0, nonce },
    };
    assert_eq!(first.roles, [at_start(SlotRole::Daily, 3)]);
    assert_eq!(second.roles, [at_start(SlotRole::Rescue, 1)]);
    // The states of the first two are the same; the keys are not.
    assert_eq!((&first.after, &first.gaps), (&second.after, &second.gaps));
    assert_eq!(second.before.as_ref(), Some(&second.after));
    assert_eq!(
        third.roles,
        [
            Accepted {
                role: SlotRole::Daily,
                before: Some(Mark { epoch: 0, nonce: 3 }),
                after: Mark { epoch: 0, nonce: 5 },
            },
            Accepted {
                role: SlotRole::Rescue,
                before: Some(Mark { epoch: 0, nonce: 1 }),
                after: Mark { epoch: 0, nonce: 1 },
            },
        ]
    );
    // What the file says is what the ledger goes by.
    let text = std::fs::read_to_string(&at.path).unwrap();
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(file["accounted"]["daily"]["nonce"], 5, "{text}");
    assert_eq!(file["accounted"]["rescue"]["nonce"], 1, "{text}");
    assert_eq!(file["adoptions"][0]["roles"][0]["role"], "daily", "{text}");
    assert_eq!(file["adoptions"][1]["roles"][0]["role"], "rescue", "{text}");
}

/// Where a record came from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Origin {
    SignedHere,
    Adopted,
    Relayed,
}

/// What the ledger knows about a request that stayed unexecuted.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Expiry {
    Unknown,
    InTheRecord,
    InTheList,
}

/// What the wallet did at the place the request was signed for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ran {
    /// It executed this request; afterwards the same key was used once more elsewhere.
    ThisThenAnother,
    /// It executed a request that this ledger does not hold.
    Another,
    /// Nothing yet.
    Nothing,
}

/// A ledger that answers from `start`, with one record at the place `start` shows, in
/// every state a record can be in. The file is written as the commands leave it and then
/// set to the case, so that no combination depends on a way to reach it.
fn ledger_with(
    at: &Scratch,
    start: &WalletObservation,
    signed: &SignedRecord,
    origin: Origin,
    expiry: Expiry,
    marks: bool,
) -> SigningLedger {
    let mut ledger = new_ledger(&at.path);
    begin(&mut ledger, start);
    ledger.record(signed.clone()).unwrap();
    drop(ledger);
    let mut file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&at.path).unwrap()).unwrap();
    let stored = &mut file["records"][0];
    match origin {
        Origin::SignedHere => {}
        Origin::Adopted => stored["adopted"] = true.into(),
        Origin::Relayed => stored["relayed"] = true.into(),
    }
    match expiry {
        Expiry::Unknown => {}
        Expiry::InTheRecord => stored["proven_expired"] = true.into(),
        Expiry::InTheList => {
            let proof = WalletObservation {
                seqno: start.seqno + 1,
                account_utime: signed.deadline,
                ..start.clone()
            };
            file["expired"] = serde_json::json!([{
                "request_hash": signed.request_hash,
                "operation": signed.operation,
                "slot": signed.slot,
                "deadline": signed.deadline,
                "proven_by": proof,
            }]);
        }
    }
    if !marks {
        file.as_object_mut().unwrap().remove("accounted").unwrap();
    }
    std::fs::write(&at.path, serde_json::to_vec(&file).unwrap()).unwrap();
    SigningLedger::open(&at.path, &wallet(), false).unwrap()
}

/// Only a request that was signed with this ledger and is not known to have stayed
/// unexecuted explains a use of the wallet. Every other record at the same place leaves
/// the use unexplained, for a payment's nonce and for the end of an epoch alike.
#[test]
fn only_a_request_signed_here_and_not_expired_explains_a_use() {
    use Expiry::{InTheList, InTheRecord, Unknown};
    use Origin::{Adopted, Relayed, SignedHere};
    let start = state(10, 1_000, (3, 1));
    let mut cases = 0;
    for control in [false, true] {
        for origin in [SignedHere, Adopted, Relayed] {
            for expiry in [Unknown, InTheRecord, InTheList] {
                for ran in [Ran::ThisThenAnother, Ran::Another, Ran::Nothing] {
                    // A request that is proven expired did not execute.
                    if expiry != Unknown && ran == Ran::ThisThenAnother {
                        continue;
                    }
                    cases += 1;
                    let case = format!("control={control} {origin:?} {expiry:?} {ran:?}");
                    let signed = if control {
                        record("pause-1", OwnerOrder::Pause, start.slot(SlotRole::Rescue), 2_000)
                    } else {
                        record("pay-1", pay(1), start.slot(SlotRole::Daily), 2_000)
                    };
                    let at = scratch();
                    let mut ledger = ledger_with(&at, &start, &signed, origin, expiry, true);
                    // How often the wallet was used at and after that place.
                    let uses: u64 = match ran {
                        Ran::ThisThenAnother => 2,
                        Ran::Another => 1,
                        Ran::Nothing => 0,
                    };
                    let now = if control {
                        match uses {
                            0 => state(12, 2_100, (3, 1)),
                            epochs => later(12, 2_100, epochs, (0, 0)),
                        }
                    } else {
                        state(12, 2_100, (3 + uses, 1))
                    };
                    // A request that this ledger signed and does not know to be expired
                    // is taken to be the one the wallet executed. The ledger sees states,
                    // not requests: it cannot tell another request at the same place from
                    // its own, and that is the one combination it lets pass.
                    let explained = u64::from(origin == SignedHere && expiry == Unknown);
                    let unsigned = uses.saturating_sub(explained);
                    let expected = match (unsigned, control) {
                        (0, _) => vec![],
                        (_, true) => vec![Gap::Epochs { from: 0, to: uses, unsigned }],
                        (_, false) => vec![Gap::Nonces {
                            epoch: 0,
                            role: SlotRole::Daily,
                            from: 3,
                            to: 3 + uses,
                            unsigned,
                        }],
                    };
                    assert_eq!(ledger.unaccounted(&now, &BOTH), expected, "{case}");
                    let result = ledger.observe_accounted(&now, &BOTH);
                    if expected.is_empty() {
                        result.unwrap_or_else(|error| panic!("{case}: {error:#}"));
                    } else {
                        assert_refused(result, "--adopt-chain-state");
                    }
                }
            }
        }
    }
    // Both kinds, three origins, and every pair of expiry and execution but an expired
    // request that executed.
    assert_eq!(cases, 2 * 3 * 7);

    // A file without marks starts from a record only if that record explains a use.
    for control in [false, true] {
        for origin in [SignedHere, Adopted, Relayed] {
            for expiry in [Unknown, InTheRecord, InTheList] {
                let (role, order) = if control {
                    (SlotRole::Rescue, OwnerOrder::Pause)
                } else {
                    (SlotRole::Daily, pay(1))
                };
                let signed = record("one", order, start.slot(role), 2_000);
                let at = scratch();
                let ledger = ledger_with(&at, &start, &signed, origin, expiry, false);
                let gaps = ledger.unaccounted(&start, &[role]);
                let history = Gap::History { epoch: 0, primary_nonce: 3, rescue_nonce: 1 };
                if origin == SignedHere && expiry == Unknown {
                    assert!(gaps.is_empty(), "{origin:?} {expiry:?}: {gaps:?}");
                } else {
                    assert_eq!(gaps, [history], "{origin:?} {expiry:?}");
                }
            }
        }
    }
}

/// A ledger answers for a key only from the first signing run that held it.
#[test]
fn a_key_that_comes_later_is_asked_about_the_whole_history() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (3, 1));
    let history = Gap::History { epoch: 0, primary_nonce: 3, rescue_nonce: 1 };
    ledger.adopt_state(&start, 1, true, &[SlotRole::Daily]).unwrap();
    assert!(ledger.unaccounted(&start, &[SlotRole::Daily]).is_empty());
    assert_eq!(ledger.unaccounted(&start, &[SlotRole::Rescue]), [history.clone()]);
    assert_eq!(ledger.unaccounted(&start, &BOTH), [history]);
    // A wallet that was never used has no history, whichever key comes first.
    let other = scratch();
    let mut ledger = new_ledger(&other.path);
    let unused = WalletObservation { active: false, ..state(9, 900, (0, 0)) };
    ledger.observe_accounted(&unused, &[SlotRole::Daily]).unwrap();
    let first = state(10, 1_000, (1, 0));
    let daily = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&first, &[SlotRole::Daily]), [daily]);
    assert!(matches!(ledger.unaccounted(&first, &[SlotRole::Rescue])[..], [Gap::History { .. }]));
}

#[test]
fn kept_states_are_found_by_hash_and_bounded() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let kept = |index: u8| KeptState {
        state_hash: format!("{index:02x}").repeat(32),
        data_boc: format!("data-{index}"),
        seqno: u32::from(index),
        account_utime: 1_000 + u32::from(index),
    };
    for bad in [
        KeptState { state_hash: "AB".repeat(32), ..kept(1) },
        KeptState { state_hash: "ab".repeat(31), ..kept(1) },
        KeptState { data_boc: String::new(), ..kept(1) },
        KeptState { data_boc: "A".repeat((16 << 10) + 1), ..kept(1) },
    ] {
        assert!(ledger.keep_state(bad).is_err());
    }
    assert!(ledger.kept_state(&"01".repeat(32)).is_none());
    ledger.keep_state(kept(1)).unwrap();
    let written = std::fs::read(&at.path).unwrap();
    // The same state again is not written again.
    ledger.keep_state(KeptState { seqno: 99, ..kept(1) }).unwrap();
    assert_eq!(std::fs::read(&at.path).unwrap(), written);
    for index in 2..=9 {
        ledger.keep_state(kept(index)).unwrap();
    }
    drop(ledger);
    let ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    // The oldest went; the newest eight are there.
    assert!(ledger.kept_state(&"01".repeat(32)).is_none());
    for index in 2..=9 {
        assert_eq!(ledger.kept_state(&format!("{index:02x}").repeat(32)), Some(&kept(index)));
    }
}

/// A ledger as the version before kept states, recorded decisions and the place it answers
/// from wrote it has none of them. It is read, and a ledger that has nothing to put in
/// them is written the same way. Such a file answers for a key only as far as its own
/// requests show: from the nonce of its newest request of that key, and not from the
/// newest state it has seen. The ledger of a machine that only prepares and submits is
/// such a file.
#[test]
fn a_ledger_without_the_newer_fields_answers_only_for_its_requests() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (0, 0));
    ledger.observe(&start).unwrap();
    ledger.record(record("pay-1", pay(1), start.slot(SlotRole::Daily), 2_000)).unwrap();
    // It has seen the daily nonce 2, and holds a request for the nonce 0 only.
    let seen = state(11, 1_100, (2, 0));
    ledger.observe(&seen).unwrap();
    drop(ledger);
    let text = std::fs::read_to_string(&at.path).unwrap();
    for field in ["\"states\"", "\"adoptions\"", "\"accounted\"", "\"expired\""] {
        assert!(!text.contains(field), "{text}");
    }
    let mut ledger = SigningLedger::open(&at.path, &wallet(), false).unwrap();
    assert!(ledger.adoptions().is_empty());
    let daily = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 0, to: 2, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&seen, &[SlotRole::Daily]), [daily.clone()]);
    // It holds no request of the rescue key, so it answers for nothing of that key.
    let history = Gap::History { epoch: 0, primary_nonce: 2, rescue_nonce: 0 };
    assert_eq!(ledger.unaccounted(&seen, &[SlotRole::Rescue]), [history.clone()]);
    assert_eq!(ledger.unaccounted(&seen, &BOTH), [history, daily]);
    // Another look writes none of the newer fields.
    ledger.observe(&state(12, 1_200, (2, 0))).unwrap();
    assert!(!std::fs::read_to_string(&at.path).unwrap().contains("\"accounted\""));
    // The first run that answers writes the place it answers from.
    ledger.adopt_state(&state(12, 1_200, (2, 0)), 5_000, false, &BOTH).unwrap();
    let text = std::fs::read_to_string(&at.path).unwrap();
    assert!(text.contains("\"accounted\"") && text.contains("\"adoptions\""), "{text}");
}

#[test]
fn a_request_accounts_only_for_its_own_key_and_epoch() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    let start = state(10, 1_000, (0, 0));
    begin(&mut ledger, &start);
    ledger.record(record("pay-1", pay(1), start.slot(SlotRole::Rescue), 2_000)).unwrap();
    // The rescue key's request with the nonce 0 says nothing about the daily nonce 0.
    let daily = Gap::Nonces { epoch: 0, role: SlotRole::Daily, from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&state(11, 1_100, (1, 0)), &BOTH), [daily]);
    assert!(ledger.unaccounted(&state(11, 1_100, (0, 1)), &BOTH).is_empty());
    // Nor does a request say anything about its nonce in a later epoch, also under the
    // same authority: a lock ends the epoch and leaves the keys as they are.
    let other = scratch();
    let mut ledger = new_ledger(&other.path);
    begin(&mut ledger, &start);
    let mut paid = record("pay-1", pay(1), start.slot(SlotRole::Daily), 2_000);
    paid.request_hash = "paid".to_owned();
    ledger.record(paid).unwrap();
    ledger.record(record("lock-1", OwnerOrder::Lock, start.slot(SlotRole::Rescue), 2_000)).unwrap();
    let locked = WalletObservation { epoch: 1, ..state(12, 1_200, (1, 0)) };
    let gap = Gap::Nonces { epoch: 1, role: SlotRole::Daily, from: 0, to: 1, unsigned: 1 };
    assert_eq!(ledger.unaccounted(&locked, &BOTH), [gap]);
}

#[test]
fn the_daily_requests_that_can_still_execute_are_named() {
    let at = scratch();
    let mut ledger = new_ledger(&at.path);
    assert!(ledger.open_daily().is_empty());
    let start = state(10, 1_000, (0, 0));
    ledger.observe(&start).unwrap();
    ledger.record(record("pay-1", pay(1), start.slot(SlotRole::Daily), 2_000)).unwrap();
    ledger.record(record("pay-2", pay(2), start.slot(SlotRole::Rescue), 2_000)).unwrap();
    // Only the daily key's request, and only while it can execute.
    assert_eq!(ledger.open_daily(), ["pay-1"]);
    ledger.observe(&state(11, 1_100, (1, 0))).unwrap();
    assert!(ledger.open_daily().is_empty());

    // A request whose expiry was proven by a look without its signature cannot execute,
    // although the newest state this ledger took over does not show it.
    let at = scratch();
    let signed = record("pay-1", pay(1), start.slot(SlotRole::Daily), 2_000);
    let ledger = ledger_with(&at, &start, &signed, Origin::SignedHere, Expiry::Unknown, true);
    assert_eq!(ledger.open_daily(), ["pay-1"]);
    let at = scratch();
    let ledger = ledger_with(&at, &start, &signed, Origin::SignedHere, Expiry::InTheList, true);
    assert!(ledger.open_daily().is_empty());
}
