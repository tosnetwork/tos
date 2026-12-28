// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The rules of the signing ledger, on files as they are in use.
#![cfg(all(unix, feature = "native-wallet-vault"))]

use contracts::{
    owner_orders::OwnerOrder,
    signing_ledger::{
        Fate, LedgerWallet, SignedRecord, SigningLedger, Slot, SlotRole, WalletObservation, fate,
    },
};
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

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
    }
}

struct Scratch {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn scratch() -> Scratch {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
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
    for (operation, order) in [("two", pay(1)), ("one", pay(2))] {
        let reason = "already signed as the operation one";
        assert_refused(ledger.stored(&first.request_hash, operation, &order), reason);
        let renamed = SignedRecord { operation: operation.to_owned(), order, ..first.clone() };
        assert_refused(ledger.adopt(renamed), reason);
    }
    ledger.adopt(first.clone()).unwrap();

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
