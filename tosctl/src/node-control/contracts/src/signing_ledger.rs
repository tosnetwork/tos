// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The record of every request a Quantum self-pay wallet has signed.
//!
//! A signature stays usable until its deadline whether or not anybody remembers it, so
//! the record is on disk before a signature leaves this machine. The rules here decide
//! when another signature is allowed:
//!
//! - one slot (network, wallet, authority, epoch, role, nonce) carries one request, until
//!   that request is proven to have expired unused;
//! - one operation is signed again, by either key, only after every earlier request for it
//!   is proven to have expired unused;
//! - one request belongs to one operation. The signature of a deployment, a deposit or a
//!   transfer does not contain the operation id, so only this record binds the two;
//! - a request that the wallet had already moved past when this ledger first saw it is
//!   kept as history only. It is never taken under an operation id that names another
//!   request which may have executed, and it gives no leave to send anything;
//! - an order that may still execute is not signed a second time under another name;
//! - a pause, a lock and a migration are requests like any other. Each of them moves the
//!   wallet to a new epoch, after which every earlier request that was not executed is
//!   void and counts as superseded here;
//! - a proven state older than one seen before is not signed for;
//! - a proven state that shows requests executed which this ledger did not sign is not
//!   signed for either, until the owner has said so and the ledger has recorded it.
//!
//! The ledger also keeps the wallet's stored data as the newest proofs showed it. An
//! account that was frozen for unpaid storage fees is restored only by a message that
//! carries exactly that data.
//!
//! The file holds no secrets. All of its users must share one file per wallet; an
//! exclusive lock keeps two of them from signing at the same time.

use crate::MasterchainCheckpoint;
use crate::owner_orders::{OwnerOrder, ProvenBefore, check_name};
use crate::wallet_self_pay::PaymentRole;
use anyhow::{Context, ensure};
use fs2::FileExt;
use secrets_vault::private_file::{prepare_parent, read_regular, write_private_atomic};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::BTreeSet,
    fs::File,
    path::{Path, PathBuf},
};

const SCHEMA: &str = "tos-owner-ledger-v1";
const MAX_LEDGER_BYTES: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotRole {
    Daily,
    Rescue,
}

impl From<PaymentRole> for SlotRole {
    fn from(role: PaymentRole) -> Self {
        match role {
            PaymentRole::Primary => Self::Daily,
            PaymentRole::Rescue => Self::Rescue,
        }
    }
}

/// The one place in the wallet's history a request can be used at. The network and the
/// wallet are the same for the whole file.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub authority_hash: String,
    pub epoch: u64,
    pub role: SlotRole,
    pub nonce: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRecord {
    pub operation: String,
    pub order: OwnerOrder,
    pub slot: Slot,
    pub deadline: u32,
    pub request_hash: String,
    /// The complete signed message, in base64. After an unknown result only these bytes
    /// may be sent again.
    pub message_boc: String,
    /// Set once a proven state showed that the request expired unused. Its slot may be
    /// used by another request afterwards, and the nonce alone would then mislead.
    pub proven_expired: bool,
    /// Set for a request that `adopt` took in after the wallet had moved past it. Such a
    /// record was never admitted, so it must not be sent on its strength.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub adopted: bool,
    /// Set for a request that `submit` recorded from a signed file before sending it. The
    /// signature was made with whichever ledger the signing machine used; this record
    /// alone does not say that it was this one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relayed: bool,
    /// For a pause, a lock or a migration that this machine sent: the wallet as it was
    /// proven right before. The result of such a request is judged against it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<ProvenBefore>,
}

/// The wallet as one proof showed it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WalletObservation {
    pub seqno: u32,
    pub root_hash: String,
    pub file_hash: String,
    /// Time of the block that holds the wallet's state. The wallet's later transactions
    /// all have this time or a later one.
    pub account_utime: u32,
    pub active: bool,
    pub authority_hash: String,
    pub epoch: u64,
    pub primary_nonce: u64,
    pub rescue_nonce: u64,
}

impl SignedRecord {
    /// Whether this ledger was the one the request was signed with. A request that was
    /// taken in as history, or recorded for sending, came from a signed file: somebody
    /// signed it, and this ledger does not know that it was its owner on this machine.
    /// Such a record keeps its name and its bytes, and explains no use of the wallet.
    fn signed_here(&self) -> bool {
        !self.adopted && !self.relayed
    }
}

impl WalletObservation {
    pub fn checkpoint(&self) -> MasterchainCheckpoint {
        MasterchainCheckpoint {
            seqno: self.seqno,
            root_hash: self.root_hash.clone(),
            file_hash: self.file_hash.clone(),
        }
    }

    fn nonce(&self, role: SlotRole) -> u64 {
        match role {
            SlotRole::Daily => self.primary_nonce,
            SlotRole::Rescue => self.rescue_nonce,
        }
    }

    pub fn slot(&self, role: SlotRole) -> Slot {
        Slot {
            authority_hash: self.authority_hash.clone(),
            epoch: self.epoch,
            role,
            nonce: self.nonce(role),
        }
    }
}

/// What a proven state says about an earlier request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fate {
    /// It can still execute, or may have done so after the proven state.
    Open,
    /// The wallet moved past its nonce: a request of this slot was executed.
    Used,
    /// The authority changed. It cannot execute any more, but may have done so before.
    Superseded,
    /// It was never executed, and never will be.
    Expired,
}

pub fn fate(record: &SignedRecord, state: &WalletObservation) -> Fate {
    let slot = &record.slot;
    if record.proven_expired {
        return Fate::Expired;
    }
    if slot.epoch != state.epoch || slot.authority_hash != state.authority_hash {
        return Fate::Superseded;
    }
    match state.nonce(slot.role).cmp(&slot.nonce) {
        std::cmp::Ordering::Greater => Fate::Used,
        // The contract accepts a request only while its deadline is later than the block.
        std::cmp::Ordering::Equal if state.account_utime >= record.deadline => Fate::Expired,
        std::cmp::Ordering::Equal | std::cmp::Ordering::Less => Fate::Open,
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerWallet {
    pub address: String,
    pub global_id: i32,
    pub namespace: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LedgerFile {
    schema: String,
    wallet: LedgerWallet,
    latest: Option<WalletObservation>,
    records: Vec<SignedRecord>,
    /// Requests this machine prepared and has not seen signed. A file without this list
    /// is a ledger that prepared nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    prepared: Vec<Prepared>,
    /// Requests proven to have expired unused, of which this ledger holds no signature.
    /// A file without this list holds no such proof.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    expired: Vec<ProvenExpiry>,
    /// The wallet's stored data as the newest proofs showed it, oldest first. A file
    /// without this list has kept none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    states: Vec<KeptState>,
    /// Every time the owner took over a state that this ledger could not account for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    adoptions: Vec<Adoption>,
    /// How far this ledger answers for the wallet's use, for each key.
    #[serde(default, skip_serializing_if = "Accounted::is_empty")]
    accounted: Accounted,
}

/// A place in the history of one key: the epoch, and the next nonce of the key in it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    pub epoch: u64,
    pub nonce: u64,
}

/// One key's part in a decision of the owner: the place up to which this ledger answered
/// for the key before, if it did at all, and the place it answers from since.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub role: SlotRole,
    pub before: Option<Mark>,
    pub after: Mark,
}

/// For each key, the place up to which every use of the wallet is explained: by requests
/// signed with this ledger, or by a decision of the owner. Only a signing run that found
/// nothing unexplained for a key it holds, or the owner's decision, moves a mark. Looking
/// at the wallet moves none: what a proof shows stays unexplained until somebody answers
/// for it.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Accounted {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    daily: Option<Mark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rescue: Option<Mark>,
}

impl Accounted {
    fn is_empty(&self) -> bool {
        self.daily.is_none() && self.rescue.is_none()
    }

    fn set(&mut self, role: SlotRole, mark: Mark) {
        match role {
            SlotRole::Daily => self.daily = Some(mark),
            SlotRole::Rescue => self.rescue = Some(mark),
        }
    }
}

/// The stored data of the active wallet at one proven block. Together with the fixed
/// wallet code it is the state that restores the account after it was frozen. It is
/// public, and it is trusted nowhere: a user compares its hash with a proven one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeptState {
    /// Hash of the wallet's code and data together, as a frozen account shows it, in
    /// lowercase hex.
    pub state_hash: String,
    /// The wallet's data cell, in base64.
    pub data_boc: String,
    /// The masterchain block of the proof.
    pub seqno: u32,
    pub account_utime: u32,
}

/// More states than this are not kept; the oldest go first. The wallet's data changes
/// only when it executes a signed request.
const MAX_KEPT_STATES: usize = 8;
/// A data cell with the largest daily key is below 4 KiB.
const MAX_STATE_BOC_CHARS: usize = 16 << 10;

/// What a proven state shows that no request signed with this ledger explains.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Gap {
    /// The wallet has been used, and for a key of this machine the ledger holds neither
    /// a request signed with it nor a decision of the owner.
    History { epoch: u64, primary_nonce: u64, rescue_nonce: u64 },
    /// The wallet executed requests of one key, with the nonces `from` up to but not
    /// including `to`, and `unsigned` of them are not in this ledger.
    Nonces { epoch: u64, role: SlotRole, from: u64, to: u64, unsigned: u64 },
    /// The wallet went from the epoch `from` to the epoch `to`, and `unsigned` of these
    /// steps have no pause, lock or migration in this ledger.
    Epochs { from: u64, to: u64, unsigned: u64 },
}

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::History { epoch, primary_nonce, rescue_nonce } => write!(
                f,
                "the wallet has been used (epoch {epoch}, next daily nonce {primary_nonce}, \
                 next rescue nonce {rescue_nonce}), and this ledger has no record from before"
            ),
            Self::Nonces { epoch, role, from, to, unsigned } => write!(
                f,
                "the {} key's nonce went from {from} to {to} in epoch {epoch}; {unsigned} of \
                 these requests were not signed with this ledger",
                match role {
                    SlotRole::Daily => "daily",
                    SlotRole::Rescue => "rescue",
                }
            ),
            Self::Epochs { from, to, unsigned } => write!(
                f,
                "the wallet went from epoch {from} to epoch {to}; {unsigned} of these steps \
                 have no pause, lock or migration signed with this ledger"
            ),
        }
    }
}

/// The owner's decision to go on from a state that this ledger could not account for.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Adoption {
    /// This machine's clock at the decision, in Unix seconds.
    pub at: u64,
    /// Whether the decision was the answer that started this ledger.
    pub new_ledger: bool,
    /// The newest state the ledger had seen before.
    pub before: Option<WalletObservation>,
    pub after: WalletObservation,
    pub gaps: Vec<Gap>,
    /// The keys the decision was made for: those in the vault of the signing run. The
    /// history of another key was not accepted by it.
    pub roles: Vec<Accepted>,
}

/// A request that was prepared here under a name. It is no signature: it takes no slot
/// and blocks no other request. It only says which name the owner was shown for it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    operation: String,
    request_hash: String,
    deadline: u32,
}

/// More prepared requests than this are not kept; the oldest go first.
const MAX_PREPARED: usize = 1024;

fn canonical_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug)]
pub struct SigningLedger {
    path: PathBuf,
    contents: LedgerFile,
    /// Held for as long as this value lives.
    _lock: File,
}

impl SigningLedger {
    /// Open the ledger of `wallet` and lock it. A missing file is an error unless the
    /// caller says that this wallet has never signed here: starting over silently would
    /// forget requests that can still execute. Saying so again is accepted while nothing
    /// was signed, because a refused first order leaves a ledger without records behind.
    pub fn open(path: &Path, wallet: &LedgerWallet, create: bool) -> anyhow::Result<Self> {
        ensure!(path.is_absolute(), "the ledger path must be absolute");
        let name = path.file_name().context("the ledger path names no file")?;
        let path = prepare_parent(path)?.join(name);
        secrets_vault::private_file::refuse_other_names(&path)?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let lock = options
            .open(path.with_file_name(lock_name))
            .context("cannot open the ledger's lock file")?;
        FileExt::try_lock_exclusive(&lock)
            .context("another process is using this wallet's signing ledger")?;
        let contents = match path.symlink_metadata() {
            Ok(meta) => {
                ensure!(meta.len() <= MAX_LEDGER_BYTES, "the signing ledger is too large");
                // The parser's own message can quote the file; the path may name a wrong one.
                let contents: LedgerFile =
                    serde_json::from_str(&read_regular(&path)?).map_err(|error| {
                        anyhow::anyhow!(
                            "the signing ledger is damaged at line {}; do not sign without it",
                            error.line()
                        )
                    })?;
                ensure!(contents.schema == SCHEMA, "unsupported signing ledger format");
                ensure!(
                    contents.wallet == *wallet,
                    "the signing ledger belongs to another wallet or network"
                );
                // `fate` compares this text with the proven state: another spelling of the
                // same hash would read as an authority that was replaced.
                ensure!(
                    contents
                        .records
                        .iter()
                        .all(|record| canonical_hash(&record.slot.authority_hash)),
                    "the signing ledger holds an authority hash that is not 64 lowercase hex \
                     digits; do not sign with it"
                );
                ensure!(
                    !create || contents.records.is_empty(),
                    "the signing ledger {} already has signed orders; leave out --new-ledger",
                    path.display()
                );
                contents
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ensure!(
                    create,
                    "there is no signing ledger at {}; copy the current one there, or pass \
                     --new-ledger if no earlier signature of this wallet can still be used",
                    path.display()
                );
                let contents = LedgerFile {
                    schema: SCHEMA.to_owned(),
                    wallet: wallet.clone(),
                    latest: None,
                    records: Vec::new(),
                    prepared: Vec::new(),
                    expired: Vec::new(),
                    states: Vec::new(),
                    adoptions: Vec::new(),
                    accounted: Accounted::default(),
                };
                let ledger = Self { path, contents, _lock: lock };
                ledger.store(&ledger.contents)?;
                return Ok(ledger);
            }
            Err(error) => return Err(error).context("cannot read the signing ledger"),
        };
        Ok(Self { path, contents, _lock: lock })
    }

    fn store(&self, contents: &LedgerFile) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec_pretty(contents)?;
        ensure!(
            u64::try_from(bytes.len()).is_ok_and(|size| size <= MAX_LEDGER_BYTES),
            "the signing ledger is full"
        );
        write_private_atomic(&self.path, &bytes).context("cannot store the signing ledger")
    }

    pub fn latest(&self) -> Option<&WalletObservation> {
        self.contents.latest.as_ref()
    }

    /// Take over a newly proven state, or refuse one that is older than, or in conflict
    /// with, what this ledger has already seen.
    pub fn observe(&mut self, state: &WalletObservation) -> anyhow::Result<()> {
        let next = self.advanced(state)?;
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }

    /// The ledger as it is after taking over `state`.
    fn advanced(&self, state: &WalletObservation) -> anyhow::Result<LedgerFile> {
        if let Some(latest) = &self.contents.latest {
            ensure!(
                state.seqno >= latest.seqno,
                "the proven state is older than one this ledger has seen; prepare a new request"
            );
            ensure!(
                state.seqno != latest.seqno || state.checkpoint() == latest.checkpoint(),
                "the proof names another block at a height this ledger has seen"
            );
            ensure!(
                state.active || !latest.active,
                "this wallet was active and is not initialized now. Its first keys could take it \
                 over again: do not sign, and check the account"
            );
            ensure!(
                state.account_utime >= latest.account_utime && state.epoch >= latest.epoch,
                "the proven wallet state went back"
            );
            if state.epoch == latest.epoch {
                ensure!(
                    state.authority_hash == latest.authority_hash
                        && state.primary_nonce >= latest.primary_nonce
                        && state.rescue_nonce >= latest.rescue_nonce,
                    "the proven wallet state went back"
                );
            }
        }
        let mut next = self.contents.clone();
        for record in &mut next.records {
            record.proven_expired = fate(record, state) == Fate::Expired;
        }
        next.latest = Some(state.clone());
        Ok(next)
    }

    /// Whether this ledger knows that a request never executed and never will: by the
    /// mark in its record, or by a proof kept for its hash when the request was looked at
    /// without its signature. Both say the same; a request can have either or both.
    fn is_expired(&self, request_hash: &str, proven_expired: bool) -> bool {
        proven_expired
            || self.contents.expired.iter().any(|entry| entry.request_hash == request_hash)
    }

    /// Whether a record explains a use of the wallet: the nonce it was signed for, and,
    /// for a pause, a lock or a migration, the end of its epoch. This is the only thing
    /// the accounting asks about a record.
    ///
    /// It does when the request was signed with this ledger and is not known to have
    /// stayed unexecuted. A request that was signed here and whose result nobody saw may
    /// have executed, so it counts. A request the wallet refused has used no nonce; it
    /// can still execute until its deadline, and after that it is proven expired, so no
    /// record says "refused" and none needs to.
    fn explains_use(&self, record: &SignedRecord) -> bool {
        record.signed_here() && !self.is_expired(&record.request_hash, record.proven_expired)
    }

    /// How far this ledger answers for the use of one key. A file that has no mark for
    /// the key is read by what it holds: its newest request of that key that explains a
    /// use was signed for the wallet's nonce at that time. A ledger without such a
    /// request answers for nothing, however many states it has seen.
    fn mark(&self, role: SlotRole) -> Option<Mark> {
        let stored = match role {
            SlotRole::Daily => self.contents.accounted.daily,
            SlotRole::Rescue => self.contents.accounted.rescue,
        };
        stored.or_else(|| {
            self.contents
                .records
                .iter()
                .filter(|record| record.slot.role == role && self.explains_use(record))
                .map(|record| Mark { epoch: record.slot.epoch, nonce: record.slot.nonce })
                .max()
        })
    }

    /// The nonces of one key from `from` up to but not including `to` in `epoch` that no
    /// request signed with this ledger explains.
    fn unsigned_nonces(&self, epoch: u64, role: SlotRole, from: u64, to: u64) -> Option<Gap> {
        let span = to.checked_sub(from).filter(|span| *span > 0)?;
        let known: BTreeSet<u64> = self
            .contents
            .records
            .iter()
            .filter(|record| self.explains_use(record))
            .filter(|record| record.slot.epoch == epoch && record.slot.role == role)
            .map(|record| record.slot.nonce)
            .filter(|nonce| (from..to).contains(nonce))
            .collect();
        let known = u64::try_from(known.len()).unwrap_or(u64::MAX);
        let unsigned = span.saturating_sub(known);
        (unsigned > 0).then_some(Gap::Nonces { epoch, role, from, to, unsigned })
    }

    /// What `state` shows that the requests signed with this ledger do not explain,
    /// counted for each key from the place up to which this ledger answers for it.
    ///
    /// The wallet moves a nonce only when it executes a request of that key and nonce,
    /// and ends an epoch only when it executes a pause, a lock or a migration. So every
    /// nonce in between needs a request in this ledger, and every epoch step needs one of
    /// those three. A request that was signed here counts whether or not this machine
    /// ever saw its result. One that was proven expired did not execute and does not
    /// count, wherever the proof is kept. Neither does a request that came here in a signed file, through `submit`:
    /// whoever holds a key can make such a file.
    ///
    /// That place is not the newest state the ledger has seen: `observe` takes over what
    /// a proof shows and answers for nothing.
    ///
    /// What happened in an epoch that ended before `state` is not visible in it, except
    /// that the epoch ended.
    ///
    /// A machine answers for the keys it holds: `held` names them. A request of another
    /// key was signed elsewhere by arrangement; it is not asked about here, and it stays
    /// unexplained in this ledger until a machine that holds that key signs with it.
    pub fn unaccounted(&self, state: &WalletObservation, held: &[SlotRole]) -> Vec<Gap> {
        // `observe` refuses a state that is older or went back; there is nothing to count.
        if let Some(latest) = &self.contents.latest
            && (state.seqno < latest.seqno || state.epoch < latest.epoch)
        {
            return Vec::new();
        }
        // A machine without a key signs nothing; it is asked about both.
        const BOTH: [SlotRole; 2] = [SlotRole::Daily, SlotRole::Rescue];
        let asked = if held.is_empty() { &BOTH[..] } else { held };
        let mut gaps = Vec::new();
        if state.active && asked.iter().any(|role| self.mark(*role).is_none()) {
            gaps.push(Gap::History {
                epoch: state.epoch,
                primary_nonce: state.primary_nonce,
                rescue_nonce: state.rescue_nonce,
            });
        }
        // The wallet takes a pause, a lock and a migration from the rescue key only.
        if asked.contains(&SlotRole::Rescue)
            && let Some(mark) = self.mark(SlotRole::Rescue)
            && state.epoch > mark.epoch
        {
            let ended: BTreeSet<u64> = self
                .contents
                .records
                .iter()
                .filter(|record| self.explains_use(record))
                .filter(|record| {
                    record.order.is_control()
                        && record.slot.role == SlotRole::Rescue
                        && (mark.epoch..state.epoch).contains(&record.slot.epoch)
                })
                .map(|record| record.slot.epoch)
                .collect();
            let steps = state.epoch.saturating_sub(mark.epoch);
            let unsigned = steps.saturating_sub(u64::try_from(ended.len()).unwrap_or(u64::MAX));
            if unsigned > 0 {
                gaps.push(Gap::Epochs { from: mark.epoch, to: state.epoch, unsigned });
            }
        }
        for role in BOTH {
            let Some(mark) = self.mark(role).filter(|_| asked.contains(&role)) else { continue };
            let from = match state.epoch.cmp(&mark.epoch) {
                std::cmp::Ordering::Equal => mark.nonce,
                // What the new epoch shows is counted from zero.
                std::cmp::Ordering::Greater => 0,
                std::cmp::Ordering::Less => continue,
            };
            gaps.extend(self.unsigned_nonces(state.epoch, role, from, state.nonce(role)));
        }
        gaps
    }

    /// The ledger as it is after taking over `state` and answering for it with the keys
    /// in `held`.
    fn answered(&self, state: &WalletObservation, held: &[SlotRole]) -> anyhow::Result<LedgerFile> {
        let mut next = self.advanced(state)?;
        for role in held {
            next.accounted.set(*role, Mark { epoch: state.epoch, nonce: state.nonce(*role) });
        }
        Ok(next)
    }

    /// Take over `state` only when this ledger accounts for all of it that the keys in
    /// `held` could have signed, and answer for it from here on.
    pub fn observe_accounted(
        &mut self,
        state: &WalletObservation,
        held: &[SlotRole],
    ) -> anyhow::Result<()> {
        let gaps = self.unaccounted(state, held);
        if let Some(first) = gaps.first() {
            let more = gaps.len().saturating_sub(1);
            anyhow::bail!(
                "the wallet's proven state shows requests that were not signed with this \
                 ledger: {first}{}. Somebody else may hold a key of this wallet, or it was used \
                 on another machine or with another ledger. Nothing was signed. Find out which \
                 it was before you go on; if it was the owner, run sign again with \
                 --adopt-chain-state",
                if more > 0 { format!(" (and {more} more)") } else { String::new() }
            );
        }
        let next = self.answered(state, held)?;
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }

    /// Take over a state that this ledger cannot account for, on the owner's decision,
    /// and record that decision in the same write. Refused when there is nothing to
    /// decide: the answer must not become a habit.
    pub fn adopt_state(
        &mut self,
        state: &WalletObservation,
        at: u64,
        new_ledger: bool,
        held: &[SlotRole],
    ) -> anyhow::Result<()> {
        let gaps = self.unaccounted(state, held);
        ensure!(
            !gaps.is_empty(),
            "this ledger accounts for the wallet's proven state; there is nothing to adopt. \
             Leave out --adopt-chain-state"
        );
        let mut next = self.answered(state, held)?;
        // Written with the marks it moves: the file has both or neither.
        let roles = held
            .iter()
            .map(|role| Accepted {
                role: *role,
                before: self.mark(*role),
                after: Mark { epoch: state.epoch, nonce: state.nonce(*role) },
            })
            .collect();
        next.adoptions.push(Adoption {
            at,
            new_ledger,
            before: self.contents.latest.clone(),
            after: state.clone(),
            gaps,
            roles,
        });
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }

    /// The operations of the daily key's requests that were signed here and can still
    /// execute, as far as the newest state this ledger has seen shows.
    pub fn open_daily(&self) -> Vec<&str> {
        let Some(latest) = &self.contents.latest else { return Vec::new() };
        self.contents
            .records
            .iter()
            .filter(|record| {
                record.slot.role == SlotRole::Daily
                    && fate(record, latest) == Fate::Open
                    && !self.is_expired(&record.request_hash, record.proven_expired)
            })
            .map(|record| record.operation.as_str())
            .collect()
    }

    pub fn adoptions(&self) -> &[Adoption] {
        &self.contents.adoptions
    }

    /// Keep the wallet's data of a proven state. A state that is kept already is not
    /// written again.
    pub fn keep_state(&mut self, state: KeptState) -> anyhow::Result<()> {
        ensure!(canonical_hash(&state.state_hash), "a state hash is 64 lowercase hex digits");
        ensure!(
            !state.data_boc.is_empty() && state.data_boc.len() <= MAX_STATE_BOC_CHARS,
            "the wallet's data is empty or too large to keep"
        );
        if self.contents.states.iter().any(|kept| kept.state_hash == state.state_hash) {
            return Ok(());
        }
        let mut next = self.contents.clone();
        let excess = next.states.len().saturating_add(1).saturating_sub(MAX_KEPT_STATES);
        next.states.drain(..excess);
        next.states.push(state);
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }

    /// The kept state with this hash, if there is one.
    pub fn kept_state(&self, state_hash: &str) -> Option<&KeptState> {
        self.contents.states.iter().find(|kept| kept.state_hash == state_hash)
    }

    fn find(&self, request_hash: &str) -> Option<&SignedRecord> {
        self.contents.records.iter().find(|record| record.request_hash == request_hash)
    }

    /// The signed message already recorded for exactly this request, or an error when it was
    /// recorded for another operation or order: one payment must not count as two.
    pub fn stored(
        &self,
        request_hash: &str,
        operation: &str,
        order: &OwnerOrder,
    ) -> anyhow::Result<Option<&SignedRecord>> {
        let record = self.find(request_hash);
        if let Some(record) = record {
            ensure!(
                record.operation == operation && record.order == *order,
                "this request is already signed as the operation {}; its signature serves only \
                 that operation and order",
                record.operation
            );
        }
        Ok(record)
    }

    /// The record on whose strength this request may be sent again: one that `record`
    /// admitted. A request taken in by `adopt` is history and is refused here.
    pub fn admitted(
        &self,
        request_hash: &str,
        operation: &str,
        order: &OwnerOrder,
    ) -> anyhow::Result<Option<&SignedRecord>> {
        let record = self.stored(request_hash, operation, order)?;
        ensure!(
            record.is_none_or(|record| !record.adopted),
            "this request is in the signing ledger as history only: the wallet had moved past it \
             when it was first seen here. It is not sent again"
        );
        Ok(record)
    }

    /// Take in a request that the wallet has moved past in the proven `state`: it was used,
    /// its authority was replaced, or it expired. Nothing is left to admit for it, and from
    /// now on it belongs to the operation it is recorded with here. Refused when that
    /// operation already names another request that may have executed: two payments must
    /// not share one name.
    pub fn adopt(
        &mut self,
        mut record: SignedRecord,
        state: &WalletObservation,
    ) -> anyhow::Result<()> {
        check_name(&record.operation, "the operation id")?;
        if self.stored(&record.request_hash, &record.operation, &record.order)?.is_some() {
            return Ok(());
        }
        self.observe(state)?;
        let fate = fate(&record, state);
        ensure!(fate != Fate::Open, "a request that can still execute is recorded, not adopted");
        for other in &self.contents.records {
            ensure!(
                other.operation != record.operation || other.proven_expired,
                "the operation {} already names another request in this signing ledger, which \
                 may have executed; this signed file is not accepted under that name",
                record.operation
            );
        }
        record.proven_expired = fate == Fate::Expired;
        record.adopted = true;
        self.append(record)
    }

    /// Remember under which name a request was prepared on this machine. A second
    /// preparation of the name replaces the first; requests whose deadline the proven
    /// state has passed can never be signed and are dropped.
    pub fn note_prepared(
        &mut self,
        operation: &str,
        request_hash: &str,
        deadline: u32,
    ) -> anyhow::Result<()> {
        check_name(operation, "the operation id")?;
        ensure!(canonical_hash(request_hash), "a request hash is 64 lowercase hex digits");
        let now = self.contents.latest.as_ref().map_or(0, |state| state.account_utime);
        let mut next = self.contents.clone();
        next.prepared.retain(|entry| entry.operation != operation && entry.deadline > now);
        let excess = next.prepared.len().saturating_add(1).saturating_sub(MAX_PREPARED);
        next.prepared.drain(..excess);
        next.prepared.push(Prepared {
            operation: operation.to_owned(),
            request_hash: request_hash.to_owned(),
            deadline,
        });
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }

    /// Refuse a signed request that this machine prepared, and only under other names.
    /// A request that was prepared elsewhere has no entry here and passes.
    pub fn require_prepared_name(&self, operation: &str, request_hash: &str) -> anyhow::Result<()> {
        let mut names = self
            .contents
            .prepared
            .iter()
            .filter(|entry| entry.request_hash == request_hash)
            .map(|entry| entry.operation.as_str())
            .peekable();
        let Some(first) = names.peek().copied() else { return Ok(()) };
        ensure!(
            names.any(|name| name == operation),
            "this request was prepared on this machine as the operation {first}; a signed file \
             that gives it another name is not accepted"
        );
        Ok(())
    }

    /// Whether the operation names another request in this ledger that was not proven
    /// expired: the business went on under that request.
    pub fn continued_elsewhere(&self, operation: &str, request_hash: &str) -> bool {
        self.contents.records.iter().any(|record| {
            record.operation == operation
                && record.request_hash != request_hash
                && !record.proven_expired
        })
    }

    /// Keep the wallet as it was proven before a recorded control operation is sent. The
    /// first such state stays: a later one of the same epoch says the same about the
    /// disabled algorithms, and less about the message counter.
    pub fn keep_before(&mut self, request_hash: &str, before: ProvenBefore) -> anyhow::Result<()> {
        let mut next = self.contents.clone();
        let record = next
            .records
            .iter_mut()
            .find(|record| record.request_hash == request_hash)
            .context("this request is not in the signing ledger")?;
        if record.before.is_some() {
            return Ok(());
        }
        record.before = Some(before);
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }

    /// Whether a new request may be signed in `slot`, judged by the latest proven state.
    pub fn admit(&self, operation: &str, order: &OwnerOrder, slot: &Slot) -> anyhow::Result<()> {
        check_name(operation, "the operation id")?;
        let state = self.contents.latest.as_ref().context("the ledger has seen no wallet state")?;
        ensure!(*slot == state.slot(slot.role), "the request is not for the wallet's next nonce");
        for record in &self.contents.records {
            let fate = fate(record, state);
            if record.operation == operation {
                match fate {
                    Fate::Expired => {}
                    Fate::Used => anyhow::bail!(
                        "the operation {operation} was already executed by the wallet; look at \
                         its result, and use a new operation id for a new order"
                    ),
                    Fate::Superseded => anyhow::bail!(
                        "the operation {operation} was signed under an earlier wallet authority \
                         and may have been executed; look at its result first"
                    ),
                    Fate::Open => anyhow::bail!(
                        "the operation {operation} is signed and its result is not known; send \
                         the same signed file again, or wait until it is proven expired"
                    ),
                }
            }
            if fate == Fate::Open {
                ensure!(
                    record.slot != *slot,
                    "the wallet's next nonce is signed for the operation {}; send that signed \
                     file again, or wait until it is proven expired",
                    record.operation
                );
                ensure!(
                    record.order != *order,
                    "the same order is signed as the operation {} and its result is not known",
                    record.operation
                );
            }
        }
        Ok(())
    }

    /// Store a signed request. When this returns, the record is on disk; only then may the
    /// signature be handed out or sent.
    pub fn record(&mut self, record: SignedRecord) -> anyhow::Result<()> {
        ensure!(
            self.find(&record.request_hash).is_none() && !record.proven_expired,
            "this request is already in the signing ledger"
        );
        self.admit(&record.operation, &record.order, &record.slot)?;
        self.append(record)
    }

    fn append(&mut self, record: SignedRecord) -> anyhow::Result<()> {
        let mut next = self.contents.clone();
        next.records.push(record);
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }
}

/// The proof that one request expired unused, kept for a machine that looked at the
/// request without holding its signature. It is no signed record: it takes no slot, binds
/// no operation against a new request, and gives no leave to send anything. It only keeps
/// the answer when the nonce is used by another request later, which the nonce alone
/// would then report as an execution.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenExpiry {
    pub request_hash: String,
    pub operation: String,
    pub slot: Slot,
    pub deadline: u32,
    /// The wallet state that proved it: the request's authority, its nonce unused, and
    /// the deadline passed.
    pub proven_by: WalletObservation,
}

impl SigningLedger {
    /// Refuse a proven state that lies before the newest one this ledger has seen, or that
    /// contradicts it, without taking the state over. Nothing is written. The conditions
    /// are those under which `observe` refuses a state: what such a state shows about a
    /// request may be out of date, and this ledger already knows more.
    pub fn require_not_behind(&self, state: &WalletObservation) -> anyhow::Result<()> {
        let Some(latest) = &self.contents.latest else { return Ok(()) };
        const BEHIND: &str = "nothing is concluded from it. Look again when the source of the \
                              proofs has caught up";
        ensure!(
            state.seqno >= latest.seqno,
            "the proven state is older than one this ledger has seen; {BEHIND}"
        );
        ensure!(
            state.seqno != latest.seqno || state.checkpoint() == latest.checkpoint(),
            "the proof names another block at a height this ledger has seen; {BEHIND}"
        );
        ensure!(
            state.active || !latest.active,
            "this wallet was active and is not initialized now. Its first keys could take it \
             over again: check the account"
        );
        let same_epoch = state.epoch == latest.epoch;
        ensure!(
            state.account_utime >= latest.account_utime
                && state.epoch >= latest.epoch
                && (!same_epoch
                    || (state.authority_hash == latest.authority_hash
                        && state.primary_nonce >= latest.primary_nonce
                        && state.rescue_nonce >= latest.rescue_nonce)),
            "the proven wallet state went back behind one this ledger has seen; {BEHIND}"
        );
        Ok(())
    }

    /// The proof kept for a request that expired unused and was looked at without its
    /// signature. Refused when the proof was stored under another operation id: one
    /// request belongs to one operation.
    pub fn proven_expiry(
        &self,
        request_hash: &str,
        operation: &str,
    ) -> anyhow::Result<Option<&ProvenExpiry>> {
        let entry = self.contents.expired.iter().find(|entry| entry.request_hash == request_hash);
        if let Some(entry) = entry {
            ensure!(
                entry.operation == operation,
                "this request is recorded as expired under the operation {}; a file that gives \
                 it another name is not accepted",
                entry.operation
            );
        }
        Ok(entry)
    }

    /// Keep the proof that a request expired unused, for a request this ledger holds no
    /// signature of. The state must prove it by itself: the authority and the epoch of the
    /// request, its nonce still unused, and the deadline passed. Nothing else is written:
    /// neither the newest state nor any signed record changes.
    pub fn note_expired(
        &mut self,
        operation: &str,
        order: &OwnerOrder,
        slot: &Slot,
        deadline: u32,
        request_hash: &str,
        state: &WalletObservation,
    ) -> anyhow::Result<()> {
        check_name(operation, "the operation id")?;
        ensure!(canonical_hash(request_hash), "a request hash is 64 lowercase hex digits");
        ensure!(
            canonical_hash(&slot.authority_hash) && canonical_hash(&state.authority_hash),
            "an authority hash is 64 lowercase hex digits"
        );
        // The same request under another name or order is refused before anything is kept.
        self.stored(request_hash, operation, order)?;
        if self.proven_expiry(request_hash, operation)?.is_some() {
            return Ok(());
        }
        let unsigned = SignedRecord {
            operation: operation.to_owned(),
            order: order.clone(),
            slot: slot.clone(),
            deadline,
            request_hash: request_hash.to_owned(),
            message_boc: String::new(),
            proven_expired: false,
            adopted: false,
            relayed: false,
            before: None,
        };
        ensure!(
            fate(&unsigned, state) == Fate::Expired,
            "this wallet state does not prove that the request expired unused; nothing was \
             recorded"
        );
        let mut next = self.contents.clone();
        next.expired.push(ProvenExpiry {
            request_hash: unsigned.request_hash,
            operation: unsigned.operation,
            slot: unsigned.slot,
            deadline,
            proven_by: state.clone(),
        });
        self.store(&next)?;
        self.contents = next;
        Ok(())
    }
}
