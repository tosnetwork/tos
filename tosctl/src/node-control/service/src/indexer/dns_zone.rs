/*
 * Copyright (C) 2025-2026 TOS Blockchain Teams.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Locates the `.tos` Collection from chain state.
//!
//! The Collection address is not a property of the code: its storage carries
//! the auction start time chosen at deployment, so every deployment has its
//! own address. The network names the one it uses through ConfigParam 4 (the
//! root resolver) and the root's answer for the `.tos` zone. The indexer
//! follows exactly that chain of authority at the checkpoint it is indexing
//! and has no compiled-in or configured address to fall back to: when any
//! link is missing, no domain is indexed and the reason is kept as status.

use std::sync::Arc;

use chain_rpc_client::v2::data_models::AccountState;
use contracts::{ChainProvider, MasterchainCheckpoint};

use crate::indexer::store::IndexerStore;

/// The configuration parameter that names the root resolver.
const DNS_ROOT_CONFIG_PARAM: u32 = 4;

pub const STATE_RESOLVED: &str = "resolved";
pub const STATE_UNAVAILABLE: &str = "unavailable";

/// ConfigParam 4 is absent at the checkpoint.
pub const CODE_ROOT_NOT_CONFIGURED: &str = "dns_root_not_configured";
/// ConfigParam 4 is present but is not one account id.
pub const CODE_ROOT_CONFIG_INVALID: &str = "dns_root_config_invalid";
/// The account ConfigParam 4 names holds no code at the checkpoint.
pub const CODE_ROOT_NOT_DEPLOYED: &str = "dns_root_not_deployed";
/// The root answered, but not with a delegation of the `.tos` zone.
pub const CODE_ROOT_ANSWER_INVALID: &str = "dns_root_answer_invalid";
/// A read needed to locate the zone failed. It says nothing about the
/// checkpoint, so it is read again; for a Domain Item, not before
/// [`READ_RETRY_SECS`] passed.
pub const CODE_READ_FAILED: &str = "dns_zone_read_failed";

/// How long after a zone read failed at a checkpoint no Domain Item observed
/// at that same checkpoint reads the zone again. Without it a checkpoint that
/// cannot be read would be asked again for every Item observed there on every
/// pass.
///
/// The wait belongs to the one checkpoint. An Item observed at any other
/// checkpoint evaluates its own zone, so no Item waits on another's failure
/// unless both are at the same unreadable checkpoint, where neither could
/// read anyway. Nothing is shared between Items that would need to be handed
/// out fairly.
///
/// What this bounds: a checkpoint costs at most one failed evaluation per
/// interval while it is remembered (see [`MAX_UNREAD_CHECKPOINTS`]), and a
/// pass over the refresh queue makes at most one evaluation per observation,
/// so no more than its work budget. The zone at the published checkpoint is
/// evaluated on its own, once per indexer pass, and takes no part in this.
pub const READ_RETRY_SECS: u64 = 30;

/// How many checkpoints with a failed zone read are remembered. Recording one
/// more forgets the one that failed longest ago. Forgetting only allows a read
/// that would otherwise have waited: a remembered failure is never a verdict.
pub(super) const MAX_UNREAD_CHECKPOINTS: usize = 256;

/// How much of a failure's text is kept with a remembered checkpoint.
const MAX_REASON_CHARS: usize = 300;

/// A checkpoint at which the zone could not be read for a Domain Item.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct UnreadCheckpoint {
    mc_seqno: u32,
    root_hash: String,
    file_hash: String,
    reason: String,
    failed_at: u64,
}

impl UnreadCheckpoint {
    fn is_at(&self, checkpoint: &MasterchainCheckpoint) -> bool {
        self.mc_seqno == checkpoint.seqno
            && self.root_hash == checkpoint.root_hash
            && self.file_hash == checkpoint.file_hash
    }

    /// Whether the failure is recent enough that the checkpoint is not read
    /// yet. A clock that moved backwards ends the wait rather than extend it.
    fn holds_back_reads(&self, now: u64) -> bool {
        now.checked_sub(self.failed_at).is_some_and(|age| age < READ_RETRY_SECS)
    }
}

/// The remembered checkpoints, the one that failed longest ago first. Never
/// more than [`MAX_UNREAD_CHECKPOINTS`], and never the same checkpoint twice,
/// whatever the stored row held.
#[derive(Debug, Default, PartialEq, Eq)]
struct UnreadCheckpoints(Vec<UnreadCheckpoint>);

impl UnreadCheckpoints {
    fn load(store: &IndexerStore) -> anyhow::Result<Self> {
        let Some(raw) = store.dns_zone_unread_checkpoints_json()? else {
            return Ok(Self::default());
        };
        match serde_json::from_str::<Vec<UnreadCheckpoint>>(&raw) {
            Ok(stored) => Ok(Self::within_bounds(stored)),
            Err(error) => {
                // Losing the row costs reads that would have waited, nothing else.
                tracing::warn!(target: "indexer", %error, "stored unread .tos zone checkpoints are unreadable");
                Ok(Self::default())
            }
        }
    }

    /// `stored` as this type promises it: per checkpoint only its latest
    /// failure, and of those only the latest [`MAX_UNREAD_CHECKPOINTS`].
    fn within_bounds(mut stored: Vec<UnreadCheckpoint>) -> Self {
        stored.sort_by_key(|entry| entry.failed_at);
        let mut kept: Vec<UnreadCheckpoint> = Vec::new();
        for entry in stored.into_iter().rev() {
            if kept.len() == MAX_UNREAD_CHECKPOINTS {
                break;
            }
            let duplicate = kept.iter().any(|newer| {
                newer.mc_seqno == entry.mc_seqno
                    && newer.root_hash == entry.root_hash
                    && newer.file_hash == entry.file_hash
            });
            if !duplicate {
                kept.push(entry);
            }
        }
        kept.reverse();
        Self(kept)
    }

    fn save(&self, store: &IndexerStore) -> anyhow::Result<()> {
        store.set_dns_zone_unread_checkpoints_json(&serde_json::to_string(&self.0)?)
    }

    fn find(&self, checkpoint: &MasterchainCheckpoint) -> Option<&UnreadCheckpoint> {
        self.0.iter().find(|entry| entry.is_at(checkpoint))
    }

    /// Forgets `checkpoint`; whether it was remembered.
    fn forget(&mut self, checkpoint: &MasterchainCheckpoint) -> bool {
        let before = self.0.len();
        self.0.retain(|entry| !entry.is_at(checkpoint));
        self.0.len() != before
    }

    /// Remembers a failed read at `checkpoint`, forgetting the oldest failures
    /// beyond the bound. Returns whether the checkpoint was remembered already.
    fn record(&mut self, checkpoint: &MasterchainCheckpoint, reason: &str, now: u64) -> bool {
        let known = self.forget(checkpoint);
        self.0.push(UnreadCheckpoint {
            mc_seqno: checkpoint.seqno,
            root_hash: checkpoint.root_hash.clone(),
            file_hash: checkpoint.file_hash.clone(),
            reason: reason.chars().take(MAX_REASON_CHARS).collect(),
            failed_at: now,
        });
        let excess = self.0.len().saturating_sub(MAX_UNREAD_CHECKPOINTS);
        self.0.drain(..excess);
        known
    }
}

/// The zone could not be read. Unlike an unavailable zone this is not a fact
/// about the chain: the observation that hit it must be kept and made again.
#[derive(Debug)]
pub struct ZoneReadFailed {
    pub reason: String,
    /// The read was not attempted: an earlier failure at the same checkpoint
    /// is being waited out. The observation did not fail itself; it waited.
    pub waited: bool,
}

impl std::fmt::Display for ZoneReadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let how = if self.waited { "is not being read yet" } else { "could not be read" };
        write!(f, "the `.tos` zone {how} ({CODE_READ_FAILED}): {}", self.reason)
    }
}

impl std::error::Error for ZoneReadFailed {}

/// A verdict that an observed Domain Item is not part of the `.tos` zone at
/// its checkpoint: there is no zone there, or the Item belongs to another
/// Collection. A fact about that observation, which no retry changes.
#[derive(Debug)]
pub struct NotInZone(pub String);

impl std::fmt::Display for NotInZone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotInZone {}

/// The outcome of locating the `.tos` zone at one masterchain checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsZoneStatus {
    /// [`STATE_RESOLVED`] or [`STATE_UNAVAILABLE`].
    pub state: String,
    /// Why the zone is unavailable; `None` when resolved.
    pub code: Option<String>,
    pub reason: Option<String>,
    /// The root resolver ConfigParam 4 names, once that much is known.
    pub root: Option<String>,
    /// The Collection the root delegates `.tos` to; set only when resolved.
    pub collection: Option<String>,
    pub mc_seqno: u32,
    pub root_hash: String,
    pub file_hash: String,
    /// Wall-clock unix time of the evaluation.
    #[serde(default)]
    pub evaluated_at: u64,
}

impl DnsZoneStatus {
    fn resolved(
        checkpoint: &MasterchainCheckpoint,
        root: String,
        collection: String,
        evaluated_at: u64,
    ) -> Self {
        Self {
            state: STATE_RESOLVED.to_owned(),
            code: None,
            reason: None,
            root: Some(root),
            collection: Some(collection),
            mc_seqno: checkpoint.seqno,
            root_hash: checkpoint.root_hash.clone(),
            file_hash: checkpoint.file_hash.clone(),
            evaluated_at,
        }
    }

    fn unavailable(
        checkpoint: &MasterchainCheckpoint,
        code: &str,
        reason: String,
        root: Option<String>,
        evaluated_at: u64,
    ) -> Self {
        Self {
            state: STATE_UNAVAILABLE.to_owned(),
            code: Some(code.to_owned()),
            reason: Some(reason),
            root,
            collection: None,
            mc_seqno: checkpoint.seqno,
            root_hash: checkpoint.root_hash.clone(),
            file_hash: checkpoint.file_hash.clone(),
            evaluated_at,
        }
    }

    fn is_at(&self, checkpoint: &MasterchainCheckpoint) -> bool {
        self.mc_seqno == checkpoint.seqno
            && self.root_hash == checkpoint.root_hash
            && self.file_hash == checkpoint.file_hash
    }

    /// Whether the outcome is a fact about the checkpoint rather than a
    /// failed read. Only facts are reused for the same checkpoint.
    fn is_definitive(&self) -> bool {
        self.code.as_deref() != Some(CODE_READ_FAILED)
    }

    /// Whether this outcome differs from `previous` in what an operator acts
    /// on: the state, its code, the root or the Collection. The checkpoint
    /// and the wording of a reason are not a difference, so a network that
    /// stays as it is (for instance one with no root resolver) is reported
    /// once, not at every new block.
    fn is_transition_from(&self, previous: Option<&DnsZoneStatus>) -> bool {
        previous.is_none_or(|previous| {
            self.state != previous.state
                || self.code != previous.code
                || self.root != previous.root
                || self.collection != previous.collection
        })
    }

    /// The Collection every `.tos` Domain Item must belong to, or the reason
    /// there is none. A status never yields a Collection unless it resolved.
    pub fn canonical_collection(&self) -> Result<&str, NotInZone> {
        match (self.state.as_str(), self.collection.as_deref()) {
            (STATE_RESOLVED, Some(collection)) => Ok(collection),
            _ => Err(NotInZone(format!(
                "the `.tos` zone is unavailable at masterchain seqno {} ({}): {}",
                self.mc_seqno,
                self.code.as_deref().unwrap_or("unknown"),
                self.reason.as_deref().unwrap_or("no reason recorded"),
            ))),
        }
    }
}

/// The zone at the published checkpoint as last evaluated: what the indexer
/// reports as its status. `None` until the first evaluation.
pub fn stored_status(store: &IndexerStore) -> anyhow::Result<Option<DnsZoneStatus>> {
    parse_status(store.dns_zone_status_json()?)
}

/// The last fact a zone evaluation for a Domain Item established.
fn stored_item_status(store: &IndexerStore) -> anyhow::Result<Option<DnsZoneStatus>> {
    parse_status(store.dns_zone_item_status_json()?)
}

fn parse_status(raw: Option<String>) -> anyhow::Result<Option<DnsZoneStatus>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match serde_json::from_str(&raw) {
        Ok(status) => Ok(Some(status)),
        Err(error) => {
            // An unreadable row is never trusted as a zone: it is evaluated again.
            tracing::warn!(target: "indexer", %error, "stored .tos zone status is unreadable");
            Ok(None)
        }
    }
}

/// Logs an evaluation only when it differs from the one before it.
fn log_evaluation(status: &DnsZoneStatus, previous: Option<&DnsZoneStatus>, scope: &str) {
    if !status.is_transition_from(previous) {
        tracing::debug!(
            target: "indexer",
            scope,
            mc_seqno = status.mc_seqno,
            state = status.state.as_str(),
            code = status.code.as_deref().unwrap_or(""),
            "the .tos zone is unchanged",
        );
    } else if status.state == STATE_RESOLVED {
        tracing::info!(
            target: "indexer",
            scope,
            mc_seqno = status.mc_seqno,
            root = status.root.as_deref().unwrap_or(""),
            collection = status.collection.as_deref().unwrap_or(""),
            "the .tos zone resolved; domains of this Collection are indexed",
        );
    } else {
        tracing::warn!(
            target: "indexer",
            scope,
            mc_seqno = status.mc_seqno,
            code = status.code.as_deref().unwrap_or("unknown"),
            reason = status.reason.as_deref().unwrap_or(""),
            "the .tos zone is unavailable; no domain is indexed",
        );
    }
}

/// Evaluates the zone at the published checkpoint and stores it as the status
/// the indexer reports, so the status is current even when no Domain Item was
/// touched. Nothing is published yet: nothing to evaluate.
///
/// Called once per indexer pass, which is its whole budget: at most one
/// evaluation per pass, none when the stored status is already a fact about
/// the published checkpoint. It does not look at what Item observations at
/// other checkpoints ran into, so unreadable history cannot keep the current
/// zone from being evaluated.
pub(super) async fn refresh_published(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
) -> anyhow::Result<()> {
    let Some(checkpoint) = store.canonical_state()? else {
        return Ok(());
    };
    let previous = stored_status(store)?;
    if previous.as_ref().is_some_and(|status| status.is_at(&checkpoint) && status.is_definitive()) {
        return Ok(());
    }
    let status = evaluate(chain_provider.as_ref(), &checkpoint, common::time_format::now()).await;
    log_evaluation(&status, previous.as_ref(), "published");
    store.set_dns_zone_status_json(&serde_json::to_string(&status)?)
}

/// The failed read that currently keeps an Item observed at `checkpoint` from
/// the zone read it needs, if there is one. Lets an observation skip its own
/// reads when the zone would not be read for it anyway. An Item whose zone is
/// already known for its checkpoint needs no read and is not held back.
pub(super) fn held_back(
    store: &IndexerStore,
    checkpoint: &MasterchainCheckpoint,
    now: u64,
) -> anyhow::Result<Option<ZoneReadFailed>> {
    let known = |status: &DnsZoneStatus| status.is_at(checkpoint) && status.is_definitive();
    if stored_status(store)?.is_some_and(|status| known(&status)) {
        return Ok(None);
    }
    Ok(UnreadCheckpoints::load(store)?
        .find(checkpoint)
        .filter(|failed| failed.holds_back_reads(now))
        .map(|failed| ZoneReadFailed { reason: failed.reason.clone(), waited: true }))
}

/// The `.tos` zone a Domain Item observed at `checkpoint` is judged by: a fact
/// about exactly that checkpoint. `Err` carries [`ZoneReadFailed`] when there
/// is no such fact, because the read failed or an earlier failure at that
/// checkpoint is being waited out.
pub(super) async fn zone_for_item(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    checkpoint: &MasterchainCheckpoint,
) -> anyhow::Result<DnsZoneStatus> {
    zone_for_item_at_time(chain_provider, store, checkpoint, common::time_format::now()).await
}

async fn zone_for_item_at_time(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    checkpoint: &MasterchainCheckpoint,
    now: u64,
) -> anyhow::Result<DnsZoneStatus> {
    let reusable = |status: &DnsZoneStatus| status.is_at(checkpoint) && status.is_definitive();
    if let Some(published) = stored_status(store)?.filter(reusable) {
        return Ok(published);
    }
    let previous = stored_item_status(store)?;
    if let Some(known) = previous.clone().filter(reusable) {
        return Ok(known);
    }
    let mut unread = UnreadCheckpoints::load(store)?;
    if let Some(failed) = unread.find(checkpoint).filter(|failed| failed.holds_back_reads(now)) {
        // The remembered failure stays as it is: its time is what ends the wait.
        return Err(ZoneReadFailed { reason: failed.reason.clone(), waited: true }.into());
    }
    let status = evaluate(chain_provider.as_ref(), checkpoint, now).await;
    if status.is_definitive() {
        if unread.forget(checkpoint) {
            unread.save(store)?;
        }
        log_evaluation(&status, previous.as_ref(), "item");
        store.set_dns_zone_item_status_json(&serde_json::to_string(&status)?)?;
        return Ok(status);
    }
    let reason = status.reason.unwrap_or_default();
    // Reported when the checkpoint first fails, not at every retry of it.
    if unread.record(checkpoint, &reason, now) {
        tracing::debug!(target: "indexer", mc_seqno = checkpoint.seqno, %reason, "the .tos zone is still unreadable at this checkpoint");
    } else {
        tracing::warn!(target: "indexer", mc_seqno = checkpoint.seqno, %reason, "the .tos zone could not be read at this checkpoint; domains observed there wait");
    }
    unread.save(store)?;
    Err(ZoneReadFailed { reason, waited: false }.into())
}

async fn evaluate(
    chain: &dyn ChainProvider,
    checkpoint: &MasterchainCheckpoint,
    now: u64,
) -> DnsZoneStatus {
    if checkpoint.seqno == 0 {
        return DnsZoneStatus::unavailable(
            checkpoint,
            CODE_READ_FAILED,
            "the zone cannot be read without a masterchain checkpoint".to_owned(),
            None,
            now,
        );
    }
    let cell = match chain
        .get_optional_config_param_cell_at_unverified(DNS_ROOT_CONFIG_PARAM, checkpoint)
        .await
    {
        Ok(Some(cell)) => cell,
        Ok(None) => {
            return DnsZoneStatus::unavailable(
                checkpoint,
                CODE_ROOT_NOT_CONFIGURED,
                "ConfigParam 4 is not set on this network".to_owned(),
                None,
                now,
            );
        }
        Err(error) => {
            return DnsZoneStatus::unavailable(
                checkpoint,
                CODE_READ_FAILED,
                format!("reading ConfigParam 4 failed: {error:#}"),
                None,
                now,
            );
        }
    };
    let root = match contracts::dns::dns_root_from_config_cell(&cell) {
        Ok(root) => root,
        Err(error) => {
            return DnsZoneStatus::unavailable(
                checkpoint,
                CODE_ROOT_CONFIG_INVALID,
                format!("{error:#}"),
                None,
                now,
            );
        }
    };
    let root_text = root.to_string();
    match chain.get_address_info_at_unverified(&root, checkpoint).await {
        Ok(info) => {
            let has_code = info.code.as_ref().is_some_and(|code| !code.is_empty());
            if info.state != AccountState::Active || !has_code {
                return DnsZoneStatus::unavailable(
                    checkpoint,
                    CODE_ROOT_NOT_DEPLOYED,
                    format!("the root resolver account is {} and cannot answer", info.state),
                    Some(root_text),
                    now,
                );
            }
        }
        Err(error) => {
            return DnsZoneStatus::unavailable(
                checkpoint,
                CODE_READ_FAILED,
                format!("reading the root resolver account failed: {error:#}"),
                Some(root_text),
                now,
            );
        }
    }
    let stack = match contracts::dns::dnsresolve_stack(
        contracts::dns::TOS_ZONE_QUERY,
        &contracts::dns::CATEGORY_ALL,
    ) {
        Ok(stack) => stack,
        Err(error) => {
            return DnsZoneStatus::unavailable(
                checkpoint,
                CODE_READ_FAILED,
                format!("building the root query failed: {error:#}"),
                Some(root_text),
                now,
            );
        }
    };
    // A failed execution and a failed transport arrive as the same error, so
    // neither is recorded as a fact about the checkpoint; both are retried.
    let answer = match chain
        .run_get_method_at_unverified(root_text.clone(), "dnsresolve", stack, checkpoint)
        .await
    {
        Ok(answer) => answer,
        Err(error) => {
            return DnsZoneStatus::unavailable(
                checkpoint,
                CODE_READ_FAILED,
                format!("asking the root resolver for the zone failed: {error:#}"),
                Some(root_text),
                now,
            );
        }
    };
    let collection = contracts::dns::decode_dnsresolve(&answer)
        .and_then(|hop| contracts::dns::zone_collection_from_root_answer(&hop));
    match collection {
        Ok(collection) => {
            DnsZoneStatus::resolved(checkpoint, root_text, collection.to_string(), now)
        }
        Err(error) => DnsZoneStatus::unavailable(
            checkpoint,
            CODE_ROOT_ANSWER_INVALID,
            format!("{error:#}"),
            Some(root_text),
            now,
        ),
    }
}

/// A scripted chain for the `.tos` zone: ConfigParam 4, the root account, the
/// root's answer and the get-methods of Domain Items, each settable per test.
#[cfg(test)]
pub(super) mod testing {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use chain_block::{BuilderData, Cell, MsgAddressInt, Serializable, write_boc};
    use chain_rpc_client::v2::data_models::AccountState;
    use common::tvm_stack_parser::TvmStackParser;
    use contracts::chain_provider::AddressInfo;
    use contracts::{ChainProvider, MasterchainCheckpoint};
    use tl_api::tos::tvm::StackEntry;

    pub(crate) enum RootParam {
        Absent,
        Value(Cell),
        Unreadable,
    }

    pub(crate) enum RootAnswer {
        Stack(Vec<StackEntry>),
        Unreadable,
    }

    pub(crate) struct ZoneChain {
        pub(crate) param: Mutex<RootParam>,
        pub(crate) root_state: Mutex<AccountState>,
        pub(crate) answer: Mutex<RootAnswer>,
        /// address -> method -> stack, for Domain Items.
        pub(crate) items: Mutex<HashMap<String, HashMap<String, Vec<StackEntry>>>>,
        /// Seqnos at which ConfigParam 4 was read.
        pub(crate) param_reads: Mutex<Vec<u32>>,
        /// Get-method reads made of Domain Items.
        pub(crate) item_reads: Mutex<usize>,
        /// ConfigParam 4 cannot be read at checkpoints up to this seqno, as
        /// when the state of old blocks is no longer served.
        pub(crate) unreadable_through: Mutex<u32>,
        /// ConfigParam 4 cannot be read at checkpoints from this seqno on,
        /// as when a later root's resolver throws.
        pub(crate) unreadable_from: Mutex<u32>,
        /// address -> code BOC, for accounts whose kind is found from code.
        pub(crate) codes: Mutex<HashMap<String, Vec<u8>>>,
    }

    /// Ends the wait after every remembered failed zone read, as the passing
    /// of [`super::READ_RETRY_SECS`] would.
    pub(crate) fn end_read_wait(store: &super::IndexerStore) {
        let mut unread = super::UnreadCheckpoints::load(store).unwrap();
        for entry in &mut unread.0 {
            entry.failed_at = 0;
        }
        unread.save(store).unwrap();
    }

    /// The seqnos of the checkpoints remembered as unreadable, oldest failure
    /// first, exactly as the stored row lists them.
    pub(crate) fn unread_checkpoints(store: &super::IndexerStore) -> Vec<u32> {
        let Some(raw) = store.dns_zone_unread_checkpoints_json().unwrap() else {
            return Vec::new();
        };
        let stored: Vec<super::UnreadCheckpoint> = serde_json::from_str(&raw).unwrap();
        stored.iter().map(|entry| entry.mc_seqno).collect()
    }

    /// The last fact a zone evaluation for a Domain Item established.
    pub(crate) fn item_status(store: &super::IndexerStore) -> Option<super::DnsZoneStatus> {
        super::stored_item_status(store).unwrap()
    }

    pub(crate) fn address(workchain: i8, byte: u8) -> MsgAddressInt {
        MsgAddressInt::with_standart(None, workchain, [byte; 32].into()).unwrap()
    }

    pub(crate) fn checkpoint(seqno: u32) -> MasterchainCheckpoint {
        MasterchainCheckpoint { seqno, root_hash: "ab".repeat(32), file_hash: "cd".repeat(32) }
    }

    pub(crate) fn root_param(root: &MsgAddressInt) -> Cell {
        let mut b = BuilderData::new();
        b.append_raw(root.address().get_bytestring(0).as_slice(), 256).unwrap();
        b.into_cell().unwrap()
    }

    pub(crate) fn number(text: impl Into<String>) -> StackEntry {
        StackEntry::Tvm_StackEntryNumber(tl_api::tos::tvm::stackentry::StackEntryNumber {
            number: tl_api::tos::tvm::Number::Tvm_NumberDecimal(
                tl_api::tos::tvm::numberdecimal::NumberDecimal { number: text.into() },
            ),
        })
    }

    pub(crate) fn cell_entry(cell: &Cell) -> StackEntry {
        StackEntry::Tvm_StackEntryCell(tl_api::tos::tvm::stackentry::StackEntryCell {
            cell: tl_api::tos::tvm::cell::Cell { bytes: write_boc(cell).unwrap() },
        })
    }

    pub(crate) fn address_slice(address: &MsgAddressInt) -> StackEntry {
        let mut b = BuilderData::new();
        address.write_to(&mut b).unwrap();
        contracts::dns::slice_stack_entry(&b.into_cell().unwrap()).unwrap()
    }

    /// `(24, dns_next_resolver collection)`: what the root answers for `.tos`.
    pub(crate) fn delegation(collection: &MsgAddressInt) -> RootAnswer {
        let record = contracts::dns::make_next_resolver_record(collection).unwrap();
        RootAnswer::Stack(vec![number("24"), cell_entry(&record)])
    }

    fn account(
        state: AccountState,
        code: Option<Vec<u8>>,
        seqno: u32,
    ) -> anyhow::Result<AddressInfo> {
        Ok(serde_json::from_value(serde_json::json!({
            "@type": "raw.fullAccountState",
            "balance": "1",
            "code": code.map(|c| base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD, c)),
            "last_transaction_id": {"@type": "internal.transactionId", "lt": "0", "hash": ""},
            "block_id": {
                "@type": "ton.blockIdExt", "workchain": -1,
                "shard": i64::MIN.to_string(), "seqno": seqno,
                "root_hash": "", "file_hash": ""
            },
            "sync_utime": 0,
            "state": state,
        }))?)
    }

    impl ZoneChain {
        /// A network whose root at `root` delegates `.tos` to `collection`.
        pub(crate) fn delegating(root: &MsgAddressInt, collection: &MsgAddressInt) -> Self {
            Self {
                param: Mutex::new(RootParam::Value(root_param(root))),
                root_state: Mutex::new(AccountState::Active),
                answer: Mutex::new(delegation(collection)),
                items: Mutex::new(HashMap::new()),
                param_reads: Mutex::new(Vec::new()),
                item_reads: Mutex::new(0),
                unreadable_through: Mutex::new(0),
                unreadable_from: Mutex::new(u32::MAX),
                codes: Mutex::new(HashMap::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl ChainProvider for ZoneChain {
        async fn get_optional_config_param_cell_at_unverified(
            &self,
            param_id: u32,
            checkpoint: &MasterchainCheckpoint,
        ) -> anyhow::Result<Option<Cell>> {
            anyhow::ensure!(param_id == 4, "unexpected configuration parameter {param_id}");
            self.param_reads.lock().unwrap().push(checkpoint.seqno);
            anyhow::ensure!(
                checkpoint.seqno > *self.unreadable_through.lock().unwrap(),
                "state of this block is not available"
            );
            anyhow::ensure!(
                checkpoint.seqno < *self.unreadable_from.lock().unwrap(),
                "the resolver throws at this block"
            );
            match &*self.param.lock().unwrap() {
                RootParam::Absent => Ok(None),
                RootParam::Value(cell) => Ok(Some(cell.clone())),
                RootParam::Unreadable => anyhow::bail!("endpoint unreachable"),
            }
        }
        async fn get_address_info_at_unverified(
            &self,
            _address: &MsgAddressInt,
            checkpoint: &MasterchainCheckpoint,
        ) -> anyhow::Result<AddressInfo> {
            let state = self.root_state.lock().unwrap().clone();
            let code = (state == AccountState::Active).then(|| vec![1u8]);
            account(state, code, checkpoint.seqno)
        }
        async fn run_get_method_at_unverified(
            &self,
            address: String,
            method: &str,
            _stack: Vec<StackEntry>,
            _checkpoint: &MasterchainCheckpoint,
        ) -> anyhow::Result<TvmStackParser> {
            if method == "dnsresolve" {
                return match &*self.answer.lock().unwrap() {
                    RootAnswer::Stack(stack) => Ok(TvmStackParser::new(stack.clone())),
                    RootAnswer::Unreadable => anyhow::bail!("endpoint unreachable"),
                };
            }
            *self.item_reads.lock().unwrap() += 1;
            let items = self.items.lock().unwrap();
            let stack = items
                .get(&address)
                .and_then(|methods| methods.get(method))
                .ok_or_else(|| anyhow::anyhow!("no scripted {method} for {address}"))?;
            Ok(TvmStackParser::new(stack.clone()))
        }
        async fn run_get_method(
            &self,
            _address: String,
            _method: &str,
            _stack: Vec<StackEntry>,
        ) -> anyhow::Result<TvmStackParser> {
            anyhow::bail!("not exercised")
        }
        async fn get_balance(&self, _address: &MsgAddressInt) -> anyhow::Result<u64> {
            anyhow::bail!("not exercised")
        }
        async fn send_boc(&self, _boc: &[u8]) -> anyhow::Result<()> {
            anyhow::bail!("not exercised")
        }
        async fn get_config_param(
            &self,
            _param_id: u32,
        ) -> anyhow::Result<chain_block::ConfigParamEnum> {
            anyhow::bail!("not exercised")
        }
        async fn get_address_info(&self, address: &MsgAddressInt) -> anyhow::Result<AddressInfo> {
            let code = self.codes.lock().unwrap().get(&address.to_string()).cloned();
            let code = code.ok_or_else(|| anyhow::anyhow!("no scripted code for {address}"))?;
            account(AccountState::Active, Some(code), 0)
        }
        async fn get_extended_address_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::ExtendedAddressInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_wallet_info(
            &self,
            _address: &MsgAddressInt,
        ) -> anyhow::Result<contracts::chain_provider::WalletInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_masterchain_info(
            &self,
        ) -> anyhow::Result<contracts::chain_provider::MasterchainInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_shards(
            &self,
            _seqno: u32,
        ) -> anyhow::Result<contracts::chain_provider::ShardsInfo> {
            anyhow::bail!("not exercised")
        }
        async fn get_block_transactions_page(
            &self,
            _workchain: i32,
            _shard: i64,
            _seqno: u32,
            _after_lt: Option<u64>,
            _after_hash: Option<&str>,
            _count: u32,
        ) -> anyhow::Result<contracts::chain_provider::BlockTransactionsPage> {
            anyhow::bail!("not exercised")
        }
    }
}

#[cfg(test)]
mod tests {
    use chain_block::BuilderData;
    use tl_api::tos::tvm::StackEntry;

    use super::testing::*;
    use super::*;

    const T: u64 = 1_800_000_000;

    fn scripted() -> (IndexerStore, Arc<ZoneChain>, Arc<dyn ChainProvider>) {
        let scripted = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a)));
        let chain: Arc<dyn ChainProvider> = scripted.clone();
        (IndexerStore::open_in_memory().unwrap(), scripted, chain)
    }

    /// The zone at the published checkpoint `seqno` of a fresh store.
    async fn published(chain: ZoneChain, seqno: u32) -> (DnsZoneStatus, IndexerStore) {
        let store = IndexerStore::open_in_memory().unwrap();
        let chain: Arc<dyn ChainProvider> = Arc::new(chain);
        store.publish_through_for_tests(seqno).unwrap();
        refresh_published(&chain, &store).await.unwrap();
        (stored_status(&store).unwrap().expect("a status"), store)
    }

    fn assert_unavailable(status: &DnsZoneStatus, code: &str) {
        assert_eq!(status.state, STATE_UNAVAILABLE);
        assert_eq!(status.code.as_deref(), Some(code));
        assert_eq!(status.collection, None);
        assert!(status.canonical_collection().is_err(), "an unavailable zone names no Collection");
    }

    fn read_failure(outcome: anyhow::Result<DnsZoneStatus>) -> (bool, String) {
        let error = outcome.expect_err("no fact about the zone");
        let failed = error.downcast_ref::<ZoneReadFailed>().expect("a failed read");
        (failed.waited, failed.reason.clone())
    }

    #[tokio::test]
    async fn the_collection_is_the_one_the_root_delegates_to() {
        let (root, collection) = (address(-1, 0x11), address(0, 0x5a));
        let (status, _) = published(ZoneChain::delegating(&root, &collection), 7).await;
        assert_eq!(status.state, STATE_RESOLVED);
        assert_eq!(status.mc_seqno, 7);
        assert_eq!(status.canonical_collection().unwrap(), collection.to_string());
        assert_eq!(status.root.as_deref(), Some(root.to_string().as_str()));
    }

    #[tokio::test]
    async fn an_absent_root_parameter_leaves_the_zone_unavailable() {
        let chain = ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a));
        *chain.param.lock().unwrap() = RootParam::Absent;
        assert_unavailable(&published(chain, 7).await.0, CODE_ROOT_NOT_CONFIGURED);
    }

    #[tokio::test]
    async fn a_malformed_root_parameter_leaves_the_zone_unavailable() {
        let chain = ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a));
        let mut short = BuilderData::new();
        short.append_raw(&[0x11; 31], 248).unwrap();
        *chain.param.lock().unwrap() = RootParam::Value(short.into_cell().unwrap());
        assert_unavailable(&published(chain, 7).await.0, CODE_ROOT_CONFIG_INVALID);
    }

    #[tokio::test]
    async fn an_undeployed_root_leaves_the_zone_unavailable() {
        let chain = ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a));
        *chain.root_state.lock().unwrap() = AccountState::Uninitialized;
        assert_unavailable(&published(chain, 7).await.0, CODE_ROOT_NOT_DEPLOYED);
    }

    #[tokio::test]
    async fn a_root_answer_that_is_not_a_delegation_leaves_the_zone_unavailable() {
        let collection = address(0, 0x5a);
        let record = contracts::dns::make_next_resolver_record(&collection).unwrap();
        let wallet = contracts::dns::make_smc_address_record(&collection).unwrap();
        let answers = [
            // not resolved at all
            vec![number("0"), StackEntry::Tvm_StackEntryUnsupported],
            // the label resolved, but with no record
            vec![number("24"), StackEntry::Tvm_StackEntryUnsupported],
            // a record of another kind where the delegation belongs
            vec![number("24"), cell_entry(&wallet)],
            // the whole query consumed: an answer for the zone, not a delegation
            vec![number("32"), cell_entry(&record)],
            // a split inside the label
            vec![number("16"), cell_entry(&record)],
            // not the (int, cell) shape
            vec![cell_entry(&record)],
        ];
        for answer in answers {
            let chain = ZoneChain::delegating(&address(-1, 0x11), &collection);
            *chain.answer.lock().unwrap() = RootAnswer::Stack(answer);
            assert_unavailable(&published(chain, 7).await.0, CODE_ROOT_ANSWER_INVALID);
        }
    }

    #[tokio::test]
    async fn an_item_gets_a_fact_about_its_own_checkpoint_or_no_zone_at_all() {
        let (store, scripted, chain) = scripted();

        *scripted.param.lock().unwrap() = RootParam::Unreadable;
        let (waited, reason) =
            read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(7), T).await);
        assert!(!waited, "this observation made the read that failed");
        assert!(reason.contains("endpoint unreachable"), "{reason}");
        // a failed read is remembered for its checkpoint and is not a fact
        assert_eq!(unread_checkpoints(&store), [7]);
        assert_eq!(item_status(&store), None);
        // it says nothing about the checkpoint: it is read again, once the
        // retry interval has passed
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x11)));
        let resolved = zone_for_item_at_time(&chain, &store, &checkpoint(7), T + READ_RETRY_SECS)
            .await
            .unwrap();
        assert_eq!(resolved.state, STATE_RESOLVED);
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7]);
        // and once it is a fact the failure is forgotten
        assert!(unread_checkpoints(&store).is_empty());

        // the same checkpoint is answered from the stored fact
        zone_for_item(&chain, &store, &checkpoint(7)).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7]);

        // another checkpoint is another question: the root may have moved
        let moved = address(0, 0x6b);
        *scripted.answer.lock().unwrap() = delegation(&moved);
        let next = zone_for_item(&chain, &store, &checkpoint(8)).await.unwrap();
        assert_eq!(next.mc_seqno, 8);
        assert_eq!(next.canonical_collection().unwrap(), moved.to_string());
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8]);

        // same height, another block: not the stored checkpoint
        let mut fork = checkpoint(8);
        fork.root_hash = "ef".repeat(32);
        zone_for_item(&chain, &store, &fork).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8, 8]);

        // an unavailable zone is a fact too: returned, stored and reused
        *scripted.param.lock().unwrap() = RootParam::Absent;
        for _ in 0..2 {
            let absent = zone_for_item(&chain, &store, &checkpoint(9)).await.unwrap();
            assert_unavailable(&absent, CODE_ROOT_NOT_CONFIGURED);
        }
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8, 8, 9]);
        // none of this is the status the indexer reports
        assert_eq!(stored_status(&store).unwrap(), None);
    }

    #[tokio::test]
    async fn a_failed_read_holds_back_its_own_checkpoint_and_no_other() {
        let (store, scripted, chain) = scripted();
        // the zone reads at 8 and cannot be read at 7 or at 9
        *scripted.unreadable_through.lock().unwrap() = 7;
        *scripted.unreadable_from.lock().unwrap() = 9;
        read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(7), T).await);
        assert!(held_back(&store, &checkpoint(7), T).unwrap().is_some_and(|held| held.waited));

        // within the interval the checkpoint is not read again
        for now in [T, T + 1, T + READ_RETRY_SECS - 1] {
            let (waited, reason) =
                read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(7), now).await);
            assert!(waited, "no read was made for this observation");
            assert!(reason.contains("not available"), "{reason}");
        }
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7]);

        // any other checkpoint is read at once, whatever happened at 7:
        // the same height in another block, a readable one, another failing one
        let mut fork = checkpoint(7);
        fork.file_hash = "ef".repeat(32);
        for other in [&fork, &checkpoint(8), &checkpoint(9)] {
            assert!(held_back(&store, other, T).unwrap().is_none());
        }
        let (waited, _) = read_failure(zone_for_item_at_time(&chain, &store, &fork, T + 1).await);
        assert!(!waited);
        let readable = zone_for_item_at_time(&chain, &store, &checkpoint(8), T + 2).await.unwrap();
        assert_eq!((readable.state.as_str(), readable.mc_seqno), (STATE_RESOLVED, 8));
        let (waited, _) =
            read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(9), T + 3).await);
        assert!(!waited);
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8, 9]);
        // each failure waits on its own clock, and waiting restarted none
        assert!(held_back(&store, &checkpoint(7), T + READ_RETRY_SECS).unwrap().is_none());
        assert!(held_back(&store, &fork, T + READ_RETRY_SECS).unwrap().is_some());
        assert!(held_back(&store, &checkpoint(9), T + READ_RETRY_SECS + 2).unwrap().is_some());
        assert!(held_back(&store, &checkpoint(9), T + READ_RETRY_SECS + 3).unwrap().is_none());

        // at the end of its interval a checkpoint is read again
        read_failure(
            zone_for_item_at_time(&chain, &store, &checkpoint(7), T + READ_RETRY_SECS).await,
        );
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8, 9, 7]);
        assert!(held_back(&store, &checkpoint(7), T + READ_RETRY_SECS).unwrap().is_some());
        // a clock set back ends the wait rather than extend it
        assert!(held_back(&store, &checkpoint(7), T + READ_RETRY_SECS - 1).unwrap().is_none());
        // one remembered failure per checkpoint, the latest
        assert_eq!(unread_checkpoints(&store), [7, 9, 7]);
    }

    #[tokio::test]
    async fn the_memory_of_failed_reads_is_bounded_and_forgetting_costs_only_a_read() {
        let (store, scripted, chain) = scripted();
        *scripted.unreadable_from.lock().unwrap() = 0;
        let first = 1_000u32;
        let extra = 10u32;
        let total = MAX_UNREAD_CHECKPOINTS as u32 + extra;
        // more checkpoints fail within one interval than are remembered
        for n in 0..total {
            let now = T + u64::from(n) / 100;
            read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(first + n), now).await);
        }
        let remembered = unread_checkpoints(&store);
        assert_eq!(remembered.len(), MAX_UNREAD_CHECKPOINTS);
        // the ones that failed longest ago were forgotten
        assert_eq!(remembered[0], first + extra);
        assert_eq!(remembered.last(), Some(&(first + total - 1)));
        let reads = scripted.param_reads.lock().unwrap().len();
        assert_eq!(reads, total as usize);

        // a remembered checkpoint waits; a forgotten one is read again, which
        // fails again: an extra read, and no verdict either way
        let now = T + 5;
        let (waited, _) = read_failure(
            zone_for_item_at_time(&chain, &store, &checkpoint(first + extra), now).await,
        );
        assert!(waited);
        assert_eq!(scripted.param_reads.lock().unwrap().len(), reads);
        let (waited, _) =
            read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(first), now).await);
        assert!(!waited);
        assert_eq!(scripted.param_reads.lock().unwrap().len(), reads + 1);
        // still bounded, and the oldest remaining one made room
        let remembered = unread_checkpoints(&store);
        assert_eq!(remembered.len(), MAX_UNREAD_CHECKPOINTS);
        assert_eq!(remembered[0], first + extra + 1);
        assert_eq!(remembered.last(), Some(&first));
        assert_eq!(item_status(&store), None, "no failure became a fact");
    }

    #[tokio::test]
    async fn a_stored_row_beyond_the_bounds_is_brought_within_them() {
        let (store, scripted, chain) = scripted();
        *scripted.unreadable_from.lock().unwrap() = 0;
        let entry = |seqno: u32, failed_at: u64| {
            serde_json::json!({
                "mc_seqno": seqno, "root_hash": "ab".repeat(32), "file_hash": "cd".repeat(32),
                "reason": "stored", "failed_at": failed_at,
            })
        };
        // 300 checkpoints, not in order, and checkpoint 5 three times over
        let mut rows: Vec<_> =
            (0..300u32).rev().map(|n| entry(1_000 + n, T + u64::from(n))).collect();
        rows.extend([entry(5, T + 500), entry(5, T + 900), entry(5, T + 700)]);
        let raw = serde_json::to_string(&rows).unwrap();
        store.set_dns_zone_unread_checkpoints_json(&raw).unwrap();

        let loaded = UnreadCheckpoints::load(&store).unwrap();
        assert_eq!(loaded.0.len(), MAX_UNREAD_CHECKPOINTS);
        assert_eq!(loaded.0.iter().filter(|entry| entry.mc_seqno == 5).count(), 1);
        // checkpoint 5 with its latest failure, and otherwise the latest ones
        assert_eq!(loaded.find(&checkpoint(5)).unwrap().failed_at, T + 900);
        assert_eq!(loaded.0[0].mc_seqno, 1_000 + 300 - (MAX_UNREAD_CHECKPOINTS as u32 - 1));
        assert!(loaded.0.windows(2).all(|pair| pair[0].failed_at <= pair[1].failed_at));
        // the next write stores it that way
        read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(9), T + 1_000).await);
        assert_eq!(unread_checkpoints(&store).len(), MAX_UNREAD_CHECKPOINTS);
        assert_eq!(unread_checkpoints(&store).last(), Some(&9));

        // a row that does not parse is no memory at all, and never a verdict
        store.set_dns_zone_unread_checkpoints_json("{\"not\": \"a list\"}").unwrap();
        assert!(UnreadCheckpoints::load(&store).unwrap().0.is_empty());
        assert!(held_back(&store, &checkpoint(5), T + 900).unwrap().is_none());
    }

    #[tokio::test]
    async fn the_published_zone_is_evaluated_whatever_item_reads_ran_into() {
        let (store, scripted, chain) = scripted();
        // the state of blocks up to 7 is gone for good; later blocks read fine
        *scripted.unreadable_through.lock().unwrap() = 7;
        store.publish_through_for_tests(8).unwrap();
        let published = store.canonical_state().unwrap().unwrap();

        // an Item observed at 7 fails its read just before the published zone
        // is evaluated, as the queue is drained first in an indexer pass
        let now = common::time_format::now();
        read_failure(zone_for_item_at_time(&chain, &store, &checkpoint(7), now).await);
        refresh_published(&chain, &store).await.unwrap();
        let status = stored_status(&store).unwrap().expect("the published zone");
        assert_eq!((status.state.as_str(), status.mc_seqno), (STATE_RESOLVED, 8));
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 8]);
        // the failure at 7 is still what Items observed at 7 wait on
        assert!(held_back(&store, &checkpoint(7), now).unwrap().is_some());

        // An Item observed at the published checkpoint needs no read: it is
        // judged by the fact already known, even if a read for an Item failed
        // there before the published zone was evaluated.
        let mut unread = UnreadCheckpoints::load(&store).unwrap();
        unread.record(&published, "an earlier failure", now);
        unread.save(&store).unwrap();
        assert!(held_back(&store, &published, now).unwrap().is_none());
        let reused = zone_for_item_at_time(&chain, &store, &published, now).await.unwrap();
        assert_eq!(reused, status);
        // a known fact is not evaluated again, pass after pass
        refresh_published(&chain, &store).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 8]);
        // until the published checkpoint moves: a fact about 8 says nothing of 9
        store.publish_through_for_tests(9).unwrap();
        refresh_published(&chain, &store).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 8, 9]);
        assert_eq!(stored_status(&store).unwrap().unwrap().mc_seqno, 9);
    }

    #[tokio::test]
    async fn a_failed_read_of_the_published_zone_is_retried_and_holds_no_item_back() {
        let (store, scripted, chain) = scripted();
        store.publish_through_for_tests(8).unwrap();
        let published = store.canonical_state().unwrap().unwrap();
        *scripted.param.lock().unwrap() = RootParam::Unreadable;
        refresh_published(&chain, &store).await.unwrap();
        assert_unavailable(&stored_status(&store).unwrap().unwrap(), CODE_READ_FAILED);
        // no Item is made to wait by it, not even one at that checkpoint
        let now = common::time_format::now();
        assert!(held_back(&store, &checkpoint(7), now).unwrap().is_none());
        assert!(held_back(&store, &published, now).unwrap().is_none());
        assert!(unread_checkpoints(&store).is_empty());
        // one evaluation per pass, until it is a fact
        refresh_published(&chain, &store).await.unwrap();
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x11)));
        refresh_published(&chain, &store).await.unwrap();
        refresh_published(&chain, &store).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![8, 8, 8]);
        assert_eq!(stored_status(&store).unwrap().unwrap().state, STATE_RESOLVED);
    }

    #[tokio::test]
    async fn an_unchanged_zone_is_not_a_transition_and_a_changed_one_is() {
        let (store, scripted, chain) = scripted();
        let at = |seqno: u32| {
            let (store, chain) = (&store, &chain);
            async move { zone_for_item(chain, store, &checkpoint(seqno)).await.unwrap() }
        };
        *scripted.param.lock().unwrap() = RootParam::Absent;
        let first = at(7).await;
        assert!(first.is_transition_from(None), "the first evaluation is reported");
        // the same absence at the next block is nothing new
        let next = at(8).await;
        assert!(!next.is_transition_from(Some(&first)));

        // another reason, the zone resolving, and the root or Collection moving are
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x11)));
        *scripted.root_state.lock().unwrap() = AccountState::Uninitialized;
        let undeployed = at(9).await;
        assert!(undeployed.is_transition_from(Some(&next)));
        // the same root, still unavailable, but for another reason
        *scripted.root_state.lock().unwrap() = AccountState::Active;
        *scripted.answer.lock().unwrap() =
            RootAnswer::Stack(vec![number("0"), StackEntry::Tvm_StackEntryUnsupported]);
        let unanswered = at(10).await;
        assert_eq!(unanswered.root, undeployed.root);
        assert!(unanswered.is_transition_from(Some(&undeployed)));
        *scripted.answer.lock().unwrap() = delegation(&address(0, 0x5a));
        let resolved = at(14).await;
        assert!(resolved.is_transition_from(Some(&unanswered)));
        let same = at(15).await;
        assert!(!same.is_transition_from(Some(&resolved)));
        *scripted.answer.lock().unwrap() = delegation(&address(0, 0x6b));
        let moved = at(16).await;
        assert!(moved.is_transition_from(Some(&same)));
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x22)));
        let other_root = at(17).await;
        assert!(other_root.is_transition_from(Some(&moved)));
    }
}
