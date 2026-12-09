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
/// checkpoint, so it is read again, but not before [`READ_RETRY_SECS`] passed.
pub const CODE_READ_FAILED: &str = "dns_zone_read_failed";

/// How long after a zone read failed for a Domain Item no further zone read is
/// attempted for any Item, at any checkpoint. Every queued Item waits on the
/// same root, so without this a root that cannot be read (an unreachable
/// endpoint, or a root whose resolver throws, which arrives as the same error)
/// would be asked again for every Item on every pass. With it, Items cost one
/// failed evaluation per interval however many are waiting.
///
/// The wait is for Items only. The zone at the published checkpoint is
/// evaluated on its own, once per indexer pass, and is neither held back by a
/// failure at an older checkpoint nor able to hold Items back.
///
/// Which Item makes the next read once the wait is over is decided by
/// [`ItemTurns`], not by the order Items happen to be visited in.
pub const READ_RETRY_SECS: u64 = 30;

/// How many addresses can stand in line for the next zone read. An Item that
/// waits while the line is full is not added, and joins once there is room.
const MAX_WAITING_ITEMS: usize = 256;

/// The order in which Domain Items get to read the zone after a zone read
/// failed for one of them.
///
/// A failed read holds every Item back, and the Item that reads next decides
/// whether the wait starts again. If that were simply the first Item visited,
/// an Item whose checkpoint cannot be read and which is visited first every
/// pass would keep every other Item waiting for good, including one whose own
/// checkpoint reads fine. So the next read is given out in turns:
///
/// - an Item that is made to wait joins the back of the line, once;
/// - an Item whose own read failed goes to the back of the line;
/// - every pass over the refresh queue starts with the address at the front
///   of the line, which then leaves the line unless it was made to wait;
/// - while the last Item read is a failure, only the address whose turn it is
///   may read; with nobody in line there are no turns and anyone may.
///
/// An Item therefore reads after at most as many turns as there were
/// addresses ahead of it when it first waited. What happens to other
/// addresses meanwhile (new transactions, replaced queued heights, retry
/// counts) cannot move it back.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ItemTurns {
    /// The address visited first in the pass under way.
    turn: Option<String>,
    waiting: std::collections::VecDeque<String>,
}

impl ItemTurns {
    fn load(store: &IndexerStore) -> anyhow::Result<Self> {
        let Some(raw) = store.dns_zone_item_turns_json()? else {
            return Ok(Self::default());
        };
        match serde_json::from_str(&raw) {
            Ok(turns) => Ok(turns),
            Err(error) => {
                // Losing the line costs Items their place in it, nothing else.
                tracing::warn!(target: "indexer", %error, "stored .tos zone turns are unreadable");
                Ok(Self::default())
            }
        }
    }

    fn save(&self, store: &IndexerStore) -> anyhow::Result<()> {
        store.set_dns_zone_item_turns_json(&serde_json::to_string(self)?)
    }

    /// Whether `address` may make the read that follows a failed one.
    fn may_read(&self, address: &str) -> bool {
        match &self.turn {
            Some(turn) => turn == address,
            None => self.waiting.is_empty(),
        }
    }

    fn remove(&mut self, address: &str) {
        self.waiting.retain(|waiting| waiting != address);
        if self.turn.as_deref() == Some(address) {
            self.turn = None;
        }
    }
}

/// Starts a pass over the refresh queue: gives the turn to the first address
/// in line that `is_queued` and returns it, to be visited before any other.
/// Addresses in front of it that are no longer queued leave the line.
pub(super) fn begin_item_turn(
    store: &IndexerStore,
    is_queued: impl Fn(&str) -> anyhow::Result<bool>,
) -> anyhow::Result<Option<String>> {
    let mut turns = ItemTurns::load(store)?;
    let before = turns.clone();
    // A pass that ended in an error left its turn open: it is taken again.
    if let Some(interrupted) = turns.turn.take() {
        turns.waiting.push_front(interrupted);
    }
    while let Some(front) = turns.waiting.pop_front() {
        if is_queued(&front)? {
            turns.turn = Some(front);
            break;
        }
    }
    if turns != before {
        turns.save(store)?;
    }
    Ok(turns.turn)
}

/// Ends the turn [`begin_item_turn`] gave out. An address that was made to
/// wait in its turn is back at the front of the line by now, and one whose
/// read failed is at the back; any other outcome leaves it out of the line.
pub(super) fn end_item_turn(store: &IndexerStore) -> anyhow::Result<()> {
    let mut turns = ItemTurns::load(store)?;
    if turns.turn.take().is_some() {
        turns.save(store)?;
    }
    Ok(())
}

/// Records that the observation of the Item at `address` ended in `failure`.
pub(super) fn item_did_not_read(
    store: &IndexerStore,
    address: &str,
    failure: &ZoneReadFailed,
) -> anyhow::Result<()> {
    let mut turns = ItemTurns::load(store)?;
    let before = turns.clone();
    if !failure.waited {
        // It had its read: every address already in line goes before it.
        turns.remove(address);
        turns.waiting.push_back(address.to_owned());
    } else if turns.turn.as_deref() == Some(address) {
        // Made to wait in its own turn: it keeps its place.
        turns.turn = None;
        turns.waiting.push_front(address.to_owned());
    } else if !turns.waiting.iter().any(|waiting| waiting == address)
        && turns.waiting.len() < MAX_WAITING_ITEMS
    {
        turns.waiting.push_back(address.to_owned());
    }
    if turns != before {
        turns.save(store)?;
    }
    Ok(())
}

/// The zone could not be read. Unlike an unavailable zone this is not a fact
/// about the chain: the observation that hit it must be kept and made again.
#[derive(Debug)]
pub struct ZoneReadFailed {
    pub reason: String,
    /// The read was not attempted: an earlier failure is being waited out, or
    /// it is another Item's turn to read. The observation did not fail
    /// itself; it only waited.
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

    /// Whether this is a failed read recent enough that no zone read is made
    /// yet. A clock that moved backwards ends the wait rather than extend it.
    fn holds_back_reads(&self, now: u64) -> bool {
        !self.is_definitive()
            && now.checked_sub(self.evaluated_at).is_some_and(|age| age < READ_RETRY_SECS)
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

/// The last zone evaluation made for a Domain Item.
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

/// Why the Item at `address` may not read the zone now, if it may not: the
/// last Item read failed and is either still being waited out or followed by
/// another address's turn.
fn kept_from_reading(
    store: &IndexerStore,
    address: &str,
    last: Option<&DnsZoneStatus>,
    now: u64,
) -> anyhow::Result<Option<ZoneReadFailed>> {
    let Some(failed) = last.filter(|status| !status.is_definitive()) else {
        return Ok(None);
    };
    if failed.holds_back_reads(now) || !ItemTurns::load(store)?.may_read(address) {
        return Ok(Some(ZoneReadFailed {
            reason: failed.reason.clone().unwrap_or_default(),
            waited: true,
        }));
    }
    Ok(None)
}

/// The failed read that currently keeps the Item at `address`, observed at
/// `checkpoint`, from the zone read it needs, if there is one. Lets an
/// observation skip its own reads when the zone would not be read for it
/// anyway. An Item whose zone is already known for its checkpoint needs no
/// read and is not held back.
pub(super) fn held_back(
    store: &IndexerStore,
    address: &str,
    checkpoint: &MasterchainCheckpoint,
    now: u64,
) -> anyhow::Result<Option<ZoneReadFailed>> {
    let known = |status: &DnsZoneStatus| status.is_at(checkpoint) && status.is_definitive();
    if stored_status(store)?.is_some_and(|status| known(&status)) {
        return Ok(None);
    }
    kept_from_reading(store, address, stored_item_status(store)?.as_ref(), now)
}

/// The `.tos` zone the Domain Item at `address`, observed at `checkpoint`, is
/// judged by: a fact about exactly that checkpoint. `Err` carries
/// [`ZoneReadFailed`] when there is no such fact, because the read failed or
/// the Item has to wait for it.
pub(super) async fn zone_for_item(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    address: &str,
    checkpoint: &MasterchainCheckpoint,
) -> anyhow::Result<DnsZoneStatus> {
    let now = common::time_format::now();
    zone_for_item_at_time(chain_provider, store, address, checkpoint, now).await
}

async fn zone_for_item_at_time(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    address: &str,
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
    // The stored failure stays as it is: its time is what ends the wait.
    if let Some(waiting) = kept_from_reading(store, address, previous.as_ref(), now)? {
        return Err(waiting.into());
    }
    let status = evaluate(chain_provider.as_ref(), checkpoint, now).await;
    log_evaluation(&status, previous.as_ref(), "item");
    store.set_dns_zone_item_status_json(&serde_json::to_string(&status)?)?;
    if status.is_definitive() {
        Ok(status)
    } else {
        Err(ZoneReadFailed { reason: status.reason.unwrap_or_default(), waited: false }.into())
    }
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

    /// Ends the wait after a failed zone read, as the passing of
    /// [`super::READ_RETRY_SECS`] would.
    pub(crate) fn end_read_wait(store: &super::IndexerStore) {
        let mut status = super::stored_item_status(store).unwrap().expect("a stored zone status");
        status.evaluated_at = 0;
        store.set_dns_zone_item_status_json(&serde_json::to_string(&status).unwrap()).unwrap();
    }

    /// The addresses in line for the next zone read, front first.
    pub(crate) fn waiting_line(store: &super::IndexerStore) -> Vec<String> {
        super::ItemTurns::load(store).unwrap().waiting.into_iter().collect()
    }

    /// The last zone evaluation made for a Domain Item.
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
    const ITEM: &str = "item";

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
            read_failure(zone_for_item_at_time(&chain, &store, ITEM, &checkpoint(7), T).await);
        assert!(!waited, "this observation made the read that failed");
        assert!(reason.contains("endpoint unreachable"), "{reason}");
        assert_unavailable(&item_status(&store).unwrap(), CODE_READ_FAILED);
        // a failed read says nothing about the checkpoint: it is read again,
        // once the retry interval has passed
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x11)));
        let resolved =
            zone_for_item_at_time(&chain, &store, ITEM, &checkpoint(7), T + READ_RETRY_SECS)
                .await
                .unwrap();
        assert_eq!(resolved.state, STATE_RESOLVED);
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7]);

        // the same checkpoint is answered from the stored fact
        zone_for_item(&chain, &store, ITEM, &checkpoint(7)).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7]);

        // another checkpoint is another question: the root may have moved
        let moved = address(0, 0x6b);
        *scripted.answer.lock().unwrap() = delegation(&moved);
        let next = zone_for_item(&chain, &store, ITEM, &checkpoint(8)).await.unwrap();
        assert_eq!(next.mc_seqno, 8);
        assert_eq!(next.canonical_collection().unwrap(), moved.to_string());
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8]);

        // same height, another block: not the stored checkpoint
        let mut fork = checkpoint(8);
        fork.root_hash = "ef".repeat(32);
        zone_for_item(&chain, &store, ITEM, &fork).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8, 8]);

        // an unavailable zone is a fact too: returned, stored and reused
        *scripted.param.lock().unwrap() = RootParam::Absent;
        for _ in 0..2 {
            let absent = zone_for_item(&chain, &store, ITEM, &checkpoint(9)).await.unwrap();
            assert_unavailable(&absent, CODE_ROOT_NOT_CONFIGURED);
        }
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8, 8, 9]);
        // none of this is the status the indexer reports
        assert_eq!(stored_status(&store).unwrap(), None);
    }

    #[tokio::test]
    async fn a_failed_read_holds_back_item_reads_for_the_retry_interval() {
        let (store, scripted, chain) = scripted();
        *scripted.answer.lock().unwrap() = RootAnswer::Unreadable;
        read_failure(zone_for_item_at_time(&chain, &store, ITEM, &checkpoint(7), T).await);
        assert!(
            held_back(&store, ITEM, &checkpoint(7), T).unwrap().is_some_and(|held| held.waited)
        );

        // the root is working again, but within the interval nothing is read:
        // not for the same checkpoint and not for any other
        *scripted.answer.lock().unwrap() = delegation(&address(0, 0x5a));
        for (seqno, now) in [(7, T), (8, T + 1), (9, T + READ_RETRY_SECS - 1)] {
            assert!(held_back(&store, ITEM, &checkpoint(seqno), now).unwrap().is_some());
            let (waited, reason) = read_failure(
                zone_for_item_at_time(&chain, &store, ITEM, &checkpoint(seqno), now).await,
            );
            assert!(waited, "no read was made for this observation");
            assert!(reason.contains("endpoint unreachable"), "{reason}");
        }
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7]);
        // waiting did not restart the interval
        assert_eq!(item_status(&store).unwrap().evaluated_at, T);

        // at the end of the interval the zone is read again
        assert!(held_back(&store, ITEM, &checkpoint(9), T + READ_RETRY_SECS).unwrap().is_none());
        let read = zone_for_item_at_time(&chain, &store, ITEM, &checkpoint(9), T + READ_RETRY_SECS)
            .await
            .unwrap();
        assert_eq!(read.state, STATE_RESOLVED);
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 9]);
        // a fact never holds reads back, and neither does a clock set back
        assert!(held_back(&store, ITEM, &checkpoint(10), T + READ_RETRY_SECS).unwrap().is_none());
        *scripted.answer.lock().unwrap() = RootAnswer::Unreadable;
        read_failure(zone_for_item_at_time(&chain, &store, ITEM, &checkpoint(10), T + 100).await);
        assert!(held_back(&store, ITEM, &checkpoint(10), T + 99).unwrap().is_none());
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
        read_failure(zone_for_item_at_time(&chain, &store, ITEM, &checkpoint(7), now).await);
        assert!(held_back(&store, ITEM, &checkpoint(8), now).unwrap().is_some());
        refresh_published(&chain, &store).await.unwrap();
        let status = stored_status(&store).unwrap().expect("the published zone");
        assert_eq!((status.state.as_str(), status.mc_seqno), (STATE_RESOLVED, 8));
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 8]);
        // the failure at 7 is still what Items at other checkpoints wait on
        assert_unavailable(&item_status(&store).unwrap(), CODE_READ_FAILED);
        assert!(held_back(&store, ITEM, &checkpoint(6), now).unwrap().is_some());

        // an Item observed at the published checkpoint needs no read: it is
        // not held back, and is judged by the fact already known
        assert!(held_back(&store, ITEM, &published, now).unwrap().is_none());
        let reused = zone_for_item_at_time(&chain, &store, ITEM, &published, now).await.unwrap();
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
        *scripted.param.lock().unwrap() = RootParam::Unreadable;
        refresh_published(&chain, &store).await.unwrap();
        assert_unavailable(&stored_status(&store).unwrap().unwrap(), CODE_READ_FAILED);
        // an Item at another checkpoint is not made to wait by it
        let now = common::time_format::now();
        assert!(held_back(&store, ITEM, &checkpoint(7), now).unwrap().is_none());
        assert!(item_status(&store).is_none());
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
            async move { zone_for_item(chain, store, ITEM, &checkpoint(seqno)).await.unwrap() }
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

    /// A failed read for `address` at `now`.
    async fn fails(chain: &Arc<dyn ChainProvider>, store: &IndexerStore, address: &str, now: u64) {
        let outcome = zone_for_item_at_time(chain, store, address, &checkpoint(7), now).await;
        let (waited, _) = read_failure(outcome);
        assert!(!waited, "{address} was expected to read");
        let failure = ZoneReadFailed { reason: String::new(), waited: false };
        item_did_not_read(store, address, &failure).unwrap();
    }

    /// `address` is kept from reading at `now`, and takes its place in line.
    async fn waits(chain: &Arc<dyn ChainProvider>, store: &IndexerStore, address: &str, now: u64) {
        assert!(held_back(store, address, &checkpoint(7), now).unwrap().is_some());
        let outcome = zone_for_item_at_time(chain, store, address, &checkpoint(7), now).await;
        let (waited, _) = read_failure(outcome);
        assert!(waited, "{address} was expected to wait");
        let failure = ZoneReadFailed { reason: String::new(), waited: true };
        item_did_not_read(store, address, &failure).unwrap();
    }

    fn line(store: &IndexerStore) -> Vec<String> {
        waiting_line(store)
    }

    #[tokio::test]
    async fn the_read_after_a_failure_goes_to_whoever_has_waited_longest() {
        let (store, scripted, chain) = scripted();
        *scripted.unreadable_from.lock().unwrap() = 0;
        let all_queued = |_: &str| Ok(true);

        // "a" reads and fails; "b" and "c" are made to wait, in that order
        fails(&chain, &store, "a", T).await;
        waits(&chain, &store, "b", T + 1).await;
        waits(&chain, &store, "c", T + 2).await;
        waits(&chain, &store, "b", T + 3).await;
        assert_eq!(line(&store), ["a", "b", "c"]);

        // The wait is over, but with a line nobody reads outside a turn: an
        // address visited earlier does not get in first, front or not.
        let mut now = T + READ_RETRY_SECS;
        waits(&chain, &store, "c", now).await;
        waits(&chain, &store, "new", now).await;
        waits(&chain, &store, "a", now).await;
        assert_eq!(line(&store), ["a", "b", "c", "new"]);
        assert_eq!(scripted.param_reads.lock().unwrap().len(), 1);

        // Turn after turn the front reads, fails and goes to the back, while
        // everyone else waits whatever order they are visited in.
        for (turn, expected) in ["a", "b", "c", "new", "a"].into_iter().enumerate() {
            assert_eq!(begin_item_turn(&store, all_queued).unwrap().as_deref(), Some(expected));
            for other in ["new", "c", "b", "a"].into_iter().filter(|other| *other != expected) {
                waits(&chain, &store, other, now).await;
            }
            fails(&chain, &store, expected, now).await;
            end_item_turn(&store).unwrap();
            assert_eq!(scripted.param_reads.lock().unwrap().len(), turn + 2);
            assert_eq!(line(&store).last().map(String::as_str), Some(expected));
            assert_eq!(line(&store).len(), 4);
            now += READ_RETRY_SECS;
        }
    }

    #[tokio::test]
    async fn a_turn_is_kept_while_waiting_and_given_up_otherwise() {
        let (store, scripted, chain) = scripted();
        *scripted.unreadable_from.lock().unwrap() = 0;
        fails(&chain, &store, "a", T).await;
        waits(&chain, &store, "b", T).await;
        waits(&chain, &store, "c", T).await;
        waits(&chain, &store, "d", T).await;
        waits(&chain, &store, "e", T).await;
        assert_eq!(line(&store), ["a", "b", "c", "d", "e"]);

        // "a" is no longer queued: it leaves the line and the turn is "b"'s
        let without_a = |address: &str| Ok(address != "a");
        assert_eq!(begin_item_turn(&store, without_a).unwrap().as_deref(), Some("b"));
        // the failure is still being waited out: "b" waits and keeps its place
        waits(&chain, &store, "b", T + 1).await;
        end_item_turn(&store).unwrap();
        assert_eq!(line(&store), ["b", "c", "d", "e"]);

        // a pass that ended in an error left the turn open: "b" has it again
        assert_eq!(begin_item_turn(&store, without_a).unwrap().as_deref(), Some("b"));
        assert_eq!(begin_item_turn(&store, without_a).unwrap().as_deref(), Some("b"));
        // during a turn nobody else reads, even after the wait
        waits(&chain, &store, "c", T + READ_RETRY_SECS).await;
        // "b" ends its turn without needing the zone at all: it leaves the line
        end_item_turn(&store).unwrap();
        assert_eq!(line(&store), ["c", "d", "e"]);

        // "c" reads and succeeds: the failure is over and anyone may read
        *scripted.unreadable_from.lock().unwrap() = 8;
        assert_eq!(begin_item_turn(&store, without_a).unwrap().as_deref(), Some("c"));
        zone_for_item_at_time(&chain, &store, "c", &checkpoint(7), T + READ_RETRY_SECS)
            .await
            .unwrap();
        end_item_turn(&store).unwrap();
        assert!(held_back(&store, "z", &checkpoint(9), T + READ_RETRY_SECS).unwrap().is_none());
        // "d", still in line from before, reads at a checkpoint that fails:
        // it moves to the back instead of standing in line twice
        let outcome =
            zone_for_item_at_time(&chain, &store, "d", &checkpoint(8), T + READ_RETRY_SECS).await;
        item_did_not_read(
            &store,
            "d",
            &ZoneReadFailed { reason: read_failure(outcome).1, waited: false },
        )
        .unwrap();
        assert_eq!(line(&store), ["e", "d"]);
        // nobody queued is left in line: no turn
        assert_eq!(begin_item_turn(&store, |_| Ok(false)).unwrap(), None);
        assert!(line(&store).is_empty());
    }

    #[tokio::test]
    async fn the_line_is_bounded() {
        let (store, scripted, chain) = scripted();
        *scripted.unreadable_from.lock().unwrap() = 0;
        fails(&chain, &store, "first", T).await;
        for n in 1..MAX_WAITING_ITEMS + 10 {
            waits(&chain, &store, &format!("item{n}"), T).await;
        }
        let waiting = line(&store);
        assert_eq!(waiting.len(), MAX_WAITING_ITEMS);
        assert_eq!(waiting[0], "first");
        assert_eq!(waiting[MAX_WAITING_ITEMS - 1], format!("item{}", MAX_WAITING_ITEMS - 1));
        // an address whose own read failed goes to the back even so
        let failure = ZoneReadFailed { reason: String::new(), waited: false };
        item_did_not_read(&store, "late", &failure).unwrap();
        assert_eq!(line(&store).last().map(String::as_str), Some("late"));
    }
}
