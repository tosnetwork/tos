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

/// How long after a failed zone read no further zone read is attempted, for
/// any checkpoint. Every queued Domain Item waits on the same root, so without
/// this a root that cannot be read (an unreachable endpoint, or a root whose
/// resolver throws, which arrives as the same error) would be asked again for
/// every Item on every pass. With it, a failing root costs one evaluation per
/// interval however many Items are waiting.
pub const READ_RETRY_SECS: u64 = 30;

/// The zone could not be read. Unlike an unavailable zone this is not a fact
/// about the chain: the observation that hit it must be kept and made again.
#[derive(Debug)]
pub struct ZoneReadFailed(pub String);

impl std::fmt::Display for ZoneReadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the `.tos` zone could not be read ({CODE_READ_FAILED}): {}", self.0)
    }
}

impl std::error::Error for ZoneReadFailed {}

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

    /// `Err(ZoneReadFailed)` when the zone could not be read, so the caller
    /// keeps its observation for another attempt.
    pub fn require_read(&self) -> Result<(), ZoneReadFailed> {
        if self.is_definitive() {
            Ok(())
        } else {
            Err(ZoneReadFailed(self.reason.clone().unwrap_or_default()))
        }
    }

    /// The Collection every `.tos` Domain Item must belong to, or the reason
    /// there is none. A status never yields a Collection unless it resolved.
    pub fn canonical_collection(&self) -> anyhow::Result<&str> {
        match (self.state.as_str(), self.collection.as_deref()) {
            (STATE_RESOLVED, Some(collection)) => Ok(collection),
            _ => anyhow::bail!(
                "the `.tos` zone is unavailable at masterchain seqno {} ({}): {}",
                self.mc_seqno,
                self.code.as_deref().unwrap_or("unknown"),
                self.reason.as_deref().unwrap_or("no reason recorded"),
            ),
        }
    }
}

/// The last evaluation kept in the store, if it is readable.
pub fn stored_status(store: &IndexerStore) -> anyhow::Result<Option<DnsZoneStatus>> {
    let Some(raw) = store.dns_zone_status_json()? else {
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

/// The `.tos` zone at `checkpoint`: the stored outcome when it is a fact about
/// this exact checkpoint, otherwise a fresh evaluation, which is then stored.
pub(super) async fn zone_at(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    checkpoint: &MasterchainCheckpoint,
) -> anyhow::Result<DnsZoneStatus> {
    zone_at_time(chain_provider, store, checkpoint, common::time_format::now()).await
}

/// The failed read that currently holds back zone reads, if there is one.
/// Lets a caller skip its own reads when the zone would not be read anyway.
pub(super) fn held_back(store: &IndexerStore, now: u64) -> anyhow::Result<Option<ZoneReadFailed>> {
    Ok(stored_status(store)?
        .filter(|status| status.holds_back_reads(now))
        .map(|status| ZoneReadFailed(status.reason.unwrap_or_default())))
}

async fn zone_at_time(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
    checkpoint: &MasterchainCheckpoint,
    now: u64,
) -> anyhow::Result<DnsZoneStatus> {
    let previous = stored_status(store)?;
    if let Some(status) = previous.clone() {
        if status.is_at(checkpoint) && status.is_definitive() {
            return Ok(status);
        }
        if status.holds_back_reads(now) {
            // The stored failure stands for this checkpoint too, and stays as
            // it is: its time is what ends the wait.
            return Ok(DnsZoneStatus::unavailable(
                checkpoint,
                CODE_READ_FAILED,
                status.reason.unwrap_or_default(),
                status.root,
                status.evaluated_at,
            ));
        }
    }
    let status = evaluate(chain_provider.as_ref(), checkpoint, now).await;
    // The status object is rewritten at every evaluation; the log line is for
    // changes only.
    if !status.is_transition_from(previous.as_ref()) {
        tracing::debug!(
            target: "indexer",
            mc_seqno = status.mc_seqno,
            state = status.state.as_str(),
            code = status.code.as_deref().unwrap_or(""),
            "the .tos zone is unchanged",
        );
    } else if status.state == STATE_RESOLVED {
        tracing::info!(
            target: "indexer",
            mc_seqno = status.mc_seqno,
            root = status.root.as_deref().unwrap_or(""),
            collection = status.collection.as_deref().unwrap_or(""),
            "the .tos zone resolved; domains of this Collection are indexed",
        );
    } else {
        tracing::warn!(
            target: "indexer",
            mc_seqno = status.mc_seqno,
            code = status.code.as_deref().unwrap_or("unknown"),
            reason = status.reason.as_deref().unwrap_or(""),
            "the .tos zone is unavailable; no domain is indexed",
        );
    }
    store.set_dns_zone_status_json(&serde_json::to_string(&status)?)?;
    Ok(status)
}

/// Evaluates the zone at the published checkpoint so the status is current
/// even when no Domain Item was touched. Nothing is published yet: nothing
/// to evaluate.
pub(super) async fn refresh_published(
    chain_provider: &Arc<dyn ChainProvider>,
    store: &IndexerStore,
) -> anyhow::Result<()> {
    let Some(checkpoint) = store.canonical_state()? else {
        return Ok(());
    };
    zone_at(chain_provider, store, &checkpoint).await.map(|_| ())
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
    }

    /// Ends the wait after a failed zone read, as the passing of
    /// [`super::READ_RETRY_SECS`] would.
    pub(crate) fn end_read_wait(store: &super::IndexerStore) {
        let mut status = super::stored_status(store).unwrap().expect("a stored zone status");
        status.evaluated_at = 0;
        store.set_dns_zone_status_json(&serde_json::to_string(&status).unwrap()).unwrap();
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
            Ok(serde_json::from_value(serde_json::json!({
                "@type": "raw.fullAccountState",
                "balance": "1",
                "code": code.map(|c| base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD, c)),
                "last_transaction_id": {"@type": "internal.transactionId", "lt": "0", "hash": ""},
                "block_id": {
                    "@type": "ton.blockIdExt", "workchain": -1,
                    "shard": i64::MIN.to_string(), "seqno": checkpoint.seqno,
                    "root_hash": "", "file_hash": ""
                },
                "sync_utime": 0,
                "state": state,
            }))?)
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
        async fn get_address_info(&self, _address: &MsgAddressInt) -> anyhow::Result<AddressInfo> {
            anyhow::bail!("not exercised")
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

    async fn evaluated(chain: ZoneChain, seqno: u32) -> (DnsZoneStatus, IndexerStore) {
        let store = IndexerStore::open_in_memory().unwrap();
        let chain: Arc<dyn ChainProvider> = Arc::new(chain);
        let status = zone_at(&chain, &store, &checkpoint(seqno)).await.unwrap();
        (status, store)
    }

    fn assert_unavailable(status: &DnsZoneStatus, code: &str) {
        assert_eq!(status.state, STATE_UNAVAILABLE);
        assert_eq!(status.code.as_deref(), Some(code));
        assert_eq!(status.collection, None);
        assert!(status.canonical_collection().is_err(), "an unavailable zone names no Collection");
    }

    #[tokio::test]
    async fn the_collection_is_the_one_the_root_delegates_to() {
        let (root, collection) = (address(-1, 0x11), address(0, 0x5a));
        let (status, store) = evaluated(ZoneChain::delegating(&root, &collection), 7).await;
        assert_eq!(status.state, STATE_RESOLVED);
        assert_eq!(status.canonical_collection().unwrap(), collection.to_string());
        assert_eq!(status.root.as_deref(), Some(root.to_string().as_str()));
        assert_eq!(stored_status(&store).unwrap(), Some(status));
    }

    #[tokio::test]
    async fn an_absent_root_parameter_leaves_the_zone_unavailable() {
        let chain = ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a));
        *chain.param.lock().unwrap() = RootParam::Absent;
        let (status, store) = evaluated(chain, 7).await;
        assert_unavailable(&status, CODE_ROOT_NOT_CONFIGURED);
        // the reason is visible to whoever reads the indexer status
        assert_eq!(stored_status(&store).unwrap(), Some(status));
    }

    #[tokio::test]
    async fn a_malformed_root_parameter_leaves_the_zone_unavailable() {
        let chain = ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a));
        let mut short = BuilderData::new();
        short.append_raw(&[0x11; 31], 248).unwrap();
        *chain.param.lock().unwrap() = RootParam::Value(short.into_cell().unwrap());
        assert_unavailable(&evaluated(chain, 7).await.0, CODE_ROOT_CONFIG_INVALID);
    }

    #[tokio::test]
    async fn an_undeployed_root_leaves_the_zone_unavailable() {
        let chain = ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a));
        *chain.root_state.lock().unwrap() = AccountState::Uninitialized;
        assert_unavailable(&evaluated(chain, 7).await.0, CODE_ROOT_NOT_DEPLOYED);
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
            assert_unavailable(&evaluated(chain, 7).await.0, CODE_ROOT_ANSWER_INVALID);
        }
    }

    #[tokio::test]
    async fn a_fact_is_reused_for_its_checkpoint_and_a_failed_read_is_not() {
        let store = IndexerStore::open_in_memory().unwrap();
        let scripted = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a)));
        let chain: Arc<dyn ChainProvider> = scripted.clone();

        const T: u64 = 1_800_000_000;
        *scripted.param.lock().unwrap() = RootParam::Unreadable;
        let failed = zone_at_time(&chain, &store, &checkpoint(7), T).await.unwrap();
        assert_unavailable(&failed, CODE_READ_FAILED);
        assert!(failed.require_read().is_err());
        // a failed read says nothing about the checkpoint: it is read again,
        // once the retry interval has passed
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x11)));
        let resolved =
            zone_at_time(&chain, &store, &checkpoint(7), T + READ_RETRY_SECS).await.unwrap();
        assert_eq!(resolved.state, STATE_RESOLVED);
        assert!(resolved.require_read().is_ok());
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7]);

        // the same checkpoint is answered from the stored fact
        zone_at(&chain, &store, &checkpoint(7)).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7]);

        // another checkpoint is another question: the root may have moved
        let moved = address(0, 0x6b);
        *scripted.answer.lock().unwrap() = delegation(&moved);
        let next = zone_at(&chain, &store, &checkpoint(8)).await.unwrap();
        assert_eq!(next.canonical_collection().unwrap(), moved.to_string());
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8]);

        // same height, another block: not the stored checkpoint
        let mut fork = checkpoint(8);
        fork.root_hash = "ef".repeat(32);
        zone_at(&chain, &store, &fork).await.unwrap();
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 7, 8, 8]);
    }

    #[tokio::test]
    async fn a_failed_read_holds_back_every_zone_read_for_the_retry_interval() {
        const T: u64 = 1_800_000_000;
        let store = IndexerStore::open_in_memory().unwrap();
        let scripted = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a)));
        let chain: Arc<dyn ChainProvider> = scripted.clone();
        *scripted.answer.lock().unwrap() = RootAnswer::Unreadable;
        zone_at_time(&chain, &store, &checkpoint(7), T).await.unwrap();
        assert!(held_back(&store, T).unwrap().is_some());

        // the root is working again, but within the interval nothing is read:
        // not for the same checkpoint and not for any other
        *scripted.answer.lock().unwrap() = delegation(&address(0, 0x5a));
        for (seqno, now) in [(7, T), (8, T + 1), (9, T + READ_RETRY_SECS - 1)] {
            let waiting = zone_at_time(&chain, &store, &checkpoint(seqno), now).await.unwrap();
            assert_unavailable(&waiting, CODE_READ_FAILED);
            assert_eq!(waiting.mc_seqno, seqno);
        }
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7]);
        // the waiting answers did not restart the interval
        assert_eq!(stored_status(&store).unwrap().unwrap().evaluated_at, T);

        // at the end of the interval the zone is read again
        assert!(held_back(&store, T + READ_RETRY_SECS).unwrap().is_none());
        let read = zone_at_time(&chain, &store, &checkpoint(9), T + READ_RETRY_SECS).await.unwrap();
        assert_eq!(read.state, STATE_RESOLVED);
        assert_eq!(*scripted.param_reads.lock().unwrap(), vec![7, 9]);
        // a fact never holds reads back, and neither does a clock set back
        assert!(held_back(&store, T + READ_RETRY_SECS).unwrap().is_none());
        *scripted.answer.lock().unwrap() = RootAnswer::Unreadable;
        zone_at_time(&chain, &store, &checkpoint(10), T + 100).await.unwrap();
        assert!(held_back(&store, T + 99).unwrap().is_none());
    }

    #[tokio::test]
    async fn an_unchanged_zone_is_not_a_transition_and_a_changed_one_is() {
        let store = IndexerStore::open_in_memory().unwrap();
        let scripted = Arc::new(ZoneChain::delegating(&address(-1, 0x11), &address(0, 0x5a)));
        let chain: Arc<dyn ChainProvider> = scripted.clone();
        *scripted.param.lock().unwrap() = RootParam::Absent;
        let first = zone_at(&chain, &store, &checkpoint(7)).await.unwrap();
        assert!(first.is_transition_from(None), "the first evaluation is reported");
        // the same absence at the next block is nothing new, yet the status moves on
        let next = zone_at(&chain, &store, &checkpoint(8)).await.unwrap();
        assert!(!next.is_transition_from(Some(&first)));
        assert_eq!(stored_status(&store).unwrap().unwrap().mc_seqno, 8);

        // another reason, the zone resolving, and the root or Collection moving are
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x11)));
        *scripted.root_state.lock().unwrap() = AccountState::Uninitialized;
        let undeployed = zone_at(&chain, &store, &checkpoint(9)).await.unwrap();
        assert!(undeployed.is_transition_from(Some(&next)));
        // the same root, still unavailable, but for another reason
        *scripted.root_state.lock().unwrap() = AccountState::Active;
        *scripted.answer.lock().unwrap() =
            RootAnswer::Stack(vec![number("0"), StackEntry::Tvm_StackEntryUnsupported]);
        let unanswered = zone_at(&chain, &store, &checkpoint(10)).await.unwrap();
        assert_eq!(unanswered.root, undeployed.root);
        assert!(unanswered.is_transition_from(Some(&undeployed)));
        *scripted.answer.lock().unwrap() = delegation(&address(0, 0x5a));
        let resolved = zone_at(&chain, &store, &checkpoint(14)).await.unwrap();
        assert!(resolved.is_transition_from(Some(&unanswered)));
        let same = zone_at(&chain, &store, &checkpoint(15)).await.unwrap();
        assert!(!same.is_transition_from(Some(&resolved)));
        *scripted.answer.lock().unwrap() = delegation(&address(0, 0x6b));
        let moved = zone_at(&chain, &store, &checkpoint(16)).await.unwrap();
        assert!(moved.is_transition_from(Some(&same)));
        *scripted.param.lock().unwrap() = RootParam::Value(root_param(&address(-1, 0x22)));
        let other_root = zone_at(&chain, &store, &checkpoint(17)).await.unwrap();
        assert!(other_root.is_transition_from(Some(&moved)));
    }
}
