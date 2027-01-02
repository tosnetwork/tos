#[cfg(unix)]
use std::{
    ffi::{CStr, CString},
    fs::OpenOptions,
    os::fd::{AsRawFd, FromRawFd},
};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

use anyhow::Context;
use chain_block::{
    Cell, Coins, Deserializable, Message, MsgAddressInt, SliceData, base64_decode, base64_encode,
    read_single_root_boc, write_boc,
};
use chain_rpc_client::v2::{
    client_json_rpc::{MAX_EXACT_BOC_BYTES, validate_exact_boc_before_broadcast},
    data_models::RelayNetworkDomainPin,
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::native_registry::{
    CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT, NATIVE_REGISTRY_PUBLIC_KEY_BYTES, controller_key_id,
    mldsa44_key_id_text, parse_mldsa44_key_id_text, parse_mldsa44_signature_text, verify_ml_dsa_44,
};

use crate::agent_account::{
    AGENT_ACCOUNT_MAX_ACTION_VALUE, AGENT_CANCEL_SEQNO_OPCODE,
    AGENT_CHECKED_CONTRACT_CALL_V2_FLAGS, AGENT_CHECKED_CONTRACT_CALL_V2_OPCODE,
    AGENT_DEPLOY_SEND_OPCODE, AGENT_NATIVE_SEND_OPCODE, AGENT_TASK_SEND_OPCODE,
};

const PREDICTION_CUSTODY_EFFECT_PROFILE_V1: &str = "tos.prediction.checked-call.v1";

/// A native send authorized through the account's ML-DSA-44 module. Its exact
/// artifact is the module submission, not an external message to the account.
pub const MLDSA44_NATIVE_SEND_ACTION_KIND: &str = "agent-mldsa44-native-send";

// How a file of the custody directory is opened. Other systems never get that
// far: `AgentAccountCustodyJournal::open` refuses there.
#[cfg(unix)]
const OPEN_READ: i32 = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[cfg(unix)]
const OPEN_NEW: i32 =
    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[cfg(unix)]
const OPEN_LOCK: i32 = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[cfg(not(unix))]
const OPEN_READ: i32 = 0;
#[cfg(not(unix))]
const OPEN_NEW: i32 = 1;
#[cfg(not(unix))]
const OPEN_LOCK: i32 = 2;

const SCHEMA: &str = "tos.agent-account.controller-journal.v3";
const JOURNAL_FILE: &str = "controller-actions.json";
const LOCK_FILE: &str = "controller-actions.lock";
const ECONOMIC_ACTION_TOMBSTONE_SCHEMA: &str = "tos.agent-account.economic-action-tombstone.v2";
const ECONOMIC_ACTION_TOMBSTONE_PREFIX: &str = "economic-action-";
const MAX_JOURNAL_BYTES: u64 = 32 << 20;
const MAX_ECONOMIC_ACTION_TOMBSTONE_BYTES: u64 = 2 << 20;
// This is an owner/custody-domain lifetime budget, not merely a hot-cache
// threshold. Each admitted identity reserves the complete per-file maximum so
// every exact retry and valid state transition retains space after admission.
const MAX_ECONOMIC_ACTION_TOMBSTONE_TOTAL_BYTES: u64 = 512 << 20;
// One private custody directory is the rollback-resistant replay domain for
// its owner. Permanent replay fences are never deleted merely to reclaim
// space, so admission must stop before an unbounded number can be created.
const MAX_ECONOMIC_ACTION_TOMBSTONES: usize = 65_536;
const MAX_CUSTODY_DIRECTORY_ENTRIES: usize = MAX_ECONOMIC_ACTION_TOMBSTONES + 64;
// Serialized bytes are the authoritative storage bound. This separate count
// prevents a hostile file full of tiny records from making validation
// unbounded without imposing a small global active-action cap across wallets.
const MAX_TOTAL_RECORDS: usize = 4096;
const MAX_RETAINED_RESOLVED_RECORDS: usize = 1024;
const MAX_EXACT_BOC_BASE64_BYTES: usize = MAX_EXACT_BOC_BYTES.div_ceil(3) * 4;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControllerActionStatus {
    Claimed,
    Signed,
    Broadcasting,
    Resolved,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerActionClaim {
    pub account: String,
    pub network_global_id: i32,
    /// Required for every economic/relay action. Legacy manual controller
    /// actions may omit it but are not production relay authorizations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_domain: Option<RelayNetworkDomainPin>,
    /// Lowercase 32-byte hex identifier from finalized Agent Account state.
    pub deployment_id: String,
    /// Monotonic controller-key generation from finalized Agent Account state.
    pub controller_epoch: u64,
    pub seqno: u32,
    pub target: String,
    pub value_atomic: u64,
    /// Exact outbound task body. Empty only for bodyless native sends and
    /// cancellations. It is independently verified from the signed BOC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    /// Exact StateInit cell carried by deploy-send. Other action kinds must
    /// leave this empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_init_hash: Option<String>,
    pub action_kind: String,
    pub idempotency_key: String,
    pub action_identity: String,
    pub valid_until: u32,
    /// The ML-DSA-44 module the action was submitted through, verified before
    /// signing. Present exactly for [`MLDSA44_NATIVE_SEND_ACTION_KIND`]; the
    /// resolver matches the account's inbound message against it, never
    /// against whatever module the account names later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_module: Option<String>,
}

/// The authenticated history boundary captured immediately before a
/// Prediction checked-call is signed.  It is custody data, rather than
/// caller-supplied resolver input: accepting a replacement boundary after a
/// crash could make a different source transaction look like the effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredictionRelayRecoveryBoundary {
    pub source_cursor: PredictionRelaySourceCursor,
    pub masterchain_checkpoint: PredictionRelayMasterchainCheckpoint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredictionRelaySourceCursor {
    pub account_address: String,
    pub last_logical_time: u64,
    pub last_transaction_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredictionRelayMasterchainCheckpoint {
    pub workchain_id: i32,
    pub shard: i64,
    pub sequence_number: u32,
    pub root_hash: String,
    pub file_hash: String,
    pub masterchain_sequence_number: u32,
}

/// Exact, Agreement-bound authorization issued by the owner for one custody
/// payment, signed with the owner-pinned ML-DSA-44 custody authorization key
/// under `TOS-CUSTODY-AUTHORIZATION-V1`. The key is pinned by custody
/// configuration; the key ID carried here only names it and must derive from
/// the pinned key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicActionAuthorization {
    pub schema_version: u16,
    pub authority_id: String,
    pub owner_id: String,
    pub agent_id: String,
    pub source_account: String,
    pub network_id: String,
    pub network_global_id: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_domain: Option<RelayNetworkDomainPin>,
    pub stable_action_id: String,
    pub exact_request_digest: String,
    /// Required by schema v3. This binds custody and later transaction
    /// evidence to the complete canonical AgreementPaymentRequestV3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agreement_payment_request_digest: Option<String>,
    /// Optional only for ordinary schema-v3 payments. Sponsorship requires
    /// this all-or-none triple so the Action Authority signs the exact
    /// selected finality descriptor and frozen observation capability before
    /// custody admits the top-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsorship_finality_profile_cbor_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsorship_release_profile_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsorship_corroboration_snapshot_identity: Option<String>,
    pub writer_generation: u64,
    pub writer_fence_digest: String,
    pub policy_revision: u64,
    pub mandate_digest: String,
    pub approval_digest_or_zero: String,
    pub agreement_body_digest: String,
    pub obligation_instance_id: String,
    pub destination: String,
    pub amount_atomic: u64,
    pub expires_at_unix: u64,
    pub key_id: String,
    pub proof: String,
}

/// Generic owner-authorized contract effect. This keeps escrow acceptance and
/// funding behind the same writer-generation high-water boundary as Agreement
/// payments without making custody interpret the Agreement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicEffectAuthorization {
    pub schema_version: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile: String,
    pub authority_id: String,
    pub owner_id: String,
    pub agent_id: String,
    pub source_account: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network_id: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub network_global_id: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_domain: Option<RelayNetworkDomainPin>,
    pub action_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub effect_kind: String,
    pub stable_action_id: String,
    pub exact_request_digest: String,
    pub writer_generation: u64,
    pub writer_fence_digest: String,
    pub policy_revision: u64,
    pub mandate_digest: String,
    pub approval_digest_or_zero: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agreement_body_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obligation_id: String,
    pub destination: String,
    pub amount_nanotos: u64,
    pub body_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state_init_hash_or_zero: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_agent_account_code_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub market_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub market_address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub market_config_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub market_code_hash: String,
    pub expires_at_unix: u64,
    pub key_id: String,
    pub proof: String,
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerActionRecord {
    #[serde(flatten)]
    pub claim: ControllerActionClaim,
    pub status: ControllerActionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact_signed_boc_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact_signed_boc_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancellation_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancellation_boc_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economic_authorization: Option<EconomicActionAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economic_effect_authorization: Option<EconomicEffectAuthorization>,
    /// Required for Prediction effects before their exact BOC may become
    /// durable.  It is retained in the permanent economic tombstone so a
    /// process crash cannot replace the resolver's authenticated boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prediction_relay_recovery_boundary: Option<PredictionRelayRecoveryBoundary>,
    /// Replayable, bounded evidence durably stored before a resolver writes
    /// stdout. It is deliberately generic at the custody layer: the caller
    /// verifies the chain-specific witness, while custody binds it to the one
    /// exact claim and signed BOC and rejects any conflicting winner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_winner_resolution: Option<ControllerActionResolutionEvidence>,
    /// Each relay of an ML-DSA-44 submission, in order: which wallet sent the
    /// exact journaled bytes, in which wallet message. A relayer carries no
    /// authority, so this is accounting, never an input to resolution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mldsa44_relays: Vec<Mldsa44RelayAttempt>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
}

/// At most this many relays are journaled per ML-DSA-44 action; past it the
/// action is resolved rather than relayed again.
pub const MAX_MLDSA44_RELAY_ATTEMPTS: usize = 16;

/// One relay of an ML-DSA-44 submission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mldsa44RelayAttempt {
    /// The relaying wallet's address: it signs and pays for its own message.
    pub relayer: String,
    /// `sha256:<hex>` of the relayer's external wallet message BOC.
    pub wallet_message_digest: String,
    /// The value the relayer attached to the module message.
    pub relay_amount_atomic: u64,
    pub at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerActionResolutionEvidence {
    pub evidence_kind: String,
    pub evidence_digest: String,
    pub evidence: serde_json::Value,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct JournalDocument {
    schema: String,
    #[serde(default)]
    high_water: std::collections::BTreeMap<String, FinalizedHighWater>,
    #[serde(default)]
    economic_authority_high_water: std::collections::BTreeMap<String, EconomicAuthorityHighWater>,
    /// Generations whose controller epoch an owner operation (staging an
    /// authentication module) is about to advance. No claim is admitted for
    /// them until the operation is finished, so none can be stranded by it.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    epoch_change_fences: std::collections::BTreeMap<String, EpochChangeFence>,
    records: Vec<ControllerActionRecord>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct EpochChangeFence {
    controller_epoch: u64,
    seqno: u32,
    /// Random per invocation: only the invocation holding it lifts the fence.
    owner_token: String,
    /// The auth epoch the fenced stage expects, and the module it stages: the
    /// stage is seen to land only as the transition to (staged, this epoch +
    /// 1, this module). Controller counters alone never show it, since an
    /// owner rotate-controller advances them too. A fence written before
    /// these fields existed decodes with an empty module hash, which no auth
    /// state matches: it is never lifted automatically, only by explicit
    /// recovery.
    #[serde(default)]
    start_auth_epoch: u64,
    #[serde(default)]
    staged_module_hash: String,
    /// The auth mode the fenced change lands in: staged for an owner stage,
    /// strict for an authenticated reconfiguration. A fence written before
    /// this field existed is a stage fence.
    #[serde(default = "staged_target_mode")]
    target_mode: u8,
    /// A reconfiguration's signed submission, bound once after signing and
    /// before any relay, and the expiry it carries. Until it is bound
    /// nothing was signed, so the fence can only be the crash window between
    /// fencing and signing; once bound, the fence is recovered only from a
    /// finalized account snapshot whose time is past `valid_until`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    submission_digest: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    valid_until: u32,
    /// The one relay of the bound submission, journaled before it is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<Mldsa44RelayAttempt>,
}

fn staged_target_mode() -> u8 {
    crate::agent_account_auth::AUTH_MODE_STAGED
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// What a recovery from a finalized account snapshot did with a fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochChangeRecovery {
    /// No fence was held.
    NoFence,
    /// The fenced change had landed; the fence was finished, nothing resent.
    Landed,
    /// The fenced change cannot land any more (never signed, or expired in
    /// the snapshot); the fence was lifted.
    Lifted,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct FinalizedHighWater {
    controller_epoch: u64,
    seqno: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct EconomicAuthorityHighWater {
    authority_id: String,
    /// `mldsa44:<64 hex>` of `public_key_hex`.
    key_id: String,
    /// The pinned 1,312-byte custody authorization key, lowercase hex. Stored
    /// signatures are re-verified with it whenever the journal is opened.
    public_key_hex: String,
    writer_generation: u64,
    #[serde(default)]
    writer_fence_digest: String,
}

/// Permanent owner/Agent semantic replay identity. The bounded hot controller
/// journal may discard old terminal BOC material, but it may never discard the
/// fact that this stable action already selected one exact source sequence and
/// effect. One file per stable action keeps exact retries independent, while a
/// hard custody-domain ceiling prevents unbounded permanent-ledger growth.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EconomicActionTombstone {
    schema: String,
    /// The custody authorization key that admitted the record, lowercase hex,
    /// so the embedded proof is re-verified without the runtime pin.
    authority_public_key_hex: String,
    initial_authorization_digest: String,
    current_authorization_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terminal_resolution_digest: Option<String>,
    record: ControllerActionRecord,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EconomicTombstoneUsage {
    count: usize,
    persistent_bytes: u64,
}

pub struct AgentAccountCustodyJournal {
    directory_fd: File,
}

impl AgentAccountCustodyJournal {
    /// Return the one durable controller action selected by an idempotency key.
    /// Resolution commands use this instead of reconstructing a claim from
    /// mutable CLI inputs. Duplicate keys are corruption and fail closed.
    pub fn action_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> anyhow::Result<ControllerActionRecord> {
        self.find_action_by_idempotency_key(idempotency_key)?
            .context("controller action was not found")
    }

    /// Return a durable controller action when present without turning absence
    /// into an error. Corruption, including duplicate keys, still fails closed.
    pub fn find_action_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> anyhow::Result<Option<ControllerActionRecord>> {
        if idempotency_key.len() != 64
            || !idempotency_key
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            anyhow::bail!("invalid controller action idempotency key");
        }
        self.with_document(|document| {
            let mut matching = document
                .records
                .iter()
                .filter(|record| record.claim.idempotency_key == idempotency_key);
            let record = matching.next().cloned();
            if matching.next().is_some() {
                anyhow::bail!("duplicate controller action idempotency key");
            }
            Ok(record)
        })
    }

    pub fn open(directory: impl AsRef<Path>) -> anyhow::Result<Self> {
        let directory = directory.as_ref();
        if !directory.is_absolute() {
            anyhow::bail!("Agent Account custody journal path must be absolute");
        }
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            anyhow::bail!("Agent Account custody journal must be a real directory");
        }
        #[cfg(not(unix))]
        anyhow::bail!("Agent Account custody journal requires Unix openat semantics");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            let directory_fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(directory)?;
            let opened = directory_fd.metadata()?;
            if !opened.is_dir()
                || opened.permissions().mode() & 0o777 != 0o700
                || opened.uid() != unsafe { libc::geteuid() }
                || opened.dev() != metadata.dev()
                || opened.ino() != metadata.ino()
            {
                anyhow::bail!(
                    "Agent Account custody journal directory changed or is not private mode 0700"
                );
            }
            let journal = Self { directory_fd };
            let lock = journal.openat_file(LOCK_FILE, OPEN_LOCK, 0o600)?;
            validate_private_regular_file(&lock, true, LOCK_FILE)?;
            drop(lock);
            journal.with_document(|_| Ok(()))?;
            Ok(journal)
        }
    }

    pub fn claim_primary(
        &self,
        claim: ControllerActionClaim,
        now: u64,
    ) -> anyhow::Result<(ControllerActionRecord, bool)> {
        validate_claim(&claim)?;
        if now == 0 {
            anyhow::bail!("custody claim requires a Unix time");
        }
        self.with_document(|document| admit_claim(document, claim, None, now))
    }

    /// Admit one direct payment only after independently verifying the exact
    /// Action Authority proof and enforcing its owner/Agent writer generation
    /// at the custody boundary. A stale coordinator cannot regain authority by
    /// replaying an otherwise valid old proof after takeover.
    pub fn claim_economic_payment(
        &self,
        claim: ControllerActionClaim,
        authorization: EconomicActionAuthorization,
        expected_authority_id: &str,
        expected_authority_public_key: &[u8],
        now: u64,
    ) -> anyhow::Result<(ControllerActionRecord, bool)> {
        validate_claim(&claim)?;
        validate_economic_authorization(
            &authorization,
            expected_authority_id,
            expected_authority_public_key,
            now,
        )?;
        let idempotency = authorization
            .stable_action_id
            .strip_prefix("sha256:")
            .context("economic action identity has no sha256 prefix")?;
        let network_domain = authorization
            .network_domain
            .as_ref()
            .context("economic authorization has no full network-domain pin")?;
        let sponsorship = authorization.sponsorship_finality_profile_cbor_digest.is_some();
        let expected_body_hash = if sponsorship {
            let body = crate::AgentAccountContract::build_sponsorship_payment_commitment(
                authorization
                    .agreement_payment_request_digest
                    .as_deref()
                    .context("sponsorship authorization has no AgreementPaymentRequest digest")?,
                &authorization.stable_action_id,
            )?;
            Some(format!("tvm-cell-sha256:{}", hex::encode(body.hash(0))))
        } else {
            None
        };
        let validity_matches = if sponsorship {
            u64::from(claim.valid_until) == authorization.expires_at_unix
        } else {
            u64::from(claim.valid_until) <= authorization.expires_at_unix
        };
        if claim.action_kind != if sponsorship { "agent-task-send" } else { "agent-native-send" }
            || claim.body_hash != expected_body_hash
            || claim.account != authorization.source_account
            || claim.network_global_id != authorization.network_global_id
            || claim.network_domain.as_ref() != Some(network_domain)
            || claim.target != authorization.destination
            || claim.value_atomic != authorization.amount_atomic
            || claim.action_identity != authorization.stable_action_id
            || claim.idempotency_key != idempotency
            || !validity_matches
        {
            anyhow::bail!("custody claim does not match its economic authorization");
        }
        self.with_document(|document| {
            let authority_key = economic_authority_key(&authorization.owner_id, &authorization.agent_id);
            let (key_id_text, public_key_hex) = custody_key_identity(expected_authority_public_key)?;
            if let Some(high) = document.economic_authority_high_water.get(&authority_key) {
                if high.authority_id != expected_authority_id
                    || high.key_id != key_id_text
                    || high.public_key_hex != public_key_hex
                {
                    anyhow::bail!("custody Action Authority identity changed; explicit owner recovery is required");
                }
                if authorization.writer_generation < high.writer_generation {
                    anyhow::bail!("stale writer generation cannot authorize a custody payment");
                }
                if authorization.writer_generation == high.writer_generation
                    && !high.writer_fence_digest.is_empty()
                    && authorization.writer_fence_digest != high.writer_fence_digest
                {
                    anyhow::bail!("writer generation equivocates between authority fences");
                }
            }
            document.economic_authority_high_water.insert(
                authority_key,
                EconomicAuthorityHighWater {
                    authority_id: expected_authority_id.to_owned(),
                    key_id: key_id_text,
                    public_key_hex,
                    writer_generation: authorization.writer_generation,
                    writer_fence_digest: authorization.writer_fence_digest.clone(),
                },
            );
            if let Some(tombstone) =
                self.read_economic_action_tombstone(&authorization.stable_action_id)?
            {
                let tombstone_key = tombstone.authority_public_key_hex.clone();
                let mut stored = tombstone.record;
                let prior = stored
                    .economic_authorization
                    .as_ref()
                    .context("stable action belongs to a non-payment economic effect")?;
                if stored.claim != claim || !same_economic_payment(prior, &authorization) {
                    anyhow::bail!(
                        "economic stable action was already bound to a different source or effect"
                    );
                }
                if !same_unsigned_payment(prior, &authorization) {
                    if stored.status == ControllerActionStatus::Resolved
                        || authorization.writer_generation <= prior.writer_generation
                    {
                        anyhow::bail!(
                            "terminal or non-increasing economic authorization cannot replace a stable action"
                        );
                    }
                    stored.economic_authorization = Some(authorization);
                    stored.updated_at_unix = now;
                    self.persist_economic_action_tombstone(document, &stored)?;
                }
                restore_hot_economic_record(document, &stored, &tombstone_key)?;
                return Ok((stored, false));
            }
            let (record, created) = admit_claim(document, claim, Some(authorization), now)?;
            self.persist_economic_action_tombstone(document, &record)?;
            Ok((record, created))
        })
    }

    /// Admit an exact task-body effect under the same pinned authority and
    /// monotonic writer generation used for payments.
    pub fn claim_economic_effect(
        &self,
        claim: ControllerActionClaim,
        authorization: EconomicEffectAuthorization,
        expected_authority_id: &str,
        expected_authority_public_key: &[u8],
        now: u64,
    ) -> anyhow::Result<(ControllerActionRecord, bool)> {
        validate_claim(&claim)?;
        validate_economic_effect_authorization(
            &authorization,
            expected_authority_id,
            expected_authority_public_key,
            now,
        )?;
        let idempotency = authorization
            .stable_action_id
            .strip_prefix("sha256:")
            .context("economic effect identity has no sha256 prefix")?;
        let network_domain = authorization
            .network_domain
            .as_ref()
            .context("economic effect has no full network-domain pin")?;
        if claim.action_kind != "agent-task-send"
            || claim.account != authorization.source_account
            || claim.network_global_id != authorization.network_global_id
            || claim.network_domain.as_ref() != Some(network_domain)
            || claim.target != authorization.destination
            || claim.value_atomic != authorization.amount_nanotos
            || claim.body_hash.as_deref() != Some(authorization.body_hash.as_str())
            || claim.action_identity != authorization.stable_action_id
            || claim.idempotency_key != idempotency
            || u64::from(claim.valid_until) > authorization.expires_at_unix
            || authorization.state_init_hash_or_zero != format!("sha256:{}", "0".repeat(64))
        {
            anyhow::bail!("custody claim does not match its economic effect authorization");
        }
        self.with_document(|document| {
            admit_economic_high_water(
                document,
                &authorization.owner_id,
                &authorization.agent_id,
                &authorization.authority_id,
                &authorization.key_id,
                authorization.writer_generation,
                &authorization.writer_fence_digest,
                expected_authority_id,
                expected_authority_public_key,
            )?;
            if let Some(tombstone) =
                self.read_economic_action_tombstone(&authorization.stable_action_id)?
            {
                let tombstone_key = tombstone.authority_public_key_hex.clone();
                let mut stored = tombstone.record;
                let prior = stored
                    .economic_effect_authorization
                    .as_ref()
                    .context("stable action belongs to an economic payment")?;
                if stored.claim != claim || !same_economic_effect(prior, &authorization) {
                    anyhow::bail!(
                        "economic stable action was already bound to a different source or effect"
                    );
                }
                if !same_unsigned_effect(prior, &authorization) {
                    if stored.status == ControllerActionStatus::Resolved
                        || authorization.writer_generation <= prior.writer_generation
                    {
                        anyhow::bail!(
                            "terminal or non-increasing economic authorization cannot replace a stable action"
                        );
                    }
                    stored.economic_effect_authorization = Some(authorization);
                    stored.updated_at_unix = now;
                    self.persist_economic_action_tombstone(document, &stored)?;
                }
                restore_hot_economic_record(document, &stored, &tombstone_key)?;
                return Ok((stored, false));
            }
            let generation = generation_key(&claim);
            if let Some(target) = document.records.iter_mut().find(|record| {
                generation_key(&record.claim) == generation
                    && record.claim.idempotency_key == claim.idempotency_key
            }) {
                if target.claim == claim
                    && target.economic_effect_authorization.as_ref().is_some_and(|prior| same_unsigned_effect(prior, &authorization))
                {
                    return Ok((target.clone(), false));
                }
                if target.economic_effect_authorization.as_ref().is_some_and(|prior| same_unsigned_effect(prior, &authorization))
                    && same_unsigned_claim(&target.claim, &claim)
                {
                    return Ok((target.clone(), false));
                }
                let same_effect_takeover = target.status != ControllerActionStatus::Broadcasting
                    && target.status != ControllerActionStatus::Resolved
                    && target.cancellation_identity.is_none()
                    && target.cancellation_boc_base64.is_none()
                    && target.economic_authorization.is_none()
                    && target.economic_effect_authorization.as_ref().is_some_and(|prior| {
                        authorization.writer_generation > prior.writer_generation
                            && same_economic_effect(prior, &authorization)
                    })
                    && same_unsigned_claim(&target.claim, &claim);
                if !same_effect_takeover {
                    anyhow::bail!("changed economic effect conflicts with custody journal");
                }
                if target.status == ControllerActionStatus::Claimed {
                    if target.exact_signed_boc_base64.is_some()
                        || target.exact_signed_boc_digest.is_some()
                    {
                        anyhow::bail!("unsigned custody action contains signed bytes");
                    }
                    target.claim = claim;
                } else if target.status != ControllerActionStatus::Signed
                    || target.exact_signed_boc_base64.is_none()
                    || target.exact_signed_boc_digest.is_none()
                {
                    anyhow::bail!("economic effect cannot be taken over in its current state");
                }
                target.economic_effect_authorization = Some(authorization);
                target.updated_at_unix = now;
                return Ok((target.clone(), false));
            }
            let (record, created) = admit_claim(document, claim, None, now)?;
            let target = document
                .records
                .iter_mut()
                .find(|candidate| candidate.claim == record.claim)
                .context("new economic effect custody record disappeared")?;
            if let Some(existing) = &target.economic_effect_authorization {
                if !same_unsigned_effect(existing, &authorization) {
                    anyhow::bail!("changed economic effect conflicts with custody journal");
                }
            } else if target.economic_authorization.is_some() {
                anyhow::bail!("custody action is already a payment");
            } else {
                target.economic_effect_authorization = Some(authorization);
            }
            let output = target.clone();
            self.persist_economic_action_tombstone(document, &output)?;
            Ok((output, created))
        })
    }

    /// Admit one exact PredictionMarket call through the V2 checked-bounceable
    /// transport. Prediction and Agreement effects share this journal so they
    /// cannot independently reserve the same controller sequence.
    pub fn claim_prediction_effect(
        &self,
        claim: ControllerActionClaim,
        authorization: EconomicEffectAuthorization,
        expected_authority_id: &str,
        expected_authority_public_key: &[u8],
        now: u64,
    ) -> anyhow::Result<(ControllerActionRecord, bool)> {
        validate_claim(&claim)?;
        validate_economic_effect_authorization(
            &authorization,
            expected_authority_id,
            expected_authority_public_key,
            now,
        )?;
        if authorization.profile != PREDICTION_CUSTODY_EFFECT_PROFILE_V1 {
            anyhow::bail!("prediction custody requires its dedicated effect profile");
        }
        let idempotency = authorization
            .stable_action_id
            .strip_prefix("sha256:")
            .context("prediction effect identity has no sha256 prefix")?;
        let network = authorization
            .network_domain
            .as_ref()
            .context("prediction effect has no full network-domain pin")?;
        if claim.action_kind != "agent-checked-contract-call-v2"
            || claim.account != authorization.source_account
            || claim.network_global_id != network.global_id
            || claim.network_domain.as_ref() != Some(network)
            || claim.target != authorization.market_address
            || claim.target != authorization.destination
            || claim.value_atomic != authorization.amount_nanotos
            || claim.body_hash.as_deref() != Some(authorization.body_hash.as_str())
            || claim.state_init_hash.is_some()
            || claim.action_identity != authorization.stable_action_id
            || claim.idempotency_key != idempotency
            || u64::from(claim.valid_until) > authorization.expires_at_unix
        {
            anyhow::bail!("custody claim does not match its prediction effect authorization");
        }
        self.with_document(|document| {
            admit_economic_high_water(
                document,
                &authorization.owner_id,
                &authorization.agent_id,
                &authorization.authority_id,
                &authorization.key_id,
                authorization.writer_generation,
                &authorization.writer_fence_digest,
                expected_authority_id,
                expected_authority_public_key,
            )?;
            if let Some(tombstone) =
                self.read_economic_action_tombstone(&authorization.stable_action_id)?
            {
                let tombstone_key = tombstone.authority_public_key_hex.clone();
                let mut stored = tombstone.record;
                let prior = stored
                    .economic_effect_authorization
                    .as_ref()
                    .context("stable action belongs to a different economic effect")?;
                if stored.claim != claim || !same_economic_effect(prior, &authorization) {
                    anyhow::bail!(
                        "prediction stable action was already bound to a different source or effect"
                    );
                }
                if !same_unsigned_effect(prior, &authorization) {
                    if stored.status == ControllerActionStatus::Resolved
                        || authorization.writer_generation <= prior.writer_generation
                    {
                        anyhow::bail!(
                            "terminal or non-increasing prediction authorization cannot replace a stable action"
                        );
                    }
                    stored.economic_effect_authorization = Some(authorization);
                    stored.updated_at_unix = now;
                    self.persist_economic_action_tombstone(document, &stored)?;
                }
                restore_hot_economic_record(document, &stored, &tombstone_key)?;
                return Ok((stored, false));
            }
            let generation = generation_key(&claim);
            if let Some(target) = document.records.iter_mut().find(|record| {
                generation_key(&record.claim) == generation
                    && record.claim.idempotency_key == claim.idempotency_key
            }) {
                if target.claim == claim
                    && target.economic_effect_authorization.as_ref().is_some_and(|prior| same_unsigned_effect(prior, &authorization))
                {
                    return Ok((target.clone(), false));
                }
                let same_effect_takeover = target.status != ControllerActionStatus::Broadcasting
                    && target.status != ControllerActionStatus::Resolved
                    && target.cancellation_identity.is_none()
                    && target.cancellation_boc_base64.is_none()
                    && target.economic_authorization.is_none()
                    && target.economic_effect_authorization.as_ref().is_some_and(|prior| {
                        authorization.writer_generation > prior.writer_generation
                            && same_economic_effect(prior, &authorization)
                    })
                    && same_unsigned_claim(&target.claim, &claim);
                if !same_effect_takeover {
                    anyhow::bail!("changed prediction effect conflicts with custody journal");
                }
                if target.status == ControllerActionStatus::Claimed {
                    if target.exact_signed_boc_base64.is_some()
                        || target.exact_signed_boc_digest.is_some()
                    {
                        anyhow::bail!("unsigned prediction custody action contains signed bytes");
                    }
                    target.claim = claim;
                } else if target.status != ControllerActionStatus::Signed
                    || target.exact_signed_boc_base64.is_none()
                    || target.exact_signed_boc_digest.is_none()
                {
                    anyhow::bail!("prediction effect cannot be taken over in its current state");
                }
                target.economic_effect_authorization = Some(authorization);
                target.updated_at_unix = now;
                return Ok((target.clone(), false));
            }
            let (record, created) = admit_claim(document, claim, None, now)?;
            let target = document
                .records
                .iter_mut()
                .find(|candidate| candidate.claim == record.claim)
                .context("new prediction custody record disappeared")?;
            if let Some(existing) = &target.economic_effect_authorization {
                if !same_unsigned_effect(existing, &authorization) {
                    anyhow::bail!("changed prediction effect conflicts with custody journal");
                }
            } else if target.economic_authorization.is_some() {
                anyhow::bail!("custody action is already a payment");
            } else {
                target.economic_effect_authorization = Some(authorization);
            }
            let output = target.clone();
            self.persist_economic_action_tombstone(document, &output)?;
            Ok((output, created))
        })
    }

    pub fn find_primary(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        controller_epoch: u64,
        idempotency_key: &str,
    ) -> anyhow::Result<Option<ControllerActionRecord>> {
        validate_generation(account, network_global_id, deployment_id)?;
        if !valid_idempotency_key(idempotency_key) {
            anyhow::bail!("invalid controller action lookup");
        }
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            Ok(document
                .records
                .iter()
                .find(|record| {
                    generation_key(&record.claim) == generation
                        && record.claim.controller_epoch == controller_epoch
                        && record.claim.idempotency_key == idempotency_key
                })
                .cloned())
        })
    }

    /// How many actions of one account generation are not yet resolved, read
    /// under the journal lock. An operation that advances the controller
    /// epoch (such as staging an authentication module) refuses to run while
    /// any exist, since it would strand them.
    pub fn unresolved_count(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
    ) -> anyhow::Result<usize> {
        validate_generation(account, network_global_id, deployment_id)?;
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            Ok(document
                .records
                .iter()
                .filter(|record| {
                    generation_key(&record.claim) == generation
                        && record.status != ControllerActionStatus::Resolved
                })
                .count())
        })
    }

    /// Fences one account generation before an owner operation that advances
    /// its controller epoch from the finalized `(controller_epoch, seqno)`.
    /// Under the journal lock: refused while any of its actions is unresolved
    /// or another fence is held; from then on no claim is admitted for it
    /// until the holder of `owner_token` (or an explicit recovery) calls
    /// [`Self::end_controller_epoch_change`].
    #[allow(clippy::too_many_arguments)]
    pub fn begin_controller_epoch_change(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        controller_epoch: u64,
        seqno: u32,
        start_auth_epoch: u64,
        staged_module_hash: &[u8; 32],
        owner_token: &str,
    ) -> anyhow::Result<()> {
        self.begin_fence(
            account,
            network_global_id,
            deployment_id,
            (controller_epoch, seqno),
            start_auth_epoch,
            staged_module_hash,
            crate::agent_account_auth::AUTH_MODE_STAGED,
            owner_token,
        )
    }

    /// Fences one account generation before an authenticated reconfiguration
    /// (AUTH kind 1) into the strict `target_mode` with `module_hash` as its
    /// root, from the finalized `(controller_epoch, seqno)` and auth epoch.
    /// Same admission as [`Self::begin_controller_epoch_change`]; the fence
    /// lands only as (target_mode, auth epoch + 1, module_hash), and after its
    /// submission is bound it is recovered only by
    /// [`Self::recover_controller_epoch_change`] past the submission's expiry.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_auth_reconfiguration(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        controller_epoch: u64,
        seqno: u32,
        start_auth_epoch: u64,
        module_hash: &[u8; 32],
        target_mode: u8,
        owner_token: &str,
    ) -> anyhow::Result<()> {
        if !(crate::agent_account_auth::AUTH_MODE_MODULE_ONLY
            ..=crate::agent_account_auth::AUTH_MODE_HYBRID)
            .contains(&target_mode)
        {
            anyhow::bail!("an authenticated reconfiguration fences a strict target mode");
        }
        self.begin_fence(
            account,
            network_global_id,
            deployment_id,
            (controller_epoch, seqno),
            start_auth_epoch,
            module_hash,
            target_mode,
            owner_token,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_fence(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        (controller_epoch, seqno): (u64, u32),
        start_auth_epoch: u64,
        module_hash: &[u8; 32],
        target_mode: u8,
        owner_token: &str,
    ) -> anyhow::Result<()> {
        validate_generation(account, network_global_id, deployment_id)?;
        if !valid_idempotency_key(owner_token) {
            anyhow::bail!("an epoch-change owner token is 64 lowercase hex characters");
        }
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        let start = EpochChangeFence {
            controller_epoch,
            seqno,
            owner_token: owner_token.to_owned(),
            start_auth_epoch,
            staged_module_hash: hex::encode(module_hash),
            target_mode,
            submission_digest: String::new(),
            valid_until: 0,
            relay: None,
        };
        self.with_document(|document| {
            let unresolved = document
                .records
                .iter()
                .filter(|record| {
                    generation_key(&record.claim) == generation
                        && record.status != ControllerActionStatus::Resolved
                })
                .count();
            if unresolved != 0 {
                anyhow::bail!(
                    "{unresolved} custody action(s) of this Agent Account are unresolved; resolve them before an operation that advances the controller epoch"
                );
            }
            if let Some(high) = document.high_water.get(&generation)
                && (controller_epoch, seqno) < (high.controller_epoch, high.seqno)
            {
                anyhow::bail!("Agent Account finalized controller epoch/seqno rolled back");
            }
            if document.epoch_change_fences.contains_key(&generation) {
                anyhow::bail!(
                    "another authentication change of this Agent Account is in progress or was interrupted"
                );
            }
            document.epoch_change_fences.insert(generation.clone(), start);
            Ok(())
        })
    }

    /// Terminalizes an ML-DSA-44 claim that was never signed: no submission
    /// exists, so nothing can ever execute under it, and its reserved
    /// sequence is released. Refused once a submission is attached.
    pub fn release_unsigned_mldsa44_claim(
        &self,
        claim: &ControllerActionClaim,
        reason: &str,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        validate_claim(claim)?;
        if claim.action_kind != MLDSA44_NATIVE_SEND_ACTION_KIND || now == 0 {
            anyhow::bail!("only an unsigned ML-DSA-44 claim can be released");
        }
        let evidence_kind = "tos.agent-account.unsigned-claim-released.v1";
        let evidence = serde_json::json!({
            "schema": evidence_kind,
            "account": claim.account,
            "action_id": claim.idempotency_key,
            "controller_epoch": claim.controller_epoch,
            "seqno": claim.seqno,
            "reason": reason,
        });
        let resolution = ControllerActionResolutionEvidence {
            evidence_kind: evidence_kind.to_owned(),
            evidence_digest: controller_resolution_evidence_digest(evidence_kind, &evidence)?,
            evidence,
        };
        self.with_document(|document| {
            let record = document
                .records
                .iter_mut()
                .find(|record| record.claim == *claim)
                .context("the unsigned claim was not found")?;
            if record.status != ControllerActionStatus::Claimed
                || record.exact_signed_boc_base64.is_some()
                || record.exact_signed_boc_digest.is_some()
            {
                anyhow::bail!("a signed or broadcast action cannot be released unsigned");
            }
            record.status = ControllerActionStatus::Resolved;
            record.exact_winner_resolution = Some(resolution);
            record.updated_at_unix = now;
            let output = record.clone();
            compact_records(document);
            Ok(output)
        })
    }

    /// The counters an unfinished fence started from, if one is held.
    pub fn controller_epoch_change(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
    ) -> anyhow::Result<Option<(u64, u32)>> {
        validate_generation(account, network_global_id, deployment_id)?;
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            Ok(document
                .epoch_change_fences
                .get(&generation)
                .map(|fence| (fence.controller_epoch, fence.seqno)))
        })
    }

    /// Lifts the fence once the finalized state is known: the change landed
    /// (counters advanced) or was never sent (counters unchanged). Only the
    /// holder's `owner_token` lifts it; `None` is the explicit recovery of an
    /// interrupted holder, which the caller may use only when it knows the
    /// change landed or can no longer land. A generation without a fence is
    /// left as it is.
    pub fn end_controller_epoch_change(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        finalized_controller_epoch: u64,
        finalized_seqno: u32,
        owner_token: Option<&str>,
    ) -> anyhow::Result<()> {
        validate_generation(account, network_global_id, deployment_id)?;
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            let Some(start) = document.epoch_change_fences.get(&generation).cloned() else {
                return Ok(());
            };
            if owner_token.is_some_and(|token| token != start.owner_token) {
                anyhow::bail!("this authentication change is held by another invocation");
            }
            if owner_token.is_none() && !start.submission_digest.is_empty() {
                anyhow::bail!(
                    "a signed authentication reconfiguration is recovered only from a finalized account snapshot past its expiry"
                );
            }
            let finalized = (finalized_controller_epoch, finalized_seqno);
            if finalized < (start.controller_epoch, start.seqno) {
                anyhow::bail!("finalized counters are older than the authentication change");
            }
            document.epoch_change_fences.remove(&generation);
            let high = document.high_water.entry(generation).or_default();
            if finalized > (high.controller_epoch, high.seqno) {
                *high = FinalizedHighWater {
                    controller_epoch: finalized_controller_epoch,
                    seqno: finalized_seqno,
                };
            }
            Ok(())
        })
    }

    /// Lifts a fence only when the finalized account state shows its own
    /// stage landed: auth mode staged, auth epoch one past the epoch the stage
    /// expected, and the module it staged. Any other state keeps the fence:
    /// a second install about to replace the module, or an owner
    /// rotate-controller that moved the controller counters but not the auth
    /// state. Compared and removed under one lock. Returns whether a fence
    /// was lifted.
    pub fn finish_landed_controller_epoch_change(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        finalized_controller_epoch: u64,
        finalized_seqno: u32,
        auth: &crate::agent_account_auth::AgentAuthState,
    ) -> anyhow::Result<bool> {
        validate_generation(account, network_global_id, deployment_id)?;
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            let Some(start) = document.epoch_change_fences.get(&generation).cloned() else {
                return Ok(false);
            };
            if !fence_landed(&start, auth) {
                return Ok(false);
            }
            let finalized = (finalized_controller_epoch, finalized_seqno);
            if finalized <= (start.controller_epoch, start.seqno) {
                anyhow::bail!("the stage landed but the controller counters did not advance");
            }
            document.epoch_change_fences.remove(&generation);
            raise_high_water(document, generation, finalized);
            Ok(true)
        })
    }

    /// Binds a reconfiguration fence to its signed submission, once, after
    /// signing and before any relay. Only the holder of `owner_token` binds;
    /// the same digest and expiry again is a no-op, anything else is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_epoch_change_submission(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        owner_token: &str,
        submission_digest: &str,
        valid_until: u32,
    ) -> anyhow::Result<()> {
        validate_generation(account, network_global_id, deployment_id)?;
        if !valid_digest(submission_digest) || valid_until == 0 {
            anyhow::bail!("a bound reconfiguration names its submission digest and expiry");
        }
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            let fence = document
                .epoch_change_fences
                .get_mut(&generation)
                .context("no authentication change of this Agent Account is fenced")?;
            if fence.owner_token != owner_token {
                anyhow::bail!("this authentication change is held by another invocation");
            }
            if fence.target_mode == crate::agent_account_auth::AUTH_MODE_STAGED {
                anyhow::bail!("an owner stage has no authenticated submission to bind");
            }
            if !fence.submission_digest.is_empty() {
                if fence.submission_digest != submission_digest || fence.valid_until != valid_until
                {
                    anyhow::bail!("this reconfiguration is already bound to another submission");
                }
                return Ok(());
            }
            fence.submission_digest = submission_digest.to_owned();
            fence.valid_until = valid_until;
            Ok(())
        })
    }

    /// Journals the one relay of a bound reconfiguration before it is sent.
    /// Refused unless `owner_token` holds the fence, `submission_digest` is
    /// the bound one, and no relay is on record yet.
    pub fn record_epoch_change_relay(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        owner_token: &str,
        submission_digest: &str,
        attempt: Mldsa44RelayAttempt,
    ) -> anyhow::Result<()> {
        validate_generation(account, network_global_id, deployment_id)?;
        validate_mldsa44_relay_attempt(&attempt)?;
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            let fence = document
                .epoch_change_fences
                .get_mut(&generation)
                .context("no authentication change of this Agent Account is fenced")?;
            if fence.owner_token != owner_token {
                anyhow::bail!("this authentication change is held by another invocation");
            }
            if fence.submission_digest.is_empty() || fence.submission_digest != submission_digest {
                anyhow::bail!("the relayed bytes are not the bound reconfiguration submission");
            }
            if fence.relay.is_some() {
                anyhow::bail!("this reconfiguration was already relayed");
            }
            fence.relay = Some(attempt);
            Ok(())
        })
    }

    /// Recovers a fence from a finalized account snapshot taken at
    /// `state_time`, whichever invocation held it. A change the snapshot
    /// shows landed is finished, never resent. A stage, or a reconfiguration
    /// never bound to a signed submission, is lifted on the operator's word
    /// (nothing authenticated can still arrive for it). A bound
    /// reconfiguration is lifted only when the snapshot is past its expiry
    /// and does not show it landed: the account refuses it from then on.
    pub fn recover_controller_epoch_change(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        state: &crate::agent_account_auth::AgentAccountState,
        state_time: u32,
    ) -> anyhow::Result<EpochChangeRecovery> {
        validate_generation(account, network_global_id, deployment_id)?;
        if hex::encode(state.deployment_id) != deployment_id {
            anyhow::bail!("the account snapshot belongs to another deployment");
        }
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            let Some(start) = document.epoch_change_fences.get(&generation).cloned() else {
                return Ok(EpochChangeRecovery::NoFence);
            };
            let finalized = (state.controller_epoch, state.seqno);
            if finalized < (start.controller_epoch, start.seqno) {
                anyhow::bail!("finalized counters are older than the authentication change");
            }
            if fence_landed(&start, &state.auth) {
                if finalized <= (start.controller_epoch, start.seqno) {
                    anyhow::bail!("the change landed but the controller counters did not advance");
                }
                document.epoch_change_fences.remove(&generation);
                raise_high_water(document, generation, finalized);
                return Ok(EpochChangeRecovery::Landed);
            }
            if !start.submission_digest.is_empty() && state_time <= start.valid_until {
                anyhow::bail!(
                    "the signed reconfiguration may still land until {} (account state time {state_time}); recover after it expires",
                    start.valid_until
                );
            }
            document.epoch_change_fences.remove(&generation);
            raise_high_water(document, generation, finalized);
            Ok(EpochChangeRecovery::Lifted)
        })
    }

    /// Find one economic payment by the owner-wide stable action identity.
    /// This supports crash recovery after chain finalization without requiring
    /// a live RPC or current Provider account merely to rediscover the frozen
    /// controller generation. Duplicate identities are treated as corruption,
    /// never as first-wins.
    pub fn find_economic_payment_by_stable_action(
        &self,
        stable_action_id: &str,
    ) -> anyhow::Result<Option<ControllerActionRecord>> {
        if !valid_digest(stable_action_id) {
            anyhow::bail!("invalid economic payment lookup");
        }
        self.with_document(|document| {
            let mut matches = document.records.iter().filter(|record| {
                record
                    .economic_authorization
                    .as_ref()
                    .is_some_and(|authorization| authorization.stable_action_id == stable_action_id)
            });
            let first = matches.next().cloned();
            if matches.next().is_some() {
                anyhow::bail!("custody journal repeats an economic stable action identity");
            }
            let tombstone = self.read_economic_action_tombstone(stable_action_id)?;
            match (first, tombstone) {
                (Some(hot), Some(tombstone)) => {
                    let stored = tombstone.record;
                    if stored.economic_authorization.is_none()
                        || hot.claim != stored.claim
                        || !same_optional_economic_payment(
                            hot.economic_authorization.as_ref(),
                            stored.economic_authorization.as_ref(),
                        )
                    {
                        anyhow::bail!("custody hot journal conflicts with its semantic tombstone");
                    }
                    Ok(Some(
                        if action_status_rank(&stored.status) >= action_status_rank(&hot.status) {
                            stored
                        } else {
                            hot
                        },
                    ))
                }
                (None, Some(tombstone)) if tombstone.record.economic_authorization.is_some() => {
                    Ok(Some(tombstone.record))
                }
                (None, Some(_)) => {
                    anyhow::bail!("stable action belongs to a non-payment economic effect")
                }
                (Some(hot), None) => Ok(Some(hot)),
                (None, None) => Ok(None),
            }
        })
    }

    /// Find one generic economic effect by its owner-wide stable identity,
    /// including a compacted permanent tombstone. Prediction relay recovery
    /// uses this after source finality, when the hot journal is allowed to
    /// discard old terminal BOC material but the semantic replay fence is not.
    pub fn find_economic_effect_by_stable_action(
        &self,
        stable_action_id: &str,
    ) -> anyhow::Result<Option<ControllerActionRecord>> {
        if !valid_digest(stable_action_id) {
            anyhow::bail!("invalid economic effect lookup");
        }
        self.with_document(|document| {
            let mut matches = document.records.iter().filter(|record| {
                record
                    .economic_effect_authorization
                    .as_ref()
                    .is_some_and(|authorization| authorization.stable_action_id == stable_action_id)
            });
            let first = matches.next().cloned();
            if matches.next().is_some() {
                anyhow::bail!("custody journal repeats an economic effect stable identity");
            }
            let tombstone = self.read_economic_action_tombstone(stable_action_id)?;
            match (first, tombstone) {
                (Some(hot), Some(tombstone)) => {
                    let stored = tombstone.record;
                    if stored.economic_effect_authorization.is_none()
                        || hot.claim != stored.claim
                        || !same_optional_economic_effect(
                            hot.economic_effect_authorization.as_ref(),
                            stored.economic_effect_authorization.as_ref(),
                        )
                    {
                        anyhow::bail!(
                            "custody hot journal conflicts with its economic effect tombstone"
                        );
                    }
                    Ok(Some(
                        if action_status_rank(&stored.status) >= action_status_rank(&hot.status) {
                            stored
                        } else {
                            hot
                        },
                    ))
                }
                (None, Some(tombstone))
                    if tombstone.record.economic_effect_authorization.is_some() =>
                {
                    Ok(Some(tombstone.record))
                }
                (None, Some(_)) => {
                    anyhow::bail!("stable action belongs to an economic payment")
                }
                (Some(hot), None) => Ok(Some(hot)),
                (None, None) => Ok(None),
            }
        })
    }

    pub fn attach_signed_boc(
        &self,
        claim: &ControllerActionClaim,
        boc_base64: &str,
        digest: &str,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        if boc_base64.is_empty()
            || boc_base64.len() > MAX_EXACT_BOC_BASE64_BYTES
            || !valid_digest(digest)
        {
            anyhow::bail!("invalid exact signed BOC record");
        }
        validate_signed_boc(claim, boc_base64, Some(digest), ExpectedAction::Primary)?;
        self.mutate_exact(claim, |record| {
            if record.economic_effect_authorization.as_ref().is_some_and(|authorization| {
                authorization.profile == PREDICTION_CUSTODY_EFFECT_PROFILE_V1
            }) && record.prediction_relay_recovery_boundary.is_none()
            {
                anyhow::bail!("Prediction effect has no durable relay recovery boundary");
            }
            if let Some(existing) = &record.exact_signed_boc_digest {
                if existing != digest
                    || record.exact_signed_boc_base64.as_deref() != Some(boc_base64)
                {
                    anyhow::bail!("changed signed BOC conflicts with custody journal");
                }
                return Ok(());
            }
            if record.status != ControllerActionStatus::Claimed {
                anyhow::bail!("custody record is not awaiting a signature");
            }
            record.exact_signed_boc_base64 = Some(boc_base64.to_owned());
            record.exact_signed_boc_digest = Some(digest.to_owned());
            record.status = ControllerActionStatus::Signed;
            record.updated_at_unix = now;
            Ok(())
        })
    }

    /// Persist the one pre-broadcast history boundary for a Prediction effect.
    /// This operation is idempotent only for byte-for-byte equivalent semantic
    /// data and may not run after signing, so an exact BOC never races a
    /// mutable resolver boundary.
    pub fn attach_prediction_relay_recovery_boundary(
        &self,
        claim: &ControllerActionClaim,
        boundary: PredictionRelayRecoveryBoundary,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        validate_prediction_relay_recovery_boundary(&boundary)?;
        self.mutate_exact(claim, |record| {
            anyhow::ensure!(
                record.economic_effect_authorization.as_ref().is_some_and(|authorization| {
                    authorization.profile == PREDICTION_CUSTODY_EFFECT_PROFILE_V1
                }),
                "relay recovery boundary belongs only to a Prediction effect"
            );
            if let Some(existing) = &record.prediction_relay_recovery_boundary {
                anyhow::ensure!(
                    existing == &boundary,
                    "changed Prediction relay recovery boundary conflicts with custody journal"
                );
                return Ok(());
            }
            anyhow::ensure!(
                record.status == ControllerActionStatus::Claimed,
                "Prediction relay recovery boundary must be fixed before signing"
            );
            record.prediction_relay_recovery_boundary = Some(boundary);
            record.updated_at_unix = now;
            Ok(())
        })
    }

    pub fn authorize_cancellation(
        &self,
        claim: &ControllerActionClaim,
        cancellation_identity: &str,
        cancellation_boc_base64: &str,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        if !valid_digest(cancellation_identity)
            || cancellation_boc_base64.is_empty()
            || cancellation_boc_base64.len() > MAX_EXACT_BOC_BASE64_BYTES
        {
            anyhow::bail!("invalid owner-authorized cancellation");
        }
        validate_signed_boc(claim, cancellation_boc_base64, None, ExpectedAction::Cancellation)?;
        self.mutate_exact(claim, |record| {
            if let Some(existing) = &record.cancellation_identity {
                if existing != cancellation_identity
                    || record.cancellation_boc_base64.as_deref() != Some(cancellation_boc_base64)
                {
                    anyhow::bail!("only one exact cancellation may race a primary action");
                }
                return Ok(());
            }
            if record.status == ControllerActionStatus::Resolved {
                anyhow::bail!("resolved action cannot be cancelled");
            }
            record.cancellation_identity = Some(cancellation_identity.to_owned());
            record.cancellation_boc_base64 = Some(cancellation_boc_base64.to_owned());
            record.updated_at_unix = now;
            Ok(())
        })
    }

    pub fn begin_broadcast(
        &self,
        claim: &ControllerActionClaim,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        self.mutate_exact(claim, |record| {
            if record.status == ControllerActionStatus::Broadcasting {
                anyhow::bail!("ambiguous broadcast must be resolved from finalized state");
            }
            if record.status != ControllerActionStatus::Signed {
                anyhow::bail!("only a durable signed action may be broadcast");
            }
            record.status = ControllerActionStatus::Broadcasting;
            record.updated_at_unix = now;
            Ok(())
        })
    }

    /// Journals one relay of a broadcasting ML-DSA-44 submission before its
    /// wallet message is sent: which wallet relays it and in which exact
    /// message. Refused for any other action, for a record whose exact
    /// submission is not `exact_submission_digest`, and once
    /// [`MAX_MLDSA44_RELAY_ATTEMPTS`] relays are on record.
    pub fn record_mldsa44_relay(
        &self,
        claim: &ControllerActionClaim,
        exact_submission_digest: &str,
        attempt: Mldsa44RelayAttempt,
    ) -> anyhow::Result<ControllerActionRecord> {
        validate_mldsa44_relay_attempt(&attempt)?;
        self.mutate_exact(claim, |record| {
            if record.claim.action_kind != MLDSA44_NATIVE_SEND_ACTION_KIND {
                anyhow::bail!("only an ML-DSA-44 native send is relayed");
            }
            if record.status != ControllerActionStatus::Broadcasting
                || record.exact_signed_boc_base64.is_none()
            {
                anyhow::bail!("only a broadcasting ML-DSA-44 submission is relayed");
            }
            if record.exact_signed_boc_digest.as_deref() != Some(exact_submission_digest) {
                anyhow::bail!("the relayed bytes are not the journaled ML-DSA-44 submission");
            }
            if record.mldsa44_relays.len() >= MAX_MLDSA44_RELAY_ATTEMPTS {
                anyhow::bail!(
                    "this ML-DSA-44 action was relayed {MAX_MLDSA44_RELAY_ATTEMPTS} times; resolve it with mldsa44-resolve instead of relaying again"
                );
            }
            record.updated_at_unix = attempt.at_unix;
            record.mldsa44_relays.push(attempt);
            Ok(())
        })
    }

    /// Enter or resume the broadcast of the one exact BOC already attached to
    /// this claim. This is intentionally narrower than `begin_broadcast`:
    /// callers may use it only when replaying the same custody-journaled BOC.
    /// A crash before the first socket write therefore cannot strand a Signed
    /// record, while a crash after the durable Broadcasting transition can
    /// only resend identical bytes for the same account sequence.
    pub fn begin_or_resume_exact_broadcast(
        &self,
        claim: &ControllerActionClaim,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        self.mutate_exact(claim, |record| match record.status {
            ControllerActionStatus::Signed => {
                if record.exact_signed_boc_base64.is_none()
                    || record.exact_signed_boc_digest.is_none()
                {
                    anyhow::bail!("signed action has no exact BOC");
                }
                record.status = ControllerActionStatus::Broadcasting;
                record.updated_at_unix = now;
                Ok(())
            }
            ControllerActionStatus::Broadcasting => {
                if record.exact_signed_boc_base64.is_none()
                    || record.exact_signed_boc_digest.is_none()
                {
                    anyhow::bail!("broadcasting action has no exact BOC");
                }
                Ok(())
            }
            _ => anyhow::bail!(
                "only a durable signed or already-broadcasting exact action may be resumed"
            ),
        })
    }

    pub fn reconcile_finalized_state(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        controller_epoch: u64,
        finalized_seqno: u32,
        _now: u64,
    ) -> anyhow::Result<()> {
        validate_generation(account, network_global_id, deployment_id)?;
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            if document.records.iter().any(|record| {
                record.claim.account == account
                    && record.claim.network_global_id == network_global_id
                    && generation_key(&record.claim) != generation
                    && record.status != ControllerActionStatus::Resolved
            }) {
                anyhow::bail!(
                    "Agent Account deployment/network generation changed; explicit owner recovery is required"
                );
            }
            if let Some(high) = document.high_water.get(&generation) {
                if (controller_epoch, finalized_seqno) < (high.controller_epoch, high.seqno) {
                    anyhow::bail!(
                        "Agent Account finalized controller epoch/seqno rolled back; refusing replay"
                    );
                }
            }
            if document.records.iter().any(|record| {
                generation_key(&record.claim) == generation
                    && record.status != ControllerActionStatus::Resolved
                    && (controller_epoch, finalized_seqno)
                        > (record.claim.controller_epoch, record.claim.seqno)
            }) {
                anyhow::bail!(
                    "controller sequence advanced while an exact action is unresolved; provide exact winner/effect proof before changing custody state"
                );
            }
            document.high_water.insert(
                generation.clone(),
                FinalizedHighWater { controller_epoch, seqno: finalized_seqno },
            );
            compact_records(document);
            Ok(())
        })
    }

    /// Atomically bind a caller-verified exact winner to one custody claim,
    /// advance the generation high-water mark, and retain replayable evidence
    /// before any caller-visible output. This performs no network operation.
    pub fn resolve_exact_winner(
        &self,
        claim: &ControllerActionClaim,
        exact_signed_boc_digest: &str,
        finalized_controller_epoch: u64,
        finalized_seqno: u32,
        resolution: ControllerActionResolutionEvidence,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        validate_claim(claim)?;
        validate_resolution_evidence(&resolution)?;
        if !valid_digest(exact_signed_boc_digest) || now == 0 {
            anyhow::bail!("exact winner resolution input is invalid");
        }
        let generation = generation_key(claim);
        self.with_document(|document| {
            if let Some(high) = document.high_water.get(&generation) {
                if (finalized_controller_epoch, finalized_seqno)
                    < (high.controller_epoch, high.seqno)
                {
                    anyhow::bail!(
                        "Agent Account finalized controller epoch/seqno rolled back; refusing replay"
                    );
                }
            }
            let position = document
                .records
                .iter()
                .position(|record| record.claim == *claim)
                .context("exact custody winner claim was not found")?;
            let record = &document.records[position];
            if record.exact_signed_boc_digest.as_deref() != Some(exact_signed_boc_digest) {
                anyhow::bail!("exact winner differs from the custody-signed BOC");
            }
            if record.status == ControllerActionStatus::Resolved {
                if record.exact_winner_resolution.as_ref() != Some(&resolution) {
                    anyhow::bail!("resolved custody action conflicts with different winner evidence");
                }
                return Ok(record.clone());
            }
            if record.status != ControllerActionStatus::Broadcasting {
                anyhow::bail!("only an ambiguously broadcast exact action may be resolved");
            }
            if (finalized_controller_epoch, finalized_seqno)
                <= (claim.controller_epoch, claim.seqno)
            {
                anyhow::bail!("finalized state has not consumed the exact custody sequence");
            }
            if document.records.iter().enumerate().any(|(index, candidate)| {
                index != position
                    && generation_key(&candidate.claim) == generation
                    && candidate.status != ControllerActionStatus::Resolved
                    && (finalized_controller_epoch, finalized_seqno)
                        > (candidate.claim.controller_epoch, candidate.claim.seqno)
            }) {
                anyhow::bail!(
                    "finalized state advanced across another unresolved exact custody action"
                );
            }
            let record = &mut document.records[position];
            record.status = ControllerActionStatus::Resolved;
            record.exact_winner_resolution = Some(resolution);
            record.updated_at_unix = now;
            document.high_water.insert(
                generation,
                FinalizedHighWater {
                    controller_epoch: finalized_controller_epoch,
                    seqno: finalized_seqno,
                },
            );
            let output = record.clone();
            if is_economic_record(&output) {
                self.persist_economic_action_tombstone(document, &output)?;
            }
            compact_records(document);
            Ok(output)
        })
    }

    /// Atomically terminalize one exact signed action after an independently
    /// verified absence proof: expiry-mature with the sequence unconsumed, or
    /// (for an ML-DSA-44 action) superseded, the counters past it while its
    /// auth nonce was never consumed, at the observed checkpoint. Unlike
    /// `resolve_exact_winner`, the checkpoint is allowed to retain the signed
    /// sequence because the exact message was not included. The proof bytes
    /// and digest are persisted before caller output for crash-safe replay.
    pub fn resolve_exact_absence(
        &self,
        claim: &ControllerActionClaim,
        exact_signed_boc_digest: &str,
        checkpoint_controller_epoch: u64,
        checkpoint_seqno: u32,
        resolution: ControllerActionResolutionEvidence,
        now: u64,
    ) -> anyhow::Result<ControllerActionRecord> {
        validate_claim(claim)?;
        validate_resolution_evidence(&resolution)?;
        if !valid_digest(exact_signed_boc_digest) || now == 0 {
            anyhow::bail!("exact absence resolution input is invalid");
        }
        let generation = generation_key(claim);
        self.with_document(|document| {
            if let Some(high) = document.high_water.get(&generation) {
                if (checkpoint_controller_epoch, checkpoint_seqno)
                    < (high.controller_epoch, high.seqno)
                {
                    anyhow::bail!(
                        "Agent Account absence checkpoint rolled back below custody high-water"
                    );
                }
            }
            if (checkpoint_controller_epoch, checkpoint_seqno)
                < (claim.controller_epoch, claim.seqno)
            {
                anyhow::bail!("Agent Account absence checkpoint predates the exact signed action");
            }
            let position = document
                .records
                .iter()
                .position(|record| record.claim == *claim)
                .context("exact custody absence claim was not found")?;
            let record = &document.records[position];
            if record.exact_signed_boc_digest.as_deref() != Some(exact_signed_boc_digest) {
                anyhow::bail!("absence claim differs from the custody-signed BOC");
            }
            if record.status == ControllerActionStatus::Resolved {
                if record.exact_winner_resolution.as_ref() != Some(&resolution) {
                    anyhow::bail!(
                        "resolved custody action conflicts with different absence evidence"
                    );
                }
                return Ok(record.clone());
            }
            if record.status != ControllerActionStatus::Signed
                && record.status != ControllerActionStatus::Broadcasting
            {
                anyhow::bail!(
                    "only an exact signed or ambiguously broadcast action may resolve absent"
                );
            }
            let record = &mut document.records[position];
            record.status = ControllerActionStatus::Resolved;
            record.exact_winner_resolution = Some(resolution);
            record.updated_at_unix = now;
            document.high_water.insert(
                generation,
                FinalizedHighWater {
                    controller_epoch: checkpoint_controller_epoch,
                    seqno: checkpoint_seqno,
                },
            );
            let output = record.clone();
            if is_economic_record(&output) {
                self.persist_economic_action_tombstone(document, &output)?;
            }
            compact_records(document);
            Ok(output)
        })
    }

    /// Retire an inactive, non-frozen deployment generation during the
    /// explicit owner replacement flow. The caller proves that chain state
    /// before invoking this method; the durable high-water entry is retained
    /// so an identical-StateInit rollback still fails closed.
    pub fn retire_generation(
        &self,
        account: &str,
        network_global_id: i32,
        deployment_id: &str,
        now: u64,
    ) -> anyhow::Result<()> {
        validate_generation(account, network_global_id, deployment_id)?;
        let generation = generation_key_parts(account, network_global_id, deployment_id);
        self.with_document(|document| {
            if document.records.iter().any(|record| {
                generation_key(&record.claim) == generation
                    && record.status != ControllerActionStatus::Resolved
                    && now < u64::from(record.claim.valid_until)
            }) {
                anyhow::bail!(
                    "cannot retire Agent Account generation while a controller signature is still valid"
                );
            }
            for record in &mut document.records {
                if generation_key(&record.claim) == generation
                    && record.status != ControllerActionStatus::Resolved
                {
                    record.status = ControllerActionStatus::Resolved;
                    record.exact_signed_boc_base64 = None;
                    record.cancellation_boc_base64 = None;
                    record.updated_at_unix = now;
                }
            }
            for record in document.records.iter().filter(|record| {
                generation_key(&record.claim) == generation && is_economic_record(record)
            }) {
                self.persist_economic_action_tombstone(document, record)?;
            }
            compact_records(document);
            Ok(())
        })
    }

    fn mutate_exact(
        &self,
        claim: &ControllerActionClaim,
        change: impl FnOnce(&mut ControllerActionRecord) -> anyhow::Result<()>,
    ) -> anyhow::Result<ControllerActionRecord> {
        self.with_document(|document| {
            let record = document
                .records
                .iter_mut()
                .find(|record| record.claim == *claim)
                .context("controller action claim not found")?;
            change(record)?;
            let output = record.clone();
            if is_economic_record(&output) {
                self.persist_economic_action_tombstone(document, &output)?;
            }
            Ok(output)
        })
    }

    fn read_economic_action_tombstone(
        &self,
        stable_action_id: &str,
    ) -> anyhow::Result<Option<EconomicActionTombstone>> {
        let filename = economic_action_tombstone_filename(stable_action_id)?;
        let file = match self.openat_file(&filename, OPEN_READ, 0) {
            Ok(file) => file,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        validate_private_regular_file(&file, false, &filename)?;
        let metadata = file.metadata()?;
        if metadata.len() == 0 || metadata.len() > MAX_ECONOMIC_ACTION_TOMBSTONE_BYTES {
            anyhow::bail!("invalid economic stable-action tombstone file");
        }
        let mut raw = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_ECONOMIC_ACTION_TOMBSTONE_BYTES + 1).read_to_end(&mut raw)?;
        let tombstone: EconomicActionTombstone =
            serde_json::from_slice(&raw).context("decode economic stable-action tombstone")?;
        validate_economic_action_tombstone(&tombstone, stable_action_id)?;
        Ok(Some(tombstone))
    }

    fn persist_economic_action_tombstone(
        &self,
        document: &JournalDocument,
        record: &ControllerActionRecord,
    ) -> anyhow::Result<()> {
        let (stable_action_id, authorization_digest) = economic_record_identity(record)?;
        let (owner_id, agent_id) = embedded_owner_agent(record)?;
        let (_, key_id, _, _) = embedded_authority(record)?;
        let high = document
            .economic_authority_high_water
            .get(&economic_authority_key(owner_id, agent_id))
            .context("economic record has no durable custody authorization key")?;
        if high.key_id != key_id {
            anyhow::bail!("economic record key ID differs from its durable custody key");
        }
        let authority_public_key_hex = high.public_key_hex.clone();
        let filename = economic_action_tombstone_filename(stable_action_id)?;
        let mut permanent_record = record.clone();
        if permanent_record.status == ControllerActionStatus::Resolved {
            permanent_record.exact_signed_boc_base64 = None;
            permanent_record.cancellation_boc_base64 = None;
        }
        let terminal_resolution_digest = permanent_record
            .exact_winner_resolution
            .as_ref()
            .map(|resolution| {
                controller_resolution_evidence_digest(
                    &resolution.evidence_kind,
                    &resolution.evidence,
                )
            })
            .transpose()?;
        let mut candidate = EconomicActionTombstone {
            schema: ECONOMIC_ACTION_TOMBSTONE_SCHEMA.to_owned(),
            authority_public_key_hex,
            initial_authorization_digest: authorization_digest.clone(),
            current_authorization_digest: authorization_digest,
            terminal_resolution_digest,
            record: permanent_record,
        };
        if let Some(existing) = self.read_economic_action_tombstone(stable_action_id)? {
            candidate.initial_authorization_digest = existing.initial_authorization_digest.clone();
            validate_economic_tombstone_transition(&existing, &candidate)?;
            if candidate == existing {
                return Ok(());
            }
        } else {
            // Reserve capacity before the first durable representation of a
            // new semantic action. Exact retries and transitions of an
            // existing action remain available even when the ledger is full.
            enforce_economic_tombstone_capacity(self.economic_action_tombstone_usage()?, true)?;
        }
        let raw = serde_json::to_vec(&candidate)?;
        if raw.is_empty() || raw.len() as u64 > MAX_ECONOMIC_ACTION_TOMBSTONE_BYTES {
            anyhow::bail!("economic stable-action tombstone exceeds size limit");
        }
        self.persist_named_file(&filename, &raw)
    }

    fn persist_named_file(&self, filename: &str, raw: &[u8]) -> anyhow::Result<()> {
        let temporary = format!(
            ".{filename}.{}.{}.tmp",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()
        );
        let mut file = self.openat_file(&temporary, OPEN_NEW, 0o600)?;
        let write_result = file.write_all(raw).and_then(|_| file.sync_all());
        drop(file);
        if let Err(error) = write_result {
            unlinkat_best_effort(&self.directory_fd, &temporary);
            return Err(error.into());
        }
        if let Err(error) = self.rename_file(&temporary, filename) {
            unlinkat_best_effort(&self.directory_fd, &temporary);
            return Err(error.into());
        }
        self.directory_fd.sync_all()?;
        Ok(())
    }

    fn economic_action_tombstone_usage(&self) -> anyhow::Result<EconomicTombstoneUsage> {
        #[cfg(not(unix))]
        anyhow::bail!("Agent Account custody tombstones require Unix openat semantics");
        #[cfg(unix)]
        {
            struct DirectoryStream(*mut libc::DIR);
            impl Drop for DirectoryStream {
                fn drop(&mut self) {
                    // SAFETY: fdopendir returned this unique DIR pointer and
                    // ownership has not been transferred elsewhere.
                    unsafe { libc::closedir(self.0) };
                }
            }

            // Open "." relative to the pinned custody descriptor. This creates
            // an independent directory stream for every scan without ever
            // resolving the caller-supplied pathname again.
            let dot = c_filename(".")?;
            // SAFETY: the retained descriptor is open for the journal lifetime
            // and `dot` is a validated, NUL-terminated relative name.
            let scan_fd = unsafe {
                libc::openat(
                    self.directory_fd.as_raw_fd(),
                    dot.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if scan_fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: scan_fd is a newly opened directory descriptor. On
            // success fdopendir owns it; on failure we close it below.
            let stream = unsafe { libc::fdopendir(scan_fd) };
            if stream.is_null() {
                let error = std::io::Error::last_os_error();
                // SAFETY: fdopendir did not take ownership on failure.
                unsafe { libc::close(scan_fd) };
                return Err(error.into());
            }
            let stream = DirectoryStream(stream);
            let mut usage = EconomicTombstoneUsage::default();
            let mut scanned = 0usize;
            loop {
                errno::set_errno(errno::Errno(0));
                // SAFETY: the stream remains owned and open for this loop.
                let entry = unsafe { libc::readdir(stream.0) };
                if entry.is_null() {
                    let error = errno::errno();
                    if error.0 != 0 {
                        anyhow::bail!("read pinned custody directory: {error}");
                    }
                    break;
                }
                // SAFETY: POSIX dirent::d_name is NUL-terminated for a
                // successful readdir result and remains valid until the next
                // call on this stream.
                let name_bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                scanned = scanned.checked_add(1).context("custody entry count overflows")?;
                if scanned > MAX_CUSTODY_DIRECTORY_ENTRIES {
                    anyhow::bail!("Agent Account custody directory entry capacity is exceeded");
                }
                let name = std::str::from_utf8(name_bytes)
                    .context("custody directory contains a non-UTF-8 name")?;
                if !name.starts_with(ECONOMIC_ACTION_TOMBSTONE_PREFIX) {
                    continue;
                }
                let raw = name
                    .strip_prefix(ECONOMIC_ACTION_TOMBSTONE_PREFIX)
                    .and_then(|value| value.strip_suffix(".json"))
                    .context("custody directory contains a malformed economic tombstone name")?;
                if raw.len() != 64
                    || !raw
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                {
                    anyhow::bail!("custody directory contains a malformed economic tombstone name");
                }
                let filename = c_filename(name)?;
                // SAFETY: stat is initialized by a successful fstatat call;
                // the pinned directory descriptor and filename remain valid.
                let mut metadata = unsafe { std::mem::zeroed::<libc::stat>() };
                if unsafe {
                    libc::fstatat(
                        self.directory_fd.as_raw_fd(),
                        filename.as_ptr(),
                        &mut metadata,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
                let size = u64::try_from(metadata.st_size)
                    .context("economic tombstone has a negative byte size")?;
                if metadata.st_mode & libc::S_IFMT != libc::S_IFREG
                    || metadata.st_mode & 0o777 != 0o600
                    || metadata.st_uid != unsafe { libc::geteuid() }
                    || metadata.st_nlink != 1
                    || size == 0
                    || size > MAX_ECONOMIC_ACTION_TOMBSTONE_BYTES
                {
                    anyhow::bail!("invalid private economic stable-action tombstone file");
                }
                usage.count =
                    usage.count.checked_add(1).context("economic tombstone count overflows")?;
                usage.persistent_bytes = usage
                    .persistent_bytes
                    .checked_add(size)
                    .context("economic tombstone byte count overflows")?;
                enforce_economic_tombstone_capacity(usage, false)?;
            }
            Ok(usage)
        }
    }

    fn with_document<T>(
        &self,
        operation: impl FnOnce(&mut JournalDocument) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let lock = self.openat_file(LOCK_FILE, OPEN_LOCK, 0o600)?;
        validate_private_regular_file(&lock, true, LOCK_FILE)?;
        lock.lock_exclusive()?;
        // Reject an already-overfull permanent ledger before loading hot
        // state or executing an operation. This is both a startup bound and a
        // guard against out-of-band file injection.
        enforce_economic_tombstone_capacity(self.economic_action_tombstone_usage()?, false)?;
        let mut document = match self.openat_file(JOURNAL_FILE, OPEN_READ, 0) {
            Ok(file) => {
                validate_private_regular_file(&file, false, JOURNAL_FILE)?;
                let metadata = file.metadata()?;
                if metadata.len() == 0 || metadata.len() > MAX_JOURNAL_BYTES {
                    anyhow::bail!("invalid Agent Account custody journal file");
                }
                let mut raw = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut raw)?;
                let parsed: JournalDocument =
                    serde_json::from_slice(&raw).context("decode Agent Account custody journal")?;
                if parsed.schema != SCHEMA {
                    anyhow::bail!("unknown Agent Account custody journal schema");
                }
                validate_document(&parsed)?;
                parsed
            }
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                JournalDocument { schema: SCHEMA.to_owned(), ..Default::default() }
            }
            Err(error) => return Err(error.into()),
        };
        let original = document.clone();
        // Backfill every legacy economic record into the permanent semantic
        // registry before an operation can compact it. If a prior crash made
        // the write-ahead tombstone newer than the hot journal, restore that
        // exact state instead of authorizing or signing another effect.
        for record in document.records.clone().into_iter().filter(is_economic_record) {
            let (stable_action_id, _) = economic_record_identity(&record)?;
            if let Some(tombstone) = self.read_economic_action_tombstone(stable_action_id)? {
                restore_hot_economic_record(
                    &mut document,
                    &tombstone.record,
                    &tombstone.authority_public_key_hex,
                )?;
                if let Some(current) = document.records.iter().find(|candidate| {
                    economic_record_identity(candidate)
                        .ok()
                        .is_some_and(|(candidate_id, _)| candidate_id == stable_action_id)
                }) {
                    self.persist_economic_action_tombstone(&document, current)?;
                }
            } else {
                self.persist_economic_action_tombstone(&document, &record)?;
            }
        }
        let result = operation(&mut document)?;
        if document != original {
            self.persist(&document)?;
        }
        FileExt::unlock(&lock)?;
        Ok(result)
    }

    fn persist(&self, document: &JournalDocument) -> anyhow::Result<()> {
        let raw = serde_json::to_vec(document)?;
        if raw.len() as u64 > MAX_JOURNAL_BYTES {
            anyhow::bail!("Agent Account custody journal exceeds size limit");
        }
        let temporary = format!(
            ".controller-actions.{}.{}.tmp",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()
        );
        let mut file = self.openat_file(&temporary, OPEN_NEW, 0o600)?;
        let write_result = file.write_all(&raw).and_then(|_| file.sync_all());
        drop(file);
        if let Err(error) = write_result {
            unlinkat_best_effort(&self.directory_fd, &temporary);
            return Err(error.into());
        }
        if let Err(error) = self.rename_file(&temporary, JOURNAL_FILE) {
            unlinkat_best_effort(&self.directory_fd, &temporary);
            return Err(error.into());
        }
        self.directory_fd.sync_all()?;
        Ok(())
    }

    #[cfg(unix)]
    fn rename_file(&self, from: &str, to: &str) -> std::io::Result<()> {
        let from = c_filename(from).map_err(std::io::Error::other)?;
        let to = c_filename(to).map_err(std::io::Error::other)?;
        // SAFETY: both names are validated, NUL-free C strings and the
        // directory descriptor remains open for the duration of renameat.
        let renamed = unsafe {
            libc::renameat(
                self.directory_fd.as_raw_fd(),
                from.as_ptr(),
                self.directory_fd.as_raw_fd(),
                to.as_ptr(),
            )
        };
        if renamed == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    #[cfg(not(unix))]
    fn rename_file(&self, _from: &str, _to: &str) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    #[cfg(not(unix))]
    fn openat_file(&self, _name: &str, _flags: i32, _mode: u32) -> std::io::Result<File> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    #[cfg(unix)]
    fn openat_file(&self, name: &str, flags: i32, mode: libc::mode_t) -> std::io::Result<File> {
        let name = c_filename(name).map_err(std::io::Error::other)?;
        // SAFETY: `name` is NUL-terminated and the returned owned descriptor is
        // converted to `File` exactly once.
        let fd = unsafe {
            libc::openat(
                self.directory_fd.as_raw_fd(),
                name.as_ptr(),
                flags,
                libc::c_uint::from(mode),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: openat returned a fresh owned file descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn economic_action_tombstone_filename(stable_action_id: &str) -> anyhow::Result<String> {
    let raw = stable_action_id
        .strip_prefix("sha256:")
        .context("economic stable action has no sha256 prefix")?;
    if raw.len() != 64
        || !raw.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        anyhow::bail!("economic stable action is not a canonical SHA-256 digest");
    }
    Ok(format!("{ECONOMIC_ACTION_TOMBSTONE_PREFIX}{raw}.json"))
}

fn enforce_economic_tombstone_capacity(
    usage: EconomicTombstoneUsage,
    creating_new: bool,
) -> anyhow::Result<()> {
    if usage.count > MAX_ECONOMIC_ACTION_TOMBSTONES
        || usage.persistent_bytes > MAX_ECONOMIC_ACTION_TOMBSTONE_TOTAL_BYTES
    {
        anyhow::bail!("Agent Account custody permanent replay ledger exceeds its hard capacity");
    }
    let reserved_count = usage
        .count
        .checked_add(usize::from(creating_new))
        .context("economic tombstone reservation count overflows")?;
    if reserved_count > MAX_ECONOMIC_ACTION_TOMBSTONES {
        anyhow::bail!(
            "Agent Account custody permanent replay ledger reached its {}-action capacity",
            MAX_ECONOMIC_ACTION_TOMBSTONES
        );
    }
    let worst_case_reserved_bytes = u64::try_from(reserved_count)?
        .checked_mul(MAX_ECONOMIC_ACTION_TOMBSTONE_BYTES)
        .context("economic tombstone byte reservation overflows")?;
    if worst_case_reserved_bytes > MAX_ECONOMIC_ACTION_TOMBSTONE_TOTAL_BYTES {
        anyhow::bail!(
            "Agent Account custody permanent replay ledger reached its {}-byte aggregate capacity",
            MAX_ECONOMIC_ACTION_TOMBSTONE_TOTAL_BYTES
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn unlinkat_best_effort(_directory: &File, _filename: &str) {}

#[cfg(unix)]
fn unlinkat_best_effort(directory: &File, filename: &str) {
    let Ok(filename) = c_filename(filename) else {
        return;
    };
    // SAFETY: the directory descriptor remains open and the name is validated.
    unsafe {
        libc::unlinkat(directory.as_raw_fd(), filename.as_ptr(), 0);
    }
}

fn is_economic_record(record: &ControllerActionRecord) -> bool {
    record.economic_authorization.is_some() || record.economic_effect_authorization.is_some()
}

fn action_status_rank(status: &ControllerActionStatus) -> u8 {
    match status {
        ControllerActionStatus::Claimed => 0,
        ControllerActionStatus::Signed => 1,
        ControllerActionStatus::Broadcasting => 2,
        ControllerActionStatus::Resolved => 3,
    }
}

fn economic_record_identity(record: &ControllerActionRecord) -> anyhow::Result<(&str, String)> {
    match (&record.economic_authorization, &record.economic_effect_authorization) {
        (Some(authorization), None) => Ok((
            &authorization.stable_action_id,
            format!(
                "sha256:{}",
                hex::encode(Sha256::digest(economic_authorization_preimage(authorization)?))
            ),
        )),
        (None, Some(authorization)) => Ok((
            &authorization.stable_action_id,
            format!(
                "sha256:{}",
                hex::encode(Sha256::digest(economic_effect_authorization_preimage(authorization)?))
            ),
        )),
        _ => anyhow::bail!("economic tombstone record must contain exactly one authorization"),
    }
}

fn embedded_authority(record: &ControllerActionRecord) -> anyhow::Result<(&str, &str, u64, &str)> {
    match (&record.economic_authorization, &record.economic_effect_authorization) {
        (Some(authorization), None) => Ok((
            &authorization.authority_id,
            &authorization.key_id,
            authorization.writer_generation,
            &authorization.writer_fence_digest,
        )),
        (None, Some(authorization)) => Ok((
            &authorization.authority_id,
            &authorization.key_id,
            authorization.writer_generation,
            &authorization.writer_fence_digest,
        )),
        _ => anyhow::bail!("economic tombstone record must contain exactly one authorization"),
    }
}

fn embedded_owner_agent(record: &ControllerActionRecord) -> anyhow::Result<(&str, &str)> {
    match (&record.economic_authorization, &record.economic_effect_authorization) {
        (Some(authorization), None) => Ok((&authorization.owner_id, &authorization.agent_id)),
        (None, Some(authorization)) => Ok((&authorization.owner_id, &authorization.agent_id)),
        _ => anyhow::bail!("economic tombstone record must contain exactly one authorization"),
    }
}

fn validate_economic_action_tombstone(
    tombstone: &EconomicActionTombstone,
    expected_stable_action_id: &str,
) -> anyhow::Result<()> {
    if tombstone.schema != ECONOMIC_ACTION_TOMBSTONE_SCHEMA
        || !valid_digest(&tombstone.initial_authorization_digest)
        || !valid_digest(&tombstone.current_authorization_digest)
    {
        anyhow::bail!("invalid economic stable-action tombstone envelope");
    }
    let (stable_action_id, current_authorization_digest) =
        economic_record_identity(&tombstone.record)?;
    if stable_action_id != expected_stable_action_id
        || tombstone.current_authorization_digest != current_authorization_digest
    {
        anyhow::bail!("economic tombstone identity or authorization digest mismatch");
    }
    let terminal_digest = tombstone
        .record
        .exact_winner_resolution
        .as_ref()
        .map(|resolution| {
            controller_resolution_evidence_digest(&resolution.evidence_kind, &resolution.evidence)
        })
        .transpose()?;
    if terminal_digest != tombstone.terminal_resolution_digest
        || (terminal_digest.is_some()
            && tombstone.record.status != ControllerActionStatus::Resolved)
    {
        anyhow::bail!("economic tombstone has invalid terminal evidence binding");
    }

    let (owner_id, agent_id) = embedded_owner_agent(&tombstone.record)?;
    let (authority_id, key_id, writer_generation, writer_fence_digest) =
        embedded_authority(&tombstone.record)?;
    let high = EconomicAuthorityHighWater {
        authority_id: authority_id.to_owned(),
        key_id: key_id.to_owned(),
        public_key_hex: tombstone.authority_public_key_hex.clone(),
        writer_generation,
        writer_fence_digest: writer_fence_digest.to_owned(),
    };
    // The tombstone key must derive the embedded key ID; validate_document
    // then re-verifies the embedded proof with it.
    validate_high_water(&high)?;
    let mut document = JournalDocument { schema: SCHEMA.to_owned(), ..Default::default() };
    document.economic_authority_high_water.insert(economic_authority_key(owner_id, agent_id), high);
    document.records.push(tombstone.record.clone());
    validate_document(&document)
}

fn validate_economic_tombstone_transition(
    existing: &EconomicActionTombstone,
    candidate: &EconomicActionTombstone,
) -> anyhow::Result<()> {
    let (existing_id, _) = economic_record_identity(&existing.record)?;
    let (candidate_id, _) = economic_record_identity(&candidate.record)?;
    validate_economic_action_tombstone(existing, existing_id)?;
    validate_economic_action_tombstone(candidate, candidate_id)?;
    if existing_id != candidate_id
        || existing.authority_public_key_hex != candidate.authority_public_key_hex
        || existing.record.claim != candidate.record.claim
        || existing.initial_authorization_digest != candidate.initial_authorization_digest
        || action_status_rank(&candidate.record.status)
            < action_status_rank(&existing.record.status)
        || candidate.record.created_at_unix != existing.record.created_at_unix
        || candidate.record.updated_at_unix < existing.record.updated_at_unix
    {
        anyhow::bail!("economic stable-action tombstone cannot change or regress its frozen claim");
    }
    match (
        &existing.record.economic_authorization,
        &candidate.record.economic_authorization,
        &existing.record.economic_effect_authorization,
        &candidate.record.economic_effect_authorization,
    ) {
        (Some(left), Some(right), None, None) if same_economic_payment(left, right) => {
            if left != right
                && (existing.record.status == ControllerActionStatus::Resolved
                    || right.writer_generation <= left.writer_generation)
            {
                anyhow::bail!("economic payment authorization replacement is stale or terminal");
            }
        }
        (None, None, Some(left), Some(right)) if same_economic_effect(left, right) => {
            if left != right
                && (existing.record.status == ControllerActionStatus::Resolved
                    || right.writer_generation <= left.writer_generation)
            {
                anyhow::bail!("economic effect authorization replacement is stale or terminal");
            }
        }
        _ => anyhow::bail!("economic stable action changed its owner, Agent, or semantic effect"),
    }
    if existing.record.exact_signed_boc_digest.is_some()
        && existing.record.exact_signed_boc_digest != candidate.record.exact_signed_boc_digest
        || existing.record.exact_signed_boc_base64.is_some()
            && candidate.record.status != ControllerActionStatus::Resolved
            && existing.record.exact_signed_boc_base64 != candidate.record.exact_signed_boc_base64
        || existing.record.cancellation_identity.is_some()
            && existing.record.cancellation_identity != candidate.record.cancellation_identity
        || existing.record.cancellation_boc_base64.is_some()
            && candidate.record.status != ControllerActionStatus::Resolved
            && existing.record.cancellation_boc_base64 != candidate.record.cancellation_boc_base64
        || existing.terminal_resolution_digest.is_some()
            && existing.terminal_resolution_digest != candidate.terminal_resolution_digest
    {
        anyhow::bail!("economic stable action changed signed bytes or terminal evidence");
    }
    Ok(())
}

fn restore_hot_economic_record(
    document: &mut JournalDocument,
    permanent: &ControllerActionRecord,
    public_key_hex: &str,
) -> anyhow::Result<()> {
    restore_economic_authority_high_water(document, permanent, public_key_hex)?;
    let (stable_action_id, _) = economic_record_identity(permanent)?;
    let matching: Vec<_> = document
        .records
        .iter()
        .enumerate()
        .filter_map(|(index, record)| {
            economic_record_identity(record)
                .ok()
                .and_then(|(candidate, _)| (candidate == stable_action_id).then_some(index))
        })
        .collect();
    if matching.len() > 1 {
        anyhow::bail!("custody journal repeats an owner-wide economic stable action");
    }
    if let Some(index) = matching.first().copied() {
        let hot = &document.records[index];
        if hot.claim != permanent.claim
            || !same_optional_economic_payment(
                hot.economic_authorization.as_ref(),
                permanent.economic_authorization.as_ref(),
            ) && !same_optional_economic_effect(
                hot.economic_effect_authorization.as_ref(),
                permanent.economic_effect_authorization.as_ref(),
            )
        {
            anyhow::bail!("custody hot journal conflicts with permanent semantic action");
        }
        let hot_generation = economic_record_writer_generation(hot)?;
        let permanent_generation = economic_record_writer_generation(permanent)?;
        if action_status_rank(&permanent.status) > action_status_rank(&hot.status)
            || permanent_generation > hot_generation
        {
            document.records[index] = permanent.clone();
        }
        return Ok(());
    }
    if permanent.status == ControllerActionStatus::Resolved {
        return Ok(());
    }
    if document.records.iter().any(|record| {
        generation_key(&record.claim) == generation_key(&permanent.claim)
            && record.status != ControllerActionStatus::Resolved
    }) {
        anyhow::bail!("permanent economic action conflicts with an active controller sequence");
    }
    if document.records.len() >= MAX_TOTAL_RECORDS {
        anyhow::bail!("Agent Account custody journal has too many active records");
    }
    document.records.push(permanent.clone());
    Ok(())
}

fn restore_economic_authority_high_water(
    document: &mut JournalDocument,
    permanent: &ControllerActionRecord,
    public_key_hex: &str,
) -> anyhow::Result<()> {
    let (owner_id, agent_id) = embedded_owner_agent(permanent)?;
    let (authority_id, key_id, writer_generation, writer_fence_digest) =
        embedded_authority(permanent)?;
    let key = economic_authority_key(owner_id, agent_id);
    if let Some(high) = document.economic_authority_high_water.get(&key) {
        if high.authority_id != authority_id
            || high.key_id != key_id
            || high.public_key_hex != public_key_hex
        {
            anyhow::bail!("permanent economic action conflicts with the pinned Action Authority");
        }
        if writer_generation < high.writer_generation {
            if permanent.status != ControllerActionStatus::Resolved {
                anyhow::bail!("stale nonterminal economic tombstone cannot be restored");
            }
            return Ok(());
        }
        if writer_generation == high.writer_generation
            && !high.writer_fence_digest.is_empty()
            && high.writer_fence_digest != writer_fence_digest
        {
            anyhow::bail!("economic tombstone equivocates at one writer generation");
        }
    }
    document.economic_authority_high_water.insert(
        key,
        EconomicAuthorityHighWater {
            authority_id: authority_id.to_owned(),
            key_id: key_id.to_owned(),
            public_key_hex: public_key_hex.to_owned(),
            writer_generation,
            writer_fence_digest: writer_fence_digest.to_owned(),
        },
    );
    Ok(())
}

fn economic_record_writer_generation(record: &ControllerActionRecord) -> anyhow::Result<u64> {
    match (&record.economic_authorization, &record.economic_effect_authorization) {
        (Some(authorization), None) => Ok(authorization.writer_generation),
        (None, Some(authorization)) => Ok(authorization.writer_generation),
        _ => anyhow::bail!("economic record must have exactly one authorization"),
    }
}

fn same_optional_economic_payment(
    left: Option<&EconomicActionAuthorization>,
    right: Option<&EconomicActionAuthorization>,
) -> bool {
    matches!((left, right), (Some(left), Some(right)) if same_economic_payment(left, right))
}

fn same_optional_economic_effect(
    left: Option<&EconomicEffectAuthorization>,
    right: Option<&EconomicEffectAuthorization>,
) -> bool {
    matches!((left, right), (Some(left), Some(right)) if same_economic_effect(left, right))
}

fn same_unsigned_claim(left: &ControllerActionClaim, right: &ControllerActionClaim) -> bool {
    left.account == right.account
        && left.network_global_id == right.network_global_id
        && left.network_domain == right.network_domain
        && left.deployment_id == right.deployment_id
        && left.controller_epoch == right.controller_epoch
        && left.seqno == right.seqno
        && left.target == right.target
        && left.value_atomic == right.value_atomic
        && left.body_hash == right.body_hash
        && left.state_init_hash == right.state_init_hash
        && left.action_kind == right.action_kind
        && left.idempotency_key == right.idempotency_key
        && left.action_identity == right.action_identity
}

fn same_economic_payment(
    left: &EconomicActionAuthorization,
    right: &EconomicActionAuthorization,
) -> bool {
    left.schema_version == right.schema_version
        && left.authority_id == right.authority_id
        && left.owner_id == right.owner_id
        && left.agent_id == right.agent_id
        && left.source_account == right.source_account
        && left.network_id == right.network_id
        && left.network_global_id == right.network_global_id
        && left.network_domain == right.network_domain
        && left.stable_action_id == right.stable_action_id
        && left.exact_request_digest == right.exact_request_digest
        && left.agreement_payment_request_digest == right.agreement_payment_request_digest
        && left.sponsorship_finality_profile_cbor_digest
            == right.sponsorship_finality_profile_cbor_digest
        && left.sponsorship_release_profile_digest == right.sponsorship_release_profile_digest
        && left.sponsorship_corroboration_snapshot_identity
            == right.sponsorship_corroboration_snapshot_identity
        && left.policy_revision == right.policy_revision
        && left.mandate_digest == right.mandate_digest
        && left.approval_digest_or_zero == right.approval_digest_or_zero
        && left.agreement_body_digest == right.agreement_body_digest
        && left.obligation_instance_id == right.obligation_instance_id
        && left.destination == right.destination
        && left.amount_atomic == right.amount_atomic
        && left.expires_at_unix == right.expires_at_unix
        && left.key_id == right.key_id
}

/// Two payment authorizations are the same signed statement when every field
/// but the proof is equal. ML-DSA-44 signing is hedged, so an unchanged
/// authorization re-signed for a retry carries another valid proof; the
/// caller has already verified that proof against the pinned key, and the
/// journal keeps the proof it first admitted.
fn same_unsigned_payment(
    left: &EconomicActionAuthorization,
    right: &EconomicActionAuthorization,
) -> bool {
    let mut left = left.clone();
    left.proof.clear();
    let mut right = right.clone();
    right.proof.clear();
    left == right
}

fn same_optional_unsigned_payment(
    left: Option<&EconomicActionAuthorization>,
    right: Option<&EconomicActionAuthorization>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => same_unsigned_payment(left, right),
        _ => false,
    }
}

/// The effect counterpart of [`same_unsigned_payment`].
fn same_unsigned_effect(
    left: &EconomicEffectAuthorization,
    right: &EconomicEffectAuthorization,
) -> bool {
    let mut left = left.clone();
    left.proof.clear();
    let mut right = right.clone();
    right.proof.clear();
    left == right
}

fn same_economic_effect(
    left: &EconomicEffectAuthorization,
    right: &EconomicEffectAuthorization,
) -> bool {
    left.schema_version == right.schema_version
        && left.profile == right.profile
        && left.authority_id == right.authority_id
        && left.owner_id == right.owner_id
        && left.agent_id == right.agent_id
        && left.source_account == right.source_account
        && left.network_id == right.network_id
        && left.network_global_id == right.network_global_id
        && left.network_domain == right.network_domain
        && left.action_kind == right.action_kind
        && left.effect_kind == right.effect_kind
        && left.stable_action_id == right.stable_action_id
        && left.exact_request_digest == right.exact_request_digest
        && left.policy_revision == right.policy_revision
        && left.mandate_digest == right.mandate_digest
        && left.approval_digest_or_zero == right.approval_digest_or_zero
        && left.agreement_body_digest == right.agreement_body_digest
        && left.obligation_id == right.obligation_id
        && left.destination == right.destination
        && left.amount_nanotos == right.amount_nanotos
        && left.body_hash == right.body_hash
        && left.state_init_hash_or_zero == right.state_init_hash_or_zero
        && left.source_agent_account_code_hash == right.source_agent_account_code_hash
        && left.market_id == right.market_id
        && left.market_address == right.market_address
        && left.market_config_hash == right.market_config_hash
        && left.market_code_hash == right.market_code_hash
        && left.expires_at_unix == right.expires_at_unix
        && left.key_id == right.key_id
}

fn validate_prediction_relay_recovery_boundary(
    boundary: &PredictionRelayRecoveryBoundary,
) -> anyhow::Result<()> {
    let cursor = &boundary.source_cursor;
    let checkpoint = &boundary.masterchain_checkpoint;
    anyhow::ensure!(
        !cursor.account_address.is_empty()
            && cursor.account_address.len() <= 128
            && (cursor.last_logical_time == 0 && cursor.last_transaction_hash.is_empty()
                || cursor.last_logical_time != 0 && valid_digest(&cursor.last_transaction_hash))
            && checkpoint.workchain_id == -1
            && checkpoint.sequence_number != 0
            && checkpoint.sequence_number == checkpoint.masterchain_sequence_number
            && valid_digest(&checkpoint.root_hash)
            && valid_digest(&checkpoint.file_hash),
        "invalid Prediction relay recovery boundary"
    );
    Ok(())
}

fn validate_claim(claim: &ControllerActionClaim) -> anyhow::Result<()> {
    validate_generation(&claim.account, claim.network_global_id, &claim.deployment_id)?;
    if let Some(network) = &claim.network_domain {
        validate_network_domain(network)?;
        let source = claim
            .account
            .parse::<MsgAddressInt>()
            .context("controller claim source account is invalid")?;
        if network.global_id != claim.network_global_id
            || network.workchain_id != source.workchain_id()
        {
            anyhow::bail!("controller claim network pin conflicts with its global ID or workchain");
        }
    }
    if claim.network_global_id == 0
        || !matches!(
            claim.action_kind.as_str(),
            "agent-native-send"
                | MLDSA44_NATIVE_SEND_ACTION_KIND
                | "agent-task-send"
                | "agent-deploy-send"
                | "agent-checked-contract-call-v2"
        )
        || !valid_idempotency_key(&claim.idempotency_key)
        || !valid_digest(&claim.action_identity)
        || claim.target.is_empty()
        || claim.target.len() > 128
        || claim.value_atomic == 0
        || claim.valid_until == 0
        || claim.body_hash.as_ref().is_some_and(|value| !valid_cell_digest(value))
        || claim.state_init_hash.as_ref().is_some_and(|value| !valid_cell_digest(value))
        || (is_native_send_kind(&claim.action_kind) && claim.body_hash.is_some())
        || (is_native_send_kind(&claim.action_kind) && claim.state_init_hash.is_some())
        || (claim.action_kind == MLDSA44_NATIVE_SEND_ACTION_KIND) != claim.auth_module.is_some()
        || (claim.action_kind == "agent-task-send"
            && (claim.body_hash.is_none() || claim.state_init_hash.is_some()))
        || (claim.action_kind == "agent-checked-contract-call-v2"
            && (claim.body_hash.is_none() || claim.state_init_hash.is_some()))
        || (claim.action_kind == "agent-deploy-send"
            && (claim.body_hash.is_none() || claim.state_init_hash.is_none()))
    {
        anyhow::bail!("invalid controller action claim");
    }
    if let Some(module) = &claim.auth_module {
        let module = module
            .parse::<MsgAddressInt>()
            .context("controller claim authentication module is invalid")?;
        let account = claim
            .account
            .parse::<MsgAddressInt>()
            .context("controller claim source account is invalid")?;
        crate::agent_account_auth::check_module_address(&module, &account)?;
    }
    Ok(())
}

/// A bodyless single native transfer, authorized by the Ed25519 controller or
/// through the ML-DSA-44 module.
fn is_native_send_kind(kind: &str) -> bool {
    kind == "agent-native-send" || kind == MLDSA44_NATIVE_SEND_ACTION_KIND
}

fn admit_claim(
    document: &mut JournalDocument,
    claim: ControllerActionClaim,
    economic_authorization: Option<EconomicActionAuthorization>,
    now: u64,
) -> anyhow::Result<(ControllerActionRecord, bool)> {
    let generation = generation_key(&claim);
    if document.epoch_change_fences.contains_key(&generation) {
        anyhow::bail!(
            "an authentication change of this Agent Account is in progress; finish it (mldsa44-install) before claiming actions"
        );
    }
    if document.records.iter().any(|record| {
        record.claim.account == claim.account
            && record.claim.network_global_id == claim.network_global_id
            && generation_key(&record.claim) != generation
            && record.status != ControllerActionStatus::Resolved
    }) {
        anyhow::bail!(
            "Agent Account deployment/network generation changed; explicit owner recovery is required"
        );
    }
    if let Some(high) = document.high_water.get(&generation)
        && (claim.controller_epoch, claim.seqno) < (high.controller_epoch, high.seqno)
    {
        anyhow::bail!(
            "Agent Account controller epoch/seqno rollback requires explicit owner recovery"
        );
    }
    if let Some(record) = document.records.iter().find(|record| {
        generation_key(&record.claim) == generation
            && record.claim.idempotency_key == claim.idempotency_key
    }) {
        if record.claim != claim
            || !same_optional_unsigned_payment(
                record.economic_authorization.as_ref(),
                economic_authorization.as_ref(),
            )
        {
            anyhow::bail!("controller action identity was reused with different semantics");
        }
        return Ok((record.clone(), false));
    }
    for record in &document.records {
        if generation_key(&record.claim) != generation
            || record.status == ControllerActionStatus::Resolved
        {
            continue;
        }
        if record.claim == claim
            && same_optional_unsigned_payment(
                record.economic_authorization.as_ref(),
                economic_authorization.as_ref(),
            )
        {
            return Ok((record.clone(), false));
        }
        anyhow::bail!("another primary controller action already owns this Agent Account sequence");
    }
    if document.records.len() >= MAX_TOTAL_RECORDS {
        anyhow::bail!("Agent Account custody journal has too many records");
    }
    document.high_water.entry(generation).or_insert(FinalizedHighWater {
        controller_epoch: claim.controller_epoch,
        seqno: claim.seqno,
    });
    let record = ControllerActionRecord {
        claim,
        status: ControllerActionStatus::Claimed,
        exact_signed_boc_base64: None,
        exact_signed_boc_digest: None,
        cancellation_identity: None,
        cancellation_boc_base64: None,
        economic_authorization,
        economic_effect_authorization: None,
        prediction_relay_recovery_boundary: None,
        exact_winner_resolution: None,
        mldsa44_relays: Vec::new(),
        created_at_unix: now,
        updated_at_unix: now,
    };
    document.records.push(record.clone());
    compact_records(document);
    Ok((record, true))
}

fn admit_economic_high_water(
    document: &mut JournalDocument,
    owner_id: &str,
    agent_id: &str,
    authority_id: &str,
    key_id: &str,
    writer_generation: u64,
    writer_fence_digest: &str,
    expected_authority_id: &str,
    expected_public_key: &[u8],
) -> anyhow::Result<()> {
    let authority_key = economic_authority_key(owner_id, agent_id);
    let (expected_key_id, public_key_hex) = custody_key_identity(expected_public_key)?;
    if authority_id != expected_authority_id || key_id != expected_key_id {
        anyhow::bail!("economic action is not issued by the pinned authority");
    }
    if let Some(high) = document.economic_authority_high_water.get(&authority_key) {
        if high.authority_id != expected_authority_id
            || high.key_id != expected_key_id
            || high.public_key_hex != public_key_hex
        {
            anyhow::bail!(
                "custody Action Authority identity changed; explicit owner recovery is required"
            );
        }
        if writer_generation < high.writer_generation {
            anyhow::bail!("stale writer generation cannot authorize a custody effect");
        }
        if writer_generation == high.writer_generation
            && !high.writer_fence_digest.is_empty()
            && writer_fence_digest != high.writer_fence_digest
        {
            anyhow::bail!("writer generation equivocates between authority fences");
        }
    }
    document.economic_authority_high_water.insert(
        authority_key,
        EconomicAuthorityHighWater {
            authority_id: expected_authority_id.to_owned(),
            key_id: expected_key_id,
            public_key_hex,
            writer_generation,
            writer_fence_digest: writer_fence_digest.to_owned(),
        },
    );
    Ok(())
}

fn validate_economic_authorization(
    authorization: &EconomicActionAuthorization,
    expected_authority_id: &str,
    expected_public_key: &[u8],
    now: u64,
) -> anyhow::Result<()> {
    if authorization.authority_id != expected_authority_id
        || now == 0
        || now >= authorization.expires_at_unix
    {
        anyhow::bail!("economic authorization is expired or not issued by the pinned authority");
    }
    let preimage = economic_authorization_preimage(authorization)?;
    let digest: [u8; 32] = Sha256::digest(preimage).into();
    verify_custody_authorization(
        &digest,
        &authorization.key_id,
        &authorization.proof,
        expected_public_key,
    )
    .context("economic authorization proof is invalid")
}

const ED25519_CUSTODY_REFUSAL: &str = "Ed25519 custody authorization keys and proofs are not \
     accepted; the custody authorization key is ML-DSA-44";

/// Parses an owner pin of the custody authorization key: the 1,312-byte
/// ML-DSA-44 public key as 2,624 lowercase hex characters. A 32-byte
/// (Ed25519-length) key is refused explicitly.
pub fn parse_custody_authorization_public_key_hex(text: &str) -> anyhow::Result<Vec<u8>> {
    if text.len() == 64 || text.starts_with("ed25519:") {
        anyhow::bail!(ED25519_CUSTODY_REFUSAL);
    }
    if text.len() != NATIVE_REGISTRY_PUBLIC_KEY_BYTES * 2
        || !text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        anyhow::bail!(
            "the custody authorization key is a {NATIVE_REGISTRY_PUBLIC_KEY_BYTES}-byte \
             ML-DSA-44 public key in lowercase hex"
        );
    }
    hex::decode(text).context("decode the custody authorization key")
}

/// Parses an owner pin of the custody authorization key and returns the key
/// bytes and their `mldsa44:` key ID text.
pub fn custody_authorization_pin(text: &str) -> anyhow::Result<(Vec<u8>, String)> {
    let key = parse_custody_authorization_public_key_hex(text)?;
    let (key_id, _) = custody_key_identity(&key)?;
    Ok((key, key_id))
}

/// The key ID text and lowercase hex of a pinned custody authorization key.
fn custody_key_identity(public_key: &[u8]) -> anyhow::Result<(String, String)> {
    if public_key.len() == 32 {
        anyhow::bail!(ED25519_CUSTODY_REFUSAL);
    }
    let key_id = controller_key_id(public_key)?;
    Ok((mldsa44_key_id_text(&key_id), hex::encode(public_key)))
}

/// Checks one stored high-water entry: canonical key bytes that derive its
/// canonical key ID. Returns the key bytes.
fn validate_high_water(high: &EconomicAuthorityHighWater) -> anyhow::Result<Vec<u8>> {
    let key = parse_custody_authorization_public_key_hex(&high.public_key_hex)
        .context("stored custody authorization key is malformed")?;
    let (derived, _) = custody_key_identity(&key)?;
    parse_mldsa44_key_id_text(&high.key_id).context("stored custody key ID is malformed")?;
    if derived != high.key_id || high.authority_id.is_empty() {
        anyhow::bail!("stored custody authorization key does not derive its key ID");
    }
    Ok(key)
}

/// Verifies one custody authorization proof: the carried key ID must be the
/// canonical ID of the pinned key, and the proof a canonical Pure ML-DSA-44
/// signature by that key over the 32-byte preimage digest under
/// `TOS-CUSTODY-AUTHORIZATION-V1`.
fn verify_custody_authorization(
    digest: &[u8; 32],
    key_id: &str,
    proof: &str,
    pinned_key: &[u8],
) -> anyhow::Result<()> {
    if key_id.starts_with("ed25519:") || proof.starts_with("ed25519:") {
        anyhow::bail!(ED25519_CUSTODY_REFUSAL);
    }
    let carried = parse_mldsa44_key_id_text(key_id)?;
    let (pinned_id, _) = custody_key_identity(pinned_key)?;
    if mldsa44_key_id_text(&carried) != pinned_id {
        anyhow::bail!("custody authorization key ID is not the pinned custody key");
    }
    let signature = parse_mldsa44_signature_text(proof)?;
    verify_ml_dsa_44(pinned_key, &signature, digest, CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT)
}

fn economic_authorization_preimage(
    authorization: &EconomicActionAuthorization,
) -> anyhow::Result<Vec<u8>> {
    let digests = [
        &authorization.stable_action_id,
        &authorization.exact_request_digest,
        &authorization.writer_fence_digest,
        &authorization.mandate_digest,
        &authorization.approval_digest_or_zero,
        &authorization.agreement_body_digest,
        &authorization.obligation_instance_id,
    ];
    let network_domain = authorization
        .network_domain
        .as_ref()
        .context("economic authorization has no full network-domain pin")?;
    validate_network_domain(network_domain)?;
    let payment_request_digest_valid = match authorization.schema_version {
        2 => {
            authorization.agreement_payment_request_digest.is_none()
                && authorization.sponsorship_finality_profile_cbor_digest.is_none()
                && authorization.sponsorship_release_profile_digest.is_none()
                && authorization.sponsorship_corroboration_snapshot_identity.is_none()
        }
        3 => authorization
            .agreement_payment_request_digest
            .as_ref()
            .is_some_and(|value| valid_digest(value)),
        _ => false,
    };
    let sponsorship_binding_valid = match (
        &authorization.sponsorship_finality_profile_cbor_digest,
        &authorization.sponsorship_release_profile_digest,
        &authorization.sponsorship_corroboration_snapshot_identity,
    ) {
        (None, None, None) => true,
        (Some(finality), Some(release), Some(snapshot)) => {
            valid_digest(finality) && valid_digest(release) && valid_digest(snapshot)
        }
        _ => false,
    };
    if !payment_request_digest_valid
        || !sponsorship_binding_valid
        || authorization.authority_id.is_empty()
        || authorization.authority_id.len() > 256
        || authorization.owner_id.is_empty()
        || authorization.owner_id.len() > 256
        || authorization.agent_id.is_empty()
        || authorization.agent_id.len() > 256
        || authorization.source_account.is_empty()
        || authorization.source_account.len() > 256
        || authorization.network_id.is_empty()
        || authorization.network_id.len() > 128
        || authorization.network_global_id == 0
        || authorization.network_id != network_domain.network_id
        || authorization.network_global_id != network_domain.global_id
        || authorization.writer_generation == 0
        || authorization.policy_revision == 0
        || authorization.destination.is_empty()
        || authorization.destination.len() > 256
        || authorization.amount_atomic == 0
        || authorization.expires_at_unix == 0
        || digests.iter().any(|value| !valid_digest(value))
    {
        anyhow::bail!("economic authorization body is invalid");
    }
    let mut output = Vec::new();
    output.extend_from_slice(b"TOS-EAA\0");
    output.extend_from_slice(&authorization.schema_version.to_be_bytes());
    for value in [
        &authorization.authority_id,
        &authorization.owner_id,
        &authorization.agent_id,
        &authorization.source_account,
        &authorization.network_id,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.network_global_id.to_be_bytes());
    write_network_domain(&mut output, network_domain)?;
    for value in [&authorization.stable_action_id, &authorization.exact_request_digest] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    if let Some(value) = &authorization.agreement_payment_request_digest {
        write_lp32(&mut output, value.as_bytes())?;
    }
    if let (Some(finality), Some(release), Some(snapshot)) = (
        &authorization.sponsorship_finality_profile_cbor_digest,
        &authorization.sponsorship_release_profile_digest,
        &authorization.sponsorship_corroboration_snapshot_identity,
    ) {
        write_lp32(&mut output, finality.as_bytes())?;
        write_lp32(&mut output, release.as_bytes())?;
        write_lp32(&mut output, snapshot.as_bytes())?;
    }
    output.extend_from_slice(&authorization.writer_generation.to_be_bytes());
    write_lp32(&mut output, authorization.writer_fence_digest.as_bytes())?;
    output.extend_from_slice(&authorization.policy_revision.to_be_bytes());
    for value in [
        &authorization.mandate_digest,
        &authorization.approval_digest_or_zero,
        &authorization.agreement_body_digest,
        &authorization.obligation_instance_id,
        &authorization.destination,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.amount_atomic.to_be_bytes());
    output.extend_from_slice(&authorization.expires_at_unix.to_be_bytes());
    Ok(output)
}

fn validate_economic_effect_authorization(
    authorization: &EconomicEffectAuthorization,
    expected_authority_id: &str,
    expected_public_key: &[u8],
    now: u64,
) -> anyhow::Result<()> {
    if authorization.authority_id != expected_authority_id
        || now == 0
        || now >= authorization.expires_at_unix
    {
        anyhow::bail!("economic effect is expired or not issued by the pinned authority");
    }
    let preimage = economic_effect_authorization_preimage(authorization)?;
    let digest: [u8; 32] = Sha256::digest(preimage).into();
    verify_custody_authorization(
        &digest,
        &authorization.key_id,
        &authorization.proof,
        expected_public_key,
    )
    .context("economic effect authorization proof is invalid")
}

fn effect_network_global_id(authorization: &EconomicEffectAuthorization) -> anyhow::Result<i32> {
    if authorization.profile == PREDICTION_CUSTODY_EFFECT_PROFILE_V1 {
        return Ok(authorization
            .network_domain
            .as_ref()
            .context("prediction effect has no network domain")?
            .global_id);
    }
    Ok(authorization.network_global_id)
}

fn economic_effect_authorization_preimage(
    authorization: &EconomicEffectAuthorization,
) -> anyhow::Result<Vec<u8>> {
    if authorization.profile == PREDICTION_CUSTODY_EFFECT_PROFILE_V1 {
        return prediction_effect_authorization_preimage(authorization);
    }
    agreement_effect_authorization_preimage(authorization)
}

fn agreement_effect_authorization_preimage(
    authorization: &EconomicEffectAuthorization,
) -> anyhow::Result<Vec<u8>> {
    let digests = [
        &authorization.stable_action_id,
        &authorization.exact_request_digest,
        &authorization.writer_fence_digest,
        &authorization.mandate_digest,
        &authorization.approval_digest_or_zero,
        &authorization.agreement_body_digest,
    ];
    let no_state_init = format!("sha256:{}", "0".repeat(64));
    let network_domain = authorization
        .network_domain
        .as_ref()
        .context("economic effect has no full network-domain pin")?;
    validate_network_domain(network_domain)?;
    if authorization.schema_version != 2
        || !authorization.profile.is_empty()
        || authorization.authority_id.is_empty()
        || authorization.authority_id.len() > 256
        || authorization.owner_id.is_empty()
        || authorization.owner_id.len() > 256
        || authorization.agent_id.is_empty()
        || authorization.agent_id.len() > 256
        || authorization.source_account.is_empty()
        || authorization.source_account.len() > 256
        || authorization.network_id.is_empty()
        || authorization.network_id.len() > 128
        || authorization.network_global_id == 0
        || authorization.network_id != network_domain.network_id
        || authorization.network_global_id != network_domain.global_id
        || !valid_lower_token(&authorization.action_kind)
        || authorization.writer_generation == 0
        || authorization.policy_revision == 0
        || authorization.obligation_id.is_empty()
        || authorization.obligation_id.len() > 256
        || authorization.destination.is_empty()
        || authorization.destination.len() > 256
        || authorization.amount_nanotos == 0
        || !valid_cell_digest(&authorization.body_hash)
        || !(valid_cell_digest(&authorization.state_init_hash_or_zero)
            || authorization.state_init_hash_or_zero == no_state_init)
        || authorization.expires_at_unix == 0
        || !authorization.effect_kind.is_empty()
        || !authorization.source_agent_account_code_hash.is_empty()
        || !authorization.market_id.is_empty()
        || !authorization.market_address.is_empty()
        || !authorization.market_config_hash.is_empty()
        || !authorization.market_code_hash.is_empty()
        || digests.iter().any(|value| !valid_digest(value))
    {
        anyhow::bail!("economic effect authorization body is invalid");
    }
    let mut output = Vec::new();
    output.extend_from_slice(b"TOS-CEA\0");
    output.extend_from_slice(&authorization.schema_version.to_be_bytes());
    for value in [
        &authorization.authority_id,
        &authorization.owner_id,
        &authorization.agent_id,
        &authorization.source_account,
        &authorization.network_id,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.network_global_id.to_be_bytes());
    write_network_domain(&mut output, network_domain)?;
    for value in [
        &authorization.action_kind,
        &authorization.stable_action_id,
        &authorization.exact_request_digest,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.writer_generation.to_be_bytes());
    write_lp32(&mut output, authorization.writer_fence_digest.as_bytes())?;
    output.extend_from_slice(&authorization.policy_revision.to_be_bytes());
    for value in [
        &authorization.mandate_digest,
        &authorization.approval_digest_or_zero,
        &authorization.agreement_body_digest,
        &authorization.obligation_id,
        &authorization.destination,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.amount_nanotos.to_be_bytes());
    for value in [&authorization.body_hash, &authorization.state_init_hash_or_zero] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.expires_at_unix.to_be_bytes());
    Ok(output)
}

fn prediction_effect_authorization_preimage(
    authorization: &EconomicEffectAuthorization,
) -> anyhow::Result<Vec<u8>> {
    let network = authorization
        .network_domain
        .as_ref()
        .context("prediction custody effect has no full network-domain pin")?;
    validate_network_domain(network)?;
    let source = authorization
        .source_account
        .parse::<MsgAddressInt>()
        .context("prediction custody source account is invalid")?;
    let market = authorization
        .market_address
        .parse::<MsgAddressInt>()
        .context("prediction custody market address is invalid")?;
    let canonical_address = |raw: &str, parsed: &MsgAddressInt| parsed.to_string() == raw;
    let allowed_kind = matches!(
        authorization.action_kind.as_str(),
        "prediction.collateral.deposit"
            | "prediction.reserve.top-up"
            | "prediction.trading-key.rotate"
            | "prediction.order.cancel-exact"
            | "prediction.order.nonce-floor.raise"
            | "prediction.match.submit"
            | "prediction.position.split"
            | "prediction.position.merge"
            | "prediction.position.claim"
            | "prediction.collateral.withdraw"
            | "prediction.resolution.report"
            | "prediction.resolution.challenge"
            | "prediction.resolution.finalize"
            | "prediction.challenge-bond.withdraw"
            | "prediction.market.advance-phase"
            | "prediction.market.compact"
            | "prediction.terminal-surplus.withdraw"
    );
    if authorization.schema_version != 1
        || authorization.profile != PREDICTION_CUSTODY_EFFECT_PROFILE_V1
        || authorization.authority_id.is_empty()
        || authorization.authority_id.len() > 256
        || authorization.owner_id.is_empty()
        || authorization.owner_id.len() > 256
        || authorization.agent_id.is_empty()
        || authorization.agent_id.len() > 256
        || !canonical_address(&authorization.source_account, &source)
        || !canonical_address(&authorization.market_address, &market)
        || source.workchain_id() != network.workchain_id
        || market.workchain_id() != network.workchain_id
        || source == market
        || !authorization.network_id.is_empty()
        || authorization.network_global_id != 0
        || !allowed_kind
        || authorization.effect_kind != authorization.action_kind
        || authorization.writer_generation == 0
        || authorization.policy_revision == 0
        || !authorization.agreement_body_digest.is_empty()
        || !authorization.obligation_id.is_empty()
        || authorization.destination != authorization.market_address
        || authorization.amount_nanotos == 0
        || authorization.amount_nanotos > AGENT_ACCOUNT_MAX_ACTION_VALUE
        || !authorization.state_init_hash_or_zero.is_empty()
        || authorization.expires_at_unix == 0
        || !valid_digest(&authorization.stable_action_id)
        || !valid_digest(&authorization.exact_request_digest)
        || !valid_digest(&authorization.writer_fence_digest)
        || !valid_digest(&authorization.mandate_digest)
        || !valid_digest(&authorization.approval_digest_or_zero)
        || !valid_digest(&authorization.market_id)
        || authorization.market_id[7..].bytes().all(|byte| byte == b'0')
        || !valid_cell_digest(&authorization.source_agent_account_code_hash)
        || !valid_cell_digest(&authorization.market_config_hash)
        || !valid_cell_digest(&authorization.market_code_hash)
        || !valid_cell_digest(&authorization.body_hash)
    {
        anyhow::bail!("prediction custody effect authorization body is invalid");
    }

    let mut output = Vec::new();
    output.extend_from_slice(b"TOS-PCEA\0");
    output.extend_from_slice(&authorization.schema_version.to_be_bytes());
    for value in [
        &authorization.profile,
        &authorization.authority_id,
        &authorization.owner_id,
        &authorization.agent_id,
        &authorization.source_account,
        &authorization.source_agent_account_code_hash,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    write_network_domain(&mut output, network)?;
    for value in [
        &authorization.action_kind,
        &authorization.effect_kind,
        &authorization.stable_action_id,
        &authorization.exact_request_digest,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.writer_generation.to_be_bytes());
    write_lp32(&mut output, authorization.writer_fence_digest.as_bytes())?;
    output.extend_from_slice(&authorization.policy_revision.to_be_bytes());
    for value in [
        &authorization.mandate_digest,
        &authorization.approval_digest_or_zero,
        &authorization.market_id,
        &authorization.market_address,
        &authorization.market_config_hash,
        &authorization.market_code_hash,
    ] {
        write_lp32(&mut output, value.as_bytes())?;
    }
    output.extend_from_slice(&authorization.amount_nanotos.to_be_bytes());
    write_lp32(&mut output, authorization.body_hash.as_bytes())?;
    output.extend_from_slice(&authorization.expires_at_unix.to_be_bytes());
    Ok(output)
}

fn write_lp32(output: &mut Vec<u8>, value: &[u8]) -> anyhow::Result<()> {
    let length = u32::try_from(value.len()).context("economic authorization field is too long")?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn write_network_domain(
    output: &mut Vec<u8>,
    network: &RelayNetworkDomainPin,
) -> anyhow::Result<()> {
    write_lp32(output, network.network_id.as_bytes())?;
    output.extend_from_slice(&network.global_id.to_be_bytes());
    write_lp32(output, network.zero_state_root_hash.as_bytes())?;
    write_lp32(output, network.zero_state_file_hash.as_bytes())?;
    output.extend_from_slice(&network.workchain_id.to_be_bytes());
    Ok(())
}

fn validate_network_domain(network: &RelayNetworkDomainPin) -> anyhow::Result<()> {
    if network.network_id.is_empty()
        || network.network_id.len() > 128
        || !network.network_id.bytes().all(|byte| byte.is_ascii_graphic())
        || network.global_id == 0
        || !valid_digest(&network.zero_state_root_hash)
        || !valid_digest(&network.zero_state_file_hash)
    {
        anyhow::bail!("invalid full TOS network-domain pin");
    }
    Ok(())
}

fn economic_authority_key(owner_id: &str, agent_id: &str) -> String {
    format!("{}:{owner_id}:{}:{agent_id}", owner_id.len(), agent_id.len())
}

fn validate_generation(
    account: &str,
    network_global_id: i32,
    deployment_id: &str,
) -> anyhow::Result<()> {
    if account.is_empty()
        || account.len() > 128
        || network_global_id == 0
        || deployment_id.len() != 64
        || !deployment_id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        anyhow::bail!("invalid Agent Account deployment generation");
    }
    Ok(())
}

fn generation_key(claim: &ControllerActionClaim) -> String {
    generation_key_parts(&claim.account, claim.network_global_id, &claim.deployment_id)
}

fn generation_key_parts(account: &str, network_global_id: i32, deployment_id: &str) -> String {
    format!("{network_global_id}:{}:{account}:{deployment_id}", account.len())
}

/// Whether `auth` shows the fenced change landed: the fence's target mode,
/// one auth epoch past the one it started from, and the module it installs.
/// Controller counters alone never show it, since an owner rotate-controller
/// advances them too.
fn fence_landed(
    fence: &EpochChangeFence,
    auth: &crate::agent_account_auth::AgentAuthState,
) -> bool {
    auth.mode == fence.target_mode
        && fence.start_auth_epoch.checked_add(1) == Some(auth.epoch)
        && hex::encode(auth.module_hash) == fence.staged_module_hash
}

fn raise_high_water(document: &mut JournalDocument, generation: String, finalized: (u64, u32)) {
    let high = document.high_water.entry(generation).or_default();
    if finalized > (high.controller_epoch, high.seqno) {
        *high = FinalizedHighWater { controller_epoch: finalized.0, seqno: finalized.1 };
    }
}

/// A fence as it may be stored: a stage carries no submission; a
/// reconfiguration's submission, once bound, carries its expiry; a relay
/// only follows a bound submission.
fn validate_fence(fence: &EpochChangeFence) -> anyhow::Result<()> {
    use crate::agent_account_auth::{AUTH_MODE_HYBRID, AUTH_MODE_STAGED};
    let bound = !fence.submission_digest.is_empty();
    if !valid_idempotency_key(&fence.owner_token)
        || !(AUTH_MODE_STAGED..=AUTH_MODE_HYBRID).contains(&fence.target_mode)
        || (fence.target_mode == AUTH_MODE_STAGED && bound)
        || (bound && (!valid_digest(&fence.submission_digest) || fence.valid_until == 0))
        || (!bound && (fence.valid_until != 0 || fence.relay.is_some()))
    {
        anyhow::bail!("invalid authentication-change fence in Agent Account custody journal");
    }
    if let Some(relay) = &fence.relay {
        validate_mldsa44_relay_attempt(relay)?;
    }
    Ok(())
}

fn compact_records(document: &mut JournalDocument) {
    let mut active = Vec::new();
    let mut resolved = Vec::new();
    for mut record in document.records.drain(..) {
        if record.status == ControllerActionStatus::Resolved {
            // Terminal records retain identities and timestamps, not replayable
            // signatures. The generation high-water mark preserves rollback
            // protection after old terminal records are pruned.
            record.exact_signed_boc_base64 = None;
            record.cancellation_boc_base64 = None;
            resolved.push(record);
        } else {
            active.push(record);
        }
    }
    resolved.sort_by_key(|record| record.updated_at_unix);
    let keep_from = resolved.len().saturating_sub(MAX_RETAINED_RESOLVED_RECORDS);
    document.records.extend(resolved.drain(keep_from..));
    document.records.extend(active);
}

#[derive(Clone, Copy)]
enum ExpectedAction {
    Primary,
    Cancellation,
}

/// Canonical task-body identity used by claims, signed-BOC custody, and
/// finalized-effect reconciliation. Representation hash is intentional: it
/// commits to the complete TVM cell including its level/exotic semantics.
pub fn agent_account_task_body_hash(body: &Cell) -> String {
    format!("tvm-cell-sha256:{}", hex::encode(body.repr_hash()))
}

fn validate_signed_boc(
    claim: &ControllerActionClaim,
    encoded: &str,
    expected_digest: Option<&str>,
    expected_action: ExpectedAction,
) -> anyhow::Result<()> {
    let bytes = base64_decode(encoded).context("decode signed Agent Account BOC")?;
    validate_exact_boc_before_broadcast(&bytes)
        .context("signed Agent Account BOC failed the shared exact-BOC gate")?;
    if base64_encode(bytes.clone()) != encoded {
        anyhow::bail!("signed Agent Account BOC uses non-canonical base64");
    }
    if let Some(expected) = expected_digest {
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        if actual != expected {
            anyhow::bail!("signed Agent Account BOC digest mismatch");
        }
    }
    let root = read_single_root_boc(bytes.clone()).context("parse signed Agent Account BOC")?;
    if write_boc(&root)? != bytes {
        anyhow::bail!("signed Agent Account BOC uses non-canonical serialization");
    }
    if claim.action_kind == MLDSA44_NATIVE_SEND_ACTION_KIND {
        // The exact artifact is the module submission. Every layer is read
        // back in full; the payload passes the same checks as an Ed25519 one.
        if !matches!(expected_action, ExpectedAction::Primary) {
            anyhow::bail!("an ML-DSA-44 module action has no cancellation message");
        }
        let submission = crate::agent_account_auth::parse_mldsa44_submit(&root)
            .context("stored ML-DSA-44 submission is malformed")?;
        let request = &submission.request;
        if request.global_id != claim.network_global_id
            || request.account.to_string() != claim.account
            || request.valid_until != claim.valid_until
        {
            anyhow::bail!("stored ML-DSA-44 request does not match custody claim");
        }
        let payload = SliceData::load_cell(request.payload.clone())
            .context("stored ML-DSA-44 request payload is not an ordinary cell")?;
        return check_controller_payload(claim, payload, expected_action);
    }
    let message =
        Message::construct_from_cell(root).context("parse external Agent Account message")?;
    let header = message
        .ext_in_header()
        .context("stored Agent Account BOC is not an external inbound message")?;
    if header.dst.to_string() != claim.account {
        anyhow::bail!("stored Agent Account BOC destination does not match custody claim");
    }
    let mut body = message.body().cloned().context("stored Agent Account BOC has no body")?;
    body.move_by(512).context("stored Agent Account BOC has a truncated signature")?;
    check_controller_payload(claim, body, expected_action)
}

/// The unsigned controller-action body a claim names: opcode, network,
/// controller counters, expiry, target, value and the kind's references.
fn check_controller_payload(
    claim: &ControllerActionClaim,
    mut body: SliceData,
    expected_action: ExpectedAction,
) -> anyhow::Result<()> {
    let opcode = body.get_next_u32()?;
    let expected_opcode = match expected_action {
        ExpectedAction::Cancellation => AGENT_CANCEL_SEQNO_OPCODE,
        ExpectedAction::Primary if claim.action_kind == "agent-task-send" => AGENT_TASK_SEND_OPCODE,
        ExpectedAction::Primary if claim.action_kind == "agent-deploy-send" => {
            AGENT_DEPLOY_SEND_OPCODE
        }
        ExpectedAction::Primary if is_native_send_kind(&claim.action_kind) => {
            AGENT_NATIVE_SEND_OPCODE
        }
        ExpectedAction::Primary if claim.action_kind == "agent-checked-contract-call-v2" => {
            AGENT_CHECKED_CONTRACT_CALL_V2_OPCODE
        }
        ExpectedAction::Primary => anyhow::bail!("unsupported controller action kind"),
    };
    if opcode != expected_opcode
        || body.get_next_i32()? != claim.network_global_id
        || body.get_next_u64()? != claim.controller_epoch
        || body.get_next_u32()? != claim.seqno
        || body.get_next_u32()? != claim.valid_until
    {
        anyhow::bail!("stored Agent Account BOC does not match custody claim");
    }
    if matches!(expected_action, ExpectedAction::Primary) {
        let target = MsgAddressInt::construct_from(&mut body)
            .context("stored Agent Account BOC has an invalid target")?;
        let value = Coins::construct_from(&mut body)
            .context("stored Agent Account BOC has an invalid value")?
            .as_u128();
        if target.to_string() != claim.target || value != u128::from(claim.value_atomic) {
            anyhow::bail!("stored Agent Account BOC target/value does not match custody claim");
        }
        let expected_refs = match claim.action_kind.as_str() {
            "agent-task-send" => 1,
            "agent-deploy-send" => 2,
            "agent-checked-contract-call-v2" => 1,
            _ => 0,
        };
        if claim.action_kind == "agent-checked-contract-call-v2"
            && body.get_next_int(8)? as u8 != AGENT_CHECKED_CONTRACT_CALL_V2_FLAGS
        {
            anyhow::bail!("stored Agent Account checked call has invalid extra flags");
        }
        if body.remaining_bits() != 0 || body.remaining_references() != expected_refs {
            anyhow::bail!("stored Agent Account BOC has unexpected trailing action data");
        }
        if claim.action_kind == "agent-task-send"
            || claim.action_kind == "agent-checked-contract-call-v2"
        {
            let task_body = body.checked_drain_reference()?;
            let actual = agent_account_task_body_hash(&task_body);
            if claim.body_hash.as_deref() != Some(actual.as_str()) {
                anyhow::bail!("stored Agent Account task body differs from custody claim");
            }
        } else if claim.action_kind == "agent-deploy-send" {
            let state_init = body.checked_drain_reference()?;
            let actual_state_init = agent_account_task_body_hash(&state_init);
            if claim.state_init_hash.as_deref() != Some(actual_state_init.as_str()) {
                anyhow::bail!("stored Agent Account StateInit differs from custody claim");
            }
            let task_body = body.checked_drain_reference()?;
            let actual_body = agent_account_task_body_hash(&task_body);
            if claim.body_hash.as_deref() != Some(actual_body.as_str()) {
                anyhow::bail!("stored Agent Account deploy body differs from custody claim");
            }
        }
    } else if body.remaining_bits() != 0 || body.remaining_references() != 0 {
        anyhow::bail!("stored Agent Account cancellation BOC has unexpected trailing data");
    }
    Ok(())
}

fn validate_document(document: &JournalDocument) -> anyhow::Result<()> {
    if document.records.len() > MAX_TOTAL_RECORDS {
        anyhow::bail!("Agent Account custody journal contains too many records");
    }
    for high in document.economic_authority_high_water.values() {
        validate_high_water(high)?;
    }
    for fence in document.epoch_change_fences.values() {
        validate_fence(fence)?;
    }
    for record in &document.records {
        validate_claim(&record.claim)?;
        if let Some(resolution) = &record.exact_winner_resolution {
            validate_resolution_evidence(resolution)?;
            if record.status != ControllerActionStatus::Resolved {
                anyhow::bail!("nonterminal custody record contains exact winner evidence");
            }
        }
        if let Some(authorization) = &record.economic_authorization {
            let authority_key =
                economic_authority_key(&authorization.owner_id, &authorization.agent_id);
            let high = document
                .economic_authority_high_water
                .get(&authority_key)
                .context("economic action has no durable authority high-water record")?;
            let key = validate_high_water(high)?;
            if authorization.key_id != high.key_id {
                anyhow::bail!("economic action key ID differs from its durable custody key");
            }
            validate_economic_authorization(
                authorization,
                &high.authority_id,
                &key,
                record.created_at_unix,
            )?;
            if authorization.writer_generation > high.writer_generation
                || (record.status != ControllerActionStatus::Resolved
                    && authorization.writer_generation == high.writer_generation
                    && !high.writer_fence_digest.is_empty()
                    && authorization.writer_fence_digest != high.writer_fence_digest)
                || record.claim.account != authorization.source_account
                || record.claim.network_global_id != authorization.network_global_id
                || record.claim.network_domain != authorization.network_domain
                || record.claim.target != authorization.destination
                || record.claim.value_atomic != authorization.amount_atomic
                || record.claim.action_identity != authorization.stable_action_id
            {
                anyhow::bail!("economic action does not match durable authority state");
            }
        }
        if let Some(authorization) = &record.economic_effect_authorization {
            if record.economic_authorization.is_some() {
                anyhow::bail!("custody record cannot be both payment and generic effect");
            }
            let authority_key =
                economic_authority_key(&authorization.owner_id, &authorization.agent_id);
            let high = document
                .economic_authority_high_water
                .get(&authority_key)
                .context("economic effect has no durable authority high-water record")?;
            let key = validate_high_water(high)?;
            if authorization.key_id != high.key_id {
                anyhow::bail!("economic effect key ID differs from its durable custody key");
            }
            validate_economic_effect_authorization(
                authorization,
                &high.authority_id,
                &key,
                record.created_at_unix,
            )?;
            if authorization.writer_generation > high.writer_generation
                || (record.status != ControllerActionStatus::Resolved
                    && authorization.writer_generation == high.writer_generation
                    && !high.writer_fence_digest.is_empty()
                    && authorization.writer_fence_digest != high.writer_fence_digest)
                || record.claim.account != authorization.source_account
                || record.claim.network_global_id != effect_network_global_id(authorization)?
                || record.claim.network_domain != authorization.network_domain
                || record.claim.target != authorization.destination
                || record.claim.value_atomic != authorization.amount_nanotos
                || record.claim.body_hash.as_deref() != Some(authorization.body_hash.as_str())
                || record.claim.action_identity != authorization.stable_action_id
            {
                anyhow::bail!("economic effect does not match durable authority state");
            }
        }
        match (&record.exact_signed_boc_base64, &record.exact_signed_boc_digest) {
            (Some(boc), Some(digest)) => {
                validate_signed_boc(&record.claim, boc, Some(digest), ExpectedAction::Primary)?;
            }
            (None, None)
                if record.status == ControllerActionStatus::Claimed
                    || record.status == ControllerActionStatus::Resolved => {}
            (None, Some(_)) if record.status == ControllerActionStatus::Resolved => {}
            _ => anyhow::bail!("incomplete signed BOC fields in Agent Account custody journal"),
        }
        if !record.mldsa44_relays.is_empty() {
            if record.claim.action_kind != MLDSA44_NATIVE_SEND_ACTION_KIND
                || record.mldsa44_relays.len() > MAX_MLDSA44_RELAY_ATTEMPTS
            {
                anyhow::bail!("relay attempts belong only to an ML-DSA-44 native send");
            }
            // A resolved record may have had its bytes compacted away; its
            // digest is retained, and every relay sent exactly those bytes.
            let relayed = match record.status {
                ControllerActionStatus::Broadcasting => record.exact_signed_boc_base64.is_some(),
                ControllerActionStatus::Resolved => record.exact_signed_boc_digest.is_some(),
                ControllerActionStatus::Claimed | ControllerActionStatus::Signed => false,
            };
            if !relayed {
                anyhow::bail!(
                    "relay attempts are journaled for an action that was never broadcast"
                );
            }
            for attempt in &record.mldsa44_relays {
                validate_mldsa44_relay_attempt(attempt)?;
            }
        }
        if let Some(boc) = &record.cancellation_boc_base64 {
            if record.cancellation_identity.is_none() {
                anyhow::bail!("cancellation BOC is missing its authorization identity");
            }
            validate_signed_boc(&record.claim, boc, None, ExpectedAction::Cancellation)?;
        } else if record.cancellation_identity.is_some()
            && record.status != ControllerActionStatus::Resolved
        {
            anyhow::bail!("cancellation identity is missing its exact BOC");
        }
    }
    Ok(())
}

pub fn controller_resolution_evidence_digest(
    evidence_kind: &str,
    evidence: &serde_json::Value,
) -> anyhow::Result<String> {
    if evidence_kind.is_empty()
        || evidence_kind.len() > 128
        || evidence_kind.bytes().any(|byte| byte.is_ascii_control())
    {
        anyhow::bail!("exact winner evidence kind is invalid");
    }
    let encoded = serde_json::to_vec(evidence)?;
    if encoded.is_empty() || encoded.len() > 1 << 20 {
        anyhow::bail!("exact winner evidence has invalid size");
    }
    let mut hasher = Sha256::new();
    hasher.update(b"tos.agent-account.exact-winner-resolution.v1\0");
    hasher.update((evidence_kind.len() as u16).to_be_bytes());
    hasher.update(evidence_kind.as_bytes());
    hasher.update((encoded.len() as u64).to_be_bytes());
    hasher.update(&encoded);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn validate_resolution_evidence(
    resolution: &ControllerActionResolutionEvidence,
) -> anyhow::Result<()> {
    let digest =
        controller_resolution_evidence_digest(&resolution.evidence_kind, &resolution.evidence)?;
    if resolution.evidence_digest != digest {
        anyhow::bail!("exact winner evidence digest is inconsistent");
    }
    Ok(())
}

#[cfg(unix)]
fn c_filename(name: &str) -> anyhow::Result<CString> {
    if name.is_empty() || name.as_bytes().contains(&b'/') {
        anyhow::bail!("invalid custody journal filename");
    }
    CString::new(name.as_bytes()).context("custody journal filename contains NUL")
}

#[cfg(not(unix))]
fn validate_private_regular_file(
    _file: &File,
    _allow_empty: bool,
    label: &str,
) -> anyhow::Result<()> {
    anyhow::bail!("private Agent Account custody files require Unix: {label}")
}

#[cfg(unix)]
fn validate_private_regular_file(
    file: &File,
    allow_empty: bool,
    label: &str,
) -> anyhow::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || (!allow_empty && metadata.len() == 0)
    {
        anyhow::bail!("invalid private Agent Account custody file: {label}");
    }
    Ok(())
}

/// A relay attempt names a standard relayer address, its exact wallet
/// message and a nonzero attached value.
fn validate_mldsa44_relay_attempt(attempt: &Mldsa44RelayAttempt) -> anyhow::Result<()> {
    let relayer = attempt
        .relayer
        .parse::<MsgAddressInt>()
        .context("an ML-DSA-44 relayer address is invalid")?;
    if !matches!(&relayer, MsgAddressInt::AddrStd(std) if std.anycast.is_none())
        || relayer.to_string() != attempt.relayer
        || !valid_digest(&attempt.wallet_message_digest)
        || attempt.relay_amount_atomic == 0
        || attempt.at_unix == 0
    {
        anyhow::bail!("invalid ML-DSA-44 relay attempt");
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn valid_cell_digest(value: &str) -> bool {
    value.len() == 80
        && value.starts_with("tvm-cell-sha256:")
        && value[16..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && value[16..].bytes().any(|b| b != b'0')
}
fn valid_lower_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || (index > 0 && byte.is_ascii_digit())
                || (index > 0 && matches!(byte, b'.' | b'_' | b'-'))
        })
}
fn valid_idempotency_key(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::{
        Cell, IBitstring, MsgAddressInt, Serializable, StateInit, base64_encode, write_boc,
    };

    /// A custody authorization key for tests: an ML-DSA-44 controller from a
    /// fixed seed, signing under the custody authorization context.
    struct CustodyKey {
        seed: [u8; 32],
    }

    impl CustodyKey {
        fn from_seed(seed: &[u8; 32]) -> Self {
            Self { seed: *seed }
        }

        fn public_key(&self) -> Vec<u8> {
            crate::native_registry::native_public_key_from_seed(&self.seed)
        }

        fn key_id(&self) -> String {
            mldsa44_key_id_text(&controller_key_id(&self.public_key()).unwrap())
        }

        fn sign(&self, digest: &[u8]) -> String {
            self.sign_under(digest, CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT)
        }

        fn sign_under(&self, digest: &[u8], context: &[u8]) -> String {
            let signed =
                crate::native_registry::sign_ml_dsa_44(&self.seed, digest, context).unwrap();
            crate::native_registry::mldsa44_signature_text(&signed.signature).unwrap()
        }
    }

    #[test]
    fn task_body_identity_uses_representation_hash_for_ordinary_and_exotic_cells() {
        for body in [Cell::default(), Cell::default().as_library_cell()] {
            assert_eq!(
                agent_account_task_body_hash(&body),
                format!("tvm-cell-sha256:{}", hex::encode(body.repr_hash()))
            );
        }
    }

    fn claim(seqno: u32, marker: char) -> ControllerActionClaim {
        ControllerActionClaim {
            account: MsgAddressInt::with_standart(None, -1, [0x11; 32].into()).unwrap().to_string(),
            network_global_id: 42,
            network_domain: Some(RelayNetworkDomainPin {
                network_id: "tos:testnet".into(),
                global_id: 42,
                zero_state_root_hash: format!("sha256:{}", "a".repeat(64)),
                zero_state_file_hash: format!("sha256:{}", "b".repeat(64)),
                workchain_id: -1,
            }),
            deployment_id: "55".repeat(32),
            controller_epoch: 3,
            seqno,
            target: MsgAddressInt::with_standart(None, 0, [0x22; 32].into()).unwrap().to_string(),
            value_atomic: 1,
            body_hash: None,
            state_init_hash: None,
            action_kind: "agent-native-send".into(),
            idempotency_key: "1".repeat(64),
            action_identity: format!("sha256:{}", marker.to_string().repeat(64)),
            valid_until: 2000,
            auth_module: None,
        }
    }

    #[test]
    fn permanent_replay_ledger_reserves_capacity_only_for_new_actions() {
        let fully_reserved = usize::try_from(
            MAX_ECONOMIC_ACTION_TOMBSTONE_TOTAL_BYTES / MAX_ECONOMIC_ACTION_TOMBSTONE_BYTES,
        )
        .unwrap();
        let usage = EconomicTombstoneUsage {
            count: fully_reserved,
            persistent_bytes: u64::try_from(fully_reserved).unwrap(),
        };
        enforce_economic_tombstone_capacity(usage, false)
            .expect("existing actions remain readable and transitionable at reserved capacity");
        assert!(
            enforce_economic_tombstone_capacity(usage, true).is_err(),
            "a new semantic action must reserve its worst-case bytes before side-effect state"
        );
        assert!(
            enforce_economic_tombstone_capacity(
                EconomicTombstoneUsage {
                    count: 1,
                    persistent_bytes: MAX_ECONOMIC_ACTION_TOMBSTONE_TOTAL_BYTES + 1,
                },
                false,
            )
            .is_err(),
            "an aggregate-byte-overfull ledger must fail closed at load"
        );
    }

    #[cfg(unix)]
    #[test]
    fn permanent_replay_ledger_scan_stays_on_the_pinned_directory_after_path_swap() {
        use std::os::unix::fs::PermissionsExt;

        fn write_private(path: &Path, bytes: &[u8]) {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let parent = tempfile::tempdir().unwrap();
        let original = parent.path().join("custody");
        fs::create_dir(&original).unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o700)).unwrap();
        let journal = AgentAccountCustodyJournal::open(original.canonicalize().unwrap()).unwrap();

        let pinned = parent.path().join("pinned-custody");
        fs::rename(&original, &pinned).unwrap();
        fs::create_dir(&original).unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o700)).unwrap();
        write_private(
            &pinned.join(format!("{ECONOMIC_ACTION_TOMBSTONE_PREFIX}{}.json", "a".repeat(64))),
            b"{}",
        );
        write_private(
            &original.join(format!("{ECONOMIC_ACTION_TOMBSTONE_PREFIX}{}.json", "b".repeat(64))),
            b"replacement-path-data-must-not-be-counted",
        );

        assert_eq!(
            journal.economic_action_tombstone_usage().unwrap(),
            EconomicTombstoneUsage { count: 1, persistent_bytes: 2 }
        );
    }

    fn signed_boc(claim: &ControllerActionClaim, cancellation: bool) -> (String, String) {
        let account = claim.account.parse::<MsgAddressInt>().unwrap();
        let payload = if cancellation {
            crate::AgentAccountContract::build_cancel_seqno_payload(
                claim.network_global_id,
                claim.controller_epoch,
                claim.seqno,
                claim.valid_until,
            )
            .unwrap()
        } else {
            crate::AgentAccountContract::build_native_send_payload(
                claim.network_global_id,
                claim.controller_epoch,
                claim.seqno,
                claim.valid_until,
                &claim.target.parse::<MsgAddressInt>().unwrap(),
                claim.value_atomic,
            )
            .unwrap()
        };
        let signed =
            crate::AgentAccountContract::build_signed_controller_message(payload, &[0x44; 64])
                .unwrap();
        let message =
            crate::AgentAccountContract::build_external_controller_message(account, signed)
                .unwrap();
        let bytes = write_boc(&message).unwrap();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        (base64_encode(bytes), digest)
    }

    fn signed_task_boc(claim: &ControllerActionClaim, body: Cell) -> (String, String) {
        let account = claim.account.parse::<MsgAddressInt>().unwrap();
        let payload = crate::AgentAccountContract::build_task_send_payload(
            claim.network_global_id,
            claim.controller_epoch,
            claim.seqno,
            claim.valid_until,
            &claim.target.parse::<MsgAddressInt>().unwrap(),
            claim.value_atomic,
            body,
        )
        .unwrap();
        let signed =
            crate::AgentAccountContract::build_signed_controller_message(payload, &[0x44; 64])
                .unwrap();
        let message =
            crate::AgentAccountContract::build_external_controller_message(account, signed)
                .unwrap();
        let bytes = write_boc(&message).unwrap();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        (base64_encode(bytes), digest)
    }

    fn mldsa_claim(seqno: u32) -> ControllerActionClaim {
        ControllerActionClaim {
            action_kind: MLDSA44_NATIVE_SEND_ACTION_KIND.into(),
            auth_module: Some(
                MsgAddressInt::with_standart(None, -1, [0x66; 32].into()).unwrap().to_string(),
            ),
            ..claim(seqno, 'e')
        }
    }

    /// The exact submission for `claim`, with `request` free to differ from it.
    fn mldsa_submission(
        claim: &ControllerActionClaim,
        request: impl FnOnce(&mut crate::agent_account_auth::AuthRequest),
    ) -> Cell {
        use crate::agent_account_auth::*;
        let payload = crate::AgentAccountContract::build_native_send_payload(
            claim.network_global_id,
            claim.controller_epoch,
            claim.seqno,
            claim.valid_until,
            &claim.target.parse::<MsgAddressInt>().unwrap(),
            claim.value_atomic,
        )
        .unwrap();
        let mut auth = AuthRequest {
            global_id: claim.network_global_id,
            account: claim.account.parse().unwrap(),
            epoch: 1,
            nonce: 0,
            valid_until: claim.valid_until,
            kind: AUTH_KIND_EXECUTE,
            payload,
        };
        request(&mut auth);
        let cell = auth.to_cell().unwrap();
        let signature = sign_auth_request(&[0x21; 32], &cell).unwrap();
        build_mldsa44_submit(7, &build_auth_envelope(&cell).unwrap(), &signature).unwrap()
    }

    fn encoded(cell: &Cell) -> (String, String) {
        let bytes = write_boc(cell).unwrap();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        (base64_encode(bytes), digest)
    }

    #[test]
    fn an_mldsa_claim_names_exactly_one_module_in_the_account_workchain() {
        validate_claim(&mldsa_claim(3)).unwrap();
        let without = ControllerActionClaim { auth_module: None, ..mldsa_claim(3) };
        assert!(validate_claim(&without).is_err());
        let ed25519_with_module =
            ControllerActionClaim { auth_module: mldsa_claim(3).auth_module, ..claim(3, 'a') };
        assert!(validate_claim(&ed25519_with_module).is_err());
        let basechain = ControllerActionClaim {
            auth_module: Some(
                MsgAddressInt::with_standart(None, 0, [0x66; 32].into()).unwrap().to_string(),
            ),
            ..mldsa_claim(3)
        };
        assert!(validate_claim(&basechain).is_err());
        let itself =
            ControllerActionClaim { auth_module: Some(mldsa_claim(3).account), ..mldsa_claim(3) };
        assert!(validate_claim(&itself).is_err());
        let with_body = ControllerActionClaim {
            body_hash: Some(agent_account_task_body_hash(&Cell::default())),
            ..mldsa_claim(3)
        };
        assert!(validate_claim(&with_body).is_err());
    }

    #[test]
    fn an_mldsa_submission_is_journaled_only_when_every_layer_matches_the_claim() {
        let action = mldsa_claim(3);
        let (exact, _) = encoded(&mldsa_submission(&action, |_| {}));
        validate_signed_boc(&action, &exact, None, ExpectedAction::Primary).unwrap();
        // No cancellation message exists for a module action.
        assert!(validate_signed_boc(&action, &exact, None, ExpectedAction::Cancellation).is_err());
        // An Ed25519 native-send claim does not accept a module submission.
        assert!(
            validate_signed_boc(&claim(3, 'a'), &exact, None, ExpectedAction::Primary).is_err()
        );

        let other_account = MsgAddressInt::with_standart(None, -1, [0x12; 32].into()).unwrap();
        let refused: Vec<Box<dyn FnOnce(&mut crate::agent_account_auth::AuthRequest)>> = vec![
            Box::new(move |r| r.account = other_account),
            Box::new(|r| r.global_id = 43),
            Box::new(|r| r.valid_until = 2001),
        ];
        for alter in refused {
            let (altered, _) = encoded(&mldsa_submission(&action, alter));
            assert!(validate_signed_boc(&action, &altered, None, ExpectedAction::Primary).is_err());
        }
        // The payload is checked like an Ed25519 one: seqno, target, value.
        for other in [
            ControllerActionClaim { seqno: 4, ..action.clone() },
            ControllerActionClaim { value_atomic: 2, ..action.clone() },
            ControllerActionClaim {
                target: MsgAddressInt::with_standart(None, 0, [0x23; 32].into())
                    .unwrap()
                    .to_string(),
                ..action.clone()
            },
        ] {
            let (signed_for_other, _) = encoded(&mldsa_submission(&other, |_| {}));
            assert!(
                validate_signed_boc(&action, &signed_for_other, None, ExpectedAction::Primary)
                    .is_err()
            );
        }
        // Trailing data after the submission is refused.
        let mut trailing =
            chain_block::BuilderData::from_cell(&mldsa_submission(&action, |_| {})).unwrap();
        trailing.append_bit_one().unwrap();
        let (trailing, _) = encoded(&trailing.into_cell().unwrap());
        assert!(validate_signed_boc(&action, &trailing, None, ExpectedAction::Primary).is_err());
    }

    #[test]
    fn an_mldsa_action_reserves_the_sequence_and_counts_as_unresolved() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let action = mldsa_claim(3);
        let generation = (&action.account, action.network_global_id, &action.deployment_id);
        assert_eq!(journal.unresolved_count(generation.0, generation.1, generation.2).unwrap(), 0);
        assert!(journal.claim_primary(action.clone(), 10).unwrap().1);
        // An Ed25519 action cannot take the same controller sequence.
        let mut competing = claim(3, 'c');
        competing.idempotency_key = "2".repeat(64);
        assert!(journal.claim_primary(competing, 11).is_err());
        let (boc, digest) = encoded(&mldsa_submission(&action, |_| {}));
        journal.attach_signed_boc(&action, &boc, &digest, 12).unwrap();
        // A retry reuses the exact journaled bytes.
        let record = journal.action_by_idempotency_key(&action.idempotency_key).unwrap();
        assert_eq!(record.exact_signed_boc_base64.as_deref(), Some(boc.as_str()));
        journal.begin_broadcast(&action, 13).unwrap();
        assert_eq!(journal.unresolved_count(generation.0, generation.1, generation.2).unwrap(), 1);
    }

    fn relay_attempt(byte: u8, at_unix: u64) -> Mldsa44RelayAttempt {
        Mldsa44RelayAttempt {
            relayer: MsgAddressInt::with_standart(None, 0, [byte; 32].into()).unwrap().to_string(),
            wallet_message_digest: format!("sha256:{}", hex::encode([byte; 32])),
            relay_amount_atomic: 2_000_000_000,
            at_unix,
        }
    }

    #[test]
    fn relays_are_journaled_only_for_a_broadcasting_mldsa_submission() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = directory.path().canonicalize().unwrap();
        let journal = AgentAccountCustodyJournal::open(&path).unwrap();
        let action = mldsa_claim(3);
        journal.claim_primary(action.clone(), 10).unwrap();
        let (boc, digest) = encoded(&mldsa_submission(&action, |_| {}));
        // Not before the submission is attached and broadcasting.
        assert!(journal.record_mldsa44_relay(&action, &digest, relay_attempt(1, 11)).is_err());
        journal.attach_signed_boc(&action, &boc, &digest, 12).unwrap();
        assert!(journal.record_mldsa44_relay(&action, &digest, relay_attempt(1, 13)).is_err());
        journal.begin_broadcast(&action, 14).unwrap();
        // Only under the journaled submission's digest.
        let other = format!("sha256:{}", "f".repeat(64));
        assert!(journal.record_mldsa44_relay(&action, &other, relay_attempt(1, 15)).is_err());
        // Malformed attempts are refused.
        for bad in [
            Mldsa44RelayAttempt { relayer: "not an address".into(), ..relay_attempt(1, 15) },
            Mldsa44RelayAttempt {
                wallet_message_digest: "sha256:00".into(),
                ..relay_attempt(1, 15)
            },
            Mldsa44RelayAttempt { relay_amount_atomic: 0, ..relay_attempt(1, 15) },
            Mldsa44RelayAttempt { at_unix: 0, ..relay_attempt(1, 15) },
        ] {
            assert!(journal.record_mldsa44_relay(&action, &digest, bad).is_err());
        }
        // Two different relayers of the same bytes are both on record, in order.
        journal.record_mldsa44_relay(&action, &digest, relay_attempt(1, 15)).unwrap();
        let record = journal.record_mldsa44_relay(&action, &digest, relay_attempt(2, 16)).unwrap();
        assert_eq!(record.mldsa44_relays, vec![relay_attempt(1, 15), relay_attempt(2, 16)]);
        assert_eq!(record.exact_signed_boc_digest.as_deref(), Some(digest.as_str()));
        // A broadcasting Ed25519 action never takes a relay attempt, even
        // under its own exact digest.
        let other_directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(other_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let other_journal =
            AgentAccountCustodyJournal::open(other_directory.path().canonicalize().unwrap())
                .unwrap();
        let ed25519 = claim(3, 'a');
        other_journal.claim_primary(ed25519.clone(), 17).unwrap();
        let (ed_boc, ed_digest) = signed_boc(&ed25519, false);
        other_journal.attach_signed_boc(&ed25519, &ed_boc, &ed_digest, 18).unwrap();
        other_journal.begin_broadcast(&ed25519, 19).unwrap();
        assert!(
            other_journal.record_mldsa44_relay(&ed25519, &ed_digest, relay_attempt(3, 20)).is_err()
        );
    }

    #[test]
    fn relays_stop_at_the_cap_and_survive_resolution_and_reopening() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = directory.path().canonicalize().unwrap();
        let journal = AgentAccountCustodyJournal::open(&path).unwrap();
        let action = mldsa_claim(3);
        journal.claim_primary(action.clone(), 10).unwrap();
        let (boc, digest) = encoded(&mldsa_submission(&action, |_| {}));
        journal.attach_signed_boc(&action, &boc, &digest, 11).unwrap();
        journal.begin_broadcast(&action, 12).unwrap();
        for index in 0..MAX_MLDSA44_RELAY_ATTEMPTS {
            let byte = u8::try_from(index).unwrap().checked_add(1).unwrap();
            journal.record_mldsa44_relay(&action, &digest, relay_attempt(byte, 20)).unwrap();
        }
        assert!(journal.record_mldsa44_relay(&action, &digest, relay_attempt(0x7f, 21)).is_err());
        // Resolution compacts the bytes away; the history stays valid on reopen.
        let evidence = serde_json::json!({"state": "transferred"});
        let resolution = ControllerActionResolutionEvidence {
            evidence_kind: "tos.agent-account.mldsa44-native-send-finalized.v1".into(),
            evidence_digest: controller_resolution_evidence_digest(
                "tos.agent-account.mldsa44-native-send-finalized.v1",
                &evidence,
            )
            .unwrap(),
            evidence,
        };
        journal.resolve_exact_winner(&action, &digest, 3, 4, resolution, 22).unwrap();
        drop(journal);
        let reopened = AgentAccountCustodyJournal::open(&path).unwrap();
        let record = reopened.action_by_idempotency_key(&action.idempotency_key).unwrap();
        assert_eq!(record.status, ControllerActionStatus::Resolved);
        assert!(record.exact_signed_boc_base64.is_none());
        assert_eq!(record.mldsa44_relays.len(), MAX_MLDSA44_RELAY_ATTEMPTS);
        // And the next action of the account is admitted.
        let next = ControllerActionClaim {
            idempotency_key: "3".repeat(64),
            action_identity: format!("sha256:{}", "3".repeat(64)),
            ..mldsa_claim(4)
        };
        assert!(reopened.claim_primary(next, 23).unwrap().1);
    }

    #[test]
    fn a_journal_with_misplaced_relay_attempts_is_refused() {
        let action = mldsa_claim(3);
        let (boc, digest) = encoded(&mldsa_submission(&action, |_| {}));
        let mut record = ControllerActionRecord {
            claim: action.clone(),
            status: ControllerActionStatus::Broadcasting,
            exact_signed_boc_base64: Some(boc),
            exact_signed_boc_digest: Some(digest),
            cancellation_identity: None,
            cancellation_boc_base64: None,
            economic_authorization: None,
            economic_effect_authorization: None,
            prediction_relay_recovery_boundary: None,
            exact_winner_resolution: None,
            mldsa44_relays: vec![relay_attempt(1, 11)],
            created_at_unix: 10,
            updated_at_unix: 11,
        };
        let document = |record: &ControllerActionRecord| JournalDocument {
            schema: SCHEMA.to_owned(),
            records: vec![record.clone()],
            ..Default::default()
        };
        validate_document(&document(&record)).unwrap();
        // Over the cap.
        let mut full = record.clone();
        full.mldsa44_relays = (0..=MAX_MLDSA44_RELAY_ATTEMPTS)
            .map(|index| relay_attempt(u8::try_from(index).unwrap().checked_add(1).unwrap(), 11))
            .collect();
        assert!(validate_document(&document(&full)).is_err());
        // Malformed.
        let mut malformed = record.clone();
        malformed.mldsa44_relays[0].relay_amount_atomic = 0;
        assert!(validate_document(&document(&malformed)).is_err());
        // Never broadcast.
        record.status = ControllerActionStatus::Signed;
        assert!(validate_document(&document(&record)).is_err());
        // On an Ed25519 action.
        let ed25519 = ControllerActionRecord {
            claim: claim(3, 'a'),
            status: ControllerActionStatus::Claimed,
            exact_signed_boc_base64: None,
            exact_signed_boc_digest: None,
            ..record.clone()
        };
        assert!(validate_document(&document(&ed25519)).is_err());
    }

    #[test]
    fn an_epoch_change_fence_excludes_claims_until_it_is_lifted() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let action = mldsa_claim(3);
        let (account, id, deployment) =
            (&action.account, action.network_global_id, &action.deployment_id);
        let (first, second) = ("a".repeat(64), "b".repeat(64));
        journal
            .begin_controller_epoch_change(account, id, deployment, 3, 3, 1, &[0xbb; 32], &first)
            .unwrap();
        assert_eq!(journal.controller_epoch_change(account, id, deployment).unwrap(), Some((3, 3)));
        // A second invocation can neither enter nor lift the held fence.
        assert!(
            journal
                .begin_controller_epoch_change(
                    account,
                    id,
                    deployment,
                    3,
                    3,
                    1,
                    &[0xbb; 32],
                    &second
                )
                .is_err()
        );
        assert!(
            journal
                .end_controller_epoch_change(account, id, deployment, 3, 3, Some(&second))
                .is_err()
        );
        // No claim is admitted while the change is in progress.
        assert!(journal.claim_primary(action.clone(), 10).is_err());
        assert!(
            journal
                .end_controller_epoch_change(account, id, deployment, 3, 2, Some(&first))
                .is_err()
        );
        journal.end_controller_epoch_change(account, id, deployment, 4, 4, Some(&first)).unwrap();
        // Lifting twice is a no-op; the high-water mark moved to the new counters.
        journal.end_controller_epoch_change(account, id, deployment, 4, 4, Some(&first)).unwrap();
        assert_eq!(journal.controller_epoch_change(account, id, deployment).unwrap(), None);
        assert!(journal.claim_primary(action.clone(), 11).is_err(), "rolled-back counters");
        let current = ControllerActionClaim { controller_epoch: 4, ..mldsa_claim(4) };
        assert!(journal.claim_primary(current.clone(), 12).unwrap().1);
        // An unresolved action blocks the next change.
        assert!(
            journal
                .begin_controller_epoch_change(
                    account,
                    id,
                    deployment,
                    4,
                    4,
                    2,
                    &[0xbb; 32],
                    &second
                )
                .is_err()
        );
        // An unsigned claim can be released; it then no longer blocks.
        journal.release_unsigned_mldsa44_claim(&current, "expired before signing", 13).unwrap();
        journal
            .begin_controller_epoch_change(account, id, deployment, 4, 4, 2, &[0xbb; 32], &second)
            .unwrap();
        // An interrupted holder's fence is lifted only by explicit recovery.
        journal.end_controller_epoch_change(account, id, deployment, 4, 4, None).unwrap();
    }

    #[test]
    fn an_already_staged_install_leaves_a_second_installs_fence_held() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let action = mldsa_claim(3);
        let (account, id, deployment) =
            (&action.account, action.network_global_id, &action.deployment_id);
        use crate::agent_account_auth::{AUTH_MODE_STAGED, AgentAuthState};
        let staged = |epoch, module| AgentAuthState {
            mode: AUTH_MODE_STAGED,
            epoch,
            nonce: 0,
            module_hash: [module; 32],
        };
        // Module A (0xaa) is staged at auth epoch 1, counters (3, 3). Install
        // B fences the account to stage module 0xbb from auth epoch 1 and has
        // not sent its stage yet.
        journal
            .begin_controller_epoch_change(
                account,
                id,
                deployment,
                3,
                3,
                1,
                &[0xbb; 32],
                &"b".repeat(64),
            )
            .unwrap();
        // An install of A sees "already staged" in the same state: B's fence
        // stays, so no send can claim the sequence B's stage will move.
        assert!(
            !journal
                .finish_landed_controller_epoch_change(
                    account,
                    id,
                    deployment,
                    3,
                    3,
                    &staged(1, 0xaa)
                )
                .unwrap()
        );
        // An owner rotate-controller moves the controller counters and leaves
        // the auth state: still not B's stage, the fence stays.
        assert!(
            !journal
                .finish_landed_controller_epoch_change(
                    account,
                    id,
                    deployment,
                    4,
                    4,
                    &staged(1, 0xaa)
                )
                .unwrap()
        );
        assert_eq!(journal.controller_epoch_change(account, id, deployment).unwrap(), Some((3, 3)));
        assert!(journal.claim_primary(action.clone(), 10).is_err());
        // Another module at the next auth epoch is not B's stage either.
        assert!(
            !journal
                .finish_landed_controller_epoch_change(
                    account,
                    id,
                    deployment,
                    5,
                    5,
                    &staged(2, 0xaa)
                )
                .unwrap()
        );
        // B's own transition (staged, epoch 2, module B) finishes the fence.
        assert!(
            journal
                .finish_landed_controller_epoch_change(
                    account,
                    id,
                    deployment,
                    5,
                    5,
                    &staged(2, 0xbb)
                )
                .unwrap()
        );
        assert_eq!(journal.controller_epoch_change(account, id, deployment).unwrap(), None);
        // Without a fence it is a no-op.
        assert!(
            !journal
                .finish_landed_controller_epoch_change(
                    account,
                    id,
                    deployment,
                    5,
                    5,
                    &staged(2, 0xbb)
                )
                .unwrap()
        );
    }

    #[test]
    fn an_interrupted_fence_survives_a_rotation_and_is_recovered_explicitly() {
        use crate::agent_account_auth::{AUTH_MODE_STAGED, AgentAuthState};
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let action = mldsa_claim(3);
        let (account, id, deployment) =
            (&action.account, action.network_global_id, &action.deployment_id);
        let a_staged =
            AgentAuthState { mode: AUTH_MODE_STAGED, epoch: 1, nonce: 0, module_hash: [0xaa; 32] };
        // Install B fences (3, 3) and is interrupted before sending; an owner
        // rotation then moves the counters to (4, 4) with the auth state kept.
        journal
            .begin_controller_epoch_change(
                account,
                id,
                deployment,
                3,
                3,
                1,
                &[0xbb; 32],
                &"b".repeat(64),
            )
            .unwrap();
        assert!(
            !journal
                .finish_landed_controller_epoch_change(account, id, deployment, 4, 4, &a_staged)
                .unwrap()
        );
        assert!(
            journal
                .claim_primary(ControllerActionClaim { controller_epoch: 4, ..mldsa_claim(4) }, 10)
                .is_err()
        );
        // Explicit recovery at the advanced counters lifts it; the next claim
        // at those counters is admitted.
        journal.end_controller_epoch_change(account, id, deployment, 4, 4, None).unwrap();
        assert_eq!(journal.controller_epoch_change(account, id, deployment).unwrap(), None);
        assert!(
            journal
                .claim_primary(ControllerActionClaim { controller_epoch: 4, ..mldsa_claim(4) }, 11)
                .unwrap()
                .1
        );
    }

    #[test]
    fn a_reconfiguration_fence_binds_one_submission_and_one_relay() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = directory.path().canonicalize().unwrap();
        let journal = AgentAccountCustodyJournal::open(&path).unwrap();
        let action = mldsa_claim(3);
        let (account, id, deployment) =
            (&action.account, action.network_global_id, &action.deployment_id);
        let (holder, other) = ("a".repeat(64), "b".repeat(64));
        let digest = format!("sha256:{}", "1".repeat(64));
        let another = format!("sha256:{}", "2".repeat(64));
        // A stage fence has no submission to bind.
        journal
            .begin_controller_epoch_change(account, id, deployment, 3, 3, 1, &[0xbb; 32], &holder)
            .unwrap();
        assert!(
            journal
                .bind_epoch_change_submission(account, id, deployment, &holder, &digest, 900)
                .is_err()
        );
        journal.end_controller_epoch_change(account, id, deployment, 3, 3, Some(&holder)).unwrap();
        // Only strict targets are reconfigurations.
        assert!(
            journal
                .begin_auth_reconfiguration(
                    account,
                    id,
                    deployment,
                    3,
                    3,
                    1,
                    &[0xbb; 32],
                    1,
                    &holder
                )
                .is_err()
        );
        journal
            .begin_auth_reconfiguration(account, id, deployment, 3, 3, 1, &[0xbb; 32], 2, &holder)
            .unwrap();
        // No relay before the bind; only the holder binds; no zero expiry.
        assert!(
            journal
                .record_epoch_change_relay(
                    account,
                    id,
                    deployment,
                    &holder,
                    &digest,
                    relay_attempt(1, 9)
                )
                .is_err()
        );
        assert!(
            journal
                .bind_epoch_change_submission(account, id, deployment, &other, &digest, 900)
                .is_err()
        );
        assert!(
            journal
                .bind_epoch_change_submission(account, id, deployment, &holder, &digest, 0)
                .is_err()
        );
        journal
            .bind_epoch_change_submission(account, id, deployment, &holder, &digest, 900)
            .unwrap();
        // The same bind again is a no-op; another submission or expiry is refused.
        journal
            .bind_epoch_change_submission(account, id, deployment, &holder, &digest, 900)
            .unwrap();
        for (bound, until) in [(&another, 900), (&digest, 901)] {
            assert!(
                journal
                    .bind_epoch_change_submission(account, id, deployment, &holder, bound, until)
                    .is_err()
            );
        }
        // One relay, of the bound submission, by the holder.
        assert!(
            journal
                .record_epoch_change_relay(
                    account,
                    id,
                    deployment,
                    &holder,
                    &another,
                    relay_attempt(1, 9)
                )
                .is_err()
        );
        assert!(
            journal
                .record_epoch_change_relay(
                    account,
                    id,
                    deployment,
                    &other,
                    &digest,
                    relay_attempt(1, 9)
                )
                .is_err()
        );
        journal
            .record_epoch_change_relay(
                account,
                id,
                deployment,
                &holder,
                &digest,
                relay_attempt(1, 9),
            )
            .unwrap();
        assert!(
            journal
                .record_epoch_change_relay(
                    account,
                    id,
                    deployment,
                    &holder,
                    &digest,
                    relay_attempt(2, 9)
                )
                .is_err()
        );
        // The bound fence survives reopening, and its recovery waits for the expiry.
        drop(journal);
        let journal = AgentAccountCustodyJournal::open(&path).unwrap();
        let state = crate::agent_account_auth::AgentAccountState {
            deployment_id: [0x55; 32],
            controller_epoch: 3,
            seqno: 3,
            auth: crate::agent_account_auth::AgentAuthState {
                mode: crate::agent_account_auth::AUTH_MODE_STAGED,
                epoch: 1,
                nonce: 1,
                module_hash: [0xbb; 32],
            },
        };
        assert!(journal.end_controller_epoch_change(account, id, deployment, 3, 3, None).is_err());
        assert!(
            journal.recover_controller_epoch_change(account, id, deployment, &state, 900).is_err()
        );
        assert_eq!(
            journal.recover_controller_epoch_change(account, id, deployment, &state, 901).unwrap(),
            EpochChangeRecovery::Lifted
        );
        assert_eq!(
            journal.recover_controller_epoch_change(account, id, deployment, &state, 901).unwrap(),
            EpochChangeRecovery::NoFence
        );
    }

    #[test]
    fn a_malformed_reconfiguration_fence_is_refused_on_load() {
        let fence = EpochChangeFence {
            controller_epoch: 3,
            seqno: 3,
            owner_token: "a".repeat(64),
            start_auth_epoch: 1,
            staged_module_hash: hex::encode([0xbb; 32]),
            target_mode: 2,
            submission_digest: format!("sha256:{}", "1".repeat(64)),
            valid_until: 900,
            relay: Some(relay_attempt(1, 9)),
        };
        validate_fence(&fence).unwrap();
        for bad in [
            EpochChangeFence { valid_until: 0, ..fence.clone() },
            EpochChangeFence { target_mode: 1, ..fence.clone() },
            EpochChangeFence { target_mode: 0, ..fence.clone() },
            EpochChangeFence { submission_digest: String::new(), valid_until: 0, ..fence.clone() },
            EpochChangeFence { submission_digest: "sha256:00".into(), ..fence.clone() },
        ] {
            assert!(validate_fence(&bad).is_err(), "{bad:?}");
        }
        // An unbound reconfiguration fence and a legacy stage fence are valid.
        validate_fence(&EpochChangeFence {
            submission_digest: String::new(),
            valid_until: 0,
            relay: None,
            ..fence.clone()
        })
        .unwrap();
        let legacy: EpochChangeFence = serde_json::from_value(serde_json::json!({
            "controller_epoch": 3, "seqno": 3, "owner_token": "a".repeat(64)
        }))
        .unwrap();
        assert_eq!(legacy.target_mode, crate::agent_account_auth::AUTH_MODE_STAGED);
        validate_fence(&legacy).unwrap();
    }

    #[test]
    fn a_fence_without_its_stage_identity_is_never_lifted_automatically() {
        // A fence journaled before the stage identity was recorded decodes,
        // and no auth state can match its empty module hash.
        let legacy: EpochChangeFence = serde_json::from_value(serde_json::json!({
            "controller_epoch": 3, "seqno": 3, "owner_token": "b".repeat(64)
        }))
        .unwrap();
        assert_eq!(legacy.staged_module_hash, "");
        assert_ne!(legacy.staged_module_hash, hex::encode([0u8; 32]));
    }

    #[test]
    fn a_signed_mldsa_claim_cannot_be_released_as_unsigned() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let action = mldsa_claim(3);
        journal.claim_primary(action.clone(), 10).unwrap();
        let (boc, digest) = encoded(&mldsa_submission(&action, |_| {}));
        journal.attach_signed_boc(&action, &boc, &digest, 11).unwrap();
        assert!(journal.release_unsigned_mldsa44_claim(&action, "test", 12).is_err());
        assert!(journal.release_unsigned_mldsa44_claim(&claim(4, 'a'), "test", 12).is_err());
    }

    fn deploy_claim(seqno: u32) -> (ControllerActionClaim, StateInit, Cell) {
        let state_init = StateInit::with_code_and_data(Cell::default(), Cell::default());
        let state_cell = state_init.clone().write_to_new_cell().unwrap().into_cell().unwrap();
        let target = MsgAddressInt::with_standart(None, 0, state_cell.hash(0).into()).unwrap();
        let body = Cell::default();
        let mut action = claim(seqno, 'd');
        action.target = target.to_string();
        action.body_hash = Some(agent_account_task_body_hash(&body));
        action.state_init_hash = Some(agent_account_task_body_hash(&state_cell));
        action.action_kind = "agent-deploy-send".into();
        (action, state_init, body)
    }

    fn signed_deploy_boc(
        claim: &ControllerActionClaim,
        state_init: StateInit,
        body: Cell,
    ) -> (String, String) {
        let account = claim.account.parse::<MsgAddressInt>().unwrap();
        let payload = crate::AgentAccountContract::build_deploy_send_payload(
            claim.network_global_id,
            claim.controller_epoch,
            claim.seqno,
            claim.valid_until,
            &crate::AgentDeploySend {
                target: claim.target.parse::<MsgAddressInt>().unwrap(),
                value: claim.value_atomic,
                state_init,
                body,
            },
        )
        .unwrap();
        let signed =
            crate::AgentAccountContract::build_signed_controller_message(payload, &[0x44; 64])
                .unwrap();
        let message =
            crate::AgentAccountContract::build_external_controller_message(account, signed)
                .unwrap();
        let bytes = write_boc(&message).unwrap();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        (base64_encode(bytes), digest)
    }

    fn economic_authorization(
        claim: &ControllerActionClaim,
        generation: u64,
        key: &CustodyKey,
    ) -> EconomicActionAuthorization {
        let mut authorization = EconomicActionAuthorization {
            schema_version: 2,
            authority_id: "authority:owner".into(),
            owner_id: "owner:1".into(),
            agent_id: "agent:buyer".into(),
            source_account: claim.account.clone(),
            network_id: "tos:testnet".into(),
            network_global_id: claim.network_global_id,
            network_domain: claim.network_domain.clone(),
            stable_action_id: claim.action_identity.clone(),
            exact_request_digest: format!("sha256:{}", "2".repeat(64)),
            agreement_payment_request_digest: None,
            sponsorship_finality_profile_cbor_digest: None,
            sponsorship_release_profile_digest: None,
            sponsorship_corroboration_snapshot_identity: None,
            writer_generation: generation,
            writer_fence_digest: format!("sha256:{}", "3".repeat(64)),
            policy_revision: 4,
            mandate_digest: format!("sha256:{}", "4".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: format!("sha256:{}", "5".repeat(64)),
            obligation_instance_id: format!("sha256:{}", "6".repeat(64)),
            destination: claim.target.clone(),
            amount_atomic: claim.value_atomic,
            expires_at_unix: u64::from(claim.valid_until),
            key_id: key.key_id(),
            proof: String::new(),
        };
        let digest = Sha256::digest(economic_authorization_preimage(&authorization).unwrap());
        authorization.proof = key.sign(&digest);
        authorization
    }

    fn economic_effect_authorization(
        claim: &ControllerActionClaim,
        generation: u64,
        key: &CustodyKey,
    ) -> EconomicEffectAuthorization {
        let mut authorization = EconomicEffectAuthorization {
            schema_version: 2,
            profile: String::new(),
            authority_id: "authority:owner".into(),
            owner_id: "owner:1".into(),
            agent_id: "agent:buyer".into(),
            source_account: claim.account.clone(),
            network_id: "tos:testnet".into(),
            network_global_id: claim.network_global_id,
            network_domain: claim.network_domain.clone(),
            action_kind: "escrow.accept".into(),
            effect_kind: String::new(),
            stable_action_id: claim.action_identity.clone(),
            exact_request_digest: format!("sha256:{}", "2".repeat(64)),
            writer_generation: generation,
            writer_fence_digest: format!("sha256:{}", "3".repeat(64)),
            policy_revision: 4,
            mandate_digest: format!("sha256:{}", "4".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: format!("sha256:{}", "5".repeat(64)),
            obligation_id: "payment:one".into(),
            destination: claim.target.clone(),
            amount_nanotos: claim.value_atomic,
            body_hash: claim.body_hash.clone().unwrap(),
            state_init_hash_or_zero: format!("sha256:{}", "0".repeat(64)),
            source_agent_account_code_hash: String::new(),
            market_id: String::new(),
            market_address: String::new(),
            market_config_hash: String::new(),
            market_code_hash: String::new(),
            expires_at_unix: u64::from(claim.valid_until),
            key_id: key.key_id(),
            proof: String::new(),
        };
        let digest =
            Sha256::digest(economic_effect_authorization_preimage(&authorization).unwrap());
        authorization.proof = key.sign(&digest);
        authorization
    }

    #[test]
    fn custody_v2_preimages_match_the_go_protocol_vectors() {
        let action = EconomicActionAuthorization {
            schema_version: 2,
            authority_id: "authority:owner".into(),
            owner_id: "owner:1".into(),
            agent_id: "agent:buyer".into(),
            source_account: "-1:source".into(),
            network_id: "tos:testnet".into(),
            network_global_id: 42,
            network_domain: Some(RelayNetworkDomainPin {
                network_id: "tos:testnet".into(),
                global_id: 42,
                zero_state_root_hash: format!("sha256:{}", "a".repeat(64)),
                zero_state_file_hash: format!("sha256:{}", "b".repeat(64)),
                workchain_id: -1,
            }),
            stable_action_id: format!("sha256:{}", "1".repeat(64)),
            exact_request_digest: format!("sha256:{}", "2".repeat(64)),
            agreement_payment_request_digest: None,
            sponsorship_finality_profile_cbor_digest: None,
            sponsorship_release_profile_digest: None,
            sponsorship_corroboration_snapshot_identity: None,
            writer_generation: 7,
            writer_fence_digest: format!("sha256:{}", "3".repeat(64)),
            policy_revision: 4,
            mandate_digest: format!("sha256:{}", "4".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: format!("sha256:{}", "5".repeat(64)),
            obligation_instance_id: format!("sha256:{}", "6".repeat(64)),
            destination: "0:destination".into(),
            amount_atomic: 50,
            expires_at_unix: 1_800_000_060,
            key_id: String::new(),
            proof: String::new(),
        };
        assert_eq!(
            hex::encode(Sha256::digest(economic_authorization_preimage(&action).unwrap())),
            "8b2d089f841741ea4157783d141107b49420b98bbe5cae5c0aa74591b14e0502"
        );
        let mut v3 = action.clone();
        v3.schema_version = 3;
        v3.agreement_payment_request_digest = Some(format!("sha256:{}", "7".repeat(64)));
        let v3_preimage = economic_authorization_preimage(&v3).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&v3_preimage)),
            "007e848255182c6b9129c98138275540a9551ac8d0d742e8544ee0d0c51af749"
        );
        v3.sponsorship_finality_profile_cbor_digest = Some(format!("sha256:{}", "8".repeat(64)));
        v3.sponsorship_release_profile_digest = Some(format!("sha256:{}", "9".repeat(64)));
        v3.sponsorship_corroboration_snapshot_identity = Some(format!("sha256:{}", "a".repeat(64)));
        assert_eq!(
            hex::encode(Sha256::digest(economic_authorization_preimage(&v3).unwrap())),
            "bf8b0b09ec57d200f745e2f170abe10c8c3bc6fd3b78e442829d9ef105524ce2"
        );
        v3.sponsorship_finality_profile_cbor_digest = None;
        v3.sponsorship_release_profile_digest = None;
        v3.sponsorship_corroboration_snapshot_identity = None;
        v3.sponsorship_finality_profile_cbor_digest = Some(format!("sha256:{}", "8".repeat(64)));
        assert!(economic_authorization_preimage(&v3).is_err());
        v3.sponsorship_finality_profile_cbor_digest = None;
        v3.agreement_payment_request_digest = None;
        assert!(economic_authorization_preimage(&v3).is_err());

        let effect = EconomicEffectAuthorization {
            schema_version: 2,
            profile: String::new(),
            authority_id: "authority:one".into(),
            owner_id: "owner:one".into(),
            agent_id: "agent:buyer".into(),
            source_account: format!("0:{}", "1".repeat(64)),
            network_id: "tos:test".into(),
            network_global_id: -3,
            network_domain: Some(RelayNetworkDomainPin {
                network_id: "tos:test".into(),
                global_id: -3,
                zero_state_root_hash: format!("sha256:{}", "a".repeat(64)),
                zero_state_file_hash: format!("sha256:{}", "b".repeat(64)),
                workchain_id: 0,
            }),
            action_kind: "escrow.accept".into(),
            effect_kind: String::new(),
            stable_action_id: format!("sha256:{}", "2".repeat(64)),
            exact_request_digest: format!("sha256:{}", "3".repeat(64)),
            writer_generation: 4,
            writer_fence_digest: format!("sha256:{}", "4".repeat(64)),
            policy_revision: 5,
            mandate_digest: format!("sha256:{}", "5".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: format!("sha256:{}", "6".repeat(64)),
            obligation_id: "payment:one".into(),
            destination: format!("0:{}", "7".repeat(64)),
            amount_nanotos: 100_000_000,
            body_hash: format!("tvm-cell-sha256:{}", "8".repeat(64)),
            state_init_hash_or_zero: format!("sha256:{}", "0".repeat(64)),
            source_agent_account_code_hash: String::new(),
            market_id: String::new(),
            market_address: String::new(),
            market_config_hash: String::new(),
            market_code_hash: String::new(),
            expires_at_unix: 2_000_000_060,
            key_id: String::new(),
            proof: String::new(),
        };
        assert_eq!(
            hex::encode(Sha256::digest(economic_effect_authorization_preimage(&effect).unwrap())),
            "fe281488a120f3a60e0d7584f5f9a286071df82e7a477acd990d067fc3f8ca47"
        );
    }

    #[test]
    fn prediction_effect_matches_go_vector_and_shares_controller_sequence() {
        let key = CustodyKey::from_seed(&[0x75; 32]);
        let network = RelayNetworkDomainPin {
            network_id: "tos:test".into(),
            global_id: -3,
            zero_state_root_hash: format!("sha256:{}", "3".repeat(64)),
            zero_state_file_hash: format!("sha256:{}", "4".repeat(64)),
            workchain_id: 0,
        };
        let mut authorization = EconomicEffectAuthorization {
            schema_version: 1,
            profile: PREDICTION_CUSTODY_EFFECT_PROFILE_V1.into(),
            authority_id: "authority:one".into(),
            owner_id: "owner:one".into(),
            agent_id: "agent:solver".into(),
            source_account: format!("0:{}", "1".repeat(64)),
            network_id: String::new(),
            network_global_id: 0,
            network_domain: Some(network.clone()),
            action_kind: "prediction.match.submit".into(),
            effect_kind: "prediction.match.submit".into(),
            stable_action_id: format!("sha256:{}", "5".repeat(64)),
            exact_request_digest: format!("sha256:{}", "6".repeat(64)),
            writer_generation: 7,
            writer_fence_digest: format!("sha256:{}", "7".repeat(64)),
            policy_revision: 8,
            mandate_digest: format!("sha256:{}", "8".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: String::new(),
            obligation_id: String::new(),
            destination: format!("0:{}", "a".repeat(64)),
            amount_nanotos: 900_000_000,
            body_hash: format!("tvm-cell-sha256:{}", "d".repeat(64)),
            state_init_hash_or_zero: String::new(),
            source_agent_account_code_hash: format!("tvm-cell-sha256:{}", "2".repeat(64)),
            market_id: format!("sha256:{}", "9".repeat(64)),
            market_address: format!("0:{}", "a".repeat(64)),
            market_config_hash: format!("tvm-cell-sha256:{}", "b".repeat(64)),
            market_code_hash: format!("tvm-cell-sha256:{}", "c".repeat(64)),
            expires_at_unix: 2_000_000_060,
            key_id: key.key_id(),
            proof: String::new(),
        };
        let digest =
            Sha256::digest(economic_effect_authorization_preimage(&authorization).unwrap());
        assert_eq!(
            hex::encode(digest),
            "e33e7e0d50a63acc05a0396c17ab5359a451a62b689cdf3a288e467f61978346"
        );
        authorization.proof = key.sign(&digest);
        validate_economic_effect_authorization(
            &authorization,
            "authority:one",
            &key.public_key(),
            2_000_000_000,
        )
        .unwrap();

        let mut body_builder = chain_block::BuilderData::new();
        body_builder.append_u32(0x504d_0008).unwrap();
        let exact_body = body_builder.into_cell().unwrap();
        authorization.body_hash = agent_account_task_body_hash(&exact_body);
        let updated_digest =
            Sha256::digest(economic_effect_authorization_preimage(&authorization).unwrap());
        authorization.proof = key.sign(&updated_digest);

        let claim = ControllerActionClaim {
            account: authorization.source_account.clone(),
            network_global_id: network.global_id,
            network_domain: Some(network.clone()),
            deployment_id: "e".repeat(64),
            controller_epoch: 3,
            seqno: 4,
            target: authorization.destination.clone(),
            value_atomic: authorization.amount_nanotos,
            body_hash: Some(authorization.body_hash.clone()),
            state_init_hash: None,
            action_kind: "agent-checked-contract-call-v2".into(),
            idempotency_key: "5".repeat(64),
            action_identity: authorization.stable_action_id.clone(),
            valid_until: 2_000_000_050,
            auth_module: None,
        };
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let (record, created) = journal
            .claim_prediction_effect(
                claim.clone(),
                authorization.clone(),
                "authority:one",
                &key.public_key(),
                2_000_000_000,
            )
            .unwrap();
        assert!(created);
        assert_eq!(record.economic_effect_authorization, Some(authorization.clone()));
        let boundary = PredictionRelayRecoveryBoundary {
            source_cursor: PredictionRelaySourceCursor {
                account_address: claim.account.clone(),
                last_logical_time: 0,
                last_transaction_hash: String::new(),
            },
            masterchain_checkpoint: PredictionRelayMasterchainCheckpoint {
                workchain_id: -1,
                shard: -1,
                sequence_number: 9,
                root_hash: format!("sha256:{}", "a".repeat(64)),
                file_hash: format!("sha256:{}", "b".repeat(64)),
                masterchain_sequence_number: 9,
            },
        };
        assert!(
            journal
                .attach_prediction_relay_recovery_boundary(&claim, boundary.clone(), 2_000_000_001,)
                .is_ok()
        );
        let mut changed_boundary = boundary.clone();
        changed_boundary.masterchain_checkpoint.sequence_number = 10;
        changed_boundary.masterchain_checkpoint.masterchain_sequence_number = 10;
        assert!(
            journal
                .attach_prediction_relay_recovery_boundary(&claim, changed_boundary, 2_000_000_001)
                .is_err()
        );
        let payload =
            crate::agent_account::AgentAccountContract::build_checked_contract_call_v2_payload(
                network.global_id,
                claim.controller_epoch,
                claim.seqno,
                claim.valid_until,
                &crate::agent_account::AgentCheckedContractCallV2 {
                    target: claim.target.parse().unwrap(),
                    value: claim.value_atomic,
                    body: exact_body,
                },
            )
            .unwrap();
        let signed = crate::agent_account::AgentAccountContract::build_signed_controller_message(
            payload,
            &[0x42; 64],
        )
        .unwrap();
        let message =
            crate::agent_account::AgentAccountContract::build_external_controller_message(
                claim.account.parse().unwrap(),
                signed,
            )
            .unwrap();
        let boc = write_boc(&message).unwrap();
        let encoded = base64_encode(boc.clone());
        let boc_digest = format!("sha256:{}", hex::encode(Sha256::digest(&boc)));
        journal.attach_signed_boc(&claim, &encoded, &boc_digest, 2_000_000_001).unwrap();

        let mut competing = claim;
        competing.idempotency_key = "f".repeat(64);
        competing.action_identity = format!("sha256:{}", "f".repeat(64));
        assert!(journal.claim_primary(competing, 2_000_000_001).is_err());

        let found = journal
            .find_economic_effect_by_stable_action(&authorization.stable_action_id)
            .unwrap()
            .unwrap();
        assert_eq!(found.claim, record.claim);
        journal.begin_or_resume_exact_broadcast(&record.claim, 2_000_000_002).unwrap();
        let evidence_value = serde_json::json!({
            "schema": "tosctl.prediction-relay-source-evidence.v1",
            "stable_action_id": authorization.stable_action_id,
        });
        let evidence = ControllerActionResolutionEvidence {
            evidence_kind: "tosctl.prediction-relay-source-evidence.v1".into(),
            evidence_digest: controller_resolution_evidence_digest(
                "tosctl.prediction-relay-source-evidence.v1",
                &evidence_value,
            )
            .unwrap(),
            evidence: evidence_value,
        };
        journal
            .resolve_exact_winner(&record.claim, &boc_digest, 3, 5, evidence, 2_000_000_003)
            .unwrap();
        let reopened =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let terminal = reopened
            .find_economic_effect_by_stable_action(&authorization.stable_action_id)
            .unwrap()
            .unwrap();
        assert_eq!(terminal.status, ControllerActionStatus::Resolved);
        assert_eq!(terminal.prediction_relay_recovery_boundary, Some(boundary));
        assert!(terminal.exact_signed_boc_base64.is_none());
        assert!(terminal.exact_winner_resolution.is_some());
    }

    #[test]
    fn exact_retry_conflict_broadcast_and_recovery_are_durable() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let a = claim(3, 'a');
        assert!(journal.claim_primary(a.clone(), 10).unwrap().1);
        assert!(!journal.claim_primary(a.clone(), 11).unwrap().1);
        assert!(journal.claim_primary(claim(3, 'b'), 11).is_err());
        let (boc, digest) = signed_boc(&a, false);
        journal.attach_signed_boc(&a, &boc, &digest, 12).unwrap();
        journal.begin_broadcast(&a, 13).unwrap();
        assert!(journal.begin_broadcast(&a, 14).is_err());
        let reopened =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let mut next = claim(4, 'd');
        next.idempotency_key = "2".repeat(64);
        assert!(reopened.claim_primary(next.clone(), 15).is_err());
        assert!(
            reopened
                .reconcile_finalized_state(
                    &a.account,
                    a.network_global_id,
                    &a.deployment_id,
                    a.controller_epoch,
                    4,
                    16,
                )
                .is_err(),
            "seqno advancement alone must not choose the primary over a cancellation or unrelated winner"
        );
        assert!(reopened.claim_primary(next, 17).is_err());
        let unresolved = reopened
            .find_primary(
                &a.account,
                a.network_global_id,
                &a.deployment_id,
                a.controller_epoch,
                &a.idempotency_key,
            )
            .unwrap()
            .unwrap();
        assert_eq!(unresolved.status, ControllerActionStatus::Broadcasting);
        assert!(
            reopened
                .reconcile_finalized_state(
                    &a.account,
                    a.network_global_id,
                    &a.deployment_id,
                    a.controller_epoch,
                    2,
                    18,
                )
                .is_err()
        );
    }

    #[test]
    fn exact_payment_broadcast_resume_survives_both_crash_boundaries() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = directory.path().canonicalize().unwrap();
        let journal = AgentAccountCustodyJournal::open(path.clone()).unwrap();
        let action = claim(9, 'e');
        journal.claim_primary(action.clone(), 10).unwrap();
        let (boc, digest) = signed_boc(&action, false);
        journal.attach_signed_boc(&action, &boc, &digest, 11).unwrap();

        // Recovery before the durable boundary advances the already-signed
        // action; no new BOC or sequence can be introduced.
        let first = journal.begin_or_resume_exact_broadcast(&action, 12).unwrap();
        assert_eq!(first.status, ControllerActionStatus::Broadcasting);
        assert_eq!(first.exact_signed_boc_base64.as_deref(), Some(boc.as_str()));
        assert_eq!(first.exact_signed_boc_digest.as_deref(), Some(digest.as_str()));

        // Recovery after the boundary, including after a process restart,
        // returns the same immutable bytes so the transport may safely resend
        // that exact transaction.
        let reopened = AgentAccountCustodyJournal::open(path).unwrap();
        let resumed = reopened.begin_or_resume_exact_broadcast(&action, 13).unwrap();
        assert_eq!(resumed.status, ControllerActionStatus::Broadcasting);
        assert_eq!(resumed.exact_signed_boc_base64, first.exact_signed_boc_base64);
        assert_eq!(resumed.exact_signed_boc_digest, first.exact_signed_boc_digest);
        assert_eq!(resumed.claim.seqno, first.claim.seqno);
    }

    #[test]
    fn deploy_send_custody_binds_exact_state_init_and_body() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let (action, state_init, body) = deploy_claim(4);
        journal.claim_primary(action.clone(), 10).unwrap();
        let (boc, digest) = signed_deploy_boc(&action, state_init, body);
        journal.attach_signed_boc(&action, &boc, &digest, 11).unwrap();

        let mut changed = action.clone();
        changed.state_init_hash = Some(format!("tvm-cell-sha256:{}", "f".repeat(64)));
        assert!(journal.claim_primary(changed, 12).is_err());

        let reopened =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let stored = reopened.action_by_idempotency_key(&action.idempotency_key).unwrap();
        assert_eq!(stored.claim.state_init_hash, action.state_init_hash);
        assert_eq!(stored.exact_signed_boc_base64.as_deref(), Some(boc.as_str()));
    }

    #[test]
    fn custody_rejects_unknown_controller_action_kinds_before_persistence() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let mut action = claim(4, 'd');
        action.action_kind = "future-unsigned-action".into();
        assert!(journal.claim_primary(action, 10).is_err());
        let reopened =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        assert!(reopened.find_action_by_idempotency_key(&"1".repeat(64)).unwrap().is_none());
    }

    #[test]
    fn one_cancellation_only_and_changed_boc_conflicts() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let a = claim(0, 'a');
        journal.claim_primary(a.clone(), 1).unwrap();
        let mut substituted = a.clone();
        substituted.target =
            MsgAddressInt::with_standart(None, 0, [0x33; 32].into()).unwrap().to_string();
        let (substituted_boc, substituted_digest) = signed_boc(&substituted, false);
        assert!(journal.attach_signed_boc(&a, &substituted_boc, &substituted_digest, 2).is_err());
        let (boc, digest) = signed_boc(&a, false);
        journal.attach_signed_boc(&a, &boc, &digest, 3).unwrap();
        assert!(journal.attach_signed_boc(&a, "Ym9jMg==", &digest, 4).is_err());
        let cancel = format!("sha256:{}", "c".repeat(64));
        let (cancel_boc, _) = signed_boc(&a, true);
        journal.authorize_cancellation(&a, &cancel, &cancel_boc, 5).unwrap();
        assert!(
            journal
                .authorize_cancellation(&a, &format!("sha256:{}", "d".repeat(64)), "eA==", 5)
                .is_err()
        );
    }

    #[test]
    fn custody_rejects_decoded_boc_over_64k_before_persistence() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let action = claim(0, 'a');
        journal.claim_primary(action.clone(), 1).unwrap();
        let oversized = base64_encode(vec![0_u8; MAX_EXACT_BOC_BYTES + 1]);
        assert!(
            journal
                .attach_signed_boc(&action, &oversized, &format!("sha256:{}", "f".repeat(64)), 2,)
                .is_err()
        );
        let record = journal
            .find_primary(
                &action.account,
                action.network_global_id,
                &action.deployment_id,
                action.controller_epoch,
                &action.idempotency_key,
            )
            .unwrap()
            .unwrap();
        assert_eq!(record.status, ControllerActionStatus::Claimed);
        assert!(record.exact_signed_boc_base64.is_none());
    }

    #[test]
    fn explicit_generation_retirement_releases_an_abandoned_action() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let old = claim(0, 'a');
        journal.claim_primary(old.clone(), 1).unwrap();
        assert!(
            journal
                .retire_generation(&old.account, old.network_global_id, &old.deployment_id, 1_999,)
                .is_err()
        );
        journal
            .retire_generation(&old.account, old.network_global_id, &old.deployment_id, 2_000)
            .unwrap();
        let record = journal
            .find_primary(
                &old.account,
                old.network_global_id,
                &old.deployment_id,
                old.controller_epoch,
                &old.idempotency_key,
            )
            .unwrap()
            .unwrap();
        assert_eq!(record.status, ControllerActionStatus::Resolved);
        assert_eq!(
            journal.claim_primary(old, 3).unwrap().0.status,
            ControllerActionStatus::Resolved
        );
        let mut fresh = claim(0, 'b');
        fresh.deployment_id = "66".repeat(32);
        journal
            .reconcile_finalized_state(
                &fresh.account,
                fresh.network_global_id,
                &fresh.deployment_id,
                fresh.controller_epoch,
                fresh.seqno,
                4,
            )
            .unwrap();
        assert!(journal.claim_primary(fresh, 5).unwrap().1);
    }

    #[test]
    fn rejects_symlinked_lock_and_generation_or_epoch_rollback() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
            symlink("attacker-controlled", directory.path().join(LOCK_FILE)).unwrap();
            assert!(
                AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).is_err()
            );
            fs::remove_file(directory.path().join(LOCK_FILE)).unwrap();
        }

        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let a = claim(5, 'a');
        journal
            .reconcile_finalized_state(
                &a.account,
                a.network_global_id,
                &a.deployment_id,
                a.controller_epoch,
                a.seqno,
                10,
            )
            .unwrap();
        assert!(
            journal
                .reconcile_finalized_state(
                    &a.account,
                    a.network_global_id,
                    &a.deployment_id,
                    a.controller_epoch - 1,
                    u32::MAX,
                    11,
                )
                .is_err()
        );
        journal.claim_primary(a.clone(), 12).unwrap();
        let mut changed_generation = a;
        changed_generation.deployment_id = "66".repeat(32);
        assert!(journal.claim_primary(changed_generation, 13).is_err());
    }

    #[test]
    fn economic_payment_is_agreement_bound_and_writer_fenced() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let key = CustodyKey::from_seed(&[0x63; 32]);
        let first = claim(0, '1');
        let auth = economic_authorization(&first, 7, &key);
        assert!(
            journal
                .claim_economic_payment(
                    first.clone(),
                    auth.clone(),
                    "authority:owner",
                    &key.public_key(),
                    10,
                )
                .unwrap()
                .1
        );
        assert!(
            !journal
                .claim_economic_payment(
                    first.clone(),
                    auth,
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .unwrap()
                .1
        );
        let mut other_genesis = economic_authorization(&first, 7, &key);
        other_genesis.network_domain.as_mut().unwrap().zero_state_file_hash =
            format!("sha256:{}", "c".repeat(64));
        let digest = Sha256::digest(economic_authorization_preimage(&other_genesis).unwrap());
        other_genesis.proof = key.sign(&digest);
        assert!(
            journal
                .claim_economic_payment(
                    first.clone(),
                    other_genesis,
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .is_err(),
            "a valid authority signature for another genesis must not match the custody claim"
        );
        let mut changed = economic_authorization(&first, 7, &key);
        changed.amount_atomic += 1;
        assert!(
            journal
                .claim_economic_payment(
                    first.clone(),
                    changed,
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .is_err()
        );

        // A generation is a fencing epoch, not merely a counter. Once the
        // custody boundary has admitted one authority-issued fence for that
        // epoch, another fence at the same generation is equivocation even
        // when its signature is otherwise valid.
        let mut equivocated = economic_authorization(&first, 7, &key);
        equivocated.writer_fence_digest = format!("sha256:{}", "9".repeat(64));
        let digest = Sha256::digest(economic_authorization_preimage(&equivocated).unwrap());
        equivocated.proof = key.sign(&digest);
        assert!(
            journal
                .claim_economic_payment(
                    first.clone(),
                    equivocated,
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .is_err()
        );

        assert!(
            journal
                .reconcile_finalized_state(
                    &first.account,
                    first.network_global_id,
                    &first.deployment_id,
                    first.controller_epoch,
                    1,
                    12,
                )
                .is_err()
        );
        journal
            .retire_generation(&first.account, first.network_global_id, &first.deployment_id, 2_000)
            .unwrap();
        let mut takeover = claim(1, '7');
        takeover.idempotency_key = "7".repeat(64);
        let takeover_auth = economic_authorization(&takeover, 8, &key);
        journal
            .claim_economic_payment(
                takeover,
                takeover_auth,
                "authority:owner",
                &key.public_key(),
                13,
            )
            .unwrap();
        assert!(
            journal
                .claim_economic_payment(
                    first,
                    economic_authorization(&claim(0, '1'), 7, &key),
                    "authority:owner",
                    &key.public_key(),
                    14,
                )
                .is_err()
        );
    }

    #[test]
    fn sponsorship_payment_requires_exact_task_send_request_commitment() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let key = CustodyKey::from_seed(&[0x72; 32]);
        let mut native = claim(0, 'd');
        native.idempotency_key = "d".repeat(64);
        let mut authorization = economic_authorization(&native, 3, &key);
        authorization.schema_version = 3;
        authorization.agreement_payment_request_digest = Some(format!("sha256:{}", "7".repeat(64)));
        authorization.sponsorship_finality_profile_cbor_digest =
            Some(format!("sha256:{}", "8".repeat(64)));
        authorization.sponsorship_release_profile_digest =
            Some(format!("sha256:{}", "9".repeat(64)));
        authorization.sponsorship_corroboration_snapshot_identity =
            Some(format!("sha256:{}", "a".repeat(64)));
        let digest = Sha256::digest(economic_authorization_preimage(&authorization).unwrap());
        authorization.proof = key.sign(&digest);

        assert!(
            journal
                .claim_economic_payment(
                    native.clone(),
                    authorization.clone(),
                    "authority:owner",
                    &key.public_key(),
                    10,
                )
                .is_err(),
            "a bodyless native send cannot fulfill a sponsorship PaymentRequest"
        );

        let commitment = crate::AgentAccountContract::build_sponsorship_payment_commitment(
            authorization.agreement_payment_request_digest.as_deref().unwrap(),
            &authorization.stable_action_id,
        )
        .unwrap();
        let mut bound = native;
        bound.action_kind = "agent-task-send".into();
        bound.body_hash = Some(format!("tvm-cell-sha256:{}", hex::encode(commitment.hash(0))));
        let mut shorter = bound.clone();
        shorter.valid_until -= 1;
        assert!(
            journal
                .claim_economic_payment(
                    shorter,
                    authorization.clone(),
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .is_err(),
            "a sponsorship transaction expiry must exactly match its PaymentRequest authorization"
        );
        assert!(
            journal
                .claim_economic_payment(
                    bound.clone(),
                    authorization.clone(),
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .unwrap()
                .1
        );
        let (signed, signed_digest) = signed_task_boc(&bound, commitment);
        journal.attach_signed_boc(&bound, &signed, &signed_digest, 12).unwrap();

        let mut changed = bound;
        changed.body_hash = Some(format!("tvm-cell-sha256:{}", "f".repeat(64)));
        assert!(
            journal
                .claim_economic_payment(
                    changed,
                    authorization,
                    "authority:owner",
                    &key.public_key(),
                    13,
                )
                .is_err()
        );
    }

    #[test]
    fn exact_winner_resolution_is_atomic_replayable_and_conflict_safe() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let key = CustodyKey::from_seed(&[0x64; 32]);
        let mut payment = claim(0, '8');
        payment.idempotency_key = "8".repeat(64);
        journal
            .claim_economic_payment(
                payment.clone(),
                economic_authorization(&payment, 9, &key),
                "authority:owner",
                &key.public_key(),
                100,
            )
            .unwrap();
        let (boc, boc_digest) = signed_boc(&payment, false);
        journal.attach_signed_boc(&payment, &boc, &boc_digest, 101).unwrap();
        journal.begin_broadcast(&payment, 102).unwrap();
        let recovered = journal.action_by_idempotency_key(&payment.idempotency_key).unwrap();
        assert_eq!(recovered.claim, payment);
        assert_eq!(recovered.status, ControllerActionStatus::Broadcasting);
        assert!(journal.action_by_idempotency_key("not-a-canonical-action-id").is_err());

        let evidence = serde_json::json!({
            "schema": "tosctl.agent-account.agreement-payment-finalized.v1",
            "stable_action_id": payment.action_identity,
            "transaction_hash": format!("sha256:{}", "9".repeat(64)),
        });
        let resolution = ControllerActionResolutionEvidence {
            evidence_kind: "tosctl.agent-account.agreement-payment-finalized.v1".into(),
            evidence_digest: controller_resolution_evidence_digest(
                "tosctl.agent-account.agreement-payment-finalized.v1",
                &evidence,
            )
            .unwrap(),
            evidence,
        };
        let resolved = journal
            .resolve_exact_winner(
                &payment,
                &boc_digest,
                payment.controller_epoch,
                1,
                resolution.clone(),
                103,
            )
            .unwrap();
        assert_eq!(resolved.status, ControllerActionStatus::Resolved);
        assert_eq!(resolved.exact_winner_resolution.as_ref(), Some(&resolution));

        // A crash after the durable transition can reopen the journal and
        // recover exactly the same evidence without a chain query.
        drop(journal);
        let reopened =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let replay = reopened
            .find_economic_payment_by_stable_action(&payment.action_identity)
            .unwrap()
            .unwrap();
        assert_eq!(replay.status, ControllerActionStatus::Resolved);
        assert_eq!(replay.exact_winner_resolution.as_ref(), Some(&resolution));
        assert!(replay.exact_signed_boc_base64.is_none());
        reopened
            .resolve_exact_winner(
                &payment,
                &boc_digest,
                payment.controller_epoch,
                1,
                resolution.clone(),
                104,
            )
            .unwrap();

        let changed_evidence = serde_json::json!({
            "schema": "tosctl.agent-account.agreement-payment-finalized.v1",
            "stable_action_id": payment.action_identity,
            "transaction_hash": format!("sha256:{}", "a".repeat(64)),
        });
        let changed = ControllerActionResolutionEvidence {
            evidence_kind: resolution.evidence_kind.clone(),
            evidence_digest: controller_resolution_evidence_digest(
                &resolution.evidence_kind,
                &changed_evidence,
            )
            .unwrap(),
            evidence: changed_evidence,
        };
        assert!(
            reopened
                .resolve_exact_winner(
                    &payment,
                    &boc_digest,
                    payment.controller_epoch,
                    1,
                    changed,
                    105,
                )
                .is_err()
        );
    }

    #[test]
    fn exact_absence_resolution_is_atomic_replayable_and_conflict_safe() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let key = CustodyKey::from_seed(&[0x65; 32]);
        let mut payment = claim(0, '9');
        payment.idempotency_key = "9".repeat(64);
        journal
            .claim_economic_payment(
                payment.clone(),
                economic_authorization(&payment, 10, &key),
                "authority:owner",
                &key.public_key(),
                200,
            )
            .unwrap();
        let (boc, boc_digest) = signed_boc(&payment, false);
        journal.attach_signed_boc(&payment, &boc, &boc_digest, 201).unwrap();

        let evidence = serde_json::json!({
            "schema": "tosctl.agent-account.agreement-payment-sponsorship-component-absence.v1",
            "sponsorship_stable_action_id": payment.action_identity,
            "state": "corroborated_sponsorship_absent",
            "proof_bundle_digest": format!("sha256:{}", "b".repeat(64)),
        });
        let resolution = ControllerActionResolutionEvidence {
            evidence_kind:
                "tosctl.agent-account.agreement-payment-sponsorship-component-absence.v1".into(),
            evidence_digest: controller_resolution_evidence_digest(
                "tosctl.agent-account.agreement-payment-sponsorship-component-absence.v1",
                &evidence,
            )
            .unwrap(),
            evidence,
        };
        let resolved = journal
            .resolve_exact_absence(
                &payment,
                &boc_digest,
                payment.controller_epoch,
                payment.seqno,
                resolution.clone(),
                202,
            )
            .unwrap();
        assert_eq!(resolved.status, ControllerActionStatus::Resolved);
        assert_eq!(resolved.exact_winner_resolution.as_ref(), Some(&resolution));

        drop(journal);
        let reopened =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let replay = reopened
            .find_economic_payment_by_stable_action(&payment.action_identity)
            .unwrap()
            .unwrap();
        assert_eq!(replay.status, ControllerActionStatus::Resolved);
        assert_eq!(replay.exact_winner_resolution.as_ref(), Some(&resolution));
        assert!(replay.exact_signed_boc_base64.is_none());
        reopened
            .resolve_exact_absence(
                &payment,
                &boc_digest,
                payment.controller_epoch,
                payment.seqno,
                resolution.clone(),
                203,
            )
            .unwrap();

        let changed_evidence = serde_json::json!({
            "schema": "tosctl.agent-account.agreement-payment-sponsorship-component-absence.v1",
            "sponsorship_stable_action_id": payment.action_identity,
            "state": "corroborated_sponsorship_absent",
            "proof_bundle_digest": format!("sha256:{}", "c".repeat(64)),
        });
        let changed = ControllerActionResolutionEvidence {
            evidence_kind: resolution.evidence_kind.clone(),
            evidence_digest: controller_resolution_evidence_digest(
                &resolution.evidence_kind,
                &changed_evidence,
            )
            .unwrap(),
            evidence: changed_evidence,
        };
        assert!(
            reopened
                .resolve_exact_absence(
                    &payment,
                    &boc_digest,
                    payment.controller_epoch,
                    payment.seqno,
                    changed,
                    204,
                )
                .is_err()
        );
        assert!(
            reopened
                .resolve_exact_absence(
                    &payment,
                    &format!("sha256:{}", "d".repeat(64)),
                    payment.controller_epoch,
                    payment.seqno,
                    resolution,
                    205,
                )
                .is_err()
        );
    }

    #[test]
    fn economic_effect_binds_task_body_and_rejects_stale_writer() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let key = CustodyKey::from_seed(&[0x64; 32]);
        let mut effect = claim(0, '8');
        effect.idempotency_key = "8".repeat(64);
        effect.action_kind = "agent-task-send".into();
        effect.body_hash = Some(format!("tvm-cell-sha256:{}", "8".repeat(64)));
        let authorization = economic_effect_authorization(&effect, 10, &key);
        assert!(
            journal
                .claim_economic_effect(
                    effect.clone(),
                    authorization.clone(),
                    "authority:owner",
                    &key.public_key(),
                    10,
                )
                .unwrap()
                .1
        );
        assert!(
            !journal
                .claim_economic_effect(
                    effect.clone(),
                    authorization,
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .unwrap()
                .1
        );
        let mut substituted = effect.clone();
        substituted.body_hash = Some(format!("tvm-cell-sha256:{}", "9".repeat(64)));
        assert!(
            journal
                .claim_economic_effect(
                    substituted.clone(),
                    economic_effect_authorization(&substituted, 10, &key),
                    "authority:owner",
                    &key.public_key(),
                    12,
                )
                .is_err()
        );
        let mut stale = effect;
        stale.idempotency_key = "a".repeat(64);
        stale.action_identity = format!("sha256:{}", "a".repeat(64));
        stale.seqno = 1;
        assert!(
            journal
                .reconcile_finalized_state(
                    &stale.account,
                    stale.network_global_id,
                    &stale.deployment_id,
                    stale.controller_epoch,
                    1,
                    13,
                )
                .is_err()
        );
        assert!(
            journal
                .claim_economic_effect(
                    stale.clone(),
                    economic_effect_authorization(&stale, 9, &key),
                    "authority:owner",
                    &key.public_key(),
                    14,
                )
                .is_err()
        );
    }

    #[test]
    fn higher_writer_recovers_only_the_exact_unfinished_effect() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal =
            AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap()).unwrap();
        let key = CustodyKey::from_seed(&[0x65; 32]);
        let body = Cell::default();
        let mut effect = claim(0, 'b');
        effect.idempotency_key = "b".repeat(64);
        effect.action_kind = "agent-task-send".into();
        effect.body_hash = Some(format!("tvm-cell-sha256:{}", hex::encode(body.hash(0))));
        let first = economic_effect_authorization(&effect, 20, &key);
        journal
            .claim_economic_effect(effect.clone(), first, "authority:owner", &key.public_key(), 10)
            .unwrap();

        let refreshed_claim = effect.clone();
        let mut takeover = economic_effect_authorization(&refreshed_claim, 21, &key);
        let digest = Sha256::digest(economic_effect_authorization_preimage(&takeover).unwrap());
        takeover.proof = key.sign(&digest);
        let (recovered, created) = journal
            .claim_economic_effect(
                refreshed_claim.clone(),
                takeover.clone(),
                "authority:owner",
                &key.public_key(),
                11,
            )
            .unwrap();
        assert!(!created);
        assert_eq!(recovered.claim.valid_until, refreshed_claim.valid_until);
        assert_eq!(recovered.economic_effect_authorization.as_ref().unwrap().writer_generation, 21);

        let (boc, boc_digest) = signed_task_boc(&refreshed_claim, body);
        journal.attach_signed_boc(&refreshed_claim, &boc, &boc_digest, 12).unwrap();
        let mut later_claim = refreshed_claim.clone();
        later_claim.valid_until += 100;
        let later = economic_effect_authorization(&later_claim, 22, &key);
        assert!(
            journal
                .claim_economic_effect(
                    later_claim.clone(),
                    later,
                    "authority:owner",
                    &key.public_key(),
                    13,
                )
                .is_err(),
            "takeover cannot change the frozen source expiry after stable-action admission"
        );
        let same_claim_later = economic_effect_authorization(&refreshed_claim, 22, &key);
        let (recovered_signed, _) = journal
            .claim_economic_effect(
                refreshed_claim.clone(),
                same_claim_later,
                "authority:owner",
                &key.public_key(),
                14,
            )
            .unwrap();
        assert_eq!(recovered_signed.status, ControllerActionStatus::Signed);
        assert_eq!(recovered_signed.claim.valid_until, refreshed_claim.valid_until);
        assert_eq!(recovered_signed.exact_signed_boc_digest.as_deref(), Some(boc_digest.as_str()));

        let stale = economic_effect_authorization(&refreshed_claim, 21, &key);
        assert!(
            journal
                .claim_economic_effect(
                    refreshed_claim.clone(),
                    stale,
                    "authority:owner",
                    &key.public_key(),
                    14,
                )
                .is_err()
        );
        let mut changed = refreshed_claim;
        changed.target =
            MsgAddressInt::with_standart(None, 0, [0x33; 32].into()).unwrap().to_string();
        let changed_authorization = economic_effect_authorization(&changed, 23, &key);
        assert!(
            journal
                .claim_economic_effect(
                    changed,
                    changed_authorization,
                    "authority:owner",
                    &key.public_key(),
                    15,
                )
                .is_err()
        );
    }

    #[test]
    fn permanent_payment_tombstone_survives_hot_compaction_and_source_rotation() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = directory.path().canonicalize().unwrap();
        let journal = AgentAccountCustodyJournal::open(path.clone()).unwrap();
        let key = CustodyKey::from_seed(&[0x72; 32]);
        let mut payment = claim(0, 'c');
        payment.idempotency_key = "c".repeat(64);
        let authorization = economic_authorization(&payment, 30, &key);
        journal
            .claim_economic_payment(
                payment.clone(),
                authorization.clone(),
                "authority:owner",
                &key.public_key(),
                10,
            )
            .unwrap();
        let (boc, digest) = signed_boc(&payment, false);
        journal.attach_signed_boc(&payment, &boc, &digest, 11).unwrap();
        journal.begin_broadcast(&payment, 12).unwrap();
        journal
            .resolve_exact_winner(
                &payment,
                &digest,
                payment.controller_epoch,
                payment.seqno + 1,
                ControllerActionResolutionEvidence {
                    evidence_kind: "test.finalized.v1".into(),
                    evidence_digest: controller_resolution_evidence_digest(
                        "test.finalized.v1",
                        &serde_json::json!({"stable_action_id": payment.action_identity}),
                    )
                    .unwrap(),
                    evidence: serde_json::json!({"stable_action_id": payment.action_identity}),
                },
                13,
            )
            .unwrap();

        // Simulate more than the bounded hot terminal retention window. These
        // records are deliberately non-economic: the assertion is that the
        // old economic identity lives in its permanent per-action registry,
        // not that every unrelated test record creates another registry file.
        journal
            .with_document(|document| {
                for index in 0..=MAX_RETAINED_RESOLVED_RECORDS {
                    let mut later = claim(u32::try_from(index + 2).unwrap(), 'd');
                    let identity =
                        format!("{:064x}", u64::try_from(index).unwrap().saturating_add(10_000));
                    later.idempotency_key = identity.clone();
                    later.action_identity = format!("sha256:{identity}");
                    document.records.push(ControllerActionRecord {
                        claim: later,
                        status: ControllerActionStatus::Resolved,
                        exact_signed_boc_base64: None,
                        exact_signed_boc_digest: None,
                        cancellation_identity: None,
                        cancellation_boc_base64: None,
                        economic_authorization: None,
                        economic_effect_authorization: None,
                        prediction_relay_recovery_boundary: None,
                        exact_winner_resolution: None,
                        mldsa44_relays: Vec::new(),
                        created_at_unix: 100 + u64::try_from(index).unwrap(),
                        updated_at_unix: 100 + u64::try_from(index).unwrap(),
                    });
                }
                compact_records(document);
                assert!(
                    document
                        .records
                        .iter()
                        .all(|record| { record.claim.action_identity != payment.action_identity })
                );
                Ok(())
            })
            .unwrap();
        drop(journal);

        let reopened = AgentAccountCustodyJournal::open(path).unwrap();
        let recovered = reopened
            .find_economic_payment_by_stable_action(&payment.action_identity)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.status, ControllerActionStatus::Resolved);
        assert_eq!(recovered.claim, payment);
        assert!(recovered.exact_winner_resolution.is_some());

        let mut other_account = payment.clone();
        other_account.account =
            MsgAddressInt::with_standart(None, -1, [0x33; 32].into()).unwrap().to_string();
        let other_authorization = economic_authorization(&other_account, 31, &key);
        assert!(
            reopened
                .claim_economic_payment(
                    other_account,
                    other_authorization,
                    "authority:owner",
                    &key.public_key(),
                    14,
                )
                .is_err(),
            "the same stable payment cannot move to another source account"
        );

        let mut other_deployment = payment.clone();
        other_deployment.deployment_id = "66".repeat(32);
        let other_deployment_authorization = economic_authorization(&other_deployment, 32, &key);
        assert!(
            reopened
                .claim_economic_payment(
                    other_deployment,
                    other_deployment_authorization,
                    "authority:owner",
                    &key.public_key(),
                    15,
                )
                .is_err(),
            "the same stable payment cannot move to another deployment"
        );
    }

    #[test]
    fn permanent_effect_tombstone_rejects_cross_account_replay_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = directory.path().canonicalize().unwrap();
        let journal = AgentAccountCustodyJournal::open(path.clone()).unwrap();
        let key = CustodyKey::from_seed(&[0x73; 32]);
        let body = Cell::default();
        let mut effect = claim(0, 'e');
        effect.idempotency_key = "e".repeat(64);
        effect.action_kind = "agent-task-send".into();
        effect.body_hash = Some(format!("tvm-cell-sha256:{}", hex::encode(body.hash(0))));
        let authorization = economic_effect_authorization(&effect, 40, &key);
        journal
            .claim_economic_effect(
                effect.clone(),
                authorization,
                "authority:owner",
                &key.public_key(),
                10,
            )
            .unwrap();
        drop(journal);

        let reopened = AgentAccountCustodyJournal::open(path).unwrap();
        let mut moved = effect;
        moved.account =
            MsgAddressInt::with_standart(None, -1, [0x44; 32].into()).unwrap().to_string();
        let moved_authorization = economic_effect_authorization(&moved, 41, &key);
        assert!(
            reopened
                .claim_economic_effect(
                    moved,
                    moved_authorization,
                    "authority:owner",
                    &key.public_key(),
                    11,
                )
                .is_err(),
            "generic economic effects share the same permanent owner-wide replay boundary"
        );
    }

    fn private_journal_directory() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        directory
    }

    fn resign_payment(authorization: &mut EconomicActionAuthorization, key: &CustodyKey) {
        let digest = Sha256::digest(economic_authorization_preimage(authorization).unwrap());
        authorization.proof = key.sign(&digest);
    }

    /// Every malformed or foreign custody authorization is refused before any
    /// journal state is touched: Ed25519 keys and proofs, signatures under any
    /// other context (the Action Authority context above all), non-canonical
    /// key ID or proof text, and a key ID that is not the pinned key's.
    #[test]
    fn custody_authorization_refuses_ed25519_foreign_contexts_and_non_canonical_text() {
        let key = CustodyKey::from_seed(&[0x51; 32]);
        let other = CustodyKey::from_seed(&[0x52; 32]);
        let pinned = key.public_key();
        let good = economic_authorization(&claim(0, '1'), 7, &key);
        validate_economic_authorization(&good, "authority:owner", &pinned, 10).unwrap();
        let digest = Sha256::digest(economic_authorization_preimage(&good).unwrap());

        for context in crate::native_registry::CONTROLLER_SIGNATURE_CONTEXTS {
            if context == CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT {
                continue;
            }
            let mut foreign = good.clone();
            foreign.proof = key.sign_under(&digest, context);
            assert!(
                validate_economic_authorization(&foreign, "authority:owner", &pinned, 10).is_err(),
                "{}",
                String::from_utf8_lossy(context)
            );
        }
        // The custody signature is not an Action Authority signature either.
        let custody_signature = parse_mldsa44_signature_text(&good.proof).unwrap();
        assert!(
            verify_ml_dsa_44(
                &pinned,
                &custody_signature,
                &digest,
                crate::native_registry::ACTION_AUTHORITY_SIGNATURE_CONTEXT
            )
            .is_err()
        );

        let mut ed25519_proof = good.clone();
        ed25519_proof.proof = format!("ed25519:{}", "ab".repeat(64));
        let error = validate_economic_authorization(&ed25519_proof, "authority:owner", &pinned, 10)
            .unwrap_err();
        assert!(format!("{error:#}").contains("Ed25519"), "{error:#}");
        let mut ed25519_key = good.clone();
        ed25519_key.key_id = format!("ed25519:{}", "cd".repeat(32));
        let error = validate_economic_authorization(&ed25519_key, "authority:owner", &pinned, 10)
            .unwrap_err();
        assert!(format!("{error:#}").contains("Ed25519"), "{error:#}");

        let canonical_id = good.key_id.clone();
        for key_id in [
            canonical_id.to_uppercase(),
            canonical_id.replace("mldsa44:", "MLDSA44:"),
            canonical_id[..canonical_id.len() - 2].to_owned(),
            format!("{canonical_id}00"),
            format!("mldsa44:{}", "0".repeat(64)),
            other.key_id(),
        ] {
            let mut changed = good.clone();
            changed.key_id = key_id.clone();
            assert!(
                validate_economic_authorization(&changed, "authority:owner", &pinned, 10).is_err(),
                "{key_id}"
            );
        }

        let encoded = good.proof.strip_prefix("mldsa44:").unwrap().to_owned();
        let mut flipped_trailing = encoded.clone().into_bytes();
        // 2,420 bytes leave four unused bits in the last character.
        let last = flipped_trailing.len() - 1;
        flipped_trailing[last] = if flipped_trailing[last] == b'A' { b'B' } else { b'A' };
        for proof in [
            format!("mldsa44:{encoded}="),
            format!("mldsa44:{}", encoded.replace('-', "+").replace('_', "/")),
            format!("mldsa44:{}", String::from_utf8(flipped_trailing).unwrap()),
            format!("mldsa44:{}", &encoded[..encoded.len() - 4]),
            format!("mldsa44:{encoded}AAAA"),
            format!("mldsa44: {encoded}"),
            encoded.clone(),
            other.sign(&digest),
        ] {
            let mut changed = good.clone();
            changed.proof = proof;
            assert!(
                validate_economic_authorization(&changed, "authority:owner", &pinned, 10).is_err()
            );
        }

        // A pin of the wrong key, or an Ed25519-length pin, is refused.
        assert!(
            validate_economic_authorization(&good, "authority:owner", &other.public_key(), 10)
                .is_err()
        );
        assert!(validate_economic_authorization(&good, "authority:owner", &[7; 32], 10).is_err());
        let error = parse_custody_authorization_public_key_hex(&"ab".repeat(32)).unwrap_err();
        assert!(format!("{error:#}").contains("Ed25519"), "{error:#}");
        assert!(
            parse_custody_authorization_public_key_hex(&hex::encode(&pinned).to_uppercase())
                .is_err()
        );
        assert!(parse_custody_authorization_public_key_hex(&hex::encode(&pinned[1..])).is_err());
        assert_eq!(
            parse_custody_authorization_public_key_hex(&hex::encode(&pinned)).unwrap(),
            pinned
        );

        // The removed field name is refused by the strict decoder.
        let mut value = serde_json::to_value(&good).unwrap();
        let key_id = value.as_object_mut().unwrap().remove("key_id").unwrap();
        value.as_object_mut().unwrap().insert("public_key".into(), key_id);
        assert!(serde_json::from_value::<EconomicActionAuthorization>(value).is_err());
    }

    /// The same refusals hold for a generic and a Prediction effect.
    #[test]
    fn custody_effect_authorization_refuses_the_action_authority_context() {
        let key = CustodyKey::from_seed(&[0x53; 32]);
        let mut effect = claim(0, '8');
        effect.action_kind = "agent-task-send".into();
        effect.body_hash = Some(format!("tvm-cell-sha256:{}", "8".repeat(64)));
        let good = economic_effect_authorization(&effect, 3, &key);
        validate_economic_effect_authorization(&good, "authority:owner", &key.public_key(), 10)
            .unwrap();
        let digest = Sha256::digest(economic_effect_authorization_preimage(&good).unwrap());
        let mut swapped = good.clone();
        swapped.proof =
            key.sign_under(&digest, crate::native_registry::ACTION_AUTHORITY_SIGNATURE_CONTEXT);
        assert!(
            validate_economic_effect_authorization(
                &swapped,
                "authority:owner",
                &key.public_key(),
                10
            )
            .is_err()
        );
        let mut ed25519 = good;
        ed25519.proof = format!("ed25519:{}", "ab".repeat(64));
        assert!(
            validate_economic_effect_authorization(
                &ed25519,
                "authority:owner",
                &key.public_key(),
                10
            )
            .is_err()
        );
    }

    fn journal_path(directory: &tempfile::TempDir) -> std::path::PathBuf {
        directory.path().join(JOURNAL_FILE)
    }

    fn tombstone_path(directory: &tempfile::TempDir, stable_action_id: &str) -> std::path::PathBuf {
        directory.path().join(economic_action_tombstone_filename(stable_action_id).unwrap())
    }

    fn edit_json(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        edit(&mut value);
        fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    fn reopen(directory: &tempfile::TempDir) -> anyhow::Result<AgentAccountCustodyJournal> {
        AgentAccountCustodyJournal::open(directory.path().canonicalize().unwrap())
    }

    /// A journal reopens with every stored proof re-verified by the stored
    /// key; a record compacted out of the hot journal is restored from its
    /// tombstone with the tombstone's key; and each kind of corruption of the
    /// durable key, key ID, proof or schema is refused.
    #[test]
    fn custody_journal_reverifies_stored_proofs_on_reopen_and_recovery() {
        let key = CustodyKey::from_seed(&[0x54; 32]);
        let other = CustodyKey::from_seed(&[0x55; 32]);
        let pinned = key.public_key();
        let first = claim(0, '1');
        let authorization = economic_authorization(&first, 7, &key);
        let stable = authorization.stable_action_id.clone();

        let directory = private_journal_directory();
        let journal = reopen(&directory).unwrap();
        journal
            .claim_economic_payment(
                first.clone(),
                authorization.clone(),
                "authority:owner",
                &pinned,
                10,
            )
            .unwrap();
        drop(journal);
        let pristine_journal = fs::read(journal_path(&directory)).unwrap();
        let pristine_tombstone = fs::read(tombstone_path(&directory, &stable)).unwrap();
        let tombstone: serde_json::Value = serde_json::from_slice(&pristine_tombstone).unwrap();
        assert_eq!(tombstone["schema"], ECONOMIC_ACTION_TOMBSTONE_SCHEMA);
        assert_eq!(tombstone["authority_public_key_hex"], hex::encode(&pinned));

        // Reopen: the stored proof verifies with the stored key.
        let journal = reopen(&directory).unwrap();
        let found = journal.find_economic_payment_by_stable_action(&stable).unwrap().unwrap();
        assert_eq!(found.economic_authorization.as_ref(), Some(&authorization));
        drop(journal);

        // Compaction: the hot journal forgets the record and the high water;
        // re-claiming the stable action restores both from the tombstone.
        edit_json(&journal_path(&directory), |value| {
            value["records"] = serde_json::json!([]);
            value["economic_authority_high_water"] = serde_json::json!({});
        });
        let journal = reopen(&directory).unwrap();
        let (restored, created) = journal
            .claim_economic_payment(
                first.clone(),
                authorization.clone(),
                "authority:owner",
                &pinned,
                11,
            )
            .unwrap();
        assert!(!created);
        assert_eq!(restored.economic_authorization.as_ref(), Some(&authorization));
        drop(journal);
        let restored_journal: serde_json::Value =
            serde_json::from_slice(&fs::read(journal_path(&directory)).unwrap()).unwrap();
        let high = restored_journal["economic_authority_high_water"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        assert_eq!(high["key_id"], key.key_id());
        assert_eq!(high["public_key_hex"], hex::encode(&pinned));

        let reset = |directory: &tempfile::TempDir| {
            fs::write(journal_path(directory), &pristine_journal).unwrap();
            fs::write(tombstone_path(directory, &stable), &pristine_tombstone).unwrap();
        };
        let high_water_key = economic_authority_key("owner:1", "agent:buyer");
        type Corruption<'a> = (&'a str, Box<dyn Fn(&mut serde_json::Value) + 'a>);
        let corruptions: Vec<Corruption> = vec![
            (
                "flipped stored proof",
                Box::new(|value| {
                    let proof = value["records"][0]["economic_authorization"]["proof"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    let mut bytes = parse_mldsa44_signature_text(&proof).unwrap();
                    bytes[100] ^= 1;
                    value["records"][0]["economic_authorization"]["proof"] =
                        crate::native_registry::mldsa44_signature_text(&bytes).unwrap().into();
                }),
            ),
            (
                "stored key replaced by another valid key",
                Box::new(|value| {
                    value["economic_authority_high_water"][&high_water_key]["public_key_hex"] =
                        hex::encode(other.public_key()).into();
                }),
            ),
            (
                "stored key ID moved to the other key",
                Box::new(|value| {
                    value["economic_authority_high_water"][&high_water_key]["key_id"] =
                        other.key_id().into();
                }),
            ),
            (
                "Ed25519-length stored key",
                Box::new(|value| {
                    value["economic_authority_high_water"][&high_water_key]["public_key_hex"] =
                        "ab".repeat(32).into();
                }),
            ),
            (
                "previous journal schema",
                Box::new(|value| {
                    value["schema"] = "tos.agent-account.controller-journal.v2".into();
                }),
            ),
        ];
        for (name, corrupt) in corruptions {
            reset(&directory);
            edit_json(&journal_path(&directory), |value| corrupt(value));
            assert!(reopen(&directory).is_err(), "{name}");
        }

        // A high water whose records were compacted away is still checked: a
        // replaced key there is refused on open.
        reset(&directory);
        edit_json(&journal_path(&directory), |value| {
            value["records"] = serde_json::json!([]);
            value["economic_authority_high_water"][&high_water_key]["public_key_hex"] =
                hex::encode(other.public_key()).into();
        });
        assert!(reopen(&directory).is_err(), "replaced key in a high water without records");

        // A proof flipped consistently in the hot journal and the tombstone is
        // refused by re-verification alone.
        reset(&directory);
        let flip = |value: &mut serde_json::Value, pointer: &str| {
            let field = value.pointer_mut(pointer).unwrap();
            let mut bytes = parse_mldsa44_signature_text(field.as_str().unwrap()).unwrap();
            bytes[100] ^= 1;
            *field = crate::native_registry::mldsa44_signature_text(&bytes).unwrap().into();
        };
        edit_json(&journal_path(&directory), |value| {
            flip(value, "/records/0/economic_authorization/proof")
        });
        edit_json(&tombstone_path(&directory, &stable), |value| {
            flip(value, "/record/economic_authorization/proof")
        });
        assert!(reopen(&directory).is_err(), "proof flipped in journal and tombstone");

        // A tombstone whose key is not the key that admitted the record, or
        // whose schema predates the ML-DSA-44 custody key, is refused when the
        // record is restored, and the journal is left unchanged.
        for (name, field, replacement) in [
            ("tombstone key replaced", "authority_public_key_hex", hex::encode(other.public_key())),
            ("tombstone Ed25519-length key", "authority_public_key_hex", "ab".repeat(32)),
            (
                "previous tombstone schema",
                "schema",
                "tos.agent-account.economic-action-tombstone.v1".to_owned(),
            ),
        ] {
            reset(&directory);
            edit_json(&journal_path(&directory), |value| {
                value["records"] = serde_json::json!([]);
                value["economic_authority_high_water"] = serde_json::json!({});
            });
            edit_json(&tombstone_path(&directory, &stable), |value| {
                value[field] = replacement.clone().into();
            });
            let before = fs::read(journal_path(&directory)).unwrap();
            let refused = reopen(&directory).and_then(|journal| {
                journal.claim_economic_payment(
                    first.clone(),
                    authorization.clone(),
                    "authority:owner",
                    &pinned,
                    12,
                )
            });
            assert!(refused.is_err(), "{name}");
            assert_eq!(fs::read(journal_path(&directory)).unwrap(), before, "{name}");
        }

        // A different pin is refused against the durable key.
        reset(&directory);
        let journal = reopen(&directory).unwrap();
        let mut other_authorization = authorization.clone();
        other_authorization.key_id = other.key_id();
        resign_payment(&mut other_authorization, &other);
        let error = journal
            .claim_economic_payment(
                first,
                other_authorization,
                "authority:owner",
                &other.public_key(),
                12,
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("explicit owner recovery"), "{error:#}");
    }

    /// The objects of the custody authorization signature vector: the
    /// published cross-language preimage fixtures (payment V2, V3, sponsorship
    /// V3, effect V2) and the Prediction effect.
    fn custody_vector_objects() -> Vec<(&'static str, Vec<u8>)> {
        let payment = EconomicActionAuthorization {
            schema_version: 2,
            authority_id: "authority:owner".into(),
            owner_id: "owner:1".into(),
            agent_id: "agent:buyer".into(),
            source_account: "-1:source".into(),
            network_id: "tos:testnet".into(),
            network_global_id: 42,
            network_domain: Some(RelayNetworkDomainPin {
                network_id: "tos:testnet".into(),
                global_id: 42,
                zero_state_root_hash: format!("sha256:{}", "a".repeat(64)),
                zero_state_file_hash: format!("sha256:{}", "b".repeat(64)),
                workchain_id: -1,
            }),
            stable_action_id: format!("sha256:{}", "1".repeat(64)),
            exact_request_digest: format!("sha256:{}", "2".repeat(64)),
            agreement_payment_request_digest: None,
            sponsorship_finality_profile_cbor_digest: None,
            sponsorship_release_profile_digest: None,
            sponsorship_corroboration_snapshot_identity: None,
            writer_generation: 7,
            writer_fence_digest: format!("sha256:{}", "3".repeat(64)),
            policy_revision: 4,
            mandate_digest: format!("sha256:{}", "4".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: format!("sha256:{}", "5".repeat(64)),
            obligation_instance_id: format!("sha256:{}", "6".repeat(64)),
            destination: "0:destination".into(),
            amount_atomic: 50,
            expires_at_unix: 1_800_000_060,
            key_id: String::new(),
            proof: String::new(),
        };
        let mut v3 = payment.clone();
        v3.schema_version = 3;
        v3.agreement_payment_request_digest = Some(format!("sha256:{}", "7".repeat(64)));
        let mut sponsorship = v3.clone();
        sponsorship.sponsorship_finality_profile_cbor_digest =
            Some(format!("sha256:{}", "8".repeat(64)));
        sponsorship.sponsorship_release_profile_digest = Some(format!("sha256:{}", "9".repeat(64)));
        sponsorship.sponsorship_corroboration_snapshot_identity =
            Some(format!("sha256:{}", "a".repeat(64)));
        let effect = EconomicEffectAuthorization {
            schema_version: 2,
            profile: String::new(),
            authority_id: "authority:one".into(),
            owner_id: "owner:one".into(),
            agent_id: "agent:buyer".into(),
            source_account: format!("0:{}", "1".repeat(64)),
            network_id: "tos:test".into(),
            network_global_id: -3,
            network_domain: Some(RelayNetworkDomainPin {
                network_id: "tos:test".into(),
                global_id: -3,
                zero_state_root_hash: format!("sha256:{}", "a".repeat(64)),
                zero_state_file_hash: format!("sha256:{}", "b".repeat(64)),
                workchain_id: 0,
            }),
            action_kind: "escrow.accept".into(),
            effect_kind: String::new(),
            stable_action_id: format!("sha256:{}", "2".repeat(64)),
            exact_request_digest: format!("sha256:{}", "3".repeat(64)),
            writer_generation: 4,
            writer_fence_digest: format!("sha256:{}", "4".repeat(64)),
            policy_revision: 5,
            mandate_digest: format!("sha256:{}", "5".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: format!("sha256:{}", "6".repeat(64)),
            obligation_id: "payment:one".into(),
            destination: format!("0:{}", "7".repeat(64)),
            amount_nanotos: 100_000_000,
            body_hash: format!("tvm-cell-sha256:{}", "8".repeat(64)),
            state_init_hash_or_zero: format!("sha256:{}", "0".repeat(64)),
            source_agent_account_code_hash: String::new(),
            market_id: String::new(),
            market_address: String::new(),
            market_config_hash: String::new(),
            market_code_hash: String::new(),
            expires_at_unix: 2_000_000_060,
            key_id: String::new(),
            proof: String::new(),
        };
        let prediction = EconomicEffectAuthorization {
            schema_version: 1,
            profile: PREDICTION_CUSTODY_EFFECT_PROFILE_V1.into(),
            authority_id: "authority:one".into(),
            owner_id: "owner:one".into(),
            agent_id: "agent:solver".into(),
            source_account: format!("0:{}", "1".repeat(64)),
            network_id: String::new(),
            network_global_id: 0,
            network_domain: Some(RelayNetworkDomainPin {
                network_id: "tos:test".into(),
                global_id: -3,
                zero_state_root_hash: format!("sha256:{}", "3".repeat(64)),
                zero_state_file_hash: format!("sha256:{}", "4".repeat(64)),
                workchain_id: 0,
            }),
            action_kind: "prediction.match.submit".into(),
            effect_kind: "prediction.match.submit".into(),
            stable_action_id: format!("sha256:{}", "5".repeat(64)),
            exact_request_digest: format!("sha256:{}", "6".repeat(64)),
            writer_generation: 7,
            writer_fence_digest: format!("sha256:{}", "7".repeat(64)),
            policy_revision: 8,
            mandate_digest: format!("sha256:{}", "8".repeat(64)),
            approval_digest_or_zero: format!("sha256:{}", "0".repeat(64)),
            agreement_body_digest: String::new(),
            obligation_id: String::new(),
            destination: format!("0:{}", "a".repeat(64)),
            amount_nanotos: 900_000_000,
            body_hash: format!("tvm-cell-sha256:{}", "d".repeat(64)),
            state_init_hash_or_zero: String::new(),
            source_agent_account_code_hash: format!("tvm-cell-sha256:{}", "2".repeat(64)),
            market_id: format!("sha256:{}", "9".repeat(64)),
            market_address: format!("0:{}", "a".repeat(64)),
            market_config_hash: format!("tvm-cell-sha256:{}", "b".repeat(64)),
            market_code_hash: format!("tvm-cell-sha256:{}", "c".repeat(64)),
            expires_at_unix: 2_000_000_060,
            key_id: String::new(),
            proof: String::new(),
        };
        vec![
            ("payment-v2", economic_authorization_preimage(&payment).unwrap()),
            ("payment-v3", economic_authorization_preimage(&v3).unwrap()),
            ("sponsorship-payment-v3", economic_authorization_preimage(&sponsorship).unwrap()),
            ("effect-v2", economic_effect_authorization_preimage(&effect).unwrap()),
            ("prediction-effect-v1", economic_effect_authorization_preimage(&prediction).unwrap()),
        ]
    }

    const CUSTODY_VECTOR: &str = include_str!(
        "../tests/fixtures/agent_account_custody/custody-authorization-signature-vector.json"
    );
    const CUSTODY_VECTOR_SCHEMA: &str = "tos.custody-authorization-signature-vector.v1";
    const CUSTODY_VECTOR_SEED: [u8; 32] = [0x43; 32];

    fn build_custody_vector() -> serde_json::Value {
        use fips204::Ph;
        use fips204::ml_dsa_44;
        use fips204::traits::{KeyGen, SerDes, Signer};
        let zero = [0u8; 32];
        let (public_key, secret) = ml_dsa_44::KG::keygen_from_seed(&CUSTODY_VECTOR_SEED);
        let public_bytes = public_key.into_bytes().to_vec();
        let pure = |message: &[u8], context: &[u8]| -> Vec<u8> {
            secret.try_sign_with_seed(&zero, message, context).unwrap().to_vec()
        };
        let objects = custody_vector_objects();
        let messages: Vec<serde_json::Value> = objects
            .iter()
            .map(|(name, preimage)| {
                let message = Sha256::digest(preimage);
                let signature = pure(&message, CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT);
                serde_json::json!({
                    "name": name,
                    "preimage_hex": hex::encode(preimage),
                    "message_hex": hex::encode(message),
                    "signature_hex": hex::encode(&signature),
                    "proof": crate::native_registry::mldsa44_signature_text(&signature).unwrap(),
                })
            })
            .collect();
        let primary = Sha256::digest(&objects[0].1);
        let mut refusals = vec![serde_json::json!({
            "name": "hash-ml-dsa-sha256",
            "mode": "hash-sha256",
            "context": String::from_utf8_lossy(CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT),
            "message_hex": hex::encode(primary),
            "signature_hex": hex::encode(secret.try_hash_sign_with_seed(
                &zero, &primary, CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT, &Ph::SHA256,
            ).unwrap()),
        })];
        let others: [(&str, &[u8]); 8] = [
            ("empty-context", b""),
            ("registry-context", crate::native_registry::NATIVE_REGISTRY_SIGNATURE_CONTEXT),
            ("agent-packet-context", crate::native_registry::AGENT_PACKET_SIGNATURE_CONTEXT),
            ("agent-contact-context", crate::native_registry::AGENT_CONTACT_SIGNATURE_CONTEXT),
            ("agent-guarantor-context", crate::native_registry::AGENT_GUARANTOR_SIGNATURE_CONTEXT),
            ("agent-account-auth-context", crate::agent_account_auth::MLDSA44_AUTH_CONTEXT),
            ("service-actor-context", crate::service_actor::SERVICE_ACTOR_RESPOND_CONTEXT),
            (
                "action-authority-context",
                crate::native_registry::ACTION_AUTHORITY_SIGNATURE_CONTEXT,
            ),
        ];
        for (name, context) in others {
            refusals.push(serde_json::json!({
                "name": name,
                "mode": "pure",
                "context": String::from_utf8_lossy(context),
                "message_hex": hex::encode(primary),
                "signature_hex": hex::encode(pure(&primary, context)),
            }));
        }
        serde_json::json!({
            "schema": CUSTODY_VECTOR_SCHEMA,
            "seed_hex": hex::encode(CUSTODY_VECTOR_SEED),
            "context": String::from_utf8_lossy(CUSTODY_AUTHORIZATION_SIGNATURE_CONTEXT),
            "message_rule": "SHA-256 of the complete TOS-EAA, TOS-CEA or TOS-PCEA preimage",
            "public_key_hex": hex::encode(&public_bytes),
            "key_id": mldsa44_key_id_text(&controller_key_id(&public_bytes).unwrap()),
            "messages": messages,
            "refusals": refusals,
        })
    }

    /// The committed custody authorization vector is exactly what the seed and
    /// the published preimages produce; every message verifies under the
    /// custody context only, and every refusal is a valid signature in its own
    /// mode and context that the custody verifier refuses. With
    /// `CUSTODY_AUTHORIZATION_VECTOR_OUT=<path>` the test writes the vector.
    #[test]
    fn custody_authorization_vector_reproduces_and_refuses_every_other_use() {
        use fips204::Ph;
        use fips204::ml_dsa_44;
        use fips204::traits::{SerDes, Verifier};
        let built = build_custody_vector();
        if let Ok(out) = std::env::var("CUSTODY_AUTHORIZATION_VECTOR_OUT") {
            let mut text = serde_json::to_string_pretty(&built).unwrap();
            text.push('\n');
            fs::write(out, text).unwrap();
            return;
        }
        let fixture: serde_json::Value = serde_json::from_str(CUSTODY_VECTOR).unwrap();
        assert_eq!(fixture, built, "the committed vector differs from what its seed produces");
        let field = |value: &serde_json::Value, name: &str| -> Vec<u8> {
            hex::decode(value[name].as_str().unwrap()).unwrap()
        };
        let public_bytes = field(&fixture, "public_key_hex");
        let key_id = fixture["key_id"].as_str().unwrap();
        let messages = fixture["messages"].as_array().unwrap();
        for (index, entry) in messages.iter().enumerate() {
            let digest: [u8; 32] = field(entry, "message_hex").try_into().unwrap();
            let proof = entry["proof"].as_str().unwrap();
            verify_custody_authorization(&digest, key_id, proof, &public_bytes).unwrap();
            for (other_index, other) in messages.iter().enumerate() {
                if other_index != index {
                    let other_digest: [u8; 32] = field(other, "message_hex").try_into().unwrap();
                    assert!(
                        verify_custody_authorization(&other_digest, key_id, proof, &public_bytes)
                            .is_err()
                    );
                }
            }
        }
        let key =
            ml_dsa_44::PublicKey::try_from_bytes(public_bytes.clone().try_into().unwrap()).unwrap();
        for entry in fixture["refusals"].as_array().unwrap() {
            let message = field(entry, "message_hex");
            let signature = field(entry, "signature_hex");
            let context = entry["context"].as_str().unwrap().as_bytes();
            let fixed: [u8; crate::native_registry::NATIVE_REGISTRY_SIGNATURE_BYTES] =
                signature.clone().try_into().unwrap();
            let own_valid = match entry["mode"].as_str().unwrap() {
                "pure" => key.verify(&message, &fixed, context),
                "hash-sha256" => key.hash_verify(&message, &fixed, context, &Ph::SHA256),
                other => panic!("unknown refusal mode {other}"),
            };
            assert!(own_valid, "{} is not valid in its own mode", entry["name"]);
            let digest: [u8; 32] = message.try_into().unwrap();
            let proof = crate::native_registry::mldsa44_signature_text(&signature).unwrap();
            assert!(
                verify_custody_authorization(&digest, key_id, &proof, &public_bytes).is_err(),
                "{} verified as a custody authorization",
                entry["name"]
            );
        }
    }

    const GO_SIGNED: &str = include_str!(
        "../tests/fixtures/agent_account_custody/custody-authorization-go-signed.json"
    );

    #[allow(clippy::too_many_arguments)]
    fn go_signed_claim(
        seqno: u32,
        action_kind: &str,
        account: &str,
        network: &RelayNetworkDomainPin,
        target: &str,
        value_atomic: u64,
        body_hash: Option<String>,
        action_identity: &str,
    ) -> ControllerActionClaim {
        ControllerActionClaim {
            account: account.to_owned(),
            network_global_id: network.global_id,
            network_domain: Some(network.clone()),
            deployment_id: "55".repeat(32),
            controller_epoch: 3,
            seqno,
            target: target.to_owned(),
            value_atomic,
            body_hash,
            state_init_hash: None,
            action_kind: action_kind.to_owned(),
            idempotency_key: action_identity.strip_prefix("sha256:").unwrap().to_owned(),
            action_identity: action_identity.to_owned(),
            valid_until: 2_000_000_090,
            auth_module: None,
        }
    }

    /// The custody host admits a payment, a generic effect and a Prediction
    /// effect that the service protocol signed through a real tosctl vault
    /// controller, with the controller's key as the owner pin, and refuses
    /// each of them with a changed key ID, an Ed25519 proof or another pin,
    /// leaving the journal empty. `CUSTODY_AUTHORIZATION_GO_SIGNED` names a
    /// freshly generated file instead of the committed one.
    #[test]
    fn custody_host_admits_protocol_signed_authorizations() {
        let raw = match std::env::var("CUSTODY_AUTHORIZATION_GO_SIGNED") {
            Ok(path) => fs::read_to_string(path).unwrap(),
            Err(_) => GO_SIGNED.to_owned(),
        };
        let fixture: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(fixture["schema"], "tos.custody-authorization-go-signed.v1");
        let authority_id = fixture["authority_id"].as_str().unwrap();
        let (pinned, pinned_id) =
            custody_authorization_pin(fixture["public_key_hex"].as_str().unwrap()).unwrap();
        assert_eq!(pinned_id, fixture["key_id"].as_str().unwrap());
        let payment: EconomicActionAuthorization =
            serde_json::from_value(fixture["payment"].clone()).unwrap();
        let effect: EconomicEffectAuthorization =
            serde_json::from_value(fixture["effect"].clone()).unwrap();
        let prediction: EconomicEffectAuthorization =
            serde_json::from_value(fixture["prediction"].clone()).unwrap();
        let network = payment.network_domain.clone().unwrap();
        let payment_claim = go_signed_claim(
            0,
            "agent-native-send",
            &payment.source_account,
            &network,
            &payment.destination,
            payment.amount_atomic,
            None,
            &payment.stable_action_id,
        );
        let effect_claim = go_signed_claim(
            1,
            "agent-task-send",
            &effect.source_account,
            &network,
            &effect.destination,
            effect.amount_nanotos,
            Some(effect.body_hash.clone()),
            &effect.stable_action_id,
        );
        let prediction_claim = go_signed_claim(
            2,
            "agent-checked-contract-call-v2",
            &prediction.source_account,
            &network,
            &prediction.destination,
            prediction.amount_nanotos,
            Some(prediction.body_hash.clone()),
            &prediction.stable_action_id,
        );
        let now = 2_000_000_000;

        // Refusals first, on a fresh journal that must stay empty.
        let refused_directory = private_journal_directory();
        let journal = reopen(&refused_directory).unwrap();
        let other = CustodyKey::from_seed(&[0x56; 32]);
        let mut renamed = payment.clone();
        renamed.key_id = other.key_id();
        let mut ed25519 = payment.clone();
        ed25519.proof = format!("ed25519:{}", "ab".repeat(64));
        let mut foreign_context = payment.clone();
        let digest = Sha256::digest(economic_authorization_preimage(&payment).unwrap());
        foreign_context.proof = mldsa44_signature_text_for_context_swap(&digest);
        for (name, candidate, pin) in [
            ("renamed key ID", renamed, pinned.clone()),
            ("Ed25519 proof", ed25519, pinned.clone()),
            ("another pin", payment.clone(), other.public_key()),
            ("Action Authority context", foreign_context, pinned.clone()),
        ] {
            assert!(
                journal
                    .claim_economic_payment(
                        payment_claim.clone(),
                        candidate,
                        authority_id,
                        &pin,
                        now
                    )
                    .is_err(),
                "{name}"
            );
        }
        let mut changed_effect = effect.clone();
        changed_effect.amount_nanotos += 1;
        assert!(
            journal
                .claim_economic_effect(
                    effect_claim.clone(),
                    changed_effect,
                    authority_id,
                    &pinned,
                    now
                )
                .is_err()
        );
        assert!(
            journal
                .find_economic_payment_by_stable_action(&payment.stable_action_id)
                .unwrap()
                .is_none()
        );
        drop(journal);
        assert!(
            !journal_path(&refused_directory).exists() || {
                let value: serde_json::Value =
                    serde_json::from_slice(&fs::read(journal_path(&refused_directory)).unwrap())
                        .unwrap();
                value["records"].as_array().is_none_or(|records| records.is_empty())
            }
        );

        // Admission of each in its own journal (one controller sequence per
        // generation is outstanding at a time), then a reopen that
        // re-verifies the stored proof with the stored key.
        let payment_directory = private_journal_directory();
        assert!(
            reopen(&payment_directory)
                .unwrap()
                .claim_economic_payment(payment_claim, payment.clone(), authority_id, &pinned, now)
                .unwrap()
                .1
        );
        let effect_directory = private_journal_directory();
        assert!(
            reopen(&effect_directory)
                .unwrap()
                .claim_economic_effect(effect_claim, effect.clone(), authority_id, &pinned, now)
                .unwrap()
                .1
        );
        let prediction_directory = private_journal_directory();
        assert!(
            reopen(&prediction_directory)
                .unwrap()
                .claim_prediction_effect(
                    prediction_claim,
                    prediction.clone(),
                    authority_id,
                    &pinned,
                    now
                )
                .unwrap()
                .1
        );
        assert!(
            reopen(&payment_directory)
                .unwrap()
                .find_economic_payment_by_stable_action(&payment.stable_action_id)
                .unwrap()
                .is_some()
        );
        assert!(
            reopen(&effect_directory)
                .unwrap()
                .find_economic_effect_by_stable_action(&effect.stable_action_id)
                .unwrap()
                .is_some()
        );
        assert!(
            reopen(&prediction_directory)
                .unwrap()
                .find_economic_effect_by_stable_action(&prediction.stable_action_id)
                .unwrap()
                .is_some()
        );
    }

    /// A well-formed signature under the Action Authority context, by a key
    /// that is not the pin either way: the context swap must fail first on the
    /// key, so the dedicated vector test covers the same-key swap.
    fn mldsa44_signature_text_for_context_swap(digest: &[u8]) -> String {
        CustodyKey::from_seed(&[0x57; 32])
            .sign_under(digest, crate::native_registry::ACTION_AUTHORITY_SIGNATURE_CONTEXT)
    }

    /// ML-DSA-44 signing is hedged, so an unchanged authorization re-signed
    /// for a retry carries a different valid proof. The custody journal treats
    /// it as the same retry and keeps the proof it first admitted; a changed
    /// field at the same writer generation, or an invalid proof, is still
    /// refused.
    #[test]
    fn a_re_signed_identical_authorization_is_the_same_retry() {
        let key = CustodyKey::from_seed(&[0x58; 32]);
        let pinned = key.public_key();
        let first = claim(0, '1');
        let authorization = economic_authorization(&first, 7, &key);
        let mut re_signed = authorization.clone();
        resign_payment(&mut re_signed, &key);
        assert_ne!(re_signed.proof, authorization.proof, "hedged signing gives another proof");

        let directory = private_journal_directory();
        let journal = reopen(&directory).unwrap();
        let (admitted, created) = journal
            .claim_economic_payment(
                first.clone(),
                authorization.clone(),
                "authority:owner",
                &pinned,
                10,
            )
            .unwrap();
        assert!(created);
        let (retried, created) = journal
            .claim_economic_payment(
                first.clone(),
                re_signed.clone(),
                "authority:owner",
                &pinned,
                11,
            )
            .unwrap();
        assert!(!created);
        assert_eq!(retried, admitted);
        assert_eq!(retried.economic_authorization.as_ref().unwrap().proof, authorization.proof);
        drop(journal);
        // The retry also holds after a reopen, from the tombstone.
        let journal = reopen(&directory).unwrap();
        assert!(
            !journal
                .claim_economic_payment(
                    first.clone(),
                    re_signed.clone(),
                    "authority:owner",
                    &pinned,
                    12
                )
                .unwrap()
                .1
        );

        let mut changed = authorization.clone();
        changed.mandate_digest = format!("sha256:{}", "9".repeat(64));
        resign_payment(&mut changed, &key);
        assert!(
            journal
                .claim_economic_payment(first.clone(), changed, "authority:owner", &pinned, 12)
                .is_err(),
            "a changed field at the same writer generation is not a retry"
        );
        let mut bad = re_signed.clone();
        let mut bytes = parse_mldsa44_signature_text(&bad.proof).unwrap();
        bytes[200] ^= 1;
        bad.proof = crate::native_registry::mldsa44_signature_text(&bytes).unwrap();
        assert!(
            journal.claim_economic_payment(first, bad, "authority:owner", &pinned, 12).is_err(),
            "a retry with an invalid proof is refused"
        );

        // The same for a generic effect.
        let mut effect = claim(0, '8');
        effect.idempotency_key = "8".repeat(64);
        effect.action_kind = "agent-task-send".into();
        effect.body_hash = Some(format!("tvm-cell-sha256:{}", "8".repeat(64)));
        let effect_authorization = economic_effect_authorization(&effect, 7, &key);
        let mut effect_re_signed = effect_authorization.clone();
        let digest =
            Sha256::digest(economic_effect_authorization_preimage(&effect_re_signed).unwrap());
        effect_re_signed.proof = key.sign(&digest);
        assert_ne!(effect_re_signed.proof, effect_authorization.proof);
        let effect_directory = private_journal_directory();
        let journal = reopen(&effect_directory).unwrap();
        assert!(
            journal
                .claim_economic_effect(
                    effect.clone(),
                    effect_authorization.clone(),
                    "authority:owner",
                    &pinned,
                    10
                )
                .unwrap()
                .1
        );
        let (retried, created) = journal
            .claim_economic_effect(effect.clone(), effect_re_signed, "authority:owner", &pinned, 11)
            .unwrap();
        assert!(!created);
        assert_eq!(
            retried.economic_effect_authorization.as_ref().unwrap().proof,
            effect_authorization.proof
        );
        let mut effect_changed = effect_authorization;
        effect_changed.mandate_digest = format!("sha256:{}", "9".repeat(64));
        let digest =
            Sha256::digest(economic_effect_authorization_preimage(&effect_changed).unwrap());
        effect_changed.proof = key.sign(&digest);
        assert!(
            journal
                .claim_economic_effect(effect, effect_changed, "authority:owner", &pinned, 12)
                .is_err()
        );
    }
}
