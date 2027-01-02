/*
 * Copyright (C) 2025-2026  TOS Network.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Rust SDK for TOS's native AI-actor contracts: Agent Account, Task Escrow,
//! Capability Registry, Service Actor, Dispute and Proof Attestation.
//!
//! Each contract module (e.g. [`agent_account`], [`task_escrow`]) exposes,
//! independent of the `tosctl` CLI or any vault/key-management choice:
//!
//! - deterministic StateInit / deploy-data construction (`build_state_init`,
//!   `calculate_address`)
//! - operation-message body builders (e.g. `TaskEscrowContract::accept`)
//! - get-method result decoding (`decode_data`, transport-agnostic)
//!
//! Signing and network submission (JSON-RPC or otherwise) are the caller's
//! responsibility -- see `examples/agent_sdk_walkthrough.rs` for an
//! end-to-end construction walkthrough that runs without `tosctl`.
pub mod agent_account;
pub mod agent_account_auth;
pub mod agent_account_custody;
pub mod agent_account_reconfigure;
pub mod attestation;
pub mod capability_registry;
pub mod chain_provider;
pub mod config_contract;
pub mod contract_codes;
pub mod contract_version;
pub mod dispute;
pub mod dns;
pub mod elector;
#[cfg(unix)]
pub mod lms_fee_journal;
pub mod lms_fee_schedule;
#[cfg(all(unix, feature = "native-wallet-vault"))]
pub mod lms_fee_vault;
pub mod native_registry;
pub mod nominator;
pub mod nominator_pool;
#[cfg(feature = "native-wallet-vault")]
pub mod owner_order_receipts;
#[cfg(feature = "native-wallet-vault")]
pub mod owner_orders;
pub mod prediction_market;
pub mod proof_attestation;
pub mod proven_getters;
pub mod proven_transactions;
pub mod provider;
pub mod relayer_bond;
pub mod service_actor;
pub mod service_actor_token;
pub mod settlement_assets;
pub mod shielded_pool;
#[cfg(feature = "native-wallet-vault")]
pub mod signing_ledger;
pub mod smart_contract;
pub mod stack_utils;
pub mod task_escrow;
pub mod validator_registry;
pub mod wallet;
pub mod wallet_quantum;
pub mod wallet_quantum_fee;
pub mod wallet_quantum_genesis;
pub mod wallet_quantum_manifest;
mod wallet_quantum_policy;
pub mod wallet_quantum_pop;
pub mod wallet_quantum_prepare;
pub mod wallet_quantum_receipts;
pub mod wallet_quantum_state;
#[cfg(feature = "native-wallet-vault")]
pub mod wallet_quantum_vault;
pub mod wallet_quantum_wallet_state;
pub mod wallet_self_pay;

pub use agent_account::{
    AGENT_ACCOUNT_MAX_ACTION_GAS, AGENT_ACCOUNT_MAX_ACTION_VALUE,
    AGENT_CHECKED_CONTRACT_CALL_V2_FLAGS, AGENT_CHECKED_CONTRACT_CALL_V2_OPCODE,
    AGENT_DEPLOY_SEND_OPCODE, AGENT_UPDATE_POLICY_OPCODE, AgentAccountContract, AgentAccountData,
    AgentAccountInit, AgentAccountPolicyUpdate, AgentCheckedContractCallV2, AgentDeploySend,
};
pub use agent_account_custody::{
    AgentAccountCustodyJournal, ControllerActionClaim, ControllerActionRecord,
    ControllerActionResolutionEvidence, ControllerActionStatus, EconomicActionAuthorization,
    EconomicEffectAuthorization, EpochChangeRecovery, MAX_MLDSA44_RELAY_ATTEMPTS,
    Mldsa44RelayAttempt, PredictionRelayMasterchainCheckpoint, PredictionRelayRecoveryBoundary,
    PredictionRelaySourceCursor, agent_account_task_body_hash,
    controller_resolution_evidence_digest,
};
pub use attestation::{
    DOMAIN_DISPUTE_RULING, DOMAIN_PROOF_ATTESTATION, DOMAIN_SERVICE_RESPOND, DOMAIN_TASK_RESOLVE,
    DOMAIN_TASK_SETTLE, attestation_domain_hash, domain_bound_hash, resolve_domain_hash,
    ruling_domain_hash, service_actor_terms_hash, service_respond_domain_hash, settle_domain_hash,
};
pub use capability_registry::{
    BondBacking, CapabilityRegistryContract, CapabilityRegistryData, CapabilityRegistryInit,
};
pub use chain_provider::{
    ChainProvider, DefaultChainProvider, MasterchainCheckpoint, contract_provider_from,
};
pub use config_contract::{
    ConfigContractImpl, ConfigContractWrapper, ConfigProposal, ProposalAnswer, ProposalRead,
    ProposedParam,
};
pub use contract_version::VersionedContract;
pub use dispute::{
    DISPUTE_STATUS_EVIDENCE_SUBMITTED, DISPUTE_STATUS_OPEN, DISPUTE_STATUS_RESOLVED,
    DisputeContract, DisputeData, DisputeInit, RULING_CLAIMANT, RULING_NONE, RULING_RESPONDENT,
    RULING_SPLIT,
};
pub use elector::{ElectionsInfo, ElectorWrapper, ElectorWrapperImpl, Participant};
pub use native_registry::{
    NATIVE_REGISTRY_ERR_POLICY_TOO_WIDE, NATIVE_REGISTRY_GAS_CEILING,
    NATIVE_REGISTRY_MAX_POLICY_CONTROLLERS, NATIVE_REGISTRY_PUBLIC_KEY_BYTES,
    NATIVE_REGISTRY_SIGNATURE_BYTES, NATIVE_REGISTRY_SIGNATURE_CONTEXT, NativePolicy,
    NativePolicyController, controller_key_id,
};
pub use nominator::{NOMINATOR_POOL_WORKCHAIN, NominatorWrapper, NominatorWrapperImpl};
pub use nominator_pool::{
    NOMINATOR_POOL_SNAPSHOT_METHODS, NominatorData, NominatorPoolData, NominatorPoolSnapshot,
    NominatorPoolSnapshotProof, NominatorPoolWrapper, NominatorPoolWrapperImpl, NominatorPosition,
    PoolSnapshotSource, read_proven_nominator_pool_snapshot,
};
pub use prediction_market::{
    PREDICTION_MARKET_CODE_VERSION, PREDICTION_PRICE_SCALE, PredictionLiquidityRoleV1,
    PredictionMarketAccountV1, PredictionMarketAccountingV1, PredictionMarketContractV1,
    PredictionMarketInitV1, PredictionMarketPhaseV1, PredictionMarketStateV1,
    PredictionMarketStatusV1, PredictionOraclePolicyV1, PredictionOrderActionV1,
    PredictionOrderOutcomeV1, PredictionOrderStateV1, PredictionOrderV1,
    PredictionResolutionContextsV1, PredictionResolutionOutcomeV1,
};
pub use proof_attestation::{ProofAttestationContract, ProofAttestationData, ProofAttestationInit};
pub use proven_getters::{
    GetMethodArg, GetMethodCall, ProvenAccount, ProvenAccountState, ProvenGetMethod,
    ProvenGetterProvider, ProvenGetterResults, ReadPolicy,
};
pub use provider::ContractProvider;
pub use service_actor::{
    PendingRequestData, RefundData, ServiceActorContract, ServiceActorData, ServiceActorInit,
};
pub use smart_contract::SmartContract;
pub use task_escrow::{TaskEscrowContract, TaskEscrowData, TaskEscrowInit};
pub use wallet::{Wallet, WalletContract};

pub mod control_reads;
