/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
pub(crate) mod account_cmd;
#[cfg(test)]
mod address_flag_tests;
pub(crate) mod admin_cmd;
pub(crate) mod agent_cmd;
pub(crate) mod auth_cmd;
#[cfg(unix)]
pub(crate) mod backup_cmd;
pub(crate) mod capability_registry_cmd;
pub(crate) mod config_bind_cmd;
pub(crate) mod config_chain_rpc_cmd;
pub(crate) mod config_cmd;
pub(crate) mod config_elections_cmd;
pub(crate) mod config_log_cmd;
pub(crate) mod config_node_cmd;
pub(crate) mod config_pool_cmd;
pub(crate) mod config_wallet_cmd;
pub(crate) mod deploy_cmd;
pub(crate) mod dispute_cmd;
pub(crate) mod domain_cmd;
pub(crate) mod host_cmd;
pub(crate) mod install_cmd;
pub(crate) mod key_cmd;
pub(crate) mod master_wallet_cmd;
pub(crate) mod native_registry_cmd;
#[cfg(test)]
mod negative_number_flag_tests;
pub(crate) mod node_cmd;
pub(crate) mod observe_cmd;
pub(crate) mod output_format;
mod poll_clock;
pub(crate) mod pool_cmd;
pub(crate) mod prediction_cmd;
pub(crate) mod proof_attestation_cmd;
pub(crate) mod registry_cmd;
pub(crate) mod service_actor_cmd;
pub(crate) mod service_actor_token_cmd;
pub(crate) mod service_api_cmd;
pub(crate) mod service_cmd;
pub(crate) mod settlement_assets_cmd;
mod tos_mnemonic;
pub(crate) mod tx_cmd;
mod utils;
pub(crate) mod vote_cmd;
pub(crate) mod wallet_cmd;
#[cfg(feature = "pq-wallet")]
pub(crate) mod wallet_owner_cmd;
mod wallet_receipt_cmd;
#[cfg(feature = "pq-wallet")]
mod wallet_self_pay_cmd;

#[cfg(unix)]
pub(crate) mod node_dump_cmd;
#[cfg(unix)]
pub(crate) mod node_sync_cmd;
#[cfg(feature = "shielded")]
pub(crate) mod shield;
#[cfg(feature = "pq-wallet")]
mod wallet_pq_cmd;
