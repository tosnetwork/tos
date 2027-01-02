/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
pub mod command_manager;
pub mod commands;

#[cfg(unix)]
pub use node_data_sync::status::StatusExit;

/// The process exit status for a command error: the status of a check that has its own,
/// and otherwise what a status observation or a stopped source gives, or 1.
pub fn exit_code(error: &anyhow::Error) -> u8 {
    #[cfg(feature = "pq-wallet")]
    {
        use crate::commands::nodectl::wallet_owner_cmd::{
            ADDRESS_NOT_DERIVED_EXIT, AddressNotDerived,
        };
        if error.downcast_ref::<AddressNotDerived>().is_some() {
            return ADDRESS_NOT_DERIVED_EXIT;
        }
    }
    #[cfg(unix)]
    return node_data_sync::status::exit_code(error);
    #[cfg(not(unix))]
    1
}
