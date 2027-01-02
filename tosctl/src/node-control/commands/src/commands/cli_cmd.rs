/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::commands::{
    chain_rpc::get_config_param_cmd::GetConfigParamCmd,
    nodectl::{
        account_cmd::AccountCmd,
        admin_cmd::AdminCmd,
        agent_cmd::AgentCmd,
        auth_cmd::AuthCmd,
        config_cmd::ConfigCmd,
        deploy_cmd::DeployCmd,
        domain_cmd::DomainCmd,
        host_cmd::HostCmd,
        install_cmd::InstallCmd,
        key_cmd::KeyCmd,
        node_cmd::NodeCmd,
        observe_cmd::ObserveCmd,
        pool_cmd::PoolCmd,
        registry_cmd::RegistryCmd,
        service_api_cmd::ApiCmd,
        service_cmd::{ExplorerCmd, ServiceCmd},
        tx_cmd::TxCmd,
        vote_cmd::VoteCmd,
        wallet_cmd::WalletCmd,
    },
};

#[cfg(unix)]
use crate::commands::nodectl::backup_cmd::BackupCmd;
#[cfg(feature = "shielded")]
use crate::commands::nodectl::shield::{ShieldCmd, UnshieldCmd};

#[derive(clap::Subcommand, Clone)]
pub enum Commands {
    // ─── Existing commands ───────────────────────────────────────────
    /// Query on-chain config parameters
    #[command(name = "config-param")]
    GetConfigParam(GetConfigParamCmd),
    /// REST API management
    #[command(name = "api")]
    Api(ApiCmd),
    /// Authentication and user management
    #[command(name = "auth")]
    Auth(AuthCmd),
    /// Declarative configuration management
    #[command(name = "config")]
    Config(ConfigCmd),
    /// Deploy wallets and contracts
    #[command(name = "deploy")]
    Deploy(DeployCmd),
    /// Vault key management
    #[command(name = "key")]
    Key(KeyCmd),
    /// Run as background service
    #[command(name = "service")]
    Service(ServiceCmd),
    /// Run the public explorer index/API without Vault or operator tasks
    #[command(name = "explorer")]
    Explorer(ExplorerCmd),

    // ─── New operator commands (legacy operator parity) ─────────────
    /// Host lifecycle, modes, settings, updates
    #[command(name = "host")]
    Host(HostCmd),
    /// Backup and recovery
    #[cfg(unix)]
    #[command(name = "backup")]
    Backup(BackupCmd),
    /// Imperative wallet operations
    #[command(name = "wallet", visible_alias = "w")]
    Wallet(WalletCmd),
    /// Shielded pool: private balances and transfers (experimental)
    #[cfg(feature = "shielded")]
    #[command(name = "shield")]
    Shield(ShieldCmd),
    /// Withdraw shielded funds to a public address
    #[cfg(feature = "shielded")]
    #[command(name = "unshield")]
    Unshield(UnshieldCmd),
    /// Pool lifecycle and staking operations
    #[command(name = "pool", visible_alias = "p")]
    Pool(PoolCmd),
    /// Validator governance: voting, elections, complaints
    #[command(name = "vote", visible_alias = "v")]
    Vote(VoteCmd),
    /// The on-chain registry: this validator's address, and the relays
    #[command(name = "registry")]
    Registry(RegistryCmd),
    /// Live node control, collators, overlays
    #[command(name = "node", visible_alias = "n")]
    Node(NodeCmd),
    /// Account inspection and bookmarks
    #[command(name = "account", visible_alias = "ac")]
    Account(AccountCmd),
    /// AI agent wallet profiles and policy
    #[command(name = "agent", visible_alias = "ag")]
    Agent(AgentCmd),
    /// `.tos` domain operations
    #[command(name = "domain", visible_alias = "d")]
    Domain(DomainCmd),
    /// Transaction build, sign, and submit operations
    #[command(name = "tx")]
    Tx(TxCmd),
    /// Validators, efficiency, alerts, metrics
    #[command(name = "observe", visible_alias = "ob")]
    Observe(ObserveCmd),
    /// Expert and admin-only operations
    #[command(name = "admin")]
    Admin(AdminCmd),
    /// Installation and setup utilities
    #[command(name = "install")]
    Install(InstallCmd),

    // ─── Hidden shortcuts (legacy-style mnemonics) ─────────────────
    /// Shortcut: list wallets (alias for `wallet ls`)
    #[command(name = "wl", hide = true)]
    WalletLs,
    /// Shortcut: list validators (alias for `observe validators`)
    #[command(name = "vl", hide = true)]
    ValidatorList,
    /// Shortcut: check efficiency (alias for `observe efficiency`)
    #[command(name = "ef", hide = true)]
    Efficiency,
    /// Shortcut: list offers (alias for `vote offer ls`)
    #[command(name = "ol", hide = true)]
    OfferList,
    /// Shortcut: list elections (alias for `vote election ls`)
    #[command(name = "el", hide = true)]
    ElectionList,
}
