/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::output_format::OutputFormat;
use super::utils::{
    DEPLOY_TIMEOUT, SEND_TIMEOUT, check_chain_rpc_connection, get_wallet_config,
    load_config_vault_rpc_client, load_config_vault_rpc_client_fd, make_wallet, wait_for_deploy,
    wait_for_seqno_change, wallet_address, wallet_info, warn_chain_rpc_unavailable,
};
use anyhow::Context;
use base64::Engine;
use chain_block::{
    ADDR_FORMAT_BOUNCE, ADDR_FORMAT_URL_SAFE, BuilderData, Cell, Deserializable, IBitstring,
    MsgAddressInt, Serializable, StateInit, ed25519_create_private_key, ed25519_verify,
    read_single_root_boc, write_boc,
};
use chain_rpc_client::v2::client_json_rpc::ClientJsonRpc;
use chain_rpc_client::v2::data_models::{AccountState, ExactBocSubmissionStatus};
use colored::Colorize;
use common::{
    app_config::WalletConfig,
    chain_utils::{display_tos, tos_to_nanotos},
    task_cancellation::CancellationCtx,
    time_format,
    wallet_version::WalletVersion,
};
use contracts::{Wallet, WalletContract};
use secrets_vault::{
    crypto::factory::{AutoCryptoFactory, CryptoFactory},
    errors::error::VaultError,
    vault::SecretVault,
};
use std::{
    borrow::Cow,
    fs::OpenOptions,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

/// No wallet version is implied: wallet v3 serves only the genesis bootstrap
/// and bounded operating keys, so it must never be chosen by omission.
pub(crate) const WALLET_VERSION_HELP: &str =
    "Wallet version, required (V3R2 only for bootstrap and operating keys, V4R2, V5R1)";

#[derive(clap::Args, Clone)]
#[command(about = "Manage wallets")]
pub struct WalletCmd {
    #[arg(
        short = 'c',
        long = "config",
        help = "Path to the configuration file",
        default_value = "tosctl-config.json",
        env = "CONFIG_PATH",
        global = true
    )]
    config: String,

    #[command(subcommand)]
    action: WalletAction,
}

#[derive(clap::Subcommand, Clone)]
pub enum WalletAction {
    #[cfg(feature = "pq-wallet")]
    SelfPayRestore(super::wallet_self_pay_cmd::RestoreCmd),
    #[cfg(feature = "pq-wallet")]
    SelfPaySend(super::wallet_self_pay_cmd::SendCmd),
    #[cfg(feature = "pq-wallet")]
    Owner(super::wallet_owner_cmd::OwnerCmd),
    /// Restore one enrolled PQ key into an encrypted local Vault
    #[cfg(feature = "pq-wallet")]
    PqRestoreKey(super::wallet_pq_cmd::PqRestoreKeyCmd),
    #[cfg(feature = "pq-wallet")]
    PqRestoreInitial(super::wallet_pq_cmd::PqRestoreInitialCmd),
    #[cfg(all(unix, feature = "pq-wallet"))]
    PqRestoreFeeInitial(super::wallet_pq_cmd::PqRestoreFeeInitialCmd),
    #[cfg(feature = "pq-wallet")]
    PqPrepareInitial(super::wallet_pq_cmd::PqPrepareInitialCmd),
    #[cfg(feature = "pq-wallet")]
    PqInspectInitial(super::wallet_pq_cmd::PqInspectInitialCmd),
    #[cfg(feature = "pq-wallet")]
    PqSignPrimaryInitial(super::wallet_pq_cmd::PqSignPrimaryInitialCmd),
    #[cfg(feature = "pq-wallet")]
    PqLockPrimaryInitial(super::wallet_pq_cmd::PqLockPrimaryInitialCmd),
    #[cfg(all(unix, feature = "pq-wallet"))]
    PqFeeSessionInitial(super::wallet_pq_cmd::PqFeeSessionInitialCmd),
    #[cfg(feature = "pq-wallet")]
    PqVerifyPopInitial(super::wallet_pq_cmd::PqVerifyPopInitialCmd),
    /// Create one PQ key with a new recoverable 24-word backup
    #[cfg(feature = "pq-wallet")]
    PqCreateKey(super::wallet_pq_cmd::PqCreateKeyCmd),
    /// Create a new wallet
    Create(WalletCreateCmd),
    /// Activate wallet
    Activate(WalletActivateCmd),
    /// List wallets
    Ls(WalletLsCmd),
    /// Import keypair
    Import(WalletImportCmd),
    /// Generate a recoverable TOS mnemonic and its TVM identity
    MnemonicGenerate(WalletMnemonicGenerateCmd),
    /// Recover a TVM wallet from a TOS mnemonic
    MnemonicImport(WalletMnemonicImportCmd),
    /// Sign exact bytes with a configured wallet key
    Sign(WalletSignCmd),
    /// Verify an Ed25519 signature over exact bytes
    Verify(WalletVerifyCmd),
    /// Generate real test-only mnemonics, keys, addresses, and proof signatures
    TestFixture(WalletTestFixtureCmd),
    /// Import one verified role from a tosctl test-only identity fixture
    TestFixtureImport(WalletTestFixtureImportCmd),
    /// Export wallet (use with caution)
    Export(WalletExportCmd),
    /// Remove wallet
    Rm(WalletRmCmd),
    /// Wallet version migration
    SetVersion(WalletSetVersionCmd),
    /// Generic transfer
    Send(WalletSendCmd),
    /// Broadcast an exact external message emitted by `wallet send --build-only`
    BroadcastPrepared(WalletBroadcastPreparedCmd),
    /// Authenticate an original request and its exact downstream delivery; never sends
    Receipt(super::wallet_receipt_cmd::WalletReceiptCmd),
}

#[derive(clap::Args, Clone)]
#[command(about = "Create a new wallet")]
pub struct WalletCreateCmd {
    #[arg(short = 'n', long = "name", help = "Wallet name")]
    name: String,
    #[cfg_attr(feature = "pq-wallet", arg(required_unless_present = "wallet_type"))]
    #[cfg_attr(not(feature = "pq-wallet"), arg(required = true))]
    #[arg(short = 'v', long = "version", help = WALLET_VERSION_HELP)]
    version: Option<String>,
    #[cfg(feature = "pq-wallet")]
    #[command(flatten)]
    quantum: super::wallet_self_pay_cmd::CreateOptions,
    #[arg(
        short = 'w',
        long = "workchain",
        allow_negative_numbers = true,
        default_value_t = super::utils::USER_CONTRACT_WORKCHAIN,
        help = "Workchain ID"
    )]
    workchain: i32,
    #[arg(short = 'i', long = "subwallet-id", default_value = "42", help = "Subwallet ID")]
    subwallet_id: u32,
}

#[derive(clap::Args, Clone)]
#[command(about = "Activate wallet")]
pub struct WalletActivateCmd {
    #[arg(short = 'n', long = "name", help = "Wallet name (or --all)")]
    name: Option<String>,

    /// Activate all wallets
    #[arg(long)]
    all: bool,
}

#[derive(clap::Args, Clone)]
#[command(about = "List wallets")]
pub struct WalletLsCmd {
    /// Output format: table or json
    #[arg(short, long, default_value = "table")]
    format: OutputFormat,
    #[arg(long, requires = "config_format")]
    config_fd: Option<i32>,
    #[arg(long, value_parser = ["json", "yaml", "yml"], requires = "config_fd")]
    config_format: Option<String>,
    /// Resolve configured wallet identities without querying chain state.
    #[arg(long)]
    offline: bool,
}

#[derive(clap::Args, Clone)]
#[command(about = "Import keypair")]
pub struct WalletImportCmd {
    #[arg(short = 'n', long = "name", help = "Wallet name")]
    name: String,
    #[command(flatten)]
    private_key: super::key_cmd::PrivateKeyInput,
    #[arg(short = 'v', long = "version", help = WALLET_VERSION_HELP)]
    version: String,
    #[arg(short = 'w', long = "workchain", allow_negative_numbers = true, default_value_t = super::utils::USER_CONTRACT_WORKCHAIN)]
    workchain: i32,
    #[arg(short = 'i', long = "subwallet-id", default_value = "42")]
    subwallet_id: u32,
}

#[derive(clap::Args, Clone)]
#[command(about = "Generate a TOS mnemonic without modifying the wallet vault")]
pub struct WalletMnemonicGenerateCmd {
    #[arg(long, default_value = "24", help = "Mnemonic word count (12 or 24)")]
    words: usize,
    #[arg(short = 'v', long = "version", help = WALLET_VERSION_HELP)]
    version: String,
    #[arg(short = 'w', long = "workchain", allow_negative_numbers = true, default_value_t = super::utils::USER_CONTRACT_WORKCHAIN)]
    workchain: i32,
    #[arg(short = 'i', long = "subwallet-id", default_value = "42")]
    subwallet_id: u32,
}

#[derive(clap::Args, Clone)]
#[command(about = "Recover a TVM wallet from a TOS mnemonic")]
pub struct WalletMnemonicImportCmd {
    #[arg(short = 'n', long = "name")]
    name: String,
    /// No longer accepted; kept only to explain the replacement.
    #[arg(long, hide = true, allow_hyphen_values = true)]
    mnemonic: Option<String>,
    #[arg(
        long,
        conflicts_with = "mnemonic_fd",
        help = "Read the mnemonic from a file you own with mode 0600"
    )]
    mnemonic_file: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "mnemonic_file",
        help = "Read the mnemonic from an inherited file descriptor (0 for standard input, or 3 \
                and above). Neither option: prompt without echo"
    )]
    mnemonic_fd: Option<i32>,
    #[arg(short = 'v', long = "version", help = WALLET_VERSION_HELP)]
    version: String,
    #[arg(short = 'w', long = "workchain", allow_negative_numbers = true, default_value_t = super::utils::USER_CONTRACT_WORKCHAIN)]
    workchain: i32,
    #[arg(short = 'i', long = "subwallet-id", default_value = "42")]
    subwallet_id: u32,
}

#[derive(clap::Args, Clone)]
pub struct ExactMessageArgs {
    #[arg(long, conflicts_with_all = ["message_hex", "message_file"])]
    message: Option<String>,
    #[arg(long, conflicts_with_all = ["message", "message_file"])]
    message_hex: Option<String>,
    #[arg(long, conflicts_with_all = ["message", "message_hex"])]
    message_file: Option<PathBuf>,
}

#[derive(clap::Args, Clone)]
#[command(about = "Sign exact bytes with a configured Ed25519 wallet key")]
pub struct WalletSignCmd {
    #[arg(short = 'n', long = "name")]
    name: String,
    #[command(flatten)]
    input: ExactMessageArgs,
}

#[derive(clap::Args, Clone)]
#[command(about = "Verify an Ed25519 signature over exact bytes")]
pub struct WalletVerifyCmd {
    #[arg(long, help = "32-byte Ed25519 public key in hex")]
    public_key: String,
    #[arg(long, help = "64-byte Ed25519 signature in hex")]
    signature: String,
    #[command(flatten)]
    input: ExactMessageArgs,
}

#[derive(clap::Args, Clone)]
#[command(about = "Generate a mode-0600 test-only identity fixture")]
pub struct WalletTestFixtureCmd {
    #[arg(long)]
    output: PathBuf,
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "buyer,provider-controller,execution-signer,refund-authority,relay-fee-payer"
    )]
    roles: Vec<String>,
    #[arg(long, default_value = "24", help = "Mnemonic word count (12 or 24)")]
    words: usize,
    #[arg(short = 'v', long = "version", help = WALLET_VERSION_HELP)]
    version: String,
    #[arg(short = 'w', long = "workchain", allow_negative_numbers = true, default_value_t = super::utils::USER_CONTRACT_WORKCHAIN)]
    workchain: i32,
    #[arg(short = 'i', long = "subwallet-id", default_value = "0")]
    subwallet_id: u32,
    #[arg(long, help = "Replace an existing regular output file")]
    force: bool,
    #[arg(long, help = "Acknowledge that the output contains plaintext test secrets")]
    unsafe_test_secrets: bool,
}

#[derive(clap::Args, Clone)]
#[command(about = "Import one verified role from a tosctl test-only identity fixture")]
pub struct WalletTestFixtureImportCmd {
    #[arg(short = 'n', long = "name", help = "Wallet name")]
    name: String,
    #[arg(long, help = "Mode-0600 tos-service-test-identities-v1 JSON file")]
    input: PathBuf,
    #[arg(long, help = "Exact role to import")]
    role: String,
    #[arg(long, help = "Acknowledge importing a plaintext test-only secret")]
    unsafe_test_secrets: bool,
}

#[derive(clap::Args, Clone)]
#[command(about = "Export wallet (use with caution — exposes private material)")]
pub struct WalletExportCmd {
    #[arg(short = 'n', long = "name", help = "Wallet name")]
    name: String,
    #[arg(long = "yes", help = "Acknowledge security risk")]
    yes: bool,
}

#[derive(clap::Args, Clone)]
#[command(about = "Remove wallet")]
pub struct WalletRmCmd {
    #[arg(short = 'n', long = "name", help = "Wallet name")]
    name: String,
    /// Skip confirmation prompt
    #[arg(long)]
    yes: bool,
}

#[derive(clap::Args, Clone)]
#[command(about = "Wallet version migration")]
pub struct WalletSetVersionCmd {
    #[arg(short = 'n', long = "name", help = "Wallet name")]
    name: String,
    #[arg(short = 'v', long = "version", help = "New wallet version (V1R3, V3R2, V4R2, V5R1)")]
    version: String,
}

#[derive(clap::Args, Clone)]
#[command(about = "Generic transfer")]
pub struct WalletSendCmd {
    /// Send via proxy contract
    #[arg(long)]
    via_proxy: bool,

    #[arg(long, help = "Source wallet name from config")]
    from: String,

    #[arg(allow_hyphen_values = true, value_parser = super::utils::address_arg, long, help = "Destination address")]
    to: String,

    #[arg(
        long,
        conflicts_with = "amount_nanotos",
        required_unless_present = "amount_nanotos",
        help = "Amount in TOS (e.g. 1.5)"
    )]
    amount: Option<f64>,

    #[arg(
        long,
        conflicts_with = "amount",
        required_unless_present = "amount",
        help = "Exact amount in nanoTOS for automation"
    )]
    amount_nanotos: Option<u64>,

    #[arg(long, help = "Optional message/comment")]
    message: Option<String>,

    #[arg(long, conflicts_with = "message", help = "Exact message body BOC as standard base64")]
    body_boc: Option<String>,

    #[arg(long, help = "Optional StateInit cell BOC as standard base64")]
    state_init_boc: Option<String>,

    #[arg(
        long,
        help = "Send a bounceable message, so a refused request returns its value to this wallet"
    )]
    bounce: bool,

    #[arg(long, help = "Confirm the transfer non-interactively")]
    yes: bool,

    #[arg(
        long,
        help = "Absolute unix time (seconds) written into the signed message as its expiry; \
                must leave at least 10 s and at most 3600 s from now. Default: now + 120 s. \
                Without --build-only the command waits only 15 s for the seqno to change: \
                a timeout then does not mean the message was not delivered, as it can still \
                execute until valid_until"
    )]
    valid_until: Option<u32>,

    #[arg(
        long,
        help = "Build and sign the exact external message, emit versioned JSON, and do not broadcast"
    )]
    build_only: bool,
    #[arg(long, requires = "config_format")]
    config_fd: Option<i32>,
    #[arg(long, value_parser = ["json", "yaml", "yml"], requires = "config_fd")]
    config_format: Option<String>,
}

/// Schema of the JSON `wallet send --build-only` (and the domain commands'
/// `--build-only`) print. v2 always carries `valid_until`, the expiry signed
/// into the message.
pub(crate) const PREPARED_SEND_VERSION: &str = "tosctl.wallet-prepared-send.v2";

/// Least time `--valid-until` must leave before expiry. The wallet refuses a
/// body once `valid_until <= now()` of the block that executes it, so a
/// message needs time to reach a validator, wait for inclusion and execute
/// in a block whose time may run ahead of the local clock. Ten seconds covers
/// several block intervals plus ordinary clock skew; a closer deadline would
/// produce a message that is almost certainly dead on arrival.
pub(crate) const VALID_UNTIL_MIN_REMAINING_SECS: u32 = 10;

/// Most time `--valid-until` may leave before expiry. The wallet contracts
/// impose no upper bound (they only refuse `valid_until <= now()`), and a
/// signed message stays executable until it expires or its seqno is used,
/// so a caller that decides "not delivered" must wait out the whole window.
/// One hour keeps that window bounded and refuses a value given in the wrong
/// unit or far in the future by mistake.
pub(crate) const VALID_UNTIL_MAX_LIFETIME_SECS: u32 = 3_600;

/// Checks an explicit expiry against the local clock `now` (unix seconds).
fn check_send_valid_until(valid_until: u32, now: u64) -> anyhow::Result<u32> {
    let now = u32::try_from(now).context("the local clock does not fit a 32-bit expiry")?;
    let remaining = valid_until
        .checked_sub(now)
        .filter(|remaining| *remaining > 0)
        .ok_or_else(|| anyhow::anyhow!("--valid-until {valid_until} is not after now ({now})"))?;
    if remaining < VALID_UNTIL_MIN_REMAINING_SECS {
        anyhow::bail!(
            "--valid-until {valid_until} leaves {remaining} s; at least \
             {VALID_UNTIL_MIN_REMAINING_SECS} s are needed for delivery"
        );
    }
    if remaining > VALID_UNTIL_MAX_LIFETIME_SECS {
        anyhow::bail!(
            "--valid-until {valid_until} is {remaining} s from now; at most \
             {VALID_UNTIL_MAX_LIFETIME_SECS} s is accepted"
        );
    }
    Ok(valid_until)
}

#[derive(clap::Args, Clone)]
#[command(about = "Legacy/manual-only unpinned broadcast; not a production Agent relay")]
pub struct WalletBroadcastPreparedCmd {
    #[arg(
        long,
        conflicts_with = "message_boc_stdin",
        required_unless_present = "message_boc_stdin",
        help = "Exact external message BOC emitted by wallet send --build-only; visible to local process inspection"
    )]
    message_boc: Option<String>,
    #[arg(
        long,
        conflicts_with = "message_boc",
        help = "Read the standard-base64 exact message BOC from stdin instead of process arguments"
    )]
    message_boc_stdin: bool,
    #[arg(long, help = "Acknowledge broadcasting the exact supplied message")]
    yes: bool,
    #[arg(
        long,
        help = "Acknowledge that this command has no owner-pinned network domain or custody journal and is not a production Agent relay"
    )]
    acknowledge_unpinned_manual_broadcast: bool,
    #[arg(long, requires = "config_format")]
    config_fd: Option<i32>,
    #[arg(long, value_parser = ["json", "yaml", "yml"], requires = "config_fd")]
    config_format: Option<String>,
}

impl WalletCmd {
    pub async fn run(&self, _cancellation_ctx: CancellationCtx) -> anyhow::Result<()> {
        match &self.action {
            #[cfg(feature = "pq-wallet")]
            WalletAction::SelfPayRestore(cmd) => cmd.run(&self.config).await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::SelfPaySend(cmd) => cmd.run(&self.config).await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::Owner(cmd) => cmd.run(&self.config).await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqRestoreKey(cmd) => cmd.run().await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqRestoreInitial(cmd) => cmd.run().await,
            #[cfg(all(unix, feature = "pq-wallet"))]
            WalletAction::PqRestoreFeeInitial(cmd) => cmd.run().await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqPrepareInitial(cmd) => cmd.run().await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqInspectInitial(cmd) => cmd.run().await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqSignPrimaryInitial(cmd) => cmd.run().await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqLockPrimaryInitial(cmd) => cmd.run().await,
            #[cfg(all(unix, feature = "pq-wallet"))]
            WalletAction::PqFeeSessionInitial(cmd) => cmd.run(_cancellation_ctx).await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqVerifyPopInitial(cmd) => cmd.run().await,
            #[cfg(feature = "pq-wallet")]
            WalletAction::PqCreateKey(cmd) => cmd.run().await,
            WalletAction::Create(cmd) => cmd.run(&self.config).await,
            WalletAction::Activate(cmd) => cmd.run(&self.config).await,
            WalletAction::Ls(cmd) => cmd.run(&self.config).await,
            WalletAction::Import(cmd) => cmd.run(&self.config).await,
            WalletAction::MnemonicGenerate(cmd) => cmd.run().await,
            WalletAction::MnemonicImport(cmd) => cmd.run(&self.config).await,
            WalletAction::Sign(cmd) => cmd.run(&self.config).await,
            WalletAction::Verify(cmd) => cmd.run().await,
            WalletAction::TestFixture(cmd) => cmd.run().await,
            WalletAction::TestFixtureImport(cmd) => cmd.run(&self.config).await,
            WalletAction::Export(cmd) => cmd.run(&self.config).await,
            WalletAction::Rm(cmd) => cmd.run(&self.config).await,
            WalletAction::SetVersion(cmd) => cmd.run(&self.config).await,
            WalletAction::Send(cmd) => cmd.run(&self.config).await,
            WalletAction::BroadcastPrepared(cmd) => cmd.run(&self.config).await,
            WalletAction::Receipt(cmd) => cmd.run().await,
        }
    }

    /// Shortcut entry point for `tosctl wl` (wallet ls with default table format).
    pub async fn run_ls_shortcut() -> anyhow::Result<()> {
        let config_path =
            std::env::var("CONFIG_PATH").unwrap_or_else(|_| "tosctl-config.json".into());
        let cmd = WalletLsCmd {
            format: OutputFormat::Table,
            config_fd: None,
            config_format: None,
            offline: false,
        };
        cmd.run(&config_path).await
    }
}

impl WalletBroadcastPreparedCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        if !self.yes {
            anyhow::bail!("--yes is required to broadcast a prepared message");
        }
        if !self.acknowledge_unpinned_manual_broadcast {
            anyhow::bail!(
                "--acknowledge-unpinned-manual-broadcast is required; use the pinned custody relay path for autonomous operation"
            );
        }
        const MAX_ENCODED_BOC_BYTES: usize = 128 * 1024;
        let mut encoded = match (&self.message_boc, self.message_boc_stdin) {
            (Some(value), false) => value.as_bytes().to_vec(),
            (None, true) => {
                let mut value = Vec::new();
                std::io::stdin()
                    .lock()
                    .take((MAX_ENCODED_BOC_BYTES + 1) as u64)
                    .read_to_end(&mut value)
                    .context("Read prepared message BOC from stdin")?;
                value
            }
            _ => anyhow::bail!("Provide exactly one of --message-boc or --message-boc-stdin"),
        };
        if encoded.is_empty() || encoded.len() > MAX_ENCODED_BOC_BYTES {
            encoded.zeroize();
            anyhow::bail!("Prepared message BOC has an invalid size");
        }
        let message_boc = base64::engine::general_purpose::STANDARD
            .decode(&encoded)
            .context("Invalid prepared message BOC base64");
        encoded.zeroize();
        let message_boc = message_boc?;
        if message_boc.is_empty() || message_boc.len() > 64 * 1024 {
            anyhow::bail!("Prepared message BOC has an invalid size");
        }
        read_single_root_boc(message_boc.clone())?;
        let (_, _, rpc_client) = match (self.config_fd, self.config_format.as_deref()) {
            (Some(fd), Some(format)) => load_config_vault_rpc_client_fd(fd, format).await?,
            (None, None) => load_config_vault_rpc_client(Path::new(config_path)).await?,
            _ => anyhow::bail!("--config-fd and --config-format must be provided together"),
        };
        let submission = rpc_client.submit_exact_boc_legacy_unpinned(&message_boc).await?;
        if submission.status == ExactBocSubmissionStatus::Accepted {
            println!(
                "{}",
                serde_json::json!({
                    "version": "tosctl.wallet-prepared-broadcast.v2",
                    "message_hash": &submission.cell_hash,
                    "status": "submitted",
                    "safety_profile": "legacy-manual-unpinned",
                    "production_agent_relay": false,
                })
            );
            return Ok(());
        }
        println!(
            "{}",
            serde_json::json!({
                "version": "tosctl.wallet-prepared-broadcast.v2",
                "message_hash": &submission.cell_hash,
                "endpoint": &submission.endpoint,
                "status": submission.status,
                "node_status": submission.node_status,
                "detail": &submission.detail,
                "safety_profile": "legacy-manual-unpinned",
                "production_agent_relay": false,
            })
        );
        match submission.status {
            ExactBocSubmissionStatus::Accepted => Ok(()),
            ExactBocSubmissionStatus::Rejected => anyhow::bail!(
                "prepared message {} was rejected by {}",
                submission.cell_hash,
                submission.endpoint
            ),
            ExactBocSubmissionStatus::Unknown => anyhow::bail!(
                "prepared message {} outcome is unknown at {}; resolve it before any retry",
                submission.cell_hash,
                submission.endpoint
            ),
        }
    }
}

impl WalletCreateCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        #[cfg(feature = "pq-wallet")]
        if self.quantum.is_quantum() {
            anyhow::ensure!(
                self.version.is_none(),
                "--version selects a classical wallet contract"
            );
            anyhow::ensure!(self.workchain == 0, "Quantum self-pay requires workchain 0");
            return self.quantum.run(config_path, &self.name, self.subwallet_id).await;
        }
        let path = Path::new(config_path);
        let requested_version = self.version.as_deref().context("--version is required")?;
        let version: common::wallet_version::WalletVersion =
            requested_version.parse().map_err(|_| {
                anyhow::anyhow!(
                    "Invalid wallet version '{}'. Use V1R3, V3R2, V4R2, or V5R1",
                    requested_version
                )
            })?;
        let (mut config, vault) = super::utils::load_config_vault(path).await?;

        if config.wallets.contains_key(&self.name) {
            anyhow::bail!("Wallet '{}' already exists in config", self.name);
        }

        // Generate key in vault
        let secret_name = format!("wallet-{}", self.name);
        let spec = secrets_vault::types::secret_spec::SecretSpec::new(
            secrets_vault::types::algorithm::Algorithm::Ed25519,
        )
        .extractable(false);
        let secret_id = secret_name.as_str().into();
        vault.generate_secret(&spec, &secret_id).await?;
        vault.flush().await?;

        // Add wallet to config
        let wallet_config = common::app_config::WalletConfig {
            key: common::app_config::KeyConfig::VaultKey { name: secret_name.clone() },
            version,
            subwallet_id: self.subwallet_id,
            workchain: self.workchain,
        };
        config.wallets.insert(self.name.clone(), wallet_config.clone());
        super::utils::save_config(&config, path)?;

        // Calculate and display address
        let secret = vault.get(&secret_id).await?;
        if let secrets_vault::types::secret::Secret::KeyPair { keypair } = &secret {
            if let Some(pub_key) = keypair.public_key().await? {
                let address = super::utils::calculate_wallet_address(&wallet_config, &pub_key)?;
                println!("\n{} Wallet '{}' created\n", "OK".green().bold(), self.name);
                println!("  Address:  {}", address);
                println!("  Version:  {}", requested_version);
                println!("  Key:      {} (in vault)", secret_name);
            }
        }
        println!();
        Ok(())
    }
}

impl WalletActivateCmd {
    const MIN_BALANCE: u64 = 100_000_000; // 0.1 TOS

    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        if self.name.is_none() && !self.all {
            anyhow::bail!("Specify --name <wallet> or --all");
        }

        let config_path = Path::new(config_path);

        let (config, vault, rpc_client) = load_config_vault_rpc_client(config_path).await?;

        // Collect the wallet names to activate
        let wallet_names: Vec<String> = if self.all {
            config.wallets.keys().cloned().collect()
        } else {
            let name = self.name.as_ref().unwrap();
            if !config.wallets.contains_key(name) {
                anyhow::bail!("Wallet '{}' not found in config", name);
            }
            vec![name.clone()]
        };

        if wallet_names.is_empty() {
            println!("{}", "No wallets configured".yellow());
            return Ok(());
        }

        let cancellation_ctx = CancellationCtx::default();

        for name in &wallet_names {
            let wallet_cfg = config.wallets.get(name).unwrap();

            let (address, info, secret) =
                wallet_info(rpc_client.clone(), wallet_cfg, vault.clone()).await?;

            if info.account_state == AccountState::Active {
                println!(
                    "{} Wallet '{}' ({}) already active, skipping",
                    "OK".green().bold(),
                    name,
                    address
                );
                continue;
            }

            if info.account_state == AccountState::Frozen {
                println!(
                    "{} Wallet '{}' ({}) is frozen, skipping",
                    "WARN".yellow().bold(),
                    name,
                    address
                );
                continue;
            }

            if info.balance < Self::MIN_BALANCE {
                println!(
                    "{} Wallet '{}' ({}) balance {} too low (min {}), skipping",
                    "WARN".yellow().bold(),
                    name,
                    address,
                    display_tos(info.balance),
                    display_tos(Self::MIN_BALANCE),
                );
                continue;
            }

            println!("Deploying wallet '{}' ({})...", name, address);

            let wallet = make_wallet(rpc_client.clone(), wallet_cfg, secret, name).await?;
            let msg = wallet.deploy_message(Self::MIN_BALANCE / 10, Cell::default()).await?;
            let boc = write_boc(&msg)?;
            rpc_client.send_boc(&boc).await?;

            wait_for_deploy(rpc_client.clone(), &address, &cancellation_ctx, true, DEPLOY_TIMEOUT)
                .await?;

            println!("{} Wallet '{}' ({}) activated", "OK".green().bold(), name, address);
        }

        Ok(())
    }
}

/// JSON-serializable view of a wallet entry.
#[derive(serde::Serialize)]
struct WalletLsView {
    name: String,
    address: Option<String>,
    balance: Option<String>,
    state: Option<String>,
    wallet_type: Option<String>,
    seqno: Option<u32>,
}

impl WalletLsCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let config_path = Path::new(config_path);

        let (config, vault, rpc_client) = match (self.config_fd, self.config_format.as_deref()) {
            (Some(fd), Some(format)) => load_config_vault_rpc_client_fd(fd, format).await?,
            (None, None) => load_config_vault_rpc_client(config_path).await?,
            _ => anyhow::bail!("--config-fd and --config-format must be used together"),
        };

        if !self.offline
            && let Err(e) = check_chain_rpc_connection(&rpc_client).await
        {
            if matches!(self.format, OutputFormat::Table) {
                warn_chain_rpc_unavailable(&e, "State and balances will not be available");
            }
        }

        if config.wallets.is_empty() {
            match self.format {
                OutputFormat::Json => println!("[]"),
                OutputFormat::Table => println!("\n{}\n", "No wallets configured".yellow()),
            }
            return Ok(());
        }

        let mut wallet_list: Vec<(&str, &WalletConfig)> =
            config.wallets.iter().map(|(k, v)| (k.as_str(), v)).collect();
        wallet_list.sort_by_key(|(name, _)| *name);

        match self.format {
            OutputFormat::Json => {
                print_wallets_json(&wallet_list, vault, rpc_client, self.offline).await?;
            }
            OutputFormat::Table => {
                print_wallets_table(&wallet_list, vault, rpc_client, self.offline).await;
            }
        }
        Ok(())
    }
}

async fn print_wallets_json(
    wallets: &[(&str, &WalletConfig)],
    vault: Arc<SecretVault>,
    rpc_client: Arc<ClientJsonRpc>,
    offline: bool,
) -> anyhow::Result<()> {
    let mut views = Vec::new();
    for (name, wallet_cfg) in wallets {
        let (address, state, balance, wallet_type, seqno) =
            match wallet_address(wallet_cfg, vault.clone()).await {
                Ok((address, _)) => {
                    let address_str = address
                        .to_string_custom(ADDR_FORMAT_BOUNCE | ADDR_FORMAT_URL_SAFE)
                        .unwrap_or_else(|_| address.to_string());
                    if offline {
                        (Some(address_str), None, None, None, None)
                    } else {
                        match rpc_client.get_wallet_information(&address).await {
                            Ok(info) => (
                                Some(address_str),
                                Some(info.account_state.to_string()),
                                Some(display_tos(info.balance)),
                                info.wallet_type.map(|t| t.to_string()),
                                info.seqno,
                            ),
                            Err(_) => (Some(address_str), None, None, None, None),
                        }
                    }
                }
                Err(_) => (None, None, None, None, None),
            };
        views.push(WalletLsView {
            name: name.to_string(),
            address,
            balance,
            state,
            wallet_type,
            seqno,
        });
    }
    println!("{}", serde_json::to_string_pretty(&views)?);
    Ok(())
}

async fn print_wallets_table(
    wallets: &[(&str, &WalletConfig)],
    vault: Arc<SecretVault>,
    rpc_client: Arc<ClientJsonRpc>,
    offline: bool,
) {
    println!("\n{} {} ({})\n", "OK".green().bold(), "Wallets:".green(), wallets.len());
    println!(
        "  {:<20} {:<50} {:>15} {:<10} {:<10} {:>6}",
        "Name".cyan().bold(),
        "Address".cyan().bold(),
        "Balance".cyan().bold(),
        "State".cyan().bold(),
        "Type".cyan().bold(),
        "Seqno".cyan().bold(),
    );
    println!("  {}", "─".repeat(120).dimmed());

    let red_dash = Cow::Borrowed(&"-".red());
    for (name, wallet_cfg) in wallets {
        let (address, account_state, balance, wallet_type, seqno) =
            match wallet_address(wallet_cfg, vault.clone()).await {
                Ok((addr, _)) => {
                    let address_str = addr
                        .to_string_custom(ADDR_FORMAT_BOUNCE | ADDR_FORMAT_URL_SAFE)
                        .unwrap_or_else(|_| addr.to_string());

                    if offline {
                        (
                            address_str.white(),
                            red_dash.clone(),
                            red_dash.clone(),
                            red_dash.clone(),
                            red_dash.clone(),
                        )
                    } else {
                        match rpc_client.get_wallet_information(&addr).await {
                            Ok(info) => (
                                address_str.white(),
                                Cow::Owned(info.account_state.to_string().white()),
                                Cow::Owned(display_tos(info.balance).white()),
                                Cow::Owned(
                                    info.wallet_type
                                        .map(|t| t.to_string())
                                        .unwrap_or_else(|| "-".to_string())
                                        .white(),
                                ),
                                Cow::Owned(
                                    info.seqno
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| "-".to_string())
                                        .white(),
                                ),
                            ),
                            Err(_) => (
                                address_str.white(),
                                red_dash.clone(),
                                red_dash.clone(),
                                red_dash.clone(),
                                red_dash.clone(),
                            ),
                        }
                    }
                }
                Err(e) => {
                    let error_message = if e
                        .downcast_ref::<VaultError>()
                        .is_some_and(|e| e.code() == VaultError::NOT_FOUND)
                    {
                        "not found in the vault".red()
                    } else {
                        e.root_cause().to_string().red()
                    };
                    (
                        error_message,
                        red_dash.clone(),
                        red_dash.clone(),
                        red_dash.clone(),
                        red_dash.clone(),
                    )
                }
            };

        println!(
            "  {:<20} {:<50} {:>15} {:<10} {:<10} {:>6}",
            name, address, balance, account_state, wallet_type, seqno,
        );
    }
    println!();
}

impl WalletImportCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        // Read and check everything that was given before opening the
        // configuration or vault, so a refused input changes nothing.
        let private_key = self.private_key.read()?;
        anyhow::ensure!(self.name != "master_wallet", "'master_wallet' is a reserved name");
        let wallet = parse_wallet_identity(&self.version, self.workchain, self.subwallet_id)?;
        let path = Path::new(config_path);
        let (config, vault) = super::utils::load_config_vault(path).await?;

        let address = self.store(path, config, &vault, wallet, &private_key).await?;
        println!("\n{} Wallet '{}' imported\n", "OK".green().bold(), self.name);
        println!("  Address:  {}", address);
        println!("  Version:  {}", self.version);
        println!("  Key:      wallet-{} (in vault)", self.name);
        println!();
        Ok(())
    }

    /// Stores the key and adds the wallet to the configuration. A key that the
    /// vault already holds may be the only copy, so it is never replaced.
    async fn store(
        &self,
        path: &Path,
        mut config: common::app_config::AppConfig,
        vault: &SecretVault,
        mut wallet: WalletConfig,
        private_key: &[u8],
    ) -> anyhow::Result<MsgAddressInt> {
        let name = &self.name;
        if config.wallets.contains_key(name) {
            anyhow::bail!("Wallet '{name}' already exists in config");
        }

        let secret_name = format!("wallet-{name}");
        let metadata = secrets_vault::types::metadata::Metadata::new(
            Some(&secret_name.as_str().into()),
            secrets_vault::types::algorithm::Algorithm::Ed25519,
            false,
        );
        let secret = secrets_vault::types::secret::Secret::from_raw_data(
            private_key,
            metadata,
            AutoCryptoFactory {}.new_crypto()?,
        )
        .await?;
        let public_key =
            secret.as_keypair()?.public_key().await?.context("Public key not available")?;
        let address = super::utils::calculate_wallet_address(&wallet, &public_key)?;

        if let Err(error) =
            vault.put(&secret, secrets_vault::types::store_mode::StoreMode::NewOnly).await
        {
            let exists = error
                .downcast_ref::<VaultError>()
                .is_some_and(|e| e.code() == VaultError::ALREADY_EXISTS);
            return Err(if exists {
                error.context(format!(
                    "The vault already has an entry '{secret_name}', which may be the only copy \
                     of a key; nothing was replaced. Import under another --name, or delete the \
                     entry on purpose first: with `tosctl key rm --name {secret_name}`, or with \
                     the vault server's own tools if that command does not find it. To use the \
                     stored key instead, see `tosctl config wallet add --secret-name`"
                ))
            } else {
                error
            });
        }
        vault.flush().await?;

        wallet.key = common::app_config::KeyConfig::VaultKey { name: secret_name.clone() };
        config.wallets.insert(name.clone(), wallet);
        super::utils::save_config(&config, path).with_context(|| {
            format!(
                "The key is stored in the vault as '{secret_name}', but the wallet was not added \
                 to the configuration. Add it with `tosctl config wallet add --name {name} \
                 --secret-name {secret_name} --version {} --subwallet-id {} --workchain {}`",
                self.version, self.subwallet_id, self.workchain
            )
        })?;
        Ok(address)
    }
}

fn parse_wallet_identity(
    version: &str,
    workchain: i32,
    subwallet_id: u32,
) -> anyhow::Result<WalletConfig> {
    let version = version.parse().map_err(|_| {
        anyhow::anyhow!("Invalid wallet version '{version}'. Use V1R3, V3R2, V4R2, or V5R1")
    })?;
    Ok(WalletConfig {
        key: common::app_config::KeyConfig::PublicKey { type_id: 0, pub_key: Vec::new() },
        version,
        subwallet_id,
        workchain,
    })
}

fn friendly_address(wallet: &WalletConfig, public_key: &[u8]) -> anyhow::Result<String> {
    let address = super::utils::calculate_wallet_address(wallet, public_key)?;
    address
        .to_string_custom(ADDR_FORMAT_BOUNCE | ADDR_FORMAT_URL_SAFE)
        .context("format TVM wallet address")
}

impl WalletMnemonicGenerateCmd {
    pub async fn run(&self) -> anyhow::Result<()> {
        let words = super::tos_mnemonic::generate(self.words)?;
        let phrase = words.join(" ");
        let mut seed = super::tos_mnemonic::private_seed(&phrase, "")?;
        let key = ed25519_create_private_key(&seed)?;
        let public_key = key.verifying_key();
        let wallet = parse_wallet_identity(&self.version, self.workchain, self.subwallet_id)?;
        let output = serde_json::json!({
            "schema": "tosctl-mnemonic-v1",
            "warning": "SECRET: store this mnemonic offline; never use it across algorithms or environments",
            "mnemonic": phrase,
            "public_key_hex": hex::encode(public_key),
            "address": friendly_address(&wallet, &public_key)?,
            "wallet_version": self.version,
            "workchain": self.workchain,
            "subwallet_id": self.subwallet_id,
        });
        seed.zeroize();
        println!("{}", serde_json::to_string_pretty(&output)?);
        Ok(())
    }
}

/// Message for the retired `--mnemonic` option. It never repeats the value.
pub const LEGACY_MNEMONIC_MESSAGE: &str = "--mnemonic is no longer accepted: a phrase in process \
arguments is visible to other local processes and is kept by shell history. Pass \
--mnemonic-file <PATH> (a file you own with mode 0600), --mnemonic-fd <N> (an inherited \
descriptor, 0 for standard input), or neither to be prompted without echo. Treat the phrase \
you passed as exposed.";

impl WalletMnemonicImportCmd {
    /// Reads the mnemonic from the selected protected channel. Errors never
    /// contain any word of it.
    fn read_mnemonic(&self) -> anyhow::Result<zeroize::Zeroizing<String>> {
        if self.mnemonic.is_some() {
            anyhow::bail!(LEGACY_MNEMONIC_MESSAGE);
        }
        let source = secrets_vault::secret_input::select_source(
            self.mnemonic_file.as_deref(),
            self.mnemonic_fd,
            "--mnemonic-file",
            "--mnemonic-fd",
            "Mnemonic (hidden): ",
        )?;
        let text = secrets_vault::secret_input::read_secret(&source)?;
        let trimmed = secrets_vault::secret_input::trim_ascii(&text);
        let phrase = std::str::from_utf8(trimmed)
            .map_err(|_| anyhow::anyhow!("mnemonic is not valid UTF-8"))?;
        Ok(zeroize::Zeroizing::new(phrase.to_owned()))
    }

    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let phrase = self.read_mnemonic()?;
        let mut seed = super::tos_mnemonic::private_seed(&phrase, "")?;
        drop(phrase);
        let mut wallet = parse_wallet_identity(&self.version, self.workchain, self.subwallet_id)?;
        let address = store_wallet_seed(config_path, &self.name, &mut wallet, &mut seed).await?;
        println!("{} Wallet '{}' recovered at {}", "OK".green().bold(), self.name, address);
        Ok(())
    }
}

async fn store_wallet_seed(
    config_path: &str,
    name: &str,
    wallet: &mut WalletConfig,
    seed: &mut [u8; 32],
) -> anyhow::Result<String> {
    let path = Path::new(config_path);
    let (mut config, vault) = super::utils::load_config_vault(path).await?;
    if config.wallets.contains_key(name) {
        seed.zeroize();
        anyhow::bail!("Wallet '{name}' already exists in config");
    }
    let secret_name = format!("wallet-{name}");
    let secret_id = secret_name.as_str().into();
    let metadata = secrets_vault::types::metadata::Metadata::new(
        Some(&secret_id),
        secrets_vault::types::algorithm::Algorithm::Ed25519,
        false,
    );
    let secret = secrets_vault::types::secret::Secret::from_raw_data(
        seed,
        metadata,
        AutoCryptoFactory {}.new_crypto()?,
    )
    .await?;
    seed.zeroize();
    vault.put(&secret, secrets_vault::types::store_mode::StoreMode::NewOnly).await?;
    vault.flush().await?;
    wallet.key = common::app_config::KeyConfig::VaultKey { name: secret_name };
    config.wallets.insert(name.to_owned(), wallet.clone());
    super::utils::save_config(&config, path)?;
    let public_key = secret
        .as_keypair()?
        .public_key()
        .await?
        .ok_or_else(|| anyhow::anyhow!("Public key not available"))?;
    friendly_address(wallet, &public_key)
}

fn exact_message(input: &ExactMessageArgs) -> anyhow::Result<Vec<u8>> {
    match (&input.message, &input.message_hex, &input.message_file) {
        (Some(value), None, None) => Ok(value.as_bytes().to_vec()),
        (None, Some(value), None) => hex::decode(value).context("decode --message-hex"),
        (None, None, Some(path)) => {
            std::fs::read(path).with_context(|| format!("read message file {}", path.display()))
        }
        (None, None, None) => {
            anyhow::bail!("Provide exactly one of --message, --message-hex, or --message-file")
        }
        _ => anyhow::bail!("Message inputs are mutually exclusive"),
    }
}

impl WalletSignCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let message = exact_message(&self.input)?;
        let (config, vault) = super::utils::load_config_vault(Path::new(config_path)).await?;
        let wallet = config
            .wallets
            .get(&self.name)
            .ok_or_else(|| anyhow::anyhow!("Wallet '{}' not found in config", self.name))?;
        let secret = wallet.key.read_secret(Some(vault)).await?;
        let keypair = secret.as_keypair()?;
        let public_key = keypair
            .public_key()
            .await?
            .ok_or_else(|| anyhow::anyhow!("Public key not available"))?;
        let signature = keypair.sign(&message).await?;
        let output = serde_json::json!({
            "schema": "tosctl-ed25519-signature-v1",
            "algorithm": "Ed25519",
            "wallet": self.name,
            "address": friendly_address(wallet, &public_key)?,
            "public_key_hex": hex::encode(public_key),
            "message_hex": hex::encode(&message),
            "signature_hex": hex::encode(signature),
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
        Ok(())
    }
}

impl WalletVerifyCmd {
    pub async fn run(&self) -> anyhow::Result<()> {
        let message = exact_message(&self.input)?;
        let public_key = hex::decode(&self.public_key).context("decode --public-key")?;
        let signature = hex::decode(&self.signature).context("decode --signature")?;
        ed25519_verify(&public_key, &message, &signature)
            .context("signature verification failed")?;
        println!("{} Signature is valid", "OK".green().bold());
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct TestIdentity {
    role: String,
    mnemonic: String,
    private_seed_hex: String,
    public_key_hex: String,
    address: String,
    proof_message_hex: String,
    proof_signature_hex: String,
}

#[derive(serde::Serialize)]
struct TestIdentityFixture {
    schema: &'static str,
    test_only: bool,
    warning: &'static str,
    algorithm: &'static str,
    derivation: &'static str,
    wallet_version: String,
    workchain: i32,
    subwallet_id: u32,
    identities: Vec<TestIdentity>,
}

impl WalletTestFixtureCmd {
    pub async fn run(&self) -> anyhow::Result<()> {
        if !self.unsafe_test_secrets {
            anyhow::bail!("Refusing to write plaintext secrets without --unsafe-test-secrets");
        }
        if self.roles.is_empty() {
            anyhow::bail!("At least one role is required");
        }
        let mut unique = std::collections::HashSet::new();
        for role in &self.roles {
            if role.is_empty()
                || !role.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                anyhow::bail!("Invalid role '{role}'; use ASCII letters, numbers, '-' or '_'");
            }
            if !unique.insert(role) {
                anyhow::bail!("Duplicate role '{role}'");
            }
        }
        if self.output.exists() && !self.force {
            anyhow::bail!("{} already exists; use --force to replace it", self.output.display());
        }
        if let Ok(metadata) = std::fs::symlink_metadata(&self.output)
            && !metadata.file_type().is_file()
        {
            anyhow::bail!(
                "Refusing to replace symlink or non-regular path {}",
                self.output.display()
            );
        }

        let wallet = parse_wallet_identity(&self.version, self.workchain, self.subwallet_id)?;
        let mut identities = Vec::with_capacity(self.roles.len());
        for role in &self.roles {
            let words = super::tos_mnemonic::generate(self.words)?;
            let mnemonic = words.join(" ");
            let mut seed = super::tos_mnemonic::private_seed(&mnemonic, "")?;
            let key = ed25519_create_private_key(&seed)?;
            let public_key = key.verifying_key();
            let proof_message = format!("TOS_SERVICE_TEST_IDENTITY_V1:{role}").into_bytes();
            let proof_signature = key.sign(&proof_message);
            identities.push(TestIdentity {
                role: role.clone(),
                mnemonic,
                private_seed_hex: hex::encode(seed),
                public_key_hex: hex::encode(public_key),
                address: friendly_address(&wallet, &public_key)?,
                proof_message_hex: hex::encode(proof_message),
                proof_signature_hex: hex::encode(proof_signature),
            });
            seed.zeroize();
        }
        let fixture = TestIdentityFixture {
            schema: "tos-service-test-identities-v1",
            test_only: true,
            warning: "PLAINTEXT TEST SECRETS: never fund or use these identities outside disposable test networks",
            algorithm: "Ed25519",
            derivation: "TOS mnemonic PBKDF2-HMAC-SHA512 (TOS default seed)",
            wallet_version: self.version.clone(),
            workchain: self.workchain,
            subwallet_id: self.subwallet_id,
            identities,
        };
        let encoded = serde_json::to_vec_pretty(&fixture)?;

        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(self.force).create_new(!self.force);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(&self.output)
            .with_context(|| format!("create {}", self.output.display()))?;
        file.write_all(&encoded)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        #[cfg(unix)]
        std::fs::set_permissions(&self.output, std::fs::Permissions::from_mode(0o600))?;

        println!(
            "{} Wrote {} test identities to {} (mode 0600)",
            "OK".green().bold(),
            self.roles.len(),
            self.output.display()
        );
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TestIdentityInput {
    role: String,
    mnemonic: String,
    private_seed_hex: String,
    public_key_hex: String,
    address: String,
    proof_message_hex: String,
    proof_signature_hex: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TestIdentityFixtureInput {
    schema: String,
    test_only: bool,
    warning: String,
    algorithm: String,
    derivation: String,
    wallet_version: String,
    workchain: i32,
    subwallet_id: u32,
    identities: Vec<TestIdentityInput>,
}

impl WalletTestFixtureImportCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        if !self.unsafe_test_secrets {
            anyhow::bail!(
                "Refusing to import plaintext test secrets without --unsafe-test-secrets"
            );
        }
        let metadata = std::fs::symlink_metadata(&self.input)
            .with_context(|| format!("inspect test fixture {}", self.input.display()))?;
        if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 1 << 20 {
            anyhow::bail!("Test fixture must be a bounded regular file");
        }
        #[cfg(unix)]
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            anyhow::bail!("Test fixture must be owned by the current user with mode 0600");
        }
        let mut raw = std::fs::read(&self.input)
            .with_context(|| format!("read test fixture {}", self.input.display()))?;
        let fixture: TestIdentityFixtureInput = serde_json::from_slice(&raw)
            .context("decode strict tos-service-test-identities-v1 fixture")?;
        raw.zeroize();
        if fixture.schema != "tos-service-test-identities-v1"
            || !fixture.test_only
            || fixture.algorithm != "Ed25519"
            || fixture.derivation != "TOS mnemonic PBKDF2-HMAC-SHA512 (TOS default seed)"
            || !fixture.warning.contains("PLAINTEXT TEST SECRETS")
            || fixture.identities.is_empty()
        {
            anyhow::bail!("Unsupported or non-test identity fixture");
        }
        let mut matches = fixture.identities.into_iter().filter(|value| value.role == self.role);
        let mut identity =
            matches.next().ok_or_else(|| anyhow::anyhow!("Role '{}' not found", self.role))?;
        if matches.next().is_some() {
            anyhow::bail!("Role '{}' is duplicated", self.role);
        }
        let mut seed = super::tos_mnemonic::private_seed(identity.mnemonic.trim(), "")?;
        identity.mnemonic.zeroize();
        let mut encoded_seed =
            hex::decode(&identity.private_seed_hex).context("decode fixture private seed")?;
        identity.private_seed_hex.zeroize();
        let seed_matches = encoded_seed.as_slice() == seed.as_slice();
        encoded_seed.zeroize();
        if !seed_matches {
            seed.zeroize();
            anyhow::bail!("Test fixture seed does not match its mnemonic");
        }
        let key = ed25519_create_private_key(&seed)?;
        let public_key = key.verifying_key();
        if hex::decode(&identity.public_key_hex).ok().as_deref() != Some(public_key.as_slice()) {
            seed.zeroize();
            anyhow::bail!("Test fixture public key does not match its mnemonic");
        }
        let expected_proof = format!("TOS_SERVICE_TEST_IDENTITY_V1:{}", self.role).into_bytes();
        let proof_message =
            hex::decode(&identity.proof_message_hex).context("decode fixture proof message")?;
        let proof_signature =
            hex::decode(&identity.proof_signature_hex).context("decode fixture proof signature")?;
        if proof_message != expected_proof
            || ed25519_verify(&public_key, &proof_message, &proof_signature).is_err()
        {
            seed.zeroize();
            anyhow::bail!("Test fixture proof is invalid");
        }
        let mut wallet = parse_wallet_identity(
            &fixture.wallet_version,
            fixture.workchain,
            fixture.subwallet_id,
        )?;
        if friendly_address(&wallet, &public_key)? != identity.address {
            seed.zeroize();
            anyhow::bail!("Test fixture address does not match its key and wallet parameters");
        }
        let address = store_wallet_seed(config_path, &self.name, &mut wallet, &mut seed).await?;
        println!(
            "{} Test-only role '{}' imported as wallet '{}' at {}",
            "OK".green().bold(),
            self.role,
            self.name,
            address
        );
        Ok(())
    }
}

impl WalletExportCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        if !self.yes {
            println!("{}", "WARNING: Exporting a private key is a security risk!".red().bold());
            println!("The key will be displayed in plaintext. Make sure no one is watching.");
            if !confirm("Continue?")? {
                println!("{}", "Cancelled".yellow());
                return Ok(());
            }
        }

        let path = Path::new(config_path);
        let (config, vault) = super::utils::load_config_vault(path).await?;

        let wallet_cfg = config
            .wallets
            .get(&self.name)
            .ok_or_else(|| anyhow::anyhow!("Wallet '{}' not found in config", self.name))?;

        let secret = wallet_cfg.key.read_secret(Some(vault)).await?;
        let keypair = secret.as_keypair()?;

        let pub_key = keypair
            .public_key()
            .await?
            .ok_or_else(|| anyhow::anyhow!("Public key not available"))?;

        let pvt_key_guard = keypair.private_key().await?;
        let pvt_key = pvt_key_guard.lock().await?;

        let address = super::utils::calculate_wallet_address(wallet_cfg, &pub_key)?;

        println!();
        println!("{} Export for wallet '{}'", "OK".green().bold(), self.name);
        println!("{}", "\u{2500}".repeat(50).dimmed());
        println!("  Address:     {}", address);
        println!(
            "  Public key:  {}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &pub_key,)
        );
        println!(
            "  Private key: {}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, pvt_key.as_ref(),)
        );
        println!();
        Ok(())
    }
}

impl WalletRmCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let path = Path::new(config_path);
        let mut config = common::app_config::AppConfig::load(path)?;

        if !config.wallets.contains_key(&self.name) {
            anyhow::bail!("Wallet '{}' not found", self.name);
        }

        // Check for bindings referencing this wallet
        for (node_name, binding) in &config.bindings {
            if binding.wallet == self.name {
                anyhow::bail!(
                    "Cannot remove wallet '{}': referenced by binding for node '{}'",
                    self.name,
                    node_name
                );
            }
        }

        if !self.yes {
            // Prompt for confirmation
            print!("Remove wallet '{}'? [y/N]: ", self.name);
            std::io::stdout().flush()?;
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if !matches!(answer.trim(), "y" | "Y" | "yes") {
                println!("{}", "Cancelled".yellow());
                return Ok(());
            }
        }

        config.wallets.remove(&self.name);
        super::utils::save_config(&config, path)?;
        println!("\n{} Wallet '{}' removed\n", "OK".green().bold(), self.name);
        Ok(())
    }
}

impl WalletSetVersionCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let path = Path::new(config_path);
        let (mut config, vault) = super::utils::load_config_vault(path).await?;

        let wallet_cfg = config
            .wallets
            .get(&self.name)
            .ok_or_else(|| anyhow::anyhow!("Wallet '{}' not found in config", self.name))?;

        let old_version = wallet_cfg.version;

        let new_version: common::wallet_version::WalletVersion =
            self.version.parse().map_err(|_| {
                anyhow::anyhow!(
                    "Invalid wallet version '{}'. Use V1R3, V3R2, V4R2, or V5R1",
                    self.version
                )
            })?;

        if old_version == new_version {
            println!(
                "{} Wallet '{}' is already version {}",
                "OK".green().bold(),
                self.name,
                old_version
            );
            return Ok(());
        }

        // Compute old address
        let secret = wallet_cfg.key.read_secret(Some(vault)).await?;
        let keypair = secret.as_keypair()?;
        let pub_key = keypair
            .public_key()
            .await?
            .ok_or_else(|| anyhow::anyhow!("Public key not available"))?;

        let old_address = super::utils::calculate_wallet_address(wallet_cfg, &pub_key)?;

        // Update version in config
        let wallet_cfg_mut = config.wallets.get_mut(&self.name).unwrap();
        wallet_cfg_mut.version = new_version;

        // Compute new address
        let new_address = super::utils::calculate_wallet_address(wallet_cfg_mut, &pub_key)?;

        super::utils::save_config(&config, path)?;

        println!(
            "\n{} Wallet '{}' version changed: {} -> {}\n",
            "OK".green().bold(),
            self.name,
            old_version,
            new_version
        );
        println!("  Old address: {}", old_address);
        println!("  New address: {}", new_address);
        println!();
        Ok(())
    }
}

const WALLET_SEND_GAS: u64 = 1_000_000; // 0.001 TOS

fn confirm(prompt: &str) -> anyhow::Result<bool> {
    print!("{prompt} [y/N]: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes"))
}

/// Build a comment cell: 32-bit zero prefix followed by UTF-8 bytes.
fn build_comment_cell(text: &str) -> anyhow::Result<Cell> {
    let mut builder = BuilderData::new();
    builder.append_u32(0)?; // 0x00000000 comment tag
    builder.append_raw(text.as_bytes(), text.len() * 8)?;
    Ok(builder.into_cell()?)
}

impl WalletSendCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let config_path = Path::new(config_path);

        let (config, vault, rpc_client) = match (self.config_fd, self.config_format.as_deref()) {
            (Some(fd), Some(format)) => load_config_vault_rpc_client_fd(fd, format).await?,
            (None, None) => load_config_vault_rpc_client(config_path).await?,
            _ => anyhow::bail!("--config-fd and --config-format must be used together"),
        };

        let wallet_cfg =
            get_wallet_config(&self.from, &config.wallets, config.master_wallet.as_ref())?;

        // A V1R3 body has no expiry field: an explicit one cannot be honoured
        // and a prepared envelope could not report one.
        let has_expiry = wallet_cfg.version != WalletVersion::V1R3;
        if !has_expiry && (self.valid_until.is_some() || self.build_only) {
            anyhow::bail!(
                "wallet '{}' is V1R3, whose messages carry no expiry; --valid-until and \
                 --build-only need a V3R2, V4R2 or V5R1 wallet",
                self.from
            );
        }
        if let Some(valid_until) = self.valid_until {
            check_send_valid_until(valid_until, time_format::now())?;
        }

        let (from_wallet_address, from_wallet_info, from_secret) =
            wallet_info(rpc_client.clone(), wallet_cfg, vault.clone()).await?;

        let amount_nanotos = match (self.amount, self.amount_nanotos) {
            (Some(amount), None) => tos_to_nanotos(amount),
            (None, Some(amount)) if amount > 0 => amount,
            _ => anyhow::bail!("Exactly one positive amount is required"),
        };
        let amount_tos = amount_nanotos as f64 / 1_000_000_000.0;

        if !(1..=from_wallet_info.balance.saturating_sub(WALLET_SEND_GAS)).contains(&amount_nanotos)
        {
            anyhow::bail!(
                "Wrong amount value {} TOS. Wallet balance is {} TOS",
                amount_tos,
                display_tos(from_wallet_info.balance)
            );
        }

        let dest_addr = self.to.parse::<MsgAddressInt>().context("Invalid destination address")?;
        let destination_text = dest_addr.to_string();

        let wallet = make_wallet(rpc_client.clone(), wallet_cfg, from_secret, &self.from).await?;

        if from_wallet_info.account_state == AccountState::Frozen {
            anyhow::bail!("wallet '{}' is frozen", self.from);
        }

        if from_wallet_info.account_state == AccountState::Uninitialized {
            anyhow::bail!("wallet '{}' is uninitialized", self.from);
        }

        let body = match (&self.message, &self.body_boc) {
            (Some(msg), None) => build_comment_cell(msg)?,
            (None, Some(encoded)) => {
                read_single_root_boc(base64::engine::general_purpose::STANDARD.decode(encoded)?)?
            }
            (None, None) => Cell::default(),
            _ => anyhow::bail!("--message and --body-boc are mutually exclusive"),
        };
        let state_init = self
            .state_init_boc
            .as_ref()
            .map(|encoded| -> anyhow::Result<StateInit> {
                let root = read_single_root_boc(
                    base64::engine::general_purpose::STANDARD.decode(encoded)?,
                )?;
                Ok(StateInit::construct_from_cell(root)?)
            })
            .transpose()?;
        let body_hash = format!("tvm-cell-sha256:{:x}", body.repr_hash());
        let state_init_hash = state_init
            .as_ref()
            .map(|value| -> anyhow::Result<String> {
                let cell = value.write_to_new_cell()?.into_cell()?;
                Ok(format!("tvm-cell-sha256:{:x}", cell.repr_hash()))
            })
            .transpose()?
            .unwrap_or_default();

        if !self.build_only {
            println!(
                "\n{}\n  From:    {} ({})\n  To:      {}\n  Amount:  {:.9} TOS{}\n",
                "Transfer summary:".cyan().bold(),
                self.from,
                from_wallet_address,
                dest_addr,
                amount_tos,
                if let Some(msg) = &self.message {
                    format!("\n  Comment: {}", msg)
                } else {
                    String::new()
                },
            );

            if !self.yes && !confirm("Confirm transfer?")? {
                println!("{}", "Transfer cancelled".yellow());
                return Ok(());
            }
        }

        let (msg, valid_until) = if has_expiry {
            // Rechecked here because the confirmation prompt may have waited.
            let valid_until = match self.valid_until {
                Some(valid_until) => check_send_valid_until(valid_until, time_format::now())?,
                None => WalletContract::default_valid_until()?,
            };
            let msg = wallet
                .build_message_valid_until(
                    dest_addr,
                    amount_nanotos,
                    body,
                    self.bounce,
                    None,
                    state_init,
                    valid_until,
                )
                .await?;
            let signed = wallet.signed_message(&msg)?.valid_until;
            if signed != Some(valid_until) {
                anyhow::bail!("the signed message does not carry valid_until {valid_until}");
            }
            (msg, Some(valid_until))
        } else {
            let msg = wallet
                .build_message(dest_addr, amount_nanotos, body, self.bounce, None, None, state_init)
                .await?;
            (msg, None)
        };

        let msg_boc = write_boc(&msg)?;
        if self.build_only {
            let valid_until = valid_until
                .ok_or_else(|| anyhow::anyhow!("a prepared message must carry an expiry"))?;
            println!(
                "{}",
                serde_json::json!({
                    "version": PREPARED_SEND_VERSION,
                    "valid_until": valid_until,
                    "message_boc_base64": base64::engine::general_purpose::STANDARD.encode(&msg_boc),
                    "wallet": self.from,
                    "payer": from_wallet_address.to_string(),
                    "destination": destination_text,
                    "amount_nanotos": amount_nanotos,
                    "body_hash": body_hash,
                    "state_init_hash": state_init_hash,
                })
            );
            return Ok(());
        }
        rpc_client.send_boc(&msg_boc).await?;

        wait_for_seqno_change(
            rpc_client.clone(),
            &from_wallet_address,
            from_wallet_info.seqno,
            &CancellationCtx::default(),
            SEND_TIMEOUT,
        )
        .await?;

        println!("{} Transfer sent", "OK".green().bold());
        Ok(())
    }
}

#[cfg(test)]
mod wallet_send_cli_tests {
    use super::{
        WalletBroadcastPreparedCmd, WalletLsCmd, WalletSendCmd, WalletTestFixtureImportCmd,
    };
    use clap::{Args, Command, FromArgMatches};

    #[test]
    fn parses_exact_nanotos_and_yes() {
        let command = WalletSendCmd::augment_args(Command::new("send"));
        let matches = command
            .try_get_matches_from([
                "send",
                "--from",
                "anchor",
                "--to",
                "0:abababababababababababababababababababababababababababababababab",
                "--amount-nanotos",
                "7",
                "--yes",
            ])
            .expect("exact send flags must parse");
        let parsed = WalletSendCmd::from_arg_matches(&matches).expect("parsed send args");
        assert_eq!(parsed.amount_nanotos, Some(7));
        assert_eq!(parsed.amount, None);
        assert!(parsed.yes);
        assert!(!parsed.build_only);
        assert_eq!(parsed.valid_until, None, "no flag keeps the default lifetime");
    }

    fn send_args(valid_until: &str) -> Vec<String> {
        [
            "send",
            "--from",
            "anchor",
            "--to",
            "0:abababababababababababababababababababababababababababababababab",
            "--amount-nanotos",
            "7",
            "--bounce",
            "--valid-until",
            valid_until,
            "--build-only",
        ]
        .iter()
        .map(|arg| arg.to_string())
        .collect()
    }

    #[test]
    fn parses_an_explicit_valid_until() {
        let matches = WalletSendCmd::augment_args(Command::new("send"))
            .try_get_matches_from(send_args("2000000120"))
            .expect("--valid-until must parse");
        let parsed = WalletSendCmd::from_arg_matches(&matches).expect("parsed send args");
        assert_eq!(parsed.valid_until, Some(2_000_000_120));
        assert!(parsed.build_only);
    }

    #[test]
    fn refuses_a_valid_until_that_is_not_a_u32() {
        for garbage in ["", "abc", "1.5", "-1", "0x10", "1e9", "4294967296", "18446744073709551616"]
        {
            assert!(
                WalletSendCmd::augment_args(Command::new("send"))
                    .try_get_matches_from(send_args(garbage))
                    .is_err(),
                "--valid-until {garbage:?} must be refused"
            );
        }
    }

    #[test]
    fn valid_until_bounds() {
        use super::{
            VALID_UNTIL_MAX_LIFETIME_SECS, VALID_UNTIL_MIN_REMAINING_SECS, check_send_valid_until,
        };
        let now: u32 = 2_000_000_000;
        let check = |valid_until: u32| check_send_valid_until(valid_until, u64::from(now));
        // Past, now and too close are refused.
        assert!(check(0).is_err());
        assert!(check(now - 1).is_err());
        assert!(check(now).is_err());
        assert!(check(now + VALID_UNTIL_MIN_REMAINING_SECS - 1).is_err());
        // The inclusive bounds are accepted and returned unchanged.
        assert_eq!(check(now + VALID_UNTIL_MIN_REMAINING_SECS).unwrap(), now + 10);
        assert_eq!(check(now + 120).unwrap(), now + 120);
        assert_eq!(check(now + VALID_UNTIL_MAX_LIFETIME_SECS).unwrap(), now + 3_600);
        // Too far out is refused, up to the largest u32.
        assert!(check(now + VALID_UNTIL_MAX_LIFETIME_SECS + 1).is_err());
        assert!(check(u32::MAX).is_err());
        // A local clock beyond u32 cannot be compared with a 32-bit expiry.
        assert!(check_send_valid_until(u32::MAX, u64::from(u32::MAX) + 1).is_err());
    }

    #[test]
    fn default_lifetime_is_unchanged() {
        assert_eq!(contracts::WalletContract::LIFETIME, 120);
        let before = common::time_format::now();
        let default = contracts::WalletContract::default_valid_until().unwrap();
        let after = common::time_format::now();
        assert!(u64::from(default) >= before + 120 && u64::from(default) <= after + 120);
    }

    #[test]
    fn parses_build_only_contract_send() {
        let command = WalletSendCmd::augment_args(Command::new("send"));
        let matches = command
            .try_get_matches_from([
                "send",
                "--from",
                "anchor",
                "--to",
                "0:abababababababababababababababababababababababababababababababab",
                "--amount-nanotos",
                "7",
                "--body-boc",
                "te6ccgEBAQEAAgAAAA==",
                "--state-init-boc",
                "te6ccgEBAQEAAgAAAA==",
                "--build-only",
            ])
            .expect("build-only contract send flags must parse");
        let parsed = WalletSendCmd::from_arg_matches(&matches).expect("parsed send args");
        assert!(parsed.build_only);
        assert!(!parsed.yes);
    }

    #[test]
    fn parses_exact_prepared_broadcast() {
        let command = WalletBroadcastPreparedCmd::augment_args(Command::new("broadcast-prepared"));
        let matches = command
            .try_get_matches_from([
                "broadcast-prepared",
                "--message-boc",
                "te6ccgEBAQEAAgAAAA==",
                "--yes",
                "--acknowledge-unpinned-manual-broadcast",
                "--config-fd",
                "3",
                "--config-format",
                "json",
            ])
            .expect("prepared broadcast flags must parse");
        let parsed = WalletBroadcastPreparedCmd::from_arg_matches(&matches)
            .expect("parsed prepared broadcast args");
        assert_eq!(parsed.message_boc.as_deref(), Some("te6ccgEBAQEAAgAAAA=="));
        assert!(!parsed.message_boc_stdin);
        assert!(parsed.yes);
        assert!(parsed.acknowledge_unpinned_manual_broadcast);
        assert_eq!(parsed.config_fd, Some(3));
        assert_eq!(parsed.config_format.as_deref(), Some("json"));
    }

    #[test]
    fn parses_private_exact_prepared_broadcast_from_stdin() {
        let command = WalletBroadcastPreparedCmd::augment_args(Command::new("broadcast-prepared"));
        let matches = command
            .try_get_matches_from([
                "broadcast-prepared",
                "--message-boc-stdin",
                "--yes",
                "--acknowledge-unpinned-manual-broadcast",
            ])
            .expect("stdin prepared broadcast flags must parse");
        let parsed = WalletBroadcastPreparedCmd::from_arg_matches(&matches)
            .expect("parsed stdin prepared broadcast args");
        assert!(parsed.message_boc.is_none());
        assert!(parsed.message_boc_stdin);
        assert!(parsed.acknowledge_unpinned_manual_broadcast);
    }

    #[test]
    fn parses_test_fixture_role_import() {
        let command = WalletTestFixtureImportCmd::augment_args(Command::new("test-fixture-import"));
        let matches = command
            .try_get_matches_from([
                "test-fixture-import",
                "--name",
                "buyer",
                "--input",
                "/tmp/test-identities.json",
                "--role",
                "test-buyer",
                "--unsafe-test-secrets",
            ])
            .expect("test fixture import flags must parse");
        let parsed = WalletTestFixtureImportCmd::from_arg_matches(&matches)
            .expect("parsed test fixture import args");
        assert_eq!(parsed.name, "buyer");
        assert_eq!(parsed.role, "test-buyer");
        assert!(parsed.unsafe_test_secrets);
    }

    #[test]
    fn rejects_both_amount_forms() {
        let command = WalletSendCmd::augment_args(Command::new("send"));
        assert!(
            command
                .try_get_matches_from([
                    "send",
                    "--from",
                    "anchor",
                    "--to",
                    "0:abababababababababababababababababababababababababababababababab",
                    "--amount",
                    "1",
                    "--amount-nanotos",
                    "1"
                ])
                .is_err()
        );
    }

    #[test]
    fn parses_inherited_json_config_fd() {
        let command = WalletSendCmd::augment_args(Command::new("send"));
        let matches = command
            .try_get_matches_from([
                "send",
                "--from",
                "anchor",
                "--to",
                "0:abababababababababababababababababababababababababababababababab",
                "--amount-nanotos",
                "1",
                "--config-fd",
                "3",
                "--config-format",
                "json",
            ])
            .unwrap();
        let parsed = WalletSendCmd::from_arg_matches(&matches).unwrap();
        assert_eq!(parsed.config_fd, Some(3));
        assert_eq!(parsed.config_format.as_deref(), Some("json"));
    }

    #[test]
    fn parses_exact_contract_cell_send() {
        let command = WalletSendCmd::augment_args(Command::new("send"));
        let matches = command
            .try_get_matches_from([
                "send",
                "--from",
                "payer",
                "--to",
                "0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--amount-nanotos",
                "300000000",
                "--body-boc",
                "te6ccgEBAQEAAgAAAA==",
                "--state-init-boc",
                "te6ccgEBAQEAAgAAAA==",
                "--yes",
            ])
            .unwrap();
        let parsed = WalletSendCmd::from_arg_matches(&matches).unwrap();
        assert!(parsed.body_boc.is_some());
        assert!(parsed.state_init_boc.is_some());
        assert!(parsed.yes);
    }

    #[test]
    fn rejects_comment_with_contract_body() {
        let command = WalletSendCmd::augment_args(Command::new("send"));
        assert!(
            command
                .try_get_matches_from([
                    "send",
                    "--from",
                    "payer",
                    "--to",
                    "0:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "--amount-nanotos",
                    "1",
                    "--message",
                    "x",
                    "--body-boc",
                    "AA==",
                ])
                .is_err()
        );
    }

    #[test]
    fn parses_offline_wallet_listing() {
        let command = WalletLsCmd::augment_args(Command::new("ls"));
        let matches =
            command.try_get_matches_from(["ls", "--format", "json", "--offline"]).unwrap();
        let parsed = WalletLsCmd::from_arg_matches(&matches).unwrap();
        assert!(parsed.offline);
    }
}

#[cfg(all(test, unix))]
mod wallet_secret_input_tests {
    use super::{WalletImportCmd, WalletMnemonicImportCmd};
    use clap::{Args, Command, FromArgMatches};
    use std::os::unix::fs::PermissionsExt;

    fn mnemonic_import(args: &[&str]) -> WalletMnemonicImportCmd {
        let mut argv = vec!["mnemonic-import", "-n", "w", "-v", "V3R2"];
        argv.extend_from_slice(args);
        let matches = WalletMnemonicImportCmd::augment_args(Command::new("mnemonic-import"))
            .try_get_matches_from(argv)
            .expect("parse");
        WalletMnemonicImportCmd::from_arg_matches(&matches).expect("args")
    }

    fn protected_file(dir: &std::path::Path, contents: &str, mode: u32) -> String {
        let path = dir.join("secret");
        std::fs::write(&path, contents).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path.to_str().expect("utf8").to_owned()
    }

    #[test]
    fn legacy_mnemonic_argument_is_a_hard_error_that_does_not_echo_it() {
        // The refusal must not depend on the phrase at all: two different phrases
        // give the same text. Matching individual words would be unsound, because
        // the message's own English words ("process", "file", "own") are mnemonic
        // words too.
        let refusal = |phrase: &str| {
            let cmd = mnemonic_import(&["--mnemonic", phrase]);
            format!("{:#}", cmd.read_mnemonic().expect_err("must refuse"))
        };
        let first = super::super::tos_mnemonic::generate(12).expect("generate").join(" ");
        let second = loop {
            let candidate = super::super::tos_mnemonic::generate(12).expect("generate").join(" ");
            if candidate != first {
                break candidate;
            }
        };
        let text = refusal(&first);
        assert!(text.contains("--mnemonic-file"), "{text}");
        assert_eq!(text, refusal(&second));
        assert!(!text.contains(&first) && !text.contains(&second), "{text}");
    }

    #[test]
    fn mnemonic_is_read_from_a_protected_file_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let phrase = super::super::tos_mnemonic::generate(12).expect("generate").join(" ");
        let path = protected_file(dir.path(), &format!("{phrase}\n"), 0o600);
        let cmd = mnemonic_import(&["--mnemonic-file", &path]);
        assert_eq!(cmd.read_mnemonic().expect("read").as_str(), phrase);

        let path = protected_file(dir.path(), &phrase, 0o640);
        let cmd = mnemonic_import(&["--mnemonic-file", &path]);
        let text = format!("{:#}", cmd.read_mnemonic().expect_err("group-readable"));
        assert!(text.contains("mode 0640"), "{text}");
    }

    #[test]
    fn unknown_mnemonic_word_is_reported_by_position_only() {
        let mut words = super::super::tos_mnemonic::generate(12).expect("generate");
        words[4] = "zzzsecretword".into();
        let text = format!(
            "{:#}",
            super::super::tos_mnemonic::validate(&words.join(" "), "").expect_err("unknown word")
        );
        assert_eq!(text, "Unknown mnemonic word at position 5");
    }

    #[test]
    fn wallet_import_refuses_the_legacy_private_key_argument() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let matches = WalletImportCmd::augment_args(Command::new("import"))
            .try_get_matches_from(["import", "-n", "w", "-v", "V3R2", "-k", key])
            .expect("parse");
        let cmd = WalletImportCmd::from_arg_matches(&matches).expect("args");
        let text = format!("{:#}", cmd.private_key.read().expect_err("must refuse"));
        assert!(text.contains("--private-key-file"), "{text}");
        assert!(!text.contains(key), "{text}");
    }
}

/// `wallet import` stores the key only after every check, and never replaces
/// an entry of the vault.
#[cfg(all(test, unix))]
mod wallet_import_store_tests {
    use super::{AutoCryptoFactory, CryptoFactory, WalletImportCmd, parse_wallet_identity};
    use crate::commands::nodectl::utils::{calculate_wallet_address, save_config, test_vault};
    use clap::{Args, Command, FromArgMatches};
    use common::app_config::{AppConfig, KeyConfig};
    use secrets_vault::{
        errors::error::VaultError,
        types::{
            algorithm::Algorithm, metadata::Metadata, secret::Secret, secret_id::SecretId,
            store_mode::StoreMode,
        },
        vault::SecretVault,
    };
    use std::{
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    const KEY: [u8; 32] = [7; 32];

    fn import(args: &[&str]) -> WalletImportCmd {
        let mut argv = vec!["import"];
        argv.extend_from_slice(args);
        let matches = WalletImportCmd::augment_args(Command::new("import"))
            .try_get_matches_from(argv)
            .expect("parse");
        WalletImportCmd::from_arg_matches(&matches).expect("args")
    }

    fn saved_config(dir: &tempfile::TempDir) -> PathBuf {
        let config: AppConfig = serde_json::from_value(serde_json::json!({
            "nodes": {},
            "wallets": {},
            "pools": {},
            "bindings": {},
            "chain_rpc": {"urls": ["http://127.0.0.1:3301/"]},
            "http": {},
            "master_wallet": null,
        }))
        .expect("config");
        let path = dir.path().join("config.json");
        save_config(&config, &path).expect("save config");
        path
    }

    async fn store(
        args: &[&str],
        path: &Path,
        config: AppConfig,
        vault: &SecretVault,
    ) -> anyhow::Result<String> {
        let cmd = import(args);
        let wallet = parse_wallet_identity(&cmd.version, cmd.workchain, cmd.subwallet_id)?;
        cmd.store(path, config, vault, wallet, &KEY).await.map(|address| address.to_string())
    }

    async fn public_key(vault: &SecretVault, name: &str) -> Vec<u8> {
        let secret = vault.get(&SecretId::new(name)).await.expect("stored key");
        secret.as_keypair().expect("key pair").public_key().await.expect("read").expect("present")
    }

    #[tokio::test]
    async fn an_imported_key_is_stored_and_configured() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = saved_config(&dir);
        let test_vault = test_vault::with_ed25519_keys(&[]).await;
        let vault = test_vault.open().await;
        let config = AppConfig::load(&path).expect("load");
        let address =
            store(&["-n", "w", "-v", "V4R2"], &path, config, &vault).await.expect("import");

        let config = AppConfig::load(&path).expect("load");
        let wallet = config.wallets.get("w").expect("configured");
        assert!(matches!(&wallet.key, KeyConfig::VaultKey { name } if name == "wallet-w"));
        let stored = public_key(&vault, "wallet-w").await;
        let expected = calculate_wallet_address(wallet, &stored).expect("address");
        assert_eq!(address, expected.to_string());
        let metadata = vault.load_metadata(&SecretId::new("wallet-w")).await.expect("metadata");
        assert!(!metadata.extractable);
    }

    #[tokio::test]
    async fn import_never_replaces_a_stored_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = saved_config(&dir);
        let before_config = std::fs::read(&path).expect("config");
        let test_vault =
            test_vault::with_ed25519_keys(&[("wallet-sealed", false), ("wallet-open", true)]).await;
        let vault = test_vault.open().await;
        for name in ["sealed", "open"] {
            let entry = format!("wallet-{name}");
            let before = public_key(&vault, &entry).await;
            let config = AppConfig::load(&path).expect("load");
            let error = store(&["-n", name, "-v", "V4R2"], &path, config, &vault)
                .await
                .expect_err("must refuse");
            assert_eq!(
                error.downcast_ref::<VaultError>().map(|e| e.code()),
                Some(VaultError::ALREADY_EXISTS)
            );
            let text = format!("{error:#}");
            assert!(text.contains("nothing was replaced"), "{text}");
            assert!(text.contains("another --name"), "{text}");
            assert!(text.contains(&format!("`tosctl key rm --name {entry}`")), "{text}");
            assert_eq!(public_key(&vault, &entry).await, before);
        }
        assert_eq!(std::fs::read(&path).expect("config"), before_config);
    }

    #[tokio::test]
    async fn import_never_replaces_another_kind_of_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = saved_config(&dir);
        let test_vault = test_vault::with_ed25519_keys(&[]).await;
        let vault = test_vault.open().await;
        let id = SecretId::new("wallet-blob");
        let blob = Secret::from_raw_data(
            b"other secret",
            Metadata::new(Some(&id), Algorithm::None, true),
            AutoCryptoFactory {}.new_crypto().expect("crypto"),
        )
        .await
        .expect("blob");
        vault.put(&blob, StoreMode::NewOnly).await.expect("store blob");

        let config = AppConfig::load(&path).expect("load");
        let error = store(&["-n", "blob", "-v", "V4R2"], &path, config, &vault)
            .await
            .expect_err("must refuse");
        assert!(format!("{error:#}").contains("nothing was replaced"), "{error:#}");
        let stored = vault.get(&id).await.expect("blob is still there");
        let data = stored.as_blob().expect("blob").data().await.expect("data");
        assert_eq!(&data.lock().await.expect("lock")[..], b"other secret");
    }

    #[tokio::test]
    async fn an_address_that_cannot_be_made_stores_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = saved_config(&dir);
        let before_config = std::fs::read(&path).expect("config");
        let test_vault = test_vault::with_ed25519_keys(&[]).await;
        let vault = test_vault.open().await;
        let config = AppConfig::load(&path).expect("load");
        store(&["-n", "w", "-v", "V4R2", "-w", "-2"], &path, config, &vault)
            .await
            .expect_err("no such workchain");
        assert!(vault.list_metadata().await.expect("list").is_empty());
        assert_eq!(std::fs::read(&path).expect("config"), before_config);
    }

    /// The configuration does not exist, so an error about the arguments shows
    /// that they were checked before the configuration and vault were opened.
    #[tokio::test]
    async fn arguments_are_checked_before_the_vault_is_opened() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("key");
        std::fs::write(&key, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=").expect("write");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let key = key.to_str().expect("utf8");
        let missing = dir.path().join("missing.json");
        for (name, version, expected) in [
            ("w", "V9", "Invalid wallet version 'V9'"),
            ("master_wallet", "V4R2", "reserved name"),
            ("w", "V4R2", "not found"),
        ] {
            let error = import(&["-n", name, "-v", version, "--private-key-file", key])
                .run(missing.to_str().expect("utf8"))
                .await
                .expect_err("must fail");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
    }

    #[tokio::test]
    async fn a_configuration_that_cannot_be_saved_names_the_stored_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = saved_config(&dir);
        let test_vault = test_vault::with_ed25519_keys(&[]).await;
        let vault = test_vault.open().await;
        let config = AppConfig::load(&path).expect("load");
        let mut changed = std::fs::read(&path).expect("config");
        changed.push(b'\n');
        std::fs::write(&path, changed).expect("another writer");
        let error = store(&["-n", "w", "-v", "V4R2"], &path, config, &vault)
            .await
            .expect_err("the configuration changed");
        let text = format!("{error:#}");
        assert!(
            text.contains(
                "tosctl config wallet add --name w --secret-name wallet-w --version V4R2 \
                 --subwallet-id 42 --workchain 0"
            ),
            "{text}"
        );
    }
}

#[cfg(test)]
mod wallet_version_choice_tests {
    use clap::{Args, Command, error::ErrorKind};

    /// The `version` argument of `T` is required and carries no default, and an
    /// invocation that omits it is refused while parsing, before any command runs.
    #[cfg(feature = "pq-wallet")]
    #[test]
    fn quantum_create_defaults_to_mldsa44_and_rejects_other_algorithms() {
        use clap::Parser;

        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            wallet: super::WalletCreateCmd,
        }

        let args = [
            "create",
            "--name",
            "quantum",
            "--type",
            "quantum",
            "--quantum-global-id",
            "-3",
            "--quantum-namespace",
            "4242",
            "--quantum-identity",
            "public.json",
            "--mnemonic-backup-file",
            "private.txt",
        ];
        assert!(Cli::try_parse_from(args).unwrap().wallet.quantum.is_quantum());
        assert!(Cli::try_parse_from(args.into_iter().chain(["--algorithm", "mldsa44"])).is_ok());
        assert!(Cli::try_parse_from(args.into_iter().chain(["--algorithm", "mldsa65"])).is_ok());
        assert!(Cli::try_parse_from(args.into_iter().chain(["--algorithm", "mldsa87"])).is_ok());
        let error = Cli::try_parse_from(args.into_iter().chain(["--algorithm", "unknown"]))
            .err()
            .expect("unsupported algorithm was parsed");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
        assert!(Cli::try_parse_from(args.into_iter().chain(["--version", "v5r1"])).is_err());
    }

    fn version_is_explicit<T: Args>(name: &str, other_args: &[&str]) -> Vec<String> {
        let command = T::augment_args(Command::new("t"));
        let mut failures = Vec::new();
        match command.get_arguments().find(|arg| arg.get_id().as_str() == "version") {
            None => failures.push(format!("{name}: no version argument")),
            Some(arg) => {
                if !arg.get_default_values().is_empty() {
                    failures.push(format!(
                        "{name}: version defaults to {:?}",
                        arg.get_default_values()
                    ));
                }
            }
        }
        let mut argv = vec!["t"];
        argv.extend_from_slice(other_args);
        match command.clone().try_get_matches_from(&argv) {
            Ok(_) => failures.push(format!("{name}: parsed without a version")),
            Err(error)
                if error.kind() == ErrorKind::MissingRequiredArgument
                    && error.to_string().contains("--version") => {}
            Err(error) => failures.push(format!("{name}: {error}")),
        }
        argv.extend_from_slice(&["-v", "V3R2"]);
        if let Err(error) = command.try_get_matches_from(&argv) {
            failures.push(format!("{name}: explicit V3R2 refused: {}", error.kind()));
        }
        failures
    }

    #[test]
    fn no_wallet_command_implies_a_version() {
        let failures: Vec<String> = [
            version_is_explicit::<super::WalletCreateCmd>("wallet create", &["-n", "w"]),
            version_is_explicit::<super::WalletImportCmd>("wallet import", &["-n", "w"]),
            version_is_explicit::<super::WalletMnemonicGenerateCmd>(
                "wallet mnemonic generate",
                &[],
            ),
            version_is_explicit::<super::WalletMnemonicImportCmd>(
                "wallet mnemonic import",
                &["-n", "w"],
            ),
            version_is_explicit::<super::WalletTestFixtureCmd>(
                "wallet test-fixture",
                &["--output", "fixture.json"],
            ),
            version_is_explicit::<super::super::config_wallet_cmd::WalletAddCmd>(
                "config wallet add",
                &["-n", "w", "-s", "secret"],
            ),
            version_is_explicit::<super::super::master_wallet_cmd::MasterWalletSetCmd>(
                "config master-wallet set",
                &["-s", "secret"],
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
