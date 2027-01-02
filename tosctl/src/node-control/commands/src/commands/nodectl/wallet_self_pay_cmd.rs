// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
use anyhow::{Context, ensure};
use chain_block::{
    AccountStatus, Cell, CellType, ConfigParamEnum, CurrencyCollection, HashmapE, HashmapType,
    InternalMessageHeader, Message, MsgAddressInt, OutAction, OutActions, Serializable, SliceData,
    write_boc,
};
use chain_rpc_client::v2::data_models::{ExactBocSubmissionStatus, RelayNetworkDomainPin};
use common::app_config::ProofVerifierConfig;
use contracts::owner_orders::PoolRecord;
use contracts::proven_getters::{ProvenAccountState, ProvenGetterProvider, ReadPolicy};
use contracts::wallet::send_fees::{
    AccountStorage, ENVELOPE_BITS, ENVELOPE_CELLS, forward_fee, gas_fee, outbound_forward_param,
    storage_due, tree_size,
};
use contracts::wallet_self_pay::{self, Birth, PaymentRole, Profile, WalletState, key_fingerprint};
use secrets_vault::{
    secret_input::{SecretSource, read_secret},
    types::secret_id::SecretId,
    vault::SecretVault,
    vault_builder::SecretVaultBuilder,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};
use wallet_pq_signer::{
    Purpose, Role,
    kdf::{DerivationContext, derive_signer_and_wipe},
    vault,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, clap::ValueEnum)]
enum WalletType {
    Quantum,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum QuantumAlgorithm {
    #[value(name = "mldsa44")]
    MlDsa44,
    #[value(name = "mldsa65")]
    MlDsa65,
    #[value(name = "mldsa87")]
    MlDsa87,
}

impl From<QuantumAlgorithm> for Profile {
    fn from(algorithm: QuantumAlgorithm) -> Self {
        match algorithm {
            QuantumAlgorithm::MlDsa44 => Self::MlDsa44,
            QuantumAlgorithm::MlDsa65 => Self::MlDsa65,
            QuantumAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

pub(super) fn primary_role(profile: Profile) -> Role {
    match profile {
        Profile::MlDsa44 => Role::Primary,
        Profile::MlDsa65 => Role::Primary65,
        Profile::MlDsa87 => Role::Primary87,
    }
}

/// One key of a wallet, for a vault that is to hold that key and not the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum OnlyKey {
    /// The key that signs everyday orders.
    Daily,
    /// The key that pauses, locks and migrates the wallet, and signs when the daily key
    /// must not.
    Rescue,
}

#[derive(Clone, clap::Args)]
pub struct CreateOptions {
    #[arg(long = "type", value_enum, conflicts_with = "version")]
    wallet_type: Option<WalletType>,
    /// PRIMARY signing algorithm for a Quantum wallet. Defaults to mldsa44.
    #[arg(long, value_enum, requires = "wallet_type")]
    algorithm: Option<QuantumAlgorithm>,
    /// Expected on-chain ConfigParam 19 for the selected network.
    #[arg(
        long,
        requires = "wallet_type",
        required_if_eq("wallet_type", "quantum"),
        allow_negative_numbers = true
    )]
    quantum_global_id: Option<i32>,
    /// Expected AUTH namespace from ConfigParam 48 of the selected network, in hex.
    #[arg(long, requires = "wallet_type", required_if_eq("wallet_type", "quantum"))]
    quantum_namespace: Option<String>,
    /// New public identity file used to verify future deployments and recovery.
    #[arg(long, requires = "wallet_type", required_if_eq("wallet_type", "quantum"))]
    quantum_identity: Option<PathBuf>,
    /// New private file containing the recoverable 24 words. Keep it offline.
    #[arg(long, requires = "wallet_type", required_if_eq("wallet_type", "quantum"))]
    mnemonic_backup_file: Option<PathBuf>,
    /// Store only this key in the vault. The other one stays in the 24 words alone, to be
    /// restored on another machine.
    #[arg(long, value_enum, requires = "wallet_type")]
    only: Option<OnlyKey>,
}

#[derive(Clone, clap::Args)]
#[command(about = "Restore keys of a Quantum self-pay wallet from their 24 words")]
pub struct RestoreCmd {
    /// The wallet's public identity file from a trusted copy. After a pause or a
    /// migration, the copy that names the wallet's current keys or the recorded change.
    #[arg(long)]
    quantum_identity: PathBuf,
    /// The 24 words of the first keys, of the current keys, or of a recorded change.
    #[arg(long)]
    mnemonic_backup_file: PathBuf,
    /// Store only this key in the vault.
    #[arg(long, value_enum)]
    only: Option<OnlyKey>,
}

#[derive(Clone, clap::Args)]
#[command(about = "Prepare a proven Quantum payment, attaching StateInit to the first payment")]
pub struct SendCmd {
    #[arg(long)]
    quantum_identity: PathBuf,
    /// Local proof verifier configuration with a trusted zerostate and live state.
    #[arg(long)]
    proof_config: PathBuf,
    /// Owner-pinned network domain for the broadcast endpoint.
    #[arg(long, requires = "broadcast")]
    network_pin: Option<PathBuf>,
    #[arg(long)]
    recipient: MsgAddressInt,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    amount_nanotos: u64,
    /// New binary BOC file, saved before submission.
    #[arg(long)]
    output: PathBuf,
    #[arg(long, requires = "network_pin")]
    broadcast: bool,
    /// Authorize a v2 or v3 payment with the enrolled SLH-DSA rescue key.
    #[arg(long)]
    rescue: bool,
}

const SCHEMA_V1: &str = "tos-quantum-self-pay-identity-v1";
const SCHEMA_V2: &str = "tos-quantum-self-pay-identity-v2";
const SCHEMA_V3: &str = "tos-quantum-self-pay-identity-v3";
const MLDSA87_MIN_GAS_CREDIT: u64 = 32_000;
// The deployment-fee fixture spends 32,445 gas including the action, with or
// without StateInit. Keep paid headroom for the supported single-transfer shape.
const MLDSA87_MIN_PAYMENT_GAS_LIMIT: u64 = 34_000;
// The v3 single-transfer fixture requires 23,103 credit and a 26,545 paid
// limit. Reserve headroom in both separate budgets.
const MLDSA65_MIN_GAS_CREDIT: u64 = 26_000;
const MLDSA65_MIN_PAYMENT_GAS_LIMIT: u64 = 29_000;
/// The global version from which the rescue check has its higher base charge.
const RESCUE_BUDGET_FROM_VERSION: u32 = 17;
// A v17 SLH-DSA single transfer requires 25,094 credit and a 28,536 paid
// limit; the costliest measured RESCUE operation, configure with StateInit,
// requires 25,416 credit. Reserve headroom in both separate budgets.
const V17_RESCUE_MIN_GAS_CREDIT: u64 = 25_500;
const V17_RESCUE_MIN_PAYMENT_GAS_LIMIT: u64 = 30_500;

fn identity_schema(profile: Profile) -> &'static str {
    match profile {
        Profile::MlDsa44 => SCHEMA_V1,
        Profile::MlDsa87 => SCHEMA_V2,
        Profile::MlDsa65 => SCHEMA_V3,
    }
}

/// The public identity of a wallet. It has two parts. The fields up to `rescue_key` are
/// the initial authority: they fix the address and never change. `current` is the
/// authority the wallet obeys now, once a pause or a migration has replaced the initial
/// one; while it is absent the wallet still has its initial authority.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub(super) schema: String,
    name: String,
    pub(super) address: String,
    global_id: i32,
    namespace: String,
    wallet_id: u32,
    primary_key: String,
    rescue_key: String,
    /// The pools this wallet owns, by the roles they were deployed with. Only the owner
    /// orders read them; a payment does not need them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) pools: Vec<PoolRecord>,
    /// Only the owner orders read and write the two sections below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) current: Option<AuthorityRecord>,
    /// The authority of a pause or migration that was signed or sent and is not decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) candidate: Option<CandidateRecord>,
}

/// One authority of the wallet: both public keys in lowercase hex, and the policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuthorityRecord {
    pub(super) primary_key: String,
    pub(super) rescue_key: String,
    pub(super) policy: u8,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CandidateRecord {
    pub(super) operation: String,
    pub(super) request_hash: String,
    /// The epoch the request was signed for. It executes in that epoch or never.
    pub(super) epoch: u64,
    pub(super) authority: AuthorityRecord,
}

/// The two public keys a migration will install, as `wallet owner new-keys` wrote them.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Successor {
    pub(super) schema: String,
    pub(super) address: String,
    pub(super) primary_key: String,
    pub(super) rescue_key: String,
}

pub(super) const SUCCESSOR_SCHEMA: &str = "tos-owner-successor-v1";
/// Three authorities of the largest keys, and the pools.
const MAX_IDENTITY_BYTES: u64 = 32 << 10;

pub(super) fn fixed_hex<const N: usize>(value: &str, field: &str) -> anyhow::Result<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes)
        .with_context(|| format!("{field} must be {N} bytes in hex"))?;
    Ok(bytes)
}

pub(super) fn read_identity(path: &Path) -> anyhow::Result<Identity> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Without O_NONBLOCK, opening a pipe would wait for its other end.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path)?;
    // Only a regular file has an end that the size limit below can rely on.
    ensure!(file.metadata()?.is_file(), "Quantum identity file is not a regular file");
    let mut bytes = Vec::new();
    file.take(MAX_IDENTITY_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len()).is_ok_and(|size| size <= MAX_IDENTITY_BYTES),
        "Quantum identity file exceeds {MAX_IDENTITY_BYTES} bytes"
    );
    ensure!(!bytes.is_empty(), "Quantum identity file is empty");
    Ok(serde_json::from_slice(&bytes)?)
}

/// Put a changed identity in the place of the old one. A reader sees the old file or
/// the new one, never a part of either.
pub(super) fn replace_identity(path: &Path, identity: &Identity) -> anyhow::Result<()> {
    let directory =
        path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(temporary.as_file_mut(), identity)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    secrets_vault::private_file::sync_entry(path)?;
    Ok(())
}

fn write_identity(path: &Path, identity: &Identity) -> anyhow::Result<()> {
    let directory =
        path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(temporary.as_file_mut(), identity)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist_noclobber(path)?;
    secrets_vault::private_file::sync_entry(path)?;
    Ok(())
}

pub(super) fn unused_output(path: &Path) -> anyhow::Result<PathBuf> {
    let name = path.file_name().context("wallet output must name a file")?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let target = secrets_vault::private_file::resolve(parent)?.join(name);
    match target.symlink_metadata() {
        Ok(_) => anyhow::bail!("wallet output already exists: {}", target.display()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(target),
        Err(error) => Err(error.into()),
    }
}

fn enrollment_paths(
    identity: &Path,
    backup: &Path,
    vault_url: &str,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    let identity = unused_output(identity)?;
    let backup = unused_output(backup)?;
    ensure!(identity != backup, "identity and backup require separate files");
    if let Some((vault, lock)) = SecretVaultBuilder::file_persistence_paths(vault_url)? {
        ensure!(
            identity != vault && backup != vault && identity != lock && backup != lock,
            "identity and backup must be separate from the file vault and its lock"
        );
    }
    Ok((identity, backup))
}

async fn open_enrollment_vault(
    identity: &Path,
    backup: &Path,
    url: &str,
) -> anyhow::Result<(std::sync::Arc<SecretVault>, PathBuf, PathBuf)> {
    let (identity, backup) = enrollment_paths(identity, backup, url)?;
    let vault = SecretVaultBuilder::from_url_reserving_file(url).await?;
    // The real files now exist, so filesystem aliases also fail this check.
    let identity = unused_output(&identity)?;
    let backup = unused_output(&backup)?;
    Ok((vault, identity, backup))
}

fn save_enrollment(
    identity_path: &Path,
    backup_path: &Path,
    identity: &Identity,
    phrase: &str,
) -> anyhow::Result<()> {
    let identity_path = unused_output(identity_path)?;
    let backup_path = unused_output(backup_path)?;
    ensure!(identity_path != backup_path, "identity and backup require separate files");
    super::wallet_pq_cmd::save_new_backup(&backup_path, phrase)?;
    write_identity(&identity_path, identity)
}

fn payment_deadline(checkpoint_time: u32, now: u64) -> anyhow::Result<u32> {
    let deadline = checkpoint_time.checked_add(120).context("wallet deadline overflow")?;
    ensure!(now < u64::from(deadline), "the proven checkpoint is too old to prepare this payment");
    Ok(deadline)
}

fn derive_context(global_id: i32, network: [u8; 32], wallet_id: u32) -> DerivationContext {
    DerivationContext { network, global_id, account_index: wallet_id, key_generation: 0 }
}

fn birth_from_master(
    profile: Profile,
    master: &[u8; 32],
    context: DerivationContext,
) -> anyhow::Result<Birth> {
    let mut primary_master = Zeroizing::new(*master);
    let mut rescue_master = Zeroizing::new(*master);
    let primary = derive_signer_and_wipe(&mut *primary_master, context, primary_role(profile))?;
    let rescue = derive_signer_and_wipe(&mut *rescue_master, context, Role::Rescue)?;
    Ok(Birth {
        profile,
        global_id: context.global_id,
        namespace: context.network,
        wallet_id: context.account_index,
        primary_key: primary.public_key().to_vec(),
        rescue_key: rescue.public_key().try_into()?,
    })
}

/// An identity file whose stated address is not the one its birth identity produces.
#[derive(Debug)]
pub(super) struct AddressMismatch {
    /// The address that the wallet id, the network and the two birth keys produce.
    pub(super) derived: String,
    /// The address as the file states it. Nothing has checked its form.
    pub(super) stated: String,
}

impl std::fmt::Display for AddressMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Quantum identity address mismatch")
    }
}

impl std::error::Error for AddressMismatch {}

fn identity_address(birth: &Birth) -> anyhow::Result<String> {
    Ok(wallet_self_pay::address(&birth.build()?)?.to_string())
}

impl Identity {
    /// The birth identity as the file gives it, and the address it produces. Whether the
    /// file states that address is not looked at here.
    pub(super) fn derivation(&self) -> anyhow::Result<(Birth, String)> {
        let birth = Birth {
            profile: schema_profile(&self.schema)?,
            global_id: self.global_id,
            namespace: fixed_hex(&self.namespace, "AUTH namespace")?,
            wallet_id: self.wallet_id,
            primary_key: hex::decode(&self.primary_key).context("invalid PRIMARY key hex")?,
            rescue_key: fixed_hex(&self.rescue_key, "rescue key")?,
        };
        let derived = identity_address(&birth)?;
        Ok((birth, derived))
    }

    /// The refusal for a file that states another address than `derived`.
    pub(super) fn address_mismatch(&self, derived: String) -> Option<AddressMismatch> {
        (derived != self.address).then(|| AddressMismatch { derived, stated: self.address.clone() })
    }

    pub(super) fn birth(&self) -> anyhow::Result<Birth> {
        let (birth, derived) = self.derivation()?;
        match self.address_mismatch(derived) {
            Some(mismatch) => Err(mismatch.into()),
            None => Ok(birth),
        }
    }
}

/// The wallet version that an identity file of this format describes.
pub(super) fn schema_profile(schema: &str) -> anyhow::Result<Profile> {
    match schema {
        SCHEMA_V1 => Ok(Profile::MlDsa44),
        SCHEMA_V2 => Ok(Profile::MlDsa87),
        SCHEMA_V3 => Ok(Profile::MlDsa65),
        _ => anyhow::bail!("unsupported Quantum identity format"),
    }
}

pub(super) fn role_id(address: &str, role: Role) -> SecretId {
    let name = format!("self-pay:{address}:{}", vault::role_tag(role));
    SecretId::new(name.as_str())
}

/// The vault record of one key of a wallet. A key of the initial authority keeps the
/// name it was enrolled under. A later key is named by its public key, so the old and the
/// new key of one role lie side by side and neither replaces the other.
pub(super) fn key_id(address: &str, role: Role, key: &[u8], initial_key: &[u8]) -> SecretId {
    if key == initial_key {
        return role_id(address, role);
    }
    let fingerprint = key_fingerprint(key);
    let short = fingerprint.get(..32).unwrap_or(&fingerprint);
    let name = format!("self-pay:{address}:{}:{short}", vault::role_tag(role));
    SecretId::new(name.as_str())
}

async fn store_roles(
    vault: &SecretVault,
    birth: &Birth,
    master: &[u8; 32],
    address: &str,
    only: Option<OnlyKey>,
) -> anyhow::Result<()> {
    store_keys(vault, birth, birth, master, address, only).await
}

/// Store the keys that `master` derives for this wallet: both, or the one that `only`
/// names. `keys` holds their public keys; `initial` holds those the wallet was created
/// with, which decide the record names.
async fn store_keys(
    vault: &SecretVault,
    initial: &Birth,
    keys: &Birth,
    master: &[u8; 32],
    address: &str,
    only: Option<OnlyKey>,
) -> anyhow::Result<()> {
    let birth = keys;
    let context = derive_context(birth.global_id, birth.namespace, birth.wallet_id);
    for (which, role, key, initial_key) in [
        (
            OnlyKey::Daily,
            primary_role(birth.profile),
            birth.primary_key.as_slice(),
            initial.primary_key.as_slice(),
        ),
        (OnlyKey::Rescue, Role::Rescue, birth.rescue_key.as_slice(), initial.rescue_key.as_slice()),
    ] {
        if only.is_some_and(|only| only != which) {
            continue;
        }
        let id = key_id(address, role, key, initial_key);
        if vault.exists(&id).await? {
            vault::load_bound(vault, &id, role, key)
                .await
                .context("wallet vault record differs from enrollment")?;
        } else {
            let mut role_master = Zeroizing::new(*master);
            vault::restore_derived_and_wipe(vault, &id, role, &mut *role_master, context, key)
                .await?;
        }
    }
    Ok(())
}

/// What a payment of `payment_role` needs from the network. The wallet contract reads
/// the AUTH policy (ConfigParam 48) for the daily key only: the rescue key signs under
/// the network tag in the wallet's own authority, with or without that parameter.
pub(super) fn check_network(
    account: &ProvenAccountState,
    birth: &Birth,
    deadline_for_payment: u32,
    payment_role: PaymentRole,
) -> anyhow::Result<()> {
    check_chain(account, birth, payment_role)?;
    match payment_role {
        PaymentRole::Primary => check_auth_policy(account, birth, deadline_for_payment),
        PaymentRole::Rescue => Ok(()),
    }
}

/// The configuration parameters `self-pay-send` proves with the wallet. A proven read
/// fails as a whole when one of them is absent, so the AUTH policy is asked for only
/// when the signing key depends on it.
pub(super) fn send_config_params(rescue: bool, masterchain_recipient: bool) -> Vec<u32> {
    let mut params = vec![8, 18, 19, 21, 25];
    if !rescue {
        params.push(48);
    }
    if masterchain_recipient {
        params.push(24);
    }
    params
}

fn config_slice(account: &ProvenAccountState, number: u32) -> anyhow::Result<SliceData> {
    let cell = account.config_param(number).context("missing proven configuration")?;
    ensure!(
        cell.cell_type() == CellType::Ordinary && cell.level() == 0,
        "proven configuration is not an ordinary cell"
    );
    SliceData::load_cell(cell.clone())
}

/// The network's version, gas prices and global ID, on which every key depends.
pub(super) fn check_chain(
    account: &ProvenAccountState,
    birth: &Birth,
    payment_role: PaymentRole,
) -> anyhow::Result<()> {
    let mut version = config_slice(account, 8)?;
    let minimum_version = birth.profile.min_global_version();
    ensure!(version.get_next_byte()? == 0xc4, "unexpected global version format");
    let version = version.get_next_u32()?;
    ensure!(
        version >= minimum_version,
        "this Quantum wallet requires VM version {minimum_version} or later"
    );
    let own_budget = match (birth.profile, payment_role) {
        // The daily key of the first wallet version fits the default budget.
        (Profile::MlDsa44, PaymentRole::Primary) => false,
        // So does its rescue key, until the rescue check costs more from version 17 on.
        (Profile::MlDsa44, PaymentRole::Rescue) => version >= RESCUE_BUDGET_FROM_VERSION,
        (Profile::MlDsa87 | Profile::MlDsa65, PaymentRole::Primary | PaymentRole::Rescue) => true,
    };
    if own_budget {
        let gas = account.config_param(21).context("missing proven basechain gas prices")?;
        check_payment_gas(gas, birth.profile, payment_role)?;
    }
    let mut id = config_slice(account, 19)?;
    ensure!(
        id.get_next_i32()? == birth.global_id && id.is_empty_cell(),
        "wallet is enrolled on another network"
    );
    Ok(())
}

/// The network's AUTH policy. The wallet contract reads it for the daily key only.
pub(super) fn check_auth_policy(
    account: &ProvenAccountState,
    birth: &Birth,
    deadline_for_payment: u32,
) -> anyhow::Result<()> {
    let mut policy = config_slice(account, 48)?;
    ensure!(
        policy.get_next_byte()? == 0xa1 && policy.get_next_u256()? == birth.namespace,
        "proven AUTH policy does not match the enrolled namespace"
    );
    let _sequence = policy.get_next_u64()?;
    let retired = policy.get_next_u16()?;
    ensure!(retired & !2 == 0, "invalid AUTH retirement flags");
    if birth.profile == Profile::MlDsa44 {
        ensure!(retired == 0, "the proven network policy retires PRIMARY");
    }
    let schedule = policy.get_next_bit()?.then(|| policy.checked_drain_reference()).transpose()?;
    ensure!(
        policy.get_next_u256()?
            == fixed_hex(
                "5e4380aedc95f8cb72de55f7506de0269b47c03ad1d1ed0e5184c332544262c0",
                "AUTH policy spec hash",
            )?
            && policy.is_empty_cell(),
        "unexpected AUTH retirement policy format"
    );
    if let Some(schedule) = schedule {
        ensure!(
            schedule.cell_type() == CellType::Ordinary && schedule.level() == 0,
            "AUTH retirement schedule is not an ordinary cell"
        );
        let mut deadline = None;
        let complete =
            HashmapE::with_hashmap(8, Some(schedule)).iterate_slices(|mut key, mut entry| {
                if deadline.is_some() || key.get_next_byte()? != 1 {
                    return Ok(false);
                }
                let value = entry.get_next_u32()?;
                if value == 0 || !entry.is_empty_cell() {
                    return Ok(false);
                }
                deadline = Some(value);
                Ok(true)
            })?;
        ensure!(complete, "invalid AUTH retirement schedule");
        ensure!(deadline.is_some(), "empty AUTH retirement schedule");
        if birth.profile == Profile::MlDsa44 {
            ensure!(
                deadline.is_some_and(|retirement| retirement > deadline_for_payment),
                "PRIMARY retirement overlaps the payment validity window"
            );
        }
    }
    Ok(())
}

fn proven_config(state: &ProvenAccountState, number: u32) -> anyhow::Result<ConfigParamEnum> {
    let cell = state
        .config_param(number)
        .with_context(|| format!("missing proven ConfigParam {number}"))?;
    ensure!(
        cell.cell_type() == CellType::Ordinary && cell.level() == 0,
        "invalid proven configuration cell"
    );
    Ok(ConfigParamEnum::construct_from_cell_and_number(cell.clone(), number)?)
}

pub(super) fn require_payment_balance(
    balance: u128,
    amount: u64,
    reserve: u128,
) -> anyhow::Result<()> {
    let needed = u128::from(amount).checked_add(reserve).context("payment and fees overflow")?;
    ensure!(
        balance >= needed,
        "wallet needs {needed} nanotons for payment and fees at the proven checkpoint"
    );
    Ok(())
}

pub(super) fn payment_fee_reserve(
    state: &ProvenAccountState,
    deadline: u32,
    request: &Cell,
    install: Option<&chain_block::StateInit>,
    payment: Option<(&Message, &MsgAddressInt)>,
    signature_bytes: u64,
) -> anyhow::Result<u128> {
    let ConfigParamEnum::ConfigParam18(storage) = proven_config(state, 18)? else {
        anyhow::bail!("missing storage prices");
    };
    let ConfigParamEnum::ConfigParam21(gas) = proven_config(state, 21)? else {
        anyhow::bail!("missing basechain gas prices");
    };
    let ConfigParamEnum::ConfigParam25(import) = proven_config(state, 25)? else {
        anyhow::bail!("missing basechain forward prices");
    };
    let init = install.map(|state| state.serialize()).transpose()?;
    let mut roots = vec![request];
    roots.extend(init.as_ref());
    let (cells, bits) = tree_size(&roots)?;
    let signature_cells = signature_bytes.div_ceil(127);
    let import_fee = forward_fee(
        &import,
        bits + signature_bytes * 8 + ENVELOPE_BITS,
        cells + signature_cells + ENVELOPE_CELLS,
    )?;
    // A request that sends no message pays no forwarding fee.
    let outbound_fee = match payment {
        Some((payment, recipient)) => {
            let outbound = match outbound_forward_param(0, recipient.workchain_id()) {
                25 => import.clone(),
                number => match proven_config(state, number)? {
                    ConfigParamEnum::ConfigParam24(prices) => prices,
                    _ => anyhow::bail!("missing masterchain forward prices"),
                },
            };
            let outbound_cell = payment.serialize()?;
            let (cells, bits) = tree_size(&[&outbound_cell])?;
            forward_fee(&outbound, bits + ENVELOPE_BITS, cells + ENVELOPE_CELLS)?
        }
        None => 0,
    };
    let compute_fee = gas_fee(&gas, gas.gas_limit)?;
    let storage_fee =
        storage_due(&storage.prices()?, &AccountStorage::from_account(state.account())?, deadline)?;
    compute_fee
        .checked_add(storage_fee)
        .and_then(|sum| sum.checked_add(import_fee))
        .and_then(|sum| sum.checked_add(outbound_fee))
        .context("payment fee reserve overflows")
}

fn check_payment_gas(gas: &Cell, profile: Profile, role: PaymentRole) -> anyhow::Result<()> {
    ensure!(
        gas.cell_type() == CellType::Ordinary && gas.level() == 0,
        "proven basechain gas prices are not an ordinary cell"
    );
    let ConfigParamEnum::ConfigParam21(prices) =
        ConfigParamEnum::construct_from_cell_and_number(gas.clone(), 21)?
    else {
        anyhow::bail!("invalid proven basechain gas prices");
    };
    let (name, credit, limit) = match (profile, role) {
        (Profile::MlDsa87, PaymentRole::Primary) => {
            ("ML-DSA-87 PRIMARY", MLDSA87_MIN_GAS_CREDIT, MLDSA87_MIN_PAYMENT_GAS_LIMIT)
        }
        (Profile::MlDsa65, PaymentRole::Primary) => {
            ("ML-DSA-65 PRIMARY", MLDSA65_MIN_GAS_CREDIT, MLDSA65_MIN_PAYMENT_GAS_LIMIT)
        }
        // The first wallet version runs the same rescue check, and from version 17 on it
        // costs the same there.
        (Profile::MlDsa44 | Profile::MlDsa87 | Profile::MlDsa65, PaymentRole::Rescue) => {
            ("SLH-DSA RESCUE", V17_RESCUE_MIN_GAS_CREDIT, V17_RESCUE_MIN_PAYMENT_GAS_LIMIT)
        }
        (Profile::MlDsa44, PaymentRole::Primary) => {
            anyhow::bail!("the daily key of the first wallet version has no budget of its own")
        }
    };
    ensure!(
        prices.gas_credit >= credit,
        "{name} payments require basechain ConfigParam 21 gas credit of at least {credit}"
    );
    ensure!(
        prices.gas_limit >= limit,
        "{name} payments require a paid gas limit of at least {limit}"
    );
    Ok(())
}

pub(super) fn payment_state(
    data: Cell,
    birth: &Birth,
    birth_authority: &Cell,
    role: PaymentRole,
) -> anyhow::Result<(u64, u64, Cell)> {
    let WalletState {
        version,
        seqno: _,
        wallet_id,
        retired,
        epoch,
        primary_nonce,
        rescue_nonce,
        authority,
    } = WalletState::read(data)?;
    ensure!(version == birth.profile.state_version(), "unexpected self-pay wallet state version");
    if birth.profile == Profile::MlDsa65 {
        ensure!(
            wallet_id == birth.wallet_id,
            "the installed wallet ID differs from the enrolled identity"
        );
    }
    if role == PaymentRole::Primary {
        ensure!(retired == 0, "the wallet has retired PRIMARY");
    }
    if birth.profile.supports_rescue_payment() && role == PaymentRole::Rescue {
        ensure!(
            authority.cell_type() == CellType::Ordinary && authority.level() == 0,
            "the installed authority is not an ordinary cell"
        );
        let mut fields = SliceData::load_cell(authority.clone())?;
        ensure!(
            fields.get_next_byte()? == birth.profile.state_version()
                && fields.get_next_i32()? == birth.global_id
                && fields.get_next_u256()? == birth.namespace
                && fields.get_next_byte()? == birth.profile.suite(),
            "the installed authority does not match the wallet domain"
        );
        // The deployed contract binds the request to the whole authority cell.
        // For RESCUE, the current primary key is irrelevant to the signing key.
        fields.checked_drain_reference()?;
        ensure!(
            fields.get_next_u256()? == birth.rescue_key,
            "the installed rescue key differs from the enrolled rescue key"
        );
        let policy = fields.get_next_byte()?;
        ensure!(
            matches!(policy, 1 | 2) && fields.is_empty_cell(),
            "invalid installed rescue policy"
        );
    } else {
        ensure!(
            authority == *birth_authority,
            "the installed authority differs from the enrolled identity"
        );
    }
    let nonce = if role == PaymentRole::Rescue { rescue_nonce } else { primary_nonce };
    Ok((epoch, nonce, authority))
}

pub(super) fn bind_submission_pin(
    pin: &RelayNetworkDomainPin,
    anchor: Option<(&str, &str)>,
    global_id: i32,
) -> anyhow::Result<()> {
    let (root, file) = anchor.context("broadcast requires a trusted zerostate anchor")?;
    ensure!(
        pin.global_id == global_id
            && pin.workchain_id == 0
            && pin.zero_state_root_hash.strip_prefix("sha256:") == Some(root)
            && pin.zero_state_file_hash.strip_prefix("sha256:") == Some(file),
        "RPC network pin differs from the trusted proof anchor"
    );
    Ok(())
}

impl SendCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        let identity = read_identity(&self.quantum_identity)?;
        let birth = identity.birth()?;
        ensure!(
            !self.rescue || birth.profile.supports_rescue_payment(),
            "--rescue of this command requires a v2 or v3 wallet. For a v1 wallet use \
             `wallet owner prepare --rescue ... transfer`, which signs with its rescue key"
        );
        let (payment_role, role, key, purpose) = if self.rescue {
            (
                PaymentRole::Rescue,
                Role::Rescue,
                birth.rescue_key.as_slice(),
                match birth.profile {
                    Profile::MlDsa65 => Purpose::SelfPayV3Rescue,
                    Profile::MlDsa87 => Purpose::SelfPayV2Rescue,
                    Profile::MlDsa44 => unreachable!("v1 rescue payment rejected above"),
                },
            )
        } else {
            (
                PaymentRole::Primary,
                primary_role(birth.profile),
                birth.primary_key.as_slice(),
                Purpose::SelfPay,
            )
        };
        let init = birth.build()?;
        let code = init.code().context("birth state has no code")?.clone();
        let address = wallet_self_pay::address(&init)?;
        let authority = init.data().context("birth state has no data")?.reference(0)?;
        let proof: ProofVerifierConfig = serde_json::from_reader(File::open(&self.proof_config)?)?;
        let provider = ProvenGetterProvider::new(&proof)?;
        let params = send_config_params(self.rescue, self.recipient.workchain_id() == -1);
        let state =
            provider.read_funded_account_with_config(&address, &params, &ReadPolicy::Live).await?;
        let checkpoint_time = state.evidence().block_gen_utime;
        let deadline =
            payment_deadline(checkpoint_time, std::time::UNIX_EPOCH.elapsed()?.as_secs())?;
        check_network(&state, &birth, deadline, payment_role)?;
        let balance: u128 =
            state.evidence().account.balance.parse().context("invalid proven wallet balance")?;
        let (epoch, nonce, authority, install) = match state.account().status() {
            AccountStatus::AccStateUninit => (0, 0, authority, Some(init)),
            AccountStatus::AccStateActive => {
                ensure!(
                    state.account().get_code() == Some(code),
                    "unexpected deployed Quantum wallet code"
                );
                let (epoch, nonce, authority) = payment_state(
                    state.account().get_data().context("wallet data is missing")?,
                    &birth,
                    &authority,
                    payment_role,
                )?;
                (epoch, nonce, authority, None)
            }
            _ => anyhow::bail!("wallet is absent or frozen"),
        };
        let pin = if let Some(path) = &self.network_pin {
            let pin: RelayNetworkDomainPin = serde_json::from_reader(File::open(path)?)?;
            bind_submission_pin(&pin, provider.zerostate_hashes(), birth.global_id)?;
            Some(pin)
        } else {
            None
        };
        let payment = Message::with_int_header(InternalMessageHeader::with_addresses(
            address.clone(),
            self.recipient.clone(),
            CurrencyCollection::with_coins(self.amount_nanotos),
        ));
        let mut actions = OutActions::new();
        actions.push_back(OutAction::new_send(3, payment.clone()));
        let actions = actions.write_to_new_cell()?.into_cell()?;
        let request = wallet_self_pay::execute(
            &birth,
            payment_role,
            &address,
            authority.repr_hash().as_array(),
            epoch,
            nonce,
            deadline,
            actions,
        )?;
        let reserve = payment_fee_reserve(
            &state,
            deadline,
            &request,
            install.as_ref(),
            Some((&payment, &self.recipient)),
            u64::try_from(role.signature_bytes())?,
        )?;
        require_payment_balance(balance, self.amount_nanotos, reserve)?;
        let (config, vault) = super::utils::load_config_vault(Path::new(config_path)).await?;
        let signature = {
            let mut signer =
                vault::load_bound(&vault, &role_id(&identity.address, role), role, key).await?;
            payment_deadline(checkpoint_time, std::time::UNIX_EPOCH.elapsed()?.as_secs())?;
            signer.sign_bound(role, key, purpose, request.repr_hash().as_array())?
        };
        let message = wallet_self_pay::external(
            birth.profile,
            payment_role,
            address,
            request,
            &signature,
            install,
        )?;
        let boc = write_boc(&message)?;
        let directory =
            self.output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        temporary.write_all(&boc)?;
        temporary.as_file().sync_all()?;
        temporary.persist_noclobber(&self.output)?;
        secrets_vault::private_file::sync_entry(&self.output)?;
        println!("message_hash {}", hex::encode(message.repr_hash().as_array()));
        if let Some(pin) = pin {
            payment_deadline(checkpoint_time, std::time::UNIX_EPOCH.elapsed()?.as_secs())?;
            let rpc = super::utils::try_create_rpc_client(&config).await?;
            let result = rpc.submit_exact_boc_pinned(&boc, &pin).await?;
            println!("{}", serde_json::to_string(&result)?);
            ensure!(
                result.status == ExactBocSubmissionStatus::Accepted,
                "submission did not acknowledge the saved message"
            );
        }
        Ok(())
    }
}

impl CreateOptions {
    pub fn is_quantum(&self) -> bool {
        self.wallet_type.is_some()
    }

    pub async fn run(&self, config_path: &str, name: &str, wallet_id: u32) -> anyhow::Result<()> {
        let profile = Profile::from(self.algorithm.unwrap_or(QuantumAlgorithm::MlDsa44));
        let global_id = self.quantum_global_id.context("--quantum-global-id is required")?;
        let network = fixed_hex(
            self.quantum_namespace.as_deref().context("--quantum-namespace is required")?,
            "AUTH namespace",
        )?;
        ensure!(network != [0; 32], "an explicit AUTH namespace is required");
        let identity_path =
            self.quantum_identity.as_deref().context("--quantum-identity is required")?;
        let backup_path =
            self.mnemonic_backup_file.as_deref().context("--mnemonic-backup-file is required")?;
        let url = Zeroizing::new(
            SecretVaultBuilder::read_url_from_env()?.context("VAULT_URL is not set")?,
        );
        common::app_config::AppConfig::load(Path::new(config_path))?;
        let (vault, identity_path, backup_path) =
            open_enrollment_vault(identity_path, backup_path, &url).await?;
        let words = Zeroizing::new(tos_native_mnemonic::generate(24)?);
        let phrase = Zeroizing::new(words.join(" "));
        let master = Zeroizing::new(tos_native_mnemonic::private_seed(&phrase, "")?);
        let birth =
            birth_from_master(profile, &master, derive_context(global_id, network, wallet_id))?;
        let address = identity_address(&birth)?;
        let identity = Identity {
            schema: identity_schema(birth.profile).to_owned(),
            name: name.to_owned(),
            address,
            global_id,
            namespace: hex::encode(network),
            wallet_id,
            primary_key: hex::encode(&birth.primary_key),
            rescue_key: hex::encode(birth.rescue_key),
            pools: Vec::new(),
            current: None,
            candidate: None,
        };
        // Preserve recovery inputs before the first vault write. A restore can retry
        // after a partially completed enrollment without replacing any existing key.
        save_enrollment(&identity_path, &backup_path, &identity, &phrase)?;
        store_roles(&vault, &birth, &master, &identity.address, self.only).await?;
        println!("{}", serde_json::to_string_pretty(&identity)?);
        Ok(())
    }
}

impl RestoreCmd {
    pub async fn run(&self, config_path: &str) -> anyhow::Result<()> {
        // Nothing is opened or created for words that do not belong to this wallet.
        let restored = Restored::read(&self.quantum_identity, &self.mnemonic_backup_file)?;
        let (_, vault) = super::utils::load_config_vault(Path::new(config_path)).await?;
        restored.store(&vault, self.only).await?;
        eprintln!("{}", restored.note());
        println!("{}", restored.address);
        Ok(())
    }
}

/// Which authority of the identity file a set of 24 words belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RestoredAs {
    /// The wallet's first keys, which it still obeys as far as this file knows.
    Initial,
    Current,
    /// The keys of a recorded change that no proof has shown installed yet.
    Candidate,
}

/// The keys that 24 words derive for a wallet, matched against its identity file.
pub(super) struct Restored {
    pub(super) address: String,
    pub(super) matched: RestoredAs,
    initial: Birth,
    keys: Birth,
    master: Zeroizing<[u8; 32]>,
}

impl Restored {
    /// Derive both keys from the words and find the authority they belong to. The address
    /// is checked from the wallet's first keys, whatever keys the words derive. Words that
    /// match neither the first keys, nor the current ones, nor a recorded change are
    /// refused.
    pub(super) fn read(identity_path: &Path, words_path: &Path) -> anyhow::Result<Self> {
        let identity = read_identity(identity_path)?;
        let initial = identity.birth()?;
        let phrase = read_secret(&SecretSource::File(words_path.to_path_buf()))?;
        let phrase = std::str::from_utf8(&phrase).context("mnemonic backup is not UTF-8")?;
        let master = Zeroizing::new(tos_native_mnemonic::private_seed(phrase, "")?);
        let keys = birth_from_master(
            initial.profile,
            &master,
            derive_context(initial.global_id, initial.namespace, initial.wallet_id),
        )?;
        let same = |record: &AuthorityRecord| {
            record.primary_key == hex::encode(&keys.primary_key)
                && record.rescue_key == hex::encode(keys.rescue_key)
        };
        let first =
            keys.primary_key == initial.primary_key && keys.rescue_key == initial.rescue_key;
        let current = identity.current.as_ref();
        let candidate = identity.candidate.as_ref().map(|candidate| &candidate.authority);
        let matched = if current.is_some_and(same) {
            RestoredAs::Current
        } else if candidate.is_some_and(same) {
            RestoredAs::Candidate
        } else if first && current.is_some() {
            anyhow::bail!(
                "these words derive the wallet's first keys, and the identity file names other \
                 keys as the current ones. The wallet does not obey the first keys any more; \
                 they are not restored. Use the words of the current keys"
            )
        } else if first {
            RestoredAs::Initial
        } else {
            anyhow::bail!(
                "these words derive neither the first keys of this wallet, nor the current keys \
                 of the identity file, nor those of a change recorded in it. Use the identity \
                 file that names the keys of these words"
            )
        };
        Ok(Self { address: identity.address, matched, initial, keys, master })
    }

    /// Store both keys, or the one that `only` names, under the names the signing
    /// commands look for. A record that is already there is checked and left as it is.
    pub(super) async fn store(
        &self,
        vault: &SecretVault,
        only: Option<OnlyKey>,
    ) -> anyhow::Result<()> {
        store_keys(vault, &self.initial, &self.keys, &self.master, &self.address, only).await
    }

    fn note(&self) -> &'static str {
        match self.matched {
            RestoredAs::Initial => "restored the wallet's first keys",
            RestoredAs::Current => "restored the current keys of the identity file",
            RestoredAs::Candidate => {
                "restored the keys of a change that is recorded in the identity file and not \
                 proven installed yet. Keep the earlier keys and words until it is"
            }
        }
    }
}

/// Make the two keys a migration will install: 24 new words in a new private file, both
/// keys in this machine's vault beside the present ones, and a public file with the two
/// public keys. The words are saved before the first key is stored.
pub(super) async fn create_successor(
    identity_path: &Path,
    backup_path: &Path,
    output_path: &Path,
    vault_url: &str,
) -> anyhow::Result<Successor> {
    let identity = read_identity(identity_path)?;
    let initial = identity.birth()?;
    // The vault is the one that holds the wallet's present keys; the two files are new.
    let (output_path, backup_path) = enrollment_paths(output_path, backup_path, vault_url)?;
    // Opening a vault creates its file. A path that names no vault is a mistake, and no
    // vault is made there.
    let (vault_file, _) = SecretVaultBuilder::file_persistence_paths(vault_url)?
        .context("new keys are made in a vault in a local file")?;
    ensure!(
        vault_file.symlink_metadata().is_ok_and(|meta| meta.is_file()),
        "there is no vault at {}. New keys are made in the vault that holds the wallet's rescue \
         key; nothing was written",
        vault_file.display()
    );
    let vault = SecretVaultBuilder::from_url(vault_url).await.map_err(|_| {
        anyhow::anyhow!("cannot open the vault: wrong password, damaged file, or in use")
    })?;
    // The migration is signed where the rescue key is, and both new keys must be there.
    let rescue = match &identity.current {
        Some(current) => fixed_hex::<32>(&current.rescue_key, "rescue key")?,
        None => initial.rescue_key,
    };
    let rescue_id = key_id(&identity.address, Role::Rescue, &rescue, &initial.rescue_key);
    ensure!(
        vault.exists(&rescue_id).await?,
        "this vault does not hold the wallet's current rescue key. New keys are made on the \
         machine that signs the migration; nothing was written"
    );
    let words = Zeroizing::new(tos_native_mnemonic::generate(24)?);
    let phrase = Zeroizing::new(words.join(" "));
    let master = Zeroizing::new(tos_native_mnemonic::private_seed(&phrase, "")?);
    let keys = birth_from_master(
        initial.profile,
        &master,
        derive_context(initial.global_id, initial.namespace, initial.wallet_id),
    )?;
    super::wallet_pq_cmd::save_new_backup(&backup_path, &phrase)?;
    // From here on a failure leaves something behind, and says what.
    store_keys(&vault, &initial, &keys, &master, &identity.address, None).await.with_context(
        || {
            format!(
                "the new words are in {}, but their keys are not both in the vault. Destroy \
                 that file and start again with new file names",
                backup_path.display()
            )
        },
    )?;
    write_successor(&output_path, &identity.address, &keys).with_context(|| {
        format!(
            "the new words are in {} and both keys are in the vault, but the public file was \
             not written. Destroy the words file and start again with new file names; the \
             unused keys in the vault do no harm",
            backup_path.display()
        )
    })
}

fn write_successor(path: &Path, address: &str, keys: &Birth) -> anyhow::Result<Successor> {
    let successor = Successor {
        schema: SUCCESSOR_SCHEMA.to_owned(),
        address: address.to_owned(),
        primary_key: hex::encode(&keys.primary_key),
        rescue_key: hex::encode(keys.rescue_key),
    };
    let directory =
        path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(temporary.as_file_mut(), &successor)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist_noclobber(path)?;
    secrets_vault::private_file::sync_entry(path)?;
    Ok(successor)
}

/// New keys of a wallet from a fixed test master key: its vault records and its public file.
#[cfg(all(test, feature = "owner-order-tests"))]
pub(super) async fn successor_fixture(
    vault_url: &str,
    identity_path: &Path,
    output_path: &Path,
    master: [u8; 32],
) -> anyhow::Result<Successor> {
    let identity = read_identity(identity_path)?;
    let initial = identity.birth()?;
    let keys = birth_from_master(
        initial.profile,
        &master,
        derive_context(initial.global_id, initial.namespace, initial.wallet_id),
    )?;
    let vault = SecretVaultBuilder::from_url(vault_url).await?;
    store_keys(&vault, &initial, &keys, &master, &identity.address, None).await?;
    write_successor(output_path, &identity.address, &keys)
}

/// Enroll a wallet from a fixed test master key: its identity file and its vault records.
#[cfg(all(test, feature = "owner-order-tests"))]
pub(super) async fn enroll_fixture(
    vault_url: &str,
    identity_path: &Path,
    profile: Profile,
    network: (i32, [u8; 32]),
    pools: Vec<PoolRecord>,
) -> anyhow::Result<()> {
    enroll_master_fixture(vault_url, identity_path, profile, network, pools, [0x5a; 32]).await
}

/// The same from the master key of chosen words.
#[cfg(all(test, feature = "owner-order-tests"))]
pub(super) async fn enroll_master_fixture(
    vault_url: &str,
    identity_path: &Path,
    profile: Profile,
    (global_id, network): (i32, [u8; 32]),
    pools: Vec<PoolRecord>,
    master: [u8; 32],
) -> anyhow::Result<()> {
    let birth = birth_from_master(profile, &master, derive_context(global_id, network, 7))?;
    let identity = Identity {
        schema: identity_schema(profile).to_owned(),
        name: "owner".to_owned(),
        address: identity_address(&birth)?,
        global_id,
        namespace: hex::encode(network),
        wallet_id: birth.wallet_id,
        primary_key: hex::encode(&birth.primary_key),
        rescue_key: hex::encode(birth.rescue_key),
        pools,
        current: None,
        candidate: None,
    };
    let vault = SecretVaultBuilder::from_url(vault_url).await?;
    store_roles(&vault, &birth, &master, &identity.address, None).await?;
    write_identity(identity_path, &identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[allow(clippy::await_holding_lock, reason = "the guard covers the Vault drop and reopen")]
    async fn enrollment_reserves_new_vault_before_outputs_or_keys() {
        #[cfg(unix)]
        let _guard = super::super::utils::test_vault::process_test_guard();
        let scratch = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let path = scratch.path().join("Wallet.json");
        let url = format!("file://{}?master_key={}", path.display(), "ab".repeat(32));
        let identity = scratch.path().join("identity.json");
        let backup = scratch.path().join("backup.txt");
        let (vault, _, _) = open_enrollment_vault(&identity, &backup, &url).await.unwrap();
        assert!(path.is_file(), "the vault must occupy its path before enrollment can write");
        assert!(!identity.exists() && !backup.exists());
        assert!(
            SecretVaultBuilder::from_url(&url).await.is_err(),
            "reservation must keep the writer lock"
        );
        let snapshot = std::fs::read(&path).unwrap();
        drop(vault);
        let (_vault, _, _) = open_enrollment_vault(&identity, &backup, &url).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), snapshot);
    }

    #[test]
    fn mldsa87_rescue_payment_requires_its_own_budget() {
        use chain_block::GasLimitsPrices;
        for (credit, limit, error) in [
            (20_000, 2_000_000, Some("gas credit")),
            (25_499, 2_000_000, Some("gas credit")),
            (25_500, 30_499, Some("paid gas limit")),
            (25_500, 30_500, None),
        ] {
            let gas =
                GasLimitsPrices { gas_credit: credit, gas_limit: limit, ..Default::default() }
                    .serialize()
                    .unwrap();
            // The first wallet version has the same rescue budget.
            for profile in [Profile::MlDsa87, Profile::MlDsa44] {
                let outcome = check_payment_gas(&gas, profile, PaymentRole::Rescue);
                if let Some(expected) = error {
                    assert!(outcome.unwrap_err().to_string().contains(expected));
                } else {
                    outcome.unwrap();
                }
            }
        }
    }

    #[test]
    fn a_rescue_payment_does_not_ask_for_the_auth_policy() {
        assert_eq!(send_config_params(false, false), [8, 18, 19, 21, 25, 48]);
        assert_eq!(send_config_params(false, true), [8, 18, 19, 21, 25, 48, 24]);
        assert_eq!(send_config_params(true, false), [8, 18, 19, 21, 25]);
        assert_eq!(send_config_params(true, true), [8, 18, 19, 21, 25, 24]);
    }

    #[test]
    fn v17_rescue_uses_current_rescue_only_authority() {
        check_rescue_only_state(Profile::MlDsa87, 2592);
        check_rescue_only_state(Profile::MlDsa65, 1952);
    }

    fn check_rescue_only_state(profile: Profile, key_bytes: usize) {
        use chain_block::{BuilderData, IBitstring};

        let birth = Birth {
            profile,
            global_id: -17,
            namespace: [13; 32],
            wallet_id: 5,
            primary_key: vec![2; key_bytes],
            rescue_key: [3; 32],
        };
        let birth_authority = birth.build().unwrap().data().unwrap().reference(0).unwrap();
        let mut authority = BuilderData::new();
        authority.append_u8(profile.state_version()).unwrap();
        authority.append_u32(birth.global_id as u32).unwrap();
        authority.append_raw(&birth.namespace, 256).unwrap();
        authority.append_u8(profile.suite()).unwrap();
        authority.checked_append_reference(birth_authority.reference(0).unwrap()).unwrap();
        authority.append_raw(&birth.rescue_key, 256).unwrap();
        authority.append_u8(2).unwrap();
        let authority = authority.into_cell().unwrap();
        let mut data = BuilderData::new();
        data.append_u8(profile.state_version()).unwrap();
        data.append_u32(1).unwrap();
        data.append_u32(birth.wallet_id).unwrap();
        data.append_u16(0).unwrap();
        data.append_u64(9).unwrap();
        data.append_u64(6).unwrap();
        data.append_u64(7).unwrap();
        data.checked_append_reference(authority.clone()).unwrap();
        let data = data.into_cell().unwrap();

        assert!(
            payment_state(data.clone(), &birth, &birth_authority, PaymentRole::Primary).is_err()
        );
        let (epoch, nonce, current) =
            payment_state(data, &birth, &birth_authority, PaymentRole::Rescue).unwrap();
        assert_eq!((epoch, nonce), (9, 7));
        assert_eq!(current.repr_hash(), authority.repr_hash());
        assert_ne!(current.repr_hash(), birth_authority.repr_hash());
    }

    #[test]
    fn mldsa87_payment_requires_credit_and_paid_gas_independently() {
        use chain_block::GasLimitsPrices;
        for (credit, limit, ready) in [
            (31_999, 2_000_000, false),
            (32_000, 32_000, false),
            (32_000, 33_999, false),
            (32_000, 34_000, true),
        ] {
            let gas =
                GasLimitsPrices { gas_credit: credit, gas_limit: limit, ..Default::default() }
                    .serialize()
                    .unwrap();
            assert_eq!(
                check_payment_gas(&gas, Profile::MlDsa87, PaymentRole::Primary).is_ok(),
                ready
            );
        }
    }

    #[test]
    fn mldsa65_payment_requires_credit_and_paid_gas_independently() {
        use chain_block::GasLimitsPrices;
        for (role, exact_credit, exact_limit) in
            [(PaymentRole::Primary, 26_000, 29_000), (PaymentRole::Rescue, 25_500, 30_500)]
        {
            for (credit, limit, error) in [
                (exact_credit - 1, 2_000_000, Some("gas credit")),
                (exact_credit, exact_limit - 1, Some("paid gas limit")),
                (exact_credit, exact_limit, None),
            ] {
                let gas =
                    GasLimitsPrices { gas_credit: credit, gas_limit: limit, ..Default::default() }
                        .serialize()
                        .unwrap();
                let outcome = check_payment_gas(&gas, Profile::MlDsa65, role);
                if let Some(expected) = error {
                    assert!(outcome.unwrap_err().to_string().contains(expected));
                } else {
                    outcome.unwrap();
                }
            }
        }
    }

    #[test]
    fn mldsa65_identity_cannot_be_relabelled_as_an_older_profile() {
        use clap::ValueEnum;

        let algorithm = QuantumAlgorithm::from_str("mldsa65", false).unwrap();
        let profile = Profile::from(algorithm);
        assert_eq!(profile, Profile::MlDsa65);
        assert!(QuantumAlgorithm::from_str("mldsa56", false).is_err());

        let context = derive_context(-17, [13; 32], 5);
        let birth = birth_from_master(profile, &[0x58; 32], context).unwrap();
        let mut identity = Identity {
            schema: SCHEMA_V3.to_owned(),
            name: "quantum-test".to_owned(),
            address: identity_address(&birth).unwrap(),
            global_id: birth.global_id,
            namespace: hex::encode(birth.namespace),
            wallet_id: birth.wallet_id,
            primary_key: hex::encode(&birth.primary_key),
            rescue_key: hex::encode(birth.rescue_key),
            pools: Vec::new(),
            current: None,
            candidate: None,
        };
        assert_eq!(identity.birth().unwrap().profile, profile);
        for schema in [SCHEMA_V1, SCHEMA_V2] {
            identity.schema = schema.to_owned();
            assert!(identity.birth().is_err());
        }
        identity.schema = SCHEMA_V3.to_owned();
        identity.wallet_id += 1;
        assert!(identity.birth().is_err());
    }

    #[test]
    fn enrollment_refuses_canonical_aliases_of_a_new_file_vault() {
        let scratch = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let identity = scratch.path().join("identity.json");
        let backup = scratch.path().join("backup.txt");
        for path in [&identity, &backup] {
            let url = format!(
                "file://{}/./{}?master_key=unused",
                scratch.path().display(),
                path.file_name().unwrap().display()
            );
            let error = enrollment_paths(&identity, &backup, &url).unwrap_err();
            assert!(error.to_string().contains("separate from the file vault"));
            assert!(!identity.exists() && !backup.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn fresh_vault_path_preflight_creates_private_directories() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::tempdir().unwrap();
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let parent = scratch.path().join("nested");
        let url = format!("file://{}/vault?master_key=unused", parent.display());
        enrollment_paths(
            &scratch.path().join("identity.json"),
            &scratch.path().join("backup.txt"),
            &url,
        )
        .unwrap();
        assert_eq!(parent.metadata().unwrap().permissions().mode() & 0o077, 0);
    }

    #[test]
    fn payment_requires_full_fees_in_addition_to_amount() {
        assert!(require_payment_balance(1_099, 1_000, 100).is_err());
        assert!(require_payment_balance(1_100, 1_000, 100).is_ok());
    }

    #[test]
    fn a_failed_backup_does_not_publish_a_receiving_address() {
        let scratch = tempfile::tempdir().unwrap();
        let backup_path = scratch.path().join("existing-backup.txt");
        let identity_path = scratch.path().join("wallet-identity.json");
        std::fs::write(&backup_path, b"original file").unwrap();
        let identity = Identity {
            schema: SCHEMA_V1.into(),
            name: "fixture".into(),
            address: "0:fixture".into(),
            global_id: 42,
            namespace: String::new(),
            wallet_id: 7,
            primary_key: String::new(),
            rescue_key: String::new(),
            pools: Vec::new(),
            current: None,
            candidate: None,
        };
        assert!(save_enrollment(&identity_path, &backup_path, &identity, "fixture").is_err());
        assert!(!identity_path.exists(), "receiving address published without a backup");
        assert_eq!(std::fs::read(&backup_path).unwrap(), b"original file");
    }

    #[test]
    fn payment_requires_time_left_before_signing() {
        assert_eq!(payment_deadline(1_000, 1_119).unwrap(), 1_120);
        assert!(payment_deadline(1_000, 1_120).is_err(), "expired payment was prepared");
    }

    #[test]
    fn native_zerostate_anchor_binds_canonical_rpc_pin() {
        let root_hash = "12".repeat(32);
        let file_hash = "34".repeat(32);
        let anchor = Some((root_hash.as_str(), file_hash.as_str()));
        let mut pin = RelayNetworkDomainPin {
            network_id: "isolated".into(),
            global_id: 42,
            workchain_id: 0,
            zero_state_root_hash: format!("sha256:{root_hash}"),
            zero_state_file_hash: format!("sha256:{file_hash}"),
        };
        bind_submission_pin(&pin, anchor, 42).expect("same zerostate must bind");
        pin.zero_state_file_hash = format!("sha256:{}", "56".repeat(32));
        assert!(bind_submission_pin(&pin, anchor, 42).is_err());
    }
}
