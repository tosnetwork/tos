// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The daily key of an owner wallet, carried to the signing machine in a file.
//!
//! Both keys of a wallet follow from one set of 24 words, so a machine that is given the
//! words can make the rescue key as well. The signing machine is therefore given neither
//! the words nor a vault that held them: the machine that made the keys writes the daily
//! key alone into a transfer file, sealed under a passphrase, and the signing machine
//! stores it from that file.
//!
//! The file is JSON. Its fields name the wallet, the network, the role, whether the key is
//! the wallet's first daily key or a later one, and the public key, in clear text. The
//! sealed part holds the SHA-256 of all those fields followed by the seed, encrypted with
//! AES-256-GCM under a key that Argon2id derives from the passphrase and the file's salt.
//! A field that was changed no longer has the hash inside the sealed part, and a sealed
//! part that was changed, or a wrong passphrase, does not open.
//!
//! Neither command reads the network, and neither takes or writes the 24 words.

use super::super::wallet_self_pay_cmd::{
    Identity, SUCCESSOR_SCHEMA, Successor, key_id, primary_role, read_identity, unused_output,
};
use super::{place, plain, read_json, signing_keys};
use anyhow::{Context, bail, ensure};
use common::password::{DERIVED_KEY_BYTES, DERIVED_KEY_COST, DERIVED_KEY_SALT_BYTES, derive_key};
use contracts::wallet_self_pay::{Birth, PaymentRole, key_fingerprint};
use secrets_vault::{
    crypto::{aes_gcm, key_material::KeyMaterial, prng::Prng, prng_chacha20::PrngChacha20},
    memory::protected_memory::ProtectedMemory,
    private_file::write_private_new_atomic,
    secret_input::{SecretSource, read_secret_exact},
    types::secret_id::SecretId,
    vault::SecretVault,
    vault_builder::SecretVaultBuilder,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use wallet_pq_signer::{Role, Signer, vault};
use zeroize::Zeroizing;

pub(super) const TRANSFER_SCHEMA: &str = "tos-owner-daily-key-transfer-v1";
/// The seed of a daily key of every supported algorithm.
const SEED_BYTES: usize = 32;
const BINDING_BYTES: usize = 32;
/// The sealed part: a nonce of 12 bytes, the hash of the fields, the seed, a tag of 16.
const SEALED_BYTES: usize = 12 + BINDING_BYTES + SEED_BYTES + 16;
pub(super) const MIN_PASSPHRASE_BYTES: usize = 12;
const MAX_PASSPHRASE_BYTES: usize = 1024;
const UNTOUCHED: &str = "nothing was written";
const FIRST: &str = "first";
const LATER: &str = "later";

pub(super) const NOT_OPENED: &str = "the transfer file does not open: the passphrase is wrong, or \
                                     the file was changed after it was written; nothing was written";
pub(super) const FIELDS_CHANGED: &str = "a field of the transfer file was changed after it was \
                                         written; nothing was written";
pub(super) const RESCUE_NEVER: &str = "the rescue key is never written to a transfer file";
pub(super) const KEY_REMAINS: &str = "The daily key REMAINS in this machine's vault: whoever gets \
                                      this vault can still sign with it. Give \
                                      --remove-from-vault to take it out.";

#[derive(Clone, clap::Args)]
pub(super) struct ExportDailyKeyCmd {
    /// The wallet's identity file.
    #[arg(long)]
    pub(super) quantum_identity: PathBuf,
    /// The public file that `new-keys` wrote: export the new daily key it names, in place
    /// of the daily key that the identity file names as the current one.
    #[arg(long)]
    pub(super) successor: Option<PathBuf>,
    /// New private file for the sealed daily key.
    #[arg(long)]
    pub(super) output: PathBuf,
    /// Take the daily key out of this machine's vault once the file is written and has
    /// been read back and opened. Without it the key stays in this vault as well.
    #[arg(long)]
    pub(super) remove_from_vault: bool,
}

#[derive(Clone, clap::Args)]
pub(super) struct ImportDailyKeyCmd {
    /// The wallet's identity file, from a trusted copy.
    #[arg(long)]
    pub(super) quantum_identity: PathBuf,
    /// The file that `export-daily-key` wrote.
    #[arg(long)]
    pub(super) transfer_file: PathBuf,
    /// The public file that `new-keys` wrote, when the identity file does not name the
    /// new daily key yet.
    #[arg(long)]
    pub(super) successor: Option<PathBuf>,
}

/// The transfer file. Every field but `sealed` is hashed into the sealed part.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TransferFile {
    pub(super) schema: String,
    /// The wallet's address.
    pub(super) wallet: String,
    pub(super) global_id: i32,
    /// The network's AUTH namespace, in hex.
    pub(super) namespace: String,
    pub(super) wallet_id: u32,
    /// The algorithm tag of the daily role, as the vault records it.
    pub(super) role: String,
    /// `first` for the daily key the wallet was created with, `later` for one that a
    /// migration installs.
    pub(super) generation: String,
    pub(super) public_key: String,
    pub(super) kdf: String,
    pub(super) salt: String,
    pub(super) sealed: String,
}

impl TransferFile {
    /// The hash that binds the clear fields to the sealed part. Every field is written
    /// with its length, so no two sets of fields give the same bytes.
    pub(super) fn binding(&self) -> [u8; BINDING_BYTES] {
        let mut hash = Sha256::new();
        let global_id = self.global_id.to_be_bytes();
        let wallet_id = self.wallet_id.to_be_bytes();
        for field in [
            self.schema.as_bytes(),
            self.wallet.as_bytes(),
            global_id.as_slice(),
            self.namespace.as_bytes(),
            wallet_id.as_slice(),
            self.role.as_bytes(),
            self.generation.as_bytes(),
            self.public_key.as_bytes(),
            self.kdf.as_bytes(),
            self.salt.as_bytes(),
        ] {
            hash.update(u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
            hash.update(field);
        }
        hash.finalize().into()
    }

    /// The daily role that the file names. The rescue role and unknown names are refused.
    fn daily_role(&self) -> anyhow::Result<Role> {
        ensure!(
            self.role != vault::role_tag(Role::Rescue),
            "the transfer file names the rescue key. A signing machine never takes the rescue \
             key; nothing was written"
        );
        [Role::Primary, Role::Primary65, Role::Primary87]
            .into_iter()
            .find(|role| vault::role_tag(*role) == self.role)
            .context("the transfer file names an unknown key role; nothing was written")
    }

    /// The form of the file, before any passphrase is asked for.
    fn check_form(&self) -> anyhow::Result<(Role, [u8; DERIVED_KEY_SALT_BYTES], Vec<u8>)> {
        ensure!(
            self.schema == TRANSFER_SCHEMA,
            "unsupported format of the transfer file; nothing was written"
        );
        ensure!(
            self.kdf == DERIVED_KEY_COST,
            "unsupported key derivation in the transfer file; nothing was written"
        );
        let role = self.daily_role()?;
        ensure!(
            self.generation == FIRST || self.generation == LATER,
            "the transfer file names an unknown key generation; nothing was written"
        );
        let mut salt = [0; DERIVED_KEY_SALT_BYTES];
        hex::decode_to_slice(&self.salt, &mut salt).map_err(|_| {
            anyhow::anyhow!("the salt of the transfer file is malformed; {UNTOUCHED}")
        })?;
        ensure!(
            self.sealed.len() == SEALED_BYTES.saturating_mul(2),
            "the sealed part of the transfer file has a wrong length; nothing was written"
        );
        let sealed = hex::decode(&self.sealed).map_err(|_| {
            anyhow::anyhow!("the sealed part of the transfer file is malformed; {UNTOUCHED}")
        })?;
        ensure!(
            self.public_key.len() == role.public_key_bytes().saturating_mul(2),
            "the public key of the transfer file has a wrong length; nothing was written"
        );
        Ok((role, salt, sealed))
    }
}

async fn sealing_key(
    passphrase: &[u8],
    salt: &[u8; DERIVED_KEY_SALT_BYTES],
) -> anyhow::Result<KeyMaterial> {
    let mut key = Zeroizing::new([0; DERIVED_KEY_BYTES]);
    derive_key(passphrase, salt, &mut key)?;
    KeyMaterial::new_symmetric_key(ProtectedMemory::from_slice(key.as_slice()).await?).await
}

/// Seal the seed of a daily key under a passphrase, with the fields that describe it.
pub(super) async fn seal(
    mut file: TransferFile,
    role: Role,
    seed: &ProtectedMemory,
    passphrase: &[u8],
) -> anyhow::Result<TransferFile> {
    ensure!(role != Role::Rescue, RESCUE_NEVER);
    let mut salt = [0; DERIVED_KEY_SALT_BYTES];
    PrngChacha20 {}.fill_random(&mut salt).await?;
    file.schema = TRANSFER_SCHEMA.to_owned();
    file.role = vault::role_tag(role).to_owned();
    file.kdf = DERIVED_KEY_COST.to_owned();
    file.salt = hex::encode(salt);
    let mut plain_text = Zeroizing::new(Vec::with_capacity(BINDING_BYTES + SEED_BYTES));
    plain_text.extend_from_slice(&file.binding());
    {
        let seed = seed.lock().await?;
        ensure!(seed.len() == SEED_BYTES, "the daily key's record has an unexpected size");
        plain_text.extend_from_slice(&seed);
    }
    let key = sealing_key(passphrase, &salt).await?;
    let sealed = aes_gcm::encrypt(&key, &plain_text, &PrngChacha20 {})
        .await
        .map_err(|_| anyhow::anyhow!("the daily key could not be sealed; nothing was written"))?;
    ensure!(sealed.len() == SEALED_BYTES, "the sealed daily key has an unexpected size");
    file.sealed = hex::encode(sealed);
    Ok(file)
}

/// Open a transfer file with its passphrase: the role it names and the seed. The clear
/// fields are those the file was sealed with, or this fails.
pub(super) async fn open(
    file: &TransferFile,
    passphrase: &[u8],
) -> anyhow::Result<(Role, Zeroizing<[u8; SEED_BYTES]>)> {
    let (role, salt, sealed) = file.check_form()?;
    let key = sealing_key(passphrase, &salt).await?;
    let opened = aes_gcm::decrypt(&key, &sealed).await.map_err(|_| anyhow::anyhow!(NOT_OPENED))?;
    let opened = opened.lock().await?;
    let (binding, secret) = opened
        .split_at_checked(BINDING_BYTES)
        .context("the sealed part of the transfer file is too short")?;
    ensure!(binding == file.binding().as_slice(), FIELDS_CHANGED);
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    ensure!(secret.len() == SEED_BYTES, "the sealed part of the transfer file has a wrong size");
    seed.copy_from_slice(secret);
    Ok((role, seed))
}

/// Whether `seed` is the seed of `key` in this role. A copy is used and wiped.
fn seed_gives_key(role: Role, seed: &[u8; SEED_BYTES], key: &[u8]) -> bool {
    let mut copy = Zeroizing::new(*seed);
    Signer::import_and_wipe(role, copy.as_mut_slice())
        .is_ok_and(|signer| signer.public_key() == key)
}

/// A passphrase typed at the terminal without echo. No option replaces the terminal.
pub(super) fn passphrase_at_terminal(prompt: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    read_secret_exact(&SecretSource::Prompt(prompt.to_owned()))
        .map_err(|_| anyhow::anyhow!("the passphrase needs a person at a terminal"))
}

fn new_passphrase(
    ask: &impl Fn(&str) -> anyhow::Result<Zeroizing<Vec<u8>>>,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let first = ask("Passphrase for the transfer file (hidden): ")?;
    ensure!(
        first.len() >= MIN_PASSPHRASE_BYTES,
        "the passphrase must have at least {MIN_PASSPHRASE_BYTES} bytes; nothing was written"
    );
    ensure!(
        first.len() <= MAX_PASSPHRASE_BYTES,
        "the passphrase must have at most {MAX_PASSPHRASE_BYTES} bytes; nothing was written"
    );
    let second = ask("The same passphrase again (hidden): ")?;
    ensure!(first == second, "the two passphrases differ; nothing was written");
    Ok(first)
}

fn read_successor(path: &Path, address: &str) -> anyhow::Result<Successor> {
    let successor: Successor = read_json(path)?;
    ensure!(successor.schema == SUCCESSOR_SCHEMA, "unsupported format of the new keys");
    ensure!(successor.address == address, "the new keys are those of another wallet");
    Ok(successor)
}

fn key_bytes(text: &str, role: Role, name: &str) -> anyhow::Result<Vec<u8>> {
    let key = hex::decode(text).map_err(|_| anyhow::anyhow!("{name} is not valid hex"))?;
    ensure!(key.len() == role.public_key_bytes(), "{name} has a wrong length");
    Ok(key)
}

/// Where a daily key is named.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NamedAs {
    /// The daily key the wallet obeys, as far as the identity file knows.
    Current,
    /// The daily key of a change that is recorded in the identity file and not proven.
    Candidate,
    /// The daily key of the public file that `new-keys` wrote.
    Successor,
}

/// The daily keys of a wallet that its files name, and its rescue keys.
struct Authorities {
    address: String,
    initial: Birth,
    role: Role,
    /// The current one first.
    daily: Vec<(NamedAs, Vec<u8>)>,
    rescue: Vec<Vec<u8>>,
}

impl Authorities {
    fn read(identity_path: &Path, successor: Option<&Path>) -> anyhow::Result<Self> {
        let identity: Identity = read_identity(identity_path)
            .map_err(|error| identity_error(&error))
            .context("cannot read the identity file")?;
        let initial = identity.birth()?;
        let role = primary_role(initial.profile);
        let mut daily = Vec::new();
        let mut rescue = vec![initial.rescue_key.to_vec()];
        match &identity.current {
            Some(current) => {
                daily.push((
                    NamedAs::Current,
                    key_bytes(&current.primary_key, role, "the current daily key")?,
                ));
                rescue.push(key_bytes(
                    &current.rescue_key,
                    Role::Rescue,
                    "the current rescue key",
                )?);
            }
            None => daily.push((NamedAs::Current, initial.primary_key.clone())),
        }
        if let Some(candidate) = &identity.candidate {
            let authority = &candidate.authority;
            daily.push((
                NamedAs::Candidate,
                key_bytes(&authority.primary_key, role, "the recorded daily key")?,
            ));
            rescue.push(key_bytes(&authority.rescue_key, Role::Rescue, "the recorded rescue key")?);
        }
        if let Some(path) = successor {
            let successor = read_successor(path, &identity.address)?;
            daily.push((
                NamedAs::Successor,
                key_bytes(&successor.primary_key, role, "the new daily key")?,
            ));
            rescue.push(key_bytes(&successor.rescue_key, Role::Rescue, "the new rescue key")?);
        }
        Ok(Self { address: identity.address, initial, role, daily, rescue })
    }

    fn daily_id(&self, key: &[u8]) -> SecretId {
        key_id(&self.address, self.role, key, &self.initial.primary_key)
    }

    fn generation(&self, key: &[u8]) -> &'static str {
        if key == self.initial.primary_key.as_slice() { FIRST } else { LATER }
    }

    /// Where the files name this daily key: the first place of current, recorded, new.
    fn named(&self, key: &[u8]) -> Option<NamedAs> {
        self.daily.iter().find(|(_, named)| named == key).map(|(named, _)| *named)
    }
}

/// An identity file that does not parse is reported by place: a file named by mistake
/// may hold a secret, and the parser's message can quote it.
fn identity_error(error: &anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<serde_json::Error>() {
        Some(error) => anyhow::anyhow!("{}", place(error)),
        None => anyhow::anyhow!("{}", plain(&format!("{error:#}"))),
    }
}

/// The vault of this machine, which must be there already. The address holds the vault's
/// password, so no message repeats any part of it.
pub(super) async fn existing_vault(vault_url: &str) -> anyhow::Result<std::sync::Arc<SecretVault>> {
    let (vault_file, _) = SecretVaultBuilder::file_persistence_paths(vault_url)
        .map_err(|_| anyhow::anyhow!("VAULT_URL is not a valid vault address"))?
        .context("the daily key is exported from a vault in a local file")?;
    ensure!(
        vault_file.symlink_metadata().is_ok_and(|meta| meta.is_file()),
        "there is no vault at {}; nothing was written",
        plain(&vault_file.display().to_string())
    );
    open_vault(vault_url).await
}

async fn open_vault(vault_url: &str) -> anyhow::Result<std::sync::Arc<SecretVault>> {
    SecretVaultBuilder::from_url(vault_url).await.map_err(|_| {
        anyhow::anyhow!(
            "cannot open the vault: wrong password, damaged file, or in use; nothing was written"
        )
    })
}

/// What an export did.
#[derive(Debug)]
pub(super) struct Exported {
    pub(super) address: String,
    pub(super) fingerprint: String,
    pub(super) named: NamedAs,
    pub(super) removed: bool,
    pub(super) output: PathBuf,
}

/// Write the daily key of a wallet from this machine's vault into a new transfer file,
/// read the file back and open it, and only then, if asked, take the key out of the vault.
pub(super) async fn export_daily_key(
    cmd: &ExportDailyKeyCmd,
    vault_url: &str,
    ask: impl Fn(&str) -> anyhow::Result<Zeroizing<Vec<u8>>>,
) -> anyhow::Result<Exported> {
    export_from(cmd, vault_url, existing_vault(vault_url), ask, |_| ()).await
}

/// The export, from the vault that `vault` gives once the files have been read. `written`
/// is told the path of the transfer file when the file exists and before it is read back;
/// the command does nothing there. The two parameters are the places where a test lets
/// the vault or the disk fail.
pub(super) async fn export_from(
    cmd: &ExportDailyKeyCmd,
    vault_url: &str,
    vault: impl std::future::Future<Output = anyhow::Result<std::sync::Arc<SecretVault>>>,
    ask: impl Fn(&str) -> anyhow::Result<Zeroizing<Vec<u8>>>,
    written: impl FnOnce(&Path),
) -> anyhow::Result<Exported> {
    let wallet = Authorities::read(&cmd.quantum_identity, cmd.successor.as_deref())?;
    let wanted = if cmd.successor.is_some() { NamedAs::Successor } else { NamedAs::Current };
    let key = wallet
        .daily
        .iter()
        .find(|(named, _)| *named == wanted)
        .map(|(_, key)| key.clone())
        .context("the files name no daily key to export")?;
    // The new daily key may be named by the identity file as well, once a migration to it
    // was signed here or proven.
    let named = wallet.named(&key).unwrap_or(wanted);
    ensure!(
        !(cmd.remove_from_vault && named == NamedAs::Successor),
        "the identity file does not name the new daily key yet: no migration to it was signed \
         on this machine, and `sign` needs both new keys in this vault for that. Export without \
         --remove-from-vault now, and with it after the migration is confirmed; nothing was \
         written"
    );
    let output = unused_output(&cmd.output)?;
    if let Some((vault_file, lock)) = SecretVaultBuilder::file_persistence_paths(vault_url)
        .map_err(|_| anyhow::anyhow!("VAULT_URL is not a valid vault address"))?
    {
        ensure!(
            output != vault_file && output != lock,
            "the transfer file must be separate from the vault and its lock"
        );
    }
    let store = vault.await?;
    let id = wallet.daily_id(&key);
    ensure!(
        store.exists(&id).await?,
        "this machine's vault does not hold the daily key to export; nothing was written"
    );
    let seed = vault::export_daily_seed(&store, &id, wallet.role, &key).await.map_err(|_| {
        anyhow::anyhow!(
            "the vault's record of the daily key is not the key that the files name; nothing \
             was written"
        )
    })?;
    let passphrase = new_passphrase(&ask)?;
    let description = TransferFile {
        schema: String::new(),
        wallet: wallet.address.clone(),
        global_id: wallet.initial.global_id,
        namespace: hex::encode(wallet.initial.namespace),
        wallet_id: wallet.initial.wallet_id,
        role: String::new(),
        generation: wallet.generation(&key).to_owned(),
        public_key: hex::encode(&key),
        kdf: String::new(),
        salt: String::new(),
        sealed: String::new(),
    };
    let file = seal(description, wallet.role, &seed, &passphrase).await?;
    drop(seed);
    let mut text = serde_json::to_vec_pretty(&file)?;
    text.push(b'\n');
    write_private_new_atomic(&output, &text)
        .map_err(|error| anyhow::anyhow!("{}", plain(&format!("{error:#}"))))
        .context("the transfer file was not written, and the vault is unchanged")?;
    written(&output);
    // From here on the file exists. It is proven to open, and to hold the seed of the key
    // it names, before anything leaves the vault.
    let unusable = || {
        format!(
            "the transfer file {} was written and could not be checked. Destroy it; the vault \
             is unchanged",
            plain(&output.display().to_string())
        )
    };
    let read_back: TransferFile = read_json(&output).with_context(unusable)?;
    ensure!(read_back == file, unusable());
    let (role, opened) = open(&read_back, &passphrase).await.with_context(unusable)?;
    ensure!(role == wallet.role && seed_gives_key(role, &opened, &key), unusable());
    drop(opened);
    drop(passphrase);
    if cmd.remove_from_vault {
        let left = || {
            format!(
                "the transfer file {} is written and checked, but the daily key was not taken \
                 out of this vault",
                plain(&output.display().to_string())
            )
        };
        // After a removal that the vault did not confirm, the record may be gone or not.
        let unsure = || {
            format!(
                "the transfer file {} is written and checked, but the removal of the daily key \
                 from this vault was not confirmed. Read the vault with `key ls`",
                plain(&output.display().to_string())
            )
        };
        if let Err(error) = store.delete(&id).await {
            // A vault file may be rewritten without the record before its removal
            // reports an error, so only a record that is still there says "not taken out".
            let still_there = matches!(store.exists(&id).await, Ok(true));
            return Err(error.context(if still_there { left() } else { unsure() }));
        }
        store.flush().await.with_context(unsure)?;
        ensure!(!store.exists(&id).await.with_context(unsure)?, left());
    }
    Ok(Exported {
        address: wallet.address,
        fingerprint: key_fingerprint(&key),
        named,
        removed: cmd.remove_from_vault,
        output,
    })
}

/// What an import did.
#[derive(Debug)]
pub(super) struct Imported {
    pub(super) address: String,
    pub(super) fingerprint: String,
    pub(super) named: NamedAs,
    /// The key was in the vault already and nothing was changed.
    pub(super) already: bool,
}

/// Store the daily key of a transfer file in this machine's vault, when everything the
/// file says is what the identity file says, and nothing otherwise.
pub(super) async fn import_daily_key(
    cmd: &ImportDailyKeyCmd,
    vault_url: &str,
    ask: impl Fn(&str) -> anyhow::Result<Zeroizing<Vec<u8>>>,
) -> anyhow::Result<Imported> {
    let wallet = Authorities::read(&cmd.quantum_identity, cmd.successor.as_deref())?;
    let file: TransferFile = read_json(&cmd.transfer_file)?;
    file.check_form()?;
    let passphrase = ask("Passphrase of the transfer file (hidden): ")?;
    ensure!(passphrase.len() <= MAX_PASSPHRASE_BYTES, NOT_OPENED);
    let (role, mut seed) = open(&file, &passphrase).await?;
    drop(passphrase);
    // The fields are now known to be those the file was sealed with.
    ensure!(
        file.global_id == wallet.initial.global_id
            && file.namespace == hex::encode(wallet.initial.namespace),
        "the transfer file is for another network than the identity file; nothing was written"
    );
    ensure!(
        file.wallet == wallet.address && file.wallet_id == wallet.initial.wallet_id,
        "the transfer file is for another wallet than the identity file; nothing was written"
    );
    ensure!(
        role == wallet.role,
        "the transfer file holds a key of another algorithm than this wallet's daily key; \
         nothing was written"
    );
    let key = key_bytes(&file.public_key, role, "the public key of the transfer file")?;
    let Some(named) = wallet.named(&key) else {
        if key == wallet.initial.primary_key {
            bail!(
                "the transfer file holds the wallet's first daily key, and the identity file \
                 names another daily key as the current one. The wallet does not obey the first \
                 key any more; nothing was written"
            );
        }
        bail!(
            "the transfer file holds another daily key than the identity file names. Use the \
             identity file that names this key, or --successor with the public file of the new \
             keys; nothing was written"
        );
    };
    ensure!(
        file.generation == wallet.generation(&key),
        "the transfer file states another key generation than the identity file gives; nothing \
         was written"
    );
    ensure!(
        seed_gives_key(role, &seed, &key),
        "the sealed key is not the key that the transfer file names; nothing was written"
    );
    let (_, purpose) = signing_keys(wallet.initial.profile, PaymentRole::Primary)?;
    let store = open_vault(vault_url).await?;
    for rescue in &wallet.rescue {
        let id = key_id(&wallet.address, Role::Rescue, rescue, &wallet.initial.rescue_key);
        ensure!(
            !store.exists(&id).await?,
            "this machine's vault holds a rescue key of this wallet. The daily key is imported \
             on the signing machine, which never holds the rescue key; nothing was written"
        );
    }
    let id = wallet.daily_id(&key);
    let already = store.exists(&id).await?;
    let mut signer = if already {
        vault::load_bound(&store, &id, role, &key).await.map_err(|_| {
            anyhow::anyhow!(
                "this machine's vault has another record under the name of this daily key. It \
                 is not replaced; nothing was written"
            )
        })?
    } else {
        vault::import_daily_seed_and_wipe(&store, &id, role, seed.as_mut_slice(), &key)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "the daily key could not be stored in this machine's vault. Read the vault \
                     with `key ls` before trying again"
                )
            })?
    };
    // The signer verifies its own signature with the public key of the identity file
    // before it returns it: the stored key signs for exactly that key.
    let statement: [u8; 32] = Sha256::new()
        .chain_update(b"tos-owner-daily-key-transfer-v1/possession")
        .chain_update(file.binding())
        .finalize()
        .into();
    signer.sign_bound(role, &key, purpose, &statement).map_err(|_| {
        anyhow::anyhow!("the stored daily key did not make a valid signature for its public key")
    })?;
    Ok(Imported { address: wallet.address, fingerprint: key_fingerprint(&key), named, already })
}

/// The lines an export prints. The last one says where the key is now.
pub(super) fn export_lines(exported: &Exported) -> Vec<String> {
    let mut lines = vec![
        format!("wallet {}", plain(&exported.address)),
        format!("daily key (SHA-256) {}", exported.fingerprint),
        format!("transfer file {}", plain(&exported.output.display().to_string())),
    ];
    if exported.named != NamedAs::Current {
        lines.push(
            "This is the daily key of a change that no proof has shown installed yet.".to_owned(),
        );
    }
    lines.push(if exported.removed {
        "The daily key was taken out of this machine's vault. It is now in the transfer file \
         and in the 24 words only."
            .to_owned()
    } else {
        KEY_REMAINS.to_owned()
    });
    lines
}

/// The lines an import prints.
pub(super) fn import_lines(imported: &Imported) -> Vec<String> {
    let mut lines = vec![
        format!("wallet {}", plain(&imported.address)),
        format!("daily key (SHA-256) {}", imported.fingerprint),
    ];
    lines.push(match imported.named {
        NamedAs::Current => "the current daily key of the identity file".to_owned(),
        NamedAs::Candidate => "the daily key of a change that is recorded in the identity file \
                               and not proven installed yet"
            .to_owned(),
        NamedAs::Successor => "the daily key of the new keys file; the identity file does not \
                               name it yet"
            .to_owned(),
    });
    lines.push(if imported.already {
        "This machine's vault held this daily key already; nothing was changed. It signs for \
         the public key above."
            .to_owned()
    } else {
        "The daily key is stored in this machine's vault and signs for the public key above. \
         Destroy the transfer file."
            .to_owned()
    });
    lines
}
