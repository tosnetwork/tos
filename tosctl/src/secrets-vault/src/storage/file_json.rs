/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    crypto::{
        crypto_trait::Crypto, factory::CryptoFactory, key_material::KeyMaterial,
        master_key::MasterKey,
    },
    errors::error::VaultError,
    memory::protected_memory::ProtectedMemory,
    storage::{
        file_json_migrator::migrate_tree_node_v1_to_v2,
        storage_trait::Storage,
        utils::{decrypt, generate_secret_in_memory, hex_string, prepare_to_store},
    },
    types::{
        metadata::Metadata, secret::Secret, secret_id::SecretId, secret_spec::SecretSpec,
        store_mode::StoreMode,
    },
    utils::json,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredSecret {
    #[serde(with = "hex_string")]
    encrypted_data: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
struct SecretNode {
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<StoredSecret>,
    #[serde(skip_serializing_if = "HashMap::is_empty", default)]
    children: HashMap<String, SecretNode>,
}

impl SecretNode {
    fn new() -> Self {
        Self { secret: None, children: HashMap::new() }
    }

    fn insert(&mut self, path_parts: &[String], encrypted_data: Vec<u8>) {
        if path_parts.is_empty() {
            self.secret = Some(StoredSecret { encrypted_data });
            return;
        }

        let key = &path_parts[0];
        let child = self.children.entry(key.clone()).or_default();
        child.insert(&path_parts[1..], encrypted_data);
    }

    fn get(&self, path_parts: &[String]) -> Option<&StoredSecret> {
        if path_parts.is_empty() {
            return self.secret.as_ref();
        }

        let key = &path_parts[0];
        self.children.get(key)?.get(&path_parts[1..])
    }

    fn remove(&mut self, path_parts: &[String]) -> bool {
        if path_parts.is_empty() {
            if self.secret.is_some() {
                self.secret = None;
                return true;
            }
            return false;
        }

        let key = &path_parts[0];
        if let Some(child) = self.children.get_mut(key) {
            let removed = child.remove(&path_parts[1..]);

            if removed && child.secret.is_none() && child.children.is_empty() {
                self.children.remove(key);
            }

            return removed;
        }

        false
    }

    fn exists(&self, path_parts: &[String]) -> bool {
        if path_parts.is_empty() {
            return self.secret.is_some();
        }

        let key = &path_parts[0];
        self.children.get(key).map(|child| child.exists(&path_parts[1..])).unwrap_or(false)
    }

    fn collect_all(
        &self,
        current_path: Vec<String>,
        result: &mut Vec<(Vec<String>, StoredSecret)>,
    ) {
        if let Some(ref secret) = self.secret {
            result.push((current_path.clone(), secret.clone()));
        }

        for (key, child) in &self.children {
            let mut new_path = current_path.clone();
            new_path.push(key.clone());
            child.collect_all(new_path, result);
        }
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct StorageFile {
    version: u32,
    tree: SecretNode,
}

pub struct FileJsonStorage {
    master_key: MasterKey,
    file_path: PathBuf,
    tree: tokio::sync::RwLock<SecretNode>,
    crypto_factory: Box<dyn CryptoFactory>,
    crypto: Box<dyn Crypto>,
    _writer_lock: std::fs::File,
}

impl FileJsonStorage {
    const FORMAT_VERSION: u32 = 2;

    pub async fn new(
        master_key: MasterKey,
        file_path: &Path,
        crypto_factory: Box<dyn CryptoFactory>,
        auto_migrate: bool,
    ) -> anyhow::Result<Self> {
        Self::open(master_key, file_path, crypto_factory, auto_migrate, false).await
    }

    pub(crate) async fn open(
        master_key: MasterKey,
        file_path: &Path,
        crypto_factory: Box<dyn CryptoFactory>,
        auto_migrate: bool,
        reserve_file: bool,
    ) -> anyhow::Result<Self> {
        crate::private_file::prepare_parent(file_path)?;

        let requested_path = file_path.to_owned();
        let (owned_path, mut writer_lock) =
            tokio::task::spawn_blocking(move || Self::acquire_writer(&requested_path)).await??;
        let file_path = owned_path.as_path();
        let crypto = crypto_factory.new_crypto()?;

        let exists = match tokio::fs::symlink_metadata(file_path).await {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        let tree = if exists {
            let mut json = crate::private_file::read_regular(file_path)?;
            let mut storage_file: StorageFile = json::parse("vault file", json.as_bytes())?;

            if storage_file.version != Self::FORMAT_VERSION {
                if !auto_migrate {
                    anyhow::bail!(
                        "Wrong vault format version. Expected {}, got {}. Run `secrets-vault-cli migrate` to update the vault file to the new format version",
                        Self::FORMAT_VERSION,
                        storage_file.version
                    );
                }

                Self::migrate_locked(file_path, master_key.key_material(), crypto.as_ref()).await?;
                json = crate::private_file::read_regular(file_path)?;
                storage_file = json::parse("vault file", json.as_bytes())?;
            }

            storage_file.tree
        } else {
            let tree = SecretNode::new();
            if reserve_file {
                let path = file_path.to_owned();
                let storage = StorageFile { version: Self::FORMAT_VERSION, tree: tree.clone() };
                let json = serde_json::to_vec_pretty(&storage)?;
                writer_lock = tokio::task::spawn_blocking(move || {
                    // Keep the lock if the async opener is cancelled during publication.
                    crate::private_file::write_private_new_atomic(&path, &json)?;
                    Ok::<_, anyhow::Error>(writer_lock)
                })
                .await??;
            }
            tree
        };

        Ok(Self {
            master_key,
            file_path: file_path.to_path_buf(),
            tree: tokio::sync::RwLock::new(tree),
            crypto_factory,
            crypto,
            _writer_lock: writer_lock,
        })
    }

    pub(crate) fn persistence_paths(requested: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
        let parent = crate::private_file::prepare_parent(requested)?;
        let name =
            requested.file_name().ok_or_else(|| anyhow::anyhow!("Vault filename required"))?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        Ok((parent.join(name), parent.join(lock_name)))
    }

    // Every file-backed instance, including readers with a cached snapshot,
    // participates in this lock. Keep the stable sidecar inode after closing:
    // deleting it would let a new opener lock a different inode concurrently.
    fn acquire_writer(requested: &Path) -> anyhow::Result<(PathBuf, std::fs::File)> {
        let (path, lock_path) = Self::persistence_paths(requested)?;
        crate::private_file::refuse_other_names(&path)?;
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.is_file() && !metadata.file_type().is_symlink(),
                    "Vault path must be a regular non-symlink file"
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    anyhow::ensure!(metadata.nlink() == 1, "Vault hard-link aliases are forbidden");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        anyhow::ensure!(
            !std::fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()),
            "Vault lock must not be a symlink"
        );
        let lock = options.open(&lock_path)?;
        let metadata = lock.metadata()?;
        anyhow::ensure!(metadata.is_file(), "Vault lock must be a regular file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            anyhow::ensure!(
                metadata.nlink() == 1
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o777 == 0o600,
                "Unsafe Vault lock ownership or permissions"
            );
        }
        lock.try_lock()
            .map_err(|_| anyhow::anyhow!("Vault is already open or cannot be locked"))?;
        Ok((path, lock))
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    /// Migrate a secret ID from the legacy `/`-separated format (pre-v0.2.0)
    /// to the current `.`-separated format.
    ///
    /// Legacy: `private_keys/base64key\/with\/slashes` (sep `/`, escape `\/`)
    /// Current: `private_keys.base64key/with/slashes` (sep `.`, escape `\.`)
    fn migrate_legacy_secret_id(id: &SecretId) -> SecretId {
        let s = id.as_str();

        // Detect format by finding the first unescaped separator.
        // Old format uses `/`, current format uses `.`.
        let is_legacy = {
            let mut chars = s.chars().peekable();
            let mut found_legacy = false;
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => {
                        chars.next();
                    }
                    '.' => break,
                    '/' => {
                        found_legacy = true;
                        break;
                    }
                    _ => {}
                }
            }
            found_legacy
        };

        if !is_legacy {
            return id.clone();
        }

        // Parse using legacy rules: split on `/`, unescape `\/` and `\\`
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut chars = s.chars().peekable();

        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    if let Some(&next_ch) = chars.peek() {
                        match next_ch {
                            '/' | '\\' => {
                                current.push(next_ch);
                                chars.next();
                            }
                            _ => current.push(ch),
                        }
                    } else {
                        current.push(ch);
                    }
                }
                '/' => {
                    if !current.is_empty() {
                        parts.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(ch),
            }
        }
        if !current.is_empty() {
            parts.push(current);
        }

        // Rebuild in current format: escape `.` and `\`, join with `.`
        let new_value = parts.iter().map(|p| SecretId::escape(p)).collect::<Vec<_>>().join(".");
        SecretId::from(new_value)
    }

    fn parse_path(id: &SecretId) -> Vec<String> {
        let s = id.as_str();
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut chars = s.chars().peekable();

        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    if let Some(&next_ch) = chars.peek() {
                        match next_ch {
                            '.' => {
                                current.push('.');
                                chars.next();
                            }
                            '\\' => {
                                current.push('\\');
                                chars.next();
                            }
                            _ => {
                                current.push(ch);
                            }
                        }
                    } else {
                        current.push(ch);
                    }
                }
                '.' => {
                    if !current.is_empty() {
                        parts.push(current.clone());
                        current.clear();
                    }
                }
                _ => {
                    current.push(ch);
                }
            }
        }

        if !current.is_empty() {
            parts.push(current);
        }

        parts
    }

    async fn save_to_disk(&self, tree: &SecretNode) -> anyhow::Result<()> {
        let storage_file = StorageFile { version: Self::FORMAT_VERSION, tree: tree.clone() };
        let json = serde_json::to_string_pretty(&storage_file)?;

        Self::safe_save(&json, &self.file_path).await
    }

    async fn safe_save(data: &str, file_path: &Path) -> anyhow::Result<()> {
        let path = file_path.to_owned();
        let data = data.as_bytes().to_vec();
        tokio::task::spawn_blocking(move || {
            crate::private_file::write_private_atomic(&path, &data)
        })
        .await??;
        Ok(())
    }

    async fn migrate_to(
        from_version: u32,
        to_version: u32,
        mut value_json: serde_json::Value,
        master_key: &KeyMaterial,
        crypto: &dyn Crypto,
    ) -> anyhow::Result<serde_json::Value> {
        match (from_version, to_version) {
            (1, 2) => {
                if let Some(tree) = value_json.get_mut("tree") {
                    migrate_tree_node_v1_to_v2(tree, master_key, crypto).await?;
                }
                value_json["version"] = serde_json::json!(2);
                Ok(value_json)
            }
            _ => {
                anyhow::bail!(
                    "No migration available from version {} to {}",
                    from_version,
                    to_version
                )
            }
        }
    }

    pub async fn migrate(
        file_path: &Path,
        master_key: &KeyMaterial,
        crypto: &dyn Crypto,
    ) -> anyhow::Result<()> {
        let requested_path = file_path.to_owned();
        let (owned_path, _writer_lock) =
            tokio::task::spawn_blocking(move || Self::acquire_writer(&requested_path)).await??;
        Self::migrate_locked(&owned_path, master_key, crypto).await
    }

    async fn migrate_locked(
        file_path: &Path,
        master_key: &KeyMaterial,
        crypto: &dyn Crypto,
    ) -> anyhow::Result<()> {
        let json_str = crate::private_file::read_regular(file_path)?;
        let mut json_value: serde_json::Value = json::parse("vault file", json_str.as_bytes())?;
        let format_version: u32 = json_value
            .get("version")
            .ok_or_else(|| anyhow::anyhow!("Missing 'version' field"))?
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("'version' must be a number"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("'version' does not fit into u32"))?;

        if format_version == Self::FORMAT_VERSION {
            return Ok(());
        }

        if format_version > Self::FORMAT_VERSION {
            anyhow::bail!(
                "Vault file version {} is newer than supported version {}",
                format_version,
                Self::FORMAT_VERSION
            );
        }

        // Persist the exact bytes read for migration through exclusive creation.
        crate::private_file::write_private_backup(file_path, json_str.as_bytes(), format_version)?;

        let mut current_version = format_version;
        while current_version < Self::FORMAT_VERSION {
            let next_version = current_version + 1;
            json_value =
                Self::migrate_to(current_version, next_version, json_value, master_key, crypto)
                    .await?;
            current_version = next_version;
        }

        let migrated_str = serde_json::to_string_pretty(&json_value)?;
        Self::safe_save(&migrated_str, file_path).await?;

        Ok(())
    }
}

#[async_trait::async_trait]
impl Storage for FileJsonStorage {
    async fn flush(&self) -> anyhow::Result<()> {
        let tree = self.tree.write().await;
        self.save_to_disk(&tree).await
    }

    async fn generate_secret(
        &self,
        spec: &SecretSpec,
        secret_id: &SecretId,
    ) -> anyhow::Result<Secret> {
        let secret =
            generate_secret_in_memory(spec, secret_id, self.crypto_factory.new_crypto()?).await?;
        self.store(&secret, StoreMode::NewOnly).await?;
        self.load(secret_id).await
    }

    async fn store(&self, secret: &Secret, mode: StoreMode) -> anyhow::Result<()> {
        let secret_id = match &secret.metadata().secret_id {
            Some(secret_id) => secret_id,
            None => {
                anyhow::bail!(VaultError::empty_secret_id("Failed to store"));
            }
        };

        let data = secret.serialize().await?;
        let mut tree = self.tree.write().await;
        let path_parts = Self::parse_path(secret_id);
        let exists = tree.exists(&path_parts);
        let encrypted_data = prepare_to_store(
            &data,
            secret.metadata(),
            mode,
            exists,
            self.master_key.key_material(),
            self.crypto.as_ref(),
        )
        .await?;
        tree.insert(&path_parts, encrypted_data);

        self.save_to_disk(&tree).await
    }

    async fn store_vec(
        &self,
        secrets: Vec<(ProtectedMemory, Metadata, StoreMode)>,
    ) -> anyhow::Result<()> {
        let mut tree = self.tree.write().await;
        let mut elements_to_insert = Vec::<(Vec<String>, Vec<u8>)>::with_capacity(secrets.len());

        for (data, metadata, mode) in secrets {
            let secret_id = metadata
                .secret_id
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!(VaultError::empty_secret_id("Failed to store")))?;
            let path_parts = Self::parse_path(secret_id);
            let exists = tree.exists(&path_parts);
            let encrypted_data = prepare_to_store(
                &data,
                &metadata,
                mode,
                exists,
                self.master_key.key_material(),
                self.crypto.as_ref(),
            )
            .await?;
            elements_to_insert.push((path_parts, encrypted_data));
        }

        for (path_parts, encrypted_data) in elements_to_insert {
            tree.insert(&path_parts, encrypted_data);
        }

        self.save_to_disk(&tree).await?;

        Ok(())
    }

    async fn load(&self, secret_id: &SecretId) -> anyhow::Result<Secret> {
        let path_parts = Self::parse_path(secret_id);
        let tree = self.tree.read().await;
        let stored = tree
            .get(&path_parts)
            .ok_or_else(|| VaultError::not_found(format!("Secret '{}' not found", secret_id)))?;
        let (data, metadata) =
            decrypt(self.master_key.key_material(), &stored.encrypted_data, self.crypto.as_ref())
                .await?;

        let secret = Secret::deserialize(data, metadata, self.crypto_factory.new_crypto()?).await?;
        Ok(secret)
    }

    async fn load_metadata(&self, secret_id: &SecretId) -> anyhow::Result<Option<Metadata>> {
        match self.load(secret_id).await {
            Ok(secret) => Ok(Some(secret.metadata().clone())),
            Err(err) => {
                if let Some(vault_err) = err.downcast_ref::<VaultError>() {
                    match vault_err.code() {
                        VaultError::NOT_FOUND => Ok(None),
                        _ => Err(err),
                    }
                } else {
                    Err(err)
                }
            }
        }
    }

    async fn list_metadata(&self) -> anyhow::Result<Vec<Metadata>> {
        let tree = self.tree.read().await;
        let mut all_secrets = Vec::new();
        tree.collect_all(Vec::new(), &mut all_secrets);

        let mut result = Vec::with_capacity(all_secrets.len());

        for (_path_parts, stored) in all_secrets {
            match decrypt(
                self.master_key.key_material(),
                &stored.encrypted_data,
                self.crypto.as_ref(),
            )
            .await
            {
                Ok((_, mut meta)) => {
                    if let Some(ref secret_id) = meta.secret_id {
                        meta.secret_id = Some(Self::migrate_legacy_secret_id(secret_id));
                    }
                    result.push(meta)
                }
                Err(e) => anyhow::bail!(e),
            }
        }

        Ok(result)
    }

    async fn delete(&self, secret_id: &SecretId) -> anyhow::Result<()> {
        let path_parts = Self::parse_path(secret_id);
        let mut tree = self.tree.write().await;

        if !tree.remove(&path_parts) {
            anyhow::bail!(VaultError::not_found(format!("Secret '{}' not found", secret_id)))
        }

        self.save_to_disk(&tree).await
    }

    fn format_version(&self) -> anyhow::Result<u32> {
        Ok(Self::FORMAT_VERSION)
    }
}

#[cfg(all(test, unix))]
mod persistence_tests {
    use super::FileJsonStorage;
    use std::os::unix::fs::{symlink, PermissionsExt};

    async fn open(path: &std::path::Path) -> anyhow::Result<FileJsonStorage> {
        use crate::crypto::{
            factory::AutoCryptoFactory, key_material::KeyMaterial, master_key::MasterKey,
        };
        use crate::memory::protected_memory::ProtectedMemory;
        let material =
            KeyMaterial::new_symmetric_key(ProtectedMemory::from_slice(&[0x77; 32]).await?).await?;
        FileJsonStorage::new(
            MasterKey::from_key_material(material).await?,
            path,
            Box::new(AutoCryptoFactory {}),
            false,
        )
        .await
    }

    /// Owner-only, like a deployment directory; independent of the process umask.
    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private directory")
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock, reason = "the guard must cover the drop and reopen")]
    async fn writer_lock_blocks_reopen_and_migration_until_drop() {
        use crate::storage::storage_trait::Storage;
        // No child may be forked while this test's lock is meant to be released.
        let _guard = crate::process_test_guard();
        let dir = private_dir();
        let path = dir.path().join("vault.json");
        let first = open(&path).await.expect("first instance");
        first.flush().await.expect("persist");
        assert!(open(&path).await.is_err(), "second Vault instance acquired held lock");
        assert!(
            FileJsonStorage::migrate(&path, first.master_key.key_material(), first.crypto.as_ref())
                .await
                .is_err(),
            "migration acquired held Vault lock"
        );
        drop(first);
        let reopened = open(&path).await.expect("release permits reopen");
        drop(reopened);
        assert!(path.with_file_name("vault.json.lock").exists(), "stable lock inode removed");
        let alias = dir.path().join("alias.json");
        symlink(&path, &alias).expect("alias");
        assert!(open(&alias).await.is_err(), "symlink alias accepted");
        std::fs::remove_file(&alias).expect("remove symlink");
        std::fs::hard_link(&path, &alias).expect("hard link");
        assert!(open(&alias).await.is_err(), "hard-link alias accepted");
        std::fs::remove_file(&alias).expect("remove alias");
        open(&path).await.expect("original still available");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock, reason = "the guard must cover both spawns and the drop")]
    async fn writer_lock_blocks_other_process() {
        // Spawns children, and relies on its own lock's release between them.
        let _guard = crate::process_test_guard();
        const CHILD_PATH: &str = "TOS_TEST_VAULT_LOCK_CHILD_PATH";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let should_open = std::env::var_os("TOS_TEST_VAULT_LOCK_RELEASED").is_some();
            assert_eq!(
                open(std::path::Path::new(&path)).await.is_ok(),
                should_open,
                "child Vault ownership mismatch"
            );
            return;
        }
        let dir = private_dir();
        let path = dir.path().join("vault.json");
        let first = open(&path).await.expect("parent owns Vault");
        let child = |released: bool| {
            let mut command =
                std::process::Command::new(std::env::current_exe().expect("test executable"));
            command
                .args([
                    "--exact",
                    "storage::file_json::persistence_tests::writer_lock_blocks_other_process",
                    "--nocapture",
                ])
                .env(CHILD_PATH, &path)
                .env_remove("TOS_TEST_VAULT_LOCK_RELEASED");
            if released {
                command.env("TOS_TEST_VAULT_LOCK_RELEASED", "1");
            }
            let output = command.output().expect("child process");
            assert!(
                output.status.success(),
                "child ownership test failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        };
        child(false);
        drop(first);
        child(true);
    }

    #[tokio::test]
    async fn save_does_not_follow_predictable_temporary_symlink() {
        let dir = private_dir();
        let path = dir.path().join("vault.json");
        let victim = dir.path().join("unrelated");
        std::fs::write(&victim, b"preserve unrelated file").expect("victim fixture");
        symlink(&victim, path.with_extension("tmp")).expect("old temporary name");
        FileJsonStorage::safe_save("encrypted replacement fixture", &path).await.expect("save");
        assert_eq!(
            std::fs::read(&victim).expect("victim"),
            b"preserve unrelated file",
            "predictable temporary symlink clobbered unrelated file"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("saved file"),
            "encrypted replacement fixture"
        );
        assert_eq!(std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777, 0o600);
        FileJsonStorage::safe_save("second replacement fixture", &path).await.expect("replace");
        assert_eq!(
            std::fs::read_to_string(&path).expect("saved file"),
            "second replacement fixture"
        );
    }
}
