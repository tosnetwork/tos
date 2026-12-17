/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use anyhow::Context;
use chain_block::{Cell, MsgAddressInt, StateInit};
use chain_rpc_client::v2::client_json_rpc::ClientJsonRpc;
use common::{
    app_config::{AppConfig, BindingStatus, KeyConfig, PoolConfig, WalletConfig},
    time_format,
    vault_signer::VaultSigner,
};
use contracts::{
    ChainProvider, DefaultChainProvider, NominatorPoolWrapperImpl, NominatorWrapper,
    NominatorWrapperImpl, SmartContract, Wallet, WalletContract, contract_provider,
};
use secrets_vault::{
    types::{algorithm::Algorithm, secret_id::SecretId, secret_spec::SecretSpec},
    vault::SecretVault,
    vault_builder::SecretVaultBuilder,
};
use std::{
    collections::HashMap,
    path::Path,
    str::FromStr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReloadScope {
    None,
    Elections,
    All,
}

pub struct RuntimeConfigStore {
    /// Combined config + dynamic state, swapped atomically on updates.
    state: RwLock<Arc<RuntimeState>>,
    /// Unix timestamp of the last config mutation (seconds).
    updated_at: AtomicU64,
    /// Path to the config file on disk, used for save/reload.
    config_path: String,
    /// Hash of the last config file content we loaded, to detect external changes.
    last_file_hash: Mutex<Option<[u8; 32]>>,
    /// Read-only explorer mode never opens a vault or operator wallets.
    explorer_only: bool,
}

/// Placeholder required by the legacy [`RuntimeConfig`] interface in
/// read-only processes. Any attempt to construct an outbound message fails
/// closed instead of reaching a wallet or signing backend.
struct ReadOnlyWallet;

#[async_trait::async_trait]
impl SmartContract for ReadOnlyWallet {
    fn address(&self) -> MsgAddressInt {
        MsgAddressInt::with_standart(None, 0, [0u8; 32].into())
            .expect("static read-only address must be valid")
    }

    async fn balance(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
}

#[async_trait::async_trait]
impl Wallet for ReadOnlyWallet {
    async fn message(
        &self,
        _dest: MsgAddressInt,
        _value: u64,
        _payload: Cell,
    ) -> anyhow::Result<Cell> {
        anyhow::bail!("read-only explorer does not support message signing")
    }

    async fn deploy_message(&self, _value: u64, _payload: Cell) -> anyhow::Result<Cell> {
        anyhow::bail!("read-only explorer does not support deploy messages")
    }

    async fn build_message(
        &self,
        _dest: MsgAddressInt,
        _value: u64,
        _payload: Cell,
        _bounce: bool,
        _seqno: Option<u32>,
        _state_init_external: Option<StateInit>,
        _state_init_internal: Option<StateInit>,
    ) -> anyhow::Result<Cell> {
        anyhow::bail!("read-only explorer does not support message construction")
    }
}

struct RuntimeState {
    /// Current application configuration.
    config: Arc<AppConfig>,
    /// Optional secrets vault for key management.
    vault: Option<Arc<SecretVault>>,
    /// Lazily-loaded nominator pools, rebuilt when config changes.
    pools: Arc<HashMap<String, Arc<dyn NominatorWrapper>>>,
    /// Lazily-loaded wallets, rebuilt when config changes.
    wallets: Arc<HashMap<String, Arc<dyn Wallet>>>,
    /// Shared chain RPC JSON-RPC client (kept for backward compat).
    rpc_client: Arc<ClientJsonRpc>,
    /// TOS-neutral chain provider abstraction.
    chain_provider: Arc<dyn ChainProvider>,
    /// Master wallet used for service-level operations (deploy, transfers).
    master_wallet: Arc<dyn Wallet>,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfigError {
    message: &'static str,
}

impl std::fmt::Display for RuntimeConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for RuntimeConfigError {}

// Public API for the runtime config
pub trait RuntimeConfig: Send + Sync {
    fn get(&self) -> Arc<AppConfig>;
    fn master_wallet(&self) -> Arc<dyn Wallet>;
    fn pools(&self) -> Arc<HashMap<String, Arc<dyn NominatorWrapper>>>;
    fn wallets(&self) -> Arc<HashMap<String, Arc<dyn Wallet>>>;
    fn rpc_client(&self) -> Arc<ClientJsonRpc>;
    fn chain_provider(&self) -> Arc<dyn ChainProvider>;
    fn vault(&self) -> Option<Arc<SecretVault>>;
    fn update_config(&self, f: Box<dyn FnOnce(&mut AppConfig) + Send>) -> anyhow::Result<()>;
    fn save_to_file(&self);
}

impl RuntimeConfigStore {
    /// Initializes the runtime config store with the given app config.
    ///
    /// Creates an rpc client, opens vault and loads the master wallet.
    /// If any operation fails, returns an error.
    pub async fn initialize(app_cfg: Arc<AppConfig>, config_path: String) -> anyhow::Result<Self> {
        let hash = app_cfg.source_digest;

        let vault = Some(SecretVaultBuilder::from_env().await?);
        let rpc_client = Self::load_rpc_client(&app_cfg).await?;
        let chain_provider: Arc<dyn ChainProvider> =
            Arc::new(DefaultChainProvider::new(rpc_client.clone()));
        let master_wallet =
            Self::load_master_wallet(&app_cfg, rpc_client.clone(), vault.clone()).await?;
        let wallets = Self::load_wallets(&app_cfg, rpc_client.clone(), vault.clone()).await?;
        let pools = Self::load_pools(&app_cfg, rpc_client.clone(), &wallets).await?;

        Ok(Self {
            state: RwLock::new(Arc::new(RuntimeState {
                config: app_cfg,
                vault,
                pools,
                wallets,
                rpc_client,
                chain_provider,
                master_wallet,
            })),
            updated_at: AtomicU64::new(time_format::now()),
            config_path,
            last_file_hash: Mutex::new(hash),
            explorer_only: false,
        })
    }

    /// Initializes the minimal runtime needed by the public explorer.
    ///
    /// This path deliberately ignores Vault environment variables, wallet
    /// bindings, pools, elections, and operator authentication. It can run
    /// from a chain RPC endpoint and an HTTP/indexer configuration alone.
    pub async fn initialize_explorer(
        app_cfg: Arc<AppConfig>,
        config_path: String,
    ) -> anyhow::Result<Self> {
        let hash = app_cfg.source_digest;
        let rpc_client = Self::load_rpc_client(&app_cfg).await?;
        let chain_provider: Arc<dyn ChainProvider> =
            Arc::new(DefaultChainProvider::new(rpc_client.clone()));

        Ok(Self {
            state: RwLock::new(Arc::new(RuntimeState {
                config: app_cfg,
                vault: None,
                pools: Arc::new(HashMap::new()),
                wallets: Arc::new(HashMap::new()),
                rpc_client,
                chain_provider,
                master_wallet: Arc::new(ReadOnlyWallet),
            })),
            updated_at: AtomicU64::new(time_format::now()),
            config_path,
            last_file_hash: Mutex::new(hash),
            explorer_only: true,
        })
    }

    // Loading RPC clients and wallets can take longer than a config edit.
    // Never publish an obsolete enable after an operator has saved a stop.
    fn check_reload_revision(&self, config: &AppConfig) -> anyhow::Result<()> {
        anyhow::ensure!(
            config.source_digest.is_some()
                && Self::hash_file(Path::new(&self.config_path)) == config.source_digest,
            "configuration changed during reload; retrying on next poll"
        );
        Ok(())
    }

    async fn reload(&self, new_config: AppConfig) -> anyhow::Result<ReloadScope> {
        // A disable must take effect even when the RPC or wallet backend is offline.
        let mut controls = (*self.get()).clone();
        controls.elections = new_config.elections.clone();
        for (id, binding) in &mut controls.bindings {
            if let Some(new) = new_config.bindings.get(id) {
                binding.enable = new.enable;
                binding.status = new.status;
            }
        }
        if serde_json::to_value(&controls)? == serde_json::to_value(&new_config)? {
            self.check_reload_revision(&new_config)?;
            self.update_with(|cfg| *cfg = new_config)?;
            return Ok(ReloadScope::All);
        }
        // A mixed edit may need slow or unavailable dependencies. Stop bidding
        // before attempting that rebuild. Never partially apply an enable.
        let disable = |id: &String| new_config.bindings.get(id).is_some_and(|b| !b.enable);
        if !self.explorer_only && self.get().bindings.iter().any(|(id, b)| b.enable && disable(id))
        {
            self.update_with(|cfg| {
                for (id, binding) in &mut cfg.bindings {
                    if disable(id) {
                        binding.enable = false;
                    }
                }
            })?;
            tracing::warn!("applied election disables; remaining configuration pending reload");
            return Ok(ReloadScope::Elections);
        }
        if self.explorer_only {
            let rpc_client = Self::load_rpc_client(&new_config).await?;
            let chain_provider: Arc<dyn ChainProvider> =
                Arc::new(DefaultChainProvider::new(rpc_client.clone()));
            let new_state = Arc::new(RuntimeState {
                config: Arc::new(new_config),
                vault: None,
                pools: Arc::new(HashMap::new()),
                wallets: Arc::new(HashMap::new()),
                rpc_client,
                chain_provider,
                master_wallet: Arc::new(ReadOnlyWallet),
            });
            self.check_reload_revision(&new_state.config)?;
            *self.state.write().map_err(|e| anyhow::anyhow!("state lock poisoned: {e}"))? =
                new_state;
            self.updated_at.store(time_format::now(), Ordering::Relaxed);
            return Ok(ReloadScope::All);
        }

        let vault = self.vault().context("missing runtime vault")?;
        let rpc_client = Self::load_rpc_client(&new_config).await?;
        let chain_provider: Arc<dyn ChainProvider> =
            Arc::new(DefaultChainProvider::new(rpc_client.clone()));
        let master_wallet =
            Self::load_master_wallet(&new_config, rpc_client.clone(), Some(vault.clone())).await?;
        let wallets =
            Self::load_wallets(&new_config, rpc_client.clone(), Some(vault.clone())).await?;
        let pools = Self::load_pools(&new_config, rpc_client.clone(), &wallets).await?;

        let new_state = Arc::new(RuntimeState {
            config: Arc::new(new_config),
            vault: Some(vault),
            pools,
            wallets,
            rpc_client,
            chain_provider,
            master_wallet,
        });
        self.check_reload_revision(&new_state.config)?;
        *self.state.write().map_err(|e| anyhow::anyhow!("state lock poisoned: {e}"))? = new_state;
        self.updated_at.store(time_format::now(), Ordering::Relaxed);
        Ok(ReloadScope::All)
    }

    #[cfg(test)]
    pub(crate) fn persisted_runtime(
        config: Arc<AppConfig>,
    ) -> (tempfile::TempDir, Arc<RuntimeConfigStore>) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("config.json");
        secrets_vault::private_file::write_private_atomic(
            &path,
            &serde_json::to_vec(&*config).unwrap(),
        )
        .unwrap();
        let runtime =
            RuntimeConfigStore::from_app_config_at_path(config, path.display().to_string());
        (dir, Arc::new(runtime))
    }

    #[cfg(test)]
    pub fn from_app_config(app_config: Arc<AppConfig>) -> Self {
        let master_wallet = Arc::new(ReadOnlyWallet);
        let rpc_client = Arc::new(
            ClientJsonRpc::connect_many(
                app_config.chain_rpc.resolved_endpoints(),
                app_config.chain_rpc.api_key.clone(),
            )
            .unwrap(),
        );
        let chain_provider: Arc<dyn ChainProvider> =
            Arc::new(DefaultChainProvider::new(rpc_client.clone()));
        Self {
            state: RwLock::new(Arc::new(RuntimeState {
                config: app_config,
                vault: None,
                pools: Arc::new(HashMap::new()),
                wallets: Arc::new(HashMap::new()),
                master_wallet,
                rpc_client,
                chain_provider,
            })),
            updated_at: AtomicU64::new(time_format::now()),
            config_path: "noop".to_string(),
            last_file_hash: Mutex::new(None),
            explorer_only: true,
        }
    }

    /// Like [`Self::from_app_config`], but with a real config path so tests
    /// can exercise [`Self::save_to_file`].
    #[cfg(test)]
    pub fn from_app_config_at_path(app_config: Arc<AppConfig>, config_path: String) -> Self {
        Self {
            last_file_hash: Mutex::new(
                app_config.source_digest.or_else(|| Self::hash_file(Path::new(&config_path))),
            ),
            config_path,
            ..Self::from_app_config(app_config)
        }
    }

    /// Like [`Self::from_app_config`], but with a caller-supplied
    /// [`ChainProvider`] instead of a real `ClientJsonRpc`-backed one.
    ///
    /// Lets HTTP-layer tests exercise real get-method decoding against a
    /// [`tos_sandbox`](../../sandbox) blockchain (real contract bytecode,
    /// real state transitions) without a live chain RPC endpoint.
    #[cfg(test)]
    pub fn from_app_config_with_chain_provider(
        app_config: Arc<AppConfig>,
        chain_provider: Arc<dyn ChainProvider>,
    ) -> Self {
        let master_wallet = Arc::new(ReadOnlyWallet);
        let rpc_client = Arc::new(
            ClientJsonRpc::connect_many(
                app_config.chain_rpc.resolved_endpoints(),
                app_config.chain_rpc.api_key.clone(),
            )
            .unwrap(),
        );
        Self {
            state: RwLock::new(Arc::new(RuntimeState {
                config: app_config,
                vault: None,
                pools: Arc::new(HashMap::new()),
                wallets: Arc::new(HashMap::new()),
                master_wallet,
                rpc_client,
                chain_provider,
            })),
            updated_at: AtomicU64::new(time_format::now()),
            config_path: "noop".to_string(),
            last_file_hash: Mutex::new(None),
            explorer_only: true,
        }
    }

    pub fn updated_at(&self) -> u64 {
        self.updated_at.load(Ordering::Relaxed)
    }

    /// Updates the config by cloning the current state, applying the mutation
    /// to its config, and atomically swapping in the new snapshot.
    pub fn update_with<F>(&self, f: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut AppConfig),
    {
        self.try_update_with(|cfg| {
            f(cfg);
            Ok(())
        })
    }

    /// Serialize HTTP policy changes with CLI edits and publish only after durable write.
    pub(crate) fn update_elections(
        &self,
        f: impl FnOnce(&mut AppConfig) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let path = Path::new(&self.config_path);
        let _lock = AppConfig::lock_for_update(path)?;
        self.try_update_with(|cfg| {
            f(cfg)?;
            let mut last = self.last_file_hash.lock().expect("last_file_hash lock");
            anyhow::ensure!(
                last.is_some() && Self::hash_file(path) == *last,
                "configuration changed or unavailable, retry after reload"
            );
            let json = serde_json::to_vec_pretty(cfg)?;
            Self::write_private_atomic(path, &json)?;
            *last = Some(Self::hash_bytes(&json));
            Ok(())
        })
    }

    fn try_update_with(
        &self,
        f: impl FnOnce(&mut AppConfig) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let mut guard =
            self.state.write().map_err(|e| anyhow::anyhow!("state lock poisoned: {e}"))?;
        let old = Arc::clone(&guard);
        let mut cfg = (*old.config).clone();
        f(&mut cfg)?;
        *guard = Arc::new(RuntimeState {
            config: Arc::new(cfg),
            vault: old.vault.clone(),
            pools: Arc::clone(&old.pools),
            wallets: Arc::clone(&old.wallets),
            rpc_client: Arc::clone(&old.rpc_client),
            chain_provider: Arc::clone(&old.chain_provider),
            master_wallet: Arc::clone(&old.master_wallet),
        });
        self.updated_at.store(time_format::now(), Ordering::Relaxed);
        Ok(())
    }

    /// Save the current in-memory config to the config file if it has changed.
    ///
    /// The serialized config can carry inline secrets (private keys, JWT
    /// signing key, password hashes) when they are configured inline rather
    /// than as vault references — vault references are the preferred form.
    /// The file is therefore written with owner-only permissions (0600), and
    /// atomically: the content goes to a temporary file in the same directory
    /// which is fsynced and then renamed over the target, so a crash mid-write
    /// leaves either the old or the new content, never a truncated mix.
    pub fn save_to_file(&self) {
        let path = Path::new(&self.config_path);
        let _lock = match AppConfig::lock_for_update(path) {
            Ok(lock) => lock,
            Err(error) => {
                tracing::error!("cannot lock config: {error:#}");
                return;
            }
        };
        if Self::hash_file(path) != *self.last_file_hash.lock().expect("last_file_hash lock") {
            tracing::warn!("config changed on disk, refusing stale full save before reload");
            return;
        }
        let config = self.get();
        let json = match serde_json::to_string_pretty(&*config) {
            Ok(json) => json,
            Err(e) => {
                tracing::error!("serialize config error: {}", e);
                return;
            }
        };

        let current_hash = Self::hash_bytes(json.as_bytes());
        let last_hash = *self.last_file_hash.lock().expect("last_file_hash lock");
        if Some(current_hash) == last_hash {
            return;
        }
        if let Err(e) = Self::write_private_atomic(path, json.as_bytes()) {
            tracing::error!("save config error: path='{}' error={:#}", path.display(), e);
        } else {
            tracing::debug!("config saved to '{}'", path.display());
            // Update the file hash so we don't treat our own write as an external change.
            *self.last_file_hash.lock().expect("last_file_hash lock") = Some(current_hash);
        }
    }

    /// A runner can outlive an operator edit. Apply its delta to the current file
    /// only where the node still has the binding that produced the observation.
    pub(crate) fn persist_binding_statuses(
        &self,
        source: &AppConfig,
        statuses: &HashMap<String, BindingStatus>,
    ) -> anyhow::Result<()> {
        let path = Path::new(&self.config_path);
        let _lock = AppConfig::lock_for_update(path)?;
        let original = secrets_vault::private_file::read_regular(path)?;
        let format = path.extension().and_then(|s| s.to_str()).unwrap_or_default();
        let mut disk = AppConfig::load_bytes(original.as_bytes(), format, &self.config_path)?;
        let apply = |config: &mut AppConfig| {
            let mut changed = false;
            for (id, status) in statuses {
                if let (Some(expected), Some(binding)) =
                    (source.bindings.get(id), config.bindings.get_mut(id))
                {
                    if binding.wallet == expected.wallet
                        && binding.pool == expected.pool
                        && binding.enable == expected.enable
                        && binding.status != *status
                    {
                        binding.status = *status;
                        changed = true;
                    }
                }
            }
            changed
        };
        if apply(&mut disk) {
            let json = serde_json::to_vec_pretty(&disk)?;
            Self::write_private_atomic(path, &json)?;
            let mut last = self.last_file_hash.lock().expect("last_file_hash lock");
            // Keep external edits visible to reload_from_file, including removals.
            if *last == Some(Self::hash_bytes(original.as_bytes())) {
                *last = Some(Self::hash_bytes(&json));
            }
        }
        self.update_with(|cfg| {
            apply(cfg);
        })
    }

    /// Writes `data` to `path` through the shared private writer: mode 0600,
    /// a random exclusive temporary in a directory only this user can modify,
    /// fsync, and an atomic rename that never follows a link at the target.
    fn write_private_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
        secrets_vault::private_file::write_private_atomic(path, data)
    }

    pub(crate) fn verify_startup_revision(&self) -> anyhow::Result<()> {
        let loaded = *self.last_file_hash.lock().expect("last_file_hash lock");
        if let Some(expected) = loaded {
            anyhow::ensure!(
                Self::hash_file(Path::new(&self.config_path)) == Some(expected),
                "configuration changed during startup; restart with the latest file"
            );
        }
        Ok(())
    }

    /// Reload config from the file if it has changed externally.
    pub async fn reload_from_file(&self) -> bool {
        self.reload_scope_from_file().await != ReloadScope::None
    }

    pub(crate) async fn reload_scope_from_file(&self) -> ReloadScope {
        let path = Path::new(&self.config_path);
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::error!("reload config error: path='{}' error={:#}", self.config_path, e);
                return ReloadScope::None;
            }
        };
        let current_hash = Self::hash_bytes(&bytes);
        if *self.last_file_hash.lock().expect("last_file_hash lock") == Some(current_hash) {
            return ReloadScope::None;
        }
        tracing::info!("config changed, reloading from '{}'", self.config_path);
        let format = path.extension().and_then(|s| s.to_str()).unwrap_or_default();
        let result = match AppConfig::load_bytes(&bytes, format, &self.config_path) {
            Ok(cfg) => self.reload(cfg).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(scope) => {
                // A partial update matches neither revision. Retry the full file
                // next tick, even if the operator restores the previous bytes.
                *self.last_file_hash.lock().expect("last_file_hash lock") =
                    (scope == ReloadScope::All).then_some(current_hash);
                scope
            }
            Err(e) => {
                tracing::error!("reload config error: {:#}", e);
                ReloadScope::None
            }
        }
    }

    fn hash_file(path: &Path) -> Option<[u8; 32]> {
        std::fs::read(path).ok().map(|data| Self::hash_bytes(&data))
    }

    fn hash_bytes(data: &[u8]) -> [u8; 32] {
        chain_block::sha256_digest(data)
    }

    async fn load_rpc_client(app_cfg: &AppConfig) -> anyhow::Result<Arc<ClientJsonRpc>> {
        let resolved = app_cfg.chain_rpc.resolved_endpoints();
        let rpc_client = Arc::new(
            ClientJsonRpc::connect_many(resolved.clone(), app_cfg.chain_rpc.api_key.clone())
                .context("chain rpc connection error")?,
        );
        let urls: Vec<&str> = resolved.iter().map(|(u, _)| u.as_str()).collect();
        tracing::info!("connected to chain rpc endpoints: {}", urls.join(", "));
        Ok(rpc_client)
    }

    async fn load_master_wallet(
        app_cfg: &AppConfig,
        rpc_client: Arc<ClientJsonRpc>,
        vault: Option<Arc<SecretVault>>,
    ) -> anyhow::Result<Arc<dyn Wallet>> {
        let master_config = app_cfg
            .master_wallet
            .clone()
            .ok_or_else(|| anyhow::anyhow!("master wallet not configured"))?;
        tracing::info!("opening master wallet");
        let master_wallet = open_wallet(&master_config, rpc_client, vault, true)
            .await
            .context("open master wallet")?;
        tracing::info!("master wallet opened: address={}", master_wallet.address().to_string());
        Ok(master_wallet)
    }

    async fn load_pools(
        app_config: &AppConfig,
        rpc_client: Arc<ClientJsonRpc>,
        wallets: &HashMap<String, Arc<dyn Wallet>>,
    ) -> anyhow::Result<Arc<HashMap<String, Arc<dyn NominatorWrapper>>>> {
        let mut map = HashMap::new();
        for (node_name, binding) in app_config.bindings.iter() {
            if let Some(pool_name) = &binding.pool {
                let cfg = app_config
                    .pools
                    .get(pool_name)
                    .context(format!("pool '{}' not found for node '{}'", pool_name, node_name))?;
                let validator_address = wallets
                    .get(node_name)
                    .context(format!("validator wallet not found: {}", node_name))?
                    .address();
                let pool = open_nominator_pool(cfg, rpc_client.clone(), &validator_address)
                    .map_err(|e| {
                        anyhow::anyhow!("node [{}] open nominator pool error: {:#}", node_name, e)
                    })?;
                tracing::info!(
                    "[{}] opened nominator pool: address={}",
                    node_name,
                    pool.address().to_string()
                );
                map.insert(node_name.to_owned(), pool);
            }
        }
        Ok(Arc::new(map))
    }

    async fn load_wallets(
        app_config: &AppConfig,
        rpc_client: Arc<ClientJsonRpc>,
        vault: Option<Arc<SecretVault>>,
    ) -> anyhow::Result<Arc<HashMap<String, Arc<dyn Wallet>>>> {
        let mut map = HashMap::new();
        for (node_name, binding) in app_config.bindings.iter() {
            let cfg = app_config.wallets.get(&binding.wallet).context(format!(
                "wallet '{}' not found for node '{}'",
                binding.wallet, node_name
            ))?;
            let wallet =
                open_wallet(cfg, rpc_client.clone(), vault.clone(), false).await.map_err(|e| {
                    anyhow::anyhow!("node [{}] open validator wallet error: {:#}", node_name, e)
                })?;
            tracing::info!(
                "[{}] opened wallet: address={}",
                node_name,
                wallet.address().to_string()
            );
            map.insert(node_name.to_owned(), wallet);
        }
        Ok(Arc::new(map))
    }
}

impl RuntimeConfig for RuntimeConfigStore {
    /// Returns a cheap Arc reference to the current config snapshot.
    /// The returned Arc won't reflect future updates.
    fn get(&self) -> Arc<AppConfig> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.config)
    }

    fn master_wallet(&self) -> Arc<dyn Wallet> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.master_wallet)
    }

    fn pools(&self) -> Arc<HashMap<String, Arc<dyn NominatorWrapper>>> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.pools)
    }

    fn wallets(&self) -> Arc<HashMap<String, Arc<dyn Wallet>>> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.wallets)
    }

    fn rpc_client(&self) -> Arc<ClientJsonRpc> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.rpc_client)
    }

    fn chain_provider(&self) -> Arc<dyn ChainProvider> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.chain_provider)
    }

    fn vault(&self) -> Option<Arc<SecretVault>> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        state.vault.clone()
    }

    fn update_config(&self, f: Box<dyn FnOnce(&mut AppConfig) + Send>) -> anyhow::Result<()> {
        self.update_with(f)
    }

    fn save_to_file(&self) {
        RuntimeConfigStore::save_to_file(self)
    }
}

/// Resolve the same staking address as the elections service, without creating
/// missing keys or opening unrelated wallets.
pub async fn binding_account(
    config: &AppConfig,
    binding: &common::app_config::NodeBinding,
    target: Option<&PoolConfig>,
    rpc: Arc<ClientJsonRpc>,
    vault: Arc<SecretVault>,
) -> anyhow::Result<[u8; 32]> {
    let wallet = config.wallets.get(&binding.wallet).context("binding wallet missing")?;
    let address = open_wallet(wallet, rpc.clone(), Some(vault), false).await?.address();
    resolve_binding_account(config, binding, target, rpc, address)
}

fn resolve_binding_account(
    config: &AppConfig,
    binding: &common::app_config::NodeBinding,
    target: Option<&PoolConfig>,
    rpc: Arc<ClientJsonRpc>,
    address: MsgAddressInt,
) -> anyhow::Result<[u8; 32]> {
    // Validate the staged pool exactly as load_pools does. Its address must
    // never replace the old account for the Elector recovery check.
    if let Some(pool) = target {
        open_nominator_pool(pool, rpc.clone(), &address).context("invalid target pool")?;
    }
    let address = match &binding.pool {
        Some(name) => open_nominator_pool(
            config.pools.get(name).context("binding pool missing")?,
            rpc,
            &address,
        )?
        .address(),
        None => address,
    };
    address
        .address()
        .get_bytestring(0)
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid staking address"))
}

async fn open_wallet(
    wallet_config: &WalletConfig,
    rpc_client: Arc<ClientJsonRpc>,
    vault: Option<Arc<SecretVault>>,
    generate_secret: bool,
) -> anyhow::Result<Arc<dyn Wallet>> {
    let master_secret = match wallet_config.key.read_secret(vault.clone()).await {
        Ok(secret) => secret,
        Err(e) if !generate_secret => {
            anyhow::bail!("read wallet secret from config error: {:#}", e)
        }
        Err(e) => {
            tracing::warn!("read wallet secret from config error: {:#}", e);
            if let Some(vault) = vault {
                let spec = SecretSpec::new(Algorithm::Ed25519);
                match &wallet_config.key {
                    KeyConfig::VaultKey { name } => {
                        tracing::info!("generate wallet secret in vault: name={}", name);
                        vault
                            .generate_secret(&spec, &SecretId::new(name))
                            .await
                            .context("generate wallet secret")?
                    }
                    _ => anyhow::bail!("invalid master wallet key config: {:#}", e),
                }
            } else {
                anyhow::bail!("vault is required but not configured: {:#}", e);
            }
        }
    };

    let wallet_signer = VaultSigner::new(master_secret).await?;
    // The wallet binds the network identity into every signature, so it is
    // read from the chain this client talks to rather than from local config.
    let global_id = rpc_client.get_global_id().await.context("read network global_id")?;
    let wallet = WalletContract::new(
        Box::new(wallet_signer),
        wallet_config.version,
        wallet_config.subwallet_id,
        wallet_config.workchain,
        global_id,
        contract_provider!(rpc_client),
    )
    .await?;

    Ok(Arc::new(wallet))
}

fn open_nominator_pool(
    config: &PoolConfig,
    rpc_client: Arc<ClientJsonRpc>,
    validator_addr: &MsgAddressInt,
) -> anyhow::Result<Arc<dyn NominatorWrapper>> {
    match config {
        PoolConfig::SNP { address, owner } => {
            let pool = match (address, owner) {
                (Some(address), Some(owner)) => {
                    let addr = MsgAddressInt::from_str(address)
                        .context(format!("invalid pool address: {}", address))?;
                    let owner_addr = MsgAddressInt::from_str(owner)
                        .context(format!("invalid pool owner address: {}", owner))?;
                    let pool = NominatorWrapperImpl::from_init_data(
                        contract_provider!(rpc_client.clone()),
                        &owner_addr,
                        validator_addr,
                        -1,
                    )?;
                    let calculated_addr =
                        NominatorWrapperImpl::calculate_address(-1, &owner_addr, validator_addr)?;
                    if calculated_addr != addr {
                        anyhow::bail!(
                            "calculated pool address does not match the defined address: defined={}, calculated={}",
                            addr,
                            calculated_addr
                        );
                    }
                    pool
                }
                (None, Some(owner)) => {
                    let owner_addr = MsgAddressInt::from_str(owner)
                        .context(format!("invalid pool owner address: {}", owner))?;
                    NominatorWrapperImpl::from_init_data(
                        contract_provider!(rpc_client.clone()),
                        &owner_addr,
                        validator_addr,
                        -1,
                    )?
                }
                (Some(address), None) => {
                    let addr = MsgAddressInt::from_str(address)
                        .context(format!("invalid pool address: {}", address))?;
                    NominatorWrapperImpl::new(contract_provider!(rpc_client.clone()), addr)
                }
                (None, None) => {
                    anyhow::bail!("pool has neither address nor owner configured");
                }
            };
            Ok(Arc::new(pool))
        }
        PoolConfig::NominatorPool {
            address,
            validator_reward_share,
            max_nominators,
            min_validator_stake,
            min_nominator_stake,
            ..
        } => {
            let validator_addr_bytes = validator_addr.address().get_bytestring(0);
            let mut validator_account = [0u8; 32];
            if validator_addr_bytes.len() != validator_account.len() {
                anyhow::bail!("validator address must be a 256-bit account id");
            }
            validator_account.copy_from_slice(&validator_addr_bytes);

            // A pool's address is the hash of its code and its initial data, so
            // the configured address is checkable rather than trusted: if the
            // parameters in the config produce a different address, the operator
            // is pointing at some other contract and staking through it would put
            // depositors' funds under code nobody here has agreed to.
            let derived = NominatorPoolWrapperImpl::calculate_address(
                -1,
                &validator_account,
                *validator_reward_share,
                *max_nominators,
                *min_validator_stake,
                *min_nominator_stake,
            )?;
            if let Some(address) = address {
                let configured = MsgAddressInt::from_str(address)
                    .context(format!("invalid pool address: {}", address))?;
                if configured != derived {
                    anyhow::bail!(
                        "configured pool address does not match the one its parameters derive: \
                         configured={}, derived={}",
                        configured,
                        derived
                    );
                }
            }

            Ok(Arc::new(NominatorPoolWrapperImpl::new(
                contract_provider!(rpc_client.clone()),
                derived,
            )))
        }
        PoolConfig::CorePool { .. } => {
            anyhow::bail!("core pools are not driven by the elections daemon")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn attach_validates_target_but_checks_obligations_on_direct_wallet() {
        let config = test_app_config();
        let binding = serde_json::from_str(r#"{"wallet":"w"}"#).unwrap();
        let rpc = Arc::new(
            ClientJsonRpc::connect_many(vec![("http://127.0.0.1:1/".into(), None)], None).unwrap(),
        );
        let addr =
            |byte: &str| MsgAddressInt::from_str(&format!("-1:{}", byte.repeat(32))).unwrap();
        let validator = addr("11");
        let owner = addr("22");
        let pool = NominatorWrapperImpl::calculate_address(-1, &owner, &validator).unwrap();
        let check = |address: MsgAddressInt, owner: Option<String>| {
            let target = PoolConfig::SNP { address: Some(address.to_string()), owner };
            resolve_binding_account(
                &config,
                &binding,
                Some(&target),
                rpc.clone(),
                validator.clone(),
            )
        };
        assert_eq!(check(pool, Some(owner.to_string())).unwrap(), [0x11; 32]);
        assert_eq!(check(addr("33"), None).unwrap(), [0x11; 32]);
        let error = check(addr("33"), Some(owner.to_string())).unwrap_err();
        assert!(format!("{error:#}").contains("calculated pool address"));
    }

    fn test_app_config() -> Arc<AppConfig> {
        Arc::new(AppConfig {
            source_digest: None,
            nodes: HashMap::new(),
            wallets: HashMap::new(),
            pools: HashMap::new(),
            bindings: HashMap::new(),
            chain_rpc: Default::default(),
            http: Default::default(),
            elections: None,
            voting: None,
            master_wallet: None,
            tick_interval: 30,
            indexer_retention_blocks: 0,
            indexer_enabled: true,
            indexer_scan: Default::default(),
            log: None,
            bookmarks: HashMap::new(),
            agent_wallets: HashMap::new(),
            agent_tasks: HashMap::new(),
            capability_registries: HashMap::new(),
            service_actors: HashMap::new(),
            disputes: HashMap::new(),
            proof_attestations: HashMap::new(),
            alerts: Default::default(),
            proof_verifier: None,
        })
    }

    /// The private writer refuses group- or other-writable directories, so
    /// the fixture does not depend on the process umask.
    fn private_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("tempdir")
    }

    fn assert_saved_config_is_private_and_valid(path: &Path) {
        let mode = std::fs::metadata(path).expect("saved config metadata").permissions().mode();
        assert_eq!(mode & 0o7777, 0o600, "saved config must be owner read/write only");
        let data = std::fs::read_to_string(path).expect("read saved config");
        let value: serde_json::Value = serde_json::from_str(&data).expect("saved config is JSON");
        assert!(value.is_object());
    }

    #[tokio::test]
    async fn startup_tracks_loaded_bytes_even_if_disable_arrives_before_initialize() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut cfg = (*test_app_config()).clone();
        cfg.bindings
            .insert("n".into(), serde_json::from_str(r#"{"wallet":"w","enable":true}"#).unwrap());
        std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let loaded = Arc::new(AppConfig::load(&path).unwrap());
        cfg.bindings.get_mut("n").unwrap().enable = false;
        std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let store = RuntimeConfigStore::from_app_config_at_path(loaded, path.display().to_string());
        assert!(
            store
                .verify_startup_revision()
                .unwrap_err()
                .to_string()
                .contains("configuration changed during startup")
        );
        let stale = (*store.get()).clone();
        assert_eq!(store.reload_scope_from_file().await, ReloadScope::All);
        assert!(!store.get().bindings["n"].enable);
        assert!(
            store.reload(stale).await.unwrap_err().to_string().contains("changed during reload")
        );
        assert!(!store.get().bindings["n"].enable);
        store.verify_startup_revision().unwrap();
    }

    #[tokio::test]
    async fn mixed_disable_survives_failed_reload_without_enabling_other_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut cfg = (*test_app_config()).clone();
        cfg.bindings
            .insert("n".into(), serde_json::from_str(r#"{"wallet":"w","enable":true}"#).unwrap());
        cfg.bindings.insert("other".into(), serde_json::from_str(r#"{"wallet":"x"}"#).unwrap());
        let original = serde_json::to_vec(&cfg).unwrap();
        std::fs::write(&path, &original).unwrap();
        let mut store = RuntimeConfigStore::from_app_config_at_path(
            Arc::new(AppConfig::load(&path).unwrap()),
            path.display().to_string(),
        );
        store.explorer_only = false; // No vault: a full rebuild must fail.
        cfg.bindings.get_mut("n").unwrap().enable = false;
        cfg.bindings.get_mut("n").unwrap().pool = Some("missing".into());
        cfg.bindings.get_mut("other").unwrap().enable = true;
        std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        assert_eq!(store.reload_scope_from_file().await, ReloadScope::Elections);
        assert_eq!(store.reload_scope_from_file().await, ReloadScope::None);
        assert!(!store.get().bindings["n"].enable);
        assert!(!store.get().bindings["other"].enable);
        assert!(store.get().bindings["n"].pool.is_none());
        std::fs::write(&path, original).unwrap();
        assert_eq!(store.reload_scope_from_file().await, ReloadScope::All);
        assert!(store.get().bindings["n"].enable);
    }

    #[tokio::test]
    async fn file_vault_reload_applies_disable_and_keeps_the_live_handle() {
        let dir = private_tempdir();
        let url = format!(
            "file://{}?master_key={}",
            dir.path().join("vault.json").display(),
            "11".repeat(32)
        );
        let vault = SecretVaultBuilder::from_url(&url).await.unwrap();
        assert!(SecretVaultBuilder::from_url(&url).await.is_err());
        let path = dir.path().join("config.json");
        let mut cfg = (*test_app_config()).clone();
        cfg.bindings.insert(
            "n".into(),
            common::app_config::NodeBinding {
                wallet: "w".into(),
                pool: None,
                enable: true,
                status: BindingStatus::Validating,
            },
        );
        let write = |cfg: &AppConfig| {
            RuntimeConfigStore::write_private_atomic(&path, &serde_json::to_vec(cfg).unwrap())
                .unwrap()
        };
        write(&cfg);
        let mut store = RuntimeConfigStore::from_app_config_at_path(
            Arc::new(AppConfig::load(&path).unwrap()),
            path.display().to_string(),
        );
        store.explorer_only = false;
        Arc::get_mut(store.state.get_mut().unwrap()).unwrap().vault = Some(vault.clone());
        for enable in [false, true, false] {
            cfg.bindings.get_mut("n").unwrap().enable = enable;
            write(&cfg);
            assert!(store.reload_from_file().await);
            assert_eq!(store.get().bindings["n"].enable, enable);
            assert!(Arc::ptr_eq(&vault, &store.vault().unwrap()));
        }
    }

    #[test]
    fn binding_status_save_preserves_external_removal_and_reload() {
        use common::app_config::{BindingStatus, NodeBinding};
        let dir = private_tempdir();
        let path = dir.path().join("config.json");
        let mut app = (*test_app_config()).clone();
        for name in ["gone", "live", "rebound"] {
            app.bindings.insert(
                name.into(),
                NodeBinding {
                    wallet: name.into(),
                    pool: None,
                    enable: false,
                    status: BindingStatus::Idle,
                },
            );
        }
        let store = RuntimeConfigStore::from_app_config_at_path(
            Arc::new(app.clone()),
            path.display().to_string(),
        );
        store.save_to_file();
        let mut disk = app.clone();
        disk.bindings.remove("gone");
        disk.bindings.get_mut("rebound").unwrap().wallet = "different".into();
        disk.tick_interval = 77;
        RuntimeConfigStore::write_private_atomic(&path, &serde_json::to_vec(&disk).unwrap())
            .unwrap();
        let changes = HashMap::from([
            ("live".to_string(), BindingStatus::Draining),
            ("rebound".to_string(), BindingStatus::Validating),
        ]);
        store.persist_binding_statuses(&app, &changes).unwrap();
        // Even an unrelated full save before reload must not undo the edit.
        store.save_to_file();
        let after = AppConfig::load(&path).unwrap();
        assert!(!after.bindings.contains_key("gone"));
        assert_eq!(after.bindings["live"].status, BindingStatus::Draining);
        assert_eq!(after.bindings["rebound"].wallet, "different");
        assert_eq!(after.bindings["rebound"].status, BindingStatus::Idle);
        assert_eq!(after.tick_interval, 77);
        assert_ne!(*store.last_file_hash.lock().unwrap(), RuntimeConfigStore::hash_file(&path));
    }

    #[test]
    fn save_to_file_writes_private_valid_file_and_leaves_no_temp() {
        let dir = private_tempdir();
        let path = dir.path().join("config.json");
        let store = RuntimeConfigStore::from_app_config_at_path(
            test_app_config(),
            path.display().to_string(),
        );

        store.save_to_file();
        assert_saved_config_is_private_and_valid(&path);

        // A second save with changed content replaces the target atomically:
        // still valid JSON, still 0600, and no temporary file left behind.
        store.update_with(|cfg| cfg.tick_interval = 60).expect("update config");
        store.save_to_file();
        assert_saved_config_is_private_and_valid(&path);
        let data = std::fs::read_to_string(&path).expect("read saved config");
        let value: serde_json::Value = serde_json::from_str(&data).expect("saved config is JSON");
        assert_eq!(value["tick_interval"], 60);

        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|e| e.expect("dir entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("config.json")]);
    }

    #[test]
    fn concurrent_saves_do_not_clobber_each_other() {
        // With the save lock, every interleaving leaves a valid, private
        // target and no temporary residue.
        let dir = private_tempdir();
        let path = dir.path().join("config.json");
        let store = std::sync::Arc::new(RuntimeConfigStore::from_app_config_at_path(
            test_app_config(),
            path.display().to_string(),
        ));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        store.save_to_file();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("saver thread");
        }
        assert_saved_config_is_private_and_valid(&path);
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|e| e.expect("dir entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("config.json")]);
    }

    #[test]
    fn save_to_file_refuses_links_and_planted_temporaries() {
        use std::os::unix::fs::symlink;

        let dir = private_tempdir();
        let path = dir.path().join("config.json");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"unchanged").expect("seed victim");
        // The former temporary name was predictable; a link planted there
        // must not receive the configuration.
        symlink(&victim, dir.path().join(format!(".config.json.tmp.{}", std::process::id())))
            .expect("plant temporary link");
        let store = RuntimeConfigStore::from_app_config_at_path(
            test_app_config(),
            path.display().to_string(),
        );
        store.save_to_file();
        assert_saved_config_is_private_and_valid(&path);
        assert_eq!(std::fs::read(&victim).expect("read victim"), b"unchanged");

        // A target replaced by a link is refused and the link's target is
        // left alone.
        std::fs::remove_file(&path).expect("remove config");
        symlink(&victim, &path).expect("link config");
        store.update_with(|cfg| cfg.tick_interval = 61).expect("update config");
        store.save_to_file();
        assert_eq!(std::fs::read(&victim).expect("read victim"), b"unchanged");
        assert!(
            std::fs::symlink_metadata(&path).expect("config metadata").file_type().is_symlink()
        );
    }

    #[test]
    fn save_to_file_tightens_a_preexisting_loose_target() {
        let dir = private_tempdir();
        let path = dir.path().join("config.json");
        std::fs::write(&path, b"old content").expect("seed target");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen target");

        let store = RuntimeConfigStore::from_app_config_at_path(
            test_app_config(),
            path.display().to_string(),
        );
        store.save_to_file();
        assert_saved_config_is_private_and_valid(&path);
    }
}
