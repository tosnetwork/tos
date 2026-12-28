/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    crypto::{crypto_trait::Crypto, factory::CryptoFactory, key_material::KeyMaterial},
    errors::error::VaultError,
    memory::protected_memory::ProtectedMemory,
    storage::{
        hashicorp_api::{Client, KeyMode},
        storage_trait::Storage,
        utils,
    },
    types::{
        algorithm::Algorithm,
        metadata::Metadata,
        payload::PayloadType,
        secret::{Blob, KeyPair, Secret},
        secret_id::SecretId,
        secret_spec::SecretSpec,
        store_mode::StoreMode,
    },
};
use std::sync::Arc;

pub(crate) struct KeyPairHashicorp {
    metadata: Metadata,
    client: Arc<Client>,
    key_material: KeyMaterial,
    crypto: Option<Box<dyn Crypto>>,
    prefer_local_crypto: bool,
}

impl KeyPairHashicorp {
    pub async fn new(
        metadata: Metadata,
        client: Arc<Client>,
        crypto: Option<Box<dyn Crypto>>,
        prefer_local_crypto: bool,
    ) -> anyhow::Result<Self> {
        let key_material = Self::load_keys(client.as_ref(), &metadata, prefer_local_crypto).await?;
        Ok(Self { metadata, client, key_material, crypto, prefer_local_crypto })
    }

    async fn load_keys(
        client: &Client,
        metadata: &Metadata,
        prefer_local_crypto: bool,
    ) -> anyhow::Result<KeyMaterial> {
        let secret_id = metadata
            .secret_id
            .as_ref()
            .ok_or_else(|| VaultError::empty_secret_id("Failed to load keys"))?;
        let (key_info, _) = client.get_key_info(secret_id.as_string()).await?;
        let public_key = utils::b64::decode(key_info.public_key)
            .map_err(|reason| anyhow::anyhow!("public key of secret '{secret_id}': {reason}"))?;
        let private_key = if metadata.extractable && prefer_local_crypto {
            let private_key = client.export_key(secret_id.as_str(), KeyMode::Signing).await?;
            Some(private_key)
        } else {
            None
        };

        KeyMaterial::new(private_key, Some(public_key)).await
    }
}

#[async_trait::async_trait]
impl KeyPair for KeyPairHashicorp {
    fn id(&self) -> Option<&SecretId> {
        self.metadata.secret_id.as_ref()
    }

    fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    async fn extractable(&self) -> anyhow::Result<bool> {
        Ok(self.metadata.extractable)
    }

    async fn public_key(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let pub_key = self
            .key_material
            .public_key
            .as_ref()
            .ok_or_else(|| VaultError::empty_public_key("Failed to get public key"))?;
        Ok(Some(pub_key.clone()))
    }

    async fn private_key(&self) -> anyhow::Result<ProtectedMemory> {
        if !self.metadata.extractable {
            anyhow::bail!(VaultError::not_extractable(self.metadata.secret_id.as_ref()))
        }

        if let Some(cached_key) = self.key_material.secret_key.as_ref() {
            return cached_key.clone().await;
        }

        // Key not cached — fetch on demand from HashiCorp Vault
        let secret_id = self
            .metadata
            .secret_id
            .as_ref()
            .ok_or_else(|| VaultError::empty_secret_id("Failed to get private key"))?;
        self.client.export_key(secret_id.as_str(), KeyMode::Signing).await
    }

    async fn sign(&self, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        if self.metadata.extractable && self.prefer_local_crypto {
            self.crypto
                .as_ref()
                .ok_or_else(|| VaultError::empty_crypto("Failed to sign"))?
                .sign(&self.key_material, data, self.metadata.algorithm)
                .await
        } else {
            let secret_id = self
                .metadata
                .secret_id
                .as_ref()
                .ok_or_else(|| VaultError::empty_secret_id("Failed to sign"))?;

            self.client.sign(secret_id.as_str(), data).await
        }
    }

    async fn verify(&self, data: &[u8], signature: &[u8]) -> anyhow::Result<()> {
        if self.metadata.extractable && self.prefer_local_crypto {
            self.crypto
                .as_ref()
                .ok_or_else(|| VaultError::empty_crypto("Failed to verify"))?
                .verify(
                    self.key_material
                        .public_key
                        .as_ref()
                        .ok_or_else(|| VaultError::empty_public_key("Failed to verify"))?,
                    data,
                    signature,
                    self.metadata.algorithm,
                )
                .await
        } else {
            let secret_id = self
                .metadata
                .secret_id
                .as_ref()
                .ok_or_else(|| VaultError::empty_secret_id("Failed to verify"))?;

            self.client.verify_sign(secret_id.as_str(), data, signature).await
        }
    }

    async fn serialize(&self) -> anyhow::Result<ProtectedMemory> {
        anyhow::bail!("Serialization is not supported for HashiCorp-backed secrets");
    }
}

pub struct BlobHashicorp {
    metadata: Metadata,
    client: Arc<Client>,
}

impl BlobHashicorp {
    pub fn new(metadata: Metadata, client: Arc<Client>) -> Self {
        Self { metadata, client }
    }
}

#[async_trait::async_trait]
impl Blob for BlobHashicorp {
    fn id(&self) -> Option<&SecretId> {
        self.metadata.secret_id.as_ref()
    }

    fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    async fn data(&self) -> anyhow::Result<ProtectedMemory> {
        let secret_id = self
            .metadata
            .secret_id
            .as_ref()
            .ok_or_else(|| VaultError::empty_secret_id("Failed to read blob data"))?;
        read_blob_data(&self.client, secret_id).await
    }
}

async fn read_blob_data(client: &Client, secret_id: &SecretId) -> anyhow::Result<ProtectedMemory> {
    let blob_data = client.read_blob(secret_id.as_str()).await?;
    let bytes = utils::b64::decode(&blob_data.data)
        .map_err(|reason| anyhow::anyhow!("data of secret '{secret_id}': {reason}"))?;
    ProtectedMemory::from_slice(&bytes).await
}

pub struct HashicorpStorage {
    client: Arc<Client>,
    crypto_factory: Box<dyn CryptoFactory>,
    prefer_local_crypto: bool,
}

impl HashicorpStorage {
    pub async fn new(
        api_key: ProtectedMemory,
        url: &str,
        namespace: Option<&str>,
        crypto_factory: Box<dyn CryptoFactory>,
        prefer_local_crypto: bool,
    ) -> anyhow::Result<Self> {
        let mut client = Client::new(url, api_key)?;
        if let Some(namespace) = namespace {
            client = client.with_namespace(namespace);
        }
        Ok(Self { client: Arc::new(client), crypto_factory, prefer_local_crypto })
    }

    pub async fn migrate() -> anyhow::Result<()> {
        Ok(())
    }

    fn algorithm_to_key_type(algorithm: Algorithm) -> anyhow::Result<String> {
        match algorithm {
            Algorithm::None | Algorithm::Aes256Gcm => {
                anyhow::bail!(VaultError::unsupported_algorithm(algorithm));
            }
            Algorithm::Ed25519 => Ok("ed25519".to_string()),
        }
    }

    fn already_exists(secret_id: &SecretId) -> VaultError {
        VaultError::already_exists(format!("Secret with id '{secret_id}' already exists"))
    }

    /// Refusal to complete an entry that an earlier call did not finish.
    fn other_key(secret_id: &SecretId, found: &str) -> VaultError {
        VaultError::already_exists(format!(
            "Secret with id '{secret_id}' is stored without its metadata and holds {found}; \
             it was not changed. Use another id, or retry with the secret that was first stored"
        ))
    }

    /// An entry with metadata is complete and must not be generated again.
    async fn refuse_complete_entry(&self, secret_id: &SecretId) -> anyhow::Result<()> {
        if self.load_metadata(secret_id).await?.is_some() {
            anyhow::bail!(Self::already_exists(secret_id));
        }
        Ok(())
    }

    /// The stored blob, whether or not it has metadata.
    async fn find_blob(&self, secret_id: &SecretId) -> anyhow::Result<Option<ProtectedMemory>> {
        match read_blob_data(&self.client, secret_id).await {
            Ok(data) => Ok(Some(data)),
            Err(error)
                if error
                    .downcast_ref::<VaultError>()
                    .is_some_and(|e| e.code() == VaultError::NOT_FOUND) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether an earlier call stored exactly `data` and only the metadata is
    /// missing. Another secret without metadata is refused in the modes that
    /// create entries: no listing shows it, so nobody chose to replace it.
    async fn is_unfinished_blob(
        &self,
        secret_id: &SecretId,
        data: &ProtectedMemory,
        mode: StoreMode,
    ) -> anyhow::Result<bool> {
        if mode == StoreMode::ReplaceExists || self.load_metadata(secret_id).await?.is_some() {
            return Ok(false);
        }
        let Some(stored) = self.find_blob(secret_id).await? else {
            return Ok(false);
        };
        if !stored.eq_pm(data).await? {
            anyhow::bail!(Self::other_key(secret_id, "a different secret"));
        }
        Ok(true)
    }

    /// The same rule for a key pair, which is compared by its public key.
    async fn is_unfinished_key(
        &self,
        secret_id: &SecretId,
        secret: &Secret,
        mode: StoreMode,
    ) -> anyhow::Result<bool> {
        if mode == StoreMode::ReplaceExists {
            return Ok(false);
        }
        let Some(stored) = self.client.find_key(secret_id.as_str()).await? else {
            return Ok(false);
        };
        if self.load_metadata(secret_id).await?.is_some() {
            if mode == StoreMode::NewOnly {
                anyhow::bail!(Self::already_exists(secret_id));
            }
            return Ok(false);
        }

        let public_key = secret
            .as_keypair()?
            .public_key()
            .await?
            .ok_or_else(|| VaultError::empty_public_key("Failed to store secret"))?;
        let metadata = secret.metadata();
        if stored.key_type != Self::algorithm_to_key_type(metadata.algorithm)?
            || stored.latest_public_key()? != public_key
        {
            anyhow::bail!(Self::other_key(secret_id, "a different key"));
        }
        if stored.exportable != metadata.extractable {
            anyhow::bail!(Self::other_key(secret_id, "the same key with another export setting"));
        }
        Ok(true)
    }
}

#[async_trait::async_trait]
impl Storage for HashicorpStorage {
    async fn flush(&self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn generate_secret(
        &self,
        spec: &SecretSpec,
        secret_id: &SecretId,
    ) -> anyhow::Result<Secret> {
        let metadata = Metadata::from_spec(Some(secret_id), spec);

        match spec.algorithm {
            Algorithm::Aes256Gcm => {
                anyhow::bail!(VaultError::unsupported_algorithm(spec.algorithm));
            }
            Algorithm::Ed25519 => {
                self.refuse_complete_entry(secret_id).await?;
                let key_type = HashicorpStorage::algorithm_to_key_type(spec.algorithm)?;
                let name = secret_id.as_str();
                if self.client.find_key(name).await?.is_none() {
                    self.client.create_key(name, &key_type, spec.extractable).await?;
                }
                // The server answers a create request for a used name with
                // success and keeps the old key, so the key is read back.
                let stored = self
                    .client
                    .find_key(name)
                    .await?
                    .ok_or_else(|| VaultError::not_found(format!("Key '{name}' not found")))?;
                if stored.imported_key
                    || stored.key_type != key_type
                    || stored.exportable != spec.extractable
                {
                    anyhow::bail!(Self::other_key(
                        secret_id,
                        "a key that was imported or has another type or export setting"
                    ));
                }
                // cas=0: only write metadata if it doesn't exist yet
                self.client.set_metadata(secret_id.as_str(), &metadata, Some(0)).await?;
                self.load(secret_id).await
            }
            Algorithm::None => {
                let key_material = KeyMaterial::generate_new(
                    spec.algorithm,
                    spec.size,
                    self.crypto_factory.new_crypto()?.as_ref(),
                )
                .await?;

                let pvt_key = key_material
                    .secret_key
                    .as_ref()
                    .ok_or_else(|| VaultError::empty_secret_key("Failed to generate secret"))?;

                self.refuse_complete_entry(secret_id).await?;
                match self.find_blob(secret_id).await? {
                    // Stored by a call that did not finish and so never
                    // returned it. It is kept as the generated secret.
                    Some(stored) if stored.len().await == pvt_key.len().await => {}
                    Some(_) => {
                        anyhow::bail!(Self::other_key(secret_id, "a secret of another size"))
                    }
                    None => {
                        let data_b64 = utils::b64::encode(&pvt_key.lock().await?);
                        // write_blob() with NewOnly uses cas=0 internally for atomic create
                        self.client
                            .write_blob(secret_id.as_str(), &data_b64, StoreMode::NewOnly, None)
                            .await?;
                    }
                }
                // cas=0: only write metadata if it doesn't exist yet.
                self.client.set_metadata(secret_id.as_str(), &metadata, Some(0)).await?;
                self.load(secret_id).await
            }
        }
    }

    async fn store(&self, secret: &Secret, mode: StoreMode) -> anyhow::Result<()> {
        let metadata = secret.metadata();
        let secret_id = metadata
            .secret_id
            .as_ref()
            .ok_or_else(|| VaultError::empty_secret_id("Failed to store secret"))?;

        // The secret is written first and its metadata second. When only the
        // first write of an earlier call took place, the metadata is added
        // and the stored secret is left as it is.
        match metadata.algorithm {
            Algorithm::None => {
                let blob = secret.as_blob()?;
                let data = blob.data().await?;

                if !self.is_unfinished_blob(secret_id, &data, mode).await? {
                    let data_b64 = utils::b64::encode(&data.lock().await?);
                    self.client.write_blob(secret_id.as_str(), &data_b64, mode, None).await?;
                }
                self.client.set_metadata(secret_id.as_str(), metadata, None).await?;
            }
            Algorithm::Ed25519 => {
                if !self.is_unfinished_key(secret_id, secret, mode).await? {
                    self.client.import_secret_ed25519(secret, mode).await?;
                }
                self.client.set_metadata(secret_id.as_str(), metadata, None).await?;
            }
            _ => {
                anyhow::bail!(VaultError::unsupported_algorithm(metadata.algorithm));
            }
        }

        Ok(())
    }

    async fn store_vec(
        &self,
        _secrets: Vec<(ProtectedMemory, Metadata, StoreMode)>,
    ) -> anyhow::Result<()> {
        // TODO: implement
        anyhow::bail!("store_vec is not implemented")
    }

    async fn load(&self, secret_id: &SecretId) -> anyhow::Result<Secret> {
        let metadata = self.load_metadata(secret_id).await?.ok_or_else(|| {
            VaultError::not_found(format!("Metadata with id '{}' not found", secret_id))
        })?;
        let secret = match metadata.algorithm.payload_type() {
            PayloadType::Blob => {
                Secret::Blob { blob: Box::new(BlobHashicorp::new(metadata, self.client.clone())) }
            }
            PayloadType::KeyPair => {
                let crypto = if metadata.extractable && self.prefer_local_crypto {
                    Some(self.crypto_factory.new_crypto()?)
                } else {
                    None
                };

                Secret::KeyPair {
                    keypair: Box::new(
                        KeyPairHashicorp::new(
                            metadata,
                            self.client.clone(),
                            crypto,
                            self.prefer_local_crypto,
                        )
                        .await?,
                    ),
                }
            }
            PayloadType::SymmetricKey => {
                anyhow::bail!(VaultError::unsupported_algorithm(metadata.algorithm))
            }
        };

        Ok(secret)
    }

    async fn delete(&self, secret_id: &SecretId) -> anyhow::Result<()> {
        let metadata = self.client.get_metadata(secret_id.as_str()).await?.ok_or_else(|| {
            anyhow::anyhow!(VaultError::empty_metadata(format!(
                "Metadata with id '{}' not found",
                secret_id
            )))
        })?;

        if metadata.is_blob() {
            self.client.delete_blob(secret_id.as_str()).await?;
        } else {
            self.client.delete_key(secret_id.as_str()).await?;
        }

        self.client.delete_metadata(secret_id.as_str()).await?;

        Ok(())
    }

    async fn list_metadata(&self) -> anyhow::Result<Vec<Metadata>> {
        let mut metas = Vec::new();

        // Transit keys
        let transit_keys = self.client.list_keys().await?;
        for secret_id in transit_keys {
            let meta = self.load_metadata(&secret_id.as_str().into()).await?;

            if let Some(m) = meta {
                metas.push(m);
            }
        }

        // KV blobs
        let blob_names = self.client.list_blobs().await?;
        for secret_id in blob_names {
            let meta = self.load_metadata(&secret_id.as_str().into()).await?;
            if let Some(m) = meta {
                metas.push(m);
            }
        }

        Ok(metas)
    }

    async fn load_metadata(&self, secret_id: &SecretId) -> anyhow::Result<Option<Metadata>> {
        let metadata = self.client.get_metadata(secret_id.as_str()).await?;
        Ok(metadata)
    }

    fn format_version(&self) -> anyhow::Result<u32> {
        Ok(1)
    }
}
