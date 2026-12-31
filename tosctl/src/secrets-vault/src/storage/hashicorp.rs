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
        let public_key = client
            .find_key(secret_id.as_str())
            .await?
            .ok_or_else(|| only_metadata_left(secret_id))?
            .latest_public_key()?;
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
        let blob = self.client.find_blob(secret_id.as_str()).await?;
        blob.ok_or_else(|| only_metadata_left(secret_id).into())
    }
}

/// The secret itself is gone. An interrupted `delete` leaves this behind.
fn only_metadata_left(secret_id: &SecretId) -> VaultError {
    VaultError::not_found(format!(
        "Only the metadata of secret '{secret_id}' is left; delete the secret to remove it"
    ))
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

    /// Refusal to use or replace a secret that has no metadata. No listing
    /// shows it, so nobody can have chosen to replace it.
    fn unfinished(secret_id: &SecretId) -> VaultError {
        VaultError::already_exists(format!(
            "The server holds a different secret or export setting for '{secret_id}' without its \
             metadata, as after an interrupted call; nothing was replaced. Store the first secret \
             again to finish it, remove it with the server's own tools, or use another id"
        ))
    }

    async fn holds(&self, secret_id: &SecretId, is_blob: bool) -> anyhow::Result<bool> {
        let name = secret_id.as_str();
        Ok(if is_blob {
            self.client.find_blob(name).await?.is_some()
        } else {
            self.client.find_key(name).await?.is_some()
        })
    }

    /// Why an entry with this metadata cannot be created again.
    async fn already_exists(
        &self,
        secret_id: &SecretId,
        metadata: &Metadata,
    ) -> anyhow::Result<VaultError> {
        Ok(VaultError::already_exists(if self.holds(secret_id, metadata.is_blob()).await? {
            format!("Secret with id '{secret_id}' already exists")
        } else {
            only_metadata_left(secret_id).message().to_owned()
        }))
    }

    /// Whether the stored secret is this one, or `None` when there is none of
    /// its kind. A key pair is compared by its public key.
    async fn is_stored(
        &self,
        secret_id: &SecretId,
        secret: &Secret,
    ) -> anyhow::Result<Option<bool>> {
        let name = secret_id.as_str();
        if let Secret::Blob { blob } = secret {
            return match self.client.find_blob(name).await? {
                Some(stored) => Ok(Some(stored.eq_pm(&blob.data().await?).await?)),
                None => Ok(None),
            };
        }
        let Some(stored) = self.client.find_key(name).await? else {
            return Ok(None);
        };
        let metadata = secret.metadata();
        let public_key = secret.as_keypair()?.public_key().await?;
        Ok(Some(
            stored.key_type == Self::algorithm_to_key_type(metadata.algorithm)?
                && stored.exportable == metadata.extractable
                && Some(stored.latest_public_key()?) == public_key,
        ))
    }

    async fn write(
        &self,
        secret_id: &SecretId,
        secret: &Secret,
        mode: StoreMode,
    ) -> anyhow::Result<()> {
        if let Secret::Blob { blob } = secret {
            let data_b64 = utils::b64::encode(&blob.data().await?.lock().await?);
            self.client.write_blob(secret_id.as_str(), &data_b64, mode).await
        } else {
            self.client.import_secret_ed25519(secret, mode).await
        }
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
        if spec.algorithm == Algorithm::Aes256Gcm {
            anyhow::bail!(VaultError::unsupported_algorithm(spec.algorithm));
        }

        // Nothing that is stored is taken over: whether an interrupted call
        // generated it cannot be told from the server's answers.
        if let Some(existing) = self.load_metadata(secret_id).await? {
            anyhow::bail!(self.already_exists(secret_id, &existing).await?);
        }
        if self.holds(secret_id, false).await? || self.holds(secret_id, true).await? {
            anyhow::bail!(Self::unfinished(secret_id));
        }

        if metadata.is_blob() {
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
            let data_b64 = utils::b64::encode(&pvt_key.lock().await?);
            self.client.write_blob(secret_id.as_str(), &data_b64, StoreMode::NewOnly).await?;
        } else {
            let key_type = Self::algorithm_to_key_type(spec.algorithm)?;
            self.client.create_key(secret_id.as_str(), &key_type, spec.extractable).await?;
        }
        self.client.set_metadata(secret_id.as_str(), &metadata, Some(0)).await?;
        self.load(secret_id).await
    }

    async fn store(&self, secret: &Secret, mode: StoreMode) -> anyhow::Result<()> {
        let metadata = secret.metadata();
        let secret_id = metadata
            .secret_id
            .as_ref()
            .ok_or_else(|| VaultError::empty_secret_id("Failed to store secret"))?;
        if metadata.is_symmetric() {
            anyhow::bail!(VaultError::unsupported_algorithm(metadata.algorithm));
        }

        // Keys and blobs share one metadata record for each name.
        if let Some(existing) = self.load_metadata(secret_id).await? {
            if mode == StoreMode::NewOnly {
                anyhow::bail!(self.already_exists(secret_id, &existing).await?);
            }
            if existing.is_blob() != metadata.is_blob() {
                anyhow::bail!(VaultError::already_exists(format!(
                    "Secret with id '{secret_id}' is of another kind; delete it first or use \
                     another id"
                )));
            }
            self.write(secret_id, secret, mode).await?;
            return self.client.set_metadata(secret_id.as_str(), metadata, None).await;
        }
        if mode == StoreMode::ReplaceExists {
            anyhow::bail!(VaultError::not_found(format!("Secret '{secret_id}' not found")));
        }

        // The secret is written first and its metadata second. When only the
        // first write of an earlier call took place, the second one is added.
        if self.holds(secret_id, !metadata.is_blob()).await? {
            anyhow::bail!(Self::unfinished(secret_id));
        }
        match self.is_stored(secret_id, secret).await? {
            Some(true) => {}
            Some(false) => anyhow::bail!(Self::unfinished(secret_id)),
            None => self.write(secret_id, secret, StoreMode::NewOnly).await?,
        }
        self.client.set_metadata(secret_id.as_str(), metadata, Some(0)).await?;
        // Another client may have replaced the secret since it was compared.
        if self.is_stored(secret_id, secret).await? != Some(true) {
            anyhow::bail!(VaultError::already_exists(format!(
                "Secret with id '{secret_id}' was changed by another call at the same time; the \
                 given secret is not stored"
            )));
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
        } else if self.holds(secret_id, false).await? {
            // The server refuses to delete a key that is already gone.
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
