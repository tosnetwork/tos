/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    crypto::key_material::KeyMaterial,
    errors::error::VaultError,
    memory::protected_memory::ProtectedMemory,
    storage::{server_address, utils},
    types::{metadata::Metadata, secret::Secret, store_mode::StoreMode},
    utils::json,
};
use rand::RngCore;
use rsa::pkcs8::DecodePublicKey;
use std::collections::HashMap;
use zeroize::Zeroize;

#[allow(dead_code)]
pub enum KeyMode {
    Encryption,
    Signing,
}

#[derive(serde::Serialize)]
pub struct CreateKeyRequest {
    #[serde(rename = "type")]
    key_type: String,
    exportable: bool,
}

#[derive(serde::Deserialize)]
pub struct ExportKeyData {
    keys: HashMap<String, String>,
}

impl zeroize::Zeroize for ExportKeyData {
    fn zeroize(&mut self) {
        for (_k, v) in self.keys.iter_mut() {
            v.zeroize();
        }
        self.keys.clear();
    }
}

impl Drop for ExportKeyResponse {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(serde::Deserialize)]
pub struct ExportKeyResponse {
    data: ExportKeyData,
}

impl zeroize::Zeroize for ExportKeyResponse {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

#[derive(serde::Serialize)]
pub struct SignDataRequest {
    input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prehashed: Option<bool>,
}

#[derive(serde::Deserialize)]
pub struct SignDataResponse {
    data: SignDataData,
}

#[derive(serde::Deserialize)]
pub struct SignDataData {
    signature: String,
}

#[derive(serde::Serialize)]
pub struct VerifySignatureRequest {
    input: String,
    signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prehashed: Option<bool>,
}

#[derive(serde::Deserialize)]
pub struct VerifySignatureResponse {
    data: VerifySignatureData,
}

#[derive(serde::Deserialize)]
pub struct VerifySignatureData {
    valid: bool,
}

#[derive(serde::Deserialize)]
pub struct WrappingKeyData {
    public_key: String,
}

#[derive(serde::Deserialize)]
pub struct WrappingKeyResponse {
    data: WrappingKeyData,
}

#[derive(serde::Serialize)]
pub struct ImportKeyRequest {
    ciphertext: String,
    #[serde(rename = "type")]
    key_type: String,
    exportable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_replacement: Option<bool>,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub struct KeyInfo {
    #[serde(default)]
    pub certificate_chain: String,
    pub creation_time: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub hybrid_public_key: String,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub struct KeyInfoData {
    #[serde(rename = "type")]
    pub key_type: String,
    #[serde(default)]
    pub exportable: bool,
    #[serde(default)]
    pub keys: HashMap<String, KeyInfo>,
    #[serde(default)]
    pub latest_version: i32,
}

impl KeyInfoData {
    /// The public key of the version that is used for signing.
    pub fn latest_public_key(&self) -> anyhow::Result<Vec<u8>> {
        let info = self
            .keys
            .get(&self.latest_version.to_string())
            .ok_or_else(|| VaultError::empty_public_key("the latest key version is not listed"))?;
        utils::b64::decode(&info.public_key)
            .map_err(|reason| anyhow::anyhow!("public key of the stored key: {reason}"))
    }
}

#[derive(serde::Deserialize)]
pub struct KeyInfoResponse {
    pub data: KeyInfoData,
}

#[derive(serde::Deserialize, Default)]
pub struct ListKeysData {
    pub keys: Vec<String>,
}

#[derive(serde::Deserialize, Default)]
pub struct ListKeysResponse {
    pub data: ListKeysData,
}

#[derive(serde::Serialize)]
pub struct UpdateKeyConfigRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    deletion_allowed: Option<bool>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BlobData {
    pub data: String,
    pub created_at: String,
}

#[derive(serde::Deserialize)]
pub struct KVDataWrapper<T> {
    pub data: T,
}

#[derive(serde::Deserialize)]
pub struct KVReadResponse<T> {
    pub data: KVDataWrapper<T>,
}

pub struct Client {
    client: reqwest::Client,
    addr: String,
    token: ProtectedMemory,
}

impl Client {
    pub fn new(addr: &str, token: ProtectedMemory) -> anyhow::Result<Self> {
        let url = server_address::parse_server_address(addr)?;
        let client = server_address::build_client(&url)?;
        // Requests are built from the address that was checked, not from its text.
        let addr = format!("{}/v1", url.as_str().trim_end_matches('/'));

        Ok(Self { client, addr, token })
    }

    pub fn with_namespace(self, namespace: &str) -> Self {
        Self { addr: format!("{}/{namespace}", self.addr), ..self }
    }

    pub async fn enable_transit(&self) -> anyhow::Result<()> {
        let payload = serde_json::json!({
            "type": "transit"
        });

        let url = format!("{}/sys/mounts/transit", &self.addr);

        let response: reqwest::Response =
            self.do_request_raw_rs(reqwest::Method::POST, &url, Some(&payload)).await?;

        if response.status().is_success() {
            Ok(())
        } else if response.status().as_u16() == 400 {
            let error_text = response.text().await?;
            if !error_text.contains("path is already in use") {
                anyhow::bail!("Failed to enable transit: {error_text}");
            }

            Ok(())
        } else {
            let error_text = response.text().await?;
            anyhow::bail!("Failed to enable transit: {error_text}");
        }
    }

    pub async fn create_key(
        &self,
        secret_name: &str,
        key_type: &str,
        exportable: bool,
    ) -> anyhow::Result<()> {
        let payload = CreateKeyRequest { key_type: key_type.to_string(), exportable };

        let url = format!("{}/transit/keys/{}", &self.addr, Self::escape(secret_name));
        let response: reqwest::Response =
            self.do_request_raw_rs(reqwest::Method::POST, &url, Some(&payload)).await?;

        let res_status = response.status();
        let response_payload = response.text().await?;

        if res_status.is_success() {
            // For a used name the server keeps the old key and only warns.
            if response_payload.contains("already existed") {
                anyhow::bail!(VaultError::already_exists(format!(
                    "Key '{secret_name}' was stored by another call at the same time"
                )));
            }
            Ok(())
        } else if res_status.as_u16() == 400 {
            if response_payload.contains("already exists") {
                anyhow::bail!("Key already exists");
            } else {
                anyhow::bail!("Failed to create key: {response_payload}");
            }
        } else {
            anyhow::bail!("Failed to create key: {response_payload}");
        }
    }

    pub async fn export_key(
        &self,
        secret_name: &str,
        key_mode: KeyMode,
    ) -> anyhow::Result<ProtectedMemory> {
        let url = match key_mode {
            KeyMode::Encryption => {
                format!(
                    "{}/transit/export/encryption-key/{}",
                    &self.addr,
                    Self::escape(secret_name)
                )
            }
            KeyMode::Signing => {
                format!("{}/transit/export/signing-key/{}", &self.addr, Self::escape(secret_name))
            }
        };

        let result: ExportKeyResponse = self
            .do_request_no_body(reqwest::Method::GET, &url)
            .await?
            .ok_or_else(|| VaultError::not_found(format!("Key '{}' not found", secret_name)))?;

        if result.data.keys.is_empty() {
            anyhow::bail!("No keys were found");
        }

        let latest_version = result
            .data
            .keys
            .keys()
            .filter_map(|v| v.parse::<u64>().ok())
            .max()
            .ok_or_else(|| anyhow::anyhow!("No keys were found"))?
            .to_string();

        let key_b64 = result.data.keys.get(&latest_version).ok_or_else(|| {
            anyhow::anyhow!("Version {} not found in exported keys", latest_version)
        })?;

        // TODO: make b64::decode implementation without allocation
        let key_bytes = utils::b64::decode(key_b64)
            .map_err(|reason| anyhow::anyhow!("exported key '{secret_name}': {reason}"))?;

        if key_bytes.len() != 64 {
            anyhow::bail!(VaultError::invalid_private_key(format!(
                "Private key data expected to be 64 bytes, but actual size is {} bytes",
                key_bytes.len()
            )));
        }

        let key_pd = ProtectedMemory::from_slice(key_bytes[..32].try_into().unwrap()).await?;

        Ok(key_pd)
    }

    /// The transit key of this name, or `None` when the server says there is
    /// none. Every other failure is an error.
    pub async fn find_key(&self, secret_name: &str) -> anyhow::Result<Option<KeyInfoData>> {
        let url = format!("{}/transit/keys/{}", &self.addr, { Self::escape(secret_name) });
        let response: Option<KeyInfoResponse> =
            self.do_request_no_body(reqwest::Method::GET, &url).await?;
        Ok(response.map(|response| response.data))
    }

    pub async fn import_secret_ed25519(
        &self,
        secret: &Secret,
        mode: StoreMode,
    ) -> anyhow::Result<()> {
        // Get wrapping key from Vault
        let url = format!("{}/transit/wrapping_key", &self.addr);
        let result: WrappingKeyResponse = self
            .do_request_no_body(reqwest::Method::GET, &url)
            .await?
            .ok_or_else(|| VaultError::not_found("The transit wrapping key was not found"))?;
        let wrapping_key = rsa::RsaPublicKey::from_public_key_pem(&result.data.public_key)?;

        // Generate ephemeral AES-256 key
        let mut aes_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut aes_key);

        // Get the private key data
        let keypair = match secret {
            Secret::SymmetricKey { .. } | Secret::Blob { .. } => {
                anyhow::bail!(VaultError::unsupported_algorithm(secret.metadata().algorithm));
            }
            Secret::KeyPair { keypair } => keypair,
        };
        // A key that must not be extracted can still be stored, as in a vault
        // file. The server then keeps it as a key that it never exports.
        let private_key = if secret.metadata().extractable {
            keypair.private_key().await?
        } else {
            KeyMaterial::deserialize(&keypair.serialize().await?.lock().await?)
                .await?
                .secret_key
                .ok_or_else(|| VaultError::empty_secret_key("Failed to import"))?
        };
        let private_key_lock = private_key.lock().await?;
        let private_key_data: &[u8] = &private_key_lock;

        // Convert raw Ed25519 seed to PKCS#8 DER format
        let signing_key =
            ed25519_dalek::SigningKey::from_bytes(private_key_data.try_into().map_err(|_| {
                VaultError::encryption_failed(
                    "Invalid Ed25519 key length, expected 32 bytes".to_string(),
                )
            })?);

        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let pkcs8_der = signing_key.to_pkcs8_der().map_err(|e| {
            VaultError::encryption_failed(format!("Failed to encode PKCS#8: {}", e))
        })?;
        let pkcs8_bytes = pkcs8_der.as_bytes();

        // Wrap target key with AES-KWP (Key Wrap with Padding)
        use aes_kw::Kek;
        let kek = Kek::<aes::Aes256>::from(aes_key);

        // AES-KWP output size: input padded to 8-byte boundary + 8 bytes for integrity check
        let padded_len = pkcs8_bytes.len().next_multiple_of(8);
        let wrapped_key_len = padded_len + 8;
        let mut wrapped_key = vec![0u8; wrapped_key_len];

        kek.wrap_with_padding(pkcs8_bytes, &mut wrapped_key)
            .map_err(|e| VaultError::encryption_failed(format!("AES-KWP wrap failed: {:?}", e)))?;

        // Wrap AES key with RSA-OAEP
        let wrapped_aes = wrapping_key.encrypt(
            &mut rand::thread_rng(),
            rsa::Oaep::new::<sha2::Sha256>(),
            &aes_key,
        )?;

        aes_key.zeroize();

        // Combine: wrapped_aes_key || wrapped_target_key
        let mut combined = Vec::with_capacity(wrapped_aes.len() + wrapped_key.len());
        combined.extend_from_slice(&wrapped_aes);
        combined.extend_from_slice(&wrapped_key);

        // Import request
        let allow_replacement = match mode {
            StoreMode::NewOnly => false,
            StoreMode::ReplaceExists => true,
            StoreMode::CreateOrReplace => true,
        };

        let request = ImportKeyRequest {
            ciphertext: utils::b64::encode(&combined),
            key_type: "ed25519".to_string(),
            exportable: secret.metadata().extractable,
            allow_replacement: Some(allow_replacement),
        };

        let secret_id = match &secret.metadata().secret_id {
            Some(secret_id) => secret_id,
            None => {
                anyhow::bail!(VaultError::empty_secret_id("Failed to import"));
            }
        };

        // A new version would replace the key in use, so a new-only import
        // always asks for a new key, which the server refuses for a used name.
        let stored = match mode {
            StoreMode::NewOnly => None,
            _ => self.find_key(secret_id.as_str()).await?,
        };
        let url = if let Some(stored) = stored {
            // A new version cannot change this setting of the stored key.
            if stored.exportable != secret.metadata().extractable {
                anyhow::bail!(VaultError::already_exists(format!(
                    "Key '{secret_id}' is stored with another export setting and cannot be \
                     replaced; delete it first or use another id"
                )));
            }
            format!(
                "{}/transit/keys/{}/import_version",
                &self.addr,
                Self::escape(secret_id.as_str())
            )
        } else {
            format!("{}/transit/keys/{}/import", &self.addr, Self::escape(secret_id.as_str()))
        };

        let response = self.do_request_raw_rs(reqwest::Method::POST, &url, Some(&request)).await?;

        let status = response.status();
        let response_text = response.text().await?;

        if status.is_success() {
            Ok(())
        } else if status.as_u16() == 400 && response_text.contains("already exists") {
            anyhow::bail!("Key '{}' already exists", &secret_id);
        } else if response_text.contains("can only be used with an imported key") {
            anyhow::bail!(VaultError::already_exists(format!(
                "Key '{secret_id}' was generated by the vault server and cannot be replaced by an \
                 imported key; delete it first or use another id"
            )));
        } else {
            anyhow::bail!("Failed to import key: {}", response_text)
        }
    }

    pub async fn sign(&self, secret_name: &str, message: &[u8]) -> anyhow::Result<Vec<u8>> {
        let message_b64 = utils::b64::encode(message);

        let rq = SignDataRequest {
            input: message_b64.clone(),
            hash_algorithm: None,
            signature_algorithm: None,
            prehashed: None,
        };

        let url = format!("{}/transit/sign/{}", &self.addr, Self::escape(secret_name));
        let result: SignDataResponse = self
            .do_request(reqwest::Method::POST, &url, Some(&rq))
            .await?
            .ok_or_else(|| VaultError::not_found(format!("Key '{}' not found", secret_name)))?;

        let parts: Vec<&str> = result.data.signature.split(':').collect();
        let signature = utils::b64::decode(
            parts.get(2).ok_or_else(|| anyhow::anyhow!("Malformed signature format from Vault"))?,
        )?;
        Ok(signature)
    }

    pub async fn verify_sign(
        &self,
        secret_name: &str,
        message: &[u8],
        signature: &[u8],
    ) -> anyhow::Result<()> {
        let message_b64 = utils::b64::encode(message);
        let vault_signature = format!("vault:v1:{}", utils::b64::encode(signature));

        let rq = VerifySignatureRequest {
            input: message_b64.clone(),
            signature: vault_signature,
            hash_algorithm: None,
            signature_algorithm: None,
            prehashed: None,
        };

        let url = format!("{}/transit/verify/{}", &self.addr, Self::escape(secret_name));
        let result: VerifySignatureResponse = self
            .do_request(reqwest::Method::POST, &url, Some(&rq))
            .await?
            .ok_or_else(|| VaultError::not_found(format!("Key '{}' not found", secret_name)))?;

        if !result.data.valid {
            anyhow::bail!("Signature invalid");
        }

        Ok(())
    }

    pub async fn list_keys(&self) -> anyhow::Result<Vec<String>> {
        let url = format!("{}/transit/keys", &self.addr);
        let result: Option<ListKeysResponse> =
            self.do_request_no_body(reqwest::Method::from_bytes("LIST".as_bytes())?, &url).await?;
        Ok(result.unwrap_or_default().data.keys)
    }

    pub async fn delete_key(&self, secret_name: &str) -> anyhow::Result<()> {
        let config_url =
            format!("{}/transit/keys/{}/config", &self.addr, Self::escape(secret_name));
        let config_request = UpdateKeyConfigRequest { deletion_allowed: Some(true) };

        let config_response = self
            .do_request_raw_rs(reqwest::Method::POST, &config_url, Some(&config_request))
            .await?;

        let config_status = config_response.status();
        if !config_status.is_success() {
            let error_text = config_response.text().await?;
            if config_status.as_u16() == 404 {
                anyhow::bail!(VaultError::not_found(format!("Key '{}' not found", secret_name)));
            }
            anyhow::bail!("Failed to enable deletion for key '{}': {}", secret_name, error_text);
        }

        let delete_url = format!("{}/transit/keys/{}", &self.addr, Self::escape(secret_name));
        let delete_response =
            self.do_request_raw_rs::<()>(reqwest::Method::DELETE, &delete_url, None).await?;

        let delete_status = delete_response.status();
        if delete_status.is_success() {
            Ok(())
        } else {
            let error_text = delete_response.text().await?;
            if delete_status.as_u16() == 404 {
                anyhow::bail!(VaultError::not_found(format!("Key '{}' not found", secret_name)));
            }
            anyhow::bail!("Failed to delete key '{}': {}", secret_name, error_text)
        }
    }

    pub async fn set_metadata(
        &self,
        secret_name: &str,
        metadata: &Metadata,
        cas: Option<u64>,
    ) -> anyhow::Result<()> {
        let url =
            format!("{}/secret/data/transit-metadata/{}", &self.addr, Self::escape(secret_name));
        let mut payload = serde_json::json!({
                "data": metadata
        });
        if let Some(cas_value) = cas {
            payload["options"] = serde_json::json!({ "cas": cas_value });
        }
        let response = self.do_request_raw_rs(reqwest::Method::POST, &url, Some(&payload)).await?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            let error_text = response.text().await?;
            if status.as_u16() == 400 && error_text.contains("check-and-set") {
                anyhow::bail!(VaultError::already_exists(format!(
                    "Metadata for '{}' was stored by another call, or the server still keeps a \
                     deleted version of it",
                    secret_name
                )));
            }
            anyhow::bail!("Failed to set metadata: {}", error_text)
        }
    }

    pub async fn get_metadata(&self, secret_name: &str) -> anyhow::Result<Option<Metadata>> {
        let url =
            format!("{}/secret/data/transit-metadata/{}", &self.addr, Self::escape(secret_name));
        let response = self.do_request_raw_rs::<()>(reqwest::Method::GET, &url, None).await?;

        let status = response.status();
        if status.as_u16() == 404 {
            return Ok(None);
        }

        if !status.is_success() {
            let error_text = response.text().await?;
            anyhow::bail!("Failed to get metadata: {}", error_text)
        }

        let response_text = response.text().await?;
        let result: KVReadResponse<Metadata> =
            json::parse("vault metadata response", response_text.as_bytes())?;
        Ok(Some(result.data.data))
    }

    pub async fn delete_metadata(&self, secret_name: &str) -> anyhow::Result<()> {
        let url = format!(
            "{}/secret/metadata/transit-metadata/{}",
            &self.addr,
            Self::escape(secret_name)
        );

        let response = self.do_request_raw_rs::<()>(reqwest::Method::DELETE, &url, None).await?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else if status.as_u16() == 404 {
            anyhow::bail!(VaultError::not_found(format!("Metadata '{}' not found", secret_name)));
        } else {
            let error_text = response.text().await?;
            anyhow::bail!("Failed to delete metadata: {}", error_text)
        }
    }

    pub async fn write_blob(
        &self,
        secret_name: &str,
        data_b64: &str,
        mode: StoreMode,
    ) -> anyhow::Result<()> {
        let url = format!("{}/secret/data/blobs/{}", &self.addr, Self::escape(secret_name));

        let blob_data =
            BlobData { data: data_b64.to_string(), created_at: chrono::Utc::now().to_rfc3339() };
        let mut payload = serde_json::json!({ "data": blob_data });

        if mode == StoreMode::NewOnly {
            payload["options"] = serde_json::json!({ "cas": 0 }); //  CAS=0 for NewOnly: Vault will reject the write if the key already exists.
        }

        let response = self.do_request_raw_rs(reqwest::Method::POST, &url, Some(&payload)).await?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            let error_text = response.text().await?;
            if mode == StoreMode::NewOnly
                && status.as_u16() == 400
                && error_text.contains("check-and-set")
            {
                anyhow::bail!(VaultError::already_exists(format!(
                    "Secret with id '{}' already exists",
                    secret_name
                )));
            }
            anyhow::bail!("Failed to write blob: {}", error_text)
        }
    }

    /// The stored blob, or `None` when the server says there is none. Every
    /// other failure is an error.
    pub async fn find_blob(&self, secret_name: &str) -> anyhow::Result<Option<ProtectedMemory>> {
        let url = format!("{}/secret/data/blobs/{}", &self.addr, Self::escape(secret_name));
        let response: Option<KVReadResponse<BlobData>> =
            self.do_request_no_body(reqwest::Method::GET, &url).await?;
        let Some(response) = response else {
            return Ok(None);
        };
        let bytes = utils::b64::decode(&response.data.data.data)
            .map_err(|reason| anyhow::anyhow!("data of secret '{secret_name}': {reason}"))?;
        Ok(Some(ProtectedMemory::from_slice(&bytes).await?))
    }

    pub async fn delete_blob(&self, secret_name: &str) -> anyhow::Result<()> {
        let url = format!("{}/secret/metadata/blobs/{}", &self.addr, Self::escape(secret_name));

        let response = self.do_request_raw_rs::<()>(reqwest::Method::DELETE, &url, None).await?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else if status.as_u16() == 404 {
            anyhow::bail!(VaultError::not_found(format!("Blob '{}' not found", secret_name)));
        } else {
            let error_text = response.text().await?;
            anyhow::bail!("Failed to delete blob: {}", error_text)
        }
    }

    pub async fn list_blobs(&self) -> anyhow::Result<Vec<String>> {
        let url = format!("{}/secret/metadata/blobs", &self.addr);

        let result: Option<ListKeysResponse> =
            self.do_request_no_body(reqwest::Method::from_bytes("LIST".as_bytes())?, &url).await?;

        Ok(result.unwrap_or_default().data.keys)
    }

    async fn do_request_no_body<Rs>(
        &self,
        method: reqwest::Method,
        url: &str,
    ) -> anyhow::Result<Option<Rs>>
    where
        for<'a> Rs: serde::Deserialize<'a>,
    {
        self.do_request::<(), Rs>(method, url, None).await
    }

    async fn do_request<Rq, Rs>(
        &self,
        method: reqwest::Method,
        url: &str,
        rq: Option<&Rq>,
    ) -> anyhow::Result<Option<Rs>>
    where
        Rq: serde::Serialize + ?Sized,
        for<'a> Rs: serde::Deserialize<'a>,
    {
        let rs = self.do_request_raw_rs(method, url, rq).await?;

        if rs.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let is_success = rs.status().is_success();
        let rs_payload = rs.text().await?;

        if !is_success {
            anyhow::bail!("Request failed: {rs_payload}");
        }

        let result: Rs = json::parse("vault response", rs_payload.as_bytes())?;

        Ok(Some(result))
    }

    async fn do_request_raw_rs<Rq>(
        &self,
        method: reqwest::Method,
        url: &str,
        rq: Option<&Rq>,
    ) -> anyhow::Result<reqwest::Response>
    where
        Rq: serde::Serialize + ?Sized,
    {
        let mut rq_builder = self
            .client
            .request(method, url)
            .header("X-Vault-Token", self.token.lock().await?.as_ref());

        if let Some(rq_payload) = rq {
            rq_builder = rq_builder.json(rq_payload);
        };

        // The error names the requested URL unless it is taken out.
        rq_builder.send().await.map_err(|error| error.without_url().into())
    }

    fn escape(s: &str) -> String {
        urlencoding::encode(s).to_string()
    }
}
