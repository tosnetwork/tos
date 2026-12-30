/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
/// Hashes a plaintext password with Argon2id and a random salt.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    use argon2::PasswordHasher;
    let salt =
        argon2::password_hash::SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let hash = argon2::Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2id hash.
/// Returns `true` if the password is correct, `false` otherwise.
pub fn verify_password(password: &str, hash: &str) -> anyhow::Result<bool> {
    use argon2::PasswordVerifier;
    let hash = argon2::PasswordHash::new(hash)
        .map_err(|e| anyhow::anyhow!("invalid password hash: {e}"))?;
    Ok(argon2::Argon2::default().verify_password(password.as_bytes(), &hash).is_ok())
}

/// Bytes of a key that `derive_key` makes.
pub const DERIVED_KEY_BYTES: usize = 32;
/// Bytes of the salt that `derive_key` takes.
pub const DERIVED_KEY_SALT_BYTES: usize = 16;
/// The fixed cost of `derive_key`: Argon2id version 0x13 with 64 MiB of memory, three
/// passes and one lane. A file that names this text was sealed with exactly this cost.
pub const DERIVED_KEY_COST: &str = "argon2id-v19-m65536-t3-p1";
const DERIVED_KEY_MEMORY_KIB: u32 = 65_536;
const DERIVED_KEY_PASSES: u32 = 3;
const DERIVED_KEY_LANES: u32 = 1;

/// Derives a symmetric key from a passphrase and a salt with Argon2id at the fixed cost
/// `DERIVED_KEY_COST`. The same passphrase and salt always give the same key. The caller
/// owns both the passphrase and the key and must wipe them.
pub fn derive_key(
    passphrase: &[u8],
    salt: &[u8; DERIVED_KEY_SALT_BYTES],
    key: &mut [u8; DERIVED_KEY_BYTES],
) -> anyhow::Result<()> {
    let params = argon2::Params::new(
        DERIVED_KEY_MEMORY_KIB,
        DERIVED_KEY_PASSES,
        DERIVED_KEY_LANES,
        Some(DERIVED_KEY_BYTES),
    )
    .map_err(|e| anyhow::anyhow!("invalid key derivation cost: {e}"))?;
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase, salt, key)
        .map_err(|e| anyhow::anyhow!("key derivation failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_derived_key_follows_from_the_passphrase_and_the_salt() -> anyhow::Result<()> {
        let derive = |passphrase: &[u8], salt: u8| -> anyhow::Result<[u8; DERIVED_KEY_BYTES]> {
            let mut key = [0; DERIVED_KEY_BYTES];
            derive_key(passphrase, &[salt; DERIVED_KEY_SALT_BYTES], &mut key)?;
            Ok(key)
        };
        let key = derive(b"correct horse battery", 1)?;
        // The key that another implementation of Argon2id gives for this passphrase,
        // this salt and the cost that `DERIVED_KEY_COST` names.
        assert_eq!(
            hex::encode(key),
            "f56c8a697a93cf18e467c1d85a0ec9e40b78482157ad4993231bf4f06af03719"
        );
        assert_eq!(key, derive(b"correct horse battery", 1)?);
        assert_ne!(key, derive(b"correct horse batterz", 1)?);
        assert_ne!(key, derive(b"correct horse battery", 2)?);
        Ok(())
    }
}
