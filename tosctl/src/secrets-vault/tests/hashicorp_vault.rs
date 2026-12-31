/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! The remote vault backend against a server on this machine.
mod support;

use secrets_vault::{
    crypto::factory::{AutoCryptoFactory, CryptoFactory},
    errors::error::VaultError,
    types::{
        algorithm::Algorithm, metadata::Metadata, secret::Secret, secret_id::SecretId,
        secret_spec::SecretSpec, store_mode::StoreMode,
    },
    vault::SecretVault,
    vault_builder::SecretVaultBuilder,
};
use std::{future::Future, sync::Arc};
use support::{Fault, Server, TOKEN};

const NAME: &str = "wallet";
const TAG: &str = "role";
const KEY_METADATA: &str = "transit-metadata/wallet";
const FAULTS: [Fault; 3] = [Fault::RequestLost, Fault::Refused, Fault::AnswerLost];
const KINDS: [Algorithm; 2] = [Algorithm::Ed25519, Algorithm::None];

async fn open(server: &Server) -> Arc<SecretVault> {
    SecretVaultBuilder::from_url(&server.url()).await.expect("open the vault")
}

async fn secret(kind: Algorithm, byte: u8) -> Secret {
    secret_with(kind, byte, true).await
}

async fn secret_with(kind: Algorithm, byte: u8, extractable: bool) -> Secret {
    let id = SecretId::new(NAME);
    let metadata = Metadata::new(Some(&id), kind, extractable).with_tag(TAG, "primary");
    let crypto = AutoCryptoFactory {}.new_crypto().expect("crypto");
    Secret::from_raw_data(&[byte; 32], metadata, crypto).await.expect("secret")
}

fn spec(kind: Algorithm) -> SecretSpec {
    SecretSpec::new(kind).extractable(true).size(32).with_tag(TAG, "primary")
}

fn code(error: &anyhow::Error) -> Option<u16> {
    error.downcast_ref::<VaultError>().map(VaultError::code)
}

/// The secret loads again and is the one given.
async fn assert_complete(server: &Server, expected: &Secret, case: &str) {
    let loaded = open(server).await.get(&SecretId::new(NAME)).await;
    let loaded = loaded.unwrap_or_else(|error| panic!("{case}: not loadable: {error:#}"));
    assert!(loaded.eq_secret(expected).await.expect("compare"), "{case}: another secret");
}

/// How many versions of the secret itself the server holds.
fn secret_versions(server: &Server) -> usize {
    let stored = server.stored();
    let keys: usize = stored.keys.values().map(|key| key.seeds.len()).sum();
    keys + stored.values.get("blobs/wallet").map_or(0, Vec::len)
}

/// A server that holds the secret without its metadata.
async fn half_written(kind: Algorithm, byte: u8) -> Server {
    let server = Server::start();
    server.fail_write(2, Fault::RequestLost);
    let result = open(&server).await.put(&secret(kind, byte).await, StoreMode::NewOnly).await;
    assert!(result.is_err() && !server.fault_is_pending());
    assert_eq!(secret_versions(&server), 1);
    assert!(!server.stored().values.contains_key(KEY_METADATA));
    server
}

#[tokio::test]
async fn an_interrupted_store_is_completed_by_a_retry() {
    for kind in KINDS {
        for mode in [StoreMode::NewOnly, StoreMode::CreateOrReplace] {
            for write in [1, 2] {
                for fault in FAULTS {
                    let case = format!("{kind} {mode}, write {write}, {fault:?}");
                    let server = Server::start();
                    let secret = secret(kind, 7).await;
                    server.fail_write(write, fault);
                    let first = open(&server).await.put(&secret, mode).await;
                    assert!(first.is_err(), "{case}: the fault went unnoticed");
                    assert!(!server.fault_is_pending(), "{case}: the fault was not reached");

                    let retry = open(&server).await.put(&secret, mode).await;
                    let finished = write == 2 && fault == Fault::AnswerLost;
                    if finished && mode == StoreMode::NewOnly {
                        // Both writes took place, so the entry is complete.
                        let error = retry.expect_err(&case);
                        assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{case}");
                    } else {
                        retry.unwrap_or_else(|error| panic!("{case}: {error:#}"));
                    }
                    assert_complete(&server, &secret, &case).await;
                    if !finished {
                        assert_eq!(secret_versions(&server), 1, "{case}: written again");
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn generation_never_takes_over_a_stored_secret() {
    let id = SecretId::new(NAME);
    for kind in KINDS {
        // What an interrupted generation leaves, by the write it was cut at.
        for write in [1, 2] {
            for fault in FAULTS {
                let case = format!("{kind}, write {write}, {fault:?}");
                let server = Server::start();
                let vault = open(&server).await;
                server.fail_write(write, fault);
                assert!(vault.generate_secret(&spec(kind), &id).await.is_err(), "{case}");
                assert!(!server.fault_is_pending(), "{case}: the fault was not reached");
                let nothing_stored = write == 1 && fault != Fault::AnswerLost;
                assert_eq!(secret_versions(&server), usize::from(!nothing_stored), "{case}");
                if nothing_stored {
                    vault.generate_secret(&spec(kind), &id).await.expect(&case);
                }
                assert_generation_refused(&server, kind, &case).await;
            }
        }
        // What an interrupted store leaves, also of the other kind.
        for stored in KINDS {
            let case = format!("{kind} over a half-written {stored}");
            let server = half_written(stored, 7).await;
            let text = assert_generation_refused(&server, kind, &case).await;
            assert!(text.contains("remove it with the server's own tools"), "{text}");
        }
    }
}

async fn assert_generation_refused(server: &Server, kind: Algorithm, case: &str) -> String {
    let writes = || server.requests().iter().filter(|line| line.starts_with("POST")).count();
    let before = (server.stored(), writes());
    let result = open(server).await.generate_secret(&spec(kind), &SecretId::new(NAME)).await;
    let error = result.expect_err(case);
    assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{case}: {error:#}");
    assert_eq!((server.stored(), writes()), before, "{case}: a refused call wrote");
    error.to_string()
}

/// Runs `call`, and `other` while the request of `call` with `part` in its
/// "METHOD path" is held back.
async fn with_other_call<T>(
    server: &Server,
    part: &'static str,
    call: impl Future<Output = T>,
    other: impl Future<Output = ()>,
) -> T {
    let (arrived, go_on) = server.pause(part);
    let other = async {
        arrived.await.expect("the request arrives");
        other.await;
        go_on.send(()).expect("the request waits");
    };
    let both = async { tokio::join!(call, other).0 };
    // A call that never sends the request must fail the test, not stop it.
    let limit = std::time::Duration::from_secs(60);
    tokio::time::timeout(limit, both).await.expect("the request was not sent")
}

const METADATA_WRITE: &str = "POST /v1/secret/data/transit-metadata";

#[tokio::test]
async fn completion_fails_when_the_secret_was_completed_and_replaced_meanwhile() {
    for kind in KINDS {
        for mode in [StoreMode::NewOnly, StoreMode::CreateOrReplace] {
            let server = half_written(kind, 7).await;
            let (vault, other) = (open(&server).await, open(&server).await);
            let (first, second) = (secret(kind, 7).await, secret(kind, 8).await);
            let mut stored = None;
            let result = with_other_call(&server, METADATA_WRITE, vault.put(&first, mode), async {
                other.put(&first, StoreMode::NewOnly).await.expect("complete");
                other.put(&second, StoreMode::CreateOrReplace).await.expect("replace");
                stored = Some(server.stored());
            })
            .await;
            let error = result.expect_err("success for a secret that is not stored");
            assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{error:#}");
            assert_eq!(Some(server.stored()), stored, "{kind} {mode}: the metadata was replaced");
        }
    }
}

#[tokio::test]
async fn completion_fails_when_the_secret_was_deleted_and_stored_anew_meanwhile() {
    for kind in KINDS {
        let server = half_written(kind, 7).await;
        let (vault, other) = (open(&server).await, open(&server).await);
        let (first, second) = (secret(kind, 7).await, secret(kind, 8).await);
        let call = vault.put(&first, StoreMode::NewOnly);
        let result = with_other_call(&server, METADATA_WRITE, call, async {
            other.put(&first, StoreMode::NewOnly).await.expect("complete");
            other.delete(&SecretId::new(NAME)).await.expect("delete");
            server.fail_write(2, Fault::RequestLost);
            assert!(other.put(&second, StoreMode::NewOnly).await.is_err());
        })
        .await;
        let error = result.expect_err("success for a secret that is not stored");
        assert!(error.to_string().contains("the given secret is not stored"), "{error:#}");
        assert_eq!(secret_versions(&server), 1);
    }
}

#[tokio::test]
async fn generation_does_not_replace_metadata_that_is_stored_meanwhile() {
    let id = SecretId::new(NAME);
    let server = Server::start();
    let (vault, other) = (open(&server).await, open(&server).await);
    let spec = spec(Algorithm::Ed25519);
    let mut stored = None;
    let call = vault.generate_secret(&spec, &id);
    let result = with_other_call(&server, METADATA_WRITE, call, async {
        // The other client takes the generated key and completes the entry.
        let seed = server.stored().keys[NAME].seeds[0];
        let metadata = Metadata::new(Some(&id), Algorithm::Ed25519, true).with_tag(TAG, "other");
        let crypto = AutoCryptoFactory {}.new_crypto().expect("crypto");
        let same = Secret::from_raw_data(&seed, metadata, crypto).await.expect("secret");
        other.put(&same, StoreMode::NewOnly).await.expect("complete");
        stored = Some(server.stored());
    })
    .await;
    assert_eq!(code(&result.expect_err("replaced")), Some(VaultError::ALREADY_EXISTS));
    assert_eq!(Some(server.stored()), stored);
}

#[tokio::test]
async fn a_new_entry_does_not_replace_one_that_is_stored_meanwhile() {
    let id = SecretId::new(NAME);
    for kind in KINDS {
        // The request that is held back comes after the check of the name.
        let parts: &[&str] = match kind {
            Algorithm::Ed25519 => &["wrapping_key", "POST /v1/transit/keys/wallet/import"],
            _ => &["POST /v1/secret/data/blobs"],
        };
        for part in parts {
            for mode in [StoreMode::NewOnly, StoreMode::CreateOrReplace] {
                let server = Server::start();
                let (vault, other) = (open(&server).await, open(&server).await);
                let (first, second) = (secret(kind, 7).await, secret(kind, 8).await);
                let result = with_other_call(&server, part, vault.put(&first, mode), async {
                    other.put(&second, StoreMode::NewOnly).await.expect("store");
                })
                .await;
                assert!(result.is_err(), "{kind} {mode}");
                assert_eq!(secret_versions(&server), 1, "{kind} {mode}");
                assert_complete(&server, &second, "stored meanwhile").await;
            }
        }

        let server = Server::start();
        let (vault, other) = (open(&server).await, open(&server).await);
        let part = match kind {
            Algorithm::Ed25519 => "POST /v1/transit/keys/wallet",
            _ => "POST /v1/secret/data/blobs",
        };
        let spec = spec(kind);
        let mut stored = None;
        let result = with_other_call(&server, part, vault.generate_secret(&spec, &id), async {
            server.fail_write(2, Fault::RequestLost);
            assert!(other.put(&secret(kind, 8).await, StoreMode::NewOnly).await.is_err());
            stored = Some(server.stored());
        })
        .await;
        let error = result.expect_err("another secret was taken over");
        assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{error:#}");
        assert_eq!(Some(server.stored()), stored, "{kind}");
    }
}

#[tokio::test]
async fn keys_and_blobs_do_not_share_a_name() {
    for (stored, given) in [KINDS, [KINDS[1], KINDS[0]]].map(|[a, b]| (a, b)) {
        for finished in [true, false] {
            let server = half_written(stored, 7).await;
            let vault = open(&server).await;
            let first = secret(stored, 7).await;
            if finished {
                vault.put(&first, StoreMode::NewOnly).await.expect("complete");
            }
            let before = server.stored();
            for mode in [StoreMode::NewOnly, StoreMode::CreateOrReplace, StoreMode::ReplaceExists] {
                let case = format!("{given} over {stored}, {mode}, finished: {finished}");
                let error = vault.put(&secret(given, 8).await, mode).await.expect_err(&case);
                let expected = if finished || mode != StoreMode::ReplaceExists {
                    VaultError::ALREADY_EXISTS
                } else {
                    VaultError::NOT_FOUND
                };
                assert_eq!(code(&error), Some(expected), "{case}: {error:#}");
                assert_eq!(server.stored(), before, "{case}");
            }
            vault.put(&first, StoreMode::CreateOrReplace).await.expect("the first one is usable");
        }
    }
}

#[tokio::test]
async fn delete_finishes_an_interrupted_delete() {
    let id = SecretId::new(NAME);
    for kind in KINDS {
        let server = Server::start();
        let vault = open(&server).await;
        vault.put(&secret(kind, 7).await, StoreMode::NewOnly).await.expect("store");
        server.forbid("DELETE /v1/secret/metadata/transit-metadata");
        assert!(vault.delete(&id).await.is_err());
        server.forbid("nothing");
        assert_eq!(secret_versions(&server), 0, "{kind}: the secret is gone");

        let read = match vault.get(&id).await {
            Ok(blob) => blob.as_blob().expect("blob").data().await.map(|_| ()),
            Err(error) => Err(error),
        };
        let stored = vault.put(&secret(kind, 7).await, StoreMode::NewOnly).await;
        let generated = vault.generate_secret(&spec(kind), &id).await.map(|_| ());
        for result in [read, stored, generated] {
            let text = result.expect_err("used without a secret").to_string();
            assert!(text.contains("Only the metadata") && text.contains("delete the"), "{text}");
        }

        vault.delete(&id).await.expect("delete the metadata");
        assert_eq!(server.stored(), Default::default());
        vault.generate_secret(&spec(kind), &id).await.expect("the name is free again");
    }
}

#[tokio::test]
async fn a_refused_read_does_not_mean_that_nothing_is_stored() {
    let id = SecretId::new(NAME);
    for stored in KINDS {
        let part = match stored {
            Algorithm::Ed25519 => "GET /v1/transit/keys",
            _ => "GET /v1/secret/data/blobs",
        };
        for (part, finished) in [("GET /v1/secret/data/transit-metadata", true), (part, false)] {
            let server = half_written(stored, 7).await;
            let vault = open(&server).await;
            if finished {
                vault.put(&secret(stored, 7).await, StoreMode::NewOnly).await.expect("complete");
            }
            let before = server.stored();
            server.forbid(part);
            for given in KINDS {
                let mut results = vec![vault.generate_secret(&spec(given), &id).await.map(|_| ())];
                for mode in [StoreMode::NewOnly, StoreMode::CreateOrReplace] {
                    results.push(vault.put(&secret(given, 7).await, mode).await);
                }
                for result in results {
                    let error = result.expect_err("a refused read was ignored");
                    assert!(error.to_string().contains("permission denied"), "{error:#}");
                    assert_eq!(server.stored(), before, "{given} over {stored}, {part}");
                }
            }
        }
    }
    // The read that decides between a new key and a new version.
    let server = half_written(Algorithm::Ed25519, 7).await;
    let vault = open(&server).await;
    let first = secret(Algorithm::Ed25519, 7).await;
    vault.put(&first, StoreMode::NewOnly).await.expect("complete");
    server.forbid("GET /v1/transit/keys");
    let error = vault.put(&first, StoreMode::CreateOrReplace).await.expect_err("replaced");
    assert!(error.to_string().contains("permission denied"), "{error:#}");
}

#[tokio::test]
async fn a_different_secret_never_replaces_a_half_written_one() {
    for kind in KINDS {
        for mode in [StoreMode::NewOnly, StoreMode::CreateOrReplace] {
            let server = half_written(kind, 7).await;
            let before = server.stored();
            let error = open(&server)
                .await
                .put(&secret(kind, 8).await, mode)
                .await
                .expect_err("a different secret was accepted");
            assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{kind} {mode}");
            assert!(error.to_string().contains("a different secret"), "{error}");
            assert_eq!(server.stored(), before, "{kind} {mode}: the server changed");

            // The secret that was first stored is still accepted.
            let first = secret(kind, 7).await;
            open(&server).await.put(&first, mode).await.expect("complete the first secret");
            assert_complete(&server, &first, "first secret").await;
        }
    }
}

#[tokio::test]
async fn a_half_written_key_keeps_its_type_and_export_setting() {
    let server = Server::start();
    server.fail_write(2, Fault::RequestLost);
    let vault = open(&server).await;
    let not_exportable = spec(Algorithm::Ed25519).extractable(false);
    assert!(vault.generate_secret(&not_exportable, &SecretId::new(NAME)).await.is_err());

    // The same key, given as exportable: the metadata would promise an
    // export that the server refuses.
    let seed = server.stored().keys[NAME].seeds[0];
    let metadata = Metadata::new(Some(&SecretId::new(NAME)), Algorithm::Ed25519, true);
    let crypto = AutoCryptoFactory {}.new_crypto().expect("crypto");
    let same_key = Secret::from_raw_data(&seed, metadata, crypto).await.expect("secret");
    let before = server.stored();
    let error = vault.put(&same_key, StoreMode::NewOnly).await.expect_err("completed");
    assert!(error.to_string().contains("export setting"), "{error}");
    assert_eq!(server.stored(), before);

    // The same public key, but the server uses it for something else.
    let server = half_written(Algorithm::Ed25519, 7).await;
    server.change_type(NAME, "managed_key");
    let before = server.stored();
    let result =
        open(&server).await.put(&secret(Algorithm::Ed25519, 7).await, StoreMode::NewOnly).await;
    let error = result.expect_err("completed a key of another type");
    assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{error:#}");
    assert_eq!(server.stored(), before);
}

/// `wallet import` and `wallet mnemonic-import` store such a key.
#[tokio::test]
async fn an_imported_key_that_is_not_extractable_signs_and_is_never_exported() {
    let id = SecretId::new(NAME);
    for mode in [StoreMode::NewOnly, StoreMode::CreateOrReplace] {
        let server = Server::start();
        let vault = open(&server).await;
        let key = secret_with(Algorithm::Ed25519, 7, false).await;
        server.fail_write(2, Fault::RequestLost);
        assert!(vault.put(&key, mode).await.is_err());
        vault.put(&key, mode).await.expect("a repeated import finishes the entry");

        assert!(!server.stored().keys[NAME].exportable, "the server may export the key");
        let loaded = vault.get(&id).await.expect("load");
        let loaded = loaded.as_keypair().expect("key pair");
        let signature = loaded.sign(b"message").await.expect("sign");
        let given = key.as_keypair().expect("key pair");
        given.verify(b"message", &signature).await.expect("signed by the imported key");
        let error = loaded.private_key().await.expect_err("exported");
        assert_eq!(code(&error), Some(VaultError::NOT_EXTRACTABLE));

        let next = secret_with(Algorithm::Ed25519, 8, false).await;
        vault.put(&next, StoreMode::CreateOrReplace).await.expect("replace");
        assert_eq!(server.stored().keys[NAME].seeds.len(), 2);
    }
}

#[tokio::test]
async fn a_key_is_copied_between_servers_only_when_it_is_extractable() {
    let id = SecretId::new(NAME);
    for extractable in [true, false] {
        let (from, to) = (Server::start(), Server::start());
        let key = secret_with(Algorithm::Ed25519, 7, extractable).await;
        let vault = open(&from).await;
        vault.put(&key, StoreMode::NewOnly).await.expect("store");
        let loaded = vault.get(&id).await.expect("load");
        let copied = open(&to).await.put(&loaded, StoreMode::NewOnly).await;
        assert_eq!(copied.is_ok(), extractable, "{copied:?}");
        assert_eq!(secret_versions(&to), usize::from(extractable));
    }
}

#[tokio::test]
async fn a_key_that_the_server_cannot_replace_says_to_delete_it() {
    let id = SecretId::new(NAME);
    // A stored key cannot lose or gain its export setting.
    for extractable in [true, false] {
        let server = Server::start();
        let vault = open(&server).await;
        let stored = secret_with(Algorithm::Ed25519, 7, extractable).await;
        vault.put(&stored, StoreMode::NewOnly).await.expect("store");
        let other = secret_with(Algorithm::Ed25519, 8, !extractable).await;
        assert_not_replaced(&server, &vault, &other, "another export setting").await;
    }

    let server = Server::start();
    let vault = open(&server).await;
    vault.generate_secret(&spec(Algorithm::Ed25519), &id).await.expect("generate");
    let other = secret(Algorithm::Ed25519, 8).await;
    assert_not_replaced(&server, &vault, &other, "was generated by the vault server").await;
    vault.delete(&id).await.expect("delete");
    vault.put(&other, StoreMode::CreateOrReplace).await.expect("import after the delete");
}

async fn assert_not_replaced(server: &Server, vault: &SecretVault, given: &Secret, reason: &str) {
    let before = server.stored();
    let error = vault.put(given, StoreMode::CreateOrReplace).await.expect_err("replaced");
    let text = error.to_string();
    assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{text}");
    assert!(text.contains(reason) && text.contains("delete it first"), "{text}");
    assert_eq!(server.stored(), before);
}

#[tokio::test]
async fn a_complete_entry_keeps_the_rule_of_each_mode() {
    for kind in KINDS {
        let server = Server::start();
        let vault = open(&server).await;
        let (first, second) = (secret(kind, 7).await, secret(kind, 8).await);
        vault.put(&first, StoreMode::NewOnly).await.expect("store");
        let before = server.stored();

        for secret in [&first, &second] {
            let error = vault.put(secret, StoreMode::NewOnly).await.expect_err("stored twice");
            assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{kind}: {error:#}");
        }
        let error = vault
            .generate_secret(&spec(kind), &SecretId::new(NAME))
            .await
            .expect_err("generated over a stored secret");
        assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{kind}: {error:#}");
        assert_eq!(server.stored(), before, "{kind}: a refused call changed the server");
        assert_complete(&server, &first, "after the refusals").await;

        vault.put(&second, StoreMode::CreateOrReplace).await.expect("replace");
        assert_complete(&server, &second, "replaced").await;
        vault.put(&first, StoreMode::ReplaceExists).await.expect("replace an existing one");
        assert_complete(&server, &first, "replaced again").await;
    }
    for kind in KINDS {
        let server = Server::start();
        let missing =
            open(&server).await.put(&secret(kind, 7).await, StoreMode::ReplaceExists).await;
        let error = missing.expect_err("replaced nothing");
        assert_eq!(code(&error), Some(VaultError::NOT_FOUND));
        assert_eq!(server.stored(), Default::default());
    }
}

#[tokio::test]
async fn plain_http_to_another_machine_is_refused_before_any_request() {
    for address in ["http://vault.example.com:8200", "HTTP://localhost@vault.example.com"] {
        let url = format!("hashicorp://{address}?api_key={TOKEN}");
        let error = SecretVaultBuilder::from_url(&url).await.err().expect("plain HTTP accepted");
        assert_eq!(code(&error), Some(VaultError::INVALID_CONFIG_URL));
        let text = format!("{error:#} {error:?}");
        assert!(text.contains("use https://"), "{text}");
        assert!(!text.contains(TOKEN) && !text.contains("vault.example.com"), "{text}");
    }
    for address in ["vault.example.com:8200", "https://vault.example.com:8200", "http://[::1]:1"] {
        let url = format!("hashicorp://{address}?api_key={TOKEN}");
        assert!(SecretVaultBuilder::from_url(&url).await.is_ok(), "{address} refused");
    }
}

#[tokio::test]
async fn a_redirect_is_followed_within_the_same_server_only() {
    let target = Server::start();
    let id = SecretId::new(NAME);
    for location in [
        format!("http://127.0.0.1:{}", target.port),
        format!("http://localhost:{}", target.port),
        format!("http://0.0.0.0:{}", target.port),
        format!("https://127.0.0.1:{}", target.port),
    ] {
        let server = Server::start();
        server.answer_always(307, &format!("Location: {location}/v1/x\r\n"), "");
        let error = open(&server).await.get(&id).await.expect_err("redirect followed");
        let text = format!("{error:#} {error:?}");
        assert!(text.contains("use the address of the active server"), "{text}");
        assert!(!text.contains(&target.port.to_string()) && !text.contains(TOKEN), "{text}");
        assert_eq!(server.requests().len(), 1);
    }
    assert_eq!(target.requests(), Vec::<String>::new());
    // The host alone does not decide, nor does the port.
    let server = Server::start();
    server.answer_always(307, &format!("Location: http://0.0.0.0:{}/v1/x\r\n", server.port), "");
    assert!(open(&server).await.get(&id).await.is_err());
    assert_eq!(server.requests().len(), 1);

    // A server that redirects to itself does not keep the client busy.
    let server = Server::start();
    server.answer_always(307, "Location: /v1/again\r\n", "");
    let error = open(&server).await.get(&id).await.expect_err("endless redirect");
    assert!(format!("{error:#}").contains("too many times"), "{error:#}");
    assert_eq!(server.requests().len(), 11);
}

#[tokio::test]
async fn a_proxy_from_the_environment_does_not_receive_local_requests() {
    let (server, proxy) = (Server::start(), Server::start());
    // The variable is set for a child process only, because the other tests
    // of this process run at the same time.
    let output = std::process::Command::new(std::env::current_exe().expect("test program"))
        .args(["--exact", "store_through_the_environment", "--ignored", "--nocapture"])
        .env("VAULT_URL", server.url())
        .env("HTTP_PROXY", format!("http://127.0.0.1:{}", proxy.port))
        .env("http_proxy", format!("http://127.0.0.1:{}", proxy.port))
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .expect("run the child");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && text.contains("1 passed"), "{text}");
    assert_eq!(proxy.requests(), Vec::<String>::new());
    assert_complete(&server, &secret(Algorithm::None, 7).await, "stored by the child").await;
}

#[tokio::test]
#[ignore = "run by a_proxy_from_the_environment_does_not_receive_local_requests"]
async fn store_through_the_environment() {
    let vault = SecretVaultBuilder::from_env().await.expect("open the vault");
    vault.put(&secret(Algorithm::None, 7).await, StoreMode::NewOnly).await.expect("store");
}

#[tokio::test]
async fn request_and_answer_errors_do_not_repeat_the_input() {
    let id = SecretId::new(NAME);
    // Nothing listens on the port of a server that is gone.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").port()
    };
    let url = format!(
        "hashicorp://http://hidden-user:hidden-password@127.0.0.1:{port}\
         ?api_key={TOKEN}&namespace=hidden-namespace"
    );
    let vault = SecretVaultBuilder::from_url(&url).await.expect("open the vault");
    let mut errors = vec![vault.get(&id).await.expect_err("no server")];

    // Answers that carry a secret where another type or encoding belongs.
    for body in [
        r#"{"data":{"data":"hidden-secret"}}"#,
        r#"{"data":{"data":{"secret_id":"wallet","algorithm":"hidden-secret"}}}"#,
        r#"hidden-secret"#,
    ] {
        let server = Server::start();
        server.answer_always(200, "", body);
        errors.push(open(&server).await.get(&id).await.expect_err("unreadable answer"));
    }
    let server = half_written(Algorithm::None, 7).await;
    let vault = open(&server).await;
    vault.put(&secret(Algorithm::None, 7).await, StoreMode::NewOnly).await.expect("store");
    let blob = vault.get(&id).await.expect("load");
    server.answer_always(200, "", r#"{"data":{"data":{"data":"hidden=secret","created_at":""}}}"#);
    let error = blob.as_blob().expect("blob").data().await.expect_err("undecodable data");
    assert!(error.to_string().contains("not valid base64"), "{error}");
    errors.push(error);

    for error in errors {
        let text = format!("{error:#} {error:?}");
        assert!(!text.contains("hidden") && !text.contains(&port.to_string()), "{text}");
    }
}
