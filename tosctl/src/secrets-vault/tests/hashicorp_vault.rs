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
use std::sync::Arc;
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
    let metadata = Metadata::new(Some(&SecretId::new(NAME)), kind, true).with_tag(TAG, "primary");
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
async fn an_interrupted_generation_is_completed_with_the_stored_secret() {
    let id = SecretId::new(NAME);
    for kind in KINDS {
        for write in [1, 2] {
            for fault in FAULTS {
                let case = format!("{kind}, write {write}, {fault:?}");
                let server = Server::start();
                server.fail_write(write, fault);
                let first = open(&server).await.generate_secret(&spec(kind), &id).await;
                assert!(first.is_err(), "{case}: the fault went unnoticed");
                assert!(!server.fault_is_pending(), "{case}: the fault was not reached");
                let before = server.stored();
                let secret_was_stored = write == 2 || fault == Fault::AnswerLost;
                assert_eq!(secret_versions(&server), usize::from(secret_was_stored), "{case}");

                let retry = open(&server).await.generate_secret(&spec(kind), &id).await;
                if write == 2 && fault == Fault::AnswerLost {
                    let error = retry.expect_err(&case);
                    assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{case}");
                    assert_eq!(server.stored(), before, "{case}");
                } else {
                    let secret = retry.unwrap_or_else(|error| panic!("{case}: {error:#}"));
                    assert_complete(&server, &secret, &case).await;
                }
                let after = server.stored();
                assert_eq!(secret_versions(&server), 1, "{case}");
                if secret_was_stored {
                    assert_eq!(after.keys, before.keys, "{case}");
                    assert_eq!(
                        after.values.get("blobs/wallet"),
                        before.values.get("blobs/wallet"),
                        "{case}"
                    );
                }
                assert_eq!(after.values[KEY_METADATA][0]["tags"][TAG], "primary", "{case}");

                let writes =
                    || server.requests().iter().filter(|line| line.starts_with("POST")).count();
                let writes_before = writes();
                let again = open(&server).await.generate_secret(&spec(kind), &id).await;
                let error = again.expect_err(&case);
                assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{case}");
                assert_eq!(writes(), writes_before, "{case}: a refused call sent a write");
            }
        }
    }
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
            assert!(error.to_string().contains("a different"), "{error}");
            assert_eq!(server.stored(), before, "{kind} {mode}: the server changed");

            // The secret that was first stored is still accepted.
            let first = secret(kind, 7).await;
            open(&server).await.put(&first, mode).await.expect("complete the first secret");
            assert_complete(&server, &first, "first secret").await;
        }
    }
}

#[tokio::test]
async fn generation_does_not_take_over_a_secret_it_cannot_have_made() {
    let id = SecretId::new(NAME);

    let imported = half_written(Algorithm::Ed25519, 7).await;
    let internal = Server::start();
    internal.fail_write(2, Fault::RequestLost);
    let not_exportable = spec(Algorithm::Ed25519).extractable(false);
    assert!(open(&internal).await.generate_secret(&not_exportable, &id).await.is_err());
    let blob = half_written(Algorithm::None, 7).await;

    for (server, spec) in [
        (imported, spec(Algorithm::Ed25519)),
        (internal, spec(Algorithm::Ed25519)),
        (blob, spec(Algorithm::None).size(48)),
    ] {
        let before = server.stored();
        let error = open(&server).await.generate_secret(&spec, &id).await.expect_err("taken over");
        assert_eq!(code(&error), Some(VaultError::ALREADY_EXISTS), "{error:#}");
        assert!(error.to_string().contains("without its metadata"), "{error}");
        assert_eq!(server.stored(), before);
    }
}

#[tokio::test]
async fn a_half_written_key_keeps_its_export_setting() {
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
    let missing = open(&Server::start()).await;
    let error = missing
        .put(&secret(Algorithm::None, 7).await, StoreMode::ReplaceExists)
        .await
        .expect_err("replaced nothing");
    assert_eq!(code(&error), Some(VaultError::NOT_FOUND));
}

#[tokio::test]
async fn a_new_only_import_adds_no_version_to_a_key_stored_meanwhile() {
    let server = Server::start();
    server.import_first(NAME, [8; 32]);
    let result =
        open(&server).await.put(&secret(Algorithm::Ed25519, 7).await, StoreMode::NewOnly).await;
    assert!(result.is_err());
    assert_eq!(server.stored().keys[NAME].seeds, vec![[8; 32]]);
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
async fn the_token_does_not_follow_a_redirect_to_plain_http_elsewhere() {
    let target = Server::start();
    let id = SecretId::new(NAME);
    let redirecting = |host: &str| {
        let server = Server::start();
        let location = format!("Location: http://{host}:{}/v1/x\r\n", target.port);
        server.answer_always(307, &location, "");
        server
    };

    // This address reaches the same machine but is not a loopback address,
    // so a followed redirect would arrive and be seen.
    let server = redirecting("0.0.0.0");
    let error = open(&server).await.get(&id).await.expect_err("redirect followed");
    let text = format!("{error:#} {error:?}");
    assert!(text.contains("redirected to plain HTTP on another machine"), "{text}");
    assert!(!text.contains("0.0.0.0") && !text.contains(TOKEN), "{text}");
    assert_eq!(target.requests(), Vec::<String>::new());

    let server = redirecting("localhost");
    assert!(open(&server).await.get(&id).await.is_err());
    assert_eq!(target.requests(), [format!("GET /v1/x {TOKEN}")]);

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
