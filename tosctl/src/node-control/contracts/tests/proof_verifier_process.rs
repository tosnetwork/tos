// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The built proof verifier, started as the commands start it, on a recorded proof. The
//! only test of this file: it moves the temporary directory of its process.
use contracts::{
    GetMethodCall, ProvenGetterProvider, ReadPolicy, chain_provider::MasterchainCheckpoint,
};
use std::path::{Path, PathBuf};

#[tokio::test]
#[ignore = "needs the proof verifier: set TOS_PROOF_VERIFY to its absolute path"]
async fn the_verifier_reads_files_under_any_name() {
    let verifier = PathBuf::from(std::env::var_os("TOS_PROOF_VERIFY").expect("TOS_PROOF_VERIFY"));
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../test/pq-native/data/proof-verify-real");
    // As below the home of a user with such a name.
    let home = tempfile::tempdir().unwrap();
    let home = home.path().join("J\u{fc}rgen \u{5bcc}\u{58eb}");
    let material = home.join("proof \u{8a3c}\u{660e}");
    std::fs::create_dir_all(&material).unwrap();
    // The configured anchor has its hashes in lowercase.
    let anchor = std::fs::read_to_string(fixture.join("anchor.json")).unwrap();
    let mut anchor: serde_json::Value = serde_json::from_str(&anchor).unwrap();
    for name in ["root_hash", "file_hash"] {
        anchor[name] = anchor[name].as_str().unwrap().to_lowercase().into();
    }
    std::fs::write(home.join("anchor.json"), anchor.to_string()).unwrap();
    for entry in fixture.join("historical").read_dir().unwrap() {
        let entry = entry.unwrap();
        // The recorded request also asked for a configuration parameter; this one does not.
        if entry.file_name() == "config.tl" {
            continue;
        }
        std::fs::copy(entry.path(), material.join(entry.file_name())).unwrap();
    }
    for name in ["TMPDIR", "TEMP", "TMP"] {
        // SAFETY: the one test of this process, before it starts a thread.
        unsafe { std::env::set_var(name, &home) };
    }
    let text = std::fs::read(fixture.join("historical-request.json")).unwrap();
    let request: serde_json::Value = serde_json::from_slice(&text).unwrap();
    let hash = |name: &str| request["target"][name].as_str().unwrap().to_lowercase();
    let target = MasterchainCheckpoint {
        seqno: request["target"]["seqno"].as_u64().unwrap().try_into().unwrap(),
        root_hash: hash("root_hash"),
        file_hash: hash("file_hash"),
    };
    let account = request["account"].as_str().unwrap().parse().unwrap();

    let calls = [GetMethodCall::new("active_election_id")];

    // Both forms in which a command can name the directory of a request.
    for material_dir in [material.clone(), material.canonicalize().unwrap()] {
        let provider = ProvenGetterProvider::new(&common::app_config::ProofVerifierConfig {
            executable: verifier.clone(),
            anchor_file: home.join("anchor.json"),
            liteserver_config: None,
            material_dir: Some(material_dir),
            live_state_file: None,
            live_max_age_seconds: None,
            timeout_seconds: 60,
            min_interval_ms: 0,
        })
        .unwrap();
        let policy = ReadPolicy::Historical(target.clone());
        let answer = provider.run(&account, &calls, &policy).await.unwrap();
        assert_eq!(answer.checkpoint, target);
        // Another block is not the one that is proven.
        let mut other = target.clone();
        other.root_hash = "00".repeat(32);
        assert!(provider.run(&account, &calls, &ReadPolicy::Historical(other)).await.is_err());
    }
}
