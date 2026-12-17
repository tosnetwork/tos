// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
use std::{env, path::PathBuf};

include!("../common/build/slhdsa_sha256.rs");

fn main() -> Result<(), String> {
    let manifest =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or("missing Cargo manifest directory")?);
    let root = manifest.join("../../..");
    let pq = root.join("crypto/pq");
    let ml = root.join("third-party/mldsa-native/mldsa");
    let slh = root.join("third-party/slhdsa-c");
    for path in [&pq, &ml, &slh] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let lms = root.join("third-party/lms-reference");
    println!("cargo:rerun-if-changed={}", lms.display());
    let sha256 = slhdsa_sha256(&root)?;
    let openssl =
        env::var_os("DEP_OPENSSL_INCLUDE").ok_or("missing OpenSSL dependency include path")?;
    let mut signing = cc::Build::new();
    signing.cpp(true).std("c++17").include(&pq).include(&ml).include(&slh).include(&lms);
    sha256.define(&mut signing);
    for path in env::split_paths(&openssl) {
        signing.include(path);
    }
    signing
        .define("MLD_CONFIG_FILE", Some("\"wallet-signer-config.h\""))
        .file(pq.join("wallet-pq-signer.cpp"))
        .file(pq.join("wallet-pq-signer-c.cpp"))
        .file(pq.join("slhdsa128s.cpp"))
        .file(pq.join("lms-fee.cpp"))
        .file(pq.join("wallet-lms-fee-c.cpp"))
        .file(pq.join("wallet-lms-sign-c.cpp"))
        .file(pq.join("wallet-lms-tree-c.cpp"))
        .compile("tos_wallet_pq_signer_ffi");
    for (algorithm, config) in [
        ("mldsa44", "\"mldsa44-config.h\""),
        ("mldsa65", "\"mldsa65-config.h\""),
        ("mldsa87", "\"mldsa87-config.h\""),
    ] {
        cc::Build::new()
            .cpp(true)
            .std("c++17")
            .include(&pq)
            .include(&ml)
            .define("MLD_CONFIG_FILE", Some(config))
            .file(pq.join(format!("{algorithm}.cpp")))
            .compile(&format!("tos_wallet_{algorithm}_verifier"));
    }
    for (name, config) in [
        ("tos_wallet_mldsa_sign", "\"wallet-signer-config.h\""),
        ("tos_wallet_mldsa65_sign", "\"wallet-signer65-config.h\""),
        ("tos_wallet_mldsa87_sign", "\"wallet-signer87-config.h\""),
        ("tos_wallet_mldsa_verify", "\"mldsa44-config.h\""),
        ("tos_wallet_mldsa65_verify", "\"mldsa65-config.h\""),
        ("tos_wallet_mldsa87_verify", "\"mldsa87-config.h\""),
    ] {
        cc::Build::new()
            .std("c90")
            .include(&pq)
            .include(&ml)
            .define("MLD_CONFIG_FILE", Some(config))
            .file(ml.join("mldsa_native.c"))
            .warnings(false)
            .compile(name);
    }
    let mut fee = cc::Build::new();
    fee.std("c99").include(&lms).warnings(false);
    for path in env::split_paths(&openssl) {
        fee.include(path);
    }
    for source in [
        "hss_derive.c",
        "hss_zeroize.c",
        "lm_common.c",
        "lm_ots_common.c",
        "lm_ots_sign.c",
        "endian.c",
        "hash.c",
    ] {
        fee.file(lms.join(source));
    }
    fee.compile("tos_wallet_lms_primitives");
    let mut build = cc::Build::new();
    for source in ["slh_dsa.c", "slh_sha2.c", "sha2_512.c"] {
        build.file(slh.join(source));
    }
    build
        .file(&sha256.source)
        .include(&slh)
        .include(&pq)
        .std("c99")
        .warnings(false)
        .compile("tos_wallet_slh");
    sha256.compile_hardware("tos_wallet_slh");
    Ok(())
}
