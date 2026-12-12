#!/usr/bin/env python3
"""Create, restore and sign with the archived Apple silicon wallet tools."""

import argparse
import hashlib
import json
import os
import re
import runpy
import secrets
import shutil
import time
from pathlib import Path

from quantum_macos_payment_packets import (
    digest,
    fresh,
    github_binding,
    make_packet,
    read_packet,
    require,
    write_json,
)

GLOBAL_ID = -5274265
AMOUNT = 10**9
CREDIT = 32_000
CONFIG = [8, 18, 19, 21, 25, 48]
BLOCK_FIELDS = ("workchain", "shard", "seqno", "root_hash", "file_hash", "gen_utime")


def namespace(run):
    return hashlib.sha256(json.dumps(run, sort_keys=True).encode()).hexdigest()


def recipient(payment):
    return "0:" + f"{0xD6 + payment:02x}" * 32


def read_json(path):
    return json.loads(path.read_bytes())


def apple_tools(private, archive):
    source = runpy.run_path(str(Path(__file__).with_name("quantum-wallet-tools-package.py")))
    extracted = private / "package"
    extracted.mkdir()
    source["unpack"](archive, extracted)
    tools = {name: extracted / "bin" / name for name in ("tosctl", "tos-proof-verify")}
    expected_revision = github_binding()["revision"]
    info = (extracted / "BUILD-INFO").read_text().splitlines()
    require(
        all(
            item in info
            for item in (
                f"tos_revision {expected_revision}",
                "platform macos-arm64",
                "profile quantum-wallet-tools",
                "cargo_features pq-wallet",
            )
        ),
        "Apple wallet archive provenance differs",
    )
    for path in tools.values():
        source["runtime_libraries"](path, "macos-arm64")
    require(
        f"COMMIT_ID: {expected_revision}"
        in source["run"](tools["tosctl"], "--version").splitlines(),
        "Apple CLI source revision differs",
    )
    return tools, source["run"]


def validate_identity(identity, run):
    require(
        identity["schema"] == "tos-quantum-self-pay-identity-v3"
        and identity["global_id"] == GLOBAL_ID
        and identity["namespace"] == namespace(run)
        and len(bytes.fromhex(identity["primary_key"])) == 1952,
        "Apple identity differs from isolated ML-DSA-65 profile",
    )


def prepare(private, archive, out):
    run = github_binding()
    private.mkdir(mode=0o700)
    out.mkdir()
    tools, invoke = apple_tools(private, archive)
    cli = tools["tosctl"]
    config = private / "tosctl.json"
    backup = private / "backup"
    identity = private / "identity.json"
    create_vault = (
        "file://" + str(private / "create-vault") + "?master_key=" + secrets.token_hex(32)
    )
    restore_vault = (
        "file://" + str(private / "restored-vault") + "?master_key=" + secrets.token_hex(32)
    )
    options = ("--quantum-identity", identity, "--mnemonic-backup-file", backup, "-c", config)
    invoke(cli, "config", "generate", "-o", config)
    invoke(
        cli,
        "wallet",
        "create",
        "--name",
        "apple-wallet-release-rehearsal",
        "--type",
        "quantum",
        "--algorithm",
        "mldsa65",
        "--quantum-global-id",
        str(GLOBAL_ID),
        "--quantum-namespace",
        namespace(run),
        *options,
        env={**os.environ, "VAULT_URL": create_vault},
    )
    validate_identity(read_json(identity), run)
    require(backup.stat().st_mode & 0o777 == 0o600, "wallet backup is not private")
    invoke(
        cli, "wallet", "self-pay-restore", *options, env={**os.environ, "VAULT_URL": restore_vault}
    )
    require((private / "restored-vault").is_file(), "wallet restore produced no vault")
    restored = private / "restore-env.json"
    restored.touch(mode=0o600, exist_ok=False)
    write_json(restored, {"VAULT_URL": restore_vault})
    shutil.copyfile(identity, out / "identity.json")
    make_packet(
        out,
        run,
        "apple-identity",
        {"archive": digest(archive), "tools": {name: digest(path) for name, path in tools.items()}},
    )


def sign(private, tip, identity_packet, payment, out):
    run = github_binding()
    identity_manifest = read_packet(identity_packet, run, "apple-identity")
    tip_manifest = read_packet(tip, run, f"tip-proof-{payment}")
    require(
        tip_manifest["claims"]["identity"] == digest(identity_packet / "packet.json"),
        "live proof is for another Apple identity packet",
    )
    identity = read_json(private / "identity.json")
    validate_identity(identity, run)
    require(identity == read_json(identity_packet / "identity.json"), "wallet identity changed")
    source = runpy.run_path(str(Path(__file__).with_name("quantum-wallet-tools-package.py")))
    tools = {name: private / "package" / "bin" / name for name in ("tosctl", "tos-proof-verify")}
    identities = identity_manifest["claims"]["tools"]
    require(
        {name: digest(path) for name, path in tools.items()} == identities, "packaged tools changed"
    )
    tip_result = read_json(tip / "result.json")
    target = tip_result["target"]
    fresh(target["gen_utime"], int(time.time()), 40)
    state_path = private / f"state-{payment}.json"
    proof_config = private / f"proof-{payment}.json"
    write_json(
        proof_config,
        {
            "executable": str(tools["tos-proof-verify"]),
            "anchor_file": str(tip / "anchor.json"),
            "material_dir": str(tip / "material"),
            "live_state_file": str(state_path),
            "live_max_age_seconds": 60,
            "timeout_seconds": 40,
        },
    )
    started = int(time.time())
    signed = private / f"payment-{payment}.boc"
    result = source["run"](
        tools["tosctl"],
        "wallet",
        "self-pay-send",
        "--quantum-identity",
        private / "identity.json",
        "--proof-config",
        proof_config,
        "--recipient",
        recipient(payment),
        "--amount-nanotos",
        str(AMOUNT),
        "--output",
        signed,
        "-c",
        private / "tosctl.json",
        env={**os.environ, **read_json(private / "restore-env.json")},
    )
    completed = int(time.time())
    state = read_json(state_path)
    require(
        all(state["head"][key] == target[key] for key in BLOCK_FIELDS),
        "Apple native proof selected a different checkpoint",
    )
    printed = re.fullmatch(r"message_hash ([a-f0-9]{64})", result.strip())
    require(printed is not None and signed.is_file(), "Apple did not emit a signed payment BOC")
    require(
        {name: digest(path) for name, path in tools.items()} == identities, "packaged tools changed"
    )
    out.mkdir()
    shutil.copyfile(signed, out / "payment.boc")
    shutil.copyfile(state_path, out / "apple-live-state.json")
    make_packet(
        out,
        run,
        f"apple-payment-{payment}",
        {
            "identity": digest(identity_packet / "packet.json"),
            "tip": digest(tip / "packet.json"),
            "tools": identities,
            "cell_hash": printed[1],
            "started_utc": started,
            "completed_utc": completed,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="mode", required=True)
    preparation = subcommands.add_parser("prepare")
    for path in ("private", "archive", "out"):
        preparation.add_argument(f"--{path}", type=Path, required=True)
    signing = subcommands.add_parser("sign")
    for path in ("private", "tip", "identity", "out"):
        signing.add_argument(f"--{path}", type=Path, required=True)
    signing.add_argument("--payment", type=int, choices=(1, 2), required=True)
    args = parser.parse_args()
    if args.mode == "prepare":
        prepare(args.private, args.archive, args.out)
    else:
        sign(args.private, args.tip, args.identity, args.payment, args.out)


if __name__ == "__main__":
    main()
