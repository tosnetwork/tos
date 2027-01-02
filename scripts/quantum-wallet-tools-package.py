#!/usr/bin/env python3
"""Package and exercise a same-source Quantum wallet CLI and proof verifier."""

import argparse
import gzip
import hashlib
import json
import os
import re
import secrets
import subprocess
import tarfile
import tempfile
from pathlib import Path

BINARIES = {"bin/tosctl", "bin/tos-proof-verify"}
CONTENT = BINARIES | {
    "BUILD-INFO",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "licenses/lms-reference.txt",
    "licenses/mldsa-native.txt",
    "licenses/openssl.txt",
    "licenses/slhdsa-c.txt",
}
PLATFORMS = ("linux-x86_64", "linux-arm64", "macos-arm64")
PROOF_FIXTURE = Path("test/pq-native/data/proof-verify-real")
GOLDEN_FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "tosctl/src/node-control/commands/tests/fixtures/owner-orders/golden-wallets.json"
)
OTHER_WORDS = "abandon " * 11 + "amateur"
LINUX_LIBRARIES = {
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "libc.so.6",
    "libcrypto.so.3",
    "libgcc_s.so.1",
    "libm.so.6",
    "libssl.so.3",
    "libstdc++.so.6",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, env=None, status=0):
    result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=120, check=False)
    require(
        result.returncode == status,
        f"{Path(args[0]).name}: exit {result.returncode}, expected {status}",
    )
    return result.stdout


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksums(directory):
    return "".join(f"{digest(directory / name)}  {name}\n" for name in sorted(CONTENT))


def runtime_libraries(binary, platform):
    if platform == "macos-arm64":
        require(run("lipo", "-archs", binary).strip() == "arm64", f"{binary} is not arm64")
        commands = run("otool", "-l", binary)
        require(
            re.search(r"cmd LC_BUILD_VERSION\n[^\n]+\n[^\n]+\n\s+minos 15\.0\n", commands),
            f"{binary} does not target macOS 15.0",
        )
        run("codesign", "--verify", "--strict", binary)
        libraries = [line.split()[0] for line in run("otool", "-L", binary).splitlines()[1:]]
        require(
            all(lib.startswith(("/usr/lib/", "/System/Library/")) for lib in libraries),
            f"{binary} needs a library absent from stock macOS",
        )
        return libraries
    machine = "Advanced Micro Devices X86-64" if platform == "linux-x86_64" else "AArch64"
    require(
        re.search(rf"(?m)^\s*Machine:\s+{machine}$", run("readelf", "-h", binary)),
        f"wrong ELF architecture for {binary}",
    )
    libraries = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", run("readelf", "-d", binary))
    require(
        libraries and set(libraries) <= LINUX_LIBRARIES, f"{binary} needs an undeclared library"
    )
    return libraries


def unpack(archive, directory):
    with tarfile.open(archive, "r:gz") as bundle:
        expected = CONTENT | {"SHA256SUMS"}
        members = bundle.getmembers()
        require(
            len(members) == len(expected) and {entry.name for entry in members} == expected,
            "unexpected wallet package inventory",
        )
        for entry in members:
            mode = 0o755 if entry.name in BINARIES else 0o644
            require(
                entry.isfile() and entry.mode == mode and 0 < entry.size <= 128 * 1024**2,
                f"invalid wallet package member {entry.name}",
            )
        bundle.extractall(directory, members=members, filter="data")
    require(
        (directory / "SHA256SUMS").read_text() == checksums(directory),
        "wallet package hashes differ",
    )


def save_archive(staging, archive):
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    with (
        archive.open("xb") as stream,
        gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=epoch) as compressed,
    ):
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
            for name in sorted(CONTENT | {"SHA256SUMS"}):
                source = staging / name
                entry = bundle.gettarinfo(str(source), arcname=name)
                entry.mtime = epoch
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = ""
                with source.open("rb") as data:
                    bundle.addfile(entry, data)


def smoke_wallet(cli, private):
    config = private / "tosctl.json"
    run(cli, "config", "generate", "-o", config)
    labels = (("mldsa44", 1, 1312), ("mldsa65", 3, 1952), ("mldsa87", 2, 2592))
    for algorithm, version, public_key_bytes in labels:
        identity = private / f"public-{algorithm}.json"
        words = private / f"mnemonic-{algorithm}"
        options = ("--quantum-identity", identity, "--mnemonic-backup-file", words, "-c", config)
        create_vault = private / f"create-{algorithm}.vault"
        restored_vault = private / f"restore-{algorithm}.vault"
        create_env = {
            **os.environ,
            "VAULT_URL": f"file://{create_vault}?master_key={secrets.token_hex(32)}",
        }
        restore_env = {
            **os.environ,
            "VAULT_URL": f"file://{restored_vault}?master_key={secrets.token_hex(32)}",
        }
        selector = () if version == 1 else ("--algorithm", algorithm)
        run(
            cli,
            "wallet",
            "create",
            "--name",
            algorithm,
            "--type",
            "quantum",
            "--quantum-global-id",
            "-9",
            "--quantum-namespace",
            "43" * 32,
            *selector,
            *options,
            env=create_env,
        )
        enrolled = json.loads(identity.read_bytes())
        require(
            enrolled["schema"] == f"tos-quantum-self-pay-identity-v{version}",
            "wrong wallet profile",
        )
        require(
            len(bytes.fromhex(enrolled["primary_key"])) == public_key_bytes, "wrong wallet key size"
        )
        # Windows has no such mode.
        private_mode = os.name == "nt" or words.stat().st_mode & 0o777 == 0o600
        require(private_mode, "wallet backup is not private")
        run(cli, "wallet", "self-pay-restore", *options, env=restore_env)
        require(restored_vault.is_file(), "wallet recovery produced no vault")
    require(
        "--proof-config" in run(cli, "wallet", "self-pay-send", "--help"), "missing payment command"
    )


def golden_wallets(cli, private):
    """The program derives from known words the keys that other software derived.

    `self-pay-restore` stores nothing for words whose keys are not those of the identity.
    """
    golden = json.loads(GOLDEN_FIXTURE.read_bytes())
    config = private / "golden.json"
    run(cli, "config", "generate", "-o", config)
    for name, phrase, status in (("golden", golden["words"], 0), ("other", OTHER_WORDS, 1)):
        words = private / f"{name}-words"
        words.touch(mode=0o600)
        words.write_text(phrase)
        for wallet in golden["wallets"]:
            algorithm, identity = wallet["algorithm"], private / f"{wallet['algorithm']}.json"
            identity.write_text(json.dumps(wallet["identity"]))
            vault = private / f"{name}-{algorithm}.vault"
            env = {
                **os.environ,
                "VAULT_URL": f"file://{vault}?master_key={secrets.token_hex(32)}",
            }
            options = ("--quantum-identity", identity, "--mnemonic-backup-file", words)
            answer = run(
                cli, "wallet", "self-pay-restore", *options, "-c", config, env=env, status=status
            )
            require(vault.is_file() == (status == 0), f"{algorithm}: wrong vault, {name} words")
            require(
                answer.split() == ([wallet["identity"]["address"]] if status == 0 else []),
                f"{algorithm}: wrong address, {name} words",
            )


def verify_package(archive, platform, commit, default_cli):
    with tempfile.TemporaryDirectory(prefix="tos-wallet-package-") as scratch:
        directory = Path(scratch)
        unpack(archive, directory)
        info = (directory / "BUILD-INFO").read_text().splitlines()
        require(
            all(
                value in info
                for value in (
                    f"tos_revision {commit}",
                    f"platform {platform}",
                    "profile quantum-wallet-tools",
                    "cargo_features pq-wallet",
                    "cargo_profile release",
                    "proof_interface tos-proof-verify/1",
                )
            ),
            "wallet package build provenance does not match",
        )
        cli = directory / "bin/tosctl"
        proof = directory / "bin/tos-proof-verify"
        require(
            f"COMMIT_ID: {commit}" in run(cli, "--version").splitlines(), "wrong wallet CLI commit"
        )
        require(
            f"COMMIT_ID: {commit}" in run(default_cli, "--version").splitlines(),
            "wrong default CLI commit",
        )
        regular = run(default_cli, "wallet", "create", "--help")
        require(
            "--version" in regular and "--type" not in regular, "default operator CLI has changed"
        )
        dependencies = {
            name: runtime_libraries(directory / name, platform) for name in sorted(BINARIES)
        }
        for name, libraries in dependencies.items():
            require(
                f"needed {name} {' '.join(libraries)}" in info,
                f"missing runtime provenance for {name}",
            )
        verified = json.loads(
            run(
                proof,
                "verify",
                "--anchor",
                PROOF_FIXTURE / "anchor.json",
                "--request",
                PROOF_FIXTURE / "historical-request.json",
                "--material",
                PROOF_FIXTURE / "historical",
            )
        )
        require(
            verified.get("status") == "verified"
            and verified.get("interface") == "tos-proof-verify/1",
            "packaged proof verifier refused the public fixture",
        )
        refused = json.loads(
            run(
                proof,
                "verify",
                "--anchor",
                PROOF_FIXTURE / "anchor.json",
                "--request",
                PROOF_FIXTURE / "wrong-target-request.json",
                "--material",
                PROOF_FIXTURE / "historical",
                status=1,
            )
        )
        require(
            refused.get("status") == "refused", "packaged proof verifier accepted another block"
        )
        smoke_wallet(cli, directory)
        golden_wallets(cli, directory)
    return {
        "archive_sha256": digest(archive),
        "commit": commit,
        "platform": platform,
        "needed": dependencies,
    }


def validate_archive_execution(evidence, archive, extracted, commit):
    with tempfile.TemporaryDirectory(prefix="tos-wallet-archive-identity-") as scratch:
        package = Path(scratch)
        unpack(archive, package)
        binaries = {name: digest(package / name) for name in sorted(BINARIES)}
        require(
            all(digest(extracted / name) == sha for name, sha in binaries.items()),
            "invoked tool bytes differ from the original archive",
        )
        source = (package / "BUILD-INFO").read_text().splitlines()
        require(f"tos_revision {commit}" in source, "wallet archive used another commit")
    invoked = json.loads((evidence / "invoked-binaries.json").read_bytes())
    require(set(invoked) == BINARIES, "wallet execution has incomplete tool identities")
    paths = {}
    for name, sha in binaries.items():
        path = Path(invoked[name]["path"])
        require(
            invoked[name]["sha256"] == sha and path.is_absolute() and path.name == Path(name).name,
            f"wallet execution used another {name}",
        )
        paths[name] = path
    config = json.loads((evidence / "proof-config.json").read_bytes())
    require(
        paths["bin/tosctl"].parent == paths["bin/tos-proof-verify"].parent
        and config["executable"] == str(paths["bin/tos-proof-verify"]),
        "wallet execution did not use the paired proof verifier",
    )
    return binaries


def write_payment_receipt(evidence, archive, extracted, platform, commit, role):
    from quantum_self_pay_receipts import audit_payments, proof_index

    binaries = validate_archive_execution(evidence, archive, extracted, commit)
    credit, payments = (32_000, 3) if role == "primary" else (25_500, 2)
    profile = json.loads((evidence / "payment-profile.json").read_bytes())
    require(
        profile == {"algorithm": "mldsa65", "version": 17, "gas_credit": credit},
        "wallet payment evidence used another profile or credit",
    )
    if role == "rescue":
        refusal = json.loads((evidence / "primary-credit-refusal.json").read_bytes())
        require(
            refusal
            == {"algorithm": "mldsa65", "gas_credit": credit, "signed_output_created": False},
            "wallet rescue evidence lacks the PRIMARY refusal",
        )
    finalized = audit_payments(
        extracted / "bin/tos-proof-verify",
        evidence,
        credit,
        payments,
        rescue=role == "rescue",
    )
    result = {
        "source_commit": commit,
        "platform": platform,
        "archive": archive.name,
        "archive_sha256": digest(archive),
        "binaries": binaries,
        "role": role,
        "profile": profile,
        "payments": finalized,
        "public_proof_sha256": proof_index(evidence),
    }
    (evidence / "package-receipt.json").write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "verify", "receipt"))
    parser.add_argument("--staging", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--default-cli", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--extracted", type=Path)
    parser.add_argument("--mode", choices=("primary", "rescue"))
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{40}", args.commit), "expected a full source commit")
    if args.command == "receipt":
        require(
            args.archive and args.extracted and args.mode,
            "receipt requires both package paths and a mode",
        )
        write_payment_receipt(
            args.out, args.archive, args.extracted, args.platform, args.commit, args.mode
        )
        return
    require(args.default_cli is not None, "package verification requires the operator CLI control")
    archive = args.out / f"tos-wallet-tools-{args.platform}.tar.gz"
    if args.command == "build":
        require(args.staging is not None, "build requires a staging directory")
        with (args.staging / "BUILD-INFO").open("a") as record:
            for name in sorted(BINARIES):
                libraries = runtime_libraries(args.staging / name, args.platform)
                record.write(f"needed {name} {' '.join(libraries)}\n")
        sums = args.staging / "SHA256SUMS"
        sums.write_text(checksums(args.staging))
        sums.chmod(0o644)
        save_archive(args.staging, archive)
    result = verify_package(archive, args.platform, args.commit, args.default_cli.resolve())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
