#!/usr/bin/env python3
"""Hand the built chain programs from the job that builds them to the jobs that run them."""

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

# What the network jobs start. A missing one must fail here and not in a network.
REQUIRED = (
    "blockchain-explorer/blockchain-explorer",
    "crypto/create-state",
    "crypto/fift",
    "crypto/func",
    "crypto/pq/libtest-fsync-dir-failure-shim.so",
    "crypto/pq/tos-pq-consensus-key",
    "crypto/tos-pq-vote",
    "dht-server/dht-server",
    "emulator/libemulator.so",
    "lite-client/lite-client",
    "lite-client/proof-verify/tos-proof-verify",
    "operator-rust-target/debug/examples/pq_pool_stake_order",
    "operator-rust-target/debug/tosctl",
    "services/tos-rpc",
    "services/tos-wallet-index",
    "slice1-gas-parity/token-minter-func.boc",
    "slice1-gas-parity/token-wallet-func.boc",
    "toslib/libtoslibjson.so",
    "utils/generate-random-id",
    "validator-engine-console/validator-engine-console",
    "validator-engine/validator-engine",
)
TOOLS = "operator-rust-target"
SKIPPED_DIRECTORIES = {"CMakeFiles", "third-party", TOOLS}
SKIPPED_SUFFIXES = (".a", ".o")
# Only an unpacked tree has this file: the commit and the digest of every program. A
# harness that would build one of them checks it here, because the tree cannot build.
MANIFEST = "build/chain-programs.json"


def program_files(build: Path) -> list[Path]:
    """The build tree without its intermediate files, and the two operator tools."""
    files = []
    for directory, names, entries in os.walk(build):
        names[:] = sorted(name for name in names if name not in SKIPPED_DIRECTORIES)
        files.extend(
            Path(directory, entry)
            for entry in sorted(entries)
            if not entry.endswith(SKIPPED_SUFFIXES)
        )
    files.extend(build / name for name in REQUIRED if name.startswith(TOOLS + "/"))
    return files


def digest(file: Path) -> str:
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(root: Path) -> dict:
    """The manifest of an unpacked tree, once every file in it is what was packed."""
    manifest = json.loads((root / MANIFEST).read_text())
    head = commit(root)
    if manifest["source_commit"] != head:
        raise SystemExit(f"the chain programs are from {manifest['source_commit']}, not {head}")
    changed = [name for name, value in manifest["sha256"].items() if digest(root / name) != value]
    if changed:
        raise SystemExit(f"chain programs differ from the packed ones: {changed}")
    return manifest


def commit(root: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


def check(root: Path) -> None:
    missing = [name for name in REQUIRED if not (root / "build" / name).is_file()]
    if missing:
        raise SystemExit(f"chain programs are missing: {missing}")
    head = commit(root)
    engine = subprocess.run(
        [str(root / "build/validator-engine/validator-engine"), "-V"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ).stdout
    if f"Commit: {head}," not in engine:
        raise SystemExit(f"the engine was not built from {head}: {engine.strip()}")


def pack(root: Path, archive: Path) -> None:
    check(root)
    files = program_files(root / "build")
    manifest = json.dumps(
        {
            "source_commit": commit(root),
            "sha256": {str(file.relative_to(root)): digest(file) for file in files},
        },
        indent=2,
    ).encode()
    with tarfile.open(archive, "w:gz", compresslevel=1) as tar:
        for file in files:
            tar.add(file, arcname=str(file.relative_to(root)), recursive=False)
        entry = tarfile.TarInfo(MANIFEST)
        entry.size = len(manifest)
        tar.addfile(entry, io.BytesIO(manifest))
    print(f"packed {len(files)} files, {archive.stat().st_size} bytes")


def unpack(root: Path, archive: Path) -> None:
    if (root / "build").exists():
        raise SystemExit("a build tree exists already")
    with tarfile.open(archive) as tar:
        tar.extractall(root, filter="tar")
    archive.unlink()
    check(root)
    verify(root)
    print("the chain programs of this commit are in place")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("pack", "unpack"):
        actions.add_parser(action).add_argument("archive", type=Path)
    actions.add_parser("verify")
    args = parser.parse_args()
    if args.action == "verify":
        verify(Path.cwd())
        print("the chain programs are the packed ones")
    else:
        (pack if args.action == "pack" else unpack)(Path.cwd(), args.archive.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
