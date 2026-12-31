#!/usr/bin/env python3
"""Hand the built chain programs from the job that builds them to the jobs that run them."""

import argparse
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
    "toslib/libtoslibjson.so",
    "utils/generate-random-id",
    "validator-engine-console/validator-engine-console",
    "validator-engine/validator-engine",
)
TOOLS = "operator-rust-target"
SKIPPED_DIRECTORIES = {"CMakeFiles", "third-party", TOOLS}
SKIPPED_SUFFIXES = (".a", ".o")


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


def check(root: Path) -> None:
    missing = [name for name in REQUIRED if not (root / "build" / name).is_file()]
    if missing:
        raise SystemExit(f"chain programs are missing: {missing}")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()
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
    with tarfile.open(archive, "w:gz", compresslevel=1) as tar:
        for file in files:
            tar.add(file, arcname=str(file.relative_to(root)), recursive=False)
    print(f"packed {len(files)} files, {archive.stat().st_size} bytes")


def unpack(root: Path, archive: Path) -> None:
    if (root / "build").exists():
        raise SystemExit("a build tree exists already")
    with tarfile.open(archive) as tar:
        tar.extractall(root, filter="tar")
    archive.unlink()
    check(root)
    print("the chain programs of this commit are in place")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("pack", "unpack"))
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    (pack if args.action == "pack" else unpack)(Path.cwd(), args.archive.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
