#!/usr/bin/env python3
"""Offline tests for docker/import-snapshot.sh.

Every archive is served from a file:// URL, so no test touches the network.
plzip is replaced by a stub that copies its input, and the archives are plain
tar files: the tests exercise the import policy, not the lzip codec.

Each refusal test checks three things: the script exits non-zero, it prints
the refusal the case is about (so an unrelated error cannot pass the test),
and the database directory is byte-for-byte what it was before, with no
success marker.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import select
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "docker" / "import-snapshot.sh"
INIT_SCRIPT = REPO / "docker" / "init.sh"
# A real global config the engine accepts, for the test that initializes a
# database with the built validator-engine.
ENGINE_GLOBAL_CONFIG = REPO / "tosctl" / "src" / "adnl" / "tests" / "config" / "testnet.json"
ZEROSTATE = "F6OpKZKqvqeFp6CQmFomXNMfMj2EnaUSOXN+Mh+wVWk="
OTHER_ZEROSTATE = "XplPz01CXAps5qeSWUtxcyBfdAo5zVb1N979KLSKD24="

# Tries the engine's lock (fcntl F_SETLK, F_WRLCK, whole file) on PATH from
# another process and prints "free", "held", or "absent" when there is no lock file.
LOCK_PROBE = (
    "import fcntl, os, sys\n"
    "try:\n"
    "    fd = os.open(sys.argv[1], os.O_RDWR)\n"
    "except FileNotFoundError:\n"
    "    print('absent')\n"
    "    sys.exit(0)\n"
    "try:\n"
    "    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
    "    print('free')\n"
    "except OSError:\n"
    "    print('held')\n"
)

PLZIP_STUB = """#!/bin/sh
# Test stand-in for plzip: "-d -c FILE" writes FILE unchanged.
#
# PLZIP_STUB_LOCK_PROBE, when set, names a file to which the stub appends
# whether the database's configuration lock is held, as seen from another
# process while the import runs.
if [ -n "${PLZIP_STUB_LOCK_PROBE:-}" ]; then
  python3 -c "$LOCK_PROBE_PROGRAM" "$TOS_DB_DIR/config.json.lock" >>"$PLZIP_STUB_LOCK_PROBE"
fi
#
# The import decompresses twice: once to list, once to unpack. Two optional
# hooks act on the second call only, to model what the listing cannot see:
#   PLZIP_STUB_SECOND  write this file instead, so the unpacked tree differs
#                      from the listing that was checked;
#   PLZIP_STUB_TOUCH   create this path first, as if something wrote into the
#                      database while the archive was staged.
for last; do :; done
if [ -n "${PLZIP_STUB_STATE:-}" ]; then
  if [ -e "$PLZIP_STUB_STATE" ]; then
    if [ -n "${PLZIP_STUB_CONFIG:-}" ]; then
      cp -- "$PLZIP_STUB_CONFIG" "$TOS_DB_DIR/config.json"
    fi
    if [ -n "${PLZIP_STUB_TOUCH:-}" ]; then
      printf 'appeared during staging' >"$PLZIP_STUB_TOUCH"
    fi
    if [ -n "${PLZIP_STUB_SECOND:-}" ]; then
      exec cat -- "$PLZIP_STUB_SECOND"
    fi
  else
    : >"$PLZIP_STUB_STATE"
  fi
fi
exec cat -- "$last"
"""


def tar_bytes(members: list[tuple[str, str, bytes | str]]) -> bytes:
    """Build a tar archive. Each member is (name, kind, payload)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            info.mtime = 1_700_000_000
            if kind == "file":
                assert isinstance(payload, bytes)
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = str(payload)
                archive.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = str(payload)
                archive.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                archive.addfile(info)
            else:
                raise ValueError(kind)
    return buffer.getvalue()


GOOD_MEMBERS: list[tuple[str, str, bytes | str]] = [
    ("archive", "dir", b""),
    ("archive/packages", "dir", b""),
    ("archive/packages/arch0000.pack", "file", b"block data"),
    ("celldb", "dir", b""),
    ("celldb/CURRENT", "file", b"MANIFEST-000001\n"),
    ("state", "dir", b""),
]


def make_engine_error_log(db: Path) -> None:
    """Create what validator-engine's error log setup leaves in a new database.

    Observed by initializing a database with the built engine
    (validator-engine -C <global config> --db <dir> --ip 127.0.0.1:<port>):
    error/ (0700) holding an empty files/ (0700) and an empty log.txt (0600).
    test_real_engine_initialized_database_is_accepted reproduces it from the
    binary when one is available.
    """
    error = db / "error"
    error.mkdir(mode=0o700)
    (error / "files").mkdir(mode=0o700)
    (error / "log.txt").touch(mode=0o600)


def find_validator_engine() -> Path | None:
    configured = os.environ.get("TOS_VALIDATOR_ENGINE")
    candidates = [Path(configured)] if configured else []
    candidates.append(REPO / "build" / "validator-engine" / "validator-engine")
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def free_local_port() -> int:
    # A port well away from every range a local validator network uses.
    for port in range(47000, 48000):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("no free UDP port in 47000-47999")


def is_created_lock(path: Path, root: Path) -> bool:
    """The empty configuration lock the import creates to hold; its only trace."""
    if path.parent != root or path.name != "config.json.lock":
        return False
    info = path.lstat()
    return stat.S_ISREG(info.st_mode) and info.st_size == 0


def tree(root: Path) -> dict[str, tuple[str, bytes]]:
    snapshot: dict[str, tuple[str, bytes]] = {}
    for path in sorted(root.rglob("*")):
        relative = str(path.relative_to(root))
        if is_created_lock(path, root):
            continue
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            snapshot[relative] = ("link", os.readlink(path).encode())
        elif stat.S_ISDIR(mode):
            snapshot[relative] = ("dir", b"")
        else:
            snapshot[relative] = ("file", path.read_bytes())
    return snapshot


class ImportSnapshotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # docker/import-snapshot.sh reads the node config with jq, as the node
        # image provides it. Without it every case would fail on the config read
        # instead of on the refusal it checks, so say so once.
        if shutil.which("jq") is None:
            raise RuntimeError("jq is required by docker/import-snapshot.sh and is not installed")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="import-snapshot-")
        root = Path(self._tmp.name)
        self.root = root
        self.extra_env: dict[str, str] = {}
        self.db = root / "volume" / "db"
        self.staging = root / "volume" / "staging"
        self.served = root / "served"
        self.bin = root / "bin"
        for directory in (self.db, self.served, self.bin):
            directory.mkdir(parents=True)
        stub = self.bin / "plzip"
        stub.write_text(PLZIP_STUB)
        stub.chmod(0o755)
        # The state a freshly initialized node has before any import.
        (self.db / "config.json").write_text('{"node":"identity"}')
        (self.db / "keyring").mkdir()
        (self.db / "keyring" / "server").write_bytes(b"private key")
        (self.db / "tos-global.config").write_text(
            json.dumps({"validator": {"zero_state": {"root_hash": ZEROSTATE}}})
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def serve(self, payload: bytes, name: str = "snapshot.tar.lz") -> tuple[str, str]:
        path = self.served / name
        path.write_bytes(payload)
        return path.as_uri(), hashlib.sha256(payload).hexdigest()

    def run_import(
        self, *, argv: list[str] | None = None, **env_overrides: str
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "TOS_DB_DIR": str(self.db),
            "SNAPSHOT_STAGING_DIR": str(self.staging),
            "LOCK_PROBE_PROGRAM": LOCK_PROBE,
            **self.extra_env,
        }
        env.update(env_overrides)
        return subprocess.run(
            argv or ["bash", str(SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def enabled(self, url: str, digest: str, **extra: str) -> dict[str, str]:
        env = {
            "SNAPSHOT_IMPORT": "1",
            "DUMP_URL": url,
            "DUMP_SHA256": digest,
            "DUMP_ZEROSTATE_ROOT_HASH": ZEROSTATE,
        }
        env.update(extra)
        return env

    def assert_refused(
        self, result: subprocess.CompletedProcess[str], reason: str, before: dict
    ) -> None:
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertEqual(tree(self.db), before, "a refused import changed the database")
        self.assertFalse((self.db / ".snapshot-imported").exists())
        if self.staging.exists():
            self.assertEqual(list(self.staging.iterdir()), [], "a refused import left staging data")

    def assert_member_refused(
        self, members: list[tuple[str, str, bytes | str]], reason: str
    ) -> None:
        url, digest = self.serve(tar_bytes(members))
        before = tree(self.db)
        self.assert_refused(self.run_import(**self.enabled(url, digest)), reason, before)

    # ---- opt-in and configuration

    def test_no_request_is_a_no_op(self) -> None:
        before = tree(self.db)
        result = self.run_import()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(tree(self.db), before)

    def test_url_without_opt_in_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(
            DUMP_URL=url, DUMP_SHA256=digest, DUMP_ZEROSTATE_ROOT_HASH=ZEROSTATE
        )
        self.assert_refused(result, "SNAPSHOT_IMPORT is not enabled", before)

    def test_unknown_opt_in_value_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, digest, SNAPSHOT_IMPORT="yes"))
        self.assert_refused(result, "SNAPSHOT_IMPORT must be", before)

    def test_missing_digest_is_refused(self) -> None:
        url, _ = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, ""))
        self.assert_refused(result, "DUMP_SHA256 must be", before)

    def test_malformed_digest_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, digest[:-1] + "g"))
        self.assert_refused(result, "DUMP_SHA256 must be", before)

    def test_missing_network_binding_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, digest, DUMP_ZEROSTATE_ROOT_HASH=""))
        self.assert_refused(result, "DUMP_ZEROSTATE_ROOT_HASH must name", before)

    def test_snapshot_for_another_network_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(
            **self.enabled(url, digest, DUMP_ZEROSTATE_ROOT_HASH=OTHER_ZEROSTATE)
        )
        self.assert_refused(result, f"does not match zero state {ZEROSTATE}", before)
        # The message must not present the comparison as authentication.
        self.assertIn("authenticates neither", result.stderr)

    def test_opt_in_without_url_is_refused(self) -> None:
        before = tree(self.db)
        result = self.run_import(**self.enabled("", "0" * 64))
        self.assert_refused(result, "DUMP_URL is empty", before)

    def test_missing_global_config_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        (self.db / "tos-global.config").unlink()
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, digest))
        self.assert_refused(result, "tos-global.config is missing", before)

    def test_global_config_without_zero_state_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        (self.db / "tos-global.config").write_text("{}")
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, digest))
        self.assert_refused(result, "cannot read validator.zero_state.root_hash", before)

    def test_plain_http_is_refused(self) -> None:
        _, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(**self.enabled("http://127.0.0.1:9/snapshot.tar.lz", digest))
        self.assert_refused(result, "must be an https:// or file:// URL", before)

    def test_staging_inside_database_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        self.staging = self.db / "staging"
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, digest))
        self.assert_refused(result, "is inside the database directory", before)

    # ---- content authentication and download

    def test_validator_environment_is_refused_before_download(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        for binding in (
            {"VALIDATOR_ID": "11" * 32},
            {"PQ_CONSENSUS_KEY_FILE": "/private/consensus.seed"},
            {"VALIDATOR_ID": "11" * 32, "PQ_CONSENSUS_KEY_FILE": "/private/consensus.seed"},
        ):
            with self.subTest(binding=list(binding)):
                before = tree(self.db)
                result = self.run_import(**self.enabled(url, digest, **binding))
                self.assert_refused(result, "validator snapshot import is forbidden", before)
                self.assertNotIn("downloading", result.stdout)

    def test_configured_validator_without_journal_is_refused(self) -> None:
        # Both permanent and scheduled native signing custody count, including
        # a retired key: local wall time cannot prove its old sessions are safe.
        configurations = [
            {"validators": [{"id": "11" * 32, "expire_at": 1}]},
            {
                "extraconfig": {
                    "pq_consensus": {
                        "validator_id": "11" * 32,
                        "consensus_key_file": "/private/seed",
                        "keys": [],
                    }
                }
            },
            {
                "extraconfig": {
                    "pq_consensus": {
                        "validator_id": "11" * 32,
                        "consensus_key_file": "",
                        "keys": [
                            {"consensus_key_file": "/private/seed", "valid_from": 1, "expire_at": 2}
                        ],
                    }
                }
            },
            {"extraconfig": {"pq_consensus": {}}},
        ]
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        for config in configurations:
            with self.subTest(config=config):
                (self.db / "config.json").write_text(json.dumps(config))
                before = tree(self.db)
                result = self.run_import(**self.enabled(url, digest))
                self.assert_refused(result, "validator snapshot import is forbidden", before)
                self.assertNotIn("downloading", result.stdout)

    def test_duplicate_json_fields_cannot_hide_validator_bindings(self) -> None:
        # The native parser uses the first field; jq's object parser uses the
        # last. Inspect every occurrence, including escaped field names.
        binding = json.dumps({"validator_id": "11" * 32, "consensus_key_file": "/seed"})
        for config in (
            '{"validators":[{"id":"key"}],"validators":[]}',
            '{"extraconfig":{"pq_consensus":' + binding + '},"extraconfig":null}',
            '{"extraconfig":{"pq_consensus":' + binding + ',"pq_consensus":null}}',
            '{"extraconfig":{"pq_consensus":' + binding + '},"extra\\u0063onfig":{}}',
        ):
            with self.subTest(config=config):
                (self.db / "config.json").write_text(config)
                url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
                before = tree(self.db)
                result = self.run_import(**self.enabled(url, digest))
                self.assert_refused(result, "validator snapshot import is forbidden", before)
                self.assertNotIn("downloading", result.stdout)

    def test_unreadable_role_is_not_treated_as_a_full_node(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        for config in (
            "",
            "{",
            "[]",
            "null",
            "{} {}",
            '{"validators":false}',
            '{"validators":{}}',
            '{"extraconfig":false}',
        ):
            with self.subTest(config=config):
                (self.db / "config.json").write_text(config)
                before = tree(self.db)
                result = self.run_import(**self.enabled(url, digest))
                self.assert_refused(
                    result, "cannot establish a non-validator configuration", before
                )

    def test_unbound_full_node_import_still_succeeds(self) -> None:
        (self.db / "config.json").write_text(
            json.dumps({"validators": [], "extraconfig": {"pq_consensus": None}})
        )
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.db / ".snapshot-imported").read_text(), digest)

    def test_donor_signing_journals_are_refused(self) -> None:
        for name in ("consensus", "catchains"):
            with self.subTest(name=name):
                self.assert_member_refused(
                    [*GOOD_MEMBERS, (f"././{name}/session/log", "file", b"foreign vote")],
                    f"archive member overwrites the node's own {name}",
                )

    def test_validator_binding_appearing_during_staging_is_refused(self) -> None:
        config = json.dumps(
            {
                "extraconfig": {
                    "pq_consensus": {
                        "validator_id": "11" * 32,
                        "consensus_key_file": "/private/seed",
                        "keys": [],
                    }
                }
            }
        ).encode()
        replacement = self.root / "validator.json"
        replacement.write_bytes(config)
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(
            **self.enabled(url, digest),
            PLZIP_STUB_STATE=str(self.root / "plzip-called"),
            PLZIP_STUB_CONFIG=str(replacement),
        )
        before["config.json"] = ("file", config)
        self.assert_refused(result, "validator snapshot import is forbidden", before)

    def test_digest_mismatch_is_refused(self) -> None:
        url, _ = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, "0" * 64))
        self.assert_refused(result, "does not match DUMP_SHA256", before)

    def test_failed_download_is_refused(self) -> None:
        before = tree(self.db)
        missing = (self.served / "absent.tar.lz").as_uri()
        result = self.run_import(**self.enabled(missing, "0" * 64))
        self.assert_refused(result, "download failed", before)

    def test_corrupt_stream_with_matching_digest_is_refused(self) -> None:
        # The digest authenticates the bytes; it does not make them a valid
        # archive. Decompression or listing failure must still fail closed.
        self.assert_member_refused_payload(
            b"this is not a tar stream" * 64, "cannot be decompressed and listed"
        )

    def assert_member_refused_payload(self, payload: bytes, reason: str) -> None:
        url, digest = self.serve(payload)
        before = tree(self.db)
        self.assert_refused(self.run_import(**self.enabled(url, digest)), reason, before)

    def test_empty_archive_is_refused(self) -> None:
        self.assert_member_refused_payload(tar_bytes([]), "archive is empty")

    def test_archive_of_only_its_root_is_refused(self) -> None:
        self.assert_member_refused([("./", "dir", b"")], "archive unpacked to nothing")

    # ---- member policy

    def test_absolute_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("/etc/cron.d/x", "file", b"x")], "absolute name"
        )

    def test_parent_traversal_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("celldb/../../escape", "file", b"x")], "escapes its directory"
        )

    def test_symlink_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("celldb/link", "symlink", "/etc")], "neither a regular file"
        )

    def test_hardlink_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("celldb/hard", "hardlink", "celldb/CURRENT")], "neither a regular file"
        )

    def test_special_file_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("celldb/pipe", "fifo", b"")], "neither a regular file"
        )

    def test_node_config_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("config.json", "file", b"{}")],
            "archive member overwrites the node's own config.json",
        )

    def test_keyring_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("./keyring/server", "file", b"k")],
            "archive member overwrites the node's own keyring",
        )

    # ---- repeated '.' components and other spellings of a reserved name.
    # The reserved destination is removed first, so only the member policy
    # stands between the archive and the node's identity: no collision with an
    # existing entry can be what refuses these.

    def assert_spelling_refused(self, member: str, kind: str, reserved: str) -> None:
        # The global config moves out of the database so that the database
        # starts out empty.
        outside = self.root / "tos-global.config"
        (self.db / "tos-global.config").rename(outside)
        self.extra_env["TOS_GLOBAL_CONFIG"] = str(outside)
        (self.db / "config.json").unlink()
        for path in sorted((self.db / "keyring").iterdir()):
            path.unlink()
        (self.db / "keyring").rmdir()
        self.assertEqual(sorted(p.name for p in self.db.iterdir()), [])
        payload: bytes | str = b"x" if kind == "file" else b""
        self.assert_member_refused(
            [*GOOD_MEMBERS, (member, kind, payload)],
            f"archive member overwrites the node's own {reserved}: ",
        )

    def test_repeated_dot_keyring_is_refused(self) -> None:
        self.assert_spelling_refused("././keyring/server", "file", "keyring")

    def test_many_dots_keyring_is_refused(self) -> None:
        self.assert_spelling_refused("./././././keyring/server", "file", "keyring")

    def test_doubled_slash_keyring_is_refused(self) -> None:
        self.assert_spelling_refused(".//keyring/server", "file", "keyring")

    def test_dot_slash_dot_keyring_is_refused(self) -> None:
        self.assert_spelling_refused("././/./keyring", "dir", "keyring")

    def test_trailing_slash_keyring_dir_is_refused(self) -> None:
        self.assert_spelling_refused("keyring/", "dir", "keyring")

    def test_repeated_dot_config_is_refused(self) -> None:
        self.assert_spelling_refused("././config.json", "file", "config.json")

    def test_repeated_dot_global_config_is_refused(self) -> None:
        self.assert_spelling_refused(".//./tos-global.config", "file", "tos-global.config")

    def test_repeated_dot_marker_is_refused(self) -> None:
        self.assert_spelling_refused("././.snapshot-imported", "file", ".snapshot-imported")

    def test_parent_then_reserved_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("celldb/../keyring/server", "file", b"k")], "escapes its directory"
        )

    def test_dot_root_entries_are_accepted(self) -> None:
        url, digest = self.serve(
            tar_bytes([("./.", "dir", b""), (".//", "dir", b""), *GOOD_MEMBERS])
        )
        result = self.run_import(**self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.db / "celldb" / "CURRENT").read_bytes(), b"MANIFEST-000001\n")

    # ---- the unpacked tree is checked independently of the listing

    def assert_unpacked_refused(
        self, unpacked: list[tuple[str, str, bytes | str]], reason: str
    ) -> None:
        (self.db / "keyring" / "server").unlink()
        (self.db / "keyring").rmdir()
        second = self.served / "second.tar"
        second.write_bytes(tar_bytes(unpacked))
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(
            **self.enabled(url, digest),
            PLZIP_STUB_STATE=str(self.root / "plzip-called"),
            PLZIP_STUB_SECOND=str(second),
        )
        self.assert_refused(result, reason, before)

    def test_unpacked_reserved_name_is_refused(self) -> None:
        self.assert_unpacked_refused(
            [*GOOD_MEMBERS, ("keyring/server", "file", b"k")],
            "unpacked archive carries the node's own keyring",
        )

    def test_unpacked_symlink_is_refused(self) -> None:
        self.assert_unpacked_refused(
            [*GOOD_MEMBERS, ("celldb/link", "symlink", "/etc")],
            "unpacked archive contains something that is neither a regular file nor a directory: "
            "celldb/link",
        )

    def test_unpacked_hardlink_is_refused(self) -> None:
        self.assert_unpacked_refused(
            [*GOOD_MEMBERS, ("celldb/hard", "hardlink", "celldb/CURRENT")],
            "unpacked archive contains a hard-linked file",
        )

    # ---- the destination must be a new database

    def test_existing_chain_data_is_refused_before_download(self) -> None:
        # The URL cannot be fetched: refusing with this message proves the
        # destination was checked before any network access.
        (self.db / "celldb").mkdir()
        (self.db / "celldb" / "CURRENT").write_bytes(b"existing")
        before = tree(self.db)
        missing = (self.served / "absent.tar.lz").as_uri()
        result = self.run_import(**self.enabled(missing, "0" * 64))
        self.assert_refused(result, "the database directory is not new: it contains celldb", before)

    def test_unrelated_existing_content_is_refused(self) -> None:
        # Nothing in the snapshot collides with it; the database is still not new.
        (self.db / "files").mkdir()
        (self.db / "files" / "packages.db").write_bytes(b"older chain data")
        (self.db / "notes.txt").write_bytes(b"operator notes")
        self.assert_member_refused(GOOD_MEMBERS, "the database directory is not new: it contains")

    def test_keyring_that_is_not_a_directory_is_refused(self) -> None:
        (self.db / "keyring" / "server").unlink()
        (self.db / "keyring").rmdir()
        (self.db / "keyring").symlink_to(self.root)
        self.assert_member_refused(GOOD_MEMBERS, "database entry keyring is not a directory")

    def test_config_that_is_not_a_regular_file_is_refused(self) -> None:
        (self.db / "config.json").unlink()
        (self.db / "config.json").symlink_to(self.root / "elsewhere.json")
        self.assert_member_refused(GOOD_MEMBERS, "database entry config.json is not a regular file")

    def test_non_empty_lost_and_found_is_refused(self) -> None:
        (self.db / "lost+found").mkdir()
        (self.db / "lost+found" / "#12").write_bytes(b"recovered")
        self.assert_member_refused(
            GOOD_MEMBERS, "database entry lost+found is not an empty directory"
        )

    def test_content_appearing_during_staging_is_refused(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        intruder = self.db / "appeared"
        before = tree(self.db)
        result = self.run_import(
            **self.enabled(url, digest),
            PLZIP_STUB_STATE=str(self.root / "plzip-called"),
            PLZIP_STUB_TOUCH=str(intruder),
        )
        before["appeared"] = ("file", b"appeared during staging")
        self.assert_refused(
            result, "the database directory is not new: it contains appeared", before
        )
        # The refusal names the prerequisite the operator broke.
        self.assertIn("appeared while the snapshot was staged", result.stderr)
        self.assertIn("requires exclusive write access to the database", result.stderr)

    def test_import_states_the_exclusive_writer_prerequisite(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("stop the validator and any other importer", result.stdout)

    # ---- the error log validator-engine creates when it initializes a database

    def test_engine_initialized_database_is_accepted(self) -> None:
        make_engine_error_log(self.db)
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.db / ".snapshot-imported").read_text(), digest)
        self.assertEqual((self.db / "celldb" / "CURRENT").read_bytes(), b"MANIFEST-000001\n")
        self.assertEqual(
            sorted(p.name for p in (self.db / "error").iterdir()), ["files", "log.txt"]
        )
        self.assertEqual((self.db / "error" / "log.txt").read_bytes(), b"")

    def test_real_engine_initialized_database_is_accepted(self) -> None:
        engine = find_validator_engine()
        if engine is None:
            self.skipTest("no built validator-engine; set TOS_VALIDATOR_ENGINE to run this test")
        for path in sorted(self.db.rglob("*"), reverse=True):
            path.rmdir() if path.is_dir() else path.unlink()
        global_config = self.db / "tos-global.config"
        global_config.write_bytes(ENGINE_GLOBAL_CONFIG.read_bytes())
        zerostate = json.loads(ENGINE_GLOBAL_CONFIG.read_text())["validator"]["zero_state"][
            "root_hash"
        ]
        init = subprocess.run(
            [
                str(engine),
                "-C",
                str(global_config),
                "--db",
                str(self.db),
                "--ip",
                f"127.0.0.1:{free_local_port()}",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(init.returncode, 0, init.stderr[-2000:])
        self.assertTrue((self.db / "config.json").is_file())
        # The layout the replicated fixture claims to reproduce.
        self.assertEqual(
            sorted(p.name for p in self.db.iterdir()),
            ["config.json", "config.json.lock", "error", "keyring", "tos-global.config"],
        )
        self.assertEqual(
            sorted(p.name for p in (self.db / "error").iterdir()), ["files", "log.txt"]
        )
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest, DUMP_ZEROSTATE_ROOT_HASH=zerostate))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.db / ".snapshot-imported").read_text(), digest)

    def test_running_real_engine_holds_off_the_import(self) -> None:
        engine = find_validator_engine()
        if engine is None:
            self.skipTest("no built validator-engine; set TOS_VALIDATOR_ENGINE to run this test")
        for path in sorted(self.db.rglob("*"), reverse=True):
            path.rmdir() if path.is_dir() else path.unlink()
        # The test network's zero state without DHT nodes: the engine runs and
        # contacts nobody.
        config = json.loads(ENGINE_GLOBAL_CONFIG.read_text())
        config["dht"]["static_nodes"]["nodes"] = []
        config.pop("liteservers", None)
        global_config = self.db / "tos-global.config"
        global_config.write_text(json.dumps(config))
        command = [str(engine), "-C", str(global_config), "--db", str(self.db)]
        address = f"127.0.0.1:{free_local_port()}"
        init = subprocess.run(
            [*command, "--ip", address], capture_output=True, timeout=120, check=False
        )
        self.assertEqual(init.returncode, 0, init.stderr[-2000:])
        log = self.root / "engine.log"
        with log.open("wb") as sink:
            node = subprocess.Popen(command, stdout=sink, stderr=subprocess.STDOUT)
            try:
                lock = str(self.db / "config.json.lock")
                deadline = time.monotonic() + 60
                state = ""
                while time.monotonic() < deadline and node.poll() is None:
                    state = subprocess.run(
                        [sys.executable, "-c", LOCK_PROBE, lock],
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout.strip()
                    if state == "held":
                        break
                    time.sleep(0.2)
                self.assertEqual(state, "held", log.read_bytes()[-3000:])
                url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
                zerostate = config["validator"]["zero_state"]["root_hash"]
                result = self.run_import(
                    **self.enabled(url, digest, DUMP_ZEROSTATE_ROOT_HASH=zerostate)
                )
                self.assertIsNone(node.poll(), "the engine must still be running")
            finally:
                node.kill()
                node.wait(timeout=30)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("config.json.lock is held by another process", result.stderr)
        self.assertFalse((self.db / ".snapshot-imported").exists())

    def hold_lock_as_the_engine_does(
        self, path: Path | None = None, primitive: str = "lockf"
    ) -> subprocess.Popen[str]:
        # A separate process holding PATH (default: the configuration lock)
        # until its stdin closes. "lockf" is the engine's and RocksDB's
        # primitive (td::FileFd::lock, fs_posix LockFile: fcntl F_SETLK,
        # F_WRLCK, the whole file); "flock" is flock(2), which is not.
        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import fcntl, os, sys\n"
                "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
                f"fcntl.{primitive}(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "print('locked', flush=True)\n"
                "sys.stdin.read()\n",
                str(path or self.db / "config.json.lock"),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        assert holder.stdout is not None
        self.assertEqual(holder.stdout.readline().strip(), "locked")
        return holder

    def test_held_configuration_lock_is_refused(self) -> None:
        holder = self.hold_lock_as_the_engine_does()
        try:
            url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
            before = tree(self.db)
            result = self.run_import(**self.enabled(url, digest))
        finally:
            assert holder.stdin is not None and holder.stdout is not None
            holder.stdin.close()
            holder.wait(timeout=30)
            holder.stdout.close()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("config.json.lock is held by another process", result.stderr)
        self.assertEqual(tree(self.db), before)
        self.assertFalse((self.db / ".snapshot-imported").exists())

    def release(self, holder: subprocess.Popen[str]) -> None:
        assert holder.stdin is not None and holder.stdout is not None
        holder.stdin.close()
        holder.wait(timeout=30)
        holder.stdout.close()

    def test_held_rocksdb_lock_is_refused(self) -> None:
        (self.db / "celldb").mkdir()
        rocksdb_lock = self.db / "celldb" / "LOCK"
        rocksdb_lock.touch()
        holder = self.hold_lock_as_the_engine_does(rocksdb_lock)
        try:
            url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
            before = tree(self.db)
            result = self.run_import(**self.enabled(url, digest))
        finally:
            self.release(holder)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("RocksDB lock", result.stderr)
        self.assertIn("is held by another process", result.stderr)
        self.assertEqual(tree(self.db), before)

    def test_unheld_rocksdb_lock_is_refused_only_as_existing_data(self) -> None:
        (self.db / "celldb").mkdir()
        (self.db / "celldb" / "LOCK").touch()
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the database directory is not new: it contains celldb", result.stderr)
        self.assertNotIn("RocksDB lock", result.stderr)

    def test_flock_is_not_the_engines_lock(self) -> None:
        # flock(2) and fcntl record locks are independent on Linux: an
        # flock-held configuration lock neither excludes the engine nor
        # stops the import. Only the engine's own primitive does.
        holder = self.hold_lock_as_the_engine_does(primitive="flock")
        try:
            url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
            result = self.run_import(**self.enabled(url, digest))
        finally:
            self.release(holder)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_init_imports_before_the_engine_is_ever_started(self) -> None:
        # Like upstream's entrypoint: the import runs once, before init.sh
        # initializes the database and before it execs the engine, so no
        # engine of this container can run beside it.
        lines = INIT_SCRIPT.read_text().splitlines()
        imports = [
            i for i, line in enumerate(lines) if "import-snapshot.sh" in line and "||" in line
        ]
        engine = [
            i
            for i, line in enumerate(lines)
            # Every engine run on the database (TEST mode's -h touches none).
            if line.strip().startswith(("validator-engine ", "exec validator-engine "))
            and "--db" in line
        ]
        self.assertEqual(len(imports), 1)
        self.assertGreaterEqual(len(engine), 2, "initialize and exec")
        self.assertLess(imports[0], min(engine))

    # The previous version trusted this variable as proof of the lock; an
    # invocation can set it to its own pid and exec the script.
    FORGED = ["bash", "-c", 'TOS_SNAPSHOT_CONFIG_LOCK_PID=$$ exec bash "$0"', str(SCRIPT)]

    def test_forged_lock_claim_while_another_process_holds_it_is_refused(self) -> None:
        holder = self.hold_lock_as_the_engine_does()
        try:
            url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
            before = tree(self.db)
            for name, argv, extra in (
                ("pid variable", self.FORGED, {}),
                ("attempt counter", None, {"TOS_SNAPSHOT_LOCK_ATTEMPT": "1"}),
            ):
                with self.subTest(name):
                    result = self.run_import(argv=argv, **self.enabled(url, digest, **extra))
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn("[snapshot] refused", result.stderr)
                    self.assertEqual(tree(self.db), before)
                    self.assertFalse((self.db / ".snapshot-imported").exists())
        finally:
            self.release(holder)

    def test_forged_lock_claim_when_nobody_holds_it_still_takes_the_lock(self) -> None:
        probe = self.root / "lock-probe"
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(
            argv=self.FORGED, **self.enabled(url, digest, PLZIP_STUB_LOCK_PROBE=str(probe))
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(probe.read_text().split(), ["held", "held"])

    # Opens FILE, takes the lock, tells the script that it was taken, and becomes the script.
    CLAIMED = (
        "import fcntl, os, sys\n"
        "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
        "os.set_inheritable(fd, True)\n"
        "{take}\n"
        "os.environ['TOS_SNAPSHOT_LOCK_ATTEMPT'] = '1'\n"
        "os.execvp('bash', ['bash', sys.argv[2]])\n"
    )

    def test_only_this_process_whole_write_lock_counts(self) -> None:
        own, other = self.db / "config.json.lock", self.root / "other.lock"
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        for name, path, take in (
            ("no lock", own, "pass"),
            ("a lock of another kind", own, "fcntl.flock(fd, fcntl.LOCK_EX)"),
            ("a read lock", own, "fcntl.lockf(fd, fcntl.LOCK_SH)"),
            ("all but the first byte", own, "fcntl.lockf(fd, fcntl.LOCK_EX, 0, 1)"),
            ("only the first byte", own, "fcntl.lockf(fd, fcntl.LOCK_EX, 1)"),
            ("another file", other, "fcntl.lockf(fd, fcntl.LOCK_EX)"),
            # The parent holds it, and the script has a copy of the same open file.
            (
                "the lock of the parent",
                own,
                "fcntl.lockf(fd, fcntl.LOCK_EX)\n"
                "if os.fork():\n"
                "    sys.exit(os.waitstatus_to_exitcode(os.wait()[1]))",
            ),
        ):
            with self.subTest(name):
                program = self.CLAIMED.replace("{take}", take)
                argv = [sys.executable, "-c", program, str(path), str(SCRIPT)]
                result = self.run_import(argv=argv, **self.enabled(url, digest))
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("does not hold the configuration lock", result.stderr)
                self.assertFalse((self.db / ".snapshot-imported").exists())
        program = self.CLAIMED.replace("{take}", "fcntl.lockf(fd, fcntl.LOCK_EX)")
        argv = [sys.executable, "-c", program, str(own), str(SCRIPT)]
        result = self.run_import(argv=argv, **self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_lock_is_found_while_other_processes_change_theirs(self) -> None:
        # A reading of /proc/locks missed the held lock about once in a hundred
        # and fifty of these runs.
        other = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import fcntl, sys\n"
                "files = [open(f'{sys.argv[1]}/other{i}.lock', 'w') for i in range(40)]\n"
                "print('ready', flush=True)\n"
                "while True:\n"
                "    for kind in (fcntl.LOCK_EX, fcntl.LOCK_UN):\n"
                "        for file in files:\n"
                "            fcntl.lockf(file, kind)\n",
                str(self.root),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            assert other.stdout is not None
            ready, _, _ = select.select([other.stdout], [], [], 30)
            self.assertTrue(ready, "the other process did not start")
            self.assertEqual(other.stdout.readline().strip(), "ready")
            # Stops right after the lock, so that many runs take little time.
            for _ in range(300):
                result = self.run_import(**self.enabled("ftp://invalid/x", "1" * 64))
                self.assertIn("DUMP_URL must be", result.stderr)
        finally:
            other.kill()
            other.wait(timeout=30)
            assert other.stdout is not None
            other.stdout.close()

    def test_lock_is_held_before_the_first_database_read(self) -> None:
        # The default global config lives in the database and is read with jq
        # first; a jq that probes the lock from another process on each call
        # must find it held already at the first.
        probe = self.root / "jq-probe"
        real_jq = shutil.which("jq")
        assert real_jq is not None
        wrapper = self.bin / "jq"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'python3 -c "$LOCK_PROBE_PROGRAM" "$TOS_DB_DIR/config.json.lock" >>"{probe}"\n'
            f'exec "{real_jq}" "$@"\n'
        )
        wrapper.chmod(0o755)
        self.assertEqual(self.extra_env.get("TOS_GLOBAL_CONFIG"), None, "default location")
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = probe.read_text().split()
        self.assertTrue(calls, "jq was never called")
        self.assertEqual(calls[0], "held")

    def test_lock_is_held_through_the_import(self) -> None:
        probe = self.root / "lock-probe"
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest, PLZIP_STUB_LOCK_PROBE=str(probe)))
        self.assertEqual(result.returncode, 0, result.stderr)
        # Seen from another process at both decompressions: held each time.
        self.assertEqual(probe.read_text().split(), ["held", "held"])
        # Released once the import has exited.
        after = subprocess.run(
            [sys.executable, "-c", LOCK_PROBE, str(self.db / "config.json.lock")],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(after.stdout.strip(), "free")

    def test_refusal_after_locking_leaves_only_the_lock(self) -> None:
        (self.db / "dump_downloaded").write_bytes(b"")
        result = self.run_import(**self.enabled("https://snapshots.invalid/x.tar.lz", "1" * 64))
        self.assertNotEqual(result.returncode, 0)
        lock = self.db / "config.json.lock"
        self.assertTrue(lock.is_file())
        self.assertEqual(lock.stat().st_size, 0)
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)

    def test_linked_lock_is_refused_before_it_is_opened(self) -> None:
        target = self.root / "elsewhere"
        (self.db / "config.json.lock").symlink_to(target)
        result = self.run_import(**self.enabled("https://snapshots.invalid/x.tar.lz", "1" * 64))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("config.json.lock is a symbolic link", result.stderr)
        self.assertFalse(target.exists())

    def test_empty_configuration_lock_is_accepted(self) -> None:
        (self.db / "config.json.lock").touch(mode=0o600)
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.db / ".snapshot-imported").read_text(), digest)

    def test_configuration_lock_with_content_is_refused(self) -> None:
        (self.db / "config.json.lock").write_bytes(b"data")
        self.assert_member_refused(GOOD_MEMBERS, "config.json.lock is not the empty lock file")

    def test_configuration_lock_that_is_a_link_is_refused(self) -> None:
        (self.db / "config.json.lock").symlink_to(self.db / "elsewhere")
        self.assert_member_refused(GOOD_MEMBERS, "config.json.lock is a symbolic link")

    def test_archive_carrying_a_configuration_lock_is_refused(self) -> None:
        self.assert_spelling_refused("config.json.lock", "file", "config.json.lock")

    def test_error_log_with_entries_is_refused(self) -> None:
        make_engine_error_log(self.db)
        (self.db / "error" / "log.txt").write_bytes(b"[1700000000] REJECT: aborting validation\n")
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_log_with_saved_files_is_refused(self) -> None:
        make_engine_error_log(self.db)
        (self.db / "error" / "files" / ("ab" * 32)).write_bytes(b"candidate")
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_log_with_extra_entry_is_refused(self) -> None:
        make_engine_error_log(self.db)
        (self.db / "error" / "celldb").mkdir()
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_incomplete_error_log_is_refused(self) -> None:
        make_engine_error_log(self.db)
        (self.db / "error" / "log.txt").unlink()
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_log_symlink_is_refused(self) -> None:
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        make_engine_error_log(elsewhere)
        (self.db / "error").symlink_to(elsewhere / "error")
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_log_that_is_a_file_is_refused(self) -> None:
        (self.db / "error").write_bytes(b"")
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_log_file_symlink_is_refused(self) -> None:
        make_engine_error_log(self.db)
        (self.db / "error" / "log.txt").unlink()
        (self.root / "empty").write_bytes(b"")
        (self.db / "error" / "log.txt").symlink_to(self.root / "empty")
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_log_hard_linked_file_is_refused(self) -> None:
        make_engine_error_log(self.db)
        os.link(self.db / "error" / "log.txt", self.root / "second-name")
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_files_symlink_is_refused(self) -> None:
        make_engine_error_log(self.db)
        (self.db / "error" / "files").rmdir()
        (self.root / "files").mkdir()
        (self.db / "error" / "files").symlink_to(self.root / "files")
        self.assert_member_refused(GOOD_MEMBERS, "database entry error is not the empty error log")

    def test_error_member_is_refused(self) -> None:
        self.assert_member_refused(
            [*GOOD_MEMBERS, ("error/log.txt", "file", b"")],
            "archive member overwrites the node's own error",
        )

    def test_error_member_is_refused_without_an_existing_error_log(self) -> None:
        self.assert_spelling_refused("././error", "dir", "error")

    def test_temporary_config_member_is_refused(self) -> None:
        # validator-engine promotes config.json.tmp to config.json when the
        # latter is missing, which it is when the import runs before init.
        self.assert_spelling_refused("config.json.tmp", "file", "config.json.tmp")

    def test_unpacked_error_is_refused(self) -> None:
        self.assert_unpacked_refused(
            [*GOOD_MEMBERS, ("error/log.txt", "file", b"")],
            "unpacked archive carries the node's own error",
        )

    def test_init_imports_before_the_engine_initializes_the_database(self) -> None:
        # The engine creates config.json, keyring/ and error/ when it
        # initializes a database; the import runs first, so a first start
        # imports into a database holding only the global config.
        lines = INIT_SCRIPT.read_text().splitlines()
        imports = [
            i
            for i, line in enumerate(lines)
            if line.startswith("/var/tos-work/scripts/import-snapshot.sh")
        ]
        engine_init = [
            i
            for i, line in enumerate(lines)
            if line.strip().startswith("validator-engine ") and "--ip" in line
        ]
        self.assertEqual(len(imports), 1, "init.sh must run the import exactly once")
        self.assertEqual(len(engine_init), 1, "init.sh must initialize the engine exactly once")
        self.assertLess(imports[0], engine_init[0])

    # ---- markers

    def test_legacy_unverified_import_is_refused(self) -> None:
        (self.db / "dump_downloaded").write_bytes(b"")
        self.assert_member_refused(GOOD_MEMBERS, "earlier unverified snapshot import")

    def test_marker_for_another_snapshot_is_refused(self) -> None:
        (self.db / ".snapshot-imported").write_text("1" * 64)
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        before = tree(self.db)
        result = self.run_import(**self.enabled(url, digest))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already holds snapshot", result.stderr)
        self.assertEqual(tree(self.db), before)

    # ---- success

    def test_empty_lost_and_found_is_accepted(self) -> None:
        (self.db / "lost+found").mkdir()
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.db / ".snapshot-imported").read_text(), digest)
        self.assertEqual(list((self.db / "lost+found").iterdir()), [])

    def test_verified_snapshot_is_installed_and_marked(self) -> None:
        url, digest = self.serve(tar_bytes(GOOD_MEMBERS))
        result = self.run_import(**self.enabled(url, digest.upper()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            (self.db / "archive" / "packages" / "arch0000.pack").read_bytes(), b"block data"
        )
        self.assertEqual((self.db / "celldb" / "CURRENT").read_bytes(), b"MANIFEST-000001\n")
        self.assertTrue((self.db / "state").is_dir())
        self.assertEqual((self.db / ".snapshot-imported").read_text(), digest)
        # The node's own identity is untouched.
        self.assertEqual((self.db / "keyring" / "server").read_bytes(), b"private key")
        self.assertEqual(list(self.staging.iterdir()), [])

        installed = tree(self.db)
        rerun = self.run_import(**self.enabled(url, digest))
        self.assertEqual(rerun.returncode, 0, rerun.stderr)
        self.assertIn("already imported", rerun.stdout)
        self.assertEqual(tree(self.db), installed)


if __name__ == "__main__":
    unittest.main()
