#!/usr/bin/env python3
"""Import block BOCs from closed validator .pack files into an explorer replay cache."""

import argparse
import hashlib
import os
import sqlite3
import struct
import sys
import time
from pathlib import Path

MAX_BODY = 8 << 20


def signature(stat):
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


def import_pack(db, path):
    inserted = 0
    with path.open("rb") as pack, db:
        initial = os.fstat(pack.fileno())
        size = initial.st_size
        if pack.read(4) != struct.pack("<I", 0xAE8FDD01):
            raise ValueError(f"{path}: invalid archive header")
        while pack.tell() < size:
            header = pack.read(8)
            if len(header) != 8:
                raise ValueError(f"{path}: incomplete entry header")
            magic, name_size, body_size = struct.unpack("<HHI", header)
            if magic != 0x1E8B or name_size + body_size > size - pack.tell():
                raise ValueError(f"{path}: invalid entry at offset {pack.tell() - 8}")
            name = pack.read(name_size)
            if not name.startswith(b"block_") or not 0 < body_size <= MAX_BODY:
                pack.seek(body_size, os.SEEK_CUR)
                continue
            data = pack.read(body_size)
            if len(data) != body_size:
                raise ValueError(f"{path}: incomplete block")
            digest = hashlib.sha256(data).digest()
            inserted += db.execute(
                "INSERT OR IGNORE INTO archive_blocks(file_hash, boc) VALUES (?, ?)", (digest, data)
            ).rowcount
        if signature(os.fstat(pack.fileno())) != signature(initial):
            raise ValueError(f"{path}: archive changed during import")
        db.execute(
            "INSERT OR REPLACE INTO imported_packs VALUES (?, ?, ?, ?, ?)",
            (str(path.resolve()), *signature(initial)),
        )
    return inserted


def initialize(db):
    # A closed cache can be mounted read-only without writable WAL sidecars.
    db.execute("PRAGMA journal_mode=DELETE")
    db.execute(
        "CREATE TABLE IF NOT EXISTS archive_blocks "
        "(file_hash BLOB PRIMARY KEY, boc BLOB NOT NULL) WITHOUT ROWID"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS imported_packs "
        "(path TEXT PRIMARY KEY, dev INTEGER, inode INTEGER, size INTEGER, mtime_ns INTEGER)"
    )


def import_directory(db, directory):
    if not directory.is_dir():
        raise FileNotFoundError(directory)
    for path in sorted(directory.glob("arch*/archive.*.pack")):
        try:
            seen = db.execute(
                "SELECT dev, inode, size, mtime_ns FROM imported_packs WHERE path=?",
                (str(path.resolve()),),
            ).fetchone()
            if seen != signature(path.stat()):
                count = import_pack(db, path)
                print(f"{path}: {count} new blocks", flush=True)
        except (FileNotFoundError, ValueError) as error:
            # Active packages may have an incomplete tail or disappear on rotation.
            # The transaction rolls back and the next pass reads the file again.
            print(error, file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("packs", type=Path, nargs="*")
    parser.add_argument(
        "--watch",
        type=Path,
        metavar="PACKAGES_DIR",
        help="keep importing changed packs under archive/packages every 30 seconds",
    )
    args = parser.parse_args()
    if not args.watch and not args.packs:
        parser.error("provide one or more .pack files or --watch PACKAGES_DIR")
    with sqlite3.connect(args.database) as db:
        initialize(db)
        for path in args.packs:
            print(f"{path}: {import_pack(db, path)} new blocks")
        if args.watch:
            while True:
                import_directory(db, args.watch)
                time.sleep(30)


if __name__ == "__main__":
    main()
