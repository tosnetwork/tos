import importlib.util
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "import-indexer-archive.py"
spec = importlib.util.spec_from_file_location("indexer_archive", script)
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)

HEADER = struct.pack("<I", 0xAE8FDD01)


def entry(name, body):
    return struct.pack("<HHI", 0x1E8B, len(name), len(body)) + name + body


class ImportTests(unittest.TestCase):
    def test_import_is_repeatable_and_visible_on_a_read_only_mount(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "arch0000" / "archive.00000.pack"
            pkg.parent.mkdir()
            pkg.write_bytes(HEADER + entry(b"proof_abc", b"skip") + entry(b"block_abc", b"first"))
            cache = root / "cache.db"
            db = sqlite3.connect(cache)
            archive.initialize(db)
            archive.import_directory(db, root)
            with patch.object(archive, "import_pack", side_effect=AssertionError("re-read")):
                archive.import_directory(db, root)
            with pkg.open("ab") as out:
                out.write(entry(b"block_def", b"second"))
            archive.import_directory(db, root)
            self.assertEqual(archive.import_pack(db, pkg), 0)
            db.close()
            cache.chmod(0o444)
            root.chmod(0o555)
            try:
                reader = sqlite3.connect(cache.as_uri() + "?mode=ro", uri=True)
                self.assertEqual(
                    reader.execute("SELECT boc FROM archive_blocks ORDER BY boc").fetchall(),
                    [(b"first",), (b"second",)],
                )
                reader.close()
                self.assertFalse(Path(str(cache) + "-shm").exists())
            finally:
                root.chmod(0o700)

    def test_truncated_pack_rolls_back_and_later_complete_pack_recovers(self):
        with tempfile.TemporaryDirectory() as tmp, sqlite3.connect(":memory:") as db:
            archive.initialize(db)
            path = Path(tmp) / "archive.pack"
            contents = HEADER + entry(b"block_a", b"first") + entry(b"block_b", b"second")
            path.write_bytes(contents[:-1])
            with self.assertRaisesRegex(ValueError, "invalid entry"):
                archive.import_pack(db, path)
            self.assertEqual(db.execute("SELECT count(*) FROM archive_blocks").fetchone(), (0,))
            path.write_bytes(contents)
            self.assertEqual(archive.import_pack(db, path), 2)


if __name__ == "__main__":
    unittest.main()
