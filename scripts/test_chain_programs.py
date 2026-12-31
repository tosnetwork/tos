"""Check that the hand-over of the chain programs refuses incomplete or foreign ones."""

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class ChainProgramsTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).with_name("chain-programs.py")
        spec = importlib.util.spec_from_file_location("chain_programs", path)
        assert spec is not None and spec.loader is not None
        self.programs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.programs)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.archive = self.root / "programs.tar.gz"
        environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        for command in (
            ["init", "--quiet"],
            ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c"]
            + ["commit.gpgsign=false", "commit", "--quiet", "--allow-empty", "-m", "x"],
        ):
            subprocess.run(["git", *command], cwd=self.root, env=environment, check=True)
        self.head = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.root, env=environment, text=True
        ).strip()
        for name in self.programs.REQUIRED:
            self.write(f"build/{name}")
        self.engine(self.head)

    def write(self, name, text="x"):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        file.chmod(0o755)

    def engine(self, commit):
        self.write(
            "build/validator-engine/validator-engine", f"#!/bin/sh\necho 'Commit: {commit}, Date'\n"
        )

    def test_programs_keep_their_modes_links_and_places(self):
        self.write("build/crypto/smartcont/auto/a.fif")
        self.write("build/crypto/CMakeFiles/x.o")
        self.write("build/crypto/libx.a")
        self.write("build/third-party/y/z")
        self.write("build/operator-rust-target/debug/deps/big")
        library = self.root / "build/toslib/libtoslibjson.so"
        library.rename(library.with_name("libtoslibjson.so.0.5"))
        library.symlink_to("libtoslibjson.so.0.5")
        self.programs.pack(self.root, self.archive)
        (self.root / "build").rename(self.root / "whole")
        self.programs.unpack(self.root, self.archive)
        found = {
            str(p.relative_to(self.root / "build"))
            for p in (self.root / "build").rglob("*")
            if not p.is_dir()
        }
        self.assertEqual(
            found,
            {
                *self.programs.REQUIRED,
                "crypto/smartcont/auto/a.fif",
                "toslib/libtoslibjson.so.0.5",
                "chain-programs.json",
            },
        )
        self.assertTrue(library.is_symlink())
        self.assertTrue(os.access(self.root / "build/crypto/func", os.X_OK))
        self.assertFalse(self.archive.exists())

    def test_a_missing_program_is_refused(self):
        for name in self.programs.REQUIRED:
            file = self.root / "build" / name
            file.rename(self.root / "away")
            with self.subTest(name=name), self.assertRaisesRegex(SystemExit, "missing"):
                self.programs.pack(self.root, self.archive)
            (self.root / "away").rename(file)

    def test_programs_of_another_commit_are_refused(self):
        self.engine("0" * 40)
        with self.assertRaisesRegex(SystemExit, "not built from"):
            self.programs.pack(self.root, self.archive)

    def test_a_program_changed_after_unpacking_is_refused(self):
        self.programs.pack(self.root, self.archive)
        (self.root / "build").rename(self.root / "whole")
        self.programs.unpack(self.root, self.archive)
        self.programs.verify(self.root)
        contract = self.root / "build/slice1-gas-parity/token-minter-func.boc"
        contract.write_text("other")
        with self.assertRaisesRegex(SystemExit, "token-minter-func"):
            self.programs.verify(self.root)
        contract.write_text("x")
        manifest = self.root / self.programs.MANIFEST
        manifest.write_text(manifest.read_text().replace(self.head, "0" * 40))
        with self.assertRaisesRegex(SystemExit, "are from 0"):
            self.programs.verify(self.root)

    def test_an_existing_build_tree_is_not_mixed_with_the_archive(self):
        self.programs.pack(self.root, self.archive)
        with self.assertRaisesRegex(SystemExit, "exists already"):
            self.programs.unpack(self.root, self.archive)


if __name__ == "__main__":
    unittest.main()
