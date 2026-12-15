"""Check native CMake jobs that would otherwise take the runner's default Clang."""

import re
import shlex
import unittest
from pathlib import Path


class CompilerSelection(unittest.TestCase):
    def test_mixed_matrices_keep_apple_clang(self):
        for name in ("quantum-mobile-native", "slhdsa-sha256-backend"):
            text = Path(f".github/workflows/{name}.yml").read_text()
            with self.subTest(name=name):
                self.assertIn(
                    "if: runner.os == 'Linux'\n        run: bash .github/scripts/clang-21.sh", text
                )

    def test_native_cmake(self):
        for workflow in Path(".github/workflows").glob("*.yml"):
            for job in workflow.read_text().split("runs-on:")[1:]:
                if job.lstrip().startswith(("macos", "windows")):
                    continue
                # Join CMake options split over a YAML folded scalar.
                job = re.sub(r"\n +(?=-D)", " ", job.replace("\\\n", " "))
                for call in re.finditer(r"cmake -[SB].*", job):
                    with self.subTest(workflow=workflow.name, command=call[0][:64]):
                        self.check_compilers(
                            call[0], ".github/scripts/clang-21.sh" in job[: call.start()]
                        )

    def check_compilers(self, command, has_setup):
        expected = {"C": "clang-21", "CXX": "clang++-21"}
        selected = set()
        # A -D entry overrides CC/CXX even if a setup step already ran.
        # Inspect every assignment, including repeated and typed entries.
        args = shlex.split(command)
        for i, arg in enumerate(args):
            if arg.startswith("-D"):
                definition = arg[2:]
            elif i and args[i - 1] == "-D":
                definition = arg
            else:
                continue
            match = re.fullmatch(r"CMAKE_(C|CXX)_COMPILER(?::[^=]+)?=(.*)", definition)
            if match:
                language, value = match.groups()
                self.assertEqual(value, expected[language])
                selected.add(language)
        if not has_setup:
            self.assertEqual(selected, set(expected))

    def test_explicit_override_beats_setup(self):
        for override in (
            "-DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++",
            '-D CMAKE_CXX_COMPILER:FILEPATH="/usr/bin/g++"',
            "-DCMAKE_C_COMPILER=clang-21 -DCMAKE_C_COMPILER=gcc",
            "-DCMAKE_C_COMPILER=clang++-21",
        ):
            with self.subTest(override=override), self.assertRaises(AssertionError):
                self.check_compilers(f"cmake -S . -B build {override}", True)

    def test_installer_paths(self):
        for workflow in Path(".github/workflows").glob("*.yml"):
            triggers, jobs = workflow.read_text().split("\njobs:", 1)
            required = set()
            if ".github/scripts/clang-21.sh" in jobs:
                required.add(".github/scripts/clang-21.sh")
            if required or "scripts/install-llvm-toolchain.sh" in jobs:
                required.update(
                    ("scripts/install-llvm-toolchain.sh", "scripts/keys/apt-llvm-org.asc")
                )
            if (
                ".github/scripts/ubuntu-install.sh" in jobs
                or "uses: ./.github/actions/native-cache" in jobs
            ):
                required.add(".github/scripts/ubuntu-install.sh")
            if not required:
                continue
            # Keep each filtered event independent. A push filter cannot cover a PR.
            for match in re.finditer(r"(?m)^    paths: *(?:\n(?:      .*| *$))+", triggers):
                paths = set(re.findall(r"""(?m)^      - ['"]?([^'" #\n]+)""", match[0]))
                for path in required:
                    with self.subTest(workflow=workflow.name, offset=match.start(), path=path):
                        self.assertTrue(path in paths or str(Path(path).parent / "**") in paths)


if __name__ == "__main__":
    unittest.main()
