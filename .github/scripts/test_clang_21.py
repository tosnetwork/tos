"""Check native CMake jobs that would otherwise take the runner's default Clang."""

import re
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
                job = re.sub(r"\n +(?=-D)", " ", job)
                for call in re.finditer(r"cmake -[SB].*?(?<!\\)\n", job, re.S):
                    with self.subTest(workflow=workflow.name, command=call[0][:64]):
                        for tool in re.findall(r"COMPILER=(clang(?:\+\+)?(?:-\d+)?)\s", call[0]):
                            self.assertIn(tool, ("clang-21", "clang++-21"))
                        if "clang-21" not in call[0] and "CMAKE_TOOLCHAIN_FILE" not in call[0]:
                            self.assertIn(".github/scripts/clang-21.sh", job[: call.start()])


if __name__ == "__main__":
    unittest.main()
