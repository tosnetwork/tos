"""Exercise the cache bootstrap without sudo, network access or a runner image."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


class CacheApt(unittest.TestCase):
    def bootstrap(self, fail=False, installed=False):
        step = (HERE / "action.yml").read_text().split("run: |", 1)[1].split("    - name:", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            sudo = folder / "sudo"
            sudo.write_text(
                '#!/bin/bash\necho "$*" >> "$LOG"\n'
                'if [[ "$FAIL" == 1 && " $* " == *" update "* ]]; then exit 100; fi\n'
            )
            sudo.chmod(0o755)
            (folder / "bash").symlink_to("/bin/bash")
            if installed:
                (folder / "ccache").symlink_to("/bin/true")
            log = folder / "calls"
            log.touch()
            env = dict(
                os.environ, PATH=tmp, LOG=str(log), FAIL=str(int(fail)), GITHUB_WORKSPACE=str(ROOT)
            )
            result = subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", step], env=env, cwd=ROOT)
            return result.returncode, log.read_text().splitlines()

    def test_scoped_update_and_install(self):
        code, calls = self.bootstrap()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn("Dir::Etc::sourceparts=-", call)
            self.assertRegex(
                call,
                r"Dir::Etc::sourcelist=/etc/apt/(sources\.list\.d/ubuntu\.sources|sources\.list) ",
            )
        self.assertIn(" update", calls[0])
        self.assertIn(" install -y --no-install-recommends ccache", calls[1])

    def test_update_failure_stops_install(self):
        code, calls = self.bootstrap(fail=True)
        self.assertEqual((code, len(calls)), (100, 1))

    def test_existing_cache_needs_no_apt(self):
        self.assertEqual(self.bootstrap(installed=True), (0, []))


if __name__ == "__main__":
    unittest.main()
