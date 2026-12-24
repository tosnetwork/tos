"""Decide whether a pull request's merge tree changes only proof inputs."""

import subprocess
import sys


def formal_only(base: str, head: str) -> bool:
    try:
        parents = subprocess.check_output(["git", "rev-parse", "HEAD^@"], text=True)
        if parents.splitlines() != [base, head]:
            return False
        # Compare the tested merge to its base. Report both sides of renames
        # and read every path, including those outside the sparse checkout.
        paths = subprocess.check_output(
            [
                "git",
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--ignore-submodules=none",
                "--no-ext-diff",
                "HEAD^1",
                "HEAD",
                "--",
            ]
        )
    except (OSError, subprocess.CalledProcessError):
        return False
    return paths.endswith(b"\0") and all(
        path.startswith(b"formal/") or path == b".github/workflows/formal.yml"
        for path in paths[:-1].split(b"\0")
    )


if __name__ == "__main__":
    print("formal_only=true" if formal_only(*sys.argv[1:]) else "formal_only=false")
