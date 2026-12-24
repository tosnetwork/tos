"""The build values a binary recorded, in the form getVersion reports them.

A binary of the build prints its commit and commit date for --version.
getVersion reports each of the two only when it has the fixed shape, and null
otherwise, so the expectation derived here applies the same rule.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

COMMIT = re.compile(r"[0-9a-f]{40}")
COMMIT_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}")
VERSION_LINE = re.compile(r"\[ Commit: (.*), Date: (.*)\]")


class BuildVersionError(Exception):
    pass


def recorded_build(binary: Path) -> tuple[str | None, str | None]:
    """The commit and date the build recorded, as getVersion must report them."""
    try:
        completed = subprocess.run(
            [str(binary), "--version"], capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise BuildVersionError(f"{binary} --version could not be run: {error}") from error
    match = VERSION_LINE.search(completed.stdout)
    if completed.returncode != 0 or match is None:
        raise BuildVersionError(f"{binary.name} --version printed no build information")
    commit, date = match.group(1), match.group(2)
    return (
        commit if COMMIT.fullmatch(commit) else None,
        date if COMMIT_DATE.fullmatch(date) else None,
    )
