#!/usr/bin/env python3
"""Joins the results of the groups of one suite into one, and says of each row whether it is good.

A row may have its checks and its red control in different groups. A group without a result leaves
its rows undecided. The exit status is 0 only if every row is PASS.

A suite of several waves is judged only when all of them have been started. Before that nothing is
said, not even of what has already failed: what a wave shows must not decide whether the next is run.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from isolation_evidence import SUITES, WAVE_LIST, Joined, commit_of, not_started


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=tuple(SUITES), default="ab")
    parser.add_argument("directory", type=Path, nargs="+", help="where a group has run")
    parser.add_argument("--out", type=Path, required=True, help="a new file")
    args = parser.parse_args()
    waves = {group.wave for group in SUITES[args.suite].values()}
    lists = {directory.parent / WAVE_LIST for directory in args.directory}
    if len(waves) > 1 and (missing := not_started(args.suite, lists)):
        parser.error(f"nothing is said before all waves were started: no {', '.join(missing)}")
    results: dict[str, dict[str, Any]] = {}
    for directory in args.directory:
        path = directory / "result.json"
        if not path.exists():
            print(f"{path} is not there")
            continue
        result = json.loads(path.read_text())
        name = result["run"]
        if name not in SUITES[args.suite] or name in results:
            parser.error(
                f"{path} is of {name}, which is no group of {args.suite} or was there before"
            )
        results[name] = result
    joined = Joined(args.suite, results, commit_of(Path(__file__).parent))
    with args.out.open("x") as out:
        _ = out.write(joined.text() + "\n")
    print(joined.text())
    sys.exit(0 if joined.verdict() == "PASS" else 1)


if __name__ == "__main__":
    main()
