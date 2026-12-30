#!/usr/bin/env python3
"""Joins the results of the groups of runs A and B into one, and says of each row whether it is good.
The groups of the further rows are joined in the same way, by themselves.

A row may have its checks and its red control in different groups. A group without a result leaves
its rows undecided. The exit status is 0 only if every row is PASS.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from isolation_evidence import GROUPS, MORE, Joined


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="+", help="where a group has run")
    parser.add_argument("--out", type=Path, required=True, help="a new file")
    args = parser.parse_args()
    results: dict[str, dict[str, Any]] = {}
    groups = GROUPS
    for directory in args.directory:
        path = directory / "result.json"
        if not path.exists():
            print(f"{path} is not there")
            continue
        result = json.loads(path.read_text())
        name = result["run"]
        if not results and name in MORE:
            groups = MORE
        if name not in groups or name in results:
            parser.error(f"{path} is of {name}, which is no group of this set or was there before")
        results[name] = result
    joined = Joined(results, groups)
    with args.out.open("x") as out:
        _ = out.write(joined.text() + "\n")
    print(joined.text())
    sys.exit(0 if joined.verdict() == "PASS" else 1)


if __name__ == "__main__":
    main()
