#!/usr/bin/env python3
"""Joins the results of the groups of one suite into one, and says of each row whether it is good.

A row may have its checks and its red control in different groups. A group without a result leaves
its rows undecided. The exit status is 0 only if every row is PASS.

A suite of several waves is joined from the directory of its campaign, and from no other place. That is
done only when all waves have begun. Before that nothing is said, not even of what has already failed.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from isolation_evidence import SUITES, Campaign, Joined, NoCampaign, commit_of


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=tuple(SUITES), default="ab")
    parser.add_argument("--campaign", type=Path, help="the directory of all waves")
    parser.add_argument("directory", type=Path, nargs="*", help="where a group has run")
    parser.add_argument("--out", type=Path, required=True, help="a new file")
    args = parser.parse_args()
    several = len({group.wave for group in SUITES[args.suite].values()}) > 1
    if several != (args.campaign is not None) or several == bool(args.directory):
        parser.error("a suite of several waves needs its campaign, and any other one directories")
    results: dict[str, dict[str, Any]] = {}
    if several:
        try:
            campaign = Campaign.read(args.campaign)
            if campaign.suite != args.suite:
                raise NoCampaign(f"the campaign is of the suite {campaign.suite}")
            results = campaign.results(args.campaign)
        except NoCampaign as error:
            parser.error(str(error))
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
    if several:
        joined.lines += [f"started: wave {line}" for line in Campaign.started(args.campaign)]
    with args.out.open("x") as out:
        _ = out.write(joined.text() + "\n")
    print(joined.text())
    sys.exit(0 if joined.verdict() == "PASS" else 1)


if __name__ == "__main__":
    main()
