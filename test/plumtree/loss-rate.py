#!/usr/bin/env python3
"""Run the graph simulator with many seeds and hold the share of missed deliveries under a limit.

A node that loses a message can miss a broadcast of one part: it is offered the part only by the peers that have it,
and asks each of them once. So one run says nothing. The peers that are offered a part are drawn at random, not from
the seed, and the same seed gives another result each time.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

# One line for each broadcast: its number, the senders, and the nodes that received it of those that should.
BROADCAST = re.compile(r"^ *\d+ +\d+ +(\d+)/(\d+) ", re.MULTILINE)


# How the simulator ends when nodes missed deliveries and nothing else was wrong.
MISSED = 3


def run(command: list[str], due_per_run: int, seed: int) -> int:
    done = subprocess.run(
        [*command, "--seed", str(seed)], capture_output=True, text=True, timeout=120, check=False
    )
    broadcasts = [(int(got), int(due)) for got, due in BROADCAST.findall(done.stdout)]
    due = sum(due for _, due in broadcasts)
    missed = due - sum(got for got, _ in broadcasts)
    if due != due_per_run or done.returncode != (MISSED if missed else 0):
        raise SystemExit(
            f"seed {seed}: exit code {done.returncode}, {missed} of {due} deliveries missed, "
            f"{due_per_run} expected\n{done.stdout}{done.stderr}"
        )
    return missed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, required=True)
    parser.add_argument("--due-per-run", type=int, required=True, help="broadcasts times nodes")
    parser.add_argument("--max-missed-percent", type=float, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="the simulator and its options")
    args = parser.parse_args()
    if args.seeds < 1 or args.due_per_run < 1 or not args.command:
        parser.error("needs at least one seed, one delivery and a command")
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        missed = sum(
            pool.map(
                lambda seed: run(args.command, args.due_per_run, seed), range(1, args.seeds + 1)
            )
        )
    due = args.due_per_run * args.seeds
    percent = 100 * missed / due
    print(f"{missed} of {due} deliveries missed in {args.seeds} runs: {percent:.3f} percent")
    if percent > args.max_missed_percent:
        print(f"more than {args.max_missed_percent} percent")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
