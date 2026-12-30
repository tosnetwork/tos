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


def run(command: list[str], seed: int) -> tuple[int, int]:
    done = subprocess.run(
        [*command, "--seed", str(seed)], capture_output=True, text=True, timeout=120, check=False
    )
    broadcasts = [(int(got), int(due)) for got, due in BROADCAST.findall(done.stdout)]
    # 1 says that something was missed. Anything else, or no broadcast at all, is a fault of the simulator.
    if done.returncode not in (0, 1) or not broadcasts:
        raise SystemExit(f"seed {seed}: exit code {done.returncode}\n{done.stdout}{done.stderr}")
    return sum(due - got for got, due in broadcasts), sum(due for _, due in broadcasts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, required=True)
    parser.add_argument("--max-missed-percent", type=float, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="the simulator and its options")
    args = parser.parse_args()
    if args.seeds < 1 or not args.command:
        parser.error("needs at least one seed and a command")
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        results = list(pool.map(lambda seed: run(args.command, seed), range(1, args.seeds + 1)))
    missed = sum(result[0] for result in results)
    due = sum(result[1] for result in results)
    percent = 100 * missed / due
    print(f"{missed} of {due} deliveries missed in {args.seeds} runs: {percent:.3f} percent")
    if percent > args.max_missed_percent:
        print(f"more than {args.max_missed_percent} percent")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
