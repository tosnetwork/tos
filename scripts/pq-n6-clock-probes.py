#!/usr/bin/env python3
"""Collect raw N6 clock probes through the configured remote-command inventory."""

import argparse
import asyncio
import hashlib
import json
from pathlib import Path

from tostester.process_backend import RemoteCommandBackend


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remote-command-inventory", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--phase", required=True, choices=("before", "after"))
    parser.add_argument("--node", required=True, action="append")
    args = parser.parse_args()
    if len(set(args.node)) != len(args.node):
        parser.error("probe nodes must be distinct")
    inventory_bytes = args.remote_command_inventory.read_bytes()
    inventory = json.loads(inventory_bytes)
    if not isinstance(inventory, dict):
        raise ValueError("remote-command inventory must be an object")
    backend = RemoteCommandBackend.from_inventory(inventory)
    async with asyncio.TaskGroup() as tasks:
        probes = {
            node: tasks.create_task(backend.probe_clock(node, args.run_id, phase=args.phase))
            for node in args.node
        }
    print(
        json.dumps(
            {
                "run_id": args.run_id,
                "phase": args.phase,
                "inventory_sha256": hashlib.sha256(inventory_bytes).hexdigest(),
                "probes": {node: probe.result() for node, probe in probes.items()},
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    asyncio.run(main())
