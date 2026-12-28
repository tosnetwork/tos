"""The file of custom overlays over commands and restarts, with a real node and its console."""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tostester.install import Install
from tostester.network import FullNode, Network, StartOptions
from tostester.pq_initial_validator import deterministic_pq_initial_validator_seed

Overlay = dict[str, Any]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def overlay(name: str, member: int, **node: object) -> Overlay:
    entry = {
        "adnl_id": base64.b64encode(bytes([member]) * 32).decode(),
        "msg_sender": False,
        "msg_sender_priority": 0,
        "block_sender": False,
        **node,
    }
    return {
        "name": name,
        "nodes": [entry],
        "sender_shards": [],
        "skip_public_msg_send": False,
        "use_quic": True,
    }


class Node:
    """One validator that is started again and again with another file."""

    def __init__(self, node: FullNode) -> None:
        self.node = node
        self.file = node.directory / "custom-overlays.json"

    async def command(self, text: str) -> str:
        process = await asyncio.create_subprocess_exec(
            *shlex.split(self.node.engine_console_cmd),
            "-v",
            "0",
            "-c",
            text,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        output, _ = await asyncio.wait_for(process.communicate(), 30)
        return output.decode(errors="replace")

    async def wait_for_port(self) -> None:
        # The console waits ten seconds before it tries a refused connection again.
        arguments = shlex.split(self.node.engine_console_cmd)
        host, port = arguments[arguments.index("-a") + 1].split(":")
        for _ in range(200):
            try:
                _, writer = await asyncio.open_connection(host, int(port))
            except OSError:
                await asyncio.sleep(0.1)
            else:
                writer.close()
                return
        raise TimeoutError("the control port does not open")

    async def restart(self, content: str | None = None) -> str:
        """Returns the log since the start."""
        await self.node.stop()
        if content is not None:
            _ = self.file.write_text(content)
        await self.node.run(StartOptions(threads=2, verbosity=2))
        await self.wait_for_port()
        output = ""
        for _ in range(60):
            output = await self.command("showcustomoverlays")
            if "not started" not in output and "custom overlays" in output:
                return self.log()
            await asyncio.sleep(0.5)
        raise TimeoutError(f"the node does not answer: {output}")

    def log(self) -> str:
        # Each start writes it anew.
        return self.node.log_path.read_text(errors="replace")

    async def add(self, value: Overlay) -> str:
        path = self.node.directory / "new-overlay.json"
        _ = path.write_text(json.dumps(value))
        return await self.command(f"addcustomoverlay {path}")

    def names(self) -> list[str]:
        return [entry["name"] for entry in json.loads(self.file.read_text())["overlays"]]


def added(log: str) -> list[str]:
    return re.findall(r'Adding custom overlay "([^"]+)"', log)


async def check_first_overlay_creates_the_file(node: Node) -> None:
    _ = await node.restart()
    require(not node.file.exists(), "there is a file already")
    output = await node.add(overlay("a", 1))
    require("success" in output, output)
    log = await node.restart()
    require(added(log) == ["a"], f"added {added(log)}")


async def check_skipped_entry_is_replaced(node: Node) -> None:
    wrong = overlay("b", 2, quic_ip="192.0.2.2")
    entries = [overlay("a", 1), wrong, overlay("c", 3)]
    log = await node.restart(json.dumps({"overlays": entries}))
    require(added(log) == ["a", "c"], f"added {added(log)}")
    output = await node.add(overlay("b", 2, quic_ip="192.0.2.2", quic_port=1000))
    require("success" in output, output)
    require(sorted(node.names()) == ["a", "b", "c"], f"the file has {node.names()}")
    output = await node.command("showcustomoverlays")
    lines = [line for line in output.splitlines() if "(QUIC " in line]
    require("3 custom overlays" in output, output)
    require(len(lines) == 1 and lines[0].endswith(" (QUIC 192.0.2.2:1000)"), output)
    log = await node.restart()
    require(sorted(added(log)) == ["a", "b", "c"] and "is skipped" not in log, f"{added(log)}")


async def check_deleted_name_stays_deleted(node: Node) -> None:
    entries = [overlay("a", 1), overlay("b", 2), overlay("a", 3)]
    log = await node.restart(json.dumps({"overlays": entries}))
    require(added(log) == ["a", "b"] and log.count("is skipped") == 1, f"added {added(log)}")
    output = await node.command("delcustomoverlay a")
    require("success" in output, output)
    log = await node.restart()
    require(added(log) == ["b"] and node.names() == ["b"], f"{added(log)}, {node.names()}")


async def check_unreadable_file_is_kept(node: Node) -> None:
    good = json.dumps(overlay("a", 1))
    contents = {
        "a word for a number": json.dumps(
            {"overlays": [overlay("a", 1), overlay("b", 2, quic_ip="192.0.2.2", quic_port="abc")]}
        ),
        "a number too large": json.dumps(
            {"overlays": [overlay("a", 1), overlay("b", 2, quic_ip="192.0.2.2", quic_port=2**31)]}
        ),
        "a null overlay": f'{{"overlays":[{good},null]}}',
        "a null node": json.dumps({"overlays": [{**overlay("a", 1), "nodes": [None]}]}),
        "a null shard": json.dumps({"overlays": [{**overlay("a", 1), "sender_shards": [None]}]}),
        "a list": "[]",
        "cut off": f'{{"overlays":[{good}',
    }
    for case, content in contents.items():
        log = await node.restart(content)
        require("Failed to read custom overlays config" in log and not added(log), f"{case}: {log}")
        for output in (
            await node.add(overlay("new", 4)),
            await node.command("delcustomoverlay a"),
            await node.command("showcustomoverlays"),
        ):
            require("could not be read at the start" in output, f"{case}: {output}")
        require(not added(node.log()), f"{case}: an overlay was added")
        require(node.file.read_text() == content, f"{case}: the file was changed")
    if os.geteuid() != 0:
        node.file.chmod(0)
        _ = await node.restart()
        output = await node.add(overlay("new", 4))
        node.file.chmod(0o600)
        require("could not be read at the start" in output, f"no permission: {output}")


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument("--build-dir", type=Path, default=Path("build"))
    _ = parser.add_argument("--working-dir", type=Path)
    _ = parser.add_argument("--base-port", type=int, default=29400)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    install = Install(args.build_dir.resolve(), root)
    if args.working_dir is None:
        directory = root / "test/integration/.network"
        shutil.rmtree(directory, ignore_errors=True)
    else:
        directory = args.working_dir.resolve()
    directory.mkdir(parents=True)
    checks: list[Callable[[Node], Any]] = [
        check_first_overlay_creates_the_file,
        check_skipped_entry_is_replaced,
        check_deleted_name_stays_deleted,
        check_unreadable_file_is_kept,
    ]
    async with Network(install, directory, base_port=args.base_port) as network:
        network.config.auth_network_tag = hashlib.sha256(b"custom-overlays-config").digest()
        dht = network.create_dht_node()
        full_node = network.create_full_node()
        full_node.make_initial_pq_validator(
            (1).to_bytes(32, "big"), deterministic_pq_initial_validator_seed(1)
        )
        full_node.announce_to(dht)
        await dht.run(StartOptions(threads=1, verbosity=1))
        node = Node(full_node)
        for check in checks:
            await check(node)
            print("ok", check.__name__, flush=True)


if __name__ == "__main__":
    asyncio.run(main())
