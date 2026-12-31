"""Overlay certificates reach other engines over QUIC, also after the receivers have moved.

Four genesis validators, of which the first issues certificates for the public shard overlays, and
a node that validates nothing and accepts them.

The receiver is then stopped and started again at another address, while the issuer keeps running
and still knows the old one. The next certificates must find it there.

No workflow runs this. Run it by hand; it takes about five minutes in its own loopback-only network
namespace: certificate_push_over_quic.py <build> <output>
"""

import argparse
import asyncio
import base64
import hashlib
import os
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

from tosapi import tos_api
from tostester.install import Install
from tostester.network import FullNode, Network, StartOptions
from tostester.process_backend import LocalProcessBackend

# Certificates are issued every 60 seconds.
FIRST_DEADLINE_SECONDS = 200.0
MOVED_DEADLINE_SECONDS = 600.0


def lines(node: FullNode, *parts: str) -> list[str]:
    text = node.log_path.read_text(errors="replace")
    return [line for line in text.splitlines() if all(part in line for part in parts)]


async def adnl_packets(node: FullNode, local_id: bytes, peer_id: bytes) -> int:
    """All ADNL packets one identity of the node has received from one peer."""
    file = node.directory / "adnl-stats.json"
    process = await asyncio.create_subprocess_exec(
        *shlex.split(node.engine_console_cmd),
        "-t",
        "20",
        "-c",
        f"get-adnl-stats-json {file} all",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await asyncio.wait_for(process.communicate(), timeout=30)
    if not file.exists():
        raise RuntimeError(f"no ADNL statistics: {output.decode(errors='replace')[-500:]}")
    stats = tos_api.Adnl_stats.from_json(file.read_text())
    locals_ = [local for local in stats.local_ids if local.short_id == local_id]
    if len(locals_) != 1:
        raise RuntimeError("the ADNL statistics do not name the identity")
    return sum(
        pair.packets_total.in_packets
        for pair in locals_[0].peers
        if pair.peer_id == peer_id and pair.packets_total is not None
    )


async def main(build: Path, root: Path) -> None:
    if {name for _, name in socket.if_nameindex()} != {"lo"} or os.readlink(
        "/proc/self/ns/net"
    ) == os.environ["TOS_REHEARSAL_PARENT_NET"]:
        raise RuntimeError("run in a fresh loopback-only network namespace")
    os.umask(0o077)
    root.mkdir()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    install = Install(build, Path(__file__).resolve().parents[2])
    install.toslibjson.client_set_verbosity_level(0)
    async with Network(
        install, root / "network", base_port=23500, process_backend=LocalProcessBackend()
    ) as net:
        net.config.auth_network_tag = hashlib.sha256(b"certificate-push").digest()
        net.config.shard_validators = 4
        dht = net.create_dht_node()
        nodes: list[FullNode] = []
        for index in range(5):
            node = net.create_full_node()
            if index < 4:
                node.make_initial_pq_validator(
                    hashlib.sha256(f"certificate-push-id-{index}".encode()).digest(),
                    hashlib.sha256(f"certificate-push-seed-{index}".encode()).digest(),
                )
            node.announce_to(dht)
            nodes.append(node)
        issuer, shard_receiver = nodes[0], nodes[4]
        shard_receiver_id = shard_receiver._local_config.fullnode
        args: dict[int, list[str]] = {
            0: ["--auto-sign", shard_receiver_id.hex()],
            4: ["--accept-certs-from", issuer.adnl_identity.hex()],
        }

        async def start_node(index: int) -> None:
            await nodes[index].run(
                StartOptions(threads=2, verbosity=4 if index == 4 else 3, args=args.get(index, []))
            )

        shard_receiver_name = base64.b64encode(shard_receiver_id).decode()
        issuer_name = base64.b64encode(issuer.adnl_identity).decode()
        shard_import = f"shard overlay cert imported from={issuer_name} dst={shard_receiver_name}"

        async def check(stage: str, deadline: float) -> bool:
            """Wait until the receiver, whose log is new, has imported a certificate."""
            start = time.monotonic()
            arrived = False
            while not arrived and time.monotonic() - start < deadline:
                await asyncio.sleep(1)
                arrived = bool(lines(shard_receiver, shard_import))
            when = f"after {time.monotonic() - start:.0f} s" if arrived else "never"
            print("PASS" if arrived else "FAIL", stage, "certificate imported", when, flush=True)
            packets = await adnl_packets(shard_receiver, shard_receiver_id, issuer.adnl_identity)
            print("FAIL" if packets else "PASS", stage, "ADNL packets", packets, flush=True)
            return arrived and not packets

        await dht.run(StartOptions(threads=1, verbosity=1))
        # The receiver first, so that the first round of pushes already finds it.
        for index in (4, 1, 2, 3, 0):
            await start_node(index)
        passed = await check("first", FIRST_DEADLINE_SECONDS)

        await shard_receiver.stop()
        _ = shard_receiver.log_path.rename(shard_receiver.directory / "log.first")
        (shard_receiver.directory / "adnl-stats.json").unlink()
        address = shard_receiver._local_config.addrs[0]
        if not isinstance(address, tos_api.Engine_addr):
            raise RuntimeError("the node has no plain address")
        address.port += 700
        await start_node(4)
        passed = await check("moved", MOVED_DEADLINE_SECONDS) and passed
        if not passed:
            raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument("build", type=Path)
    _ = parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    if "TOS_REHEARSAL_PARENT_NET" not in os.environ:
        os.environ["TOS_REHEARSAL_PARENT_NET"] = os.readlink("/proc/self/ns/net")
        os.environ["TZ"] = "UTC"
        os.execvp("unshare", ["unshare", "-rn", sys.executable, *sys.argv])
    asyncio.run(main(arguments.build.resolve(), arguments.output.resolve()))
