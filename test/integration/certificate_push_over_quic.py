"""Overlay certificates reach other engines over QUIC, never over ADNL.

Four genesis validators, of which the first issues certificates, and two nodes that validate
nothing: one accepts shard overlay certificates from the issuer, the other is its fast-sync client.
The first of them also has a validator identity in its configuration that is in no validator set, so
no overlay ever uses it: that it answers on QUIC shows that the engine registers its identities
itself.

Runs in its own loopback-only network namespace: certificate_push_over_quic.py <build> <output>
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

# The engine issues certificates every 60 seconds: this covers the first rounds.
DEADLINE_SECONDS = 140.0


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
        for index in range(6):
            node = net.create_full_node()
            if index < 4:
                node.make_initial_pq_validator(
                    hashlib.sha256(f"certificate-push-id-{index}".encode()).digest(),
                    hashlib.sha256(f"certificate-push-seed-{index}".encode()).digest(),
                )
            node.announce_to(dht)
            nodes.append(node)
        issuer, shard_receiver, fast_sync_client = nodes[0], nodes[4], nodes[5]
        shard_receiver_id = shard_receiver._local_config.fullnode
        fast_sync_client_id = fast_sync_client._local_config.fullnode
        outside_id = shard_receiver.adnl_identity
        extra = issuer._local_config.extraconfig
        if extra is None:
            raise RuntimeError("a post-quantum validator has no extra configuration")
        extra.fast_sync_overlay_clients = [
            tos_api.Engine_validator_fastSyncOverlayClient(adnl_id=fast_sync_client_id, slot=0)
        ]
        args: dict[int, list[str]] = {
            0: ["--auto-sign", shard_receiver_id.hex(), "--auto-sign", outside_id.hex()],
            4: ["--accept-certs-from", issuer.adnl_identity.hex()],
        }

        await dht.run(StartOptions(threads=1, verbosity=1))
        # The receivers first, so that the first round of pushes already finds them.
        for index in (4, 5, 1, 2, 3, 0):
            await nodes[index].run(
                StartOptions(threads=2, verbosity=4 if index >= 4 else 3, args=args.get(index, []))
            )

        outside_name = base64.b64encode(outside_id).decode()
        issuer_name = base64.b64encode(issuer.adnl_identity).decode()
        start = time.monotonic()
        shard = fast_sync = outside = False
        while time.monotonic() - start < DEADLINE_SECONDS:
            shard = bool(lines(shard_receiver, "shard overlay cert imported"))
            fast_sync = bool(
                lines(fast_sync_client, "Received tosNode.newFastSyncMemberCertificate")
            )
            # Logged by the receiver when a QUIC connection to that identity is accepted.
            outside = bool(lines(shard_receiver, f"Create inbound [{outside_name};{issuer_name}]"))
            if shard and fast_sync and outside:
                break
            await asyncio.sleep(1)
        await asyncio.sleep(5)

        over_adnl = {
            "shard": await adnl_packets(shard_receiver, shard_receiver_id, issuer.adnl_identity),
            "fast_sync": await adnl_packets(
                fast_sync_client, fast_sync_client_id, issuer.adnl_identity
            ),
        }
        rejected = lines(fast_sync_client, "failed to import overlay member certificate")
        results = {
            "shard certificate imported by the full node": shard,
            "fast-sync certificate received by the client": fast_sync,
            "no fast-sync certificate rejected": not rejected,
            "the identity no overlay uses accepts QUIC": outside,
            "nothing over ADNL": not any(over_adnl.values()),
        }
        for name, passed in results.items():
            print("PASS" if passed else "FAIL", name, flush=True)
        print("ADNL packets from the issuer", over_adnl, flush=True)
        for line in rejected[:4]:
            print(line, flush=True)
        if not all(results.values()):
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
