"""Overlay certificates reach other engines over QUIC, also after the receivers have moved.

Four genesis validators, of which the first issues certificates, and two nodes that validate
nothing. One accepts shard overlay certificates from the issuer. The other is a fast-sync client
with its full-node identity and with a collator identity.

Both receivers are then stopped and started again at another address, while the issuer keeps
running and still knows the old one. The next certificates must find them there.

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

# Certificates are issued every 60 seconds and are valid for an hour. An engine writes imported
# membership certificates to its configuration up to 60 seconds later.
CERTIFICATE_SECONDS = 3600
FIRST_DEADLINE_SECONDS = 200.0
MOVED_DEADLINE_SECONDS = 600.0


def lines(node: FullNode, *parts: str) -> list[str]:
    text = node.log_path.read_text(errors="replace")
    return [line for line in text.splitlines() if all(part in line for part in parts)]


def imported_since(node: FullNode, target: bytes, issuer: FullNode, start: int) -> bool:
    """Whether the node holds a membership certificate for this identity issued since the start."""
    config = tos_api.Engine_validator_config.from_json((node.directory / "config.json").read_text())
    return config.extraconfig is not None and any(
        entry.adnl_id == target
        and isinstance(entry.certificate, tos_api.Overlay_memberCertificate)
        and entry.certificate.issued_by == issuer.validator_key.public_key
        and entry.certificate.expire_at >= start + CERTIFICATE_SECONDS
        for entry in config.extraconfig.fast_sync_member_certificates
    )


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
        collator_key, _ = fast_sync_client._new_keyring_key()
        fast_sync_client._local_config.adnl.append(
            tos_api.Engine_adnl(id=collator_key.id, category=0)
        )
        fast_sync_client._local_config.collators = [
            tos_api.Engine_collator(
                adnl_id=collator_key.id, shard=tos_api.TosNode_shardId(workchain=0, shard=-(2**63))
            )
        ]
        extra = issuer._local_config.extraconfig
        if extra is None:
            raise RuntimeError("a post-quantum validator has no extra configuration")
        extra.fast_sync_overlay_clients = [
            tos_api.Engine_validator_fastSyncOverlayClient(adnl_id=client, slot=slot)
            for slot, client in enumerate((fast_sync_client_id, collator_key.id))
        ]
        args: dict[int, list[str]] = {
            0: ["--auto-sign", shard_receiver_id.hex()],
            4: ["--accept-certs-from", issuer.adnl_identity.hex()],
        }

        async def start_node(index: int) -> None:
            await nodes[index].run(
                StartOptions(threads=2, verbosity=4 if index >= 4 else 3, args=args.get(index, []))
            )

        shard_receiver_name = base64.b64encode(shard_receiver_id).decode()
        issuer_name = base64.b64encode(issuer.adnl_identity).decode()
        shard_import = f"shard overlay cert imported from={issuer_name} dst={shard_receiver_name}"

        async def check(stage: str, deadline: float) -> bool:
            """Wait until each receiving identity has a certificate issued since this call."""
            start = time.monotonic()
            issued_since = int(time.time())
            arrived: dict[str, float | None] = {
                "membership certificate of the full node imported": None,
                "membership certificate of the collator imported": None,
                "shard certificate imported": None,
            }
            while time.monotonic() - start < deadline and None in arrived.values():
                await asyncio.sleep(1)
                found = (
                    imported_since(fast_sync_client, fast_sync_client_id, issuer, issued_since),
                    imported_since(fast_sync_client, collator_key.id, issuer, issued_since),
                    bool(lines(shard_receiver, shard_import)),
                )
                for name, seen in zip(arrived, found, strict=True):
                    if seen and arrived[name] is None:
                        arrived[name] = time.monotonic() - start
            over_adnl = {
                "shard": await adnl_packets(
                    shard_receiver, shard_receiver_id, issuer.adnl_identity
                ),
                "fast_sync": await adnl_packets(
                    fast_sync_client, fast_sync_client_id, issuer.adnl_identity
                ),
                "collator": await adnl_packets(
                    fast_sync_client, collator_key.id, issuer.adnl_identity
                ),
            }
            rejected = lines(fast_sync_client, "failed to import overlay member certificate")
            for name, seconds in arrived.items():
                when = "never" if seconds is None else f"after {seconds:.0f} s"
                print("FAIL" if seconds is None else "PASS", stage, name, when, flush=True)
            print("FAIL" if rejected else "PASS", stage, "no certificate rejected", flush=True)
            quiet = not any(over_adnl.values())
            print("PASS" if quiet else "FAIL", stage, "ADNL packets", over_adnl, flush=True)
            return None not in arrived.values() and not rejected and quiet

        await dht.run(StartOptions(threads=1, verbosity=1))
        # The receivers first, so that the first round of pushes already finds them.
        for index in (4, 5, 1, 2, 3, 0):
            await start_node(index)
        passed = await check("first", FIRST_DEADLINE_SECONDS)

        for index in (4, 5):
            await nodes[index].stop()
            _ = nodes[index].log_path.rename(nodes[index].directory / "log.first")
            (nodes[index].directory / "adnl-stats.json").unlink()
            address = nodes[index]._local_config.addrs[0]
            if not isinstance(address, tos_api.Engine_addr):
                raise RuntimeError("the node has no plain address")
            address.port += 700
            await start_node(index)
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
