"""Run the isolated Linux QUIC propagation, late join and recovery rehearsal."""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import signal
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

from tostester.install import Install
from tostester.network import FullNode, Network, StartOptions
from tostester.pq_initial_validator import (
    MLDSA44,
    MLDSA65,
    MLDSA87,
    deterministic_pq_initial_validator_seed,
)
from tostester.process_backend import LocalProcessBackend

from toslib import ToslibClient


async def height(client: ToslibClient) -> tuple[int, int] | None:
    try:
        async with asyncio.timeout(5):
            head = (await client.get_masterchain_info()).last
            if head is None:
                return None
            return head.seqno, (await client.get_shards(head)).shards[0].seqno
    except Exception as error:
        print("height unavailable", type(error).__name__, flush=True)
        return None


async def checkpoint(clients: list[ToslibClient], minimum: int, timeout: float) -> int:
    start = time.monotonic()
    consecutive = 0
    samples: list[tuple[int, int] | None] = []
    while time.monotonic() - start < timeout:
        samples = await asyncio.gather(*(height(c) for c in clients))
        heights = [sample for sample in samples if sample is not None]
        if (
            heights
            and len(heights) == len(clients)
            and all(
                min(h[i] for h in heights) >= minimum
                and max(h[i] for h in heights) - min(h[i] for h in heights) <= 1
                for i in (0, 1)
            )
        ):
            consecutive += 1
            if consecutive == 4:
                break
        else:
            consecutive = 0
        await asyncio.sleep(1)
    else:
        raise TimeoutError(f"nodes did not converge, last sample {samples}")
    for wc in (-1, 0):
        seqno = min(h[wc + 1] for h in heights) - 5
        async with asyncio.timeout(15):
            blocks = await asyncio.gather(
                *(c.lookup_block(workchain=wc, shard=-(1 << 63), seqno=seqno) for c in clients)
            )
        if len({b.root_hash for b in blocks}) != 1:
            raise RuntimeError(f"inconsistent hashes at {wc}/{seqno}")
        print("matching", wc, seqno, len(blocks), blocks[0].root_hash, flush=True)
    print("convergence seconds", round(time.monotonic() - start, 2), flush=True)
    return min(h[0] for h in heights)


def traffic(root, start, end):
    rates = []
    for index in range(1, 17):
        totals = []
        for chain in (-1, 0):
            windows = []
            with (root / f"node{index}" / "log").open(errors="replace") as log:
                for line in log:
                    if f"Overlay_traffic overlay_name=shard({chain}," not in line:
                        continue
                    import datetime

                    timestamp = re.search(r"\[(\d{4}-\d+-\d+ \d+:\d+:\d+\.\d+)", line)
                    counters = re.search(r"duration_sec=([0-9.]+) out_bytes=(\d+)", line)
                    if timestamp is None or counters is None:
                        raise ValueError(f"malformed traffic record on node {index} chain {chain}")
                    stop = datetime.datetime.fromisoformat(timestamp[1] + "+00:00").timestamp()
                    duration, sent = counters.groups()
                    if start <= stop - float(duration) and stop <= end:
                        windows.append(int(sent) * 8 / float(duration) / 1e6)
            if not windows:
                raise RuntimeError(
                    f"missing complete traffic interval on node {index} chain {chain}"
                )
            totals.append(statistics.mean(windows))
        rates.append(sum(totals))
    print(
        "public overlay Mbps, validators / observers",
        statistics.mean(rates[:4]),
        statistics.mean(rates[4:]),
        flush=True,
    )


async def measure(clients, root):
    first = await checkpoint(clients, 10, 90)
    start = time.time()
    await asyncio.sleep(110)
    last = await checkpoint(clients, first + 100, 45)
    end = time.time()
    print("observed ms per masterchain block", (end - start) * 1000 / (last - first), flush=True)
    traffic(root, start, end)


def delay_direct_publishers(nodes: list[FullNode]):
    # Give the relay a head start. Direct publications otherwise win the
    # duplicate race and cannot prove that the observers used the relay.
    def tc(*args: str):
        subprocess.run(["tc", *args], check=True)

    tc("qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3")
    tc("qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "delay", "850ms")
    # QuicSender::NODE_PORT_OFFSET in this isolated network.
    for target in (6, 7):
        receiver = nodes[target].transport_ports[0] + 1000
        for i, node in enumerate(nodes):
            if i in (4, target):
                continue
            source = node.transport_ports[0] + 1000
            tc(
                "filter",
                "add",
                "dev",
                "lo",
                "protocol",
                "ip",
                "parent",
                "1:",
                "prio",
                "1",
                "u32",
                "match",
                "ip",
                "protocol",
                "17",
                "0xff",
                "match",
                "ip",
                "sport",
                str(source),
                "0xffff",
                "match",
                "ip",
                "dport",
                str(receiver),
                "0xffff",
                "flowid",
                "1:3",
            )


def check_relay(root: Path, relay_id: str, control_id: str) -> None:
    # Match full block IDs, including the root and file hashes, across the
    # authorized custom feed and the public receiver's decoded messages.
    receipt = re.compile(
        r'Received (newBlockCandidate|blockFinalityBroadcast)( in custom overlay "relay-test"| in public overlay)?'
        r" from (\S+): (\((-1|0),[0-9a-fA-F]+,\d+\):[0-9A-Fa-f]{64}:[0-9A-Fa-f]{64})"
    )
    feeds: list[set[tuple[str, str]]] = []
    for index, identity in ((5, relay_id), (6, control_id)):
        certificates = set()
        feed: set[tuple[str, str]] = set()
        with (root / f"node{index}" / "log").open(errors="replace") as log:
            for line in log:
                if "shard overlay cert imported" in line and f"signed_key={identity}" in line:
                    for chain in ("-1", "0"):
                        if f" shard=({chain}," in line:
                            certificates.add(chain)
                if index == 6 and (
                    "Sending Plumtree" in line
                    or "Plumtree START sender" in line
                    or "Plumtree SIMPLE_SEND sender" in line
                ):
                    raise RuntimeError("disabled control attempted public rebroadcast")
                match = receipt.search(line)
                if match and match[2] and "custom" in match[2] and match[5] in certificates:
                    feed.add((match[1], match[4]))
        if len(certificates) != 2 or not feed:
            raise RuntimeError(f"missing certificate or authorized input on node {index}")
        feeds.append(feed)
    shared = feeds[0] & feeds[1]
    delivered: set[tuple[str, str]] = set()
    for receiver in (7, 8):
        with (root / f"node{receiver}" / "log").open(errors="replace") as log:
            for line in log:
                match = receipt.search(line)
                if not match or (match[2] and "custom" in match[2]):
                    continue
                if match[3] == control_id:
                    raise RuntimeError(
                        "public receiver saw a publication from the disabled control"
                    )
                if match[3] == relay_id:
                    delivered.add((match[1], match[4]))
    confirmed = shared & delivered
    for chain in ("-1", "0"):
        candidates = {
            block
            for kind, block in confirmed
            if kind == "newBlockCandidate" and block.startswith(f"({chain},")
        }
        certificates_seen = {block for kind, block in confirmed if kind == "blockFinalityBroadcast"}
        pairs = len(candidates & certificates_seen)
        print("relay matched pairs", chain, pairs, flush=True)
        if not pairs:
            raise RuntimeError(f"no matching candidate and finality via relay for chain {chain}")


def configure_relay(nodes: list[FullNode]):
    members = [
        dict(
            adnl_id=base64.b64encode(nodes[i]._fullnode_key.id).decode(),
            msg_sender=False,
            msg_sender_priority=0,
            block_sender=i == 0,
        )
        for i in (0, 4, 5)
    ]
    feed = dict(
        name="relay-test",
        nodes=members,
        sender_shards=[],
        skip_public_msg_send=False,
        use_quic=True,
    )
    for i in (0, 4, 5):
        (nodes[i].directory / "custom-overlays.json").write_text(json.dumps(dict(overlays=[feed])))


def relay_args(nodes: list[FullNode], i: int) -> list[str]:
    args = []
    if i == 0:
        for target in (4, 5):
            args.extend(["--auto-sign", nodes[target]._fullnode_key.id.hex()])
    if i in (4, 5):
        args.extend(["--accept-certs-from", nodes[0].adnl_identity.hex()])
    if i == 4:
        args.extend(["--public-rebroadcast", "--public-rebroadcast-fanout", "4"])
    return args


async def main(build, root, mixed, relay_test):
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
        net.config.auth_network_tag = hashlib.sha256(b"isolated-quic-rehearsal").digest()
        net.config.shard_validators = 4
        if mixed:
            net.config.global_version = 17
            net.config.pq_consensus_suites = 7
        suites = [MLDSA44, MLDSA65, MLDSA87, MLDSA44] if mixed else [MLDSA44] * 4
        print("version and genesis committee", net.config.global_version, suites, flush=True)
        dht = net.create_dht_node()
        nodes = []
        for i in range(1, 9 if relay_test else 17):
            node = net.create_full_node()
            if i <= 4:
                node.make_initial_pq_validator(
                    i.to_bytes(32, "big"),
                    deterministic_pq_initial_validator_seed(i),
                    algorithm_id=suites[i - 1],
                )
            else:
                node._local_config.validators = []
            node.announce_to(dht)
            nodes.append(node)
        if relay_test:
            configure_relay(nodes)
        await dht.run(StartOptions(threads=1, verbosity=1))

        async def start_node(i):
            args = ["--celldb-cache-size", "67108864", "--celldb-cache-min-size", "67108864"]
            if relay_test:
                args.extend(relay_args(nodes, i))
            elif i == 0 and mixed:
                args.extend(["--public-rebroadcast", "--public-rebroadcast-fanout", "4"])
            await nodes[i].run(
                StartOptions(
                    threads=3 if i < 4 else 2,
                    verbosity=4 if relay_test and i >= 4 else 2,
                    args=args,
                )
            )
            return await nodes[i].toslib_client()

        if relay_test:
            clients = [await start_node(i) for i in range(8)]
            height_before = await checkpoint(clients, 185, 160)
            delay_direct_publishers(nodes)
            try:
                await asyncio.sleep(80)
            finally:
                subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], check=True)
            await checkpoint(clients, height_before + 60, 90)
            check_relay(
                root / "network",
                base64.b64encode(nodes[4]._fullnode_key.id).decode(),
                base64.b64encode(nodes[5]._fullnode_key.id).decode(),
            )
            return
        clients = [await start_node(i) for i in range(15)]
        await checkpoint(clients, 200, 180)
        print("starting empty observer", flush=True)
        clients.append(await start_node(15))
        await measure(clients, root / "network")
        subprocess.run(
            [
                "tc",
                "qdisc",
                "add",
                "dev",
                "lo",
                "root",
                "netem",
                "limit",
                "30000",
                "delay",
                "8ms",
                "loss",
                "0.5%",
            ],
            check=True,
        )
        try:
            print("netem delay 8 ms loss 0.5%", flush=True)
            await measure(clients, root / "network")
            pid = nodes[-1].process_id
            if (
                not pid
                or Path(f"/proc/{pid}/exe").resolve()
                != (build / "validator-engine/validator-engine").resolve()
                or os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/self/ns/net")
            ):
                raise RuntimeError("unexpected observer process")
            sample = await height(clients[-1])
            if sample is None:
                raise RuntimeError("cannot read observer height before pause")
            head = sample[0]
            print("pausing observer for 25 seconds", flush=True)
            os.kill(pid, signal.SIGSTOP)
            try:
                await asyncio.sleep(25)
            finally:
                os.kill(pid, signal.SIGCONT)
            await checkpoint(clients, head + 20, 100)
        finally:
            subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mixed", action="store_true")
    parser.add_argument("--relay-test", action="store_true")
    args = parser.parse_args()
    if "TOS_REHEARSAL_PARENT_NET" not in os.environ:
        os.environ["TOS_REHEARSAL_PARENT_NET"] = os.readlink("/proc/self/ns/net")
        os.environ["TZ"] = "UTC"
        os.execvp("unshare", ["unshare", "-rn", sys.executable, *sys.argv])
    asyncio.run(main(args.build.resolve(), args.output.resolve(), args.mixed, args.relay_test))
