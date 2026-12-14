"""Run the isolated Linux QUIC propagation, late join and recovery rehearsal."""

import argparse
import asyncio
import hashlib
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
from tostester.network import Network, StartOptions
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


async def main(build, root, mixed):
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
        for i in range(1, 17):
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
        await dht.run(StartOptions(threads=1, verbosity=1))

        async def start_node(i):
            args = ["--celldb-cache-size", "67108864", "--celldb-cache-min-size", "67108864"]
            if i == 0 and mixed:
                args.extend(["--public-rebroadcast", "--public-rebroadcast-fanout", "4"])
            await nodes[i].run(StartOptions(threads=3 if i < 4 else 2, verbosity=2, args=args))
            return await nodes[i].toslib_client()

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
    args = parser.parse_args()
    if "TOS_REHEARSAL_PARENT_NET" not in os.environ:
        os.environ["TOS_REHEARSAL_PARENT_NET"] = os.readlink("/proc/self/ns/net")
        os.environ["TZ"] = "UTC"
        os.execvp("unshare", ["unshare", "-rn", sys.executable, *sys.argv])
    asyncio.run(main(args.build.resolve(), args.output.resolve(), args.mixed))
