#!/usr/bin/env python3
"""Local PQ performance bench: boot a validator net, deploy Quantum wallets, measure TPS.

One process runs the whole bench so every number comes from one chain and one
clock:

1. Boot a local PQ validator net through tostester (Simplex, one basechain shard).
2. Fund a few self-pay Quantum deployer wallets from the genesis wallet; each
   deploys its fixed share of load wallets with ML-DSA-44-signed externals of
   up to 255 actions.
3. For each offered rate: pre-sign one ML-DSA-44 external per transfer, send at
   the offered rate through paced sender connections, scan every basechain block, drain,
   then read every load wallet's PRIMARY nonce to account for each transfer.

Outputs (under --out): results.json, plus per stage blocks.csv and timeline.csv.
Numbers are local engineering evidence on one host, not public capacity.
"""

import argparse
import asyncio
import csv
import datetime
import hashlib
import http.client
import json
import logging
import math
import os
import platform
import shlex
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Mapping
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bench"), str(ROOT / "test/tostester/src")]

from contract import tos  # noqa: E402
from pqbench import buildinfo, chain, contracts, preparation, sender  # noqa: E402
from pqbench.signer import BatchSigner  # noqa: E402
from pqbench.workload import (  # noqa: E402
    MAX_ACTIONS,
    QuantumWallet,
    primary_nonce,
    sinks,
)
from pytosiq_core import Address  # noqa: E402
from tostester.install import Install  # noqa: E402
from tostester.n6_clock import linux_monotonic_identity  # noqa: E402
from tostester.n6_cluster import (  # noqa: E402
    SUSTAINED_SESSION_LOG_FLUSH_SECONDS,
    local_monotonic_clock_shared,
    workload_persisted_finality,
)
from tostester.n6_finality_capture import (  # noqa: E402
    collect_workload_block_proofs,
    freeze_workload_finality,
)
from tostester.n6_resources import freeze_resource_capture  # noqa: E402
from tostester.network import FullNode, Network, StartOptions  # noqa: E402
from tostester.pq_initial_validator import (  # noqa: E402
    CONSENSUS_SUITE_BITS,
    MLDSA44,
    MLDSA65,
    MLDSA87,
)
from tostester.process_backend import (  # noqa: E402
    LocalProcessBackend,
    ProcessBackend,
    RemoteCommandBackend,
)
from tostester.zerostate import NetworkConfig  # noqa: E402

from toslib import ToslibClient  # noqa: E402

NANO = 1_000_000_000
# The node refuses external messages above 64 KiB; keep headroom.
EXT_MESSAGE_BUDGET = 60_000
LOAD_CLASS = "quantum-wallet"
CONSENSUS_PROFILES = {
    "mldsa44": (MLDSA44,),
    "mldsa65": (MLDSA65,),
    "mldsa87": (MLDSA87,),
    "mixed": (MLDSA44, MLDSA65, MLDSA87),
}
# Wallets are derived, deployed and signed this many at a time.
DEPLOY_CHUNK = 2000
# Sender workers open their connections before the first scheduled send.
SENDER_STARTUP_SECONDS = 30
log = logging.getLogger("bench")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--build", type=Path, default=ROOT / "build")
    p.add_argument("--signer", type=Path, default=ROOT / "build/bench-pq-signer/bench-pq-signer")
    p.add_argument("--out", type=Path, required=True, help="new directory for all outputs")
    p.add_argument("--validators", type=int, default=4)
    p.add_argument(
        "--measurement-run-id",
        help="bind a routed v17 workload report to a preregistered measurement run",
    )
    p.add_argument(
        "--finality-proof-verifier",
        type=Path,
        metavar="BIN",
        help="archive raw masterchain proofs with this native verifier after the v17 workload",
    )
    p.add_argument(
        "--consensus-algorithm",
        choices=tuple(CONSENSUS_PROFILES),
        help="fixed v17 validator committee for comparison, with the same ML-DSA-44 wallet workload",
    )
    p.add_argument(
        "--remote-command-inventory",
        type=Path,
        help="run an isolated diagnostic with externally staged validator nodes and node_ipv4 addresses",
    )
    p.add_argument("--wallets", type=int, default=2000, help="Quantum load wallets")
    p.add_argument("--rates", default="10,50,100,250", help="offered transfers/s per stage")
    p.add_argument("--duration", type=int, default=300, help="seconds of sending per stage")
    p.add_argument("--warmup", type=int, default=30, help="seconds excluded from steady-state TPS")
    p.add_argument("--drain", type=int, default=60, help="seconds to wait after sending")
    p.add_argument(
        "--min-reuse",
        type=float,
        default=10.0,
        help="minimum seconds between two transfers from the same wallet",
    )
    p.add_argument("--transfer-value", type=float, default=0.001, help="TOS moved per transfer")
    p.add_argument("--wallet-funding", type=float, default=2.0, help="TOS per load wallet")
    p.add_argument("--sinks", type=int, default=256)
    p.add_argument(
        "--deployers", type=int, default=8, help="parallel Quantum deployer wallets (1..32)"
    )
    p.add_argument(
        "--signer-threads",
        type=int,
        default=8,
        help="ML-DSA-44 signing threads (kept low by default: signing bursts heat the host)",
    )
    p.add_argument(
        "--max-senders",
        type=int,
        default=512,
        help="cap on sending connections; each sends at most SOURCE_SEND_RATE externals/s",
    )
    p.add_argument(
        "--connections-per-node",
        type=int,
        default=4,
        help="read connections per validator (each admits ~48 queries/s here)",
    )
    p.add_argument(
        "--block-limits",
        choices=("production", "dev"),
        default="production",
        help="production: ConfigParams 22/23 exactly as the canonical genesis; dev: the test "
        "harness profile (half the block bytes, 100M gas), scalable with --block-limit-mul",
    )
    p.add_argument(
        "--shard-block-rate-ms",
        type=int,
        default=0,
        help="basechain Simplex target block rate in ms (0: the default 400)",
    )
    p.add_argument(
        "--basechain-block-bytes",
        default="",
        help="with --block-limits production: basechain byte limits as UNDERLOAD,SOFT,HARD bytes",
    )
    p.add_argument(
        "--block-limit-mul",
        type=int,
        default=1,
        help="with --block-limits dev, >1 raises the byte and lt limits (unleashed comparisons only)",
    )
    p.add_argument(
        "--seed", default="tos-local-pq-bench", help="public run seed (keys are test material)"
    )
    p.add_argument("--stop-on-saturation", action="store_true")
    p.add_argument(
        "--metrics-base-port",
        type=int,
        help="first local node metrics port (default: choose available ports, 0: off)",
    )
    p.add_argument(
        "--ingress-ls-priority",
        type=int,
        default=-1,
        help="set local_ls_message_priority on the ingress full nodes after they sync (-1: keep)",
    )
    p.add_argument(
        "--node-arg",
        action="append",
        default=[],
        metavar="ARG",
        help="extra validator-engine argument for every node, repeatable "
        "(e.g. --node-arg=--celldb-cell-cache-max-size=100000)",
    )
    p.add_argument(
        "--send-via",
        choices=("all", "validators", "ingress"),
        default="all",
        help="which nodes stage load is sent to",
    )
    p.add_argument(
        "--ingress-nodes",
        type=int,
        default=0,
        help="extra non-validating full nodes the senders also use (each adds 56 sender connections)",
    )
    p.add_argument(
        "--node-verbosity",
        type=int,
        default=1,
        choices=range(0, 5),
        help="validator log verbosity (2 shows collator warnings such as external-message timeouts)",
    )
    p.add_argument(
        "--thermal-log",
        type=Path,
        help="log of a thermal guard attached to this run's process group, if one is used; "
        "stages overlapping a pause are invalid",
    )
    p.add_argument(
        "--keep-running", action="store_true", help="leave the net up after the bench (Ctrl-C ends)"
    )
    a = p.parse_args()
    if (
        a.remote_command_inventory is None
        and a.metrics_base_port is None
        and any(arg.split("=", 1)[0] == "--exporter-address" for arg in a.node_arg)
    ):
        a.metrics_base_port = 0
    if (
        a.metrics_base_port
        and not 1 <= a.metrics_base_port <= 65536 - a.validators - a.ingress_nodes
    ):
        p.error("--metrics-base-port must leave a valid port for every node")
    a.rates = [float(r) for r in a.rates.split(",") if r.strip()]
    if not a.rates or any(not 0 < r <= 100_000 for r in a.rates):
        p.error("rates must be positive")
    if not 4 <= a.validators <= 21:
        p.error("validators must be 4..21")
    if not 1 <= a.wallets <= 1_000_000:
        p.error("wallets must be 1..1000000")
    if not 1 <= a.deployers <= 32:
        p.error("deployers must be 1..32")
    if a.duration < 10 or a.warmup < 0 or a.warmup >= a.duration or a.drain < 5:
        p.error("need duration >= 10, 0 <= warmup < duration, drain >= 5")
    if a.duration + a.drain + 600 > 3500:
        p.error("duration + drain must leave the 3600 s request validity window room for signing")
    for name in ("transfer_value", "wallet_funding"):
        if getattr(a, name) <= 0:
            p.error(f"--{name.replace('_', '-')} must be positive")
    if a.block_limit_mul < 1:
        p.error("block limit multiplier must be >= 1")
    if a.block_limits == "production" and a.block_limit_mul != 1:
        p.error("--block-limit-mul applies only to --block-limits dev")
    return a


def configure_consensus(config: NetworkConfig, seats: int, profile: str | None) -> tuple[int, ...]:
    if profile is None:
        return (MLDSA44,) * seats
    suites = CONSENSUS_PROFILES[profile]
    config.global_version = 17
    config.pq_consensus_suites = sum(CONSENSUS_SUITE_BITS[suite] for suite in suites)
    # Use a separate test signing domain for each committee profile.
    config.global_id = -87200 - config.pq_consensus_suites
    return tuple(suites[seat % len(suites)] for seat in range(seats))


def bench_process_backend(args: argparse.Namespace) -> ProcessBackend:
    if args.remote_command_inventory is None:
        return LocalProcessBackend()
    if any(arg.split("=", 1)[0] == "--exporter-address" for arg in args.node_arg):
        raise ValueError("remote bench cannot set --node-arg=--exporter-address")
    backend = RemoteCommandBackend.from_inventory_bytes(args.remote_command_inventory.read_bytes())
    node_names = [
        "dht-0",
        *(f"node-{seat}" for seat in range(1, args.validators + args.ingress_nodes + 1)),
    ]
    if "node_ipv4" not in backend.manifest():
        raise ValueError(
            "remote bench requires node_ipv4 entries for its DHT, validators and ingress"
        )
    for node_name in node_names:
        backend.ipv4_address(node_name)
    if args.metrics_base_port is None:
        raise ValueError(
            "remote bench needs an explicit --metrics-base-port (0 disables exporters)"
        )
    return backend


def nano(value: float) -> int:
    return int(round(value * NANO))


class Bench:
    def __init__(
        self,
        args,
        network: Network,
        client,
        pool: chain.ClientPool,
        scan: chain.PacedClient,
        preparer: preparation.WalletPreparer,
    ):
        self.a, self.network, self.client, self.pool, self.scan = args, network, client, pool, scan
        self.preparer = preparer
        self.run_seed = hashlib.sha256(args.seed.encode()).digest()
        self.sinks = sinks(args.sinks, self.run_seed)
        self.classes: dict[bytes, str] = {s.hash_part: "sink" for s in self.sinks}
        self.nonces: dict[bytes, int] = {}
        self.load_addresses: list[Address] = []
        self.deployed_so_far = 0
        self.deployers: list[QuantumWallet] = []
        self.deploy_seconds = 0.0
        self.deployed_accounts = 0
        self.configs: list[str] = []
        self.scanner_node: str | None = None
        self.soft_limits: tuple[int, int, int] = (1, 1, 1)

    def check_funding(self) -> None:
        """Refuse a sizing in which a load wallet could run out of funds for its transfers."""
        transfers = sum(int(rate * self.a.duration) for rate in self.a.rates)
        per_wallet = math.ceil(transfers / self.a.wallets)
        # Measured fee per self-pay transfer is about 0.0004 TOS; budget 0.01.
        need = per_wallet * (nano(self.a.transfer_value) + nano(0.01))
        if need > nano(self.a.wallet_funding) * 0.9:
            raise SystemExit(
                f"each wallet makes up to {per_wallet} transfers needing {need / NANO:.3f} TOS, more than "
                f"90% of --wallet-funding {self.a.wallet_funding}; raise the funding or --wallets"
            )

    def check_reuse(self) -> None:
        peak = max(self.a.rates)
        if self.a.wallets / peak < self.a.min_reuse:
            raise SystemExit(
                f"{self.a.wallets} wallets at {peak:g}/s reuse a wallet every {self.a.wallets / peak:.1f}s "
                f"(< --min-reuse {self.a.min_reuse}); raise --wallets"
            )

    async def _now(self) -> int:
        return await chain.chain_now(self.pool)

    async def wait_nonce(self, wallet: QuantumWallet, nonce: int, what: str, timeout: float = 180):
        deadline = time.time() + timeout
        while time.time() < deadline:
            data = (await chain.read_data(self.pool, [wallet.address]))[wallet.address.hash_part]
            if data is not None and primary_nonce(data) >= nonce:
                return
            await asyncio.sleep(0.5)
        raise RuntimeError(f"the chain never reached: {what}")

    async def wait_active(self, addresses: list[Address], what: str, timeout: float = 900):
        deadline = time.time() + timeout
        pending = list(addresses)
        stalls = 0
        while pending and time.time() < deadline:
            states = {}
            for i in range(0, len(pending), 2000):
                states.update(await chain.account_active(self.pool, pending[i : i + 2000]))
            before = len(pending)
            pending = [a for a in pending if not states.get(a.hash_part)]
            stalls = stalls + 1 if pending and len(pending) == before else 0
            if stalls >= 5:
                deployer_actions: dict[str, list[dict[str, int | bool]]] = {}
                for d in self.deployers:
                    deployer_actions[d.address.to_str(False)] = await chain.action_report(
                        self.pool, d.address
                    )
                report = {"missing": len(pending), "deployers": deployer_actions}
                (self.a.out / "deployment-failure.json").write_text(
                    json.dumps(report, indent=2) + "\n"
                )
                raise RuntimeError(
                    f"{what}: {len(pending)} accounts stopped activating; "
                    "see deployment-failure.json"
                )
            if pending:
                log.info("%s: %d of %d not active yet", what, len(pending), len(addresses))
                await asyncio.sleep(2)
        if pending:
            raise RuntimeError(f"{what}: {len(pending)} accounts never became active")

    async def deploy_share(
        self, deployer: QuantumWallet, indices: list[int], funding: int, what: str
    ) -> None:
        """Deploy load wallets by index with ML-DSA-44-signed externals sized under the limit.

        Wallets are derived a chunk at a time so a multi-million-account state never has to
        be held in memory.
        """
        for c in range(0, len(indices), DEPLOY_CHUNK):
            await self.preparer.run(
                preparation.WalletWork.start_deployment_chunk,
                deployer.wallet_id,
                indices[c : c + DEPLOY_CHUNK],
            )
            more = True
            while more:
                nonce = self.nonces[deployer.address.hash_part]
                deadline = await self._now() + 600
                boc, more = await self.preparer.run(
                    preparation.WalletWork.deployment,
                    deployer,
                    nonce,
                    funding,
                    deadline,
                    EXT_MESSAGE_BUDGET,
                )
                await self.pool.pick_sender().call("raw_send_message", boc)
                await self.wait_nonce(deployer, nonce + 1, f"{what} nonce {nonce + 1}")
                self.nonces[deployer.address.hash_part] = nonce + 1
            self.deployed_so_far += min(DEPLOY_CHUNK, len(indices) - c)
            log.info("%s: %d of %d deployed", what, self.deployed_so_far, self.a.wallets)

    async def deploy(self) -> None:
        a = self.a
        main = self.network.zerostate.main_wallet(self.client)
        main_balance = int((await self.client.raw_get_account_state(main.address)).balance)
        t = time.time()
        for c in range(0, a.wallets, DEPLOY_CHUNK):
            addresses = await self.preparer.run(
                preparation.WalletWork.addresses, range(c, min(a.wallets, c + DEPLOY_CHUNK))
            )
            self.load_addresses.extend(addresses)
            self.classes.update((address.hash_part, LOAD_CLASS) for address in addresses)
        log.info("derived %d wallet addresses in %.1fs", a.wallets, time.time() - t)
        # Each deployer owns a fixed share and is funded for exactly that share:
        # with a shared queue a fast deployer outruns its funding, and send mode
        # 3 then skips every action it cannot afford without failing the external.
        count = max(1, min(a.deployers, math.ceil(a.wallets / MAX_ACTIONS / 4)))
        shares = [list(range(d, a.wallets, count)) for d in range(count)]
        funding = nano(a.wallet_funding)
        # The reserve covers forwarding each StateInit plus the deployer's own
        # execution; it only has to make an unaffordable action impossible.
        fundings = [len(share) * (funding + nano(0.25)) + nano(50) for share in shares]
        total = sum(fundings) + nano(10)
        log.info("genesis wallet %.1f TOS; bench needs %.1f TOS", main_balance / NANO, total / NANO)
        if total > main_balance:
            raise SystemExit(
                "the genesis wallet cannot fund this sizing; lower --wallets or funding"
            )
        self.deployers = await self.preparer.run(
            preparation.WalletWork.derive, "deployer", range(count)
        )
        seqno = (await main.current).seqno
        for d, amount in zip(self.deployers, fundings):
            self.classes[d.address.hash_part] = "deployer"
            await main.deploy(_Blueprint(d), tos(amount / NANO), seqno)
            seqno += 1
            while (await main.current).seqno < seqno:
                await asyncio.sleep(0.3)
        await self.wait_active([d.address for d in self.deployers], "deployers")
        for d in self.deployers:
            self.nonces[d.address.hash_part] = 0
        t = time.time()
        async with asyncio.TaskGroup() as group:
            for i, (d, share) in enumerate(zip(self.deployers, shares)):
                group.create_task(self.deploy_share(d, share, funding, f"deployment/{i}"))
        await self.wait_active(self.load_addresses, "load wallets")
        self.deploy_seconds = time.time() - t
        self.deployed_accounts = a.wallets
        log.info("deployed %d Quantum wallets in %.1fs", a.wallets, self.deploy_seconds)

    def block_limits_evidence(self, lo: float, hi: float) -> dict[str, Any]:
        """The collators' own per-block records for the steady window, against ConfigParam 23."""
        soft_bytes, soft_gas, soft_lt = self.soft_limits
        stats = chain.collation_stats(self.a.out / "network", lo, hi)
        stats["soft_limits"] = {"bytes": soft_bytes, "gas": soft_gas, "lt_delta": soft_lt}
        stats["note"] = (
            "bytes is the collated block's serialized size; the byte limits apply to the "
            "collator's estimate (estimated_bytes); records are per collation attempt and node"
        )
        return stats

    async def counters(self, addresses: list[Address]) -> dict[bytes, int]:
        data = await chain.read_data(self.pool, addresses)
        out = {}
        for key, cell in data.items():
            if cell is None:
                raise RuntimeError("a Quantum load wallet has no state")
            out[key] = primary_nonce(cell)
        return out

    async def stage(self, rate: float) -> dict[str, Any]:
        """One offered rate: pre-sign, send from worker processes, scan, drain, reconcile."""
        a = self.a
        count = int(rate * a.duration)
        n = len(self.load_addresses)
        used = self.load_addresses[: min(count, n)]
        start = await self.counters(used)
        metrics_before = await asyncio.to_thread(scrape_metrics) if METRIC_ENDPOINTS else {}
        sinks_before = await chain.read_balances(self.pool, self.sinks)
        deadline = await self._now() + a.duration + a.drain + 600
        transfer = nano(a.transfer_value)
        t_sign = time.time()
        bocs = await self.preparer.presign(
            self.load_addresses, start, count, transfer, deadline, DEPLOY_CHUNK
        )
        sign_seconds = time.time() - t_sign
        log.info("quantum @ %g/s: %d transfers pre-signed in %.1fs", rate, count, sign_seconds)

        senders = min(
            a.max_senders, max(len(self.configs), math.ceil(rate * 1.5 / chain.SOURCE_SEND_RATE))
        )
        # A liteserver admits 64 connections per source IP; every bench
        # connection comes from one host, so the senders per node stay under
        # that after the read, deployment and scanner connections.
        cap = len(self.configs) * chain.SENDERS_PER_NODE
        if senders > cap:
            if rate > cap * chain.SOURCE_SEND_RATE:
                raise SystemExit(
                    f"{rate:g}/s needs more than {cap} sender connections; one host can offer at most "
                    f"{cap * chain.SOURCE_SEND_RATE:g} externals/s to {len(self.configs)} nodes "
                    f"({chain.SENDERS_PER_NODE} sender connections per node, "
                    f"{chain.SOURCE_SEND_RATE:g} externals/s per connection)"
                )
            senders = cap
        scanner = chain.Scanner(
            self.scan, self.classes, capture_head_evidence=self.scanner_node is not None
        )
        scanner.track = {address.hash_part for address in used}
        await scanner.start_position()
        scan_task = asyncio.create_task(scanner.run())
        drained = asyncio.Event()
        progress_task = (
            asyncio.create_task(sample_node_progress(drained)) if METRIC_ENDPOINTS else None
        )
        try:
            t0, send_start_monotonic_ns, records = await asyncio.to_thread(
                sender.distributed_send,
                ROOT,
                a.build,
                self.configs,
                bocs,
                rate,
                senders,
                chain.SOURCE_SEND_RATE,
                SENDER_STARTUP_SECONDS,
            )
            send_end_monotonic_ns = time.monotonic_ns()
            t_sent = time.time()
            await asyncio.sleep(a.drain)
            drained.set()
            scanner.stop()
            # Reconcile at the end of the drain even if the observer is still
            # waiting for a block on its separate scan connection.
            end = await self.counters(used)
            sinks_after = await chain.read_balances(self.pool, self.sinks)
            await scan_task
            node_metrics = await progress_task if progress_task is not None else None
        except BaseException:
            tasks: list[asyncio.Task[Any]] = [scan_task]
            if progress_task is not None:
                tasks.append(progress_task)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        # A consumed nonce means the wallet accepted and paid for the request, not that the
        # transfer went out (an unaffordable send action is skipped under send mode 3).
        # Delivered transfers are what reached the sinks: every transfer carries the same
        # value, so the sinks' balance gain divided by it, rounded, counts them exactly while
        # the sinks' own storage charges stay far below one transfer value.
        consumed = sum(end[x.hash_part] - start[x.hash_part] for x in used)
        gained = sum(sinks_after[s.hash_part] - sinks_before[s.hash_part] for s in self.sinks)
        executed = round(gained / transfer)
        result = await asyncio.to_thread(
            self.summarize, rate, count, records, scanner, executed, t0, t_sent, sign_seconds
        )
        result["requests_accepted"] = consumed
        result["requests_accepted_but_not_delivered"] = consumed - executed
        result["sink_value_gained_nanotos"] = gained
        result["sender_connections"] = senders
        result["scanner_head_source"] = scanner.head_source
        if self.scanner_node is not None:
            result["workload_head_evidence"] = {
                "observer_node": self.scanner_node,
                **scanner.workload_head_evidence(
                    t0 + a.warmup,
                    t_sent,
                    steady_start_monotonic_ns=send_start_monotonic_ns + a.warmup * 1_000_000_000,
                    send_end_monotonic_ns=send_end_monotonic_ns,
                ),
            }
        if node_metrics is not None:
            samples, metrics_after = node_metrics
            result["node_metrics_delta"] = metrics_delta(metrics_before, metrics_after)
            result["node_shard_progress"] = {
                "before": shard_progress(metrics_before),
                "samples": samples,
                "after": shard_progress(metrics_after),
            }
        result["block_limits_evidence"] = await asyncio.to_thread(
            self.block_limits_evidence, t0 + a.warmup, t_sent
        )
        result["gas_sample"] = await chain.gas_sample(self.pool, {LOAD_CLASS: used})
        result["cpu_package_celsius_end"] = await asyncio.to_thread(package_temperatures)
        # A guard pause stops the validators and the generator together; such a
        # stage measures the pause, not the chain, and must be rerun.
        stage_end = time.time()
        events = guard_events(a.thermal_log)
        overlapping = [(kind, round(t, 1)) for kind, t in events if t0 - 5 <= t <= stage_end]
        before = [k for k, t in events if t < t0 - 5]
        if before and before[-1] == "paused":
            overlapping.insert(0, ("paused-before-stage", round(t0, 1)))
        result["thermal_guard_events"] = overlapping
        result["thermal_guard"] = "attached" if a.thermal_log is not None else "none"
        # Validity is about guard pauses; with no guard attached there is nothing to judge.
        result["valid"] = None if a.thermal_log is None else not overlapping
        if overlapping:
            result["invalid_reason"] = "thermal guard paused the run during this stage; rerun it"
        if result["valid"] is False:
            result["saturated"] = None
        stage_dir = a.out / f"stage-quantum-{rate:g}"
        (stage_dir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return result

    def summarize(
        self, rate, count, records, scanner, executed, t0, t_sent, sign_seconds
    ) -> dict[str, Any]:
        a = self.a
        accepted = sum(1 for r in records if r.ok)
        refused = len(records) - accepted
        errors: dict[str, int] = {}
        for r in records:
            if not r.ok and r.error:
                # Group by reason, not by the per-message transaction hash inside it.
                reason = r.error.split(" by transaction ")[0] + (
                    " (" + r.error.split("exitcode=")[1].split(",")[0] + ")"
                    if "exitcode=" in r.error
                    else ""
                )
                errors[reason] = errors.get(reason, 0) + 1
        lo, hi = t0 + a.warmup, t_sent
        window = [b for b in scanner.rows if lo <= b.observed <= hi]
        span = max(1e-9, hi - lo)
        steady_tx = sum(b.total for b in window) / span
        steady_transfers = sum(b.by_class.get(LOAD_CLASS, 0) for b in window) / span
        send_lag = [r.sent - r.scheduled for r in records]
        # Inclusion latency: pair each wallet's sends with its observed executions in order.
        latencies = []
        if scanner.lag is None:
            sends_by_wallet: dict[bytes, list[float]] = {}
            for r in records:
                sends_by_wallet.setdefault(
                    self.load_addresses[r.index % len(self.load_addresses)].hash_part, []
                ).append(r.sent)
            latencies = sorted(
                seen - s
                for key, sent in sends_by_wallet.items()
                for s, seen in zip(sent, scanner.first_seen.get(key, []))
            )

        def pct(p):
            return (
                round(latencies[min(len(latencies) - 1, int(p * len(latencies)))], 3)
                if latencies
                else None
            )

        blocks = scanner.rows
        result = {
            "workload": "quantum",
            "offered_rate": rate,
            "scanner_lag": scanner.lag,
            "transfers_planned": count,
            "messages_sent": len(records),
            "messages_accepted_by_node": accepted,
            "messages_refused_by_node": refused,
            "refusal_reasons": dict(sorted(errors.items(), key=lambda kv: -kv[1])[:5]),
            "transfers_executed": executed,
            "transfers_unaccounted": count - executed,
            "executed_fraction": round(executed / count, 4) if count else None,
            "send_seconds": round(t_sent - t0, 2),
            "sign_seconds": round(sign_seconds, 2),
            "max_send_lag_s": round(max(send_lag), 3) if send_lag else None,
            "completed_transfer_rate": round(executed / max(1e-9, t_sent - t0), 2),
            "steady_transfer_tps": round(steady_transfers, 2),
            "steady_total_tx_tps": round(steady_tx, 2),
            "inclusion_latency_s": {
                "p50": pct(0.5),
                "p90": pct(0.9),
                "p99": pct(0.99),
                "max": round(latencies[-1], 3) if latencies else None,
                "samples": len(latencies),
            },
            "blocks": len(blocks),
            "max_tx_per_block": max((b.total for b in blocks), default=0),
            "steady_blocks": len(window),
            "steady_blocks_per_second": round(len(window) / span, 3),
            "mean_block_interval_s": round(span / len(window), 3) if window else None,
        }
        fraction = executed / count if count else None
        below = bool(fraction is not None and (fraction < 0.95 or steady_transfers < 0.9 * rate))
        # Saturation means the chain fell behind. A shortfall that the generator,
        # the node's ingress limits or the observer can explain is not that. A
        # refusal because the wallet's previous request is still unexecuted is
        # the chain's backlog showing through, so it does not count here.
        admission = sum(
            n
            for reason, n in errors.items()
            if "rate limit" in reason or "admission" in reason or "NOTREADY" in reason
        )
        bottlenecks = []
        if admission:
            bottlenecks.append("node admission refusals")
        network = sum(n for reason, n in errors.items() if "LITE_SERVER_NETWORK" in reason)
        result["client_network_failures"] = network
        if network:
            bottlenecks.append(
                "sender connections failed (client side, message never reached a node)"
            )
        if send_lag and max(send_lag) > 1.0:
            bottlenecks.append("generator fell behind its schedule")
        # gen_utime has one-second resolution, so a block is late when observed
        # more than five seconds after its generation second.
        late = [b.seqno for b in window if b.observed - b.gen_utime > 5]
        result["observer_late_blocks"] = len(late)
        # A retry can consume the steady window and finish in the drain,
        # leaving no late block timestamp inside the window itself.
        retry_in_window = any(
            b.lag_started_at is not None and max(lo, b.lag_started_at) <= min(hi, b.observed)
            for b in blocks
        )
        if late or retry_in_window or scanner.lag is not None:
            bottlenecks.append("block scanner lagged the chain")
        # Per-connection ingress accounting: the most sends any one connection made
        # in a 10 s window, and how many connections saw an admission refusal.
        by_connection: dict[str, list[float]] = {}
        refused_on: set[str] = set()
        for r in records:
            by_connection.setdefault(r.connection, []).append(r.sent)
            if not r.ok and r.error and "rate limit" in r.error:
                refused_on.add(r.connection)
        peak = 0
        for times in by_connection.values():
            times.sort()
            j = 0
            for i, t in enumerate(times):
                while times[j] < t - 10.0:
                    j += 1
                peak = max(peak, i - j + 1)
        result["ingress"] = {
            "connections": len(by_connection),
            "max_sends_per_connection_per_10s": peak,
            "connections_with_rate_limit_refusals": len(refused_on),
            "sender_pacing_per_connection_per_s": chain.SOURCE_SEND_RATE,
        }
        # An ingress refusal breaks its wallet's nonce chain, so at most every later
        # transfer of that wallet in the stage is then refused as stale (exit 1804/133).
        # Stale refusals beyond that bound can only come from the chain's own backlog,
        # and a backlog is saturation even when some ingress refusals happened too.
        per_wallet = math.ceil(count / max(1, len(self.load_addresses)))
        stale = sum(n for reason, n in errors.items() if "(1804)" in reason or "(133)" in reason)
        cascade_max = admission * max(0, per_wallet - 1)
        backlog = max(0, stale - cascade_max)
        result["admission_refusals"] = admission
        result["stale_nonce_refusals"] = stale
        result["ingress_cascade_max"] = cascade_max
        result["chain_backlog_refusals_min"] = backlog
        result["below_offered_rate"] = below
        result["non_chain_bottlenecks"] = bottlenecks
        result["saturated"] = below and (not bottlenecks or backlog > 0)
        if scanner.lag is not None:
            # A prefix gives exact observed counts but cannot establish whole-stage
            # rates, distribution tails, maxima or a chain saturation verdict.
            for key in (
                "steady_transfer_tps",
                "steady_total_tx_tps",
                "inclusion_latency_s",
                "max_tx_per_block",
                "steady_blocks_per_second",
                "mean_block_interval_s",
                "saturated",
            ):
                result[key] = None
            result["below_offered_rate"] = (
                True if fraction is not None and fraction < 0.95 else None
            )
        stage_dir = a.out / f"stage-quantum-{rate:g}"
        stage_dir.mkdir(parents=True, exist_ok=False)
        classes = sorted({c for b in blocks for c in b.by_class})
        with (stage_dir / "blocks.csv").open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["seqno", "gen_utime", "observed", "total_tx", *classes])
            for b in blocks:
                w.writerow(
                    [
                        b.seqno,
                        b.gen_utime,
                        f"{b.observed:.3f}",
                        b.total,
                        *[b.by_class.get(c, 0) for c in classes],
                    ]
                )
        with (stage_dir / "timeline.csv").open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(
                ["second", "messages_sent", "messages_refused", "tx_observed", f"{LOAD_CLASS}_tx"]
            )
            seconds = int(math.ceil(t_sent - t0 + a.drain)) + 1
            sent, refused_s, tx, wtx = [0] * seconds, [0] * seconds, [0] * seconds, [0] * seconds
            for r in records:
                i = min(seconds - 1, max(0, int(r.sent - t0)))
                sent[i] += 1
                refused_s[i] += 0 if r.ok else 1
            last_observed_second = -1
            for b in blocks:
                i = math.floor(b.observed - t0)
                last_observed_second = max(last_observed_second, i)
                if not t0 <= b.observed <= t_sent + a.drain:
                    continue
                tx[i] += b.total
                wtx[i] += b.by_class.get(LOAD_CLASS, 0)
            for i in range(seconds):
                counts = (
                    (None, None)
                    if scanner.lag is not None and i > last_observed_second
                    else (tx[i], wtx[i])
                )
                w.writerow([i, sent[i], refused_s[i], *counts])
        log.info(
            "stage result: %s",
            json.dumps(
                {
                    k: result[k]
                    for k in (
                        "offered_rate",
                        "transfers_executed",
                        "transfers_planned",
                        "steady_transfer_tps",
                        "steady_total_tx_tps",
                        "scanner_lag",
                        "saturated",
                        "non_chain_bottlenecks",
                    )
                }
            ),
        )
        return result


class _Blueprint:
    """Adapter so the genesis wallet's deploy() can fund a Quantum wallet's StateInit."""

    def __init__(self, wallet: QuantumWallet):
        self.state_init, self.address = wallet.state_init, wallet.address

    def materialize(self, provider):
        return self.address


def package_temperatures() -> list[float] | None:
    """CPU package temperatures, so a stage on a throttling host can be recognised."""
    try:
        out = subprocess.run(["sensors"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    temps = []
    for line in out.splitlines():
        if line.startswith("Package id") and "+" in line:
            try:
                temps.append(float(line.split("+", 1)[1].split("°", 1)[0]))
            except ValueError:
                continue
    return temps or None


def guard_events(path: Path | None) -> list[tuple[str, float]]:
    """Pause/resume events from a thermal guard log ("paused at 90C HH:MM:SS", UTC)."""
    if path is None or not path.is_file():
        return []
    today = datetime.datetime.now(datetime.UTC).date()
    events = []
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] in ("paused", "resumed") and parts[1] == "at":
            try:
                t = datetime.datetime.strptime(parts[3], "%H:%M:%S").time()
            except ValueError:
                continue
            stamp = datetime.datetime.combine(today, t, tzinfo=datetime.UTC).timestamp()
            if stamp > time.time() + 60:  # the event was before midnight UTC
                stamp -= 86400
            events.append((parts[0], stamp))
    return events


async def wait_synced(
    ingress: list[FullNode], reference: FullNode, install: Install, timeout: float = 300
) -> None:
    """Wait until every ingress full node serves the validators' current masterchain block."""
    ref = await reference.toslib_client()
    clients = []
    try:
        for node in ingress:
            c = ToslibClient(node.liteserver_config, install.toslibjson)
            await c.init()
            clients.append(c)
        deadline = time.time() + timeout
        while time.time() < deadline:
            last = (await ref.get_masterchain_info()).last
            target = last.seqno if last is not None else 0
            heads = []
            for c in clients:
                try:
                    head = (await c.get_masterchain_info()).last
                    heads.append(head.seqno if head is not None else -1)
                except Exception:
                    heads.append(-1)
            if min(heads) >= target - 2:
                return
            await asyncio.sleep(2)
        raise RuntimeError(f"ingress full nodes did not sync within {timeout:g}s")
    finally:
        for c in clients:
            await c.aclose()


METRIC_ENDPOINTS: dict[str, str] = {}


def set_ingress_ls_priority(ingress: list[FullNode], priority: int, out: Path) -> None:
    """Give externals submitted to each ingress node's liteserver this check priority.

    Externals relayed from the overlay keep priority 0, so a positive value lets a node's own
    clients' messages take checker slots ahead of relayed re-checks. Fields left at -1 keep
    their current value.
    """
    config = {
        "max_mempool_messages": -1,
        "num_regular_checkers": -1,
        "num_priority_checkers": -1,
        "max_admission_waiters": -1,
        "max_ext_msg_per_addr": -1,
        "max_ext_msg_per_addr_time_window": -1.0,
        "local_ls_message_priority": priority,
    }
    path = out / "ingress-ext-pool-options.json"
    path.write_text(json.dumps(config))
    for node in ingress:
        command = f"{node.engine_console_cmd} -c {shlex.quote(f'set-ext-message-pool-options-json {path}')}"
        result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=60)
        if result.returncode != 0 or "success" not in result.stdout:
            raise RuntimeError(
                f"setting the ingress check priority failed on {node.name}: {result.stdout[-400:]}"
            )
    log.info("ingress liteserver check priority set to %d on %d nodes", priority, len(ingress))


def node_arg_conflict(
    node_arg: list[str], metrics_base_port: int | None, *, capture_finality: bool = False
) -> str | None:
    """Why --node-arg would clash with an option the harness sets itself, or None.

    A second --exporter-address makes the engine open a second exporter and abort; a second
    --session-logs moves the logs away from where the collation evidence is read.
    """
    for arg in node_arg:
        name = arg.split("=", 1)[0]
        if name == "--session-logs":
            return "--node-arg cannot set --session-logs: the harness reads its own session logs"
        if name == "--exporter-address" and metrics_base_port:
            return "--node-arg cannot set --exporter-address together with --metrics-base-port"
        if capture_finality and name in {"--measurement-jsonl", "--measurement-node-id"}:
            return f"--node-arg cannot set {name}: the v17 harness owns the finality trace"
    return None


def metrics_ports(nodes: list[FullNode], base: int | None) -> dict[str, int]:
    if base == 0:
        return {}
    ports = {}
    transport = {port for node in nodes for port in node.transport_ports}
    with ExitStack() as reservations:
        for index, node in enumerate(nodes):
            port = base + index if base is not None else 0
            sock = reservations.enter_context(socket.socket())
            try:
                sock.bind(("127.0.0.1", port))
            except OSError as error:
                raise SystemExit(
                    f"{node.name}: cannot bind local metrics port {port}: {error}"
                ) from error
            actual = sock.getsockname()[1]
            if actual in transport:
                raise SystemExit(
                    f"{node.name}: metrics port {actual} overlaps a node transport port"
                )
            ports[node.name] = actual
    return ports


def metrics_endpoints(
    nodes: list[FullNode], base: int | None, backend: ProcessBackend
) -> dict[str, str]:
    if isinstance(backend, LocalProcessBackend):
        return {
            name: f"{backend.ipv4_address(name)}:{port}"
            for name, port in metrics_ports(nodes, base).items()
        }
    if base is None:
        raise ValueError("remote bench requires an explicit metrics port range")
    if base == 0:
        return {}
    transport_ports = {port for node in nodes for port in node.transport_ports}
    endpoints = {}
    for index, node in enumerate(nodes):
        port = base + index
        if not 1 <= port <= 65535 or port in transport_ports:
            raise ValueError(f"{node.name}: invalid or overlapping remote metrics port {port}")
        endpoints[node.name] = f"{backend.ipv4_address(node.name)}:{port}"
    return endpoints


def node_args(a: argparse.Namespace, node_name: str) -> list[str]:
    """The extra validator-engine arguments of one node: its metrics exporter, then --node-arg."""
    extra = list(a.node_arg)
    if node_name not in METRIC_ENDPOINTS:
        return extra
    return ["--exporter-address", METRIC_ENDPOINTS[node_name], *extra]


METRIC_WORDS = ("ext_message", "external", "broadcast", "mempool", "stderr_log_")
SHARD_PROGRESS_GAUGES = ("tos_masterchain_seqno", "tos_shardclient_seqno")


def parse_metrics(text: str) -> dict[str, float]:
    """Ingress series, stderr loss counters and block heights from one Prometheus page."""
    series: dict[str, float] = {}
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        sample = line.rsplit(None, 1)
        if len(sample) != 2:
            continue
        key, value = sample
        if key in SHARD_PROGRESS_GAUGES or any(word in key for word in METRIC_WORDS):
            try:
                number = float(value)
            except ValueError:
                continue
            if key in SHARD_PROGRESS_GAUGES and not (number.is_integer() and 0 <= number < 2**32):
                continue
            series[key] = number
    return series


def scrape_metrics() -> dict[str, dict[str, float] | None]:
    """Every node's series keyed by node name; None for a node whose scrape failed."""
    out: dict[str, dict[str, float] | None] = {}
    for name, endpoint in METRIC_ENDPOINTS.items():
        try:
            with urllib.request.urlopen(f"http://{endpoint}/metrics", timeout=10) as reply:
                text = reply.read().decode()
        except (OSError, http.client.HTTPException, UnicodeDecodeError) as error:
            # A refused, timed-out or truncated response fails this node only.
            out[name] = None
            log.warning("metrics scrape of %s failed: %s", name, error)
            continue
        out[name] = parse_metrics(text)
    return out


def shard_progress(
    snapshot: Mapping[str, Mapping[str, float] | None],
) -> dict[str, dict[str, str | int | None]]:
    """Absolute heights and their difference from the same response for each node."""
    out: dict[str, dict[str, str | int | None]] = {}
    for node, series in snapshot.items():
        values = series or {}
        masterchain = values.get("tos_masterchain_seqno")
        shardclient = values.get("tos_shardclient_seqno")
        lag = None
        if masterchain is not None and shardclient is not None:
            lag = int(masterchain - shardclient)
            status = "ok"
        else:
            status = "scrape_failed" if series is None else "missing_gauge"
        out[node] = {
            "status": status,
            "masterchain_seqno": int(masterchain) if masterchain is not None else None,
            "shardclient_seqno": int(shardclient) if shardclient is not None else None,
            "lag_blocks": lag,
        }
    return out


async def sample_node_progress(drained: asyncio.Event, interval: float = 15.0):
    """Sample during send and drain, then return one final scrape for both stage reports."""
    samples = []
    while not drained.is_set():
        try:
            await asyncio.wait_for(drained.wait(), timeout=interval)
        except TimeoutError:
            started = time.time()
            snapshot = await asyncio.to_thread(scrape_metrics)
            samples.append({"sampled_at": started, "nodes": shard_progress(snapshot)})
    return samples, await asyncio.to_thread(scrape_metrics)


def metrics_delta(
    before: Mapping[str, Mapping[str, float] | None],
    after: Mapping[str, Mapping[str, float] | None],
) -> dict[str, dict[str, Any]]:
    """Per node, the series that changed during the stage.

    A node whose scrape failed at either end gets ``{"scrape_failed": [...]}`` naming the
    failed end(s) and no deltas: cumulative counters must never be reported as a stage's
    change, and a failure must not look like a stage in which nothing changed. A series
    first seen at the end counts from zero, as a Prometheus counter does.
    """
    out: dict[str, dict[str, Any]] = {}
    for node in sorted(set(before) | set(after)):
        start, end = before.get(node), after.get(node)
        failed = [side for side, value in (("before", start), ("after", end)) if value is None]
        if start is None or end is None:
            out[node] = {"scrape_failed": failed}
            continue
        out[node] = {
            k: v - start.get(k, 0.0)
            for k, v in end.items()
            if k not in SHARD_PROGRESS_GAUGES and v != start.get(k, 0.0)
        }
    return out


def source_commit() -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()


def benchmark_provenance(
    backend: ProcessBackend, controller_build: dict[str, object]
) -> dict[str, object]:
    host = {
        "platform": platform.platform(),
        "cpus": os.cpu_count(),
        "affinity": sorted(os.sched_getaffinity(0)),
    }
    if isinstance(backend, LocalProcessBackend):
        return {"node_build": controller_build, "host": host}
    return {
        "controller_node_build": controller_build,
        "controller_host": host,
        "remote_validator_builds_verified": False,
        "remote_validator_hosts_verified": False,
    }


def archive_workload_resources(
    output: Path, nodes: list[FullNode], run_id: str, workload_report: bytes
) -> None:
    root = output / "measurement-resources"
    captures = root / "resource-captures"
    captures.mkdir(parents=True)
    receipts = []
    for node in nodes:
        path = captures / f"{node.name}.jsonl"
        receipt = freeze_resource_capture(
            node.directory / "n6-resource.jsonl", path, node.name, run_id
        )
        receipts.append(
            {
                "name": node.name,
                "role": "validator",
                "resource_capture": receipt,
                "resource_capture_path": path.relative_to(root).as_posix(),
            }
        )
    (root / "result.json").write_text(json.dumps({"run_id": run_id, "nodes": receipts}) + "\n")
    (root / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "validators": len(nodes),
                "workload_report_sha256": hashlib.sha256(workload_report).hexdigest(),
            }
        )
        + "\n"
    )


async def main(a: argparse.Namespace) -> int:
    # Refuse before anything is created: an ingress-only run without ingress nodes would
    # otherwise measure something else than it claims.
    if a.send_via == "ingress" and a.ingress_nodes <= 0:
        raise SystemExit("--send-via ingress needs --ingress-nodes 1 or more")
    if a.ingress_ls_priority >= 0 and a.ingress_nodes <= 0:
        raise SystemExit("--ingress-ls-priority needs --ingress-nodes 1 or more")
    reason = node_arg_conflict(
        a.node_arg, a.metrics_base_port, capture_finality=a.consensus_algorithm is not None
    )
    if reason:
        raise SystemExit(reason)
    # The engine console splits its command on whitespace, so the options file path must have none.
    if a.ingress_ls_priority >= 0 and any(c.isspace() for c in str(a.out.resolve())):
        raise SystemExit("--ingress-ls-priority needs an --out path without whitespace")
    try:
        backend = bench_process_backend(a)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
    if a.measurement_run_id is not None and (
        not a.measurement_run_id.strip()
        or a.consensus_algorithm is None
        or not isinstance(backend, RemoteCommandBackend)
    ):
        raise SystemExit(
            "--measurement-run-id requires a nonempty run ID and a routed v17 benchmark"
        )
    controller_clock = linux_monotonic_identity() if a.measurement_run_id is not None else None
    finality_run_id = a.measurement_run_id
    if a.finality_proof_verifier is not None:
        if a.consensus_algorithm is None:
            raise SystemExit("--finality-proof-verifier requires a v17 consensus algorithm")
        if not a.finality_proof_verifier.is_file() or not os.access(
            a.finality_proof_verifier, os.X_OK
        ):
            raise SystemExit("--finality-proof-verifier must name an executable file")
        if finality_run_id is None:
            finality_run_id = f"diagnostic-{uuid4()}"
    a.out = a.out.resolve()
    a.out.mkdir(parents=True, exist_ok=False)
    commit = source_commit()
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s][%(asctime)s][%(name)s] %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(a.out / "bench.log")],
    )
    for name in (
        ("tostester", "tostester.network") + tuple(f"node-{i}" for i in range(1, 32)) + ("dht-0",)
    ):
        logging.getLogger(name).setLevel(logging.WARNING)
    signer = BatchSigner(a.signer, a.signer_threads)
    code = contracts.build(a.build, a.out / "contracts")
    install = Install(a.build, ROOT)
    build_info = buildinfo.node_build(a.build)
    if isinstance(backend, LocalProcessBackend):
        buildinfo.warn_unless_product(log, a.build, build_info)
    install.toslibjson.client_set_verbosity_level(1)
    working_dir = a.out / "network"
    working_dir.mkdir()
    results: list[dict[str, Any]] = []
    started = time.time()
    async with Network(
        install,
        working_dir,
        process_backend=backend,
        direct_node_logs=isinstance(backend, LocalProcessBackend),
    ) as network:
        if network.config.auth_network_tag is None:
            network.config.auth_network_tag = hashlib.sha256(b"tos-local-pq-bench").digest()
        auth_tag = network.config.auth_network_tag
        network.config.shard_validators = a.validators
        network.config.block_limit_mul = a.block_limit_mul
        network.config.production_block_limits = a.block_limits == "production"
        if a.shard_block_rate_ms:
            if network.config.shard_consensus is None:
                raise SystemExit("--shard-block-rate-ms needs a Simplex basechain")
            network.config.shard_consensus.target_block_rate_ms = a.shard_block_rate_ms
        if a.basechain_block_bytes:
            if a.block_limits != "production":
                raise SystemExit(
                    "--basechain-block-bytes applies only to --block-limits production"
                )
            parts = a.basechain_block_bytes.split(",")
            if len(parts) != 3 or not all(part.strip().isdigit() for part in parts):
                raise SystemExit(
                    "--basechain-block-bytes takes UNDERLOAD,SOFT,HARD as three byte counts"
                )
            underload, soft, hard = (int(part) for part in parts)
            network.config.production_basechain_bytes = (underload, soft, hard)
        consensus_roster = configure_consensus(network.config, a.validators, a.consensus_algorithm)
        global_version = network.config.global_version
        net_id = network.config.global_id
        dht = network.create_dht_node()
        nodes: list[FullNode] = []
        for index, algorithm in enumerate(consensus_roster):
            node = network.create_full_node()
            node.make_initial_pq_validator(
                hashlib.sha256(f"bench-validator-id-{index}".encode()).digest(),
                hashlib.sha256(f"bench-validator-seed-{index}".encode()).digest(),
                algorithm_id=algorithm,
            )
            node.announce_to(dht)
            nodes.append(node)
        # Non-validating full nodes as extra ingress: one host reaches each liteserver with
        # at most 64 connections, so more nodes let it offer more externals. They relay
        # what they admit to the validators, as a public full node does.
        ingress: list[FullNode] = []
        for _ in range(a.ingress_nodes):
            node = network.create_full_node()
            node.announce_to(dht)
            ingress.append(node)
        METRIC_ENDPOINTS.clear()
        METRIC_ENDPOINTS.update(metrics_endpoints([*nodes, *ingress], a.metrics_base_port, backend))
        trace_paths = (
            {node.name: node.directory / "n6-trace.jsonl" for node in nodes}
            if a.consensus_algorithm is not None
            else {}
        )
        validator_ips = {node.name: str(backend.ipv4_address(node.name)) for node in nodes}
        async with asyncio.TaskGroup() as group:
            group.create_task(dht.run())
            for node in nodes:
                extra = node_args(a, node.name)
                env = {}
                if a.measurement_run_id is not None:
                    env = {
                        "TOS_N6_RESOURCE_JSONL": str(node.directory / "n6-resource.jsonl"),
                        "TOS_N6_RESOURCE_RUN_ID": a.measurement_run_id,
                    }
                    if isinstance(backend, RemoteCommandBackend):
                        env["TOS_N6_VALIDATOR_IPV4"] = validator_ips[node.name]
                        env["TOS_N6_VALIDATOR_PEERS"] = ",".join(
                            address for name, address in validator_ips.items() if name != node.name
                        )
                if node.name in trace_paths:
                    extra.extend(
                        [
                            "--measurement-jsonl",
                            str(trace_paths[node.name]),
                            "--measurement-node-id",
                            node.name,
                        ]
                    )
                group.create_task(
                    node.run(StartOptions(verbosity=a.node_verbosity, args=extra, env=env))
                )
        await network.wait_mc_block(seqno=1)
        await network.wait_block(workchain=0, shard=chain.BASECHAIN_SHARD, seqno=1)
        if ingress:
            async with asyncio.TaskGroup() as group:
                for node in ingress:
                    group.create_task(
                        node.run(
                            StartOptions(verbosity=a.node_verbosity, args=node_args(a, node.name))
                        )
                    )
            await wait_synced(ingress, nodes[0], install)
            if a.ingress_ls_priority >= 0:
                await asyncio.to_thread(
                    set_ingress_ls_priority, ingress, a.ingress_ls_priority, a.out
                )
        log.info(
            "net up: %d validators, %d ingress full nodes, global id %d",
            a.validators,
            len(ingress),
            net_id,
        )
        client = await nodes[0].toslib_client()
        opened: list[chain.PacedClient] = []

        async def connect(node, name, **kw):
            c = ToslibClient(node.liteserver_config, install.toslibjson)
            await c.init()
            paced = chain.PacedClient(c, name, **kw)
            opened.append(paced)
            return paced

        try:
            readers = [
                await connect(node, f"{node.name}/{k}")
                for node in nodes
                for k in range(a.connections_per_node)
            ]
            # Deployment senders live here; stage load is sent from worker
            # processes (bench/pqbench/sender.py), one identity per connection.
            senders = [
                await connect(
                    nodes[k % len(nodes)], f"deploy-send{k}", qps=chain.SOURCE_SEND_RATE, inflight=4
                )
                for k in range(2 * len(nodes))
            ]
            scan = await connect(nodes[-1], "scanner")
            pool = chain.ClientPool(readers, senders)
            log.info(
                "client pool: %d read connections (%.0f queries/s), %d senders (%.0f externals/s)",
                len(readers),
                pool.qps,
                len(senders),
                pool.send_rate,
            )
            config = preparation.WalletConfig(
                code["quantum"], net_id, auth_tag, hashlib.sha256(a.seed.encode()).digest(), a.sinks
            )
            async with preparation.wallet_preparer(signer, config) as preparer:
                bench = Bench(a, network, client, pool, scan, preparer)
                if a.consensus_algorithm is not None:
                    bench.scanner_node = nodes[-1].name
                targets = {"all": [*nodes, *ingress], "validators": nodes, "ingress": ingress}[
                    a.send_via
                ]
                bench.configs = [node.liteserver_config.to_json() for node in targets]
                bench.check_reuse()
                bench.check_funding()
                chain_config = await chain.config_snapshot(pool)
                if a.consensus_algorithm is not None:
                    chain_config.update(await chain.config_snapshot(pool, (8, 34, 49)))
                bench.soft_limits = chain.basechain_soft_limits(chain_config)
                await bench.deploy()
                for rate in a.rates:
                    result = await bench.stage(rate)
                    results.append(result)
                    if a.stop_on_saturation and result["saturated"] is True:
                        log.info("saturated at %g/s; skipping higher rates", rate)
                        break
            finality_capture = None
            captured_block_proofs = None
            if trace_paths:
                await asyncio.sleep(SUSTAINED_SESSION_LOG_FLUSH_SECONDS)
                session_paths = {node.name: node.session_log_path for node in nodes}
                finality_paths = trace_paths
                if finality_run_id is not None:
                    session_paths, finality_paths, finality_capture = await asyncio.to_thread(
                        freeze_workload_finality,
                        a.out,
                        finality_run_id,
                        session_paths,
                        trace_paths,
                    )
                finality = await workload_persisted_finality(
                    [stage["workload_head_evidence"] for stage in results],
                    {node.name: await node.toslib_client() for node in nodes},
                    session_paths,
                    finality_paths,
                    shared_monotonic_clock=isinstance(backend, LocalProcessBackend)
                    and local_monotonic_clock_shared([node.process_id for node in nodes]),
                    backfill_intermediate_heights=finality_run_id is not None,
                )
                for stage, sample in zip(results, finality, strict=True):
                    stage["workload_persisted_finality"] = sample
                    stage_path = a.out / f"stage-quantum-{stage['offered_rate']:g}" / "result.json"
                    stage_path.write_text(json.dumps(stage, indent=2) + "\n")
                if a.finality_proof_verifier is not None:
                    zero = network.zerostate.masterchain
                    captured_block_proofs = await asyncio.to_thread(
                        collect_workload_block_proofs,
                        results,
                        a.out,
                        a.finality_proof_verifier,
                        {
                            "kind": "zerostate",
                            "workchain": -1,
                            "shard": "8000000000000000",
                            "seqno": 0,
                            "root_hash": zero.root_hash.hex(),
                            "file_hash": zero.file_hash.hex(),
                        },
                        nodes[0].liteserver_config.to_json(),
                    )
            report = {
                "scope": (
                    "LOCAL_ENGINEERING_EVIDENCE_ONLY: one host, co-located validators; not public capacity"
                    if isinstance(backend, LocalProcessBackend)
                    else "ROUTED_ENGINEERING_EVIDENCE_ONLY: diagnostic; not public capacity"
                ),
                "release_evidence_eligible": False,
                "backend": backend.manifest(),
                "consensus_profile": a.consensus_algorithm,
                "consensus_algorithm_ids_by_seat": consensus_roster,
                "global_version": global_version,
                "workload": "self-pay Quantum wallet, ML-DSA-44 PRIMARY, one external per transfer",
                "source_commit": commit,
                **benchmark_provenance(backend, build_info),
                "validators": a.validators,
                "global_id": net_id,
                "block_limits": a.block_limits,
                "block_limit_mul": a.block_limit_mul,
                "limits_profile": (
                    (
                        "production: ConfigParams 22/23 as the canonical genesis"
                        if not a.basechain_block_bytes
                        else "production, except basechain bytes (ConfigParam 23) set to "
                        + a.basechain_block_bytes
                    )
                    if a.block_limits == "production"
                    else "dev: test-harness profile (bytes 128K/512K/1M x mul, gas 100M)"
                )
                + "; see chain_config for the exact parameters",
                "submission": {
                    "send_via": a.send_via,
                    "targets": len(bench.configs),
                    "ingress_nodes": a.ingress_nodes,
                    "ingress_ls_priority": a.ingress_ls_priority,
                    "sender_pacing_per_connection_per_s": chain.SOURCE_SEND_RATE,
                },
                "basechain_block_bytes": a.basechain_block_bytes or None,
                "shard_block_rate_ms": a.shard_block_rate_ms or None,
                "node_args": list(a.node_arg),
                "chain_config": chain_config,
                "wallets": a.wallets,
                "max_senders": a.max_senders,
                "deployed_accounts": bench.deployed_accounts,
                "deploy_seconds": round(bench.deploy_seconds, 1),
                "wall_seconds": round(time.time() - started, 1),
                "read_retries": sum(c.retries for c in opened),
                "stages": results,
            }
            if controller_clock is not None:
                if linux_monotonic_identity() != controller_clock:
                    raise RuntimeError("benchmark controller clock changed during the measurement")
                report.update(
                    run_id=a.measurement_run_id,
                    controller_clock=controller_clock,
                    workload_schedule={
                        "warmup_duration_seconds": a.warmup,
                        "measurement_duration_seconds": a.duration - a.warmup,
                        "drain_duration_seconds": a.drain,
                    },
                )
            if finality_capture is not None:
                report["finality_capture"] = finality_capture
                report["run_id"] = finality_run_id
            if captured_block_proofs is not None:
                report["captured_block_proofs"] = captured_block_proofs
            report_bytes = (json.dumps(report, indent=2) + "\n").encode()
            (a.out / "results.json").write_bytes(report_bytes)
            if a.measurement_run_id is not None:
                await asyncio.to_thread(
                    archive_workload_resources, a.out, nodes, a.measurement_run_id, report_bytes
                )
            print(
                json.dumps(
                    {
                        "stages": [
                            {
                                k: s[k]
                                for k in (
                                    "offered_rate",
                                    "steady_transfer_tps",
                                    "executed_fraction",
                                    "scanner_lag",
                                    "valid",
                                    "saturated",
                                )
                            }
                            for s in results
                        ]
                    },
                    indent=2,
                )
            )
            if a.keep_running:
                log.info("bench done; net stays up (Ctrl-C to stop)")
                await asyncio.Event().wait()
        finally:
            sender.terminate_active()
            for c in opened:
                await c.client.aclose()
    return 0


if __name__ == "__main__":
    args = parse_args()
    try:
        sys.exit(asyncio.run(main(args)))
    except KeyboardInterrupt:
        sender.terminate_active()
        raise
