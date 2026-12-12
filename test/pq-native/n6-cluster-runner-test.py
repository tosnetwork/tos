#!/usr/bin/env python3
"""Fast contract gate for the N6.3 orchestrator and backend format."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import re
import runpy
import sys
import tempfile
import time
from contextlib import redirect_stderr
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "test/tostester/src"))

from tostester.n6_clock import (  # noqa: E402
    ClockInterval,
    ClockProbe,
    bound_controller_time,
    bound_elapsed,
    bound_host_time,
)
from tostester.n6_cluster import (  # noqa: E402
    ObservedBlock,
    SustainedObservationConfig,
    _is_lite_transport_error,
    _masterchain_heights,
    _persisted_finality_sample,
    _require_structured_finalization,
    _resource_monitor,
    _simplex_session_log_paths,
    _structured_masterchain_timing,
    _sustained_timing_split,
    _wait_all_heights,
    analyze_consensus_milestones,
    analyze_live_finality,
    analyze_simplex_skip_runs,
    block_id_text,
    load_latency_profile,
    local_monotonic_clock_shared,
    observe_sustained_consensus,
    require_agreed_masterchain_block,
    run_cluster,
    summarize_sustained_observation,
    validate_latency_backend,
    validate_lite_transport_source,
    validate_node_isolation,
    workload_persisted_finality,
    workload_steady_masterchain_blocks,
)
from tostester.n6_finality_capture import (  # noqa: E402
    bound_candidate_carriers,
    bound_workload_finality,
    collect_workload_block_proofs,
    evaluate_finalized_height_stall,
    evaluate_workload_finality,
    verify_candidate_carriers,
    verify_workload_block_proofs,
)
from tostester.n6_host_resource_limits import approved_finality_limit  # noqa: E402
from tostester.process_backend import LocalProcessBackend, RemoteCommandBackend  # noqa: E402


class ToslibError(Exception):
    __module__ = "toslib.toslibjson"

    def __init__(self, result):
        super().__init__()
        self.result = result

    @property
    def code(self):
        return self.result.code

    def __str__(self):
        return self.result.message


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def check_threshold_proposal_source_binding() -> None:
    checker = ROOT / "scripts/check-n6-threshold-proposal.py"
    old_suite = "block::pq::pq_block_finality_broadcast_max_bytes"
    new_suite = "block::pq::pq_block_finality_broadcast_mldsa87_max_bytes"
    active_binding = f"pending_finality_sender_per_block_budget_bytes =\n    {new_suite};"
    read_text = Path.read_text
    comments = (
        f"/* {active_binding} */",
        "\n".join(f"// {line}" for line in active_binding.splitlines()),
    )
    for comment in comments:

        def read_with_old_binding(path: Path, *args, **kwargs) -> str:
            source = read_text(path, *args, **kwargs)
            if path.name != "finality-cache-policy.h":
                return source
            require(
                active_binding in source, "capacity source fixture lost its active 87 assignment"
            )
            return source.replace(
                active_binding, active_binding.replace(new_suite, old_suite) + "\n" + comment, 1
            )

        stderr = io.StringIO()
        with (
            redirect_stderr(stderr),
            patch.object(sys, "argv", [str(checker), str(ROOT)]),
            patch.object(Path, "read_text", read_with_old_binding),
        ):
            try:
                runpy.run_path(str(checker))
            except SystemExit as error:
                require(
                    error.code == 1
                    and "pending-finality resource derivation source changed" in stderr.getvalue(),
                    "capacity guard failed without rejecting the changed cache assignment",
                )
            else:
                raise AssertionError("a commented 87 charge hid the live 44 charge from the guard")


def event(node: str, trace: str, stage: str, monotonic: int, wall: int, size: int | None = None):
    result = {
        "kind": "trace",
        "node_id": node,
        "trace_id": trace,
        "stage": stage,
        "monotonic_ns": monotonic,
        "wall_unix_ns": wall,
    }
    if size is not None:
        result["exact_bytes"] = size
    return result


async def check_backends(directory: Path) -> None:
    local = LocalProcessBackend()
    process = await local.spawn(
        "node-1", "/bin/sh", ["-c", "printf local"], directory, os.environ, capture_stdout=True
    )
    stdout, _ = await process.communicate()
    require(
        process.returncode == 0 and stdout == b"local",
        "local process backend did not execute the requested command",
    )
    remote = RemoteCommandBackend({"node-1": [sys.executable, "-m", "tostester.remote_process"]})
    process = await remote.spawn(
        "node-1", "/bin/sh", ["-c", "printf remote"], directory, os.environ, capture_stdout=True
    )
    stdout, _ = await process.communicate()
    require(
        process.returncode == 0 and stdout == b"remote",
        "remote-command backend did not execute the requested command",
    )
    with patch.dict(
        os.environ, {"TOS_N6_REMOTE_FIXTURE": "host", "TOS_N6_EXPLICIT_FIXTURE": "original"}
    ):
        for resource_monitor in (False, True):
            overrides = {"TOS_N6_EXPLICIT_FIXTURE": "override"}
            if resource_monitor:
                overrides["TOS_N6_RESOURCE_JSONL"] = str(directory / "remote-resource.jsonl")
            process = await remote.spawn(
                "node-1",
                "/bin/sh",
                ["-c", 'printf "%s:%s" "$TOS_N6_REMOTE_FIXTURE" "$TOS_N6_EXPLICIT_FIXTURE"'],
                directory,
                overrides,
                capture_stdout=True,
            )
            stdout, _ = await process.communicate()
            require(
                process.returncode == 0 and stdout == b"host:override",
                f"remote child lost host environment or explicit overrides ({resource_monitor=})",
            )
    require(
        local.manifest() == {"kind": "local-process"},
        "local process backend manifest changed",
    )
    require(
        remote.manifest()
        == {
            "kind": "remote-command",
            "nodes": ["node-1"],
            "provisioning": "external",
        },
        "remote-command backend manifest changed",
    )


async def check_remote_clock_probe() -> None:
    remote = RemoteCommandBackend({"node-1": [sys.executable, "-m", "tostester.remote_process"]})
    evidence = await remote.probe_clock("node-1", "clock-probe-ci", phase="before")
    request, response = evidence["request"], evidence["response"]
    identity_path = Path("/etc/machine-id")
    machine_id = identity_path.read_bytes().strip().lower() if identity_path.exists() else b""
    expected_identity = (
        hashlib.sha256(machine_id).hexdigest()
        if re.fullmatch(rb"[0-9a-f]{32}", machine_id) and machine_id != b"0" * 32
        else None
    )
    require(
        response.get("machine_identity_sha256") == expected_identity
        and "machine_id" not in response,
        "remote clock probe did not retain the machine identity digest",
    )
    if expected_identity is not None:
        require(
            sorted(int(cpu) for cpu in response["cpu_evidence"]["affinity_topology"])
            == sorted(os.sched_getaffinity(0)),
            "remote clock probe did not retain the live Linux CPU topology",
        )
    require(
        response["run_id"] == request["run_id"] == "clock-probe-ci"
        and response["node_name"] == request["node_name"] == "node-1"
        and response["nonce"] == request["nonce"]
        and response["phase"] == request["phase"] == "before",
        "remote clock probe lost its request identity",
    )
    clock = Path("/proc/self/ns/time").stat()
    require(
        response["clock"]
        == evidence["controller_clock"]
        == {
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "time_namespace_device": clock.st_dev,
            "time_namespace_inode": clock.st_ino,
        },
        "remote clock probe did not retain the actual clock domain",
    )
    require(
        evidence["controller_sent_ns"]
        <= response["received_ns"]
        <= response["sent_ns"]
        <= evidence["controller_received_ns"],
        "local protocol control is outside the enclosing controller timestamps",
    )
    event = time.monotonic_ns()
    after = await remote.probe_clock("node-1", "clock-probe-ci", phase="after")
    require(request["nonce"] != after["request"]["nonce"], "clock probe requests repeated a nonce")
    clock_id = json.dumps(response["clock"], sort_keys=True)

    def probe(row: dict) -> ClockProbe:
        return ClockProbe(
            json.dumps(row["controller_clock"], sort_keys=True),
            json.dumps(row["response"]["clock"], sort_keys=True),
            row["controller_sent_ns"],
            row["response"]["received_ns"],
            row["response"]["sent_ns"],
            row["controller_received_ns"],
        )

    bounded = bound_controller_time(
        event, clock_id, probe(evidence), probe(after), max_rate_error_ppm=0
    )
    require(
        bounded.earliest_ns <= event <= bounded.latest_ns, "probe pair excluded an actual event"
    )


async def check_remote_clock_probe_refusals() -> None:
    clock = {
        "boot_id": "clock-probe-fixture",
        "time_namespace_device": 1,
        "time_namespace_inode": 2,
    }
    responder = (
        "import base64,json,sys; "
        "response=json.loads(base64.urlsafe_b64decode(sys.argv[-1])); "
        "response.update(clock=json.loads(sys.argv[1]), received_ns=5, sent_ns=6); "
        "response.update(json.loads(sys.argv[2])); print(json.dumps(response))"
    )
    for alteration, error_text in (
        ({"nonce": "stale"}, "does not match its request"),
        ({"run_id": "other-run"}, "does not match its request"),
        ({"phase": "after"}, "does not match its request"),
        ({"sent_ns": 4}, "invalid remote clock identity or timestamps"),
        ({"clock": {"boot_id": "other-boot"}}, "invalid remote clock identity or timestamps"),
    ):
        remote = RemoteCommandBackend(
            {"node-1": [sys.executable, "-c", responder, json.dumps(clock), json.dumps(alteration)]}
        )
        with patch("tostester.process_backend.linux_monotonic_identity", return_value=clock):
            try:
                await remote.probe_clock("node-1", "clock-probe-ci", phase="before")
            except ValueError as error:
                require(error_text in str(error), str(error))
            else:
                raise AssertionError(f"clock probe accepted {alteration}")


async def check_remote_resource_identity(directory: Path, *, shared_clock: bool) -> None:
    output = directory / ("qualified-resource.jsonl" if shared_clock else "live-unqualified.jsonl")
    remote = RemoteCommandBackend({"node-1": [sys.executable, "-m", "tostester.remote_process"]})
    program = (
        "from pathlib import Path; import time; "
        "Path('/proc/self/comm').write_text('validator ) qa'); "
        "Path('resource-stat.txt').write_text(Path('/proc/self/stat').read_text()); time.sleep(0.7)"
    )
    process = await remote.spawn(
        "node-1",
        sys.executable,
        ["-c", program],
        directory,
        {"TOS_N6_RESOURCE_JSONL": str(output), "TOS_N6_RESOURCE_RUN_ID": "resource-ci"},
        capture_stdout=True,
    )
    _, stderr = await process.communicate()
    require(process.returncode == 0, f"remote resource fixture failed: {stderr!r}")
    records = [json.loads(line) for line in output.read_text().splitlines()]
    require(len(records) >= 2, "remote sampler did not record the live process twice")
    identity = records[0].get("process")
    stat = (directory / "resource-stat.txt").read_text().rpartition(") ")[2].split()
    expected_start_ticks = int(stat[19])
    require(
        isinstance(identity, dict)
        and identity.get("node_id") == "node-1"
        and identity.get("run_id") == "resource-ci"
        and identity.get("executable_sha256")
        == hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
        and identity.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        and identity.get("start_ticks") == expected_start_ticks
        and identity.get("clock_ticks_per_second") == os.sysconf("SC_CLK_TCK")
        and identity.get("sample_clock")
        == ("shared_linux_monotonic" if shared_clock else "unqualified_linux_monotonic"),
        "remote samples are missing their run, boot, executable or process identity",
    )
    if shared_clock:
        namespace = Path("/proc/self/ns/time").stat()
        expected_namespace = namespace.st_dev, namespace.st_ino
    else:
        expected_namespace = None, None
    require(
        (identity["time_namespace_device"], identity["time_namespace_inode"]) == expected_namespace,
        "remote samples do not identify the observed clock namespace",
    )
    require(
        all(
            row.get("process") == identity
            and type(row.get("cpu_ticks")) is int
            and isinstance(row.get("status"), dict)
            and "VmRSS" in row["status"]
            and "write_bytes: " in row["io"]
            for row in records
        ),
        "remote resource samples do not use the common analyzable format",
    )


def write_resource_capture_fixture(directory: Path) -> None:
    process = {
        "node_id": "node-1",
        "run_id": "resource-ci",
        "pid": 1,
        "executable_sha256": "a" * 64,
        "boot_id": "resource-ci-fixture",
        "start_ticks": 1,
        "time_namespace_device": 1,
        "time_namespace_inode": 2,
        "clock_ticks_per_second": 100,
        "sample_clock": "shared_linux_monotonic",
    }
    samples = [
        {"process": process, "monotonic_ns": stamp, "wall_unix_ns": stamp, "cpu_ticks": tick}
        for tick, stamp in enumerate((10, 20))
    ]
    (directory / "qualified-resource.jsonl").write_text(
        "".join(json.dumps(sample) + "\n" for sample in samples)
    )


def check_resource_provenance_refusals(directory: Path) -> None:
    from tostester.n6_resources import read_resource_capture

    source = directory / "qualified-resource.jsonl"
    capture = read_resource_capture(source, "node-1", "resource-ci")
    require(capture["sample_count"] >= 2, "resource capture lost complete samples")
    for node, run in (("node-2", "resource-ci"), ("node-1", "old-run")):
        try:
            read_resource_capture(source, node, run)
        except ValueError as error:
            require("resource sample identity differs" in str(error), str(error))
        else:
            raise AssertionError("resource capture accepted another node or run")
    terminal = directory / "terminal-resource.jsonl"
    terminal.write_text('{"kind":"resource_monitor_stopped","reason":"PermissionError"}\n')
    try:
        read_resource_capture(terminal, "node-1", "resource-ci")
    except ValueError as error:
        require("has no resource samples" in str(error), str(error))
    else:
        raise AssertionError("a monitoring error was counted as a live sample")


def check_frozen_resource_capture(directory: Path) -> None:
    from tostester.n6_resources import freeze_resource_capture, verify_frozen_resource_capture

    live = directory / "live-resource.jsonl"
    source = (directory / "qualified-resource.jsonl").read_bytes()
    live.write_bytes(source + b'{"partial"')
    frozen = directory / "frozen-resource.jsonl"
    receipt = freeze_resource_capture(live, frozen, "node-1", "resource-ci")
    require(frozen.read_bytes() == source, "the frozen capture includes an incomplete live row")
    require(
        receipt["capture_sha256"] == hashlib.sha256(source).hexdigest()
        and receipt["capture_bytes"] == len(source),
        "resource receipt does not bind the exact archived bytes",
    )
    live.write_bytes(source + b'{"another": "row"}\n')
    verify_frozen_resource_capture(frozen, "node-1", "resource-ci", receipt)
    rows = source.splitlines(keepends=True)
    row = json.loads(rows[-1])
    row["wall_unix_ns"] += 1
    rows[-1] = (json.dumps(row, sort_keys=True) + "\n").encode()
    frozen.write_bytes(b"".join(rows))
    try:
        verify_frozen_resource_capture(frozen, "node-1", "resource-ci", receipt)
    except ValueError as error:
        require("capture digest differs" in str(error), str(error))
    else:
        raise AssertionError("a changed archived sample passed receipt verification")


def check_resource_window(directory: Path) -> None:
    from tostester.n6_resources import ResourceWindow, read_resource_capture

    source = directory / "qualified-resource.jsonl"
    identity = json.loads(source.read_text().splitlines()[0])["process"]
    capture = directory / "window-resource.jsonl"

    def write_capture(times: tuple[int, ...], *, boot_id: str | None = None) -> None:
        process = dict(identity)
        if boot_id is not None:
            process["boot_id"] = boot_id
        records = (
            {"process": process, "monotonic_ns": stamp, "cpu_ticks": index}
            for index, stamp in enumerate(times)
        )
        capture.write_text("".join(json.dumps(row) + "\n" for row in records))

    window = ResourceWindow(
        identity["boot_id"],
        identity["time_namespace_device"],
        identity["time_namespace_inode"],
        20,
        60,
        20,
    )

    def coverage() -> object:
        return read_resource_capture(
            capture, "node-1", "resource-ci", require_complete=True, window=window
        )["window_coverage"]

    for times, boot_id, error_text in (
        ((23, 35, 50, 60), None, "does not bracket"),
        ((5, 20, 35, 50), None, "does not bracket"),
        ((4, 16, 43, 52, 67), None, "sample gap"),
        ((7, 23, 40, 57, 66), "wrong-boot", "clock identity"),
    ):
        write_capture(times, boot_id=boot_id)
        try:
            coverage()
        except ValueError as error:
            require(error_text in str(error), str(error))
        else:
            raise AssertionError(f"resource window accepted {error_text}")

    write_capture((1, 7, 23, 40, 57, 66, 100))
    records = [json.loads(line) for line in capture.read_text().splitlines()]
    for record in records:
        record["process"].pop("sample_clock", None)
    capture.write_text("".join(json.dumps(row) + "\n" for row in records))
    try:
        coverage()
    except ValueError as error:
        require("clock identity" in str(error), str(error))
    else:
        raise AssertionError("resource window trusted a capture without sampler clock provenance")

    write_capture((1, 7, 23, 40, 57, 66, 100))
    require(
        coverage()
        == {
            "start_monotonic_ns": 20,
            "end_monotonic_ns": 60,
            "first_bracketing_sample_ns": 7,
            "last_bracketing_sample_ns": 66,
            "largest_sample_gap_ns": 17,
            "samples_in_window": 3,
        },
        "window coverage counted samples or gaps outside the nearest bracket",
    )


def check_resource_metrics(directory: Path) -> None:
    from tostester.n6_resources import ResourceWindow, read_resource_capture

    fixture = directory / "qualified-resource.jsonl"
    identity = json.loads(fixture.read_text().splitlines()[0])["process"]
    identity["clock_ticks_per_second"] = 100
    capture = directory / "metric-resource.jsonl"
    rows = [
        {
            "process": identity,
            "monotonic_ns": stamp * 1_000_000,
            "cpu_ticks": cpu,
            "status": {"VmRSS": f"{rss} kB"},
            "io": f"read_bytes: {index * 1024}\nwrite_bytes: {index * 8192}\n",
        }
        for index, (stamp, cpu, rss) in enumerate(
            (
                (100, 0, 5000),
                (200, 10, 200),
                (400, 20, 300),
                (600, 40, 210),
                (800, 50, 250),
                (900, 1000, 5000),
            )
        )
    ]
    window = ResourceWindow(
        identity["boot_id"],
        identity["time_namespace_device"],
        identity["time_namespace_inode"],
        100_000_000,
        900_000_000,
        200_000_000,
    )

    def measure() -> dict:
        capture.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return read_resource_capture(
            capture,
            "node-1",
            "resource-ci",
            require_complete=True,
            window=window,
            metrics_bounds=(200_000_000, 800_000_000),
        )["steady_process_metrics"]

    metrics = measure()
    require(
        metrics["sample_count"] == 4 and metrics["interval_count"] == 3, "wrong steady sample count"
    )
    require(
        metrics["cpu_millicores"]["p50"] == 500 and metrics["cpu_millicores"]["p99"] == 1000,
        "CPU ticks were attributed outside the steady interval",
    )
    require(metrics["rss_bytes"]["p99"] == 300 * 1024, "RSS did not use steady Linux KiB samples")
    require(
        metrics["read_bytes_delta"] == 3072 and metrics["write_bytes_delta"] == 24576,
        "I/O deltas did not use the steady endpoints",
    )
    rss = rows[3].pop("status")
    try:
        measure()
    except ValueError as error:
        require("valid VmRSS" in str(error), str(error))
    else:
        raise AssertionError("steady resource metrics accepted a sample without VmRSS")
    rows[3]["status"] = rss
    rows[3]["io"] = "read_bytes: 0\nwrite_bytes: 3\n"
    try:
        measure()
    except ValueError as error:
        require("I/O counters decreased" in str(error), str(error))
    else:
        raise AssertionError("steady resource metrics accepted a decreasing I/O counter")


def check_routed_inventory() -> None:
    commands = {"node-1": ["fixture"], "dht-0": ["fixture"]}
    addresses = {"node-1": "10.47.0.2", "dht-0": "10.47.0.3"}
    remote = RemoteCommandBackend(commands, node_ipv4=addresses)
    require(
        str(remote.ipv4_address("node-1")) == "10.47.0.2"
        and str(remote.ipv4_address("dht-0")) == "10.47.0.3",
        "routed inventory did not supply the selected node addresses",
    )
    require(remote.manifest()["node_ipv4"] == addresses, "manifest lost routed addresses")
    require(
        remote.base_environment() == {},
        "remote launch forwarded the controller environment instead of explicit overrides",
    )
    try:
        remote.ipv4_address("node-2")
    except ValueError as error:
        require(
            "no IPv4 address for node-2" in str(error), f"incorrect missing-node error: {error}"
        )
    else:
        raise AssertionError("a routed node without an inventory address fell back to loopback")
    require(
        str(LocalProcessBackend().ipv4_address("node-1")) == "127.0.0.1"
        and str(RemoteCommandBackend(commands).ipv4_address("node-1")) == "127.0.0.1",
        "existing loopback backends changed",
    )
    for invalid, reason in (
        ({"node-1": addresses["node-1"]}, "match the command nodes"),
        (addresses | {"node-2": "10.47.0.4"}, "match the command nodes"),
        (addresses | {"node-1": "127.0.0.1"}, "routable unicast IPv4"),
        (addresses | {"node-1": "224.0.0.1"}, "routable unicast IPv4"),
        (addresses | {"node-1": "0.0.0.0"}, "routable unicast IPv4"),
        (addresses | {"node-1": "0.1.2.3"}, "routable unicast IPv4"),
        (addresses | {"node-1": "169.254.3.1"}, "routable unicast IPv4"),
        (addresses | {"node-1": "255.255.255.255"}, "routable unicast IPv4"),
        (addresses | {"node-1": "2001:db8::1"}, "routable unicast IPv4"),
    ):
        try:
            RemoteCommandBackend(commands, node_ipv4=invalid)
        except ValueError as error:
            require(reason in str(error), f"incorrect rejection for {invalid}: {error}")
        else:
            raise AssertionError(f"routed inventory accepted {invalid}")

    for invalid_command in ("echo", ["echo", 1]):
        try:
            RemoteCommandBackend.from_inventory({"commands": {"node-1": invalid_command}})
        except ValueError as error:
            require("a non-empty argv array" in str(error), f"wrong malformed argv error: {error}")
        else:
            raise AssertionError(f"inventory accepted malformed node argv: {invalid_command!r}")

    try:
        RemoteCommandBackend.from_inventory({"commands": commands, "node_ipv4": None})
    except ValueError as error:
        require("node_ipv4 must be an address object" in str(error), f"wrong null error: {error}")
    else:
        raise AssertionError("explicit null address mapping fell back to loopback")


class FakeBlockClient:
    def __init__(
        self,
        root_hash: bytes,
        *,
        height: int = 7,
        info_transport_failures: int | None = 0,
    ):
        self.root_hash = root_hash
        self.height = height
        self.info_transport_failures = info_transport_failures
        self.info_calls = 0
        self.lookup_calls = 0

    def _transport_failure(self):
        return ToslibError(
            SimpleNamespace(
                code=500,
                message="LITE_SERVER_NETWORKtimeout for adnl query query",
            )
        )

    async def get_masterchain_info(self):
        self.info_calls += 1
        if self.info_transport_failures is None:
            raise self._transport_failure()
        if self.info_transport_failures > 0:
            self.info_transport_failures -= 1
            raise self._transport_failure()
        return SimpleNamespace(last=SimpleNamespace(seqno=self.height))

    async def lookup_block(self, *, workchain: int, shard: int, seqno: int):
        self.lookup_calls += 1
        return SimpleNamespace(
            workchain=workchain,
            shard=shard,
            seqno=seqno,
            root_hash=self.root_hash,
            file_hash=bytes([seqno]) * 32,
        )


class ScriptedBlockClient(FakeBlockClient):
    def __init__(self, root_hash: bytes, height_outcomes: list[int | None]):
        super().__init__(root_hash)
        self.height_outcomes = iter(height_outcomes)

    async def get_masterchain_info(self):
        self.info_calls += 1
        outcome = next(self.height_outcomes)
        if outcome is None:
            raise self._transport_failure()
        return SimpleNamespace(last=SimpleNamespace(seqno=outcome))


class FakeNode:
    def __init__(self, name: str, client: FakeBlockClient):
        self.name = name
        self.client = client

    async def toslib_client(self):
        return self.client


async def check_sustained_agreement() -> None:
    canonical = bytes.fromhex("11" * 32)
    clients = {name: FakeBlockClient(canonical) for name in ("node-a", "node-b", "node-c")}
    block_id = await require_agreed_masterchain_block(clients, 7)
    require(",7):" in block_id, "agreed block id does not identify the requested height")

    class ServerTimeoutClient(FakeBlockClient):
        async def lookup_block(self, *, workchain: int, shard: int, seqno: int):
            if not self.lookup_calls:
                self.lookup_calls += 1
                raise ToslibError(SimpleNamespace(code=500, message="LITE_SERVER_UNKNOWN: timeout"))
            return await super().lookup_block(workchain=workchain, shard=shard, seqno=seqno)

    timeout_client = ServerTimeoutClient(canonical)
    retry_counts: dict[str, dict[str, int]] = {}
    recovered = await require_agreed_masterchain_block(
        {"flaky-node": timeout_client, "healthy-node": clients["node-a"]},
        7,
        transport_retry_counts=retry_counts,
        transport_retry_budget_seconds=1.0,
        transport_retry_delay_seconds=0,
    )
    require(
        recovered == block_id and timeout_client.lookup_calls == 2, "server timeout did not retry"
    )
    require(retry_counts == {"flaky-node": {"lookup_block": 1}}, "uncounted server timeout")

    clients["node-c"] = FakeBlockClient(bytes.fromhex("22" * 32))
    calls_before_disagreement = {name: client.lookup_calls for name, client in clients.items()}
    try:
        await require_agreed_masterchain_block(clients, 7)
    except RuntimeError as error:
        require(
            "block-id disagreement at height 7" in str(error),
            "block disagreement refusal does not name its height",
        )
        require(
            "node-a=" in str(error) and "node-c=" in str(error),
            "block disagreement refusal does not name the conflicting nodes",
        )
    else:
        raise AssertionError("nodes on different masterchain blocks were reported as agreeing")
    require(
        all(
            client.lookup_calls == calls_before_disagreement[name] + 1
            for name, client in clients.items()
        ),
        "block-id disagreement was retried instead of failing immediately",
    )


async def check_sustained_transport_retry() -> None:
    flaky = FakeBlockClient(bytes.fromhex("11" * 32), info_transport_failures=1)
    healthy = FakeBlockClient(bytes.fromhex("11" * 32))
    retry_counts: dict[str, dict[str, int]] = {}
    heights = await _masterchain_heights(
        {"flaky-node": flaky, "healthy-node": healthy},
        transport_retry_counts=retry_counts,
        transport_retry_budget_seconds=1.0,
        transport_retry_delay_seconds=0,
    )
    require(
        heights == {"flaky-node": 7, "healthy-node": 7} and flaky.info_calls == 2,
        "one transport timeout did not recover inside the retry budget",
    )
    require(
        retry_counts == {"flaky-node": {"get_masterchain_info": 1}},
        "recovered transport timeout was not counted by node and operation",
    )

    wrong_code = ToslibError(
        SimpleNamespace(code=400, message="LITE_SERVER_NETWORKtimeout for adnl query query")
    )
    require(
        not _is_lite_transport_error(wrong_code),
        "lite transport classifier ignored the production status code",
    )

    silent = FakeBlockClient(bytes.fromhex("11" * 32), info_transport_failures=None)
    try:
        await _masterchain_heights(
            {"silent-node": silent},
            transport_retry_budget_seconds=0,
            transport_retry_delay_seconds=0,
        )
    except TimeoutError as error:
        require("silent-node" in str(error), "transport exhaustion did not name the silent node")
        require(
            "transport retry budget" in str(error),
            "transport exhaustion was not classified as a transport failure",
        )
    else:
        raise AssertionError("persistent lite transport failure was accepted")

    class InvalidReplyClient:
        def __init__(self):
            self.calls = 0

        async def get_masterchain_info(self):
            self.calls += 1
            raise ValueError("invalid lite reply")

    invalid = InvalidReplyClient()
    try:
        await _masterchain_heights(
            {"invalid-node": invalid},
            transport_retry_budget_seconds=1.0,
            transport_retry_delay_seconds=0,
        )
    except ValueError as error:
        require(str(error) == "invalid lite reply", "non-transport error identity changed")
        require(invalid.calls == 1, "non-transport error was retried")
    else:
        raise AssertionError("non-transport lite error was accepted")


async def check_startup_transport_retry() -> None:
    client = FakeBlockClient(bytes.fromhex("11" * 32), info_transport_failures=1)
    retry_counts = {"startup-node": {"get_masterchain_info": 0}}
    heights = await _wait_all_heights(
        [FakeNode("startup-node", client)],
        minimum=7,
        timeout=1.0,
        transport_retry_counts=retry_counts,
        transport_retry_budget_seconds=1.0,
        transport_retry_delay_seconds=0,
    )
    require(heights == [7], "startup height wait did not recover from a transport timeout")
    require(
        retry_counts == {"startup-node": {"get_masterchain_info": 1}},
        "startup height wait did not expose its transport retry",
    )


async def check_resource_monitor_terminal_record(directory: Path) -> None:
    output = directory / "resource-monitor.jsonl"
    node = SimpleNamespace(name="node-a", process_id=12345)
    with patch.object(Path, "read_text", side_effect=PermissionError("proc io denied")):
        await _resource_monitor(node, output, asyncio.Event())
    records = [json.loads(line) for line in output.read_text().splitlines()]
    require(
        len(records) == 1,
        "resource monitor did not write exactly one terminal record",
    )
    require(
        records[0]["kind"] == "resource_monitor_stopped"
        and records[0]["reason"] == "PermissionError"
        and records[0]["detail"] == "proc io denied"
        and isinstance(records[0]["monotonic_ns"], int)
        and isinstance(records[0]["wall_unix_ns"], int),
        "resource monitor did not record why proc sampling stopped",
    )


async def check_resource_monitor_without_time_namespace(directory: Path) -> None:
    from tostester.n6_resources import (
        ResourceSampler,
        ResourceWindow,
        freeze_resource_capture,
        read_resource_capture,
    )

    output = directory / "unqualified-resource.jsonl"
    frozen = directory / "frozen-unqualified-resource.jsonl"
    node = SimpleNamespace(name="node-a", process_id=os.getpid())
    stop = asyncio.Event()
    original_stat = Path.stat
    original_sample = ResourceSampler.sample
    samples = 0

    def stat(path: Path, *args: object, **kwargs: object) -> os.stat_result:
        if path in {Path("/proc/self/ns/time"), Path(f"/proc/{node.process_id}/ns/time")}:
            raise FileNotFoundError(str(path))
        return original_stat(path, *args, **kwargs)

    def sample(sampler: ResourceSampler) -> dict[str, object]:
        nonlocal samples
        row = original_sample(sampler)
        samples += 1
        if samples == 2:
            stop.set()
        return row

    with patch.object(Path, "stat", stat), patch.object(ResourceSampler, "sample", sample):
        await asyncio.wait_for(_resource_monitor(node, output, stop, "diagnostic"), timeout=5)

    capture = freeze_resource_capture(output, frozen, node.name, "diagnostic")
    identity = capture["process"]
    require(capture["sample_count"] >= 2 and capture["terminal_error"] is None, str(capture))
    require(identity["sample_clock"] == "unqualified_linux_monotonic", str(identity))
    require(
        identity["time_namespace_device"] is None and identity["time_namespace_inode"] is None,
        str(identity),
    )
    times = [json.loads(line)["monotonic_ns"] for line in frozen.read_text().splitlines()]
    window = ResourceWindow(identity["boot_id"], 1, 2, times[0], times[-1], times[-1] - times[0])
    try:
        read_resource_capture(frozen, node.name, "diagnostic", window=window)
    except ValueError as error:
        require("resource clock identity differs" in str(error), str(error))
    else:
        raise AssertionError("admitted unqualified diagnostics to a calibrated resource window")


async def check_observer_retry_window_composition() -> None:
    config = SustainedObservationConfig(
        blocks=2,
        seconds=None,
        target_block_rate_ms=400,
        slow_interval_factor=3.0,
    )

    async def observe(outcomes: list[int | None]):
        client = ScriptedBlockClient(bytes.fromhex("11" * 32), outcomes)
        return await observe_sustained_consensus(
            [FakeNode("observer-node", client)], config, "zerostate-block-id"
        )

    pre_window = await observe([None, 5, 6, 7])
    require(
        pre_window["lite_transport_retries"]["total"] == 1,
        "pre-window observer retry was not retained in the total",
    )
    require(
        not pre_window["observation_interval_distribution_ms"][
            "includes_catch_up_after_transport_retry"
        ],
        "pre-window observer retry leaked into the interval catch-up flag",
    )

    in_window = await observe([5, None, 6, 7])
    require(
        in_window["lite_transport_retries"]["total"] == 1,
        "in-window observer retry was not retained in the total",
    )
    require(
        in_window["observation_interval_distribution_ms"][
            "includes_catch_up_after_transport_retry"
        ],
        "in-window observer retry did not set the interval catch-up flag",
    )


def check_sustained_summary() -> None:
    config = SustainedObservationConfig(
        blocks=2,
        seconds=None,
        target_block_rate_ms=400,
        slow_interval_factor=3.0,
    )
    summary = summarize_sustained_observation(
        config=config,
        start_height=5,
        observed=[
            ObservedBlock(5, "block-5", 0),
            ObservedBlock(6, "block-6", 400_000_000),
            ObservedBlock(7, "block-7", 1_700_000_000),
        ],
        per_node_final_height={"node-a": 7, "node-b": 8},
        checked_from_height=0,
        agreed_block_ids={5: "block-5", 6: "block-6", 7: "block-7"},
        transport_retry_counts={
            "node-a": {"get_masterchain_info": 1, "lookup_block": 2},
            "node-b": {"get_masterchain_info": 0, "lookup_block": 0},
        },
    )
    require(summary["masterchain_blocks_produced"] == 2, "produced block count changed")
    require(
        summary["per_node_final_height"] == {"node-a": 7, "node-b": 8},
        "per-node final heights were not retained",
    )
    require(
        summary["lite_transport_retries"]
        == {
            "total": 3,
            "per_node_operation": {
                "node-a": {"get_masterchain_info": 1, "lookup_block": 2},
                "node-b": {"get_masterchain_info": 0, "lookup_block": 0},
            },
        },
        "lite transport retries were not retained by node and operation",
    )
    require(
        summary["agreement"]["same_block_per_height"] is True,
        "same-block-per-height agreement was not recorded",
    )
    require(
        summary["agreement"]["checked_through_height"] == 7,
        "agreement range does not reach the final observed height",
    )
    require(
        summary["observation_interval_distribution_ms"]
        == {
            "count": 2,
            "minimum": 400.0,
            "p50": 400.0,
            "p95": 1300.0,
            "maximum": 1300.0,
            "transport_retries_during_observation": 3,
            "includes_catch_up_after_transport_retry": True,
        },
        "sustained observation interval distribution changed",
    )
    require(
        summary["slow_observation_intervals"]
        == [{"from_height": 6, "to_height": 7, "observation_interval_ms": 1300.0}],
        "slow observation interval was not retained individually",
    )
    require(
        summary["release_evidence_eligible"] is False,
        "co-located sustained observation became release eligible",
    )
    pre_window_retry_summary = summarize_sustained_observation(
        config=config,
        start_height=5,
        observed=[
            ObservedBlock(5, "block-5", 0),
            ObservedBlock(6, "block-6", 400_000_000),
            ObservedBlock(7, "block-7", 800_000_000),
        ],
        per_node_final_height={"node-a": 7},
        checked_from_height=0,
        transport_retry_counts={"node-a": {"get_masterchain_info": 3}},
        interval_retry_baseline=3,
    )
    require(
        pre_window_retry_summary["lite_transport_retries"]["total"] == 3
        and not pre_window_retry_summary["observation_interval_distribution_ms"][
            "includes_catch_up_after_transport_retry"
        ],
        "a pre-window retry incorrectly marked the interval distribution as catch-up",
    )


def check_simplex_skip_run_correlation(directory: Path) -> None:
    session_id = "simplex-masterchain-session"
    candidates = ((10, 100), (11, 113), (12, 114), (13, 120))
    validator_names = ["node-a", "node-b", "node-c", "node-d"]
    selected_logs = _simplex_session_log_paths(
        [
            *[
                SimpleNamespace(name=name, session_log_path=directory / f"{name}-session.jsonl")
                for name in validator_names
            ],
            SimpleNamespace(name="observer", session_log_path=directory / "missing-observer-log"),
        ],
        validator_names,
    )
    require(
        set(selected_logs) == set(validator_names) and "observer" not in selected_logs,
        "non-validating verifier was incorrectly required to have a Simplex session log",
    )
    node_skip_slots = {
        "node-a": list(range(101, 113)) + list(range(115, 120)),
        "node-b": list(range(101, 111)) + list(range(115, 119)),
        "node-c": list(range(103, 111)) + list(range(116, 119)),
        "node-d": list(range(105, 111)) + [117],
        "observer": [],
    }

    def candidate_id(slot: int) -> dict[str, object]:
        return {"@type": "consensus.candidateId", "slot": slot, "hash": f"hash-{slot}"}

    def timestamped(event_value: dict[str, object]) -> dict[str, object]:
        return {"@type": "consensus.stats.timestampedEvent", "ts": 1.0, "event": event_value}

    logs: dict[str, Path] = {}
    for index, node_name in enumerate([*validator_names, "observer"]):
        events = [
            timestamped(
                {
                    "@type": "consensus.stats.id",
                    "workchain": -1,
                    "idx": index if node_name != "observer" else -1,
                    "total_validators": 4,
                    "slots_per_leader_window": 4,
                }
            )
        ]
        for height, slot in candidates:
            events.extend(
                (
                    timestamped(
                        {
                            "@type": "consensus.stats.candidateReceived",
                            "id": candidate_id(slot),
                            "block": {
                                "@type": "consensus.stats.block",
                                "id": {"workchain": -1, "seqno": height},
                            },
                        }
                    ),
                    timestamped(
                        {"@type": "consensus.stats.blockAccepted", "id": candidate_id(slot)}
                    ),
                )
            )
        events.extend(
            timestamped(
                {
                    "@type": "consensus.simplex.stats.voted",
                    "vote": {"@type": "consensus.simplex.skipVote", "slot": slot},
                }
            )
            for slot in node_skip_slots[node_name]
        )
        if node_name == "node-a":
            events.extend(
                timestamped(
                    {
                        "@type": "consensus.simplex.stats.certObserved",
                        "vote": {"@type": "consensus.simplex.skipVote", "slot": slot},
                    }
                )
                for slot in [*range(101, 113), *range(115, 120)]
            )
        path = directory / f"{node_name}-session.jsonl"
        path.write_text(
            json.dumps({"@type": "consensus.stats.events", "id": session_id, "events": events})
            + "\n",
            encoding="utf-8",
        )
        logs[node_name] = path

    observed = [
        ObservedBlock(10, "block-10", 0),
        ObservedBlock(11, "block-11", 1_300_000_000),
        ObservedBlock(12, "block-12", 2_600_000_000),
        ObservedBlock(13, "block-13", 3_000_000_000),
    ]
    intervals = [
        {
            "from_height": previous.height,
            "to_height": current.height,
            "observation_interval_ms": (
                current.observed_monotonic_ns - previous.observed_monotonic_ns
            )
            / 1_000_000,
        }
        for previous, current in zip(observed, observed[1:], strict=False)
    ]
    partial = directory / "pending-skip-session.jsonl"
    partial.write_bytes(logs["node-b"].read_bytes() + b'{"@type":')
    evidence = analyze_simplex_skip_runs({**logs, "node-b": partial}, intervals, validator_names)
    require(evidence["run_count"] == 2, "observed SkipCerts were not grouped into two runs")
    require(
        [run["length"] for run in evidence["runs"]] == [12, 5],
        "skip-run lengths did not retain every distinct skipped slot",
    )
    require(
        evidence["skip_votes_per_node"]
        == {"node-a": 17, "node-b": 14, "node-c": 11, "node-d": 7, "observer": 0},
        "per-node skip-vote spread was averaged or lost",
    )
    require(
        [item["slot"] for item in evidence["skip_slots_per_node"]["node-b"]]
        == [*range(101, 111), *range(115, 119)]
        and evidence["skip_slots_per_node"]["observer"] == [],
        "per-node skipped slots were replaced by a committee aggregate",
    )
    require(
        evidence["runs"][0]["leaders"][0]
        == {"slot": 101, "leader_index": 1, "leader_node": "node-b"}
        and evidence["runs"][0]["leaders"][-1]
        == {"slot": 112, "leader_index": 0, "leader_node": "node-a"},
        "skip slots were not attributed to the production leader schedule",
    )
    summary = summarize_sustained_observation(
        config=SustainedObservationConfig(
            blocks=3,
            seconds=None,
            target_block_rate_ms=400,
            slow_interval_factor=3.0,
        ),
        start_height=10,
        observed=observed,
        per_node_final_height={name: 13 for name in logs},
        checked_from_height=0,
        simplex_skip_evidence=evidence,
    )
    slow = summary["slow_observation_intervals"]
    require(
        [(item["from_height"], item["coincides_with_skip_run"]) for item in slow]
        == [(10, True), (11, False)],
        "slow intervals were not independently correlated with committee-wide skip runs",
    )
    require(
        summary["observation_intervals"][2]["coincides_with_skip_run"] is True
        and summary["observation_intervals"][2]["observation_interval_ms"] == 400.0,
        "a skip run without a flagged slow interval was not retained",
    )

    # Voted is published before PersistOwnVoteIntent, signing and signed-vote
    # persistence. Any of those can fail, leaving an attempted vote but no
    # signed/broadcast skip and therefore no SkipCert. It must not make a run.
    attempted_only_logs: dict[str, Path] = {}
    for node_name, path in logs.items():
        batches = [json.loads(line) for line in path.read_text().splitlines()]
        for batch in batches:
            batch["events"] = [
                item
                for item in batch["events"]
                if item.get("event", {}).get("@type") != "consensus.simplex.stats.certObserved"
            ]
        attempted_path = directory / f"attempted-only-{node_name}-session.jsonl"
        attempted_path.write_text(json.dumps(batches[0]) + "\n", encoding="utf-8")
        attempted_only_logs[node_name] = attempted_path
    attempted_only = analyze_simplex_skip_runs(attempted_only_logs, intervals, validator_names)
    require(
        attempted_only["analysis_available"] is False
        and attempted_only["run_count"] is None
        and attempted_only["skip_votes_per_node"]["node-a"] == 17
        and all(
            item["coincides_with_skip_run"] is None
            for item in attempted_only["interval_correlations"]
        ),
        "a Voted(skipVote) attempt without a SkipCert was claimed as a skip run",
    )

    blind_logs: dict[str, Path] = {}
    for node_name, path in logs.items():
        batches = [json.loads(line) for line in path.read_text().splitlines()]
        for batch in batches:
            batch["events"] = [
                timestamped_event
                for timestamped_event in batch["events"]
                if timestamped_event.get("event", {}).get("vote", {}).get("@type")
                != "consensus.simplex.skipVote"
            ]
        blind_path = directory / f"blind-{node_name}-session.jsonl"
        blind_path.write_text(
            "\n".join(json.dumps(batch) for batch in batches) + "\n", encoding="utf-8"
        )
        blind_logs[node_name] = blind_path
    unavailable = analyze_simplex_skip_runs(blind_logs, intervals, validator_names)
    require(
        unavailable["analysis_available"] is False
        and unavailable["run_count"] is None
        and unavailable["skip_votes_per_node"]["node-a"] == 0,
        "a skip-blind structured channel reported a measured zero",
    )
    require(
        "consensus.simplex.stats.certObserved(skipVote)" in unavailable["reason"]
        and "attempted votes cannot establish a certified skip run" in unavailable["reason"]
        and all(
            item["coincides_with_skip_run"] is None for item in unavailable["interval_correlations"]
        ),
        "skip telemetry blind spot did not name its missing event types",
    )


async def check_initial_manifest_chain_identity(root: Path) -> None:
    class BeforeStartup(Exception):
        pass

    configured_networks = []

    class UnstartedNetwork:
        def __init__(self, *args, **kwargs):
            self.config = SimpleNamespace(global_version=16, global_id=3, pq_consensus_suites=None)
            configured_networks.append(self.config)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *unused):
            return None

        def create_dht_node(self):
            raise BeforeStartup

    backend = LocalProcessBackend()
    install = SimpleNamespace(source_dir=ROOT)
    network_module = SimpleNamespace(Network=UnstartedNetwork, StartOptions=object)
    choices = (
        (None, None, 16, 3, None, None),
        (1, None, 17, -87101, None, 0x01),
        (5, None, 17, -87105, None, 0x04),
        (6, None, 17, -87106, None, 0x02),
        (None, (1, 5, 6), 17, -87127, [1, 5, 6] * 7, 0x07),
        (None, (1, 5, 6), 17, -87127, [1, 5, 6] * 7, 0x07),
    )
    mixed_manifests = []
    with patch.dict(sys.modules, {"tostester.network": network_module}):
        for index, (algorithm, mix, version, global_id, roster, policy_mask) in enumerate(choices):
            archive = root / f"initial-chain-identity-{index}"
            try:
                await run_cluster(
                    install,
                    archive,
                    backend,
                    21,
                    29400,
                    False,
                    consensus_algorithm=algorithm,
                    consensus_suite_mix=mix,
                )
            except BeforeStartup:
                pass
            else:
                raise AssertionError("initial manifest test reached a live collector run")
            manifest = json.loads((archive / "manifest.json").read_bytes())
            require(
                manifest.get("global_version") == version
                and manifest.get("global_id") == global_id,
                "initial isolation manifest did not archive the configured chain identity",
            )
            require(
                manifest.get("consensus_algorithm_id") == algorithm
                and manifest.get("consensus_algorithm_ids_by_seat") == roster,
                "initial isolation manifest did not retain the explicit suite choice",
            )
            require(
                configured_networks[-1].pq_consensus_suites == policy_mask,
                "initial isolation collector conflated a suite ID with its CP49 admission bit",
            )
            require(
                manifest.get("release_evidence_eligible") is False
                and not (archive / "result.json").exists(),
                "initial isolation manifest claimed a completed or release-eligible run",
            )
            if mix:
                mixed_manifests.append(manifest)
    left, right = mixed_manifests
    require(left.pop("run_id") != right.pop("run_id"), "isolation run IDs were reused")
    require(left == right, "isolation producer changed configuration between identical repetitions")


def check_latency_profile_binding() -> None:
    launch = load_latency_profile(ROOT / "test/pq-native/n6-scale-profiles/launch-default.json")
    for manifest in (
        LocalProcessBackend().manifest(),
        {"kind": "remote-command"},
    ):
        try:
            validate_latency_backend(launch, manifest)
        except ValueError as error:
            if "declares the applied network profile" not in str(error):
                raise AssertionError(
                    f"unbound launch latency profile reported the wrong refusal: {error}"
                ) from error
        else:
            raise AssertionError(
                f"backend without an applied network profile was accepted: {manifest}"
            )
    validate_latency_backend(
        launch,
        {"kind": "remote-command", "network_profile": "launch-default"},
    )


def check_persisted_finality_sample(directory: Path) -> None:
    candidate_ids = {height: bytes([height]) * 32 for height in range(30, 38) if height != 35}
    ids = {height: raw.hex() for height, raw in candidate_ids.items()}
    consensus = {
        height: {
            "candidate_hash": base64.b64encode(raw).decode(),
            "block_id": f"agreed-block-{height}" if height != 36 else "wrong-file-hash",
            "session_id": "diagnostic-session",
            "candidate_slot": height,
            "candidate_digest_ambiguous": False,
            "candidate_collators": ["proposer"],
        }
        for height, raw in candidate_ids.items()
    }
    observed = [
        ObservedBlock(height, f"agreed-block-{height}", height * 1_000_000)
        for height in range(30, 38)
    ]
    paths = {node: directory / f"{node}-persisted.jsonl" for node in ("proposer", "peer", "absent")}

    def write(node, rows):
        paths[node].write_text("\n".join(json.dumps(row) for row in rows) + "\n")

    write(
        "proposer",
        [
            event("proposer", ids[30], "candidate_generated", 20_000_000, 900_000_000),
            event(
                "proposer", ids[30], "finalization_certificate_observed", 25_000_000, 910_000_000
            ),
            event("proposer", ids[30], "finalized_marker_written", 32_000_000, 500_000_000),
            event("proposer", ids[31], "candidate_generated", 40_000_000, 910_000_000),
            event("proposer", ids[32], "finalized_marker_written", 50_000_000, 940_000_000),
            event("proposer", ids[33], "candidate_generated", 60_000_000, 950_000_000),
            event("proposer", ids[33], "finalized_marker_written", 59_000_000, 950_000_000),
            event("proposer", ids[34], "candidate_generated", 70_000_000, 960_000_000),
            event("proposer", ids[34], "finalized_marker_written", 73_000_000, 961_000_000),
            event("proposer", ids[34], "finalized_marker_written", 74_000_000, 962_000_000),
            event("proposer", ids[36], "candidate_generated", 10, 10),
            event("proposer", ids[36], "finalized_marker_written", 11, 10),
            event("proposer", ids[37], "candidate_generated", 90, 95),
            event("proposer", ids[37], "finalized_marker_written", 100, 105),
        ],
    )
    write(
        "peer",
        [
            event("peer", ids[30], "finalized_marker_written", 2_000_000, 1),
            event("peer", ids[31], "finalized_marker_written", 100_000_000, 2),
            event("peer", ids[37], "candidate_generated", 1, 2),
        ],
    )
    with paths["peer"].open("a") as pending_write:
        pending_write.write('{"kind":"trace",')
    report = _persisted_finality_sample(paths, observed, consensus)
    rows = {row["height"]: row for row in report["observations"]}
    require(
        report["distribution_ms"] == {"count": 1, "p50": 12.0, "p95": 12.0, "p99": 12.0},
        "only an ordered same-process producer and marker pair is a sample",
    )
    require(
        rows[30]["block_id"] == "agreed-block-30"
        and rows[30]["proposer_node"] == "proposer"
        and rows[30]["duration_ms"] == 12.0,
        "a proposer sample lost its exact agreed-block identity or used wall time",
    )
    require(
        {height: rows[height]["reason"] for height in range(31, 38)}
        == {
            31: "missing_proposer_marker",
            32: "missing_candidate_generation",
            33: "non_monotonic_pair",
            34: "ambiguous_proposer_marker",
            35: "missing_candidate_identity",
            36: "candidate_identity_block_mismatch",
            37: "ambiguous_candidate_generation",
        },
        "missing and ambiguous observations must be reported without cross-node pairing",
    )
    require(
        report["missing_trace_files"] == ["absent"]
        and report["release_evidence_eligible"] is False,
        "absent raw data or diagnostic release status was hidden",
    )
    require(
        rows[30]["validator_markers"]["peer"].get("reason") == "unqualified_clock_domain"
        and rows[31]["validator_markers"]["proposer"].get("reason") == "missing_marker"
        and rows[34]["validator_markers"]["proposer"].get("reason") == "ambiguous_marker"
        and rows[30]["validator_markers"]["absent"].get("reason") == "missing_trace_file"
        and report["validator_marker_coverage"]["nodes"]["peer"]["observed_markers"] == 2,
        "whole-committee evidence hid a missing or ambiguous marker or compared independent clocks",
    )
    shared = _persisted_finality_sample(paths, observed, consensus, shared_monotonic_clock=True)
    shared_rows = {row["height"]: row["validator_markers"] for row in shared["observations"]}
    require(
        shared_rows[30]["peer"]["reason"] == "non_monotonic_pair"
        and shared_rows[31]["peer"]["duration_ms"] == 60.0
        and shared["validator_marker_coverage"]["nodes"]["peer"]["distribution_ms"]["count"] == 1,
        "shared clock evidence lost a peer marker or used a negative duration",
    )
    for collators, reason in (
        ([], "missing_candidate_collator"),
        (["proposer", "peer"], "ambiguous_candidate_collator"),
        (["peer"], "candidate_collator_mismatch"),
    ):
        wrong = {30: {**consensus[30], "candidate_collators": collators}}
        only = _persisted_finality_sample(paths, observed[:1], wrong)["observations"]
        require(only[0].get("reason") == reason, f"collator attribution must refuse {reason}")

    write("peer", [event("proposer", ids[30], "candidate_generated", 1, 1)])
    try:
        _persisted_finality_sample(paths, observed, consensus)
    except ValueError as error:
        require(
            "does not match trace node peer" in str(error), f"wrong provenance rejection: {error}"
        )
    else:
        raise AssertionError("the analyzer accepted another node's records as peer timing")

    bad_timestamp = event("peer", ids[30], "finalized_marker_written", 1, 1)
    bad_timestamp["monotonic_ns"] = True
    write("peer", [bad_timestamp])
    try:
        _persisted_finality_sample(paths, observed, consensus)
    except ValueError as error:
        require(
            "invalid persisted finality timestamp" in str(error), f"wrong clock rejection: {error}"
        )
    else:
        raise AssertionError("the analyzer accepted a non-integer timing value")


def check_workload_steady_masterchain_blocks() -> None:
    def head(height: int, start: int, finish: int, tag: int = 5) -> dict[str, object]:
        return {
            "masterchain_block": f"(-1,8000000000000000,{height}):"
            f"{bytes([tag]).hex() * 32}:{bytes([tag + 1]).hex() * 32}",
            "head_source": "shard_client",
            "started_unix_ns": start,
            "observed_unix_ns": finish,
            "started_monotonic_ns": start + 1000,
            "observed_monotonic_ns": finish + 1000,
        }

    window = {
        "steady_start_unix_ns": 100,
        "send_end_unix_ns": 200,
        "steady_start_monotonic_ns": 1100,
        "send_end_monotonic_ns": 1200,
        "observations": [
            head(9, 99, 101),
            head(10, 100, 150),
            head(10, 150, 175),
            head(12, 170, 180),
            head(13, 190, 210),
            {**head(14, 160, 170), "started_monotonic_ns": 1260, "observed_monotonic_ns": 1270},
            {**head(15, 165, 175), "head_source": "advertised"},
        ],
    }
    records = workload_steady_masterchain_blocks(window)
    require(
        [(item.height, item.observed_monotonic_ns) for item in records] == [(10, 1150), (12, 1180)],
        "load-window selection must exclude boundary crossings, keep the earliest repeated head and leave gaps",
    )
    conflict = {**window, "observations": [head(10, 100, 150), head(10, 150, 175, tag=10)]}
    try:
        workload_steady_masterchain_blocks(conflict)
    except ValueError as error:
        require(
            "conflicting workload masterchain IDs" in str(error), f"wrong conflict error: {error}"
        )
    else:
        raise AssertionError("load-window selection hid conflicting block IDs at one height")

    def expected_namespace(path: Path) -> SimpleNamespace:
        return SimpleNamespace(st_dev=4, st_ino=2 if str(path).endswith("/19/ns/time") else 1)

    with patch.object(sys, "platform", "linux"), patch.object(Path, "stat", expected_namespace):
        require(local_monotonic_clock_shared([18]), "matching Linux time namespaces were refused")
        require(
            not local_monotonic_clock_shared([18, 19]),
            "a different Linux time namespace was admitted",
        )
        require(not local_monotonic_clock_shared([None]), "an unknown node process was admitted")


def check_workload_finality_capture(directory, sessions, agreed, first_candidate) -> None:
    from tostester.n6_finality_capture import freeze_workload_finality, replay_workload_finality

    traces = {}
    for node in sessions:
        path = directory / f"live-{node}-capture.jsonl"
        rows = [event(node, first_candidate.hex(), "finalized_marker_written", 200, 1)]
        if node == "node-1":
            rows.insert(0, event(node, first_candidate.hex(), "candidate_generated", 100, 1))
        path.write_text("".join(json.dumps(row) + "\n" for row in rows) + '{"partial":')
        traces[node] = path
    frozen_sessions, frozen_traces, capture = freeze_workload_finality(
        directory, "finality-archive-test", sessions, traces
    )
    require(
        all(path.read_bytes().endswith(b"\n") for path in frozen_traces.values()),
        "finality archive retained an incomplete live trace row",
    )

    window = {
        "steady_start_unix_ns": 100,
        "send_end_unix_ns": 200,
        "steady_start_monotonic_ns": 1100,
        "send_end_monotonic_ns": 1200,
        "observations": [
            {
                "masterchain_block": agreed[height],
                "head_source": "shard_client",
                "started_unix_ns": 110 + height,
                "observed_unix_ns": 120 + height,
                "started_monotonic_ns": 1110 + height,
                "observed_monotonic_ns": 1120 + height,
            }
            for height in (5, 7)
        ],
    }
    selected = {height: agreed[height] for height in (5, 7)}
    claimed = _persisted_finality_sample(
        frozen_traces,
        workload_steady_masterchain_blocks(window),
        _structured_masterchain_timing(frozen_sessions, selected),
    )
    claimed["validator_nodes"] = sorted(sessions)
    claimed["validated_block_ids_by_node"] = {
        str(height): dict.fromkeys(sessions, block_id) for height, block_id in selected.items()
    }
    report = {
        "run_id": "finality-archive-test",
        "validators": len(sessions),
        "finality_capture": capture,
        "stages": [{"workload_head_evidence": window, "workload_persisted_finality": claimed}],
    }
    replay = replay_workload_finality(directory, report, report["run_id"])
    (stage,) = replay["stages"]
    require(
        stage["distribution_ms"]["count"] == 1
        and stage["unobserved_heights_between_heads"] == 1
        and stage["validator_marker_coverage"]["nodes"]["node-2"]["observed_markers"] == 1
        and replay["release_evidence_eligible"] is False,
        "finality replay hid a gap or failed to recompute the one complete proposer sample",
    )
    for field, value, expected in (
        ("validated_block_ids_by_node", {}, "validator's block IDs"),
        ("distribution_ms", {"p99": 123}, "reported distribution or coverage"),
    ):
        original = claimed[field]
        claimed[field] = value
        try:
            replay_workload_finality(directory, report, report["run_id"])
        except ValueError as error:
            require(expected in str(error), str(error))
        else:
            raise AssertionError(f"finality replay accepted mismatched {field}")
        claimed[field] = original

    requests = []

    def client(node):
        async def lookup_block(*, workchain, shard, seqno):
            requests.append((node, seqno))
            _, root, file = agreed[seqno].split(":")
            return SimpleNamespace(
                workchain=workchain,
                shard=shard,
                seqno=seqno,
                root_hash=bytes.fromhex(root),
                file_hash=bytes.fromhex(file),
            )

        return SimpleNamespace(lookup_block=lookup_block)

    (filled,) = asyncio.run(
        workload_persisted_finality(
            [window],
            {node: client(node) for node in sessions},
            frozen_sessions,
            frozen_traces,
            backfill_intermediate_heights=True,
            shared_monotonic_clock=True,
        )
    )
    require(
        set(requests) == {(node, height) for node in sessions for height in (5, 6, 7)}
        and filled["observed_head_heights"] == [5, 7]
        and [row["height"] for row in filled["observations"]] == [5, 6, 7]
        and "generated_in_steady_window" not in filled["observations"][1],
        "intermediate height was skipped or misreported as directly observed",
    )
    report["stages"][0]["workload_persisted_finality"] = filled
    (filled_sample,) = replay_workload_finality(directory, report, report["run_id"])["stages"]
    require(
        filled_sample["unobserved_heights_between_heads"] == 1
        and filled_sample["backfilled_heights"] == 1
        and filled_sample["observations"][1]["block_id"] == agreed[6],
        "offline replay lost a previously confirmed intermediate height",
    )
    validated = filled["validated_block_ids_by_node"]
    middle = validated["6"]
    for bad in (None, {**middle, "node-2": agreed[7]}):
        if bad is None:
            del validated["6"]
        else:
            validated["6"] = bad
        try:
            replay_workload_finality(directory, report, report["run_id"])
        except ValueError as error:
            require("validator's block IDs" in str(error), str(error))
        else:
            raise AssertionError("replay accepted an absent or inconsistent intermediate block")
        validated["6"] = middle
    with frozen_traces["node-1"].open("ab") as changed:
        changed.write(b"{}\n")
    try:
        replay_workload_finality(directory, report, report["run_id"])
    except ValueError as error:
        require("archived trace digest" in str(error), str(error))
    else:
        raise AssertionError("finality replay accepted trace bytes changed after capture")


def check_workload_block_proofs(directory: Path) -> None:
    material = directory / "material"
    (material / "7").mkdir(parents=True)
    verifier = directory / "test-verifier"
    verifier.write_bytes(b"pinned verifier")
    verifier_digest = hashlib.sha256(verifier.read_bytes()).hexdigest()
    anchor = directory / "test-anchor"
    anchor.write_bytes(b"trusted anchor")
    anchor_digest = hashlib.sha256(anchor.read_bytes()).hexdigest()
    root, file = "11" * 32, "22" * 32
    block_id = f"(-1,8000000000000000,7):{root}:{file}"
    stage = {"observations": [{"height": 7, "block_id": block_id}]}
    result = {"stages": [stage, stage]}

    for overrides, should_verify in (
        ({"interface": "unexpected"}, False),
        ({"root_hash": "33" * 32}, False),
        ({}, True),
    ):

        def native(command, **_):
            request = json.loads(Path(command[5]).read_text())
            require(request["mode"] == "historical", "native proof was not pinned to history")
            require(Path(command[3]).read_bytes() == anchor.read_bytes(), "wrong trust anchor")
            require(request["target"]["root_hash"] == root, "wrong requested root hash")
            verdict = {
                "status": "verified",
                "interface": overrides.get("interface", "tos-proof-verify/1"),
                "mode": "historical",
                "target": request["target"],
            }
            if "root_hash" in overrides:
                verdict["target"]["root_hash"] = overrides["root_hash"]
            return SimpleNamespace(returncode=0, stdout=json.dumps(verdict))

        with patch("tostester.n6_finality_capture.subprocess.run", side_effect=native) as invoke:
            try:
                receipt = verify_workload_block_proofs(
                    result, material, verifier, verifier_digest, anchor, anchor_digest
                )
            except ValueError as error:
                require(not should_verify and "exact masterchain ID" in str(error), str(error))
            else:
                require(should_verify, "bad native proof verdict was accepted")
                require(receipt["verified_block_ids"] == {"7": block_id}, "wrong verified block ID")
            require(invoke.call_count == 1, "same observation was verified more than once")

    output = directory / "proof-capture"
    output.mkdir()
    anchor_data = {"kind": "zerostate"}

    def acquisition(command, **_):
        require(command[6] == "--liteserver", "expected liteserver acquisition")
        require(json.loads(Path(command[7]).read_text()) == {"liteservers": []}, "wrong source")
        require(command[8] == "--save-material", "raw proof bytes were not archived")
        target_dir = Path(command[9])
        target_dir.mkdir()
        (target_dir / "chain-0000.tl").write_bytes(b"proof")
        require(json.loads(Path(command[3]).read_text()) == anchor_data, "wrong chain anchor")
        request = json.loads(Path(command[5]).read_text())
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"status": "verified", "interface": "tos-proof-verify/1", **request}),
        )

    with patch("tostester.n6_finality_capture.subprocess.run", side_effect=acquisition):
        captured = collect_workload_block_proofs(
            [{"workload_persisted_finality": stage}],
            output,
            verifier,
            anchor_data,
            '{"liteservers": []}',
        )
    material = output / "measurement-block-proofs"
    require((material / "7" / "chain-0000.tl").read_bytes() == b"proof", "missing raw proof")
    require(captured["verified_block_ids"] == {"7": block_id}, "wrong acquired block ID")


def check_calibrated_proof_cli(directory: Path) -> None:
    checker = ROOT / "scripts/check-n6-resource-captures.py"
    material = ["--block-proof-material", str(directory / "proofs")]
    proof_options = material + [
        "--native-proof-verifier",
        str(directory / "verifier"),
        "--expected-native-proof-verifier-sha256",
        "ab" * 32,
        "--trusted-anchor",
        str(directory / "anchor.json"),
        "--expected-trusted-anchor-sha256",
        "cd" * 32,
    ]
    for options in (material, proof_options):
        stderr = io.StringIO()
        argv = [str(checker), "--artifact-dir", str(directory), *options]
        with redirect_stderr(stderr), patch.object(sys, "argv", argv):
            try:
                runpy.run_path(str(checker), run_name="__main__")
            except SystemExit as error:
                require(
                    error.code == 2
                    and "calibrated block proof replay requires" in stderr.getvalue(),
                    "proof options were not refused for missing calibration or proof inputs",
                )
            else:
                raise AssertionError("incomplete calibrated proof invocation was accepted")


def check_candidate_carriers(directory: Path) -> None:
    root = directory / "candidate-carrier"
    candidate = "33" * 32
    finality = {
        "stages": [
            {
                "observations": [
                    {
                        "candidate_trace_id": candidate,
                        "proposer_node": "node-1",
                        "block_id": "agreed-block-100",
                    }
                ]
            }
        ],
    }
    report = {"finality_capture": {"nodes": {}}}
    sent = event("node-1", candidate, "candidate_first_sent", 400, 1000, 2100)
    received = event("node-2", candidate, "candidate_first_received", 550, 1050, 2100)
    for receiver, expected_failure in (
        ([], "unambiguous cross-node route"),
        ([{**received, "node_id": "node-1"}], "invalid candidate carrier trace"),
        ([{**received, "exact_bytes": 2101}], "send and receive sizes differ"),
        ([received, {**received, "monotonic_ns": 700}], None),
    ):
        for node, records in (("node-1", [sent]), ("node-2", receiver)):
            path = root / "measurement-finality" / node / "trace.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = "".join(json.dumps(row) + "\n" for row in records).encode()
            path.write_bytes(raw)
            report["finality_capture"]["nodes"][node] = {"trace": hashlib.sha256(raw).hexdigest()}
        try:
            (row,) = verify_candidate_carriers(root, report, finality)
        except ValueError as error:
            require(expected_failure is not None and expected_failure in str(error), str(error))
        else:
            require(expected_failure is None, "malformed candidate carrier archive was accepted")
            require(row["block_id"] == "agreed-block-100", "wrong candidate block ID")
            require(row["sent_monotonic_ns"] == 400 and row["payload_bytes"] == 2100, "wrong send")
            require(row["received_monotonic_ns_by_node"] == {"node-2": 550}, "wrong first receive")


def check_sustained_timing_split(directory: Path) -> None:
    session = "masterchain-session"
    nodes = ("node-a", "node-b")
    agreed: dict[int, str] = {}
    logs: dict[str, Path] = {}

    def candidate_for_height(height: int) -> dict[str, object]:
        return {
            "@type": "consensus.candidateId",
            "slot": height,
            "hash": base64.b64encode(bytes([height + 20]) * 32).decode(),
        }

    for node in nodes:
        events = [
            {
                "ts": 99.0,
                "event": {"@type": "consensus.stats.id", "workchain": -1},
            }
        ]
        for height in (5, 6, 7):
            candidate = candidate_for_height(height)
            parent = (
                {"@type": "consensus.candidateWithoutParents"}
                if height == 5
                else {"@type": "consensus.candidateParent", "id": candidate_for_height(height - 1)}
            )
            block = SimpleNamespace(
                workchain=-1,
                shard=-(2**63),
                seqno=height,
                root_hash=bytes([height]) * 32,
                file_hash=bytes([height + 10]) * 32,
            )
            agreed[height] = block_id_text(block)
            block_data = {
                "workchain": -1,
                "shard": str(block.shard),
                "seqno": height,
                "root_hash": base64.b64encode(block.root_hash).decode(),
                "file_hash": base64.b64encode(block.file_hash).decode(),
            }
            finalized = 100.0 + (height - 5) * 0.4
            events.extend(
                [
                    {
                        "ts": finalized - 0.02,
                        "event": {
                            "@type": "consensus.stats.candidateReceived",
                            "id": candidate,
                            "parent": parent,
                            "block": {"id": block_data},
                            "is_collator": node == "node-a",
                        },
                    },
                    {
                        "ts": finalized + (0.02 if node == "node-a" else 0.03),
                        "event": {
                            "@type": "consensus.stats.blockAccepted",
                            "id": candidate,
                        },
                    },
                ]
            )
            finalizing_candidate = candidate
            if height == 6:
                finalizing_candidate = {
                    "@type": "consensus.candidateId",
                    "slot": 60,
                    "hash": base64.b64encode(bytes([90]) * 32).decode(),
                }
                events.append(
                    {
                        "ts": finalized - 0.01,
                        "event": {
                            "@type": "consensus.stats.candidateReceived",
                            "id": finalizing_candidate,
                            "parent": {"@type": "consensus.candidateParent", "id": candidate},
                            "block": {"@type": "consensus.stats.emptyBlock"},
                        },
                    }
                )
            events.append(
                {
                    "ts": finalized,
                    "event": {
                        "@type": "consensus.simplex.stats.certObserved",
                        "vote": {
                            "@type": "consensus.simplex.finalizeVote",
                            "id": finalizing_candidate,
                        },
                    },
                }
            )
        path = directory / f"timing-{node}.jsonl"
        path.write_text(
            json.dumps(
                {
                    "@type": "consensus.stats.events",
                    "id": session,
                    "events": events,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        logs[node] = path

    check_workload_finality_capture(
        directory,
        {f"node-{index}": logs[node] for index, node in enumerate(nodes, 1)},
        agreed,
        bytes([25]) * 32,
    )

    partial = directory / "pending-timing-session.jsonl"
    partial.write_bytes(logs["node-b"].read_bytes() + b'{"@type":"consensus.stats.events",')
    consensus = _structured_masterchain_timing({**logs, "node-b": partial}, agreed)
    require(set(consensus) == {5, 6, 7}, "structured finalization did not join by full block id")
    with partial.open("ab") as pending:
        pending.write(b"\n")
    for analyze in (
        lambda: _structured_masterchain_timing({**logs, "node-b": partial}, agreed),
        lambda: analyze_simplex_skip_runs({**logs, "node-b": partial}, [], list(nodes)),
    ):
        try:
            analyze()
        except RuntimeError as error:
            require("malformed structured consensus" in str(error), f"wrong JSONL error: {error}")
        else:
            raise AssertionError("a complete malformed structured row was accepted")
    wrong_ids = dict(agreed)
    wrong_ids[5] = agreed[5].replace("05" * 32, "ff" * 32)
    require(wrong_ids[5] != agreed[5], "wrong full-ID control did not change its input")
    require(
        5 not in _structured_masterchain_timing(logs, wrong_ids),
        "structured timing accepted the wrong full block ID",
    )
    require(
        consensus[6]["finalization_through_descendant"] is True
        and consensus[6]["finalizing_candidate_slot"] == 60,
        "an empty descendant FinalCert did not finalize its block-bearing parent",
    )
    parent_trace = (bytes([26]) * 32).hex()
    descendant_trace = (bytes([90]) * 32).hex()
    proposer_trace = directory / "structured-proposer.jsonl"
    proposer_trace.write_text(
        "\n".join(
            json.dumps(item)
            for item in (
                event("node-a", parent_trace, "candidate_generated", 1_000_000, 1_000_000),
                event("node-a", descendant_trace, "finalized_marker_written", 2_000_000, 2_000_000),
                event("node-a", parent_trace, "finalized_marker_written", 4_000_000, 4_000_000),
            )
        )
        + "\n"
    )
    report = _persisted_finality_sample(
        {"node-a": proposer_trace}, [ObservedBlock(6, agreed[6], 5_000_000)], consensus
    )
    require(
        report["distribution_ms"]["p50"] == 3.0,
        "structured finality must join the agreed parent to its own durable marker",
    )
    requests: list[str] = []

    def client(name: str, file_tag: int = 16) -> SimpleNamespace:
        async def lookup_block(*, workchain: int, shard: int, seqno: int) -> SimpleNamespace:
            require(
                (workchain, shard, seqno) == (-1, -(2**63), 6),
                "queried a head outside the load window",
            )
            requests.append(name)
            return SimpleNamespace(
                workchain=workchain,
                shard=shard,
                seqno=seqno,
                root_hash=bytes([6]) * 32,
                file_hash=bytes([file_tag]) * 32,
            )

        return SimpleNamespace(lookup_block=lookup_block)

    window = {
        "steady_start_unix_ns": 100,
        "send_end_unix_ns": 200,
        "steady_start_monotonic_ns": 1100,
        "send_end_monotonic_ns": 1200,
        "observations": [
            {
                "masterchain_block": agreed[6],
                "head_source": "shard_client",
                "started_unix_ns": 105,
                "observed_unix_ns": 110,
                "started_monotonic_ns": 1105,
                "observed_monotonic_ns": 1110,
            },
        ],
    }
    peer_trace = directory / "peer-trace.jsonl"
    peer_trace.write_text(
        json.dumps(event("node-b", parent_trace, "finalized_marker_written", 4_500_000, 5_000_000))
        + "\n"
    )
    traces = {"node-a": proposer_trace, "node-b": peer_trace}
    names = {name: client(name) for name in traces}
    (joined,) = asyncio.run(workload_persisted_finality([window], names, logs, traces))
    require(
        sorted(requests) == ["node-a", "node-b"]
        and joined["observations"][0]["block_id"] == agreed[6]
        and joined["distribution_ms"]["p50"] == 3.0,
        "the settled load finality join omitted a validator or measured another block",
    )
    require(
        joined.get("generation_in_steady_window_distribution_ms", False) is None,
        "remote clock domains must leave proposal-window duration unavailable",
    )
    require(
        joined["validated_block_ids_by_node"] == {"6": {name: agreed[6] for name in names}},
        "the receipt omitted validators' actual lookup results",
    )
    later_observation = {
        **window["observations"][0],
        "started_monotonic_ns": 4_500_000,
        "observed_monotonic_ns": 5_000_000,
    }
    early = {
        **window,
        "steady_start_monotonic_ns": 4_100_000,
        "send_end_monotonic_ns": 5_500_000,
        "observations": [later_observation],
    }
    inside = {**early, "steady_start_monotonic_ns": 900_000}
    tail = {
        **inside,
        "send_end_monotonic_ns": 2_500_000,
        "observations": [
            {
                **later_observation,
                "started_monotonic_ns": 1_500_000,
                "observed_monotonic_ns": 2_000_000,
            }
        ],
    }
    early_result, inside_result, tail_result = asyncio.run(
        workload_persisted_finality(
            [early, inside, tail], names, logs, traces, shared_monotonic_clock=True
        )
    )
    require(
        early_result["distribution_ms"]["count"] == 1
        and early_result["generation_in_steady_window_distribution_ms"]["count"] == 0
        and inside_result["generation_in_steady_window_distribution_ms"]["count"] == 1,
        "a proposal created before the send window was counted as generated under load",
    )
    require(
        tail_result["generation_in_steady_window_distribution_ms"]["p99"] == 3.0,
        "a slow persistence marker after the steady window was silently discarded",
    )
    require(
        tail_result["generation_in_steady_window_by_validator_ms"]["node-b"]["p99"] == 3.5
        and joined["generation_in_steady_window_by_validator_ms"] is None,
        "peer tails were silently lost or measured across an unqualified clock domain",
    )
    try:
        incompatible = {name: client(name, file_tag=17) for name in traces}
        asyncio.run(workload_persisted_finality([window], incompatible, logs, traces))
    except RuntimeError as error:
        require(
            "scanner disagrees with validators" in str(error), f"wrong load fork rejection: {error}"
        )
    else:
        raise AssertionError("the load scanner's hash mismatch was hidden by validator agreement")

    candidate_log = json.loads(logs["node-a"].read_text())
    candidate_received = next(
        item
        for item in candidate_log["events"]
        if item["event"].get("block", {}).get("id", {}).get("seqno") == 6
    )
    prior_slot = {
        **candidate_received,
        "event": {
            **candidate_received["event"],
            "id": {**candidate_received["event"]["id"], "slot": 4},
        },
    }
    alias_log = directory / "candidate-alias.jsonl"
    candidate_log["events"].append(prior_slot)
    alias_log.write_text(json.dumps(candidate_log) + "\n")
    ambiguous = _structured_masterchain_timing({**logs, "node-a": alias_log}, agreed)
    report = _persisted_finality_sample(
        {"node-a": proposer_trace}, [ObservedBlock(6, agreed[6], 5_000_000)], ambiguous
    )
    require(
        report["observations"][0].get("reason") == "ambiguous_candidate_digest"
        and report["validator_marker_coverage"]["nodes"]["node-a"]["observed_markers"] == 0,
        "same candidate digest in two different slots became a timing sample",
    )

    def info(node: str, height: int, end_ms: int) -> dict[str, object]:
        return {
            "node": node,
            "operation": "get_masterchain_info",
            "start_monotonic_ns": (end_ms - 5) * 1_000_000,
            "end_monotonic_ns": end_ms * 1_000_000,
            "end_wall_unix_ns": (100_000 + end_ms - 10_000) * 1_000_000,
            "reported_height": height,
            "error": None,
        }

    observed = [
        ObservedBlock(5, agreed[5], 10_100_000_000),
        ObservedBlock(6, agreed[6], 10_900_000_000),
        ObservedBlock(7, agreed[7], 11_250_000_000),
    ]
    queries = [
        info("node-a", 5, 10_080),
        info("node-b", 5, 10_090),
        info("node-a", 7, 10_850),
        info("node-b", 6, 10_880),
        info("node-b", 7, 11_200),
        {
            "node": "node-b",
            "operation": "lookup_block",
            "height": 6,
            "start_monotonic_ns": 10_880_000_000,
            "end_monotonic_ns": 10_887_000_000,
            "error": None,
        },
    ]
    barriers = [
        {
            "common_height": 5,
            "node_heights": {"node-a": 5, "node-b": 5},
            "determining_nodes": ["node-a", "node-b"],
            "at_monotonic_ns": 10_100_000_000,
        },
        {
            "common_height": 6,
            "node_heights": {"node-a": 7, "node-b": 6},
            "determining_nodes": ["node-b"],
            "at_monotonic_ns": 10_900_000_000,
        },
        {
            "common_height": 7,
            "node_heights": {"node-a": 7, "node-b": 7},
            "determining_nodes": ["node-a", "node-b"],
            "at_monotonic_ns": 11_250_000_000,
        },
    ]
    split = _sustained_timing_split(
        observed,
        queries,
        consensus,
        list(nodes),
        barriers,
        wall_clocks_comparable=True,
    )
    require(
        split.get("candidate_to_final_certificate_ms") == {"count": 3, "p95": 20.0, "p99": 20.0},
        "same-host agreed candidate latency must retain p95 and p99",
    )
    require(
        split.get("final_certificate_interval_ms") == {"count": 2, "p95": 400.0, "p99": 400.0},
        "final certificate intervals must have their own p95 and p99",
    )
    middle = split["intervals"][0]
    require(
        middle["consensus_finalization_interval_ms"] == 400.0
        and middle["observation_interval_ms"] == 800.0,
        "consensus finalization was conflated with all-node observation latency",
    )
    require(
        split["per_height"]["6"]["common_height_determining_nodes"] == ["node-b"],
        "common-height determinant was inferred from the wrong node",
    )
    require(
        middle["slowest_node_exposure_lag_ms"] == 30.0
        and middle["block_accepted_to_node_exposure_ms"]["node-b"] == 450.0,
        "node exposure lag or accepted-to-exposure latency was not separated",
    )
    require(
        middle["lite_query_latency_ms"]["maximum"] == 7.0,
        "successful lite query latency was not recorded separately",
    )
    remote = _sustained_timing_split(
        observed,
        queries,
        consensus,
        list(nodes),
        barriers,
        wall_clocks_comparable=False,
    )
    require(
        remote.get("candidate_to_final_certificate_ms") == {"count": 0, "p95": None, "p99": None}
        and remote.get("final_certificate_interval_ms") == {"count": 0, "p95": None, "p99": None},
        "unsynchronized clocks produced finality percentiles",
    )
    require(
        remote["intervals"][0]["consensus_finalization_interval_ms"] is None
        and remote["intervals"][0]["block_accepted_to_node_exposure_ms"]["node-b"] is None,
        "unsynchronised remote node clocks were treated as comparable",
    )
    overlapping = [dict(event) for event in queries]
    overlapping[0]["end_wall_unix_ns"] = (
        consensus[5]["block_accepted_wall_unix_ns_by_node"]["node-a"] - 1_558_129
    )
    overlap = _sustained_timing_split(
        observed,
        overlapping,
        consensus,
        list(nodes),
        barriers,
        wall_clocks_comparable=True,
    )
    require(
        overlap["per_height"]["5"]["block_accepted_to_node_exposure_ms"]["node-a"] == -1.558129
        and overlap["per_height"]["5"]["exposure_before_block_accepted_trace_nodes"] == ["node-a"]
        and overlap["block_accepted_trace_is_visibility_prerequisite"] is False,
        "signed exposure overlap was rejected or hidden",
    )
    for invalid_queries, invalid_barriers, expected in (
        (
            [event for event in queries if event["node"] != "node-b"],
            barriers,
            "no successful lite query exposed",
        ),
        (queries, [], "no all-node barrier exposed"),
    ):
        try:
            _sustained_timing_split(
                observed,
                invalid_queries,
                consensus,
                list(nodes),
                invalid_barriers,
                wall_clocks_comparable=True,
            )
        except RuntimeError as error:
            require(expected in str(error), "timing negative failed for an unrelated reason")
        else:
            raise AssertionError("missing exposure/barrier was accepted")
    missing_acceptance = {
        height: {**item, "block_accepted_wall_unix_ns_by_node": {}}
        for height, item in consensus.items()
    }
    incomplete = _sustained_timing_split(
        observed,
        queries,
        missing_acceptance,
        list(nodes),
        barriers,
        wall_clocks_comparable=True,
    )
    require(
        incomplete["block_accepted_exposure_diagnostic_complete"] is False
        and incomplete["per_height"]["5"]["missing_block_accepted_nodes"] == list(nodes)
        and incomplete["per_height"]["5"]["block_accepted_to_node_exposure_ms"]
        == {name: None for name in nodes},
        "missing BlockAccepted traces were reported as complete timing evidence",
    )
    require(
        split["block_accepted_exposure_diagnostic_complete"] is True
        and remote["block_accepted_exposure_diagnostic_complete"] is False,
        "timing completeness ignored unavailable wall-clock comparisons",
    )
    no_cert_logs = {}
    for name, path in logs.items():
        payload = json.loads(path.read_text())
        payload["events"] = [
            event
            for event in payload["events"]
            if event["event"]["@type"] != "consensus.simplex.stats.certObserved"
        ]
        missing_path = directory / f"no-cert-{name}.jsonl"
        missing_path.write_text(json.dumps(payload) + "\n")
        no_cert_logs[name] = missing_path
    without_cert = _structured_masterchain_timing(no_cert_logs, agreed)
    require(not without_cert, "missing certObserved still produced finalization evidence")
    try:
        _require_structured_finalization(observed, without_cert)
    except RuntimeError as error:
        require(
            "structured finalization is missing" in str(error),
            "missing certificate consumer failed for an unrelated reason",
        )
    else:
        raise AssertionError("structured finalization consumer accepted missing certificates")


def check_clock_calibration() -> None:
    # The host runs 100 ns ahead. Round trips are intentionally asymmetric.
    before = ClockProbe("controller", "host", 100, 206, 208, 113)
    after = ClockProbe("controller", "host", 250, 351, 355, 261)
    require(
        bound_host_time(180, before, after, max_rate_error_ppm=0) == (275, 281),
        "inverse bounds did not preserve the asymmetric send/receive envelope",
    )
    require(
        bound_host_time(
            150,
            ClockProbe("controller", "host", 100, 200, 200, 100),
            ClockProbe("controller", "host", 200, 400, 400, 200),
            max_rate_error_ppm=500_000,
        )
        == (300, 300),
        "inverse clock-rate bound excluded the fastest admissible host",
    )
    before = ClockProbe("controller", "host-a", 1100, 100, 140, 1200)
    after = ClockProbe("controller", "host-a", 1500, 490, 540, 1620)
    origin = bound_controller_time(300, "host-a", before, after, max_rate_error_ppm=0)
    require(origin == ClockInterval("controller", 1310, 1360), "asymmetric probe was collapsed")
    drifted = bound_controller_time(300, "host-a", before, after, max_rate_error_ppm=100_000)
    require(drifted == ClockInterval("controller", 1291, 1376), "rate error was lost")
    finish = ClockInterval("controller", 1410, 1490)
    require(bound_elapsed(origin, finish) == (50, 180), "delay lost worst-case endpoint error")
    require(
        bound_elapsed(origin, ClockInterval("controller", 1340, 1400)) == (0, 90),
        "overlapping event bounds were not handled conservatively",
    )
    for operation, expected in (
        (lambda: bound_host_time(1000, before, after, max_rate_error_ppm=0), "bracket"),
        (
            lambda: bound_host_time(
                1300,
                before,
                ClockProbe("controller", "changed-host", 1500, 490, 540, 1620),
                max_rate_error_ppm=0,
            ),
            "clock identity",
        ),
        (
            lambda: bound_controller_time(99, "host-a", before, after, max_rate_error_ppm=0),
            "bracket",
        ),
        (
            lambda: bound_controller_time(
                300, "different-boot", before, after, max_rate_error_ppm=0
            ),
            "clock identity",
        ),
        (
            lambda: bound_controller_time(
                300,
                "host-a",
                before,
                ClockProbe("controller", "host-a", 1900, 490, 540, 2010),
                max_rate_error_ppm=0,
            ),
            "inconsistent",
        ),
        (
            lambda: bound_elapsed(origin, ClockInterval("changed-controller", 1410, 1490)),
            "clock identity",
        ),
        (lambda: bound_elapsed(origin, ClockInterval("controller", 1200, 1290)), "causal"),
    ):
        try:
            operation()
        except ValueError as exc:
            require(expected in str(exc), "wrong clock-calibration refusal")
        else:
            raise AssertionError(f"clock-calibration accepted a sample without {expected} evidence")


def check_calibrated_workload_finality() -> None:
    names = ("node-1", "node-2")
    clocks = dict(zip(names, ("host-a", "host-b"), strict=True))
    probes = {
        "node-1": (
            ClockProbe("controller", "host-a", 1100, 100, 140, 1200),
            ClockProbe("controller", "host-a", 1500, 490, 540, 1620),
        ),
        "node-2": (
            ClockProbe("controller", "host-b", 1410, 800, 800, 1450),
            ClockProbe("controller", "host-b", 1500, 900, 900, 1580),
        ),
    }
    markers = {
        "node-1": {"marker_monotonic_ns": 340},
        "node-2": {"marker_monotonic_ns": 820},
    }
    sample = {
        "validator_marker_coverage": {"nodes": dict.fromkeys(names)},
        "observations": [
            {
                "block_id": "test-block",
                "height": 7,
                "proposer_node": "node-1",
                "generated_monotonic_ns": 300,
                "validator_markers": markers,
            }
        ],
    }
    limits = {"max_rate_error_ppm": 0, "max_clock_uncertainty_ns": 50}
    calibrated = bound_workload_finality(sample, probes, clocks, **limits)
    require(
        calibrated["all_markers_bounded"]
        and calibrated["observations"][0]["markers"]["node-2"]["lower_ns"] == 70
        and calibrated["observations"][0]["markers"]["node-2"]["upper_ns"] == 160
        and calibrated["upper_ms_by_validator"]["node-2"]["p99"] == 160 / 1_000_000,
        "cross-host persistence lost the worst-case clock envelope",
    )
    candidate = {
        "block_id": "test-block",
        "proposer_node": "node-1",
        "sent_monotonic_ns": 300,
        "received_monotonic_ns_by_node": {"node-2": 820},
    }
    transport = bound_candidate_carriers(
        [candidate], probes, clocks, steady_start_ns=1100, steady_end_ns=1600, **limits
    )
    require(
        transport["all_deliveries_bounded"]
        and transport["nodes"]["node-1"]["expected_deliveries"] == 0
        and transport["nodes"]["node-2"]["expected_deliveries"] == 1
        and transport["nodes"]["node-2"]["upper_distribution_ms"]["p99"] == 160 / 1_000_000
        and transport["observations"][0]["deliveries"]["node-2"]
        == {"lower_ns": 70, "upper_ns": 160},
        "candidate carrier lost the peer coverage or conservative clock envelope",
    )
    for receives, reason in (
        ({}, "missing authenticated candidate receive"),
        ({"node-2": 920}, "calibration probes do not bracket the event"),
    ):
        incomplete_transport = bound_candidate_carriers(
            [{**candidate, "received_monotonic_ns_by_node": receives}],
            probes,
            clocks,
            steady_start_ns=1100,
            steady_end_ns=1600,
            **limits,
        )
        require(
            not incomplete_transport["all_deliveries_bounded"]
            and incomplete_transport["nodes"]["node-2"]["expected_deliveries"] == 1
            and incomplete_transport["observations"][0]["deliveries"]["node-2"]["reason"] == reason,
            "a missing or unbounded peer delivery dropped out of the expected coverage",
        )
    boundary = bound_candidate_carriers(
        [candidate], probes, clocks, steady_start_ns=1350, steady_end_ns=1600, **limits
    )
    require(
        boundary["unclassified_sends"] == 1 and not boundary["all_deliveries_bounded"],
        "candidate send uncertainty was silently excluded at the steady-window edge",
    )
    at_limit = evaluate_workload_finality(calibrated, Decimal("0.000160"))
    above_limit = evaluate_workload_finality(calibrated, Decimal("0.000159"))
    require(at_limit["passed"], "finality rejected an inclusive p99 threshold")
    require(
        not above_limit["passed"]
        and not above_limit["nodes"]["node-2"]["passed"]
        and above_limit["nodes"]["node-2"]["p99_upper_ns"] == 160,
        "finality accepted an upper bound above the exact p99 threshold",
    )
    percentile_control = {
        "upper_ms_by_validator": {"node-1": {}},
        "observations": [{"markers": {"node-1": {"upper_ns": upper}}} for upper in range(1, 101)],
    }
    require(
        evaluate_workload_finality(percentile_control, Decimal("0.000099"))["passed"]
        and not evaluate_workload_finality(percentile_control, Decimal("0.000098"))["passed"],
        "finality did not use the inclusive nearest-rank p99",
    )
    too_wide = bound_workload_finality(
        sample, probes, clocks, max_rate_error_ppm=0, max_clock_uncertainty_ns=49
    )
    require(
        not too_wide["all_markers_bounded"]
        and "uncertainty" in too_wide["observations"][0]["reason"],
        "finality accepted wider uncertainty than allowed",
    )
    markers["node-2"] = {"marker_monotonic_ns": 920}
    out_of_window = bound_workload_finality(sample, probes, clocks, **limits)
    require(
        not out_of_window["all_markers_bounded"]
        and "bracket" in out_of_window["observations"][0]["markers"]["node-2"]["reason"]
        and out_of_window["upper_ms_by_validator"]["node-1"]["count"] == 1,
        "an uncertainty failure disappeared from the validator results",
    )
    incomplete = evaluate_workload_finality(out_of_window, Decimal("100"))
    require(
        not incomplete["passed"] and incomplete["nodes"]["node-2"]["missing_bounds"] == 1,
        "finality accepted a committee with missing timestamp bounds",
    )
    try:
        bound_workload_finality(sample, probes, {**clocks, "node-2": "other-clock"}, **limits)
    except ValueError as error:
        require("differs from the measured process" in str(error), str(error))
    else:
        raise AssertionError("finality accepted a calibration for a different process clock")

    criteria = (
        b'{"schema_version":1,"release_hardware_profile":"approved",'
        b'"max_p99_persisted_finality_ms":0.000160}'
    )
    digest = hashlib.sha256(criteria).hexdigest()
    require(
        approved_finality_limit(criteria, digest, "approved") == Decimal("0.000160"),
        "finality threshold lost precision while reading the approved source",
    )
    for altered, expected_digest, reason in (
        (criteria.replace(b"0.000160", b"1"), digest, "approved criteria digest"),
        (criteria.replace(b"0.000160", b"NaN"), None, "invalid approved"),
        (criteria.replace(b"0.000160", b"0"), None, "invalid approved"),
    ):
        try:
            approved_finality_limit(
                altered, expected_digest or hashlib.sha256(altered).hexdigest(), "approved"
            )
        except ValueError as error:
            require(reason in str(error), str(error))
        else:
            raise AssertionError("unapproved finality threshold passed")


def check_finalized_height_stall() -> None:
    def marker(height: int, earliest: int, latest: int) -> dict:
        return {
            "height": height,
            "markers": {
                "node-1": {
                    "persisted_controller_earliest_ns": earliest,
                    "persisted_controller_latest_ns": latest,
                }
            },
        }

    first, second, third = marker(10, 1300, 1320), marker(11, 1450, 1480), marker(12, 1520, 1540)
    sample = {
        "upper_ms_by_validator": {"node-1": {}},
        "observations": [first, second, third],
    }
    result = evaluate_finalized_height_stall(sample, 1200, 1600, Decimal("0.000180"))
    require(
        result["passed"] and result["nodes"]["node-1"]["max_stall_upper_ns"] == 180,
        "finalized-height stall lost the upper bound",
    )
    require(
        not evaluate_finalized_height_stall(sample, 1200, 1600, Decimal("0.000179"))["passed"],
        "finalized-height stall passed above the approved limit",
    )
    skipped = evaluate_finalized_height_stall(
        {**sample, "observations": [first, third]}, 1200, 1600, Decimal("100")
    )
    require(
        not skipped["passed"] and not skipped["consecutive_heights_complete"],
        "finalized-height stall accepted missed heights",
    )
    missing = evaluate_finalized_height_stall(
        {**sample, "observations": [first, {**second, "markers": {}}, third]},
        1200,
        1600,
        Decimal("100"),
    )
    require(not missing["passed"], "finalized-height stall hid a missing durable marker")
    impossible = evaluate_finalized_height_stall(
        {**sample, "observations": [first, marker(11, 1210, 1440), marker(12, 1240, 1290)]},
        1200,
        1600,
        Decimal("100"),
    )
    require(
        not impossible["passed"] and not impossible["nodes"]["node-1"]["causal_order_possible"],
        "finalized-height stall accepted a globally impossible sequence",
    )
    boundaries = evaluate_finalized_height_stall(
        {**sample, "observations": [marker(10, 1440, 1450)]}, 1200, 1600, Decimal("0.000240")
    )
    require(
        not boundaries["passed"] and boundaries["nodes"]["node-1"]["max_stall_upper_ns"] == 250,
        "finalized-height stall hid the wait from the start of the workload",
    )


def check_calibrated_resource_window() -> None:
    from tostester.n6_resource_windows import bind_workload_window, derive_resource_windows

    controller = {"boot_id": "controller", "time_namespace_device": 1, "time_namespace_inode": 2}
    host = {**controller, "boot_id": "validator"}
    run_id, node, inventory = "resource-ci", "node-1", "a" * 64
    window = {
        "run_id": run_id,
        "inventory_sha256": inventory,
        "controller_clock": controller,
        "start_monotonic_ns": 180,
        "end_monotonic_ns": 200,
        "max_sample_gap_ns": 20,
        "max_clock_uncertainty_ns": 6,
        "max_rate_error_ppm": 0,
    }

    def batch(phase: str, nonce: str, sent: int, received: int, a: int, b: int) -> dict:
        request = {
            "operation": "clock_probe",
            "run_id": run_id,
            "node_name": node,
            "phase": phase,
            "nonce": nonce,
        }
        probe = {
            "request": request,
            "response": {
                **request,
                "clock": host,
                "received_ns": a,
                "sent_ns": b,
                "machine_identity_sha256": "b" * 64,
            },
            "controller_clock": controller,
            "controller_sent_ns": sent,
            "controller_received_ns": received,
        }
        return {
            "run_id": run_id,
            "phase": phase,
            "inventory_sha256": inventory,
            "probes": {node: probe},
        }

    before = batch("before", "0" * 32, 100, 113, 206, 208)
    after = batch("after", "1" * 32, 250, 261, 351, 355)
    report = {
        "run_id": run_id,
        "global_version": 17,
        "backend": {"kind": "remote-command", "inventory_sha256": inventory},
        "controller_clock": controller,
        "stages": [
            {
                "workload_head_evidence": {
                    "steady_start_monotonic_ns": 180,
                    "send_end_monotonic_ns": 200,
                }
            }
        ],
    }
    limits = {
        key: value
        for key, value in window.items()
        if key not in {"controller_clock", "start_monotonic_ns", "end_monotonic_ns"}
    }
    bound_window = bind_workload_window(report, limits, run_id, 0)
    require(bound_window == window, "calibration did not use the exact workload boundaries")
    for workload, configuration, stage, expected in (
        (report, {**limits, "start_monotonic_ns": 181}, 0, "differs from the archived workload"),
        (report, {**limits, "inventory_sha256": "f" * 64}, 0, "different remote-command inventory"),
        (report, limits, 1, "outside the archived report"),
        ({**report, "run_id": "other-run"}, limits, 0, "same v17 run"),
        (
            {**report, "stages": [{**report["stages"][0], "valid": False}]},
            limits,
            0,
            "stage is invalid",
        ),
    ):
        try:
            bind_workload_window(workload, configuration, run_id, stage)
        except ValueError as error:
            require(expected in str(error), str(error))
        else:
            raise AssertionError(f"workload window accepted mismatched {expected} evidence")
    windows, bounds = derive_resource_windows(before, after, bound_window, run_id)
    planned = {node: "b" * 64}
    require(
        (windows, bounds)
        == derive_resource_windows(
            before, after, bound_window, run_id, expected_machine_identities=planned
        ),
        "approved machine binding changed valid timing bounds",
    )
    for phase in (before, after):
        original = phase["probes"][node]["response"]
        for wrong in ("c" * 64, None):
            phase["probes"][node]["response"] = {**original, "machine_identity_sha256": wrong}
            try:
                derive_resource_windows(
                    before, after, bound_window, run_id, expected_machine_identities=planned
                )
            except ValueError as error:
                require("approved machine identity" in str(error), str(error))
            else:
                raise AssertionError("accepted a clock probe from an unapproved machine")
        phase["probes"][node]["response"] = original
    for phase, nonce in ((before, "2" * 32), (after, "3" * 32)):
        first = phase["probes"][node]
        phase["probes"]["node-2"] = {
            **first,
            "request": {**first["request"], "node_name": "node-2", "nonce": nonce},
            "response": {
                **first["response"],
                "node_name": "node-2",
                "nonce": nonce,
                "machine_identity_sha256": "c" * 64,
            },
        }
    try:
        derive_resource_windows(
            before,
            after,
            bound_window,
            run_id,
            expected_machine_identities={**planned, "node-2": "c" * 64},
        )
    except ValueError as error:
        require("share a kernel boot identity" in str(error), str(error))
    else:
        raise AssertionError("accepted two approved seats sharing one kernel boot")
    for phase in (before, after):
        phase["probes"]["node-2"]["response"]["clock"] = {**host, "boot_id": "validator-2"}
    windows_two, _ = derive_resource_windows(
        before,
        after,
        bound_window,
        run_id,
        expected_machine_identities={**planned, "node-2": "c" * 64},
    )
    require(windows_two["node-2"].boot_id == "validator-2", "valid second host was not bound")
    before["probes"].pop("node-2")
    after["probes"].pop("node-2")
    require(
        bounds[node] == {"start": (275, 281), "end": (295, 301)}
        and (windows[node].start_monotonic_ns, windows[node].end_monotonic_ns) == (275, 301),
        "resource reader selected the inner uncertain boundaries instead of the outer envelope",
    )
    for invalid, expected in (
        ({"max_clock_uncertainty_ns": 5}, "uncertainty"),
        ({"inventory_sha256": "b" * 64}, "inventory"),
        ({"start_monotonic_ns": 112}, "bracket"),
    ):
        try:
            derive_resource_windows(before, after, {**window, **invalid}, run_id)
        except ValueError as error:
            require(expected in str(error), str(error))
        else:
            raise AssertionError(f"resource calibration accepted {invalid}")


def check_host_cpu_evidence() -> None:
    from tostester.n6_host_cpu import verify_cpu_evidence

    affinity = list(range(16))
    model = "CPU fixture"
    approved = {"cpu_model": model}
    topology = {
        str(cpu): {"siblings": f"{cpu % 8},{cpu % 8 + 8}", "governor": "performance"}
        for cpu in affinity
    }
    evidence = {
        "models": [model],
        "mem_total_kib": 16 * 1024**2,
        "affinity_topology": topology,
        "intel_no_turbo": "1",
        "cpufreq_boost": None,
        "virtualization": {"status": 1, "kind": "none"},
    }
    require(
        verify_cpu_evidence(evidence, approved, affinity)["affinity_physical_cores"] == 8,
        "sixteen threads on eight cores counted incorrectly",
    )
    for observed, pinned, expected in (
        (evidence, [0, 1, 2, 3, 8, 9, 10, 11], "fewer than eight"),
        ({**evidence, "intel_no_turbo": "0"}, affinity, "boost"),
        ({**evidence, "intel_no_turbo": None}, affinity, "boost"),
        ({**evidence, "virtualization": {"status": 0, "kind": "kvm"}}, affinity, "bare-metal"),
        ({**evidence, "mem_total_kib": 15 * 1024**2}, affinity, "memory"),
        ({**evidence, "models": ["incorrect"]}, affinity, "CPU model"),
        (
            {
                **evidence,
                "affinity_topology": {
                    **topology,
                    "0": {**topology["0"], "governor": "powersave"},
                },
            },
            affinity,
            "governor",
        ),
        (
            {
                **evidence,
                "affinity_topology": {
                    **topology,
                    "8": {**topology["8"], "siblings": "8,9"},
                },
            },
            affinity,
            "overlapping CPU sibling",
        ),
        (evidence, None, "affinity topology"),
    ):
        try:
            verify_cpu_evidence(observed, approved, pinned)
        except ValueError as error:
            require(expected in str(error), str(error))
        else:
            raise AssertionError(f"CPU evidence verifier accepted invalid {expected}")


def check_host_storage_evidence() -> None:
    from tostester.n6_host_storage import verify_nvme_storage

    nvme = {"device": "nvme0n1", "backing": [], "transport": "pcie", "rotational": "0"}
    partition = {"device": "nvme0n1p1", "backing": ["259:0"]}
    volume = {"device": "dm-0", "backing": ["259:1"]}
    topology = {"253:0": volume, "259:1": partition, "259:0": nvme}
    witness = {
        "database_path": "/test/node-1/db",
        "filesystem_device": "253:0",
        "block_topology": topology,
    }
    require(
        verify_nvme_storage(witness)["backing_devices"] == {"259:0": "nvme0n1"},
        "database storage did not resolve its partition and mapped block device",
    )
    for wrong, expected in (
        ({"filesystem_device": "0:128"}, "filesystem backing device"),
        ({"block_topology": {"253:0": volume}}, "missing dependency"),
        ({"block_topology": {**topology, "259:0": {**nvme, "backing": ["253:0"]}}}, "cycle"),
        ({"block_topology": {**topology, "259:2": nvme}}, "disconnected"),
        ({"block_topology": {**topology, "259:0": {**nvme, "transport": "tcp"}}}, "PCIe NVMe"),
        ({"block_topology": {**topology, "259:0": {**nvme, "rotational": "1"}}}, "PCIe NVMe"),
        ({"block_topology": {**topology, "259:0": {**nvme, "device": "vda"}}}, "PCIe NVMe"),
    ):
        try:
            verify_nvme_storage({**witness, **wrong})
        except ValueError as error:
            require(expected in str(error), str(error))
        else:
            raise AssertionError(f"storage verifier accepted invalid {expected}")


def check_host_network_evidence() -> None:
    from tostester.n6_host_network import verify_validator_links

    source, peer, another_peer = "10.47.0.1", "10.47.0.2", "10.47.0.3"
    port = {"lower": [], "physical": True, "operstate": "up", "speed_mbps": 1000}
    interfaces = {"vlan100": {"lower": ["eth0"]}, "eth0": port}
    routes = {
        address: {"dst": address, "from": source, "dev": "vlan100"}
        for address in (peer, another_peer)
    }
    witness = {"source": source, "peer_routes": routes, "interfaces": interfaces}
    require(
        verify_validator_links(witness, source, {peer, another_peer}, 1000) == {"eth0": 1000},
        "validator route did not resolve the configured VLAN to its physical port",
    )
    for wrong, expected in (
        ({"peer_routes": {peer: routes[peer]}}, "approved IPv4 roster"),
        (
            {"peer_routes": {**routes, peer: {**routes[peer], "from": another_peer}}},
            "unexpected route",
        ),
        ({"interfaces": {**interfaces, "eth0": {**port, "speed_mbps": 100}}}, "physical link"),
        ({"interfaces": {**interfaces, "eth0": {**port, "operstate": "down"}}}, "physical link"),
        ({"interfaces": {**interfaces, "eth0": {**port, "physical": False}}}, "physical link"),
        ({"interfaces": {**interfaces, "eth0": {"lower": ["vlan100"]}}}, "cycle"),
        ({"interfaces": {**interfaces, "eth1": port}}, "disconnected"),
    ):
        try:
            verify_validator_links({**witness, **wrong}, source, {peer, another_peer}, 1000)
        except ValueError as error:
            require(expected in str(error), str(error))
        else:
            raise AssertionError(f"network verifier accepted invalid {expected}")


def check_host_io_metrics() -> None:
    from tostester.n6_host_io_metrics import summarize_steady_host_io

    def row(start, end, rx, tx, busy, *, ifindex=2, speed=1000, diskseq=3):
        return {
            "start_monotonic_ns": start * 1_000_000,
            "end_monotonic_ns": end * 1_000_000,
            "links": {
                "eth0": {
                    "ifindex": ifindex,
                    "speed_mbps": speed,
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                }
            },
            "disks": {"259:0": {"busy_ms": busy, "diskseq": diskseq}},
        }

    window = 50_000_000, 400_000_000
    before = row(40, 60, 0, 0, 0)
    first = row(80, 100, 100, 100, 20)
    second = row(200, 210, 6_250_100, 3_125_100, 50)
    actual = summarize_steady_host_io(
        [(61_000_000, before), (101_000_000, first), (211_000_000, second)], window
    )
    require(
        actual["sample_count"] == 2
        and actual["link_bytes_peak_ppm"]
        == {
            "eth0": {
                "ifindex": 2,
                "speed_mbps": 1000,
                "duplex": None,
                "rx_peak_ppm": 500_000,
                "tx_peak_ppm": 250_000,
                "shared_peak_ppm": 750_000,
            },
        }
        and actual["disk_io_ticks_peak_ppm"] == {"259:0": 300_000},
        "steady device fractions did not use only complete, calibrated intervals",
    )
    for invalid, expected in (
        (None, "snapshot is missing"),
        (row(100, 101, 110, 110, 30), "snapshots overlap"),
        ({**second, "links": {}}, "missing links or disks"),
        (row(200, 210, 110, 110, 30, ifindex=4), "identity or speed changed"),
        (row(200, 210, 110, 110, 30, speed=100), "identity or speed changed"),
        (row(200, 210, 99, 110, 30), "byte counter decreased"),
        (row(200, 210, 110, 110, 19), "busy counter changed"),
        (row(200, 210, 110, 110, 30, diskseq=8), "busy counter changed"),
        (row(200, 212, 110, 110, 30), "timestamps are inconsistent"),
    ):
        try:
            summarize_steady_host_io([(101_000_000, first), (211_000_000, invalid)], window)
        except ValueError as error:
            require(expected in str(error), str(error))
        else:
            raise AssertionError(f"host I/O verifier accepted invalid {expected}")


def check_host_resource_limits() -> None:
    from tostester.n6_host_resource_limits import approved_resource_limits, evaluate_host_resources

    profile = "approved-fixture"
    criteria = {
        "schema_version": 1,
        "release_hardware_profile": profile,
        "max_cpu_fraction": 0.65,
        "max_rss_fraction": 0.5,
        "max_network_fraction": 0.5,
        "max_disk_busy_fraction": 0.6,
    }
    raw = json.dumps(criteria).encode()
    digest = hashlib.sha256(raw).hexdigest()
    thresholds = approved_resource_limits(raw, digest, profile)
    for invalid, expected_digest, expected_profile, reason in (
        (raw, "0" * 64, profile, "criteria digest"),
        (raw, digest, "another-profile", "approved hardware profile"),
        (raw, digest, "OWNER_REVIEW_REQUIRED", "approved hardware profile"),
        (
            b'{"schema_version":1,"release_hardware_profile":"approved-fixture",'
            b'"max_cpu_fraction":NaN}',
            None,
            profile,
            "invalid approved resource threshold",
        ),
        (
            json.dumps({**criteria, "max_rss_fraction": True}).encode(),
            None,
            profile,
            "invalid approved resource threshold",
        ),
    ):
        try:
            approved_resource_limits(
                invalid, expected_digest or hashlib.sha256(invalid).hexdigest(), expected_profile
            )
        except ValueError as error:
            require(reason in str(error), str(error))
        else:
            raise AssertionError(f"resource criteria accepted invalid {reason}")

    host = {"physical_cores": 8, "memory_bytes": 32 * 1024**3, "network_link_mbps": 1000}
    cpu = {"affinity_physical_cores": 12, "memory_bytes": 16 * 1024**3}
    link = {
        "duplex": "full",
        "speed_mbps": 2000,
        "rx_peak_ppm": 250_000,
        "tx_peak_ppm": 100_000,
        "shared_peak_ppm": 300_000,
    }
    replay = {
        "steady_process_metrics": {
            "cpu_millicores": {"p100": 5200},
            "rss_bytes": {"p100": 8 * 1024**3},
        },
        "steady_host_io_metrics": {
            "link_bytes_peak_ppm": {"eth0": link},
            "disk_io_ticks_peak_ppm": {"259:0": 600_000},
        },
    }
    result = evaluate_host_resources(host, cpu, replay, thresholds)
    require(
        result["passed"] is True
        and {key: item["peak_ppm"] for key, item in result["checks"].items()}
        == {
            "max_cpu_fraction": 650_000,
            "max_rss_fraction": 500_000,
            "max_network_fraction": 500_000,
            "max_disk_busy_fraction": 600_000,
        },
        "resource threshold evaluation did not accept the exact approved boundaries",
    )
    link["duplex"] = "half"
    replay["steady_host_io_metrics"]["disk_io_ticks_peak_ppm"]["259:0"] = 600_001
    result = evaluate_host_resources(host, cpu, replay, thresholds)
    require(
        result["passed"] is False
        and {key for key, item in result["checks"].items() if not item["passed"]}
        == {"max_network_fraction", "max_disk_busy_fraction"},
        "resource threshold evaluation did not retain all over-limit measurements",
    )


def main() -> int:
    check_clock_calibration()
    check_calibrated_workload_finality()
    check_finalized_height_stall()
    check_calibrated_resource_window()
    check_host_cpu_evidence()
    check_host_storage_evidence()
    check_host_network_evidence()
    check_host_io_metrics()
    check_host_resource_limits()
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        trace = "ab" * 32
        first = root / "node-a.jsonl"
        second = root / "node-b.jsonl"
        first.write_text(
            json.dumps(event("node-a", trace, "finality_broadcast_sent", 10, 100, 984260)) + "\n"
        )
        second.write_text(
            "\n".join(
                json.dumps(item)
                for item in (
                    event("node-b", trace, "peer_finality_broadcast_received", 20, 130, 984260),
                    event("node-b", trace, "peer_finality_verification_started", 27, 137),
                    event("node-b", trace, "peer_finality_broadcast_verified", 39, 149),
                )
            )
            + "\n"
        )
        with second.open("a") as pending:
            pending.write('{"kind":"trace",')
        evidence = analyze_live_finality([first, second])
        require(
            evidence.sender_node == "node-a" and evidence.verifier_node == "node-b",
            "live finality evidence does not cross distinct sender and verifier nodes",
        )
        require(evidence.payload_bytes == 984260, "live finality payload size changed")
        require(
            (evidence.propagation_ns, evidence.queueing_ns, evidence.verification_ns)
            == (30, 7, 12),
            "live finality timing stages changed",
        )
        milestones_path = root / "milestones.jsonl"
        milestones_path.write_text(
            "\n".join(
                json.dumps(item)
                for item in (
                    event("node-a", trace, "candidate_generated", 10, 110),
                    event("node-a", trace, "notarization_certificate_observed", 20, 120),
                    event("node-a", trace, "finalization_certificate_observed", 30, 130),
                )
            )
            + "\n"
        )
        with milestones_path.open("a") as pending:
            pending.write('{"kind":"trace",')
        milestones = analyze_consensus_milestones([milestones_path], 100)
        require(
            (
                milestones.time_to_first_proposal_ns,
                milestones.time_to_first_notarization_certificate_ns,
                milestones.time_to_first_final_certificate_ns,
            )
            == (10, 20, 30),
            "consensus milestones are not distinct and ordered",
        )
        matched = []
        remote = analyze_live_finality(
            [first, second], wall_clocks_comparable=False, matched_events=matched
        )
        require(
            matched
            == [
                json.loads(first.read_text().splitlines()[0]),
                *map(json.loads, second.read_text().splitlines()[:3]),
            ],
            "finality archive did not retain the four actual trace records",
        )
        require(
            (remote.propagation_ns, remote.queueing_ns, remote.verification_ns) == (None, 7, 12),
            "remote transfer reported unqualified propagation or lost local timing",
        )
        late_sender = root / "late-sender.jsonl"
        late_sender.write_text(
            json.dumps(event("node-a", trace, "finality_broadcast_sent", 10, 200, 984260)) + "\n"
        )
        skewed = analyze_live_finality([late_sender, second], wall_clocks_comparable=False)
        require(
            skewed.payload_bytes == 984260 and skewed.propagation_ns is None,
            "remote clock skew invalidated an independently verified route",
        )
        remote_milestones = analyze_consensus_milestones(
            [milestones_path], 10_000, wall_clocks_comparable=False
        )
        require(
            remote_milestones.time_to_first_proposal_ns is None
            and remote_milestones.time_to_first_notarization_certificate_ns is None
            and remote_milestones.time_to_first_final_certificate_ns is None,
            "remote consensus milestones reported unqualified wall-clock timing",
        )
        try:
            analyze_consensus_milestones([first], 0, wall_clocks_comparable=False)
        except RuntimeError as exc:
            require("no candidate_generated milestone" in str(exc), "wrong missing-stage refusal")
        else:
            raise AssertionError("remote mode accepted missing consensus stages")

        for path in (second, milestones_path):
            with path.open("ab") as pending:
                pending.write(b"\n")
        for analyze in (
            lambda: analyze_live_finality([first, second]),
            lambda: analyze_consensus_milestones([milestones_path], 100),
        ):
            try:
                analyze()
            except json.JSONDecodeError:
                pass
            else:
                raise AssertionError("a complete malformed raw trace row was accepted")
        validate_node_isolation(
            [
                {
                    "db_root": f"db-{index}",
                    "adnl_identity": f"adnl-{index}",
                    "ports": [1000 + index * 3 + offset for offset in range(3)],
                    "log": f"log-{index}",
                    "trace": f"trace-{index}",
                    "resource_monitor": f"resource-{index}",
                }
                for index in range(3)
            ]
        )
        validate_lite_transport_source(ROOT)
        check_threshold_proposal_source_binding()
        asyncio.run(check_backends(root))
        asyncio.run(check_remote_clock_probe_refusals())
        shared_clock = sys.platform == "linux" and Path("/proc/self/ns/time").exists()
        if sys.platform == "linux":
            asyncio.run(check_resource_monitor_without_time_namespace(root))
            asyncio.run(check_remote_resource_identity(root, shared_clock=shared_clock))
        if shared_clock:
            asyncio.run(check_remote_clock_probe())
        else:
            write_resource_capture_fixture(root)
        check_resource_provenance_refusals(root)
        check_frozen_resource_capture(root)
        check_resource_window(root)
        check_resource_metrics(root)
        check_routed_inventory()
        asyncio.run(check_sustained_agreement())
        asyncio.run(check_sustained_transport_retry())
        asyncio.run(check_startup_transport_retry())
        asyncio.run(check_resource_monitor_terminal_record(root))
        asyncio.run(check_observer_retry_window_composition())
        check_sustained_summary()
        check_simplex_skip_run_correlation(root)
        check_persisted_finality_sample(root)
        check_workload_steady_masterchain_blocks()
        check_sustained_timing_split(root)
        check_workload_block_proofs(root)
        check_calibrated_proof_cli(root)
        check_candidate_carriers(root)
        check_latency_profile_binding()
        asyncio.run(check_initial_manifest_chain_identity(root))
        no_latency = load_latency_profile(
            ROOT / "test/pq-native/n6-scale-profiles/no-simulated-latency.json"
        )
        launch = load_latency_profile(ROOT / "test/pq-native/n6-scale-profiles/launch-default.json")
        require(
            no_latency.application == "none" and no_latency.one_way_latency_ms == [0.0, 0.0],
            "no-simulated-latency profile changed",
        )
        require(
            launch.application == "external-network-shaping",
            "launch latency profile is no longer externally applied",
        )
    print(
        "N6_CLUSTER_RUNNER_OK: local and remote-command backends share the manifest and evidence contract"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, RuntimeError, ValueError) as error:
        print(f"N6_CLUSTER_RUNNER_FAILURE: {error}", file=sys.stderr)
        raise SystemExit(1) from error
