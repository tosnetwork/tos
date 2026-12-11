"""Resource records captured on the same Linux host as the measured process."""

import hashlib
import json
import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .n6_host_io_metrics import linux_host_io_sample, summarize_steady_host_io
from .n6_host_network import linux_validator_links
from .n6_host_storage import linux_validator_storage
from .n6_resource_metrics import read_process_sample, summarize_steady_process


@dataclass(frozen=True)
class ResourceWindow:
    """Required sample coverage in the validator host's monotonic clock domain."""

    boot_id: str
    time_namespace_device: int
    time_namespace_inode: int
    start_monotonic_ns: int
    end_monotonic_ns: int
    max_sample_gap_ns: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.boot_id, str)
            or not self.boot_id
            or any(
                type(value) is not int or value < 0
                for value in (
                    self.time_namespace_device,
                    self.time_namespace_inode,
                    self.start_monotonic_ns,
                    self.end_monotonic_ns,
                    self.max_sample_gap_ns,
                )
            )
            or self.time_namespace_inode == 0
            or self.end_monotonic_ns <= self.start_monotonic_ns
            or self.max_sample_gap_ns == 0
        ):
            raise ValueError("invalid resource measurement window")


def resource_clock() -> dict[str, int]:
    return {"monotonic_ns": time.monotonic_ns(), "wall_unix_ns": time.time_ns()}


def stopped_sample(error: OSError) -> dict[str, object]:
    return {
        **resource_clock(),
        "kind": "resource_monitor_stopped",
        "reason": type(error).__name__,
        "detail": str(error),
    }


def _time_namespace(path: Path) -> tuple[int, int] | None:
    try:
        clock = path.stat()
    except FileNotFoundError:
        return None
    return clock.st_dev, clock.st_ino


class ResourceSampler:
    def __init__(
        self,
        pid: int,
        node_id: str,
        run_id: str | None,
        *,
        route_requirements: tuple[str, list[str]] | None = None,
    ) -> None:
        self.proc = Path(f"/proc/{pid}")
        stat = self._read_stat()
        with (self.proc / "exe").open("rb") as executable:
            identity = os.fstat(executable.fileno())
            self.executable_inode = identity.st_dev, identity.st_ino
            executable_sha256 = hashlib.file_digest(executable, "sha256").hexdigest()
        self.clock_identity = self._read_clock_identity()
        clock_device, clock_inode = self.clock_identity or (None, None)
        self.start_ticks = int(stat[19])
        self.cpu_affinity = sorted(os.sched_getaffinity(pid))
        storage = linux_validator_storage(pid)
        self.process = {
            "node_id": node_id,
            "run_id": run_id,
            "pid": pid,
            "start_ticks": self.start_ticks,
            "executable_sha256": executable_sha256,
            "sample_clock": (
                "shared_linux_monotonic"
                if self.clock_identity is not None
                else "unqualified_linux_monotonic"
            ),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "time_namespace_device": clock_device,
            "time_namespace_inode": clock_inode,
            "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
            "cpu_affinity": self.cpu_affinity,
            "storage": storage,
        }
        self.host_links: tuple[str, ...] = ()
        self.host_disks: tuple[str, ...] = ()
        if route_requirements is not None:
            network = linux_validator_links(pid, *route_requirements)
            self.process["network"] = network
            interfaces, topology = network.get("interfaces"), storage.get("block_topology")
            if isinstance(interfaces, dict) and isinstance(topology, dict):
                self.host_links = tuple(
                    name for name, row in interfaces.items() if not row["lower"] and row["physical"]
                )
                self.host_disks = tuple(
                    number for number, row in topology.items() if not row["backing"]
                )

    def _read_stat(self) -> list[str]:
        # The comm field is enclosed in parentheses and may itself contain spaces and ')' characters.
        return (self.proc / "stat").read_text().rpartition(") ")[2].split()

    def _read_clock_identity(self) -> tuple[int, int] | None:
        target_clock = _time_namespace(self.proc / "ns/time")
        sampler_clock = _time_namespace(Path("/proc/self/ns/time"))
        if target_clock != sampler_clock:
            raise ProcessLookupError("resource sampler and validator clock namespaces differ")
        return target_clock

    def sample(self) -> dict[str, object]:
        status = {}
        for line in (self.proc / "status").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in {"VmRSS", "VmHWM", "Threads"}:
                status[key] = value.strip()
        io = (self.proc / "io").read_text()
        stat = self._read_stat()
        executable = (self.proc / "exe").stat()
        if (
            int(stat[19]) != self.start_ticks
            or (
                executable.st_dev,
                executable.st_ino,
            )
            != self.executable_inode
        ):
            raise ProcessLookupError("resource monitor process identity changed")
        if sorted(os.sched_getaffinity(int(self.proc.name))) != self.cpu_affinity:
            raise ProcessLookupError("resource monitor process CPU affinity changed")
        if self._read_clock_identity() != self.clock_identity:
            raise ProcessLookupError("resource monitor clock namespace changed")
        hardware = {}
        if self.host_links and self.host_disks:
            try:
                hardware["host_io"] = linux_host_io_sample(self.host_links, self.host_disks)
            except (OSError, ValueError, IndexError) as error:
                hardware["host_io_error"] = str(error)
        return {
            **resource_clock(),
            "process": self.process,
            "status": status,
            "cpu_ticks": int(stat[11]) + int(stat[12]),
            "io": io,
            **hardware,
        }


def read_resource_capture(
    path: Path,
    node_id: str,
    run_id: str,
    *,
    require_complete: bool = False,
    window: ResourceWindow | None = None,
    metrics_bounds: tuple[int, int] | None = None,
    require_host_io: bool = False,
) -> dict[str, object]:
    """Bind raw resource samples to the requested run and one process lifetime."""
    if require_host_io and metrics_bounds is None:
        raise ValueError("steady host I/O verification requires calibrated metrics bounds")
    if metrics_bounds is not None and (
        window is None
        or not window.start_monotonic_ns
        <= metrics_bounds[0]
        < metrics_bounds[1]
        <= window.end_monotonic_ns
    ):
        raise ValueError(
            "calibrated steady resource interval is empty or outside the capture window"
        )
    metric_records = []
    device_records = []
    process = None
    samples = 0
    stopped = None
    last_monotonic_ns = None
    last_cpu_ticks = None
    first_bracketing_sample = None
    last_bracketing_sample = None
    largest_sample_gap = 0
    samples_in_window = 0
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for line in stream:
            if not line.endswith(b"\n"):
                if require_complete:
                    raise ValueError(
                        f"{path}: frozen resource capture has an incomplete final record"
                    )
                break
            digest.update(line)
            size += len(line)
            row = json.loads(line)
            if not isinstance(row, dict) or stopped is not None:
                raise ValueError(f"{path}: invalid resource record")
            if row.get("kind") == "resource_monitor_stopped":
                stopped = row
                continue
            identity = row.get("process")
            if (
                not isinstance(identity, dict)
                or identity.get("node_id") != node_id
                or identity.get("run_id") != run_id
                or (process is not None and identity != process)
            ):
                raise ValueError(f"{path}: resource sample identity differs")
            if process is None:
                executable_digest = identity.get("executable_sha256")
                if (
                    not isinstance(executable_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", executable_digest)
                    or not identity.get("boot_id")
                    or any(
                        type(identity.get(field)) is not int or identity[field] <= 0
                        for field in (
                            "pid",
                            "start_ticks",
                            "clock_ticks_per_second",
                        )
                    )
                ):
                    raise ValueError(f"{path}: invalid resource process provenance")
                namespace_inode = identity.get("time_namespace_inode")
                namespace_device = identity.get("time_namespace_device")
                unqualified = identity.get("sample_clock") == "unqualified_linux_monotonic"
                if unqualified:
                    if namespace_inode is not None or namespace_device is not None:
                        raise ValueError(
                            f"{path}: unqualified resource capture has namespace identity"
                        )
                elif type(namespace_inode) is not int or namespace_inode <= 0:
                    raise ValueError(f"{path}: invalid resource process provenance")
                if window is not None and (
                    identity.get("sample_clock") != "shared_linux_monotonic"
                    or identity["boot_id"] != window.boot_id
                    or namespace_device != window.time_namespace_device
                    or namespace_inode != window.time_namespace_inode
                ):
                    raise ValueError(f"{path}: resource clock identity differs from the window")
            monotonic_ns, cpu_ticks = row.get("monotonic_ns"), row.get("cpu_ticks")
            if (
                type(monotonic_ns) is not int
                or type(cpu_ticks) is not int
                or monotonic_ns < 0
                or cpu_ticks < 0
                or (last_monotonic_ns is not None and monotonic_ns <= last_monotonic_ns)
                or (last_cpu_ticks is not None and cpu_ticks < last_cpu_ticks)
            ):
                raise ValueError(f"{path}: resource sample counters are invalid")
            if window is not None:
                if monotonic_ns <= window.start_monotonic_ns:
                    first_bracketing_sample = monotonic_ns
                elif last_bracketing_sample is None and first_bracketing_sample is not None:
                    assert last_monotonic_ns is not None
                    largest_sample_gap = max(largest_sample_gap, monotonic_ns - last_monotonic_ns)
                if window.start_monotonic_ns <= monotonic_ns <= window.end_monotonic_ns:
                    samples_in_window += 1
                if monotonic_ns >= window.end_monotonic_ns and last_bracketing_sample is None:
                    last_bracketing_sample = monotonic_ns
            if (
                metrics_bounds is not None
                and metrics_bounds[0] <= monotonic_ns <= metrics_bounds[1]
            ):
                try:
                    metric_records.append(read_process_sample(row, monotonic_ns, cpu_ticks))
                    if require_host_io:
                        device_records.append((monotonic_ns, row.get("host_io")))
                except ValueError as error:
                    raise ValueError(f"{path}: {error}") from error
            process = identity
            last_monotonic_ns, last_cpu_ticks = monotonic_ns, cpu_ticks
            samples += 1
    if not samples:
        raise ValueError(f"{path} has no resource samples")
    result: dict[str, object] = {
        "process": process,
        "sample_count": samples,
        "terminal_error": stopped,
        "capture_sha256": digest.hexdigest(),
        "capture_bytes": size,
    }
    if window is not None:
        if first_bracketing_sample is None or last_bracketing_sample is None:
            raise ValueError(f"{path}: resource capture does not bracket the measurement window")
        if largest_sample_gap > window.max_sample_gap_ns:
            raise ValueError(f"{path}: resource sample gap exceeds the measurement limit")
        if samples_in_window < 2:
            raise ValueError(f"{path}: resource measurement window has fewer than two samples")
        result["window_coverage"] = {
            "start_monotonic_ns": window.start_monotonic_ns,
            "end_monotonic_ns": window.end_monotonic_ns,
            "first_bracketing_sample_ns": first_bracketing_sample,
            "last_bracketing_sample_ns": last_bracketing_sample,
            "largest_sample_gap_ns": largest_sample_gap,
            "samples_in_window": samples_in_window,
        }
    if metrics_bounds is not None:
        assert process is not None
        result["steady_process_metrics"] = summarize_steady_process(
            metric_records, process["clock_ticks_per_second"], metrics_bounds
        )
        if require_host_io:
            result["steady_host_io_metrics"] = summarize_steady_host_io(
                device_records, metrics_bounds
            )
    return result


def freeze_complete_jsonl(live_path: Path, frozen_path: Path) -> None:
    """Archive the complete rows present when the live stream is opened."""
    with live_path.open("rb") as source, frozen_path.open("xb") as destination:
        remaining = os.fstat(source.fileno()).st_size
        while remaining:
            line = source.readline(remaining)
            if not line.endswith(b"\n"):
                break
            destination.write(line)
            remaining -= len(line)


def freeze_resource_capture(
    live_path: Path, frozen_path: Path, node_id: str, run_id: str
) -> dict[str, object]:
    freeze_complete_jsonl(live_path, frozen_path)
    return read_resource_capture(frozen_path, node_id, run_id, require_complete=True)


def verify_frozen_resource_capture(
    path: Path,
    node_id: str,
    run_id: str,
    receipt: Mapping[str, object],
    *,
    window: ResourceWindow | None = None,
    metrics_bounds: tuple[int, int] | None = None,
    require_host_io: bool = False,
) -> dict[str, object]:
    verified = read_resource_capture(
        path,
        node_id,
        run_id,
        require_complete=True,
        window=window,
        metrics_bounds=metrics_bounds,
        require_host_io=require_host_io,
    )
    if verified["capture_sha256"] != receipt.get("capture_sha256") or verified[
        "capture_bytes"
    ] != receipt.get("capture_bytes"):
        raise ValueError(f"{path}: resource capture digest differs from the receipt")
    for field in ("process", "sample_count", "terminal_error"):
        if verified[field] != receipt.get(field):
            raise ValueError(f"{path}: resource {field} differs from the receipt")
    return verified
