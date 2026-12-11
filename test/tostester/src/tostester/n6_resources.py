"""Resource records captured on the same Linux host as the measured process."""

import hashlib
import json
import os
import re
import time
from collections.abc import Mapping
from pathlib import Path


def resource_clock() -> dict[str, int]:
    return {"monotonic_ns": time.monotonic_ns(), "wall_unix_ns": time.time_ns()}


def stopped_sample(error: OSError) -> dict[str, object]:
    return {
        **resource_clock(),
        "kind": "resource_monitor_stopped",
        "reason": type(error).__name__,
        "detail": str(error),
    }


class ResourceSampler:
    def __init__(self, pid: int, node_id: str, run_id: str | None) -> None:
        self.proc = Path(f"/proc/{pid}")
        stat = self._read_stat()
        with (self.proc / "exe").open("rb") as executable:
            identity = os.fstat(executable.fileno())
            self.executable_inode = identity.st_dev, identity.st_ino
            executable_sha256 = hashlib.file_digest(executable, "sha256").hexdigest()
        clock = (self.proc / "ns/time").stat()
        self.start_ticks = int(stat[19])
        self.process = {
            "node_id": node_id,
            "run_id": run_id,
            "pid": pid,
            "start_ticks": self.start_ticks,
            "executable_sha256": executable_sha256,
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "time_namespace_device": clock.st_dev,
            "time_namespace_inode": clock.st_ino,
            "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
        }

    def _read_stat(self) -> list[str]:
        # The comm field is enclosed in parentheses and may itself contain spaces and ')' characters.
        return (self.proc / "stat").read_text().rpartition(") ")[2].split()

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
        return {
            **resource_clock(),
            "process": self.process,
            "status": status,
            "cpu_ticks": int(stat[11]) + int(stat[12]),
            "io": io,
        }


def read_resource_capture(
    path: Path, node_id: str, run_id: str, *, require_complete: bool = False
) -> dict[str, object]:
    """Bind raw resource samples to the requested run and one process lifetime."""
    process = None
    samples = 0
    stopped = None
    last_monotonic_ns = None
    last_cpu_ticks = None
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
                            "time_namespace_inode",
                            "clock_ticks_per_second",
                        )
                    )
                ):
                    raise ValueError(f"{path}: invalid resource process provenance")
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
            process = identity
            last_monotonic_ns, last_cpu_ticks = monotonic_ns, cpu_ticks
            samples += 1
    if not samples:
        raise ValueError(f"{path} has no resource samples")
    return {
        "process": process,
        "sample_count": samples,
        "terminal_error": stopped,
        "capture_sha256": digest.hexdigest(),
        "capture_bytes": size,
    }


def freeze_resource_capture(
    live_path: Path, frozen_path: Path, node_id: str, run_id: str
) -> dict[str, object]:
    """Archive the complete rows present when the live stream is opened."""
    with live_path.open("rb") as source, frozen_path.open("xb") as destination:
        remaining = os.fstat(source.fileno()).st_size
        while remaining:
            line = source.readline(remaining)
            if not line.endswith(b"\n"):
                break
            destination.write(line)
            remaining -= len(line)
    return read_resource_capture(frozen_path, node_id, run_id, require_complete=True)


def verify_frozen_resource_capture(
    path: Path, node_id: str, run_id: str, receipt: Mapping[str, object]
) -> dict[str, object]:
    verified = read_resource_capture(path, node_id, run_id, require_complete=True)
    if verified["capture_sha256"] != receipt.get("capture_sha256") or verified[
        "capture_bytes"
    ] != receipt.get("capture_bytes"):
        raise ValueError(f"{path}: resource capture digest differs from the receipt")
    for field in ("process", "sample_count", "terminal_error"):
        if verified[field] != receipt.get(field):
            raise ValueError(f"{path}: resource {field} differs from the receipt")
    return verified
