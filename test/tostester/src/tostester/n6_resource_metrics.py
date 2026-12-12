"""Recompute per-process resource statistics inside a calibrated steady window."""

import re
from collections.abc import Mapping
from typing import NamedTuple


class ProcessSample(NamedTuple):
    monotonic_ns: int
    cpu_ticks: int
    rss_bytes: int
    read_bytes: int
    write_bytes: int


def read_process_sample(
    row: Mapping[str, object], monotonic_ns: int, cpu_ticks: int
) -> ProcessSample:
    status = row.get("status")
    rss = status.get("VmRSS") if isinstance(status, dict) else None
    match = re.fullmatch(r"([0-9]+) kB", rss) if isinstance(rss, str) else None
    if match is None:
        raise ValueError("steady resource sample has no valid VmRSS")
    io = row.get("io")
    counters: dict[str, int] = {}
    for line in io.splitlines() if isinstance(io, str) else ():
        key, _, value = line.partition(":")
        if key not in ("read_bytes", "write_bytes"):
            continue
        if key in counters or re.fullmatch(r"[0-9]+", value.strip()) is None:
            raise ValueError("steady resource sample has an invalid or duplicate I/O counter")
        counters[key] = int(value)
    if len(counters) != 2:
        raise ValueError("steady resource sample is missing I/O counters")
    return ProcessSample(
        monotonic_ns,
        cpu_ticks,
        int(match.group(1)) * 1024,
        counters["read_bytes"],
        counters["write_bytes"],
    )


def _percentiles(values: list[int]) -> dict[str, int]:
    ordered = sorted(values)
    return {
        f"p{percent}": ordered[(len(ordered) * percent + 99) // 100 - 1]
        for percent in (50, 95, 99, 100)
    }


def summarize_steady_process(
    records: list[ProcessSample], ticks_per_second: int, bounds: tuple[int, int]
) -> dict[str, object]:
    if len(records) < 2:
        raise ValueError("calibrated steady resource interval has fewer than two samples")
    cpu = []
    for left, right in zip(records, records[1:]):
        if right.read_bytes < left.read_bytes or right.write_bytes < left.write_bytes:
            raise ValueError("steady process I/O counters decreased")
        denominator = (right.monotonic_ns - left.monotonic_ns) * ticks_per_second
        numerator = (right.cpu_ticks - left.cpu_ticks) * 1_000_000_000_000
        cpu.append((numerator + denominator - 1) // denominator)
    first, last = records[0], records[-1]
    return {
        "start_monotonic_ns": bounds[0],
        "end_monotonic_ns": bounds[1],
        "first_sample_monotonic_ns": first.monotonic_ns,
        "last_sample_monotonic_ns": last.monotonic_ns,
        "sample_count": len(records),
        "interval_count": len(cpu),
        "cpu_millicores": _percentiles(cpu),
        "rss_bytes": _percentiles([record.rss_bytes for record in records]),
        "read_bytes_delta": last.read_bytes - first.read_bytes,
        "write_bytes_delta": last.write_bytes - first.write_bytes,
    }
