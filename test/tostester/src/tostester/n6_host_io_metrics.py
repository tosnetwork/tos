"""Sample and independently summarize steady-window Linux device counters."""

import time
from pathlib import Path
from typing import Any

from .n6_host_network import linux_link_duplex


def linux_host_io_sample(interfaces: tuple[str, ...], disks: tuple[str, ...]) -> dict[str, object]:
    start = time.monotonic_ns()
    links = {}
    for name in interfaces:
        base = Path("/sys/class/net") / name
        if (base / "operstate").read_text().strip() != "up":
            raise OSError(f"physical interface {name} is no longer up")
        links[name] = {
            "ifindex": int((base / "ifindex").read_text()),
            "speed_mbps": int((base / "speed").read_text()),
            "rx_bytes": int((base / "statistics/rx_bytes").read_text()),
            "tx_bytes": int((base / "statistics/tx_bytes").read_text()),
            "duplex": linux_link_duplex(base),
        }
    block = {}
    for number in disks:
        base = Path("/sys/dev/block") / number
        values = (base / "stat").read_text().split()
        sequence = base / "diskseq"
        # Linux iostats field 10 is milliseconds doing I/O. Field 11 is weighted.
        block[number] = {
            "busy_ms": int(values[9]),
            "diskseq": int(sequence.read_text()) if sequence.exists() else None,
        }
    return {
        "start_monotonic_ns": start,
        "end_monotonic_ns": time.monotonic_ns(),
        "links": links,
        "disks": block,
    }


def _counter(record: Any, field: str) -> int:
    number = record.get(field) if isinstance(record, dict) else None
    if type(number) is not int or number < 0:
        raise ValueError(f"invalid steady host I/O counter {field}")
    return number


def _ppm(numerator: int, denominator: int) -> int:
    return (numerator * 1_000_000 + denominator - 1) // denominator


def summarize_steady_host_io(
    observations: list[tuple[int, Any]], bounds: tuple[int, int]
) -> dict[str, Any]:
    intervals = []
    for process_ns, raw in observations:
        if not isinstance(raw, dict):
            raise ValueError("steady host I/O snapshot is missing")
        start = _counter(raw, "start_monotonic_ns")
        end = _counter(raw, "end_monotonic_ns")
        if not start <= end <= process_ns:
            raise ValueError("steady host I/O snapshot timestamps are inconsistent")
        if start >= bounds[0] and end <= bounds[1]:
            links, disks = raw.get("links"), raw.get("disks")
            if not isinstance(links, dict) or not links or not isinstance(disks, dict) or not disks:
                raise ValueError("steady host I/O snapshot is missing links or disks")
            intervals.append((start, end, links, disks))
    if len(intervals) < 2:
        raise ValueError("steady interval has fewer than two complete host I/O snapshots")

    link_result: dict[str, dict[str, Any]] = {}
    disk_result: dict[str, int] = {}
    disk_sequences: dict[str, int | None] = {}
    for left, right in zip(intervals, intervals[1:]):
        duration = right[0] - left[1]
        if duration <= 0 or left[2].keys() != right[2].keys() or left[3].keys() != right[3].keys():
            raise ValueError("steady host I/O snapshots overlap or have different devices")
        for name, previous in left[2].items():
            current = right[2][name]
            speed = _counter(previous, "speed_mbps")
            index = _counter(previous, "ifindex")
            duplex = previous.get("duplex")
            if (
                not speed
                or not index
                or index != _counter(current, "ifindex")
                or speed != _counter(current, "speed_mbps")
                or duplex not in (None, "full", "half")
                or duplex != current.get("duplex")
            ):
                raise ValueError(f"{name}: host link identity or speed changed")
            peak = link_result.setdefault(
                name,
                {
                    "ifindex": index,
                    "speed_mbps": speed,
                    "duplex": duplex,
                    "rx_peak_ppm": 0,
                    "tx_peak_ppm": 0,
                    "shared_peak_ppm": 0,
                },
            )
            total = 0
            for direction in ("rx", "tx"):
                field = f"{direction}_bytes"
                delta = _counter(current, field) - _counter(previous, field)
                if delta < 0:
                    raise ValueError(f"{name}: host link byte counter decreased")
                label = f"{direction}_peak_ppm"
                # A bit per megabit/second takes 1000 nanoseconds.
                peak[label] = max(peak[label], _ppm(delta * 8 * 1000, speed * duration))
                total += delta
            peak["shared_peak_ppm"] = max(
                peak["shared_peak_ppm"], _ppm(total * 8 * 1000, speed * duration)
            )
        for number, previous in left[3].items():
            current = right[3][number]
            delta = _counter(current, "busy_ms") - _counter(previous, "busy_ms")
            sequence = previous.get("diskseq")
            if (
                (sequence is not None and (type(sequence) is not int or sequence <= 0))
                or (current.get("diskseq") != sequence)
                or delta < 0
            ):
                raise ValueError(f"{number}: block-device identity or busy counter changed")
            disk_result[number] = max(disk_result.get(number, 0), _ppm(delta * 1_000_000, duration))
            disk_sequences[number] = sequence
    return {
        "sample_count": len(intervals),
        "first_snapshot_monotonic_ns": intervals[0][0],
        "last_snapshot_monotonic_ns": intervals[-1][1],
        "link_bytes_peak_ppm": link_result,
        "disk_io_ticks_peak_ppm": disk_result,
        "disk_sequences": disk_sequences,
    }
