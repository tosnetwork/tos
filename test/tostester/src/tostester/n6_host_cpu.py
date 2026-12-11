"""Collect and verify CPU and memory evidence on an N6 validator host."""

import os
import re
import subprocess
from pathlib import Path
from typing import Any


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def linux_cpu_evidence() -> dict[str, object]:
    cpuinfo = _read(Path("/proc/cpuinfo")) or ""
    models = sorted(set(re.findall(r"(?m)^model name\s*:\s*(.+)$", cpuinfo)))
    if not models:
        parts = set(re.findall(r"(?m)^CPU part\s*:\s*(\S+)$", cpuinfo))
        vendors = set(re.findall(r"(?m)^CPU implementer\s*:\s*(\S+)$", cpuinfo))
        if len(parts) == len(vendors) == 1:
            models = [f"ARM {next(iter(vendors))}:{next(iter(parts))}"]
    memory = re.search(r"(?m)^MemTotal:\s+(\d+) kB$", _read(Path("/proc/meminfo")) or "")
    sys_cpu = Path("/sys/devices/system/cpu")
    allowed = sorted(os.sched_getaffinity(0))
    topology = {}
    for cpu in allowed:
        root = sys_cpu / f"cpu{cpu}"
        topology[str(cpu)] = {
            "siblings": _read(root / "topology/thread_siblings_list"),
            "governor": _read(root / "cpufreq/scaling_governor"),
        }
    try:
        detected = subprocess.run(
            ["systemd-detect-virt"], capture_output=True, text=True, timeout=2, check=False
        )
        virtualization = {"status": detected.returncode, "kind": detected.stdout.strip()}
    except (OSError, subprocess.TimeoutExpired):
        virtualization = None
    return {
        "models": models,
        "mem_total_kib": int(memory[1]) if memory else None,
        "affinity_topology": topology,
        "intel_no_turbo": _read(sys_cpu / "intel_pstate/no_turbo"),
        "cpufreq_boost": _read(sys_cpu / "cpufreq/boost"),
        "virtualization": virtualization,
    }


def _siblings(value: object) -> frozenset[int]:
    if not isinstance(value, str) or not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", value):
        raise ValueError("missing or invalid Linux thread sibling list")
    threads = set()
    for entry in value.split(","):
        first, _, last = entry.partition("-")
        minimum, maximum = int(first), int(last or first)
        if not 0 <= minimum <= maximum < 65536:
            raise ValueError("invalid Linux thread sibling range")
        threads.update(range(minimum, maximum + 1))
    return frozenset(threads)


def verify_cpu_evidence(raw: Any, approved: dict[str, Any], affinity: Any) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise ValueError("CPU evidence is missing")
    model = approved.get("cpu_model")
    if not isinstance(model, str) or not model or raw.get("models") != [model]:
        raise ValueError("CPU model differs from the approved profile")
    if raw.get("virtualization") != {"status": 1, "kind": "none"}:
        raise ValueError("bare-metal CPU evidence is missing")
    memory = raw.get("mem_total_kib")
    if type(memory) is not int or memory * 1024 < 16 * 1024**3:
        raise ValueError("Linux-visible host memory is below the release minimum")
    intel, generic = raw.get("intel_no_turbo"), raw.get("cpufreq_boost")
    if not (
        (intel is not None or generic is not None)
        and intel in (None, "1")
        and generic in (None, "0")
    ):
        raise ValueError("CPU boost is enabled or unobserved")
    topology = raw.get("affinity_topology")
    if (
        not isinstance(topology, dict)
        or not isinstance(affinity, list)
        or not affinity
        or any(type(cpu) is not int or not 0 <= cpu < 65536 for cpu in affinity)
        or len(set(affinity)) != len(affinity)
    ):
        raise ValueError("CPU affinity topology is missing")
    groups: dict[int, frozenset[int]] = {}
    for cpu in affinity:
        info = topology.get(str(cpu))
        if not isinstance(info, dict) or info.get("governor") != "performance":
            raise ValueError("missing allowed CPU or non-performance CPU governor")
        group = _siblings(info.get("siblings"))
        if cpu not in group:
            raise ValueError("CPU topology does not include the observed thread")
        for sibling in group:
            if sibling in groups and groups[sibling] != group:
                raise ValueError("overlapping CPU sibling groups differ")
            groups[sibling] = group
    count = len(set(groups.values()))
    if count < 8:
        raise ValueError("fewer than eight physical CPU cores in the launch affinity")
    return {
        "cpu_model": model,
        "affinity_physical_cores": count,
        "memory_bytes": memory * 1024,
    }
