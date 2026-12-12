"""Evaluate the independently replayed N6 resource metrics against approved limits."""

import hashlib
import json
from decimal import Decimal
from fractions import Fraction
from typing import Any

RESOURCE_LIMITS = (
    "max_cpu_fraction",
    "max_rss_fraction",
    "max_network_fraction",
    "max_disk_busy_fraction",
)


def read_approved_criteria(
    raw: bytes, expected_sha256: Any, hardware_profile: Any
) -> dict[str, Any]:
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("resource thresholds do not match the approved criteria digest")
    criteria = json.loads(raw, parse_float=Decimal)
    if (
        not isinstance(criteria, dict)
        or type(criteria.get("schema_version")) is not int
        or criteria["schema_version"] != 1
        or not isinstance(hardware_profile, str)
        or not hardware_profile
        or hardware_profile == "OWNER_REVIEW_REQUIRED"
        or criteria.get("release_hardware_profile") != hardware_profile
    ):
        raise ValueError("resource thresholds do not name the approved hardware profile")
    return criteria


def approved_resource_limits(
    raw: bytes, expected_sha256: Any, hardware_profile: Any
) -> dict[str, Decimal]:
    criteria = read_approved_criteria(raw, expected_sha256, hardware_profile)
    limits = {}
    for name in RESOURCE_LIMITS:
        value = criteria.get(name)
        if type(value) is int:
            value = Decimal(value)
        if not isinstance(value, Decimal) or not value.is_finite() or not 0 < value <= 1:
            raise ValueError(f"invalid approved resource threshold {name}")
        limits[name] = value
    return limits


def approved_finality_limit(raw: bytes, expected_sha256: Any, hardware_profile: Any) -> Decimal:
    criteria = read_approved_criteria(raw, expected_sha256, hardware_profile)
    return _approved_duration_ms(criteria, "max_p99_persisted_finality_ms")


def approved_stall_limit(raw: bytes, expected_sha256: Any, hardware_profile: Any) -> Decimal:
    criteria = read_approved_criteria(raw, expected_sha256, hardware_profile)
    return _approved_duration_ms(criteria, "max_finalized_height_stall_ms")


def _approved_duration_ms(criteria: dict[str, Any], name: str) -> Decimal:
    value = criteria.get(name)
    if type(value) is int:
        value = Decimal(value)
    if not isinstance(value, Decimal) or not value.is_finite() or value <= 0:
        raise ValueError(f"invalid approved {name}")
    return value


def _reading(row: Any, field: str, *, positive: bool = False) -> int:
    value = row.get(field) if isinstance(row, dict) else None
    if type(value) is not int or value < int(positive):
        raise ValueError(f"missing or invalid resource measurement {field}")
    return value


def evaluate_host_resources(
    approved: dict[str, Any],
    observed_cpu: dict[str, Any],
    replay: dict[str, Any],
    limits: dict[str, Decimal],
) -> dict[str, Any]:
    cores = min(
        _reading(approved, "physical_cores", positive=True),
        _reading(observed_cpu, "affinity_physical_cores", positive=True),
    )
    memory = min(
        _reading(approved, "memory_bytes", positive=True),
        _reading(observed_cpu, "memory_bytes", positive=True),
    )
    rated_link = _reading(approved, "network_link_mbps", positive=True)
    process = replay["steady_process_metrics"]
    devices = replay["steady_host_io_metrics"]
    link_fractions = []
    for link in devices["link_bytes_peak_ppm"].values():
        if link.get("duplex") == "full":
            peak = max(_reading(link, "rx_peak_ppm"), _reading(link, "tx_peak_ppm"))
        elif link.get("duplex") == "half":
            peak = _reading(link, "shared_peak_ppm")
        else:
            raise ValueError("link duplex is required for resource threshold evaluation")
        speed = _reading(link, "speed_mbps", positive=True)
        link_fractions.append(Fraction(peak * speed, 1_000_000 * rated_link))
    disks = devices["disk_io_ticks_peak_ppm"]
    if not link_fractions or not disks:
        raise ValueError("resource threshold evaluation requires both link and disk evidence")
    fractions = {
        "max_cpu_fraction": Fraction(_reading(process["cpu_millicores"], "p100"), cores * 1000),
        "max_rss_fraction": Fraction(_reading(process["rss_bytes"], "p100"), memory),
        "max_network_fraction": max(link_fractions),
        "max_disk_busy_fraction": Fraction(
            max(_reading(disks, device) for device in disks), 1_000_000
        ),
    }
    checks = {}
    for key, observed in fractions.items():
        ppm = observed * 1_000_000
        checks[key] = {
            "peak_ppm": (ppm.numerator + ppm.denominator - 1) // ppm.denominator,
            "limit_fraction": str(limits[key]),
            "passed": observed <= limits[key],
        }
    return {
        "passed": all(check["passed"] for check in checks.values()),
        "checks": checks,
        "capacity": {
            "physical_cores": cores,
            "memory_bytes": memory,
            "network_link_mbps": rated_link,
        },
    }
