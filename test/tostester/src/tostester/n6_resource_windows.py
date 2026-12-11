"""Derive conservative resource windows from raw, paired N6 timing probes."""

import json
import re
from typing import Any

from .n6_clock import ClockProbe, bound_host_time
from .n6_resources import ResourceWindow


def _nonnegative_int(value: Any, field: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid clock timestamp or limit: {field}")
    return value


def _clock_id(clock: Any) -> str:
    if (
        not isinstance(clock, dict)
        or set(clock) != {"boot_id", "time_namespace_device", "time_namespace_inode"}
        or not isinstance(clock["boot_id"], str)
        or not clock["boot_id"]
        or type(clock["time_namespace_device"]) is not int
        or clock["time_namespace_device"] < 0
        or type(clock["time_namespace_inode"]) is not int
        or clock["time_namespace_inode"] <= 0
    ):
        raise ValueError("invalid probe clock identity")
    return json.dumps(clock, sort_keys=True)


def bind_workload_window(report: Any, limits: Any, run_id: str, stage_index: int) -> dict[str, Any]:
    """Select the measured steady window from the exact archived workload report."""
    if (
        not isinstance(report, dict)
        or report.get("run_id") != run_id
        or report.get("global_version") != 17
        or not isinstance(limits, dict)
        or limits.get("run_id") != run_id
    ):
        raise ValueError("workload report and clock limits do not identify the same v17 run")
    backend = report.get("backend")
    if (
        not isinstance(backend, dict)
        or backend.get("kind") != "remote-command"
        or backend.get("inventory_sha256") != limits.get("inventory_sha256")
    ):
        raise ValueError("workload report uses a different remote-command inventory")
    stages = report.get("stages")
    if not isinstance(stages, list) or not 0 <= stage_index < len(stages):
        raise ValueError("workload stage index is outside the archived report")
    stage = stages[stage_index]
    if not isinstance(stage, dict) or stage.get("valid") is False:
        raise ValueError("the archived workload stage is invalid")
    evidence = stage.get("workload_head_evidence")
    if not isinstance(evidence, dict):
        raise ValueError("workload stage has no steady send window")
    controller = report.get("controller_clock")
    _clock_id(controller)
    measured = {
        "controller_clock": controller,
        "start_monotonic_ns": _nonnegative_int(
            evidence.get("steady_start_monotonic_ns"), "steady_start_monotonic_ns"
        ),
        "end_monotonic_ns": _nonnegative_int(
            evidence.get("send_end_monotonic_ns"), "send_end_monotonic_ns"
        ),
    }
    if any(key in limits and limits[key] != value for key, value in measured.items()):
        raise ValueError("supplied clock window differs from the archived workload stage")
    return {**limits, **measured}


def validate_paired_probes(
    before: Any,
    after: Any,
    config: Any,
    run_id: str,
    *,
    expected_machine_identities: dict[str, str] | None = None,
) -> dict[str, tuple[ClockProbe, ClockProbe]]:
    if not isinstance(config, dict) or config.get("run_id") != run_id:
        raise ValueError("controller window does not identify the expected run")
    inventory = config.get("inventory_sha256")
    if not isinstance(inventory, str) or re.fullmatch(r"[0-9a-f]{64}", inventory) is None:
        raise ValueError("controller window does not name the expected inventory digest")
    controller = _clock_id(config.get("controller_clock"))
    for phase, batch in (("before", before), ("after", after)):
        if (
            not isinstance(batch, dict)
            or batch.get("run_id") != run_id
            or batch.get("inventory_sha256") != inventory
            or batch.get("phase") != phase
            or not isinstance(batch.get("probes"), dict)
        ):
            raise ValueError(f"{phase} probes do not identify the same run and inventory")
    if not before["probes"] or before["probes"].keys() != after["probes"].keys():
        raise ValueError("before and after probe rosters differ")
    if expected_machine_identities is not None and (
        expected_machine_identities.keys() != before["probes"].keys()
        or len(set(expected_machine_identities.values())) != len(expected_machine_identities)
        or any(
            re.fullmatch(r"[0-9a-f]{64}", value) is None
            for value in expected_machine_identities.values()
        )
    ):
        raise ValueError("probe roster differs from the approved machine identities")

    pairs = {}
    nonces: set[str] = set()
    boot_ids: set[str] = set()
    for node in before["probes"]:
        probes = []
        for phase, batch in (("before", before), ("after", after)):
            row = batch["probes"][node]
            if not isinstance(row, dict):
                raise ValueError(f"{node}: malformed {phase} clock probe")
            request = row.get("request")
            response = row.get("response")
            if not isinstance(request, dict) or not isinstance(response, dict):
                raise ValueError(f"{node}: malformed {phase} clock request or response")
            nonce = request.get("nonce")
            if (
                not isinstance(nonce, str)
                or re.fullmatch(r"[0-9a-f]{32}", nonce) is None
                or nonce in nonces
                or request
                != {
                    "operation": "clock_probe",
                    "run_id": run_id,
                    "node_name": node,
                    "phase": phase,
                    "nonce": nonce,
                }
                or any(response.get(key) != value for key, value in request.items())
            ):
                raise ValueError(f"{node}: {phase} clock request and response do not match")
            nonces.add(nonce)
            if _clock_id(row.get("controller_clock")) != controller:
                raise ValueError(f"{node}: controller clock differs from the approved window")
            if (
                expected_machine_identities is not None
                and response.get("machine_identity_sha256") != expected_machine_identities[node]
            ):
                raise ValueError(
                    f"{node}: {phase} clock probe differs from the approved machine identity"
                )
            host_clock = response.get("clock")
            probes.append(
                ClockProbe(
                    controller,
                    _clock_id(host_clock),
                    _nonnegative_int(row.get("controller_sent_ns"), "controller_sent_ns"),
                    _nonnegative_int(response.get("received_ns"), "received_ns"),
                    _nonnegative_int(response.get("sent_ns"), "sent_ns"),
                    _nonnegative_int(row.get("controller_received_ns"), "controller_received_ns"),
                )
            )
        first, last = probes
        boot_id = json.loads(first.host_clock_id)["boot_id"]
        if expected_machine_identities is not None and boot_id in boot_ids:
            raise ValueError(f"{node}: approved host seats share a kernel boot identity")
        boot_ids.add(boot_id)
        pairs[node] = (first, last)
    return pairs


def derive_resource_windows(
    before: Any,
    after: Any,
    config: Any,
    run_id: str,
    *,
    expected_machine_identities: dict[str, str] | None = None,
) -> tuple[dict[str, ResourceWindow], dict[str, dict[str, tuple[int, int]]]]:
    pairs = validate_paired_probes(
        before, after, config, run_id, expected_machine_identities=expected_machine_identities
    )
    start = _nonnegative_int(config.get("start_monotonic_ns"), "start_monotonic_ns")
    end = _nonnegative_int(config.get("end_monotonic_ns"), "end_monotonic_ns")
    max_width = _nonnegative_int(config.get("max_clock_uncertainty_ns"), "max_clock_uncertainty_ns")
    max_gap = _nonnegative_int(config.get("max_sample_gap_ns"), "max_sample_gap_ns")
    rate = _nonnegative_int(config.get("max_rate_error_ppm"), "max_rate_error_ppm")
    if end <= start or max_gap == 0:
        raise ValueError("invalid controller measurement window or sampling limit")
    windows = {}
    intervals = {}
    for node, (first, last) in pairs.items():
        start_bounds = bound_host_time(start, first, last, max_rate_error_ppm=rate)
        end_bounds = bound_host_time(end, first, last, max_rate_error_ppm=rate)
        if any(upper - lower > max_width for lower, upper in (start_bounds, end_bounds)):
            raise ValueError(f"{node}: calibrated clock uncertainty exceeds the approved limit")
        windows[node] = ResourceWindow(
            **json.loads(first.host_clock_id),
            start_monotonic_ns=start_bounds[0],
            end_monotonic_ns=end_bounds[1],
            max_sample_gap_ns=max_gap,
        )
        intervals[node] = {"start": start_bounds, "end": end_bounds}
    return windows, intervals
