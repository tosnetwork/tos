"""Reconcile a measured transaction workload with its preregistered N6 case."""

import hashlib
import json
import re
from typing import Any

from pytosiq_core import Cell
from pytosiq_core.boc.deserialize import BocError
from pytosiq_core.tlb.block import BlockError
from pytosiq_core.tlb.config import ConfigParam8

from .pq_initial_validator import CONSENSUS_SUITE_BITS, MLDSA44, MLDSA65, MLDSA87

SUITES = {
    "mldsa44": (MLDSA44,),
    "mldsa65": (MLDSA65,),
    "mldsa87": (MLDSA87,),
    "mixed": (MLDSA44, MLDSA65, MLDSA87),
}


def _fields(obj: Any, key: str) -> dict[str, Any]:
    value = obj.get(key) if isinstance(obj, dict) else None
    if not isinstance(value, dict):
        raise ValueError(f"measurement evidence has no {key} object")
    return value


def _chain_cell(config: dict[str, Any], number: int) -> Cell:
    entry = _fields(config, str(number))
    try:
        cell = Cell.one_from_boc(bytes.fromhex(entry["boc"]))
    except (BocError, KeyError, TypeError, ValueError) as error:
        raise ValueError(f"workload has invalid raw CP{number} evidence") from error
    if cell.hash.hex() != entry.get("hash"):
        raise ValueError(f"workload CP{number} hash differs from its BOC")
    return cell


def verify_workload_contract(
    manifest: Any,
    host_inventory_bytes: bytes,
    report: Any,
    stage_index: int,
    expected_binary: str,
) -> dict[str, dict[str, Any]]:
    """Check the scheduled workload and return the approved hosts indexed by seat."""
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("schema_version")) is not int
        or manifest["schema_version"] != 1
        or manifest.get("mode") not in ("collection", "release")
        or manifest.get("dirty_tree") is not False
        or not isinstance(report, dict)
    ):
        raise ValueError("expected a frozen collection or release measurement manifest")
    commit = manifest.get("git_commit")
    if (
        not isinstance(commit, str)
        or re.fullmatch(r"[0-9a-f]{40}", commit) is None
        or report.get("source_commit") != commit
        or manifest.get("run_id") != report.get("run_id")
    ):
        raise ValueError("workload source commit or run differs from the measurement manifest")
    if (
        re.fullmatch(r"[0-9a-f]{64}", expected_binary) is None
        or _fields(manifest, "build").get("validator_engine_sha256") != expected_binary
    ):
        raise ValueError(
            "expected executing validator digest differs from the measurement manifest"
        )
    if manifest.get("host_inventory_sha256") != hashlib.sha256(host_inventory_bytes).hexdigest():
        raise ValueError("supplied host inventory digest differs from the measurement manifest")

    planned_chain = _fields(manifest, "chain")
    suite = planned_chain.get("committee_suite")
    seats = planned_chain.get("masterchain_committee_count")
    if (
        not isinstance(suite, str)
        or suite not in SUITES
        or type(seats) is not int
        or seats != 21
        or report.get("consensus_profile") != suite
        or report.get("validators") != seats
        or report.get("global_id") != planned_chain.get("global_id")
    ):
        raise ValueError(
            "workload committee size, suite or chain differs from the measurement manifest"
        )
    algorithms = SUITES[suite]
    if report.get("consensus_algorithm_ids_by_seat") != [
        algorithms[index % len(algorithms)] for index in range(seats)
    ]:
        raise ValueError("workload configured seat algorithms differ from the measurement manifest")
    live_config = _fields(report, "chain_config")
    version_cell = _chain_cell(live_config, 8)
    if len(version_cell.bits) != 104 or version_cell.refs:
        raise ValueError("invalid observed CP8 encoding")
    try:
        version = ConfigParam8.deserialize(version_cell.begin_parse())
    except BlockError as error:
        raise ValueError("invalid observed CP8 encoding") from error
    policy = _chain_cell(live_config, 49).begin_parse()
    mask = sum(CONSENSUS_SUITE_BITS[algorithm] for algorithm in algorithms)
    if (
        version.version != 17
        or policy.remaining_bits != 16
        or policy.remaining_refs
        or policy.load_uint(16) != (0xA200 | mask)
    ):
        raise ValueError("observed CP8 or CP49 differs from the scheduled v17 suite")

    backend = _fields(report, "backend")
    if backend.get("network_profile") != _fields(manifest, "network").get("profile_name"):
        raise ValueError("declared network profile differs from the measurement manifest")
    routed = _fields(backend, "node_ipv4")
    inventory = json.loads(host_inventory_bytes)
    hosts = inventory.get("hosts") if isinstance(inventory, dict) else None
    if not isinstance(hosts, list) or len(hosts) != seats:
        raise ValueError("measurement host inventory does not cover all validator seats")
    slots = set(range(1, seats + 1))
    identities: dict[str, str] = {}
    approved_hosts: dict[str, dict[str, Any]] = {}
    for host in hosts:
        slot = host.get("slot") if isinstance(host, dict) else None
        if type(slot) is not int or slot not in slots:
            raise ValueError("measurement host inventory has a missing or repeated slot")
        address = host.get("node_ipv4")
        if not isinstance(address, str) or not address or routed.get(f"node-{slot}") != address:
            raise ValueError(
                f"routed address differs from the measurement inventory at seat {slot}"
            )
        identity = host.get("machine_identity_sha256")
        if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
            raise ValueError(f"missing or invalid approved machine identity at seat {slot}")
        identities[f"node-{slot}"] = identity
        approved_hosts[f"node-{slot}"] = host
        slots.remove(slot)
    if len(set(identities.values())) != seats:
        raise ValueError("measurement host inventory repeats an approved machine identity")

    planned = _fields(manifest, "workload")
    if planned.get("profile") not in ("target-load", "high-load"):
        raise ValueError("transaction workload evidence requires a target-load or high-load case")
    if not isinstance(report.get("stages"), list) or not 0 <= stage_index < len(report["stages"]):
        raise ValueError("measurement stage index is invalid")
    schedule = _fields(report, "workload_schedule")
    for field in (
        "warmup_duration_seconds",
        "measurement_duration_seconds",
        "drain_duration_seconds",
    ):
        planned_duration = planned.get(field)
        minimum = 0 if field == "warmup_duration_seconds" else 1
        if (
            type(planned_duration) is not int
            or planned_duration < minimum
            or planned_duration != schedule.get(field)
        ):
            raise ValueError(f"workload {field} differs from the measurement manifest")
    rate = planned.get("target_transactions_per_second")
    stage = report["stages"][stage_index]
    if (
        not isinstance(stage, dict)
        or type(rate) is not int
        or rate <= 0
        or stage.get("offered_rate") != rate
    ):
        raise ValueError("workload offered rate differs from the measurement manifest")
    measurement_seconds = planned["measurement_duration_seconds"]
    attempts = rate * (planned["warmup_duration_seconds"] + measurement_seconds)
    if type(stage.get("messages_sent")) is not int or stage["messages_sent"] != attempts:
        raise ValueError("workload amount differs from the scheduled send count")
    measured = _fields(stage, "workload_head_evidence")
    start = measured.get("steady_start_monotonic_ns")
    end = measured.get("send_end_monotonic_ns")
    # At this rate the final attempt is scheduled one interval before the
    # nominal end. It must still fall inside the recorded monotonic window.
    send_interval_ns = (1_000_000_000 + rate - 1) // rate
    if (
        type(start) is not int
        or type(end) is not int
        or start < 0
        or end <= start
        or end - start < measurement_seconds * 1_000_000_000 - send_interval_ns
    ):
        raise ValueError("observed steady send window was too short for the measurement manifest")
    return approved_hosts
