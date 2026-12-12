#!/usr/bin/env python3
"""Bind the complete N6 plan and its collector reports to out-of-band approvals."""

import argparse
import hashlib
import json
import math
import re
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any

# This CLI imports its sibling from the script directory.
from pq_measurement_manifest import (  # pyright: ignore[reportImplicitRelativeImport]
    ManifestError,
    audit_collection_matrix,
    is_sha256,
)

# Use the same stdlib-only scanner and block reconciliation as the collector.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "test/tostester/src"))
from tostester.n6_cluster import (  # noqa: E402
    reconcile_workload_blocks,
    workload_steady_masterchain_blocks,
)

# Version-17 validator descriptor IDs are separate from the CP49 admission bits.
# Keep this CLI usable with just the standard library. The intake tests pin these
# wire IDs independently and compare collector provisioning with the CP49 masks.
SUITE_IDS = {"mldsa44": 1, "mldsa65": 5, "mldsa87": 6}
NON_ROUTABLE_ZERO_NETWORK = IPv4Network("0.0.0.0/8")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"duplicate JSON member {key!r}")
        result[key] = value
    return result


def read_pinned(path: Path, expected: str, label: str) -> dict[str, Any]:
    if not is_sha256(expected):
        raise ManifestError(f"{label} requires a valid trusted SHA-256 digest")
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ManifestError(f"{label} is unreadable: {error}") from error
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ManifestError(f"{label} differs from its trusted digest")
    document = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(document, dict):
        raise ManifestError(f"{label} must be a JSON object")
    return document


def check_collector_report(
    report: dict[str, Any],
    row: dict[str, Any],
    planned: dict[str, Any],
    commit: str,
    validators: dict[str, str],
    workload_settings: dict[str, Any],
) -> None:
    if report.get("run_id") != row["collector_run_id"]:
        raise ManifestError("collector report describes a different collector run")
    isolation = planned["workload"] == "consensus-isolation"
    if not isolation and report["run_id"] != planned["run_id"]:
        raise ManifestError("workload report differs from its preregistered run ID")
    if report.get("git_commit" if isolation else "source_commit") != commit:
        raise ManifestError("collector report describes a different source commit")
    for field, label in (("global_id", "global ID"), ("global_version", "global version")):
        received = report.get(field)
        if type(received) is not int or received != planned[field]:
            raise ManifestError(f"collector report describes a different {label}")
    if report.get("validators") != len(validators):
        raise ManifestError("collector report has a different validator count")

    suite = planned["committee_suite"]
    expected_suites = tuple(SUITE_IDS.values()) if suite == "mixed" else (SUITE_IDS[suite],)
    expected_roster = [
        expected_suites[seat % len(expected_suites)] for seat in range(len(validators))
    ]
    roster = report.get("consensus_algorithm_ids_by_seat")
    if isolation and "consensus_algorithm_id" in report:
        if suite == "mixed" or "consensus_algorithm_ids_by_seat" in report:
            raise ManifestError("collector report describes a different committee suite")
        roster = [report["consensus_algorithm_id"]] * len(validators)
    if (
        not isinstance(roster, list)
        or any(type(value) is not int for value in roster)
        or roster != expected_roster
        or (not isolation and report.get("consensus_profile") != suite)
    ):
        raise ManifestError("collector report describes a different committee suite")

    if not isolation:
        schedule = {
            field: workload_settings[field]
            for field in (
                "warmup_duration_seconds",
                "measurement_duration_seconds",
                "drain_duration_seconds",
            )
        }
        stages = report.get("stages")
        if (
            report.get("workload_schedule") != schedule
            or not isinstance(stages, list)
            or len(stages) != 1
            or not isinstance(stages[0], dict)
            or stages[0].get("offered_rate") != workload_settings["target_transactions_per_second"]
        ):
            raise ManifestError("workload report differs from its preregistered load schedule")

    backend = report.get("backend")
    if (
        not isinstance(backend, dict)
        or backend.get("kind") != "remote-command"
        or backend.get("provisioning") != "external"
    ):
        raise ManifestError("collector report requires an externally routed backend")
    if backend.get("network_profile") != planned["network_profile"]:
        raise ManifestError("collector report describes a different network profile")
    nodes = backend.get("nodes")
    addresses = backend.get("node_ipv4")
    if (
        not isinstance(nodes, list)
        or not all(isinstance(name, str) for name in nodes)
        or not isinstance(addresses, dict)
        or sorted(nodes) != sorted(addresses)
    ):
        raise ManifestError("collector report lacks validator route information")
    for name, approved_address in validators.items():
        if name not in nodes or addresses.get(name) != approved_address:
            raise ManifestError(
                f"collector report differs from approved validator address for {name}"
            )
    for value in addresses.values():
        try:
            address = IPv4Address(value) if isinstance(value, str) else None
        except ValueError:
            address = None
        if (
            address is None
            or address.is_loopback
            or address in NON_ROUTABLE_ZERO_NETWORK
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
        ):
            raise ManifestError("collector report includes a non-routable backend IPv4")


def collector_fingerprint(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def check_workload_completion(
    stage: dict[str, Any], settings: dict[str, Any], validators: dict[str, str]
) -> str:
    # Same interval and attempt rules as n6_workload_contract, without loading
    # the chain decoder in this standard-library-only intake command.
    rate = settings["target_transactions_per_second"]
    seconds = settings["measurement_duration_seconds"]
    attempts = rate * (settings["warmup_duration_seconds"] + seconds)
    window = stage.get("workload_head_evidence")
    sample = stage.get("workload_persisted_finality")
    error = "incomplete workload observations"
    if not isinstance(window, dict) or not isinstance(sample, dict):
        raise ManifestError(error)
    start = window.get("steady_start_monotonic_ns")
    end = window.get("send_end_monotonic_ns")
    interval = (1_000_000_000 + rate - 1) // rate
    if (
        stage.get("workload") != "quantum"
        or any(
            type(stage.get(k)) is not int
            for k in (
                "messages_sent",
                "transfers_planned",
                "transfers_executed",
                "transfers_unaccounted",
                "blocks",
            )
        )
        or stage["messages_sent"] != attempts
        or stage["transfers_planned"] != attempts
        or not 0 <= stage["transfers_executed"] <= attempts
        or stage["transfers_unaccounted"] != attempts - stage["transfers_executed"]
        or stage["blocks"] <= 0
        or type(start) is not int
        or type(end) is not int
        or not 0 <= start < end
        or end - start < seconds * 1_000_000_000 - interval
    ):
        raise ManifestError(error)
    rows = sample.get("observations")
    ids = sample.get("validated_block_ids_by_node")
    if (
        not isinstance(rows, list)
        or len(rows) < 2
        or sample.get("backfilled_block_range") is not True
        or sample.get("expected_blocks") != len(rows)
        or not isinstance(ids, dict)
        or len(ids) != len(rows)
        or sample.get("validator_nodes") != sorted(validators)
    ):
        raise ManifestError(error)
    if window.get("observer_node") != f"node-{len(validators)}" or any(
        window.get(clock) != sample.get(clock)
        for clock in (
            "steady_start_unix_ns",
            "send_end_unix_ns",
            "steady_start_monotonic_ns",
            "send_end_monotonic_ns",
        )
    ):
        raise ManifestError(error)
    try:
        heads = workload_steady_masterchain_blocks(window)
        blocks = reconcile_workload_blocks(heads, ids, sorted(validators), complete=True)
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        raise ManifestError(error) from exc
    if (
        len(heads) < 2
        or sample.get("observed_head_heights") != [head.height for head in heads]
        or any(
            not isinstance(row, dict)
            or row.get("height") != block.height
            or row.get("block_id") != block.block_id
            for row, block in zip(rows, blocks, strict=True)
        )
    ):
        raise ManifestError(error)
    # Ignore metadata when recognizing another copy of the same observation.
    return collector_fingerprint([block.block_id for block in blocks])


def check_isolation_completion(
    result: dict[str, Any], manifest: dict[str, Any], row: dict[str, Any], seconds: int
) -> str:
    if result.get("run_id") != row["collector_run_id"]:
        raise ManifestError("isolation result describes a different collector run")
    if result.get("manifest_sha256") != row["report_sha256"]:
        raise ManifestError("isolation result does not bind the original manifest")
    if result.get("backend") != manifest["backend"]:
        raise ManifestError("isolation result describes a different backend")

    plan = manifest.get("sustained_observation")
    sample = result.get("sustained_observation")
    if not isinstance(plan, dict) or not isinstance(sample, dict):
        raise ManifestError("incomplete isolation observation")
    elapsed = sample.get("elapsed_seconds")
    if (
        plan.get("blocks") is not None
        or plan.get("seconds") != seconds
        or sample.get("configured_blocks") is not None
        or sample.get("configured_seconds") != seconds
        or type(elapsed) not in (int, float)
        or (type(elapsed) is float and not math.isfinite(elapsed))
        or elapsed < seconds
        or type(sample.get("masterchain_blocks_produced")) is not int
        or sample["masterchain_blocks_produced"] < 2
    ):
        raise ManifestError("incomplete isolation observation")

    start = sample.get("started_monotonic_ns")
    end = sample.get("finished_monotonic_ns")
    first = sample.get("start_height")
    last = sample.get("final_common_height")
    agreement = sample.get("agreement")
    heights = sample.get("per_node_final_height")
    if (
        type(start) is not int
        or type(end) is not int
        or start < 0
        or end - start < seconds * 1_000_000_000
        or (end - start) / 1_000_000_000 != elapsed
        or type(first) is not int
        or type(last) is not int
        or first < 0
        or last - first != sample["masterchain_blocks_produced"]
        or not isinstance(heights, dict)
        or not all(f"node-{seat}" in heights for seat in range(1, manifest["validators"] + 1))
        or any(type(h) is not int for h in heights.values())
        or min(heights.values()) != last
        or not isinstance(agreement, dict)
        or agreement.get("same_block_per_height") is not True
        or agreement.get("checked_through_height") != last
    ):
        raise ManifestError("incomplete isolation observation")
    blocks = agreement.get("block_ids")
    if not isinstance(blocks, dict) or last - first + 1 > len(blocks):
        raise ManifestError("incomplete isolation observation")
    for height in range(first, last + 1):
        block = blocks.get(str(height))
        if not isinstance(block, str) or not re.fullmatch(
            rf"\(-1,8000000000000000,{height}\):[0-9a-f]{{64}}:[0-9a-f]{{64}}", block
        ):
            raise ManifestError("incomplete isolation observation")

    events = result.get("finality_route_events")
    stages = (
        "finality_broadcast_sent",
        "peer_finality_broadcast_received",
        "peer_finality_verification_started",
        "peer_finality_broadcast_verified",
    )
    if (
        not isinstance(events, list)
        or len(events) != len(stages)
        or any(
            not isinstance(event, dict)
            or event.get("kind") != "trace"
            or event.get("stage") != stage
            or not isinstance(event.get("trace_id"), str)
            or not event["trace_id"]
            or event.get("node_id") not in manifest["backend"]["nodes"]
            or any(
                type(event.get(clock)) is not int or event[clock] < 0
                for clock in ("monotonic_ns", "wall_unix_ns")
            )
            for event, stage in zip(events, stages, strict=True)
        )
    ):
        raise ManifestError("isolation result lacks the completed finality route events")
    sent, received, started, verified = events
    trace_id = sent["trace_id"]
    verifier = received["node_id"]
    payload_bytes = sent.get("exact_bytes")
    queueing_ns = started["monotonic_ns"] - received["monotonic_ns"]
    verification_ns = verified["monotonic_ns"] - started["monotonic_ns"]
    if (
        any(event["trace_id"] != trace_id for event in events)
        or sent["node_id"] == verifier
        or verifier != started["node_id"]
        or verifier != verified["node_id"]
        or type(payload_bytes) is not int
        or payload_bytes <= 0
        or received.get("exact_bytes") != payload_bytes
        or queueing_ns < 0
        or verification_ns < 0
        or result.get("live_finality")
        != {
            "trace_id": trace_id,
            "sender_node": sent["node_id"],
            "verifier_node": verifier,
            "payload_bytes": payload_bytes,
            "propagation_ns": None,
            "queueing_ns": queueing_ns,
            "verification_ns": verification_ns,
        }
    ):
        raise ManifestError("isolation finality summary does not match the completed route events")
    # Compare the recorded observations independently of the run IDs, archive
    # paths and other metadata that can change when a result is copied.
    fields = ("trace_id", "stage", "node_id", "monotonic_ns", "wall_unix_ns", "exact_bytes")
    return collector_fingerprint(
        [{field: event.get(field) for field in fields} for event in events]
    )


def check_evidence_intake(args: argparse.Namespace) -> dict[str, Any]:
    approved = read_pinned(args.approved_plan, args.approved_plan_sha256, "approved plan")
    attested = read_pinned(
        args.evidence_index, args.attested_index_sha256, "attested evidence index"
    )
    plan = audit_collection_matrix(
        args.manifests,
        args.acceptance_criteria,
        args.test_matrix,
        args.host_inventory,
        args.n5_closure,
    )
    if approved != plan:
        raise ManifestError("collection does not match the externally approved plan")
    if type(attested.get("schema_version")) is not int or attested["schema_version"] != 1:
        raise ManifestError("evidence index requires schema version 1")
    if attested.get("approved_plan_sha256") != args.approved_plan_sha256:
        raise ManifestError("evidence index refers to a different approved plan")
    rows = attested.get("runs")
    if not isinstance(rows, list) or len(rows) != plan["run_count"]:
        raise ManifestError("evidence index must cover every planned run")
    inventory = read_pinned(
        args.host_inventory, plan["inputs"]["host_inventory_sha256"], "approved host inventory"
    )
    validators = {f"node-{host['slot']}": host["node_ipv4"] for host in inventory["hosts"]}
    planned_runs = {run["run_id"]: run for run in plan["runs"]}
    remaining = set(planned_runs)
    matrix = read_pinned(
        args.test_matrix, plan["inputs"]["test_matrix_sha256"], "approved test matrix"
    )
    workloads = {case["workload"]: case for case in matrix["cases"]}
    collector_ids: set[str] = set()
    report_digests: set[str] = set()

    for row in rows:
        if not isinstance(row, dict):
            raise ManifestError("evidence index run must be an object")
        run_id = row.get("run_id")
        if not isinstance(run_id, str) or run_id not in remaining:
            raise ManifestError("evidence index has an unknown or repeated planned run")
        remaining.remove(run_id)
        planned = planned_runs[run_id]
        if row.get("manifest_sha256") != planned["manifest_sha256"]:
            raise ManifestError(
                f"{run_id}: evidence index refers to a different collection manifest"
            )
        collector_id = row.get("collector_run_id")
        if (
            not isinstance(collector_id, str)
            or not collector_id
            or collector_id != collector_id.strip()
        ):
            raise ManifestError(f"{run_id}: invalid collector run ID")
        if collector_id in collector_ids:
            raise ManifestError(f"{run_id}: reused collector run ID")
        collector_ids.add(collector_id)
        report_sha256 = row.get("report_sha256")
        if not isinstance(report_sha256, str) or not is_sha256(report_sha256):
            raise ManifestError(f"{run_id}: invalid collector report digest")
        if report_sha256 in report_digests:
            raise ManifestError(f"{run_id}: reused collector report")
        report_digests.add(report_sha256)
        if planned["workload"] == "consensus-isolation":
            result_sha256 = row.get("result_sha256")
            if not isinstance(result_sha256, str) or not is_sha256(result_sha256):
                raise ManifestError(
                    f"{run_id}: isolation evidence requires a completed result digest"
                )
            if result_sha256 in report_digests:
                raise ManifestError(f"{run_id}: reused collector report")
            report_digests.add(result_sha256)

    report_contents: set[str] = set()
    for row in rows:
        run_id = row["run_id"]
        report_sha256 = row["report_sha256"]
        try:
            report = read_pinned(
                args.collector_reports / f"{report_sha256}.json",
                report_sha256,
                "collector report",
            )
            planned = planned_runs[run_id]
            check_collector_report(
                report,
                row,
                planned,
                plan["inputs"]["git_commit"],
                validators,
                workloads[planned["workload"]],
            )
            if planned["workload"] == "consensus-isolation":
                result_sha256 = row["result_sha256"]
                completed = read_pinned(
                    args.collector_reports / f"{result_sha256}.json",
                    result_sha256,
                    "completed isolation result",
                )
                fingerprint = check_isolation_completion(
                    completed,
                    report,
                    row,
                    workloads[planned["workload"]]["measurement_duration_seconds"],
                )
            else:
                fingerprint = check_workload_completion(
                    report["stages"][0], workloads[planned["workload"]], validators
                )
            if fingerprint in report_contents:
                raise ManifestError("reused completed collector observations")
            report_contents.add(fingerprint)
        except ManifestError as error:
            raise ManifestError(f"{run_id}: {error}") from error

    return {
        "schema_version": 1,
        "kind": "n6-release-evidence-intake",
        "approved_plan_sha256": args.approved_plan_sha256,
        "attested_index_sha256": args.attested_index_sha256,
        "case_count": plan["case_count"],
        "run_count": plan["run_count"],
        "git_commit": plan["inputs"]["git_commit"],
        "release_evidence_eligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--acceptance-criteria", type=Path, required=True)
    parser.add_argument("--test-matrix", type=Path, required=True)
    parser.add_argument("--host-inventory", type=Path, required=True)
    parser.add_argument("--n5-closure", type=Path, required=True)
    parser.add_argument("--approved-plan", type=Path, required=True)
    parser.add_argument(
        "--approved-plan-sha256", required=True, help="Owner approval via a trusted channel"
    )
    parser.add_argument("--evidence-index", type=Path, required=True)
    parser.add_argument(
        "--attested-index-sha256",
        required=True,
        help="Independent attestation via a trusted channel",
    )
    parser.add_argument(
        "--collector-reports",
        type=Path,
        required=True,
        help="Directory of SHA-256-named JSON reports",
    )
    parser.add_argument("manifests", type=Path, nargs="+")
    try:
        receipt = check_evidence_intake(parser.parse_args())
    except (ManifestError, OSError, UnicodeError, json.JSONDecodeError) as error:
        raise SystemExit(f"N6_RELEASE_EVIDENCE_INTAKE_FAILURE: {error}") from error
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
