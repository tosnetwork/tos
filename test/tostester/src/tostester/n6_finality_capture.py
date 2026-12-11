"""Freeze and replay the workload's primary consensus and persistence records."""

import hashlib
import json
import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any

from .n6_clock import ClockInterval, ClockProbe, bound_controller_time, bound_elapsed
from .n6_cluster import (
    _complete_jsonl_lines,
    _persisted_finality_sample,
    _persisted_percentiles_ms,
    _structured_masterchain_timing,
    reconcile_workload_blocks,
    workload_steady_masterchain_blocks,
)
from .n6_resources import freeze_complete_jsonl


def _sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _finality_path(root: Path, node: str, kind: str) -> Path:
    if re.fullmatch(r"node-[1-9][0-9]*", node) is None:
        raise ValueError("invalid archived finality node name")
    return root / "measurement-finality" / node / f"{kind}.jsonl"


def freeze_workload_finality(
    output: Path,
    run_id: str,
    session_logs: dict[str, Path],
    traces: dict[str, Path],
) -> tuple[dict[str, Path], dict[str, Path], dict[str, Any]]:
    if not session_logs or session_logs.keys() != traces.keys():
        raise ValueError("finality capture requires matching session logs and traces")
    frozen_sessions, frozen_traces, receipts = {}, {}, {}
    for node, session in sorted(session_logs.items()):
        receipts[node] = {}
        for kind, source, target in (
            ("session", session, frozen_sessions),
            ("trace", traces[node], frozen_traces),
        ):
            path = _finality_path(output, node, kind)
            path.parent.mkdir(parents=True, exist_ok=True)
            freeze_complete_jsonl(source, path)
            target[node] = path
            receipts[node][kind] = _sha256(path)
    return (
        frozen_sessions,
        frozen_traces,
        {"schema_version": 1, "run_id": run_id, "nodes": receipts},
    )


def replay_workload_finality(root: Path, report: dict[str, Any], run_id: str) -> dict[str, Any]:
    root = root.resolve()
    if not isinstance(report, dict):
        raise ValueError("workload report must be an object")
    capture = report.get("finality_capture")
    if (
        not isinstance(capture, dict)
        or capture.get("schema_version") != 1
        or capture.get("run_id") != run_id
        or report.get("run_id") != run_id
        or not isinstance(capture.get("nodes"), dict)
        or not capture["nodes"]
        or len(capture["nodes"]) != report.get("validators")
    ):
        raise ValueError("workload finality capture does not describe the expected run and roster")
    nodes = capture["nodes"]
    sessions, traces = {}, {}
    receipts = {}
    for node, records in nodes.items():
        if not isinstance(records, dict) or set(records) != {"session", "trace"}:
            raise ValueError(f"{node}: missing archived finality inputs")
        for kind, paths in (("session", sessions), ("trace", traces)):
            path = _finality_path(root, node, kind)
            if path.resolve() != path or _sha256(path) != records[kind]:
                raise ValueError(f"{node}: archived {kind} digest differs from the workload report")
            paths[node] = path
            receipts[path] = records[kind]
    stages = report.get("stages")
    if not isinstance(stages, list) or not stages:
        raise ValueError("workload finality capture has no stages")
    selected = {}
    per_stage = []
    for stage in stages:
        if not isinstance(stage, dict) or not isinstance(
            stage.get("workload_persisted_finality"), dict
        ):
            raise ValueError("workload stage has no persisted finality report")
        claimed = stage["workload_persisted_finality"]
        observed = workload_steady_masterchain_blocks(stage["workload_head_evidence"])
        validated = claimed.get("validated_block_ids_by_node")
        complete = claimed.get("backfilled_block_range", False)
        if (
            claimed.get("validator_nodes") != sorted(nodes)
            or not isinstance(validated, dict)
            or type(complete) is not bool
            or (
                complete
                and claimed.get("observed_head_heights") != [block.height for block in observed]
            )
        ):
            raise ValueError("archived workload heads do not match each validator's block IDs")
        blocks = reconcile_workload_blocks(observed, validated, sorted(nodes), complete)
        for block in blocks:
            if selected.setdefault(block.height, block.block_id) != block.block_id:
                raise ValueError("archived stages disagree on a masterchain block ID")
        per_stage.append((observed, blocks, claimed))
    consensus = _structured_masterchain_timing(sessions, selected) if selected else {}
    results = []
    for observed, blocks, claimed in per_stage:
        sample = _persisted_finality_sample(traces, blocks, consensus)
        coverage = sample["validator_marker_coverage"]["nodes"]
        declared = claimed["validator_marker_coverage"]["nodes"]
        if (
            sample["distribution_ms"] != claimed["distribution_ms"]
            or set(coverage) != set(declared)
            or any(
                coverage[node][field] != declared[node][field]
                for node in coverage
                for field in ("expected_markers", "observed_markers")
            )
        ):
            raise ValueError(
                "raw finality replay differs from the reported distribution or coverage"
            )
        sample["unobserved_heights_between_heads"] = (
            observed[-1].height - observed[0].height + 1 - len(observed) if observed else 0
        )
        sample["backfilled_heights"] = len(blocks) - len(observed)
        results.append(sample)
    if any(_sha256(path) != digest for path, digest in receipts.items()):
        raise ValueError("finality capture changed during replay")
    return {"run_id": run_id, "stages": results, "release_evidence_eligible": False}


def _calibrated_event_bounds(
    seats: Iterable[str],
    probes: dict[str, tuple[ClockProbe, ClockProbe]],
    process_clocks: dict[str, str],
    *,
    max_rate_error_ppm: int,
    max_clock_uncertainty_ns: int,
) -> Callable[[str, int], ClockInterval]:
    if probes.keys() != set(seats) or process_clocks.keys() != probes.keys():
        raise ValueError("finality probes and process clocks must cover the replayed committee")
    for node, (first, last) in probes.items():
        if (
            first.host_clock_id != process_clocks[node]
            or last.host_clock_id != process_clocks[node]
        ):
            raise ValueError(f"{node}: calibrated clock differs from the measured process")
    if type(max_clock_uncertainty_ns) is not int or max_clock_uncertainty_ns < 0:
        raise ValueError("invalid finality clock uncertainty bound")

    def bound(node: str, time_ns: int) -> ClockInterval:
        interval = bound_controller_time(
            time_ns, process_clocks[node], *probes[node], max_rate_error_ppm=max_rate_error_ppm
        )
        if interval.latest_ns - interval.earliest_ns > max_clock_uncertainty_ns:
            raise ValueError("finality event clock uncertainty exceeds the approved limit")
        return interval

    return bound


def bound_workload_finality(
    sample: dict[str, Any],
    probes: dict[str, tuple[ClockProbe, ClockProbe]],
    process_clocks: dict[str, str],
    *,
    max_rate_error_ppm: int,
    max_clock_uncertainty_ns: int,
) -> dict[str, Any]:
    """Bound proposal-to-marker time using the frozen trace and verified process clocks."""
    seats = sample["validator_marker_coverage"]["nodes"]
    bound = _calibrated_event_bounds(
        seats,
        probes,
        process_clocks,
        max_rate_error_ppm=max_rate_error_ppm,
        max_clock_uncertainty_ns=max_clock_uncertainty_ns,
    )
    observations = []
    upper_times: dict[str, list[float]] = {node: [] for node in seats}
    for row in sample["observations"]:
        proposer, proposed_at = row.get("proposer_node"), row.get("generated_monotonic_ns")
        try:
            if proposer not in seats or proposed_at is None:
                raise ValueError("missing verified proposal timestamp")
            proposed = bound(proposer, proposed_at)
        except ValueError as error:
            observations.append(
                {
                    "block_id": row["block_id"],
                    "height": row["height"],
                    "reason": str(error),
                    "markers": {},
                }
            )
            continue
        markers = {}
        for node in seats:
            marker = row["validator_markers"][node]
            try:
                written_at = marker.get("marker_monotonic_ns")
                if written_at is None:
                    raise ValueError(marker.get("reason", "missing persisted marker"))
                persisted = bound(node, written_at)
                earliest, latest = bound_elapsed(proposed, persisted)
            except ValueError as error:
                markers[node] = {"reason": str(error)}
            else:
                markers[node] = {
                    "lower_ns": earliest,
                    "upper_ns": latest,
                    "persisted_controller_earliest_ns": persisted.earliest_ns,
                    "persisted_controller_latest_ns": persisted.latest_ns,
                }
                upper_times[node].append(latest / 1_000_000)
        observations.append(
            {"block_id": row["block_id"], "height": row["height"], "markers": markers}
        )
    return {
        "expected_blocks": len(observations),
        "all_markers_bounded": bool(observations)
        and all(len(times) == len(observations) for times in upper_times.values()),
        "upper_ms_by_validator": {
            node: _persisted_percentiles_ms(times) for node, times in upper_times.items()
        },
        "observations": observations,
    }


def bound_candidate_carriers(
    carriers: list[dict[str, Any]],
    probes: dict[str, tuple[ClockProbe, ClockProbe]],
    process_clocks: dict[str, str],
    *,
    steady_start_ns: int,
    steady_end_ns: int,
    max_rate_error_ppm: int,
    max_clock_uncertainty_ns: int,
) -> dict[str, Any]:
    """Bound overlay submission-to-authenticated-receive time for each expected peer."""
    if (
        type(steady_start_ns) is not int
        or type(steady_end_ns) is not int
        or not 0 <= steady_start_ns < steady_end_ns
    ):
        raise ValueError("invalid candidate carrier measurement window")
    bound = _calibrated_event_bounds(
        process_clocks,
        probes,
        process_clocks,
        max_rate_error_ppm=max_rate_error_ppm,
        max_clock_uncertainty_ns=max_clock_uncertainty_ns,
    )
    observations = []
    expected = dict.fromkeys(process_clocks, 0)
    upper_times: dict[str, list[float]] = {node: [] for node in process_clocks}
    uncertain_sends = 0
    in_window = 0
    for carrier in carriers:
        proposer = carrier["proposer_node"]
        times = carrier["received_monotonic_ns_by_node"]
        if (
            proposer not in process_clocks
            or proposer in times
            or not times.keys() <= process_clocks.keys()
        ):
            raise ValueError("candidate carrier receipt has a node outside its expected route")
        peers = {}
        row = {**carrier, "deliveries": peers}
        observations.append(row)
        try:
            sent = bound(proposer, carrier["sent_monotonic_ns"])
        except ValueError as error:
            row["reason"] = str(error)
            uncertain_sends += 1
            continue
        if sent.latest_ns < steady_start_ns or sent.earliest_ns > steady_end_ns:
            row["reason"] = "candidate send outside the steady window"
            continue
        if not steady_start_ns <= sent.earliest_ns <= sent.latest_ns <= steady_end_ns:
            row["reason"] = "candidate send uncertainty crosses the steady window edge"
            uncertain_sends += 1
            continue
        in_window += 1
        for node in sorted(process_clocks.keys() - {proposer}):
            expected[node] += 1
            if node not in times:
                peers[node] = {"reason": "missing authenticated candidate receive"}
                continue
            try:
                earliest, latest = bound_elapsed(sent, bound(node, times[node]))
            except ValueError as error:
                peers[node] = {"reason": str(error)}
            else:
                peers[node] = {"lower_ns": earliest, "upper_ns": latest}
                upper_times[node].append(latest / 1_000_000)
    return {
        "in_window_candidates": in_window,
        "unclassified_sends": uncertain_sends,
        "all_deliveries_bounded": bool(in_window)
        and not uncertain_sends
        and all(len(upper_times[node]) == count for node, count in expected.items()),
        "nodes": {
            node: {
                "expected_deliveries": count,
                "bounded_deliveries": len(upper_times[node]),
                "upper_distribution_ms": _persisted_percentiles_ms(upper_times[node]),
            }
            for node, count in sorted(expected.items())
        },
        "observations": observations,
    }


def evaluate_workload_finality(calibrated: dict[str, Any], max_p99_ms: Decimal) -> dict[str, Any]:
    """Apply the approved p99 limit to every seat, including incomplete samples."""
    limit_ns = Fraction(max_p99_ms) * 1_000_000
    observations = calibrated["observations"]
    seats = {}
    for node in calibrated["upper_ms_by_validator"]:
        upper_ns = sorted(
            marker["upper_ns"]
            for row in observations
            if "upper_ns" in (marker := row["markers"].get(node, {}))
        )
        count = len(upper_ns)
        p99 = upper_ns[(99 * count + 99) // 100 - 1] if count else None
        seats[node] = {
            "bounded_markers": count,
            "missing_bounds": len(observations) - count,
            "p99_upper_ns": p99,
            "passed": p99 is not None and count == len(observations) and p99 <= limit_ns,
        }
    return {
        "max_p99_persisted_finality_ms": str(max_p99_ms),
        "passed": bool(seats) and all(seat["passed"] for seat in seats.values()),
        "nodes": seats,
    }


def evaluate_finalized_height_stall(
    calibrated: dict[str, Any], start_ns: int, end_ns: int, max_stall_ms: Decimal
) -> dict[str, Any]:
    """Bound elapsed time between consecutive durable heights over the steady window."""
    if type(start_ns) is not int or type(end_ns) is not int or not 0 <= start_ns < end_ns:
        raise ValueError("invalid finality stall measurement window")
    limit_ns = Fraction(max_stall_ms) * 1_000_000
    observations = calibrated["observations"]
    heights = [row["height"] for row in observations]
    fully_observed = bool(heights) and all(
        following == prior + 1 for prior, following in zip(heights, heights[1:])
    )
    seats = {}
    for node in calibrated["upper_ms_by_validator"]:
        spans = []
        for row in observations:
            marker = row["markers"].get(node, {})
            if "persisted_controller_earliest_ns" in marker:
                earliest = marker["persisted_controller_earliest_ns"]
                latest = marker["persisted_controller_latest_ns"]
                spans.append(
                    (max(start_ns, min(earliest, end_ns)), max(start_ns, min(latest, end_ns)))
                )
        complete = fully_observed and len(spans) == len(heights)
        ordered = [(start_ns, start_ns), *spans, (end_ns, end_ns)]
        causal = True
        earliest_possible = start_ns
        for earliest, latest in ordered:
            earliest_possible = max(earliest_possible, earliest)
            causal = causal and earliest_possible <= latest
        upper = max(current[1] - previous[0] for previous, current in zip(ordered, ordered[1:]))
        seats[node] = {
            "bounded_markers": len(spans),
            "expected_blocks": len(heights),
            "causal_order_possible": causal,
            "max_stall_upper_ns": upper,
            "passed": complete and causal and upper <= limit_ns,
        }
    return {
        "max_finalized_height_stall_ms": str(max_stall_ms),
        "consecutive_heights_complete": fully_observed,
        "passed": bool(seats) and all(seat["passed"] for seat in seats.values()),
        "nodes": seats,
    }


def verify_workload_block_proofs(
    result: dict[str, Any],
    material: Path,
    verifier: Path,
    verifier_sha256: str,
    anchor: Path,
    anchor_sha256: str,
) -> dict[str, Any]:
    """Verify raw PQ finality proofs for every distinct masterchain head used by replay."""
    return _workload_block_proofs(
        result["stages"], material, verifier, verifier_sha256, anchor, anchor_sha256
    )


def verify_candidate_carriers(
    root: Path, report: dict[str, Any], finality: dict[str, Any]
) -> list[dict[str, Any]]:
    """Match authenticated candidate payloads to the raw replay's finalized block IDs."""
    observations = {}
    for stage in finality["stages"]:
        for row in stage["observations"]:
            candidate = row.get("candidate_trace_id")
            if not isinstance(candidate, str) or row.get("proposer_node") is None:
                raise ValueError(
                    f"{row['block_id']}: candidate carrier lacks an identified proposer"
                )
            previous = observations.setdefault(candidate, row)
            if (
                previous["block_id"] != row["block_id"]
                or previous["proposer_node"] != row["proposer_node"]
            ):
                raise ValueError(
                    f"{candidate}: finalized candidate carrier has conflicting identities"
                )
    if not observations:
        raise ValueError("no finalized candidates have an identified proposer for carrier replay")
    traffic: dict[tuple[str, str], dict[str, tuple[int, int]]] = {}
    root = root.resolve(strict=True)
    for node, digests in report["finality_capture"]["nodes"].items():
        path = _finality_path(root, node, "trace")
        if path.resolve() != path or _sha256(path) != digests["trace"]:
            raise ValueError(f"{node}: candidate carrier trace digest differs")
        for _, line in _complete_jsonl_lines(path):
            event = json.loads(line)
            kind, stage, candidate = event.get("kind"), event.get("stage"), event.get("trace_id")
            if (
                kind != "trace"
                or stage not in ("candidate_first_sent", "candidate_first_received")
                or candidate not in observations
            ):
                continue
            size, timestamp = event.get("exact_bytes"), event.get("monotonic_ns")
            if (
                event.get("node_id") != node
                or type(size) is not int
                or size <= 0
                or type(timestamp) is not int
                or timestamp < 0
            ):
                raise ValueError(f"{node}: invalid candidate carrier trace")
            by_node = traffic.setdefault((candidate, stage), {})
            first_timestamp, first_size = by_node.setdefault(node, (timestamp, size))
            if size != first_size:
                raise ValueError(f"{node}: candidate carrier was recorded with different sizes")
            by_node[node] = (min(timestamp, first_timestamp), size)
        if _sha256(path) != digests["trace"]:
            raise ValueError(f"{node}: candidate carrier trace changed during replay")

    carriers = []
    for candidate, observation in observations.items():
        proposer = observation["proposer_node"]
        senders = traffic.get((candidate, "candidate_first_sent"), {})
        received = traffic.get((candidate, "candidate_first_received"), {})
        if set(senders) != {proposer} or not received or proposer in received:
            raise ValueError(
                f"{candidate}: candidate carrier lacks an unambiguous cross-node route"
            )
        sent_at, size = senders[proposer]
        if any(received_size != size for _, received_size in received.values()):
            raise ValueError(f"{candidate}: candidate carrier send and receive sizes differ")
        carriers.append(
            {
                "block_id": observation["block_id"],
                "candidate_trace_id": candidate,
                "proposer_node": proposer,
                "sent_monotonic_ns": sent_at,
                "payload_bytes": size,
                "received_monotonic_ns_by_node": {
                    node: timing[0] for node, timing in sorted(received.items())
                },
            }
        )
    return carriers


def collect_workload_block_proofs(
    stages: list[dict[str, Any]],
    output: Path,
    verifier: Path,
    anchor: dict[str, Any],
    liteserver_config: str,
) -> dict[str, Any]:
    """Acquire history proofs after measurement, from the benchmark's own liteserver."""
    material = output / "measurement-block-proofs"
    material.mkdir()
    anchor_path = material / "anchor.json"
    anchor_path.write_text(json.dumps(anchor) + "\n")
    with tempfile.TemporaryDirectory(prefix="n6-workload-source-") as tmp:
        source = Path(tmp) / "liteserver.json"
        source.write_text(liteserver_config)
        return _workload_block_proofs(
            (stage["workload_persisted_finality"] for stage in stages),
            material,
            verifier,
            _sha256(verifier),
            anchor_path,
            _sha256(anchor_path),
            liteserver=source,
        )


def _workload_block_proofs(
    stages: Iterable[dict[str, Any]],
    material: Path,
    verifier: Path,
    verifier_sha256: str,
    anchor: Path,
    anchor_sha256: str,
    *,
    liteserver: Path | None = None,
) -> dict[str, Any]:
    verifier = verifier.resolve(strict=True)
    if _sha256(verifier) != verifier_sha256:
        raise ValueError("native verifier digest differs from the expected build")
    anchor_bytes = anchor.read_bytes()
    if hashlib.sha256(anchor_bytes).hexdigest() != anchor_sha256:
        raise ValueError("native proof anchor digest differs from the expected anchor")
    block_ids = {}
    for stage in stages:
        for row in stage["observations"]:
            if block_ids.setdefault(row["height"], row["block_id"]) != row["block_id"]:
                raise ValueError("cannot verify conflicting workload masterchain IDs")
    if not block_ids:
        raise ValueError("no workload masterchain heads to verify")

    verified = {}
    material = material.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="n6-workload-proof-") as tmp:
        trusted_anchor = Path(tmp) / "anchor.json"
        trusted_anchor.write_bytes(anchor_bytes)
        request = Path(tmp) / "request.json"
        for height, block_id in sorted(block_ids.items()):
            match = re.fullmatch(
                rf"\(-1,8000000000000000,{height}\):([0-9a-f]{{64}}):([0-9a-f]{{64}})",
                block_id,
            )
            if match is None:
                raise ValueError(f"invalid masterchain block ID at height {height}")
            target = {
                "workchain": -1,
                "shard": "8000000000000000",
                "seqno": height,
                "root_hash": match[1],
                "file_hash": match[2],
            }
            proof_dir = material / str(height)
            if liteserver is not None:
                options = [
                    "--liteserver",
                    str(liteserver),
                    "--save-material",
                    str(proof_dir),
                    "--timeout-seconds",
                    "20",
                ]
            elif proof_dir.resolve() == proof_dir and proof_dir.is_dir():
                options = ["--material", str(proof_dir)]
            else:
                raise ValueError(f"missing canonical proof material at height {height}")
            request.write_text(json.dumps({"mode": "historical", "target": target}))
            try:
                response = subprocess.run(
                    [
                        str(verifier),
                        "verify",
                        "--anchor",
                        str(trusted_anchor),
                        "--request",
                        str(request),
                        *options,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                receipt = json.loads(response.stdout)
            except (ValueError, subprocess.TimeoutExpired) as error:
                raise ValueError(f"cannot read native proof verdict at height {height}") from error
            if (
                response.returncode != 0
                or not isinstance(receipt, dict)
                or receipt.get("status") != "verified"
                or receipt.get("interface") != "tos-proof-verify/1"
                or receipt.get("mode") != "historical"
                or not isinstance(receipt.get("target"), dict)
                or any(receipt["target"].get(field) != value for field, value in target.items())
            ):
                reason = receipt.get("reason") if isinstance(receipt, dict) else None
                detail = f" ({reason})" if isinstance(reason, str) else ""
                raise ValueError(
                    f"native verifier refused the exact masterchain ID at height {height}{detail}"
                )
            verified[str(height)] = block_id
    if _sha256(verifier) != verifier_sha256:
        raise ValueError("native verifier changed during proof replay")
    return {
        "anchor_sha256": anchor_sha256,
        "native_verifier_sha256": verifier_sha256,
        "verified_block_ids": verified,
    }
