"""Freeze and replay the workload's primary consensus and persistence records."""

import hashlib
import re
from pathlib import Path
from typing import Any

from .n6_cluster import (
    _persisted_finality_sample,
    _structured_masterchain_timing,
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
        if claimed.get("validator_nodes") != sorted(nodes) or claimed.get(
            "validated_block_ids_by_node"
        ) != {str(block.height): dict.fromkeys(nodes, block.block_id) for block in observed}:
            raise ValueError("archived workload heads do not match each validator's block IDs")
        for block in observed:
            if selected.setdefault(block.height, block.block_id) != block.block_id:
                raise ValueError("archived stages disagree on a masterchain block ID")
        per_stage.append((observed, claimed))
    consensus = _structured_masterchain_timing(sessions, selected) if selected else {}
    results = []
    for observed, claimed in per_stage:
        sample = _persisted_finality_sample(traces, observed, consensus)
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
        results.append(sample)
    if any(_sha256(path) != digest for path, digest in receipts.items()):
        raise ValueError("finality capture changed during replay")
    return {"run_id": run_id, "stages": results, "release_evidence_eligible": False}
