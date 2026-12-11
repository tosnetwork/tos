#!/usr/bin/env python3
"""Verify the resource captures retained with a completed N6 diagnostic run."""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "test/tostester/src"))
from tostester.n6_resources import verify_frozen_resource_capture  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", required=True, type=Path)
    parser.add_argument("--expected-run-id")
    parser.add_argument("--expected-validator-engine-sha256")
    args = parser.parse_args()
    root = args.artifact_dir.resolve()
    manifest = json.loads((root / "manifest.json").read_text())
    result = json.loads((root / "result.json").read_text())
    if not isinstance(manifest, dict) or not isinstance(result, dict):
        raise ValueError("the cluster manifest and result must be objects")
    run_id = manifest.get("run_id")
    if (
        not isinstance(run_id, str)
        or not run_id
        or run_id != result.get("run_id")
        or (args.expected_run_id is not None and run_id != args.expected_run_id)
    ):
        raise ValueError("manifest, result and expected run identities differ")
    validators = manifest.get("validators")
    nodes = result.get("nodes")
    if (
        type(validators) is not int
        or validators < 4
        or not isinstance(nodes, list)
        or len(nodes) != validators + 1
        or any(not isinstance(node, dict) for node in nodes)
        or sum(node.get("role") == "validator" for node in nodes) != validators
        or sum(node.get("role") == "non-validator-verifier" for node in nodes) != 1
    ):
        raise ValueError("resource capture roster differs from the cluster manifest")
    verified = {}
    for node in nodes:
        name = node.get("name")
        if not isinstance(name, str) or re.fullmatch(r"node-\d+", name) is None or name in verified:
            raise ValueError("invalid or duplicate resource capture node")
        relative = Path("resource-captures") / f"{name}.jsonl"
        capture = (root / relative).resolve()
        receipt = node.get("resource_capture")
        if (
            node.get("resource_capture_path") != relative.as_posix()
            or not capture.is_relative_to(root)
            or not isinstance(receipt, dict)
        ):
            raise ValueError(f"node {name} has no portable resource capture receipt")
        actual = verify_frozen_resource_capture(capture, name, run_id, receipt)
        process = actual["process"]
        assert isinstance(process, dict)
        if (
            args.expected_validator_engine_sha256 is not None
            and process["executable_sha256"] != args.expected_validator_engine_sha256
        ):
            raise ValueError(f"node {name} ran a different validator engine")
        verified[name] = actual
    print(json.dumps({"run_id": run_id, "resource_captures": verified}, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"N6_RESOURCE_CAPTURE_FAILURE: {error}") from error
