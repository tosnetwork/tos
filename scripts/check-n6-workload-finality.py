#!/usr/bin/env python3
"""Replay per-proposer finality and per-validator marker coverage from a workload archive."""

import argparse
import hashlib
import json
from pathlib import Path

from tostester.n6_finality_capture import replay_workload_finality


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--workload-report", type=Path, required=True)
    parser.add_argument("--expected-workload-report-sha256", required=True)
    parser.add_argument("--expected-run-id", required=True)
    args = parser.parse_args()
    try:
        raw = args.workload_report.read_bytes()
        if hashlib.sha256(raw).hexdigest() != args.expected_workload_report_sha256:
            raise ValueError("workload report digest differs from the expected archive")
        result = replay_workload_finality(args.artifact_dir, json.loads(raw), args.expected_run_id)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        raise SystemExit(f"N6_WORKLOAD_FINALITY_FAILURE: {error}") from error
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
