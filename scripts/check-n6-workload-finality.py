#!/usr/bin/env python3
"""Replay per-proposer finality and per-validator marker coverage from a workload archive."""

import argparse
import hashlib
import json
from pathlib import Path

from tostester.n6_finality_capture import (
    replay_workload_finality,
    verify_candidate_carriers,
    verify_workload_block_proofs,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--workload-report", type=Path, required=True)
    parser.add_argument("--expected-workload-report-sha256", required=True)
    parser.add_argument("--expected-run-id", required=True)
    parser.add_argument(
        "--block-proof-material",
        type=Path,
        metavar="DIR",
        help="directory of historical chain proof material, one subdirectory per block height",
    )
    parser.add_argument("--native-proof-verifier", type=Path)
    parser.add_argument("--expected-native-proof-verifier-sha256")
    parser.add_argument("--trusted-anchor", type=Path)
    parser.add_argument("--expected-trusted-anchor-sha256")
    parser.add_argument("--candidate-carriers", action="store_true")
    args = parser.parse_args()
    proof_args = (
        args.block_proof_material,
        args.native_proof_verifier,
        args.expected_native_proof_verifier_sha256,
        args.trusted_anchor,
        args.expected_trusted_anchor_sha256,
    )
    if any(proof_args) and not all(proof_args):
        parser.error("proof verification requires the material, verifier, anchor and both digests")
    if args.candidate_carriers and not all(proof_args):
        parser.error("candidate carrier verification requires the raw block proofs")
    try:
        raw = args.workload_report.read_bytes()
        if hashlib.sha256(raw).hexdigest() != args.expected_workload_report_sha256:
            raise ValueError("workload report digest differs from the expected archive")
        report = json.loads(raw)
        result = replay_workload_finality(args.artifact_dir, report, args.expected_run_id)
        if all(proof_args):
            proofs = verify_workload_block_proofs(result, *proof_args)
            if "captured_block_proofs" in report and proofs != report["captured_block_proofs"]:
                raise ValueError("verified block proofs differ from the workload capture")
            result["verified_block_proofs"] = proofs
        if args.candidate_carriers:
            result["candidate_carriers"] = verify_candidate_carriers(
                args.artifact_dir, report, result
            )
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        raise SystemExit(f"N6_WORKLOAD_FINALITY_FAILURE: {error}") from error
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
