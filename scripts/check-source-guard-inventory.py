#!/usr/bin/env python3
"""Fail closed when a required configure-only source guard leaves CTest."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REQUIRED_SOURCE_GUARDS = frozenset(
    {
        "adnl-query-id-analysis",
        "adnl-query-id-trace-source",
        "benchmark-exclusion-source",
        "branch-chain-python-ci-source",
        "branch-chain-python-ci-source-conditions",
        "classical-stake-callers-source",
        "config-genesis-data-layout-source",
        "config-validator-set-parity-source",
        "consensus-no-fallback",
        "console-queries-source",
        "dns-pq-vote-source",
        "docker-validator-role",
        "execution-stack-callers",
        "execution-stack-callers-self-test",
        "ext-admission-release-source",
        "finality-evidence-admission-marker-mutations",
        "finality-evidence-admission-source",
        "frozen-boc-toolchain-resolution",
        "func-build-include-deps",
        "global-config-init-block-refresh",
        "image-digest-pinning",
        "jsonrpc-asan-corpus-requirements",
        "jsonrpc-openapi-spec",
        "jsonrpc-route-gating",
        "lite-query-error-response-source",
        "llvm-apt-key-pin",
        "n6-acceptance-criteria",
        "n6-cluster-runner",
        "n6-diagnostic-observations",
        "n6-manifest-completeness",
        "n6-microbench-results",
        "n6-scale-sweep-cardinality",
        "n6-skip-vote-semantics",
        "n6-threshold-proposal",
        "no-legacy-escrow-self-test",
        "no-legacy-escrow-source",
        "nominator-pool-pq-route-source",
        "pending-finality-retry-policy-source",
        "pq-e2e-initial-validators-source",
        "pq-election-fixture-source",
        "pq-finality-boundary-source",
        "pq-launch-cap-mutations",
        "pq-launch-cap-source",
        "pq-stake-auth-response-source",
        "pq-unsafe-rotation-source",
        "pq-unsafe-rotation-source-mutations",
        "quic-ctest-isolation-source",
        "release-artifacts-binding",
        "local-token-refusal-fixture",
        "security-remediation-mutation-anchors",
        "security-remediation-tooling-self-test",
        "simplex-carrier-transport-source",
        "simplex-exact-ancestor-source-guard",
        "snapshot-import-offline",
        "static-analysis-gate-self-test",
        "startup-catchup-loopback-runner",
        "static-use-after-move-self-test",
        "sync-stall-wiring-source",
        "sync-stall-wiring-source-self-test",
        "isolation-evidence",
        "test-quorum-static-grep",
        "test-switches",
        "test-switches-self-test",
        "tl-single-source",
        "tl-single-source-self-test",
        "tosctl-election-chain-reads-source",
        "tosctl-pq-stake-builder-source",
        "validator-id-key-hash-source",
        "validator-session-assembly-source",
        "varuint-codec-contract",
        "wallet-index-replica-capacity",
        "wallet-quantum-review-sources",
        "wallet-quantum-review-sources-self-test",
        "workflow-supply-chain-self-test",
        "workflow-supply-chain-source",
    }
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", type=Path, required=True)
    args = parser.parse_args()
    result = subprocess.run(
        [
            "ctest",
            "--test-dir",
            str(args.build_dir),
            "--show-only=json-v1",
            "-L",
            "source-guard",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(result.stdout)
    observed = {test["name"] for test in payload["tests"]}
    if observed != REQUIRED_SOURCE_GUARDS:
        missing = sorted(REQUIRED_SOURCE_GUARDS - observed)
        unexpected = sorted(observed - REQUIRED_SOURCE_GUARDS)
        raise RuntimeError(
            "SOURCE_GUARD_INVENTORY_FAILURE: registered source-guard set changed; "
            f"missing={missing} unexpected={unexpected}"
        )
    print(
        "SOURCE_GUARD_INVENTORY_OK: "
        f"all {len(REQUIRED_SOURCE_GUARDS)} required configure-only guards are registered"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from error
