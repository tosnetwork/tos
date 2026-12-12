#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from itertools import product
from pathlib import Path
from typing import Any
from unittest.mock import patch


def fail(message: str) -> None:
    print(f"N6_MANIFEST_FAILURE: {message}", file=sys.stderr)
    raise SystemExit(1)


repo_root = Path(__file__).resolve().parents[2]
module_path = repo_root / "scripts" / "pq_measurement_manifest.py"
spec = importlib.util.spec_from_file_location("pq_measurement_manifest", module_path)
if spec is None or spec.loader is None:
    fail("could not load manifest module")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

# These newly diagnosed consensus defects remain mandatory even if someone
# removes both an entry and its JSON required-id in one edit.
for mandatory_id in (
    "pq-finality-proof-failure-source",
    "simplex-notarize-state-retry-liveness",
):
    if mandatory_id not in module.REQUIRED_CORRECTNESS_QUESTION_IDS:
        fail(f"compiled required correctness question disappeared: {mandatory_id}")


def run(*args: str, cwd: Path) -> None:
    subprocess.run(
        args, cwd=cwd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def complete_config() -> dict[str, Any]:
    return {
        "run_id": "manifest-contract-test",
        "build": {
            "build_type": "RelWithDebInfo",
            "compiler": "test-compiler",
            "compiler_version": "1",
            "validator_engine_sha256": "a" * 64,
            "linker": "test-linker",
            "cmake_options": ["TOS_USE_ROCKSDB=ON"],
            "pq_algorithm": "ML-DSA-44",
            "pq_backend_version": "test-backend",
            "n5_carrier_tag": 19,
            "n5_format_version": 1,
        },
        "host": {
            "cgroup_cpu_quota": "unlimited",
            "numa_topology": "node0",
            "allocator": "system",
            "disk_model": "test-disk",
            "filesystem": "ext4",
            "mount_options": "rw",
            "network_nic": "test0",
            "network_link_speed": "1Gbps",
        },
        "chain": {
            "global_id": -239,
            "global_version": 17,
            "node_count": 21,
            "masterchain_committee_count": 21,
            "committee_suite": "mldsa44",
            "shard_committee_count": 4,
            "validator_pool_count": 4,
            "config_param_16": {
                "max_validators": 21,
                "max_main_validators": 21,
                "min_validators": 4,
            },
            "config_param_28": {"shard_validators_num": 21},
            "config_param_30": {"protocol_version": 2},
            "block_limits": {"bytes": 1},
            "gas_limits": {"gas": 1},
            "collated_data_limits": {"bytes": 1},
        },
        "network": {
            "profile_name": "baseline",
            "latency_matrix_sha256": "a" * 64,
            "jitter": "0ms",
            "loss": "0%",
            "bandwidth_cap": "1Gbps",
        },
        "workload": {
            "profile": "consensus-isolation",
            "warmup_duration_seconds": 1,
            "measurement_duration_seconds": 10,
            "drain_duration_seconds": 5,
            "target_transactions_per_second": 0,
            "repetition": 1,
            "fault_schedule_sha256": "b" * 64,
        },
        "resources": {
            "pending_finality": {
                "maximum_boxed_carrier_bytes": 984_260,
                "public_pool_bytes": 15_748_160,
                "validator_reserved_pool_bytes": 393_704_000,
                "total_pool_bytes": 409_452_160,
                "sender_across_blocks_bytes": 3_937_040,
                "retention_seconds": 60,
                "authority_memo_entries": 8,
            }
        },
    }


def complete_criteria() -> dict[str, object]:
    return {
        "schema_version": 1,
        "release_hardware_profile": "test-hardware",
        "required_scales": [21],
        "required_network_profiles": ["baseline", "launch-wan", "degraded"],
        "required_workloads": ["consensus-isolation", "target-load", "high-load"],
        "max_p99_persisted_finality_ms": 1,
        "max_p99_block_signature_verify_ms": 1,
        "max_p99_lite_verify_ms": 1,
        "max_cpu_fraction": 0.5,
        "max_rss_fraction": 0.5,
        "max_network_fraction": 0.5,
        "max_disk_busy_fraction": 0.5,
        "max_finalization_backpressure_fraction": 0.5,
        "max_pending_finality_bytes": 1,
        "max_pending_finality_candidates": 1,
        "max_authority_classification_p99_ms": 1,
        "max_unbounded_memory_slope_bytes_per_hour": 0,
        "max_finalized_height_stall_ms": 1,
        "safety_violations_allowed": 0,
        "process_crashes_allowed": 0,
        "invalid_proofs_accepted": 0,
    }


def complete_matrix() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "cases": [
            {
                "committee_suite": suite,
                "network_profile": network,
                "workload": workload,
                "warmup_duration_seconds": 1,
                "measurement_duration_seconds": 10,
                "drain_duration_seconds": 5,
                "target_transactions_per_second": rate,
                "repetitions": 2,
            }
            for suite, network, (workload, rate) in product(
                ("mldsa44", "mldsa65", "mldsa87", "mixed"),
                ("baseline", "launch-wan", "degraded"),
                (("consensus-isolation", 0), ("target-load", 10), ("high-load", 20)),
            )
        ],
    }


def complete_inventory(commit: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "hardware_profile": "test-hardware",
        "git_commit": commit,
        "validator_engine_sha256": "a" * 64,
        "hosts": [
            {
                "slot": index,
                "host_id": f"host-{index}",
                "machine_identity_sha256": hashlib.sha256(f"test-{index}".encode()).hexdigest(),
                "node_ipv4": f"10.0.0.{index}",
                "cpu_model": "test-cpu",
                "physical_cores": 8,
                "cpu_governor": "performance",
                "turbo_or_boost_enabled": False,
                "memory_bytes": 16 * 1024**3,
                "storage": "nvme",
                "network_link_mbps": 1000,
                "bare_metal": True,
            }
            for index in range(1, 22)
        ],
    }


with (
    tempfile.TemporaryDirectory(prefix="measurement-manifest-") as raw,
    tempfile.TemporaryDirectory(prefix="n6-host-inventory-") as inventory_dir,
):
    root = Path(raw)
    run("git", "init", "-q", cwd=root)
    run("git", "config", "user.email", "measurement@example.invalid", cwd=root)
    run("git", "config", "user.name", "Measurement Test", cwd=root)
    (root / "tracked").write_text("clean\n", encoding="utf-8")
    run("git", "add", "tracked", cwd=root)
    run("git", "commit", "-q", "-m", "fixture", cwd=root)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    criteria = root / "criteria.json"
    matrix = root / "matrix.json"
    criteria.write_text(json.dumps(complete_criteria()) + "\n", encoding="utf-8")
    matrix.write_text(json.dumps(complete_matrix()), encoding="utf-8")
    closure = root / "closure.json"
    closure.write_text(
        json.dumps(
            {
                "status": "CLOSED",
                "commit": commit,
                "gaps": {
                    "validator_manager_actor": True,
                    "crash_restart_cuts": 5,
                    "check_proof_actor": True,
                },
            }
        ),
        encoding="utf-8",
    )
    # Criteria/matrix are measurement inputs, so commit them before the clean
    # release-grade creation.
    run("git", "add", "criteria.json", "matrix.json", "closure.json", cwd=root)
    run("git", "commit", "-q", "-m", "measurement inputs", cwd=root)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    closure.write_text(
        json.dumps(
            {
                "status": "CLOSED",
                "commit": commit,
                "gaps": {
                    "validator_manager_actor": True,
                    "crash_restart_cuts": 5,
                    "check_proof_actor": True,
                },
            }
        ),
        encoding="utf-8",
    )
    run("git", "add", "closure.json", cwd=root)
    run("git", "commit", "-q", "-m", "bind closure", cwd=root)
    # The artifact commits to HEAD, so amend is deliberately avoided: make the
    # final fixture artifact untracked outside the repository and bind to the
    # actual clean commit.
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    closure_external = Path(raw).parent / f"closure-{Path(raw).name}.json"
    closure_external.write_text(
        json.dumps(
            {
                "status": "CLOSED",
                "commit": commit,
                "gaps": {
                    "validator_manager_actor": True,
                    "crash_restart_cuts": 5,
                    "check_proof_actor": True,
                },
            }
        ),
        encoding="utf-8",
    )
    resolved_questions = Path(raw).parent / f"correctness-{Path(raw).name}.json"
    resolved_questions.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "required_question_ids": list(module.REQUIRED_CORRECTNESS_QUESTION_IDS),
                "questions": {
                    "classical-config-vote-tooling-incompatible-with-pq-contract": {
                        "observation": "fixture classical config vote observation",
                        "observed_commit": "7533ab5d9",
                        "location": "fixture-vote.py:1",
                        "closure_condition": "fixture PQ config vote closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "444444444",
                    },
                    "classical-e2e-fixtures-incompatible-with-pq-consensus": {
                        "observation": "fixture classical E2E observation",
                        "observed_commit": "0d9452838",
                        "location": "fixture.py:1",
                        "closure_condition": "fixture PQ E2E closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "111111111",
                    },
                    "classical-stake-producers-incompatible-with-pq-elector": {
                        "observation": "fixture classical stake producer observation",
                        "observed_commit": "5d69c798c",
                        "location": "fixture-stake.py:1",
                        "closure_condition": "fixture PQ stake producer closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "222222222",
                    },
                    "pq-validator-set-installation-parity": {
                        "observation": "fixture validator-set admission mismatch",
                        "observed_commit": "a500f88b0",
                        "location": "fixture-config.fc:1",
                        "closure_condition": "fixture PQ set installation parity closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "666666666",
                    },
                    "pq-unsafe-session-rotation": {
                        "observation": "fixture unsafe rotation observation",
                        "observed_commit": "19f5b3406",
                        "location": "fixture-manager.cpp:1",
                        "closure_condition": "fixture rotation closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "777777777",
                    },
                    "pq-finality-proof-failure-source": {
                        "observation": "fixture proof failure source observation",
                        "observed_commit": "a8c94eadb",
                        "location": "fixture-manager.cpp:2",
                        "closure_condition": "fixture proof source closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "888888888",
                    },
                    "simplex-notarize-state-retry-liveness": {
                        "observation": "fixture notarize retry liveness observation",
                        "observed_commit": "52de1ac64",
                        "location": "fixture-consensus.cpp:1",
                        "closure_condition": "fixture retry liveness closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "999999999",
                    },
                    "pool-first-stake-birth-witness-missing": {
                        "observation": "fixture pool witness observation",
                        "observed_commit": "717e2879e",
                        "location": "fixture-pool.rs:1",
                        "closure_condition": "fixture first-stake witness closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "555555555",
                    },
                    "merkle-base-state-mismatch": {
                        "observation": "fixture observation",
                        "observed_commit": "efd22ce46",
                        "location": "fixture.cpp:1",
                        "closure_condition": "fixture closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "333333333",
                    },
                    "simplex-restart-origin-state-replay": {
                        "observation": "fixture restart-origin observation",
                        "observed_commit": "d0861e5f2",
                        "location": "fixture-resolver.cpp:1",
                        "closure_condition": "fixture restart-origin closure condition",
                        "status": "RESOLVED",
                        "resolved_by": "888888888",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    resolved_gaps = Path(raw).parent / f"measurement-gaps-{Path(raw).name}.json"
    open_gaps = Path(raw).parent / f"open-measurement-gaps-{Path(raw).name}.json"
    scale_result = Path(raw).parent / f"scale-result-{Path(raw).name}.json"

    invalid_resolution = Path(raw).parent / f"invalid-resolution-{Path(raw).name}.json"
    invalid_resolution_registry = json.loads(resolved_questions.read_text(encoding="utf-8"))
    invalid_resolution_registry["questions"][
        "classical-e2e-fixtures-incompatible-with-pq-consensus"
    ]["resolved_by"] = "trust me"
    invalid_resolution.write_text(json.dumps(invalid_resolution_registry), encoding="utf-8")
    try:
        module.validate_open_correctness_questions(invalid_resolution, release=True)
        fail("a correctness question was resolved without a commit-backed evidence identity")
    except module.ManifestError as exc:
        expected = (
            "resolved correctness question "
            "classical-e2e-fixtures-incompatible-with-pq-consensus has invalid resolved_by commit"
        )
        if expected not in str(exc):
            fail(f"invalid correctness resolution reported the wrong refusal: {exc}")

    open_gaps.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "required_gap_ids": list(module.REQUIRED_MEASUREMENT_GAP_IDS),
                "gaps": {
                    gap_id: {
                        "observation": "fixture observation",
                        "reason": "fixture reason",
                        "closure_condition": "fixture closure condition",
                        "status": "OPEN",
                    }
                    for gap_id in module.REQUIRED_MEASUREMENT_GAP_IDS
                },
            }
        ),
        encoding="utf-8",
    )

    def write_scale_result(
        *,
        local_override: bool,
        release_eligible: bool,
        scales: list[int],
        covered: list[str] | None = None,
    ) -> None:
        scale_result.write_text(
            json.dumps(
                {
                    "local_colocation_diagnostic_override": local_override,
                    "release_evidence_eligible": release_eligible,
                    "required_release_scales_measured": scales,
                    "measurement_gaps_covered": (
                        list(module.REQUIRED_MEASUREMENT_GAP_IDS) if covered is None else covered
                    ),
                }
            ),
            encoding="utf-8",
        )

    def measured_gap() -> dict[str, object]:
        return {
            "observation": "fixture observation",
            "reason": "fixture reason",
            "closure_condition": "fixture closure condition",
            "status": "RESOLVED",
            "resolved_by": "fixture run evidence",
            "resolution_kind": "MEASURED_RELEASE_RESULT",
            "evidence_results": [str(scale_result)],
        }

    resolved_gaps.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "required_gap_ids": list(module.REQUIRED_MEASUREMENT_GAP_IDS),
                "gaps": {gap_id: measured_gap() for gap_id in module.REQUIRED_MEASUREMENT_GAP_IDS},
            }
        ),
        encoding="utf-8",
    )

    def expect_gap_refusal(
        registry: dict[str, object], expected: str, *, release: bool, label: str
    ) -> None:
        variant = Path(raw).parent / f"gap-variant-{Path(raw).name}.json"
        variant.write_text(json.dumps(registry), encoding="utf-8")
        try:
            module.validate_open_measurement_gaps(variant, release=release)
            fail(f"{label} was accepted")
        except module.ManifestError as exc:
            if expected not in str(exc):
                fail(f"{label} reported the wrong refusal: {exc}")
        finally:
            variant.unlink(missing_ok=True)

    try:
        # This branch has a live correctness question.  Check it before every
        # other release precondition so neither a missing N5 artifact nor a dirty
        # developer tree can make this refusal pass for the wrong reason.
        live_questions = repo_root / "test/pq-native/fixtures/N6-OPEN-CORRECTNESS-QUESTIONS.json"
        live_gaps = repo_root / "test/pq-native/fixtures/N6-OPEN-MEASUREMENT-GAPS.json"
        try:
            module.create_manifest(
                repo=repo_root,
                config=complete_config(),
                criteria_path=criteria,
                matrix_path=matrix,
                mode="release",
                n5_closure_path=None,
                correctness_questions_path=live_questions,
                measurement_gaps_path=live_gaps,
            )
            fail("current branch with an open correctness question was release eligible")
        except module.ManifestError as exc:
            expected = (
                "release-grade measurement refuses open correctness questions: "
                "classical-e2e-fixtures-incompatible-with-pq-consensus, "
                "merkle-base-state-mismatch"
            )
            if expected not in str(exc):
                fail(f"open correctness registry reported the wrong release refusal: {exc}")

        # With the correctness question resolved, open measurement work is an
        # independent refusal.
        try:
            module.create_manifest(
                repo=repo_root,
                config=complete_config(),
                criteria_path=criteria,
                matrix_path=matrix,
                mode="release",
                n5_closure_path=None,
                correctness_questions_path=resolved_questions,
                measurement_gaps_path=open_gaps,
            )
            fail("current branch with open measurement gaps was release eligible")
        except module.ManifestError as exc:
            expected = (
                "release-grade measurement refuses open measurement gaps: "
                "carrier-scale-transport-unmeasured, release-scale-matrix-unmeasured, "
                "sustained-finality-distribution-unmeasured"
            )
            if expected not in str(exc):
                fail(f"open measurement gaps reported the wrong release refusal: {exc}")

        # A forged result can set every previous release flag while describing
        # no measured topology, host provenance, profiles or finality samples.
        # Neither release nor diagnostic validation may promote it to closure.
        write_scale_result(local_override=True, release_eligible=False, scales=[4, 7])
        write_scale_result(local_override=False, release_eligible=True, scales=[21])
        for release in (False, True):
            expect_gap_refusal(
                json.loads(resolved_gaps.read_text(encoding="utf-8")),
                "resolved measurement gap release-scale-matrix-unmeasured cannot use "
                "MEASURED_RELEASE_RESULT: independent 21-host release evidence verification "
                "is not implemented",
                release=release,
                label=f"a self-claimed 21-host result (release={release})",
            )

        # Isolate the independent N5 gate by bypassing only the gap validator
        # in this fixture. This does not claim the synthetic result is eligible.
        with patch.object(module, "validate_open_measurement_gaps"):
            try:
                module.create_manifest(
                    repo=repo_root,
                    config=complete_config(),
                    criteria_path=criteria,
                    matrix_path=matrix,
                    mode="release",
                    n5_closure_path=None,
                    correctness_questions_path=resolved_questions,
                    measurement_gaps_path=resolved_gaps,
                )
                fail("current branch without an N5 closure artifact was release eligible")
            except module.ManifestError as exc:
                expected = "no N5 closure artifact was supplied for that exact commit"
                if expected not in str(exc):
                    fail(f"current N5-open branch reported the wrong release refusal: {exc}")

        # The owner deferred all three release measurements to the testnet. The
        # live registry must say so for each of them, and the deferral must be a
        # release refusal of its own, naming every deferred gap.
        # Deferral must not block diagnostic runs or the development ledger.
        try:
            module.validate_open_measurement_gaps(live_gaps, release=False)
        except module.ManifestError as exc:
            fail(f"the live deferred registry was refused on the diagnostic path: {exc}")
        live_registry = json.loads(live_gaps.read_text(encoding="utf-8"))
        for gap_id in module.REQUIRED_MEASUREMENT_GAP_IDS:
            status = live_registry["gaps"][gap_id]["status"]
            if status != "DEFERRED_TO_TESTNET":
                fail(f"live measurement gap {gap_id} is {status}, not DEFERRED_TO_TESTNET")
        deferred_refusal = (
            "release-grade measurement refuses measurement gaps deferred to testnet: "
            "carrier-scale-transport-unmeasured, release-scale-matrix-unmeasured, "
            "sustained-finality-distribution-unmeasured"
        )
        try:
            module.create_manifest(
                repo=repo_root,
                config=complete_config(),
                criteria_path=criteria,
                matrix_path=matrix,
                mode="release",
                n5_closure_path=None,
                correctness_questions_path=resolved_questions,
                measurement_gaps_path=live_gaps,
            )
            fail("the live deferred measurement gaps were release eligible")
        except module.ManifestError as exc:
            if deferred_refusal not in str(exc):
                fail(f"live deferred gaps reported the wrong release refusal: {exc}")

        # Formal closure everywhere else does not lift the deferral: resolved
        # correctness questions, an exact-commit N5 closure and a clean tree still
        # leave the deferred gaps refusing a release-grade run.
        try:
            module.create_manifest(
                repo=root,
                config=complete_config(),
                criteria_path=criteria,
                matrix_path=matrix,
                mode="release",
                n5_closure_path=closure_external,
                correctness_questions_path=resolved_questions,
                measurement_gaps_path=live_gaps,
            )
            fail("formal N5 and correctness closure bypassed the testnet deferral")
        except module.ManifestError as exc:
            if deferred_refusal not in str(exc):
                fail(f"deferral under formal closure reported the wrong refusal: {exc}")

        # A deferred gap alongside an open one: both are named, separately.
        mixed = json.loads(live_gaps.read_text(encoding="utf-8"))
        mixed["gaps"]["carrier-scale-transport-unmeasured"]["status"] = "OPEN"
        mixed["gaps"]["carrier-scale-transport-unmeasured"].pop("deferral_ruling")
        expect_gap_refusal(
            mixed,
            "release-grade measurement refuses open measurement gaps: carrier-scale-transport-unmeasured; "
            "measurement gaps deferred to testnet: release-scale-matrix-unmeasured, "
            "sustained-finality-distribution-unmeasured",
            release=True,
            label="an open and a deferred gap together",
        )

        # Reverting a deferral to the old inherited-upstream closure is refused
        # on every path: upstream experience is a prior, not a resolution.
        inherited_revert = json.loads(live_gaps.read_text(encoding="utf-8"))
        reverted = inherited_revert["gaps"]["sustained-finality-distribution-unmeasured"]
        reverted.pop("deferral_ruling")
        reverted["status"] = "RESOLVED"
        reverted["resolution_kind"] = "INHERITED_SIMPLEX_WITH_ENFORCED_CAP"
        reverted["resolved_by"] = "Inherited upstream steady-state Simplex operation."
        for release in (False, True):
            expect_gap_refusal(
                inherited_revert,
                "resolved measurement gap sustained-finality-distribution-unmeasured has resolution_kind "
                "INHERITED_SIMPLEX_WITH_ENFORCED_CAP; only MEASURED_RELEASE_RESULT closes a measurement gap",
                release=release,
                label=f"an inherited-upstream resolution (release={release})",
            )

        # Nor may a resolution leave out its kind or its measured evidence.
        kindless = json.loads(resolved_gaps.read_text(encoding="utf-8"))
        kindless["gaps"]["release-scale-matrix-unmeasured"].pop("resolution_kind")
        expect_gap_refusal(
            kindless,
            "resolved measurement gap release-scale-matrix-unmeasured has resolution_kind None",
            release=False,
            label="a resolution without a resolution_kind",
        )
        evidenceless = json.loads(resolved_gaps.read_text(encoding="utf-8"))
        evidenceless["gaps"]["release-scale-matrix-unmeasured"].pop("evidence_results")
        expect_gap_refusal(
            evidenceless,
            "resolved measurement gap release-scale-matrix-unmeasured lacks evidence_results",
            release=False,
            label="a measured resolution without evidence results",
        )
        # Dropping a gap is refused whether it leaves the required list or only
        # the entries.
        dropped = json.loads(live_gaps.read_text(encoding="utf-8"))
        dropped["required_gap_ids"].remove("carrier-scale-transport-unmeasured")
        del dropped["gaps"]["carrier-scale-transport-unmeasured"]
        expect_gap_refusal(
            dropped,
            "measurement-gap registry dropped required entry carrier-scale-transport-unmeasured",
            release=False,
            label="a registry without the carrier gap",
        )
        entry_dropped = json.loads(live_gaps.read_text(encoding="utf-8"))
        del entry_dropped["gaps"]["release-scale-matrix-unmeasured"]
        expect_gap_refusal(
            entry_dropped,
            "measurement-gap registry required ids and entries differ",
            release=False,
            label="a registry missing a required entry",
        )

        # A deferred gap must name the ruling that deferred it, and must not
        # carry any field that describes a resolution.
        unruled = json.loads(live_gaps.read_text(encoding="utf-8"))
        unruled["gaps"]["release-scale-matrix-unmeasured"].pop("deferral_ruling")
        expect_gap_refusal(
            unruled,
            "deferred measurement gap release-scale-matrix-unmeasured does not name its deferral_ruling",
            release=False,
            label="a deferral without a ruling",
        )
        for field, value in (
            ("resolved_by", "inherited evidence"),
            ("resolution_kind", "MEASURED_RELEASE_RESULT"),
            ("evidence_results", [str(scale_result)]),
        ):
            half_closed = json.loads(live_gaps.read_text(encoding="utf-8"))
            half_closed["gaps"]["release-scale-matrix-unmeasured"][field] = value
            expect_gap_refusal(
                half_closed,
                f"deferred measurement gap release-scale-matrix-unmeasured already names {field}",
                release=False,
                label=f"a deferred gap carrying {field}",
            )

        diagnostic = module.create_manifest(
            repo=repo_root,
            config=complete_config(),
            criteria_path=criteria,
            matrix_path=matrix,
            mode="diagnostic",
            n5_closure_path=None,
            correctness_questions_path=live_questions,
            measurement_gaps_path=live_gaps,
        )
        if diagnostic["release_evidence_eligible"]:
            fail("diagnostic scaffolding claimed release eligibility")

        collection_inputs = {
            "repo": root,
            "config": complete_config(),
            "criteria_path": criteria,
            "matrix_path": matrix,
            "mode": "collection",
            "n5_closure_path": closure_external,
            "correctness_questions_path": resolved_questions,
            "measurement_gaps_path": live_gaps,
        }
        try:
            module.create_manifest(**collection_inputs)
            fail("collection accepted a missing host inventory")
        except module.ManifestError as exc:
            if "requires a host inventory" not in str(exc):
                fail(f"missing host inventory reported the wrong refusal: {exc}")

        inventory = Path(inventory_dir) / "inventory.json"
        raw_inventory = json.dumps(complete_inventory(commit))
        inventory.write_text(raw_inventory, encoding="utf-8")
        collection_inputs["host_inventory_path"] = inventory
        collection = module.create_manifest(**collection_inputs)
        if collection.get("n5_closure_sha256") != module.sha256_file(closure_external):
            fail("collection did not bind the exact N5 receipt")
        if collection.get("host_inventory_sha256") != module.sha256_file(inventory):
            fail("collection did not bind its host inventory bytes")

        for expected, mutate in (
            ("21 hosts", lambda data: data["hosts"].pop()),
            ("slot", lambda data: data["hosts"][0].update(slot=2)),
            ("host_id", lambda data: data["hosts"][0].update(host_id="host-2")),
            (
                "machine_identity_sha256",
                lambda data: data["hosts"][0].update(
                    machine_identity_sha256=data["hosts"][1]["machine_identity_sha256"]
                ),
            ),
            ("node_ipv4", lambda data: data["hosts"][0].update(node_ipv4="127.0.0.1")),
            ("physical_cores", lambda data: data["hosts"][0].update(physical_cores=7)),
            ("bare_metal", lambda data: data["hosts"][0].update(bare_metal=False)),
            ("git_commit", lambda data: data.update(git_commit="0" * 40)),
            (
                "validator_engine_sha256",
                lambda data: data.update(validator_engine_sha256="b" * 64),
            ),
        ):
            invalid = complete_inventory(commit)
            mutate(invalid)
            inventory.write_text(json.dumps(invalid), encoding="utf-8")
            try:
                module.create_manifest(**collection_inputs)
                fail(f"collection accepted an invalid host inventory {expected}")
            except module.ManifestError as exc:
                if "host inventory" not in str(exc) or expected not in str(exc):
                    fail(f"bad host inventory reported the wrong refusal: {exc}")
        inventory.write_text(raw_inventory, encoding="utf-8")
        module.validate_manifest_inputs(
            collection, criteria, matrix, inventory, n5_closure_path=closure_external
        )
        matrix_cases = json.loads(matrix.read_bytes())["cases"]
        plan_dir = Path(inventory_dir) / "plan"
        plan_dir.mkdir()
        plans = []
        domain_ids = {
            "mldsa44": (-87101, -87201),
            "mldsa65": (-87105, -87204),
            "mldsa87": (-87106, -87202),
            "mixed": (-87127, -87207),
        }
        for index, case in enumerate(matrix_cases):
            for repetition in range(1, case["repetitions"] + 1):
                planned = {
                    **collection,
                    "run_id": f"test-case-{index}-repeat-{repetition}",
                    "chain": {
                        **collection["chain"],
                        "committee_suite": case["committee_suite"],
                        "global_id": domain_ids[case["committee_suite"]][
                            0 if case["workload"] == "consensus-isolation" else 1
                        ],
                    },
                    "network": {**collection["network"], "profile_name": case["network_profile"]},
                    "workload": {
                        **collection["workload"],
                        **{
                            field: case[field]
                            for field in (
                                "warmup_duration_seconds",
                                "measurement_duration_seconds",
                                "drain_duration_seconds",
                                "target_transactions_per_second",
                            )
                        },
                        "profile": case["workload"],
                        "repetition": repetition,
                    },
                }
                path = plan_dir / f"{index:02d}-{repetition}.json"
                path.write_text(json.dumps(planned), encoding="utf-8")
                plans.append(path)

        def audit(paths):
            return module.audit_collection_matrix(
                paths, criteria, matrix, inventory, closure_external
            )

        result = audit(plans)
        if (
            result["case_count"] != 36
            or result["run_count"] != 72
            or result["release_evidence_eligible"] is not False
            or audit(list(reversed(plans))) != result
        ):
            fail("complete collection matrix did not give a deterministic preregistration receipt")
        cli = [
            sys.executable,
            str(repo_root / "scripts/check-n6-collection-matrix.py"),
            "--acceptance-criteria",
            str(criteria),
            "--test-matrix",
            str(matrix),
            "--host-inventory",
            str(inventory),
            "--n5-closure",
            str(closure_external),
        ]
        cli_output = subprocess.check_output([*cli, *map(str, plans)], text=True)
        if json.loads(cli_output) != result:
            fail("collection matrix CLI returned a different preregistration receipt")

        approved_plan = plan_dir / "approved-plan.json"
        official_index = plan_dir / "evidence-index.json"
        reports = plan_dir / "collector-reports"
        reports.mkdir()

        def write_json(path, value):
            raw = (json.dumps(value, sort_keys=True) + "\n").encode()
            path.write_bytes(raw)
            return hashlib.sha256(raw).hexdigest()

        plan_sha256 = write_json(approved_plan, result)
        nodes = {
            f"node-{host['slot']}": host["node_ipv4"] for host in json.loads(raw_inventory)["hosts"]
        }
        evidence_runs = []
        collector_reports = []
        isolation_results = {}
        matrix_workloads = {case["workload"]: case for case in matrix_cases}
        # Use wire literals independently of the intake and collector constants.
        suite_ids = {"mldsa44": 1, "mldsa65": 5, "mldsa87": 6}
        run_global_ids = {
            manifest["run_id"]: manifest["chain"]["global_id"]
            for path in plans
            for manifest in (json.loads(path.read_bytes()),)
        }
        for row in result["runs"]:
            report = {
                "run_id": row["run_id"],
                "backend": {
                    "kind": "remote-command",
                    "provisioning": "external",
                    "nodes": list(nodes),
                    "node_ipv4": nodes,
                    "network_profile": row["network_profile"],
                },
                "validators": 21,
                "global_id": run_global_ids[row["run_id"]],
                "global_version": 17,
                "release_evidence_eligible": False,
            }
            suite = row["committee_suite"]
            roster = tuple(suite_ids.values()) * 7 if suite == "mixed" else [suite_ids[suite]] * 21
            if row["workload"] == "consensus-isolation":
                report["git_commit"] = commit
                report["sustained_observation"] = {"blocks": None, "seconds": 10.0}
                if suite == "mixed":
                    report["consensus_algorithm_ids_by_seat"] = roster
                else:
                    report["consensus_algorithm_id"] = suite_ids[suite]
            else:
                report["source_commit"] = commit
                report["controller_clock"] = {"boot_id": f"workload-{len(evidence_runs)}"}
                report["consensus_profile"] = suite
                report["consensus_algorithm_ids_by_seat"] = roster
                settings = matrix_workloads[row["workload"]]
                report["workload_schedule"] = {
                    field: settings[field]
                    for field in (
                        "warmup_duration_seconds",
                        "measurement_duration_seconds",
                        "drain_duration_seconds",
                    )
                }
                rate = settings["target_transactions_per_second"]
                sent_count = rate * (
                    settings["warmup_duration_seconds"] + settings["measurement_duration_seconds"]
                )
                observed_blocks = [
                    {
                        "height": height,
                        "block_id": f"(-1,8000000000000000,{height}):{len(evidence_runs):064x}:{height:064x}",
                    }
                    for height in (11, 12, 13)
                ]
                clocks = {
                    "steady_start_unix_ns": 100,
                    "send_end_unix_ns": 10_000_000_100,
                    "steady_start_monotonic_ns": 100,
                    "send_end_monotonic_ns": 10_000_000_100,
                }
                report["stages"] = [
                    {
                        "workload": "quantum",
                        "offered_rate": rate,
                        "transfers_planned": sent_count,
                        "messages_sent": sent_count,
                        "transfers_executed": sent_count - 1,
                        "transfers_unaccounted": 1,
                        "blocks": 4,
                        "workload_head_evidence": {
                            **clocks,
                            "observer_node": "node-21",
                            "observations": [
                                {
                                    "head_source": "shard_client",
                                    "masterchain_block": block["block_id"],
                                    "started_unix_ns": stamp,
                                    "observed_unix_ns": stamp + 1,
                                    "started_monotonic_ns": stamp,
                                    "observed_monotonic_ns": stamp + 1,
                                }
                                for block, stamp in zip(
                                    observed_blocks[::2], (200, 9_000_000_000), strict=True
                                )
                            ],
                        },
                        "workload_persisted_finality": {
                            **clocks,
                            "observed_head_heights": [11, 13],
                            "expected_blocks": 3,
                            "backfilled_block_range": True,
                            "observations": observed_blocks,
                            "validator_nodes": sorted(nodes),
                            "validated_block_ids_by_node": {
                                str(block["height"]): dict.fromkeys(nodes, block["block_id"])
                                for block in observed_blocks
                            },
                        },
                    }
                ]
            raw = (json.dumps(report, sort_keys=True) + "\n").encode()
            sha256 = hashlib.sha256(raw).hexdigest()
            (reports / f"{sha256}.json").write_bytes(raw)
            evidence_run = {
                "run_id": row["run_id"],
                "manifest_sha256": row["manifest_sha256"],
                "collector_run_id": report["run_id"],
                "report_sha256": sha256,
            }
            if row["workload"] == "consensus-isolation":
                wall = 123456 + len(evidence_runs) * 60_000_000_000
                stages = (
                    ("finality_broadcast_sent", "node-1", 10),
                    ("peer_finality_broadcast_received", "node-2", 100),
                    ("peer_finality_verification_started", "node-2", 106),
                    ("peer_finality_broadcast_verified", "node-2", 111),
                )
                events = [
                    {
                        "kind": "trace",
                        "stage": stage,
                        "node_id": node,
                        "trace_id": "same-block",
                        "wall_unix_ns": wall + monotonic,
                        "monotonic_ns": monotonic,
                    }
                    for stage, node, monotonic in stages
                ]
                events[0]["exact_bytes"] = events[1]["exact_bytes"] = 100
                completed = {
                    "run_id": report["run_id"],
                    "manifest_sha256": sha256,
                    "backend": report["backend"],
                    "sustained_observation": {
                        "configured_seconds": 10.0,
                        "configured_blocks": None,
                        "elapsed_seconds": 10.1,
                        "masterchain_blocks_produced": 2,
                        "start_height": 11,
                        "final_common_height": 13,
                        "started_monotonic_ns": 100,
                        "finished_monotonic_ns": 10_100_000_100,
                        "per_node_final_height": dict.fromkeys(nodes, 13),
                        "agreement": {
                            "same_block_per_height": True,
                            "checked_through_height": 13,
                            "block_ids": {
                                str(
                                    h
                                ): f"(-1,8000000000000000,{h}):{len(evidence_runs):064x}:{h:064x}"
                                for h in range(11, 14)
                            },
                        },
                    },
                    "finality_route_events": events,
                    "live_finality": {
                        "trace_id": "same-block",
                        "sender_node": "node-1",
                        "verifier_node": "node-2",
                        "payload_bytes": 100,
                        "propagation_ns": None,
                        "queueing_ns": 6,
                        "verification_ns": 5,
                    },
                }
                completion_path = plan_dir / "isolation-result.json"
                digest = write_json(completion_path, completed)
                completion_path.replace(reports / f"{digest}.json")
                evidence_run["result_sha256"] = digest
                isolation_results[len(evidence_runs)] = completed
            evidence_runs.append(evidence_run)
            collector_reports.append(report)
        evidence_index = {
            "schema_version": 1,
            "approved_plan_sha256": plan_sha256,
            "runs": evidence_runs,
        }
        intake = [
            cli[0],
            str(repo_root / "scripts/check-n6-release-evidence-intake.py"),
            *cli[2:],
            "--approved-plan",
            str(approved_plan),
            "--evidence-index",
            str(official_index),
            "--collector-reports",
            str(reports),
        ]

        def take(index, expected=None, *, plan_pin=plan_sha256, evidence_pin=None, paths=plans):
            actual_pin = write_json(official_index, index)
            outcome = subprocess.run(
                [
                    *intake,
                    "--approved-plan-sha256",
                    plan_pin,
                    "--attested-index-sha256",
                    evidence_pin or actual_pin,
                    *map(str, paths),
                ],
                capture_output=True,
                text=True,
            )
            if expected is not None:
                if outcome.returncode == 0 or expected not in outcome.stderr:
                    fail(f"release intake did not refuse {expected}: {outcome.stderr}")
            elif outcome.returncode:
                fail(f"release intake rejected the sealed fixture matrix: {outcome.stderr}")
            else:
                receipt = json.loads(outcome.stdout)
                if (
                    receipt["case_count"] != 36
                    or receipt["run_count"] != 72
                    or receipt["release_evidence_eligible"] is not False
                ):
                    fail(f"release intake emitted an invalid receipt: {receipt}")

        repeated_prestart = [
            {k: v for k, v in report.items() if k != "run_id"} for report in collector_reports[:2]
        ]
        if repeated_prestart[0] != repeated_prestart[1]:
            fail("isolation repetition fixture did not retain identical pre-start configuration")
        take(evidence_index)
        take(evidence_index, "approved plan differs from its trusted digest", plan_pin="b" * 64)
        take(
            evidence_index, "evidence index differs from its trusted digest", evidence_pin="c" * 64
        )
        take(evidence_index, "scheduled repetitions", paths=plans[:-1])
        take({**evidence_index, "approved_plan_sha256": "d" * 64}, "different approved plan")
        take({**evidence_index, "runs": evidence_runs[:-1]}, "cover every planned run")

        def with_first_run(**changes):
            return {**evidence_index, "runs": [{**evidence_runs[0], **changes}, *evidence_runs[1:]]}

        take(with_first_run(run_id="unplanned"), "unknown or repeated planned run")
        take(
            {**evidence_index, "runs": [evidence_runs[1], *evidence_runs[1:]]},
            "unknown or repeated planned run",
        )
        take(with_first_run(manifest_sha256="e" * 64), "different collection manifest")
        take(
            with_first_run(collector_run_id=evidence_runs[1]["collector_run_id"]),
            "reused collector run ID",
        )
        take(
            with_first_run(report_sha256=evidence_runs[1]["report_sha256"]),
            "reused collector report",
        )
        take(with_first_run(report_sha256="f" * 64), "collector report")

        first_report = collector_reports[0]

        def with_report(position=0, **changes):
            temp = plan_dir / "modified-report.json"
            sha256 = write_json(temp, {**collector_reports[position], **changes})
            temp.replace(reports / f"{sha256}.json")
            rows = list(evidence_runs)
            rows[position] = {**rows[position], "report_sha256": sha256}
            return {**evidence_index, "runs": rows}

        def with_completion(position=0, **changes):
            temp = plan_dir / "modified-result.json"
            digest = write_json(temp, {**isolation_results[position], **changes})
            temp.replace(reports / f"{digest}.json")
            rows = list(evidence_runs)
            rows[position] = {**rows[position], "result_sha256": digest}
            return {**evidence_index, "runs": rows}

        take(with_first_run(result_sha256=None), "requires a completed result digest")
        take(with_first_run(result_sha256="a" * 64), "completed isolation result is unreadable")
        take(
            with_first_run(result_sha256=evidence_runs[1]["result_sha256"]),
            "reused collector report",
        )
        take(
            with_completion(run_id="wrong-run"),
            "isolation result describes a different collector run",
        )
        take(
            with_completion(manifest_sha256=evidence_runs[1]["report_sha256"]),
            "bind the original manifest",
        )
        for invalid in (
            None,
            {},
            {**isolation_results[0]["sustained_observation"], "elapsed_seconds": 9.9},
            {**isolation_results[0]["sustained_observation"], "agreement": {}},
            {**isolation_results[0]["sustained_observation"], "finished_monotonic_ns": 110},
            {**isolation_results[0]["sustained_observation"], "per_node_final_height": {}},
        ):
            take(with_completion(sustained_observation=invalid), "incomplete isolation observation")
        take(with_completion(finality_route_events=[]), "lacks the completed finality route events")
        take(with_completion(live_finality={}), "summary does not match")
        take(
            with_completion(1, finality_route_events=isolation_results[0]["finality_route_events"]),
            "reused completed collector observations",
        )
        take(with_report(run_id="unattested-run"), "different collector run")
        take(with_report(git_commit="e" * 40), "different source commit")
        take(with_report(consensus_algorithm_ids_by_seat=[1] * 21), "different committee suite")
        take(with_report(global_id=-12345), "different global ID")
        take(with_report(global_version=16), "different global version")
        take(
            with_report(consensus_algorithm_ids_by_seat=[1] * 19 + [6, 5]),
            "different committee suite",
        )
        take(
            with_report(consensus_algorithm_ids_by_seat=[5, 1, 6] * 7), "different committee suite"
        )
        take(
            with_report(consensus_algorithm_ids_by_seat=[1, 6, 5] * 7), "different committee suite"
        )
        take(
            with_report(consensus_algorithm_ids_by_seat=[1, 4, 2] * 7), "different committee suite"
        )
        for suite, stale_suite_id, policy_bit in (("mldsa65", 6, 0x04), ("mldsa87", 5, 0x02)):
            isolation_run = next(
                index
                for index, run in enumerate(result["runs"])
                if run["workload"] == "consensus-isolation" and run["committee_suite"] == suite
            )
            take(
                with_report(isolation_run, consensus_algorithm_id=stale_suite_id),
                "different committee suite",
            )
            take(
                with_report(isolation_run, consensus_algorithm_id=policy_bit),
                "different committee suite",
            )
        explicit_44_run = next(
            index
            for index, run in enumerate(result["runs"])
            if run["workload"] == "consensus-isolation" and run["committee_suite"] == "mldsa44"
        )
        default_44 = collector_reports[explicit_44_run].pop("consensus_algorithm_id")
        take(with_report(explicit_44_run), "different committee suite")
        collector_reports[explicit_44_run]["consensus_algorithm_id"] = default_44
        target_run = next(
            index for index, run in enumerate(result["runs"]) if run["workload"] == "target-load"
        )
        take(with_report(target_run, stages=[{"offered_rate": 0}]), "preregistered load schedule")
        completed_stage = collector_reports[target_run]["stages"][0]
        sample = completed_stage["workload_persisted_finality"]
        incomplete = "incomplete workload observations"
        take(
            with_report(target_run, stages=[{"offered_rate": completed_stage["offered_rate"]}]),
            incomplete,
        )
        heads = completed_stage["workload_head_evidence"]
        for bad_stage in (
            {"workload_head_evidence": {**heads, "observations": []}},
            {"workload_head_evidence": {**heads, "observer_node": "node-2"}},
            {"workload_persisted_finality": {**sample, "steady_start_monotonic_ns": 1}},
            {"workload_persisted_finality": {**sample, "observed_head_heights": [11, 12]}},
            {
                "workload_persisted_finality": {
                    **sample,
                    "expected_blocks": 2,
                    "observations": sample["observations"][:-1],
                    "validated_block_ids_by_node": {
                        k: v for k, v in sample["validated_block_ids_by_node"].items() if k != "13"
                    },
                }
            },
            {
                "workload_head_evidence": {
                    "steady_start_monotonic_ns": 1,
                    "send_end_monotonic_ns": 2,
                }
            },
            {"messages_sent": 0},
            {"messages_sent": True},
            {"transfers_executed": completed_stage["messages_sent"] + 1},
            {"transfers_unaccounted": 0},
            {"transfers_planned": completed_stage["messages_sent"] + 1},
            {"blocks": 0},
            {"workload_persisted_finality": None},
            {"workload_persisted_finality": {**sample, "observations": []}},
            {"workload_persisted_finality": {**sample, "validated_block_ids_by_node": {}}},
            {
                "workload_persisted_finality": {
                    **sample,
                    "observations": sample["observations"][::-1],
                }
            },
        ):
            take(with_report(target_run, stages=[{**completed_stage, **bad_stage}]), incomplete)
        take(
            with_report(target_run + 1, stages=[{**completed_stage, "sign_seconds": 1.2}]),
            "reused completed collector observations",
        )
        changed_run_id = "unplanned-workload-collector-run"
        changed_index = with_report(target_run, run_id=changed_run_id)
        changed_index["runs"][target_run]["collector_run_id"] = changed_run_id
        take(changed_index, "workload report differs from its preregistered run ID")
        take(with_report(backend={"kind": "local-process"}), "externally routed backend")
        take(
            with_report(backend={**first_report["backend"], "network_profile": "degraded"}),
            "different network profile",
        )
        address_map = {**nodes, "node-1": "127.0.0.1"}
        take(
            with_report(backend={**first_report["backend"], "node_ipv4": address_map}),
            "approved validator address",
        )
        (reports / f"{evidence_runs[0]['report_sha256']}.json").write_text("{}")
        take(evidence_index, "collector report differs from its trusted digest")

        def refuse_collection(paths, expected):
            try:
                audit(paths)
                fail(f"collection audit accepted {expected}")
            except module.ManifestError as exc:
                if expected not in str(exc):
                    fail(f"collection audit reported the wrong refusal: {exc}")

        refuse_collection(plans[:-1], "scheduled repetitions")
        refuse_collection([*plans, plans[0]], "repeated collection run ID")
        duplicate = plan_dir / "duplicate.json"
        duplicate.write_text(
            json.dumps({**json.loads(plans[0].read_bytes()), "run_id": "different-run"}),
            encoding="utf-8",
        )
        refuse_collection([*plans, duplicate], "repeats a scheduled case and repetition")
        changed = plan_dir / "changed.json"
        last = json.loads(plans[-1].read_bytes())
        missing_version = {
            key: value for key, value in last["chain"].items() if key != "global_version"
        }
        for chain, expected in (
            (missing_version, "explicit global version 17"),
            ({**last["chain"], "global_version": 16}, "explicit global version 17"),
            ({**last["chain"], "global_id": 2**31}, "signed 32-bit global ID"),
        ):
            changed.write_text(json.dumps({**last, "chain": chain}), encoding="utf-8")
            refuse_collection([*plans[:-1], changed], expected)
        for mutant, expected in (
            ({"run_id": json.loads(plans[0].read_bytes())["run_id"]}, "repeated collection run ID"),
            ({"git_tree": "a" * 40}, "share the frozen build and inputs"),
            ({"git_tree": "not-a-tree"}, "invalid Git object ID"),
            ({"release_evidence_eligible": True}, "expected a clean collection manifest"),
            ({"test_matrix_sha256": "f" * 64}, "different test matrix"),
            (
                {"network": {**last["network"], "jitter": "different"}},
                "changed settings for network profile",
            ),
            (
                {"workload": {**last["workload"], "fault_schedule_sha256": "c" * 64}},
                "changed the matched fault schedule",
            ),
            (
                {"chain": {**last["chain"], "block_limits": "different"}},
                "share the frozen build and inputs",
            ),
        ):
            changed.write_text(json.dumps({**last, **mutant}), encoding="utf-8")
            refuse_collection([*plans[:-1], changed], expected)

        inventory.write_text(raw_inventory + "\n", encoding="utf-8")
        try:
            module.validate_manifest_inputs(
                collection, criteria, matrix, inventory, n5_closure_path=closure_external
            )
            fail("a changed host inventory matched the collection manifest")
        except module.ManifestError as exc:
            if "host_inventory_sha256" not in str(exc):
                fail(f"host inventory digest reported the wrong refusal: {exc}")
        inventory.write_text(raw_inventory, encoding="utf-8")
        raw_closure = closure_external.read_bytes()
        try:
            closure_external.write_bytes(raw_closure + b"\n")
            module.validate_manifest_inputs(
                collection, criteria, matrix, inventory, n5_closure_path=closure_external
            )
            fail("a changed N5 receipt matched the collection manifest")
        except module.ManifestError as exc:
            if "n5_closure_sha256" not in str(exc):
                fail(f"N5 receipt digest reported the wrong refusal: {exc}")
        finally:
            closure_external.write_bytes(raw_closure)
        try:
            module.validate_manifest_inputs(collection, criteria, matrix, inventory)
            fail("collection readback accepted a missing N5 receipt")
        except module.ManifestError as exc:
            if "requires the N5 closure artifact" not in str(exc):
                fail(f"missing N5 receipt reported the wrong refusal: {exc}")
        with patch.object(module, "validate_open_measurement_gaps"):
            manifest = module.create_manifest(**(collection_inputs | {"mode": "release"}))
        module.validate_manifest(manifest)

        with tempfile.TemporaryDirectory(prefix="n6-matrix-variant-") as matrix_dir:
            malformed_matrix = Path(matrix_dir) / "matrix.json"
            for expected, mutate in (
                ("missing combinations", lambda cases: cases.pop()),
                ("repeats combination", lambda cases: cases.append(cases[0])),
                ("unknown combination", lambda cases: cases[0].update(committee_suite="other")),
                (
                    "invalid target_transactions_per_second",
                    lambda cases: cases[2].update(target_transactions_per_second=0),
                ),
                (
                    "same settings",
                    lambda cases: cases[4].update(measurement_duration_seconds=11),
                ),
            ):
                variant = complete_matrix()
                mutate(variant["cases"])
                malformed_matrix.write_text(json.dumps(variant), encoding="utf-8")
                try:
                    module.create_manifest(
                        **(collection_inputs | {"matrix_path": malformed_matrix})
                    )
                    fail(f"collection accepted a test matrix that should report {expected}")
                except module.ManifestError as exc:
                    if "test matrix" not in str(exc) or expected not in str(exc):
                        fail(f"invalid test matrix reported the wrong refusal: {exc}")

        for section, field, value in (
            ("chain", "masterchain_committee_count", 20),
            ("chain", "committee_suite", "other"),
            ("network", "profile_name", "unknown"),
            ("workload", "measurement_duration_seconds", 9),
            ("workload", "repetition", 3),
        ):
            config = complete_config()
            config[section][field] = value
            try:
                module.create_manifest(**(collection_inputs | {"config": config}))
                fail(f"collection accepted a plan outside the test matrix: {section}.{field}")
            except module.ManifestError as exc:
                if "test matrix" not in str(exc):
                    fail(f"out-of-matrix plan reported the wrong refusal: {exc}")

        invalid_collection_inputs = (
            (
                "criteria_path",
                repo_root / "test/pq-native/fixtures/N6-ACCEPTANCE-CRITERIA.json",
                "unreviewed hardware profile",
            ),
            ("n5_closure_path", None, "no N5 closure artifact"),
            ("correctness_questions_path", None, "requires a correctness-question registry"),
            ("measurement_gaps_path", None, "requires a measurement-gap registry"),
            ("measurement_gaps_path", resolved_gaps, "verification is not implemented"),
        )
        for field, value, reason in invalid_collection_inputs:
            try:
                module.create_manifest(**(collection_inputs | {field: value}))
                fail(f"collection accepted an invalid {field}")
            except module.ManifestError as exc:
                if reason not in str(exc):
                    fail(f"invalid collection {field} reported the wrong reason: {exc}")

        try:
            module.validate_manifest(collection | {"release_evidence_eligible": True})
            fail("a collection manifest claimed release eligibility")
        except module.ManifestError as exc:
            if "collection manifest cannot claim release eligibility" not in str(exc):
                fail(f"collection eligibility reported the wrong reason: {exc}")

        missing_commit = dict(manifest)
        missing_commit.pop("git_commit")
        try:
            module.validate_manifest(missing_commit)
            fail("manifest without git_commit was accepted")
        except module.ManifestError as exc:
            if "git_commit" not in str(exc):
                fail(f"missing git commit reported the wrong reason: {exc}")

        missing_criteria = dict(manifest)
        missing_criteria.pop("acceptance_criteria_sha256")
        try:
            module.validate_manifest(missing_criteria)
            fail("manifest without acceptance criteria hash was accepted")
        except module.ManifestError as exc:
            if "acceptance_criteria_sha256" not in str(exc):
                fail(f"missing criteria hash reported the wrong reason: {exc}")

        (root / "dirty-untracked").write_text("dirty\n", encoding="utf-8")
        try:
            module.create_manifest(**collection_inputs)
            fail("collection accepted a dirty tree")
        except module.ManifestError as exc:
            if "dirty git tree" not in str(exc):
                fail(f"dirty collection tree reported the wrong reason: {exc}")
        with patch.object(module, "validate_open_measurement_gaps"):
            try:
                module.create_manifest(
                    repo=root,
                    config=complete_config(),
                    criteria_path=criteria,
                    matrix_path=matrix,
                    mode="release",
                    n5_closure_path=closure_external,
                    correctness_questions_path=resolved_questions,
                    measurement_gaps_path=resolved_gaps,
                )
                fail("release-grade run accepted a dirty tree")
            except module.ManifestError as exc:
                if "dirty git tree" not in str(exc):
                    fail(f"dirty tree reported the wrong reason: {exc}")
    finally:
        closure_external.unlink(missing_ok=True)
        resolved_questions.unlink(missing_ok=True)
        resolved_gaps.unlink(missing_ok=True)
        scale_result.unlink(missing_ok=True)

print(
    "N6_MANIFEST_OK: complete manifest and independent correctness, measurement-gap, testnet-deferral, "
    "N5 closure, hash, and dirty-tree refusals"
)
