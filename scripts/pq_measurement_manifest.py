#!/usr/bin/env python3
"""Write the reproducible manifest that precedes every PQ measurement run.

This module deliberately does not start validators.  It validates and writes the
contract a later runner must satisfy before doing so.  Diagnostic manifests are
never release evidence. Collection and release manifests require a clean tree,
reviewed thresholds and an exact-commit N5 closure artifact. Collection can
precede measurement-gap closure and never claims release evidence eligibility.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import subprocess
import sys
import uuid
from collections import Counter
from ipaddress import IPv4Address, IPv4Network
from itertools import product
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MEASUREMENT_MODES = ("diagnostic", "collection", "release")
REQUIRED_CORRECTNESS_QUESTION_IDS = (
    "classical-e2e-fixtures-incompatible-with-pq-consensus",
    "classical-config-vote-tooling-incompatible-with-pq-contract",
    "classical-stake-producers-incompatible-with-pq-elector",
    "pool-first-stake-birth-witness-missing",
    "merkle-base-state-mismatch",
    "simplex-restart-origin-state-replay",
    "pq-validator-set-installation-parity",
    "pq-unsafe-session-rotation",
    "pq-finality-proof-failure-source",
    "simplex-notarize-state-retry-liveness",
)
REQUIRED_MEASUREMENT_GAP_IDS = (
    "release-scale-matrix-unmeasured",
    "carrier-scale-transport-unmeasured",
    "sustained-finality-distribution-unmeasured",
)

# A gap the owner deferred to the testnet does not block diagnostic runs or the
# development ledger. It blocks release eligibility, but can be measured during
# collection. Upstream operating
# experience may be recorded next to such a gap as a prior, but it is never a
# resolution. Measured results need a future independent verifier below.
DEFERRED_GAP_STATUS = "DEFERRED_TO_TESTNET"
MEASURED_RESOLUTION_KIND = "MEASURED_RELEASE_RESULT"
# Fields that describe a resolution. A gap that is still open or deferred must
# carry none of them, so a half-edited entry cannot look closed to a reader.
RESOLUTION_FIELDS = ("resolved_by", "resolution_kind", "evidence_results")

REQUIRED_SCALES = (21,)
REQUIRED_COMMITTEE_SUITES = ("mldsa44", "mldsa65", "mldsa87", "mixed")
REQUIRED_NETWORK_PROFILES = ("baseline", "launch-wan", "degraded")
REQUIRED_WORKLOADS = ("consensus-isolation", "target-load", "high-load")
POSITIVE_CRITERIA_FIELDS = (
    "max_p99_persisted_finality_ms",
    "max_p99_block_signature_verify_ms",
    "max_p99_lite_verify_ms",
    "max_cpu_fraction",
    "max_rss_fraction",
    "max_network_fraction",
    "max_disk_busy_fraction",
    "max_finalization_backpressure_fraction",
    "max_pending_finality_bytes",
    "max_pending_finality_candidates",
    "max_authority_classification_p99_ms",
    "max_finalized_height_stall_ms",
)
ZERO_CRITERIA_FIELDS = (
    "max_unbounded_memory_slope_bytes_per_hour",
    "safety_violations_allowed",
    "process_crashes_allowed",
    "invalid_proofs_accepted",
)

REQUIRED_PATHS: tuple[tuple[str, ...], ...] = (
    ("schema_version",),
    ("run_id",),
    ("mode",),
    ("release_evidence_eligible",),
    ("git_commit",),
    ("git_tree",),
    ("dirty_tree",),
    ("build", "build_type"),
    ("build", "compiler"),
    ("build", "compiler_version"),
    ("build", "linker"),
    ("build", "cmake_options"),
    ("build", "pq_algorithm"),
    ("build", "pq_backend_version"),
    ("build", "n5_carrier_tag"),
    ("build", "n5_format_version"),
    ("host", "os"),
    ("host", "kernel"),
    ("host", "cpu_model"),
    ("host", "physical_cores"),
    ("host", "logical_cpus"),
    ("host", "cpu_affinity"),
    ("host", "cgroup_cpu_quota"),
    ("host", "numa_topology"),
    ("host", "memory_bytes"),
    ("host", "swap_enabled"),
    ("host", "allocator"),
    ("host", "malloc_conf"),
    ("host", "disk_model"),
    ("host", "filesystem"),
    ("host", "mount_options"),
    ("host", "network_nic"),
    ("host", "network_link_speed"),
    ("chain", "global_id"),
    ("chain", "node_count"),
    ("chain", "masterchain_committee_count"),
    ("chain", "shard_committee_count"),
    ("chain", "validator_pool_count"),
    ("chain", "config_param_16"),
    ("chain", "config_param_28"),
    ("chain", "config_param_30"),
    ("chain", "block_limits"),
    ("chain", "gas_limits"),
    ("chain", "collated_data_limits"),
    ("network", "profile_name"),
    ("network", "latency_matrix_sha256"),
    ("network", "jitter"),
    ("network", "loss"),
    ("network", "bandwidth_cap"),
    ("workload", "profile"),
    ("workload", "warmup_duration_seconds"),
    ("workload", "measurement_duration_seconds"),
    ("workload", "fault_schedule_sha256"),
    ("resources", "pending_finality", "maximum_boxed_carrier_bytes"),
    ("resources", "pending_finality", "public_pool_bytes"),
    ("resources", "pending_finality", "validator_reserved_pool_bytes"),
    ("resources", "pending_finality", "total_pool_bytes"),
    ("resources", "pending_finality", "sender_across_blocks_bytes"),
    ("resources", "pending_finality", "retention_seconds"),
    ("resources", "pending_finality", "authority_memo_entries"),
    ("acceptance_criteria_sha256",),
    ("test_matrix_sha256",),
)


class ManifestError(RuntimeError):
    pass


def _run_git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise ManifestError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_acceptance_criteria(path: Path, *, release: bool) -> dict[str, Any]:
    try:
        criteria = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"acceptance criteria are unreadable: {exc}") from exc
    if not isinstance(criteria, dict):
        raise ManifestError("acceptance criteria root is not an object")
    if criteria.get("schema_version") != SCHEMA_VERSION:
        raise ManifestError("acceptance criteria schema_version is not 1")
    hardware = criteria.get("release_hardware_profile")
    if not isinstance(hardware, str) or not hardware:
        raise ManifestError("acceptance criteria lack release_hardware_profile")

    for field, required in (
        ("required_scales", REQUIRED_SCALES),
        ("required_network_profiles", REQUIRED_NETWORK_PROFILES),
        ("required_workloads", REQUIRED_WORKLOADS),
    ):
        values = criteria.get(field)
        if not isinstance(values, list) or any(value not in values for value in required):
            raise ManifestError(f"acceptance criteria field {field} lacks required entries")

    for field in POSITIVE_CRITERIA_FIELDS + ZERO_CRITERIA_FIELDS:
        value = criteria.get(field)
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or (isinstance(value, float) and not math.isfinite(value))
            or value < 0
        ):
            raise ManifestError(
                f"acceptance criteria field {field} is not a finite non-negative number"
            )
    for field in (
        "max_cpu_fraction",
        "max_rss_fraction",
        "max_network_fraction",
        "max_disk_busy_fraction",
        "max_finalization_backpressure_fraction",
    ):
        if criteria[field] > 1:
            raise ManifestError(f"acceptance criteria field {field} exceeds 1.0")
    for field in ZERO_CRITERIA_FIELDS:
        if criteria[field] != 0:
            raise ManifestError(f"acceptance criteria field {field} must be zero")
    if release:
        if hardware == "OWNER_REVIEW_REQUIRED":
            raise ManifestError("release-grade measurement refuses an unreviewed hardware profile")
        for field in POSITIVE_CRITERIA_FIELDS:
            if criteria[field] == 0:
                raise ManifestError(f"release-grade measurement refuses zero threshold {field}")
    return criteria


def validate_release_matrix(raw: bytes, manifest: dict[str, Any]) -> None:
    """Check the pre-registered comparison and the single case this manifest will run."""
    try:
        matrix = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"test matrix is unreadable: {exc}") from exc
    if (
        not isinstance(matrix, dict)
        or type(matrix.get("schema_version")) is not int
        or matrix["schema_version"] != SCHEMA_VERSION
        or not isinstance(matrix.get("cases"), list)
    ):
        raise ManifestError("test matrix must contain a version-1 cases array")

    expected = set(
        product(REQUIRED_COMMITTEE_SUITES, REQUIRED_NETWORK_PROFILES, REQUIRED_WORKLOADS)
    )
    cases = {}
    workload_settings = {}
    settings_fields = (
        "warmup_duration_seconds",
        "measurement_duration_seconds",
        "drain_duration_seconds",
        "target_transactions_per_second",
    )
    for case in matrix["cases"]:
        if not isinstance(case, dict):
            raise ManifestError("test matrix case must be an object")
        key = (case.get("committee_suite"), case.get("network_profile"), case.get("workload"))
        if not all(isinstance(value, str) for value in key) or key not in expected:
            raise ManifestError(f"test matrix contains an unknown combination: {key!r}")
        if key in cases:
            raise ManifestError(f"test matrix repeats combination {key!r}")
        workload = key[2]
        for field in (*settings_fields, "repetitions"):
            value = case.get(field)
            minimum = (
                0
                if field == "warmup_duration_seconds"
                or (workload == "consensus-isolation" and field == "target_transactions_per_second")
                else 1
            )
            if type(value) is not int or value < minimum:
                raise ManifestError(f"test matrix case {key!r} has invalid {field}")
        if workload == "consensus-isolation" and case["target_transactions_per_second"] != 0:
            raise ManifestError("test matrix consensus-isolation cannot submit transaction load")
        settings = {field: case[field] for field in (*settings_fields, "repetitions")}
        if workload_settings.setdefault(workload, settings) != settings:
            raise ManifestError(f"test matrix must use the same settings for every {workload} case")
        cases[key] = case
    if missing := expected - cases.keys():
        raise ManifestError(f"test matrix is missing combinations: {sorted(missing)!r}")
    rate = "target_transactions_per_second"
    if workload_settings["high-load"][rate] <= workload_settings["target-load"][rate]:
        raise ManifestError("test matrix high-load rate must exceed target-load rate")

    selected = (
        _lookup(manifest, ("chain", "committee_suite")),
        _lookup(manifest, ("network", "profile_name")),
        _lookup(manifest, ("workload", "profile")),
    )
    if not all(isinstance(value, str) for value in selected) or selected not in cases:
        raise ManifestError(f"manifest combination {selected!r} is absent from the test matrix")
    size = _lookup(manifest, ("chain", "masterchain_committee_count"))
    if type(size) is not int or size not in REQUIRED_SCALES:
        raise ManifestError("manifest committee size is outside the test matrix scale")
    case = cases[selected]
    for field in settings_fields:
        value = _lookup(manifest, ("workload", field))
        if type(value) is not int or value != case[field]:
            raise ManifestError(f"manifest workload {field} differs from the test matrix")
    repetition = _lookup(manifest, ("workload", "repetition"))
    if type(repetition) is not int or not 1 <= repetition <= case["repetitions"]:
        raise ManifestError("manifest repetition is outside the test matrix")


def validate_host_inventory(raw: bytes, manifest: dict[str, Any], hardware_profile: str) -> None:
    """Validate declared release inputs. Run evidence must verify actual hosts separately."""
    try:
        inventory = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"host inventory is unreadable: {exc}") from exc
    if (
        not isinstance(inventory, dict)
        or type(inventory.get("schema_version")) is not int
        or inventory["schema_version"] != SCHEMA_VERSION
    ):
        raise ManifestError("host inventory must be a version-1 object")
    binary = _lookup(manifest, ("build", "validator_engine_sha256"))
    if not is_sha256(binary):
        raise ManifestError("host inventory requires manifest build.validator_engine_sha256")
    for key, expected in (
        ("hardware_profile", hardware_profile),
        ("git_commit", manifest["git_commit"]),
        ("validator_engine_sha256", binary),
    ):
        if inventory.get(key) != expected:
            raise ManifestError(f"host inventory {key} differs from the manifest inputs")

    size = _lookup(manifest, ("chain", "masterchain_committee_count"))
    hosts = inventory.get("hosts")
    if not isinstance(hosts, list) or len(hosts) != size:
        raise ManifestError(f"host inventory must contain {size} hosts")
    slots = set(range(1, size + 1))
    used: dict[str, set[str]] = {
        "host_id": set(),
        "machine_identity_sha256": set(),
        "node_ipv4": set(),
    }
    zero_network = IPv4Network("0.0.0.0/8")
    for host in hosts:
        if not isinstance(host, dict):
            raise ManifestError("host inventory entry must be an object")
        slot = host.get("slot")
        if type(slot) is not int or slot not in slots:
            raise ManifestError(f"host inventory has invalid or repeated slot {slot!r}")
        slots.remove(slot)
        for field in ("host_id", "cpu_model"):
            value = host.get(field)
            if not isinstance(value, str) or not value or value != value.strip():
                raise ManifestError(f"host inventory slot {slot} has invalid {field}")
        if not is_sha256(host.get("machine_identity_sha256")):
            raise ManifestError(f"host inventory slot {slot} has invalid machine_identity_sha256")
        address = host.get("node_ipv4")
        try:
            ip = IPv4Address(address) if isinstance(address, str) else None
        except ValueError:
            ip = None
        if ip is None or (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip in zero_network
        ):
            raise ManifestError(f"host inventory slot {slot} requires a routable node_ipv4")
        for field, seen in used.items():
            value = host[field]
            if value in seen:
                raise ManifestError(f"host inventory slot {slot} repeats {field}")
            seen.add(value)
        for field, minimum in (
            ("physical_cores", 8),
            ("memory_bytes", 16 * 1024**3),
            ("network_link_mbps", 1000),
        ):
            value = host.get(field)
            if type(value) is not int or value < minimum:
                raise ManifestError(f"host inventory slot {slot} requires {field} >= {minimum}")
        for field, expected in (
            ("storage", "nvme"),
            ("cpu_governor", "performance"),
            ("turbo_or_boost_enabled", False),
            ("bare_metal", True),
        ):
            value = host.get(field)
            if type(value) is not type(expected) or value != expected:
                raise ManifestError(f"host inventory slot {slot} requires {field}={expected!r}")


def validate_manifest_inputs(
    manifest: dict[str, Any],
    criteria_path: Path,
    matrix_path: Path,
    host_inventory_path: Path | None = None,
    *,
    n5_closure_path: Path | None = None,
) -> None:
    if manifest.get("acceptance_criteria_sha256") != sha256_file(criteria_path):
        raise ManifestError(
            f"manifest acceptance_criteria_sha256 does not match {criteria_path.name}"
        )
    raw_matrix = matrix_path.read_bytes()
    if manifest.get("test_matrix_sha256") != hashlib.sha256(raw_matrix).hexdigest():
        raise ManifestError(f"manifest test_matrix_sha256 does not match {matrix_path.name}")
    if manifest.get("mode") in ("collection", "release"):
        validate_release_matrix(raw_matrix, manifest)
        if host_inventory_path is None:
            raise ManifestError("release-grade measurement requires a host inventory")
        raw_inventory = host_inventory_path.read_bytes()
        if manifest.get("host_inventory_sha256") != hashlib.sha256(raw_inventory).hexdigest():
            raise ManifestError("manifest host_inventory_sha256 does not match the host inventory")
        criteria = load_acceptance_criteria(criteria_path, release=True)
        validate_host_inventory(raw_inventory, manifest, criteria["release_hardware_profile"])
        if n5_closure_path is None:
            raise ManifestError("release-grade readback requires the N5 closure artifact")
        digest = manifest.get("n5_closure_sha256")
        if not is_sha256(digest):
            raise ManifestError("manifest field n5_closure_sha256 is not a SHA-256 digest")
        validate_n5_closure(n5_closure_path, manifest["git_commit"], expected_sha256=digest)


def audit_collection_matrix(
    manifest_paths: list[Path],
    criteria_path: Path,
    matrix_path: Path,
    host_inventory_path: Path,
    n5_closure_path: Path,
) -> dict[str, Any]:
    """Check that every planned case and repetition has one frozen collection manifest."""
    matrix_bytes = matrix_path.read_bytes()
    matrix_sha256 = hashlib.sha256(matrix_bytes).hexdigest()
    reference = None
    seen_runs: set[str] = set()
    runs: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    counts: Counter[tuple[str, str, str]] = Counter()
    network_settings: dict[str, dict[str, Any]] = {}
    fault_schedules: dict[tuple[str, str, int], str] = {}
    for path in manifest_paths:
        raw = path.read_bytes()
        manifest = json.loads(raw)
        if (
            not isinstance(manifest, dict)
            or type(manifest.get("schema_version")) is not int
            or manifest["schema_version"] != SCHEMA_VERSION
            or manifest.get("mode") != "collection"
            or manifest.get("dirty_tree") is not False
            or manifest.get("release_evidence_eligible") is not False
        ):
            raise ManifestError(f"{path}: expected a clean collection manifest")
        validate_manifest(manifest)
        for field in ("git_commit", "git_tree"):
            if not isinstance(manifest[field], str) or not re.fullmatch(
                r"[0-9a-f]{40}", manifest[field]
            ):
                raise ManifestError(f"{path}: invalid Git object ID in {field}")
        if manifest["test_matrix_sha256"] != matrix_sha256:
            raise ManifestError(f"{path}: collection uses a different test matrix")
        validate_manifest_inputs(
            manifest,
            criteria_path,
            matrix_path,
            host_inventory_path,
            n5_closure_path=n5_closure_path,
        )
        common = {
            key: manifest[key]
            for key in (
                "git_commit",
                "git_tree",
                "test_matrix_sha256",
                "acceptance_criteria_sha256",
                "host_inventory_sha256",
                "n5_closure_sha256",
            )
        }
        common["validator_engine_sha256"] = _lookup(manifest, ("build", "validator_engine_sha256"))
        common["protocol_settings"] = {
            field: manifest["chain"][field]
            for field in (
                "node_count",
                "shard_committee_count",
                "validator_pool_count",
                "config_param_16",
                "config_param_28",
                "config_param_30",
                "block_limits",
                "gas_limits",
                "collated_data_limits",
            )
        }
        common["pending_finality_limits"] = manifest["resources"]["pending_finality"]
        if reference is None:
            reference = common
        elif common != reference:
            raise ManifestError(f"{path}: collection does not share the frozen build and inputs")

        run_id = manifest["run_id"]
        if not isinstance(run_id, str) or not run_id.strip() or run_id in seen_runs:
            raise ManifestError(f"{path}: invalid or repeated collection run ID")
        seen_runs.add(run_id)
        suite, network, workload = (
            manifest["chain"]["committee_suite"],
            manifest["network"]["profile_name"],
            manifest["workload"]["profile"],
        )
        repetition = manifest["workload"]["repetition"]
        key = (suite, network, workload, repetition)
        if key in runs:
            raise ManifestError(
                f"{path}: collection repeats a scheduled case and repetition {key!r}"
            )
        settings = {
            field: manifest["network"][field]
            for field in ("latency_matrix_sha256", "jitter", "loss", "bandwidth_cap")
        }
        if not is_sha256(settings["latency_matrix_sha256"]):
            raise ManifestError(f"{path}: collection has an invalid latency matrix digest")
        if network_settings.setdefault(network, settings) != settings:
            raise ManifestError(
                f"{path}: collection changed settings for network profile {network}"
            )
        fault_schedule = manifest["workload"]["fault_schedule_sha256"]
        fault_key = network, workload, repetition
        if not is_sha256(fault_schedule):
            raise ManifestError(f"{path}: collection has an invalid fault schedule digest")
        if fault_schedules.setdefault(fault_key, fault_schedule) != fault_schedule:
            raise ManifestError(
                f"{path}: collection changed the matched fault schedule {fault_key!r}"
            )
        runs[key] = {
            "committee_suite": suite,
            "network_profile": network,
            "workload": workload,
            "repetition": repetition,
            "run_id": run_id,
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "fault_schedule_sha256": fault_schedule,
            "global_id": manifest["chain"]["global_id"],
            "global_version": manifest["chain"]["global_version"],
        }
        counts[suite, network, workload] += 1
    if reference is None:
        raise ManifestError("no collection manifests supplied")

    schedule = json.loads(matrix_bytes)["cases"]
    for case in schedule:
        combination = case["committee_suite"], case["network_profile"], case["workload"]
        if counts[combination] != case["repetitions"]:
            raise ManifestError(
                f"collection case {combination!r} has {counts[combination]} of "
                f"{case['repetitions']} scheduled repetitions"
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "collection-plan-coverage",
        "case_count": len(schedule),
        "run_count": len(runs),
        "inputs": reference,
        "network_profiles": network_settings,
        "runs": [runs[key] for key in sorted(runs)],
        "release_evidence_eligible": False,
    }


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _memory_and_swap() -> tuple[int, bool]:
    values: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            name, raw = line.split(":", 1)
            values[name] = int(raw.strip().split()[0]) * 1024
    except (OSError, ValueError):
        return 0, False
    return values.get("MemTotal", 0), values.get("SwapTotal", 0) != 0


def observed_host() -> dict[str, Any]:
    memory_bytes, swap_enabled = _memory_and_swap()
    affinity = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    logical = os.cpu_count() or 0
    # physical core topology is platform-specific.  Release profiles override
    # this observed fallback with their reviewed hardware inventory.
    physical = len(affinity) if affinity else logical
    return {
        "os": platform.platform(),
        "kernel": platform.release(),
        "cpu_model": _cpu_model(),
        "physical_cores": physical,
        "logical_cpus": logical,
        "cpu_affinity": affinity,
        "cgroup_cpu_quota": "unknown",
        "numa_topology": "unknown",
        "memory_bytes": memory_bytes,
        "swap_enabled": swap_enabled,
        "allocator": "unknown",
        "malloc_conf": os.environ.get("MALLOC_CONF", "unset"),
        "disk_model": "unknown",
        "filesystem": "unknown",
        "mount_options": "unknown",
        "network_nic": "unknown",
        "network_link_speed": "unknown",
    }


def validate_n5_closure(path: Path, commit: str, *, expected_sha256: str | None = None) -> str:
    try:
        raw = path.read_bytes()
        closure = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"N5 closure artifact is unreadable: {exc}") from exc
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ManifestError("manifest n5_closure_sha256 does not match the N5 closure artifact")
    if not isinstance(closure, dict) or closure.get("status") != "CLOSED":
        raise ManifestError("N5 closure artifact does not say CLOSED")
    if closure.get("commit") != commit:
        raise ManifestError("N5 closure artifact does not name the measured commit")
    gaps = closure.get("gaps")
    if not isinstance(gaps, dict) or gaps.get("validator_manager_actor") is not True:
        raise ManifestError("N5 closure artifact lacks ValidatorManager actor integration")
    cuts = gaps.get("crash_restart_cuts")
    if type(cuts) is not int or cuts != 5:
        raise ManifestError("N5 closure artifact lacks all five crash/restart cuts")
    if gaps.get("check_proof_actor") is not True:
        raise ManifestError("N5 closure artifact lacks production CheckProof actor coverage")
    return digest


def validate_open_correctness_questions(path: Path, *, release: bool) -> None:
    try:
        registry = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"correctness-question registry is unreadable: {exc}") from exc
    if not isinstance(registry, dict) or registry.get("schema_version") != SCHEMA_VERSION:
        raise ManifestError("correctness-question registry schema_version is not 1")
    required = registry.get("required_question_ids")
    questions = registry.get("questions")
    if not isinstance(required, list) or not all(
        isinstance(item, str) and item for item in required
    ):
        raise ManifestError("correctness-question registry has invalid required_question_ids")
    if not isinstance(questions, dict):
        raise ManifestError("correctness-question registry questions is not an object")
    for question_id in REQUIRED_CORRECTNESS_QUESTION_IDS:
        if question_id not in required:
            raise ManifestError(
                f"correctness-question registry dropped required entry {question_id}"
            )
    if set(required) != set(questions):
        missing = sorted(set(required) - set(questions))
        unrequired = sorted(set(questions) - set(required))
        raise ManifestError(
            "correctness-question registry required ids and entries differ: "
            f"missing_entries={missing} unrequired_entries={unrequired}"
        )

    open_questions: list[str] = []
    for question_id, question in questions.items():
        if not isinstance(question, dict):
            raise ManifestError(f"correctness question {question_id} is not an object")
        for field in ("observation", "observed_commit", "location", "closure_condition", "status"):
            if not isinstance(question.get(field), str) or not question[field]:
                raise ManifestError(f"correctness question {question_id} lacks {field}")
        commit = question["observed_commit"]
        if (
            len(commit) < 9
            or len(commit) > 40
            or any(ch not in "0123456789abcdef" for ch in commit)
        ):
            raise ManifestError(f"correctness question {question_id} has invalid observed_commit")
        status = question["status"]
        if status == "OPEN":
            if question.get("resolved_by") not in (None, ""):
                raise ManifestError(
                    f"open correctness question {question_id} already names resolved_by"
                )
            open_questions.append(question_id)
        elif status == "RESOLVED":
            resolved_by = question.get("resolved_by")
            if (
                not isinstance(resolved_by, str)
                or len(resolved_by) < 9
                or len(resolved_by) > 40
                or any(ch not in "0123456789abcdef" for ch in resolved_by)
            ):
                raise ManifestError(
                    f"resolved correctness question {question_id} has invalid resolved_by commit"
                )
        else:
            raise ManifestError(f"correctness question {question_id} has unknown status {status}")
    if release and open_questions:
        raise ManifestError(
            "release-grade measurement refuses open correctness questions: "
            + ", ".join(sorted(open_questions))
        )


def validate_open_measurement_gaps(path: Path, *, release: bool) -> None:
    try:
        registry = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"measurement-gap registry is unreadable: {exc}") from exc
    if not isinstance(registry, dict) or registry.get("schema_version") != SCHEMA_VERSION:
        raise ManifestError("measurement-gap registry schema_version is not 1")
    required = registry.get("required_gap_ids")
    gaps = registry.get("gaps")
    if not isinstance(required, list) or not all(
        isinstance(item, str) and item for item in required
    ):
        raise ManifestError("measurement-gap registry has invalid required_gap_ids")
    if not isinstance(gaps, dict):
        raise ManifestError("measurement-gap registry gaps is not an object")
    for gap_id in REQUIRED_MEASUREMENT_GAP_IDS:
        if gap_id not in required:
            raise ManifestError(f"measurement-gap registry dropped required entry {gap_id}")
    if set(required) != set(gaps):
        raise ManifestError("measurement-gap registry required ids and entries differ")

    open_gaps: list[str] = []
    deferred_gaps: list[str] = []
    for gap_id, gap in gaps.items():
        if not isinstance(gap, dict):
            raise ManifestError(f"measurement gap {gap_id} is not an object")
        for field in ("observation", "reason", "closure_condition", "status"):
            if not isinstance(gap.get(field), str) or not gap[field]:
                raise ManifestError(f"measurement gap {gap_id} lacks {field}")
        status = gap["status"]
        if status in ("OPEN", DEFERRED_GAP_STATUS):
            for field in RESOLUTION_FIELDS:
                if gap.get(field) not in (None, ""):
                    state = "open" if status == "OPEN" else "deferred"
                    raise ManifestError(f"{state} measurement gap {gap_id} already names {field}")
            if status == "OPEN":
                open_gaps.append(gap_id)
            else:
                ruling = gap.get("deferral_ruling")
                if not isinstance(ruling, str) or not ruling:
                    raise ManifestError(
                        f"deferred measurement gap {gap_id} does not name its deferral_ruling"
                    )
                deferred_gaps.append(gap_id)
        elif status == "RESOLVED":
            _validate_measured_gap_resolution(gap_id, gap, path)
        else:
            raise ManifestError(f"measurement gap {gap_id} has unknown status {status}")
    if release and (open_gaps or deferred_gaps):
        refusals = []
        if open_gaps:
            refusals.append("open measurement gaps: " + ", ".join(sorted(open_gaps)))
        if deferred_gaps:
            refusals.append(
                "measurement gaps deferred to testnet: " + ", ".join(sorted(deferred_gaps))
            )
        raise ManifestError("release-grade measurement refuses " + "; ".join(refusals))


def _validate_measured_gap_resolution(
    gap_id: str, gap: dict[str, Any], _registry_path: Path
) -> None:
    if not isinstance(gap.get("resolved_by"), str) or not gap["resolved_by"]:
        raise ManifestError(f"resolved measurement gap {gap_id} lacks resolved_by evidence")
    resolution_kind = gap.get("resolution_kind")
    if resolution_kind != MEASURED_RESOLUTION_KIND:
        raise ManifestError(
            f"resolved measurement gap {gap_id} has resolution_kind {resolution_kind}; "
            f"only {MEASURED_RESOLUTION_KIND} closes a measurement gap, and inherited "
            "upstream experience is a prior, not a resolution"
        )
    evidence_results = gap.get("evidence_results")
    if (
        not isinstance(evidence_results, list)
        or not evidence_results
        or not all(isinstance(item, str) and item for item in evidence_results)
    ):
        raise ManifestError(f"resolved measurement gap {gap_id} lacks evidence_results")
    # The cited result fields are self-claims. A verifier for the independent
    # 21-host run, its topology, provenance, profiles and measurements must be
    # implemented here before any RESOLVED measurement gap can be accepted.
    raise ManifestError(
        f"resolved measurement gap {gap_id} cannot use {MEASURED_RESOLUTION_KIND}: "
        "independent 21-host release evidence verification is not implemented"
    )


def _lookup(manifest: dict[str, Any], path: tuple[str, ...]) -> Any:
    value: Any = manifest
    for component in path:
        if not isinstance(value, dict) or component not in value:
            raise ManifestError(f"manifest missing required field {'.'.join(path)}")
        value = value[component]
    return value


def validate_manifest(manifest: dict[str, Any]) -> None:
    for path in REQUIRED_PATHS:
        value = _lookup(manifest, path)
        if value is None or value == "":
            raise ManifestError(f"manifest has empty required field {'.'.join(path)}")
    for field in ("acceptance_criteria_sha256", "test_matrix_sha256"):
        value = manifest[field]
        if not is_sha256(value):
            raise ManifestError(f"manifest field {field} is not a SHA-256 digest")
    mode = manifest["mode"]
    if mode not in MEASUREMENT_MODES:
        raise ManifestError(f"unknown measurement mode {mode}")
    if mode != "diagnostic":
        global_id = manifest["chain"]["global_id"]
        global_version = manifest["chain"].get("global_version")
        if type(global_id) is not int or not -(2**31) <= global_id < 2**31:
            raise ManifestError(
                "release-grade measurement requires an explicit signed 32-bit global ID"
            )
        if type(global_version) is not int or global_version != 17:
            raise ManifestError("release-grade measurement requires explicit global version 17")
    if mode != "diagnostic" and manifest["dirty_tree"]:
        raise ManifestError("release-grade measurement refuses a dirty git tree")
    if mode != "diagnostic" and not is_sha256(manifest.get("host_inventory_sha256")):
        raise ManifestError("release-grade measurement requires a host inventory SHA-256 digest")
    if mode != "diagnostic" and not is_sha256(manifest.get("n5_closure_sha256")):
        raise ManifestError("release-grade measurement requires an N5 closure SHA-256 digest")
    if mode != "release" and manifest["release_evidence_eligible"]:
        raise ManifestError(f"{mode} manifest cannot claim release eligibility")


def create_manifest(
    *,
    repo: Path,
    config: dict[str, Any],
    criteria_path: Path,
    matrix_path: Path,
    mode: str,
    n5_closure_path: Path | None,
    correctness_questions_path: Path | None = None,
    measurement_gaps_path: Path | None = None,
    host_inventory_path: Path | None = None,
) -> dict[str, Any]:
    if mode not in MEASUREMENT_MODES:
        raise ManifestError(f"unknown measurement mode {mode}")
    commit = _run_git(repo, "rev-parse", "HEAD")
    tree = _run_git(repo, "rev-parse", "HEAD^{tree}")
    dirty = bool(_run_git(repo, "status", "--porcelain", "--untracked-files=all"))
    n5_closure_sha256 = None
    if mode != "diagnostic":
        if correctness_questions_path is None:
            raise ManifestError(
                "release-grade measurement requires a correctness-question registry"
            )
        validate_open_correctness_questions(correctness_questions_path, release=True)
        if measurement_gaps_path is None:
            raise ManifestError("release-grade measurement requires a measurement-gap registry")
        validate_open_measurement_gaps(measurement_gaps_path, release=mode == "release")
        if n5_closure_path is None:
            raise ManifestError(
                f"release-grade measurement refuses commit {commit}: "
                "no N5 closure artifact was supplied for that exact commit"
            )
        n5_closure_sha256 = validate_n5_closure(n5_closure_path, commit)
        if dirty:
            raise ManifestError("release-grade measurement refuses a dirty git tree")
    else:
        if correctness_questions_path is not None:
            validate_open_correctness_questions(correctness_questions_path, release=False)
        if measurement_gaps_path is not None:
            validate_open_measurement_gaps(measurement_gaps_path, release=False)

    load_acceptance_criteria(criteria_path, release=mode != "diagnostic")

    host = observed_host()
    host.update(config.get("host", {}))
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": config.get("run_id") or str(uuid.uuid4()),
        "mode": mode,
        "release_evidence_eligible": mode == "release",
        "git_commit": commit,
        "git_tree": tree,
        "dirty_tree": dirty,
        "build": config.get("build", {}),
        "host": host,
        "chain": config.get("chain", {}),
        "network": config.get("network", {}),
        "workload": config.get("workload", {}),
        "resources": config.get("resources", {}),
        "acceptance_criteria_sha256": sha256_file(criteria_path),
        "test_matrix_sha256": sha256_file(matrix_path),
    }
    if mode != "diagnostic" and host_inventory_path is not None:
        manifest["host_inventory_sha256"] = sha256_file(host_inventory_path)
    if n5_closure_sha256 is not None:
        manifest["n5_closure_sha256"] = n5_closure_sha256
    validate_manifest(manifest)
    validate_manifest_inputs(
        manifest, criteria_path, matrix_path, host_inventory_path, n5_closure_path=n5_closure_path
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--acceptance-criteria", type=Path, required=True)
    parser.add_argument("--test-matrix", type=Path, required=True)
    parser.add_argument("--host-inventory", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=MEASUREMENT_MODES, required=True)
    parser.add_argument("--n5-closure", type=Path)
    parser.add_argument("--correctness-questions", type=Path)
    parser.add_argument("--measurement-gaps", type=Path)
    args = parser.parse_args()
    try:
        config = json.loads(args.config.read_text(encoding="utf-8"))
        manifest = create_manifest(
            repo=args.repo.resolve(),
            config=config,
            criteria_path=args.acceptance_criteria,
            matrix_path=args.test_matrix,
            mode=args.mode,
            n5_closure_path=args.n5_closure,
            correctness_questions_path=args.correctness_questions,
            measurement_gaps_path=args.measurement_gaps,
            host_inventory_path=args.host_inventory,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except (OSError, json.JSONDecodeError, ManifestError) as exc:
        print(f"MEASUREMENT_MANIFEST_FAILURE: {exc}", file=sys.stderr)
        return 1
    print(f"MEASUREMENT_MANIFEST_OK: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
