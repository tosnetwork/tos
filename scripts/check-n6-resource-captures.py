#!/usr/bin/env python3
"""Verify the resource captures retained with a completed N6 diagnostic run."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "test/tostester/src"))
from tostester.n6_finality_capture import (  # noqa: E402
    bound_candidate_carriers,
    bound_workload_finality,
    evaluate_finalized_height_stall,
    evaluate_workload_finality,
    replay_workload_finality,
    verify_candidate_carriers,
    verify_workload_block_proofs,
)
from tostester.n6_host_cpu import verify_cpu_evidence  # noqa: E402
from tostester.n6_host_network import verify_validator_links  # noqa: E402
from tostester.n6_host_resource_limits import (  # noqa: E402
    approved_finality_limit,
    approved_resource_limits,
    approved_stall_limit,
    evaluate_host_resources,
)
from tostester.n6_host_storage import verify_nvme_storage  # noqa: E402
from tostester.n6_resource_windows import (  # noqa: E402
    bind_workload_window,
    derive_resource_windows,
    validate_paired_probes,
)
from tostester.n6_resources import ResourceWindow, verify_frozen_resource_capture  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", required=True, type=Path)
    parser.add_argument("--expected-run-id")
    parser.add_argument("--expected-validator-engine-sha256")
    parser.add_argument(
        "--clock-windows",
        type=Path,
        help="Require coverage in already calibrated per-node monotonic windows",
    )
    parser.add_argument("--before-probes", type=Path)
    parser.add_argument("--after-probes", type=Path)
    parser.add_argument("--controller-window", type=Path)
    parser.add_argument("--workload-report", type=Path)
    parser.add_argument("--expected-workload-report-sha256")
    parser.add_argument("--workload-stage-index", type=int)
    parser.add_argument(
        "--measurement-manifest",
        type=Path,
        help="bind the workload to a previously validated N6 measurement manifest",
    )
    parser.add_argument("--expected-measurement-manifest-sha256")
    parser.add_argument(
        "--acceptance-criteria",
        type=Path,
        help="evaluate the four resource limits from the exact approved measurement criteria",
    )
    parser.add_argument(
        "--host-inventory",
        type=Path,
        help="approved seats and SHA-256 digests of the normalized Linux machine IDs",
    )
    parser.add_argument(
        "--finality-artifact-dir",
        type=Path,
        help="replay frozen workload traces using the verified remote process clocks",
    )
    parser.add_argument("--block-proof-material", type=Path)
    parser.add_argument("--native-proof-verifier", type=Path)
    parser.add_argument("--expected-native-proof-verifier-sha256")
    parser.add_argument("--trusted-anchor", type=Path)
    parser.add_argument("--expected-trusted-anchor-sha256")
    parser.add_argument("--candidate-carriers", action="store_true")
    args = parser.parse_args()
    calibration_paths = (args.before_probes, args.after_probes, args.controller_window)
    calibration_requested = any(path is not None for path in calibration_paths)
    if calibration_requested and (
        args.clock_windows is not None or any(path is None for path in calibration_paths)
    ):
        parser.error("provide all three calibration inputs or --clock-windows")
    if (calibration_requested or args.clock_windows is not None) and (
        args.expected_run_id is None or args.expected_validator_engine_sha256 is None
    ):
        parser.error("window verification requires an expected run ID and validator engine digest")
    workload = (
        args.workload_report,
        args.expected_workload_report_sha256,
        args.workload_stage_index,
    )
    if any(param is not None for param in workload) and (
        not calibration_requested or any(param is None for param in workload)
    ):
        parser.error(
            "workload binding requires the report, expected digest, stage index and probe inputs"
        )
    planned_inputs = (
        args.measurement_manifest,
        args.expected_measurement_manifest_sha256,
        args.host_inventory,
    )
    if any(param is not None for param in planned_inputs) and (
        args.workload_report is None or any(param is None for param in planned_inputs)
    ):
        parser.error(
            "manifest binding requires the manifest, expected digest, host inventory and workload inputs"
        )
    if args.acceptance_criteria is not None and args.measurement_manifest is None:
        parser.error("resource threshold evaluation requires the approved measurement manifest")
    if args.finality_artifact_dir is not None and args.measurement_manifest is None:
        parser.error("calibrated finality requires the approved measurement manifest and probes")
    proof_args = (
        args.block_proof_material,
        args.native_proof_verifier,
        args.expected_native_proof_verifier_sha256,
        args.trusted_anchor,
        args.expected_trusted_anchor_sha256,
    )
    if any(proof_args) and (not all(proof_args) or args.finality_artifact_dir is None):
        parser.error(
            "calibrated block proof replay requires finality, material, verifier, anchor and both digests"
        )
    if args.candidate_carriers and not all(proof_args):
        parser.error("calibrated candidate carriers require raw block proof verification")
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
    workload_digest = manifest.get("workload_report_sha256")
    if "workload_report_sha256" in manifest and (
        not isinstance(workload_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", workload_digest) is None
        or workload_digest != args.expected_workload_report_sha256
    ):
        raise ValueError("resource archive requires its original workload report digest")
    observer_count = 0 if workload_digest is not None else 1
    if (
        type(validators) is not int
        or validators < 4
        or not isinstance(nodes, list)
        or len(nodes) != validators + observer_count
        or any(not isinstance(node, dict) for node in nodes)
        or sum(node.get("role") == "validator" for node in nodes) != validators
        or sum(node.get("role") == "non-validator-verifier" for node in nodes) != observer_count
    ):
        raise ValueError("resource capture roster differs from the cluster manifest")
    windows = {}
    metrics_bounds = {}
    windows_digest = None
    clock_calibration = None
    approved_hosts = None
    limits = None
    finality_limit = None
    stall_limit = None
    before = after = None
    workload_report = None
    expected_machine_identities = None
    if args.clock_windows is not None:
        windows_bytes = args.clock_windows.read_bytes()
        window_config = json.loads(windows_bytes)
        if (
            not isinstance(window_config, dict)
            or set(window_config) != {"run_id", "nodes"}
            or window_config["run_id"] != run_id
            or not isinstance(window_config["nodes"], dict)
        ):
            raise ValueError("resource window file does not identify the expected run and roster")
        try:
            windows = {
                name: ResourceWindow(**window) for name, window in window_config["nodes"].items()
            }
        except TypeError as error:
            raise ValueError("resource window file has malformed node windows") from error
        windows_digest = hashlib.sha256(windows_bytes).hexdigest()
    elif (
        args.before_probes is not None
        and args.after_probes is not None
        and args.controller_window is not None
    ):
        inputs = {
            "before": args.before_probes.read_bytes(),
            "after": args.after_probes.read_bytes(),
            "window": args.controller_window.read_bytes(),
        }
        window_config = json.loads(inputs["window"])
        if args.workload_report is not None:
            inputs["workload"] = args.workload_report.read_bytes()
            digest = hashlib.sha256(inputs["workload"]).hexdigest()
            if digest != args.expected_workload_report_sha256:
                raise ValueError("workload report digest differs from the expected archive")
            workload_report = json.loads(inputs["workload"])
            window_config = bind_workload_window(
                workload_report, window_config, run_id, args.workload_stage_index
            )
            if args.measurement_manifest is not None:
                from tostester.n6_workload_contract import verify_workload_contract

                inputs["measurement_manifest"] = args.measurement_manifest.read_bytes()
                inputs["hosts"] = args.host_inventory.read_bytes()
                if (
                    hashlib.sha256(inputs["measurement_manifest"]).hexdigest()
                    != args.expected_measurement_manifest_sha256
                ):
                    raise ValueError(
                        "measurement manifest digest differs from the expected archive"
                    )
                plan = json.loads(inputs["measurement_manifest"])
                approved_hosts = verify_workload_contract(
                    plan,
                    inputs["hosts"],
                    workload_report,
                    args.workload_stage_index,
                    args.expected_validator_engine_sha256,
                )
                expected_machine_identities = {
                    name: host["machine_identity_sha256"] for name, host in approved_hosts.items()
                }
                if observer_count or validators != workload_report["validators"]:
                    raise ValueError(
                        "workload resource roster differs from the measured validator count"
                    )
                if args.acceptance_criteria is not None:
                    inputs["acceptance_criteria"] = args.acceptance_criteria.read_bytes()
                    criteria_args = (
                        inputs["acceptance_criteria"],
                        plan.get("acceptance_criteria_sha256"),
                        json.loads(inputs["hosts"]).get("hardware_profile"),
                    )
                    limits = approved_resource_limits(*criteria_args)
                    if args.finality_artifact_dir is not None:
                        finality_limit = approved_finality_limit(*criteria_args)
                        stall_limit = approved_stall_limit(*criteria_args)
        before, after = json.loads(inputs["before"]), json.loads(inputs["after"])
        windows, bounds = derive_resource_windows(
            before,
            after,
            window_config,
            run_id,
            expected_machine_identities=expected_machine_identities,
        )
        if args.measurement_manifest is not None and set(windows) != {
            f"node-{slot}" for slot in range(1, validators + 1)
        }:
            raise ValueError("resource clock probes do not cover the scheduled validator seats")
        if args.measurement_manifest is not None:
            # Coverage uses the outer envelope. Only the inner interval is
            # guaranteed to be inside steady load for all admissible offsets.
            metrics_bounds = {
                node: (interval["start"][1], interval["end"][0])
                for node, interval in bounds.items()
            }
        clock_calibration = {
            "input_sha256": {
                label: hashlib.sha256(data).hexdigest() for label, data in inputs.items()
            },
            "host_window_bounds_ns": bounds,
        }
        if args.workload_report is not None:
            clock_calibration["workload_stage_index"] = args.workload_stage_index
        if expected_machine_identities is not None:
            clock_calibration["verified_machine_identities_sha256"] = expected_machine_identities
    verified = {}
    verified_cpu = {}
    verified_storage = {}
    verified_links = {}
    threshold_results = {}
    approved_addresses = (
        {host["node_ipv4"] for host in approved_hosts.values()} if approved_hosts else set()
    )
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
        if (windows_digest is not None or clock_calibration is not None) and name not in windows:
            raise ValueError(f"node {name} has no resource measurement window")
        actual = verify_frozen_resource_capture(
            capture,
            name,
            run_id,
            receipt,
            window=windows.get(name),
            metrics_bounds=metrics_bounds.get(name),
            require_host_io=approved_hosts is not None,
        )
        process = actual["process"]
        assert isinstance(process, dict)
        if (
            args.expected_validator_engine_sha256 is not None
            and process["executable_sha256"] != args.expected_validator_engine_sha256
        ):
            raise ValueError(f"node {name} ran a different validator engine")
        if approved_hosts is not None:
            assert before is not None and after is not None
            host, affinity = approved_hosts[name], process.get("cpu_affinity")
            try:
                first, last = (
                    verify_cpu_evidence(
                        batch["probes"][name]["response"].get("cpu_evidence"), host, affinity
                    )
                    for batch in (before, after)
                )
                if first != last:
                    raise ValueError("CPU evidence changed between the two probes")
                verified_storage[name] = verify_nvme_storage(process.get("storage"))
                source, link_speed = host["node_ipv4"], host.get("network_link_mbps")
                if type(link_speed) is not int or link_speed < 1000:
                    raise ValueError("approved network link must be at least 1000 Mbps")
                verified_links[name] = verify_validator_links(
                    process.get("network"), source, approved_addresses - {source}, link_speed
                )
                observed_io = actual["steady_host_io_metrics"]
                assert isinstance(observed_io, dict)
                expected_links = {
                    link: (
                        process["network"]["interfaces"][link].get("ifindex"),
                        speed,
                        process["network"]["interfaces"][link].get("duplex"),
                    )
                    for link, speed in verified_links[name].items()
                }
                expected_disks = {
                    device: process["storage"]["block_topology"][device].get("diskseq")
                    for device in verified_storage[name]["backing_devices"]
                }
                if (
                    observed_io["disk_sequences"] != expected_disks
                    or {
                        device: (metrics["ifindex"], metrics["speed_mbps"], metrics["duplex"])
                        for device, metrics in observed_io["link_bytes_peak_ppm"].items()
                    }
                    != expected_links
                ):
                    raise ValueError(
                        "steady host I/O device or link speed differs from launch evidence"
                    )
                if limits is not None:
                    threshold_results[name] = evaluate_host_resources(host, first, actual, limits)
            except ValueError as error:
                raise ValueError(f"{name}: {error}") from error
            verified_cpu[name] = first
        verified[name] = actual
    report = {"run_id": run_id, "resource_captures": verified}
    if (windows_digest is not None or clock_calibration is not None) and set(windows) != set(
        verified
    ):
        raise ValueError("resource window file includes a node outside the expected roster")
    if windows_digest is not None:
        report["resource_clock_windows_sha256"] = windows_digest
    if clock_calibration is not None:
        if approved_hosts is not None:
            clock_calibration["verified_host_cpu"] = verified_cpu
            clock_calibration["verified_host_storage"] = verified_storage
            clock_calibration["verified_host_network"] = verified_links
        report["resource_clock_calibration"] = clock_calibration
    thresholds_passed = all(value["passed"] for value in threshold_results.values())
    if limits is not None:
        report["resource_thresholds"] = {"passed": thresholds_passed, "nodes": threshold_results}
    if args.finality_artifact_dir is not None:
        assert workload_report is not None and expected_machine_identities is not None
        clock_fields = ("boot_id", "time_namespace_device", "time_namespace_inode")
        process_clocks = {
            name: json.dumps(
                {field: capture["process"][field] for field in clock_fields}, sort_keys=True
            )
            for name, capture in verified.items()
        }
        pairs = validate_paired_probes(
            before,
            after,
            window_config,
            run_id,
            expected_machine_identities=expected_machine_identities,
        )
        finality = replay_workload_finality(args.finality_artifact_dir, workload_report, run_id)
        stage = finality["stages"][args.workload_stage_index]
        clock_limits = {
            "max_rate_error_ppm": window_config["max_rate_error_ppm"],
            "max_clock_uncertainty_ns": window_config["max_clock_uncertainty_ns"],
        }
        if all(proof_args):
            report["verified_finality_block_proofs"] = verify_workload_block_proofs(
                {"stages": [stage]}, *proof_args
            )
        if args.candidate_carriers:
            carriers = verify_candidate_carriers(
                args.finality_artifact_dir, workload_report, {"stages": [stage]}
            )
            transport = bound_candidate_carriers(
                carriers,
                pairs,
                process_clocks,
                steady_start_ns=window_config["start_monotonic_ns"],
                steady_end_ns=window_config["end_monotonic_ns"],
                **clock_limits,
            )
            report["calibrated_candidate_carriers"] = transport
            thresholds_passed = thresholds_passed and transport["all_deliveries_bounded"]
        bounded = bound_workload_finality(
            stage,
            pairs,
            process_clocks,
            **clock_limits,
        )
        report["calibrated_finality"] = {
            **bounded,
            "workload_stage_index": args.workload_stage_index,
            "unobserved_heights_between_heads": stage["unobserved_heights_between_heads"],
            "release_evidence_eligible": False,
        }
        if finality_limit is not None:
            evaluated = evaluate_workload_finality(bounded, finality_limit)
            report["finality_threshold"] = evaluated
            thresholds_passed = thresholds_passed and evaluated["passed"]
        if stall_limit is not None:
            evaluated = evaluate_finalized_height_stall(
                bounded,
                window_config["start_monotonic_ns"],
                window_config["end_monotonic_ns"],
                stall_limit,
            )
            report["finalized_height_stall_threshold"] = evaluated
            thresholds_passed = thresholds_passed and evaluated["passed"]
    print(json.dumps(report, indent=2, sort_keys=True))
    if not thresholds_passed:
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"N6_RESOURCE_CAPTURE_FAILURE: {error}") from error
