#!/usr/bin/env python3
"""Reject stale candidate-bundle source identities without compiling contracts."""

import argparse
import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts/build-wallet-quantum-bundle.py"
MANIFEST = ROOT / "test/wallet-quantum/review-candidate-manifest.json"
SPEC = importlib.util.spec_from_file_location("wallet_bundle_sources", BUILDER)
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)


# This bundle is evidence for version 16. Version 17 adds one version-gated
# ML-DSA-87 case to the shared opcode dispatcher. Pin that additive revision
# separately so the reviewed wallet bundle keeps its original byte identities.
# These pairs are exact identities, not a rule that accepts later edits.
COMPATIBLE_VM_EXTENSIONS = {
    "repository/tosctl/src/vm/src/executor/pq.rs": (
        {
            "bytes": 16471,
            "sha256": "c1a6a2ba318fc9ed106f0c0f208ce1c64b8eb02c060a8a2f25e17a47982bf6ab",
        },
        {
            "bytes": 18655,
            "sha256": "958bcc59f5e46f00da5b8362ead11b8183a72ac6aa1e6fd0ec4e7126c5476c5a",
        },
    ),
    "repository/crypto/vm/pqops.cpp": (
        {
            "bytes": 11673,
            "sha256": "de67838ae0d8f588227edb12a256a6652d70f6b82f1191aa0b91471f34894ef5",
        },
        {
            "bytes": 12489,
            "sha256": "8bb0837ee12635eda550252310404c12d997c584c7c86ccc4d2161e66941019c",
        },
    ),
    "repository/crypto/vm/pqops.h": (
        {
            "bytes": 3202,
            "sha256": "bcf3fbe94c6c621d8dea86fd2eca84c42d3ccb932c37498d696f844e776e864e",
        },
        {
            "bytes": 3587,
            "sha256": "357cb3c62cc5a133869711111cf4e0a1b817cfb33f4fd70446bc959711a50f12",
        },
    ),
}


def source_inputs():
    paths = [*bundle.source_files(), *bundle.public_files(), BUILDER]
    return {"repository/" + path.relative_to(ROOT).as_posix(): path.read_bytes() for path in paths}


def verify(manifest, inputs):
    recorded = {
        name: metadata
        for name, metadata in manifest["files"].items()
        if name.startswith("repository/")
    }
    if set(recorded) != set(inputs):
        raise ValueError("candidate bundle source set differs; regenerate the review manifest")
    for name, raw in inputs.items():
        current = bundle.digest(raw)
        if recorded[name] == current:
            continue
        if COMPATIBLE_VM_EXTENSIONS.get(name) == (recorded[name], current):
            continue
        raise ValueError("candidate bundle source digest differs: " + name)


def self_test(manifest, inputs):
    target = "repository/tosctl/src/node-control/contracts/src/wallet_quantum_fee_decode_tests.rs"
    assert target in inputs and target in manifest["files"]
    controls = []

    def refused(label, changed_manifest, changed_inputs, witness):
        try:
            verify(changed_manifest, changed_inputs)
        except ValueError as error:
            assert witness in str(error), (label, str(error))
        else:
            raise AssertionError("source identity mutation survived: " + label)
        controls.append(label)

    changed = dict(inputs)
    changed[target] += b"\n// changed test comment\n"
    refused("changed-source-comment", manifest, changed, target)
    for field, value in (("bytes", manifest["files"][target]["bytes"] + 1), ("sha256", "0" * 64)):
        changed = copy.deepcopy(manifest)
        changed["files"][target][field] = value
        refused("wrong-" + field, changed, inputs, target)
    changed = copy.deepcopy(manifest)
    changed["files"]["repository/unexpected-input.rs"] = bundle.digest(b"extra")
    refused("unexpected-declared-source", changed, inputs, "source set differs")
    changed = copy.deepcopy(manifest)
    del changed["files"][target]
    refused("missing-declared-source", changed, inputs, "source set differs")
    changed = dict(inputs)
    changed["repository/new-builder-input.rs"] = b"new input"
    refused("new-unrecorded-input", manifest, changed, "source set differs")
    for index, (name, (reviewed, extension)) in enumerate(COMPATIBLE_VM_EXTENSIONS.items()):
        if bundle.digest(inputs[name]) != extension:
            continue
        changed = dict(inputs)
        changed[name] += b"\n// changed VM after the version-17 extension\n"
        refused(f"changed-vm-extension-{index}", manifest, changed, name)
        changed = copy.deepcopy(manifest)
        changed["files"][name] = {**reviewed, "sha256": "0" * 64}
        refused(f"changed-reviewed-vm-{index}", changed, inputs, name)
    verify(manifest, inputs)
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text())
    inputs = source_inputs()
    verify(manifest, inputs)
    controls = self_test(manifest, inputs) if args.self_test else []
    print(json.dumps(dict(passed=True, sources=len(inputs), controls=controls)))


if __name__ == "__main__":
    main()
