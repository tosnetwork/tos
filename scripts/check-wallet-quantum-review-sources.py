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


# The reviewed wallet bundle predates the v17 ML-DSA-87 and ML-DSA-65
# validator suites. Its wallet checks stay pinned to the reviewed artifacts;
# record compatible dispatcher sources separately.
# The suite 5 tariff of 8,000 gas updates the compatible dispatcher identities.
# The suite 3 base charge of 9,000 gas from version 17 updates them again, with the parity rows.
# The separate v3 wallet adds a new role and derivation domain while the reviewed
# bundle continues to exercise its v1 ABI and vectors.
# These pairs are exact identities, not a rule that accepts later edits.
COMPATIBLE_SOURCE_UPDATES = {
    "repository/crypto/pq/wallet-pq-signer-c.h": (
        {
            "bytes": 1921,
            "sha256": "d17bb7b0fede868aca2872674b454d217ae6eb84352a1421a3d4507a13a6ce6f",
        },
        {
            "bytes": 2110,
            "sha256": "bf7d9267eea22e209dad596f419873aa02ac27a324412e0496a38244a701beff",
        },
    ),
    "repository/tosctl/src/node-control/contracts/src/wallet_quantum_manifest.rs": (
        {
            "bytes": 29743,
            "sha256": "058c170afeda46b05ce93b5f16bac201c70c4e4bef0c9ba01af00f25874681ee",
        },
        {
            "bytes": 30037,
            "sha256": "17e3913b0ad0ba119931e7f461d76e27ad424834ceeb093da4fbfffb8da60e65",
        },
    ),
    "repository/tosctl/src/wallet-pq-signer/src/kdf.rs": (
        {
            "bytes": 9772,
            "sha256": "7fafeb1316d17ef27d2d7bf368e2a3451dced935c9210f5f1554423bf46c999f",
        },
        {
            "bytes": 10121,
            "sha256": "41a94fd4f12d32ced3df944786b4405955da00ae4410eabb7ab38478d598ac5e",
        },
    ),
    # Registration now reports duplicates through Result. The opcode table is unchanged.
    "repository/tosctl/src/vm/src/executor/engine/handlers.rs": (
        {
            "bytes": 48350,
            "sha256": "e0b252bd86255b0bc7d1d6e02e6af1bf73620a9c8c6edd59a0e18ef7d1d779b3",
        },
        {
            "bytes": 48590,
            "sha256": "562362b1f5ac5512799db1198b31a1c45f9baa10e9d43e2cf713a6b14751a724",
        },
    ),
    "repository/tosctl/src/vm/src/executor/pq.rs": (
        {
            "bytes": 16471,
            "sha256": "c1a6a2ba318fc9ed106f0c0f208ce1c64b8eb02c060a8a2f25e17a47982bf6ab",
        },
        {
            "bytes": 20759,
            "sha256": "852e38ce60dac1c2dfdfbf579f8a466ee9afab1e1ac64d07a3d3fc56e44ead35",
        },
    ),
    "repository/crypto/vm/pqops.cpp": (
        {
            "bytes": 11673,
            "sha256": "de67838ae0d8f588227edb12a256a6652d70f6b82f1191aa0b91471f34894ef5",
        },
        {
            "bytes": 13132,
            "sha256": "f6e35ea9f2b0658d9586ab6d6270b76d0bfd8c5d68b62da8f7d6883a874d8228",
        },
    ),
    "repository/crypto/vm/pqops.h": (
        {
            "bytes": 3202,
            "sha256": "bcf3fbe94c6c621d8dea86fd2eca84c42d3ccb932c37498d696f844e776e864e",
        },
        {
            "bytes": 4470,
            "sha256": "32de75f2bb0bf3c3b3e488f84ee162a1d38f24a7da08c2eb06a106b6c2a770b4",
        },
    ),
    "repository/test/rescue-fee-gate/suite-scenarios.tsv": (
        {
            "bytes": 1191533,
            "sha256": "02e373d72b4ccf0418821dc861adeebf19558a14670f20ac1e81f0cb1b1296f5",
        },
        {
            "bytes": 1257202,
            "sha256": "52cbefa7ad95fda316cc66b712d8a818aa3bc0d8fba07c1fe900d55b742cd7ac",
        },
    ),
    "repository/test/rescue-fee-gate/suite-expected.tsv": (
        {
            "bytes": 5234,
            "sha256": "c4fbcf35d5b5171160098f8805845141fef9c2f4770e6d3536d3439a439bb33a",
        },
        {
            "bytes": 5386,
            "sha256": "179459ac5fe8ada7b052a3bca2b7ad0193211873074245232e4fa8d9613a3151",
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
    identities = {name: bundle.digest(raw) for name, raw in inputs.items()}
    for name, current in identities.items():
        if recorded[name] == current:
            continue
        if COMPATIBLE_SOURCE_UPDATES.get(name) == (recorded[name], current):
            continue
        raise ValueError("candidate bundle source digest differs: " + name)
    return identities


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
    for index, (name, (reviewed, extension)) in enumerate(COMPATIBLE_SOURCE_UPDATES.items()):
        if bundle.digest(inputs[name]) != extension:
            continue
        changed = dict(inputs)
        changed[name] += b"\n// changed source after adding a v17 suite\n"
        refused(f"changed-suite-extension-{index}", manifest, changed, name)
        changed = copy.deepcopy(manifest)
        changed["files"][name] = {**reviewed, "sha256": "0" * 64}
        refused(f"changed-reviewed-suite-source-{index}", changed, inputs, name)
    verify(manifest, inputs)
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--write-current-manifest",
        type=Path,
        help="write the reviewed manifest with the exact compatible source identities",
    )
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text())
    inputs = source_inputs()
    identities = verify(manifest, inputs)
    controls = self_test(manifest, inputs) if args.self_test else []
    if args.write_current_manifest is not None:
        current = {**manifest, "files": {**manifest["files"], **identities}}
        args.write_current_manifest.write_bytes(bundle.json_bytes(current))
    print(json.dumps(dict(passed=True, sources=len(inputs), controls=controls)))


if __name__ == "__main__":
    main()
