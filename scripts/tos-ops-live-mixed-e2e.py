#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
"""Recheck the live observer's witness with the production tos-ops verifier."""

import json
import sys
from collections import Counter
from pathlib import Path
from runpy import run_path
from urllib.parse import urlsplit


def main() -> None:
    source, endpoint, directory = sys.argv[1:]
    observer = urlsplit(endpoint)
    assert observer.scheme == "http" and observer.hostname == "127.0.0.1"
    assert (
        observer.port
        and observer.path in ("", "/")
        and not observer.query
        and not observer.fragment
    )
    assert observer.username is None and observer.password is None
    rpc = endpoint.rstrip("/") + "/jsonRPC"
    handover = run_path(str(Path(source) / "testnet/scripts/check-handover.py"))
    out = Path(directory)
    archive = {
        entry["method"]: entry["response"]["result"]
        for entry in json.loads((out / "mixed-explorer-rpc-evidence.json").read_text())
    }
    expected = archive["getMasterchainBlockSignatures"]
    target = expected["id"]
    node = handover["Node"](
        "isolated observer", rpc, handover["Pacer"](0.6), handover["Journal"](out / "ops-rpc.jsonl")
    )
    result_of = handover["result_of"]
    config = result_of(
        node.call(
            "getConfigParam", param=34, block_id=target, include_decoded=True, with_proof=True
        ),
        "observer CP34",
    )
    assert config["block_id"] == target, "CP34 belongs to another block"
    assert config["config"]["bytes"] == archive["getConfigParam"]["config"]["bytes"]
    assert config["state_proof"] and config["config_proof"]
    finality = result_of(
        node.call("getMasterchainBlockSignatures", block_id=target, with_proof=True),
        "observer finality certificate",
    )
    assert finality["id"] == target and finality["proof"]["to"] == target
    committee = handover["decode_set"](config["config"]["bytes"])
    verification = handover["verify_certificate"](
        finality, committee, target["seqno"], handover["consensus_verifier"]()
    )
    assert finality["signatures"] == expected["signatures"]
    members = Counter(member["algorithm"] for member in committee["validators"].values())
    signers = Counter(item["algorithm_id"] for item in finality["signatures"])
    assert members == {1: 3, 5: 2, 6: 2}
    assert signers == {1: 2, 5: 2, 6: 1}
    assert verification["weight"] == int(expected["verification"]["verified_weight"])
    assert committee["total_weight"] == int(expected["verification"]["total_weight"])
    receipt = {
        "target": target,
        "members_by_algorithm": dict(members),
        "signers_by_algorithm": dict(signers),
        "verified_weight": verification["weight"],
        "total_weight": committee["total_weight"],
    }
    (out / "ops-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print("LIVE_MIXED_FINALITY_OPS_OK", target["seqno"])


if __name__ == "__main__":
    main()
