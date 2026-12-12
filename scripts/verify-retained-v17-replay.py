#!/usr/bin/env python3
"""Check the public archive of ten application routes and three Stage A elections."""

import argparse
import base64
import hashlib
import json
from pathlib import Path

from pytosiq_core import Address, Cell, InternalMsgInfo
from pytosiq_core.tlb.config import ConfigParam8
from pytosiq_core.tlb.transaction import Transaction
from tostester.pq_election_fixture import (
    ELECTOR,
    STAKE_ACCEPTED_OP,
    elector_body_from_pool_order,
    parse_stake_order,
)
from tostester.pq_initial_validator import CONSENSUS_SUITE_LENGTHS, MLDSA65
from tostester.retained_consensus import block_identity, check_finality_carrier
from x02_config34_proof import decode_validator_set, derive_key_id

NANO = 1_000_000_000
STAGE_A_ORDER = 11_000 * NANO

ROUTES = {
    "E04": ("agent-wallet-account", 3),
    "E05": ("agent-query-api", 1),
    "E06": ("agent-chain-index", 1),
    "E07": ("task-escrow", 3),
    "E08": ("proof-attestation", 1),
    "E09": ("capability-registry", 1),
    "E10": ("agent-economy-composed", 3),
    "E12": ("dispute", 1),
    "E13": ("service-actor", 1),
    "E14": ("wc0-token-index", 1),
}


def sha256(contents):
    return hashlib.sha256(contents).hexdigest()


def b64(value):
    return base64.b64decode(value, validate=True)


def verify_apps(root):
    results = {}
    for route, (name, views) in ROUTES.items():
        directory = root / f".{name}-e2e"
        receipt = (directory / "consensus-receipt.json").read_bytes()
        data = json.loads(receipt)
        identity = block_identity(data["block_id"])
        assert identity[0] == -1 and identity[2] > 0, route
        finality = data["finality"]
        assert len(finality) == views, route
        if views == 3:
            processes = json.loads((directory / "process-map.json").read_bytes())
            assert len(processes) == views, route
            assert {process["rpc"] for process in processes} == finality.keys(), route
            assert len({process["pid"] for process in processes}) == views, route
            assert len({process["directory"] for process in processes}) == views, route
            assert sum(process["role"] == "validator" for process in processes) == 1, route
        configs = {}
        for number in ("8", "34", "49"):
            row = data["config"][number]
            assert block_identity(row["block_id"]) == identity, (route, number)
            assert row["state_proof"] and row["config_proof"], (route, number)
            configs[number] = Cell.one_from_boc(b64(row["config"]["bytes"]))
        assert ConfigParam8.deserialize(configs["8"].begin_parse()).version == 17, route
        policy = configs["49"].begin_parse()
        assert (
            policy.load_uint(16) == 0xA204
            and not policy.remaining_bits
            and not policy.remaining_refs
        ), route
        (member,) = decode_validator_set(configs["34"])["validators"]
        assert member["algorithm_id"] == MLDSA65, route
        baseline = None
        for certificate in finality.values():
            assert block_identity(certificate["id"]) == identity, route
            assert block_identity(certificate["proof"]["to"]) == identity, route
            assert certificate["@type"] == "blocks.blockSignatures.simplexPq", route
            verification = certificate["verification"]
            assert verification["status"] == "node_verified", route
            assert verification["scope"] == "anchored_finality", route
            assert verification["expected_session_id"] == certificate["session_id"], route
            assert (
                int(verification["verified_weight"])
                == int(verification["total_weight"])
                == member["weight"]
            ), route
            (signature,) = certificate["signatures"]
            assert (
                signature["algorithm_id"] == MLDSA65
                and len(b64(signature["signature"])) == CONSENSUS_SUITE_LENGTHS[MLDSA65][1]
            ), route
            assert b64(signature["validator_id"]).hex() == member["controller_id_hex"], route
            check_finality_carrier(certificate)
            witness = certificate["session_id"], signature
            assert baseline is None or witness == baseline, route
            baseline = witness
        results[route] = {"height": identity[2], "views": views, "sha256": sha256(receipt)}
    return results


def stage_records(report, event):
    found = {}
    for row in report["events"]:
        if row["event"] == event:
            key = row["round"], row["validator"]
            assert key not in found, key
            found[key] = row
    assert found.keys() == {(round_no, seat) for round_no in range(1, 4) for seat in range(1, 5)}, (
        event
    )
    return found


def verify_stage_a(root, harness_commit, validator_sha256):
    (report_path,) = root.glob("*/report.json")
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    assert report["status"] == "pass" and not report["failures"]
    assert report["mode"] == "pq-launch-gate" and report["profile"]["stage"] == "Stage A"
    assert report["source_commit"] == report["source_commit_at_report"]
    if harness_commit is not None:
        assert report["source_commit"] == harness_commit, "Stage A source hash differs"
    if validator_sha256 is not None:
        binaries = report["provenance"]["binaries"]
        assert binaries["validator-engine/validator-engine"]["sha256"] == validator_sha256, (
            "Stage A used another validator-engine"
        )
    assert any(
        event["event"] == "global_version_read_back"
        and event["global_version"] == 17
        and event["consensus_algorithm_id"] == MLDSA65
        for event in report["events"]
    )
    assert any(event["event"] == "pq_full_launch_gate_passed" for event in report["events"])
    accepted = stage_records(report, "pq_candidate_accepted")
    observed = stage_records(report, "pq_candidate_elector_input_observed")
    directory = report_path.parent / "artifacts"
    assert report["profile"]["stake_message_value"] == STAGE_A_ORDER
    verified = []
    transactions = set()
    seats = {i: set() for i in range(1, 4)}
    for (round_no, seat), observation in sorted(observed.items()):
        admission = accepted[round_no, seat]
        assert admission["stake_accepted"] is True
        stem = f"pq-round-{round_no}-validator-{seat}"
        raw = (directory / f"{stem}-elector-input-transaction.boc").read_bytes()
        assert len(raw) == observation["elector_input_boc"]["size"]
        assert sha256(raw) == observation["elector_input_boc"]["sha256"]
        cell = Cell.one_from_boc(raw)
        transaction = Transaction.deserialize(cell.begin_parse())
        assert cell.hash.hex() == observation["elector_input_hash"]
        assert transaction.lt == observation["elector_input_lt"]
        assert transaction.now == observation["elector_input_utime"] < observation["elect_close"]
        assert (
            transaction.account_addr == ELECTOR.hash_part
            and not transaction.description.aborted
            and transaction.description.compute_ph.type_ == "vm"
            and transaction.description.compute_ph.success
            and transaction.description.compute_ph.exit_code == 0
            and transaction.description.action is not None
            and transaction.description.action.valid
            and transaction.description.action.success
            and transaction.description.action.result_code == 0
        )
        pool = Address(admission["pool"])
        incoming = transaction.in_msg
        assert isinstance(incoming.info, InternalMsgInfo) and not incoming.info.bounced
        assert incoming.info.src == pool and incoming.info.dest == ELECTOR
        order_bytes = (directory / f"{stem}-pool-order.boc").read_bytes()
        original = Cell.one_from_boc(order_bytes)
        order = parse_stake_order(original, with_amount=True)
        assert order.stake_amount == STAGE_A_ORDER, "wrong Stage A order amount"
        assert elector_body_from_pool_order(original).hash == incoming.body.hash
        # The single-nominator pool adds the remainder of the two-TOS wallet
        # message. The Elector reserves one TOS from the actual inbound value.
        value = incoming.info.value.tomis
        assert STAGE_A_ORDER <= value <= STAGE_A_ORDER + 2 * NANO
        assert value - NANO == admission["effective_stake"], "wrong effective stake"
        assert order.query_id == (round_no - 1) * 1000 + seat, "seat query ID mismatch"
        assert order.query_id == observation["query_id"] == admission["query_id"]
        assert cell.hash not in transactions, "duplicate Elector transaction"
        transactions.add(cell.hash)
        assert order.stake_at == observation["election_id"] == admission["election_id"]
        assert (
            order.algorithm_id == MLDSA65
            and len(order.public_key) == CONSENSUS_SUITE_LENGTHS[MLDSA65][0]
            and len(order.signature) == CONSENSUS_SUITE_LENGTHS[MLDSA65][1]
        )
        assert derive_key_id(MLDSA65, order.public_key).hex() == admission["authorization_key_id"]
        phase = ("first", "second", "rollover")[round_no - 1]
        committee = report[f"{phase}_config34"]
        assert committee["utime_since"] == report[f"{phase}_election_id"] == order.stake_at
        assert committee["total"] == committee["main"] == 4
        elected = (pool.hash_part.hex().upper(), order.adnl_addr.hex().upper())
        assert elected not in seats[round_no], "duplicate elected identity"
        seats[round_no].add(elected)
        replies = []
        for message in transaction.out_msgs:
            body = message.body.begin_parse()
            if message.info.dest == pool and body.remaining_bits == 128 and not body.remaining_refs:
                replies.append((body.load_uint(32), body.load_uint(64), body.load_uint(32)))
        assert replies == [(STAKE_ACCEPTED_OP, order.query_id, 0)]
        verified.append({"round": round_no, "seat": seat, "transaction": cell.hash.hex()})
    for round_no, phase in enumerate(("first", "second", "rollover"), start=1):
        pairs = report[f"{phase}_config34"]["validator_adnl_pairs"]
        assert len(pairs) == 4 and seats[round_no] == {tuple(pair) for pair in pairs}, (
            "Stage A seats differ from CP34"
        )
    return {
        "source_commit": report["source_commit"],
        "sha256": sha256(report_bytes),
        "orders": verified,
    }


def main():
    if not __debug__:
        raise RuntimeError("Receipt checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--applications", type=Path, default=Path("test/integration"))
    parser.add_argument("--stage-a", type=Path, default=Path("build/retained-stage-a"))
    parser.add_argument(
        "--output", type=Path, default=Path("build/retained-v17-evidence/receipts.json")
    )
    parser.add_argument("--harness-commit")
    parser.add_argument("--validator-sha256")
    args = parser.parse_args()
    result = {
        "applications": verify_apps(args.applications),
        "stage_a": verify_stage_a(args.stage_a, args.harness_commit, args.validator_sha256),
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print("Verified ten application receipts and twelve archived Stage A stake transactions")


if __name__ == "__main__":
    main()
