#!/usr/bin/env python3
"""Validate archived receipts from the retained branch chain routes."""

import argparse
import base64
import hashlib
import json
import re
import runpy
from pathlib import Path
from urllib.parse import urlsplit

OBSERVER_METRICS = ("observer_created", "observer_started", "observer_destroyed")


def verify_observer(receipt: dict, commit: str) -> None:
    if (
        receipt["scenario"] != "observer-churn"
        or receipt["git_commit"] != commit
        or receipt["verdict"] != "PASS"
        or receipt["failures"]
    ):
        raise ValueError("observer churn lacks a passing exact-source receipt")
    nodes = receipt["nodes"]
    if receipt["validators"] != 7 or sorted(node["node"] for node in nodes) != list(range(1, 8)):
        raise ValueError("observer churn did not retain seven distinct validator reports")
    for node in nodes:
        if node["end_height"] <= node["start_height"]:
            raise ValueError(f"observer churn validator {node['node']} did not advance")
        if node["observer_lifecycle_errors"] or node["fatal_lines"]:
            raise ValueError(f"observer churn validator {node['node']} reported lifecycle errors")
    if any(receipt[field] != sum(node[field] for node in nodes) for field in OBSERVER_METRICS):
        raise ValueError("observer aggregate differs from per-validator counts")
    rotations = sorted({seqno for node in nodes for seqno in node["observer_cc_seqnos"]})
    if (
        receipt["observer_created"] <= 0
        or receipt["observer_started"] <= 0
        or receipt["observer_destroyed"] <= 0
        or receipt["observer_lifecycle_error_count"] != 0
        or receipt["distinct_observer_cc_seqnos"] != rotations
        or len(rotations) < 2
    ):
        raise ValueError(
            "observer churn did not retain real creation, retirement and rotation evidence"
        )


def verify_observer_logs(receipt: dict, logs: Path) -> None:
    script = Path(__file__).resolve().parents[1] / "test/integration/test_simplex2_release.py"
    parser = runpy.run_path(str(script))
    patterns = [
        parser[name] for name in ("OBSERVER_CREATED", "OBSERVER_STARTED", "OBSERVER_DESTROYED")
    ]
    for node in receipt["nodes"]:
        text = parser["ANSI_ESCAPE"].sub(
            "", (logs / f"node-{node['node']}.log").read_text(errors="replace")
        )
        matches = [list(pattern.finditer(text)) for pattern in patterns]
        errors, rotations = parser["_observer_lifecycle"](text)
        sessions = sorted(
            {
                f"{match['shard']}.{match['cc_seqno']}@{match['adnl']}"
                for group in matches
                for match in group
            }
        )
        if (
            [len(group) for group in matches] != [node[field] for field in OBSERVER_METRICS]
            or errors
            or sorted(rotations) != node["observer_cc_seqnos"]
            or sessions != node["observer_sessions"]
            or parser["FATAL_LOG"].search(text)
        ):
            raise ValueError(
                f"observer validator {node['node']} log does not support its lifecycle receipt"
            )


def verify_explorer_restart(transcript: list[dict], receipt: dict) -> None:
    status_url = urlsplit(receipt["status_url"])
    rpc_url = urlsplit(receipt["rpc_url"])
    if (
        status_url.scheme != "http"
        or status_url.hostname != "127.0.0.1"
        or status_url.path != "/explorer/status"
        or rpc_url.scheme != "http"
        or rpc_url.hostname != "127.0.0.1"
        or rpc_url.path != "/jsonRPC"
        or status_url.port is None
        or rpc_url.port is None
        or status_url.port == rpc_url.port
    ):
        raise ValueError("explorer restart did not retain its local RPC and explorer endpoints")
    old_pid, new_pid = receipt["old_pid"], receipt["new_pid"]
    if (
        type(old_pid) is not int
        or type(new_pid) is not int
        or old_pid <= 0
        or new_pid <= 0
        or old_pid == new_pid
        or type(receipt["old_exit"]) is not int
    ):
        raise ValueError("explorer restart did not record a stopped process and its successor")
    config = Path(receipt["config"])
    index = receipt["index_before"]
    if (
        config.with_name("tosctl-indexer.db") != Path(receipt["index_path"])
        or re.fullmatch(r"[0-9a-f]{64}", receipt["config_before"]) is None
        or receipt["config_before"] != receipt["config_after"]
        or len(index) != 2
        or any(type(value) is not int or value < 0 for value in index)
        or index[1] == 0
        or index != receipt["index_after"]
    ):
        raise ValueError("explorer restart did not reuse the same configuration and index file")
    phases = []
    responses = []
    for entry in transcript:
        if entry.get("phase") not in ("before-restart", "after-restart"):
            continue
        if entry["url"] != receipt["status_url"] or entry["status"] != 200:
            raise ValueError("explorer restart status was not returned by the same endpoint")
        phases.append(entry["phase"])
        responses.append(json.loads(entry["response_body"])["result"])
    if phases != ["before-restart", "after-restart"]:
        raise ValueError("explorer restart is missing its before or after status response")
    before, after = responses
    if before != receipt["before"] or after != receipt["after"]:
        raise ValueError("explorer restart receipt differs from the tagged status responses")
    if before["contracts"] != 6 or after["contracts"] != 6:
        raise ValueError("explorer restart did not preserve the six discovered contracts")
    if before["blocks"] <= 0 or before["transactions"] <= 0:
        raise ValueError(
            "explorer restart has no pre-restart indexed block and transaction evidence"
        )
    if before["blocks"] > after["blocks"] or before["transactions"] > after["transactions"]:
        raise ValueError("explorer restart lost indexed blocks or transactions")


def verify_explorer(workdir: Path) -> None:
    from e03_config34_identity import decode, verify, verify_public_genesis_witness

    transcript = [
        json.loads(line) for line in (workdir / "http-transcript.jsonl").read_text().splitlines()
    ]
    restart = json.loads((workdir / "explorer-restart-receipt.json").read_text())
    verify_explorer_restart(transcript, restart)
    raw = json.loads((workdir / "config34-identity-raw.json").read_text())
    config34_replies = []
    for row in transcript:
        if row["status"] != 200 or row["url"] != restart["rpc_url"] or not row["request_body"]:
            continue
        request = json.loads(row["request_body"])
        if request.get("method") == "getConfigParam" and request.get("params") == {"param": 34}:
            config34_replies.append(json.loads(row["response_body"]))
    if raw not in config34_replies:
        raise ValueError("explorer Config34 receipt was not returned by the local JSON-RPC node")
    decoded = decode(raw)
    verify(raw, decoded)
    recorded = json.loads((workdir / "config34-identity-from-boc.json").read_text())
    if decoded["total"] != 1 or recorded != {**decoded, "genesis_member_verified": True}:
        raise ValueError("explorer Config34 does not match the verified single genesis validator")
    witness = json.loads((workdir / "config34-genesis-public.json").read_text())
    verify_public_genesis_witness(decoded, witness)


def _pool_transaction(witness: dict, pool):
    from pytosiq_core import Cell, InternalMsgInfo, Transaction

    boc = base64.b64decode(witness["boc_base64"], validate=True)
    if hashlib.sha256(boc).hexdigest() != witness["sha256"]:
        raise ValueError("pool transaction BOC digest differs")
    cell = Cell.one_from_boc(boc)
    if cell.hash.hex() != witness["cell_hash"]:
        raise ValueError("pool transaction cell hash differs")
    transaction = Transaction.deserialize(cell.begin_parse())
    if not isinstance(transaction, Transaction):
        raise ValueError("pool witness does not contain a transaction")
    message = transaction.in_msg
    if (
        transaction.account_addr != pool.hash_part
        or str(transaction.lt) != witness["lt"]
        or message is None
        or not isinstance(message.info, InternalMsgInfo)
        or message.info.dest != pool
        or message.info.bounced
        or getattr(transaction.description, "aborted", None) is not False
    ):
        raise ValueError("pool witness is not a successful inbound transaction for this pool")
    return transaction.lt, message


def verify_nominator_pool_rewards(report: dict, election_id: int) -> None:
    def amount(row: dict, field: str) -> int:
        result = row.get(field)
        if type(result) is not int or not 0 <= result < 2**64:
            raise ValueError(f"invalid Nominator Pool amount {field}")
        return result

    agents = report["agent_nominator_rewards"]
    control = report["post_stake_control"]
    agent_ids = {row["agent_id"] for row in agents}
    wallets = {row["delegation_wallet"] for row in [*agents, control]}
    if (
        len(agents) != 8
        or len(agent_ids) != 8
        or any(not isinstance(name, str) or not name for name in agent_ids)
        or len(wallets) != 9
        or any(re.fullmatch(r"0:[0-9a-f]{64}", wallet) is None for wallet in wallets)
    ):
        raise ValueError(
            "Nominator Pool rewards require eight distinct agents and a separate control"
        )

    reward = report["reward_evidence"]
    staked = amount(reward, "stake_amount_sent_nanotos")
    returned = amount(reward, "elector_returned_credit_nanotos")
    gross = amount(reward, "gross_election_reward_nanotos")
    validator_cut = gross * 4000 // 10_000
    distributable = gross - validator_cut
    floors = reward["agent_election_reward_floor_nanotos"]
    if (
        reward["election_id"] != election_id
        or staked == 0
        or gross == 0
        or returned - staked != gross
        or reward["validator_reward_share_bps"] != 4000
        or amount(reward, "validator_election_reward_nanotos") != validator_cut
        or amount(reward, "nominator_election_reward_nanotos") != distributable
        or set(floors) != agent_ids
    ):
        raise ValueError("Nominator Pool Elector credit or reward distribution does not reconcile")

    principal_total = sum(amount(row, "recorded_principal_nanotos") for row in agents)
    if not principal_total:
        raise ValueError("missing Nominator Pool reward principal")
    ledger_total = 0
    for row in agents:
        principal = amount(row, "recorded_principal_nanotos")
        before = amount(row, "principal_before_recovery_nanotos")
        after = amount(row, "principal_after_recovery_nanotos")
        delta = amount(row, "ledger_reward_delta_nanotos")
        floor = distributable * principal // principal_total
        if (
            principal != before
            or after - before != delta
            or floor == 0
            or delta < floor
            or amount(row, "election_reward_floor_nanotos") != floor
            or amount(floors, row["agent_id"]) != floor
        ):
            raise ValueError(f"Nominator Pool reward does not reconcile for {row['agent_id']}")
        ledger_total += delta
    if ledger_total != amount(reward, "nominator_ledger_reward_nanotos"):
        raise ValueError("Nominator Pool reported ledger total differs from the eight rewards")
    control_principal = amount(control, "recorded_principal_nanotos")
    if not (
        control_principal
        == amount(control, "principal_before_recovery_nanotos")
        == amount(control, "principal_after_recovery_nanotos")
        and amount(control, "ledger_reward_delta_nanotos") == 0
        and amount(control, "expected_reward_nanotos") == 0
    ):
        raise ValueError("Nominator Pool late control did not preserve its zero reward")


def verify_nominator_pool(report: dict) -> None:
    from pytosiq_core import Address, Cell
    from tostester.pq_election_fixture import ELECTOR, STAKE_ACCEPTED_OP, parse_stake_order
    from tostester.pq_initial_validator import MLDSA65
    from x02_config34_proof import decode_validator_set

    if report["passed"] is not True or report["failures"] or report["not_exercised"]:
        raise ValueError("Nominator Pool lifecycle did not pass")

    def one_event(name: str, label: str | None = None) -> dict:
        matches = [
            row
            for row in report["events"]
            if row["event"] == name and (label is None or row.get("label") == label)
        ]
        if len(matches) != 1:
            raise ValueError(f"expected exactly one {name} event for {label}")
        return matches[0]

    pool = Address(report["pool_address"])
    version = one_event("global_version_read_back")
    sent = one_event("pool_stake_order", "pool-stake")
    feedback = one_event("pool_stake_feedback", "pool-stake")
    elected = one_event("elected_consensus_suite_read_back")
    raw = feedback.get("raw_receipt")
    if not raw or feedback["pool_window_complete"] is not True:
        raise ValueError("Nominator Pool archive is missing the raw first-stake receipt")
    order_lt, order_message = _pool_transaction(raw["order"], pool)
    reply_lt, reply_message = _pool_transaction(raw["reply"], pool)
    order = parse_stake_order(order_message.body, with_amount=True)
    reply = reply_message.body.begin_parse()
    if (
        not int(feedback["pool_pre_order_cursor_lt"])
        < order_lt
        < reply_lt
        <= int(feedback["pool_latest_cursor_lt"])
        or str(order_lt) != feedback["pool_order_transaction_lt"]
        or reply_message.info.src != ELECTOR
        or reply.remaining_bits != 128
        or reply.remaining_refs
        or reply.load_uint(32) != STAKE_ACCEPTED_OP
        or reply.load_uint(64) != order.query_id
        or reply.load_uint(32) != 0
        or sent["query_id"] != order.query_id
        or feedback["query_id"] != order.query_id
        or feedback["elector_reply"] != [STAKE_ACCEPTED_OP, 0]
        or feedback["elector_bounce"] is not None
    ):
        raise ValueError("pool order and Elector acceptance do not match")

    config34 = decode_validator_set(
        Cell.one_from_boc(base64.b64decode(elected["config34_boc_base64"], validate=True))
    )
    rows = config34["validators"]
    members = [row for row in rows if row["controller_id_hex"] == pool.hash_part.hex()]
    if (
        version["global_version"] != 17
        or version["consensus_algorithm_id"] != MLDSA65
        or elected["consensus_algorithm_id"] != MLDSA65
        or order.algorithm_id != MLDSA65
        or any(row["algorithm_id"] != MLDSA65 for row in rows)
        or config34["cell_hash"] != elected["config34_cell_hash"]
        or len(rows) != elected["validator_count"]
        or sent["election_id"] != order.stake_at
        or elected["election_id"] != order.stake_at
        or config34["utime_since"] != order.stake_at
        or len(members) != 1
        or members[0]["adnl_id_hex"] != order.adnl_addr.hex()
        or members[0]["public_key_sha256"] != hashlib.sha256(order.public_key).hexdigest()
        or members[0]["consensus_key_id_hex"] != elected["pool_key_id"]
    ):
        raise ValueError("elected Config34 does not match the ML-DSA-65 pool order")
    verify_nominator_pool_rewards(report, order.stake_at)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="route", required=True)
    observer = subparsers.add_parser("observer")
    observer.add_argument("summary", type=Path)
    observer.add_argument("commit")
    observer.add_argument("logs", type=Path)
    explorer = subparsers.add_parser("explorer")
    explorer.add_argument("workdir", type=Path)
    nominator = subparsers.add_parser("nominator-pool")
    nominator.add_argument("report", type=Path)
    args = parser.parse_args()
    if args.route == "observer":
        receipt = json.loads(args.summary.read_text())
        verify_observer(receipt, args.commit)
        verify_observer_logs(receipt, args.logs)
    elif args.route == "explorer":
        verify_explorer(args.workdir)
    else:
        verify_nominator_pool(json.loads(args.report.read_text()))
    print(f"retained chain evidence accepted for {args.route}")


if __name__ == "__main__":
    main()
