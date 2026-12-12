#!/usr/bin/env python3
"""Validate archived receipts from the retained branch chain routes."""

import argparse
import base64
import hashlib
import json
import os
import re
import runpy
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

OBSERVER_METRICS = ("observer_created", "observer_started", "observer_destroyed")
CAMPAIGN_APPROVAL_SCHEMA = "tos.e16.campaign-provenance-approval.v1"
CAMPAIGN_CHAIN_SCHEMA = "tos.e16.authenticated-chain-receipt.v1"
CAMPAIGN_COMMERCE_SCHEMA = "tos.e16.authenticated-commerce-receipt.v1"
CAMPAIGN_ARTIFACTS = (
    "validator-report.json",
    "eight-agent-manifest.json",
    "chain-receipt.json",
    "commerce-receipt.json",
    "chain-evidence",
    "commerce-evidence",
    "tos-validator-engine",
    "tosctl",
    "openfox",
    "openfox-e16-preflight",
)
OPENFOX_PREFLIGHT = "TestCampaignValidatorDelegationExternalEvidencePreflight"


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
    from pytosiq_core.tlb.transaction import TransactionOrdinary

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
    phases = transaction.description
    if not isinstance(phases, TransactionOrdinary):
        raise ValueError("pool execution requires an ordinary transaction")
    compute = phases.compute_ph
    action = phases.action
    if (
        compute.type_ != "vm"
        or not compute.success
        or compute.exit_code not in (0, 1)
        or action is None
        or not action.valid
        or not action.success
        or action.no_funds
        or action.result_code != 0
        or action.skipped_actions != 0
        or action.msgs_created != transaction.outmsg_cnt
        or transaction.outmsg_cnt != len(transaction.out_msgs)
    ):
        raise ValueError("pool execution requires successful compute and action phases")
    return transaction.lt, message, transaction.out_msgs


def verify_nominator_pool_rewards(report: dict, election_id: int, principal_sent: int) -> None:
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
    if staked != principal_sent:
        raise ValueError("reported stake differs from the raw pool order principal")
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


def verify_first_stake_receipt(feedback: dict, pool):
    """Apply the same first-stake requirements before readiness and during offline replay."""
    from pytosiq_core import InternalMsgInfo
    from tostester.pq_election_fixture import (
        ELECTOR,
        STAKE_ACCEPTED_OP,
        elector_body_from_pool_order,
        parse_stake_order,
    )

    raw = feedback.get("raw_receipt")
    if not raw or feedback["pool_window_complete"] is not True:
        raise ValueError("Nominator Pool archive is missing the raw first-stake receipt")
    order_lt, order_message, outputs = _pool_transaction(raw["order"], pool)
    reply_lt, reply_message, _ = _pool_transaction(raw["reply"], pool)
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
        or feedback["query_id"] != order.query_id
        or feedback["elector_reply"] not in ([STAKE_ACCEPTED_OP, 0], (STAKE_ACCEPTED_OP, 0))
        or feedback["elector_bounce"] is not None
    ):
        raise ValueError("pool order and Elector acceptance do not match")

    one_tos = 1_000_000_000
    if (
        order_message.info.value.tomis < one_tos
        or order.stake_amount is None
        or order.stake_amount < 500 * one_tos
    ):
        raise ValueError("invalid pool order principal or attached value")
    # NEW_STAKE forwards the full requested value with fees paid separately.
    # Only the principal used for reward accounting excludes one TOS.
    if len(outputs) != 1:
        raise ValueError("pool must forward exactly one stake message")
    forwarded = outputs[0]
    info = forwarded.info
    if (
        not isinstance(info, InternalMsgInfo)
        or info.src != pool
        or info.dest != ELECTOR
        or info.bounced
        or not info.bounce
        or info.value.tomis != order.stake_amount
        or info.value.other.dict
        or forwarded.init is not None
        or forwarded.body.hash != elector_body_from_pool_order(order_message.body).hash
    ):
        raise ValueError("pool forwarded a different Elector stake message")
    return order, order.stake_amount - one_tos


def verify_nominator_pool(report: dict) -> None:
    """Check a diagnostic isolated-chain receipt with no real-campaign admission."""
    if (
        report.get("evidence_class") != "IDENTITY_BOUND_SIMULATION"
        or report.get("network") != "tos:local-accelerated-nominator-pool-sidecar"
        or report.get("network_domain") is not None
    ):
        raise ValueError("Nominator Pool diagnostic requires an isolated sidecar receipt")
    _verify_nominator_pool_lifecycle(report)


def _verify_nominator_pool_lifecycle(report: dict) -> tuple[int, str]:
    from pytosiq_core import Address, Cell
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
    order, principal = verify_first_stake_receipt(feedback, pool)
    if sent["query_id"] != order.query_id:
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
    member = members[0]
    expected_selection = {
        "selection_status": "selected",
        "election_id": order.stake_at,
        "pool_validator_id": member["controller_id_hex"],
        "validator_adnl_id": member["adnl_id_hex"],
        "selected_pair": [member["controller_id_hex"], member["adnl_id_hex"]],
        "selected_weight": member["weight"],
        "validator_set_utime_since": config34["utime_since"],
        "validator_set_utime_until": config34["utime_until"],
        "validator_set_total": config34["total"],
        "validator_set_main": config34["main"],
        "validator_set_total_weight": sum(row["weight"] for row in rows),
    }
    selection = report.get("validator_selection")
    if not isinstance(selection, dict) or any(
        type(selection.get(name)) is not type(expected) or selection[name] != expected
        for name, expected in expected_selection.items()
    ):
        raise ValueError("reported validator selection differs from elected Config34")

    verify_nominator_pool_rewards(report, order.stake_at, principal)
    return order.stake_at, config34["cell_hash"]


def _canonical_hex(value: object, length: int) -> bool:
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None


def _strict_json(raw: bytes, label: str) -> dict:
    def unique_keys(pairs: list) -> dict:
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{label} has duplicate key {key!r}")
            result[key] = value
        return result

    data = json.loads(raw, object_pairs_hook=unique_keys)
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be an object")
    return data


def _campaign_approval(path: Path, trusted_sha256: str) -> dict:
    raw = path.read_bytes()
    if not _canonical_hex(trusted_sha256, 64) or hashlib.sha256(raw).hexdigest() != trusted_sha256:
        raise ValueError("campaign approval differs from the independently supplied digest")
    approval = _strict_json(raw, "campaign approval")
    fields = {"schema", "campaign_run_id", "network_domain", "source_commits", "artifact_sha256"}
    if set(approval) != fields or approval["schema"] != CAMPAIGN_APPROVAL_SCHEMA:
        raise ValueError("invalid campaign approval schema")
    run_id = approval["campaign_run_id"]
    if not isinstance(run_id, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:-]{6,126}[A-Za-z0-9]", run_id
    ):
        raise ValueError("invalid approved campaign run ID")
    domain = approval["network_domain"]
    fixed_domain = {
        "network_id",
        "global_id",
        "workchain_id",
        "zero_state_root_hash",
        "zero_state_file_hash",
    }
    if (
        not isinstance(domain, dict)
        or set(domain) != fixed_domain
        or domain["network_id"] != "tos:local-three-node"
        or type(domain["global_id"]) is not int
        or not -(2**31) <= domain["global_id"] < 2**31
        or domain["global_id"] in (0, 3)
        or type(domain["workchain_id"]) is not int
        or domain["workchain_id"] != 0
        or any(
            not isinstance(domain[key], str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", domain[key]) is None
            for key in ("zero_state_root_hash", "zero_state_file_hash")
        )
    ):
        raise ValueError("invalid approved full campaign genesis")
    for name, keys, digits in (
        ("source_commits", {"tos", "openfox"}, 40),
        ("artifact_sha256", set(CAMPAIGN_ARTIFACTS), 64),
    ):
        mapping = approval[name]
        if (
            not isinstance(mapping, dict)
            or set(mapping) != keys
            or any(not _canonical_hex(value, digits) for value in mapping.values())
        ):
            raise ValueError(f"invalid approved campaign {name}")
    return approval


def _campaign_receipt(
    receipt: dict, schema: str, approval: dict, role: str, binary_names: tuple[str, ...]
) -> None:
    pins = approval["artifact_sha256"]
    identity = {
        "schema": schema,
        "campaign_run_id": approval["campaign_run_id"],
        "network_domain": approval["network_domain"],
        "source_commit": approval["source_commits"][role],
        "binary_sha256": {name: pins[name] for name in binary_names},
    }
    if any(receipt.get(key) != value for key, value in identity.items()):
        raise ValueError(
            f"{role} authenticated receipt differs from approved campaign identity or build"
        )


def _verify_campaign_settlements(receipt: dict, manifest: dict) -> None:
    from pytosiq_core import Address

    targets = {
        row["agent_id"]: Address(row["target"]).to_str(is_user_friendly=False).lower()
        for row in manifest["agents"]
    }
    if len(manifest["agents"]) != 8 or len(targets) != 8 or len(set(targets.values())) != 8:
        raise ValueError("approved campaign needs eight distinct Agent Account targets")
    settlements = receipt.get("settlements")
    if not isinstance(settlements, list) or not settlements:
        raise ValueError("authenticated commerce receipt contains no finalized settlements")
    transactions = set()
    for row in settlements:
        transaction = row.get("transaction_hash")
        payer, payee = row.get("payer_agent_id"), row.get("payee_agent_id")
        amount = row.get("amount_nanotos")
        if (
            not _canonical_hex(transaction, 64)
            or transaction in transactions
            or payer == payee
            or payer not in targets
            or payee not in targets
            or row.get("payer_wallet") != targets[payer]
            or row.get("payee_wallet") != targets[payee]
            or type(amount) is not int
            or not 0 < amount < 2**64
        ):
            raise ValueError("authenticated settlement does not bind two approved campaign wallets")
        transactions.add(transaction)


def _run_openfox_campaign_preflight(root: Path, approval: dict) -> None:
    domain = approval["network_domain"]
    result = subprocess.run(
        [str(root / "openfox-e16-preflight"), "-test.v", "-test.run", f"^{OPENFOX_PREFLIGHT}$"],
        cwd=root,
        env={
            "OPENFOX_CAMPAIGN_VALIDATOR_EVIDENCE_PREFLIGHT": "1",
            "OPENFOX_CAMPAIGN_ROUND5": "1",
            "OPENFOX_EIGHT_AGENT_CAMPAIGN_ROOT": str(root),
            "OPENFOX_CAMPAIGN_RUN_ID": approval["campaign_run_id"],
            "OPENFOX_TOS_NETWORK_GLOBAL_ID": str(domain["global_id"]),
            "OPENFOX_TOS_TARGET_WORKCHAIN_ID": str(domain["workchain_id"]),
            "OPENFOX_TOS_ZERO_STATE_ROOT_HASH": domain["zero_state_root_hash"],
            "OPENFOX_TOS_ZERO_STATE_FILE_HASH": domain["zero_state_file_hash"],
            "OPENFOX_CAMPAIGN_NOMINATOR_REWARD_EVIDENCE": str(root / "validator-report.json"),
        },
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    digest = approval["artifact_sha256"]["validator-report.json"]
    if (
        result.returncode
        or f"--- PASS: {OPENFOX_PREFLIGHT} (" not in result.stdout
        or f"state=verified_same_genesis_campaign_wallets digest=sha256:{digest} "
        not in result.stdout
    ):
        raise ValueError(
            f"pinned OpenFox same-genesis preflight refused the report:\n{result.stdout}"
        )


def _stage_finalized_report(path: Path, destination: Path) -> None:
    """Snapshot the stable report under the lifecycle producer's persistent lock."""
    import fcntl

    lock = path.with_name(f".{path.name}.lock")
    marker = path.with_name(f".{path.name}.in-progress")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(lock, flags | os.O_CREAT, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("campaign report lock is not a regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("campaign report producer is busy") from exc
        try:
            marker.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("campaign report is still in progress")
        with os.fdopen(os.open(path, flags), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("campaign report is not a regular file")
            with destination.open("xb") as out:
                shutil.copyfileobj(source, out)
    finally:
        os.close(fd)


def verify_nominator_campaign(approval_path: Path, trusted_sha256: str, artifacts: Path) -> None:
    """Check approved provenance using owner-pinned, independently authenticated receipts."""
    from tostester.pq_initial_validator import MLDSA65

    approval = _campaign_approval(approval_path, trusted_sha256)
    pins = approval["artifact_sha256"]
    staged = {"validator-report.json", "eight-agent-manifest.json", "openfox-e16-preflight"}
    documents = {}
    with tempfile.TemporaryDirectory(prefix="tos-e16-preflight-") as scratch:
        root = Path(scratch)
        for name, expected in pins.items():
            path = artifacts / name
            if name in staged:
                # The checked bytes are the same private bytes the Go preflight consumes.
                if name == "validator-report.json":
                    _stage_finalized_report(path, root / name)
                else:
                    shutil.copyfile(path, root / name)
                path = root / name
                path.chmod(0o700 if name == "openfox-e16-preflight" else 0o600)
            if name.endswith(".json"):
                raw = path.read_bytes()
                actual = hashlib.sha256(raw).hexdigest()
            else:
                with path.open("rb") as stream:
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != expected:
                raise ValueError(f"approved campaign artifact digest differs for {name}")
            if name.endswith(".json"):
                documents[name] = _strict_json(raw, name)

        report = documents["validator-report.json"]
        if (
            report.get("campaign_run_id") != approval["campaign_run_id"]
            or report.get("network_domain") != approval["network_domain"]
            or report.get("evidence_class") != "SAME_GENESIS_CAMPAIGN_WALLETS"
            or report.get("network") != "tos:local-accelerated-unified-campaign"
        ):
            raise ValueError(
                "real campaign report differs from approved run, genesis or evidence class"
            )
        election, config34 = _verify_nominator_pool_lifecycle(report)
        chain = documents["chain-receipt.json"]
        _campaign_receipt(
            chain, CAMPAIGN_CHAIN_SCHEMA, approval, "tos", ("tos-validator-engine", "tosctl")
        )
        chain_claims = {
            "chain_evidence_sha256": pins["chain-evidence"],
            "validator_report_sha256": pins["validator-report.json"],
            "global_version": 17,
            "consensus_algorithm_id": MLDSA65,
            "election_id": election,
            "config34_cell_hash": config34,
        }
        if any(chain.get(key) != value for key, value in chain_claims.items()):
            raise ValueError(
                f"authenticated chain receipt does not bind v17 suite-{MLDSA65} election evidence"
            )
        commerce = documents["commerce-receipt.json"]
        _campaign_receipt(commerce, CAMPAIGN_COMMERCE_SCHEMA, approval, "openfox", ("openfox",))
        if (
            commerce.get("commerce_evidence_sha256") != pins["commerce-evidence"]
            or commerce.get("agent_manifest_sha256") != pins["eight-agent-manifest.json"]
        ):
            raise ValueError(
                "authenticated commerce receipt does not bind the evidence and Agent manifest"
            )
        _verify_campaign_settlements(commerce, documents["eight-agent-manifest.json"])
        _run_openfox_campaign_preflight(root, approval)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="route", required=True)
    observer = subparsers.add_parser("observer")
    observer.add_argument("summary", type=Path)
    observer.add_argument("commit")
    observer.add_argument("logs", type=Path)
    explorer = subparsers.add_parser("explorer")
    explorer.add_argument("workdir", type=Path)
    nominator = subparsers.add_parser("nominator-pool", help="diagnose isolated sidecar evidence")
    nominator.add_argument("report", type=Path)
    campaign = subparsers.add_parser(
        "nominator-campaign", help="cross-check independently authenticated same-genesis evidence"
    )
    campaign.add_argument(
        "approval", type=Path, help=f"operator approval using {CAMPAIGN_APPROVAL_SCHEMA}"
    )
    campaign.add_argument("--approval-sha256", required=True, help="out-of-band trusted digest")
    campaign.add_argument(
        "artifacts", type=Path, help="directory of independently authenticated artifacts"
    )
    args = parser.parse_args()
    if args.route == "observer":
        receipt = json.loads(args.summary.read_text())
        verify_observer(receipt, args.commit)
        verify_observer_logs(receipt, args.logs)
    elif args.route == "explorer":
        verify_explorer(args.workdir)
    elif args.route == "nominator-pool":
        verify_nominator_pool(json.loads(args.report.read_text()))
        print("isolated Nominator Pool diagnostic passed")
        return
    else:
        try:
            verify_nominator_campaign(args.approval, args.approval_sha256, args.artifacts)
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
            campaign.error(str(error))
        print("same-genesis Nominator Pool campaign provenance preflight passed")
        return
    print(f"retained chain evidence accepted for {args.route}")


if __name__ == "__main__":
    main()
