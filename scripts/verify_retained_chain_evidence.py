#!/usr/bin/env python3
"""Validate archived receipts from the branch observer and TOSCAN routes."""

import argparse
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="route", required=True)
    observer = subparsers.add_parser("observer")
    observer.add_argument("summary", type=Path)
    observer.add_argument("commit")
    observer.add_argument("logs", type=Path)
    explorer = subparsers.add_parser("explorer")
    explorer.add_argument("workdir", type=Path)
    args = parser.parse_args()
    if args.route == "observer":
        receipt = json.loads(args.summary.read_text())
        verify_observer(receipt, args.commit)
        verify_observer_logs(receipt, args.logs)
    else:
        verify_explorer(args.workdir)
    print(f"retained chain evidence accepted for {args.route}")


if __name__ == "__main__":
    main()
