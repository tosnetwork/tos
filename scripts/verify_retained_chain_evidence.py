#!/usr/bin/env python3
"""Validate archived receipts from the branch observer and TOSCAN routes."""

import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit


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
    if (
        receipt["observer_created"] <= 0
        or receipt["observer_started"] <= 0
        or receipt["observer_destroyed"] <= 0
        or receipt["observer_lifecycle_error_count"] != 0
        or len(set(receipt["distinct_observer_cc_seqnos"])) < 2
    ):
        raise ValueError(
            "observer churn did not retain real creation, retirement and rotation evidence"
        )


def verify_explorer_restart(transcript: list[dict]) -> None:
    responses = []
    for entry in transcript:
        url = urlsplit(entry["url"])
        if (
            url.hostname == "127.0.0.1"
            and url.path == "/explorer/status"
            and entry["status"] == 200
        ):
            responses.append(json.loads(entry["response_body"])["result"])
    if len(responses) < 2:
        raise ValueError("explorer restart is missing its before or after status response")
    before, after = responses[-2:]
    if before["contracts"] != 6 or after["contracts"] != 6:
        raise ValueError("explorer restart did not preserve the six discovered contracts")
    if before["blocks"] <= 0 or before["transactions"] <= 0:
        raise ValueError(
            "explorer restart has no pre-restart indexed block and transaction evidence"
        )
    if before["blocks"] > after["blocks"] or before["transactions"] > after["transactions"]:
        raise ValueError("explorer restart lost indexed blocks or transactions")


def verify_explorer(workdir: Path) -> None:
    from e03_config34_identity import decode, verify

    transcript = [
        json.loads(line) for line in (workdir / "http-transcript.jsonl").read_text().splitlines()
    ]
    verify_explorer_restart(transcript)
    raw = json.loads((workdir / "config34-identity-raw.json").read_text())
    config34_replies = []
    for row in transcript:
        url = urlsplit(row["url"])
        if (
            row["status"] != 200
            or url.hostname != "127.0.0.1"
            or url.path != "/jsonRPC"
            or not row["request_body"]
        ):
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="route", required=True)
    observer = subparsers.add_parser("observer")
    observer.add_argument("summary", type=Path)
    observer.add_argument("commit")
    explorer = subparsers.add_parser("explorer")
    explorer.add_argument("workdir", type=Path)
    args = parser.parse_args()
    if args.route == "observer":
        verify_observer(json.loads(args.summary.read_text()), args.commit)
    else:
        verify_explorer(args.workdir)
    print(f"retained chain evidence accepted for {args.route}")


if __name__ == "__main__":
    main()
