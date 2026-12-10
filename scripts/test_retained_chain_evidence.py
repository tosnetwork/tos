#!/usr/bin/env python3
"""Offline controls for the retained observer and explorer CI receipts."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from verify_retained_chain_evidence import (
    verify_explorer,
    verify_explorer_restart,
    verify_observer,
    verify_observer_logs,
)

STATUS_URL = "http://127.0.0.1:19453/explorer/status"
RPC_URL = "http://127.0.0.1:19451/jsonRPC"
OBSERVER_LOG = """Created observer group shard.1 at one
Started observer group shard.1 at one
Destroying observer group shard.1 at one
Created observer group shard.2 at two
Started observer group shard.2 at two
"""


def status(phase, blocks, transactions, contracts):
    return {
        "url": STATUS_URL,
        "phase": phase,
        "status": 200,
        "response_body": json.dumps(
            {"result": {"blocks": blocks, "transactions": transactions, "contracts": contracts}}
        ),
    }


def restart(before, after):
    return {
        "status_url": STATUS_URL,
        "rpc_url": RPC_URL,
        "old_pid": 9,
        "old_exit": -15,
        "new_pid": 10,
        "config": "/test/tosctl-explorer.json",
        "config_before": "ab" * 32,
        "config_after": "ab" * 32,
        "index_path": "/test/tosctl-indexer.db",
        "index_before": [1, 2],
        "index_after": [1, 2],
        "before": json.loads(before["response_body"])["result"],
        "after": json.loads(after["response_body"])["result"],
    }


class RetainedChainEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.head = "ab" * 20
        self.observers = {
            "scenario": "observer-churn",
            "git_commit": self.head,
            "verdict": "PASS",
            "failures": [],
            "validators": 7,
            "nodes": [
                {
                    "node": node,
                    "start_height": 2,
                    "end_height": 5,
                    "observer_lifecycle_errors": [],
                    "fatal_lines": [],
                    "observer_created": 2 if node == 1 else 0,
                    "observer_started": 2 if node == 1 else 0,
                    "observer_destroyed": 1 if node == 1 else 0,
                    "observer_cc_seqnos": [1, 2] if node == 1 else [],
                    "observer_sessions": ["shard.1@one", "shard.2@two"] if node == 1 else [],
                }
                for node in range(1, 8)
            ],
            "observer_created": 2,
            "observer_started": 2,
            "observer_destroyed": 1,
            "observer_lifecycle_error_count": 0,
            "distinct_observer_cc_seqnos": [1, 2],
        }

    def test_observer_receipt_requires_progress_and_distinct_seats(self):
        verify_observer(self.observers, self.head)
        for field, value in (
            ("end_height", 2),
            ("node", 2),
            ("observer_lifecycle_errors", ["unpaired start"]),
        ):
            wrong = copy.deepcopy(self.observers)
            wrong["nodes"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_observer(wrong, self.head)
        with self.assertRaises(ValueError):
            verify_observer(self.observers, "cd" * 20)

    def test_observer_aggregate_must_match_each_seat(self):
        receipt = copy.deepcopy(self.observers)
        for node in receipt["nodes"]:
            node.update(observer_created=0, observer_started=0, observer_destroyed=0)
        with self.assertRaisesRegex(ValueError, "per-validator counts"):
            verify_observer(receipt, self.head)

    def test_observer_logs_reject_missing_or_out_of_order_raw_events(self):
        with tempfile.TemporaryDirectory() as directory:
            logs = Path(directory)
            for node in range(1, 8):
                (logs / f"node-{node}.log").write_text(OBSERVER_LOG if node == 1 else "")
            verify_observer_logs(self.observers, logs)
            for bad in ("", "\n".join(reversed(OBSERVER_LOG.splitlines()))):
                (logs / "node-1.log").write_text(bad)
                with self.assertRaisesRegex(ValueError, "log does not support"):
                    verify_observer_logs(self.observers, logs)

    def test_explorer_requires_both_real_status_responses_and_preserved_counts(self):
        before, after = status("before-restart", 12, 20, 6), status("after-restart", 13, 22, 6)
        receipt = restart(before, after)
        verify_explorer_restart([before, after], receipt)
        with self.assertRaises(ValueError):
            verify_explorer_restart([before], receipt)
        for bad in (
            status("after-restart", 11, 22, 6),
            status("after-restart", 13, 19, 6),
            status("after-restart", 13, 22, 5),
            {**after, "url": "http://127.0.0.1:19454/explorer/status"},
            {**after, "phase": "before-restart"},
        ):
            with self.subTest(after=bad), self.assertRaises(ValueError):
                verify_explorer_restart([before, bad], restart(before, bad))

    def test_explorer_rejects_same_process_different_index_or_altered_receipt(self):
        before, after = status("before-restart", 12, 20, 6), status("after-restart", 13, 22, 6)
        original = restart(before, after)
        for field, value in (
            ("new_pid", original["old_pid"]),
            ("old_exit", None),
            ("index_after", [1, 99]),
            ("config_after", "cd" * 32),
            ("after", original["before"]),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_explorer_restart([before, after], {**original, field: value})

    def test_explorer_requires_exact_raw_config34_and_verified_genesis_identity(self):
        before, after = status("before-restart", 12, 20, 6), status("after-restart", 12, 20, 6)
        raw = {"result": {"config": {"bytes": "fixture"}}}
        decoded = {"total": 1, "validators": [{"algorithm_id": 1}]}
        decoder = SimpleNamespace(
            decode=lambda _: decoded,
            verify=lambda *_: None,
            verify_public_genesis_witness=lambda *_: None,
        )
        reply = {
            "url": RPC_URL,
            "status": 200,
            "request_body": json.dumps({"method": "getConfigParam", "params": {"param": 34}}),
            "response_body": json.dumps(raw),
        }
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(sys.modules, {"e03_config34_identity": decoder}),
        ):
            path = Path(directory)
            (path / "explorer-restart-receipt.json").write_text(json.dumps(restart(before, after)))
            (path / "config34-genesis-public.json").write_text("{}")
            (path / "config34-identity-raw.json").write_text(json.dumps(raw))
            verified = {**decoded, "genesis_member_verified": True}
            (path / "config34-identity-from-boc.json").write_text(json.dumps(verified))

            def write_transcript(config_reply):
                (path / "http-transcript.jsonl").write_text(
                    "\n".join(json.dumps(row) for row in (config_reply, before, after)) + "\n"
                )

            write_transcript(reply)
            verify_explorer(path)
            for wrong in (
                {
                    **reply,
                    "request_body": json.dumps(
                        {"method": "getConfigParam", "params": {"param": 36}}
                    ),
                },
                {**reply, "response_body": "{}"},
                {**reply, "url": "http://127.0.0.1:19450/jsonRPC"},
            ):
                write_transcript(wrong)
                with self.assertRaisesRegex(ValueError, "not returned"):
                    verify_explorer(path)
            write_transcript(reply)
            (path / "config34-identity-from-boc.json").write_text(
                json.dumps({**verified, "genesis_member_verified": False})
            )
            with self.assertRaisesRegex(ValueError, "verified single genesis validator"):
                verify_explorer(path)


if __name__ == "__main__":
    unittest.main()
