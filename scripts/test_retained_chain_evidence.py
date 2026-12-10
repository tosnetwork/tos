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

from verify_retained_chain_evidence import verify_explorer, verify_explorer_restart, verify_observer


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
                }
                for node in range(1, 8)
            ],
            "observer_created": 18,
            "observer_started": 18,
            "observer_destroyed": 15,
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

    def test_explorer_requires_both_real_status_responses_and_preserved_counts(self):
        def status(blocks, transactions, contracts):
            return {
                "url": "http://127.0.0.1:19453/explorer/status",
                "status": 200,
                "response_body": json.dumps(
                    {
                        "result": {
                            "blocks": blocks,
                            "transactions": transactions,
                            "contracts": contracts,
                        }
                    }
                ),
            }

        before, after = status(12, 20, 6), status(13, 22, 6)
        verify_explorer_restart([before, after])
        for trace in (
            [before],
            [before, status(11, 22, 6)],
            [before, status(13, 19, 6)],
            [before, status(13, 22, 5)],
            [before, {**after, "url": "http://127.0.0.1:19451/health"}],
        ):
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                verify_explorer_restart(trace)

    def test_explorer_requires_exact_raw_config34_and_verified_genesis_identity(self):
        status = {
            "url": "http://127.0.0.1:19453/explorer/status",
            "status": 200,
            "response_body": json.dumps(
                {"result": {"blocks": 12, "transactions": 20, "contracts": 6}}
            ),
        }
        raw = {"result": {"config": {"bytes": "fixture"}}}
        decoded = {"total": 1, "validators": [{"algorithm_id": 1}]}
        decoder = SimpleNamespace(decode=lambda _: decoded, verify=lambda *_: None)
        reply = {
            "url": "http://127.0.0.1:19451/jsonRPC",
            "status": 200,
            "request_body": json.dumps({"method": "getConfigParam", "params": {"param": 34}}),
            "response_body": json.dumps(raw),
        }
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(sys.modules, {"e03_config34_identity": decoder}),
        ):
            path = Path(directory)
            (path / "config34-identity-raw.json").write_text(json.dumps(raw))
            verified = {**decoded, "genesis_member_verified": True}
            (path / "config34-identity-from-boc.json").write_text(json.dumps(verified))

            def write_transcript(config_reply):
                (path / "http-transcript.jsonl").write_text(
                    "\n".join(json.dumps(row) for row in (config_reply, status, status)) + "\n"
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
