#!/usr/bin/env python3
"""Offline checks for the DNS governance acceptance inputs."""

import json
import runpy
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pytosiq_core.boc import begin_cell

DNS = runpy.run_path(str(Path(__file__).with_name("dns-e2e.py")))


class DnsGovernanceEvidenceTests(unittest.TestCase):
    def test_explicit_consensus_profiles(self):
        profile = DNS["governance_profile"]
        self.assertEqual(profile("mldsa44"), (16, 1, None))
        self.assertEqual(profile("mldsa65"), (17, 6, 4))
        with self.assertRaisesRegex(ValueError, "unknown DNS governance suite"):
            profile("mldsa87")

    def test_vote_body_binds_proposal_and_suite(self):
        subject = b"a" * 32

        def body(*, opcode=0x5051766F, digest=subject, size=3309):
            signature = begin_cell().store_uint(size, 32).end_cell()
            return (
                begin_cell()
                .store_uint(opcode, 32)
                .store_uint(7, 64)
                .store_uint(0, 16)
                .store_bytes(digest)
                .store_ref(signature)
                .end_cell()
            )

        inspect = DNS["governance_vote_fields"]
        self.assertEqual(
            inspect(body(), subject, 6),
            {"query_id": 7, "validator_index": 0, "signature_bytes": 3309},
        )
        for vote in (body(opcode=1), body(digest=b"b" * 32), body(size=2420)):
            with (
                self.subTest(vote=vote.hash),
                self.assertRaisesRegex(ValueError, "DNS governance vote"),
            ):
                inspect(vote, subject, 6)

    def test_rpc_failure_is_not_an_absent_parameter(self):
        read = DNS["param4_root_id"]
        with patch.dict(read.__globals__, {"rpc_call": lambda *args, **kwargs: {"result": {}}}):
            with self.assertRaises(RuntimeError):
                read()

    def test_only_typed_absence_is_accepted(self):
        call = DNS["rpc_call"]
        error = {"code": -32004, "data": {"reason": "CONFIG_PARAM_ABSENT"}}
        for payload, accepted in (
            ({"error": error}, True),
            ({"error": {**error, "code": -32603}}, False),
            ({"error": {**error, "data": {"reason": "INTERNAL_ERROR"}}}, False),
            ({"error": error, "result": None}, False),
        ):
            response = SimpleNamespace(status=200, read=lambda: json.dumps(payload).encode())
            with (
                self.subTest(payload=payload),
                patch("urllib.request.urlopen", return_value=nullcontext(response)),
                patch.dict(call.__globals__, {"record_jsonl": lambda *args: None}),
            ):
                if accepted:
                    self.assertIsNone(DNS["param4_root_id"]())
                    with self.assertRaises(RuntimeError):
                        call("getMasterchainInfo", allow_config_absent=True)
                else:
                    with self.assertRaises(RuntimeError):
                        DNS["param4_root_id"]()

    def test_dns_terminal_result_requires_live_item_and_exact_path(self):
        check = DNS["terminal_dns_resolution"]
        path = ("-1:" + "11" * 32, "0:" + "22" * 32, "0:" + "33" * 32)
        complete = (
            "Result for domain 'alice.tos' (all categories)\n"
            "resolved at block (-1,8000000000000000,10) in 3 hop(s)\n"
            f"resolver path: {' '.join(address.upper() for address in path)}\n"
        )
        self.assertTrue(check(0, complete, "alice.tos", path))
        for status, transcript in (
            (0, f"next resolver is {path[-1]}\n{path[-1]} is empty (cannot run method)\n"),
            (1, complete),
            (0, complete.replace(path[1].upper(), path[-1].upper())),
            (0, complete.replace("alice.tos", "bob.tos")),
        ):
            self.assertFalse(check(status, transcript, "alice.tos", path))

    def test_engine_provenance_checks_embedded_commit(self):
        check = DNS["validate_engine_version"]
        current = "ab" * 20
        version = f"validator-engine build information: [ Commit: {current}, Date: 2026-12-10]"
        self.assertEqual(check(version, current), current)
        for line in (version.replace(current, "cd" * 20), "version without identity"):
            with self.assertRaisesRegex(RuntimeError, "validator-engine build commit"):
                check(line, current)


if __name__ == "__main__":
    unittest.main()
