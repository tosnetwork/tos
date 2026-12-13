#!/usr/bin/env python3
"""Offline controls for the retained branch chain receipts."""

import base64
import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from verify_retained_chain_evidence import (
    CAMPAIGN_APPROVAL_SCHEMA,
    CAMPAIGN_ARTIFACTS,
    CAMPAIGN_CHAIN_SCHEMA,
    CAMPAIGN_COMMERCE_SCHEMA,
    OPENFOX_PREFLIGHT,
    _run_openfox_campaign_preflight,
    verify_explorer,
    verify_explorer_restart,
    verify_nominator_campaign,
    verify_nominator_pool,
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


def _nominator_pool_report(
    *,
    fault=None,
    order_suite=5,
    config34_suite=5,
    order_value=10_001_000_000_000,
    attached=20_000_000_000,
):
    from contract.pq_auth import byte_chain
    from pytosiq_core import (
        Address,
        Builder,
        CurrencyCollection,
        HashMap,
        InternalMsgInfo,
        MessageAny,
    )
    from pytosiq_core.tlb.utils import HashUpdate
    from tostester.pq_election_fixture import (
        ELECTOR,
        NEW_STAKE_OP,
        STAKE_ACCEPTED_OP,
        elector_body_from_pool_order,
    )
    from x02_config34_proof import derive_key_id

    pool = Address((-1, b"\x44" * 32))
    wallet = Address((-1, b"\x55" * 32))
    suite = 5
    query_id, start = 123, 456
    adnl, key = b"\x66" * 32, b"\x88" * 1952
    key_id = derive_key_id(suite, key)

    def pq_bytes(data):
        return Builder().store_uint(len(data), 32).store_ref(byte_chain(data)).end_cell()

    def transaction(source, lt, body):
        info = InternalMsgInfo(
            True,
            True,
            False,
            source,
            pool,
            CurrencyCollection(tomis=attached if source == wallet else 1),
            0,
            0,
            0,
            0,
        )
        message = MessageAny(info, None, body).serialize()
        sending = source == wallet
        outputs = HashMap(15, value_serializer=lambda msg, dst: dst.store_ref(msg))
        count = 0
        if sending and fault not in ("original-skipped", "missing-forward"):
            outbound = InternalMsgInfo(
                True,
                True,
                False,
                pool,
                wallet if fault == "wrong-destination" else ELECTOR,
                CurrencyCollection(tomis=order_value + int(fault == "wrong-amount")),
                0,
                0,
                lt + 1,
                start,
            )
            forwarded = body if fault == "wrong-body" else elector_body_from_pool_order(body)
            outputs.set(0, MessageAny(outbound, None, forwarded).serialize())
            count = 1
        # trans_ord with a VM computation and an optional action phase.
        if fault == "original-skipped" or (not sending and fault == "skipped-reply"):
            description = Builder().store_uint(0, 14).end_cell()
        else:
            vm = (
                Builder()
                .store_var_uint(1, 3)
                .store_var_uint(1, 3)
                .store_bit_int(0)
                .store_int(0, 8)
                .store_int(0, 32)
                .store_bit_int(0)
                .store_uint(1, 32)
                .store_bytes(bytes(64))
                .end_cell()
            )
            action = (
                Builder()
                .store_bool(not (sending and fault == "failed-action"))
                .store_bool(True)
                .store_bool(False)
                .store_uint(0, 3)
                .store_int(0, 32)
                .store_bit_int(0)
                .store_uint(count, 16)
                .store_uint(0, 32)
                .store_uint(count, 16)
                .store_bytes(bytes(32))
                .store_uint(0, 6)
                .end_cell()
            )
            description = (
                Builder()
                .store_uint(0, 7)
                .store_bit_int(1)
                .store_bool(not (sending and fault == "failed-compute"))
                .store_uint(0, 2)
                .store_coins(0)
                .store_ref(vm)
                .store_maybe_ref(None if sending and fault == "no-action" else action)
                .store_uint(0, 3)
                .end_cell()
            )
        root = (
            Builder()
            .store_uint(7, 4)
            .store_bytes(pool.hash_part)
            .store_uint(lt, 64)
            .store_bytes(bytes(32))
            .store_uint(0, 64)
            .store_uint(start, 32)
            .store_uint(count, 15)
            .store_uint(0b1010, 4)
            .store_ref(
                Builder().store_maybe_ref(message).store_dict(outputs.serialize()).end_cell()
            )
            .store_cell(CurrencyCollection(tomis=0).serialize())
            .store_ref(HashUpdate(bytes(32), bytes(32)).serialize())
            .store_ref(description)
            .end_cell()
        )
        boc = root.to_boc()
        return {
            "boc_base64": base64.b64encode(boc).decode(),
            "sha256": hashlib.sha256(boc).hexdigest(),
            "cell_hash": root.hash.hex(),
            "lt": str(lt),
        }

    order = (
        Builder()
        .store_uint(NEW_STAKE_OP, 32)
        .store_uint(query_id, 64)
        .store_coins(order_value)
        .store_uint(order_suite, 16)
        .store_ref(pq_bytes(key))
        .store_uint(start, 32)
        .store_uint(1 << 16, 32)
        .store_bytes(adnl)
        .store_ref(pq_bytes(bytes(3309)))
        .end_cell()
    )
    reply = (
        Builder()
        .store_uint(STAKE_ACCEPTED_OP, 32)
        .store_uint(query_id, 64)
        .store_uint(0, 32)
        .end_cell()
    )
    member = (
        Builder()
        .store_uint(0xB3, 8)
        .store_bytes(pool.hash_part)
        .store_uint(config34_suite, 16)
        .store_bytes(key_id)
        .store_uint(1, 64)
        .store_bytes(adnl)
        .store_ref(pq_bytes(key))
        .end_cell()
    )
    entries = HashMap(16, value_serializer=lambda src, dst: dst.store_cell(src)).set(0, member)
    config34 = (
        Builder()
        .store_uint(0x12, 8)
        .store_uint(start, 32)
        .store_uint(start + 60, 32)
        .store_uint(1, 16)
        .store_uint(1, 16)
        .store_uint(1, 64)
        .store_dict(entries.serialize())
        .end_cell()
    )
    return {
        "evidence_class": "IDENTITY_BOUND_SIMULATION",
        "network": "tos:local-accelerated-nominator-pool-sidecar",
        "passed": True,
        "failures": [],
        "not_exercised": [],
        "pool_address": pool.to_str(),
        "validator_selection": {
            "selection_status": "selected",
            "election_id": start,
            "pool_validator_id": pool.hash_part.hex(),
            "validator_adnl_id": adnl.hex(),
            "selected_pair": [pool.hash_part.hex(), adnl.hex()],
            "selected_weight": 1,
            "validator_set_utime_since": start,
            "validator_set_utime_until": start + 60,
            "validator_set_total": 1,
            "validator_set_main": 1,
            "validator_set_total_weight": 1,
        },
        "agent_nominator_rewards": [
            {
                "agent_id": f"agent-{index}",
                "delegation_wallet": f"0:{index:064x}",
                "recorded_principal_nanotos": 100,
                "principal_before_recovery_nanotos": 100,
                "principal_after_recovery_nanotos": 107,
                "ledger_reward_delta_nanotos": 7,
                "election_reward_floor_nanotos": 6,
            }
            for index in range(1, 9)
        ],
        "post_stake_control": {
            "delegation_wallet": f"0:{9:064x}",
            "recorded_principal_nanotos": 100,
            "principal_before_recovery_nanotos": 100,
            "principal_after_recovery_nanotos": 100,
            "ledger_reward_delta_nanotos": 0,
            "expected_reward_nanotos": 0,
        },
        "reward_evidence": {
            "election_id": start,
            "stake_amount_sent_nanotos": 10_000_000_000_000,
            "elector_returned_credit_nanotos": 10_000_000_000_080,
            "gross_election_reward_nanotos": 80,
            "validator_reward_share_bps": 4000,
            "validator_election_reward_nanotos": 32,
            "nominator_election_reward_nanotos": 48,
            "nominator_ledger_reward_nanotos": 56,
            "agent_election_reward_floor_nanotos": {f"agent-{index}": 6 for index in range(1, 9)},
        },
        "events": [
            {
                "event": "global_version_read_back",
                "global_version": 17,
                "consensus_algorithm_id": suite,
            },
            {
                "event": "pool_stake_order",
                "label": "pool-stake",
                "query_id": query_id,
                "election_id": start,
            },
            {
                "event": "pool_stake_feedback",
                "label": "pool-stake",
                "query_id": query_id,
                "pool_window_complete": True,
                "pool_pre_order_cursor_lt": "1",
                "pool_order_transaction_lt": "2",
                "pool_latest_cursor_lt": "3",
                "elector_reply": [STAKE_ACCEPTED_OP, 0],
                "elector_bounce": None,
                "raw_receipt": {
                    "order": transaction(wallet, 2, order),
                    "reply": transaction(ELECTOR, 3, reply),
                },
            },
            {
                "event": "elected_consensus_suite_read_back",
                "election_id": start,
                "consensus_algorithm_id": suite,
                "validator_count": 1,
                "pool_key_id": key_id.hex(),
                "config34_cell_hash": config34.hash.hex(),
                "config34_boc_base64": base64.b64encode(config34.to_boc()).decode(),
            },
        ],
    }


class NominatorCampaignProvenanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.approval_path = self.root / "approval.json"
        self.domain = {
            "network_id": "tos:local-three-node",
            "global_id": 76543219,
            "workchain_id": 0,
            "zero_state_root_hash": "sha256:" + "31" * 32,
            "zero_state_file_hash": "sha256:" + "32" * 32,
        }
        self.identity = {
            "campaign_run_id": "campaign-validation-fixture",
            "network_domain": self.domain,
        }
        self.commits = {"tos": "21" * 20, "openfox": "22" * 20}
        self.report = {
            **_nominator_pool_report(),
            **self.identity,
            "evidence_class": "SAME_GENESIS_CAMPAIGN_WALLETS",
            "network": "tos:local-accelerated-unified-campaign",
        }
        self.manifest = {
            "agents": [
                {"agent_id": row["agent_id"], "target": row["delegation_wallet"]}
                for row in self.report["agent_nominator_rewards"]
            ],
        }
        for name in CAMPAIGN_ARTIFACTS:
            if not name.endswith(".json"):
                (self.root / name).write_bytes(f"unexecuted fixture for {name}".encode())
        self.write_json("validator-report.json", self.report)
        self.write_json("eight-agent-manifest.json", self.manifest)
        self.chain = {
            **self.identity,
            "schema": CAMPAIGN_CHAIN_SCHEMA,
            "source_commit": self.commits["tos"],
            "binary_sha256": {
                name: self.digest(name) for name in ("tos-validator-engine", "tosctl")
            },
            "chain_evidence_sha256": self.digest("chain-evidence"),
            "validator_report_sha256": self.digest("validator-report.json"),
            "global_version": 17,
            "consensus_algorithm_id": 5,
            "election_id": 456,
            "config34_cell_hash": self.report["events"][3]["config34_cell_hash"],
        }
        self.commerce = {
            **self.identity,
            "schema": CAMPAIGN_COMMERCE_SCHEMA,
            "source_commit": self.commits["openfox"],
            "binary_sha256": {"openfox": self.digest("openfox")},
            "commerce_evidence_sha256": self.digest("commerce-evidence"),
            "agent_manifest_sha256": self.digest("eight-agent-manifest.json"),
            "settlements": [
                {
                    "payer_agent_id": "agent-1",
                    "payer_wallet": f"0:{1:064x}",
                    "payee_agent_id": "agent-2",
                    "payee_wallet": f"0:{2:064x}",
                    "transaction_hash": "56" * 32,
                    "amount_nanotos": 1,
                }
            ],
        }
        self.write_json("chain-receipt.json", self.chain)
        self.write_json("commerce-receipt.json", self.commerce)

    def write_json(self, name, value):
        (self.root / name).write_text(json.dumps(value))

    def digest(self, name):
        return hashlib.sha256((self.root / name).read_bytes()).hexdigest()

    def pin(self, **changes):
        approval = {
            "schema": CAMPAIGN_APPROVAL_SCHEMA,
            **self.identity,
            "source_commits": self.commits,
            "artifact_sha256": {name: self.digest(name) for name in CAMPAIGN_ARTIFACTS},
            **changes,
        }
        self.write_json("approval.json", approval)
        return self.digest("approval.json")

    def test_campaign_requires_finalized_source_report(self):
        import fcntl

        trusted = self.pin()
        with patch("verify_retained_chain_evidence._run_openfox_campaign_preflight") as run:
            marker = self.root / ".validator-report.json.in-progress"
            marker.touch()
            with self.subTest("unfinished"), self.assertRaisesRegex(ValueError, "in progress"):
                verify_nominator_campaign(self.approval_path, trusted, self.root)
            marker.unlink()
            with (self.root / ".validator-report.json.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.subTest("writer"), self.assertRaisesRegex(ValueError, "busy"):
                    verify_nominator_campaign(self.approval_path, trusted, self.root)
            self.assertFalse(run.called)

    def test_approved_inputs_reach_exact_report_in_private_openfox_stage(self):
        trusted = self.pin()

        def check_openfox_stage(root, approval):
            for name in (
                "validator-report.json",
                "eight-agent-manifest.json",
                "openfox-e16-preflight",
            ):
                staged = root / name
                self.assertEqual(staged.read_bytes(), (self.root / name).read_bytes())
                self.assertEqual(staged.stat().st_mode & 0o077, 0)
            self.assertEqual(approval["network_domain"], self.domain)

        with patch(
            "verify_retained_chain_evidence._run_openfox_campaign_preflight", check_openfox_stage
        ):
            verify_nominator_campaign(self.approval_path, trusted, self.root)

    def test_requires_independent_approval_digest_and_all_pins(self):
        trusted = self.pin()
        for supplied in ("", "00" * 32):
            with (
                self.subTest(supplied=supplied),
                self.assertRaisesRegex(ValueError, "independently supplied"),
            ):
                verify_nominator_campaign(self.approval_path, supplied, self.root)
        for field in ("source_commits", "artifact_sha256"):
            malformed = self.pin(**{field: {}})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                verify_nominator_campaign(self.approval_path, malformed, self.root)
        self.pin()
        self.assertEqual(trusted, self.digest("approval.json"))
        for name in CAMPAIGN_ARTIFACTS:
            original = (self.root / name).read_bytes()
            (self.root / name).write_bytes(original + b" ")
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ValueError, f"digest differs for {name}"),
            ):
                verify_nominator_campaign(self.approval_path, trusted, self.root)
            (self.root / name).write_bytes(original)

    def test_refuses_wrong_bound_scope_even_when_artifact_hashes_match(self):
        for name, original, key, wrong, error in (
            (
                "validator-report.json",
                self.report,
                "campaign_run_id",
                "wrong-campaign",
                "approved run",
            ),
            (
                "validator-report.json",
                self.report,
                "network_domain",
                {**self.domain, "zero_state_file_hash": "sha256:" + "ff" * 32},
                "approved run",
            ),
            (
                "validator-report.json",
                self.report,
                "evidence_class",
                "IDENTITY_BOUND_SIMULATION",
                "evidence class",
            ),
            ("chain-receipt.json", self.chain, "global_version", 16, "suite-5 election"),
            ("chain-receipt.json", self.chain, "consensus_algorithm_id", 6, "suite-5 election"),
            (
                "chain-receipt.json",
                self.chain,
                "source_commit",
                "00" * 20,
                "approved campaign identity",
            ),
            ("chain-receipt.json", self.chain, "binary_sha256", {}, "approved campaign identity"),
            (
                "chain-receipt.json",
                self.chain,
                "chain_evidence_sha256",
                "00" * 32,
                "suite-5 election",
            ),
            ("chain-receipt.json", self.chain, "config34_cell_hash", "00" * 32, "suite-5 election"),
            (
                "commerce-receipt.json",
                self.commerce,
                "agent_manifest_sha256",
                "00" * 32,
                "Agent manifest",
            ),
            ("commerce-receipt.json", self.commerce, "settlements", [], "no finalized settlements"),
            (
                "commerce-receipt.json",
                self.commerce,
                "settlements",
                [{**self.commerce["settlements"][0], "payee_wallet": f"0:{3:064x}"}],
                "two approved campaign wallets",
            ),
        ):
            self.write_json(name, {**original, key: wrong})
            trusted = self.pin()
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, error):
                verify_nominator_campaign(self.approval_path, trusted, self.root)
            self.write_json(name, original)

    def test_openfox_preflight_requires_exact_passing_test_and_report_digest(self):
        self.pin()
        approval = json.loads(self.approval_path.read_text())
        report_hash = self.digest("validator-report.json")
        accepted_log = (
            f"state=verified_same_genesis_campaign_wallets digest=sha256:{report_hash} rewarded_agents=8\n"
            f"--- PASS: {OPENFOX_PREFLIGHT} (0.00s)\n"
        )
        with patch("verify_retained_chain_evidence.subprocess.run") as run:
            run.return_value = SimpleNamespace(returncode=0, stdout=accepted_log)
            _run_openfox_campaign_preflight(self.root, approval)
            invocation = run.call_args
            self.assertEqual(invocation.args[0][0], str(self.root / "openfox-e16-preflight"))
            env = invocation.kwargs["env"]
            self.assertEqual(env["OPENFOX_CAMPAIGN_ROUND5"], "1")
            self.assertEqual(
                env["OPENFOX_TOS_ZERO_STATE_ROOT_HASH"], self.domain["zero_state_root_hash"]
            )
            self.assertEqual(
                env["OPENFOX_TOS_ZERO_STATE_FILE_HASH"], self.domain["zero_state_file_hash"]
            )
            self.assertNotIn("VAULT_URL", env)
            for exit_code, stdout in (
                (0, accepted_log.replace("--- PASS:", "--- SKIP:")),
                (0, accepted_log.replace(report_hash, "00" * 32)),
                (1, accepted_log),
            ):
                run.return_value = SimpleNamespace(returncode=exit_code, stdout=stdout)
                with (
                    self.subTest(exit_code=exit_code, stdout=stdout),
                    self.assertRaisesRegex(ValueError, "preflight refused"),
                ):
                    _run_openfox_campaign_preflight(self.root, approval)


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

    def test_nominator_pool_rejects_missing_or_mismatched_raw_provenance(self):
        report = _nominator_pool_report()
        verify_nominator_pool(report)
        for event_i, path, value, error in (
            (2, ("raw_receipt",), None, "missing the raw first-stake receipt"),
            (2, ("raw_receipt", "reply", "sha256"), "00" * 32, "BOC digest differs"),
            (2, ("raw_receipt", "reply", "cell_hash"), "00" * 32, "cell hash differs"),
            (2, ("query_id",), 456, "acceptance do not match"),
            (3, ("config34_cell_hash",), "00" * 32, "Config34 does not match"),
            (3, ("pool_key_id",), "00" * 32, "Config34 does not match"),
        ):
            wrong = copy.deepcopy(report)
            record = wrong["events"][event_i]
            for key in path[:-1]:
                record = record[key]
            record[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, error):
                verify_nominator_pool(wrong)

    def test_nominator_pool_refuses_old_mldsa65_labels_in_raw_order_and_config34(self):
        verify_nominator_pool(_nominator_pool_report())
        for field, error in (
            ("order_suite", "public key"),
            ("config34_suite", "wrong public key length for validator suite 6"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, error):
                verify_nominator_pool(_nominator_pool_report(**{field: 6}))

    def test_nominator_diagnostic_rejects_nonisolated_claims(self):
        for changes in (
            {"evidence_class": "SAME_GENESIS_CAMPAIGN_WALLETS"},
            {"network": "tos:local-accelerated-unified-campaign"},
            {"network_domain": {"global_id": 3}},
        ):
            report = {**_nominator_pool_report(), **changes}
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "isolated"):
                verify_nominator_pool(report)

    def test_nominator_pool_binds_structured_selection_to_config34(self):
        selection = _nominator_pool_report()["validator_selection"]
        for field, value in selection.items():
            report = _nominator_pool_report()
            row = report["validator_selection"]
            if field == "validator_adnl_id":
                row[field] = row["selected_pair"][1] = "ff" * 32
            elif field == "selected_pair":
                row[field].reverse()
            elif isinstance(value, int):
                row[field] = True if value == 1 else value + 1
            else:
                row[field] = "different"
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValueError, "validator selection"),
            ):
                verify_nominator_pool(report)

    def test_nominator_pool_requires_executed_stake_and_exact_forwarding(self):
        verify_nominator_pool(_nominator_pool_report())
        for fault in (
            "original-skipped",
            "skipped-reply",
            "failed-compute",
            "no-action",
            "failed-action",
            "missing-forward",
            "wrong-destination",
            "wrong-amount",
            "wrong-body",
        ):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "execution|forward"):
                verify_nominator_pool(_nominator_pool_report(fault=fault))

    def test_nominator_pool_binds_principal_to_the_order(self):
        for value, reported, attached in (
            (10_001_000_000_000, 10_000_000_000_001, 20_000_000_000),
            (10_001_000_000_001, 10_000_000_000_000, 20_000_000_000),
            (499_999_999_999, 498_999_999_999, 20_000_000_000),
            (10_001_000_000_000, 10_000_000_000_000, 999_999_999),
        ):
            report = _nominator_pool_report(order_value=value, attached=attached)
            reward = report["reward_evidence"]
            reward["stake_amount_sent_nanotos"] = reported
            reward["elector_returned_credit_nanotos"] = reported + 80
            with self.subTest(value=value, reported=reported, attached=attached):
                with self.assertRaisesRegex(ValueError, "pool order principal"):
                    verify_nominator_pool(report)

    def test_nominator_pool_rejects_inconsistent_reward_reports(self):
        report = _nominator_pool_report()
        verify_nominator_pool(report)
        for path, value, error in (
            (
                ("reward_evidence", "elector_returned_credit_nanotos"),
                10_000_000_000_081,
                "Elector credit",
            ),
            (("reward_evidence", "election_id"), 99, "Elector credit"),
            (
                ("agent_nominator_rewards", 0, "delegation_wallet"),
                f"0:{2:064x}",
                "distinct agents",
            ),
            (("agent_nominator_rewards", 0, "ledger_reward_delta_nanotos"), 8, "reconcile for"),
            (("agent_nominator_rewards", 0, "election_reward_floor_nanotos"), 7, "reconcile for"),
            (("reward_evidence", "nominator_ledger_reward_nanotos"), 57, "ledger total"),
            (("post_stake_control", "principal_after_recovery_nanotos"), 101, "late control"),
        ):
            wrong = copy.deepcopy(report)
            record = wrong
            for key in path[:-1]:
                record = record[key]
            record[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, error):
                verify_nominator_pool(wrong)


if __name__ == "__main__":
    unittest.main()
