"""Schema controls only; live cryptographic acceptance is exercised by the capture runner."""

import asyncio
import base64
import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from pytosiq_core import Address, Builder, Transaction
from quantum_self_pay_fixture import (
    GLOBAL_ID,
    NAMESPACE,
    ROOT,
    accounts,
    byte_chain,
    one_cell,
    source_commit,
)
from quantum_self_pay_receipts import (
    V3_CODE,
    file_sha256,
    proof_index,
    replay_proof,
    transaction_from_archive,
    validate_gas,
)


class CliReceiptTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "cli_e2e", Path(__file__).with_name("quantum-self-pay-cli-e2e.py")
        )
        self.cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cli)

    def test_receipt_code_hash_matches_the_embedded_v3_wallet(self):
        assets = ROOT / "tosctl/src/node-control/contracts/assets"
        code = one_cell((assets / "quantum-self-pay-v3.boc").read_bytes())
        self.assertEqual(code.hash.hex(), V3_CODE)

    def test_historical_target_allows_verifier_metadata_and_binds_identity(self):
        cli = self.cli
        address = Address("0:" + "d7" * 32)
        head = SimpleNamespace(seqno=35, root_hash=bytes([1]) * 32, file_hash=bytes([2]) * 32)
        account = {"address": address.to_str(is_user_friendly=False), "balance": str(cli.TOS)}
        target = {
            "workchain": -1,
            "shard": "8000000000000000",
            "seqno": head.seqno,
            "root_hash": head.root_hash.hex(),
            "file_hash": head.file_hash.hex(),
            "gen_utime": 1796429000,
            "is_key_block": False,
        }

        async def verify(refuse):
            proof = {"status": "verified", "target": dict(target), "account": account}
            if refuse:
                proof["target"]["root_hash"] = (bytes([3]) * 32).hex()
            result = subprocess.CompletedProcess([], 0, json.dumps(proof), "")
            with (
                tempfile.TemporaryDirectory() as out,
                patch.object(cli, "run", AsyncMock(return_value=result)),
            ):
                return await cli.account_at(
                    "verifier", "anchor", "lite", Path(out), "proof", address, head
                )

        self.assertEqual(asyncio.run(verify(False)), account)
        with self.assertRaisesRegex(ValueError, "proof"):
            asyncio.run(verify(True))

    def test_balance_proof_waits_for_the_shard_client_to_apply_the_observed_block(self):
        cli = self.cli
        address = Address("0:" + "d7" * 32)
        observed = SimpleNamespace(seqno=22, workchain=-1)
        client = Mock()
        client.raw_get_account_state = AsyncMock(
            return_value=SimpleNamespace(balance=cli.TOS, block_id=observed)
        )
        client.get_masterchain_info_ext = AsyncMock(
            side_effect=[
                SimpleNamespace(last=SimpleNamespace(seqno=n, workchain=-1)) for n in (21, 23)
            ]
        )
        with patch.object(cli.asyncio, "sleep", AsyncMock()):
            result = asyncio.run(cli.wait_for_balance(client, address, cli.TOS))
        self.assertIs(result, observed)
        self.assertEqual(client.get_masterchain_info_ext.await_count, 2)

    def test_refuses_different_input_at_the_authenticated_transaction_hash(self):
        cli = self.cli
        sent = Builder().store_uint(1, 8).end_cell()
        other = Builder().store_uint(2, 8).end_cell()
        inbound = Builder().store_bit(1).store_ref(other).end_cell()
        transaction = Builder().store_ref(inbound).end_cell()
        recipient = Address("0:" + "d7" * 32)
        info = SimpleNamespace(dest=recipient, value=SimpleNamespace(tomis=cli.TOS))
        description = SimpleNamespace(
            aborted=False,
            compute_ph=SimpleNamespace(type_="vm", success=True),
            action=SimpleNamespace(valid=True, success=True),
        )
        decoded = SimpleNamespace(description=description, out_msgs=[SimpleNamespace(info=info)])
        with patch.object(Transaction, "deserialize", return_value=decoded):
            cli.check_committed_payment(transaction, transaction.hash, other.hash, recipient)
            with self.assertRaisesRegex(ValueError, "different input was committed"):
                cli.check_committed_payment(transaction, transaction.hash, sent.hash, recipient)


class PackagedPaymentEvidenceTests(unittest.TestCase):
    def test_transaction_rejections_survive_optimized_python(self):
        script = """
from types import SimpleNamespace
from unittest.mock import patch

from pytosiq_core import Address, Builder, Transaction
from quantum_self_pay_receipts import TOS, check_committed_payment

signed = Builder().store_uint(1, 8).end_cell()
inbound = Builder().store_bit(1).store_ref(signed).end_cell()
transaction = Builder().store_ref(inbound).end_cell()
recipient = Address("0:" + "d7" * 32)
other_recipient = Address("0:" + "d8" * 32)
tests = {
    "changed transaction hash": ("account proof did not authenticate transaction", bytes(32), signed.hash),
    "different inbound message": ("different input was committed", transaction.hash, bytes(32)),
    "aborted transaction": ("payment transaction was aborted", transaction.hash, signed.hash),
    "failed compute": ("payment VM execution failed", transaction.hash, signed.hash),
    "failed actions": ("payment action phase failed", transaction.hash, signed.hash),
    "different recipient": ("different payment was committed", transaction.hash, signed.hash),
    "different amount": ("different payment was committed", transaction.hash, signed.hash),
}
for problem, (error, tx_hash, message_hash) in tests.items():
    description = SimpleNamespace(
        aborted=problem == "aborted transaction",
        compute_ph=SimpleNamespace(type_="vm", success=problem != "failed compute"),
        action=SimpleNamespace(valid=True, success=problem != "failed actions"),
    )
    info = SimpleNamespace(
        dest=other_recipient if problem == "different recipient" else recipient,
        value=SimpleNamespace(tomis=TOS - 1 if problem == "different amount" else TOS),
    )
    decoded = SimpleNamespace(description=description, out_msgs=[SimpleNamespace(info=info)])
    with patch.object(Transaction, "deserialize", return_value=decoded):
        try:
            check_committed_payment(transaction, tx_hash, message_hash, recipient)
        except ValueError as exc:
            if str(exc) != error:
                raise
        else:
            raise RuntimeError(f"optimized interpreter accepted {problem}")
    description.aborted = False
    description.compute_ph.success = True
    description.action.success = True
    info.dest = recipient
    info.value.tomis = TOS
    with patch.object(Transaction, "deserialize", return_value=decoded):
        check_committed_payment(transaction, transaction.hash, signed.hash, recipient)
"""
        result = subprocess.run(
            [sys.executable, "-O", "-c", script],
            cwd=Path(__file__).parent,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @staticmethod
    def config(version, credit, paid):
        protocol = Builder().store_uint(0xC4, 8).store_uint(version, 32).store_uint(0, 64)
        gas = Builder().store_uint(0xD1, 8).store_uint(0, 64).store_uint(0, 64).store_uint(0xDD, 8)
        for number in (1, paid, credit, 1_000_000, 0, 0):
            gas.store_uint(number, 64)
        rows = []
        for param, builder in ((8, protocol), (21, gas)):
            cell = builder.end_cell()
            rows.append(
                {
                    "index": param,
                    "cell_hash": cell.hash.hex(),
                    "boc": base64.b64encode(cell.to_boc()).decode(),
                }
            )
        return {"config_params": rows}

    def test_credit_and_paid_limits_are_read_from_authenticated_cells(self):
        for version, credit, paid in (
            (16, 32_000, 29_000),
            (17, 20_000, 29_000),
            (17, 32_000, 28_999),
        ):
            with self.subTest(version=version, credit=credit, paid=paid):
                with self.assertRaisesRegex(ValueError, "authenticated CP8 or CP21"):
                    validate_gas(self.config(version, credit, paid), 32_000, 29_000)
        for credit, paid in ((32_000, 29_000), (20_000, 24_000)):
            self.assertEqual(
                validate_gas(self.config(17, credit, paid), credit, paid),
                {"version": 17, "gas_credit": credit, "gas_limit": paid},
            )

    def test_replay_requires_raw_config_material_and_indexes_its_bytes(self):
        address = "0:" + "d7" * 32
        target = {
            "workchain": -1,
            "shard": "8000000000000000",
            "seqno": 20,
            "root_hash": "1" * 64,
            "file_hash": "2" * 64,
        }
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch)
            material = out / "wallet-material"
            material.mkdir()
            (material / "account.tl").write_bytes(b"public account proof")
            request = out / "wallet-request.json"
            request.write_text(
                json.dumps(
                    {
                        "mode": "historical",
                        "target": target,
                        "account": address,
                        "config_params": [8, 21],
                    }
                )
            )
            with self.assertRaisesRegex(ValueError, "lacks raw account or configuration material"):
                replay_proof(Path("verifier"), out, "wallet", address, config=True)
            config = material / "config.tl"
            config.write_bytes(b"public config proof")
            result = {
                **self.config(17, 32_000, 29_000),
                "status": "verified",
                "interface": "tos-proof-verify/1",
                "request_sha256": file_sha256(request),
                "target": target,
                "account": {"address": address},
            }
            (out / "wallet-result.json").write_text(json.dumps(result))
            with patch("quantum_self_pay_receipts.subprocess.run") as verify:
                verify.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(result))
                self.assertEqual(
                    replay_proof(Path("verifier"), out, "wallet", address, config=True), result
                )
                altered = {**result, "target": {**target, "seqno": 21}}
                verify.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(altered))
                with self.assertRaisesRegex(ValueError, "proof replay differs"):
                    replay_proof(Path("verifier"), out, "wallet", address, config=True)
            self.assertEqual(proof_index(out)["wallet-material/config.tl"], file_sha256(config))

    def test_transaction_requires_nonempty_boc_with_matching_hash(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "transaction.json"
            path.write_text("{}")
            with self.assertRaisesRegex(ValueError, "missing raw finalized payment transaction"):
                transaction_from_archive(path)
            cell = Builder().store_uint(12, 8).end_cell()
            transaction = {"hash": "0" * 64, "boc": cell.to_boc().hex()}
            path.write_text(json.dumps(transaction))
            with self.assertRaisesRegex(ValueError, "archived transaction hash differs"):
                transaction_from_archive(path)
            transaction["hash"] = cell.hash.hex()
            path.write_text(json.dumps(transaction))
            self.assertEqual(transaction_from_archive(path), cell)


class FixtureTests(unittest.TestCase):
    def test_provenance_reads_only_the_explicitly_trusted_checkout(self):
        with patch.dict(
            os.environ,
            {
                "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
            },
        ):
            refused = subprocess.run(
                ["git", "-c", "safe.directory=", "rev-parse", "HEAD"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("dubious ownership", refused.stderr)
            expected = subprocess.check_output(
                [
                    "git",
                    "-c",
                    f"safe.directory={ROOT}",
                    "show",
                    "--no-patch",
                    "--format=%H",
                    "HEAD",
                ],
                cwd=ROOT,
                text=True,
                timeout=10,
            ).strip()
            self.assertEqual(source_commit(), expected)
            # The helper must not leave a global trust exception behind.
            refused_again = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(refused_again.returncode, 0)
            self.assertIn("dubious ownership", refused_again.stderr)

    def setUp(self):
        self.code = Builder().store_uint(17, 8).end_cell()
        self.primary = bytes(index % 256 for index in range(1312))
        self.rescue = bytes(range(32))
        self.records = accounts(self.code, self.primary, self.rescue)
        spec = importlib.util.spec_from_file_location(
            "capture", Path(__file__).with_name("capture-quantum-self-pay.py")
        )
        self.capture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.capture)

    def test_three_distinct_birth_identities_preserve_public_authority(self):
        self.assertEqual(len({r["address"] for r in self.records.values()}), 3)
        for wallet_id, record in enumerate(self.records.values()):
            identity = one_cell(base64.b64decode(record["identity_boc"])).begin_parse()
            self.assertEqual(identity.load_uint(32), 0x51534931)
            address = identity.load_bytes(32)
            init = identity.load_ref()
            self.assertEqual(init.hash, address)
            self.assertEqual(record["address"], "0:" + address.hex())
            self.assertEqual(identity.remaining_bits, 0)
            self.assertEqual(identity.remaining_refs, 0)
            state_init = init.begin_parse()
            self.assertEqual(state_init.load_uint(5), 6)
            self.assertEqual(state_init.load_ref().hash, self.code.hash)
            data = state_init.load_ref().begin_parse()
            self.assertEqual(data.load_uint(8), 1)
            self.assertEqual(data.load_uint(32), 0)
            self.assertEqual(data.load_uint(32), wallet_id)
            self.assertEqual(data.load_uint(16 + 64 * 3), 0)
            authority = data.load_ref().begin_parse()
            self.assertEqual(authority.load_uint(8), 1)
            self.assertEqual(authority.load_int(32), GLOBAL_ID)
            self.assertEqual(authority.load_bytes(32), NAMESPACE)
            self.assertEqual(authority.load_uint(8), 1)
            cell = authority.load_ref()
            key = b""
            while True:
                part = cell.begin_parse()
                key += part.load_bytes(part.remaining_bits // 8)
                if part.remaining_refs == 0:
                    break
                self.assertEqual(part.remaining_refs, 1)
                cell = part.load_ref()
            self.assertEqual(key, self.primary)
            self.assertEqual(authority.load_bytes(32), self.rescue)
            self.assertEqual(authority.load_uint(8), 1)
            self.assertEqual(authority.remaining_bits, 0)
            self.assertEqual(authority.remaining_refs, 0)

    def test_invalid_key_lengths_refuse(self):
        for primary, rescue in [
            (b"", self.rescue),
            (self.primary[:-1], self.rescue),
            (self.primary, self.rescue[:-1]),
        ]:
            with self.assertRaisesRegex(ValueError, "public key lengths"):
                accounts(self.code, primary, rescue)
        with self.assertRaisesRegex(ValueError, "byte length"):
            byte_chain(b"")

    def prefunded_read(self, tag=0):
        record = self.records["prefunded"]
        account = (
            Builder()
            .store_bit(1)
            .store_address(record["address"])
            .store_uint(0, 6)
            .store_uint(0, 3)
            .store_uint(0, 32)
            .store_bit(0)
            .store_uint(0, 64)
            .store_coins(record["balance"])
            .store_bit(0)
            .store_uint(tag, 2)
            .end_cell()
        )
        return {
            "account": {
                "address": record["address"],
                "exists": True,
                "active": False,
                "balance": str(record["balance"]),
                "state_boc": base64.b64encode(account.to_boc()).decode(),
            }
        }

    def test_prefunded_state_must_be_uninitialized_and_bound(self):
        record = self.records["prefunded"]
        self.capture.validate_account(self.prefunded_read(), record, self.code.hash.hex())
        with self.assertRaisesRegex(ValueError, "expected uninitialized"):
            self.capture.validate_account(self.prefunded_read(tag=1), record, self.code.hash.hex())
        for field, bad in [
            ("address", self.records["absent"]["address"]),
            ("balance", "0"),
            ("active", True),
            ("exists", False),
        ]:
            value = self.prefunded_read()
            value["account"][field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.capture.validate_account(value, record, self.code.hash.hex())

    def test_cleanup_signals_surviving_group_after_leader_exit(self):
        process = Mock(pid=12345)
        process.poll.return_value = 7
        alive = True
        signals = []

        def killpg(pid, sig):
            nonlocal alive
            self.assertEqual(pid, process.pid)
            if not alive:
                raise ProcessLookupError
            if sig:
                signals.append(sig)
                alive = False

        with patch.object(self.capture.os, "killpg", side_effect=killpg):
            self.capture.stop_process_group(process, grace=0.01)
        self.assertEqual(signals, [signal.SIGINT])
        process.wait.assert_called_once_with(timeout=0.01)

    def test_readiness_requires_nonzero_basechain_shards(self):
        def response(*shards):
            return {"result": {"shards": list(shards)}}

        ready = {"workchain": 0, "seqno": 1}
        self.assertTrue(self.capture.basechain_ready(response(ready)))
        for value in (
            {},
            {"error": {"code": -32603}},
            response(),
            response({"workchain": -1, "seqno": 1}),
            response({"workchain": 0, "seqno": 0}),
            response(ready, {"workchain": 0, "seqno": 0}),
        ):
            with self.subTest(value=value):
                self.assertFalse(self.capture.basechain_ready(value))

    def test_cleanup_escalates_until_the_whole_group_exits(self):
        process = Mock(pid=12345)
        process.poll.return_value = 0  # Leader already exited; children ignore INT and TERM.
        alive = True
        signals = []

        def killpg(pid, sig):
            nonlocal alive
            self.assertEqual(pid, process.pid)
            if not alive:
                raise ProcessLookupError
            if sig:
                signals.append(sig)
                if sig == signal.SIGKILL:
                    alive = False

        with patch.object(self.capture.os, "killpg", side_effect=killpg):
            self.capture.stop_process_group(process, grace=0.01)
        self.assertEqual(signals, [signal.SIGINT, signal.SIGTERM, signal.SIGKILL])


if __name__ == "__main__":
    unittest.main()
