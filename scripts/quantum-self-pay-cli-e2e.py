#!/usr/bin/env python3
"""Prove tosctl enrollment, restoration and payments on a disposable chain."""

import argparse
import asyncio
import base64
import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from contract.pq_auth import transfer_message
from pytosiq_core import Account, Address, Cell, MessageAny, Transaction, WalletMessage
from pytosiq_core.tlb.config import ConfigParam21
from tosapi.toslib_api import Internal_transactionId
from tostester.install import Install
from tostester.network import Network, StartOptions
from tostester.pq_initial_validator import make_deterministic_pq_initial_validator

ROOT = Path(__file__).resolve().parents[1]
TOS = 10**9


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


async def run(*command, env=None, timeout=50):
    return await asyncio.to_thread(
        subprocess.run, command, env=env, timeout=timeout, capture_output=True, text=True
    )


async def successful(*command, env=None):
    result = await run(*command, env=env)
    if result.returncode != 0:
        raise RuntimeError(f"{command[0]} exited {result.returncode}: {result.stderr[-3000:]}")
    return result.stdout


async def account_at(verifier, anchor, lite, out, label, address, head):
    request = out / f"{label}-request.json"
    target = {
        "workchain": -1,
        "shard": "8000000000000000",
        "seqno": head.seqno,
        "root_hash": head.root_hash.hex(),
        "file_hash": head.file_hash.hex(),
    }
    raw_address = address.to_str(is_user_friendly=False)
    write_json(request, {"mode": "historical", "target": target, "account": raw_address})
    result = await run(
        verifier,
        "verify",
        "--anchor",
        anchor,
        "--liteserver",
        lite,
        "--request",
        request,
        "--save-material",
        out / f"{label}-material",
        "--timeout-seconds",
        "40",
    )
    (out / f"{label}-result.json").write_text(result.stdout)
    (out / f"{label}-verifier.log").write_text(result.stderr)
    assert result.returncode == 0, (label, result.stdout, result.stderr)
    proof = json.loads(result.stdout)
    assert proof["status"] == "verified", label
    assert all(proof["target"][key] == value for key, value in target.items()), label
    assert proof["account"]["address"] == raw_address, label
    return proof["account"]


async def wait_for_balance(client, address, balance):
    async with asyncio.timeout(60):
        while True:
            state = await client.raw_get_account_state(address)
            if state.balance == balance:
                break
            await asyncio.sleep(0.5)
        observed = state.block_id
        assert observed is not None and observed.workchain == -1
        # Mode 1 describes applied shard state, which can lag the advertised
        # masterchain head used by the account query. Keep its exact checkpoint.
        while True:
            applied = (await client.get_masterchain_info_ext(mode=1)).last
            if applied is not None and applied.seqno >= observed.seqno:
                assert applied.seqno != observed.seqno or applied == observed
                return observed
            await asyncio.sleep(0.5)


def account_state(proof):
    cell = Cell.one_from_boc(base64.b64decode(proof["state_boc"], validate=True))
    account = Account.deserialize(cell.begin_parse())
    assert account is not None
    return account.storage.state


def check_committed_payment(transaction, receipt_hash, message_hash, recipient):
    assert transaction.hash == receipt_hash, "account proof did not authenticate transaction"
    message = transaction.begin_parse().load_ref().begin_parse().load_maybe_ref()
    assert message is not None and message.hash == message_hash, "different input was committed"
    parsed = Transaction.deserialize(transaction.begin_parse())
    assert not parsed.description.aborted and len(parsed.out_msgs) == 1
    outgoing = parsed.out_msgs[0].info
    assert outgoing.dest == recipient and outgoing.value.tomis == TOS


async def exercise(build, tosctl, verifier, out, private, algorithm, rescue_at_default_credit):
    parameter_set = algorithm.removeprefix("mldsa")
    version = 16 if parameter_set == "44" else 17
    credit = 32_000 if version == 17 and not rescue_at_default_credit else 20_000
    global_id = -5274100 - int(parameter_set)
    namespace = bytes.fromhex(parameter_set * 32)
    rpc = "127.0.0.1:38547"
    config = private / "tosctl.json"
    await successful(tosctl, "config", "generate", "-o", config)
    settings = json.loads(config.read_text())
    settings["chain_rpc"] = {"urls": [f"http://{rpc}/jsonRPC"]}
    write_json(config, settings)
    create_env = {
        **os.environ,
        "VAULT_URL": f"file://{private}/create-vault?master_key={secrets.token_hex(32)}",
    }
    restored_env = {
        **os.environ,
        "VAULT_URL": f"file://{private}/restored-vault?master_key={secrets.token_hex(32)}",
    }
    identity, words = out / "identity.json", private / "backup"
    await successful(
        tosctl,
        "wallet",
        "create",
        "--name",
        "isolated-quantum",
        "--type",
        "quantum",
        "--algorithm",
        algorithm,
        "--quantum-global-id",
        str(global_id),
        "--quantum-namespace",
        namespace.hex(),
        "--quantum-identity",
        identity,
        "--mnemonic-backup-file",
        words,
        "-c",
        config,
        env=create_env,
    )
    assert words.stat().st_mode & 0o777 == 0o600
    wallet = Address(json.loads(identity.read_text())["address"])
    assert wallet.wc == 0

    anchor, lite = out / "anchor.json", out / "lite.json"
    proof_config, pin_file = out / "proof-config.json", out / "network-pin.json"
    async with Network(Install(build, ROOT), out / "network", base_port=39240) as network:
        network.config.global_version = version
        network.config.global_id = global_id
        network.config.auth_network_tag = namespace
        network.config.deployment_fee_schedule = True
        network.config.quantum_v17_cli_credit = credit == 32_000
        dht = network.create_dht_node()
        node = network.create_full_node()
        make_deterministic_pq_initial_validator(node, 0)
        node.announce_to(dht)
        await dht.run()
        await node.run(StartOptions(threads=2, args=["--json-rpc-address", rpc]))
        await asyncio.wait_for(network.wait_mc_block(4), 90)
        await asyncio.wait_for(network.wait_block(0, -(1 << 63), 1), 60)

        lite.write_text(node.liteserver_config.to_json())
        anchor.write_text(
            await successful(verifier, "anchor", "--zerostate", network.zerostate.masterchain.file)
        )
        genesis = json.loads(anchor.read_text())
        pin = {
            "network_id": "tos:isolated-self-pay-cli",
            "global_id": global_id,
            "zero_state_root_hash": f"sha256:{genesis['root_hash']}",
            "zero_state_file_hash": f"sha256:{genesis['file_hash']}",
            "workchain_id": 0,
        }
        write_json(pin_file, pin)
        write_json(
            proof_config,
            {
                "executable": str(verifier),
                "anchor_file": str(anchor),
                "liteserver_config": str(lite),
                "live_state_file": str(out / "live-state.json"),
                "live_max_age_seconds": 60,
                "timeout_seconds": 40,
            },
        )
        client = await node.toslib_client()
        live_gas = ConfigParam21.deserialize((await client.get_config_param(21)).begin_parse())
        assert live_gas.other.gas_credit == credit
        write_json(
            out / "payment-profile.json",
            {"algorithm": algorithm, "version": version, "gas_credit": credit},
        )
        faucet = network.zerostate.main_wallet(client)
        await faucet.send(
            WalletMessage(send_mode=3, message=transfer_message(faucet.address, wallet, 5 * TOS))
        )
        funded = await wait_for_balance(client, wallet, 5 * TOS)
        before = await account_at(verifier, anchor, lite, out, "funded", wallet, funded)
        assert before["balance"] == str(5 * TOS) and account_state(before).type_ == "account_uninit"

        if algorithm == "mldsa65" and rescue_at_default_credit:
            primary_boc = out / "insufficient-primary-credit.boc"
            primary = await run(
                tosctl,
                "wallet",
                "self-pay-send",
                "--quantum-identity",
                identity,
                "--proof-config",
                proof_config,
                "--recipient",
                "0:" + "d6" * 32,
                "--amount-nanotos",
                str(TOS),
                "--output",
                primary_boc,
                "-c",
                config,
                env=create_env,
            )
            assert primary.returncode != 0 and "gas credit" in primary.stderr, primary.stderr
            assert not primary_boc.exists()
            write_json(
                out / "primary-credit-refusal.json",
                {"algorithm": algorithm, "gas_credit": credit, "signed_output_created": False},
            )

        low_balance_boc = out / "insufficient-fees.boc"
        low_balance = await run(
            tosctl,
            "wallet",
            "self-pay-send",
            "--quantum-identity",
            identity,
            "--proof-config",
            proof_config,
            "--recipient",
            "0:" + "d6" * 32,
            "--amount-nanotos",
            str(5 * TOS - 1),
            "--output",
            low_balance_boc,
            *(("--rescue",) if rescue_at_default_credit else ()),
            "-c",
            config,
            env=create_env,
        )
        assert low_balance.returncode != 0 and "for payment and fees" in low_balance.stderr, (
            low_balance.returncode,
            low_balance.stderr,
        )
        assert not low_balance_boc.exists()
        code_hash = None
        payments = (
            (create_env, restored_env, restored_env)
            if version == 17 and not rescue_at_default_credit
            else (create_env, restored_env)
        )
        for number, env in enumerate(payments, start=1):
            if number == 2:
                await successful(
                    tosctl,
                    "wallet",
                    "self-pay-restore",
                    "--quantum-identity",
                    identity,
                    "--mnemonic-backup-file",
                    words,
                    "-c",
                    config,
                    env=env,
                )
            recipient = Address("0:" + f"{0xD6 + number:02x}" * 32)
            label = f"payment-{number}"
            payment = out / f"{label}.boc"
            stdout = await successful(
                tosctl,
                "wallet",
                "self-pay-send",
                "--quantum-identity",
                identity,
                "--proof-config",
                proof_config,
                "--recipient",
                recipient.to_str(is_user_friendly=False),
                "--amount-nanotos",
                str(TOS),
                "--output",
                payment,
                *(("--rescue",) if rescue_at_default_credit or number == 3 else ()),
                "--broadcast",
                "--network-pin",
                pin_file,
                "-c",
                config,
                env=env,
            )
            root = Cell.one_from_boc(payment.read_bytes())
            message = MessageAny.deserialize(root.begin_parse())
            assert message.info.dest == wallet and (message.init is not None) == (number == 1)
            if message.init is not None:
                assert message.init.serialize().hash == wallet.hash_part
                code_hash = message.init.code.hash.hex()
            assert f"message_hash {root.hash.hex()}" in stdout.splitlines()
            receipt = json.loads(stdout.splitlines()[-1])
            assert receipt["status"] == "accepted"
            assert receipt["cell_hash"] == f"tvm-cell-sha256:{root.hash.hex()}"
            assert receipt["network_domain"] == pin
            write_json(out / f"{label}-receipt.json", receipt)

            head = await wait_for_balance(client, recipient, TOS)
            proven_wallet, proven_recipient = await asyncio.gather(
                account_at(verifier, anchor, lite, out, f"{label}-wallet", wallet, head),
                account_at(verifier, anchor, lite, out, f"{label}-recipient", recipient, head),
            )
            assert proven_recipient["balance"] == str(TOS)
            assert proven_wallet["active"] and proven_wallet["code_hash"] == code_hash
            cursor = Internal_transactionId(
                proven_wallet["last_trans_lt"], bytes.fromhex(proven_wallet["last_trans_hash"])
            )
            history = await client.raw_get_transactions(wallet, cursor)
            tx = next(item for item in history.transactions if item.transaction_id == cursor)
            check_committed_payment(Cell.one_from_boc(tx.data), cursor.hash, root.hash, recipient)
            write_json(
                out / f"{label}-transaction.json", {"hash": cursor.hash.hex(), "boc": tx.data.hex()}
            )
            print(f"{label} verified at masterchain height {head.seqno}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--tosctl", type=Path, required=True)
    parser.add_argument("--proof-verifier", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--algorithm", choices=("mldsa44", "mldsa65", "mldsa87"), default="mldsa44")
    parser.add_argument(
        "--rescue-at-default-credit",
        action="store_true",
        help="Pay with the v2 or v3 rescue key at CP21 credit 20,000",
    )
    args = parser.parse_args()
    verifier = args.proof_verifier or args.build_dir / "lite-client/proof-verify/tos-proof-verify"
    if args.rescue_at_default_credit and args.algorithm == "mldsa44":
        parser.error("--rescue-at-default-credit requires --algorithm mldsa65 or mldsa87")
    out = args.out.resolve()
    out.mkdir()
    with tempfile.TemporaryDirectory(prefix="tos-self-pay-cli-") as private:
        asyncio.run(
            exercise(
                args.build_dir.resolve(),
                args.tosctl.resolve(),
                verifier.resolve(),
                out,
                Path(private),
                args.algorithm,
                args.rescue_at_default_credit,
            )
        )


if __name__ == "__main__":
    main()
