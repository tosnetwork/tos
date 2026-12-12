#!/usr/bin/env python3
"""Run the isolated recipient chain for packaged Apple wallet signatures."""

import argparse
import asyncio
import json
import re
import runpy
import time
from pathlib import Path

from contract.pq_auth import transfer_message
from pytosiq_core import Address, Cell, MessageAny, WalletMessage
from quantum_macos_payment_packets import (
    digest,
    fresh,
    github_binding,
    make_packet,
    read_packet,
    relayable,
    require,
    write_json,
)
from quantum_self_pay_receipts import (
    V3_CODE,
    check_committed_payment,
    payment_message,
    validate_gas,
)
from tosapi.toslib_api import Internal_transactionId
from tostester.install import Install
from tostester.network import Network, StartOptions
from tostester.pq_initial_validator import make_deterministic_pq_initial_validator

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(Path(__file__).with_name("quantum-self-pay-cli-e2e.py")))
SIGNING = runpy.run_path(str(Path(__file__).with_name("quantum-macos-payment-signer.py")))
AMOUNT = SIGNING["AMOUNT"]
CREDIT = SIGNING["CREDIT"]


async def wait_directory(path, timeout):
    async with asyncio.timeout(timeout):
        while not path.is_dir():
            await asyncio.sleep(0.2)


def primary_nonce(account):
    state = FIXTURE["account_state"](account)
    if state.type_ == "account_uninit":
        return 0
    require(
        state.type_ == "account_active" and account["code_hash"] == V3_CODE,
        "proof did not authenticate an active V3 wallet",
    )
    data = state.state_init.data.begin_parse()
    require(data.load_uint(8) == 3, "unexpected wallet state version")
    data.load_uint(32)
    data.load_uint(32)
    require(
        data.load_uint(16) == 0 and data.load_uint(64) == 0, "wallet changed authority or key epoch"
    )
    return data.load_uint(64)


async def capture_tip(verifier, anchor, lite, staging, wallet, number):
    account = wallet.to_str(is_user_friendly=False)
    request = staging / "request.json"
    write_json(
        request,
        {
            "mode": "live",
            "max_age_seconds": 60,
            "account": account,
            "config_params": SIGNING["CONFIG"],
        },
    )
    found = await FIXTURE["successful"](
        verifier,
        "verify",
        "--anchor",
        anchor,
        "--liteserver",
        lite,
        "--request",
        request,
        "--state",
        staging / "linux-live-state.json",
        "--save-material",
        staging / "material",
        "--timeout-seconds",
        "40",
    )
    proof = json.loads(found)
    require(
        proof["status"] == "verified" and proof["account"]["address"] == account,
        "native verifier did not authenticate the funded wallet",
    )
    require(
        [row["index"] for row in proof["config_params"]] == SIGNING["CONFIG"],
        "missing authenticated configuration",
    )
    policy = validate_gas(
        {"config_params": [row for row in proof["config_params"] if row["index"] in {8, 21}]},
        CREDIT,
        29_000,
    )
    require(primary_nonce(proof["account"]) == number - 1, "unexpected proven PRIMARY nonce")
    require(
        proof["account"]["active"] == (number > 1) and int(proof["account"]["balance"]) > AMOUNT,
        "wallet state or balance differs from the payment phase",
    )
    (staging / "anchor.json").write_bytes(anchor.read_bytes())
    (staging / "result.json").write_text(found)
    fresh(proof["target"]["gen_utime"], int(time.time()), 10)
    return proof, policy


def signed_payment(path, wallet, number, namespace, checkpoint, now):
    root = payment_message(path, wallet, number, 1, SIGNING["GLOBAL_ID"], namespace)
    message = MessageAny.deserialize(root.begin_parse())
    request = message.body.begin_parse().load_ref().begin_parse()
    request.load_uint(32)
    request.load_int(32)
    request.load_bytes(32)
    request.load_address()
    request.load_bytes(32)
    request.load_uint(8)
    epoch, nonce, expiry = request.load_uint(64), request.load_uint(64), request.load_uint(32)
    require(epoch == 0 and nonce == number - 1, "signed PRIMARY epoch or nonce differs")
    relayable(checkpoint["gen_utime"], expiry, now)
    return root, nonce, expiry


async def payment_round(run, client, wallet, number, exchange, verifier, anchor, lite, identity):
    prefix = f"tip-proof-{number}"
    staging = exchange / f"{prefix}-staging"
    staging.mkdir()
    preflight, policy = await capture_tip(verifier, anchor, lite, staging, wallet, number)
    identity_digest = digest(identity / "packet.json")
    make_packet(staging, run, prefix, {"identity": identity_digest})
    tip = exchange / prefix
    staging.rename(tip)
    target = preflight["target"]
    receiver = Address(SIGNING["recipient"](number))

    signed = exchange / f"apple-payment-{number}"
    await wait_directory(signed, 85)
    packet = read_packet(signed, run, f"apple-payment-{number}")["claims"]
    require(
        packet["identity"] == identity_digest
        and packet["tip"] == digest(tip / "packet.json")
        and packet["tools"] == read_packet(identity, run, "apple-identity")["claims"]["tools"],
        "Apple signature is from another identity, proof or archive",
    )
    apple_state = json.loads((signed / "apple-live-state.json").read_bytes())
    linux_state = json.loads((tip / "linux-live-state.json").read_bytes())
    require(apple_state == linux_state, "Apple and Ubuntu authenticated different live state")
    fresh(target["gen_utime"], packet["started_utc"], 40)
    require(
        packet["started_utc"] <= packet["completed_utc"] < target["gen_utime"] + 120,
        "Apple signed outside the authenticated window",
    )
    boc = signed / "payment.boc"
    before = int(time.time())
    root, nonce, expiry = signed_payment(
        boc, wallet, number, SIGNING["namespace"](run), target, before
    )
    require(root.hash.hex() == packet["cell_hash"], "Apple signed cell hash differs")
    await client.raw_send_message(boc.read_bytes())

    out = exchange / "finality"
    label = f"payment-{number}"
    head = await FIXTURE["wait_for_balance"](client, receiver, AMOUNT)
    proven_wallet, proven_receiver = await asyncio.gather(
        FIXTURE["account_at"](
            verifier, anchor, lite, out, label + "-wallet", wallet, head, prove_config=True
        ),
        FIXTURE["account_at"](verifier, anchor, lite, out, label + "-recipient", receiver, head),
    )
    require(proven_receiver["balance"] == str(AMOUNT), "recipient proof did not show payment")
    final_proof = json.loads((out / f"{label}-wallet-result.json").read_bytes())
    require(validate_gas(final_proof, CREDIT, 29_000) == policy, "finality gas profile differs")
    require(primary_nonce(proven_wallet) == nonce + 1, "wallet proof shows wrong successor nonce")
    cursor = Internal_transactionId(
        proven_wallet["last_trans_lt"], bytes.fromhex(proven_wallet["last_trans_hash"])
    )
    result = await client.raw_get_transactions(wallet, cursor)
    tx = next(row for row in result.transactions if row.transaction_id == cursor)
    check_committed_payment(Cell.one_from_boc(tx.data), cursor.hash, root.hash, receiver)
    write_json(out / f"{label}-transaction.json", {"hash": cursor.hash.hex(), "boc": tx.data.hex()})
    write_json(
        out / f"{label}-result.json",
        {
            "status": "finalized",
            "apple_packet_sha256": digest(signed / "packet.json"),
            "preflight_packet_sha256": digest(tip / "packet.json"),
            "boc_sha256": digest(boc),
            "message_hash": root.hash.hex(),
            "recipient": receiver.to_str(is_user_friendly=False),
            "amount_nanotos": AMOUNT,
            "preflight_checkpoint": target,
            "finality_checkpoint": final_proof["target"],
            "policy": policy,
            "nonce": nonce,
            "result_nonce": nonce + 1,
            "deadline_utc": expiry,
            "relayed_utc": before,
        },
    )


async def exercise(build, verifier, exchange, private, count):
    run = github_binding()
    identity = exchange / "apple-identity"
    claims = read_packet(identity, run, "apple-identity")["claims"]
    require(
        re.fullmatch(r"[a-f0-9]{64}", claims["archive"])
        and set(claims["tools"]) == {"tosctl", "tos-proof-verify"}
        and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in claims["tools"].values()),
        "Apple identity packet lacks packaged execution identities",
    )
    public = json.loads((identity / "identity.json").read_bytes())
    SIGNING["validate_identity"](public, run)
    wallet = Address(public["address"])
    require(wallet.wc == 0, "Apple wallet is outside basechain")
    anchor, lite = private / "anchor.json", private / "lite.json"
    out = exchange / "finality"
    out.mkdir()
    async with Network(Install(build, ROOT), private / "network", base_port=39240) as network:
        network.config.global_version = 17
        network.config.global_id = SIGNING["GLOBAL_ID"]
        network.config.auth_network_tag = bytes.fromhex(SIGNING["namespace"](run))
        network.config.deployment_fee_schedule = True
        network.config.quantum_v17_cli_credit = True
        dht = network.create_dht_node()
        node = network.create_full_node()
        make_deterministic_pq_initial_validator(node, 0)
        node.announce_to(dht)
        await dht.run()
        await node.run(StartOptions(threads=2))
        await asyncio.wait_for(network.wait_mc_block(4), 90)
        await asyncio.wait_for(network.wait_block(0, -(1 << 63), 1), 60)
        lite.write_text(node.liteserver_config.to_json())
        anchor.write_text(
            await FIXTURE["successful"](
                verifier,
                "anchor",
                "--zerostate",
                network.zerostate.masterchain.file,
            )
        )
        client = await node.toslib_client()
        faucet = network.zerostate.main_wallet(client)
        await faucet.send(
            WalletMessage(
                send_mode=3,
                message=transfer_message(faucet.address, wallet, 5 * AMOUNT),
            )
        )
        funded = await FIXTURE["wait_for_balance"](client, wallet, 5 * AMOUNT)
        before = await FIXTURE["account_at"](verifier, anchor, lite, out, "funded", wallet, funded)
        require(
            not before["active"] and before["balance"] == str(5 * AMOUNT), "faucet proof differs"
        )
        for number in range(1, count + 1):
            await payment_round(
                run, client, wallet, number, exchange, verifier, anchor, lite, identity
            )
    make_packet(
        out,
        run,
        "finality",
        {
            "identity": digest(identity / "packet.json"),
            "payment_count": count,
            "verifier_sha256": digest(verifier),
        },
    )
    (exchange / "complete").touch(exist_ok=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "verifier", "exchange", "private"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--count", type=int, choices=(1, 2), default=2)
    args = parser.parse_args()
    args.private.mkdir(mode=0o700)
    asyncio.run(exercise(args.build, args.verifier, args.exchange, args.private, args.count))


if __name__ == "__main__":
    main()
