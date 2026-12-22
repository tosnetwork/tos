#!/usr/bin/env python3
# Copyright (c) 2026, TOS Blockchain Teams
# SPDX-License-Identifier: LGPL-2.0-or-later
"""Writes cases.json: the frozen inputs of the transfer replay.

  make_cases.py --base FIXTURES --emulator LIB --reference-cli BIN

FIXTURES is the directory with the `local-network-variants` family of the Rust node: the
configuration (version 17) and the wallet code are those of the local network. Accounts are
deployed by the C++ node. For every step the file also keeps what the machine did (gas, account
size): replay.py requires both nodes to observe the same, and the Lean rules compute from it.
"""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import ledger  # pyright: ignore[reportImplicitRelativeImport]
from ledger import DAY, Emulator, Json, dump, load  # pyright: ignore[reportImplicitRelativeImport]
from nacl.signing import SigningKey
from pytosiq_core import Address, Builder, Cell
from pytosiq_core.tlb.account import ShardAccount

ONE = 1_000_000_000
NOW = 1_797_712_995
LT = 2_273_239_000_001
KEY = SigningKey(b"\x5a" * 32)
# THROW 9: a contract that refuses everything.
FAILING = Builder().store_uint(0xF209, 16).end_cell()

Outcome = tuple[str, bool]
# name, receiver, amount, bounce, mode
CASES: list[tuple[str, str, int, bool, int]] = [
    ("delivered", "wallet", ONE, True, 3),
    ("to-self", "self", ONE, True, 3),
    ("unfunded-ignored", "wallet", 1000 * ONE, True, 3),
    ("unfunded-aborted", "wallet", 1000 * ONE, True, 1),
    ("failed-and-bounced", "failing", ONE, True, 3),
    ("absent-and-bounced", "absent", ONE, True, 3),
    ("failed-and-kept", "failing", ONE, False, 3),
    ("absent-and-kept", "absent", ONE, False, 3),
    ("too-small-to-bounce", "failing", 1, True, 3),
    ("wrong-sequence-number", "wallet", ONE, True, 3),
]


def init(code: Cell, data: Cell) -> Cell:
    return Builder().store_uint(0b00110, 5).store_ref(code).store_ref(data).end_cell()


def wallet_data(seqno: int, key: bytes) -> Cell:
    return Builder().store_uint(seqno, 32).store_bytes(key).end_cell()


def internal(
    src: Address | None, dst: Address, value: int, bounce: bool, body: Cell, state: Cell | None
) -> Cell:
    b = Builder().store_uint(0b01, 2).store_bool(bounce).store_bool(False)
    b.store_address(src).store_address(dst).store_coins(value).store_bit_int(0)
    b.store_coins(0).store_coins(0).store_uint(0, 96)
    if state is None:
        b.store_bit_int(0)
    else:
        b.store_uint(0b11, 2).store_ref(state)
    return b.store_bit_int(1).store_ref(body).end_cell()


def signed(sender: Address, seqno: int, mode: int, out: Cell) -> Cell:
    order = Builder().store_uint(seqno, 32).store_uint(mode, 8).store_ref(out).end_cell()
    body = Builder().store_bytes(KEY.sign(order.hash).signature).store_cell(order).end_cell()
    b = Builder().store_uint(0b10, 2).store_address(None).store_address(sender).store_coins(0)
    return b.store_bit_int(0).store_bit_int(1).store_ref(body).end_cell()


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    for name in ("--base", "--emulator", "--reference-cli"):
        args.add_argument(name, required=True)
    given = args.parse_args()
    base = Path(given.base)
    blobs = json.loads((base / "local-network-variants.blobs.json").read_text())
    rows = map(json.loads, (base / "local-network-variants.jsonl").read_text().splitlines())
    context = next(
        r["context"] for r in rows if r["metadata"]["fixture_id"] == "own-wallet-send-ordinary"
    )
    config = blobs[context["config"]["blob"]]
    wallet = ShardAccount.deserialize(load(blobs[context["shard_account"]["blob"]]).begin_parse())
    assert wallet.account is not None
    code: Any = wallet.account.storage.state.state_init.code
    node = Emulator(given.emulator, given.reference_cli)
    comment = Builder().store_uint(0, 32).store_bytes(b"transfer").end_cell()

    def deploy(address: Address, state: Cell, value: int) -> str:
        faucet = Address((address.wc, b"\x77" * 32))
        sent = internal(faucet, address, value, False, Builder().end_cell(), state)
        result = node.run(
            {
                "config": config,
                "shard_account": ledger.empty_shard(),
                "message": dump(sent),
                "now": NOW,
                "lt": LT,
                "rand_seed": ledger.SEED,
            }
        )
        return result["shard_account"]

    cases: list[Json] = []
    for wc in (0, -1):
        for name, to, value, bounce, mode in CASES:
            sender_init = init(code, wallet_data(0, bytes(KEY.verify_key)))
            sender = Address((wc, sender_init.hash))
            accounts = {"sender": deploy(sender, sender_init, 50 * ONE)}
            addresses = {"sender": sender}
            if to != "self":
                receiver_init = {
                    "wallet": init(code, wallet_data(0, b"\x11" * 32)),
                    "failing": init(FAILING, Builder().end_cell()),
                    "absent": init(code, wallet_data(0, b"\x22" * 32)),
                }[to]
                receiver = Address((wc, receiver_init.hash))
                addresses["receiver"] = receiver
                absent = to == "absent"
                accounts["receiver"] = (
                    ledger.empty_shard() if absent else deploy(receiver, receiver_init, 5 * ONE)
                )
            target = addresses.get("receiver", sender)
            seqno = 7 if name == "wrong-sequence-number" else 0
            external = signed(
                sender, seqno, mode, internal(None, target, value, bounce, comment, None)
            )
            case: Json = {
                "id": f"{name}/{'masterchain' if wc else 'basechain'}",
                "now": NOW + DAY,
                "lt": LT + ledger.LT_STEP,
                "addresses": {k: ledger.raw(a) for k, a in addresses.items()},
                "accounts": accounts,
                "external": dump(external),
                "send": {
                    "to": "receiver" if to != "self" else "sender",
                    "value": value,
                    "bounce": bounce,
                    "mode": mode,
                    "size": list(
                        ledger.size_below_root(internal(None, target, value, bounce, comment, None))
                    ),
                },
                "observed": [],
            }
            ledger.run_path(
                node,
                case,
                config,
                lambda _step, entry, _raw, case=case: case["observed"].append(
                    {"rent": entry["rent"], "compute": entry["compute"]}
                ),
            )
            cases.append(case)
    document = {
        "global_version": 17,
        "wallet_code_hash": code.hash.hex(),
        "config_sha256": hashlib.sha256(load(config).to_boc()).hexdigest(),
        "config": config,
        "cases": cases,
    }
    target_file = Path(__file__).with_name("cases.json")
    target_file.write_text(json.dumps(document, indent=1) + "\n")
    print(f"{len(cases)} cases")


if __name__ == "__main__":
    main()
