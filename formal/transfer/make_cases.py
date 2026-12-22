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
import json
from pathlib import Path
from typing import Any

import ledger  # pyright: ignore[reportImplicitRelativeImport]
from ledger import DAY, Emulator, Json, dump, load  # pyright: ignore[reportImplicitRelativeImport]
from nacl.signing import SigningKey
from paths import (  # pyright: ignore[reportImplicitRelativeImport]
    CHAINS,
    FAILING,
    ONE,
    PATHS,
    POOR,
    VERSION,
    check_document,
)
from pytosiq_core import Address, Builder, Cell
from pytosiq_core.tlb.account import ShardAccount

NOW = 1_797_712_995
LT = 2_273_239_000_001
KEY = SigningKey(b"\x5a" * 32)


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

    def deploy(kind: str, wc: int, key: bytes) -> tuple[Address, str]:
        """An account of a kind, made by the C++ node, and its address."""
        data = wallet_data(0, key)
        failing = kind in ("failing", "poor") and key != bytes(KEY.verify_key)
        state = init(FAILING, Builder().end_cell()) if failing else init(code, data)
        address = Address((wc, state.hash))
        if kind == "absent":
            return address, ledger.empty_shard()
        flat_price = ledger.prices(load(config), wc != 0)[5]
        value = flat_price + POOR if kind == "poor" else 50 * ONE
        faucet = Address((wc, b"\x77" * 32))
        carried = None if kind == "funded" else state
        sent = internal(faucet, address, value, False, Builder().end_cell(), carried)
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
        if ledger.has_code(result["shard_account"]) != (kind != "funded"):
            raise RuntimeError(f"{kind}: the account is not what was asked for")
        return address, result["shard_account"]

    cases: list[Json] = []
    for name, transfer in PATHS.items():
        for chain in transfer.chains:
            from_chain, to_chain = CHAINS[chain]
            sender, shard = deploy(transfer.sender, from_chain, bytes(KEY.verify_key))
            addresses, accounts = {"sender": sender}, {"sender": shard}
            target = sender
            if transfer.receiver != "self":
                target, shard = deploy(transfer.receiver, to_chain, b"\x11" * 32)
                addresses["receiver"], accounts["receiver"] = target, shard
            body = comment
            for i in range(transfer.more_cells):
                body = Builder().store_uint(i, 32).store_bytes(b"more").store_ref(body).end_cell()
            out = internal(None, target, transfer.value, transfer.bounce, body, None)
            case: Json = {
                "id": f"{name}/{chain}",
                "now": NOW + DAY,
                "lt": LT + ledger.LT_STEP,
                "addresses": {k: ledger.raw(a) for k, a in addresses.items()},
                "accounts": accounts,
                "external": dump(signed(sender, transfer.seqno, transfer.mode, out)),
                "send": {
                    "to": "sender" if transfer.receiver == "self" else "receiver",
                    "value": transfer.value,
                    "bounce": transfer.bounce,
                    "mode": transfer.mode,
                    "size": list(ledger.size_below_root(out)),
                },
                "observed": [],
            }

            def observe(_step: int, entry: Json, _raw: Json, case: Json = case) -> None:
                case["observed"].append({field: entry.get(field) for field in ledger.OBSERVED})

            ledger.run_path(node, case, config, observe, ledger.History())
            cases.append(case)
    document = {
        "global_version": VERSION,
        "wallet_code_hash": code.hash.hex(),
        "config_hash": load(config).hash.hex(),
        "config": config,
        "cases": cases,
    }
    check_document(document)
    target_file = Path(__file__).with_name("cases.json")
    target_file.write_text(json.dumps(document, indent=1) + "\n")
    print(f"{len(cases)} cases")


if __name__ == "__main__":
    main()
