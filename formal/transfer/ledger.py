# Copyright (c) 2026, TOS Blockchain Teams
# SPDX-License-Identifier: LGPL-2.0-or-later
"""Runs transactions in the two nodes and reads what they did with money.

A `Client` turns a transaction context (test/conformance/schema/harness/txn-v1.schema.json) into
the transaction and the account the node itself produced. `Path` feeds a client its own accounts
and messages until nothing is in transit.
"""

import base64
import ctypes
import json
import re
import subprocess
from collections.abc import Callable
from pathlib import Path as File
from typing import Any

from pytosiq_core import Address, Builder, Cell
from pytosiq_core.boc import HashMap
from pytosiq_core.tlb.account import ShardAccount
from pytosiq_core.tlb.transaction import Transaction

Json = dict[str, Any]
# What a node says it did, as far as the rules take it as given or do not speak of it.
OBSERVED = ("rent", "compute", "phases", "sent_size", "bounce_size", "owed", "seqno")
SEED = "2a" * 32
# The C++ node on an external message it does not take in, for want of money or for its form: it does
# not say which. The rules show that the money is short in the case that uses this, and the Rust node
# names that reason. Any other error is a failure.
NOT_IMPORTED = r": -701 : .*rejected by account [0-9A-F]{64} before smart-contract execution\]$"
DAY = 86400
LT_STEP = 1_000_000


def load(boc: str) -> Cell:
    return Cell.one_from_boc(base64.b64decode(boc))


def dump(cell: Cell) -> str:
    return base64.b64encode(cell.to_boc()).decode()


def cell_hash(cell: Cell) -> str:
    return cell.hash.hex().upper()


class Emulator:
    """The C++ node through the C interface its conformance harness uses, checked against that
    harness: `conformance-ref-cli txn` must report the hashes of the same transaction."""

    name: str = "cpp"
    answer: str | None = None

    def __init__(self, library: str, reference_cli: str):
        self.lib: Any = ctypes.CDLL(library)
        self.lib.transaction_emulator_create.restype = ctypes.c_void_p
        self.lib.transaction_emulator_emulate_transaction.restype = ctypes.c_void_p
        self.cli: str = reference_cli

    def run(self, context: Json) -> Json:
        lib = self.lib
        lib.transaction_emulator_create.argtypes = [ctypes.c_char_p, ctypes.c_int]
        handle = ctypes.c_void_p(lib.transaction_emulator_create(context["config"].encode(), 0))
        if not handle:
            raise RuntimeError("the emulator refused the configuration")
        accepted = (
            lib.transaction_emulator_set_unixtime(handle, ctypes.c_uint32(context["now"]))
            and lib.transaction_emulator_set_lt(handle, ctypes.c_uint64(context["lt"]))
            and lib.transaction_emulator_set_rand_seed(handle, context["rand_seed"].encode())
            and lib.transaction_emulator_set_ignore_chksig(handle, ctypes.c_bool(False))
        )
        if not accepted:
            raise RuntimeError("the emulator refused the context")
        raw = ctypes.c_void_p(
            lib.transaction_emulator_emulate_transaction(
                handle, context["shard_account"].encode(), context["message"].encode()
            )
        )
        self.answer = ctypes.string_at(raw).decode()  # pyright: ignore[reportArgumentType]
        reply = json.loads(self.answer)
        lib.string_destroy(raw)
        lib.transaction_emulator_destroy(handle)
        if reply["success"]:
            result = {
                "outcome": "accepted",
                "transaction": reply["transaction"],
                "shard_account": reply["shard_account"],
            }
            shard = load(result["shard_account"])
            hashes = {
                "transaction_hash": cell_hash(load(result["transaction"])),
                "account_hash": cell_hash(shard.refs[0]),
                "shard_account_hash": cell_hash(shard),
            }
            result |= hashes
            expected: Json = {"outcome": "accepted"} | hashes
        elif reply.get("external_not_accepted"):
            result = {"outcome": "rejected", "vm_exit_code": reply["vm_exit_code"]}
            expected = result
        elif re.search(NOT_IMPORTED, reply["error"]):
            # The conformance harness has no word for this and calls it an error.
            result = {"outcome": "not_imported"}
            expected = {"outcome": "error"}
        else:
            raise RuntimeError(f"the emulator failed: {reply}")
        harness = subprocess.run(
            [self.cli, "txn"],
            input=json.dumps(context) + "\n",
            text=True,
            capture_output=True,
            check=True,
        )
        if json.loads(harness.stdout) != expected:
            raise RuntimeError(f"the conformance harness differs: {harness.stdout}")
        return result


class Executor:
    """The Rust node: `txn_execute` of its transaction executor."""

    name: str = "rust"
    answer: str | None = None

    def __init__(self, binary: str):
        self.binary: str = binary

    def run(self, context: Json) -> Json:
        done = subprocess.run(
            [self.binary],
            input=json.dumps(context) + "\n",
            text=True,
            capture_output=True,
            check=False,
        )
        self.answer = done.stdout
        if done.returncode != 0:
            raise RuntimeError(f"the executor stopped with {done.returncode}: {done.stderr}")
        return json.loads(self.answer)


Client = Emulator | Executor


def size_below_root(cell: Cell) -> tuple[int, int]:
    """Distinct cells and their bits below the root: what a message is charged for."""
    seen: dict[bytes, int] = {}

    def visit(c: Cell) -> None:
        for ref in c.refs:
            if ref.hash not in seen:
                seen[ref.hash] = len(ref.bits)
                visit(ref)

    visit(cell)
    return len(seen), sum(seen.values())


def prices(config: Cell, masterchain: bool) -> list[int]:
    """What the `prices` command of the Lean calculator takes for one chain."""
    params: Any = HashMap.parse(config.begin_parse(), 32)
    msg = params[24 if masterchain else 25].load_ref().begin_parse()
    assert msg.load_uint(8) == 0xEA
    lump, bit, cell = (msg.load_uint(64) for _ in range(3))
    msg.load_uint(32)
    first = msg.load_uint(16)
    gas = params[20 if masterchain else 21].load_ref().begin_parse()
    assert gas.load_uint(8) == 0xD1
    flat_limit, flat_price = gas.load_uint(64), gas.load_uint(64)
    assert gas.load_uint(8) == 0xDE
    gas_price = gas.load_uint(64)
    periods: Any = HashMap.parse(params[18].load_ref().begin_parse(), 32)
    assert list(periods) == [0], "one period of rent prices"
    rent = periods[0]
    assert rent.load_uint(8) == 0xCC
    rent.load_uint(32)
    base = (rent.load_uint(64), rent.load_uint(64))
    master = (rent.load_uint(64), rent.load_uint(64))
    return [
        lump,
        bit,
        cell,
        first,
        flat_limit,
        flat_price,
        gas_price,
        *(master if masterchain else base),
    ]


def balance_of(shard: str) -> int:
    account = ShardAccount.deserialize(load(shard).begin_parse()).account
    return account.storage.balance.tomis if account is not None else 0


def has_code(shard: str) -> bool:
    account = ShardAccount.deserialize(load(shard).begin_parse()).account
    return account is not None and account.storage.state.type_ == "account_active"


def account_of(shard: str) -> Any:
    return ShardAccount.deserialize(load(shard).begin_parse()).account


def code_hash(shard: str) -> str | None:
    account = ShardAccount.deserialize(load(shard).begin_parse()).account
    if account is None or account.storage.state.type_ != "account_active":
        return None
    code: Any = account.storage.state.state_init.code
    return code.hash.hex()


def global_version(config: Cell) -> int:
    params: Any = HashMap.parse(config.begin_parse(), 32)
    version = params[8].load_ref().begin_parse()
    assert version.load_uint(8) == 0xC4
    return version.load_uint(32)


def wallet_seqno(shard: str) -> int | None:
    """The sequence number the wallet keeps at the start of its data."""
    account = ShardAccount.deserialize(load(shard).begin_parse()).account
    if account is None or account.storage.state.type_ != "account_active":
        return None
    data: Any = account.storage.state.state_init.data
    return data.begin_parse().load_uint(32)


def rent_basis(shard: str, now: int) -> list[int]:
    """Cells, bits, seconds and earlier debt: the RENT of the Lean calculator."""
    account = ShardAccount.deserialize(load(shard).begin_parse()).account
    if account is None:
        return [0, 0, 0, 0]
    info = account.storage_stat
    return [info.used.cells, info.used.bits, now - info.last_paid, info.due_payment or 0]


def message(cell: Cell, names: dict[str, str]) -> Json:
    info = cell.begin_parse()
    assert info.load_bit() == 0, "an internal message"
    info.load_bit()
    bounce, bounced = info.load_bool(), info.load_bool()
    src, dst = info.load_address(), info.load_address()
    assert isinstance(src, Address) and isinstance(dst, Address)
    value = info.load_coins()
    assert info.load_maybe_ref() is None and info.load_coins() == 0
    return {
        "src": names[raw(src)],
        "dst": names[raw(dst)],
        "value": value,
        "fwd_fee": info.load_coins(),
        "bounce": bounce,
        "bounced": bounced,
    }


def raw(address: Address) -> str:
    return f"{address.wc}:{address.hash_part.hex()}"


def only_message(transaction: Cell) -> Cell:
    outs = transaction.refs[0].begin_parse()
    outs.load_maybe_ref()
    messages = outs.load_dict(15) or {}
    assert len(messages) == 1
    return next(iter(messages.values())).load_ref()


def record(result: Json, self_name: str, names: dict[str, str]) -> Json:
    """The same fields the Lean calculator prints, read from the transaction, and the observation
    it is given. A result that is neither a transaction nor a refusal with its reason is an error of
    the node or of its driver, and never evidence."""
    if result["outcome"] != "accepted":
        if result["outcome"] == "rejected" and isinstance(result.get("vm_exit_code"), int):
            reason = str(result["vm_exit_code"])
        elif result == {"outcome": "not_imported"}:
            reason = "import"
        else:
            raise RuntimeError(f"not a result: {result}")
        phases = f"refused {reason}"
        return {"outcome": "refused", "self": self_name, "compute": "refused", "phases": phases}
    cell = load(result["transaction"])
    tx = Transaction.deserialize(cell.begin_parse())
    ordinary: Any = tx.description
    storage, compute = ordinary.storage_ph, ordinary.compute_ph
    action, bounce = ordinary.action, ordinary.bounce
    ran = compute.type_ == "vm"
    gas_fee = compute.gas_fees if ran else 0
    rent_fee = storage.storage_fees_collected
    state = "skipped" if not ran else ("done" if compute.success else "failed")
    phases = f"{state} {compute.exit_code if ran else compute.reason.type_}"
    sent = "none"
    sent_size = bounce_size = None
    send_fee = 0
    if action is not None and action.tot_actions:
        if action.success:
            sent = "ignored" if action.skipped_actions else "sent"
            if sent == "sent":
                # The node counts the root cell, which is not charged for.
                total = action.tot_msg_size
                sent_size = [total.cells - 1, total.bits - len(only_message(cell).bits)]
        else:
            # 37: not enough for the message; 40: not even enough to look at its cells.
            assert action.result_code in (37, 40), f"action result {action.result_code}"
            sent = "no_funds"
        send_fee += action.total_action_fees or 0
    if action is not None:
        phases += f", action {action.result_code} {sent}"
    returned = "none"
    if bounce is not None:
        returned = {"ok": "sent", "nofunds": "no_funds"}[bounce.type_]
        if returned == "sent":
            send_fee += bounce.msg_fees
        bounce_size = [bounce.msg_size.cells, bounce.msg_size.bits]
        phases += f", bounce {returned}"
    if ordinary.aborted:
        phases += ", aborted"
    fees = tx.total_fees.tomis
    # The one fee a transaction does not list by itself is what an external message pays.
    import_fee = fees - rent_fee - gas_fee - send_fee
    outs = cell.refs[0].begin_parse()
    in_msg = outs.load_maybe_ref()
    out_dict = outs.load_dict(15)
    out = [v.load_ref() for v in out_dict.values()] if out_dict else []
    assert in_msg is not None and len(out) <= 1
    return {
        "outcome": "accepted",
        "self": self_name,
        "balance": balance_of(result["shard_account"]),
        "owed": storage.storage_fees_due or 0,
        "import_fee": import_fee,
        "rent_fee": rent_fee,
        "gas_fee": gas_fee,
        "send_fee": send_fee,
        "fees": fees,
        "action": sent,
        "bounce": returned,
        "out": message(out[0], names) if out else None,
        "compute": state if state == "skipped" else f"{state} {compute.gas_used}",
        "phases": phases,
        "sent_size": sent_size,
        "bounce_size": bounce_size,
        "in_hash": cell_hash(in_msg),
        "out_hash": cell_hash(out[0]) if out else None,
        "out_boc": dump(out[0]) if out else None,
    }


class History:
    """What a client is asked, written before it is asked, and its answer as it came. A node that
    takes the whole process down leaves the question that did it."""

    def __init__(self, file: File | None = None):
        self.file: File | None = file
        if file is not None:
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("")

    def add(self, line: Json) -> None:
        if self.file is not None:
            with self.file.open("a") as out:
                out.write(json.dumps(line) + "\n")


def run_path(
    client: Client,
    case: Json,
    config: str,
    check: Callable[[int, Json, Json], None],
    history: History,
) -> None:
    """Every transaction of a case, each on the client's own earlier output. `check` receives the
    step, the record and the raw result. `history` keeps the questions and the answers."""
    names = {address: name for name, address in case["addresses"].items()}
    shards: dict[str, str] = dict(case["accounts"])
    transit: list[tuple[str, str]] = [(case["external"], "sender")]
    fees = 0
    step = 0
    while transit:
        if step == 8:
            raise RuntimeError(f"{case['id']}: the transfer does not settle")
        sent, target = transit.pop(0)
        now = case["now"] + step * DAY
        context = {
            "config": config,
            "shard_account": shards[target],
            "message": sent,
            "now": now,
            "lt": case["lt"] + step * LT_STEP,
            "rand_seed": SEED,
        }
        history.add({"case": case["id"], "step": step, "context": context})
        client.answer = None
        try:
            result = client.run(context)
        finally:
            history.add({"case": case["id"], "step": step, "answer": client.answer})
        entry = record(result, target, names)
        entry["rent"] = rent_basis(shards[target], now)
        arrived = message(load(sent), names)["fwd_fee"] if step else 0
        if result["outcome"] == "accepted":
            if entry["in_hash"] != cell_hash(load(sent)):
                raise RuntimeError(f"{case['id']} step {step}: another message was consumed")
            shards[target] = result["shard_account"]
            fees += entry["fees"] + arrived
            if entry["out"]:
                transit.append((entry["out_boc"], entry["out"]["dst"]))
        entry["seqno"] = wallet_seqno(shards["sender"])
        waiting = [message(load(boc), names) for boc, _ in transit]
        entry["total"] = (
            sum(balance_of(s) for s in shards.values())
            + sum(m["value"] + m["fwd_fee"] for m in waiting)
            + fees
        )
        check(step, entry, result)
        step += 1


def empty_shard() -> str:
    none = Builder().store_uint(0, 1).end_cell()
    return dump(Builder().store_ref(none).store_uint(0, 320).end_cell())


def read(path: File) -> Json:
    return json.loads(path.read_text())
