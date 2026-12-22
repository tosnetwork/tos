# Copyright (c) 2026, TOS Blockchain Teams
# SPDX-License-Identifier: LGPL-2.0-or-later
"""The transfers that are replayed: what each one asks for and what the protocol prescribes for it.

`make_cases.py` builds the cases from this table. `check_case` reads the signed message and the
accounts of a case back and requires them to be the ones named here, so no case can stand for
another, whoever wrote the file.
"""

from typing import Any, NamedTuple

import ledger  # pyright: ignore[reportImplicitRelativeImport]
from ledger import Json, load  # pyright: ignore[reportImplicitRelativeImport]
from pytosiq_core import Address, Builder

ONE = 1_000_000_000
VERSION = 17
# The configuration and the wallet code of the local network. Its two chains have different prices,
# without which the cases between them would not show whose prices are taken.
CONFIG = "d716f7a70cbedd9cc5cb88ea2fa3ff32d0a4fe627d75e7d406e06b24a50b7c94"
WALLET = "babebe93ee699d0f43a5719e5cb5bb379151d7e8bccdca654838a83cabed01ca"
# DROP SDEMPTY 9 THROWIFNOT: takes a message without a body and refuses every other one, so it can
# be deployed and then fails.
FAILING = Builder().store_uint(0x30C701F289, 40).end_cell()
# Deployed with this much above the gas of the deployment, an account cannot pay a day of rent.
POOR = 20
# The workchains of the sender and of the receiver.
CHAINS = {
    "basechain": (0, 0),
    "masterchain": (-1, -1),
    "base-to-master": (0, -1),
    "master-to-base": (-1, 0),
}
ONE_CHAIN = ("basechain", "masterchain")
SENT = "done 0, action 0 sent"
TAKEN = "done 0, action 0 none"


class Transfer(NamedTuple):
    """`phases` is what each transaction of the path does, `seqno_after` the sequence number the
    wallet ends with, `owes` whether rent stays unpaid."""

    phases: tuple[str, ...]
    receiver: str = "wallet"
    value: int = ONE
    bounce: bool = True
    mode: int = 3
    sender: str = "wallet"
    seqno: int = 0
    more_cells: int = 0
    seqno_after: int | None = 1
    owes: bool = False
    chains: tuple[str, ...] = ONE_CHAIN


NO_FUNDS = ("done 0, action 37 no_funds, aborted",)
NOT_EVEN_THE_FINE = ("done 0, action 40 no_funds, aborted",)
IGNORED = ("done 0, action 0 ignored",)
RETURNED = (SENT, "failed 9, bounce sent, aborted", TAKEN)

PATHS = {
    "delivered": Transfer((SENT, TAKEN), chains=tuple(CHAINS)),
    "to-self": Transfer((SENT, TAKEN), receiver="self"),
    "unfunded-ignored": Transfer(IGNORED, value=1000 * ONE),
    "unfunded-aborted": Transfer(NO_FUNDS, value=1000 * ONE, mode=1, seqno_after=0),
    "failed-and-bounced": Transfer(RETURNED, receiver="failing", chains=tuple(CHAINS)),
    "absent-and-bounced": Transfer(
        (SENT, "skipped no_state, bounce sent, aborted", TAKEN), receiver="absent"
    ),
    "failed-and-kept": Transfer((SENT, "failed 9, aborted"), receiver="failing", bounce=False),
    "absent-and-kept": Transfer(
        (SENT, "skipped no_state, aborted"), receiver="absent", bounce=False
    ),
    "too-small-to-bounce": Transfer(
        (SENT, "failed 9, bounce no_funds, aborted"), receiver="failing", value=60_000
    ),
    "indebted-and-bounced": Transfer(RETURNED, receiver="poor", owes=True),
    "fees-from-value": Transfer((SENT, TAKEN), mode=0),
    "fees-from-value-ignoring": Transfer((SENT, TAKEN), mode=2),
    "value-below-fees": Transfer(IGNORED, value=20_000, mode=2),
    "value-below-fine": Transfer(NOT_EVEN_THE_FINE, value=100, mode=0, seqno_after=0),
    "larger-message": Transfer((SENT, TAKEN), more_cells=2, chains=tuple(CHAINS)),
    "value-below-larger-fine": Transfer(
        NOT_EVEN_THE_FINE,
        value=4_000,
        mode=0,
        more_cells=2,
        seqno_after=0,
        chains=("basechain",),
    ),
    "wrong-sequence-number": Transfer(("refused 33",), seqno=7, seqno_after=0),
    "sender-without-code": Transfer(("refused 0",), sender="funded", seqno_after=None),
    "sender-too-poor": Transfer(("refused import",), sender="poor", seqno_after=0),
}


class Mismatch(Exception):
    """A case is not what it is called."""


def require(name: str, what: str, got: object, wanted: object) -> None:
    if got != wanted:
        raise Mismatch(f"{name}: {what} is {got}, not {wanted}")


def order_of(external: str) -> Json:
    """What the signed message tells the wallet to do."""
    head = load(external).begin_parse()
    assert head.load_uint(2) == 0b10
    head.load_address()
    to: Any = head.load_address()
    head.load_coins()
    assert head.load_uint(2) == 0b01
    body = head.load_ref().begin_parse()
    body.load_bytes(64)
    seqno, mode, sent = body.load_uint(32), body.load_uint(8), body.load_ref()
    info = sent.begin_parse()
    info.load_uint(2)
    bounce = info.load_bool()
    info.load_bool()
    info.load_address()
    target: Any = info.load_address()
    return {
        "wallet": ledger.raw(to),
        "seqno": seqno,
        "mode": mode,
        "bounce": bounce,
        "target": ledger.raw(target),
        "value": info.load_coins(),
        "size": list(ledger.size_below_root(sent)),
    }


def kind_of(shard: str, address: str) -> str:
    account = ledger.account_of(shard)
    if account is None:
        return "absent"
    if ledger.raw(account.addr) != address:
        raise Mismatch(f"the account of {address} is that of {ledger.raw(account.addr)}")
    code, balance = ledger.code_hash(shard), ledger.balance_of(shard)
    if balance <= POOR:
        return "poor"
    if code is None:
        return "funded"
    return {WALLET: "wallet", FAILING.hash.hex(): "failing"}.get(code, f"code {code}")


def check_case(name: str, case: Json) -> None:
    path = PATHS[name.split("/")[0]]
    chains = CHAINS[name.split("/")[1]]
    itself = path.receiver == "self"
    roles = ["sender"] if itself else ["sender", "receiver"]
    addresses, accounts = case["addresses"], case["accounts"]
    require(name, "the addresses", list(addresses), roles)
    require(name, "the accounts", list(accounts), roles)
    require(name, "the number of accounts", len(set(addresses.values())), len(roles))
    for role, address in addresses.items():
        chain = int(Address(address).wc)
        require(name, f"the chain of the {role}", chain, chains[role == "receiver"])
        kind = kind_of(accounts[role], address)
        require(name, f"the {role}", kind, path.sender if role == "sender" else path.receiver)
    if path.sender != "funded":
        require(name, "the sender's code", ledger.code_hash(accounts["sender"]), WALLET)

    for role, shard in accounts.items():
        account = ledger.account_of(shard)
        if account is not None:
            age = case["now"] - account.storage_stat.last_paid
            require(name, f"the time since the {role} paid rent", age, ledger.DAY)

    order = order_of(case["external"])
    to = "sender" if itself else "receiver"
    require(name, "the wallet asked", order["wallet"], addresses["sender"])
    require(name, "the target", order["target"], addresses[to])
    for field in ("value", "bounce", "mode", "seqno"):
        require(name, f"the {field}", order[field], getattr(path, field))
    require(name, "the size", order["size"], [1 + path.more_cells, 96 + 64 * path.more_cells])
    described = {"to": to} | {k: order[k] for k in ("value", "bounce", "mode", "size")}
    require(name, "the description", case["send"], described)

    seen = case["observed"]
    require(name, "the path", tuple(s["phases"] for s in seen), path.phases)
    require(name, "the last sequence number", seen[-1]["seqno"], path.seqno_after)
    require(name, "unpaid rent", any(s["owed"] for s in seen), path.owes)
    sent = [s["sent_size"] for s in seen if s["sent_size"]]
    require(name, "the size sent", sent, [order["size"]] if SENT in path.phases else [])
    back = [s["bounce_size"] for s in seen if s["bounce_size"]]
    require(name, "the size to return", back, [[0, 0]] if ", bounce " in str(path.phases) else [])


def names() -> list[str]:
    return [f"{name}/{chain}" for name, path in PATHS.items() for chain in path.chains]


def check_document(document: Json) -> None:
    """The cases are the ones named here, and are what their names say."""
    config, cases = load(document["config"]), document["cases"]
    require("cases.json", "the configuration", config.hash.hex(), CONFIG)
    require("cases.json", "the configuration described", document["config_hash"], CONFIG)
    require("cases.json", "the wallet code described", document["wallet_code_hash"], WALLET)
    require("cases.json", "the version described", document["global_version"], VERSION)
    require("cases.json", "the version configured", ledger.global_version(config), VERSION)
    require("cases.json", "the list of cases", [case["id"] for case in cases], names())
    for case in cases:
        check_case(case["id"], case)


def check_controls(document: Json) -> int:
    """No case can stand for another one, and no other version for the one described."""
    tried = 0
    for case in document["cases"]:
        for name in names():
            if name == case["id"]:
                continue
            tried += 1
            try:
                check_case(name, case)
            except Mismatch:
                continue
            raise Mismatch(f"{case['id']} passes for {name}")
    try:
        check_document(document | {"global_version": VERSION - 1})
    except Mismatch:
        return tried
    raise Mismatch("a configuration of another version than the one described is taken")
