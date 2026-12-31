#!/usr/bin/env python3
"""validator-registry.fc and the single-nominator pool as real masterchain transactions.

usage: test_validator_registry.py --build <build-dir> --signer <test-pq-contracts-sign>

Every step starts from the account state the previous one left. Chain.registry_receives
checks, for every message, the exit code, the action result, the one message sent back, the
balance and the table, so a test only states what is particular to it. The pool is the code
operators deploy, and its messages are the ones it really emits.

A registration never reads a consensus key, so the validator sets here hold made-up ones.
The list of relays, which the validators sign, has its own suite: test_registry_relays.py,
which also runs the tests of this one beside a full list.
"""

import argparse
import functools
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pqtest  # noqa: E402
from pqtest import ROOT, Cell, from_boc, make_dict, read_dict  # noqa: E402

SMARTCONT = ROOT / "crypto/smartcont"
POOL_DIR = SMARTCONT / "single-nominator-pool"

parser = argparse.ArgumentParser()
parser.add_argument("--build", required=True)
parser.add_argument("--signer", required=True)
parser.add_argument("--source", default=str(SMARTCONT / "validator-registry.fc"))
parser.add_argument("--report", help="write measured gas and amounts as JSON here")
parser.add_argument("--results", help="write the structured test outcome as JSON here")
ARGS, REST = parser.parse_known_args()
native = pqtest.configure(ARGS.build, ARGS.signer)
BUILD = Path(ARGS.build).resolve()

TOS = 10**9
DAY = 86400
YEAR = 365 * DAY
MASTERCHAIN = -1
IP = 0xCB007107  # 203.0.113.7
PORT = 30303

OP_REGISTER = 0x52454731
OP_REGISTER_OK = 0x52454732
OP_SUBMIT_RELAY_CHANGE = 0x52454733
OP_SET_RELAY_ADDRESS = 0x52454734
TAG_RELAY_CHANGE = 0x52454C31
OP_POOL_CHANGE_OPERATOR = 0x1001
OP_POOL_SEND_RAW = 0x7702
QUERY_ID = 7

BAD_OP = 100
BAD_ADDRESS = 102
BAD_DATA = 103
BAD_VALIDATOR_SET = 105
NOT_AUTHORIZED = 110
NOT_ELECTED = 113
TABLE_FULL = 114
SENDER_WORKCHAIN = 115
OPERATOR_NOT_SENDER = 116
VALUE_TOO_LOW = 120
VALUE_TOO_LOW_FOR_SWEEP = 121
CELL_UNDERFLOW = 9  # what end_parse and a short body raise
NO_ENTRY_POINT = 11
OUT_OF_GAS = -14

MAX_ROWS = 64
SET_SIZE = 21

# The masterchain prices a network starts with; test_prices_are_the_genesis_prices reads
# them back from the genesis script.
GAS_PRICE = 500  # nanotos per unit of gas
FORWARD_PRICE = 500_000  # one message whose body is in its root cell
STORAGE_BIT_PRICE, STORAGE_CELL_PRICE = 1000, 500_000  # per 2^16 seconds
FREEZE_DUE_LIMIT, DELETE_DUE_LIMIT = TOS // 10, TOS
GENESIS_GAS_LINE = "32768000 1 *M 70 *M 10000 2500000 TM$0.1 TM$1.0 100 50000 config.mc_gas_prices!"
GENESIS_FORWARD_LINE = "500000 32768000 3276800000 3/2 sg*/ 1/3 sg*/ 1/3 sg*/ config.mc_fwd_prices!"
GENESIS_STORAGE_LINE = "0 135 1000 500000 config.storage_prices!"

GAS_WITHOUT_SWEEP, GAS_WITH_SWEEP = 60_000, 500_000
MIN_VALUE = GAS_WITHOUT_SWEEP * GAS_PRICE + FORWARD_PRICE
MIN_VALUE_WITH_SWEEP = GAS_WITH_SWEEP * GAS_PRICE + FORWARD_PRICE
# Upper limits for what the worst messages may use, with 21 validators in each set.
GAS_LIMITS = {
    "operator changes a row, 1 row": 7_500,
    "operator changes a row, 64 rows": 12_000,
    "new row, last member of the next set, 63 rows": 50_000,
    "new row with a sweep, last member of the next set": 400_000,
}
REPORT = {}

with tempfile.TemporaryDirectory() as tmp:
    CODE = pqtest.compile_source(ARGS.source, Path(tmp) / "validator-registry.boc")
    ASSEMBLY = (Path(tmp) / "validator-registry.fif").read_text()
POOL_CODE_HEX = (POOL_DIR / "single-nominator-code.hex").read_text().strip().lower()
POOL_CODE = from_boc(bytes.fromhex(POOL_CODE_HEX))


def account(name, workchain=MASTERCHAIN):
    return workchain, int.from_bytes(hashlib.sha256(name.encode()).digest(), "big")


def members(name, count=SET_SIZE):
    """`count` ids of staking accounts."""
    return [account(f"{name} {i}")[1] for i in range(count)]


def of(validator_id):
    return MASTERCHAIN, validator_id


def relay_rows(relays):
    """{adnl_id: (ipv4, port, operator, changed_at)} as a dictionary."""
    if not relays:
        return None
    cells = {
        k: Cell().uint(ip, 32).uint(port, 16).uint(op, 256).uint(changed_at, 32)
        for k, (ip, port, op, changed_at) in relays.items()
    }
    return make_dict(cells, 256)


def table(rows=None, salt=0, tag=2, count=None, relays=None):
    """registry_data#02 with {validator_id: (ipv4, port, operator)} and the relays."""
    cells = {
        k: Cell().uint(ip, 32).uint(port, 16).uint(op, 256)
        for k, (ip, port, op) in (rows or {}).items()
    }
    count = len(cells) if count is None else count
    head = Cell().uint(tag, 8).uint(salt, 32).uint(count, 16)
    return head.maybe(make_dict(cells, 256) if cells else None).maybe(relay_rows(relays))


def address_of(code, data):
    return MASTERCHAIN, int.from_bytes(native.state_init(code, data).hash, "big")


REGISTRY = address_of(CODE, table())


def registration(validator_id, operator, ipv4=IP, port=PORT, op=OP_REGISTER, query_id=QUERY_ID):
    body = Cell().uint(op, 32).uint(query_id, 64).uint(validator_id, 256)
    return body.uint(operator, 256).uint(ipv4, 32).uint(port, 16)


def relay_change(created_at, adnl_id, operator, ipv4=IP, port=PORT, registry=REGISTRY[1]):
    c = Cell().uint(TAG_RELAY_CHANGE, 32).uint(registry, 256).uint(created_at, 32)
    return c.uint(adnl_id, 256).uint(operator, 256).uint(ipv4, 32).uint(port, 16)


def relay_signature(signed_set, signed_idx, signature):
    return Cell().uint(signed_set, 256).uint(signed_idx, 16).ref(signature)


def relay_submission(change, signatures):
    body = Cell().uint(OP_SUBMIT_RELAY_CHANGE, 32).uint(QUERY_ID, 64).ref(change)
    return body.maybe(make_dict(signatures, 16) if signatures else None)


def relay_address(adnl_id, ipv4, port):
    body = Cell().uint(OP_SET_RELAY_ADDRESS, 32).uint(QUERY_ID, 64)
    return body.uint(adnl_id, 256).uint(ipv4, 32).uint(port, 16)


def message(sender, to, body, value, bounce=True, bounced=False, init=None):
    flags = 4 | (2 if bounce else 0) | (1 if bounced else 0)
    m = Cell().uint(flags, 4).addr(sender).addr(to).coins(value).uint(0, 1).coins(0).coins(0)
    m.uint(0, 64).uint(native.NOW, 32)
    if init is None:
        m.uint(0, 1)
    else:
        m.uint(3, 2).ref(init)
    return m.uint(0, 1) if body is None else m.uint(1, 1).ref(body)


def parse_message(cell):
    s = cell.slice()
    flags = s.uint(4)
    source, to, value = s.addr(), s.addr(), s.coins()
    assert s.uint(1) == 0, "no extra currencies"
    s.varuint(16), s.varuint(16), s.uint(64 + 32)
    assert s.uint(1) == 0, "no StateInit"
    body = s.ref().slice() if s.uint(1) else s
    return {
        "bounce": bool(flags & 2),
        "bounced": bool(flags & 1),
        "from": source,
        "to": to,
        "value": value,
        "body": body,
    }


@functools.lru_cache(maxsize=None)
def validator_descriptor(validator_id):
    key = pqtest.stored(hashlib.sha256(b"%d" % validator_id).digest() * 41)
    c = Cell().uint(0xB3, 8).uint(validator_id, 256).uint(1, 16).uint(0, 256)
    return c.ref(key).uint(1000, 64).uint(validator_id ^ 1, 256)


def validator_set(ids, tag=0x12):
    c = Cell().uint(tag, 8).uint(native.NOW - 100, 32).uint(native.NOW + 60000, 32)
    c.uint(len(ids), 16).uint(len(ids), 16).uint(1000 * len(ids), 64)
    return c.maybe(make_dict({i: validator_descriptor(v) for i, v in enumerate(ids)}, 16))


def gas_prices(price=GAS_PRICE):
    c = Cell().uint(0xD1, 8).uint(100, 64).uint(100 * price, 64).uint(0xDE, 8)
    limits = (price << 16, 10**6, 70 * 10**6, 10000, 2_500_000, FREEZE_DUE_LIMIT, DELETE_DUE_LIMIT)
    for value in limits:
        c.uint(value, 64)
    return c


def forward_prices(lump=FORWARD_PRICE):
    c = Cell().uint(0xEA, 8).uint(lump, 64).uint(32768000, 64).uint(3276800000, 64)
    return c.uint(98304, 32).uint(21845, 16).uint(21845, 16)


def storage_prices():
    c = Cell().uint(0xCC, 8).uint(0, 32).uint(0, 64).uint(0, 64)
    c.uint(STORAGE_BIT_PRICE, 64).uint(STORAGE_CELL_PRICE, 64)
    return make_dict({0: c}, 32)


@functools.lru_cache(maxsize=None)
def base_configuration():
    return native.config().bits, native.config().refs


def account_state(shard):
    """(status, state hash when frozen, balance) of an account."""
    s = shard.refs[0].slice()
    if not s.uint(1):
        return "none", None, 0
    s.addr(), s.varuint(7), s.varuint(7)
    if s.uint(3) == 1:
        s.uint(256)
    s.uint(32)
    if s.uint(1):
        s.coins()
    s.uint(64)
    balance = s.coins()
    s.maybe()
    if s.uint(1):
        return "active", None, balance
    return ("frozen", s.uint(256), balance) if s.uint(1) else ("uninit", None, balance)


def storage_phase(transaction):
    """(collected, still due)"""
    s = transaction.refs[2].slice()
    assert s.uint(4) == 0
    s.uint(1)
    if not s.uint(1):
        return 0, 0
    return s.coins(), (s.coins() if s.uint(1) else 0)


class Chain:
    """A masterchain with some accounts and three validator sets."""

    def __init__(self, test, previous=(), current=(), following=(), prices=None):
        self.test, self.accounts, self.now = test, {}, native.NOW
        self.configuration = read_dict(Cell(*base_configuration()), 32)
        self.configuration[18] = Cell().ref(storage_prices())
        self.configuration[20] = Cell().ref(prices or gas_prices())
        self.configuration[24] = Cell().ref(forward_prices())
        self.validators(previous, current, following)

    def validators(self, previous=(), current=(), following=(), tag=0x12):
        for param, ids in ((32, previous), (34, current), (36, following)):
            self.configuration.pop(param, None)
            if ids:
                self.configuration[param] = Cell().ref(validator_set(ids, tag))
        self.restart()

    def restart(self):
        self.emulator = native.Emulator.from_config(make_dict(self.configuration, 32))
        self.advance(0)

    def advance(self, seconds):
        self.now += seconds
        self.emulator.lib.transaction_emulator_set_unixtime(self.emulator.ptr, self.now)

    def deploy(self, address, code, data, value):
        self.accounts[address] = native.uninitialized_account(address, 0)
        init = native.state_init(code, data)
        tx = self.send(message(account("anyone"), address, None, value, False, init=init))
        self.test.assertEqual((tx["exit"], tx["aborted"]), (0, False))

    def set_registry(self, data, balance):
        """A registry with these data from the start. It is deployed at the address that they
        have and then moved, so that it has the size and the rent the executor gives it."""
        elsewhere = address_of(CODE, data)
        self.deploy(elsewhere, CODE, data, balance)
        shard = self.accounts.pop(elsewhere)
        state, prefix = shard.refs[0], len(Cell().uint(1, 1).addr(elsewhere).bits)
        moved = Cell(Cell().uint(1, 1).addr(REGISTRY).bits + state.bits[prefix:], state.refs)
        self.accounts[REGISTRY] = Cell(shard.bits, [moved])

    def data(self, address):
        return native.account_data(self.accounts[address])[0]

    def balance(self, address):
        return account_state(self.accounts[address])[2]

    def rows(self):
        """The table, after checking that its header and its count are right."""
        s = self.data(REGISTRY).slice()
        self.test.assertEqual((s.uint(8), s.uint(32)), (2, 0))
        count, cells = s.uint(16), s.maybe()
        s.maybe()
        s.end()
        rows = {}
        for key, cell in (read_dict(cells, 256) if cells else {}).items():
            r = cell.slice()
            rows[key] = (r.uint(32), r.uint(16), r.uint(256))
            r.end()
        self.test.assertEqual(count, len(rows), "the count is not the number of rows")
        self.test.assertLessEqual(count, MAX_ROWS)
        return rows

    def relays(self):
        s = self.data(REGISTRY).slice()
        s.uint(8 + 32 + 16)
        s.maybe()
        relays = {}
        cells = s.maybe()
        for key, cell in (read_dict(cells, 256) if cells else {}).items():
            r = cell.slice()
            relays[key] = (r.uint(32), r.uint(16), r.uint(256), r.uint(32))
            r.end()
        return relays

    def send(self, cell):
        """Runs one message on its destination and stores the state it leaves."""
        s = cell.slice()
        s.uint(4), s.addr()
        address = s.addr()
        before = self.accounts[address]
        result = self.emulator.send(before, cell)
        self.test.assertTrue(result["success"], result.get("error"))
        self.accounts[address] = from_boc(result["shard_account"])
        transaction = from_boc(result["transaction"])
        tx = dict(result["details"])
        tx["cells"] = native.outgoing(transaction)
        tx["messages"] = [parse_message(c) for c in tx["cells"]]
        tx["rent"], tx["due"] = storage_phase(transaction)
        tx["verifications"] = result.get("vm_log", "").count("execute PQCHECKSIG")
        return tx

    def registry_receives(self, cell, exit_code=0, sent_back=None):
        """One message with a body, and everything that holds for each of them."""
        test, m = self.test, parse_message(cell)
        balance, data = self.balance(REGISTRY), self.data(REGISTRY)
        rows, relays = self.rows(), self.relays()
        tx = self.send(cell)
        test.assertEqual(tx["exit"], exit_code)
        # A registration leaves the relays alone, and a change of a relay leaves the rows.
        registration = int(m["body"].bits[:32] or "0", 2) == OP_REGISTER
        test.assertEqual(*((self.relays(), relays) if registration else (self.rows(), rows)))
        self.rows()
        if exit_code == 0:
            test.assertEqual(tx["action"], {"success": True, "code": 0})
            test.assertFalse(tx["aborted"])
        else:
            test.assertEqual(self.data(REGISTRY).hash, data.hash, "a refusal changed the data")
        if sent_back is None:
            sent_back = exit_code == 0 or m["bounce"]
        test.assertEqual(len(tx["messages"]), 1 if sent_back else 0)
        if not sent_back:
            tx["returned"] = 0
            return tx
        reply = tx["messages"][0]
        test.assertEqual(reply["to"], m["from"])
        test.assertEqual(reply["bounced"], exit_code != 0)
        if exit_code == 0:
            test.assertFalse(reply["bounce"])
            test.assertEqual(
                (reply["body"].uint(32), reply["body"].uint(64)), (OP_REGISTER_OK, QUERY_ID)
            )
            reply["body"].end()
        tx["returned"] = reply["value"]
        # The sender pays for its own message and nothing else; the registry pays its rent.
        test.assertEqual(m["value"] - reply["value"], tx["gas"] * GAS_PRICE + FORWARD_PRICE)
        test.assertEqual(self.balance(REGISTRY) - balance, -tx["rent"])
        return tx

    def register(self, sender, validator_id, operator, ipv4=IP, port=PORT, **options):
        value, bounce = options.pop("value", TOS // 2), options.pop("bounce", True)
        body = registration(validator_id, operator, ipv4, port)
        return self.registry_receives(message(sender, REGISTRY, body, value, bounce), **options)

    def through_pool(self, pool, owner, operator, ipv4=0, port=0, exit_code=0):
        """The owner's wallet to the pool, the pool to the registry, the reply to the pool."""
        order = Cell().uint(0x18, 6).addr(REGISTRY).coins(0).uint(1, 107)
        order.ref(registration(pool[1], operator[1], ipv4, port))
        request = Cell().uint(OP_POOL_SEND_RAW, 32).uint(1, 64).uint(64, 8).ref(order)
        return self.pool_request(pool, owner, request, exit_code)

    def pool_request(self, pool, owner, request, exit_code=0):
        tx = self.send(message(owner, pool, request, TOS // 2))
        self.test.assertEqual((tx["exit"], tx["aborted"], len(tx["cells"])), (0, False, 1))
        self.test.assertEqual(tx["messages"][0]["from"], pool)
        tx = self.registry_receives(tx["cells"][0], exit_code)
        data = self.data(pool).hash
        reply = self.send(tx["cells"][0])
        # A refusal and a refund must both leave the pool as it was.
        self.test.assertEqual((reply["exit"], reply["aborted"], reply["cells"]), (0, False, []))
        self.test.assertEqual(self.data(pool).hash, data)
        return tx

    def change_pool_operator(self, pool, owner, operator):
        request = Cell().uint(OP_POOL_CHANGE_OPERATOR, 32).uint(1, 64).addr(operator)
        tx = self.send(message(owner, pool, request, TOS // 10))
        self.test.assertEqual((tx["exit"], tx["aborted"]), (0, False))
        s = self.data(pool).slice()
        s.addr()
        self.test.assertEqual(s.addr(), operator)


OWNER, OPERATOR, SUCCESSOR, STRANGER = map(account, ("owner", "operator", "successor", "stranger"))
POOL_DATA = Cell().addr(OWNER).addr(OPERATOR)
POOL = address_of(POOL_CODE, POOL_DATA)


class RegistryTest(unittest.TestCase):
    maxDiff = None
    relays = None  # what a suite wants in the list from the start

    def chain(self, *sets, balance=100 * TOS, pool=False, prices=None):
        chain = Chain(self, *sets, prices=prices)
        chain.deploy(REGISTRY, CODE, table(), balance)
        if self.relays:
            data, left = table(relays=self.relays), chain.balance(REGISTRY)
            chain.set_registry(data, left)
        if pool:
            chain.deploy(POOL, POOL_CODE, POOL_DATA, 5 * TOS)
        return chain

    def fill(self, chain, ids, operator=None):
        for v in ids:
            chain.register(of(v), v, v if operator is None else operator)

    def full_table(self, a, b, c):
        """64 rows: the members of a and b, 20 of the 21 of c, and two in no set."""
        chain = self.chain((), a, b)
        self.fill(chain, a + b)
        gone = members("gone", 2)
        chain.validators((), gone)
        self.fill(chain, gone)
        chain.validators(a, b, c)
        self.fill(chain, c[:20])
        self.assertEqual(len(chain.rows()), MAX_ROWS)
        return chain, gone

    def within(self, name, tx):
        REPORT[name] = {"gas": tx["gas"], "cost": tx["gas"] * GAS_PRICE + FORWARD_PRICE}
        self.assertLessEqual(tx["gas"], GAS_LIMITS[name], name)


class Authorization(RegistryTest):
    def test_from_first_authorization_to_reelection(self):
        me = POOL[1]
        sets = [members(f"set {i}") for i in range(7)]
        chain = self.chain(sets[0], sets[1][:20] + [me], sets[2], pool=True)
        self.assertEqual(chain.rows(), {})

        # The operator cannot open the row; the owner does, and names no address yet.
        chain.register(OPERATOR, me, OPERATOR[1], exit_code=NOT_AUTHORIZED)
        chain.through_pool(POOL, OWNER, OPERATOR)
        self.assertEqual(chain.rows(), {me: (0, 0, OPERATOR[1])})
        chain.register(OPERATOR, me, OPERATOR[1])
        self.assertEqual(chain.rows(), {me: (IP, PORT, OPERATOR[1])})
        chain.register(OPERATOR, me, OPERATOR[1], IP + 1)
        self.assertEqual(chain.rows(), {me: (IP + 1, PORT, OPERATOR[1])})
        chain.register(OPERATOR, me, OPERATOR[1], 0, 0)
        self.assertEqual(chain.rows(), {me: (0, 0, OPERATOR[1])})
        chain.register(OPERATOR, me, OPERATOR[1])

        # The owner moves the row to a successor and keeps the address.
        chain.through_pool(POOL, OWNER, SUCCESSOR, IP, PORT)
        self.assertEqual(chain.rows(), {me: (IP, PORT, SUCCESSOR[1])})
        chain.register(OPERATOR, me, OPERATOR[1], exit_code=NOT_AUTHORIZED)
        chain.change_pool_operator(POOL, OWNER, SUCCESSOR)

        # The pool is not elected again; others fill the table until its row is swept.
        chain.validators(sets[1][:20] + [me], sets[2], sets[3])
        self.fill(chain, sets[2] + sets[3])
        chain.validators(sets[2], sets[3], sets[4])
        chain.register(SUCCESSOR, me, SUCCESSOR[1], IP + 2)  # no longer in any set
        self.assertEqual(chain.rows()[me], (IP + 2, PORT, SUCCESSOR[1]))
        self.fill(chain, sets[4])
        self.assertEqual(len(chain.rows()), MAX_ROWS)
        self.assertIn(me, chain.rows())
        chain.validators(sets[3], sets[4], sets[5])
        self.fill(chain, sets[5])
        self.assertEqual(set(chain.rows()), set(sets[3] + sets[4] + sets[5]))

        # Not elected yet: not even the owner can open the row again.
        chain.through_pool(POOL, OWNER, SUCCESSOR, exit_code=NOT_ELECTED)
        chain.validators(sets[4], sets[5], sets[6][:20] + [me])
        chain.register(OPERATOR, me, OPERATOR[1], exit_code=NOT_AUTHORIZED)
        chain.register(SUCCESSOR, me, SUCCESSOR[1], exit_code=NOT_AUTHORIZED)
        chain.through_pool(POOL, OWNER, SUCCESSOR)
        chain.register(SUCCESSOR, me, SUCCESSOR[1])
        chain.register(OPERATOR, me, OPERATOR[1], exit_code=NOT_AUTHORIZED)
        self.assertEqual(chain.rows()[me], (IP, PORT, SUCCESSOR[1]))

    def operator_change(self):
        chain = self.chain((), members("other", 20) + [POOL[1]], pool=True)
        chain.through_pool(POOL, OWNER, OPERATOR, IP, PORT)
        return chain

    def row(self, chain):
        return chain.rows()[POOL[1]]

    def test_operator_change_registry_first(self):
        # The recommended order. In between, the old operator can still stake for the pool
        # but no longer choose its address.
        me, chain = POOL[1], self.operator_change()
        chain.through_pool(POOL, OWNER, SUCCESSOR, IP, PORT)
        pool_roles = chain.data(POOL).slice()
        pool_roles.addr()
        self.assertEqual(pool_roles.addr(), OPERATOR)
        self.assertEqual(self.row(chain), (IP, PORT, SUCCESSOR[1]))
        chain.register(OPERATOR, me, OPERATOR[1], IP + 1, exit_code=NOT_AUTHORIZED)
        chain.register(SUCCESSOR, me, SUCCESSOR[1], IP + 2)
        chain.change_pool_operator(POOL, OWNER, SUCCESSOR)
        chain.register(OPERATOR, me, OPERATOR[1], IP + 3, exit_code=NOT_AUTHORIZED)
        chain.register(SUCCESSOR, me, SUCCESSOR[1], IP + 4)
        self.assertEqual(self.row(chain), (IP + 4, PORT, SUCCESSOR[1]))

    def test_operator_change_pool_first(self):
        # The registry does not look at the pool: until the second transaction the old
        # operator keeps the row and the new one is refused.
        me, chain = POOL[1], self.operator_change()
        chain.change_pool_operator(POOL, OWNER, SUCCESSOR)
        chain.register(OPERATOR, me, OPERATOR[1], IP + 1)
        self.assertEqual(self.row(chain), (IP + 1, PORT, OPERATOR[1]))
        chain.register(SUCCESSOR, me, SUCCESSOR[1], IP + 2, exit_code=NOT_AUTHORIZED)
        chain.through_pool(POOL, OWNER, SUCCESSOR, IP + 1, PORT)
        chain.register(OPERATOR, me, OPERATOR[1], IP + 3, exit_code=NOT_AUTHORIZED)
        chain.register(SUCCESSOR, me, SUCCESSOR[1], IP + 4)
        self.assertEqual(self.row(chain), (IP + 4, PORT, SUCCESSOR[1]))

    def test_only_the_operator_and_the_staking_account_change_a_row(self):
        me, other = members("elected", 2)
        chain = self.chain((), [me, other])
        chain.register(of(me), me, OPERATOR[1])
        chain.register(of(other), other, other)
        before = chain.rows()
        chain.register(STRANGER, me, STRANGER[1], exit_code=NOT_AUTHORIZED)
        chain.register(of(other), me, other, exit_code=NOT_AUTHORIZED)
        chain.register(STRANGER, me, OPERATOR[1], exit_code=OPERATOR_NOT_SENDER)
        # An operator can neither pass the row on nor touch another row.
        chain.register(OPERATOR, me, STRANGER[1], exit_code=OPERATOR_NOT_SENDER)
        chain.register(OPERATOR, other, OPERATOR[1], exit_code=NOT_AUTHORIZED)
        self.assertEqual(chain.rows(), before)
        # The staking account can name itself, name another account and take the row back.
        chain.register(of(me), me, me, IP + 1)
        chain.register(OPERATOR, me, OPERATOR[1], exit_code=NOT_AUTHORIZED)
        chain.register(of(me), me, STRANGER[1], IP + 2)
        chain.register(STRANGER, me, STRANGER[1], IP + 3)
        chain.register(of(me), me, OPERATOR[1])
        chain.register(STRANGER, me, STRANGER[1], exit_code=NOT_AUTHORIZED)
        self.assertEqual(chain.rows(), before)

    def test_accounts_of_another_workchain_are_refused(self):
        me = members("elected", 1)[0]
        chain = self.chain((), [me])
        chain.register((0, me), me, me, exit_code=SENDER_WORKCHAIN)
        chain.register(of(me), me, OPERATOR[1])
        chain.register((0, me), me, me, exit_code=SENDER_WORKCHAIN)
        chain.register((0, OPERATOR[1]), me, OPERATOR[1], exit_code=SENDER_WORKCHAIN)

    def test_only_an_elected_account_opens_a_row(self):
        previous, current, following = members("previous", 3), members("now", 3), members("next", 3)
        chain = self.chain(previous, current, following)
        chain.register(STRANGER, STRANGER[1], STRANGER[1], exit_code=NOT_ELECTED)
        chain.register(of(previous[0]), previous[0], previous[0], exit_code=NOT_ELECTED)
        self.fill(chain, current + following)
        self.assertEqual(set(chain.rows()), set(current + following))
        # Either parameter alone, and none at all.
        chain = self.chain((), current)
        self.fill(chain, current)
        chain.register(of(following[0]), following[0], 0, exit_code=NOT_ELECTED)
        chain = self.chain((), (), following)
        self.fill(chain, following)
        chain.register(of(current[0]), current[0], 0, exit_code=NOT_ELECTED)
        chain = self.chain()
        chain.register(of(current[0]), current[0], 0, exit_code=NOT_ELECTED)

    def test_a_row_outside_every_set_can_still_be_changed(self):
        me = members("elected", 1)[0]
        chain = self.chain((), [me])
        chain.register(of(me), me, OPERATOR[1])
        chain.validators((), members("other", 3))
        chain.register(OPERATOR, me, OPERATOR[1], IP + 1)
        chain.register(of(me), me, SUCCESSOR[1], IP + 2)
        self.assertEqual(chain.rows(), {me: (IP + 2, PORT, SUCCESSOR[1])})


class Table(RegistryTest):
    def test_sweep_keeps_the_three_sets_unchanged(self):
        a, b, c = members("a"), members("b"), members("c")
        chain, gone = self.full_table(a, b, c)
        before = chain.rows()
        last = c[20]
        self.assertTrue(set(gone) <= set(before))
        refused = {"exit_code": VALUE_TOO_LOW_FOR_SWEEP}
        chain.register(of(last), last, last, value=MIN_VALUE, **refused)
        chain.register(of(last), last, last, value=MIN_VALUE_WITH_SWEEP - 1, **refused)
        tx = chain.register(of(last), last, OPERATOR[1], value=MIN_VALUE_WITH_SWEEP)
        self.within("new row with a sweep, last member of the next set", tx)
        expected = {k: v for k, v in before.items() if k not in gone}
        expected[last] = (IP, PORT, OPERATOR[1])
        self.assertEqual(chain.rows(), expected)
        self.assertEqual(len(expected), 3 * SET_SIZE)

    def test_a_full_table_does_not_stop_changes(self):
        a, b, c = members("a"), members("b"), members("c")
        chain, gone = self.full_table(a, b, c)
        chain.register(of(gone[0]), gone[0], OPERATOR[1], value=MIN_VALUE)
        tx = chain.register(OPERATOR, gone[0], OPERATOR[1], IP + 1, value=MIN_VALUE)
        self.within("operator changes a row, 64 rows", tx)
        self.assertEqual(len(chain.rows()), MAX_ROWS)

    def test_an_account_in_two_sets_is_counted_once(self):
        a, b = members("a"), members("b")
        chain, _ = self.full_table(a, b, members("c"))
        chain.validators(a, a, a[:20] + [STRANGER[1]])
        chain.register(STRANGER, STRANGER[1], STRANGER[1])
        self.assertEqual(set(chain.rows()), set(a) | {STRANGER[1]})

    def test_new_row_beside_63_others(self):
        a, b, c = members("a"), members("b"), members("c")
        chain, _ = self.full_table(a, b, c)
        chain.register(of(c[20]), c[20], c[20])
        self.assertEqual(len(chain.rows()), 63)
        d = members("d")
        chain.validators(a, b, d)
        # Enough without a sweep, although the table is one row short of needing one.
        tx = chain.register(of(d[20]), d[20], d[20], value=MIN_VALUE)
        self.within("new row, last member of the next set, 63 rows", tx)
        self.assertEqual(len(chain.rows()), MAX_ROWS)
        chain.register(of(d[19]), d[19], d[19], value=MIN_VALUE, exit_code=VALUE_TOO_LOW_FOR_SWEEP)

    def test_the_least_value_is_for_sets_of_up_to_21(self):
        # The search costs gas for every member. With far larger sets the least value runs
        # out of gas and nothing comes back; more value still works.
        chain = self.chain(*(members(name, 50) for name in "abc"))
        last = members("c", 50)[-1]
        before = chain.accounts[REGISTRY]
        tx = chain.send(message(of(last), REGISTRY, registration(last, last), MIN_VALUE))
        self.assertTrue(tx["aborted"])
        self.assertEqual((tx["exit"], tx["messages"], chain.rows()), (OUT_OF_GAS, [], {}))
        chain.accounts[REGISTRY] = before
        chain.register(of(last), last, last)

    def test_larger_sets_can_leave_no_room(self):
        # 21 is what isolation supports, not a rule of this contract. Above it a new row can
        # be refused; the rows that are there still work and nothing exceeds 64.
        a, b, c = (members(name, 25) for name in "abc")
        chain = self.chain((), a, b)
        self.fill(chain, a + b)
        chain.validators(a, b, c)
        self.fill(chain, c[:14])
        before = chain.rows()
        chain.register(of(c[20]), c[20], c[20], exit_code=TABLE_FULL)
        self.assertEqual(chain.rows(), before)
        chain.register(of(c[3]), c[3], c[3], IP + 1, value=MIN_VALUE)
        self.assertEqual(chain.rows()[c[3]], (IP + 1, PORT, c[3]))

    def test_getters(self):
        me = members("elected", 1)[0]
        chain = self.chain((), [me])
        chain.register(of(me), me, OPERATOR[1])

        def get(method, *args):
            data = chain.data(REGISTRY)
            return pqtest.get_method(CODE, data, REGISTRY, method, args)

        self.assertEqual(get("get_row", me), (0, [-1, IP, PORT, OPERATOR[1]]))
        self.assertEqual(get("get_row", me ^ 1), (0, [0, 0, 0, 0]))


class Messages(RegistryTest):
    def setUp(self):
        self.me = members("elected", 1)[0]
        self.open = self.chain((), [self.me])
        self.open.register(of(self.me), self.me, OPERATOR[1])

    def receives(self, body, exit_code, chain=None):
        chain = chain or self.open
        return chain.registry_receives(message(OPERATOR, REGISTRY, body, TOS // 2), exit_code)

    def test_malformed_bodies(self):
        me, op = self.me, OPERATOR[1]
        self.receives(registration(me, op, op=OP_REGISTER + 1), BAD_OP)
        self.receives(registration(me, op, op=0), BAD_OP)
        whole = registration(me, op)
        self.assertEqual(len(whole.bits), 656)
        self.receives(registration(me, op).uint(0, 1), CELL_UNDERFLOW)
        self.receives(registration(me, op).ref(Cell()), CELL_UNDERFLOW)
        for length in (1, 31, 32, 96, 352, 608, 640, 655):
            self.receives(Cell(whole.bits[:length]), CELL_UNDERFLOW)
        self.receives(registration(me, op, IP, 0), BAD_ADDRESS)
        self.receives(registration(me, op, 0, PORT), BAD_ADDRESS)
        for ipv4, port in ((1, 1), ((1 << 32) - 1, 65535), (0, 0)):
            self.receives(registration(me, op, ipv4, port), 0)
            self.assertEqual(self.open.rows(), {me: (ipv4, port, op)})

    def test_deposits_and_bounced_messages_change_nothing(self):
        chain, data = self.open, self.open.data(REGISTRY).hash
        for body, bounced in ((None, False), (registration(self.me, OPERATOR[1], IP + 1), True)):
            balance = chain.balance(REGISTRY)
            tx = chain.send(message(OPERATOR, REGISTRY, body, TOS, bounced=bounced))
            self.assertEqual((tx["exit"], tx["aborted"], tx["cells"]), (0, False, []))
            self.assertEqual(chain.data(REGISTRY).hash, data)
            gained = chain.balance(REGISTRY) - balance
            self.assertEqual(gained, TOS - tx["gas"] * GAS_PRICE - tx["rent"])

    def test_unexpected_data_and_validator_sets(self):
        chain = self.open
        for data, code in ((table(tag=1), BAD_DATA), (table().uint(0, 1), CELL_UNDERFLOW)):
            chain.accounts[REGISTRY] = native.active_account(REGISTRY, CODE, data)
            tx = chain.send(message(OPERATOR, REGISTRY, registration(1, OPERATOR[1]), TOS))
            self.assertEqual(tx["exit"], code)
            self.assertEqual(chain.data(REGISTRY).hash, data.hash)
        chain = self.chain()
        chain.validators((), [self.me], tag=0x11)
        chain.register(of(self.me), self.me, self.me, exit_code=BAD_VALIDATOR_SET)

    def test_there_is_no_external_entry_point(self):
        body = registration(self.me, OPERATOR[1], IP + 1)
        result = self.open.emulator.send(
            self.open.accounts[REGISTRY], native.external(REGISTRY, body)
        )
        self.assertFalse(result["success"])
        self.assertEqual(result["vm_exit_code"], NO_ENTRY_POINT)

    def test_code_cannot_replace_itself_or_spend_its_balance_on_gas(self):
        # Readers take the rows on the strength of the address alone; see the contract.
        self.assertIn("THROW", ASSEMBLY)
        for instruction in ("SETCODE", "ACCEPT", "SETGASLIMIT", "COMMIT", "SETLIBCODE", "RUNVM"):
            self.assertNotIn(instruction, ASSEMBLY)


class Amounts(RegistryTest):
    def setUp(self):
        self.me = members("elected", 1)[0]

    def opened(self, **options):
        chain = self.chain((), [self.me], **options)
        chain.register(of(self.me), self.me, OPERATOR[1])
        return chain

    def test_least_value(self):
        chain, me, op = self.opened(), self.me, OPERATOR[1]
        short = {"value": MIN_VALUE - 1, "exit_code": VALUE_TOO_LOW}
        self.assertGreater(chain.register(OPERATOR, me, op, IP + 1, **short)["returned"], 0)
        tx = chain.register(OPERATOR, me, op, IP + 1, value=MIN_VALUE)
        self.within("operator changes a row, 1 row", tx)
        # Without the bounce flag nothing comes back and the registry keeps the rest.
        balance = chain.balance(REGISTRY)
        tx = chain.register(OPERATOR, me, op, bounce=False, **short)
        kept = MIN_VALUE - 1 - tx["gas"] * GAS_PRICE - tx["rent"]
        self.assertEqual(chain.balance(REGISTRY) - balance, kept)
        # Too little to pay for a bounce: no message, and still no change.
        low = {"exit_code": VALUE_TOO_LOW, "sent_back": False}
        chain.register(OPERATOR, me, op, value=900_000, **low)

    def test_least_value_follows_the_prices(self):
        price = 3 * GAS_PRICE
        chain = Chain(self, (), [self.me], prices=gas_prices(price))
        chain.deploy(REGISTRY, CODE, table(), TOS)
        for sweep, gas in ((0, GAS_WITHOUT_SWEEP), (-1, GAS_WITH_SWEEP)):
            configuration = make_dict(chain.configuration, 32)
            with unittest.mock.patch.object(native, "config", lambda *_: configuration):
                result = pqtest.get_method(CODE, table(), REGISTRY, "get_min_value", [sweep])
            self.assertEqual(result, (0, [gas * price + FORWARD_PRICE]))
        least = GAS_WITHOUT_SWEEP * price + FORWARD_PRICE
        body = registration(self.me, self.me)
        for value, code in ((least - 1, VALUE_TOO_LOW), (least, 0)):
            tx = chain.send(message(of(self.me), REGISTRY, body, value))
            self.assertEqual(tx["exit"], code)

    def test_a_large_value_comes_back(self):
        chain = self.opened()
        tx = chain.register(OPERATOR, self.me, OPERATOR[1], value=1000 * TOS)
        self.assertGreater(tx["returned"], 999 * TOS)

    def test_registration_while_rent_is_due(self):
        # The rent has used up the balance. A message with the bounce flag leaves the debt
        # where it is and gets its refund; without the flag the debt is taken from its value
        # first, and the least value applies to what is left.
        chain = self.opened(balance=60_000_000)
        chain.advance(2 * DAY)
        owed = chain.accounts[REGISTRY]
        body = registration(self.me, OPERATOR[1], IP + 1)
        due = chain.send(message(OPERATOR, REGISTRY, body, MIN_VALUE))["due"]
        self.assertGreater(due, 0)
        for bounce, debt in ((True, 0), (False, due)):
            for value, code in ((MIN_VALUE + debt - 1, VALUE_TOO_LOW), (MIN_VALUE + debt, 0)):
                chain.accounts[REGISTRY] = owed
                tx = chain.send(message(OPERATOR, REGISTRY, body, value, bounce))
                self.assertEqual((tx["exit"], tx["due"]), (code, due - debt))
                rest = value - debt - tx["gas"] * GAS_PRICE
                replied = code == 0 or bounce
                sent = [m["value"] for m in tx["messages"]]
                self.assertEqual(sent, [rest - FORWARD_PRICE] if replied else [])
                self.assertEqual(chain.balance(REGISTRY), 0 if replied else rest)
                row = (IP if code else IP + 1, PORT, OPERATOR[1])
                self.assertEqual(chain.rows(), {self.me: row})

    def test_a_deposit_settles_the_debt(self):
        chain = self.opened(balance=60_000_000)
        chain.advance(2 * DAY)
        chain.register(OPERATOR, self.me, OPERATOR[1], exit_code=VALUE_TOO_LOW, value=MIN_VALUE - 1)
        tx = chain.send(message(account("anyone"), REGISTRY, None, TOS, bounce=False))
        self.assertEqual((tx["exit"], tx["due"], tx["cells"]), (0, 0, []))
        self.assertGreater(tx["rent"], 0)
        left = TOS - tx["rent"] - tx["gas"] * GAS_PRICE
        self.assertEqual(chain.balance(REGISTRY), left)

    def test_prices_are_the_genesis_prices(self):
        genesis = [
            line.strip() for line in (SMARTCONT / "gen-zerostate.fif").read_text().splitlines()
        ]
        for line in (GENESIS_GAS_LINE, GENESIS_FORWARD_LINE, GENESIS_STORAGE_LINE):
            self.assertIn(line, genesis)


class Storage(RegistryTest):
    def test_rent_of_a_year(self):
        for count in (6, 21, 63):
            ids = members("rent", 63)
            chain = self.chain((), ids[:21], ids[21:42])
            self.fill(chain, ids[: min(count, 42)])
            chain.validators((), ids[42:])
            self.fill(chain, ids[42:count])
            chain.advance(YEAR)
            v = ids[count - 1]
            rent = chain.register(of(v), v, v)["rent"]
            REPORT[f"rent of a year, {count} rows"] = rent
            self.assertLess(rent, {6: 23, 21: 34, 63: 68}[count] * TOS)
            self.assertGreater(rent, {6: 19, 21: 29, 63: 58}[count] * TOS)

    def unpaid(self):
        """21 rows and 10 TOS, which pay the rent for about 111 days."""
        ids = members("unpaid")
        chain = self.chain((), ids, balance=10 * TOS)
        self.fill(chain, ids, OPERATOR[1])
        return chain, ids

    def state(self, chain):
        return account_state(chain.accounts[REGISTRY])[0]

    def test_a_message_deletes_a_frozen_registry_with_a_larger_debt(self):
        chain, ids = self.unpaid()
        rows, accounts, start = chain.rows(), dict(chain.accounts), chain.now
        last_state = native.state_init(CODE, chain.data(REGISTRY))
        empty_state = native.state_init(CODE, table())
        anyone = account("anyone")

        def frozen_after(days):
            chain.accounts, chain.now = dict(accounts), start
            chain.advance(days * DAY)
            due = chain.send(message(anyone, REGISTRY, None, 0))["due"]
            self.assertEqual(self.state(chain), "frozen")
            return due

        def restore(bounce, init=last_state):
            return chain.send(message(anyone, REGISTRY, None, 20 * TOS, bounce, init=init))

        # Up to the delete limit another message does no harm, and the last state restores.
        self.assertLess(frozen_after(118), DELETE_DUE_LIMIT)
        chain.send(message(anyone, REGISTRY, None, 0))
        self.assertEqual(self.state(chain), "frozen")
        restore(bounce=False)
        self.assertEqual((self.state(chain), chain.rows()), ("active", rows))

        # Above it, the last state still restores if it comes first and its value counts
        # before the debt is taken, which the bounce flag prevents.
        self.assertGreater(frozen_after(130), DELETE_DUE_LIMIT)
        restore(bounce=False)
        self.assertEqual((self.state(chain), chain.rows()), ("active", rows))
        frozen_after(130)
        restore(bounce=True)
        self.assertEqual(self.state(chain), "none")

        # Any other message deletes the account, and then the last state is refused.
        frozen_after(130)
        chain.send(message(anyone, REGISTRY, None, 0))
        self.assertEqual(self.state(chain), "none")
        self.assertIsNone(restore(bounce=False)["exit"])
        self.assertEqual(self.state(chain), "uninit")
        # Only the empty table fits the address, and every owner starts again.
        self.assertEqual(restore(bounce=False, init=empty_state)["exit"], 0)
        self.assertEqual((self.state(chain), chain.rows()), ("active", {}))
        chain.register(OPERATOR, ids[0], OPERATOR[1], exit_code=NOT_AUTHORIZED)
        chain.register(of(ids[0]), ids[0], OPERATOR[1])
        chain.register(OPERATOR, ids[0], OPERATOR[1], IP + 1)
        self.assertEqual(chain.rows(), {ids[0]: (IP + 1, PORT, OPERATOR[1])})

    def test_a_plain_deposit_in_time_keeps_the_registry(self):
        chain, ids = self.unpaid()
        rows, before = chain.rows(), chain.accounts[REGISTRY]
        # Long past both limits, but no message has frozen the account yet.
        chain.advance(170 * DAY)
        tx = chain.send(message(account("anyone"), REGISTRY, None, 20 * TOS, bounce=False))
        self.assertEqual((tx["exit"], tx["due"]), (0, 0))
        self.assertEqual((self.state(chain), chain.rows()), ("active", rows))
        chain.register(OPERATOR, ids[0], OPERATOR[1], IP + 1)
        # The same deposit with the bounce flag comes back, and the account is frozen.
        chain.accounts[REGISTRY] = before
        tx = chain.send(message(account("anyone"), REGISTRY, None, 20 * TOS, bounce=True))
        self.assertEqual([m["bounced"] for m in tx["messages"]], [True])
        self.assertGreater(tx["due"], DELETE_DUE_LIMIT)
        self.assertEqual(self.state(chain), "frozen")

    def test_debt_freezes_the_account_and_a_deposit_restores_it(self):
        me, other = members("debt", 2)
        chain = self.chain((), [me, other], balance=60_000_000)
        chain.register(of(me), me, OPERATOR[1])
        chain.register(of(other), other, other, IP + 9)
        rows = chain.rows()
        self.assertEqual(account_state(chain.accounts[REGISTRY])[0], "active")

        # In debt but below the limit: the rows are readable and can be changed.
        chain.advance(2 * DAY)
        tx = chain.register(OPERATOR, me, OPERATOR[1], sent_back=True)
        self.assertGreater(tx["rent"], 0)
        self.assertEqual(account_state(chain.accounts[REGISTRY])[0], "active")
        self.assertEqual(chain.rows(), rows)
        last_state = native.state_init(CODE, chain.data(REGISTRY))

        # The first message after the debt passed the limit freezes it and is sent back.
        chain.advance(10 * DAY)
        tx = chain.send(message(OPERATOR, REGISTRY, registration(me, OPERATOR[1]), TOS // 2))
        self.assertIsNone(tx["exit"])
        self.assertEqual([m["bounced"] for m in tx["messages"]], [True])
        status, state_hash, _ = account_state(chain.accounts[REGISTRY])
        self.assertEqual(status, "frozen")
        self.assertEqual(state_hash, int.from_bytes(last_state.hash, "big"))

        # Another state is not accepted; the last one brings every row back.
        empty = native.state_init(CODE, table())
        anyone = account("anyone")
        chain.send(message(anyone, REGISTRY, None, 20 * TOS, False, init=empty))
        self.assertEqual(account_state(chain.accounts[REGISTRY])[0], "frozen")
        tx = chain.send(message(anyone, REGISTRY, None, 20 * TOS, False, init=last_state))
        self.assertEqual((tx["exit"], tx["aborted"]), (0, False))
        self.assertEqual(account_state(chain.accounts[REGISTRY])[0], "active")
        self.assertGreater(chain.balance(REGISTRY), 19 * TOS)
        self.assertEqual(chain.rows(), rows)

        # And everyone has the rights they had.
        chain.register(STRANGER, me, STRANGER[1], exit_code=NOT_AUTHORIZED)
        chain.register(of(other), me, other, exit_code=NOT_AUTHORIZED)
        chain.register(OPERATOR, me, OPERATOR[1], IP + 1)
        chain.register(of(me), me, SUCCESSOR[1], IP + 1)
        chain.register(OPERATOR, me, OPERATOR[1], exit_code=NOT_AUTHORIZED)
        self.assertEqual(
            chain.rows(), {me: (IP + 1, PORT, SUCCESSOR[1]), other: (IP + 9, PORT, other)}
        )


class Vectors(RegistryTest):
    """validator-registry-vectors.json, the constants the readers of the contract use."""

    PINNED = SMARTCONT / "validator-registry-vectors.json"

    def test_pinned_vectors_are_this_build(self):
        # A build-consistency check: mutations.py does not count it, since any change to the
        # compiled source makes it fail.
        built = (BUILD / "crypto/smartcont/auto/validator-registry-vectors.json").read_text()
        self.assertEqual(self.PINNED.read_text(), built)
        vectors = json.loads(built)
        self.assertEqual(vectors["code_hash"], CODE.hash.hex())
        self.assertEqual(vectors["code_depth"], CODE.depth)

    def test_pinned_vectors_by_a_second_encoder(self):
        # The same values from the cell codec of this directory, starting from the pinned
        # code hash, the way a reader derives them.
        vectors = json.loads(self.PINNED.read_text())
        self.assertEqual([s["salt"] for s in vectors["initial_states"]], [0, 1])
        prefilled = table({0x55 << 248: (IP, PORT, 0x66 << 248)})
        states = [(s, table(salt=s["salt"])) for s in vectors["initial_states"]]
        addresses = set()
        for state, data in states + [(vectors["prefilled_state"], prefilled)]:
            self.assertEqual(state["data_hash"], data.hash.hex())
            self.assertEqual(state["data_depth"], data.depth)
            # StateInit: two references, five bits 00110 with their completion bit.
            content = bytes([2, 1, 0b00110100])
            for depth in (vectors["code_depth"], data.depth):
                content += depth.to_bytes(2, "big")
            content += bytes.fromhex(vectors["code_hash"]) + data.hash
            self.assertEqual(state["address"], hashlib.sha256(content).hexdigest())
            addresses.add(state["address"])
        self.assertEqual(len(addresses), 3, "another salt or a prefilled row is another address")

        body = registration(0x55 << 248, 0x66 << 248)
        register = vectors["register"]
        self.assertEqual(register["address"], "203.0.113.7:30303")
        self.assertEqual((register["query_id"], register["bits"]), (QUERY_ID, len(body.bits)))
        self.assertEqual(register["validator_id"], f"{0x55 << 248:064x}")
        self.assertEqual(register["operator"], f"{0x66 << 248:064x}")
        self.assertEqual(register["body_hash"], body.hash.hex())

    def test_pinned_relay_vectors_by_a_second_encoder(self):
        vectors = json.loads(self.PINNED.read_text())
        v = vectors["relay"]
        registry = int(vectors["initial_states"][0]["address"], 16)
        adnl_id, operator = 0x77 << 248, 0x66 << 248
        self.assertEqual(
            [v["adnl_id"], v["operator"], v["address"]],
            [f"{x:064x}" for x in (adnl_id, operator)] + ["203.0.113.7:30303"],
        )
        at = v["created_at"]
        data = table(
            {0x55 << 248: (IP, PORT, operator)}, relays={adnl_id: (IP, PORT, operator, at)}
        )
        self.assertEqual(v["table_hash"], data.hash.hex())
        change = relay_change(at, adnl_id, operator, IP, PORT, registry)
        self.assertEqual((v["change_hash"], v["change_bits"]), (change.hash.hex(), 880))
        removal = relay_change(at + 1, adnl_id, 0, 0, 0, registry)
        self.assertEqual(v["removal_hash"], removal.hash.hex())
        signature = Cell().uint(1, 32).ref(Cell().uint(0x99, 8))
        self.assertEqual(v["signature_cell"], signature.hash.hex())
        entry = relay_signature(int(v["signed_set"], 16), v["signed_idx"], signature)
        body = relay_submission(change, {v["position"]: entry})
        self.assertEqual(v["submission_hash"], body.hash.hex())
        self.assertEqual(v["set_address_hash"], relay_address(adnl_id, IP, PORT).hash.hex())


class Scripts(RegistryTest):
    def run_script(self, directory, script, *args):
        include = f"{ROOT}/crypto/fift/lib:{SMARTCONT}:{BUILD}/crypto/smartcont"
        return subprocess.run(
            [str(BUILD / "crypto/fift"), "-I", include, "-s", str(script), *map(str, args)],
            cwd=directory,
            capture_output=True,
            text=True,
        )

    def script(self, directory, script, *args):
        result = self.run_script(directory, script, *args)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        return result.stdout

    def test_scripts_deploy_and_register_through_the_pool(self):
        # The path of an owner: deployment file, registration file, request to the pool.
        # A build-consistency check too, because the scripts embed the code of the build.
        chain = Chain(self, (), [POOL[1]])
        chain.deploy(POOL, POOL_CODE, POOL_DATA, 5 * TOS)
        me, operator = f"-1:{POOL[1]:064x}", f"-1:{OPERATOR[1]:064x}"
        with tempfile.TemporaryDirectory() as tmp:
            out = self.script(tmp, SMARTCONT / "new-validator-registry.fif", 0, "registry")
            self.assertIn(f"-1:{REGISTRY[1]:064x}", out)
            init = from_boc((Path(tmp) / "registry.init.boc").read_bytes())
            self.assertEqual(init.hash, native.state_init(CODE, table()).hash)
            chain.deploy(REGISTRY, init.refs[0], init.refs[1], 100 * TOS)
            # val_registry_config_v1#01 contract_address:bits256 = ValRegistryConfig;
            for salt in (0, 1):
                _, address = address_of(CODE, table(salt=salt))
                self.script(tmp, SMARTCONT / "new-validator-registry.fif", salt, f"value-{salt}")
                value = from_boc((Path(tmp) / f"value-{salt}.param46.boc").read_bytes())
                self.assertEqual(value.hash, Cell().uint(1, 8).uint(address, 256).hash)

            register = SMARTCONT / "validator-registry-register.fif"
            for address, row in (("none", (0, 0)), ("203.0.113.7:30303", (IP, PORT))):
                self.script(tmp, register, 0, me, operator, address, QUERY_ID, "r")
                body = from_boc((Path(tmp) / "r.body.boc").read_bytes())
                self.assertEqual(body.hash, registration(POOL[1], OPERATOR[1], *row).hash)
                self.script(tmp, POOL_DIR / "send-raw-msg.fif", "r.msg.boc", 64)
                request = from_boc((Path(tmp) / "send-raw-msg.boc").read_bytes())
                chain.pool_request(POOL, OWNER, request)
                self.assertEqual(chain.rows(), {POOL[1]: (*row, OPERATOR[1])})

    def test_scripts_refuse_bad_arguments(self):
        good = [0, f"-1:{1:064x}", f"-1:{2:064x}", "203.0.113.7:30303", 7]
        cases = [
            (0, 1 << 32, "32-bit"),
            (0, -1, "32-bit"),
            (1, f"0:{1:064x}", "masterchain"),
            (2, f"0:{2:064x}", "masterchain"),
            (4, 1 << 64, "64-bit"),
            (4, -1, "64-bit"),
        ]
        for text, reason in (
            ("203.0.113:30303", "a.b.c.d:port"),
            ("203.0.113.7", "a.b.c.d:port"),
            ("203.0.113.7.1:30303", "decimal"),
            ("203.0.113.256:30303", "0..255"),
            ("0xcb.0.113.7:30303", "decimal"),
            ("203.0..7:30303", "decimal"),
            ("203.0.113.7:", "decimal"),
            ("203.0.113.7:-1", "decimal"),
            ("203.0.113.7:0", "must not be zero"),
            ("0.0.0.0:30303", "must not be zero"),
            ("203.0.113.7:65536", "1..65535"),
            ("[2001:db8::1]:30303", "a.b.c.d:port"),
        ):
            cases.append((3, text, reason))
        register = SMARTCONT / "validator-registry-register.fif"
        with tempfile.TemporaryDirectory() as tmp:
            self.script(tmp, register, *good)
            self.assertTrue((Path(tmp) / "registration.msg.boc").exists())
            for position, value, reason in cases:
                args = list(good)
                args[position] = value
                result = self.run_script(tmp, register, *args, "bad")
                self.assertNotEqual(result.returncode, 0, args)
                self.assertIn(reason, result.stderr, args)
            result = self.run_script(tmp, SMARTCONT / "new-validator-registry.fif", 1 << 32, "bad")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("32-bit", result.stderr)
            self.assertEqual(list(Path(tmp).glob("bad*")), [])

    def test_pool_code_is_the_one_operators_deploy(self):
        rust = (
            ROOT / "tosctl/src/node-control/contracts/src/nominator/single_nominator.rs"
        ).read_text()
        embedded = [x.lower() for x in re.findall(r'"([0-9a-fA-F]{200,})"', rust)]
        self.assertEqual(embedded, [POOL_CODE_HEX])


if __name__ == "__main__":
    sys.exit(pqtest.run(REPORT, [sys.argv[0], *REST], ARGS.results, ARGS.report))
