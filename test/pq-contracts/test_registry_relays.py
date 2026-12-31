#!/usr/bin/env python3
"""The list of relays in validator-registry.fc, as real masterchain transactions.

usage: test_registry_relays.py --build <build-dir> --signer <test-pq-contracts-sign>

Relay changes carry real ML-DSA signatures by the validators of parameter 34, made over the
bytes a node signs. Chain.registry_receives of test_validator_registry.py checks for every
message what holds for all of them: a refusal changes no data, the sender gets back everything
but the gas and one forwarding fee, and the registry pays nothing but its rent.
"""

import functools
import sys
import tempfile
import unittest
import unittest.mock
from collections import namedtuple
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pqtest  # noqa: E402
import test_validator_registry as registry  # noqa: E402
from cells import LibraryReference  # noqa: E402
from pqtest import MLDSA44, MLDSA65, MLDSA87, ROOT, Cell, make_dict  # noqa: E402
from test_validator_registry import (  # noqa: E402
    BAD_ADDRESS,
    BAD_VALIDATOR_SET,
    CELL_UNDERFLOW,
    CODE,
    DAY,
    FORWARD_PRICE,
    GAS_PRICE,
    IP,
    MASTERCHAIN,
    NOT_AUTHORIZED,
    OPERATOR,
    OUT_OF_GAS,
    PORT,
    QUERY_ID,
    REGISTRY,
    REPORT,
    SENDER_WORKCHAIN,
    STRANGER,
    SUCCESSOR,
    TOS,
    VALUE_TOO_LOW,
    YEAR,
    account,
    address_of,
    members,
    message,
    native,
    of,
    relay_address,
    relay_change,
    relay_signature,
    relay_submission,
    table,
)

EXOTIC_CELL = 63
BAD_RELAY_CHANGE = 104
OTHER_REGISTRY = 106
NOT_VALID_NOW = 107
SUPERSEDED = 108
NO_SUCH_VALIDATOR = 109
BAD_SIGNATURE = 111
NOT_ENOUGH_WEIGHT = 112
TOO_MANY_RELAYS = 117

MAX_RELAYS, MAX_RELAY_ROWS = 16, 32
LIFETIME = 7 * DAY
SETS_OF_21 = 21
SUITE_NAMES = {MLDSA44: "ML-DSA-44", MLDSA65: "ML-DSA-65", MLDSA87: "ML-DSA-87"}

# The contract's own allowances: what a relay change has to pay for in advance.
GAS_CHANGE = 420_000
GAS_SIGNATURE = {MLDSA44: 13_000, MLDSA65: 25_000, MLDSA87: 25_000}
GAS_LIMIT = 1_000_000  # of an ordinary masterchain account, configuration parameter 20
MAX_EXTERNAL_MESSAGE = 65_535  # bytes, configuration parameter 43

T = native.NOW
RELAY, OTHER_RELAY = (account(name)[1] for name in ("relay", "other relay"))
CONTEXT = b"TOS-VALIDATOR-CONFIG-VOTE-v1"

Seat = namedtuple("Seat", "id key suite weight", defaults=(MLDSA44, 1000))


def seats(count, first=0, suite=MLDSA44, weight=1000):
    ids = members("seat", first + count)[first:]
    return [Seat(v, first + i, suite, weight) for i, v in enumerate(ids)]


def descriptor(seat):
    key = pqtest.public_key(seat.key, seat.suite)
    c = Cell().uint(0xB3, 8).uint(seat.id, 256).uint(seat.suite, 16)
    c.uint(pqtest.key_id(key, seat.suite), 256).ref(pqtest.stored(key))
    return c.uint(seat.weight, 64).uint(seat.id ^ 1, 256)


def set_of(seated, since=T - 100):
    c = Cell().uint(0x12, 8).uint(since, 32).uint(since + 60000, 32)
    c.uint(len(seated), 16).uint(len(seated), 16).uint(sum(s.weight for s in seated), 64)
    return c.maybe(make_dict({i: descriptor(s) for i, s in enumerate(seated)}, 16))


def preimage(signed_set, validator_id, position, cell_hash, network=native.GLOBAL_ID):
    """What a node signs when it votes for a cell, by its hash (pq::config_vote_preimage)."""
    return (
        (0x5051564F).to_bytes(4, "big")
        + network.to_bytes(4, "big", signed=True)
        + signed_set.to_bytes(32, "big")
        + validator_id.to_bytes(32, "big")
        + position.to_bytes(2, "big")
        + cell_hash
    )


class RelayChain(registry.Chain):
    """A chain whose current validators have real keys."""

    def seat(self, seated, since=None):
        self.seated = seated
        self.current_set = set_of(seated, self.now - 100 if since is None else since)
        self.configuration[34] = Cell().ref(self.current_set)
        self.restart()

    def signature(self, position, cell, **other):
        """(signed_set, signed_idx, signature) of the validator at a position today."""
        seat = other.pop("seat", self.seated[position])
        signed_set = int.from_bytes(self.current_set.hash, "big")
        signed = preimage(signed_set, seat.id, position, cell.hash, **other)
        signature = pqtest.sign(seat.key, signed, CONTEXT, seat.suite)
        return relay_signature(signed_set, position, pqtest.stored(signature))

    def signatures(self, cell, positions):
        return {p: self.signature(p, cell) for p in positions}

    def submit(self, change, signatures, exit_code=0, sender=STRANGER, value=TOS // 2, **options):
        """`signatures`: a number of validators from the first one, positions, or entries."""
        if isinstance(signatures, int):
            signatures = range(signatures)
        if not isinstance(signatures, dict):
            signatures = self.signatures(change, signatures)
        body = relay_submission(change, signatures)
        cell = message(sender, REGISTRY, body, value, options.pop("bounce", True))
        return self.registry_receives(cell, exit_code, **options)

    def least_value(self, suite, count):
        """What the contract itself answers, at the prices of this chain."""
        numbers = [count, 0] if suite == MLDSA44 else [0, count]
        configuration = make_dict(self.configuration, 32)
        with unittest.mock.patch.object(native, "config", lambda *_: configuration):
            code, stack = pqtest.get_method(
                CODE, table(), REGISTRY, "get_min_relay_change_value", numbers, 17
            )
        self.test.assertEqual((code, len(stack)), (0, 1))
        return stack[0]

    def move(self, sender, adnl_id, ipv4, port=PORT, exit_code=0):
        cell = message(sender, REGISTRY, relay_address(adnl_id, ipv4, port), TOS // 2)
        return self.registry_receives(cell, exit_code)


def add(created_at, adnl_id=RELAY, operator=OPERATOR[1], ipv4=IP, port=PORT, **options):
    return relay_change(created_at, adnl_id, operator, ipv4, port, **options)


def remove(created_at, adnl_id=RELAY, **options):
    return relay_change(created_at, adnl_id, 0, 0, 0, **options)


def changed(entry, **fields):
    """An entry of the dictionary of signatures with another field."""
    s = entry.slice()
    signed_set, signed_idx, signature = s.uint(256), s.uint(16), s.ref()
    return relay_signature(
        fields.get("signed_set", signed_set),
        fields.get("signed_idx", signed_idx),
        fields.get("signature", signature),
    )


def list_of(in_use, removed=0, at=T - 1000):
    """A list with relays in use and removed ones."""
    ids = members("relay in use", in_use), members("removed relay", removed)
    rows = {v: (IP, PORT, OPERATOR[1], at) for v in ids[0]}
    return rows | {v: (0, 0, 0, at) for v in ids[1]}


class RelayTest(unittest.TestCase):
    maxDiff = None

    def chain(self, seated=6, relays=None, rows=None, balance=100 * TOS, version=16):
        chain = RelayChain(self)
        old = chain.configuration[8].refs[0].slice()
        old.uint(8 + 32)
        version_cell = Cell().uint(0xC4, 8).uint(version, 32).uint(old.uint(64), 64)
        chain.configuration[8] = Cell().ref(version_cell)
        chain.seat(seats(seated) if isinstance(seated, int) else seated)
        data = table(rows, relays=relays)
        chain.set_registry(data, balance)
        return chain


class Weight(RelayTest):
    def test_addition_needs_more_than_two_thirds_and_removal_more_than_half(self):
        for count, to_add, to_remove in (
            (1, 1, 1),
            (2, 2, 2),
            (3, 3, 2),
            (4, 3, 3),
            (5, 4, 3),
            (6, 5, 4),
        ):
            with self.subTest(validators=count):
                chain = self.chain(count)
                change = add(T)
                chain.submit(change, to_add - 1, NOT_ENOUGH_WEIGHT)
                self.assertEqual(chain.relays(), {})
                chain.submit(change, to_add)
                self.assertEqual(chain.relays(), {RELAY: (IP, PORT, OPERATOR[1], T)})
                # Replacing the row is an addition as well.
                chain.advance(1)
                chain.submit(add(T + 1, operator=SUCCESSOR[1]), to_add - 1, NOT_ENOUGH_WEIGHT)
                chain.submit(remove(T + 1), to_remove - 1, NOT_ENOUGH_WEIGHT)
                chain.submit(remove(T + 1), to_remove)
                self.assertEqual(chain.relays(), {RELAY: (0, 0, 0, T + 1)})

    def test_weights_count_and_not_heads(self):
        weights = (5, 3, 1, 1, 1, 1)  # 12: addition above 8, removal above 6
        chain = self.chain([s._replace(weight=w) for s, w in zip(seats(6), weights)])
        chain.submit(add(T), (0, 1), NOT_ENOUGH_WEIGHT)  # exactly two thirds
        chain.submit(add(T), (1, 2, 3, 4, 5), NOT_ENOUGH_WEIGHT)  # five of six heads
        chain.submit(add(T), (0, 1, 2))
        chain.advance(1)
        chain.submit(remove(T + 1), (0, 2), NOT_ENOUGH_WEIGHT)  # exactly a half
        chain.submit(remove(T + 1), (0, 2, 5))

    def test_no_signature_at_all(self):
        chain = self.chain(1)
        for change in (add(T), remove(T)):
            chain.submit(change, {}, NOT_ENOUGH_WEIGHT)


class Validators(RelayTest):
    def test_only_validators_of_the_present_set_count(self):
        old = seats(6)
        chain = self.chain(old)
        change = add(T)
        first = chain.signatures(change, range(5))
        # Two leave, one moves from position 4 to 1, and two new ones come.
        chain.advance(3600)
        chain.seat([old[0], old[4], old[2], old[3], *seats(2, first=6)])
        chain.submit(change, first, BAD_SIGNATURE)  # position 1 has another validator now
        chain.submit(change, {0: first[0], 2: first[2], 3: first[3]}, NOT_ENOUGH_WEIGHT)
        # What the one that moved signed at its old position is good at its new one.
        kept = {0: first[0], 1: first[4], 2: first[2], 3: first[3]}
        chain.submit(change, kept, NOT_ENOUGH_WEIGHT)
        chain.submit(change, {**kept, 5: first[1]}, BAD_SIGNATURE)  # one that left
        # Across two sets: four signatures of the first and one of the second.
        chain.submit(change, {**kept, 5: chain.signature(5, change)})
        self.assertIn(RELAY, chain.relays())

    def test_the_present_weight_counts(self):
        chain = self.chain(3)
        change = add(T)
        signed = chain.signatures(change, (0, 1))
        chain.submit(change, signed, NOT_ENOUGH_WEIGHT)
        chain.seat([seats(3)[0]._replace(weight=3000), *seats(3)[1:]])  # 4000 of 5000
        chain.submit(change, signed)

    def test_a_smaller_set_has_no_such_position(self):
        chain = self.chain(6)
        change = add(T)
        signed = chain.signatures(change, range(6))
        chain.seat(seats(5))
        chain.submit(change, signed, NO_SUCH_VALIDATOR)
        del signed[5]
        chain.submit(change, signed)

    def test_the_present_key_counts(self):
        before = seats(3)
        chain = self.chain(before)
        change = add(T)
        signed = chain.signatures(change, range(3))
        after = [before[0]._replace(key=200), *before[1:]]
        untouched = chain.accounts[REGISTRY]
        chain.submit(change, signed)
        chain.accounts[REGISTRY] = untouched
        chain.seat(after)
        chain.submit(change, signed, BAD_SIGNATURE)
        chain.submit(change, {**signed, 0: chain.signature(0, change)})

    def test_every_signature_must_be_right(self):
        chain = self.chain(6)
        change = add(T)
        good = chain.signatures(change, range(5))
        s = good[2].slice()
        signed_set, _, stored = s.uint(256), s.uint(16), s.ref()
        chain_of = stored.refs[0]
        flipped = Cell("01"[chain_of.bits[0] == "0"] + chain_of.bits[1:], chain_of.refs)
        bad = {
            "of another validator": good[1],
            "of another position": changed(good[2], signed_idx=3),
            "of another set": changed(good[2], signed_set=signed_set ^ 1),
            "one bit": changed(good[2], signature=Cell(stored.bits, [flipped])),
            "for another change": chain.signature(2, add(T, ipv4=IP + 1)),
            "for another network": chain.signature(2, change, network=native.GLOBAL_ID + 1),
        }
        for name, entry in bad.items():
            with self.subTest(name):
                chain.submit(change, {**good, 2: entry}, BAD_SIGNATURE)
        # Also when the others are enough without it.
        chain.submit(change, {**good, 5: good[0]}, BAD_SIGNATURE)
        self.assertEqual(chain.relays(), {})
        chain.submit(change, good)

    def test_malformed_signatures(self):
        chain = self.chain(1)
        change = add(T)
        good = chain.signature(0, change)
        signature = good.refs[0]
        short = pqtest.stored(bytes(2419))
        for entry, code in (
            (Cell(good.bits + "0", good.refs), CELL_UNDERFLOW),
            (Cell(good.bits, [*good.refs, Cell()]), CELL_UNDERFLOW),
            (Cell(good.bits[:-1], good.refs), CELL_UNDERFLOW),
            (Cell(good.bits), CELL_UNDERFLOW),
            (changed(good, signature=short), CELL_UNDERFLOW),
            (changed(good, signature=signature.refs[0]), CELL_UNDERFLOW),
            (changed(good, signature=Cell(signature.bits + "0", signature.refs)), CELL_UNDERFLOW),
            (
                changed(good, signature=Cell(signature.bits, [*signature.refs, Cell()])),
                CELL_UNDERFLOW,
            ),
        ):
            chain.submit(change, {0: entry}, code)

    def test_the_length_beside_a_signature_is_not_read(self):
        # The instruction measures the bytes. A wrong length neither helps nor hurts.
        change = add(T)
        for length in (0, 2419, 2421, 2**32 - 1):
            chain = self.chain(1)
            good = chain.signature(0, change)
            other = Cell().uint(length, 32).ref(good.refs[0].refs[0])
            chain.submit(change, {0: changed(good, signature=other)})
            self.assertIn(RELAY, chain.relays())

    def test_the_bytes_of_a_signature_have_one_encoding(self):
        chain = self.chain(1)
        change = add(T)
        good = chain.signature(0, change)
        whole = good.refs[0].refs[0]
        self.assertEqual(len(whole.bits), 127 * 8)

        def with_bytes(chain_of):
            return changed(good, signature=Cell().uint(2420, 32).ref(chain_of))

        # The same bytes, cut elsewhere: the first cell has one byte less, the second is new.
        shifted = Cell(whole.bits[:-8], [Cell(whole.bits[-8:], whole.refs)])
        # A cell without bytes after the last one.
        cells = [whole]
        while cells[-1].refs:
            cells.append(cells[-1].refs[0])
        longer = Cell()
        for cell in reversed(cells):
            longer = Cell(cell.bits, [longer])
        library = LibraryReference(int.from_bytes(whole.hash, "big"))
        exotic_tail = Cell(
            whole.bits, [LibraryReference(int.from_bytes(whole.refs[0].hash, "big"))]
        )
        for name, entry in {
            "cut elsewhere": with_bytes(shifted),
            "an empty last cell": with_bytes(longer),
            "a second reference": with_bytes(Cell(whole.bits, [*whole.refs, Cell()])),
            "not whole bytes": with_bytes(Cell(whole.bits[:-1], whole.refs)),
            "exotic": with_bytes(library),
            "exotic further on": with_bytes(exotic_tail),
            "exotic outside": changed(good, signature=library),
        }.items():
            # The transaction holds the message, so reading it back meets the exotic cell too.
            reads = functools.partial(native.from_boc, allow_library=True)
            patches = [
                unittest.mock.patch.object(module, "from_boc", reads)
                for module in (native, registry)
            ]
            with self.subTest(name), patches[0], patches[1]:
                code = EXOTIC_CELL if name == "exotic outside" else CELL_UNDERFLOW
                chain.submit(change, {0: entry}, code)
        self.assertEqual(chain.relays(), {})
        chain.submit(change, {0: with_bytes(whole)})

    def test_an_unexpected_validator_set(self):
        chain = self.chain(1)
        change = add(T)
        signed = chain.signatures(change, [0])
        good = descriptor(chain.seated[0])
        other_form = Cell(f"{0x73:08b}" + good.bits[8:], good.refs)
        header = chain.current_set.bits
        for value, code in (
            (None, NO_SUCH_VALIDATOR),
            (Cell(f"{0x11:08b}" + header[8:], chain.current_set.refs), BAD_VALIDATOR_SET),
            (Cell(header, [make_dict({0: other_form}, 16)]), BAD_VALIDATOR_SET),
        ):
            chain.configuration.pop(34, None)
            if value is not None:
                chain.configuration[34] = Cell().ref(value)
            chain.restart()
            chain.submit(change, signed, code)

    def test_all_three_suites(self):
        for suite in (MLDSA44, MLDSA65, MLDSA87):
            with self.subTest(SUITE_NAMES[suite]):
                chain = self.chain(seats(3, suite=suite), version=17)
                self.assertEqual(chain.submit(add(T), 3)["verifications"], 3)
        mixed = [seats(1)[0], seats(1, 1, MLDSA65)[0], seats(1, 2, MLDSA87)[0]]
        chain = self.chain(mixed, version=17)
        chain.submit(add(T), 3)
        self.assertIn(RELAY, chain.relays())


class Order(RelayTest):
    """For one relay the newest file wins, whatever the order of signing and submitting."""

    def test_an_older_file_cannot_come_back(self):
        for with_new_sets in (False, True):
            with self.subTest(with_new_sets=with_new_sets):
                first = seats(3)
                chain = self.chain(first)
                a, b, c = add(T + 200), add(T + 300, ipv4=IP + 1), add(T + 250, ipv4=IP + 2)
                signed = {id(x): chain.signatures(x, range(3)) for x in (a, b, c)}
                original = chain.current_set
                chain.advance(400)

                def submit(change, exit_code=0):
                    if with_new_sets:
                        # Another set comes and goes, and then the first one is put back
                        # exactly as it was.
                        chain.seat(seats(3, first=10))
                        chain.submit(change, signed[id(change)], BAD_SIGNATURE)
                        chain.seat(first, since=T - 100)
                        self.assertEqual(chain.current_set.hash, original.hash)
                    chain.submit(change, signed[id(change)], exit_code)

                chain.submit(c, signed[id(c)])
                chain.submit(a, signed[id(a)], SUPERSEDED)
                chain.submit(c, signed[id(c)], SUPERSEDED)
                submit(b)
                self.assertEqual(chain.relays()[RELAY], (IP + 1, PORT, OPERATOR[1], T + 300))
                for old in (c, a, b):
                    chain.submit(old, signed[id(old)], SUPERSEDED)

    def test_a_removed_relay_does_not_come_back(self):
        chain = self.chain(3)
        addition, removal = add(T), remove(T + 1)
        signed = chain.signatures(addition, range(3))
        chain.submit(addition, signed)
        chain.advance(1)
        chain.submit(removal, 2)
        for _ in range(2):
            chain.submit(addition, signed, SUPERSEDED)
            chain.seat(seats(3))
        self.assertEqual(chain.relays(), {RELAY: (0, 0, 0, T + 1)})
        # The validators can want it again.
        chain.advance(1)
        chain.submit(add(T + 2), 3)
        self.assertEqual(chain.relays(), {RELAY: (IP, PORT, OPERATOR[1], T + 2)})

    def test_two_files_of_the_same_second(self):
        for first, second in ((IP, IP + 1), (IP + 1, IP)):
            chain = self.chain(3)
            chain.submit(add(T, ipv4=first), 3)
            chain.submit(add(T, ipv4=second), 3, SUPERSEDED)
            chain.submit(remove(T), 3, SUPERSEDED)
            self.assertEqual(chain.relays()[RELAY][0], first)

    def test_removal_of_a_relay_that_is_not_listed_cancels_older_additions(self):
        chain = self.chain(3)
        chain.advance(1)
        chain.submit(remove(T + 1), 2)
        chain.submit(add(T), 3, SUPERSEDED)
        self.assertEqual(chain.relays(), {RELAY: (0, 0, 0, T + 1)})

    def test_replacing_the_operator_and_removing(self):
        # Both ways to write the two files, both ways to submit them. The operator moves the
        # relay in between, which changes nothing.
        replacement, removal = {}, {}
        for at in (T + 1, T + 2):
            replacement[at], removal[at] = add(at, operator=SUCCESSOR[1]), remove(at)
        gone, successor = (0, 0, 0, T + 2), (IP, PORT, SUCCESSOR[1], T + 2)
        for older, newer, expected in (
            (replacement[T + 1], removal[T + 2], gone),
            (removal[T + 1], replacement[T + 2], successor),
        ):
            for order in ((older, newer), (newer, older)):
                chain = self.chain(3)
                chain.submit(add(T), 3)
                chain.advance(2)
                for step in (1, 2, 3):
                    chain.move(OPERATOR, RELAY, IP + step)
                chain.submit(order[0], 3)
                chain.submit(order[1], 3, 0 if order[1] is newer else SUPERSEDED)
                self.assertEqual(chain.relays(), {RELAY: expected})

    def test_changes_of_two_relays_do_not_touch_each_other(self):
        chain = self.chain(3)
        chain.advance(10)
        chain.submit(add(T + 5), 3)
        chain.submit(add(T, OTHER_RELAY, ipv4=IP + 1), 3)
        self.assertEqual(set(chain.relays()), {RELAY, OTHER_RELAY})


class Time(RelayTest):
    def test_a_file_is_good_for_seven_days(self):
        chain = self.chain(3)
        changes = [add(T + 1, v, ipv4=IP + i) for i, v in enumerate(members("timed", 2))]
        signed = [chain.signatures(c, range(3)) for c in changes]
        chain.submit(changes[0], signed[0], NOT_VALID_NOW)
        chain.advance(1)
        chain.submit(changes[0], signed[0])
        chain.advance(LIFETIME - 1)
        before = chain.accounts[REGISTRY]
        chain.submit(changes[1], signed[1])
        chain.accounts[REGISTRY] = before
        chain.advance(1)
        listed = chain.relays()
        chain.submit(changes[1], signed[1], NOT_VALID_NOW)
        self.assertEqual(chain.relays(), listed)
        for created_at in (0, (1 << 32) - 1):
            chain.submit(add(created_at), 3, NOT_VALID_NOW)

    def test_a_removal_is_remembered_until_older_files_have_expired(self):
        chain = self.chain(3)
        chain.advance(1)
        chain.submit(add(T), 3)
        chain.submit(remove(T + 1), 3)
        addition = add(T)
        signed = chain.signatures(addition, range(3))
        # The last second of the removal: any other change leaves the row where it is.
        chain.advance(LIFETIME - 1)
        chain.submit(add(chain.now, OTHER_RELAY), 3)
        self.assertEqual(chain.relays().get(RELAY), (0, 0, 0, T + 1))
        chain.submit(addition, signed, NOT_VALID_NOW)
        # The next one: the row goes, and the older file is still refused.
        chain.advance(1)
        chain.submit(add(chain.now, OTHER_RELAY), 3)
        self.assertEqual(set(chain.relays()), {OTHER_RELAY})
        chain.submit(addition, signed, NOT_VALID_NOW)

    def test_the_row_and_the_file_end_in_the_same_second(self):
        # An addition written one second before the removal is good for as long as the row of
        # the removal is there, less that second. Without the row it would succeed.
        chain = self.chain(3)
        addition = add(T)
        signed = chain.signatures(addition, range(3))
        chain.advance(1)
        chain.submit(remove(T + 1), 3)
        chain.advance(LIFETIME - 2)  # the last second of the addition
        chain.submit(add(chain.now, OTHER_RELAY), 3)
        chain.submit(addition, signed, SUPERSEDED)

    def test_a_relay_in_use_never_expires(self):
        chain = self.chain(3, relays=list_of(2))
        chain.advance(3 * YEAR // 12)
        chain.submit(add(chain.now), 3)
        self.assertEqual(len(chain.relays()), 3)


class Limits(RelayTest):
    def test_the_seventeenth_relay(self):
        chain = self.chain(3, relays=list_of(MAX_RELAYS - 1))
        chain.submit(add(T), 3)
        tx = chain.submit(add(T, OTHER_RELAY), 3, TOO_MANY_RELAYS)
        self.assertEqual(tx["verifications"], 0)
        # Rows that are there can be replaced and removed, and removing makes room.
        chain.advance(1)
        chain.submit(add(T + 1, ipv4=IP + 1), 3)
        chain.submit(remove(T + 1, members("relay in use", 1)[0]), 3)
        chain.submit(add(T, OTHER_RELAY), 3)
        in_use = [r for r in chain.relays().values() if r[2]]
        self.assertEqual((len(in_use), len(chain.relays())), (MAX_RELAYS, MAX_RELAYS + 1))
        # A removed one comes back only when there is room.
        returning = add(chain.now + 1, members("relay in use", 1)[0])
        chain.advance(1)
        chain.submit(returning, 3, TOO_MANY_RELAYS)

    def test_a_list_full_of_removed_relays(self):
        relays = list_of(MAX_RELAYS, MAX_RELAY_ROWS - MAX_RELAYS, at=T)
        some = members("relay in use", 2)
        chain = self.chain(3, relays=relays)
        # Every removal is still needed, so a new id waits, whatever the change.
        chain.advance(LIFETIME - 1)
        now = chain.now
        chain.submit(remove(now), 3, TOO_MANY_RELAYS)
        self.assertEqual(chain.relays(), relays)
        # What is listed can still be removed; it takes no other row.
        chain.submit(remove(now, some[0]), 3)
        chain.submit(add(now), 3, TOO_MANY_RELAYS)
        self.assertEqual(len(chain.relays()), MAX_RELAY_ROWS)
        # One second later the old removals are not needed any more.
        chain.advance(1)
        chain.submit(add(now + 1), 3)
        expected = {k: v for k, v in relays.items() if v[2] and k != some[0]}
        expected |= {some[0]: (0, 0, 0, now), RELAY: (IP, PORT, OPERATOR[1], now + 1)}
        self.assertEqual(chain.relays(), expected)


class Files(RelayTest):
    """What the validators sign."""

    def refused_first(self, chain, change, code):
        """Refused before any signature is looked at, with enough good ones."""
        self.assertEqual(chain.submit(change, len(chain.seated), code)["verifications"], 0)

    def test_malformed_files(self):
        chain = self.chain(3)
        good = add(T)
        self.assertEqual(len(good.bits), 880)
        for change, code in (
            (Cell(f"{0x52454C32:032b}" + good.bits[32:]), BAD_RELAY_CHANGE),
            (add(T, 0), BAD_RELAY_CHANGE),
            (relay_change(T, RELAY, 0), BAD_RELAY_CHANGE),  # a removal with an address
            (add(T, port=0), BAD_ADDRESS),
            (add(T, ipv4=0), BAD_ADDRESS),
            (Cell(good.bits + "0"), CELL_UNDERFLOW),
            (Cell(good.bits, [Cell()]), CELL_UNDERFLOW),
            (Cell(good.bits[:-1]), CELL_UNDERFLOW),
            (Cell(), CELL_UNDERFLOW),
        ):
            self.refused_first(chain, change, code)
        self.assertEqual(chain.relays(), {})
        # Without an address: the operator is to add it.
        chain.submit(add(T, ipv4=0, port=0), 3)
        self.assertEqual(chain.relays(), {RELAY: (0, 0, OPERATOR[1], T)})

    def test_a_file_is_for_one_registry(self):
        chain = self.chain(3)
        other = address_of(CODE, table(salt=1))
        for_other = add(T, registry=other[1])
        self.refused_first(chain, for_other, OTHER_REGISTRY)
        # The same file and signatures are good there.
        chain.accounts[other] = native.active_account(other, CODE, table(salt=1))
        body = relay_submission(for_other, chain.signatures(for_other, range(3)))
        self.assertEqual(chain.send(message(STRANGER, other, body, TOS))["exit"], 0)

    def test_refusals_come_before_the_first_signature(self):
        chain = self.chain(3, relays={RELAY: (IP, PORT, OPERATOR[1], T)})
        for change, code in (
            (add(T), SUPERSEDED),
            (add(T + 1), NOT_VALID_NOW),
            (add(T - LIFETIME, OTHER_RELAY), NOT_VALID_NOW),
        ):
            self.refused_first(chain, change, code)

    def test_malformed_submissions(self):
        chain = self.chain(3)
        change = add(T)
        good = relay_submission(change, chain.signatures(change, range(3)))
        for body in (
            Cell(good.bits + "0", good.refs),
            Cell(good.bits, [*good.refs, Cell()]),
            Cell(good.bits[:-1], good.refs),
            Cell(good.bits, good.refs[:1]),
            Cell(good.bits),
            Cell(good.bits[:32]),
        ):
            chain.registry_receives(message(STRANGER, REGISTRY, body, TOS), CELL_UNDERFLOW)
        chain.registry_receives(message(STRANGER, REGISTRY, good, TOS))

    def test_the_signed_bytes_are_those_of_the_node(self):
        vectors = ROOT / "test/pq-native/authorisation-preimage-vectors.tsv"
        lines = [x.split("\t") for x in vectors.read_text().splitlines()]
        (expected,) = [x[2] for x in lines if x[0] == "config-vote"]
        self.assertEqual(
            preimage(
                int("d4" * 32, 16), int("a1" * 32, 16), 7, bytes.fromhex("e5" * 32), network=-239
            ).hex(),
            expected,
        )


class ConfigurationContract(RelayTest):
    """The same validators vote for configuration proposals under the same domain."""

    CONFIG = MASTERCHAIN, int("5" * 64, 16)
    OP_PROPOSE, PROPOSED = 0x6E565052, 0xEE565052
    OP_VOTE, VOTED, NO_PROPOSAL = 0x5051766F, 0xD6745242, 0xD674523F

    def setUp(self):
        self.chain_ = chain = self.chain(3)
        # What a proposal needs besides: two lists of parameters and the rules of voting.
        rules = Cell().uint(0x36, 8)
        for value, width in ((2, 8), (3, 8), (2, 8), (2, 8), (DAY, 32), (90 * DAY, 32), (1, 32)):
            rules.uint(value, width)
        rules.uint(500, 32)
        some_parameters = Cell().ref(make_dict({0: Cell()}, 32))
        chain.configuration[9] = chain.configuration[10] = some_parameters
        chain.configuration[11] = Cell().ref(Cell().uint(0x91, 8).ref(rules).ref(rules))
        chain.restart()
        with tempfile.TemporaryDirectory() as tmp:
            source = ROOT / "crypto/smartcont/config-code.fc"
            code = pqtest.compile_source(source, Path(tmp) / "config.boc")
        data = Cell().ref(make_dict(chain.configuration, 32)).uint(0, 1)
        chain.accounts[self.CONFIG] = native.active_account(self.CONFIG, code, data)

    def propose(self, cell):
        body = Cell().uint(self.OP_PROPOSE, 32).uint(QUERY_ID, 64).uint(20 * DAY, 32)
        return self.chain_.send(message(STRANGER, self.CONFIG, body.ref(cell).uint(0, 1), 9 * TOS))

    def vote(self, position, cell):
        signature = self.chain_.signature(position, cell).refs[0]
        body = Cell().uint(self.OP_VOTE, 32).uint(QUERY_ID, 64).uint(position, 16)
        body.uint(int.from_bytes(cell.hash, "big"), 256).ref(signature)
        tx = self.chain_.send(message(STRANGER, self.CONFIG, body, TOS))
        self.assertEqual((tx["exit"], tx["verifications"]), (0, 1))
        return tx["messages"][0]["body"].uint(32)

    def test_a_vote_for_a_proposal_is_no_signature_for_a_relay(self):
        proposal = Cell().uint(0xF3, 8).sint(-1001, 32).maybe(Cell().uint(7, 32)).uint(0, 1)
        tx = self.propose(proposal)
        self.assertEqual(tx["exit"], 0)
        self.assertEqual(tx["messages"][0]["body"].uint(32), self.PROPOSED)
        self.assertEqual(self.vote(0, proposal), self.VOTED)
        tx = self.chain_.submit(proposal, 3, BAD_RELAY_CHANGE)
        self.assertEqual(tx["verifications"], 0)

    def test_a_signature_for_a_relay_is_no_vote(self):
        change = add(T)
        self.assertEqual(self.propose(change)["exit"], 44)
        self.assertEqual(self.vote(0, change), self.NO_PROPOSAL)
        self.chain_.submit(change, 3)


class Sender(RelayTest):
    def test_the_sender_of_a_submission_does_not_matter(self):
        chain = self.chain(3)
        change = add(T)
        signed = chain.signatures(change, range(3))
        before, outcomes = chain.accounts[REGISTRY], set()
        basechain = account("payer", workchain=0)
        for sender in (STRANGER, OPERATOR, of(chain.seated[0].id), basechain):
            chain.accounts[REGISTRY] = before
            tx = chain.submit(change, signed, sender=sender)
            outcomes.add((tx["returned"], tx["gas"], chain.data(REGISTRY).hash))
        self.assertEqual(len(outcomes), 1)

    def test_only_the_operator_moves_a_relay(self):
        chain = self.chain(3)
        chain.submit(add(T), 3)
        chain.submit(add(T, OTHER_RELAY, STRANGER[1]), 3)
        staking_account = of(chain.seated[0].id)
        for sender, code in (
            (STRANGER, NOT_AUTHORIZED),
            (staking_account, NOT_AUTHORIZED),
            ((0, OPERATOR[1]), SENDER_WORKCHAIN),
        ):
            chain.move(sender, RELAY, IP + 1, exit_code=code)
        chain.move(OPERATOR, RELAY, IP + 1)
        self.assertEqual(chain.relays()[RELAY], (IP + 1, PORT, OPERATOR[1], T))
        self.assertEqual(chain.relays()[OTHER_RELAY], (IP, PORT, STRANGER[1], T))
        chain.move(OPERATOR, RELAY, 0, 0)
        self.assertEqual(chain.relays()[RELAY], (0, 0, OPERATOR[1], T))
        chain.move(OPERATOR, RELAY, IP, 0, exit_code=BAD_ADDRESS)
        chain.move(OPERATOR, RELAY, 0, PORT, exit_code=BAD_ADDRESS)
        chain.move(OPERATOR, account("nobody")[1], IP, exit_code=NOT_AUTHORIZED)
        # A successor by the vote of the validators, and then no relay at all.
        chain.advance(1)
        chain.submit(add(T + 1, operator=SUCCESSOR[1]), 3)
        chain.move(OPERATOR, RELAY, IP + 2, exit_code=NOT_AUTHORIZED)
        chain.move(SUCCESSOR, RELAY, IP + 2)
        chain.advance(1)
        chain.submit(remove(T + 2), 3)
        for sender in (SUCCESSOR, (MASTERCHAIN, 0)):
            chain.move(sender, RELAY, IP + 3, exit_code=NOT_AUTHORIZED)
        self.assertEqual(chain.relays()[RELAY], (0, 0, 0, T + 2))

    def test_malformed_moves(self):
        chain = self.chain(1, relays=list_of(1))
        adnl_id = members("relay in use", 1)[0]
        good = relay_address(adnl_id, IP + 1, PORT)
        for body in (
            Cell(good.bits + "0"),
            Cell(good.bits, [Cell()]),
            Cell(good.bits[:-1]),
        ):
            chain.registry_receives(message(OPERATOR, REGISTRY, body, TOS), CELL_UNDERFLOW)
        chain.registry_receives(message(OPERATOR, REGISTRY, good, TOS))


def least_value(suite, count):
    return (GAS_CHANGE + count * GAS_SIGNATURE[suite]) * GAS_PRICE + FORWARD_PRICE


def bytes_of(cell):
    """The size of a bag of cells as it is sent, with its checksum."""
    return len(cell.boc()) + 4


def wallet_messages(body):
    """The complete external message to the wallet of the payer, for each kind of payer. The
    shapes are those of wallet-v3 and of the self-paying wallets with a post-quantum key."""
    order = Cell().uint(0x18, 6).addr(REGISTRY).coins(TOS // 2).uint(1, 107).ref(body)
    signed = Cell().raw(bytes(range(64))).uint(1, 32).uint(T, 32).uint(1, 32).uint(3, 8)
    yield "Ed25519", native.external(STRANGER, signed.ref(order))
    actions = Cell().uint(0x0EC3C86D, 32).uint(3, 8).ref(Cell()).ref(order)
    request = Cell().uint(0x51535032, 32).uint(1, 32).uint(1, 256).addr(STRANGER).uint(1, 256)
    request.uint(1, 8).uint(1, 64).uint(1, 64).uint(T, 32).uint(0, 8)
    request.ref(Cell().uint(0x45584543, 32).ref(actions))
    for suite, name in SUITE_NAMES.items():
        signature = pqtest.sign(0, b"payer", b"", suite)
        body = Cell().ref(request).ref(pqtest.stored(signature))
        yield name, native.external((0, STRANGER[1]), body)


class Costs(RelayTest):
    def full(self, suite, rows=63):
        """21 validators, a full list whose removed relays can all be forgotten, and rows."""
        ids = members("validator row", rows)
        relays = list_of(MAX_RELAYS - 1, MAX_RELAY_ROWS - MAX_RELAYS + 1, at=T - LIFETIME)
        validators = {v: (IP, PORT, v) for v in ids}
        return self.chain(seats(SETS_OF_21, suite=suite), relays, validators, version=17)

    def test_gas_and_size_by_suite_and_number_of_signatures(self):
        for suite, name in SUITE_NAMES.items():
            chain = self.full(suite)
            before = chain.accounts[REGISTRY]
            for count in (1, 5, 11, 15, 21):
                with self.subTest(name, signatures=count):
                    chain.accounts[REGISTRY] = before
                    # A removal of one relay in use; 11 signatures are enough for it.
                    change = remove(T, members("relay in use", 1)[0])
                    signed = chain.signatures(change, range(count))
                    value = least_value(suite, count)
                    code = 0 if count >= 11 else NOT_ENOUGH_WEIGHT
                    tx = chain.submit(change, signed, code, value=value)
                    self.assertEqual(tx["verifications"], count)
                    # The least value covers every message, and one signature less does not.
                    self.assertLess(tx["gas"], GAS_CHANGE + count * GAS_SIGNATURE[suite])
                    self.assertLess(tx["gas"], GAS_LIMIT)
                    body = relay_submission(change, signed)
                    sizes = {k: bytes_of(m) for k, m in wallet_messages(body)}
                    depth = max(m.depth for _, m in wallet_messages(body))
                    self.assertLess(depth, 512)
                    REPORT[f"{name}, {count} signatures"] = {
                        "gas": tx["gas"],
                        "gas paid in advance": GAS_CHANGE + count * GAS_SIGNATURE[suite],
                        "bytes of the wallet message by payer": sizes,
                        "fits": sorted(k for k, v in sizes.items() if v <= MAX_EXTERNAL_MESSAGE),
                    }

    def test_usual_changes(self):
        chain = self.chain(6)
        chain.submit(add(T, OTHER_RELAY), 5)
        gas = {"add the second relay, 5 signatures": chain.submit(add(T), 5)["gas"]}
        gas["the operator moves a relay"] = chain.move(OPERATOR, RELAY, IP + 1)["gas"]
        chain.advance(1)
        gas["remove a relay, 4 signatures"] = chain.submit(remove(T + 1), 4)["gas"]
        REPORT["6 validators, ML-DSA-44"] = gas
        self.assertLess(max(gas.values()), 50_000)

    def test_the_least_value_is_enough_for_the_most_expensive_list(self):
        # Each id differs from the rest at one bit further on, so the dictionary is a chain. All
        # 32 rows are forgotten, the deepest first, while the new one is the deepest of all.
        ids = [1 << (255 - i) for i in range(MAX_RELAY_ROWS + 1)]
        old = {v: (0, 0, 0, T - LIFETIME) for v in ids[:-1]}
        change = remove(T, ids[-1])
        for suite, name in SUITE_NAMES.items():
            for validators, count in ((1, 1), (SETS_OF_21, 11), (SETS_OF_21, SETS_OF_21)):
                with self.subTest(name, validators=validators, signatures=count):
                    chain = self.chain(seats(validators, suite=suite), old, version=17)
                    signed = chain.signatures(change, range(count))
                    value = chain.least_value(suite, count)
                    chain.submit(change, signed, VALUE_TOO_LOW, value=value - 1)
                    tx = chain.submit(change, signed, value=value)
                    self.assertEqual(chain.relays(), {ids[-1]: (0, 0, 0, T)})
                    self.assertLess(value, GAS_LIMIT * GAS_PRICE)
                    REPORT[f"most expensive list, {count} {name} signatures"] = tx["gas"]

    def test_more_than_the_change_needs_comes_back(self):
        # registry_receives checks that the sender pays for the gas and nothing else.
        costs = set()
        for value in (least_value(MLDSA44, 5), TOS // 2, 5 * TOS):
            chain = self.chain(6)
            tx = chain.submit(add(T), 5, value=value)
            costs.add((tx["gas"], value - tx["returned"]))
        ((gas, cost),) = costs
        self.assertEqual(cost, gas * GAS_PRICE + FORWARD_PRICE)
        self.assertLess(gas, 50_000)

    def test_most_signatures_in_one_external_message(self):
        for suite, name in SUITE_NAMES.items():
            entry = relay_signature(1, 1, pqtest.stored(pqtest.sign(0, b"entry", b"", suite)))
            most = {}
            for count in range(1, 30):
                # Different cells, as in a real submission: equal ones would be sent once.
                entries = {}
                for i in range(count):
                    signature = pqtest.sign(i, b"entry", b"", suite)
                    entries[i] = changed(entry, signature=pqtest.stored(signature))
                for payer, cell in wallet_messages(relay_submission(add(T), entries)):
                    if bytes_of(cell) <= MAX_EXTERNAL_MESSAGE:
                        most[payer] = count
            REPORT[f"{name}, most signatures by payer"] = most
            # The gas of a transaction never is the lower limit.
            gas = GAS_CHANGE + max(most.values()) * GAS_SIGNATURE[suite]
            self.assertLess(gas, GAS_LIMIT)

    def test_the_value_is_checked_before_each_signature(self):
        for suite in SUITE_NAMES:
            chain = self.chain(seats(3, suite=suite), version=17)
            change = add(T)
            signed = chain.signatures(change, range(3))
            floor = least_value(suite, 0)
            tx = chain.submit(change, signed, VALUE_TOO_LOW, value=floor - 1)
            self.assertEqual(tx["verifications"], 0)
            # Also without a signature, whose price would refuse it as well.
            chain.submit(change, {}, VALUE_TOO_LOW, value=floor - 1)
            chain.submit(change, {}, NOT_ENOUGH_WEIGHT, value=floor)
            for paid in (0, 1, 2):
                value = least_value(suite, paid + 1) - 1
                tx = chain.submit(change, signed, VALUE_TOO_LOW, value=value)
                self.assertEqual(tx["verifications"], paid)
            self.assertEqual(chain.relays(), {})
            chain.submit(change, signed, value=least_value(suite, 3))

    def test_the_least_value_is_public(self):
        for narrow, wide in ((0, 0), (15, 0), (0, 13), (2, 3)):
            result = pqtest.get_method(
                CODE, table(), REGISTRY, "get_min_relay_change_value", [narrow, wide]
            )
            # The prices of this test configuration, which the getter reads itself.
            gas = GAS_CHANGE + narrow * GAS_SIGNATURE[MLDSA44] + wide * GAS_SIGNATURE[MLDSA87]
            plain = pqtest.get_method(CODE, table(), REGISTRY, "get_min_value", [0])
            swept = pqtest.get_method(CODE, table(), REGISTRY, "get_min_value", [-1])
            price = (swept[1][0] - plain[1][0]) // (
                registry.GAS_WITH_SWEEP - registry.GAS_WITHOUT_SWEEP
            )
            expected = plain[1][0] + (gas - registry.GAS_WITHOUT_SWEEP) * price
            self.assertEqual(result, (0, [expected]))

    def test_refusals_cost_the_registry_nothing(self):
        # registry_receives compares the balance after each message; this adds them up.
        chain = self.chain(3, relays=list_of(MAX_RELAYS) | {RELAY: (0, 0, 0, T)})
        chain.advance(1)
        balance, rent = chain.balance(REGISTRY), 0
        full, replayed = add(T + 1), add(T, members("relay in use", 1)[0])
        weak = remove(T + 1, members("relay in use", 1)[0])
        signed = {id(c): chain.signatures(c, range(3)) for c in (full, replayed, weak)}
        chain.submit(replayed, signed[id(replayed)])
        for _ in range(25):
            chain.advance(60)
            for change, entries, code in (
                (full, signed[id(full)], TOO_MANY_RELAYS),
                (replayed, signed[id(replayed)], SUPERSEDED),
                (weak, {0: signed[id(weak)][0]}, NOT_ENOUGH_WEIGHT),
                (weak, signed[id(full)], BAD_SIGNATURE),
            ):
                rent += chain.submit(change, entries, code)["rent"]
        self.assertGreater(rent, 0)
        self.assertLessEqual(balance - chain.balance(REGISTRY), rent + TOS // 1000)

    def test_a_submission_without_a_bounce(self):
        # Nothing comes back from a refusal; the value stays in the registry.
        chain = self.chain(3)
        balance = chain.balance(REGISTRY)
        tx = chain.submit(add(T), 1, NOT_ENOUGH_WEIGHT, bounce=False, sent_back=False)
        self.assertEqual(
            chain.balance(REGISTRY) - balance, TOS // 2 - tx["gas"] * GAS_PRICE - tx["rent"]
        )
        chain.submit(add(T), 3, bounce=False)

    def test_far_more_signatures_than_a_block_allows(self):
        # 60 wide signatures would need more gas than a transaction has. The transaction
        # fails, and nothing of the balance goes.
        chain = self.chain(seats(60, suite=MLDSA87), version=17)
        change = add(T)
        body = relay_submission(change, chain.signatures(change, range(60)))
        balance = chain.balance(REGISTRY)
        tx = chain.send(message(STRANGER, REGISTRY, body, 5 * TOS))
        REPORT["gas of 60 ML-DSA-87 signatures"] = tx["gas"]
        self.assertEqual((tx["aborted"], chain.relays()), (True, {}))
        self.assertIn(tx["exit"], (OUT_OF_GAS, -13))
        self.assertGreaterEqual(chain.balance(REGISTRY), balance - tx["rent"])


class Rent(RelayTest):
    def test_rent_of_a_year(self):
        cells = native.distinct_cells(CODE)
        REPORT["cells of the code"] = cells
        REPORT["bytes of the code"] = len(CODE.boc())
        for rows, in_use, removed in ((0, 0, 0), (21, 2, 0), (21, 16, 16), (63, 16, 16)):
            validators = {v: (IP, PORT, v) for v in members("rent", rows)}
            chain = self.chain(1, list_of(in_use, removed), validators, balance=200 * TOS)
            chain.advance(YEAR)
            tx = chain.send(message(STRANGER, REGISTRY, None, TOS, bounce=False))
            REPORT[f"rent of a year, {rows} rows, {in_use} relays, {removed} removed"] = tx["rent"]
            self.assertGreater(tx["rent"], 0)

    def test_the_list_survives_a_debt(self):
        relays = list_of(2, 1)
        chain = self.chain(3, relays, balance=TOS)
        data = chain.data(REGISTRY)
        chain.advance(60 * DAY)
        anyone = account("anyone")
        chain.send(message(anyone, REGISTRY, None, 0))
        self.assertEqual(registry.account_state(chain.accounts[REGISTRY])[0], "frozen")
        last_state = native.state_init(CODE, data)
        chain.send(message(anyone, REGISTRY, None, 20 * TOS, False, init=last_state))
        self.assertEqual(registry.account_state(chain.accounts[REGISTRY])[0], "active")
        self.assertEqual(chain.relays(), relays)
        chain.submit(add(chain.now), 3)


class Getter(RelayTest):
    def test_get_relay(self):
        relays = {RELAY: (IP, PORT, OPERATOR[1], T), OTHER_RELAY: (0, 0, 0, T - 1)}
        data = table(relays=relays)

        def get(adnl_id):
            return pqtest.get_method(CODE, data, REGISTRY, "get_relay", [adnl_id])

        self.assertEqual(get(RELAY), (0, [-1, IP, PORT, OPERATOR[1], T]))
        self.assertEqual(get(OTHER_RELAY), (0, [-1, 0, 0, 0, T - 1]))
        self.assertEqual(get(RELAY ^ 1), (0, [0, 0, 0, 0, 0]))


# Everything the rows of the validators do, beside a full list of relays.
FULL_LIST = list_of(MAX_RELAYS, MAX_RELAY_ROWS - MAX_RELAYS, at=T - 2 * LIFETIME)


class AuthorizationBesideRelays(registry.Authorization):
    relays = FULL_LIST


class TableBesideRelays(registry.Table):
    relays = FULL_LIST


class MessagesBesideRelays(registry.Messages):
    relays = FULL_LIST


if __name__ == "__main__":
    sys.exit(
        pqtest.run(
            REPORT, [sys.argv[0], *registry.REST], registry.ARGS.results, registry.ARGS.report
        )
    )
