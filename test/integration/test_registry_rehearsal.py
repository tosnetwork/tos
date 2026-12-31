"""The last check of the registry rehearsal: which messages have left the wallets.

Needs no node: PYTHONPATH=.:test/integration python -m unittest test_registry_rehearsal
"""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, override
from unittest import mock

import registry_rehearsal as rehearsal
from pytosiq_core import Address

NOW = 1_800_000_000
WALLET = Address((-1, bytes(31) + b"\1"))
NAME = f"-1:{WALLET.hash_part.hex()}"


def received(value):
    info = SimpleNamespace(value=SimpleNamespace(tomis=value))
    message = SimpleNamespace(is_external=False, is_internal=True, info=info)
    return SimpleNamespace(in_msg=message, total_fees=SimpleNamespace(tomis=0), out_msgs=[])


def paid(value):
    info = SimpleNamespace(value=SimpleNamespace(tomis=value), fwd_fee=1)
    message = SimpleNamespace(is_external=True, is_internal=False, info=None)
    fees = SimpleNamespace(tomis=2)
    return SimpleNamespace(in_msg=message, total_fees=fees, out_msgs=[SimpleNamespace(info=info)])


class Chain:
    """A node that is `behind` by some seconds, and wallets whose steps happen at a time."""

    def __init__(self, steps, behind=0):
        self.now, self.steps, self.behind = NOW, steps, behind
        self.missing = 0

    def seen(self, time):
        return [step for at, step in self.steps if at <= time]

    async def raw_get_account_state(self, _address):
        time = self.now - self.behind
        balance = 0
        for step in self.seen(time):
            if step.in_msg.is_internal:
                balance += step.in_msg.info.value.tomis
            balance -= step.total_fees.tomis
            balance -= sum(m.info.value.tomis + m.info.fwd_fee for m in step.out_msgs)
        return SimpleNamespace(
            sync_utime=time, balance=balance - self.missing, last_transaction_id=time
        )


class Rehearsal(rehearsal.Rehearsal):
    def __init__(self, out, chain, claimed, sent):
        super().__init__(out, out, out, out)
        self.chain = chain
        self.wallet = SimpleNamespace(address=WALLET, sent=sent)
        self.claimed[NAME] = claimed

    @property
    @override
    def client(self):
        return self.chain

    @property
    @override
    def relay_operator(self) -> Any:
        return self.wallet

    @override
    async def history(self, address, last):
        return self.chain.seen(last)


class Settle(unittest.IsolatedAsyncioTestCase):
    async def settle(self, chain, claimed=1, sent=1, lifetime=rehearsal.LIFETIME):
        async def eventually(label, check, timeout=60):
            end = chain.now + timeout
            while (found := await check()) is None:
                if chain.now >= end:
                    raise AssertionError(f"timed out waiting for {label}")
                chain.now += 1
            return found

        with (
            tempfile.TemporaryDirectory() as out,
            mock.patch.object(rehearsal, "Install"),
            mock.patch.object(rehearsal, "LIFETIME", lifetime),
            mock.patch.object(rehearsal, "eventually", eventually),
            mock.patch.object(rehearsal.time, "time", lambda: chain.now),
        ):
            driver = Rehearsal(Path(out), chain, claimed, sent)
            with driver.log:
                await driver.settle()

    def steps(self, *more):
        """Funds, a stake of the driver and the payment of one command."""
        return [(NOW - 90, received(1000)), (NOW - 60, paid(10)), (NOW - 30, paid(20)), *more]

    async def test_what_the_commands_said_is_all_that_was_sent(self):
        await self.settle(Chain(self.steps()))

    async def test_a_message_that_comes_at_the_end_of_its_life_is_found(self):
        late = (NOW + rehearsal.LIFETIME, paid(20))
        with self.assertRaisesRegex(AssertionError, "3, 1, 1"):
            await self.settle(Chain(self.steps(late)))
        # A state from before that moment does not show it.
        await self.settle(Chain(self.steps(late)), lifetime=-1)

    async def test_a_lagging_node_does_not_hide_a_payment(self):
        steps = self.steps((NOW - 5, paid(20)))
        with self.assertRaisesRegex(AssertionError, "3, 1, 1"):
            await self.settle(Chain(steps, behind=20))
        await self.settle(Chain(steps, behind=20), lifetime=-21)

    async def test_a_node_that_stays_behind_decides_nothing(self):
        with self.assertRaisesRegex(AssertionError, "timed out waiting for a state"):
            await self.settle(Chain(self.steps(), behind=1000))

    async def test_a_payment_that_is_said_and_missing_is_found(self):
        with self.assertRaisesRegex(AssertionError, "2, 2, 1"):
            await self.settle(Chain(self.steps()), claimed=2)

    async def test_the_balance_has_no_other_change(self):
        chain = Chain(self.steps())
        chain.missing = 1
        with self.assertRaisesRegex(AssertionError, "963, 964"):
            await self.settle(chain)


if __name__ == "__main__":
    unittest.main()
