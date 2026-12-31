"""The stages of the rehearsal of the isolation when they have to end early.

The driver is the real one, with made-up nodes. Needs the bindings, but no node and no right.
"""

import ast
import asyncio
import base64
import hashlib
import inspect
import io
import json
import math
import os
import sys
import tempfile
import textwrap
import time
import unittest
from collections import Counter
from collections.abc import AsyncGenerator, Awaitable, Callable, Generator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager, nullcontext, redirect_stdout, suppress
from itertools import pairwise
from pathlib import Path
from typing import Any, cast, override
from unittest import mock

# The driver also imports from the scripts, which are found from the root of the sources.
sys.path.append(str(Path(__file__).resolve().parents[2]))
import isolation_campaign as campaigns  # noqa: E402
import isolation_evidence as evidence  # noqa: E402
import isolation_rehearsal as rehearsal  # noqa: E402
from isolation_evidence import NoEvidence, Stopped  # noqa: E402
from isolation_rollout import BEFORE_AN_ELECTION  # noqa: E402
from pytosiq_core import begin_cell  # noqa: E402
from tosapi import toslib_api  # noqa: E402
from toslib.toslibjson import ToslibError  # noqa: E402


class Node:
    """What the log of a validator says about it. Nothing here changes by itself."""

    def __init__(
        self,
        left: float | None = None,
        back: tuple[float, str] | None = None,
        log_complete: bool = True,
    ):
        self.log_complete: bool = log_complete
        self.left: float | None = left
        self.back: tuple[float, str] | None = back
        # When its internal overlays let a relay in or put it out, and refused a packet of one.
        self.lists: dict[tuple[str, bool], list[float]] = {}
        self.refusals: dict[str, list[float]] = {}

    def left_for_isolation(self, since: float) -> float | None:
        return self.left if self.left is not None and self.left >= since else None

    def returned(self, since: float) -> tuple[float, str] | None:
        return self.back if self.back and self.back[0] >= since else None

    def changed(self, relay: str, since: float, there: bool) -> list[float]:
        return [at for at in self.lists.get((relay, there), []) if at >= since]

    def refused(self, relay: str, since: float, until: float = math.inf) -> int | None:
        count = sum(since <= at < until for at in self.refusals.get(relay, ()))
        return count or (0 if self.relays_known else None)

    @property
    def relays_known(self) -> bool:
        return self.log_complete


class Clock:
    """Goes on only when somebody sleeps, or by hand."""

    def __init__(self):
        self.now: float = 1_000_000.0
        self.real_sleep: Any = asyncio.sleep

    def time(self) -> float:
        return self.now

    async def sleep(self, seconds: float):
        self.now += seconds
        await self.real_sleep(0)


class SharedClock(Clock):
    """For several tasks at once: it goes on to the end of the shortest sleep, when all others have
    had their turn."""

    def __init__(self):
        super().__init__()
        self.ends: list[tuple[float, int]] = []
        self.count: int = 0

    @override
    async def sleep(self, seconds: float):
        self.count += 1
        mine = (self.now + seconds, self.count)
        self.ends.append(mine)
        try:
            turns = 0
            while turns < 5:
                await self.real_sleep(0)
                turns = turns + 1 if min(self.ends) == mine else 0
            self.now = max(self.now, mine[0])
        finally:
            self.ends.remove(mine)

    @asynccontextmanager
    async def timeout(self, seconds: float) -> AsyncGenerator[None]:
        task, over = asyncio.current_task(), False
        assert task is not None

        async def alarm():
            nonlocal over
            await self.sleep(seconds)
            over = True
            _ = task.cancel()

        waiting = asyncio.create_task(alarm())
        try:
            yield
        except asyncio.CancelledError:
            if over:
                _ = task.uncancel()
                raise TimeoutError from None
            raise
        finally:
            _ = waiting.cancel()


class Wallet:
    """The chain does not take the first `lost` messages. It is asked for them, and answers after
    `delay` seconds; the public node takes a message after `slow` seconds."""

    def __init__(self, clock: Clock, lost: int = 0, delay: float = 0, slow: float = 0):
        self.clock: Clock = clock
        self.lost: int = lost
        self.delay: float = delay
        self.slow: float = slow
        self.sent: list[float] = []
        self.address: str = ""
        self.key: str = ""

    async def number(self) -> int:
        if self.sent:
            self.clock.now += self.delay
        return int(len(self.sent) > self.lost)

    @property
    async def current(self) -> Any:
        return mock.Mock(seqno=await self.number())

    def sign(self, _message: object, number: int) -> int:
        return number

    async def send_external(self, *, body: int):
        assert body == 0
        self.sent.append(self.clock.now)
        self.clock.now += self.slow

    async def send(self, message: object, seqno: int):
        await self.send_external(body=self.sign(message, seqno))


class UserWallet(Wallet):
    """Sends one message after the other. The chain does not take the first `lost` ones."""

    @override
    async def number(self) -> int:
        return max(0, len(self.sent) - self.lost)

    @override
    async def send_external(self, *, body: int):
        assert body == await self.number()
        self.sent.append(self.clock.now)
        await self.answer()

    async def answer(self):
        """What the public node says to a message."""


Address = tuple[str, int]


class Peer:
    """A made-up node. A validator goes in and out by the rules of the real one."""

    def __init__(self, world: "World", name: str, address: Address):
        self.world: World = world
        self.name: str = name
        self.address: Address = address
        self.node: str = name
        self.running: bool = True
        self.console_lock: asyncio.Lock = asyncio.Lock()
        self.height: int = 0
        self.grew: float = world.now
        self.isolated: bool = False
        self.off: bool = True
        self.good_since: float | None = None
        self.unmet: dict[str, str] = {}
        # When each relay was seen.
        self.seen: dict[str, float] = {}
        self.lefts: list[float] = []
        self.lists: list[float] = []
        self.backs: list[tuple[float, str]] = []
        self.allowed: set[str] = set()
        self.made: list[float] = []
        self.log_complete: bool = not (name == "v6" and "cut" in world.faults)
        # Whether it went back at once after an entry, since its start or since it had a reason to.
        self.turned: bool = False
        self.sessions: Any = mock.Mock(complete=True)
        self.unasked: bool = False
        self.none_until: float | None = None

    @property
    def validator(self) -> bool:
        return self.name.startswith("v")

    def left_for_isolation(self, since: float) -> float | None:
        return next((at for at in self.lefts if at >= since), None)

    def limited(self, since: float) -> float | None:
        return next((at for at in self.lists if at >= since), None)

    def returned(self, since: float) -> tuple[float, str] | None:
        return next((back for back in self.backs if back[0] >= since), None)

    def state(self) -> str | None:
        return ("isolated" if self.isolated else "public") if self.running else None

    @property
    def states(self) -> list[tuple[float, str | None, str, frozenset[str]]]:
        transport = "limited" if self.isolated else "open"
        return [(self.world.now, self.state(), transport, frozenset(self.unmet))]

    def fresh_height(self) -> tuple[float, int, int] | None:
        return (self.world.now, self.height, self.height) if self.running and self.height else None

    def fresh_progress(self) -> evidence.Progress | None:
        return evidence.Progress(self.world.now, self.height, self.height) if self.running else None

    def admits(self, other: "Peer") -> bool:
        blocked = self.world.blocked.get(self.name)
        if blocked is not None and other.address[0] not in blocked:
            return False
        limited = self.isolated and "open" not in self.world.faults
        return not limited or other.address[0] in self.allowed

    def finds(self, other: "Peer") -> bool:
        """By the registry, or as public nodes find each other."""
        world = self.world
        # A node without a block cannot read the registry.
        reads = self.height and "no-registry" not in world.faults
        if reads and world.table.get(other.name) == other.address:
            return True
        if self.isolated or other.isolated:
            return False
        remembered = not {self.name, other.name} & world.lost or "remembers" in world.faults
        return world.dht or remembered

    def reaches(self, other: "Peer") -> bool:
        return (
            self.running
            and other.running
            and self.admits(other)
            and other.admits(self)
            and (self.finds(other) or other.finds(self))
        )


class World(Clock):
    """Six validators, two relays and the public nodes, on one clock. Every second they see what
    they can reach. `faults` says what is wrong with the nodes, or with the network of the test."""

    SETTLE: int = evidence.SHORT.settle

    def __init__(self, faults: tuple[str, ...] = ()):
        super().__init__()
        self.faults: tuple[str, ...] = faults
        names = [*(f"v{i}" for i in range(1, 7)), "r1", "r2", "p", "p2", "p3"]
        self.peers: dict[str, Peer] = {
            name: Peer(self, name, (f"10.77.0.{number}", 1000 + number))
            for number, name in enumerate(names, 1)
        }
        self.peers["p3"].running = False
        self.registry: dict[str, Address] = {}
        # What the nodes have read of it: a little later.
        self.table: dict[str, Address] = {}
        self.pending: list[tuple[float, dict[str, Address]]] = []
        self.blocked: dict[str, set[str]] = {}
        self.dht: bool = True
        # Those that have no address of any other node.
        self.lost: set[str] = {"p3"}
        self.chain: evidence.Chain = evidence.Chain()
        self.next: float = self.now
        # When the first block came without the DHT.
        self.resumed: float | None = None

    def since_the_last(self) -> float:
        """How long ago one validator went in, if it was making blocks and the others were isolated
        long before."""
        ages = {v.name: self.now - v.lefts[-1] if v.lefts else math.inf for v in self.validators}
        last, before = sorted(ages, key=lambda name: ages[name])[:2]
        entry = self.now - ages[last]
        works = any(entry - 5 <= at <= entry for at in self.peers[last].made)
        return ages[last] if works and ages[last] + 10 < ages[before] < math.inf else math.inf

    @property
    def validators(self) -> list[Peer]:
        return [peer for peer in self.peers.values() if peer.validator]

    @override
    async def sleep(self, seconds: float):
        end = self.now + seconds
        while self.next <= end:
            self.now = self.next
            self.second()
            self.next += 1
        self.now = end
        await self.real_sleep(0)

    def register(self, name: str, address: Address):
        self.registry[name] = address
        self.pending.append((self.now + (70 if "slow" in self.faults else 3), dict(self.registry)))

    def second(self):
        while self.pending and self.pending[0][0] <= self.now:
            self.table = self.pending.pop(0)[1]
        up = [v for v in self.validators if v.running]
        makers = [v for v in up if sum(v.reaches(other) for other in up if other is not v) >= 3]
        chain = self.chain
        if up:
            chain.asked.append(self.now)
        height = chain.best[-1]
        stands = False
        if len(makers) >= 4 and self.table and not self.dht:
            self.resumed = self.resumed or self.now
            stands = "stands" in self.faults and 20 <= self.now - self.resumed < 40
        if "late-stands" in self.faults and 3 <= self.since_the_last() < 15:
            stands = True
        if len(makers) >= 4 and not stands:
            height += 1
            for number in (-1, 0):
                chain.best[number] = height
                chain.grew[number].append(self.now)
                chain.tops[number].append(height)
            for maker in makers:
                maker.made.append(self.now)
        for peer in self.peers.values():
            # A relay gets the blocks from the validators, and all others from the public nodes.
            has = any(
                peer.reaches(o) and o.height and (not o.isolated or peer.name in self.table)
                for o in self.peers.values()
            )
            if peer in makers or (peer.running and not peer.isolated and has):
                peer.grew = self.now if height > peer.height else peer.grew
                peer.height = height
        for validator in up:
            self.decide(validator)

    def decide(self, v: Peer):
        relays = [
            r for name, r in self.peers.items() if name.startswith("r") and name in self.table
        ]
        for relay in relays:
            if relay.reaches(v):
                v.seen[relay.name] = self.now
        unmet: dict[str, str] = {}
        if v.off:
            unmet["not-off"] = ""
        missing = [o.name for o in self.validators if o.name not in self.table]
        if missing:
            unmet["registered"] = "without an address"
        elif self.table[v.name] != v.address and "blind" not in self.faults:
            unmet["registered"] = "this node: mismatch"
        elif "strict" in self.faults and any(
            self.table[o.name] != o.address for o in self.validators
        ):
            unmet["registered"] = "another one"
        if self.now - v.grew >= 60:
            unmet["in-step"] = "no new block"
        why: list[str] = []
        for relay in relays:
            ip, port = self.table[relay.name]
            seen = self.now - v.seen.get(relay.name, -math.inf) < 60
            there = v.isolated or relay.address[0] == ip or "loop" in self.faults
            if seen and there:
                why.clear()
                break
            said = f"seen, but not at its registered address {ip}:{port}" if seen else "not seen"
            why.append(f"{identity(relay.name).hex().upper()} {said}")
        else:
            why = why or ["none in the registry"]
        if why:
            unmet["relay"] = ", ".join(why)
        v.unmet = unmet
        allowed = {ip for ip, _ in self.table.values()}
        if v.isolated and unmet:
            v.isolated = v.turned = False
            v.backs.append((self.now, ": ".join(next(iter(unmet.items())))))
        elif (
            v.isolated
            and "late-return" in self.faults
            and v.name == "v3"
            and self.now - v.lefts[-1] > 30
            and 3 <= self.since_the_last() < 15
        ):
            v.isolated = False
            v.backs.append((self.now, "in-step: for a moment"))
        elif v.isolated and "turns" in self.faults and not v.turned:
            v.isolated, v.turned = False, True
            v.backs.append((self.now, "in-step: for a moment"))
        elif v.isolated and allowed != v.allowed:
            v.allowed = allowed
            v.lists.append(self.now)
        if unmet or v.isolated:
            v.good_since = None
            return
        v.good_since = v.good_since or self.now
        if self.now - v.good_since >= self.SETTLE:
            v.isolated, v.allowed = True, allowed
            v.lefts.append(self.now)
            v.lists.append(self.now)


def identity(name: str) -> bytes:
    return name.encode().ljust(32, b"\xaa")


class FurtherRows(unittest.IsolatedAsyncioTestCase):
    """The rows with wrong addresses and without the DHT, on made-up nodes."""

    told: Mapping[str, list[str]] = {}

    def rehearsal(self, world: World, group: str) -> Any:
        new: Any = rehearsal.IsolationRehearsal.__new__(rehearsal.IsolationRehearsal)
        new.group, new.name, new.kind, new.with_red = evidence.GROUPS[group], group, "a", True
        new.waits, new.chain, new.machines = evidence.SHORT, world.chain, world.peers
        new.seats = new.genesis_seats = [v.name for v in world.validators]
        new.relays, new.listed, new.users = ["r1", "r2"], {}, []
        new.rows_by_name, new.for_others, new.so_far = {}, {}, []
        new.spans, new.ended, new.watchers, new.log = {}, {}, [], mock.Mock()
        new.stopped = asyncio.get_running_loop().create_future()
        new.judge_the_watch = lambda *_: None
        new.quic_ports = [v.address[1] for v in world.validators]
        new.more_options, new.warned, new.halt_limit = {}, False, rehearsal.HALT
        new.plain_tosctl = new.wrapper = new.tosctl = Path("tosctl")
        new.note = lambda _: None
        peers = world.peers
        new.space = mock.Mock(names=list(peers), ip=lambda name: peers[name].address[0])

        async def start(*names: str) -> float:
            for name in names:
                peer = peers[name]
                peer.running, peer.isolated, peer.good_since = True, False, None
                peer.turned = False
                peer.grew = world.now
                peer.seen.clear()
            begun = world.now
            await world.sleep(2)
            return begun

        async def halt(*names: str) -> float:
            for name in names:
                peers[name].running = False
            await world.sleep(1)
            return world.now

        async def set_isolation(allowed: bool, *names: str) -> float:
            for name in names:
                peer = peers[name]
                peer.off = not allowed
                if peer.off:
                    peer.isolated = False
                    peer.unmet["not-off"] = ""
            return world.now

        async def isolation(name: str) -> Any:
            peer = peers[name]
            unmet = [mock.Mock(condition=c, detail=d) for c, d in peer.unmet.items()]
            return mock.Mock(state=peer.state(), unmet=unmet)

        async def status(name: str) -> Any:
            peer = peers[name]
            wrong = peer.validator and world.table[name] != peer.address
            relays: list[Any] = []
            for relay in ("r1", "r2"):
                ip, port = world.table.get(relay, ("0.0.0.0", 0))
                one = mock.Mock(adnl_id=identity(relay), port=port, usable=True)
                one.ip = int.from_bytes(bytes(map(int, ip.split("."))))
                relays.append(one)
            return mock.Mock(reason="mismatch" if wrong else "", relays=relays)

        def split(address: str) -> Address:
            ip, port = address.split(":")
            return ip, int(port)

        async def set_address(seat: int, address: str) -> str:
            name = new.seats[seat]
            world.register(name, split(address))
            quiet = "quiet" in world.faults or split(address) == peers[name].address
            return ("" if quiet else "warning: the node advertises x, not this address\n") + "Done"

        async def set_relay_address(relay: str, address: str) -> str:
            name = next(name for name in peers if identity(name).hex() == relay)
            world.register(name, split(address))
            return "Done"

        async def own_block(name: str, since: float, timeout: float = 60) -> float | None:
            peer = peers[name]
            until = world.now + timeout
            while True:
                if made := next((at for at in peer.made if at >= since), None):
                    return made
                peer.none_until = world.now
                if world.now >= until:
                    return None
                await world.sleep(0.5)

        async def counted_by(name: str, _: str) -> float:
            return float(world.table[name] != peers[name].address)

        async def in_dht(names: list[str]) -> dict[str, bool | None]:
            if not world.dht or not peers["p"].running:
                return dict.fromkeys(names)
            always = "announces" in world.faults
            return {name: always or not peers[name].isolated for name in names}

        async def dht_run(_: object):
            world.dht = True
            world.lost = {name for name in world.lost if not peers[name].running}

        async def dht_stop():
            world.dht = False

        def forget(name: str):
            self.assertFalse(peers[name].running)
            world.lost.add(name)

        async def height_of(name: str) -> int | None:
            return peers[name].height

        new.dhts = {"d1": mock.Mock(run=dht_run, stop=dht_stop)}
        for name, does in {
            "start": start,
            "halt": halt,
            "set_isolation": set_isolation,
            "isolation": isolation,
            "status": status,
            "set_address": set_address,
            "set_relay_address": set_relay_address,
            "own_block": own_block,
            "counted_by": counted_by,
            "in_dht": in_dht,
            "forget": forget,
            "height_of": height_of,
            "counted": mock.AsyncMock(side_effect=lambda *_: world.now),
            "beside": lambda *_: Path("tosctl"),
            "check_messages": mock.AsyncMock(),
            "until_the_chain_hears": mock.AsyncMock(),
            "relay_id": lambda name: identity(name).hex(),
            "relay_address": lambda name: "{}:{}".format(*peers[name].address),
            "address": lambda seat: "{}:{}".format(*peers[new.seats[seat]].address),
            "ip": lambda name: peers[name].address[0],
        }.items():
            setattr(new, name, does)
        return new

    async def verdicts(
        self, group: str, *faults: str, breaks: Mapping[str, Callable[[World], bool]] | None = None
    ) -> dict[str, str]:
        """Runs the rows of a group after A1, up to one that ends it. A stage in `breaks` ends with
        an error as soon as its condition holds."""
        world = World(faults)
        driver = self.rehearsal(world, group)
        for name, condition in (breaks or {}).items():
            setattr(driver, name, self.broken(world, getattr(driver, name), condition))
        plan = driver.plan()
        for _, rows in plan:
            driver.rows_by_name |= {name: evidence.Row(name, title) for name, title in rows.items()}

        async def ready():
            for name, peer in world.peers.items():
                if name[0] in "vr":
                    world.register(name, peer.address)
                if name[0] == "r":
                    driver.listed[name] = "{}:{}".format(*peer.address)
            await world.sleep(80 if "slow" in faults else 10)

        def block(name: str, allowed: Any):
            world.blocked[name] = set(allowed)

        with (
            mock.patch.object(rehearsal, "time", world),
            mock.patch.object(asyncio, "sleep", world.sleep),
            mock.patch.object(rehearsal, "block_all_but", block),
            mock.patch.object(rehearsal, "unblock", world.blocked.pop),
            mock.patch.object(rehearsal, "clear_block", lambda name: world.blocked.pop(name, None)),
        ):
            await world.sleep(20)
            with suppress(Stopped, AssertionError):
                await driver.go_through([(ready if "A1" in rows else s, rows) for s, rows in plan])
        self.assertEqual({} if faults or breaks else world.blocked, {})
        rows = [row for name, row in driver.rows_by_name.items() if name[0] in "WN"]
        self.told = {row.name: evidence.describe(row) for row in rows}
        return {row.name: row.verdict(with_red=True) for row in rows}

    def broken(
        self, world: World, stage: Callable[[], Awaitable[None]], condition: Callable[[World], bool]
    ) -> Callable[[], Awaitable[None]]:
        async def breaks():
            task = asyncio.ensure_future(stage())
            while not task.done():
                if condition(world):
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
                    raise AssertionError("timed out waiting for something")
                await world.real_sleep(0)
            await task
            unbroken.append(stage)

        # The driver would take a failure in here for one of the stage.
        unbroken: list[object] = []
        self.addCleanup(self.assertEqual, unbroken, [])
        return breaks

    async def check(self, group: str, wanted: dict[tuple[str, ...], set[str]]):
        """Without a fault all rows are good, and with one exactly these are not."""
        for faults, bad in {(): set[str](), **wanted}.items():
            with self.subTest(faults=faults):
                verdicts = await self.verdicts(group, *faults)
                found = {name for name, verdict in verdicts.items() if verdict != "PASS"}
                self.assertEqual(found, bad, self.told)

    async def test_a_validator_with_a_wrong_address(self):
        await self.check(
            "a-wrong",
            {
                # It does not see that its own row is wrong.
                ("blind",): {"W1", "W3"},
                # The others go back because of it.
                ("strict",): {"W1", "W2", "W3", "W4"},
                # The isolation shuts nobody out, and the controls notice that.
                ("open",): {"W1", "W2", "W3", "W4"},
                ("quiet",): {"W1"},
                # The log of v6 is cut: that it never left or returned is not known then.
                ("cut",): {"W1", "W2", "W3"},
                # Each goes back once, before the last one is isolated.
                ("turns",): {"W1", "W2", "W3"},
                # After one has gone in as the last one, and is still watched.
                ("late-stands",): {"W2", "W3", "W4"},
                ("late-return",): {"W2", "W3", "W4"},
                ("slow",): {"W1", "W2", "W3", "W4"},
            },
        )

    async def test_a_relay_with_a_wrong_address(self):
        faults = ("loop", "open", "slow", "cut", "turns")
        await self.check("a-wrong-relay", {(fault,): {"W5"} for fault in faults})

    async def test_without_the_dht(self):
        await self.check(
            "a-no-dht",
            {
                ("no-registry",): {"N1", "N2", "N3"},
                ("remembers",): {"N1", "N3"},
                ("announces",): {"N3"},
                # For 20 s, after the blocks have come again and before anybody is isolated.
                ("stands",): {"N1"},
                ("cut",): {"N1", "N2", "N3"},
                ("turns",): {"N1", "N2"},
                ("late-stands",): {"N2"},
                ("late-return",): {"N2"},
            },
        )

    async def test_each_row_without_the_dht_has_its_own_result(self):
        def early(world: World) -> bool:
            """Before the first of them is isolated again."""
            return world.resumed is not None

        def halted(world: World) -> bool:
            return not world.peers["v2"].running

        def looks(world: World) -> bool:
            return "v2" in world.blocked and world.peers["v2"].running

        everything = {"N1", "N2", "N3"}
        for breaks, faults, bad in (
            ({"n1_all_again": early}, (), {"N1"}),
            ({"n2_one_again": halted}, (), {"N2"}),
            ({"n2_one_again": looks}, (), {"N2"}),
            ({"n1_all_again": early, "n2_one_again": looks}, (), {"N1", "N2"}),
            # The network cannot be brought back: nobody finds another one.
            (
                {"n1_all_again": lambda w: w.peers["v1"].name in w.lost},
                ("no-registry",),
                everything,
            ),
            # Without a control there is no registry, and then nothing goes on.
            ({"n1_without_addresses": lambda w: not w.dht}, (), everything),
        ):
            with self.subTest(breaks=list(breaks), bad=bad):
                verdicts = await self.verdicts("a-no-dht", *faults, breaks=breaks)
                found = {name for name, verdict in verdicts.items() if verdict != "PASS"}
                self.assertEqual(found, bad, self.told)

    async def test_in_step_means_a_new_block(self):
        """One that gets no blocks is close to the chain for a while, if that has just stood."""
        world = World()
        driver = self.rehearsal(world, "a-no-dht")
        world.chain.best[-1] = 178
        peer: Any = world.peers["p"]
        heights: dict[float, int] = {}

        def fresh_height():
            return world.now, next(h for at, h in reversed(heights.items()) if at <= world.now)

        cases: tuple[tuple[dict[float, int], str], ...] = (
            ({0: 174}, "FAIL"),
            ({0: 178}, "FAIL"),
            ({0: 174, world.now + 60: 200}, "PASS"),
        )
        for heights, wanted in cases:
            row = evidence.Row("N1", "")
            row.finished = True
            with (
                self.subTest(heights=heights),
                mock.patch.object(rehearsal, "time", world),
                mock.patch.object(asyncio, "sleep", world.sleep),
                mock.patch.object(peer, "fresh_height", fresh_height),
                mock.patch.object(world, "second", lambda: None),
                suppress(Stopped),
            ):
                await driver.in_step_again(row, "p", world.now, 120)
            self.assertEqual(row.part_verdict(), wanted, evidence.describe(row))

    async def test_what_a_node_forgets(self):
        for there, wanted in (
            (
                ("adnl", "overlays", "dht-x", "state"),
                ["gone-2-adnl", "gone-2-dht-x", "gone-2-overlays", "state"],
            ),
            (("adnl", "state"), None),
        ):
            with self.subTest(there=there), tempfile.TemporaryDirectory() as directory:
                at = Path(directory)
                for name in there:
                    (at / name).mkdir()
                driver: Any = rehearsal.IsolationRehearsal.__new__(rehearsal.IsolationRehearsal)
                driver.machines = {"v2": mock.Mock(starts=2, node=mock.Mock(directory=at))}
                if wanted is None:
                    with self.assertRaisesRegex(Stopped, "no database of the DHT"):
                        driver.forget("v2")
                    continue
                driver.forget("v2")
                self.assertEqual(sorted(path.name for path in at.iterdir()), wanted)

    async def test_whether_a_node_has_a_block(self):
        async def answer(seqno: int | None, error: str) -> Any:
            if error:
                raise ToslibError(toslib_api.Error(code=500, message=error))
            return mock.Mock(last=mock.Mock(seqno=seqno))

        for seqno, error, wanted in (
            (7, "", 7),
            (0, "", 0),
            (None, "LITE_SERVER_NOTREADY: x", 0),
            (None, "LITE_SERVER_NETWORK: x", None),
        ):
            client = mock.Mock(get_masterchain_info=mock.Mock(return_value=answer(seqno, error)))
            node = mock.Mock(toslib_client=mock.AsyncMock(return_value=client))
            driver: Any = rehearsal.IsolationRehearsal.__new__(rehearsal.IsolationRehearsal)
            driver.machines = {"p3": mock.Mock(client_lock=asyncio.Lock(), node=node)}
            with self.subTest(seqno=seqno, error=error):
                self.assertEqual(await driver.height_of("p3"), wanted)


class Stages(unittest.IsolatedAsyncioTestCase):
    IN_TIME: Mapping[str, float] = dict.fromkeys(("v1", "v2", "v3", "v4"), 600.0)
    out: Path = Path()
    # Of row B10: how long after the relay was let out its messages counted.
    quiet_for: float = 0
    asked: Counter[str] = Counter()

    @override
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)

    def driver(self, kind: str, nodes: Mapping[str, Node]) -> rehearsal.IsolationRehearsal:
        """Has rows, made-up nodes, and a chain that has just grown."""
        new = rehearsal.IsolationRehearsal.__new__(rehearsal.IsolationRehearsal)
        new.kind, new.with_red, new.out = kind, False, self.out
        new.seats = new.genesis_seats = list(nodes)
        new.machines = cast(Any, nodes)
        new.rows_by_name, new.so_far, new.watchers = {}, [], []
        new.archives, new.allowance = evidence.ARCHIVES, evidence.FULL_ALLOWANCE
        new.name, new.for_others, new.ended = kind, {}, {}
        new.driver, new.wave_began, new.campaign = {}, None, "7"
        new.space = rehearsal.Namespaces([])
        new.stopped = asyncio.get_running_loop().create_future()
        new.chain = evidence.Chain()
        new.note = lambda _: None  # pyright: ignore[reportAttributeAccessIssue]
        return new

    async def end(
        self,
        driver: rehearsal.IsolationRehearsal,
        name: str,
        stage: Awaitable[None],
        full_after: float | None = None,
    ) -> str:
        """The verdict of the run if this stage ends it, by itself or because the disk is full."""
        row = driver.rows_by_name.setdefault(name, evidence.Row(name, ""))
        if full_after is not None:
            _ = asyncio.get_running_loop().call_later(
                full_after, driver.stopped.set_result, evidence.NoRoom("full")
            )
        with self.assertRaises(evidence.NoEvidence) as caught:
            await asyncio.wait_for(driver.guarded(stage), 20)
        row.no_evidence = True
        return evidence.outcome([row.verdict(with_red=False)], caught.exception)

    async def preparation(self, took: Mapping[str, float], all_isolated: bool = True) -> str:
        """Run C prepares its load. The isolation takes so long, and no archives come."""
        now = time.time()
        nodes = {name: Node(now + seconds) for name, seconds in took.items()}
        driver = self.driver("c", nodes)
        driver.rows_by_name["C0"] = evidence.Row("C0", "")
        driver.chain.best[-1] = 100

        async def isolated(*_: object, **__: object) -> dict[str, tuple[float, float]]:
            if not all_isolated:
                await asyncio.sleep(60)
            return {name: (now + seconds, now + seconds + 1) for name, seconds in took.items()}

        async def nothing(*_: object, **__: object) -> None:
            await asyncio.sleep(0)

        async def begun(*_: object) -> float:
            return now

        def archives(*_: object) -> list[int]:
            return []

        with (
            mock.patch.multiple(
                driver,
                isolated=isolated,
                set_isolation=begun,
                list_the_relays=nothing,
                set_address=nothing,
                address=lambda _: "",
                send_round=nothing,
                whole_archives=archives,
            ),
            mock.patch.object(rehearsal, "FILLING", 0.3),
        ):
            full_after = None if all_isolated else 0.3
            return await self.end(driver, "C0", driver.c0_enter(), full_after)

    async def test_no_archives_do_not_hide_a_late_isolation(self):
        self.assertEqual(await self.preparation(self.IN_TIME), "NOT DECIDED")
        self.assertEqual(await self.preparation({**self.IN_TIME, "v2": 700.0}), "FAIL")

    async def test_nor_does_a_full_disk_while_the_others_are_waited_for(self):
        self.assertEqual(await self.preparation(self.IN_TIME, False), "NOT DECIDED")
        self.assertEqual(await self.preparation({**self.IN_TIME, "v2": 500.0}, False), "FAIL")

    async def test_a_return_that_was_seen_while_another_is_waited_for(self):
        now = time.time()
        for back, since, whole, wanted in (
            (None, now, True, "NOT DECIDED"),
            ((now + 10, "relay: none"), now, True, "NOT DECIDED"),
            ((now + 90, "relay: none"), now, True, "FAIL"),
            ((now + 10, "member"), now, True, "FAIL"),
            # Nobody has returned, and it is already too late.
            (None, now - 70, True, "FAIL"),
            (None, now - 70, False, "NOT DECIDED"),
        ):
            nodes = {"v1": Node(log_complete=whole), "v2": Node(back=back, log_complete=whole)}
            driver = self.driver("a", nodes)
            row = driver.rows_by_name["A8"] = evidence.Row("A8", "")

            async def stage(driver: Any = driver, row: evidence.Row = row, since: float = since):
                _ = await driver.returns_in_time(
                    *(row, ["v1", "v2"], since, lambda: 120, "{}, back", lambda: since),
                    *(5, 63, lambda reason: reason.startswith("relay"), "relay"),
                )

            with self.subTest(back=back, since=since, whole=whole):
                self.assertEqual(await self.end(driver, "A8", stage(), 0.2), wanted)

    async def test_each_return_is_waited_for_as_long_as_the_first(self):
        """The clock is made up. v1 goes back after 100 s and v2 after 200 s, so 120 s for both
        together would end before v2."""
        for name in ("A8", "A9"):
            clock = Clock()

            class Returning(Node):
                made_up: Clock = clock

                @override
                def returned(self, since: float) -> tuple[float, str] | None:
                    back = super().returned(since)
                    return back if back and back[0] <= self.made_up.now else None

            seats = ("v1", "v2", "v3")
            nodes = {
                seat: Returning(back=(clock.now + 100 * number, "relay, in-step"))
                for number, seat in enumerate(seats, 1)
            }
            driver = self.driver("a", nodes)
            driver.relays, driver.users = ["r1", "r2"], []
            for row in ("A4", "A6", "A7", "A8", "A9", "A17"):
                driver.rows_by_name[row] = evidence.Row(row, "")
            driver.chain.grew[-1] = [clock.now]

            async def halt(*_: object, clock: Clock = clock) -> float:
                return clock.now

            async def ended(*_: object, **__: object):
                raise evidence.NoRoom("after the returns")

            with (
                self.subTest(name),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                mock.patch.multiple(driver, halt=halt, start=ended, in_dht=ended),
                mock.patch.object(driver, "through", mock.AsyncMock()),
                self.assertRaises(evidence.NoRoom),
            ):
                await (driver.a8_no_relay() if name == "A8" else driver.a9_halt())
            took = [c.measured for c in driver.row(name).checks if c.what.startswith("v")]
            self.assertEqual(took, ["100.0 s", "200.0 s", "300.0 s"])

    async def register(self, clock: Clock, single: Wallet, order: Wallet) -> tuple[str, Any]:
        """The next set has v7, 0.3 s after its key block. The verdict of B9, and the driver."""
        driver = self.driver("b", {"v7": Node()})
        row = driver.rows_by_name["B9"] = evidence.Row("B9", "")
        new: Any = driver
        new.users, new.owners, new.operators = [single], [order], [mock.Mock()]
        new.pools = [mock.Mock(hash_part=b"\7")]
        new._client = mock.Mock()
        new.until_registered = mock.AsyncMock()
        new.set_address = mock.AsyncMock()
        member = {"validators": [{"controller_id_hex": "07"}]}
        with (
            mock.patch.object(rehearsal, "time", clock),
            mock.patch.object(asyncio, "sleep", clock.sleep),
            mock.patch.object(rehearsal, "transfer"),
            mock.patch.object(rehearsal, "read_parameter", mock.AsyncMock(return_value=1)),
            mock.patch.object(rehearsal, "decode_validator_set", return_value=member),
            mock.patch.multiple(
                driver,
                seat=lambda _: 0,
                address=lambda _: "",
                on_chain=lambda wallet: wallet.number(),
                owner_order=mock.Mock(),
                last_key_block=mock.AsyncMock(return_value=clock.now - 0.3),
            ),
        ):
            await driver.register_elected("v7")
        row.finished = True
        return row.verdict(with_red=True), new

    async def test_the_order_is_repeated_and_the_single_messages_are_not(self):
        for lost, wanted in ((0, "PASS"), (2, "FAIL")):
            clock = Clock()
            single, order = Wallet(clock, lost), Wallet(clock, lost)
            with self.subTest(lost):
                verdict, driver = await self.register(clock, single, order)
                self.assertEqual(verdict, wanted)
                self.assertEqual((len(single.sent), len(order.sent)), (1, 1 + lost))
                for one, next_one in pairwise(order.sent):
                    self.assertTrue(3 <= next_one - one <= 4, order.sent)
                driver.until_registered.assert_awaited_once_with(0, driver.operators[0])
                driver.set_address.assert_awaited_once()

    async def test_a_single_message_has_sixty_seconds(self):
        for delay, wanted in ((59, "PASS"), (61, "NOT DECIDED")):
            clock = Clock()
            with self.subTest(delay):
                verdict, _ = await self.register(clock, Wallet(clock, delay=delay), Wallet(clock))
                self.assertEqual(verdict, wanted)

    async def test_a_single_message_that_went_out_late_decides_nothing(self):
        for slow, lost, wanted in ((0.3, 0, "PASS"), (0.4, 0, "NOT DECIDED"), (0.4, 1, "FAIL")):
            clock = Clock()
            with self.subTest((slow, lost)):
                late = Wallet(clock, lost, slow=slow)
                verdict, _ = await self.register(clock, late, Wallet(clock))
                self.assertEqual(verdict, wanted)

    async def test_a_change_has_as_many_signatures_as_it_needs_and_no_more(self):
        # More than two thirds to give a relay an address, more than half to remove it.
        for seats, to_add, to_remove in ((4, 3, 3), (6, 5, 4)):
            driver: Any = self.driver("a", {f"v{i + 1}": Node() for i in range(seats)})
            driver.listed = {}
            asked: list[tuple[str, str | None]] = []
            sent: list[tuple[int, list[int]]] = []

            async def propose(relay: str, address: str | None, asked: Any = asked) -> int:
                asked.append((relay, address))
                return len(asked)

            async def sign(_: int, seat: int) -> int:
                return seat

            async def submit(change: int, signatures: list[int], sent: Any = sent) -> str:
                sent.append((change, signatures))
                return "Done: the registry holds the new entry."

            with mock.patch.multiple(
                driver,
                relay_id=lambda name: f"id of {name}",
                propose=propose,
                sign=sign,
                submit=submit,
                until_all_know=mock.AsyncMock(),
            ):
                await driver.sign_and_submit("r1", "10.77.0.9:1")
                self.assertEqual(driver.listed, {"r1": "10.77.0.9:1"})
                await driver.sign_and_submit("r1", None)
            self.assertEqual(driver.listed, {})
            self.assertEqual(asked, [("id of r1", "10.77.0.9:1"), ("id of r1", None)])
            self.assertEqual(sent, [(1, list(range(to_add))), (2, list(range(to_remove)))])

    @staticmethod
    def answer_with(address: tuple[str, int] | None, usable: bool = True) -> Any:
        """What a node says of the registry: one relay, or none."""
        ip, port = address or ("", 0)
        relay = mock.Mock(adnl_id=b"\x0a" * 32, port=port, usable=usable)
        relay.ip = int.from_bytes(bytes(map(int, ip.split(".")))) if ip else 0
        return mock.Mock(relays=[relay] if address else [])

    async def test_all_validators_have_to_read_the_list_in_time(self):
        right, old = self.answer_with(("10.77.0.9", 7)), self.answer_with(("10.77.0.8", 7))
        cases: list[tuple[str, Callable[[float], Any], bool, str]] = [
            ("at once", lambda _: right, True, "PASS"),
            ("just in time", lambda past: right if past >= 58 else old, True, "PASS"),
            ("too late", lambda past: right if past >= 62 else old, True, "FAIL"),
            ("never", lambda _: old, True, "FAIL"),
            ("cannot use it", lambda _: self.answer_with(("10.77.0.9", 7), False), True, "FAIL"),
            ("does not answer", lambda _: None, True, "NOT DECIDED"),
            ("wrong, then no answer", lambda past: old if past < 2 else None, True, "NOT DECIDED"),
            (
                "wrong, no answer, and right too late",
                lambda past: old if past < 2 else right if past >= 70 else None,
                True,
                "NOT DECIDED",
            ),
            (
                "no answer, and wrong too late",
                lambda past: old if past >= 70 else None,
                True,
                "FAIL",
            ),
            ("it is still there", lambda _: right, False, "FAIL"),
            ("it is gone", lambda _: self.answer_with(None), False, "PASS"),
        ]
        for name, second, listed, wanted in cases:
            clock = SharedClock()
            begun = clock.now
            nodes: Any = {n: Node() for n in ("v1", "v2")}
            for node_name, node in nodes.items():
                node.running, node.console_lock, node.node = True, asyncio.Lock(), node_name
            driver: Any = self.driver("a", nodes)
            driver.listed = {"r1": "10.77.0.9:7"} if listed else {}
            first = right if listed else self.answer_with(None)

            async def status(
                node: str,
                first: Any = first,
                second: Any = second,
                clock: Clock = clock,
                begun: float = begun,
            ):
                answer = first if node == "v1" else second(clock.now - begun)
                if answer is None:
                    raise ConnectionError
                return answer

            row = evidence.Row("A13", "")
            with (
                self.subTest(name),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                mock.patch.object(asyncio, "timeout", clock.timeout),
                mock.patch.multiple(driver, status=status, relay_id=lambda _: "0a" * 32),
            ):
                await driver.check_the_list(row, "the list", begun)
                row.finished = True
                self.assertEqual(row.verdict(with_red=False), wanted, row.checks)

    async def relay_stage(
        self,
        name: str,
        packets: Callable[[str, bool], int | None] = lambda *_: 1,
        back: float | None = None,
        new_list: float | None = 5,
        whole: bool = True,
        alone: tuple[float | None, float | None] = (3, math.inf),
        came: int | None = 7,
        grew: tuple[int, int] = (3, 3),
        public: bool = True,
        announced: tuple[str, ...] = ("new", "new"),
    ) -> tuple[str, evidence.Row, list[str]]:
        """Row A13 or A14 with two validators. `packets` says what one of them sent to the relay,
        before and after the change of the registry. v2 goes back `back` seconds after the start,
        and both limit their transport again `new_list` seconds after the change. In A14, how long a
        message took that only r1 was given, before and after the change, how many packets came from
        it afterwards, and how many messages of relays each validator got. `public` says whether the
        public nodes kept up with one relay, and `announced` which addresses the DHT has of the one
        that has moved."""
        clock = SharedClock()
        begun = clock.now
        changed = math.inf
        done: list[str] = []

        class Validator(Node):
            def limited(self, _since: float) -> float | None:
                at = changed + (math.inf if new_list is None else new_list)
                return at if clock.now >= at else None

        returned = None if back is None else (begun + back, "relay: not seen")
        nodes = {"v1": Validator(), "v2": Validator(back=returned, log_complete=whole)}
        driver: Any = self.driver("a", nodes)
        driver.with_red, driver.relays = True, ["r1", "r2"]
        driver.listed, driver.users = {"r1": "one", "r2": "old"}, list(range(8))
        row = driver.rows_by_name[name] = evidence.Row(name, "")
        driver.rows_by_name["A16"] = evidence.Row("A16", "")
        counts = iter([{"v1": 0, "v2": 0}, dict(zip(("v1", "v2"), grew, strict=True))])

        async def sent(counter: str, start: Mapping[str, float]) -> dict[str, int | None]:
            if counter == "from_removed":
                return dict.fromkeys(start, came)
            return {seat: packets(seat, clock.now > changed) for seat in start}

        async def only_through(relay: str, users: list[int], seen: list[Any]) -> list[Any]:
            done.append(f"{len(users)} through {relay}")
            seen.append(alone[clock.now > changed])
            return seen

        @contextmanager
        def standing(relay: str) -> Generator[None]:
            done.append(f"{relay} stands")
            yield
            done.append(f"{relay} goes on")

        @asynccontextmanager
        async def steady(_: evidence.Row, relay: str, *__: object) -> AsyncGenerator[None]:
            done.append(f"{relay} sends")
            yield

        async def change(what: str) -> str:
            nonlocal changed
            changed = clock.now
            done.append(what)
            return "Done"

        async def when(what: str) -> float:
            done.append(what)
            return clock.now

        async def counted(*_: str) -> float:
            await clock.sleep(1)
            return clock.now

        async def messages(row: evidence.Row, _: int):
            done.append("messages")
            row.check("messages", "all", "all", True)

        class Steady(evidence.Chain):
            @override
            def interval(self, start: float, end: float) -> float | None:
                return 1.0

        driver.chain = Steady()

        @asynccontextmanager
        async def public_keeps_up(row: evidence.Row, relay: str) -> AsyncGenerator[None]:
            done.append(f"{relay} alone")
            yield
            done.append("until here")
            row.check("the public nodes", "", "", public)

        with (
            mock.patch.object(rehearsal, "time", clock),
            mock.patch.object(asyncio, "sleep", clock.sleep),
            mock.patch.object(asyncio, "timeout", clock.timeout),
            mock.patch.multiple(
                driver,
                public_keeps_up=public_keeps_up,
                halt=lambda *names: when(f"stop {' '.join(names)}"),
                start=lambda *names: when(f"start {' '.join(names)}"),
                move=lambda name: done.append(f"move {name}"),
                relay_id=str,
                relay_address=lambda _: "new",
                set_relay_address=lambda relay, at: change(f"{relay} is at {at}"),
                sign_and_submit=lambda relay, at: change(f"{relay} is at {at}"),
                sent=sent,
                counted=counted,
                check_the_list=mock.AsyncMock(),
                check_messages=messages,
                only_through=only_through,
                standing=standing,
                steady=steady,
                relayed_to_all=mock.AsyncMock(side_effect=lambda *_: next(counts)),
                ip=lambda who: "new" if name == "A13" else who,
                announced=mock.AsyncMock(return_value=list(announced)),
            ),
            mock.patch.object(
                rehearsal, "block_all_but", lambda name, who: done.append(f"{name} has only {who}")
            ),
        ):
            stage = driver.a13_relay_moves if name == "A13" else driver.a14_relay_removed
            await asyncio.wait_for(stage(), 20)
        row.finished = True
        return row.verdict(with_red=True), row, done

    async def test_a_relay_moves(self):
        def only_after(_: str, after: bool) -> int:
            return int(after)

        cases: list[tuple[str, dict[str, Any], str]] = [
            ("as it has to be", {"packets": only_after}, "PASS"),
            ("nobody sends to it", {"packets": lambda *_: 0}, "FAIL"),
            ("one does not", {"packets": lambda seat, after: after and seat == "v1"}, "FAIL"),
            ("they did before", {}, "FAIL"),
            ("no readings", {"packets": lambda *_: None}, "NOT DECIDED"),
            ("one returns", {"packets": only_after, "back": 200}, "FAIL"),
            ("the public stands", {"packets": only_after, "public": False}, "FAIL"),
            ("the old address", {"packets": only_after, "announced": ("old", "old")}, "FAIL"),
            ("both of them", {"packets": only_after, "announced": ("new", "old")}, "FAIL"),
            ("no address", {"packets": only_after, "announced": ()}, "NOT DECIDED"),
        ]
        for name, case, wanted in cases:
            with self.subTest(name):
                verdict, row, done = await self.relay_stage("A13", **case)
                self.assertEqual(verdict, wanted, row.checks)
                # At the end the moved one is alone, and that is when the messages are sent.
                first = ["stop r2", "move r2", "start r2", "r2 is at new"]
                last = ["stop r1", "r2 alone", "messages", "until here", "start r1"]
                self.assertEqual(done, [*first, *last])

    async def test_a_relay_is_removed(self):
        def only_before(_: str, after: bool) -> int:
            return int(not after)

        cases: list[tuple[str, dict[str, Any], str]] = [
            ("as it has to be", {"packets": only_before}, "PASS"),
            ("they go on sending", {}, "FAIL"),
            ("one goes on", {"packets": lambda seat, after: not after or seat == "v1"}, "FAIL"),
            ("nobody sent before", {"packets": lambda *_: 0}, "FAIL"),
            ("no readings", {"packets": lambda *_: None}, "NOT DECIDED"),
            ("no new list of addresses", {"packets": only_before, "new_list": None}, "FAIL"),
            ("it came too late", {"packets": only_before, "new_list": 61}, "FAIL"),
            ("one returns", {"packets": only_before, "back": 100}, "FAIL"),
            ("the public stands", {"packets": only_before, "public": False}, "FAIL"),
            ("its message arrives", {"packets": only_before, "alone": (3, 5)}, "FAIL"),
            ("it did not take one", {"packets": only_before, "alone": (3, None)}, "NOT DECIDED"),
            ("nor before", {"packets": only_before, "alone": (None, math.inf)}, "NOT DECIDED"),
            ("it never arrived", {"packets": only_before, "alone": (math.inf, math.inf)}, "FAIL"),
            ("it is silent", {"packets": only_before, "came": 0}, "NOT DECIDED"),
            # The counters have duplicates and other messages in them, so they decide nothing.
            ("one counted less", {"packets": only_before, "grew": (4, 3)}, "PASS"),
        ]
        for name, case, wanted in cases:
            with self.subTest(name):
                verdict, row, done = await self.relay_stage("A14", **case)
                self.assertEqual(verdict, wanted, row.checks)
                self.assertEqual(
                    done,
                    [
                        *("r1 has only ['v1', 'v2']", "r2 alone", "4 through r1", "r1 stands"),
                        *("r2 sends", "r1 is at None", "r1 goes on", "4 through r1", "messages"),
                        "until here",
                    ],
                )

    async def test_the_last_relay_is_removed(self):
        """When both return after the submission, and when r1 is refused after that."""
        cases: list[tuple[str, tuple[float | None, float | None], str, float | None, str]] = [
            ("as it has to be", (8, 9), "relay: none in the registry", 20, "PASS"),
            ("just in time", (8, 119), "relay: x not seen", 130, "PASS"),
            ("too late", (8, 121), "relay: none in the registry", 130, "FAIL"),
            ("one stays", (8, None), "relay: none in the registry", 20, "FAIL"),
            ("for another reason", (8, 9), "in-step: 60 s", 20, "FAIL"),
            ("nothing is refused", (8, 9), "relay: none in the registry", None, "NOT DECIDED"),
            ("only before", (8, 9), "relay: none in the registry", 5, "NOT DECIDED"),
            ("only one gets some", (8, 9), "relay: none in the registry", 20, "NOT DECIDED"),
            ("it never learns", (8, 9), "relay: none in the registry", 20, "FAIL"),
            ("it learns just in time", (8, 9), "relay: none in the registry", 20, "PASS"),
            ("it learns too late", (8, 9), "relay: none in the registry", 20, "FAIL"),
            ("it knew before", (8, 9), "relay: none in the registry", 20, "PASS"),
            ("nobody knows whether", (8, 9), "relay: none in the registry", 20, "NOT DECIDED"),
            ("one lets it in", (8, 9), "relay: none in the registry", 20, "FAIL"),
            ("a log is cut", (8, 9), "relay: none in the registry", 20, "NOT DECIDED"),
            ("it was never let in", (8, 9), "relay: none in the registry", 20, "FAIL"),
        ]
        for name, backs, why, refused, wanted in cases:
            clock = SharedClock()
            begun = clock.now
            nodes = {
                seat: Node(back=None if at is None else (begun + at, why))
                for seat, at in zip(("v1", "v2"), backs, strict=True)
            }
            for node in nodes.values():
                node.refusals = {"r1": [] if refused is None else [begun + refused]}
                # It was there before, which says nothing.
                node.lists = {("r1", True): [begun - 50] * (name != "it was never let in")}
            if name == "only one gets some":
                nodes["v2"].refusals = {}
            elif name == "one lets it in":
                nodes["v2"].lists["r1", True].append(begun + 30)
            elif name == "a log is cut":
                nodes["v2"].log_complete = False
            relay = Node(log_complete=name != "nobody knows whether")
            lines: list[str] = []

            @contextmanager
            def slow(
                who: str,
                relay: Any = relay,
                clock: Any = clock,
                lines: Any = lines,
                learns: float | None = {
                    "it never learns": None,
                    "nobody knows whether": None,
                    "it learns just in time": 120,
                    "it learns too late": 120.5,
                    "it knew before": -3,
                }.get(name, 7),
            ):
                lines.append(f"{who} slow")
                yield
                lines.append(f"{who} as before")
                if learns is not None:
                    relay.lists["r1", False] = [clock.now + learns]

            driver: Any = self.driver("a", nodes)
            driver.genesis_seats, driver.machines = list(nodes), {**nodes, "r1": relay}
            driver.relays, driver.listed = ["r1", "r2"], {"r2": "there"}
            row = driver.rows_by_name["A15"] = evidence.Row("A15", "")
            earlier = driver.rows_by_name["A14"] = evidence.Row("A14", "")
            earlier.check("returns with the other relay", "none", "none", True)
            driver.chain = mock.Mock(interval=lambda *_: 1.0)
            changes: list[tuple[str, str | None]] = []

            async def submit(relay: str, at: str | None, *_: object, changes: Any = changes):
                changes.append((relay, at))

            async def check_the_list(*_: object, clock: Any = clock):
                await clock.sleep(5)

            with (
                self.subTest(name),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                mock.patch.object(rehearsal, "unblock"),
                mock.patch.object(rehearsal, "slow_line", slow),
                mock.patch.multiple(
                    driver,
                    relay_id=str,
                    relay_address=lambda _: "there",
                    signed=mock.AsyncMock(return_value=("change", [])),
                    submit_signed=submit,
                    sign_and_submit=submit,
                    until_all_know=mock.AsyncMock(),
                    check_the_list=check_the_list,
                    isolated=mock.AsyncMock(),
                ),
            ):
                await asyncio.wait_for(driver.a15_last_relay_removed(), 20)
                row.finished = True
                evidence.look_up(driver.rows_by_name)
                self.assertEqual(row.verdict(with_red=True), wanted, row.checks)
                # In the end there is one again.
                self.assertEqual(changes, [("r2", None), ("r2", "there")])
                self.assertEqual(lines, ["r1 slow", "r1 as before"])

    async def test_the_public_nodes_with_one_relay(self):
        """The validators have a block in each second. When the relay stopped with them, after it
        was alone, and when it went on."""
        cases: list[tuple[str, str, float, float, bool, str]] = [
            ("as it has to be", "p", 999, 999, False, "PASS"),
            ("not seen for 40 s", "p", 999, 999, False, "PASS"),
            ("not seen for 70 s", "p", 999, 999, False, "NOT DECIDED"),
            ("never seen", "p", 999, 999, False, "NOT DECIDED"),
            ("only downloads", "p", 999, 999, False, "FAIL"),
            ("no period", "p", 999, 999, False, "NOT DECIDED"),
            ("one stands", "p2", 5, 999, False, "FAIL"),
            ("the relay itself", "r2", 5, 999, False, "FAIL"),
            ("it recovers too late", "p", 5, 80, False, "FAIL"),
            ("it recovers in time", "p", 5, 60, False, "PASS"),
            ("and the run ends", "p", 5, 999, True, "FAIL"),
        ]
        enough = {"shard(-1)": 5000, "shard(0)": 5000}
        for name, who, stands, goes_on, stopped, wanted in cases:
            few = {"only downloads": {**enough, "shard(0)": 4999}, "no period": None}.get(
                name, enough
            )
            driver: Any = self.driver("a", {})
            clock = Clock()
            begun = clock.now
            row = evidence.Row("A13", "")
            for second in range(-10, 150):
                driver.chain.seen(begun + second, 100 + second, b"%d" % second, 0)
            driver.machines = {}
            for node in ("r2", "p", "p2"):
                looks: list[tuple[float, int]] = []
                for second in range(-10, 150):
                    still = node == who and stands < second < goes_on
                    looks.append((begun + second + 0.5, 100 + int(stands if still else second)))
                least = few if node == "p2" else {"shard(-1)": 12000, "shard(0)": 12000}
                driver.machines[node] = mock.Mock(looks=looks, least_traffic=lambda *_, n=least: n)
            silent = {"not seen for 40 s": 80, "not seen for 70 s": 110, "never seen": 999}
            if until := silent.get(name):
                since = -99 if until == 999 else 40
                quiet = driver.machines["p"]
                quiet.looks = [look for look in quiet.looks if not since < look[0] - begun < until]
            with (
                self.subTest(name),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
            ):
                try:
                    async with driver.public_keeps_up(row, "r2"):
                        clock.now += 149
                        if stopped:
                            raise Stopped("over")
                except Stopped:
                    driver.judge_so_far()
                row.finished = True
                row.red("see A14", "", True)
                self.assertEqual(row.verdict(with_red=True), wanted, row.checks)

    async def test_the_load_beside_a_gap(self):
        """It is said, and changes nothing."""
        driver: Any = self.driver("a", {})
        row = evidence.Row("A4", "")
        driver.rows_by_name = {"A4": row}
        row.at_most("longest time without a new block", 6, 5)
        row.red("a control", "", True)
        row.finished = True
        driver.spans = {"A4": (1000, 1300)}
        driver.loads = [(999, 400), (1010, 20), (1200, 160), (1301, 300)]
        self.assertFalse(driver.report(None))
        self.assertEqual(row.verdict(with_red=True), "FAIL")
        said = (self.out / "result.txt").read_text()
        self.assertIn("the load of the machine meanwhile: 20 to 160", said)

    def test_blocks_from_archives(self):
        def attempt(start: int, top: int, error: str = "none") -> str:
            text = "archive import attempt summary: mode=legacy start={} mc_top={} shard_client=1 "
            return (text + "total=1.0 error={}\x1b[0m\n").format(start, top, error)

        failed = "[Error : 651 : none]"
        cases = [
            ("no attempt", "asking for something\n", 0),
            ("it failed, and the shards were behind the masterchain", attempt(101, 110, failed), 0),
            ("the same, and nothing came", attempt(101, 110), 0),
            ("one", attempt(101, 200), 90),
            ("two", attempt(101, 200) + attempt(201, 250), 140),
            ("what the failed one brought", attempt(101, 200, failed) + attempt(201, 250), 50),
        ]
        for name, log, wanted in cases:
            with self.subTest(name):
                self.assertEqual(rehearsal.imported(log, 110), wanted)

    def test_packets_of_the_public_overlays(self):
        line = (
            "\x1b[1;33m[ 2][t 1][2026-12-30 10:{:02}:{:02}.250000000][overlay.cpp:397][!overlay.x][&W]\t"
            "Overlay_traffic overlay_name={},8000000000000000) overlay_id=9D07 "
            "duration_sec=50.000000 out_bytes=1 in_bytes=2 out_pckts=3 in_pckts={}\x1b[0m\n"
        )
        whole = [
            (at, chain, 700 + at) for at in range(0, 201, 50) for chain in ("shard(-1", "shard(0")
        ]
        both = {rehearsal.PUBLIC_OVERLAYS[0]: 750, rehearsal.PUBLIC_OVERLAYS[1]: 750}
        cases = [
            ("whole", whole, 0, 200, both),
            ("cut at both ends", whole, -40, 240, both),
            ("the first whole one is missing", whole[2:], -40, 240, None),
            ("the one before it is missing", whole[2:], -1, 200, None),
            ("the last whole one is missing", whole[:-2], -40, 240, None),
            ("one that ended with it is missing", whole[:-2], 0, 200, None),
            ("one is still going on", whole[:-2], 0, 199, both),
            ("without the masterchain", [p for p in whole if p[1] != "shard(-1"], 0, 200, None),
            (
                "only the internal ones",
                [(at, "fast-sync(0", n) for at, _, n in whole],
                0,
                200,
                None,
            ),
            ("one is missing", [p for p in whole if p[:2] != (100, "shard(0")], 0, 200, None),
            ("the first ones are missing", [p for p in whole if p[0] > 100], 0, 200, None),
            ("the last ones are missing", [p for p in whole if p[0] < 150], 0, 200, None),
            ("no whole one", whole, 20, 90, None),
        ]
        for name, periods, start, end, wanted in cases:
            with self.subTest(name):
                path = self.out / "log"
                text = (line.format(*divmod(at, 60), chain, n) for at, chain, n in periods)
                _ = path.write_text("".join(text))
                node: Any = mock.Mock(log_path=path, session_log_path=self.out / "session")
                machine = rehearsal.Machine("p", node)
                zero = machine.written(b"2026-12-30 10:00:00.250000")
                self.assertEqual(machine.least_traffic(zero + start, zero + end), wanted)
                machine.log_lost = True
                self.assertIsNone(machine.least_traffic(zero + start, zero + end))
                machine.log.close()

    async def test_a_node_moves(self):
        """The start writes the file of a node that is no validator anew, as the framework does."""
        driver: Any = self.driver("a", {})
        driver.moved, driver.space = set(), mock.Mock(ip=lambda _: "10.77.0.10")
        document = {"addrs": [{"ip": int(rehearsal.IPv4Address("10.77.0.10"))}]}
        path = self.out / "config.json"
        _ = path.write_text(json.dumps(document))
        kept = mock.Mock(addrs=[rehearsal.tos_api.Engine_addr(ip=document["addrs"][0]["ip"])])
        driver.machines["r2"] = mock.Mock(node=mock.Mock(directory=self.out, _local_config=kept))
        driver.check_config("r2")
        with mock.patch.object(rehearsal, "sh"):
            driver.move("r2")
        driver.check_config("r2")
        _ = path.write_text(json.dumps({"addrs": [{"ip": kept.addrs[0].ip}]}))
        driver.check_config("r2")
        _ = path.write_text(json.dumps(document))
        with self.assertRaisesRegex(Stopped, "started with 10.77.0.10"):
            driver.check_config("r2")

    async def test_a_relay_comes_and_goes(self):
        for name, times, whole, wanted in (
            ("each time", 3, True, "PASS"),
            ("one is not taken over", 2, True, "FAIL"),
            ("or only not in the log", 2, False, "NOT DECIDED"),
        ):
            clock = SharedClock()
            node = Node(log_complete=whole)
            changes = [clock.now + 1] * 3
            node.lists = {("r1", True): changes, ("r1", False): changes[:times]}
            driver: Any = self.driver("a", {"v1": node})
            driver.relays = ["r1", "r2"]
            row = driver.rows_by_name["A16"] = evidence.Row("A16", "")
            row.red("see A14", "", True)
            driver.chain = mock.Mock(interval=lambda *_: 1.0)
            alone: list[Any] = []

            @asynccontextmanager
            async def public_keeps_up(
                _: object, *of: str, alone: Any = alone
            ) -> AsyncGenerator[None]:
                yield
                alone.append(of)

            asked: list[str | None] = []

            async def submit(_: str, at: str | None, asked: Any = asked):
                asked.append(at)

            @asynccontextmanager
            async def steady(*_: object) -> AsyncGenerator[None]:
                yield

            with (
                self.subTest(name),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.multiple(
                    driver,
                    relay_id=str,
                    relay_address=lambda _: "there",
                    sign_and_submit=submit,
                    check_the_list=mock.AsyncMock(),
                    steady=steady,
                    public_keeps_up=public_keeps_up,
                ),
            ):
                await driver.a16_steady()
            row.finished = True
            self.assertEqual(alone, [("r2", "r1")])
            self.assertEqual(asked, [None, "there"] * 3)
            self.assertEqual(row.verdict(with_red=True), wanted, row.checks)

    async def third_relay(
        self,
        two_sets: bool,
        refused: float,
        arrives: bool,
        takes: int = 0,
        first: float | None = None,
        shards: Callable[[float], int | None] = lambda _: 5,
    ) -> str:
        """Row B10. The validators have the third relay 10 s after the submission. It takes no message
        in the first `takes` tries, and has so many `shards` blocks so long after it is let out.
        `first` is what became of the first message."""
        clock = SharedClock()
        let_out: list[float] = []
        cuts: list[tuple[str, tuple[str, ...]]] = []
        tries = 0

        async def only_through(*_: Any) -> list[float | None]:
            nonlocal tries
            tries += 1
            number = tries
            # Only while it is cut off.
            self.assertEqual(len(cuts), len(let_out) + 1)
            await clock.sleep(1)
            if number == 1 and first is not None:
                return [first]
            return [None if number <= 4 * takes else 1.0 if arrives else math.inf]

        async def read_progress(_: str) -> evidence.Progress:
            seen = shards(clock.now - let_out[-1])
            if seen is None:
                raise TimeoutError
            return evidence.Progress(clock.now, 5, seen)

        node = Node()
        driver: Any = self.driver("b", {"v1": Node(), "v2": node})
        driver.with_red, driver.relays, driver.users = True, ["r1", "r2", "r3"], [0] * 4
        row = driver.rows_by_name["B10"] = evidence.Row("B10", "")
        driver.rows_by_name["B11"] = evidence.Row("B11", "")
        driver.chain = mock.Mock(interval=lambda *_: 1.0, best={-1: 5 + rehearsal.IN_STEP})
        driver.third = "change", ["2", "3", "4"], 1
        submitted: list[Any] = []
        knows: list[Any] = []

        async def submit(*change: Any):
            submitted.append(change)
            node.lists = {("r3", True): [clock.now + 10]}
            node.refusals = {"r3": [clock.now + 2, clock.now + 10 + refused]}
            await clock.sleep(20)

        async def when(*_: str) -> float:
            return clock.now

        @asynccontextmanager
        async def steady(*of: Any) -> AsyncGenerator[None]:
            self.quiet_for = clock.now - let_out[-1]
            knows.append(of[4]("v2"))
            self.assertEqual(of[3](), [None, None])
            yield
            knows.append(of[4]("v2"))
            self.assertEqual(of[3](), [knows[1] - 10, knows[1]])
            at = knows[1] + rehearsal.HANDED_OVER
            of[0].check("refused", "", "", node.refused("r3", at) == 0)

        with (
            mock.patch.object(rehearsal, "time", clock),
            mock.patch.object(asyncio, "sleep", clock.sleep),
            mock.patch.multiple(
                rehearsal,
                block_all_but=lambda name, reached: cuts.append((name, tuple(reached))),
                unblock=lambda _: let_out.append(clock.now),
            ),
            mock.patch.multiple(
                driver,
                read_progress=read_progress,
                seat=lambda name: int(name[1:]),
                ip=str,
                relay_id=str,
                relay_address=lambda _: "there",
                isolated=mock.AsyncMock(),
                only_through=only_through,
                sign=mock.AsyncMock(side_effect=lambda _, seat: str(seat)),
                active_set=mock.AsyncMock(return_value={"since": 1 + two_sets}),
                until_all_know=mock.AsyncMock(),
                submit_signed=submit,
                check_the_list=mock.AsyncMock(),
                check_messages=mock.AsyncMock(),
                halt=when,
                start=when,
                steady=steady,
            ),
        ):
            await driver.b10_third_relay()
        self.assertEqual(submitted, [("r3", "there", "change", ["2", "3", "4", "5", "6"])])
        # v1 is public by then, and would hand the messages on to the other relays.
        self.assertEqual(set(cuts), {("r3", ("v2",))})
        self.assertEqual(len(cuts), len(let_out))
        self.assertGreaterEqual(len(cuts), min(takes, 5) + 1)
        self.assertIsNone(knows[0])
        early = next(c.measured for c in row.checks if "refused before that" in c.what)
        self.assertEqual(early, "{'v2': 1}" if refused > 1 else "{'v2': 2}")
        row.finished = True
        return row.verdict(with_red=True)

    async def test_a_third_relay_signed_for_in_two_sets(self):
        for two_sets, refused, arrives, wanted in (
            (True, 0.1, False, "PASS"),
            (True, 3, False, "FAIL"),
            (False, 0.1, False, "NOT DECIDED"),
            (True, 0.1, True, "FAIL"),
        ):
            with self.subTest(two_sets=two_sets, refused=refused, arrives=arrives):
                self.assertEqual(await self.third_relay(two_sets, refused, arrives), wanted)

    async def test_a_relay_that_takes_no_message_at_first(self):
        """While it is cut off it may lack the shard. Only a message that it took is a control."""
        self.assertEqual(await self.third_relay(True, 0.1, False, takes=2), "PASS")
        self.assertEqual(await self.third_relay(True, 0.1, True, takes=2), "FAIL")
        self.assertEqual(await self.third_relay(True, 0.1, False, takes=10**6), "NOT DECIDED")
        # What one message has shown is not lost because others have to be given again.
        self.assertEqual(await self.third_relay(True, 0.1, False, takes=2, first=1.0), "FAIL")

    async def test_a_relay_that_catches_up_in_leaps(self):
        """It is given messages that count only when it has been in step for a while."""
        _ = await self.third_relay(True, 0.1, False)
        self.assertGreaterEqual(self.quiet_for, rehearsal.STAYS_IN_STEP)
        # Its shard is there after 5 s, stands from 10 s on and is back after 25.
        found = await self.third_relay(
            True, 0.1, False, shards=lambda at: 5 if 5 < at < 10 or at > 25 else 4
        )
        self.assertEqual(found, "PASS")
        self.assertGreaterEqual(self.quiet_for, 25 + rehearsal.STAYS_IN_STEP)

    async def test_a_relay_that_cannot_be_read(self):
        """Nobody knows where it was meanwhile, so the time in step begins anew."""
        found = await self.third_relay(
            True, 0.1, False, shards=lambda at: None if 1 < at < 1 + rehearsal.STAYS_IN_STEP else 5
        )
        self.assertEqual(found, "PASS")
        self.assertGreaterEqual(self.quiet_for, 1 + 2 * rehearsal.STAYS_IN_STEP)

    async def sends_all_the_time(
        self,
        lost: int = 0,
        slow: float = 0,
        refused: float | None = None,
        whole: bool = True,
        known: float | None = 0,
        fails: tuple[float, float] = (math.inf, math.inf),
    ) -> tuple[str, evidence.Row, evidence.PublicNode]:
        """One minute of one relay, with a change after 32 s. No message gets ready in the time
        `fails`. One wallet loses its first `lost` messages, the relay takes
        `slow` seconds for each, and one validator refuses a packet of it `refused` seconds after
        the start."""
        clock = SharedClock()
        begun = clock.now
        relay: Any = Node()
        relay.client_lock = asyncio.Lock()
        relay.node = mock.Mock(toslib_client=mock.AsyncMock())
        relay.fresh_height = lambda: (clock.now, 1, 1)
        validator = Node(log_complete=whole)
        validator.refusals = {"r2": [] if refused is None else [begun + refused]}
        driver: Any = self.driver("a", {"v1": validator, "r2": relay})
        row = driver.rows_by_name["A16"] = evidence.Row("A16", "")
        driver.streamers = [mock.Mock(address=i) for i in range(10)]

        class Sender(UserWallet):
            @override
            async def answer(self):
                await clock.sleep(slow)

        def wallet(_: object, address: int, __: object) -> UserWallet:
            return Sender(clock, 0 if address else lost)

        async def on_chain(wallet: UserWallet) -> int:
            if fails[0] <= clock.now - begun < fails[1] and not wallet.sent:
                raise ConnectionError("no validator answers")
            return await wallet.number()

        with (
            mock.patch.object(rehearsal, "time", clock),
            mock.patch.object(asyncio, "sleep", clock.sleep),
            mock.patch.object(asyncio, "timeout", clock.timeout),
            mock.patch.object(rehearsal, "transfer"),
            mock.patch.object(rehearsal, "WalletV1", wallet),
            mock.patch.multiple(driver, relay_id=str, on_chain=on_chain),
        ):
            since = None if known is None else begun + known
            changes = [begun + 32]
            async with driver.steady(row, "r2", ["v1"], lambda: changes, lambda _: since) as node:
                self.assertGreaterEqual(clock.now, begun + rehearsal.AROUND)
                await clock.sleep(5)
                ended = clock.now
            if fails[0] == math.inf:
                self.assertGreaterEqual(node.sent[-1].at, ended + rehearsal.AROUND - 1)
        row.finished = True
        return row.verdict(with_red=False), row, node

    async def test_a_relay_that_sends_all_the_time(self):
        cases: list[tuple[str, dict[str, Any], str]] = [
            ("as it has to be", {}, "PASS"),
            ("one is lost", {"lost": 1}, "FAIL"),
            ("too few at a time", {"slow": 9}, "NOT DECIDED"),
            ("a packet is refused", {"refused": 40}, "FAIL"),
            ("before it was in the list", {"refused": 40, "known": 50}, "PASS"),
            ("while it was handed over", {"refused": 40.5, "known": 40}, "PASS"),
            ("nobody knows since when", {"known": None}, "NOT DECIDED"),
            ("a cut log", {"whole": False}, "NOT DECIDED"),
            ("it begins after the change", {"fails": (0, 34)}, "NOT DECIDED"),
        ]
        for name, case, wanted in cases:
            with self.subTest(name):
                verdict, row, node = await self.sends_all_the_time(**case)
                self.assertEqual(verdict, wanted, row.checks)
                if name == "as it has to be":
                    self.assertGreater(len(node.sent), 250)

    async def test_when_the_validators_took_over_a_change(self):
        one, two = Node(), Node()
        one.lists = {("r1", False): [3, 7], ("r1", True): [5]}
        two.lists = {("r1", False): [4], ("r2", False): [6]}
        driver: Any = self.driver("a", {"v1": one, "v2": two})
        with mock.patch.multiple(driver, relay_id=str):
            self.assertEqual(driver.moments(["v1", "v2"], "r1", 0, 1, 0), [3, 7, 5, 4])
            self.assertEqual(driver.moments(["v1", "v2"], "r1", 4, 1, 1), [7, 5, 4, None])

    async def test_a_message_that_only_one_relay_was_given(self):
        for taken, arrives, wanted in (
            (True, 3.0, 3.0),
            (True, math.inf, math.inf),
            (True, None, None),
            (None, 3.0, 3.0),
            (None, math.inf, None),
            (False, math.inf, None),
        ):
            driver: Any = self.driver("a", {"r1": Node()})
            relay = driver.machines["r1"]
            relay.client_lock = asyncio.Lock()
            relay.node = mock.Mock(toslib_client=mock.AsyncMock())
            with (
                self.subTest(taken=taken, arrives=arrives),
                mock.patch.object(rehearsal, "WalletV1", mock.Mock()),
                mock.patch.multiple(
                    driver,
                    small_message=mock.AsyncMock(return_value=(0, None)),
                    handed_in=mock.AsyncMock(return_value=taken),
                    arrival=mock.AsyncMock(return_value=arrives),
                ),
            ):
                self.assertEqual(await driver.only_through("r1", [mock.Mock()], []), [wanted])

    def test_a_line_about_the_relays_that_cannot_be_read(self):
        one = "lg6CGngq9+tULhEka4xQ62Dln6hbrkXHPzIiwvlY6kY="
        two = "8n+K9Lc+w2td5Esd07+AwrNeD9Jdvs5HRXxNNI+EdjE="
        relay = base64.b64decode(one).hex()
        change = "Relays in the internal network by masterchain block 7: added {}, removed {}"
        refusal = "[overlay x@y]: received query in private overlay from unknown source {}"
        good = [change.format("{" + one + ", " + two + "}", "{}"), refusal.format(two)]
        cases: list[tuple[str, str, int | None]] = [
            ("nothing else", "something else", 0),
            ("a damaged id", refusal.format(one[:20]), None),
            ("an id that goes on", refusal.format(one + "x"), None),
            ("half a list", change.format("{" + one + ", " + two[:20] + "}", "{}"), None),
            ("a list without an end", change.format("{}", "{" + one), None),
            ("a refusal that can be read", refusal.format(one), 1),
        ]
        for number, (name, bad, wanted) in enumerate(cases):
            path = self.out / f"log-{number}"
            head = "\x1b[1;33m[ 2][t 1][2026-12-29 10:00:00.250000000][a.cpp:1][!x]\t{}\x1b[0m\n"
            _ = path.write_text("".join(head.format(line) for line in (*good, bad)))
            node: Any = mock.Mock(log_path=path, session_log_path=self.out / "session")
            machine = rehearsal.Machine("v1", node)
            self.addCleanup(machine.log.close)
            with self.subTest(name):
                self.assertEqual(machine.refused(relay, 0), wanted)
                # What was read still counts.
                self.assertEqual(machine.refused(base64.b64decode(two).hex(), 0), 1)
                self.assertEqual(len(machine.changed(relay, 0, True)), 1)
                self.assertEqual(
                    [bad in line for line in machine.unread], [True] * (wanted is None)
                )
                self.assertIs(machine.relays_known, wanted is not None)

    def test_what_a_validator_says_of_the_relays(self):
        path = self.out / "log"
        # As a node writes them.
        one = "lg6CGngq9+tULhEka4xQ62Dln6hbrkXHPzIiwvlY6kY="
        two = "8n+K9Lc+w2td5Esd07+AwrNeD9Jdvs5HRXxNNI+EdjE="
        head = (
            "\x1b[1;33m[ 2][t 1][2026-12-29 10:00:0{}.250000000][full-node.cpp:1][!x]\t{}\x1b[0m\n"
        )
        overlay = f"[overlay {two}@{two}]"
        refused = "{}: received {} in private overlay from unknown source {}"
        lines = [
            (
                0,
                "Relays in the internal network by masterchain block 7: added {{{}, {}}}, removed {{}}",
            ),
            (1, refused.format(overlay, "query", one)),
            (
                2,
                "Relays in the internal network by masterchain block 9: added {{}}, removed {{{}}}",
            ),
            (3, refused.format(overlay, "message", one)),
            (4, "Isolation: back to the public network, relay: none in the registry"),
            (5, refused.format(overlay, "query", two)),
        ]
        text = "".join(head.format(at, line.format(one, two)) for at, line in lines)
        _ = path.write_text(text)
        node: Any = mock.Mock(log_path=path, session_log_path=self.out / "session")
        machine = rehearsal.Machine("v1", node)
        self.addCleanup(machine.log.close)
        zero = 1798538400.25
        relay, other = (base64.b64decode(key).hex() for key in (one, two))
        self.assertEqual(machine.changed(relay, 0, True), [zero])
        self.assertEqual(machine.changed(other, 0, True), [zero])
        self.assertEqual(machine.changed(relay, 0, False), [zero + 2])
        self.assertEqual(machine.changed(relay, zero + 3, False), [])
        self.assertEqual(machine.refused(relay, 0), 2)
        self.assertEqual(machine.refused(relay, zero + 2), 1)
        self.assertEqual(machine.refused(relay, 0, zero + 2), 1)
        self.assertEqual(machine.refused(relay, zero + 4), 0)
        self.assertEqual(machine.returned(0), (zero + 4, "relay: none in the registry"))
        machine.log_lost = True
        self.assertIsNone(machine.refused(relay, zero + 4))

    async def test_a_new_list_that_only_a_cut_log_does_not_show(self):
        """Both logs lack the line, and one of them is cut."""
        clock = Clock()
        begun = clock.now
        for logs, lines, wanted in (
            ((False, False), (None, None), None),
            ((True, False), (None, None), False),
            ((True, False), (5, None), None),
            ((False, False), (5, 5), True),
            ((True, True), (5, None), False),
        ):
            nodes: dict[str, Any] = {}
            for name, whole, line in zip(("v1", "v2"), logs, lines, strict=True):
                nodes[name] = Node(log_complete=whole)
                nodes[name].limited = lambda _, at=line and begun + line: at
            driver = self.driver("a", nodes)
            row = evidence.Row("A14", "")
            clock.now = begun
            with (
                self.subTest(logs=logs, lines=lines),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
            ):
                _ = await driver.check_new_lists(row, "lists", ["v1", "v2"], begun, begun)
                self.assertEqual([check.good for check in row.checks], [wanted])

    async def a8_public_nodes(
        self,
        lost: int = 0,
        stands: float = 0,
        level: bool = True,
        unseen: tuple[float, float] = (0, 0),
        answer: Callable[[float], Awaitable[None]] | None = None,
        look: Callable[[float], Awaitable[None]] | None = None,
    ) -> tuple[str, evidence.Row]:
        """The last validator is back now. p has blocks again after `stands` seconds, p2 is started
        and is in step or not. Each wallet loses its first `lost` messages through p. Nobody can ask
        p how high it is in the time `unseen`. What p says to a message, and what happens when the
        chain is asked for one that was sent through p, are given by the time."""
        clock = SharedClock()
        back = clock.now

        class Public(Node):
            def __init__(self, late: float, in_step: bool):
                super().__init__()
                self.late: float = late
                self.in_step: bool = in_step
                self.client_lock: asyncio.Lock = asyncio.Lock()
                self.node: Any = mock.Mock(toslib_client=mock.AsyncMock())

            def fresh_height(self) -> tuple[float, int, int] | None:
                past = clock.now - back
                if self is driver.machines["p"] and unseen[0] <= past < unseen[1]:
                    return None
                height = 1000 + int(past) if past >= self.late else 1000
                return clock.now, height if self.in_step else 1, 0

        driver: Any = self.driver("a", {"p": Public(stands, True), "p2": Public(0, level)})
        row = driver.rows_by_name["A8"] = evidence.Row("A8", "")
        driver.chain.best[-1] = 1000
        wallets = [UserWallet(clock, lost if i < 12 else 0) for i in range(24)]
        driver.users = wallets
        if answer is not None:
            for wallet in wallets[:12]:
                said = answer
                cast(Any, wallet).answer = lambda said=said: said(clock.now - back)

        async def on_chain(wallet: UserWallet) -> int:
            if look is not None and wallet in wallets[:12]:
                await look(clock.now - back)
            return await wallet.number()

        async def start(*_: object) -> float:
            return clock.now

        with (
            mock.patch.object(rehearsal, "time", clock),
            mock.patch.object(asyncio, "sleep", clock.sleep),
            mock.patch.object(asyncio, "timeout", clock.timeout),
            mock.patch.object(rehearsal, "transfer"),
            mock.patch.object(rehearsal, "WalletV1", lambda *_: UserWallet(clock)),
            mock.patch.object(rehearsal, "CATCH_UP", 100),
            mock.patch.multiple(driver, start=start, on_chain=on_chain),
        ):
            before = asyncio.all_tasks()
            old = evidence.PublicNode("p")
            watching = asyncio.create_task(driver.through(old, "p", wallets[:12]))
            await driver.way_in_without_a_relay(row, back, old, watching)
            await clock.real_sleep(0)
            self.assertEqual(asyncio.all_tasks(), before)
            # Everything goes out in time, and it ends by itself.
            if level:
                self.assertLess(max(m.at for m in old.sent), old.until)
            self.assertLessEqual(
                clock.now, max(old.until, back + 100) + rehearsal.SINGLE + 3 * rehearsal.LOOK
            )
        row.finished = True
        return row.verdict(with_red=False), row

    async def test_both_public_nodes_have_to_work_without_a_relay(self):
        cases: list[tuple[dict[str, Any], str]] = [
            ({}, "PASS"),
            ({"lost": 1}, "FAIL"),
            ({"stands": 29}, "PASS"),
            ({"stands": 31}, "FAIL"),
            ({"level": False}, "FAIL"),
        ]
        for case, wanted in cases:
            with self.subTest(case):
                verdict, row = await self.a8_public_nodes(**case)
                self.assertEqual(verdict, wanted, row.checks)

    async def test_addresses_are_looked_up_until_all_are_there_or_it_is_too_late(self):
        there, gone = {"v1": True, "v2": True}, {"v1": True, "v2": False}
        unknown = {"v1": True, "v2": None}
        # Each look takes ten seconds.
        cases: list[tuple[str, list[dict[str, Any]], float, bool | None]] = [
            ("at last", [gone, there, gone], 120, True),
            ("not once", [gone] * 30, 120, False),
            ("no look at the end", [gone, *[unknown] * 30], 120, None),
            ("there after a hole", [gone, *[unknown] * 12, there], 120, None),
            ("there too late", [*[gone] * 13, there], 120, False),
            ("only one look", [gone], 0, False),
            # Each was seen in time, but never both in one look.
            (
                "one after the other",
                [{"v1": True, "v2": False}, *[{"v1": False, "v2": True}] * 30],
                120,
                True,
            ),
        ]
        for name, answers, limit, wanted in cases:
            clock = SharedClock()
            begun = clock.now

            # Both are asked at once, and each one until it is there.
            async def look(
                names: list[str],
                clock: Clock = clock,
                answers: list[dict[str, Any]] = answers,
                looks: Counter[str] = Counter(),  # noqa: B008
            ) -> dict[str, Any]:
                answer = answers[min(looks[names[0]], len(answers) - 1)]
                looks.update(names)
                await clock.sleep(10)
                return {name: answer[name] for name in names}

            driver: Any = self.driver("a", {"v1": Node(), "v2": Node()})
            row = evidence.Row("A8", "")
            with (
                self.subTest(name),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                mock.patch.object(driver, "in_dht", look),
            ):
                await driver.check_addresses(row, "found", ["v1", "v2"], begun, limit)
                self.assertEqual([check.good for check in row.checks], [wanted])
                self.assertLessEqual(clock.now, begun + limit + rehearsal.SINGLE + 20)

    async def test_nodes_run_copies_of_the_programs(self):
        """A program that is built anew meanwhile is not run, and a copy that changes is noticed."""
        built = self.out / "engine"
        _ = built.write_text("first")
        driver = self.driver("a", {})
        space = driver.space = rehearsal.Namespaces(["v1"])
        space.keep({"engine-for-tests": built}, self.out / "programs")
        space.engines["v1"] = built
        _ = built.write_text("second")
        seen: list[str] = []

        async def spawn(_: object, __: str, *command: Any, **___: object):
            seen.extend(Path(part).read_text() for part in command[1] if "engine" in str(part))

        with (
            mock.patch.object(rehearsal.LocalProcessBackend, "spawn", spawn),
            mock.patch.object(space, "name", lambda _: "v1"),
        ):
            for _ in range(2):
                await space.spawn("node2", "ordinary", [], self.out, {})
        self.assertEqual(seen, ["first", "first"])

        row = driver.rows_by_name["A2"] = evidence.Row("A2", "")
        row.tell("x", "y")
        row.finished = driver.with_red = True
        for changed, wanted in ((False, "PASS"), (True, "NOT DECIDED")):
            if changed:
                _ = (self.out / "programs/engine-for-tests").write_text("third")
            with self.subTest(changed=changed):
                self.assertIs(driver.report(None), not changed)
                result = json.loads((self.out / "result.json").read_text())
                self.assertEqual((result["result"], result["programs_kept"]), (wanted, not changed))
                self.assertEqual(result["campaign"], "7")
                was = hashlib.sha256(b"first").hexdigest()
                self.assertEqual(result["programs"], {"engine-for-tests": was})

    async def test_the_groups_have_every_row(self):
        whole: set[str] = set()
        for kind in ("a", "b", "c", "d", "e"):
            driver = self.driver(kind, {})
            whole |= {name for _, rows in driver.whole_plan() for name in rows}
        # The networks of run D have what these need, and one of them has the red control.
        whole = whole - {"C1", "C2", "C3"} | {"C5"}
        parts: set[str] = set()
        for name, group in (evidence.GROUPS | evidence.ALONE).items():
            if group.kind == "r":
                # These have a driver of their own, see test_isolation_rollout.py.
                continue
            with self.subTest(group=name):
                driver = self.driver(group.kind, {})
                driver.group = group
                plan = driver.plan()
                self.assertEqual([row for _, rows in plan for row in rows], list(group.rows))
                signs = any(stage == driver.b10_first_signatures for stage, _ in plan)
                self.assertIs(signs, "B10" in group.rows)
                if name in evidence.GROUPS and evidence.suite_of(name) != "more":
                    parts |= set(group.rows)
        self.assertEqual(parts, whole | {"A0"})
        more = {row for group in evidence.SUITES["more"].values() for row in group.rows}
        self.assertEqual(more & parts, {"A0", "A1"})

    async def test_an_order_to_the_registry_goes_out_before_the_next_election_opens(self):
        """While an election is open the command refuses, as nobody has staked in it yet. B8 begins
        with such an order, right after B7. B7 begins with one, and before that B6 waits until the new
        member is isolated, which may take 90 s more than the wait of the node."""
        groups = [group for group in evidence.GROUPS.values() if "B8" in group.rows]
        self.assertEqual([group.rows[-2:] for group in groups], [("B7", "B8")])
        times = [(group.elections, group.waits) for group in groups]
        for elections, waits in [*times, (rehearsal.ELECTIONS["b"], evidence.USUAL)]:
            opens = elections.later - elections.opens
            self.assertGreaterEqual(opens - rehearsal.AFTER_THE_CHANGE, BEFORE_AN_ELECTION)
            self.assertGreaterEqual(opens - (waits.settle + 90), 0)

    async def test_the_program_that_begins_the_waves(self):
        """Once the campaign, and each wave once. After the last one it has nothing more to say."""
        root = self.out / "campaign"
        driver = {"commit": "a" * 40, "plan": "p"}

        def said(*args: str, of: Mapping[str, str] = driver) -> str:
            shown = io.StringIO()
            command = ["isolation_campaign.py", *args, str(root)]
            with (
                mock.patch.object(sys, "argv", command),
                mock.patch.object(campaigns, "driver_of", return_value=dict(of)),
                redirect_stdout(shown),
            ):
                campaigns.main()
            return shown.getvalue()

        with self.assertRaises(SystemExit):
            _ = said("next")
        number = said("begin").strip()
        self.assertEqual(evidence.Campaign.read(root).id, number)
        with self.assertRaises(SystemExit):
            _ = said("begin")
        with self.assertRaises(SystemExit):
            _ = said("next", of=driver | {"plan": "q"})
        for wave in ("1", "2"):
            first, *names = said("next").split()
            self.assertEqual(first, wave)
            self.assertEqual({str(evidence.GROUPS[name].wave) for name in names}, {wave})
            self.assertEqual(len(names), 5)
        self.assertEqual(said("next"), "")
        self.assertEqual(evidence.Campaign.read(root).id, number)

    async def test_what_the_engine_of_a_group_has_to_understand(self):
        for name, wanted in {
            "a-moves": {rehearsal.WAITS, rehearsal.SOURCES},
            "b-sets": {rehearsal.WAITS},
            "look-01": {rehearsal.WAITS, rehearsal.LOAD},
            "e-shard": {rehearsal.WAITS, rehearsal.LOAD, rehearsal.ANSWERS},
            # With the usual waits, so that the loaded one is the ordinary engine.
            "d1-01": {rehearsal.LOAD},
            "c-archives": {rehearsal.LOAD},
        }.items():
            self.assertEqual(set(rehearsal.SWITCHES[name]), wanted, name)

    async def test_the_load_has_to_be_what_the_validator_may_give(self):
        """Half of the line is a full load if it may give no more."""
        driver = self.driver("d", {})
        counts = {"slices asked": 10_000, "slices failed": 1, "blocks empty": 1}
        counts["blocks answered"] = 1
        for allowance, sent, wanted in (
            (64, 0.9, True),
            (64, 0.5, None),
            (29, 0.47, True),
            (29, 0.3, None),
        ):
            driver.allowance = allowance
            first, _ = driver.load_checks(sent, counts, 0, 10)
            self.assertIs(first[3], wanted, (allowance, sent))
        options = driver.allowing(29)
        self.assertEqual(options[1::2], ["96", "29", "72"])

    async def test_who_is_told_what_to_give(self):
        """The loaded validator, also if it is what the release has by itself, and nobody else."""
        heavy = "--fullnode-ratelimit-heavy"
        for kind, allowance, wanted in (
            ("d", evidence.FULL_ALLOWANCE, "64"),
            ("d", evidence.LOWERED_ALLOWANCE, "29"),
            ("a", evidence.HEAVY_ALLOWANCE, None),
        ):
            driver = self.driver(kind, dict.fromkeys(("v1", "v2"), Node()))
            driver.group, driver.waits = None, evidence.USUAL
            driver.under_load, driver.allowance = kind == "d", allowance
            driver.relays, driver.loaders, driver.clients = [], [], []
            driver.more_options, driver.verbosity, driver.test_engine = {}, {}, None
            driver.ip = lambda name: name  # pyright: ignore[reportAttributeAccessIssue]
            args = [list(driver.options(name).args) for name in ("v1", "v2")]
            given = [one[one.index(heavy) + 1] if heavy in one else None for one in args]
            self.assertEqual(given, [wanted, None], (kind, allowance))

    async def test_which_requests_have_to_be_refused(self):
        """The counts are those of two real runs of 250 s, with the usual allowance and with the lowered one."""
        driver = self.driver("d", {})
        usual = {"slices asked": 17_999, "slices failed": 6_789}
        usual |= {"blocks answered": 7_222, "blocks empty": 2_777}
        lowered = {"slices asked": 18_000, "slices failed": 10_837}
        lowered |= {"blocks answered": 10_003, "blocks empty": 0}
        for allowance, counts, wanted in (
            (64, usual, True),
            (29, lowered, True),
            # Without a refused block it was not the usual load.
            (64, usual | {"blocks empty": 0}, None),
            # The lowered one refuses slices all the same, and there were blocks among the load.
            (29, lowered | {"slices failed": 0}, None),
            (29, lowered | {"slices asked": 7_000}, None),
            (29, lowered | {"blocks answered": 0}, None),
            (29, None, None),
        ):
            driver.allowance = allowance
            _, second = driver.load_checks(0.9, counts, 0, 250)
            self.assertIs(second[3], wanted, (allowance, counts))

    async def test_a_network_of_many_has_only_its_own_pairs(self):
        """The interval is not judged here, however clear it looks, and the values go along."""
        group = evidence.Group("d", ("D0", "D1"), order=(True, False))
        for broken in (False, True):
            driver = self.driver("d", {"v1": Node()})
            driver.group, driver.waits, driver.seen = group, group.waits, []
            driver.queue, driver.pair_looks, driver.certificates = [(10, 0.05)], {}, {}
            row = driver.rows_by_name["D1"] = evidence.Row("D1", "")
            cast = {1: {"v1": 10.0, "v2": 10.0, "v3": 10.01, "v4": 10.02}}
            quiet = rehearsal.Seen(0, 5, 0.1, [1], [1], set(), [0.0], cast)
            loaded = rehearsal.Seen(6, 20, 0.9, [1], [1], set(), [0.0], cast)

            async def pairs(
                order: Sequence[bool],
                driver: Any = driver,
                broken: bool = broken,
                both: Any = (quiet, loaded),
            ) -> str:
                self.assertEqual(tuple(order), (True, False))
                for number in (1, 2):
                    driver.seen.append(None if broken and number == 2 else both)
                    look = evidence.Look(evidence.Period(votes=[0.1]), [0], 0.9)
                    driver.pair_looks[number] = [look, look]
                driver.certificates = {name: {1: ["v1"]} for name in rehearsal.OTHER_THREE}
                return "pair 2 was not measured" if broken else ""

            driver.d_pairs = pairs
            nothing = mock.Mock(return_value=evidence.Returns([], True))
            begins = mock.AsyncMock(return_value=time.time())
            with mock.patch.multiple(
                driver,
                meanwhile=mock.Mock(),
                leavers=nothing,
                wave_begins=begins,
                room_for=lambda *_: True,
            ):
                await driver.d_signatures()
            row.finished = True
            self.assertEqual(row.part_verdict(), "NOT DECIDED" if broken else "PASS")
            joined = json.loads(json.dumps(driver.pairs_to_join()))
            self.assertEqual([pair is None for pair in joined], [False, broken])
            self.assertEqual(evidence.Look.read(joined[0][1]["look"]).period.votes, [0.1])
            self.assertEqual(joined[0][0]["tally"]["counted"], 3)
            told = next(c.measured for c in row.checks if c.what == "where they wait with load")
            self.assertIn("cast: 1.0000, and with the wait in the line: 0.0000", told)

    async def test_the_slowest_item_of_an_overloaded_member(self):
        """v4 asked just before it stood. That it stood is no fault of the member, but what it
        waited while it ran is."""
        block = "(-1,8000000000000000,5):AA:BB"
        for asked, applied, wanted in (
            (99.9, 131.0, True),
            (99.9, 161.0, False),
            (75.0, 140, False),
        ):
            watch = evidence.Watch()
            watch.is_back(0)
            watch.leaves(100)
            watch.is_back(130)
            node = Node()
            cast(Any, node).watch = watch
            driver = self.driver("e", {"v4": node})
            driver.in_force = 1
            row = driver.rows_by_name["E2"] = evidence.Row("E2", "")
            answers = [
                evidence.Answer("v1", at, at + 0.1, 7, block, False, "", "", outcome)
                for at, outcome in ((asked, "refused"), (applied - 1, "served"))
            ]
            came = [evidence.Download(block, "internal", applied - 0.5, applied)]
            space = mock.Mock(sent_bytes=mock.Mock(return_value=0))
            with mock.patch.multiple(
                driver,
                meanwhile=mock.Mock(),
                nothing_outside=mock.Mock(),
                order_answers=mock.AsyncMock(),
                begin_load=mock.Mock(),
                end_load=mock.Mock(),
                until=mock.AsyncMock(),
                miss_and_catch_up=mock.AsyncMock(side_effect=[answers, [], []]),
                load_checks=mock.Mock(return_value=[]),
                asked=mock.Mock(),
                downloads_of=mock.Mock(return_value=came),
                leavers=mock.Mock(return_value=evidence.Returns([], True)),
                sent=mock.AsyncMock(return_value={"v4": 0}),
                space=space,
            ):
                await driver.e2_overloaded()
            slowest = next(c for c in row.checks if c.what.startswith("the slowest of them"))
            self.assertIs(slowest.good, wanted, slowest)

    async def test_who_is_behind_is_seen_in_every_run_with_load(self):
        for kind, wanted in (("c", True), ("d", True), ("a", False)):
            driver = self.driver(kind, {"v1": Node()})
            driver.machines["v1"].running = True
            driver.looks = []
            driver.read_progress = mock.AsyncMock(return_value=evidence.Progress(7.0, 12, 11))
            watching = asyncio.create_task(driver.watch_progress("v1"))
            await asyncio.sleep(0.05)
            _ = watching.cancel()
            _ = await asyncio.gather(watching, return_exceptions=True)
            self.assertEqual(driver.looks, [(7.0, "v1", 11)] if wanted else [], kind)

    async def test_a_whole_run_judges_its_own_pairs(self):
        """By the limits of the many networks, and not by its signatures."""
        cast = {1: {"v1": 10.0, "v2": 10.0, "v3": 10.01, "v4": 10.02}}
        seen = rehearsal.Seen(0, 5, 0.1, [1], [1], set(), [0.0], cast)
        for slow in (1.0, 1.3):
            driver = self.driver("d", {"v1": Node()})
            driver.group, driver.seen, driver.queue = None, [], [(10, 0.05)]
            driver.pair_looks, driver.certificates = {}, {}
            row = driver.rows_by_name["D1"] = evidence.Row("D1", "")

            async def pairs(order: Sequence[bool], driver: Any = driver, slow: float = slow) -> str:
                self.assertEqual(len(order), evidence.PAIRS_OF_RUN)
                gaps = {-1: [0.4], 0: [0.4]}
                longest: dict[int, float | None] = {-1: 1.0, 0: 1.0}
                for number in range(1, len(order) + 1):
                    driver.seen.append((seen, seen))
                    driver.pair_looks[number] = [
                        evidence.Look(
                            evidence.Period([0.1], 100, 1, gaps, longest, [0.1 * times]), [0], 0.9
                        )
                        for times in (1.0, slow)
                    ]
                # Not one certificate has the signature of v1.
                driver.certificates = {name: {1: ["v2"]} for name in rehearsal.OTHER_THREE}
                return ""

            driver.d_pairs = pairs
            nothing = mock.Mock(return_value=evidence.Returns([], True))
            room = mock.Mock(return_value=True)
            with mock.patch.multiple(driver, meanwhile=mock.Mock(), leavers=nothing, room_for=room):
                await driver.d_signatures()
            row.finished = True
            bad = [check.what for check in row.checks if check.good is False]
            whole = "the whole network, from a candidate to the final certificate, p95"
            self.assertEqual(bad, [] if slow == 1.0 else [whole])
            self.assertEqual(row.part_verdict(), "FAIL" if bad else "PASS")

    @staticmethod
    @contextmanager
    def patched_time(clock: Clock) -> Generator[None]:
        with (
            mock.patch.object(rehearsal, "time", clock),
            mock.patch.object(asyncio, "sleep", clock.sleep),
        ):
            yield

    async def test_the_networks_of_a_wave_begin_together(self):
        names, clock = evidence.wave_of("look-01"), SharedClock()
        for late, wanted in ((100, True), (rehearsal.WAIT_FOR_THE_WAVE + 100, False)):
            with tempfile.TemporaryDirectory() as directory, self.patched_time(clock):
                drivers = [self.driver("d", {}) for _ in names]

                async def begins(i: int, late: int = late, drivers: Any = drivers) -> float:
                    await clock.sleep(late if i == 3 else 1.3 * i)
                    return await drivers[i].wave_begins()

                for driver, name in zip(drivers, names, strict=True):
                    driver.name, driver.out = name, Path(directory) / name
                    driver.out.mkdir()
                started = clock.time()
                found = await asyncio.gather(*map(begins, range(4)), return_exceptions=True)
                if wanted:
                    self.assertEqual(set(found), {started + late + rehearsal.ALL_KNOW})
                else:
                    self.assertIsInstance(found[0], evidence.NoEvidence)
                    self.assertIn(names[3], str(found[0]))

    async def test_a_period_that_would_begin_late_is_not_measured(self):
        """What a pair has shown takes too long to read, or the load was changed too late."""
        for reading, changed_late, wanted in ((100, 0, ""), (130, 0, "pair 2"), (0, 10, "pair 1")):
            clock, driver = Clock(), self.driver("d", {})
            began = driver.wave_began = clock.time()
            driver.load_changed, driver.loading, begun = 0.0, False, []

            def switch(
                on: bool, driver: Any = driver, clock: Any = clock, late: int = changed_late
            ):
                if on != driver.loading:
                    driver.loading, driver.load_changed = on, clock.time() + late * on

            async def measure(
                seconds: float, begun: list[float] = begun, clock: Any = clock
            ) -> tuple[float, float, int]:
                begun.append(clock.time())
                await clock.sleep(seconds)
                return begun[-1], clock.time(), 0

            async def seen(*_: object, clock: Any = clock, reading: int = reading) -> str:
                await clock.sleep(reading - 30)
                return ""

            with (
                self.patched_time(clock),
                mock.patch.multiple(
                    driver,
                    switch_load=switch,
                    measure=measure,
                    d_seen=seen,
                    room_for=lambda *_: True,
                ),
            ):
                why = await driver.d_pairs((True, False))
            self.assertIn(wanted, why)
            self.assertEqual(bool(why), bool(wanted))
            if not wanted:
                planned = [evidence.period_begins(p, s) for p in (0, 1) for s in (False, True)]
                self.assertEqual([at - began for at in begun], planned)

    async def control(self, **more: Any) -> tuple[evidence.Row, evidence.Row, list[str]]:
        """Row C5 with made-up periods: that of the control has these times to the final
        certificate, and what else is given differs from a good one."""
        given: dict[str, Any] = {"finals": 0.3, "asked": 72, "sent": 0.8, "delays": (0.17, 0.17)}
        given |= more
        driver = self.driver("c", {"v1": Node()})
        driver.group, driver.with_red = evidence.GROUPS["c-delayed"], True
        driver.rows_by_name = {"C0": evidence.Row("C0", ""), "C5": evidence.Row("C5", "")}
        done: list[str] = []
        delays = iter(given["delays"])

        def look(finals: float, sent: float, longest: float) -> evidence.Look:
            gaps = {-1: [0.4] * 20, 0: [0.4] * 20}
            both: dict[int, float | None] = {-1: longest, 0: longest}
            period = evidence.Period([0.1] * 20, 100, 0, gaps, both, [finals] * 20)
            return evidence.Look(period, [0, 0], sent)

        async def measure(seconds: float) -> tuple[float, float, int]:
            self.assertEqual(seconds, evidence.SIGNATURE_PERIOD)
            done.append("measured")
            return 0.0, 10.0, 0

        looks = [
            look(0.14, 0.01, 1.2),
            look(given["finals"], given["sent"], more.get("longest", 1.2)),
        ]
        if rest := more.get("rest"):
            looks[1].rest = look(rest, 0.8, 1.2)
        space = mock.Mock(
            change_delay=lambda name, delay: done.append(f"{name} {delay[3]}"),
            delay_of=lambda _: next(delays),
        )
        with mock.patch.multiple(
            driver,
            until=mock.AsyncMock(),
            measure=measure,
            look=mock.AsyncMock(side_effect=looks),
            asked=mock.Mock(return_value=given["asked"] and {"slices asked": 10 * given["asked"]}),
            begin_load=lambda: done.append("load"),
            end_load=lambda: done.append("no load"),
            space=space,
        ):
            await driver.c5_delayed()
        return driver.for_others["C1"], driver.rows_by_name["C5"], done

    async def test_the_control_of_the_load(self):
        """It counts only if the limit breaks that was named before, and if both the delay and the
        load were there."""
        for more, wanted in (
            ({}, True),
            ({"finals": 0.15}, False),
            # Another limit breaks, as through the disk of the host.
            ({"finals": 0.15, "longest": 6.8}, False),
            ({"asked": 60}, None),
            ({"asked": None}, None),
            ({"sent": 0.3}, None),
            ({"delays": (0.02, 0.17)}, None),
            ({"delays": (0.17, 0.02)}, None),
            # It broke only through a time in which the disk stood, or only without that time.
            ({"rest": 0.15}, None),
            ({"finals": 0.15, "rest": 0.3}, None),
            ({"rest": 0.31}, True),
        ):
            with self.subTest(more):
                control, row, done = await self.control(**more)
                (check,) = control.checks
                self.assertIs(check.good, wanted, check)
                self.assertTrue(check.red)
                self.assertIn(evidence.WHOLE_NETWORK, check.what)
                self.assertTrue(all(c.good for c in row.checks))
                # The delay is there before the settling, and it goes away again.
                order = ["measured", "load", "v1 170ms", "measured", "no load", "v1 20ms"]
                self.assertEqual(done, order)

    async def test_what_the_control_harms_in_a_whole_run(self):
        driver = self.driver("c", {"v1": Node()})
        driver.with_red, driver.quiet_look = True, evidence.Look(evidence.Period(), None, 0)
        names = ("C0", "C1", "C2", "C3", "C4")
        driver.rows_by_name = {name: evidence.Row(name, "") for name in names}
        self.assertIn(driver.c_harmed, [stage for stage, _ in driver.whole_plan()])
        with mock.patch.object(driver, "harmed", mock.AsyncMock(return_value=None)):
            await driver.c_harmed()
        found = {name for name, row in driver.rows_by_name.items() if row.checks}
        self.assertEqual(found, {"C1", "C2", "C3"})
        self.assertEqual(driver.rows_by_name["C1"].checks[0].good, None)

    async def test_the_delay_on_the_line(self):
        """What is ordered is what is asked for in the answer of the kernel, with the same rate."""
        space, asked = rehearsal.Namespaces(["v1"]), list[str]()
        answer = json.dumps([{"kind": "netem", "options": {"delay": {"delay": 0.17}}}])

        def sh(*command: object, **_: object) -> str:
            asked.append(" ".join(map(str, command)))
            return answer

        with mock.patch.object(rehearsal, "sh", sh):
            space.change_delay("v1", rehearsal.HARMED)
            self.assertEqual(space.delay_of("v1"), 0.17)
        self.assertTrue(asked[0].endswith("netem limit 40000 delay 170ms rate 1gbit"), asked[0])
        self.assertIn("--net=/run/netns/v1 ", asked[1])

    async def test_the_disk_is_watched_all_the_time(self):
        """Also while the event loop is held up, and each flush is written down."""
        driver = self.driver("c", {})
        driver.disk = evidence.HostDisk()
        slow = iter([0.0, 0.4])
        with (self.out / "disk.log").open("w", buffering=1) as log:
            driver.disk_log = log
            with mock.patch.object(os, "fsync", lambda _: time.sleep(next(slow, 0.0))):
                began = time.time()
                watching = asyncio.create_task(driver.watch_the_disk())
                await asyncio.sleep(0)
                time.sleep(1.8)
                _ = watching.cancel()
                _ = await asyncio.gather(watching, return_exceptions=True)
                ended = time.time()
            stood = driver.disk.stood(began, ended)
            self.assertEqual(len(stood), 1)
            self.assertAlmostEqual(stood[0][1] - stood[0][0], 0.4, delta=0.1)
            count = len(driver.disk.flushes)
            self.assertGreaterEqual(count, 3)
            time.sleep(0.7)
            self.assertLessEqual(len(driver.disk.flushes), count + 1)
        self.assertEqual(len((self.out / "disk.log").read_text().splitlines()), count)

    async def test_the_disk_in_the_result_of_a_row(self):
        for kind, flushes, wanted in (
            ("c", [(at / 2, 0.01) for at in range(20)], True),
            ("d", [(at / 2, 0.01) for at in range(20) if not 5 < at < 12], None),
            ("a", [], "nothing"),
        ):
            driver = self.driver(kind, {"v1": Node()})
            driver.disk = evidence.HostDisk()
            for flush in flushes:
                driver.disk.add(*flush)
            driver.disk.add(9.0, 0.5)
            row = driver.rows_by_name["C0"] = evidence.Row("C0", "")
            machine = cast(Any, driver.machines["v1"])
            machine.unread, machine.watch = [], mock.Mock(longest_gap=lambda *_: 0.0)
            driver.judge_the_watch(["C0"], 0, 10)
            found = {check.what[:30]: check for check in row.checks[1:]}
            if wanted == "nothing":
                self.assertEqual(found, {})
                continue
            looked, stood = found.values()
            self.assertIs(looked.good, wanted)
            self.assertEqual(stood.measured, "00:00:09 for 0.5 s")

    async def test_a_look_without_the_times_of_the_host(self):
        driver = self.driver("d", {"v1": Node()})
        driver.genesis_seats = ["v1"]
        machine = cast(Any, driver.machines["v1"])
        machine.sessions, machine.read_logs = mock.Mock(complete=True), mock.Mock()
        asked: list[tuple[Any, ...]] = []

        def period(*args: Any) -> evidence.Period:
            asked.append(args)
            return evidence.Period(votes=[float(len(asked))])

        driver.consensus = mock.Mock(unread=0, holds=lambda _: True, period=period)
        driver.looks, driver.disk = [], evidence.HostDisk()
        driver.disk.add(14, 1)
        with mock.patch.object(driver, "until", mock.AsyncMock()):
            quiet = await driver.look(0, 10, 1000)
            self.assertIsNone(quiet.rest)
            loaded = await driver.look(10, 20, 1000)
        self.assertEqual((loaded.start, loaded.end, loaded.stood), (10, 20, [(14, 15)]))
        assert loaded.rest is not None
        self.assertEqual((loaded.period.votes, loaded.rest.period.votes), ([2.0], [3.0]))
        self.assertEqual([a[-2:] for a in asked[1:]], [([(14, 15)], False), ([(14, 15)], True)])
        self.assertIsNone(loaded.rest.rest)

    async def test_archives_that_come_only_in_the_time_of_the_host(self):
        """They are no failure and no success."""
        for after, stood, wanted in (
            (100, 30, True),
            (615, 30, None),
            (700, 30, False),
            (615, 0, False),
        ):
            clock, driver = Clock(), self.driver("c", {})
            driver.full, driver.disk = [100], evidence.HostDisk()
            row = driver.rows_by_name["C4"] = evidence.Row("C4", "")
            began = clock.time()
            if stood:
                driver.disk.add(began + 200, stood)

            async def wait(
                seconds: float, began: float = began, after: float = after, clock: Any = clock
            ):
                await clock.sleep(seconds)
                if clock.time() >= began + 60 + after:
                    for path in ("masterchain.150", "shard.150"):
                        (self.out / "archives" / path).touch()

            space = mock.Mock(sent_bytes=mock.Mock(return_value=0))
            with (
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", wait),
                mock.patch.object(rehearsal, "archive_problems", return_value=[]),
                mock.patch.object(rehearsal, "block_ids", return_value=[0] * rehearsal.ARCHIVE),
                mock.patch.object(Path, "read_bytes", return_value=b""),
                mock.patch.multiple(
                    driver,
                    begin_load=mock.Mock(),
                    end_load=mock.Mock(),
                    order=mock.Mock(),
                    space=space,
                    archive_of=mock.Mock(return_value=Path("x")),
                ),
            ):
                await driver.c4_archives()
            with self.subTest((after, stood)):
                self.assertIs(row.checks[0].good, wanted, row.checks[0])
            for path in (self.out / "archives").iterdir():
                path.unlink()
            (self.out / "archives").rmdir()

    async def test_a_control_in_another_row_is_there(self):
        """The driver names a row and how its checks begin. The stage of that row has to write one
        that begins so, or the control could never be decided."""
        stages = {
            name: stage
            for kind in ("a", "b", "e")
            for stage, rows in self.driver(kind, {}).whole_plan()
            for name in rows
        }
        source = Path(rehearsal.__file__).read_text()
        called = [
            node
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "red_in"
        ]
        found: list[str] = []
        for call in called:
            _, row, begins = (ast.literal_eval(argument) for argument in call.args)
            stage = ast.parse(textwrap.dedent(inspect.getsource(stages[row])))
            written = [
                str(ast.literal_eval(node.args[0]))
                for node in ast.walk(stage)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "check"
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ]
            with self.subTest(row=row, begins=begins):
                self.assertTrue(any(what.startswith(begins) for what in written), written)
            found.append(row)
        self.assertEqual(sorted(found), ["A14", "A7", "B6", "E1"])

    async def test_a_node_that_waits_otherwise(self):
        """The line of each start has to be there, and the last one has to have the waits."""

        async def once(_: str, look: Callable[[], Awaitable[bool | None]], __: float):
            self.assertTrue(await look())

        short = str(evidence.SHORT)
        self.assertEqual(short, "before_end=60 hold=300 record=300 settle=60")
        for told, starts, wanted in (
            ([short], 1, None),
            ([str(evidence.USUAL), short], 2, None),
            ([str(evidence.USUAL)], 1, Stopped),
            ([short, str(evidence.USUAL)], 2, Stopped),
            ([short], 2, AssertionError),
        ):
            line = "[2] [2026-12-30 07:00:00.000000000] Waits of this test build, in seconds: "
            found = [rehearsal.Machine.WAITS.search((line + t + "\x1b[0m").encode()) for t in told]
            node: Any = Node()
            node.waits = [match[1].decode() if match else "" for match in found]
            node.starts, node.read_logs = starts, lambda: None
            driver = self.driver("a", {"v1": node})
            driver.waits = evidence.SHORT
            with (
                self.subTest(told=told, starts=starts),
                mock.patch.object(rehearsal, "eventually", once),
                self.assertRaises(wanted) if wanted else nullcontext(),
            ):
                await driver.check_waits("v1")

    async def test_the_rest_of_the_long_wait(self):
        """From the return on. If no more than the usual wait is left of it, it does not show."""
        for ago, left, wanted in (
            (20, "281 s", True),
            (20, "60 s", False),
            (20, None, False),
            (250, "60 s", None),
        ):
            clock = Clock()
            driver = self.driver("a", {"v1": Node()})
            driver.waits = evidence.SHORT
            unmet = [mock.Mock(condition="waiting", detail=left)] if left else []
            says = mock.AsyncMock(return_value=mock.Mock(unmet=unmet))
            row = evidence.Row("A9", "")
            with (
                self.subTest(ago=ago, left=left),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(driver, "isolation", says),
            ):
                await driver.check_hold(row, {"v1": (clock.now - ago, "in-step")})
            self.assertIs(row.checks[0].good, wanted)

    async def test_the_control_of_catching_up(self):
        """v1 is stopped when the chain has block 200, and is up again but reaches nobody. What it
        has at the two looks, and at which moments the driver looks."""

        class Enough(Exception):
            pass

        for name, low, high, wanted in (
            ("the last one from its own database", 200, 200, True),
            ("one told late", 201, 201, True),
            ("one that came later", 210, 210, False),
            ("it goes on", 199, 200, False),
        ):
            clock = Clock()
            driver: Any = self.driver("b", {"v1": Node(), "v2": Node()})
            driver.with_red = True
            stopped, looks, started = clock.now, iter((low, high)), [0.0]
            # A block a second, the last one before its stop told a second after it.
            for at in range(-20, 1200):
                driver.chain.seen(stopped + at + 0.5, 200 + at, str(at).encode(), 200 + at)
            times: list[float] = []

            def progress(times: Any = times, looks: Any = looks, clock: Any = clock):
                times.append(clock.now)
                return evidence.Progress(clock.now, *[next(looks)] * 2)

            async def start(_: str, started: Any = started, clock: Any = clock) -> float:
                started[0] = clock.now
                return clock.now

            async def until(at: float, clock: Any = clock):
                clock.now = max(clock.now, at)

            driver.machines["v1"].fresh_progress = progress
            row = evidence.Row("B4", "")
            with (
                self.subTest(name),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(rehearsal, "block_all_but") as block,
                mock.patch.multiple(
                    driver,
                    others=lambda _: ["v2"],
                    meanwhile=mock.Mock(),
                    halt=mock.AsyncMock(return_value=stopped),
                    start=start,
                    until=until,
                    check_missed=mock.Mock(side_effect=Enough),
                ),
                self.assertRaises(Enough),
            ):
                await driver.catch_up(row, "v1", None)
            block.assert_called_once_with("v1", ())
            self.assertIs(row.checks[0].good, wanted, row.checks)
            self.assertTrue(row.checks[0].red)
            self.assertEqual([at - started[0] for at in times], [60, 150])
            self.assertEqual(started[0] - stopped, 750)

    async def test_how_far_behind_a_validator_is(self):
        """The chain has block 100 since 300 s ago, and one more every ten seconds."""
        for own, wanted in ((100, True), (124, False), (None, None)):
            clock = Clock()
            driver = self.driver("b", {})
            chain = driver.chain
            chain.tops[-1] = list(range(100, 131))
            chain.grew[-1] = [clock.now - 300 + 10 * i for i in range(31)]
            chain.best[-1] = 130
            row = evidence.Row("B4", "")
            with self.subTest(own=own), mock.patch.object(rehearsal, "time", clock):
                progress = evidence.Progress(clock.now, own, own) if own else None
                driver.check_missed(row, progress)
            self.assertIs(row.checks[0].good, wanted, row.checks)
            if own == 100:
                self.assertIn("290.0 s, 30 masterchain blocks", row.checks[0].measured)

    async def test_that_nobody_came_back_says_only_a_whole_log(self):
        for whole, wanted in ((True, False), (False, None)):
            clock = Clock()
            begun = clock.now
            back = (begun + 55, "relay: none")
            nodes = {"v1": Node(back=back), "v2": Node(log_complete=whole)}
            driver = self.driver("a", nodes)
            row = evidence.Row("A8", "")
            with (
                self.subTest(whole),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
            ):
                backs = await driver.returns_in_time(
                    *(row, ["v1", "v2"], begun, lambda: 120, "{}, back", lambda: begun),
                    *(50, 63, lambda reason: reason.startswith("relay"), "relay"),
                )
                self.assertIs(driver.returned_all(backs), wanted)
            self.assertEqual([check.good for check in row.checks], [True, wanted, wanted])

    async def test_a_stage_goes_on_only_if_all_are_isolated_at_the_same_moment(self):
        """What the validators say each second, for so many seconds: isolated, public, or nothing.
        The limit is 100 s, and the logs have the lines."""
        nothing = " "
        for v1, v2, whole, wanted in (
            ("i" * 200, "p" * 50 + "i" * 150, True, None),
            ("i" * 200, "p" * 200, True, Stopped),
            ("i" * 200, "p" * 99, True, NoEvidence),
            ("i" * 200, nothing, True, NoEvidence),
            # An old answer is none: the first one is silent when the other one is isolated.
            ("i" * 30, "p" * 50 + "i" * 150, True, NoEvidence),
            ("i", "p" * 50 + "i" * 150, True, NoEvidence),
            ("i" * 30 + nothing * 30 + "i" * 140, "p" * 50 + "i" * 150, True, None),
            # By turns, and then one or both say nothing any more.
            ("ip" * 50, "pi" * 50, True, NoEvidence),
            ("ip" * 60, "pi" * 60, True, Stopped),
            # Both are, but too late.
            ("i" * 200, "p" * 99 + nothing * 5 + "i" * 96, True, NoEvidence),
        ):
            clock = Clock()
            begun = clock.now

            class Answers(Node):
                limited: Any = lambda self, since: since + 2
                state: Any = rehearsal.Machine.state

                def __init__(self, says: str, clock: Clock = clock):
                    super().__init__(begun + 1, log_complete=whole)
                    self.says: str = says
                    self.clock: Clock = clock

                @property
                def states(self) -> Any:
                    names = {"i": ("isolated", "limited"), "p": ("public", "open")}
                    past = int(self.clock.now - begun) + 1
                    return [
                        (begun + at, *names[said], frozenset[str]())
                        for at, said in enumerate(self.says[:past])
                        if said in names
                    ]

            nodes: Any = {"v1": Answers(v1), "v2": Answers(v2)}
            driver = self.driver("a", nodes)
            row = evidence.Row("A8", "")
            raised: list[type[Exception]] = []
            with (
                self.subTest(v1=v1, v2=v2),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
            ):
                try:
                    times = await driver.isolated(row, ["v1", "v2"], begun, 100)
                    # When each got there is what its log says.
                    self.assertEqual(times, dict.fromkeys(nodes, (begun + 1, begun + 2)))
                except Stopped as error:
                    raised.append(type(error))
                self.assertEqual(raised, [wanted] if wanted else [])
                good = {None: True, Stopped: False, NoEvidence: None}[wanted]
                self.assertEqual([check.good for check in row.checks], [good])

    async def test_an_isolation_without_its_lines_in_the_log(self):
        """It says that it is isolated all the time."""
        for whole, wanted in ((True, Stopped), (False, NoEvidence)):
            clock = Clock()

            class Silent(Node):
                limited: Any = lambda self, _: None
                state: Any = rehearsal.Machine.state
                clock: Any = None

                @property
                def states(self) -> Any:
                    return [(self.clock.now, "isolated", "limited", frozenset[str]())]

            node = Silent(log_complete=whole)
            node.clock = clock
            driver = self.driver("a", {"v1": node})
            with (
                self.subTest(whole),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                self.assertRaises(Stopped) as caught,
            ):
                _ = await driver.isolated(evidence.Row("A8", ""), ["v1"], clock.now, 100)
            self.assertIs(type(caught.exception), wanted)

    async def test_a_wait_that_is_broken_off_keeps_what_was_seen_of_each(self):
        """v1 has answered, and the disk is full while v2 is still asked."""
        for past, answer, wanted in (
            (61, False, "FAIL"),
            (59, False, "NOT DECIDED"),
            (61, True, "NOT DECIDED"),
        ):
            since = time.time() - past
            driver = self.driver("a", {"v1": Node(), "v2": Node()})
            row = driver.rows_by_name["A13"] = evidence.Row("A13", "")

            async def look(name: str, answer: bool = answer) -> bool:
                if name == "v2":
                    await asyncio.sleep(60)
                return answer

            stage = cast(
                Awaitable[None], driver.wait_for(row, "the list", ["v1", "v2"], look, since, 60)
            )
            with self.subTest(past=past, answer=answer):
                self.assertEqual(await self.end(driver, "A13", stage, 0.2), wanted)

    async def test_a_block_that_is_overdue_when_the_run_is_stopped(self):
        for past, whole, wanted in (
            (61, True, "FAIL"),
            (59, True, "NOT DECIDED"),
            (61, False, "NOT DECIDED"),
        ):
            node: Any = Node()
            node.collated, node.read_logs = [], lambda: None
            node.sessions = mock.Mock(complete=whole)
            driver = self.driver("b", {"v2": node})
            since = time.time() - past
            row = driver.rows_by_name["B1"] = evidence.Row("B1", "")
            stage = cast(Awaitable[None], driver.first_block(row, "block", "v2", since, 60, 180))
            with self.subTest(past=past, whole=whole):
                self.assertEqual(await self.end(driver, "B1", stage, 0.2), wanted)

    async def test_a_block_of_which_the_chain_could_not_be_asked(self):
        """A validator made one block after 10 s. The chain has it or another one, or says
        nothing."""
        for answer, whole, in_time, none in (
            (b"mine", True, True, False),
            (b"other", True, False, True),
            (None, True, None, None),
            (b"other", False, None, None),
        ):
            clock = Clock()
            begun = clock.now
            node: Any = Node()
            node.collated = [(begun + 10, -1, 0, 5, b"mine")]
            node.read_logs = lambda: None
            node.sessions = mock.Mock(complete=whole)
            ask = mock.AsyncMock(return_value=mock.Mock(root_hash=answer))
            if answer is None:
                ask.side_effect = ConnectionError
            client = mock.Mock(lookup_block=ask)
            node.node = mock.Mock(toslib_client=mock.AsyncMock(return_value=client))
            driver: Any = self.driver("a", {"v1": node})
            driver.chain.best[-1] = 100
            driver.reader = lambda *_: "v1"
            with (
                self.subTest(answer=answer, whole=whole),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
            ):
                made = await driver.own_block("v1", begun, 60)
                took = driver.block_after("v1", made, begun, 60)
                self.assertIs(evidence.in_time(took, 60), in_time)
                self.assertIs(driver.no_block("v1", made), none)

    async def test_the_control_without_a_relay(self):
        """What became of the messages, how many the public node did not take, and whether the
        validators are still isolated."""
        cases: list[tuple[list[float | None], int, bool, bool | None]] = [
            ([math.inf, math.inf], 0, True, True),
            ([math.inf, None], 0, True, None),
            ([math.inf, math.inf], 1, True, None),
            ([math.inf, math.inf], 0, False, False),
            ([3.0, None], 0, True, False),
            ([3.0, math.inf], 1, True, False),
        ]
        for took, refused, inside, wanted in cases:
            clock = Clock()
            back = None if inside else (clock.now + 1, "relay")
            driver: Any = self.driver("a", {"v1": Node(back=back)})
            driver.relays, driver.users, driver.refused = ["r1", "r2"], [], 0
            driver.with_red = True
            for name in ("A6", "A7", "A8"):
                driver.rows_by_name[name] = evidence.Row(name, "")

            async def halt(*_: object, clock: Clock = clock) -> float:
                return clock.now

            async def send(
                *_: object, driver: Any = driver, took: Any = took, refused: int = refused
            ) -> list[float | None]:
                driver.refused += refused
                return took

            with (
                self.subTest(took=took, refused=refused, inside=inside),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                mock.patch.multiple(driver, halt=halt, send_round=send),
                mock.patch.object(driver, "through", mock.AsyncMock()),
                mock.patch.object(driver, "returns_in_time", side_effect=evidence.NoRoom("")),
                self.assertRaises(evidence.NoRoom),
            ):
                await driver.a8_no_relay()
            self.assertEqual([c.good for c in driver.row("A6").checks], [wanted])

    async def test_a_message_that_is_not_ready_in_time_does_not_go_out(self):
        async def slow(at: float):
            # The numbers of the last messages are only known after the end.
            if at >= rehearsal.WAY_IN + rehearsal.LASTS - rehearsal.EVERY - 1:
                await asyncio.sleep(9)

        sent: list[int] = []
        for look in (None, slow):
            verdict, row = await self.a8_public_nodes(look=look)
            # That none goes out after the end is checked there.
            self.assertEqual(verdict, "PASS", row.checks)
            what = "p: messages sent from"
            shown = next(c.measured for c in row.checks if c.what.startswith(what))
            sent.append(int(shown.split()[0]))
        self.assertLess(sent[1], sent[0])

    async def test_a_message_that_is_refused_at_the_very_end_counts(self):
        async def answer(at: float):
            if at >= rehearsal.WAY_IN + rehearsal.LASTS - rehearsal.EVERY - 1:
                raise RuntimeError("LITE_SERVER_NOTREADY: node not synced")

        verdict, row = await self.a8_public_nodes(answer=answer)
        self.assertEqual(verdict, "FAIL", row.checks)

    async def test_a_public_node_that_could_not_be_asked_decides_nothing(self):
        # It has blocks all the time, and nobody sees them for 40 s.
        verdict, row = await self.a8_public_nodes(unseen=(20, 60))
        self.assertEqual(verdict, "NOT DECIDED", row.checks)
        # At the end nobody knows how high it is.
        verdict, row = await self.a8_public_nodes(unseen=(55, 1000))
        self.assertEqual(verdict, "NOT DECIDED", row.checks)

    async def test_messages_that_nobody_can_look_up_decide_nothing_and_it_ends(self):
        async def fails(at: float):
            if at >= 30:
                raise ConnectionError("no validator answers")

        async def hangs(at: float):
            if at >= 30:
                _ = await asyncio.Event().wait()

        for look in (fails, hangs):
            with self.subTest(look.__name__):
                verdict, row = await self.a8_public_nodes(look=look)
                self.assertEqual(verdict, "NOT DECIDED", row.checks)
                # A failure that is known besides stays one.
                verdict, row = await self.a8_public_nodes(look=look, stands=31)
                self.assertEqual(verdict, "FAIL", row.checks)

    async def test_a_message_without_an_answer_of_the_node_may_have_arrived(self):
        async def hangs(at: float):
            if 30 <= at < 32:
                _ = await asyncio.Event().wait()

        async def breaks(at: float):
            if 30 <= at < 32:
                raise RuntimeError("LITE_SERVER_NETWORKtimeout for adnl query query")

        async def refuses(at: float):
            if 30 <= at < 32:
                raise RuntimeError("LITE_SERVER_NOTREADY: node not synced")

        for answer, wanted in ((hangs, "PASS"), (breaks, "PASS"), (refuses, "FAIL")):
            with self.subTest(answer.__name__):
                verdict, row = await self.a8_public_nodes(answer=answer)
                self.assertEqual(verdict, wanted, row.checks)

    async def test_when_a_message_counts_as_lost(self):
        """It is on chain after a time, or never; the chain cannot be asked in a time."""
        cases: list[tuple[float, tuple[float, float], float | None]] = [
            (59, (0, 0), 59),
            (61, (0, 0), math.inf),
            (math.inf, (0, 0), math.inf),
            (math.inf, (30, 65), math.inf),
            (math.inf, (30, 1000), None),
            (10, (5, 1000), None),
            (10, (5, 40), 40),
            (10, (5, 65), None),
        ]
        for there, blind, wanted in cases:
            clock = Clock()
            begun = clock.now

            async def on_chain(
                _: object, clock: Clock = clock, there: float = there, blind: Any = blind
            ) -> int:
                past = clock.now - 1_000_000
                if blind[0] <= past < blind[1]:
                    raise ConnectionError("no validator answers")
                return int(past >= there)

            driver: Any = self.driver("a", {"v1": Node()})
            with (
                self.subTest(there=there, blind=blind),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                mock.patch.object(driver, "on_chain", on_chain),
            ):
                self.assertEqual(await driver.arrival(None, 0, begun, 60), wanted)
                self.assertLessEqual(clock.now, begun + 60 + rehearsal.LOOK)

    async def test_a_round_does_not_count_an_answer_that_comes_too_late(self):
        for delay, wanted in ((59, 59), (61, None)):
            clock = Clock()
            driver: Any = self.driver("a", {"v1": Node()})
            driver.users = [Wallet(clock, delay=delay)]
            driver.under_load, driver.refused = False, 0
            with (
                self.subTest(delay),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(asyncio, "sleep", clock.sleep),
                mock.patch.object(rehearsal, "transfer"),
                mock.patch.object(driver, "on_chain", lambda wallet: wallet.number()),
            ):
                self.assertEqual(await driver.send_round(False), [wanted])

    async def test_messages_that_were_lost_in_an_earlier_round(self):
        cases: list[tuple[list[float | None], str]] = [
            ([1.0, 2.0], "NOT DECIDED"),
            ([1.0, None], "NOT DECIDED"),
            ([1.0, None, math.inf], "FAIL"),
        ]
        for took, wanted in cases:
            driver = self.driver("a", {"v1": Node()})
            row = driver.rows_by_name["A6"] = evidence.Row("A6", "")
            rounds = iter([took])

            async def send(_: bool, seen: list[float | None]):
                if (found := next(rounds, None)) is None:
                    await asyncio.sleep(60)
                seen += found or []

            async def counts() -> dict[str, float]:
                return {"v1": 0.0}

            with (
                self.subTest(took),
                mock.patch.multiple(driver, send_round=send, relayed_to_all=counts),
            ):
                stage = driver.check_messages(row, 4)
                self.assertEqual(await self.end(driver, "A6", stage, 0.2), wanted)

    async def test_a_message_that_was_refused_while_another_is_on_its_way(self):
        for refused, wanted in ((False, "NOT DECIDED"), (True, "FAIL")):
            driver = self.driver("a", {"v1": Node()})
            row = driver.rows_by_name["A6"] = evidence.Row("A6", "")
            wallets = [mock.Mock(send=mock.AsyncMock()) for _ in range(2)]
            if refused:
                wallets[0].send.side_effect = RuntimeError("LITE_SERVER_NOTREADY: old")
            driver.users, driver.under_load, driver.refused = cast(Any, wallets), False, 0
            with (
                self.subTest(refused),
                mock.patch.object(rehearsal, "transfer"),
                mock.patch.multiple(
                    driver,
                    on_chain=mock.AsyncMock(return_value=0),
                    relayed_to_all=mock.AsyncMock(return_value={"v1": 0.0}),
                ),
            ):
                stage = driver.check_messages(row, 1)
                self.assertEqual(await self.end(driver, "A6", stage, 0.2), wanted)

    async def test_a_missing_line_counts_only_in_a_whole_log(self):
        allowed = time.time() - 700
        for whole, wanted in ((True, "FAIL"), (False, "NOT DECIDED")):
            driver = self.driver("b", {"v1": Node(log_complete=whole)})
            row = driver.rows_by_name["B0"] = evidence.Row("B0", "")

            async def stage(driver: Any = driver, row: evidence.Row = row):
                entry = (row, allowed, {"v1": allowed}, "{}, from auto to leaving", 595, 605, 900)
                with mock.patch.object(driver, "isolated", lambda *_: asyncio.sleep(60)):
                    _ = await driver.entered_in_time(*entry)

            with self.subTest(whole):
                self.assertEqual(await self.end(driver, "B0", stage(), 0.2), wanted)

    async def pings_only(
        self,
        chain: str,
        returns: bool = True,
        level_after: float = 4,
        changes: bool = True,
        made_up: bool = False,
        slow_orders: float = 0,
        whole: bool = True,
        function: int = evidence.BLOCK,
    ) -> tuple[evidence.Row, list[float], Clock]:
        """The stage with made-up validators, whose shard gets a new session every 250 s. One that
        stood either returns a minute after it stopped and is level 5 s later, or it is level so
        long after the pause without a return. The row, when each of the four stood, and the clock."""
        clock = Clock()
        consensus = evidence.Consensus()
        stood: list[float] = []
        names = ("v1", "v2", "v3", "v4")

        class Standing(Node):
            name: str = ""
            sessions: Any = mock.Mock(complete=whole)

            def begun(self) -> float:
                mine = [at for i, at in enumerate(stood) if names[i % 4] == self.name]
                return mine[-1] if mine else math.inf

            @override
            def returned(self, since: float) -> tuple[float, str] | None:
                at = self.begun() + 60
                there = returns and since <= at <= clock.now
                return (at, "in-step: the shard client is behind") if there else None

            def fresh_progress(self) -> evidence.Progress:
                level = self.begun() + (65 if returns else 30 + level_after)
                behind = 50 if self.begun() <= clock.now < level else 0
                return evidence.Progress(clock.now, 1000 - behind, 1000 - behind)

        nodes = {name: Standing() for name in names}
        for name, node in nodes.items():
            node.name = name
        driver = self.driver("e", nodes)
        driver.consensus, driver.let_in, driver.waits = consensus, {}, evidence.SHORT
        driver.in_force = 1

        async def nothing(*_: object, **__: object):
            await clock.sleep(0)

        async def order(*_: object):
            await clock.sleep(slow_orders)

        async def paused(name: str, seconds: float) -> tuple[float, float]:
            begun = clock.now
            stood.append(begun)
            await clock.sleep(seconds)
            number = -1 if chain == "masterchain" else 0
            session = f"s{len(stood)}"
            consensus.sessions[session].chain = number
            for i in range(10):
                slot = (session, i)
                consensus.accepted[slot] = begun + 1 + i
                consensus.accepted_by["v2" if name != "v2" else "v3"].add(slot)
                if made_up:
                    consensus.accepted_by[name].add(slot)
            at = evidence.next_change(begun, 250)
            if changes and at < clock.now:
                new = consensus.sessions[f"n{len(stood)}"]
                new.chain, new.began = 0, {"v2" if name != "v2" else "v3": at}
            return begun, clock.now

        async def answers(asker: str) -> list[evidence.Answer]:
            fault = rehearsal.FAULTS[names.index(asker)]
            block = f"({-1 if chain == 'masterchain' else 0},8000000000000000,7)"
            back = stood[-1] + 60
            # Asked again after the members' five seconds and two of the public network.
            times = (back + 1, back + 8, back + 15)
            held = 12 if fault == "late" else 0.1
            return [
                evidence.Answer("v", at, at + held, function, block, False, fault, fault, "served")
                for at in times
            ]

        def downloads(_: str) -> list[evidence.Download]:
            block = f"({-1 if chain == 'masterchain' else 0},8000000000000000,7)"
            return [evidence.Download(block, "public", clock.now, clock.now)]

        async def lifetime() -> int:
            return 250

        async def peers(*_: object) -> dict[str, str]:
            return {}

        with (
            mock.patch.multiple(
                driver,
                isolated=nothing,
                order_answers=order,
                paused=paused,
                new_answers=answers,
                downloads_of=downloads,
                shard_session_lifetime=lifetime,
                public_peers=peers,
                let_in_again=nothing,
                forget_most_memory=lambda _: 0,
                most_memory=lambda _: 0,
                running_others=lambda name: [nodes[n] for n in names if n != name],
                leavers=lambda *_: rehearsal.Returns([], True),
                by_the_log=lambda _name, at, since, _limit: at - since,
            ),
            mock.patch.object(rehearsal, "time", clock),
            mock.patch.object(rehearsal.asyncio, "sleep", clock.sleep),
        ):
            row = driver.rows_by_name["E4"] = evidence.Row("E4", "")
            await driver.e_pings_only("E4", chain)
        self.assertEqual(len(stood), 4)
        return row, stood, clock

    @staticmethod
    def of(row: evidence.Row, what: str) -> list[tuple[str, bool | None]]:
        return [(c.measured, c.good) for c in row.checks if c.what.endswith(what)]

    async def test_a_validator_stands_while_the_session_changes(self):
        row, stood, clock = await self.pings_only("shard")
        # Fifteen seconds before a change, and each before the next one.
        self.assertEqual([at % 250 for at in stood], [235] * 4)
        self.assertEqual([b - a for a, b in pairwise(stood)], [250] * 3)
        self.assertLess(clock.now - stood[-1], 200)
        self.assertEqual({c.good for c in row.checks}, {True}, row.checks)
        seen = self.of(row, "a new session in the pause")
        self.assertEqual(seen, [("15.0 s after its beginning", True)] * 4)
        # After the return the members get only five of the ten seconds for a block.
        self.assertEqual(self.of(row, "most of them at once"), [("1", True)] * 4)

    async def test_the_masterchain_waits_for_no_session(self):
        row, stood, _ = await self.pings_only("masterchain", changes=False)
        self.assertLess(stood[-1] - stood[0], 500)
        self.assertEqual({c.good for c in row.checks}, {True}, row.checks)
        self.assertEqual(self.of(row, "a new session in the pause"), [])

    async def test_a_validator_that_caught_up_through_the_consensus(self):
        row, _, _ = await self.pings_only("shard", returns=False, changes=False, made_up=True)
        self.assertEqual(self.of(row, "a new session in the pause"), [("none seen", None)] * 4)
        for shown, good in self.of(row, ": the return"):
            self.assertIsNone(good)
            self.assertRegex(
                shown, r"^none, level 4\.\d s .*: caught up through the consensus, 10 blocks$"
            )
        self.assertNotIn(False, {c.good for c in row.checks})
        # It was not waited for any longer.
        self.assertEqual(self.of(row, "until it is level, shards"), [])

    async def test_a_validator_that_caught_up_nobody_knows_how(self):
        row, _, _ = await self.pings_only("shard", returns=False)
        for shown, good in self.of(row, ": the return"):
            self.assertIsNone(good)
            self.assertIn("caught up in another way", shown)

    async def test_a_validator_that_stays_behind_and_does_not_return(self):
        row, _, _ = await self.pings_only("shard", returns=False, level_after=200)
        self.assertEqual(self.of(row, ": the return"), [("none", None)] * 4)
        self.assertEqual({good for _, good in self.of(row, "until it is level, shards")}, {False})

    async def test_a_return_whose_line_is_read_only_when_the_validator_is_level(self):
        for read_after, wanted in ((2, "back"), (5, "level")):
            clock, node = Clock(), Node()
            begun, resumed = clock.now - 30, clock.now
            line = (clock.now - 1, "in-step")

            def returned(
                _: float,
                clock: Clock = clock,
                at: float = resumed + read_after,
                line: tuple[float, str] = line,
            ) -> tuple[float, str] | None:
                return line if clock.now >= at else None

            cast(Any, node).returned = returned
            driver = self.driver("e", {"v1": node})
            cast(Any, node).fresh_progress = lambda clock=clock: evidence.Progress(
                clock.now + 0.1, 100, 100
            )
            with (
                self.subTest(read_after=read_after),
                mock.patch.object(driver, "running_others", lambda _, node=node: [node]),
                mock.patch.object(rehearsal, "time", clock),
                mock.patch.object(rehearsal.asyncio, "sleep", clock.sleep),
            ):
                back, level = await driver.return_or_level("v1", begun, resumed, 90)
                self.assertEqual(back, line if wanted == "back" else None)
                self.assertEqual(level, None if wanted == "back" else resumed + 0.1)

    async def test_a_return_without_a_new_session_in_the_pause(self):
        """The orders took so long that the validator stood too late."""
        row, _, _ = await self.pings_only("shard", slow_orders=26)
        self.assertEqual(self.of(row, "a new session in the pause"), [("none seen", None)] * 4)
        # Or the logs do not say it.
        row, _, _ = await self.pings_only("shard", changes=False, whole=False)
        wanted = [("none seen, a session log has a hole", None)] * 4
        self.assertEqual(self.of(row, "a new session in the pause"), wanted)

    async def test_an_answer_held_back_of_which_the_wait_is_unknown(self):
        row, _, _ = await self.pings_only("shard", function=7)
        last = self.of(row, "most of them at once")[-1]
        self.assertEqual(last, ("1 or more, unknown wait of functions [7]", None))
        self.assertEqual(self.of(row, "most of them at once")[0], ("1", True))
        driver, row = self.driver("e", {}), evidence.Row("E4", "")
        many = [
            evidence.Answer(
                "v", 1, 13, 7, "(0,8000000000000000,7)", False, "late", "late", "served"
            )
        ] * 3
        driver.check_cost(row, "v4", many, 0)
        self.assertIs(self.of(row, "most of them at once")[0][1], False)

    async def test_the_length_of_a_session_of_the_shard(self):
        driver = self.driver("e", {})
        for tag, flags, lifetime, wanted in (
            (0xC1, (), 250, 250),
            (0xC2, (1,), 300, 300),
            (0xC2, (1,), 0, None),
            (0xC3, (), 250, None),
            (None, (), 250, None),
        ):
            cell = begin_cell().store_uint(tag or 0, 8)
            for flag in flags:
                cell = cell.store_uint(flag, 8)
            cell = cell.store_uint(77, 32).store_uint(lifetime, 32).store_uint(5, 32).end_cell()

            async def read(_: object, index: int, cell: Any = cell, tag: int | None = tag) -> Any:
                self.assertEqual(index, 28)
                return cell if tag is not None else None

            with (
                self.subTest(tag=tag, lifetime=lifetime),
                mock.patch.object(rehearsal, "read_parameter", read),
                mock.patch.object(rehearsal.IsolationRehearsal, "client", None),
            ):
                if wanted is None:
                    with self.assertRaises(Stopped):
                        _ = await driver.shard_session_lifetime()
                else:
                    self.assertEqual(await driver.shard_session_lifetime(), wanted)

    async def test_blocks_that_came_too_late_for_one_chain(self):
        # When it was seen behind, and when level; the shards are never known.
        for behind, took, wanted in (
            (None, 1, "NOT DECIDED"),
            (30.5, 31, "FAIL"),
            (2, 31, "NOT DECIDED"),
            (30.5, None, "FAIL"),
            (2, None, "NOT DECIDED"),
        ):
            since = time.time() - 40
            looks = iter([(behind, False), (took, True)])
            seen: list[bool | None] = []

            def look(
                looks: Any = looks, since: float = since, seen: list[bool | None] = seen
            ) -> evidence.Progress:
                at, good = next(looks, (None, None))
                seen.append(None if at is None else good)
                return evidence.Progress(since + (at or 0), 100, 0)

            driver = self.driver("b", {"v4": Node()})
            row = driver.rows_by_name["B2"] = evidence.Row("B2", "")
            cast(Any, driver.machines["v4"]).fresh_progress = look
            with (
                self.subTest(behind=behind, took=took),
                mock.patch.object(driver, "running_others", lambda _: []),
                mock.patch.object(
                    rehearsal,
                    "level_with",
                    lambda *_, seen=seen: {"masterchain": seen[-1], "shards": None},
                ),
            ):
                stage = cast(Awaitable[None], driver.check_level(row, "level", "v4", since, 30))
                self.assertEqual(await self.end(driver, "B2", stage, 0.8), wanted)

    async def test_what_cannot_be_judged_any_more_is_said_and_is_no_failure(self):
        row = evidence.Row("E1", "")

        def judge(trial: evidence.Row):
            trial.check("good", 1, "1", True)
            trial.red("control", 1, False)
            raise OSError("gone")

        evidence.keep_failures(row, judge)
        self.assertEqual([check.good for check in row.checks], [None])

    NOT_IN_DB = "LITE_SERVER_NOTREADY: cannot load block (-1,8000000000000000,0) : not in db"

    def answering(self, **answers: Callable[[int], int | str]) -> rehearsal.IsolationRehearsal:
        """Each node tells its height, or refuses with a text, by how often it was asked."""

        def node(name: str, answer: Callable[[int], int | str]):
            async def ask():
                asked[name] += 1
                what = answer(asked[name])
                if isinstance(what, str):
                    raise ToslibError(toslib_api.Error(code=500, message=what))
                return mock.Mock(last=mock.Mock(seqno=what))

            client = mock.Mock(get_masterchain_info=ask)
            return mock.Mock(
                client_lock=asyncio.Lock(),
                node=mock.Mock(toslib_client=mock.AsyncMock(return_value=client)),
            )

        asked: Counter[str] = Counter()
        driver = self.driver("b", {})
        driver.machines = cast(Any, {name: node(name, a) for name, a in answers.items()})
        self.asked = asked
        return driver

    async def test_the_run_begins_when_the_last_node_answers(self):
        driver = self.answering(
            v1=lambda _: 4,
            r3=lambda n: self.NOT_IN_DB if n < 3 else 3 if n < 4 else 4,
            p=lambda n: "LITE_SERVER_NETWORKconn not ready" if n < 2 else 0 if n < 3 else 9,
        )
        await driver.until_all_answer(4, 10)
        self.assertEqual(self.asked, {"v1": 1, "r3": 4, "p": 3})

    async def test_a_node_that_never_answers_is_named(self):
        driver = self.answering(v1=lambda _: 4, r3=lambda _: self.NOT_IN_DB, p=lambda _: 0)
        with self.assertRaises(Stopped) as stop:
            await driver.until_all_answer(4, 0.5)
        told = f"without block 4 after 0.5 s: r3: {self.NOT_IN_DB}; p: at block 0"
        self.assertEqual(str(stop.exception), told)

    async def test_another_refusal_of_a_node_ends_the_run(self):
        driver = self.answering(v1=lambda _: 4, p=lambda n: "broken" if n < 2 else 4)
        with self.assertRaises(ToslibError):
            await driver.until_all_answer(4, 10)

    def test_nothing_is_read_before_all_nodes_answer(self):
        source = inspect.getsource(rehearsal.IsolationRehearsal.set_up)
        waits = source.index("await self.until_all_answer(FIRST_HEIGHT)")
        for later in ("self.watch_heights(", ".toslib_client()", "self.until_the_chain_hears()"):
            self.assertLess(waits, source.index(later))

    def commands(self, act: Callable[[rehearsal.Namespaces], None]) -> list[tuple[str, str]]:
        """What two nodes make of it: in whose namespace, and which command or line of a batch."""
        space, ran = rehearsal.Namespaces(["v1", "r1"]), list[tuple[str, str]]()

        def sh(*command: str, text: str | None = None) -> str:
            where = "the driver"
            if command[0] == "nsenter":
                where, command = command[1].rsplit("/", 1)[1], command[3:]
            lines = text.splitlines() if text else [" ".join(command[1:])]
            ran.extend((where, line) for line in lines)
            return ""

        with mock.patch.object(rehearsal, "sh", sh):
            act(space)
        return ran

    def test_all_know_each_other_from_the_start(self):
        ran = self.commands(rehearsal.Namespaces.create)
        net, zero = rehearsal.SUBNET, "02:00:00:00:00:0"
        fixed = [(w, line) for w, line in ran if line.startswith("neigh")]
        macs = {rehearsal.DRIVER: f"{zero}0", f"{net}.1": f"{zero}1", f"{net}.2": f"{zero}2"}
        own = {"the driver": rehearsal.DRIVER, "v1": f"{net}.1", "r1": f"{net}.2"}
        wanted = [
            (name, f"neigh add {ip} lladdr {mac} nud permanent dev {device}")
            for name, mine in own.items()
            for device in ("bridge" if name == "the driver" else "eth0",)
            for ip, mac in macs.items()
            if ip != mine
        ]
        self.assertEqual(sorted(fixed), sorted(wanted))
        # These addresses are the ones of the devices, and a device that comes up later forgets.
        self.assertIn(("the driver", f"link add bridge address {zero}0 type bridge"), ran)
        for name, mac in (("v1", f"{zero}1"), ("r1", f"{zero}2")):
            made = f"link add to-{name} type veth peer name eth0 address {mac} netns {name}"
            self.assertIn(("the driver", made), ran)
        ups = [i for i, (_, line) in enumerate(ran) if line.endswith(" up")]
        self.assertLess(max(ups), min(map(ran.index, fixed)))

    def test_nobody_keeps_the_address_that_a_node_has_left(self):
        ran = self.commands(lambda space: space.move("r1", "10.0.0.2", "10.0.0.9"))
        self.assertEqual(
            ran,
            [
                ("the driver", "neigh del 10.0.0.2 dev bridge"),
                ("v1", "neigh del 10.0.0.2 dev eth0"),
                ("r1", "addr add 10.0.0.9/24 dev eth0"),
                ("r1", "addr del 10.0.0.2/24 dev eth0"),
            ],
        )

    async def test_a_full_table_of_neighbours_decides_nothing(self):
        """Not even a run that has all its rows, and not one that ended for another reason."""
        for before, now, cause, wanted in (
            (7, 7, None, "PASS"),
            (7, 7, Stopped("a node ended"), "FAIL"),
            (7, 9, None, "NOT DECIDED"),
            (7, 9, Stopped("a node ended"), "NOT DECIDED"),
            (7, OSError("no answer"), None, "NOT DECIDED"),
        ):
            driver: Any = self.driver("a", {})
            row = driver.rows_by_name["A2"] = evidence.Row("A2", "")
            row.tell("x", "y")
            row.finished, driver.with_red = cause is None, True
            driver.table_fulls, driver.most_neighbours = before, 0
            table = {"entries": 600, "thresh3": 1024, "table_fulls": now}
            look = mock.Mock(side_effect=[now if isinstance(now, OSError) else table])
            with (
                self.subTest(before=before, now=now, cause=cause),
                mock.patch.object(rehearsal, "neighbour_table", look),
            ):
                _ = driver.report(driver.unless_full(cause))
                result = json.loads((self.out / "result.json").read_text())
                self.assertEqual(result["result"], wanted)
                if now == 9:
                    self.assertIn("full 2 times (600 entries now, at most 1024", result["stopped"])
                if cause:
                    self.assertIn("a node ended", result["stopped"])

    async def test_a_run_ends_when_the_table_of_neighbours_is_full(self):
        driver: Any = self.driver("a", {})
        driver.watching_since, driver.halt_limit = time.time(), 60
        driver.loads, driver.load_log = [], mock.Mock()
        driver.table_fulls, driver.most_neighbours = 7, 0
        looks = [
            {"entries": 900, "thresh3": 1024, "table_fulls": 7},
            OSError("no answer"),
            {"entries": 50, "thresh3": 1024, "table_fulls": 8},
            asyncio.CancelledError(),
        ]
        with (
            mock.patch.object(rehearsal, "neighbour_table", mock.Mock(side_effect=looks)),
            mock.patch.object(asyncio, "sleep", mock.AsyncMock()),
            self.assertRaises(asyncio.CancelledError),
        ):
            await driver.watch_the_run()
        self.assertIsInstance(driver.stopped.result(), NoEvidence)
        self.assertEqual(driver.most_neighbours, 900)

    def test_the_table_of_neighbours_is_read_before_and_after(self):
        source = inspect.getsource(rehearsal.IsolationRehearsal.rehearse)
        before = source.index('self.table_fulls = table["table_fulls"]')
        self.assertLess(before, source.index("self.space.create()"))
        self.assertTrue(source.rstrip().endswith("return self.report(self.unless_full(cause))"))

    def test_the_table_of_neighbours_can_be_read(self):
        table = rehearsal.neighbour_table()
        self.assertEqual(set(table), {"entries", "thresh3", "table_fulls"})
        self.assertGreater(table["thresh3"], 0)


if __name__ == "__main__":
    unittest.main()
