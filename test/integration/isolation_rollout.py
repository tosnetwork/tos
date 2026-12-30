#!/usr/bin/env python3
"""Rehearse how the isolation gets to a network that runs, step by step as the operators do it.

The network begins with the release before the registry. In `r-rollout` its nodes are upgraded one by
one, one of them goes back and forth, the contract is deployed, parameter 46 is voted in, all
validators and two relays are registered, and the isolation is turned on one by one and off again. In
`r-left-behind` one validator is not upgraded in time, and parameter 46 is voted in all the same.

What an operator does is done with the programs and the commands that doc/validator-registry.md
gives for it ("Rollout"), and not in a shorter way. Only the owners' wallets and the stakes are of
the driver.

It is driven like isolation_rehearsal.py, which says what the results mean, and needs `--old-build` too.
"""

import asyncio
import base64
import json
import math
import os
import re
import subprocess
import time
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any, override

import isolation_rehearsal as rehearsal
from isolation_evidence import (
    INTERVAL,
    LONGEST_GAP,
    Ask,
    Fetched,
    Progress,
    Row,
    Stopped,
    all_arrived,
    all_there,
    arrivals,
    asks_in,
    fetched_in,
    fields_of,
    in_time,
    judge_fetched,
    keep_failures,
    lost_inside,
    root_of,
)
from isolation_rehearsal import (
    ANSWERS,
    BACK_IN_STEP,
    IN_STEP,
    RPC_PORT,
    TAKEN_OVER,
    IsolationRehearsal,
    block_all_but,
    unblock,
)
from pq_mixed_election_rehearsal import CONFIG, eventually, read_parameter
from pytosiq_core import Cell
from registry_rehearsal import GLOBAL_ID, VECTORS
from tosapi import tos_api
from tostester.install import Install
from tostester.network import StartOptions

# Those that are upgraded before the set changes, in this order.
FIRST_HALF = ("v1", "v2", "v3")
SECOND_HALF = ("v4", "v5")
LAST = "v6"
# Of the first network this one goes back, and it is the first whose isolation is turned on.
FIRST = "v1"
# The public node that is not the driver's.
READER = "p2"
# What the contract is given. Under 50 TOS nobody should vote for it.
BALANCE = 60
# Of six validators with equal weight these are more than three quarters.
VOTERS = 5
# A round has to be over before the set changes, so none begins later than this before it.
ROUND = 90
# And none begins earlier than this after a change of the set. A node may still sign for the old set
# when the chain already has the new one, and the contract refuses such a vote.
SETTLED = 30
# How long a voter repeats the check if its node does not have the proposal yet. Taken from ROUND.
REPEATS = 20
# Longer than one command of the registry takes.
BEFORE_AN_ELECTION = 30
# The options that the old release does not know. They have to go before a node goes back.
NEW_OPTIONS = ("--validator-isolation", "--registry-allow-private")
# How long after the last block a halted chain is watched, for the control.
STANDS = 4 * INTERVAL
# How long a node is away to see that it gets what it missed by asking for it. The network makes more
# than ten blocks in that time. It then has as long as after any restart to be in step.
AWAY = 30
# How long the network of the forgotten validator is watched after parameter 46.
LEFT_BEHIND = 120
# After a new state that is over there may still come something that was on its way.
AFTER = 10
# How long after all conditions but the wait were met a validator may go in, beyond its wait.
LATE = 10
NOT_HERE = "not judged here: rows A7 and W5 of the other suites cover it"
# From the command to the answer that it is public. A console is started for each of the two.
OFF = 5
# A node tells of each download at this level.
TELLS_DOWNLOADS = 4


def source_of(build: Path) -> Path:
    """The sources that a build was made of."""
    found = re.search(
        r"^CMAKE_HOME_DIRECTORY:INTERNAL=(.+)$", (build / "CMakeCache.txt").read_text(), re.M
    )
    if found is None:
        raise Stopped(f"{build} does not say what it was made of")
    return Path(found[1])


def document_in(output: str) -> Any:
    """The JSON that a command printed, after its warnings."""
    begins = [at for at in (output.find("\n{"), output.find("\n[")) if at >= 0]
    text = output if output[:1] in ("{", "[") else output[min(begins, default=0) :]
    return json.JSONDecoder().raw_decode(text.lstrip())[0]


def met_since(
    states: Sequence[tuple[float, str, str, frozenset[str]]], since: float, left: float
) -> float | None:
    """From when on a validator waited for nothing but the time, before it left: the first look of
    the last series of looks that say so. None if none does."""
    begun: float | None = None
    was_in = False
    for at, state, _, unmet in states:
        if not since <= at <= left:
            continue
        if state != "public":
            # The look may be of the same moment as leaving. What was before an earlier time inside
            # does not count, but only once it is public again.
            was_in = True
            continue
        begun = ((None if was_in else begun) or at) if unmet <= {"waiting"} else None
        was_in = False
    return begun


Span = tuple[float, float]


def without(start: float, end: float, away: Iterable[Span]) -> list[Span]:
    """What is left of a time without these parts of it."""
    left: list[Span] = []
    for begins, ends in sorted(away):
        if start < min(begins, end):
            left.append((start, min(begins, end)))
        start = max(start, ends)
    return [*left, (start, end)] if start < end else left


def out_of_step(
    tops: Iterable[tuple[float, int]], looks: Sequence[tuple[float, int]], spans: Iterable[Span]
) -> tuple[int, float]:
    """By how many blocks a node was behind the chain at the worst look at it in these times, and
    the longest time without a look. `tops` is what anybody has seen of the chain, and when."""
    times: list[float] = []
    best: list[int] = []
    for at, height in sorted(tops):
        times.append(at)
        best.append(max(height, best[-1] if best else 0))
    most, longest = 0, 0.0
    for start, end in spans:
        inside = [(at, height) for at, height in looks if start <= at <= end]
        for at, height in inside:
            known = bisect_right(times, at)
            most = max(most, best[known - 1] - height if known else 0)
        marks = [start, *(at for at, _ in inside), end]
        longest = max(longest, *(b - a for a, b in pairwise(marks)))
    return most, longest


@dataclass
class Exchange:
    """One stop and start of a node with another program."""

    name: str
    stopped: float
    started: float
    # The masterchain blocks that came meanwhile.
    missed: range
    # From the start until it was in step.
    took: float = 0


class Rollout(IsolationRehearsal):
    # As at the genesis.
    wins: int = 2

    def __init__(self, *args: Any, **more: Any):
        super().__init__(*args, **more)
        # The nodes that run the old release now.
        self.old: set[str] = set()
        # Those that are started with the option for isolation.
        self.with_option: set[str] = set()
        # How often each one was started with the new release.
        self.new_starts: Counter[str] = Counter()
        # All operators share one vault here, and `tosctl` keeps it to itself while it runs.
        self.vault_lock: asyncio.Lock = asyncio.Lock()
        self.wallet_locks: list[asyncio.Lock] = [asyncio.Lock() for _ in self.seats]
        # When each stake was sent, by seat and election.
        self.stakes: dict[tuple[int, int], float] = {}
        # The network is made, with all pools, and the keeper of the elections may begin.
        self.made: bool = False
        # When the first validator got the option. It goes in as soon as it can, whatever row runs.
        self.first_on: float = 0
        # What each validator had applied, the shards too: all looks.
        self.applied: defaultdict[str, list[tuple[float, int]]] = defaultdict(list)
        # When each one was away for a change, from the stop to its first block after it.
        self.away: defaultdict[str, list[Span]] = defaultdict(list)
        self._before: Install | None = None

    # Two releases in one network.

    @property
    @override
    def base_install(self) -> Install:
        if self._before is None:
            assert self.old_build is not None
            self._before = Install(self.old_build, source_of(self.old_build))
        return self._before

    @override
    def programs(self) -> dict[str, Path]:
        return super().programs() | {
            "validator-engine-before": self.base_install.validator_engine_exe
        }

    @override
    def choose_programs(self):
        begin_old = (LAST, READER) if self.group and "R5" in self.group.rows else ()
        self.run_with(True, *(begin_old or (*self.seats, *self.relays, READER)))
        self.space.engines |= dict.fromkeys(self.dhts, self.base_install.dht_server_exe)

    def run_with(self, old: bool, *names: str):
        """What they are started with from now on."""
        assert self.test_engine is not None
        engine = self.base_install.validator_engine_exe if old else self.test_engine
        for name in names:
            self.space.engines[name] = engine
            (self.old.add if old else self.old.discard)(name)

    @override
    def options(self, name: str) -> StartOptions:
        given = super().options(name)
        args = [
            a
            for a in given.args
            if not (a == NEW_OPTIONS[0] and name not in self.with_option)
            and not (a == NEW_OPTIONS[1] and name in self.old)
        ]
        env = dict(given.env)
        if name in self.seats:
            # For the check before a vote. Both releases know the option.
            args += ["--json-rpc-address", f"127.0.0.1:{RPC_PORT}"]
        if name in self.seats and name not in self.old:
            env[ANSWERS] = str(self.answers_of(name))
        return StartOptions(threads=given.threads, verbosity=given.verbosity, args=args, env=env)

    @override
    async def start(self, *names: str) -> float:
        self.new_starts.update(name for name in names if name not in self.old)
        return await super().start(*names)

    @override
    async def check_waits(self, name: str):
        """The old release waits for nothing. The new one tells it at each of its own starts."""
        if name in self.old:
            return
        machine = self.machines[name]

        async def told() -> bool | None:
            machine.read_logs()
            return True if len(machine.waits) == self.new_starts[name] else None

        await eventually(f"{name} tells how long it waits", told, 10)
        if machine.waits[-1] != str(self.waits):
            raise Stopped(f"{name} waits {machine.waits[-1]}, and not {self.waits}")

    @override
    async def isolation(self, name: str) -> tos_api.Engine_validator_isolationStatus:
        """The old release does not know the question. That it answers another one shows that nobody
        looked away, and it cannot be isolated."""
        if name in self.may_end and self.has_ended(name):
            # It is not looked at any more until it is started again.
            self.machines[name].running = False
            self.machines[name].watch.leaves(time.time())
            self.note(f"{name} has ended by itself")
        if name in self.old:
            _ = await self.read_progress(name)
            self.machines[name].watch.seen.append(time.time())
            raise ValueError(f"{name} runs the release before the isolation")
        return await super().isolation(name)

    @override
    async def read_progress(self, name: str) -> Progress | None:
        progress = await super().read_progress(name)
        if progress is not None:
            # The shards are never ahead of the masterchain, so this is both.
            self.applied[name].append((progress.at, progress.shards))
        return progress

    @override
    async def first_order(self):
        """Nobody has the option for the isolation yet."""
        # Whoever watches the nodes passes over an error. Here it ends the run, and says why.
        for name in self.seats:
            _ = await self.read_progress(name)
        self.watchers.append(asyncio.create_task(self.keep_electing()))

    @override
    async def first_registry(self):
        """The operators do that later."""
        self.made = True

    async def exchange(
        self,
        row: Row,
        name: str,
        old: bool = False,
        tell: int = 0,
        away: float = 0,
        only: Sequence[str] | None = None,
    ) -> Exchange:
        """Stops a node, and starts it with the other release or with other options, after `away`
        seconds. Until it is in step it reaches `only` those nodes, if they are named."""
        if tell:
            self.verbosity[name] = tell
        else:
            _ = self.verbosity.pop(name, None)
        self.away[name].append((time.time(), math.inf))
        stopped = await self.halt(name)
        self.run_with(old, name)
        if not old:
            self.may_end.discard(name)
        first = self.chain.best[-1] + 1
        if only is not None:
            block_all_but(name, [self.space.ip(other) for other in (*self.dhts, *only)])
        try:
            await self.until(stopped + away)
            missed = range(first, self.chain.best[-1] + 1)
            done = Exchange(name, stopped, await self.start(name), missed)
            await self.in_step_again(row, name, done.started, BACK_IN_STEP)
        finally:
            if only is not None:
                unblock(name)
        done.took = time.time() - done.started
        return done

    async def upgrade(
        self,
        row: Row,
        name: str,
        tell: int = 0,
        away: float = 0,
        only: Sequence[str] | None = None,
    ) -> Exchange:
        done = await self.exchange(row, name, tell=tell, away=away, only=only)
        if name in self.seats:
            what = f"until {name} makes a block after the upgrade"
            await self.first_block(row, what, name, done.started, 180, 180)
        return done

    @override
    async def first_block(
        self, row: Row, what: str, name: str, since: float, limit: float, timeout: float
    ) -> float | None:
        made = await super().first_block(row, what, name, since, limit, timeout)
        if made is not None and self.away[name] and self.away[name][-1][1] == math.inf:
            # From the block itself on, and not from when it was found in the chain.
            self.away[name][-1] = (self.away[name][-1][0], made)
        return made

    # The elections go on all the time.

    async def keep_electing(self):
        while True:
            await asyncio.sleep(2)
            if not self.made:
                continue
            try:
                async with asyncio.timeout(60):
                    await self.stake_the_rest()
            except Exception as error:
                self.note(f"the stakes: {error!r}")

    async def stake_the_rest(self):
        """A stake that is not in the election after a while is sent again."""
        election = await self.new_election()
        if election is None:
            return
        held = await self.participants()
        rest = [s for s in range(len(self.seats)) if self.pools[s].hash_part not in held]
        if not rest:
            self.staked.add(election)
            self.note(f"all stakes of election {election} are there")
            return
        for seat in rest:
            machine = self.machines[self.seats[seat]]
            if not machine.running or time.time() - self.stakes.get((seat, election), 0) < 20:
                continue
            self.stakes[seat, election] = time.time()
            async with self.wallet_locks[seat]:
                number = (await self.operators[seat].current).seqno
                async with machine.console_lock:
                    await self.stake(seat, election)
                # Or the next one who uses this wallet would take the same number.
                await self.until_sent(seat, number)

    async def until_sent(self, seat: int, number: int):
        async def later() -> bool | None:
            return True if (await self.operators[seat].current).seqno > number else None

        await eventually(f"the message of operator {seat + 1}", later, 20)

    def watch_the_others(
        self, row: Row, when: str, names: Sequence[str] | None = None
    ) -> Callable[[], None]:
        """A change is felt by the node itself and by no other. From now on until the stage calls
        what this returns, each look at each validator counts, except while it is changed itself."""
        begun = time.time()

        def judge(row: Row):
            now = time.time()
            tops = [look for machine in self.machines.values() for look in machine.looks]
            behind: dict[str, str] = {}
            unseen: dict[str, str] = {}
            worst = 0
            for name in names or self.seats:
                spans = without(begun, now, self.away[name])
                most, longest = out_of_step(tops, self.applied[name], spans)
                worst = max(worst, most)
                if most > IN_STEP:
                    behind[name] = f"{most} blocks"
                if longest > LONGEST_GAP:
                    unseen[name] = f"not seen for {longest:.0f} s"
            row.check(
                f"validators that fell behind while others were changed, {when}",
                behind | unseen if behind or unseen else f"none, at most {worst} blocks",
                f"none by more than {IN_STEP} blocks, and each seen every {LONGEST_GAP} s",
                False if behind else None if unseen else True,
            )

        def broken():
            keep_failures(row, judge)

        def ended():
            self.so_far.remove(broken)
            judge(row)

        self.so_far.append(broken)
        return ended

    async def until_staked(self):
        """While an election is open the command of the registry refuses until the stake is there. So
        it also does not begin just before one opens."""

        async def quiet() -> bool | None:
            opens = (await self.active_set())["until"] - self.elections.opens
            if 0 < opens - time.time() < BEFORE_AN_ELECTION:
                return None
            return True if await self.new_election() is None else None

        await eventually("no election without all stakes", quiet, 240)

    async def another_set(self, since: int) -> int:
        """Waits until another set than the one of `since` is active. When it began."""

        async def changed() -> int | None:
            now = (await self.active_set())["since"]
            return now if now != since else None

        wait = self.elections.first + self.elections.later
        return await eventually("another set of validators", changed, wait)

    async def time_for_a_round(self) -> int:
        """The set in which the votes go out. If it ends too soon, that is the next one."""
        now = await self.active_set()
        since = now["since"]
        if now["until"] - time.time() < ROUND:
            since = await self.another_set(since)
        await self.until(since + SETTLED)
        return since

    # The programs of the operators.

    @override
    async def command(self, *args: Any, fails: str | None = None, answer: str = "") -> str:
        """One after the other. An operator has a vault of its own, and has to do the same there."""
        async with self.vault_lock:
            return await super().command(*args, fails=fails, answer=answer)

    async def run_program(self, *command: object) -> tuple[int, str]:
        process = await asyncio.create_subprocess_exec(
            *map(str, command),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            output = (await asyncio.wait_for(process.communicate(), 30))[0]
        except TimeoutError:
            process.kill()
            _ = await process.wait()
            return -1, "no answer in 30 s"
        assert process.returncode is not None
        return process.returncode, output.decode(errors="replace")

    async def console(self, name: str, command: str, before: bool = False) -> tuple[bool, str]:
        """One command of the console, that of the old release if `before`. Whether it worked."""
        node = self.machines[name].node
        server, client = self.private / f"{name}.pub", self.private / f"{name}.console"
        if not client.exists():
            _ = node._engine_console_server_key.write_pub_key_file(server)
            _ = node._engine_console_client_key.write_pk_key_file(client)
        install = self.base_install if before else self.install
        status, output = await self.run_program(
            *(install.validator_engine_console_exe, "-a", node._engine_console_addr.address),
            *("-k", client, "-p", server, "-c", command),
        )
        shown = command.split(" ", 1)[0]
        self.log.write(f"$ console of {name}: {shown}\n{output}exit {status}\n")
        self.log.flush()
        return status == 0, output

    async def ordered(self, name: str, command: str, before: bool = False) -> str:
        """The same for a command that has to work."""
        good, output = await self.console(name, command, before)
        if not good:
            raise Stopped(f"{name} did not do {command.split(' ', 1)[0]}: {output.strip()}")
        return output

    async def registry_shown(self) -> dict[str, dict[str, list[str]] | None]:
        """`show-registry` of every validator. None for one that does not know the command."""

        async def one(name: str) -> dict[str, list[str]] | None:
            good, output = await self.console(name, "show-registry")
            return fields_of(output) if good else None

        return dict(zip(self.seats, await asyncio.gather(*map(one, self.seats)), strict=True))

    async def all_show(
        self,
        row: Row,
        what: str,
        good: Callable[[dict[str, list[str]]], bool],
        limit: float,
        names: Sequence[str] | None = None,
    ):
        """Until `show-registry` says so on every validator, by the program of the operators."""
        shown: dict[str, str] = {}

        async def look(name: str) -> bool | None:
            known, output = await self.console(name, "show-registry")
            fields = fields_of(output) if known else {}
            shown[name] = "/".join(
                fields.get(key, ["-"])[0] for key in ("status", "reason", "registered")
            )
            return good(fields) if known else None

        def judge(row: Row, took: float | None):
            row.check(what, shown, f"all, within {limit:g} s", in_time(took, limit))

        took = await self.wait_for(row, "", names or self.seats, look, time.time(), limit, judge)
        if in_time(took, limit) is not True:
            raise Stopped(f"not in time: {what}")

    async def send(self, wallet: str, to: str, amount: float, *more: str):
        output = await self.command(
            *("wallet", "send", "--from", wallet, "--to", to, "--amount", str(amount)),
            *(*more, "--yes"),
        )
        assert "Transfer sent" in output, output

    @staticmethod
    def as_text(path: Path) -> str:
        return base64.b64encode(path.read_bytes()).decode()

    # The rows.

    def no_isolation(self, row: Row, since: float):
        gone = self.entries(self.seats, since)
        row.check(
            "isolated validators", gone or "none", "none", self.none_entered(self.seats, since)
        )

    async def messages(self, row: Row, when: str):
        """One from each user, through a public node."""
        took: list[float | None] = []

        def judge(row: Row):
            row.check(f"messages {when} on chain in 60 s", arrivals(took), "all", all_arrived(took))

        with self.if_stopped(row, judge):
            _ = await self.send_round(False, seen=took)
        judge(row)

    def ids(self) -> dict[str, str]:
        """Whose id it is, for all ids that the nodes are known by, as the logs write them."""
        found: dict[str, str] = {}
        for name in self.machines:
            document = json.loads((self.directory_of(name) / "config.json").read_text())
            found |= {str(item["id"]): name for item in document["adnl"]}
        return found

    def read_downloads_of(self, name: str) -> tuple[list[Ask], list[Fetched] | None]:
        """What it asked for since its last start, and what came of it."""
        machine = self.machines[name]
        machine.read_logs()
        try:
            with machine.node.log_path.open("rb") as log:
                asks = asks_in(log)
                _ = log.seek(0)
                fetched = fetched_in(log)
        except OSError:
            return [], None
        return asks, fetched if machine.log.complete else None

    async def judge_downloads(self, row: Row, done: Exchange, servers: Sequence[str]):
        """Whether a node that was away got the blocks it had missed by asking these for them, and
        where it asked first."""
        name = done.name
        release = "old" if name in self.old else "new"
        other = "new" if name in self.old else "old"
        # A log that tells so much is long, and the watchers must go on meanwhile.
        asks, fetched = await asyncio.to_thread(self.read_downloads_of, name)
        if name not in self.old:
            # The new release, as an engine for tests, also says it of the bytes themselves.
            applied = {root_of(one.block) for one in self.downloads_of(name)}
            if fetched and not applied:
                self.note(f"{name} did not write down what it applied")
                fetched = None
            fetched = fetched and [one for one in fetched if one.root in applied]
        judge_fetched(
            row,
            f"blocks that {name}, which is {release}, got from {other} nodes and applied",
            done.missed,
            fetched,
            self.ids(),
            servers,
        )
        # `exchange` has judged it: a node has as long as after any other restart.
        row.tell(
            f"{name} was away for {AWAY} s and in step again after",
            f"{done.took:.0f} s, of at most {BACK_IN_STEP} s",
        )
        if name in self.old:
            return
        lost = lost_inside(asks)
        by_network = Counter(ask.network for ask in asks)
        row.tell(f"where {name} asked while the others were old", dict(by_network) or "nowhere")
        row.tell(
            f"asked inside first and then outside, by {name}",
            f"{len(lost)}, {sum(lost):.1f} s lost in all, {max(lost, default=0):.1f} s at most",
        )

    def tell_the_upgrades(self, row: Row, done: Iterable[Exchange]):
        shown = {
            e.name: f"{e.started - e.stopped:.0f} s to its console, {e.took:.0f} s to be in step"
            for e in done
        }
        row.tell("each upgrade", shown)

    async def r1_r2_upgrade(self):
        r1, r2 = self.row("R1"), self.row("R2")
        begun = time.time()
        goes_on = self.meanwhile(r1, (), begun)
        others_judged = self.watch_the_others(r1, "first half")
        # Of the things that a node loses when it goes back or forth.
        client = "ab" * 32
        _ = await self.ordered(FIRST, f"add-fast-sync-overlay-client {client} 0", before=True)
        r2.check(
            "the old release keeps its overlay clients in config.json",
            self.has_clients(FIRST),
            "True",
            self.has_clients(FIRST),
        )
        done: list[Exchange] = []
        for name in FIRST_HALF:
            if name != FIRST:
                done.append(await self.upgrade(r1, name))
                continue
            # The driver's reader is new from the start, so this one does not reach it meanwhile.
            others = sorted(self.old - {FIRST})
            done.append(await self.upgrade(r1, name, TELLS_DOWNLOADS, AWAY, others))
            await self.judge_downloads(r1, done[-1], others)
            await self.r2_back_and_forth(r2)
        await self.messages(r1, "with three old and three new validators")
        interval = self.chain.interval(begun, time.time())
        r1.at_most("longest time without a new block, first half", interval, INTERVAL)
        r2.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(goes_on)
        others_judged()
        if self.with_red:
            await self.r1_three_at_once(r1)

        begun_again = time.time()
        goes_on = self.meanwhile(r1, (), begun_again)
        others_judged = self.watch_the_others(r1, "second half")
        before = await self.active_set()
        since = await self.another_set(before["since"])
        await self.until(since + 20)
        half = f"{len(self.old & set(self.seats))} old of {len(self.seats)}"
        r1.check(
            "the set changed while the validators were", half, "3 old of 6", half == "3 old of 6"
        )
        for name in self.seats:
            what = f"until {name} makes a block in the new set"
            await self.first_block(r1, what, name, since, 180, 180)
        await self.messages(r1, "after the set changed")
        for name in (*SECOND_HALF, *self.relays, READER):
            done.append(await self.upgrade(r1, name))
        # Now the other way round: only this one is old.
        others = [name for name in self.machines if name not in self.old]
        last = await self.exchange(r1, LAST, old=True, tell=TELLS_DOWNLOADS, away=AWAY)
        await self.judge_downloads(r1, last, others)
        what = f"until {LAST}, which is old, makes a block after it was away"
        await self.first_block(r1, what, LAST, last.started, 180, 180)
        self.tell_the_upgrades(r1, done)
        others_judged()
        interval = self.chain.interval(begun_again, time.time())
        r1.at_most("longest time without a new block, second half", interval, INTERVAL)
        self.so_far.remove(goes_on)
        self.no_isolation(r1, begun)

    async def r1_three_at_once(self, row: Row):
        """The control: what the row looks at does show when the chain halts."""
        last = self.chain.best[-1]
        await self.halt(*FIRST_HALF)
        halted = time.time()
        await self.until(halted + STANDS)
        gap = self.chain.interval(halted, time.time())
        row.red("three stopped at once", gap, None if gap is None else gap > INTERVAL)
        started = await self.start(*FIRST_HALF)

        async def grows(_: str) -> tuple[float, bool]:
            return self.chain.asked[-1], self.chain.best[-1] > last + 5

        what = "until blocks come again"
        await self.needed(row, what, ["the chain"], grows, started, rehearsal.HALT)
        for name in FIRST_HALF:
            await self.in_step_again(row, name, started, rehearsal.HALT)

    def directory_of(self, name: str) -> Path:
        return self.machines[name].node.directory

    def has_clients(self, name: str) -> bool:
        """Whether config.json has the list that only the old release has a use for."""
        document = json.loads((self.directory_of(name) / "config.json").read_text())
        return bool((document.get("extraconfig") or {}).get("fast_sync_overlay_clients"))

    def quic_kept(self, name: str) -> bool:
        """Whether custom-overlays.json has the addresses that only the new release knows."""
        document = json.loads((self.directory_of(name) / "custom-overlays.json").read_text())
        return any(
            node.get("quic_ip") for overlay in document["overlays"] for node in overlay["nodes"]
        )

    def overlay_file(self, label: str, with_quic: bool) -> Path:
        """Of the first validator and the first relay."""
        nodes: list[dict[str, Any]] = []
        for name in (FIRST, self.relays[0]):
            identity = bytes.fromhex(self.relay_id(name))
            node: dict[str, Any] = {
                "adnl_id": base64.b64encode(identity).decode(),
                "msg_sender": False,
                "msg_sender_priority": 0,
                "block_sender": False,
            }
            if with_quic:
                ip, port = self.relay_address(name).rsplit(":", 1)
                node |= {"quic_ip": ip, "quic_port": int(port)}
            nodes.append(node)
        document = {
            "name": label,
            "nodes": nodes,
            "sender_shards": [],
            "skip_public_msg_send": False,
        }
        path = self.private / f"{label}.json"
        _ = path.write_text(json.dumps(document))
        return path

    def refuses(self, engine: Path, option: str) -> bool:
        """Whether this program ends at once with an error because of this option."""
        done = subprocess.run([engine, option, "--version"], capture_output=True, timeout=30)
        return done.returncode != 0

    async def r2_back_and_forth(self, row: Row):
        """The first validator is new now. It goes back, and forth again."""
        others_judged = self.watch_the_others(row, "back and forth")
        old, new = self.base_install.validator_engine_exe, self.install.validator_engine_exe
        # So that the new release writes the file once.
        for value in ("0", "1"):
            _ = await self.ordered(FIRST, f"set-state-serializer-enabled {value}")
        # What the document says of going back.
        kept = self.has_clients(FIRST)
        row.check(
            "the overlay clients in config.json after the new release wrote it",
            "there" if kept else "gone",
            "gone",
            not kept,
        )
        with_quic = self.overlay_file("with-quic", True)
        _ = await self.ordered(FIRST, f"add-custom-overlay {with_quic}")
        row.check(
            "the new release keeps QUIC addresses",
            self.quic_kept(FIRST),
            "True",
            self.quic_kept(FIRST),
        )
        for option in NEW_OPTIONS:
            answers = [self.refuses(old, option), self.refuses(new, option)]
            row.check(
                f"{option} is refused by the old and by the new release",
                answers,
                "[True, False], so it has to go from the start command first",
                answers == [True, False],
            )

        back = await self.exchange(row, FIRST, old=True)
        await self.first_block(
            row,
            f"until {FIRST} makes a block with the old release again",
            FIRST,
            back.started,
            180,
            180,
        )
        shown = await self.ordered(FIRST, "show-custom-overlays", before=True)
        row.check(
            "the old release reads the custom overlay",
            "with-quic" in shown,
            "True",
            "with-quic" in shown,
        )
        kept = self.quic_kept(FIRST)
        row.check(
            "the QUIC addresses before the old release writes the file",
            "there" if kept else "gone",
            "there",
            kept,
        )
        without = self.overlay_file("without-quic", False)
        # That release answers with an error although it has done it.
        _, said = await self.console(FIRST, f"add-custom-overlay {without}", before=True)
        row.tell("the old release answers to add-custom-overlay", said.strip().splitlines()[-1:])
        shown = await self.ordered(FIRST, "show-custom-overlays", before=True)
        row.check(
            "the old release has added the custom overlay",
            "without-quic" in shown,
            "True",
            "without-quic" in shown,
        )
        kept = self.quic_kept(FIRST)
        row.check(
            "the QUIC addresses after the old release wrote the file",
            "there" if kept else "gone",
            "gone",
            not kept,
        )
        kept = self.has_clients(FIRST)
        row.check(
            "the overlay clients in config.json after going back",
            "there" if kept else "gone",
            "gone",
            not kept,
        )

        forth = await self.upgrade(row, FIRST)
        shown = await self.ordered(FIRST, "show-custom-overlays")
        both = all(label in shown for label in ("with-quic", "without-quic"))
        row.check("the new release reads what the old one wrote", both, "True", both)
        for label in ("with-quic", "without-quic"):
            _ = await self.ordered(FIRST, f"del-custom-overlay {label}")
        self.tell_the_upgrades(row, [back, forth])
        others_judged()

    # Parameter 46.

    async def the_contract(self, salt: int = 0) -> tuple[Path, Path, str]:
        """The files that anybody can make: the initial state, the value, and the address."""
        directory = self.fift("new-validator-registry.fif", str(salt), f"registry-{salt}")
        address = f"-1:{VECTORS['initial_states'][salt]['address']}"
        base = directory / f"registry-{salt}"
        return base.with_suffix(".init.boc"), base.with_suffix(".param46.boc"), address

    async def create(self, value: Path, *more: str, fails: str | None = None) -> str:
        """`tosctl vote offer create`. The hash of the proposal, or what it said if it had to fail."""
        output = await self.command(
            *("vote", "offer", "create", "--param", "46", "--value-boc-file", value),
            *(*more, "--format", "json"),
            fails=fails,
        )
        return output if fails is not None else str(document_in(output)["proposal_hash"]).lower()

    async def r3_not_all_upgraded(self):
        """The command cannot know versions. So each node is asked, and the operators say yes."""
        row, begun = self.row("R3"), time.time()
        goes_on = self.meanwhile(row, (), begun)
        others_judged = self.watch_the_others(row, "the last one")
        _, value, _ = await self.the_contract()
        said = await self.create(value, fails="only after every validator supports its schema")
        row.check("the proposal without the word of the operators", "refused", "refused", True)
        row.check(
            "it says what to do",
            "--assume-all-validators-upgraded" in said,
            "True",
            "--assume-all-validators-upgraded" in said,
        )
        shown = await self.registry_shown()
        unknown = [name for name, fields in shown.items() if fields is None]
        row.check(
            "validators that do not know `show-registry`", unknown, f"['{LAST}']", unknown == [LAST]
        )
        _ = await self.upgrade(row, LAST)
        others_judged()
        await self.all_show(
            row,
            "all know it, and there is no registry",
            lambda f: f["status"] == ["unset"],
            TAKEN_OVER,
        )
        # It cannot know that all are upgraded now. If it did not refuse, this would end the run.
        _ = await self.create(value, fails="only after every validator supports its schema")
        row.check("without that word, when all are upgraded", "refused", "refused", True)
        row.red_in(
            "with it the same command succeeds after the upgrade",
            "R4",
            "the proposal is registered",
        )
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(goes_on)
        self.no_isolation(row, begun)

    async def deploy_registry(self, row: Row):
        init, _, address = await self.the_contract()
        await self.send("relay-operator", address, BALANCE, "--state-init-boc", self.as_text(init))

        async def active() -> tuple[str, int] | None:
            account = await self.client.raw_get_account_state(self.registry)
            if not account.code:
                return None
            return Cell.one_from_boc(account.code).hash.hex(), account.balance

        code, balance = await eventually("the contract is active", active)
        assert f"-1:{self.registry.hash_part.hex()}" == address
        good = code == VECTORS["code_hash"] and balance >= 50 * rehearsal.TOS
        row.check(
            "the contract at the computed address",
            f"code {code[:16]}, {balance / rehearsal.TOS:.1f} TOS",
            "the known code and at least 50 TOS",
            good,
        )

    def voters_tosctl(self, name: str) -> tuple[Path, Path]:
        """`tosctl` beside the node of a voter, with a configuration that knows only this node."""
        config = self.private / f"tosctl-{name}.json"
        if not config.exists():
            document = json.loads(self.config.read_text())
            node = f"node-{self.seats.index(name) + 1}"
            document["nodes"] = {node: document["nodes"][node]}
            urls = [f"http://127.0.0.1:{RPC_PORT}/jsonRPC"]
            document["chain_rpc"] = {"urls": urls, "api_key": None}
            with open(os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                json.dump(document, file)
        return self.beside(name, self.plain_tosctl), config

    async def offer_check(
        self, name: str, digest: str, network: int = GLOBAL_ID
    ) -> tuple[bool, str]:
        """`tosctl vote offer check` of a voter. Whether it may vote, and what was printed."""
        tosctl, config = self.voters_tosctl(name)
        status, output = await self.run_program(
            *(tosctl, "vote", "offer", "check", "--hash", digest, "--global-id", network),
            *("--format", "json", "-c", config),
        )
        self.log.write(f"$ tosctl beside {name}: vote offer check\n{output}exit {status}\n")
        self.log.flush()
        return status == 0, output

    async def look_at(
        self, when: str, name: str, digest: str, network: int = GLOBAL_ID
    ) -> tuple[bool, list[str] | None]:
        """Whether the voter may vote, and the checks that failed; None if there was no report. The
        report is kept. Only a node that does not have the proposal yet is asked again."""
        end = time.time() + REPEATS
        while True:
            good, output = await self.offer_check(name, digest, network)
            try:
                report = document_in(output)
                failed = [check["name"] for check in report["checks"] if not check["ok"]]
            except (ValueError, KeyError, TypeError):
                report, failed = {"output": output}, None
            kept = self.out / "offer-checks.jsonl"
            with kept.open("a") as file:
                said = {"when": when, "voter": name, "network": network, "may_vote": good}
                file.write(json.dumps(said | {"report": report}) + "\n")
            if good or "proposal" not in (failed or []) or time.time() >= end:
                return good, failed
            await asyncio.sleep(1)

    async def bad_offers(self, row: Row, when: str, digest: str, other: str):
        """The controls of the check: another address, and another network."""
        for what, proposal, network, wanted in (
            ("a proposal with another address", other, GLOBAL_ID, ["address"]),
            ("another --global-id", digest, GLOBAL_ID - 1, ["global_id"]),
        ):
            good, failed = await self.look_at(f"{when}, {what}", FIRST, proposal, network)
            shown = "voted for" if good else f"refused for {failed}"
            row.red(f"{when}, {what}", shown, None if failed is None else failed == wanted)

    async def vote_of(self, when: str, seat: int, digest: str) -> str:
        """A voter checks, and votes only if the command succeeds. What it did."""
        good, failed = await self.look_at(when, self.seats[seat], digest)
        if not good or failed != []:
            return f"no vote, failed: {failed}"
        await self.cast(seat, digest)
        return "voted"

    async def cast(self, seat: int, digest: str):
        """The node signs, and a wallet of the operator sends it to the configuration contract."""
        name = self.seats[seat]
        vote = self.private / f"vote-{name}-{time.time_ns()}.boc"
        _ = await self.ordered(name, f"create-proposal-vote 0x{digest} {vote}")
        async with self.wallet_locks[seat]:
            number = (await self.operators[seat].current).seqno
            to = f"-1:{CONFIG.hash_part.hex()}"
            await self.send(
                f"operator-{seat + 1}", to, 1, "--body-boc", self.as_text(vote), "--bounce"
            )
            # A stake goes out from the same wallet. It must not take the same number.
            await self.until_sent(seat, number)

    async def votes_for(self, digest: str) -> tuple[int, int] | None:
        """The voters of this round and the rounds won, by `tosctl vote offer diff`. None if the
        proposal is not there any more."""
        plain = re.sub(
            r"\x1b\[[\d;]*m", "", await self.command("vote", "offer", "diff", "--hash", digest)
        )
        voters, wins = re.search(r"Voters:\s+(\d+)", plain), re.search(r"W=(\d+)", plain)
        return (int(voters[1]), int(wins[1])) if voters and wins else None

    async def vote_in(self, row: Row, wrong: bool) -> tuple[str, float]:
        """The proposal and both rounds. When parameter 46 was seen."""
        _, value, _ = await self.the_contract()
        digest = await self.create(
            value, "--assume-all-validators-upgraded", "--wallet", "relay-operator", "--yes"
        )
        row.check("the proposal is registered", digest[:16], "its hash", bool(digest))
        other: str | None = None
        if wrong and self.with_red:
            _, bad, _ = await self.the_contract(1)
            other = await self.create(
                bad, "--assume-all-validators-upgraded", "--wallet", "relay-operator", "--yes"
            )
        for turn in range(1, self.wins + 1):
            since = await self.time_for_a_round()
            when = f"round {turn}"
            if other is not None:
                await self.bad_offers(row, when, digest, other)
            asked = time.time()
            did = await asyncio.gather(*(self.vote_of(when, s, digest) for s in range(VOTERS)))
            row.check(
                f"{when}, each voter after its own `vote offer check`",
                dict(zip(self.seats, did, strict=False)),
                "voted",
                set(did) == {"voted"},
            )
            if set(did) != {"voted"}:
                raise Stopped(f"{when}: not every voter could vote")
            if turn < self.wins:

                async def won(turn: int = turn) -> bool | None:
                    found = await self.votes_for(digest)
                    return True if found is not None and found[1] == turn else None

                _ = await eventually(f"round {turn} is won", won, 60)
                if other is not None:
                    votes = await self.votes_for(other)
                    row.check(
                        f"votes and rounds of the other proposal after round {turn}",
                        votes,
                        "(0, 0)",
                        votes == (0, 0),
                    )
                absent = await read_parameter(self.client, 46) is None
                row.check(
                    f"parameter 46 after round {turn}",
                    "absent" if absent else "there",
                    "absent",
                    absent,
                )
                row.tell(
                    f"round {turn}, from the first check until it is won",
                    f"{time.time() - asked:.0f} s",
                )
                _ = await self.another_set(since)

        async def there() -> bool | None:
            cell = await read_parameter(self.client, 46)
            wanted = Cell.one_from_boc(value.read_bytes())
            return True if cell is not None and cell.hash == wanted.hash else None

        _ = await eventually("parameter 46", there, 60)
        row.tell("the reports of the voters", "offer-checks.jsonl")
        seen = time.time()
        self.note("parameter 46 is in force")
        return digest, seen

    async def r4_parameter(self):
        row, begun = self.row("R4"), time.time()
        goes_on = self.meanwhile(row, (), begun)
        shown = await self.registry_shown()
        statuses = [(fields or {}).get("status", ["-"])[0] for fields in shown.values()]
        row.red("before the vote", statuses, set(statuses) == {"unset"})
        await self.deploy_registry(row)
        _, seen = await self.vote_in(row, wrong=True)
        await self.all_show(
            row,
            "all read the registry, and nobody is in it",
            lambda f: f["status"] == ["ok"] and f.get("reason") == ["no_row"],
            TAKEN_OVER,
        )
        await self.all_show(
            row,
            "the relays and the public nodes read it too",
            lambda f: f["status"] == ["ok"],
            TAKEN_OVER,
            [*self.relays, *self.public],
        )
        await self.until(seen + 30)
        interval = self.chain.interval(begun, time.time())
        row.at_most(
            "longest time without a new block, also while 46 came into force", interval, INTERVAL
        )
        self.so_far.remove(goes_on)
        self.no_isolation(row, begun)

    async def r5_left_behind(self):
        """All but one are upgraded, and somebody gives the word for it all the same."""
        row, new = self.row("R5"), self.others(LAST)
        begun = time.time()
        goes_on = self.meanwhile(row, (), begun)
        others_judged = self.watch_the_others(row, "all that are upgraded", new)
        shown = await self.registry_shown()
        unknown = [name for name, fields in shown.items() if fields is None]
        row.check("the check of the operators finds", unknown, f"['{LAST}']", unknown == [LAST])
        await self.deploy_registry(row)
        self.may_end |= {LAST, READER}
        _, seen = await self.vote_in(row, wrong=False)
        since = seen + AFTER
        await self.until(seen + LEFT_BEHIND)

        for name in new:
            made = await self.own_block(name, since, 60, only=-1)
            row.check(
                f"masterchain blocks of {name}, which is upgraded",
                "none" if made is None else "yes",
                "yes",
                {True: False, False: True, None: None}[self.no_block(name, made)],
            )
        made = await self.own_block(LAST, since, 1, only=-1)
        row.check(
            f"masterchain blocks of {LAST}, which is not",
            made or "none",
            "none",
            self.no_block(LAST, made),
        )
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block, for all others", interval, INTERVAL)
        for name, what in ((LAST, "the old validator"), (READER, "the old public node")):
            later = f"{time.time() - seen:.0f} s later"
            row.tell(f"{what}, {later}, only observed and not judged", self.how_far(name))

        done = await self.exchange(row, LAST)
        self.tell_the_upgrades(row, [done])
        made = None

        def judge(row: Row):
            took = self.block_after(LAST, made, done.started, 180)
            row.at_most(f"until {LAST} makes masterchain blocks after its upgrade", took, 180)

        with self.if_stopped(row, judge):
            made = await self.own_block(LAST, done.started, 180, only=-1)
        judge(row)
        others_judged()
        if self.with_red:
            row.red(
                f"the same look finds blocks of {LAST} once it is upgraded",
                "found" if made else "none",
                True if made else None,
            )
        self.so_far.remove(goes_on)
        self.no_isolation(row, begun)

    def has_ended(self, name: str) -> bool:
        pid = self.machines[name].node.process_id
        return pid is None or not Path(f"/proc/{pid}").exists()

    def how_far(self, name: str) -> str:
        """Whether a node still runs, and how far behind the chain it is."""
        machine = self.machines[name]
        if self.has_ended(name):
            return "it has ended by itself"
        if machine.height is None:
            return "it runs, and does not say how far it is"
        at, height, _ = machine.height
        return f"it runs, at block {height} of {self.chain.best[-1]}, read {time.time() - at:.0f} s ago"

    # Registering, and the isolation.

    async def turn_on(self, row: Row, name: str) -> Exchange:
        """The option, and a restart. The first look at the conditions comes before it."""
        output = await self.ordered(name, "isolation-status")
        unmet = fields_of(output).get("unmet", [])
        row.check(
            f"{name} says before what is missing", unmet, "option among them", "option" in unmet
        )
        self.with_option.add(name)
        return await self.exchange(row, name)

    async def r6_register(self):
        row, begun = self.row("R6"), time.time()
        goes_on = self.meanwhile(row, (), begun)
        # The control of the next row: this one has the option before anybody is registered.
        early = await self.turn_on(self.row("R7"), FIRST)
        self.first_on = early.started
        what = f"until {FIRST} makes a block after its restart"
        await self.first_block(self.row("R7"), what, FIRST, early.started, 180, 180)
        for seat, operator in enumerate(self.operators):
            await self.owner_registers(seat, operator)
        if self.with_red:
            await self.nobody_enters(early.started, "registered", early.started)
        for seat, lock in enumerate(self.wallet_locks):
            await self.until_staked()
            async with lock:
                output = await self.set_address(seat, self.address(seat))
            assert "Done" in output, output
        await self.all_show(
            row,
            "all validators are registered",
            lambda f: f.get("reason") == ["none"] and "not_registered" not in f,
            TAKEN_OVER,
        )
        registered = time.time()

        changes: list[tuple[str, Path, list[Path]]] = []
        for name in self.relays:
            change = await self.propose(self.relay_id(name), self.relay_address(name))
            changes.append((name, change, [await self.sign(change, s) for s in range(VOTERS)]))
        if self.with_red:
            name, change, signatures = changes[0]
            said = await self.submit(change, signatures[:-1], fails="not enough signatures")
            row.red(f"{name} with one signature less", "refused", "not enough signatures" in said)
            await self.nobody_enters(early.started, "relay", registered)
        for name, change, signatures in changes:
            await self.submit_signed(name, self.relay_address(name), change, signatures)
        wanted = sorted(self.relay_id(name) for name in self.relays)
        await self.all_show(
            row,
            "all have both relays, and nothing is wrong with any row",
            lambda f: (
                f.get("reason") == ["none"]
                and sorted(one.lower() for one in f.get("relay", [])) == wanted
                and f.get("usable") == ["yes"] * len(wanted)
            ),
            TAKEN_OVER,
        )
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(goes_on)

    async def nobody_enters(self, on: float, missing: str, since: float):
        """While this is missing, for longer than the wait. Only that is missing `since` then."""
        row = self.row("R7")
        await self.until(since + self.waits.settle + LATE)
        output = await self.ordered(FIRST, "isolation-status")
        fields = fields_of(output)
        unmet = fields.get("unmet", [])
        waited = time.time() - since
        nobody = self.none_entered([FIRST], on)
        public = fields.get("state") == ["public"]
        caught = all_there([nobody, public, missing in unmet, waited > self.waits.settle])
        row.red(
            f"{FIRST} has the option, and `{missing}` is not met",
            f"{fields.get('state')}, {unmet}, {waited:.0f} s",
            caught,
        )

    async def goes_in(self, row: Row, names: Sequence[str], since: float):
        """Each one a wait after all else was met, by what it said itself."""
        times = await self.isolated(row, names, since, self.waits.settle + 300)
        for name in names:
            left = times[name][0]
            met = met_since(self.machines[name].states, since, left)
            row.within(
                f"{name}, from the last condition to leaving",
                None if met is None else left - met,
                self.waits.settle - LATE,
                self.waits.settle + LATE,
            )

    async def r7_one_by_one(self):
        row, begun = self.row("R7"), time.time()
        goes_on = self.meanwhile(row, (), begun)
        others_judged = self.watch_the_others(row, "one restart after the other")
        row.tell("each relay alone, which operators test before this", NOT_HERE)
        for name in self.others(FIRST):
            done = await self.turn_on(row, name)
            await self.first_block(
                row, f"until {name} makes a block after its restart", name, done.started, 180, 180
            )
        others_judged()
        await self.goes_in(row, [FIRST], self.first_on)
        await self.goes_in(row, self.others(FIRST), begun)
        entered = time.time()
        output = await asyncio.gather(*(self.ordered(n, "isolation-status") for n in self.seats))
        states = [fields_of(one).get("state") for one in output]
        row.check("isolation-status of all", states, "isolated", states == [["isolated"]] * 6)
        await self.check_messages(row, 1)
        gone = self.leavers(self.seats, entered)
        row.check("returns once all are in", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(goes_on)

    async def r8_off_and_on(self):
        row, begun = self.row("R8"), time.time()
        goes_on = self.meanwhile(row, (), begun)
        asked = time.time()
        _ = await asyncio.gather(*(self.ordered(n, "set-isolation off") for n in self.seats))

        async def public(name: str) -> bool:
            fields = fields_of(await self.ordered(name, "isolation-status"))
            return fields.get("state") == ["public"] and "not-off" in fields.get("unmet", [])

        await self.needed(row, "from the command to public", self.seats, public, asked, OFF)
        await self.messages(row, "while all are public again")
        since = time.time()
        _ = await asyncio.gather(*(self.ordered(n, "set-isolation auto") for n in self.seats))
        await self.goes_in(row, self.seats, since)
        await self.messages(row, "after all are isolated again")
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(goes_on)

    @override
    def whole_plan(self) -> list[rehearsal.Stage]:
        return [
            (
                self.r1_r2_upgrade,
                {
                    "R1": "upgraded one by one, and the set changes halfway",
                    "R2": "one goes back to the old release, and forth again",
                },
            ),
            (self.r3_not_all_upgraded, {"R3": "a proposal while one is not upgraded"}),
            (self.r4_parameter, {"R4": "the contract, and parameter 46 in two rounds"}),
            (self.r5_left_behind, {"R5": "parameter 46 while one is not upgraded"}),
            (self.r6_register, {"R6": "all validators and two relays register"}),
            (self.r7_one_by_one, {"R7": "the isolation is turned on one by one"}),
            (self.r8_off_and_on, {"R8": "all off with one command each, and on again"}),
        ]


if __name__ == "__main__":
    rehearsal.main(Rollout, __doc__)
