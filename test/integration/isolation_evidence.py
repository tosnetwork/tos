"""What the rehearsal of the isolation concludes from what it saw.

Nothing here needs a node, a right or a package, so test_isolation_evidence.py runs everywhere.
What was not seen is never good: a counter, a log or a state with a hole in it decides nothing.
"""

import hashlib
import json
import math
import os
import re
import stat
import struct
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from statistics import NormalDist
from typing import Any, BinaryIO

# Of the rehearsal, in seconds: the longest time without a new block, and the longest time in
# which a counter or a state may go unread.
INTERVAL = 5
LONGEST_GAP = 10
# Of a log, what is compared at each look to see that it is still the same.
KNOWN_BYTES = 4096
# Heights of two nodes are compared only if they were read within this time.
TOGETHER = 3

# The result.


NO_RED = {
    "A2": "it is itself the red control of A5: the same measurements, and they have to find something",
    "C0": "it only prepares the load",
}


class Stopped(Exception):
    """The run must not go on."""


@dataclass
class Check:
    what: str
    measured: str
    limit: str
    # None: it could not be measured.
    good: bool | None
    red: bool


class Row:
    """One row of the plan."""

    def __init__(self, name: str, title: str):
        self.name: str = name
        self.title: str = title
        # Why no red control is possible, if none is.
        self.no_red: str = NO_RED.get(name, "")
        self.finished: bool = False
        self.checks: list[Check] = []

    def check(self, what: str, measured: object, limit: str, good: bool | None):
        self.checks.append(Check(what, str(measured), limit, good, red=False))

    def red(self, what: str, measured: object, caught: bool | None):
        """A red control. `caught` says that the check failed, as it has to."""
        limit = "the check has to fail"
        self.checks.append(Check(what, str(measured), limit, caught, red=True))

    def at_most(self, what: str, measured: float | None, limit: float):
        shown = "not measured" if measured is None else f"{measured:.1f} s"
        good = None if measured is None else measured <= limit
        self.check(what, shown, f"at most {limit} s", good)

    def within(self, what: str, measured: float | None, low: float, high: float):
        shown = "not measured" if measured is None else f"{measured:.1f} s"
        good = None if measured is None else low <= measured <= high
        self.check(what, shown, f"{low} to {high} s", good)

    def verdict(self, with_red: bool) -> str:
        if not self.finished or any(check.good is False for check in self.checks):
            return "FAIL"
        controls = [check for check in self.checks if check.red]
        if (
            len(controls) == len(self.checks)
            or any(check.good is None for check in self.checks)
            or (with_red and not controls and not self.no_red)
        ):
            return "NOT DECIDED"
        return "PASS"


# Where this process is.

NAMESPACES = ("user", "net", "mnt", "pid")


def namespaces() -> dict[str, str]:
    return {kind: os.readlink(f"/proc/self/ns/{kind}") for kind in NAMESPACES}


def announce_parent() -> int:
    """A pipe, to be inherited, that says which namespaces the process is in that makes others."""
    reader, writer = os.pipe()
    os.write(writer, json.dumps(namespaces()).encode())
    os.close(writer)
    os.set_inheritable(reader, True)
    return reader


def read_parent(number: str) -> dict[str, str]:
    """What the parent said. A number left over in the environment is not a pipe with an answer."""
    try:
        reader = int(number)
        if reader < 3 or not stat.S_ISFIFO(os.fstat(reader).st_mode):
            raise ValueError
        os.set_blocking(reader, False)
        said = json.loads(os.read(reader, 4096))
        os.close(reader)
    except (ValueError, OSError) as error:
        raise Stopped("no parent says which namespaces it is in") from error
    if not isinstance(said, dict):
        raise Stopped("no parent says which namespaces it is in")
    return said


def prove_own_world(parent: Mapping[str, str], own: Mapping[str, str], process_id: int):
    """Before anything is changed: every namespace is another one than the parent's, and this is
    the first process in them."""
    shared = [kind for kind in NAMESPACES if not parent.get(kind) or parent[kind] == own[kind]]
    if shared or process_id != 1:
        raise Stopped(f"not in namespaces of its own: {shared or 'not the first process'}")


# What is recorded.


def none_sent(packets: Iterable[int | None]) -> bool | None:
    counts = list(packets)
    return False if any(counts) else None if None in counts else True


def all_sent(packets: Iterable[int | None]) -> bool | None:
    counts = list(packets)
    return False if 0 in counts else None if None in counts else True


class Counters:
    """The readings of counters that only grow. A reading that failed is simply not there."""

    def __init__(self):
        # When it was asked for, when the answer was there, and the answer.
        self.readings: list[tuple[float, float, dict[str, int]]] = []

    def add(self, asked: float, answered: float, values: dict[str, int]):
        self.readings.append((asked, answered, values))

    def grew(self, counter: str, start: float, end: float) -> int | None:
        """How much it grew from the first reading after `start` to the first one after `end`.
        None if there is no reading at one of the two, or a hole or a new beginning between."""
        used = [r for r in self.readings if r[0] >= start]
        last = next((i for i, r in enumerate(used) if r[0] >= end), None)
        if last is None or last == 0:
            return None
        used = used[: last + 1]
        if used[0][0] - start > LONGEST_GAP or used[-1][0] - end > LONGEST_GAP:
            return None
        if any(b[1] - a[0] > LONGEST_GAP for a, b in pairwise(used)):
            return None
        values = [r[2].get(counter) for r in used]
        known = [v for v in values if v is not None]
        if len(known) != len(values) or any(b < a for a, b in pairwise(known)):
            return None
        return known[-1] - known[0]


class Tail:
    """The whole lines that a log has got since the last look, also if the log was rotated.

    The file stays open, so that the end of a rotated one can still be read."""

    def __init__(self, path: Path):
        self.path: Path = path
        self.rotated: Path = path.with_name(path.name + ".old")
        self.file: BinaryIO | None = None
        self.offset: int = 0
        self.rest: bytes = b""
        # The first bytes, and those before the offset.
        self.head: bytes = b""
        self.last: bytes = b""
        # Something was written that this never saw.
        self.lost: bool = False

    @staticmethod
    def identity(path: Path) -> tuple[int, int] | None:
        try:
            found = path.stat()
        except FileNotFoundError:
            return None
        return found.st_dev, found.st_ino

    @property
    def complete(self) -> bool:
        return self.file is not None and not self.lost

    def close(self):
        if self.file is not None:
            self.file.close()
            self.file = None

    def _same_so_far(self) -> bool:
        """Whether what was read is still there. The log only grows; if it was cut in place, even
        if it is longer again by now, its beginning or what is before the offset has changed."""
        assert self.file is not None
        for at, known in ((0, self.head), (self.offset - len(self.last), self.last)):
            self.file.seek(at)
            if self.file.read(len(known)) != known:
                return False
        return True

    def _read(self) -> bytes:
        assert self.file is not None
        self.file.seek(self.offset)
        data = self.file.read()
        # Checked after reading, so that these bytes are known to follow the earlier ones.
        if not self._same_so_far():
            self.lost = True
            self._from_the_start()
            self.file.seek(0)
            data = self.file.read()
        self.head += data[: KNOWN_BYTES - len(self.head)]
        self.last = (self.last + data)[-KNOWN_BYTES:]
        self.offset += len(data)
        return data

    def _from_the_start(self):
        self.offset = 0
        self.head = self.last = b""

    def lines(self) -> list[bytes]:
        if self.file is None:
            try:
                self.file = self.path.open("rb")
            except FileNotFoundError:
                return []
        held = os.fstat(self.file.fileno())
        now = self.identity(self.path)
        # In this order: once there is a new file, nobody writes to the old one.
        data = self._read()
        if now is not None and now != (held.st_dev, held.st_ino):
            if self.identity(self.rotated) != (held.st_dev, held.st_ino):
                # Another one was there in between, or this one was removed.
                self.lost = True
            self.file.close()
            self.file = self.path.open("rb")
            self._from_the_start()
            data += self._read()
        whole, _, self.rest = (self.rest + data).rpartition(b"\n")
        return whole.splitlines()


@dataclass
class Returns:
    """The validators that went back to the public network, according to their logs."""

    found: list[str]
    complete: bool

    @property
    def none(self) -> bool | None:
        return False if self.found else True if self.complete else None

    def __str__(self) -> str:
        return ", ".join(self.found) or ("none" if self.complete else "a log has a hole")


class Watch:
    """When a node was seen, and when it could not be: while it was stopped or paused."""

    def __init__(self):
        self.seen: list[float] = []
        # It is not there before its first start.
        self.away: list[tuple[float, float]] = [(0.0, math.inf)]

    def leaves(self, at: float):
        if self.away[-1][1] != math.inf:
            self.away.append((at, math.inf))

    def is_back(self, at: float):
        self.away[-1] = (self.away[-1][0], at)

    def longest_gap(self, start: float, end: float) -> float:
        """The longest time in which nobody saw it though it was there."""
        marks = [start, *(t for t in self.seen if start < t < end), end]
        longest = 0.0
        for a, b in pairwise(marks):
            hidden = sum(max(0.0, min(b, e) - max(a, s)) for s, e in self.away)
            longest = max(longest, b - a - hidden)
        return longest


class Lacking:
    """How long something has been wrong. Not knowing neither begins nor ends it."""

    def __init__(self):
        self.since: float | None = None

    def look(self, at: float, wrong: bool | None) -> float:
        if wrong:
            self.since = at if self.since is None else self.since
            return at - self.since
        if wrong is False:
            self.since = None
        return 0.0


class Chain:
    """The heights, from all nodes together."""

    def __init__(self):
        self.best: dict[int, int] = {-1: 0, 0: 0}
        self.grew: dict[int, list[float]] = {-1: [], 0: []}
        self.asked: list[float] = []
        self.hashes: dict[int, bytes] = {}

    def seen(self, at: float, seqno: int, root_hash: bytes, shard: int):
        known = self.hashes.setdefault(seqno, root_hash)
        if known != root_hash:
            raise Stopped(f"two masterchain blocks of height {seqno}")
        self.asked.append(at)
        for chain, height in ((-1, seqno), (0, shard)):
            if height > self.best[chain]:
                self.best[chain] = height
                self.grew[chain].append(at)

    @staticmethod
    def longest(times: list[float], start: float, end: float) -> float:
        marks = [start, *(t for t in times if start < t < end), end]
        return max(b - a for a, b in pairwise(marks))

    def interval(self, start: float, end: float) -> float | None:
        """The longest time in which one of the chains did not grow; None if nobody looked."""
        worst = max(self.longest(self.grew[chain], start, end) for chain in (-1, 0))
        return None if self.longest(self.asked, start, end) > INTERVAL / 2 else worst


# How the consensus went, from the session logs of the validators.


def share_of(values: Iterable[float], share: float = 0.95) -> float | None:
    """The value that this share of the values does not exceed."""
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * share))] if ordered else None


@dataclass
class Session:
    chain: int = 0
    leaders: int = 0
    slots_per_window: int = 0
    places: dict[str, int] = field(default_factory=dict)


@dataclass
class Period:
    """What is compared between a time without load and one with it. None: not measured."""

    receive_to_vote: float | None
    windows_led: int
    windows_skipped: int
    interval: dict[int, float | None]
    longest: dict[int, float | None]
    received_to_final: float | None

    @property
    def skipped(self) -> float | None:
        return self.windows_skipped / self.windows_led if self.windows_led else None


Slot = tuple[str, int]


class Consensus:
    def __init__(self):
        self.sessions: dict[str, Session] = defaultdict(Session)
        self.received: dict[str, dict[Slot, float]] = defaultdict(dict)
        self.voted: dict[str, dict[Slot, float]] = defaultdict(dict)
        # The first of all validators.
        self.accepted: dict[Slot, float] = {}
        self.accepted_by: dict[str, set[Slot]] = defaultdict(set)
        self.final: dict[Slot, float] = {}
        self.blocks: dict[Slot, tuple[int, int]] = {}
        self.unread: int = 0

    def read(self, name: str, line: bytes):
        if b'"consensus.stats.events"' not in line:
            return
        try:
            record = json.loads(line)
            for entry in record["events"]:
                self._event(name, record["id"], float(entry["ts"]), entry["event"])
        except (ValueError, KeyError, TypeError):
            self.unread += 1

    def _event(self, name: str, session: str, at: float, event: dict[str, Any]):
        def first(times: dict[Slot, float], slot: int):
            times[session, slot] = min(at, times.get((session, slot), at))

        kind = event["@type"]
        if kind == "consensus.stats.id":
            known = self.sessions[session]
            known.chain = int(event["workchain"])
            known.leaders = int(event["total_validators"])
            known.slots_per_window = int(event["slots_per_leader_window"])
            known.places[name] = int(event["idx"])
        elif kind == "consensus.stats.candidateReceived":
            slot = event["id"]["slot"]
            first(self.received[name], slot)
            if block := event["block"].get("id"):
                self.blocks[session, slot] = (int(block["workchain"]), int(block["seqno"]))
        elif kind == "consensus.stats.blockAccepted":
            first(self.accepted, event["id"]["slot"])
            self.accepted_by[name].add((session, event["id"]["slot"]))
        elif kind == "consensus.simplex.stats.voted":
            if event["vote"]["@type"] == "consensus.simplex.notarizeVote":
                first(self.voted[name], event["vote"]["id"]["slot"])
        elif kind == "consensus.simplex.stats.certObserved":
            if event["vote"]["@type"] == "consensus.simplex.finalizeVote":
                first(self.final, event["vote"]["id"]["slot"])

    def _windows(self, name: str, start: float, end: float) -> tuple[int, int] | None:
        """The leader windows of this validator, and how many of them brought no block. Only
        those between two blocks count: before and after them the session may not have run. None if
        its place in a session is not known."""
        slots: dict[str, set[int]] = defaultdict(set)
        for (session, slot), at in self.accepted.items():
            if start <= at <= end:
                slots[session].add(slot)
        led = skipped = 0
        for session, found in slots.items():
            known = self.sessions[session]
            place = known.places.get(name, -1)
            left = set(range(known.leaders)) - set(known.places.values())
            if place < 0 and len(left) == 1:
                # It never spoke in this session. The place is the one nobody else has.
                place = left.pop()
            if place < 0 or not known.slots_per_window:
                return None
            fruitful = {slot // known.slots_per_window for slot in found}
            mine = [
                window
                for window in range(min(fruitful), max(fruitful) + 1)
                if window % known.leaders == place
            ]
            led += len(mine)
            skipped += sum(window not in fruitful for window in mine)
        return led, skipped

    def spoke(self, names: Iterable[str], start: float, end: float) -> bool:
        """Whether the log of each of them has nearly all the blocks that any of them accepted. If
        not, the times of the network would be those of the few that spoke."""
        slots = {slot for slot, at in self.accepted.items() if start <= at <= end}
        return all(len(slots & self.accepted_by[name]) >= 0.95 * len(slots) for name in names)

    def period(self, name: str, others: Sequence[str], start: float, end: float) -> Period:
        if not self.accepted or not others or not self.spoke(others, start, end):
            nothing = {-1: None, 0: None}
            return Period(None, 0, 0, dict(nothing), dict(nothing), None)
        # A block that it did not receive or did not vote for took it longer than any other.
        received, voted = self.received[name], self.voted[name]
        waits = [
            voted[slot] - received[slot] if slot in voted and slot in received else math.inf
            for slot, at in self.accepted.items()
            if start <= at <= end
        ]
        interval: dict[int, float | None] = {}
        longest: dict[int, float | None] = {}
        for chain in (-1, 0):
            heights: dict[int, float] = {}
            for slot, at in self.accepted.items():
                block = self.blocks.get(slot)
                if block and block[0] == chain and start <= at <= end:
                    heights[block[1]] = min(at, heights.get(block[1], at))
            times = sorted(heights.values())
            gaps = [b - a for a, b in pairwise([start, *times, end])]
            interval[chain] = share_of(gaps[1:-1])
            longest[chain] = max(gaps) if times else None
        firsts: dict[Slot, float] = {}
        for times_of_one in self.received.values():
            for slot, at in times_of_one.items():
                firsts[slot] = min(at, firsts.get(slot, at))
        finals = [
            at - firsts[slot]
            for slot, at in self.final.items()
            if start <= at <= end and slot in firsts
        ]
        led, skipped = self._windows(name, start, end) or (0, 0)
        return Period(share_of(waits), led, skipped, interval, longest, share_of(finals))


def behind(
    heights: Sequence[tuple[float, str, int]],
    name: str,
    others: Sequence[str],
    start: float,
    end: float,
) -> list[int] | None:
    """How far a validator was behind the best of the others, at each look at it. Its own height
    says nothing about that. None if there was a time without a look at it or at one of them."""
    latest: dict[str, tuple[float, int]] = {}
    times: list[float] = []
    found: list[int] = []
    for at, who, height in heights:
        if at > end:
            break
        latest[who] = (at, height)
        if who != name or at < start:
            continue
        fresh = [latest[o][1] for o in others if o in latest and at - latest[o][0] <= TOGETHER]
        if others and len(fresh) == len(others):
            times.append(at)
            found.append(max(0, max(fresh) - height))
    return found if Chain.longest(times, start, end) <= LONGEST_GAP else None


@dataclass
class Look:
    """The loaded validator and the network in one period."""

    period: Period
    behind: list[int] | None
    # Of its uplink.
    sent: float


def compare(base: Look, load: Look) -> list[tuple[str, str, str, bool | None]]:
    """What the load may cost: the name, both values, the limit, and whether it is kept."""

    def shown(value: float | None) -> str:
        return "not measured" if value is None else f"{value:.4g}"

    def line(what: str, a: float | None, b: float | None, limit: str, most: float | None):
        good = None if a is None or b is None or most in (None, math.inf) else b <= most
        return what, f"{shown(a)} without, {shown(b)} with load", limit, good

    def times(value: float | None, factor: float) -> float | None:
        return None if value is None else value * factor

    def plus(value: float | None, more: float) -> float | None:
        return None if value is None else value + more

    a, b = base.period, load.period

    def far(look: Look, share: float) -> float | None:
        return share_of(look.behind, share) if look.behind else None

    p95, most = far(base, 0.95), far(base, 1)
    result = [
        line("blocks behind, p95", p95, far(load, 0.95), "+1", plus(p95, 1)),
        line("blocks behind, most", most, far(load, 1), "+1", plus(most, 1)),
        line(
            "from a candidate to the vote, p95",
            a.receive_to_vote,
            b.receive_to_vote,
            "x1.2",
            times(a.receive_to_vote, 1.2),
        ),
        line("its windows without a block", a.skipped, b.skipped, "+0.01", plus(a.skipped, 0.01)),
        line(
            "from a candidate to the final certificate, p95",
            a.received_to_final,
            b.received_to_final,
            "x1.2",
            times(a.received_to_final, 1.2),
        ),
    ]
    for chain in (-1, 0):
        one, two = a.interval[chain], b.interval[chain]
        result.append(line(f"interval of chain {chain}, p95", one, two, "x1.2", times(one, 1.2)))
        one, two = a.longest[chain], b.longest[chain]
        result.append(line(f"longest interval of chain {chain}", one, two, "+1 s", plus(one, 1)))
    return result


# The signatures of the loaded validator, from all pairs together. Fixed before there were data.

SIGNATURE_LIMIT = 0.01
# Neighbouring blocks are not independent: the validators keep their places for a masterchain
# session, which is 250 s. So what counts as one observation is a longer time than that.
TIME_BLOCK = 300
PAIRS = 3
MORE_PAIRS = 3
MOST_PAIRS = 9

# Of each time block, the final blocks without the signature, and all.
TimeBlocks = list[tuple[float, int]]


def in_time_blocks(signed: Iterable[tuple[float, float]], start: float, end: float) -> TimeBlocks:
    """From the time of each final block and the share of the stores that have the signature."""
    count = max(1, int((end - start) // TIME_BLOCK))
    missing, total = [0.0] * count, [0] * count
    for at, share in signed:
        place = min(count - 1, max(0, int((at - start) / (end - start) * count)))
        missing[place] += 1 - share
        total[place] += 1
    return list(zip(missing, total, strict=True))


@dataclass
class Interval:
    """A mean and where it lies with a probability of 95 %."""

    mean: float
    low: float
    high: float

    def __str__(self) -> str:
        return f"{self.mean:+.4f}, 95 % between {self.low:+.4f} and {self.high:+.4f}"


def student(freedom: float) -> float:
    """The 97.5 % point of the t distribution, by its expansion around the normal one."""
    z = NormalDist().inv_cdf(0.975)
    return (
        z
        + (z**3 + z) / (4 * freedom)
        + (5 * z**5 + 16 * z**3 + 3 * z) / (96 * freedom**2)
        + (3 * z**7 + 19 * z**5 + 17 * z**3 - 15 * z) / (384 * freedom**3)
        + (79 * z**9 + 776 * z**7 + 1482 * z**5 - 1920 * z**3 - 945 * z) / (92160 * freedom**4)
    )


def missing_share(blocks: TimeBlocks) -> tuple[float, float]:
    """The share without the signature, and the variance of it that the time blocks show."""
    total, count = sum(n for _, n in blocks), len(blocks)
    share = sum(m for m, _ in blocks) / total
    spread = sum((m - share * n) ** 2 for m, n in blocks)
    return share, spread / total**2 * count / (count - 1)


def signature_loss(pairs: Sequence[tuple[TimeBlocks, TimeBlocks] | None]) -> Interval | None:
    """The mean, over all pairs, of how much larger the share without its signature is with the
    load. None if one of them was not measured: no pair is left out."""
    differences: list[float] = []
    variances: list[tuple[float, int]] = []
    for pair in pairs:
        if pair is None or any(len(b) < 2 or not all(n for _, n in b) for b in pair):
            return None
        (quiet, quiet_variance), (loaded, loaded_variance) = map(missing_share, pair)
        differences.append(loaded - quiet)
        variances += [(quiet_variance, len(pair[0]) - 1), (loaded_variance, len(pair[1]) - 1)]
    if not differences:
        return None
    mean, whole = sum(differences) / len(pairs), sum(v for v, _ in variances)
    if whole == 0:
        return Interval(mean, mean, mean)
    freedom = whole**2 / sum(v**2 / f for v, f in variances)
    half = student(freedom) * math.sqrt(whole) / len(pairs)
    return Interval(mean, mean - half, mean + half)


def judge_signatures(loss: Interval | None) -> bool | None:
    if loss is None or loss.low <= SIGNATURE_LIMIT < loss.high:
        return None
    return loss.high <= SIGNATURE_LIMIT


def pairs_to_add(done: int, loss: Interval | None) -> int:
    """More pairs only because it is not decided, always as many, whichever way it leans. A pair
    that was not measured does not get better by others."""
    if loss is None or judge_signatures(loss) is not None:
        return 0
    return min(MORE_PAIRS, MOST_PAIRS - done)


# The archives.

PACKAGE = 0xAE8FDD01
ENTRY = 0x1E8B
BLOCK_NAME = re.compile(r"block_(\((-?\d+),[0-9a-f]+,\d+\):[0-9A-F]{64}:([0-9A-F]{64}))")


def package(data: bytes) -> Iterator[tuple[str, bytes]]:
    """The names and contents of a package of the node. It must be whole."""
    if len(data) < 4 or struct.unpack_from("<I", data)[0] != PACKAGE:
        raise ValueError("not a package")
    at = 4
    while at < len(data):
        if at + 8 > len(data):
            raise ValueError("the package ends in an entry")
        first, size = struct.unpack_from("<II", data, at)
        name_end = at + 8 + (first >> 16)
        if first & 0xFFFF != ENTRY or name_end + size > len(data):
            raise ValueError("the package ends in an entry")
        yield data[at + 8 : name_end].decode(), data[name_end : name_end + size]
        at = name_end + size


def block_ids(data: bytes) -> list[str]:
    found = (BLOCK_NAME.fullmatch(name) for name, _ in package(data))
    return [match[1] for match in found if match]


def archive_problems(data: bytes, wanted: Sequence[str]) -> list[str]:
    """An archive is right if it has just the wanted blocks and each has the hash in its name."""
    problems: list[str] = []
    names: list[str] = []
    try:
        for name, content in package(data):
            if match := BLOCK_NAME.fullmatch(name):
                names.append(match[1])
                if hashlib.sha256(content).hexdigest().upper() != match[3]:
                    problems.append(f"{match[1]} has another content")
    except ValueError as error:
        problems.append(str(error))
    if sorted(names) != sorted(wanted):
        problems.append(f"{len(names)} blocks, not the {len(wanted)} wanted ones")
    return problems


# What the clients that make the load say about it.


def grown(lines: Iterable[str], start: float, end: float) -> dict[str, int] | None:
    """How much the counts of one client grew. They begin anew with each new overlay. None if
    the client was silent for a while."""
    total: dict[str, int] = defaultdict(int)
    before: dict[str, int] = {}
    times = [start]
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        at = float(record["at"])
        if at > end:
            break
        now = {
            f"{kind} {what}": int(count)
            for kind in ("slices", "blocks")
            for what, count in record[kind].items()
        }
        if at >= start:
            times.append(at)
            for key, count in now.items():
                old = before.get(key, 0)
                total[key] += count - old if count >= old else count
        before = now
    if any(b - a > LONGEST_GAP for a, b in pairwise([*times, end])):
        return None
    return dict(total)
