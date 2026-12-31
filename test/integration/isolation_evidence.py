"""What the rehearsal of the isolation concludes from what it saw.

Nothing here needs a node, a right or a package, so test_isolation_evidence.py runs everywhere.
What was not seen is never good: a counter, a log or a state with a hole in it decides nothing.
"""

import asyncio
import base64
import hashlib
import json
import math
import os
import random
import re
import secrets
import signal
import stat
import struct
import subprocess
import time
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from itertools import pairwise
from pathlib import Path
from statistics import fmean, stdev
from typing import Any, BinaryIO, override

# Of the rehearsal, in seconds: the longest time without a new block, and the longest time in
# which a counter or a state may go unread.
INTERVAL = 5
LONGEST_GAP = 10
# After the validators have returned because no relay is left, in seconds: from when on every message
# sent through a public node has to arrive, and the longest time that such a node has no new block.
# Laid down before the first run of a node that keeps them.
WAY_IN = 10
NEXT_BLOCK = 30
# So many messages have to be sent through each public node after that.
ENOUGH = 10
# Of a log, what is compared at each look to see that it is still the same.
KNOWN_BYTES = 4096
# Heights of two nodes are compared only if they were read within this time.
TOGETHER = 3
# Of the disk of the host, which all networks on it share. A small file is written and flushed there so
# often in a second. That takes some thousandths of a second. One that takes longer than SLOW_FLUSH is
# a time in which the disk stood, and two of them with less than SAME_STALL between them are one: what
# lies between was seen by too few flushes to say that the disk went on. If nobody looked for longer
# than that, a stall may have been missed.
FLUSHES_A_SECOND = 2
SLOW_FLUSH = 0.25
SAME_STALL = 2
# Longer times without a block are taken down one by one.
NAMED_GAP = 1.5
# So many networks without load have to stand at the same time before that is the host's doing and not
# their own. One alone may have had a trouble of its own just then, and with four networks at a time a
# loaded one has no more than two others without load.
IDLE_TOGETHER = 2

# The result.


NO_RED = {
    "A2": "it is itself the red control of A5: the same measurements, and they have to find something",
    "C0": "it only prepares the load",
    "D0": "it only prepares the load",
    "D1": "its limits are those of C1, and the red control of C1 is C5",
    "C1L": "C1L against C1 shows whether the check tells two loads apart, and no more",
    "E0": "it only prepares the load",
    "C5": "it is itself the red control of C1",
    "A0": "it only prepares the rows after it",
    "A19": "its checks have their controls in the groups",
    "R2": "it shows what is possible, and forbids nothing",
    "R8": "going back needs no condition; A10 has the control of the command",
    "B9": "it needs a node that forgets its relays when the set changes, and is run once on one",
}


@dataclass(frozen=True)
class Waits:
    """How long a node waits, in seconds: until it goes into the isolation, before the end of a set
    of which it is no member any more, after it was too far behind; and how long the DHT keeps the
    address that it announced."""

    settle: int = 600
    before_end: int = 600
    hold: int = 6 * 3600
    record: int = 3600

    @property
    def named(self) -> dict[str, int]:
        """As an engine for tests names them, where it is told them and where it tells them."""
        return dict(sorted(asdict(self).items()))

    @override
    def __str__(self) -> str:
        return " ".join(f"{name}={value}" for name, value in self.named.items())


USUAL = Waits()
# The hold is so long that its rest can still be told from the usual wait when a halted chain goes on.
SHORT = Waits(settle=60, before_end=60, hold=300, record=300)


@dataclass(frozen=True)
class Elections:
    """When the first set of validators ends after the genesis, how long each later one lasts, and
    how long before the end of a set an election opens and closes."""

    first: int = 5 * 3600
    later: int = 2700
    opens: int = 1380
    closes: int = 780

    @property
    def staking(self) -> float:
        """So long before the end of an election the stakes have to be on their way."""
        return 0.4 * (self.opens - self.closes)


# Where the release says what a node gives.
LIMITS = Path(__file__).parents[2] / "validator/full-node-shard-admission.h"


def default_allowance(source: str) -> int:
    """How many slices a node gives in a second if nobody tells it otherwise, as the release has it."""
    found = re.findall(
        r"^constexpr size_t k_default_ratelimit_heavy = (\d+);$", source, re.MULTILINE
    )
    if len(found) != 1:
        raise ValueError(f"the default of the release is there {len(found)} times and not once")
    return int(found[0])


# So many slices a validator gives in a second to all who ask, as long as nobody tells it otherwise.
HEAVY_ALLOWANCE = default_allowance(LIMITS.read_text())
# And so many the loaded validator of runs C, D and E: more than its line takes. Their limits were laid
# down and measured with it, so the rows keep it whatever the release has.
FULL_ALLOWANCE = 64
# And so many as the node accepts at the least.
LOWERED_ALLOWANCE = 29
# So many whole archives the chain is filled with for the load.
ARCHIVES = 10


@dataclass(frozen=True)
class Group:
    """Some rows of a run on a network of their own."""

    kind: str
    rows: tuple[str, ...]
    elections: Elections = Elections()
    waits: Waits = SHORT
    # Of the runs under load. Of each pair of periods, whether the quiet one comes first; and how
    # many slices the loaded validator gives in a second.
    order: tuple[bool, ...] = ()
    archives: int = ARCHIVES
    allowance: int = HEAVY_ALLOWANCE
    # Of a suite whose networks do not all run at the same time. All waves are run, whatever the ones
    # before have shown.
    wave: int = 1


def balanced(seed: int, networks: int, pairs: int) -> list[tuple[bool, ...]]:
    """For each network which period of a pair comes first. At any time half of the networks have
    the load. Else what disturbs the host for a while would shift all pairs the same way."""
    chance = random.Random(seed)
    turns: list[list[bool]] = []
    for _ in range(pairs):
        turn = [i % 2 == 0 for i in range(networks)]
        chance.shuffle(turn)
        turns.append(turn)
    return list(zip(*turns, strict=True))


# Run D on several networks at once, as many with the full allowance as with the lowered one, and
# each of the two judged by itself. Of four pairs that were measured before, the time until the vote
# varied most against its limit: the ratio had a deviation of 0.16 from pair to pair, and all together
# were 0.09 below the limit. With twelve pairs that is twice the error of their mean. They also have
# over nine hundred windows of the validator with the load, so one that is lost by chance does not
# decide about one in a hundred. More pairs on fewer networks need less room on the disk.
NETWORKS = 4
PAIRS_OF_ONE = 3
# So many networks at once make the disk of the host stand, so half of them run after the others. Each
# wave has as many of one allowance as of the other. Both waves are laid down here, and they are judged
# only together: nothing is said after the first, and there is no third.
WAVES = 2
# The starter of a wave writes there, beside its networks, which ones it starts.
WAVE_LIST = "wave.json"
# And all of a suite with several waves belong to one campaign, laid down here before the first.
CAMPAIGN = "campaign.json"
# Beside it, a line for each wave that was started: its number, when, and the campaign.
STARTED = "started.txt"
# Of the order, drawn before there were any data: of the waves, and of the two short looks.
WAVE_SEED = 20261230
LOWERED_SEED = 20270100
LOOK_SEED = 20261231


def of_run_d(name: str, seed: int, networks: int, pairs: int, **more: Any) -> dict[str, Group]:
    return {
        f"{name}-{i:02}": Group("d", ("D0", "D1"), order=order, **more)
        for i, order in enumerate(balanced(seed, networks, pairs), 1)
    }


# What is joined, and with what else. The groups of one of them may run at the same time.
SUITES: dict[str, dict[str, Group]] = {}
SUITES["ab"] = {
    "a-stretch": Group("a", ("A1", "A2", "A3", "A4", "A5", "A6", "A7")),
    "a-sources": Group("a", ("A1", "A0", "A18", "A12")),
    "a-halts": Group("a", ("A1", "A0", "A8", "A9", "A17", "A10")),
    "a-moves": Group("a", ("A1", "A0", "A13", "A11", "A16", "A14", "A15")),
    "b-pauses": Group("b", ("B0", "B1", "B2", "B3")),
    "b-inside": Group("b", ("B0", "B4")),
    "b-everywhere": Group("b", ("B0", "B5")),
    # A set lasts long enough for all that comes after the change.
    "b-relay": Group("b", ("B0", "B6", "B9", "B11", "B10"), Elections(660, 1800, 300, 120)),
    # B8 registers an address again. That has to be done before the next election opens.
    "b-sets": Group("b", ("B0", "B6", "B9", "B11", "B7", "B8"), Elections(660, 480, 300, 120)),
}
# Whether the loaded validator loses its signatures at all, and whether it still does if it gives
# only as much as the design allows at the least. They are no acceptance.
SUITES["look"] = of_run_d("look", LOOK_SEED, 4, 1, archives=3, allowance=FULL_ALLOWANCE)
SUITES["less"] = of_run_d("less", LOOK_SEED, 4, 1, archives=3, allowance=LOWERED_ALLOWANCE)
SUITES["e"] = {
    "e-served": Group("e", ("E0", "E1", "E2", "E5"), archives=3, allowance=FULL_ALLOWANCE),
    "e-masterchain": Group("e", ("E0", "E3"), archives=3, allowance=FULL_ALLOWANCE),
    "e-shard": Group("e", ("E0", "E4"), archives=3, allowance=FULL_ALLOWANCE),
}
# With the usual waits, so the loaded validator is of the ordinary engine.
SUITES["cd"] = {
    "c-archives": Group("c", ("C0", "C4"), waits=USUAL, allowance=FULL_ALLOWANCE),
    # In the last wave, so that all of C1 comes at the end.
    "c-delayed": Group("c", ("C0", "C5"), waits=USUAL, wave=WAVES, allowance=FULL_ALLOWANCE),
}
for _wave in range(1, WAVES + 1):
    SUITES["cd"] |= of_run_d(
        *(f"d{_wave}", WAVE_SEED + _wave, NETWORKS // WAVES, PAIRS_OF_ONE),
        waits=USUAL,
        wave=_wave,
        allowance=FULL_ALLOWANCE,
    )
    SUITES["cd"] |= of_run_d(
        *(f"l{_wave}", LOWERED_SEED + _wave, NETWORKS // WAVES, PAIRS_OF_ONE),
        waits=USUAL,
        wave=_wave,
        allowance=LOWERED_ALLOWANCE,
    )
# What goes wrong at the hands of an operator, and a network without its directory of addresses. No
# whole run has these rows.
SUITES["more"] = {
    "a-wrong": Group("a", ("A1", "W1", "W2", "W3", "W4")),
    "a-wrong-relay": Group("a", ("A1", "A0", "W5")),
    "a-no-dht": Group("a", ("A1", "A0", "N1", "N2", "N3")),
}
# How the isolation gets to a network that runs: the nodes begin with the release before it, and the
# operators go through all steps. In the second network one validator is forgotten.
SUITES["rollout"] = {
    "r-rollout": Group(
        "r", ("R1", "R2", "R3", "R4", "R6", "R7", "R8"), Elections(600, 420, 300, 120)
    ),
    "r-left-behind": Group("r", ("R5",), Elections(420, 420, 300, 120)),
}
GROUPS = {name: group for suite in SUITES.values() for name, group in suite.items()}


# Not a part of the whole: the program of the operators, with the usual waits.
ALONE = {"usual": Group("a", ("A1", "A0", "A19", "A10"), waits=USUAL)}


def judged_in(group: Group) -> str:
    """The row for the pairs of this network. Those of two allowances are never put together."""
    return "C1L" if group.allowance < FULL_ALLOWANCE else "C1"


def suite_of(run: str) -> str | None:
    """What a group is joined in. None of a whole run and of the usual one."""
    return next((name for name, groups in SUITES.items() if run in groups), None)


class NoCampaign(Exception):
    """What is there is not of one campaign, or not of this one."""


@dataclass(frozen=True)
class Campaign:
    """All waves of one suite, laid down before the first of them. Each wave and each result carries
    its number, so nobody can put together waves of different ones: with a choice, the good wave of
    each could be taken."""

    id: str
    suite: str
    # The commit and the digest of the plan.
    driver: dict[str, str]
    # Where each group runs, below the directory of the campaign.
    directories: dict[str, str]

    @staticmethod
    def begin(suite: str, root: Path, driver: Mapping[str, str]) -> "Campaign":
        if not re.fullmatch("[0-9a-f]{40}", driver["commit"]):
            raise NoCampaign(f"the driver is not as it was committed: {driver['commit']}")
        places = {name: f"{group.wave}/{name}" for name, group in SUITES[suite].items()}
        new = Campaign(secrets.token_hex(16), suite, dict(driver), places)
        root.mkdir(parents=True, exist_ok=True)
        with (root / CAMPAIGN).open("x") as file:
            json.dump(asdict(new), file, indent=1)
        return new

    @staticmethod
    def read(root: Path) -> "Campaign":
        try:
            return Campaign(**json.loads((root / CAMPAIGN).read_text()))
        except (OSError, ValueError, TypeError) as error:
            raise NoCampaign(f"no campaign can be read in {root}: {error}") from error

    @property
    def waves(self) -> list[int]:
        return sorted({int(place.split("/")[0]) for place in self.directories.values()})

    def groups(self, wave: int) -> list[str]:
        return [name for name, place in self.directories.items() if place == f"{wave}/{name}"]

    @staticmethod
    def started(root: Path) -> list[str]:
        path = root / STARTED
        return path.read_text().splitlines() if path.exists() else []

    def begun(self, root: Path) -> list[int]:
        """The waves that have begun, whether they came to an end or not, and also if nothing of them
        is there any more. None of them runs again."""
        started = {line.split()[0] for line in self.started(root)}
        found: list[int] = []
        for wave in self.waves:
            path = root / str(wave) / WAVE_LIST
            if not path.exists():
                if str(wave) in started:
                    found.append(wave)
                continue
            if (whose := json.loads(path.read_text()).get("campaign")) != self.id:
                raise NoCampaign(f"{path} is of the campaign {whose}, not of {self.id}")
            found.append(wave)
        return found

    def begin_wave(self, root: Path, wave: int) -> list[str]:
        """Once, and in order. Returns the groups that have to be started."""
        left = [other for other in self.waves if other not in self.begun(root)]
        if not left or wave != left[0]:
            raise NoCampaign(f"wave {wave} is not the next one, of those that are left: {left}")
        with (root / STARTED).open("a") as file:
            _ = file.write(f"{wave} {time.strftime('%FT%TZ', time.gmtime())} {self.id}\n")
            file.flush()
            os.fsync(file.fileno())
        directory = root / str(wave)
        directory.mkdir(exist_ok=True)
        names = self.groups(wave)
        with (directory / WAVE_LIST).open("x") as file:
            json.dump({"campaign": self.id, "wave": wave, "groups": names}, file)
        return names

    def results(self, root: Path) -> dict[str, dict[str, Any]]:
        """Of all groups that left one. Nothing before all waves have begun, not even of what has
        failed: what a wave shows must not decide whether the next is run."""
        if missing := [wave for wave in self.waves if wave not in self.begun(root)]:
            raise NoCampaign(f"nothing is said before all waves have begun: not {missing}")
        found: dict[str, dict[str, Any]] = {}
        for name, place in self.directories.items():
            path = root / place / "result.json"
            if not path.exists():
                continue
            result = json.loads(path.read_text())
            whose = (result.get("campaign"), result.get("run"), result.get("driver"))
            if whose != (self.id, name, self.driver):
                raise NoCampaign(f"{path} is not of this campaign, group and driver: {whose}")
            found[name] = result
        return found


def campaign_of(run: str, out: Path, driver: Mapping[str, str]) -> str | None:
    """The number of the campaign that this network runs for. A group of run C may also run alone, for
    none. Nobody can join it then."""
    path, group = out.parent / WAVE_LIST, GROUPS[run]
    if not path.exists():
        if group.kind == "d":
            raise NoCampaign(f"{run} measures with others, and there is no {path}")
        return None
    names = json.loads(path.read_text())["groups"]
    if out.name != run or run not in names or not set(names) >= set(wave_of(run)):
        raise NoCampaign(f"{run} measures with others, and {path} does not name them all")
    suite = suite_of(run) or ""
    if len({other.wave for other in SUITES[suite].values()}) == 1:
        return None
    root = out.parent.parent
    campaign = Campaign.read(root)
    if group.wave not in campaign.begun(root) or campaign.directories.get(run) != str(
        out.relative_to(root)
    ):
        raise NoCampaign(f"{out} is no place of the campaign in {root}")
    if campaign.driver != dict(driver) or campaign.suite != suite:
        raise NoCampaign(f"the campaign in {root} is of another driver: {campaign.driver}")
    return campaign.id


def wave_of(run: str) -> list[str]:
    """The networks of run D that measure at the same time as this one."""
    groups = SUITES[suite_of(run) or ""]
    return [n for n, g in groups.items() if g.kind == "d" and g.wave == groups[run].wave]


def commit_of(directory: Path) -> str:
    """The commit that the files there are of. It says so if they are not as they were committed."""
    command = ("git", "-C", str(directory), "describe", "--always", "--abbrev=40", "--exclude=*")
    try:
        done = subprocess.run((*command, "--dirty"), check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError):
        return "not known"
    return done.stdout.strip()


def numbers(names: Mapping[str, Any]) -> dict[str, float]:
    """The constants of a module that are numbers: its limits and its times."""
    return {n: v for n, v in names.items() if n.isupper() and isinstance(v, (int, float))}


def digest_of_plan(suite: str | None, load: Mapping[str, Any]) -> str:
    """Of what is laid down before a suite runs: its groups with the order of the pairs, all
    limits, and the load."""
    groups = {name: asdict(group) for name, group in SUITES.get(suite or "", {}).items()}
    plan = {"groups": groups, "limits": numbers(globals()), "load": load}
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


class Stopped(Exception):
    """The run must not go on."""


class NoEvidence(Stopped):
    """The run cannot go on, and why says nothing about the isolation."""


class NoRoom(NoEvidence):
    """The disk is too full to go on."""


class NoArchives(NoEvidence):
    """There is nothing to make the load with."""


def outcome(verdicts: Collection[str], stopped: Exception | None) -> str:
    """Of the whole run. What was a failure before the room ended stays one."""
    no_evidence = isinstance(stopped, NoEvidence)
    if "FAIL" in verdicts or (stopped is not None and not no_evidence):
        return "FAIL"
    if no_evidence or not verdicts or "NOT DECIDED" in verdicts:
        return "NOT DECIDED"
    return "PASS"


@dataclass
class Check:
    what: str
    measured: str
    limit: str
    # None: it could not be measured.
    good: bool | None
    red: bool
    # If it is decided by checks of another row: its name, and how their names begin.
    see: tuple[str, str] | None = None


def seconds(time: float | None) -> str:
    if time is None:
        return "not measured"
    return "not in time" if math.isinf(time) else f"{time:.1f} s"


def how_long(since: float, limit: float, came: float | None, missing: float | None) -> float | None:
    """How long something took that was waited for. `came` is when it was seen first, and `missing`
    the last moment at which it is certain that it had not come yet. It was too late only if it was
    missing at the limit: infinite if it never came. If nobody could look then, it is not known,
    also if it was seen later: it may have come in between."""
    if came is not None and came - since <= limit:
        return came - since
    if missing is None or missing - since < limit:
        return None
    return math.inf if came is None else came - since


def slowest(took: Iterable[float | None], limit: float) -> float | None:
    """Of several: one that was too late decides, and otherwise one that is not known."""
    times = list(took)
    worst = max((time for time in times if time is not None), default=None)
    if worst is not None and worst > limit:
        return worst
    return None if None in times else worst


class Looks:
    """Whether something happened in time, for each of several by itself: when it was first seen
    there, and when it was last seen missing before that. What comes later does not matter. It is
    all there at any moment, also if the wait is broken off."""

    def __init__(self, names: Iterable[str], since: float, limit: float):
        self.since: float = since
        self.limit: float = limit
        self.names: list[str] = list(names)
        self.came: dict[str, float] = {}
        self.missing: dict[str, float] = {}

    def add(self, name: str, at: float, good: bool):
        if name in self.came:
            return
        (self.came if good else self.missing)[name] = at

    @property
    def open(self) -> list[str]:
        """Those that nobody has seen there yet."""
        return [name for name in self.names if name not in self.came]

    def took(self) -> float | None:
        """How long the slowest of them took, by the rule above."""
        times: list[float | None] = []
        for name in self.names:
            came, missing = self.came.get(name), self.missing.get(name)
            took = how_long(self.since, self.limit, came, missing)
            times.append(took and max(0, took))
        return slowest(times, self.limit)


def in_time(took: float | None, limit: float) -> bool | None:
    return None if took is None else took <= limit


def all_there(found: Iterable[bool | None]) -> bool | None:
    """One that is not there decides, and otherwise one that is not known."""
    answers = list(found)
    return False if False in answers else None if None in answers or not answers else True


class Row:
    """One row of the plan."""

    def __init__(self, name: str, title: str):
        self.name: str = name
        self.title: str = title
        # Why no red control is possible, if none is.
        self.no_red: str = NO_RED.get(name, "")
        self.finished: bool = False
        # It did not end, or did not begin, only because the run had no evidence to go on with.
        self.no_evidence: bool = False
        self.checks: list[Check] = []

    def check(self, what: str, measured: object, limit: str, good: bool | None):
        self.checks.append(Check(what, str(measured), limit, good, red=False))

    def red(self, what: str, measured: object, caught: bool | None):
        """A red control. `caught` says that the check failed, as it has to."""
        limit = "the check has to fail"
        self.checks.append(Check(what, str(measured), limit, caught, red=True))

    def red_in(self, what: str, row: str, checks: str):
        """A red control that is caught if these checks of another row are good."""
        limit = "the check has to fail"
        self.checks.append(Check(what, f"see {row}", limit, None, red=True, see=(row, checks)))

    def tell(self, what: str, measured: object):
        """Something to know that decides nothing."""
        self.check(what, measured, "reported, without a limit", True)

    def at_most(self, what: str, measured: float | None, limit: float):
        shown = seconds(measured)
        good = None if measured is None else measured <= limit
        self.check(what, shown, f"at most {limit} s", good)

    def within(self, what: str, measured: float | None, low: float, high: float):
        shown = seconds(measured)
        good = None if measured is None else low <= measured <= high
        self.check(what, shown, f"{low} to {high} s", good)

    def part_good(self) -> bool | None:
        """Whether all that is known here is good. What another group decides does not count."""
        return all_there(check.good for check in self.checks if not check.see or check.good)

    def part_verdict(self) -> str:
        """Of a row in one group. Its red control may be in another one, so nobody misses it here."""
        if not self.finished and self.part_good() is not False:
            return "NOT DECIDED" if self.no_evidence else "FAIL"
        return {True: "PASS", False: "FAIL", None: "NOT DECIDED"}[self.part_good()]

    def verdict(self, with_red: bool) -> str:
        if any(check.good is False for check in self.checks):
            return "FAIL"
        if not self.finished:
            return "NOT DECIDED" if self.no_evidence else "FAIL"
        controls = [check for check in self.checks if check.red]
        if (
            len(controls) == len(self.checks)
            or any(check.good is None for check in self.checks)
            or (with_red and not controls and not self.no_red)
        ):
            return "NOT DECIDED"
        return "PASS"


def look_up(rows: Mapping[str, Row]):
    """Decides the checks that other rows decide, as far as those are there."""
    for row in rows.values():
        for check in row.checks:
            if check.see is None or check.see[0] not in rows:
                continue
            name, begins = check.see
            seen = [c.good for c in rows[name].checks if c.what.startswith(begins)]
            check.good = all_there(seen)


def describe(row: Row) -> list[str]:
    """Its checks, a line for each."""
    lines: list[str] = []
    for check in row.checks:
        mark = {True: "ok", False: "FAILED", None: "not decided"}[check.good]
        kind = "red control, " if check.red else ""
        lines.append(f"               {mark}: {kind}{check.what}: {check.measured} ({check.limit})")
    return lines


class Joined:
    """The rows of all groups, from the results that each of them wrote. A row that has parts in
    several groups is good only if all of them are, and one red control is enough for it.

    All groups of the suite count, whether they left a result or not. `commit` is that of the program
    that joins: another one may understand a result differently."""

    def __init__(
        self,
        suite: str,
        results: Mapping[str, Mapping[str, Any]],
        commit: str | None = None,
    ):
        self.suite: str = suite
        self.lines: list[str] = []
        self.rows: dict[str, Row] = {}
        # Of each row, for every group that has it: whether it came to its end, and if not,
        # whether that says nothing.
        ends: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
        # The groups that a row has its red controls from.
        self.controls: dict[str, set[str]] = defaultdict(set)
        self.failed: bool = False
        # Whether every group came to its end by itself, with its red controls and a good result.
        same = {
            (json.dumps(r["waits"], sort_keys=True), json.dumps(r["programs"], sort_keys=True))
            for r in results.values()
        }
        self.comparable: bool = len(same) == 1
        if not self.comparable:
            self.lines.append("the groups did not run with the same waits and the same programs")
        drivers = {json.dumps(r.get("driver"), sort_keys=True) for r in results.values()}
        commits = {(r.get("driver") or {}).get("commit", "not known") for r in results.values()}
        if len(drivers) > 1 or not all(re.fullmatch("[0-9a-f]{40}", one) for one in commits):
            self.comparable = False
            self.lines.append(f"not all are of one driver with one plan: {sorted(commits)}")
        if commit is not None and commits != {commit}:
            self.comparable = False
            self.lines.append(f"joined by {commit}, and that is not the driver that ran")
        groups = SUITES[suite]
        for wave in sorted({plan.wave for plan in groups.values()}):
            began = {
                result.get("began")
                for group, result in results.items()
                if SUITES[suite][group].kind == "d" and SUITES[suite][group].wave == wave
            }
            if len(began) > 1 or None in began:
                self.comparable = False
                self.lines.append(f"the networks of wave {wave} did not measure at the same time")
        for name, result in results.items():
            waits = " ".join(f"{what}={value}" for what, value in result["waits"].items())
            self.lines.append(f"{name} ran with the waits {waits}")
        self.passed: bool = results.keys() >= groups.keys()
        for group, plan in groups.items():
            result = results.get(group)
            if result is None:
                self.lines.append(f"{group} has no result")
                for name in (*plan.rows, *([judged_in(plan)] if plan.kind == "d" else [])):
                    ends[name].append((False, True))
                    _ = self.rows.setdefault(name, Row(name, f"see {group}"))
                continue
            self.failed |= result["result"] == "FAIL"
            if result["result"] != "PASS":
                self.lines.append(f"{group} for itself is {result['result']}")
            if not result["programs_kept"]:
                self.lines.append(f"the programs of {group} were changed while it was going on")
            good = result["result"] == "PASS" and result["programs_kept"]
            self.passed &= good and result["red_controls"] and not result["stopped"]
            if result["stopped"]:
                self.lines.append(f"{group} stopped: {result['stopped']}")
            if not result["red_controls"]:
                self.lines.append(f"{group} ran without the red controls")
            for part in result["rows"]:
                name = str(part["row"])
                row = self.rows.setdefault(name, Row(name, str(part["title"])))
                row.title = str(part["title"]) or row.title
                if part["planned"]:
                    end = bool(part["finished"]), bool(part["no_evidence"])
                    ends[name].append(end)
                    if name == "D1":
                        ends[judged_in(plan)].append(end)
                for check in part["checks"]:
                    known: dict[str, Any] = dict(check)
                    known["see"] = known["see"] and tuple(known["see"])
                    row.checks.append(Check(**known))
                    row.checks[-1].measured += f" [{group}]"
                    if check["red"]:
                        self.controls[name].add(group)
        # The periods without load, with the network that each is of.
        self.quiet: list[tuple[str, Look]] = [
            (group, Look.read(pair[0]["look"]))
            for group, result in results.items()
            for pair in result.get("pairs", [])
            if pair
        ]
        # What each of the two loads broke, for the comparison of the two.
        self.broken: dict[str, list[str] | None] = {}
        for name in ("C1", "C1L"):
            if loaded := [g for g, p in groups.items() if p.kind == "d" and judged_in(p) == name]:
                self.judge_the_load(name, {g: results.get(g, {}).get("pairs", []) for g in loaded})
        if len(self.broken) == 2:
            self.rows["C1L"].tell(
                "C1L against C1 shows whether the check tells two loads apart: limits not kept",
                ", ".join(
                    f"{name}: {'not decided' if broken is None else broken or 'none'}"
                    for name, broken in self.broken.items()
                ),
            )
        look_up(self.rows)
        for name, row in self.rows.items():
            row.finished = bool(ends[name]) and all(end for end, _ in ends[name])
            row.no_evidence = all(end or nothing for end, nothing in ends[name])

    def judge_the_load(self, name: str, networks: Mapping[str, Sequence[Any]]):
        """What needs the pairs of all networks with one allowance."""
        row = self.rows.setdefault(name, Row(name, ""))
        allowance = LOWERED_ALLOWANCE if name == "C1L" else FULL_ALLOWANCE
        row.title = f"what the load costs with {allowance} slices a second, all its pairs together"
        self.broken[name] = None
        tallies: list[list[Pair]] = [
            [pair and (Tally(**pair[0]["tally"]), Tally(**pair[1]["tally"])) for pair in pairs]
            for pairs in networks.values()
        ]
        row.tell(
            f"final certificates without its signature, more with load, {len(networks)} networks; "
            f"{NO_CONDITION}",
            shown_loss(loss_of_networks(tallies)),
        )
        looks = {
            f"{group}, pair {number}": pair and [Look.read(period["look"]) for period in pair]
            for group, pairs in networks.items()
            for number, pair in enumerate(pairs, 1)
        }
        known = [look for look in looks.values() if look]
        if not known or len(known) < len(looks) or not all(networks.values()):
            row.check("pairs", f"{len(known)} measured", "all of all networks", None)
            return
        quiet, loaded = (Look.of_all([pair[i] for pair in known]) for i in (0, 1))
        both = {where: pair for where, pair in looks.items() if pair}
        # Of the networks with either allowance: without load they are all the same.
        elsewhere = {
            where: [look for other, look in self.quiet if not where.startswith(f"{other},")]
            for where in both
        }
        checks = compare(both, elsewhere)
        for check in checks:
            row.check(*check)
        for told in certificates(quiet.period, loaded.period):
            row.tell(*told)
        if all(good is not None for *_, good in checks):
            self.broken[name] = [what for what, *_, good in checks if not good]
        enough = len(networks) >= NETWORKS and all(
            len(pairs) == PAIRS_OF_ONE for pairs in networks.values()
        )
        row.tell(
            f"times without a block above {NAMED_GAP} s, in UTC",
            named_gaps(both, elsewhere) or "none",
        )
        row.check(
            "networks and pairs",
            f"{len(networks)} and {len(known)}",
            f"at least {NETWORKS} networks with {PAIRS_OF_ONE} pairs each",
            enough or None,
        )
        # One bad pair can hide among so many.
        broken = {
            where: [
                f"{what}: {measured}"
                for what, measured, _, good in compare({"": pair}, {"": elsewhere[where]})
                if not good
            ]
            for where, pair in both.items()
        }
        worst = max(broken, key=lambda where: len(broken[where]))
        row.tell(
            "the worst pair, by the limits that it alone does not keep", (worst, broken[worst])
        )

    def verdict(self) -> str:
        verdicts = [row.verdict(with_red=True) for row in self.rows.values()]
        if self.failed or "FAIL" in verdicts:
            return "FAIL"
        good = self.comparable and self.passed and set(verdicts) == {"PASS"}
        return "PASS" if good else "NOT DECIDED"

    def text(self) -> str:
        lines = [f"{self.suite}, joined from its groups", *self.lines]
        for name in sorted(self.rows, key=lambda name: (name[0], int(name[1:].rstrip("L")), name)):
            row = self.rows[name]
            lines.append(f"{row.verdict(with_red=True):<12} {name:<4} {row.title}")
            if not row.finished:
                lines.append("               did not run to its end in every group")
            if row.no_red:
                lines.append(f"               no red control: {row.no_red}")
            if caught := self.controls.get(name):
                lines.append(
                    f"               its red controls are from {', '.join(sorted(caught))}"
                )
            lines += describe(row)
        verdict = self.verdict()
        lines.append(
            f"ISOLATION_REHEARSAL_{'OK' if verdict == 'PASS' else verdict.replace(' ', '_')}"
        )
        return "\n".join(lines)


def keep_failures(row: Row, judge: Callable[[Row], object]):
    """Judges by what is known when the run has to end. What has already broken a limit stays a
    failure. All the rest was not looked at to its end, and says nothing."""
    trial = Row(row.name, row.title)
    try:
        judge(trial)
    except Exception as error:
        row.check("what happened before the stop", repr(error), "readable", None)
    row.checks += [
        replace(check, what=f"before the stop: {check.what}")
        for check in trial.checks
        if check.good is False and not check.red
    ]


@dataclass
class Sent:
    """A user message through one public node: when it went out, and how long until it was on chain:
    infinite if it was refused or lost, None as long as that is not known."""

    at: float
    took: float | None = None


@dataclass
class PublicNode:
    """What was seen of one public node after all relays were gone."""

    name: str
    # From when on it has to work: the last return, or for a node that was started after that, the
    # moment when it is in step with the chain.
    ready: float | None = None
    sent: list[Sent] = field(default_factory=list)
    # No message goes out from then on.
    until: float = math.inf
    # Each time when it said how high it is, and those of them at which it had a new block of the
    # masterchain. Between two answers nobody knows.
    seen: list[float] = field(default_factory=list)
    blocks: list[float] = field(default_factory=list)
    # As of the last answer.
    in_step: bool | None = None
    # When nobody looked any more.
    watched: float = math.inf

    def longest_without_a_block(self, until: float) -> tuple[float, float] | None:
        """The longest time in which it was seen to stand still, and the longest between two new
        blocks. The second one is the longer one where answers are missing."""
        if self.ready is None:
            return None
        since = self.ready
        times = [since, *(at for at in self.blocks if since < at < until), until]
        still = [
            max((at for at in self.seen if before <= at < after), default=before) - before
            for before, after in pairwise(times)
        ]
        return max(still), max(after - before for before, after in pairwise(times))


def all_arrived(took: Sequence[float | None]) -> bool | None:
    """Of messages: a time, infinite if one was refused or lost, or None if that is not known."""
    return False if math.inf in took else None if None in took else True


def none_arrived(took: Sequence[float | None]) -> bool | None:
    """The same for messages that must not arrive: one that did is enough, whatever is not known."""
    if any(t is not None and t < math.inf for t in took):
        return False
    return None if None in took else True


def arrivals(took: Sequence[float | None]) -> str:
    arrived = [t for t in took if t is not None and t < math.inf]
    unknown = f", {took.count(None)} not known" if None in took else ""
    return f"{len(arrived)} of {len(took)}{unknown}, slowest {max(arrived, default=0):.0f} s"


def judge_way_in(row: Row, node: PublicNode, back: float, now: float):
    """Whether users get in and see the chain through this node, though there is no relay. A message
    goes out once, so those before the return are lost. That is so by design: they are counted."""
    now = min(now, node.watched)
    early = [m for m in node.sent if m.at < back]
    soon = [m for m in node.sent if back <= m.at and (not node.ready or m.at < node.ready + WAY_IN)]
    counted = [m for m in node.sent if node.ready and m.at >= max(node.ready + WAY_IN, back)]
    for what, some in (
        ("before the last return, lost by design", early),
        ("after it and before the limit", soon),
    ):
        row.tell(f"{node.name}: messages sent {what}, on chain", arrivals([m.took for m in some]))
    took = [m.took for m in counted]
    good = all_arrived(took)
    row.check(
        f"{node.name}: messages sent from {WAY_IN} s after it has to work on, on chain",
        arrivals(took),
        f"all, and at least {ENOUGH}",
        None if good and len(took) < ENOUGH else good,
    )
    still, longest = node.longest_without_a_block(now) or (0, math.inf)
    row.check(
        f"{node.name}: longest time without a new block",
        "not known" if longest == math.inf else f"{longest:.1f} s, seen for {still:.1f} s of them",
        f"at most {NEXT_BLOCK} s",
        False if still > NEXT_BLOCK else True if longest <= NEXT_BLOCK else None,
    )
    fresh = bool(node.seen) and now - node.seen[-1] <= LONGEST_GAP
    in_step = node.in_step if fresh else None
    shown = "not known" if in_step is None else in_step
    row.check(f"{node.name}: in step with the chain at the end", shown, "yes", in_step)


def judge_stream(
    row: Row,
    relay: str,
    sent: Sequence[Sent],
    limit: float,
    silence: float,
    changes: Sequence[float | None],
    around: float,
):
    """Messages that only one relay was given, each of them once, one after the other all the time.
    That says something about the `changes` only if there was no longer silence from `around` seconds
    before the first of them until as long after the last. None: nobody knows when that one was."""
    took = [message.took for message in sent]
    row.check(
        f"messages given only to {relay}, on chain within {limit} s",
        arrivals(took),
        "all",
        all_arrived(took) if took else None,
    )
    what = f"longest time without one, from {around} s before the first change to {around} s after the last"
    known = [at for at in changes if at is not None]
    if not known or len(known) < len(changes):
        row.check(what, "not known when they were", f"at most {silence} s", None)
        return
    begin, end = min(known) - around, max(known) + around
    times = [begin, *sorted(m.at for m in sent if begin < m.at < end), end]
    longest = max(after - before for before, after in pairwise(times))
    row.check(
        what, f"{longest:.1f} s", f"at most {silence} s", True if longest <= silence else None
    )


def judge_single(row: Row, took: Sequence[float | None], limit: float):
    """Messages that went out once each. `took` has those that are known by now."""
    took = [math.inf if t is not None and t > limit else t for t in took]
    row.check(
        f"messages sent once right after the new set, on chain within {limit} s",
        arrivals(took),
        "all",
        all_arrived(took),
    )


def judge_window(row: Row, made: float | None, seen: float, sent: Sequence[float], gap: float):
    """Whether they went out so early that one could get lost. That they all arrive says nothing
    otherwise, and it is no failure either."""
    if made is None or not sent:
        row.check("when they were sent", "not known", f"at most {gap} s after the key block", None)
        return
    row.tell("the public node has the new set", f"{seen - made:.2f} s after its key block")
    row.check(
        "when they were sent",
        ", ".join(f"{at - made:.2f}" for at in sent) + " s after the key block",
        f"at most {gap} s",
        True if made <= min(sent) and max(sent) <= made + gap else None,
    )


# Where this process is.

NAMESPACES = ("user", "net", "mnt", "pid")


def namespaces() -> dict[str, str]:
    return {kind: os.readlink(f"/proc/self/ns/{kind}") for kind in NAMESPACES}


def end_by_signals_again():
    """`unshare` ignores or blocks these two while it waits, and what it starts inherits that. A
    node would then not end when it is told to, but be killed half a minute later."""
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, (signal.SIGTERM, signal.SIGINT))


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
        If there is no reading at one of the two, or a hole or a new beginning between, only what
        was seen for certain counts, and it is None if that is nothing. That is a lower bound, so
        compare the result with zero only: against a higher limit it could pass by mistake."""
        certain = self.at_least(counter, start, end) or None
        used = [r for r in self.readings if r[0] >= start]
        last = next((i for i, r in enumerate(used) if r[0] >= end), None)
        if last is None or last == 0:
            return certain
        used = used[: last + 1]
        if used[0][0] - start > LONGEST_GAP or used[-1][0] - end > LONGEST_GAP:
            return certain
        if any(b[1] - a[0] > LONGEST_GAP for a, b in pairwise(used)):
            return certain
        values = [r[2].get(counter) for r in used]
        known = [v for v in values if v is not None]
        if len(known) != len(values) or any(b < a for a, b in pairwise(known)):
            return certain
        return known[-1] - known[0]

    def at_least(self, counter: str, start: float, end: float = math.inf) -> int:
        """How much it grew for certain in that time, whatever may be missing."""
        used = (r for r in self.readings if r[0] >= start and r[1] <= end)
        known = [r[2][counter] for r in used if counter in r[2]]
        return sum(max(0, b - a) for a, b in pairwise(known))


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

    def hidden(self, start: float, end: float) -> float:
        """How much of that time it was away."""
        return sum(max(0.0, min(end, e) - max(start, s)) for s, e in self.away)

    def longest_gap(self, start: float, end: float) -> float:
        """The longest time in which nobody saw it though it was there."""
        marks = [start, *(t for t in self.seen if start < t < end), end]
        longest = 0.0
        for a, b in pairwise(marks):
            longest = max(longest, b - a - self.hidden(a, b))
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
        # When each got a new best height, and which one.
        self.grew: dict[int, list[float]] = {-1: [], 0: []}
        self.tops: dict[int, list[int]] = {-1: [], 0: []}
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
                self.tops[chain].append(height)

    @staticmethod
    def longest(times: list[float], start: float, end: float) -> float:
        marks = [start, *(t for t in times if start < t < end), end]
        return max(b - a for a, b in pairwise(marks))

    def interval(self, start: float, end: float) -> float | None:
        """The longest time in which one of the chains did not grow. None if nobody looked for a
        while; but one above the limit that was seen before or after that is not forgotten."""
        marks = [start, *(at for at in self.asked if start < at < end), end]
        holes = [(a, b) for a, b in pairwise(marks) if b - a > INTERVAL / 2]
        edges = [start, *(edge for hole in holes for edge in hole), end]
        # Each time between two holes by itself.
        worst = max(
            self.longest(self.grew[chain], a, b)
            for a, b in zip(edges[::2], edges[1::2], strict=True)
            for chain in (-1, 0)
        )
        return None if holes and worst <= INTERVAL else worst

    def behind(
        self, looks: Sequence[tuple[float, int]], start: float, end: float, limit: float
    ) -> float | None:
        """How long the masterchain already had a block that this node did not have yet, at most.
        `looks` are the heights that it told, and when. Between two of them it may have been as far
        behind as with the height of the first one until the second. None if that is above the limit
        and what was seen is not."""

        def late(at: float, height: int) -> float:
            place = bisect_right(self.tops[-1], height)
            return max(0, at - self.grew[-1][place]) if place < len(self.grew[-1]) else 0

        first, last = (bisect_right(looks, at, key=lambda look: look[0]) for at in (start, end))
        inside = looks[max(0, first - 1) : last]
        seen = max((late(at, height) for at, height in looks[first:last]), default=0)
        if seen > limit:
            return seen
        if not first or start >= end:
            return None
        ends = [*(at for at, _ in inside[1:]), end]
        most = max(late(at, look[1]) for at, look in zip(ends, inside, strict=True))
        return seen if most <= limit else None

    def watched(self, start: float, end: float) -> bool:
        """Whether somebody read the heights all the time, also just before and at the end."""
        first = bisect_right(self.asked, start)
        inside = self.asked[max(0, first - 1) : bisect_right(self.asked, end)]
        if not first or start - inside[0] > INTERVAL / 2:
            return False
        return self.longest(inside, start, end) <= INTERVAL / 2

    def top_by(self, at: float) -> int | None:
        """The highest masterchain block that anybody had told by then. None if nobody looked just
        before."""
        looks, blocks = bisect_right(self.asked, at), bisect_right(self.grew[-1], at)
        if not looks or not blocks or at - self.asked[looks - 1] > INTERVAL / 2:
            return None
        return self.tops[-1][blocks - 1]

    def heights(self, chain: int, start: float, end: float) -> range | None:
        """The blocks that the chain got in that time, from what the nodes answered and from no
        log. None if nobody looked for a while, so that the first or the last is not known."""
        first, last = (bisect_right(self.grew[chain], at) for at in (start, end))
        if not first or not self.watched(start, end):
            return None
        return range(self.tops[chain][first - 1] + 1, self.tops[chain][last - 1] + 1)


# The disk of the host.


Span = tuple[float, float]


def shared(spans: Iterable[Span], start: float, end: float) -> float:
    """How much of that time lies in one of them. They do not overlap each other."""
    return sum(max(0.0, min(b, end) - max(a, start)) for a, b in spans)


def merged(spans: Iterable[Span]) -> list[Span]:
    """The same times, and none of them overlaps another."""
    found: list[Span] = []
    for a, b in sorted(spans):
        if found and a <= found[-1][1]:
            found[-1] = (found[-1][0], max(b, found[-1][1]))
        else:
            found.append((a, b))
    return found


def in_so_many(spans: Collection[Span], count: int) -> list[Span]:
    """The times that lie in at least so many of them."""
    edges = sorted({edge for span in spans for edge in span})
    return merged(
        (a, b) for a, b in pairwise(edges) if sum(c <= a and b <= d for c, d in spans) >= count
    )


def touched(spans: Iterable[Span], start: float, end: float) -> bool:
    return any(a <= end and start <= b for a, b in spans)


class HostDisk:
    """How long each flush took, and when it began. What stands on a network while the disk of the
    host stands may come from the disk, and whether it does nobody can tell."""

    def __init__(self):
        self.flushes: list[Span] = []

    def add(self, begun: float, took: float):
        self.flushes.append((begun, begun + took))

    def stood(self, start: float, end: float) -> list[Span]:
        """The times in which it stood that touch this one, whole."""
        found: list[Span] = []
        # The thread that flushes goes on adding.
        for a, b in list(self.flushes):
            if b - a <= SLOW_FLUSH:
                continue
            if found and a - found[-1][1] < SAME_STALL:
                found[-1] = (found[-1][0], b)
            else:
                found.append((a, b))
        return [(a, b) for a, b in found if a <= end and start <= b]

    def longest_unseen(self, start: float, end: float) -> float:
        """The longest time without a flush, and none was going on either."""
        inside = [(a, b) for a, b in list(self.flushes) if a <= end and start <= b]
        ends = [start, *(b for _, b in inside)]
        begins = [*(a for a, _ in inside), end]
        return max(0.0, *(a - b for b, a in zip(ends, begins, strict=True)))


def clock(at: float) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(at))


def shown_stalls(spans: Iterable[Span]) -> str:
    return ", ".join(f"{clock(a)} for {b - a:.1f} s" for a, b in spans) or "none"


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
    # When each validator began it.
    began: dict[str, float] = field(default_factory=dict)

    def place_of(self, name: str) -> int:
        """Which windows it leads. Below 0 if that is not known."""
        left = set(range(self.leaders)) - set(self.places.values())
        if name not in self.places and len(left) == 1:
            # It never spoke in this session. The place is the one nobody else has.
            return left.pop()
        return self.places.get(name, -1)


# Whether the whole network gets slower, or only the loaded validator learns of it later; and whether
# that concerns all blocks, or those that this validator makes itself. By the logs of the validators.
FINALS = {
    "own": "until v1 has the certificate",
    "last": "until the last of the others has it",
    "led": "of the blocks that v1 makes, until the first validator has it",
    "not_led": "of the blocks that the others make, until the first validator has it",
}


@dataclass
class Period:
    """What is compared between a time without load and one with it. Empty: not measured."""

    # Of each block, from its candidate to the vote of the loaded validator.
    votes: list[float] = field(default_factory=list)
    windows_led: int = 0
    windows_skipped: int = 0
    # Of each chain, the times between two blocks, and the longest one with the edges.
    gaps: dict[int, list[float]] = field(default_factory=dict)
    longest: dict[int, float | None] = field(default_factory=lambda: {-1: None, 0: None})
    # Of each block of the network, from the moment when the first validator had its candidate until
    # the first one had its final certificate.
    finals: list[float] = field(default_factory=list)
    # The same, but until others had the certificate, or only of some blocks: see FINALS.
    finals_of: dict[str, list[float]] = field(default_factory=dict)
    # The times without a block above NAMED_GAP: the chain, from when, until when, and how much of it
    # the disk of the host stood.
    long: list[list[float]] = field(default_factory=list)
    # The longest one that is not among them, also with the edges.
    usual: dict[int, float | None] = field(default_factory=lambda: {-1: None, 0: None})

    @property
    def receive_to_vote(self) -> float | None:
        return share_of(self.votes)

    @property
    def interval(self) -> dict[int, float | None]:
        return {chain: share_of(self.gaps.get(chain, ())) for chain in (-1, 0)}

    @property
    def received_to_final(self) -> float | None:
        return share_of(self.finals)

    @property
    def skipped(self) -> float | None:
        return self.windows_skipped / self.windows_led if self.windows_led else None

    @staticmethod
    def read(found: Mapping[str, Any]) -> "Period":
        """From JSON, which has only text for keys."""
        values = dict(found)
        for name in ("gaps", "longest", "usual"):
            if name in found:
                values[name] = {int(chain): value for chain, value in found[name].items()}
        return Period(**values)

    @staticmethod
    def of_all(periods: Sequence["Period"]) -> "Period":
        """All of them as one. What one of them does not have is not known of all."""

        def together(lists: Sequence[list[float]]) -> list[float]:
            return [value for one in lists for value in one] if all(lists) else []

        led = [period.windows_led for period in periods]
        longest: dict[int, float | None] = {}
        usual: dict[int, float | None] = {}
        for chain in (-1, 0):
            known = [value for p in periods if (value := p.longest[chain]) is not None]
            longest[chain] = max(known) if known and len(known) == len(periods) else None
            known = [value for p in periods if (value := p.usual[chain]) is not None]
            usual[chain] = max(known) if known and len(known) == len(periods) else None
        return Period(
            together([period.votes for period in periods]),
            sum(led) if all(led) else 0,
            sum(period.windows_skipped for period in periods),
            {c: together([period.gaps.get(c, []) for period in periods]) for c in (-1, 0)},
            longest,
            together([period.finals for period in periods]),
            {
                key: together([period.finals_of.get(key, []) for period in periods])
                for key in FINALS
            },
            [gap for period in periods for gap in period.long],
            usual,
        )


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
        self.final_by: dict[str, dict[Slot, float]] = defaultdict(dict)
        # The final votes of each.
        self.decided: dict[str, dict[Slot, float]] = defaultdict(dict)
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
            known.began[name] = min(at, known.began.get(name, at))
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
            elif event["vote"]["@type"] == "consensus.simplex.finalizeVote":
                first(self.decided[name], event["vote"]["id"]["slot"])
        elif kind == "consensus.simplex.stats.certObserved":
            if event["vote"]["@type"] == "consensus.simplex.finalizeVote":
                first(self.final, event["vote"]["id"]["slot"])
                first(self.final_by[name], event["vote"]["id"]["slot"])

    def changes(self, chain: int, start: float, end: float) -> list[float]:
        """When the chain got a new session in that time, by the first validator that began it."""
        known = [s for s in self.sessions.values() if s.chain == chain and s.began]
        return sorted(at for s in known if start < (at := min(s.began.values())) < end)

    def made_up_for(self, name: str, chain: int, start: float, end: float) -> int:
        """How many of the slots of that time, in which this validator stood, it has accepted all
        the same. It can only have done that afterwards, in the session itself."""
        return sum(
            start < at < end and self.sessions[slot[0]].chain == chain
            for slot, at in self.accepted.items()
            if slot in self.accepted_by[name]
        )

    def made(self) -> dict[Slot, float]:
        """Each slot with a block, and when the first validator accepted it. Of the last block of a
        session no log says that: the session ends before. Its final certificate stands for it. Any
        other block that nobody accepted, or a second one after the last, stays a hole."""
        found = dict(self.accepted)
        blocks = {self.blocks[slot] for slot in found if slot in self.blocks}
        ends: dict[str, int] = {}
        for session, slot in found:
            ends[session] = max(slot, ends.get(session, slot))
        after: dict[str, dict[tuple[int, int], Slot]] = defaultdict(dict)
        for slot in sorted(self.final):
            block = self.blocks.get(slot)
            if block and block not in blocks and slot[1] > ends.get(slot[0], -1):
                _ = after[slot[0]].setdefault(block, slot)
        for last in after.values():
            if len(last) == 1:
                (slot,) = last.values()
                found[slot] = self.final[slot]
        return found

    def slots(self, chain: int) -> dict[int, Slot]:
        """Where the consensus agreed on each block of the chain, as far as the logs say it."""
        found: dict[int, Slot] = {}
        for slot in self.made():
            block = self.blocks.get(slot)
            if block and block[0] == chain:
                found.setdefault(block[1], slot)
        return found

    def holds(self, record: Mapping[int, range | None]) -> bool:
        """Whether the logs have come to every block that the chains got in that time. What is
        not in them yet would otherwise be left out unseen."""
        return all(
            heights is not None and self.slots(chain).keys() >= set(heights)
            for chain, heights in record.items()
        )

    def forget(self, before: float):
        """Drops what is older, for a run of many hours."""
        old = {slot for slot, at in self.accepted.items() if at < before}
        for times in (*self.received.values(), *self.voted.values(), *self.decided.values()):
            old |= {slot for slot, at in times.items() if at < before and slot not in self.accepted}
        for by_slot in (
            *(self.received.values()),
            *(self.voted.values()),
            *(self.decided.values()),
            *(self.final_by.values()),
            self.accepted,
            self.final,
            self.blocks,
        ):
            for slot in old:
                by_slot.pop(slot, None)
        for slots in self.accepted_by.values():
            slots -= old

    def _windows(
        self, name: str, start: float, end: float, stood: Sequence[Span]
    ) -> tuple[int, int] | None:
        """The leader windows of this validator, and how many of them brought no block. Only
        those between two blocks count: before and after them the session may not have run. None if
        its place in a session is not known. One without a block is left out if the disk of the host
        `stood` between the blocks before and after it."""
        slots: dict[str, dict[int, float]] = defaultdict(dict)
        for (session, slot), at in self.made().items():
            if start <= at <= end:
                slots[session][slot] = at
        led = skipped = 0
        for session, found in slots.items():
            known = self.sessions[session]
            place = known.place_of(name)
            if place < 0 or not known.slots_per_window:
                return None
            fruitful = {slot // known.slots_per_window for slot in found}
            mine = [
                window
                for window in range(min(fruitful), max(fruitful) + 1)
                if window % known.leaders == place
            ]
            for window in mine:
                if window in fruitful:
                    led += 1
                    continue
                edge = window * known.slots_per_window
                before = max(at for slot, at in found.items() if slot < edge)
                after = min(at for slot, at in found.items() if slot >= edge)
                if not touched(stood, before, after):
                    led += 1
                    skipped += 1
        return led, skipped

    def spoke(self, names: Iterable[str], start: float, end: float) -> bool:
        """Whether the log of each of them has nearly all the blocks that any of them accepted. If
        not, the times of the network would be those of the few that spoke."""
        slots = {slot for slot, at in self.accepted.items() if start <= at <= end}
        return all(len(slots & self.accepted_by[name]) >= 0.95 * len(slots) for name in names)

    def period(
        self,
        name: str,
        others: Sequence[str],
        start: float,
        end: float,
        record: Mapping[int, range | None],
        stood: Sequence[Span] = (),
        without: bool = False,
    ) -> Period:
        """`record` has the blocks of both chains in that time, from another source. The disk of the
        host `stood` in these times. `without` them: a block that was on its way in one of them is
        left out, and of a long time between two blocks only the rest counts. That is never left out
        as a whole: what the load adds to a stall of the host has to stay in it. A usual one stays as
        it is, or the longest usual one would look shorter for a stall that did not lengthen it."""
        complete = self.accepted and others and self.spoke(others, start, end)
        if not complete or not self.holds(record):
            return Period()
        # A block that it did not receive or did not vote for took it longer than any other.
        received, voted = self.received[name], self.voted[name]
        made = self.made()
        waits = [
            voted[slot] - received[slot] if slot in voted and slot in received else math.inf
            for slot, at in made.items()
            if start <= at <= end
            and not (
                without and touched(stood, received.get(slot, at), max(at, voted.get(slot, at)))
            )
        ]
        long: list[list[float]] = []
        between: dict[int, list[float]] = {}
        longest: dict[int, float | None] = {}
        usual: dict[int, float | None] = {}
        for chain in (-1, 0):
            heights: dict[int, float] = {}
            for slot, at in made.items():
                block = self.blocks.get(slot)
                if block and block[0] == chain and start <= at <= end:
                    heights[block[1]] = min(at, heights.get(block[1], at))
            times = sorted(heights.values())
            spans = list(pairwise([start, *times, end]))
            gaps = [
                b - a - (shared(stood, a, b) if without and b - a > NAMED_GAP else 0)
                for a, b in spans
            ]
            long += [
                [chain, a, b, shared(stood, a, b)] for a, b in spans if times and b - a > NAMED_GAP
            ]
            between[chain] = gaps[1:-1]
            longest[chain] = max(gaps) if times else None
            few = [b - a for a, b in spans if times and b - a <= NAMED_GAP]
            usual[chain] = max(few, default=None)
        firsts: dict[Slot, float] = {}
        for times_of_one in self.received.values():
            for slot, at in times_of_one.items():
                firsts[slot] = min(at, firsts.get(slot, at))
        finals: list[float] = []
        finals_of: dict[str, list[float]] = {key: [] for key in FINALS}
        for slot, at in self.final.items():
            if not start <= at <= end or slot not in firsts:
                continue
            if without and touched(stood, firsts[slot], at):
                continue
            finals.append(at - firsts[slot])
            # One that never had it took longer than any other.
            own = self.final_by[name].get(slot, math.inf)
            last = max(self.final_by[other].get(slot, math.inf) for other in others)
            finals_of["own"].append(own - firsts[slot])
            finals_of["last"].append(last - firsts[slot])
            session = self.sessions[slot[0]]
            if (place := session.place_of(name)) >= 0 and session.slots_per_window:
                led = slot[1] // session.slots_per_window % session.leaders == place
                finals_of["led" if led else "not_led"].append(at - firsts[slot])
        led, skipped = self._windows(name, start, end, stood if without else ()) or (0, 0)
        return Period(waits, led, skipped, between, longest, finals, finals_of, long, usual)


def behind(
    heights: Sequence[tuple[float, str, int]],
    name: str,
    others: Sequence[str],
    start: float,
    end: float,
    stood: Sequence[Span] = (),
) -> list[int] | None:
    """How far a validator was behind the best of the others, at each look at it. Its own height
    says nothing about that. None if there was a time without a look at it or at one of them. Looks
    in the times in which the disk of the host `stood` are left out."""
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
            if not touched(stood, at, at):
                found.append(max(0, max(fresh) - height))
    return found if Chain.longest(times, start, end) <= LONGEST_GAP else None


@dataclass
class Look:
    """The loaded validator and the network in one period."""

    period: Period
    behind: list[int] | None
    # Of its uplink.
    sent: float
    # When it was, and when the disk of the host stood meanwhile.
    start: float = 0.0
    end: float = 0.0
    stood: list[Span] = field(default_factory=list)
    # The same without these times, if there are any.
    rest: "Look | None" = None

    @property
    def without_stalls(self) -> "Look":
        return self.rest or self

    @staticmethod
    def read(found: Mapping[str, Any]) -> "Look":
        values = dict(found)
        values["period"] = Period.read(found["period"])
        values["stood"] = [(a, b) for a, b in found.get("stood", ())]
        values["rest"] = Look.read(found["rest"]) if found.get("rest") else None
        return Look(**values)

    @staticmethod
    def of_all(looks: Sequence["Look"]) -> "Look":
        """All of them as one, from as many networks."""
        behind = [at for look in looks for at in look.behind or ()]
        return Look(
            Period.of_all([look.period for look in looks]),
            behind if all(look.behind for look in looks) else None,
            fmean(look.sent for look in looks),
            rest=Look.of_all([look.without_stalls for look in looks])
            if any(look.rest for look in looks)
            else None,
        )


# What a load may cost: the name, both values, the limit, and whether it is kept.
Line = tuple[str, str, str, bool | None]
WHOLE_NETWORK = "the whole network, from a candidate to the final certificate, p95"


def compare_once(base: Look, load: Look) -> list[Line]:
    """All limits except the one of the longest interval, which every pair has to keep by itself."""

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
            WHOLE_NETWORK,
            a.received_to_final,
            b.received_to_final,
            "x1.2",
            times(a.received_to_final, 1.2),
        ),
    ]
    for chain in (-1, 0):
        one, two = a.interval[chain], b.interval[chain]
        result.append(line(f"interval of chain {chain}, p95", one, two, "x1.2", times(one, 1.2)))
    return result


def longest_kept(
    quiet: Look, loaded: Look, chain: int, elsewhere: Sequence[Look]
) -> tuple[bool | None, float | None]:
    """Whether the longest time without a block of one pair keeps its limit, and that limit: one
    second more than the longest one without the load, and there what comes from the host does not
    count. Else a stall of the host without the load would allow the load one as long.

    With the load, one that keeps the limit as it was measured is good. One that breaks it with what
    is left of it after the times of the host is a failure. One that breaks it only through these
    times is not decided: nobody can tell what the load would have done meanwhile. The times of the
    host are those in which its disk stood, and those in which IDLE_TOGETHER networks without load had
    no block either: then the host stood in a way that its disk did not show. `elsewhere` are the
    periods without load of other networks."""

    def left_of(look: Look, others: int) -> list[float | None]:
        """How long the longest usual time without a block was, or None if nobody knows that; and of
        each long one the parts that are not the host's."""
        long = [(a, b, [chain, a, b, 0]) for of, a, b, _ in look.period.long if of == chain]
        usual = look.period.usual[chain] if long else look.period.longest[chain]
        return [
            usual,
            *(
                b - a - shared(merged([*look.stood, *stood_with(gap, elsewhere, others)]), a, b)
                for a, b, gap in long
            ),
        ]

    # This network has no load itself, so it is one of those that stand together.
    found = left_of(quiet, IDLE_TOGETHER - 1)
    before = [value for value in found if value is not None]
    whole = loaded.period.longest[chain]
    if len(before) < len(found) or whole is None:
        return None, None
    limit = max(before) + 1
    if whole <= limit:
        return True, limit
    # One that is not known does not hide another one that breaks the limit.
    kept = [None if left is None else left <= limit for left in left_of(loaded, IDLE_TOGETHER)]
    return (False if False in kept else None), limit


def stood_with(gap: Sequence[float], looks: Iterable[Look], count: int) -> list[Span]:
    """The parts of a time without a block in which at least so many of these networks had none on
    the same chain. No two of the looks are of one network at the same time."""
    chain, start, end, _ = gap
    theirs = [
        (max(a, start), min(b, end))
        for look in looks
        for other, a, b, _ in look.period.long
        if other == chain and a < end and start < b
    ]
    return in_so_many(theirs, count)


def compare(
    pairs: Mapping[str, Sequence[Look]], elsewhere: Mapping[str, Sequence[Look]] | None = None
) -> list[Line]:
    """Quiet and loaded, by the name of the pair. All together have to keep the limits, and each by
    itself that of the longest interval. Whatever would come out another way without the times in
    which the disk of the host stood is not decided."""
    quiet, loaded = (Look.of_all([pair[i] for pair in pairs.values()]) for i in (0, 1))
    result = compare_once(quiet, loaded)
    if quiet.rest or loaded.rest:
        rest = compare_once(quiet.without_stalls, loaded.without_stalls)
        result = [
            whole
            if whole[3] is left[3]
            else (*(whole[0], f"{whole[1]}; {WITHOUT_STALLS}: {left[1]}", whole[2]), None)
            for whole, left in zip(result, rest, strict=True)
        ]
    for chain in (-1, 0):
        verdicts: dict[str, bool | None] = {}
        shown: dict[str, str] = {}
        excess: dict[str, float] = {}
        for name, (one, two) in pairs.items():
            others = (elsewhere or {}).get(name, ())
            verdicts[name], limit = longest_kept(one, two, chain, others)
            if limit is None:
                shown[name], excess[name] = "not measured", math.inf
                continue
            most = two.period.longest[chain] or 0
            excess[name] = most - limit
            left = two.without_stalls.period.longest[chain] or 0
            shown[name] = f"{limit - 1:.4g} without, {most:.4g} with load"
            if most != left:
                shown[name] += f", {left:.4g} {WITHOUT_STALLS}"
        # All that are not good are named, and if there is none, the one that comes nearest.
        bad = [name for name, good in verdicts.items() if not good]
        named = bad or [max(excess, key=lambda name: excess[name])]
        text = "; ".join(f"{name}: {shown[name]}" if name else shown[name] for name in named)
        good = all_there(verdicts.values())
        result.append((f"longest interval of chain {chain}", text, "+1 s, each pair", good))
    return result


WITHOUT_STALLS = "without the times in which the disk of the host stood"


def named_gaps(
    pairs: Mapping[str, Sequence[Look]], elsewhere: Mapping[str, Sequence[Look]] | None = None
) -> list[str]:
    """Every long time without a block: how long the disk of the host stood meanwhile, and how long
    networks without load had none either."""
    found: list[str] = []
    for name, pair in pairs.items():
        looks = (elsewhere or {}).get(name, ())
        for look, load in zip(pair, ("without", "with"), strict=True):
            for gap in sorted(look.period.long, key=lambda gap: gap[1]):
                chain, start, end, stood = gap
                count = sum(other.start <= start and end <= other.end for other in looks)
                needed = IDLE_TOGETHER - (load == "without")
                both = shared(stood_with(gap, looks, needed), start, end)
                near = f", and at least {needed} of {count} others without load {both:.1f} s"
                found.append(
                    f"{name} {load} load, chain {chain:.0f}, {clock(start)} for {end - start:.1f} s: "
                    f"the disk of the host stood {stood:.1f} s of them{near if looks else ''}"
                )
    return found


def certificates(base: Period, load: Period) -> list[tuple[str, str]]:
    """Who has the final certificates later, beside the limit for the network. Without a limit."""
    result: list[tuple[str, str]] = []
    for key, what in FINALS.items():
        a, b = (share_of(period.finals_of.get(key, ())) for period in (base, load))
        shown = (
            "not measured" if a is None or b is None else f"{a:.4g} without, {b:.4g} with load"
        ) + (f", x{b / a:.2f}" if a and b else "")
        result.append((f"from a candidate to the final certificate, p95, {what}", shown))
    return result


# Run D: the signatures of the loaded validator, from all pairs together. The estimate is the mean,
# over repeated pairs, of how much larger the share of final certificates without its signature is
# with the load than without. It is told and not judged.

NO_CONDITION = (
    "no condition of this row since 30 December 2026, by the owner's decision: its votes are cast in "
    "time and only wait in the line behind what it gives away. The loss measured before, with "
    f"{FULL_ALLOWANCE} slices a second, was 48 points"
)
CONFIDENCE = 0.95
PAIRS_OF_RUN = NETWORKS * PAIRS_OF_ONE
# A masterchain session. The validators change their places with each.
SIGNATURE_PERIOD = 250
# After each change of the load; not counted.
SIGNATURE_SETTLE = 45
PAIR_SECONDS = 2 * (SIGNATURE_SETTLE + SIGNATURE_PERIOD)
# With other networks at the same time there is a pause after a pair, until it has been read in all.
SIGNATURE_READING = 75
# So much later than the others a network may begin a period or change its load.
TOGETHER_WITHIN = 2
# What decides, for every pair, whether the quiet or the loaded period comes first.
ORDER_SEED = 20261229


def period_begins(pair: int, second: bool) -> float:
    """When a period is counted from, in seconds after the wave began. Its load begins
    SIGNATURE_SETTLE before that. The first pair is 0."""
    before = pair * (PAIR_SECONDS + SIGNATURE_READING)
    return before + SIGNATURE_SETTLE + second * (SIGNATURE_PERIOD + SIGNATURE_SETTLE)


def quiet_first(pairs: int = PAIRS_OF_RUN) -> list[bool]:
    chance = random.Random(ORDER_SEED)
    return [chance.random() < 0.5 for _ in range(pairs)]


@dataclass
class Tally:
    """The certificates of one period in the stores of the others, by what became of the final
    vote of the loaded validator."""

    # Its signature is in the certificate.
    counted: int = 0
    # It voted, but the certificate was complete without it. A vote that was lost looks the same.
    late: int = 0
    # It did not vote.
    silent: int = 0
    # Its signature is not in the certificate, and its log does not come to that block.
    unlogged: int = 0
    # The certificate was not found in this store.
    unknown: int = 0

    @property
    def total(self) -> int:
        return self.counted + self.late + self.silent + self.unlogged + self.unknown

    @property
    def least(self) -> float:
        """The share without its signature, if every certificate that was not found has it."""
        return (self.late + self.silent + self.unlogged) / self.total

    @property
    def most(self) -> float:
        """The same, if none of them has it."""
        return self.least + self.unknown / self.total

    def __add__(self, other: "Tally") -> "Tally":
        return Tally(
            self.counted + other.counted,
            self.late + other.late,
            self.silent + other.silent,
            self.unlogged + other.unlogged,
            self.unknown + other.unknown,
        )


def tally(
    heights: Iterable[int],
    voted: Collection[int],
    unlogged: Collection[int],
    stores: Iterable[Mapping[int, bool]],
) -> Tally:
    """`stores` say of each certificate that was found whether its signature is in it. The stores
    hold different sets of signatures for one block. So what is missing in one of them is not
    taken from another, but stays unknown."""
    result = Tally()
    every = list(heights)
    for store in stores:
        for height in every:
            signed = store.get(height)
            if signed is None:
                result.unknown += 1
            elif signed:
                result.counted += 1
            elif height in voted:
                result.late += 1
            elif height in unlogged:
                result.unlogged += 1
            else:
                result.silent += 1
    return result


def student(freedom: int, share: float) -> float:
    """What a value of the t distribution does not exceed, up or down, with this probability.
    From the closed form for whole degrees of freedom."""

    def within(angle: float) -> float:
        sine, square = math.sin(angle), math.cos(angle) ** 2
        odd = freedom % 2
        term = math.cos(angle) if odd else 1.0
        total = 0.0 if freedom == 1 else term
        for k in range(3 if odd else 2, freedom - 1, 2):
            term *= square * (k - 1) / k
            total += term
        return 2 / math.pi * (angle + sine * total) if odd else sine * total

    low, high = 0.0, math.pi / 2
    for _ in range(60):
        middle = (low + high) / 2
        low, high = (middle, high) if within(middle) < share else (low, middle)
    return math.tan(low) * math.sqrt(freedom)


@dataclass
class Interval:
    """A mean and where the true one lies."""

    mean: float
    low: float
    high: float

    @staticmethod
    def of(differences: Sequence[float]) -> "Interval | None":
        """From the differences of the pairs and nothing else: only they show how much one pair
        differs from the next. None if they show nothing."""
        if len(differences) < 2 or (spread := stdev(differences)) == 0:
            return None
        mean = fmean(differences)
        half = student(len(differences) - 1, CONFIDENCE) * spread / math.sqrt(len(differences))
        return Interval(mean, mean - half, mean + half)

    def __str__(self) -> str:
        return f"{self.mean:+.4f}, {CONFIDENCE:.1%} between {self.low:+.4f} and {self.high:+.4f}"


# The quiet and the loaded period. None: not measured, or the load was none.
Pair = tuple[Tally, Tally] | None


def differences(pairs: Sequence[Pair]) -> tuple[list[float], list[float]] | None:
    """The loss in each pair if what was not found speaks for the validator, and if it speaks
    against it. None if one of the pairs was not measured: no pair is left out."""
    lowest: list[float] = []
    highest: list[float] = []
    for pair in pairs:
        if pair is None or not pair[0].total or not pair[1].total:
            return None
        quiet, loaded = pair
        lowest.append(loaded.least - quiet.most)
        highest.append(loaded.most - quiet.least)
    return lowest, highest


def signature_loss(pairs: Sequence[Pair]) -> tuple[Interval, Interval] | None:
    if (found := differences(pairs)) is None:
        return None
    low, high = map(Interval.of, found)
    return None if low is None or high is None else (low, high)


def loss_of_networks(networks: Sequence[Sequence[Pair]]) -> tuple[Interval, Interval] | None:
    """The same from several networks, of which each counts once, with the mean of its pairs: those
    have one key and one place in common, so they are not independent."""
    means: list[tuple[float, float]] = []
    for pairs in networks:
        if not pairs or (found := differences(pairs)) is None:
            return None
        means.append((fmean(found[0]), fmean(found[1])))
    low, high = (Interval.of([mean[i] for mean in means]) for i in (0, 1))
    return None if low is None or high is None else (low, high)


def shown_loss(found: tuple[Interval, Interval] | None) -> str:
    if found is None:
        return "not measured"
    low, high = map(str, found)
    return low if low == high else f"{low} or {high}, by what the missing certificates hold"


def among_the_first(
    votes: Iterable[Mapping[str, float]], queue: Sequence[tuple[float, float]]
) -> float | None:
    """How often the vote of v1 would be among the first three of a store, if nothing but the line
    held it up. `votes` has for each block when each validator cast its final vote, and `queue`
    when it was read how many seconds the line of v1 needs for what waits there. A share that was
    counted and is smaller than this one was lost elsewhere, for instance inside the node."""
    times = [at for at, _ in queue]
    found: list[bool] = []
    for cast in votes:
        others = [at for name, at in cast.items() if name != "v1"]
        if "v1" not in cast or len(others) < 3:
            continue
        waits = queue[max(0, bisect_right(times, cast["v1"]) - 1)][1] if queue else 0.0
        # Each store has its own vote, and needs two of the three that come over the network.
        for i in range(len(others)):
            found.append(cast["v1"] + waits < max(others[:i] + others[i + 1 :]))
    return sum(found) / len(found) if found else None


def space_needed(kept_free: float, seconds: float, per_second: float) -> float:
    """Free space for that much time to go, with a fifth more than it took so far."""
    return kept_free + 1.2 * seconds * max(0.0, per_second)


# The archives.

PACKAGE = 0xAE8FDD01
ENTRY = 0x1E8B
BLOCK_NAME = re.compile(r"block_(\((-?\d+),[0-9a-f]+,\d+\):[0-9A-F]{64}:([0-9A-F]{64}))")


def whole_entries(data: bytes, first_one: bool) -> Iterator[tuple[str, bytes, int]]:
    """Each entry that is whole, and where it ends. Before the first one is the head."""
    at = 0
    if first_one:
        if len(data) < 4 or struct.unpack_from("<I", data)[0] != PACKAGE:
            raise ValueError("not a package")
        at = 4
    while at + 8 <= len(data):
        first, size = struct.unpack_from("<II", data, at)
        name_end = at + 8 + (first >> 16)
        if first & 0xFFFF != ENTRY:
            raise ValueError("no entry where one has to begin")
        if name_end + size > len(data):
            return
        yield data[at + 8 : name_end].decode(), data[name_end : name_end + size], name_end + size
        at = name_end + size


def package(data: bytes) -> Iterator[tuple[str, bytes]]:
    """The names and contents of a package of the node. It must be whole."""
    end = 4
    for name, content, end in whole_entries(data, True):
        yield name, content
    if end != len(data):
        raise ValueError("the package ends in an entry")


class Growing:
    """The packages of one node while it writes them. Each entry is read once."""

    def __init__(self, directory: Path):
        self.directory: Path = directory
        self.read_to: dict[Path, int] = {}

    def entries(self) -> Iterator[tuple[str, bytes]]:
        """What is new. What cannot be read now is tried again the next time."""
        for path in sorted(self.directory.rglob("*.pack")):
            at = self.read_to.get(path, 0)
            # A temporary package may go away at any moment.
            with suppress(OSError, ValueError):
                if path.stat().st_size < at + 8:
                    continue
                with path.open("rb") as file:
                    _ = file.seek(at)
                    data = file.read()
                for name, content, end in whole_entries(data, at == 0):
                    self.read_to[path] = at + end
                    yield name, content


def whole_archives(names: Iterable[str], after: int, blocks: int) -> list[int]:
    """The first blocks of the packages that begin after this one and hold so many blocks of the
    masterchain. Each key block begins a new package, so they do not begin at round numbers."""
    found = (re.fullmatch(r"archive\.(\d+)\.pack", name) for name in names)
    starts = sorted(int(match[1]) for match in found if match)
    return [a for a, b in pairwise(starts) if a > after and b - a == blocks]


async def until_enough(
    made: Callable[[], Collection[int]],
    more: Callable[[], Awaitable[object]],
    wanted: int,
    seconds: float,
):
    """Does more until so many archives are made, whether or not the chain goes on without them."""
    try:
        async with asyncio.timeout(seconds):
            while len(made()) < wanted:
                await more()
    except TimeoutError as error:
        found = f"{len(made())} of {wanted} archives after {seconds:g} s"
        raise NoArchives(f"{found}: there is no load without them") from error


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


# How far a node has come.


@dataclass(frozen=True)
class Progress:
    """What a node has applied, both as numbers of masterchain blocks: the masterchain itself, and
    the last block of it of which all shard blocks are applied too. The second one is of the node's
    own shard client; what a masterchain block names is not yet there."""

    at: float
    masterchain: int
    shards: int

    @classmethod
    def read(cls, at: float, stats: Mapping[str, str]) -> "Progress | None":
        """From the statistics of the engine. None if one of the two is not there."""
        block = re.match(r"\(-1,8000000000000000,(\d+)\)", stats.get("masterchainblock", ""))
        shards = stats.get("shardclientmasterchainseqno", "")
        return cls(at, int(block[1]), int(shards)) if block and shards.isdecimal() else None


def got_nothing(top: int | None, low: Progress | None, high: Progress | None) -> bool | None:
    """Whether a node that was stopped when the chain had block `top`, and is up again without a way
    to anybody, got nothing since. What it had when it was stopped it may still apply, for example a
    block whose certificate was in its own database; so nothing above `top`, and nothing more once
    that is done, from `low` to `high`."""
    first, last = ((look.masterchain, look.shards) if look else None for look in (low, high))
    if last and top is not None and last[0] > top:
        return False
    if first and last and first != last:
        return False
    return True if first and last and top is not None else None


# Two nodes that are this near to each other are level.
NEAR = 5


def level_with(
    own: Progress | None, others: Sequence[Progress | None], since: float
) -> dict[str, bool | None]:
    """Whether a node has come as far as the best of the others, for the masterchain and for the
    shards. None if it, or one of the others, was not read after `since` or not at the same time."""
    known = [other for other in others if other is not None]
    if own is None or own.at <= since or not known or len(known) < len(others):
        return {"masterchain": None, "shards": None}
    if any(abs(own.at - other.at) > TOGETHER for other in known):
        return {"masterchain": None, "shards": None}
    best = max(other.masterchain for other in known)
    return {
        "masterchain": own.masterchain + NEAR >= best,
        "shards": own.shards + NEAR >= best,
    }


# What the members gave to one validator that is isolated, and what became of it.


def seqno_of(block: str) -> int:
    found = re.match(r"\(-?\d+,[0-9a-f]+,(\d+)\)", block)
    return int(found[1]) if found else -1


def chain_of(block: str) -> str:
    return "masterchain" if block.startswith("(-1,") else "shard"


BLOCK = -1542780418
# How long a node waits for the answer to one request, in seconds, by the number of the function: for
# a block, for the next one or the next ones, for what there is of a proof and the proof itself, and
# for the next key blocks. A block has the ten seconds of the whole download, but only half of them
# if the public network can be asked after the members.
ASKER_WAITS = {
    BLOCK: 10,
    -2018703481: 5,
    -136149440: 5,
    451077272: 1,
    -685431966: 1,
    -684862994: 3,
    1335222815: 3,
    184689807: 3,
    -1052954302: 3,
    734223138: 1,
}
BLOCK_WITH_TWO_NETWORKS = 5


def next_change(now: float, lifetime: int) -> float:
    """When the validators begin new sessions: with the first block of each new period of that
    length, counted from the beginning of the unix time."""
    return float((math.floor(now / lifetime) + 1) * lifetime)


@dataclass(frozen=True)
class Answer:
    """One request, as the member wrote it down that got it."""

    member: str
    asked: float
    done: float
    function: int
    block: str
    # It was about the blocks after that one.
    next: bool
    # What the rehearsal wanted to do to it, and what was really done. Nothing: an empty string.
    ordered: str
    applied: str
    # served, announced (it is there, but these are no data), empty, refused or failed
    outcome: str

    @property
    def chain(self) -> str:
        return chain_of(self.block)

    @property
    def usable(self) -> bool:
        """The member gave what was asked for, and the rehearsal did nothing to it."""
        return self.outcome in ("served", "announced") and not self.applied

    @property
    def unknown_wait(self) -> bool:
        """The answer was held back, and how long the validator waited for it is not known."""
        return self.applied == "late" and self.function not in ASKER_WAITS

    def open_until(self, back: float | None = None) -> float:
        """Until when the validator waited for it, at least. `back` is when it returned to the public
        network. An answer that the rehearsal holds back ends for the member long after the validator
        has given it up."""
        if self.applied != "late":
            return self.done
        wait = ASKER_WAITS.get(self.function, 0)
        if self.function == BLOCK and back is not None and self.asked >= back:
            wait = BLOCK_WITH_TWO_NETWORKS
        return min(self.done, self.asked + wait)


def lines_of(text: str) -> list[dict[str, Any]] | None:
    """None if one cannot be read or the last one is cut: nobody knows what it would have said."""
    if text and not text.endswith("\n"):
        return None
    result: list[dict[str, Any]] = []
    for line in text.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            return None
        if not isinstance(record, dict):
            return None
        result.append(record)
    return result


def read_answers(member: str, text: str, first: str, last: str) -> list[Answer] | None:
    """All requests between two marks. None if one of the marks is not there, or if a request
    between them is missing, is there twice, or has no end."""
    records = lines_of(text)
    if records is None:
        return None
    try:
        marks = {
            name: [int(r["queries"]) for r in records if r.get("mark") == name]
            for name in (first, last)
        }
        if any(len(found) != 1 for found in marks.values()):
            return None
        # A member that was started again counts anew. Then what it had not written yet is lost.
        numbers = [int(r["query"]) for r in records if "query" in r]
        if numbers != list(range(1, len(numbers) + 1)) or marks[last] < marks[first]:
            return None
        wanted = range(marks[first][0] + 1, marks[last][0] + 1)
        begins = [r for r in records if "query" in r and int(r["query"]) in wanted]
        ends = [r for r in records if "end" in r and int(r["end"]) in wanted]
        if len(begins) != len(wanted):
            return None
        if sorted(int(r["end"]) for r in ends) != list(wanted):
            return None
        end_of = {int(r["end"]): r for r in ends}
        return [
            Answer(
                member,
                float(begin["at"]),
                float(end["at"]),
                int(begin["function"]),
                str(begin["block"]),
                bool(begin["next"]),
                str(begin["ordered"]),
                str(end["applied"]),
                str(end["outcome"]),
            )
            for begin in begins
            for end in (end_of[int(begin["query"])],)
        ]
    except (ValueError, KeyError, TypeError):
        return None


@dataclass(frozen=True)
class Download:
    """A block that a node applied with the bytes that it had downloaded, as it wrote it down."""

    block: str
    # internal or public
    route: str
    downloaded: float
    applied: float

    @property
    def chain(self) -> str:
        return chain_of(self.block)


def read_downloads(text: str) -> list[Download] | None:
    """What is missing here was perhaps applied from a download. So only what is there counts."""
    records = lines_of(text)
    if records is None:
        return None
    try:
        return [
            Download(str(r["block"]), str(r["route"]), float(r["downloaded"]), float(r["applied"]))
            for r in records
        ]
    except (ValueError, KeyError, TypeError):
        return None


def came_from(download: Download, answer: Answer) -> bool:
    """Whether a member's answer can be what the node downloaded and applied."""
    if not answer.usable or answer.outcome != "served" or download.route != "internal":
        return False
    if not answer.asked <= download.downloaded <= answer.done + LONGEST_GAP:
        return False
    if not answer.next:
        return download.block == answer.block
    # An answer has at most ten blocks.
    ahead = seqno_of(download.block) - seqno_of(answer.block)
    return download.chain == answer.chain and 1 <= ahead <= 10


def most_at_once(answers: Iterable[Answer], back: float | None = None) -> int:
    """How many of these requests were open at the same time. One that ends when the next one
    begins is not open with it."""
    # A refusal can end in the microsecond in which it began. It was open all the same.
    ends = ((a.asked, max(a.open_until(back), a.asked + 1e-6)) for a in answers)
    edges = sorted(edge for begin, end in ends for edge in ((begin, 1), (end, -1)))
    now = most = 0
    for _, change in edges:
        now += change
        most = max(most, now)
    return most


@dataclass(frozen=True)
class Item:
    """One block or proof, with everything it took to get it."""

    chain: str
    requests: int
    at_once: int
    # Before it was served, by the limits of the member and not by the rehearsal.
    refused: int
    # From the first request to the end of the first good answer. None: no member served it.
    took: float | None
    # From the first request until the node had applied what a member gave it. If the node stood in
    # between, only that time is left out: what it waited before the pause and after it counts.
    applied: float | None

    @property
    def not_at_once(self) -> bool:
        """It was refused by the limits first, or never served."""
        return self.refused > 0 or self.took is None


def answers_until_now(member: str, text: str, first: str) -> list[Answer]:
    """The requests since a mark that have ended, up to the first one that has not. What they show
    can only grow."""
    records = lines_of("".join(text.rpartition("\n")[:2])) or []
    ended = {int(r["end"]) for r in records if "end" in r}
    begun = sorted(int(r["query"]) for r in records if "query" in r)
    last = next((n - 1 for n in begun if n not in ended), begun[-1] if begun else 0)
    now = json.dumps({"mark": "now", "queries": last})
    return read_answers(member, "\n".join([*map(json.dumps, records), now, ""]), first, "now") or []


def asked_after(
    answers: Iterable[Answer] | None, back: float, now: float
) -> tuple[int | None, bool | None]:
    """How often a validator asked the members from five seconds after its return on, and whether it
    did. Nobody knows if a run ended too soon after the return for a request to have ended."""
    if answers is None:
        return None, None
    asked = sum(answer.asked > back + 5 for answer in answers)
    return asked, True if asked else None if now < back + 20 else False


def items(
    answers: Iterable[Answer],
    downloads: Sequence[Download] = (),
    back: float | None = None,
    watch: Watch | None = None,
) -> list[Item]:
    """`watch` is that of the node that asked. It says when the node stood."""
    by_item: dict[tuple[str, int], list[Answer]] = defaultdict(list)
    for answer in answers:
        by_item[answer.block, answer.function].append(answer)
    result: list[Item] = []
    for found in by_item.values():
        # A wrong answer and one that came too late were served, but nobody could use them.
        served = min((a.done for a in found if a.usable), default=None)
        refused = sum(
            a.outcome == "refused" and not a.applied and (served is None or a.asked < served)
            for a in found
        )
        first = min(a.asked for a in found)
        applied = min(
            (d.applied for d in downloads for a in found if came_from(d, a)), default=None
        )
        result.append(
            Item(
                found[0].chain,
                len(found),
                most_at_once(found, back),
                refused,
                None if served is None else served - first,
                None
                if applied is None
                else applied - first - (watch.hidden(first, applied) if watch else 0.0),
            )
        )
    return result


@dataclass(frozen=True)
class Ask:
    """A download that a node began, as its log tells it."""

    at: float
    # What it wants: a block, a proof of it, or those after it.
    what: str
    # internal or public
    network: str
    # Which node it asks, as the log writes it.
    member: str


ASKED_FOR = re.compile(
    rb"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6})\d*\].*?asking for (.+) in the (internal|public) "
    rb"network from ([^\s\x1b]+)"
)


def asks_in(lines: Iterable[bytes]) -> list[Ask]:
    """The downloads in a log. They are there only if the node tells enough."""
    return [
        Ask(
            datetime.fromisoformat(found[1].decode() + "+00:00").timestamp(),
            *(part.decode(errors="replace") for part in found.groups()[1:]),
        )
        for line in lines
        if b"asking for " in line and (found := ASKED_FOR.search(line))
    ]


def lost_inside(asks: Iterable[Ask]) -> list[float]:
    """For each thing that a node asked the members for, and then the public network: how much later
    that was. So much time it lost by asking the members first."""
    first: dict[str, float] = {}
    lost: list[float] = []
    for ask in sorted(asks, key=lambda ask: ask.at):
        if ask.network == "internal":
            _ = first.setdefault(ask.what, ask.at)
        elif (begun := first.pop(ask.what, None)) is not None:
            lost.append(ask.at - begun)
    return lost


@dataclass(frozen=True)
class Fetched:
    """A masterchain block that a node stored with the bytes of a download, and applied."""

    seqno: int
    # Its root hash, in hex.
    root: str
    # Which node it came from, as the log writes it.
    member: str
    applied: float


STAMP = re.compile(rb"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6})")
STORING = re.compile(rb"\[!apply\(-1,8000000000000000,(\d+)\)\].*storing block data")
APPLIED = re.compile(
    rb"successfully finishing apply block query for \(-1,8000000000000000,(\d+)\):([0-9A-F]{64}):"
)
GOT_ONE = re.compile(rb"Downloaded block \[ w=-1 s=\d+ seq=(\d+) (\S+) \S+ \]")
GOT_ALL = re.compile(
    rb"downloaded next blocks after \[ w=-1 s=\d+ seq=(\d+) \] from (\S+) up to "
    rb"\[ w=-1 s=\d+ seq=(\d+) \]"
)


def fetched_in(lines: Iterable[bytes]) -> list[Fetched] | None:
    """The masterchain blocks that a node, of either release, has got by asking another one. None if
    its log does not tell so much that it would name them.

    That a block was downloaded is not enough: the consensus may have handed it over before, and then
    the bytes are thrown away. So the block has to be stored while it is applied, which happens only if
    it was not there, and before the download ends, because that one waits until it is applied."""
    told = False
    stored: dict[int, float] = {}
    applied: dict[tuple[int, str], float] = {}
    got: dict[int, tuple[str, float]] = {}
    found: dict[int, Fetched] = {}
    for line in lines:
        stamp = STAMP.search(line)
        if stamp is None:
            continue
        told |= b"[ 4]" in line
        at = datetime.fromisoformat(stamp[1].decode() + "+00:00").timestamp()
        if match := STORING.search(line):
            _ = stored.setdefault(int(match[1]), at)
        elif match := APPLIED.search(line):
            _ = applied.setdefault((int(match[1]), match[2].decode()), at)
        elif match := GOT_ONE.search(line):
            root = base64.b64decode(match[2]).hex().upper()
            _ = got.setdefault(int(match[1]), (root, at))
        elif match := GOT_ALL.search(line):
            for seqno in range(int(match[1]) + 1, int(match[3]) + 1):
                if seqno in found or seqno not in got or seqno not in stored:
                    continue
                root, end = got[seqno]
                done = applied.get((seqno, root))
                if done is not None and stored[seqno] <= done <= end:
                    found[seqno] = Fetched(seqno, root, match[2].decode(), done)
    return list(found.values()) if told else None


def root_of(block: str) -> str:
    """The root hash in the whole name of a block."""
    return block.split(":")[1].upper()


def judge_fetched(
    row: Row,
    what: str,
    gap: range,
    fetched: Sequence[Fetched] | None,
    names: Mapping[str, str],
    servers: Collection[str],
):
    """Whether a node that was away got blocks of that time from these. `names` says whose id it is.
    Without a log nobody knows it, and without a gap it was not tried."""
    counted = Counter(
        names[one.member]
        for one in fetched or ()
        if one.seqno in gap and names.get(one.member) in servers
    )
    shown = f"{counted.total()} of the {len(gap)} blocks made while it was away, {dict(counted)}"
    good = None if fetched is None or not gap else counted.total() > 0
    row.check(what, "its log cannot tell" if fetched is None else shown, "at least 1", good)


def fields_of(text: str) -> dict[str, list[str]]:
    """What a console answers: `name=value` pairs, some of them several times. A condition that is not
    met has a text after its name, and only the name is kept."""
    found: dict[str, list[str]] = defaultdict(list)
    for line in text.splitlines():
        if line.startswith("unmet="):
            found["unmet"].append(line.removeprefix("unmet=").split(":", 1)[0])
            continue
        for name, value in re.findall(r"(?:^|\s)([a-z_]+)=(\S+)", line):
            found[name].append(value)
    return dict(found)
