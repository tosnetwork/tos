#!/usr/bin/env python3
"""Rehearse the isolation of validators on a local network of its own.

Run A enters the isolation, keeps it for over an hour, moves a validator, takes away the relays,
the download sources and the majority, and removes the relays from the registry. Run B restarts and
pauses validators, lets them catch up from inside, changes the validator set, and adds a relay. Run C asks one isolated validator for as many
archives as it gives, and looks whether it still takes its part in the consensus. Run D does the
same in many short periods, and also counts in how many final certificates its signature is missing.
Run E lets isolated validators miss blocks, while the others are overloaded or answer nothing but
pings.

The runs can also be run in groups of rows, each on a network of its own and many at the same time
(`--run a-moves` and so on). A suite is what is joined: `ab`, `e`, `cd`, and two short looks at the
signatures, `look` and `less`. The suite `more` has rows that no whole run has: wrong addresses in the
registry, and starts without the DHT. Except in `cd` their nodes are of the engine for tests and wait
shorter, which the limits follow. No row is left out, but it may have its red control in another
group: only isolation_join.py says what the results of all groups mean. `--run usual` lets the ordinary engine
enter with the usual waits, stay for ten minutes and leave.

Every node has a network namespace. Nothing leads out of them, and nothing outside is touched:
all of it, the processes included, is gone when the driver ends or is killed. Only the run
directory stays.

Each row of the result compares what was measured with a limit and is PASS, FAIL or NOT DECIDED.
A row that was not reached is a FAIL. If the run was stopped for lack of space, or of archives to
make a load with, it is NOT DECIDED, and so is the run, unless something had failed before. The exit
status is 0 only if every row is PASS and the red controls were run too.

It needs the bindings that `test/tostester/generate_tl.py` makes, and PYTHONPATH has to name the
root of the sources.
"""

import argparse
import asyncio
import base64
import fcntl
import functools
import hashlib
import itertools
import json
import math
import os
import re
import resource
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from collections import Counter
from collections.abc import (
    AsyncGenerator,
    Awaitable,
    Callable,
    Generator,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import asdict, dataclass, field
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path
from statistics import median
from typing import Any, TextIO, override

from contract import WalletV1, WalletV1Blueprint
from isolation_evidence import (
    ALONE,
    ARCHIVES,
    FLUSHES_A_SECOND,
    FULL_ALLOWANCE,
    GROUPS,
    HEAVY_ALLOWANCE,
    INTERVAL,
    LONGEST_GAP,
    NAMED_GAP,
    NO_CONDITION,
    PAIR_SECONDS,
    PAIRS_OF_RUN,
    SAME_STALL,
    SIGNATURE_PERIOD,
    SIGNATURE_SETTLE,
    SLOW_FLUSH,
    SUITES,
    TOGETHER_WITHIN,
    USUAL,
    WAY_IN,
    WHOLE_NETWORK,
    Answer,
    Chain,
    Consensus,
    Counters,
    Download,
    Elections,
    Group,
    Growing,
    HostDisk,
    Item,
    Lacking,
    Line,
    Look,
    Looks,
    NoArchives,
    NoCampaign,
    NoEvidence,
    NoRoom,
    Pair,
    Progress,
    PublicNode,
    Returns,
    Row,
    Sent,
    Stopped,
    Tail,
    Tally,
    Waits,
    Watch,
    all_arrived,
    all_sent,
    all_there,
    among_the_first,
    announce_parent,
    answers_until_now,
    archive_problems,
    arrivals,
    asked_after,
    behind,
    block_ids,
    campaign_of,
    certificates,
    commit_of,
    compare,
    describe,
    digest_of_plan,
    end_by_signals_again,
    got_nothing,
    grown,
    how_long,
    in_time,
    items,
    judge_single,
    judge_stream,
    judge_way_in,
    judge_window,
    keep_failures,
    level_with,
    look_up,
    most_at_once,
    named_gaps,
    namespaces,
    next_change,
    none_arrived,
    none_sent,
    numbers,
    outcome,
    period_begins,
    prove_own_world,
    quiet_first,
    read_answers,
    read_downloads,
    read_parent,
    seconds,
    share_of,
    shared,
    shown_loss,
    shown_stalls,
    signature_loss,
    slowest,
    space_needed,
    suite_of,
    tally,
    until_enough,
    wave_of,
    whole_archives,
)
from pq_mixed_election_rehearsal import (
    ROOT,
    TOS,
    decode_validator_set,
    eventually,
    read_parameter,
    transfer,
)
from pytosiq_core import Cell, StateInit, WalletMessage, begin_cell
from registry_rehearsal import (
    GLOBAL_ID,
    POOL_FUNDS,
    QUIC_PORT_OFFSET,
    VECTORS,
    Rehearsal,
    WalletV3Blueprint,
    parameter_46,
    relays_of,
)
from tosapi import tos_api
from toslib.toslibjson import ToslibError
from tostester.install import Install
from tostester.network import DHTNode, FullNode, Network, StartOptions
from tostester.pq_election_fixture import make_pool_fixture
from tostester.pq_initial_validator import (
    MLDSA44,
    make_deterministic_pq_initial_validator,
    make_deterministic_pq_spare_validator,
)
from tostester.private_dir import PARENT_ENV, make_private_dir
from tostester.process_backend import LocalProcessBackend

PARENT = "TOS_ISOLATION_REHEARSAL_PARENT"
SOURCES = "TOS_TEST_INTERNAL_SOURCES"
LOAD = "TOS_TEST_ARCHIVE_LOAD"
ANSWERS = "TOS_TEST_INTERNAL_ANSWERS"
WAITS = "TOS_TEST_ISOLATION_WAITS"
# An option of every engine. A database reserves a little more than this on the disk for each of its
# logs, and with the usual 64 MiB the many small ones of a network take 13 GB when it begins.
MEMTABLE = "TOS_ROCKSDB_WRITE_BUFFER_SIZE"
# What the engine for tests has to understand. A group is a part of a run.
SWITCHES = {
    "a": (SOURCES,),
    "b": (),
    "c": (LOAD,),
    "d": (LOAD,),
    "e": (LOAD, ANSWERS),
    **{
        name: (
            *((WAITS,) if g.waits != USUAL else ()),
            *{"a": (SOURCES,), "b": (), "e": (LOAD, ANSWERS), "r": (ANSWERS,)}.get(g.kind, (LOAD,)),
        )
        for name, g in GROUPS.items()
    },
    **dict.fromkeys(ALONE, ()),
}
SUBNET = "10.77.0"
DRIVER = f"{SUBNET}.254"
MOVER = "v3"
# In run A one relay gets another address, and later the other one is removed.
RELAY_MOVER = "r2"
REMOVED = "r1"
# In run B this one is added only after the set has changed.
THIRD = "r3"
MOVED_TO = {MOVER: f"{SUBNET}.33", RELAY_MOVER: f"{SUBNET}.34"}
# Of the further rows. The operators of this validator and of this relay register wrong addresses. No
# node has the address of nobody.
MISTAKEN = "v6"
WRONG_RELAY = "r2"
NOBODY = f"{SUBNET}.44"
# A public node that is started for the first time while all validators are isolated.
NEWCOMER = "p3"
METRICS_PORT = 9100
RPC_PORT = 9200
# The network counts as started when each node has this masterchain block.
FIRST_HEIGHT = 4

GIB = 2**30
FREE_TO_GO_ON = 50 * GIB
# What a network with load writes in a second, at most, until a run has measured it.
GROWTH = 8 * GIB / 3600
# Run D begins only if there is room for all its pairs, after half an hour of preparation.
FREE_TO_START = {
    **dict.fromkeys("abce", 70 * GIB),
    "d": space_needed(FREE_TO_GO_ON, 1800 + PAIRS_OF_RUN * PAIR_SECONDS, GROWTH),
    **dict.fromkeys((*GROUPS, *ALONE), FREE_TO_GO_ON + 16 * GIB),
}

# Of the node. What can be shorter in a run is in its `waits`.
FRESH = 60
# Of the rehearsal, in seconds.
HALT = 300
# So long a relay is away that it takes whole archives when it is back.
AWAY = 600
# In run B the first election opens 102 minutes after the genesis. The rows before it take about 90.
ELECTIONS = {
    **dict.fromkeys("ace", Elections()),
    "b": Elections(first=7500),
    "d": Elections(first=20 * 3600),
}
# How long a message that is sent once may take.
SINGLE = 60
# So long after a change of the set row B7 ends, and B8 begins with an order to the registry.
AFTER_THE_CHANGE = 120
# The longest single question, to the public node or to the chain.
LOOK = 10
# How long the validators may need until they have a change of the registry, and a relay until all of
# them see it at its new address. After the first of the two an isolated validator has closed the way
# of a relay that was removed, but for the last packets of the old connections.
TAKEN_OVER = 60
SEEN_AGAIN = 120
LAST_PACKETS = 10
# With one relay left, so long after the other one has gone, no public node may be further behind the
# validators than this. In two trials the furthest was 11 s, and 149 s where they stood.
ALONE_AFTER = 30
KEEPS_UP = 60
# So many packets in 50 s come to a public node in each public overlay as long as it gets the blocks by
# broadcast. With one relay it was more than 12000, and less than 1200 when it had to download them all.
TRAFFIC_WINDOW = 50
BY_BROADCAST = 5000
PUBLIC_OVERLAYS = ("shard(-1,8000000000000000)", "shard(0,8000000000000000)")
# So much later than after 50 s the next one of these lines may come. It was 0.2 s.
LATE_LINE = 2
# Until the last validator is back in the public network after no relay is left: the time to take over
# the change, and the time for which a relay counts as seen.
NOBODY_LEFT = TAKEN_OVER + FRESH
# A relay that sends all the time: a message every so many seconds, also for a while before and after
# what is done meanwhile. A longer silence between two of them says nothing any more. A wallet has
# only one message on its way, so there are as many as arrive in about ten seconds.
STEADY = 0.2
AROUND = 30
MOST_SILENCE = 1
# So long before the first change and after the last one it has to have been sending.
COVERED = 10
STREAMERS = 48
# How often a relay is removed and added again while another one sends.
CHANGES = 3
# After a validator says that it has a new list, a packet may still be judged by the old one.
HANDED_OVER = 1
# A validator that reaches nobody has applied all blocks of its own database so long after its start.
OWN_BLOCKS = 60
# So long after a block all have told it.
LAST_TOLD = 2
# How long the packets of a relay that does not know of its removal are waited for. Meanwhile it gets
# so little from each node that the blocks it missed do not come through: small packets, and of the
# others a burst that is enough to set up connections, and then so many bytes a second. Some 100
# blocks tell it of its removal, of 30 kB each.
STILL_SENDS = 120
SMALL_PACKET = 400
SLOW_BURST = "64 kbytes"
SLOW_RATE = "2 kbytes/second"
# Without a relay: a message through each public node every so many seconds, for a minute after the
# moment from which on they have to arrive.
EVERY = 5
LASTS = 60
# How long a public node that was away for some minutes may need to be in step again, and how many
# blocks behind still is.
CATCH_UP = 300
IN_STEP = 10
# The same for one that knows nobody when the DHT comes back.
FIRST_CATCH_UP = 360
# How long the first message through a public node may need after nobody could reach that one: a
# minute until it dials again, and two rounds of up to 100 s in which the others and it ask the DHT.
HEARS_AGAIN = 300
# How long a validator that the others have cut off is watched for a block of its own, and how long a
# network that finds nobody.
CUT_OFF = 60
FINDS_NOBODY = 120
# How long a validator that went back to the public network may need until it is level again.
BACK_IN_STEP = 120
# So long one that has gone in again is watched, whether it stays there.
STAYS_IN = 30
# So long the wrong address of a relay is in the registry while another relay works.
UNNOTICED = 150
# How a validator names a relay that asks it from another address than the registered one.
ELSEWHERE = "seen, but not at its registered address"
# How long a relay that was cut off is given until the public validators see it again.
ASKS_AGAIN = 120
# How long a relay that was cut off has to be in step before the messages that it is given count.
STAYS_IN_STEP = 20
# How long one that is cut off is given new messages, until it has taken all of them.
TO_BE_TAKEN = 240
# After the key block with a new set, isolated validators were seen to refuse their relays from
# 0.39 s to 0.68 s. A message that is sent later says nothing about that.
GAP = 0.65

# Of runs C and D. The way of a validator to the others.
UPLINK = 1_000_000_000 / 8
LINE_DELAY = 0.02
DELAY = ("limit", "20000", "delay", "20ms")
# The red control of the load: with the same load, everything that v1 sends is on its way for so much
# longer. Laid down before the first run of it, with the limit that has to break: WHOLE_NETWORK, the
# time from a candidate to its final certificate in the whole network. A block that v1 makes gets to the
# others over that line, and v1 itself has it at once. Then the others vote twice. That took 0.067 s at
# the least in all periods that were measured before, so with the delay it takes 0.217 s or more. The
# limit is 1.2 times the value without load, whose highest was 0.164 s in 24 periods: 0.196 s. A quarter
# of all blocks are made by v1, and the value is the one that a twentieth of them exceed. A slower line
# would be no such control: how long things wait in front of it depends on what those who send do.
HARM = 0.15
HARMED = ("limit", "40000", "delay", f"{(LINE_DELAY + HARM) * 1000:.0f}ms")
# What v1 has to give away meanwhile, of its uplink. Each answer takes longer, and those who ask have
# only so many bytes on their way to them, so it may be less than without the delay.
STILL_LOADED = 0.5
PERIOD = 1200
PAIRS = 3
OTHER_THREE = ("v2", "v3", "v4")
# What each of the four asks for in a second. The members have one allowance together, of 64 slices
# and of 96 requests of all kinds, and no share of it is kept for any of them. Four times this is 72
# slices and 40 blocks, so some of each kind have to be refused.
ASKED = {"masterchain": 5, "shard": 13, "blocks": 5}
ARCHIVE = 100
# The isolation takes ten minutes, and ten archives of a chain that goes on less than that.
FILLING = 1200
SLICE = 2**21

# Networks that measure at the same time agree on it by these files, each in its own directory. They
# begin so long after the last one is ready, and none waits longer than this for the others.
READY = "ready"
ALL_KNOW = 30
WAIT_FOR_THE_WAVE = 600

# Of run E. How long a validator stands, so that it misses blocks and has half a minute to get them.
MISSED = 30
FAULTS = ("refused", "missing", "wrong", "late")
# What a validator missed of a shard it also gets from the members in the consensus, as long as the
# session is there in which the blocks were made. So it has to stand while a new one begins, and that
# in the middle of the time. The members get their orders a little before.
CHANGE_AFTER = MISSED / 2
ORDERED_BEFORE = 10
# It asks for a thing again a tenth of a second after a failure, until it returns after a minute.
MOST_REQUESTS = 650
# A refusal ends an attempt at once. One that brings nothing ends by itself, and the next one may
# begin before the member has noticed.
MOST_AT_ONCE = 2
MOST_MEMORY = GIB

# What a validator has to keep while it is isolated. The other two count only on the way in.
NEEDED_TO_STAY = frozenset(
    (
        "option",
        "not-off",
        "no-public-duty",
        "every-shard",
        "registry",
        "member",
        "registered",
        "in-step",
        "relay",
        "internal-sources",
    )
)


# How the checks of the gaps between blocks begin.
GAP_ROW = ("longest time without a new block", "before the stop: longest time without a new block")


# What runs one after the other, each with its rows and their titles.
type Stage = tuple[Callable[[], Awaitable[None]], dict[str, str]]


def free_space(path: Path) -> int:
    disk = os.statvfs(path)
    return disk.f_bavail * disk.f_frsize


def size_of(directory: Path) -> int:
    total = 0
    for at, _, names in os.walk(directory):
        for name in names:
            # The nodes remove files of their own.
            with suppress(OSError):
                total += os.lstat(os.path.join(at, name)).st_blocks * 512
    return total


@dataclass
class Seen:
    """What the logs say of one period of run D."""

    start: float
    end: float
    # Of the uplink of v1.
    sent: float
    # The masterchain blocks, from what the nodes answered.
    heights: list[int]
    # For which of them v1 cast its final vote, and to which its log has not come yet.
    voted: list[int]
    unlogged: set[int]
    # How long after the first of the three others, in seconds.
    late: list[float]
    # Of each of these blocks, when each validator cast its final vote.
    cast: dict[int, dict[str, float]] = field(default_factory=dict)


def driver_of(suite: str | None) -> dict[str, str]:
    """This program as it was committed, and what it is going to do."""
    load = numbers(globals()) | {"ASKED": ASKED, "DELAY": DELAY, "HARMED": HARMED}
    return {
        "commit": commit_of(Path(__file__).parent),
        "plan": digest_of_plan(suite, load),
    }


# The network.


def sh(*command: object, text: str | None = None) -> str:
    done = subprocess.run(
        [str(part) for part in command], input=text, check=True, capture_output=True, text=True
    )
    return done.stdout


def inside(name: str, *command: object) -> list[str]:
    return ["nsenter", f"--net=/run/netns/{name}", "--", *map(str, command)]


def neighbour_table() -> dict[str, int]:
    """The kernel has one table of IPv4 neighbours for all network namespaces of the machine. While
    it is full, packets are lost without a word, even on the loopback."""
    tables = json.loads(sh("ip", "-s", "-j", "ntable", "show", "name", "arp_cache"))
    whole = next(table for table in tables if "dev" not in table)
    return {what: int(whole[what]) for what in ("entries", "thresh3", "table_fulls")}


class Namespaces(LocalProcessBackend):
    """Runs each node in the namespace of its name. The names are in the order of creation."""

    def __init__(self, names: Sequence[str]):
        self.names: list[str] = list(names)
        self.engines: dict[str, Path] = {}
        # Of each program that nodes run: the copy that they really run, and its SHA-256.
        self.copies: dict[Path, tuple[Path, str]] = {}

    def keep(self, programs: Mapping[str, Path], directory: Path):
        """Copies programs before the first node starts. Whatever is built meanwhile, a node starts
        again with the same one."""
        directory.mkdir()
        for name, program in programs.items():
            copy = directory / name
            _ = shutil.copy2(program, copy)
            self.copies[program] = copy, digest(copy)

    @property
    def unchanged(self) -> bool:
        """Whether the copies are still what they were when they were made."""
        return all(copy.exists() and digest(copy) == was for copy, was in self.copies.values())

    def delay(self, name: str, *more: object):
        sh(*inside(name, "tc", "qdisc", "add", "dev", "eth0", "root", "netem", *DELAY, *more))

    def change_delay(self, name: str, delay: Sequence[str]):
        """Of a validator: its rate stays as it was."""
        command = ("tc", "qdisc", "change", "dev", "eth0", "root", "netem", *delay)
        sh(*inside(name, *command, "rate", "1gbit"))

    def delay_of(self, name: str) -> float:
        """In seconds, from what is in force."""
        shown = json.loads(sh(*inside(name, "tc", "-j", "qdisc", "show", "dev", "eth0")))
        return float(shown[0]["options"]["delay"]["delay"])

    def sent_bytes(self, name: str) -> int:
        links = json.loads(sh(*inside(name, "ip", "-s", "-j", "link", "show", "eth0")))
        return int(links[0]["stats64"]["tx"]["bytes"])

    def name(self, node_name: str) -> str:
        return self.names[int(node_name.rsplit("-", 1)[1])]

    def ip(self, name: str) -> str:
        return f"{SUBNET}.{self.names.index(name) + 1}"

    def mac(self, name: str | None) -> str:
        """Of a node, or of the driver."""
        return f"02:00:00:00:00:{0 if name is None else self.names.index(name) + 1:02x}"

    def fix_neighbours(self):
        """Each one knows from the start who has which address. Fixed entries do not count for the
        limit of the table, and many networks at once would need more than it holds."""
        addresses = {None: DRIVER, **{name: self.ip(name) for name in self.names}}
        for own in addresses:
            device = "bridge" if own is None else "eth0"
            lines = [
                f"neigh add {address} lladdr {self.mac(name)} nud permanent dev {device}\n"
                for name, address in addresses.items()
                if name != own
            ]
            command = ["ip", "-batch", "-"]
            sh(*(command if own is None else inside(own, *command)), text="".join(lines))

    def move(self, name: str, old: str, new: str):
        """The others find the new address as usual, and nobody has the old one any more. The node
        that moves keeps its fixed entries."""
        for other in (None, *self.names):
            if other != name:
                device = "bridge" if other is None else "eth0"
                command = ["ip", "neigh", "del", old, "dev", device]
                sh(*(command if other is None else inside(other, *command)))
        sh(*inside(name, "ip", "addr", "add", f"{new}/24", "dev", "eth0"))
        sh(*inside(name, "ip", "addr", "del", f"{old}/24", "dev", "eth0"))

    def create(self):
        sh("ip", "link", "set", "lo", "up")
        sh("ip", "link", "add", "bridge", "address", self.mac(None), "type", "bridge")
        sh("ip", "addr", "add", f"{DRIVER}/24", "dev", "bridge")
        sh("ip", "link", "set", "bridge", "up")
        for name in self.names:
            sh("ip", "netns", "add", name)
            peer = (
                "type",
                "veth",
                "peer",
                "name",
                "eth0",
                "address",
                self.mac(name),
                "netns",
                name,
            )
            sh("ip", "link", "add", f"to-{name}", *peer)
            sh("ip", "link", "set", f"to-{name}", "master", "bridge", "up")
            sh(*inside(name, "ip", "link", "set", "lo", "up"))
            sh(*inside(name, "ip", "addr", "add", f"{self.ip(name)}/24", "dev", "eth0"))
            sh(*inside(name, "ip", "link", "set", "eth0", "up"))
        self.fix_neighbours()

    def prove_separation(self):
        """There is one route, the one to the other nodes, and no way to anything else."""
        probe = (
            "import socket\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "try:\n    s.connect(('192.0.2.1', 9))\n"
            "except OSError as error:\n    print(error.errno)\n"
        )
        for name in (None, *self.names):
            where = (lambda *c: list(c)) if name is None else (lambda *c, n=name: inside(n, *c))
            routes = sh(*where("ip", "-4", "route")).splitlines()
            unreachable = sh(*where(sys.executable, "-I", "-c", probe)).strip()
            if len(routes) != 1 or not routes[0].startswith(f"{SUBNET}.0/24 "):
                raise Stopped(f"{name or 'the driver'} has other routes: {routes}")
            if unreachable != "101":
                raise Stopped(f"{name or 'the driver'} may reach an address outside")

    @override
    def ipv4_address(self, node_name: str) -> IPv4Address:
        return IPv4Address(self.ip(self.name(node_name)))

    @override
    async def spawn(
        self,
        node_name: str,
        executable: Path | str,
        args: Sequence[str | Path],
        cwd: Path,
        env: Mapping[str, str],
        capture_stdout: bool = False,
        *,
        stderr: int = asyncio.subprocess.PIPE,
    ) -> asyncio.subprocess.Process:
        name = self.name(node_name)
        program = Path(self.engines.get(name, executable))
        program, _ = self.copies.get(program, (program, ""))
        command = inside(name, program, *args)
        return await super().spawn(
            node_name, command[0], command[1:], cwd, env, capture_stdout, stderr=stderr
        )


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def count_packets(name: str, members: Iterable[str], removed: str):
    """Counts, in the namespace of a validator, the UDP packets to and from everybody else, to the
    new addresses, and to and from the relay that will be removed. Those from it are counted before
    the validator decides about them."""
    moved, relay_moved = MOVED_TO[MOVER], MOVED_TO[RELAY_MOVER]
    ruleset = f"""
table inet watch {{
  counter outside {{ }}
  counter moved {{ }}
  counter relay_moved {{ }}
  counter removed {{ }}
  counter from_removed {{ }}
  counter answers {{ }}
  set members {{ type ipv4_addr; elements = {{ {", ".join(members)} }}; }}
  chain sent {{
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    meta l4proto != udp accept
    ip daddr {moved} counter name moved accept
    ip daddr {relay_moved} counter name relay_moved accept
    ip daddr {removed} counter name removed accept
    ip daddr @members accept
    counter name outside
  }}
  chain received {{
    type filter hook input priority 20; policy accept;
    iifname "lo" accept
    meta l4proto != udp accept
    ip saddr {{ {moved}, {relay_moved}, {DRIVER} }} accept
    ip saddr {removed} counter name from_removed accept
    ip saddr @members accept
    counter name answers
  }}
}}
"""
    sh(*inside(name, "nft", "-f", "-"), text=ruleset)


def block_all_but(name: str, allowed: Iterable[str]):
    """The driver keeps its way in: it asks the console and the lite server."""
    addresses = ", ".join((DRIVER, *allowed))
    ruleset = f"""
table inet block {{ }}
delete table inet block
table inet block {{
  chain received {{
    type filter hook input priority -10; policy drop;
    iifname "lo" accept
    ip saddr {{ {addresses} }} accept
  }}
  chain sent {{
    type filter hook output priority 10; policy drop;
    oifname "lo" accept
    ip daddr {{ {addresses} }} accept
  }}
}}
"""
    sh(*inside(name, "nft", "-f", "-"), text=ruleset)


def unblock(name: str):
    sh(*inside(name, "nft", "delete", "table", "inet", "block"))


def clear_block(name: str):
    """The same, whether it is blocked or not."""
    ruleset = "table inet block { }\ndelete table inet block\n"
    sh(*inside(name, "nft", "-f", "-"), text=ruleset)


@contextmanager
def slow_line(name: str) -> Generator[None]:
    """What it sends goes out as always. Of what comes, large packets are dropped above the rate."""
    ruleset = f"""
table inet slow {{
  set senders {{
    type ipv4_addr
    flags dynamic
    size 256
  }}
  chain received {{
    type filter hook input priority -5; policy accept;
    iifname "lo" accept
    ip saddr {DRIVER} accept
    meta length <= {SMALL_PACKET} accept
    update @senders {{ ip saddr limit rate over {SLOW_RATE} burst {SLOW_BURST} }} counter drop
  }}
}}
"""
    sh(*inside(name, "nft", "-f", "-"), text=ruleset)
    try:
        yield
    finally:
        sh(*inside(name, "nft", "delete", "table", "inet", "slow"))


# What is recorded.


class Machine:
    """A node with everything the driver knows about it."""

    def __init__(self, name: str, node: FullNode):
        self.name: str = name
        self.node: FullNode = node
        self.running: bool = False
        # The clients are closed with the node, so not while one of them is asked.
        self.console_lock: asyncio.Lock = asyncio.Lock()
        self.client_lock: asyncio.Lock = asyncio.Lock()
        self.log: Tail = Tail(node.log_path)
        self.log_lost: bool = False
        self.sessions: Tail = Tail(node.session_log_path)
        self.events: list[tuple[float, str]] = []
        # Each change of the relays, as the internal network took it over: who came and who went. And
        # when it refused a packet, by the node that had sent it.
        self.lists: list[tuple[float, set[str], set[str]]] = []
        self.refusals: dict[str, list[float]] = {}
        # Lines about one of the two that could not be read.
        self.unread: list[str] = []
        self.told: bool = False
        # Of the public overlays: when a period was over, how long it was, and the packets that came.
        self.traffic: dict[str, list[tuple[float, float, int]]] = {}
        self.collated: list[tuple[float, int, int, int, bytes]] = []
        self.states: list[tuple[float, str, str, frozenset[str]]] = []
        self.watch: Watch = Watch()
        self.packets: Counters = Counters()
        self.packets_lock: asyncio.Lock = asyncio.Lock()
        self.consensus: Consensus | None = None
        self.height: tuple[float, int, int] | None = None
        # Of the masterchain, all that it told.
        self.looks: list[tuple[float, int]] = []
        self.progress: Progress | None = None
        self.starts: int = 0
        # How long it waits, as an engine for tests tells at each start.
        self.waits: list[str] = []
        # Of the last search for a block of its own: until when there was certainly none, and
        # whether there is one of which the chain could not be asked.
        self.none_until: float | None = None
        self.unasked: bool = False

    LINE: re.Pattern[bytes] = re.compile(
        rb"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6})\d*\].*?\b(Isolation: [^\x1b]*)"
    )
    STAMP: re.Pattern[bytes] = re.compile(rb"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6})\d*\]")

    # The log has ids in base64, and a list of them in braces. The words before the ids are looked for
    # by themselves: a line with them that cannot be read is not passed over.
    KEY: str = r"[0-9A-Za-z+/]{43}="
    KEYS: str = rf"\{{((?:{KEY}(?:, {KEY})*)?)\}}"
    CHANGE: bytes = b"Relays in the internal network by"
    REFUSAL: bytes = b"in private overlay from unknown source"
    RELAYS: re.Pattern[bytes] = re.compile(
        rb"%b masterchain block \d+: added %b, removed %b(?=\s|\x1b|$)"
        % (CHANGE, KEYS.encode(), KEYS.encode())
    )
    REFUSED: re.Pattern[bytes] = re.compile(
        rb": received (?:query|message) %b (%b)(?=\s|\x1b|$)" % (REFUSAL, KEY.encode())
    )

    TRAFFIC: re.Pattern[bytes] = re.compile(
        rb"Overlay_traffic overlay_name=(shard\(\S+\)) .*duration_sec=([\d.]+) .*in_pckts=(\d+)"
    )

    WAITS: re.Pattern[bytes] = re.compile(
        rb"Waits of this test build, in seconds: (\w+=\d+(?: \w+=\d+)*)"
    )

    def read_logs(self):
        for line in self.log.lines():
            if match := self.WAITS.search(line):
                self.waits.append(match[1].decode())
                continue
            if match := self.LINE.search(line):
                self.events.append(
                    (self.written(match[1]), match[2].decode(errors="replace").strip())
                )
                continue
            stamp = self.STAMP.search(line)
            if stamp and (match := self.TRAFFIC.search(line)):
                period = (self.written(stamp[1]), float(match[2]), int(match[3]))
                self.traffic.setdefault(match[1].decode(), []).append(period)
                continue
            if self.CHANGE not in line and self.REFUSAL not in line:
                continue
            change, refusal = self.RELAYS.search(line), self.REFUSED.search(line)
            if stamp and change:
                added, removed = (
                    {base64.b64decode(key).hex() for key in keys.split(b", ") if key}
                    for keys in change.groups()
                )
                self.lists.append((self.written(stamp[1]), added, removed))
            elif stamp and refusal:
                relay = base64.b64decode(refusal[1]).hex()
                self.refusals.setdefault(relay, []).append(self.written(stamp[1]))
            else:
                self.unread.append(line.decode(errors="replace").strip())
        for line in self.sessions.lines():
            if self.consensus is not None:
                self.consensus.read(self.name, line)
            if b'"validatorStats.collatedBlock"' not in line:
                continue
            with suppress(ValueError, KeyError, TypeError):
                record = json.loads(line)
                block = record["block_id"]
                self.collated.append(
                    (
                        float(record["collated_at"]),
                        int(block["workchain"]),
                        int(block["shard"]),
                        int(block["seqno"]),
                        base64.b64decode(block["root_hash"]),
                    )
                )

    @staticmethod
    def written(stamp: bytes) -> float:
        return datetime.fromisoformat(stamp.decode() + "+00:00").timestamp()

    def changed(self, relay: str, since: float, there: bool) -> list[float]:
        """When its internal network let this relay in, or put it out."""
        self.read_logs()
        return [
            at
            for at, added, removed in self.lists
            if at >= since and relay in (added if there else removed)
        ]

    def refused(self, relay: str, since: float, until: float = math.inf) -> int | None:
        """How many packets of this node the internal network refused. That there was none says only
        a whole log of which every line about that was read."""
        self.read_logs()
        count = sum(since <= at < until for at in self.refusals.get(relay, ()))
        return count or (0 if self.relays_known else None)

    def least_traffic(self, start: float, end: float) -> dict[str, int] | None:
        """How many packets came in each public overlay in 50 s, at least, of the periods that are
        whole within that time. None if the log is cut, if one of the overlays is missing, or if its
        periods do not follow each other from the one that was going on at the beginning to the last
        one that was over at the end."""
        self.read_logs()
        if not self.log_complete:
            return None
        least: dict[str, int] = {}
        for overlay in PUBLIC_OVERLAYS:
            periods = sorted(
                (at - long, at, n / long * TRAFFIC_WINDOW)
                for at, long, n in self.traffic.get(overlay, ())
                if at > start and at - long < end
            )
            whole = [came for begun, over, came in periods if start <= begun and over <= end]
            if not whole or periods[0][0] > start:
                return None
            # The one that was going on at the end may not be over yet.
            due = [*(begun for begun, _, _ in periods[1:]), end]
            most = [*(LATE_LINE for _ in periods[1:]), TRAFFIC_WINDOW]
            if any(
                late - over >= limit
                for late, limit, (_, over, _) in zip(due, most, periods, strict=True)
            ):
                return None
            least[overlay] = int(min(whole))
        return least

    def at(self, what: str, since: float) -> tuple[float, str] | None:
        """The first line of the log since then that says so."""
        self.read_logs()
        return next(((t, text) for t, text in self.events if t >= since and what in text), None)

    def left_for_isolation(self, since: float) -> float | None:
        line = self.at("every condition is met", since)
        return line and line[0]

    def limited(self, since: float) -> float | None:
        line = self.at("the transport is limited", since)
        return line and line[0]

    def returned(self, since: float) -> tuple[float, str] | None:
        line = self.at("back to the public network", since)
        return line and (line[0], line[1].split("network, ", 1)[-1])

    @property
    def relays_known(self) -> bool:
        """Whether something about the relays that was not found was not in the log."""
        return self.log_complete and not self.unread

    @property
    def log_complete(self) -> bool:
        return self.log.complete and not self.log_lost

    def fresh_height(self) -> tuple[float, int, int] | None:
        """The last height, if it was read not long ago."""
        if self.height is None or time.time() - self.height[0] > LONGEST_GAP:
            return None
        return self.height

    def fresh_progress(self) -> Progress | None:
        """What it had applied last, if that was read not long ago."""
        if self.progress is None or time.time() - self.progress.at > LONGEST_GAP:
            return None
        return self.progress

    def state(self) -> str | None:
        """What it said last, if that is not long ago."""
        if not self.states or time.time() - self.states[-1][0] > LONGEST_GAP:
            return None
        return self.states[-1][1]


def imported(log: str, known: int) -> int:
    """How many masterchain blocks a node took from whole archives while it started, by its log.
    `known` is the last one it had before. An attempt tells only where the masterchain is after it,
    and nothing else brings blocks between the attempts. One that failed counts for nothing."""
    line = r"archive import attempt summary: .* mc_top=(\d+) .*error=([^\s\x1b]+)"
    brought = 0
    for top, error in re.findall(line, log):
        if error == "none":
            brought += max(0, int(top) - known)
        known = max(known, int(top))
    return brought


async def ended(*tasks: asyncio.Task[Any]):
    """Stops them and waits until they are gone."""
    for task in tasks:
        _ = task.cancel()
    _ = await asyncio.gather(*tasks, return_exceptions=True)


class IsolationRehearsal(Rehearsal):
    group: Group | None = None
    waits: Waits = USUAL
    elections: Elections = Elections()
    # In how many sets of validators a proposal has to win.
    wins: int = 1

    def __init__(
        self,
        run: str,
        build: Path,
        tosctl: Path,
        order_tool: Path,
        test_engine: Path | None,
        out: Path,
        with_red: bool,
        campaign: str | None = None,
    ):
        super().__init__(build, tosctl, order_tool, out)
        self.name: str = run
        self.group = (GROUPS | ALONE).get(run)
        if self.group:
            run, self.waits = self.group.kind, self.group.waits
        self.elections = self.group.elections if self.group else ELECTIONS[run]
        self.archives: int = self.group.archives if self.group else ARCHIVES
        # What v1 gives.
        usual = FULL_ALLOWANCE if run in ("c", "d", "e") else HEAVY_ALLOWANCE
        self.allowance: int = self.group.allowance if self.group else usual
        self.kind: str = run
        # Of the suite `rollout`: the release that its network begins with.
        self.old_build: Path | None = None
        # Rows of other groups for which this one finds something.
        self.for_others: dict[str, Row] = {}
        self.with_red: bool = with_red
        self.driver: dict[str, str] = driver_of(suite_of(self.name))
        self.campaign: str | None = campaign
        # When the networks of this wave began to measure, all at the same time.
        self.wave_began: float | None = None
        self.test_engine: Path | None = test_engine
        self.seats: list[str] = [
            f"v{i + 1}" for i in range({"a": 6, "b": 7, "c": 4, "d": 4, "e": 4, "r": 6}[run])
        ]
        self.genesis_seats: list[str] = self.seats[:6]
        # Runs C, D and E: one validator under load, on a network with delay.
        self.under_load: bool = run in ("c", "d", "e")
        self.relays: list[str] = ["r1"] if self.under_load else ["r1", "r2"]
        if run == "b":
            self.relays.append(THIRD)
        # Nodes that only download. They are in the list of relays, or nobody would answer them. The
        # first one is a part of the load.
        self.clients: list[str] = {"c": ["c1", "c2"], "d": ["c1"], "e": ["c1", "c2"]}.get(run, [])
        self.loaders: list[str] = [*OTHER_THREE, "c1"] if self.under_load else []
        if run == "e":
            # Here v4 is the one that needs something.
            self.loaders = ["v2", "v3", "c1", "c2"]
        self.outsiders: list[str] = [*self.relays, *self.clients]
        # The public nodes. Row A8 stops the first and starts it again after the validators are back.
        self.public: list[str] = ["p2", "p"] if run in ("a", "r") else ["p"]
        if self.group and "N3" in self.group.rows:
            self.public.append(NEWCOMER)
        self.space: Namespaces = Namespaces(
            ["d1", "d2", *self.seats, *self.outsiders, *self.public]
        )
        self.machines: dict[str, Machine] = {}
        self.dhts: dict[str, DHTNode] = {}
        self.chain: Chain = Chain()
        self.halt_limit: float = HALT
        # How often the machine's table of neighbours had been full before, and its most entries.
        self.table_fulls: int = 0
        self.most_neighbours: int = 0
        self.watching_since: float = math.inf
        # Nodes that may end by themselves, because a row looks whether they do.
        self.may_end: set[str] = set()
        self.rows_by_name: dict[str, Row] = {}
        self.sources_file: Path = out / "sources-v4"
        self.users: list[WalletV1] = []
        self.streamers: list[WalletV1] = []
        # Where a validator may send packets. The seventh one belongs to it, because the others
        # talk to it as soon as it is in the next set.
        self.members: list[str] = [self.space.ip(name) for name in (*self.seats, *self.outsiders)]
        self.moved: set[str] = set()
        # Below those of the nodes. More than there are ever lookups at the same time.
        self.lookup_ports: Iterator[int] = itertools.cycle(range(23_001, 23_401))
        # The relays that the registry is to have now, with their addresses.
        self.listed: dict[str, str] = {}
        # Of run B: the change that adds the third one, its first signatures, and the set they are of.
        self.third: tuple[Path, list[Path], int] | None = None
        self.refused: int = 0
        # Whether tosctl said that the node itself has another address than the registered one.
        self.warned: bool = False
        self.watchers: list[asyncio.Task[None]] = []
        self.last_unmet: dict[str, list[str]] = {}
        self.entered: dict[str, float] = {}
        # Of the stage that is going on: each finds what has already broken a limit.
        self.so_far: list[Callable[[], None]] = []
        # Of run E: what the members do to the answers, the last mark that was ordered, and the one
        # from which on all of them are known to do so. No log has a mark 0.
        self.faults: Mapping[str, Mapping[str, str]] = {}
        self.marks: int = 0
        self.in_force: int = 0
        # Of runs C and D.
        self.more_options: dict[str, list[str]] = {}
        self.verbosity: dict[str, int] = {}
        self.loads: list[tuple[float, float]] = []
        # When the stage of a row began and ended.
        self.spans: dict[str, tuple[float, float]] = {}
        # Rows that did not end and after which the run could go on, and why they did not.
        self.ended: dict[str, Exception] = {}
        self.consensus: Consensus = Consensus()
        self.looks: list[tuple[float, str, int]] = []
        self.full: list[int] = []
        self.quiet_look: Look | None = None
        self.loading: bool = False
        self.load_changed: float = 0
        # Quiet and loaded. None: that pair was not measured.
        self.seen: list[tuple[Seen, Seen] | None] = []
        # Of each pair, what run C compares. And the line of v1: when, and how many seconds long.
        self.pair_looks: dict[int, list[Look]] = {}
        self.queue: list[tuple[float, float]] = []
        self.stores: dict[str, Growing] = {}
        # Of the disk that this network and all others of the host write to.
        self.disk: HostDisk = HostDisk()
        # Of run E: when each validator was last let in again.
        self.let_in: dict[str, float] = {}
        # Of each of the others: the height, and whose signatures are in the certificate.
        self.certificates: dict[str, dict[int, list[str]]] = {name: {} for name in OTHER_THREE}
        # Of the event loop that runs the rehearsal, so made inside it.
        self.stopped: asyncio.Future[Stopped] = asyncio.get_running_loop().create_future()
        self.heights: TextIO = (out / "heights.log").open("w", buffering=1)
        self.state_log: TextIO = (out / "states.log").open("w", buffering=1)
        self.packet_log: TextIO = (out / "packets.log").open("w", buffering=1)
        self.line_log: TextIO = (out / "line.log").open("w", buffering=1)
        self.load_log: TextIO = (out / "load.log").open("w", buffering=1)
        self.disk_log: TextIO = (out / "disk.log").open("w", buffering=1)
        # The wrapper: the commands run beside the public node, whose JSON-RPC is on its loopback.
        self.wrapper: Path = self.beside("p", tosctl)
        self.plain_tosctl: Path = tosctl
        self.tosctl: Path = self.wrapper

    def beside(self, name: str, tosctl: Path) -> Path:
        wrapper = self.out / f"tosctl-beside-{name}"
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.join(inside(name, tosctl))} "$@"\n')
        wrapper.chmod(0o700)
        return wrapper

    @override
    def note(self, text: str):
        super().note(f"{datetime.now().astimezone().isoformat(timespec='seconds')} {text}")

    def row(self, name: str) -> Row:
        if self.group and name not in self.rows_by_name:
            return self.for_others.setdefault(name, Row(name, ""))
        return self.rows_by_name[name]

    def ip(self, name: str) -> str:
        return MOVED_TO[name] if name in self.moved else self.space.ip(name)

    @override
    def address(self, seat: int) -> str:
        return f"{self.ip(self.seats[seat])}:{self.quic_ports[seat]}"

    def relay_id(self, name: str) -> str:
        return self.machines[name].node._fullnode_key.id.hex()

    def relay_address(self, name: str) -> str:
        port = self.machines[name].node.transport_ports[0] + QUIC_PORT_OFFSET
        return f"{self.ip(name)}:{port}"

    def seat(self, name: str) -> int:
        return self.seats.index(name)

    def others(self, *names: str) -> list[str]:
        return [name for name in self.genesis_seats if name not in names]

    # Starting and stopping.

    @property
    def first_nodes(self) -> list[str]:
        """All that the network begins with."""
        return [name for name in self.machines if name != NEWCOMER]

    def options(self, name: str) -> StartOptions:
        args = ["--registry-allow-private"]
        env: dict[str, str] = {}
        if self.waits != USUAL:
            env[WAITS] = ",".join(str(self.waits).split())
        # So that many networks find room. The one that is measured keeps what operators have.
        if self.waits != USUAL or (self.group and self.under_load and name != "v1"):
            env[MEMTABLE] = str(8 * 2**20)
        # Under load it is always told, so the rows say what it was whatever the build has by itself.
        if name == "v1" and (self.under_load or self.allowance != HEAVY_ALLOWANCE):
            args += self.allowing(self.allowance)
        if name in self.seats:
            args += [
                "--validator-isolation",
                "--exporter-address",
                f"{self.ip(name)}:{METRICS_PORT}",
            ]
            if name == "v4" and self.kind == "a" and self.test_engine is not None:
                env[SOURCES] = str(self.sources_file)
        elif name in self.relays:
            args += ["--public-rebroadcast", "--public-rebroadcast-fanout", "4"]
            args += ["--accept-certs-from", "*"]
        elif name == "p":
            args += ["--archive-ttl", "864000", "--json-rpc-address", f"127.0.0.1:{RPC_PORT}"]
        if name in (*self.loaders, *self.clients):
            env[LOAD] = str(self.orders_of(name))
        if self.kind == "e" and name in self.seats:
            env[ANSWERS] = str(self.answers_of(name))
        args += self.more_options.get(name, [])
        threads = 4 if self.under_load and name in self.seats else 1
        verbosity = self.verbosity.get(name, 2)
        return StartOptions(threads=threads, verbosity=verbosity, args=args, env=env)

    @staticmethod
    def allowing(heavy: int) -> list[str]:
        """So many slices in a second. The other limits are those that it has by itself."""
        return [
            *("--fullnode-ratelimit-global", "96"),
            *("--fullnode-ratelimit-heavy", str(heavy)),
            *("--fullnode-ratelimit-medium", "72"),
        ]

    def orders_of(self, name: str) -> Path:
        """What the client inside this node is to ask for."""
        return self.out / f"load-{name}"

    async def start(self, *names: str) -> float:
        begun = time.time()
        for name in names:
            machine = self.machines[name]
            machine.read_logs()
            if machine.starts:
                # A start writes the log anew.
                machine.log_lost |= not machine.log.complete
                machine.log.close()
                machine.node.log_path.rename(
                    machine.node.log_path.with_name(f"log.{machine.starts}")
                )
                machine.log = Tail(machine.node.log_path)
            machine.starts += 1
            await machine.node.run(self.options(name))
        for name in names:
            port = self.machines[name].node.transport_ports[2]

            async def answers(name=name, port=port):
                try:
                    _, writer = await asyncio.open_connection(self.ip(name), port)
                except OSError:
                    return None
                writer.close()
                return True

            await eventually(f"the console of {name}", answers, 120)
            self.check_config(name)
            if self.waits != USUAL:
                await self.check_waits(name)
            self.machines[name].running = True
            self.machines[name].watch.is_back(time.time())
        self.note(f"started {', '.join(names)}")
        return begun

    def check_config(self, name: str):
        """A start may write the configuration anew. With an old address in it the node announces
        that one, and the others answer to where nobody is."""
        path = self.machines[name].node.directory / "config.json"
        value = json.loads(path.read_text())["addrs"][0]["ip"]
        if (used := str(IPv4Address(value % 2**32))) != self.ip(name):
            raise Stopped(f"{name} is at {self.ip(name)}, and was started with {used}")

    async def check_waits(self, name: str):
        """All limits of the rows come from the same waits, so the node has to run with them."""
        machine = self.machines[name]

        async def told() -> bool | None:
            machine.read_logs()
            return True if len(machine.waits) == machine.starts else None

        await eventually(f"{name} tells how long it waits", told, 10)
        if machine.waits[-1] != str(self.waits):
            raise Stopped(f"{name} waits {machine.waits[-1]}, and not {self.waits}")

    async def halt(self, *names: str) -> float:
        """Stops nodes and says when the last one was gone."""

        async def one(machine: Machine):
            async with machine.console_lock, machine.client_lock:
                machine.running = False
                machine.height = machine.progress = None
                machine.watch.leaves(time.time())
                await machine.node.stop()

        await asyncio.gather(*(one(self.machines[name]) for name in names))
        self.note(f"stopped {', '.join(names)}")
        return time.time()

    # Looking.

    async def isolation(self, name: str) -> tos_api.Engine_validator_isolationStatus:
        machine = self.machines[name]
        request = tos_api.Engine_validator_getIsolationStatusRequest()
        async with machine.console_lock, asyncio.timeout(4):
            status = request.parse_result(await machine.node.engine_console.request(request))
        unmet = frozenset(item.condition for item in status.unmet)
        machine.states.append((time.time(), status.state, status.transport, unmet))
        machine.watch.seen.append(time.time())
        return status

    async def set_isolation(self, allowed: bool, *names: str) -> float:
        for name in names:
            machine = self.machines[name]
            request = tos_api.Engine_validator_setIsolationRequest(allowed=allowed)
            async with machine.console_lock:
                await machine.node.engine_console.request(request)
        self.note(f"set-isolation {'auto' if allowed else 'off'} on {', '.join(names)}")
        return time.time()

    async def watch_heights(self, name: str):
        machine = self.machines[name]
        while True:
            if machine.running:
                with suppress(Exception):
                    async with machine.client_lock, asyncio.timeout(4):
                        client = await machine.node.toslib_client()
                        head = (await client.get_masterchain_info()).last
                        if head is None:
                            raise ValueError("no head")
                        shards = (await client.get_shards(head)).shards
                        shard = min((s.seqno for s in shards), default=0)
                    machine.height = (time.time(), head.seqno, shard)
                    machine.looks.append((time.time(), head.seqno))
                    self.heights.write(f"{time.time():.3f} {name} {head.seqno} {shard}\n")
                    try:
                        self.chain.seen(time.time(), head.seqno, head.root_hash, shard)
                    except Stopped as stop:
                        self.stop_with(stop)
            await asyncio.sleep(0.4)

    async def read_progress(self, name: str) -> Progress | None:
        """What the lite server says of its height is neither the masterchain nor the shards: it
        follows the shards, but if they stay behind it follows the masterchain. So ask the engine."""
        machine = self.machines[name]
        request = tos_api.Engine_validator_getStatsRequest()
        async with machine.console_lock, asyncio.timeout(4):
            answer = await machine.node.engine_console.request(request)
        stats = {item.key: item.value for item in request.parse_result(answer).stats}
        progress = Progress.read(time.time(), stats)
        if progress is not None:
            self.heights.write(
                f"{progress.at:.3f} {name} applied {progress.masterchain} {progress.shards}\n"
            )
        return progress

    async def watch_progress(self, name: str):
        machine = self.machines[name]
        while True:
            if machine.running:
                with suppress(Exception):
                    if (progress := await self.read_progress(name)) is not None:
                        machine.progress = progress
                        if self.kind in ("c", "d"):
                            # The shards are never ahead of the masterchain, so this is both.
                            self.looks.append((progress.at, name, progress.shards))
            await asyncio.sleep(0.4)

    async def watch_states(self, name: str):
        """A validator may be isolated only while it has all it needs to stay. An answer that does
        not come says nothing: `judge_the_watch` sees to it that there were enough of them."""
        machine = self.machines[name]
        wrong = Lacking()
        while True:
            await asyncio.sleep(1)
            machine.read_logs()
            if not machine.running:
                wrong.look(time.time(), False)
                continue
            try:
                status = await self.isolation(name)
            except Exception:
                continue
            lacking = machine.states[-1][3] & NEEDED_TO_STAY
            self.state_log.write(
                f"{time.time():.3f} {name} {status.state} [{status.transport}] "
                f"{sorted(machine.states[-1][3])}\n"
            )
            if wrong.look(time.time(), status.state == "isolated" and bool(lacking)) > 5:
                self.stop_with(Stopped(f"{name} is isolated without {sorted(lacking)}"))

    def judge_the_watch(self, rows: Iterable[str], start: float, end: float):
        """The states are watched all the time; with a hole in it nothing follows from that."""
        for name in self.seats:
            machine = self.machines[name]
            if machine.unread and not machine.told:
                machine.told = True
                self.note(
                    f"{name} has a line about the relays that is unreadable: {machine.unread[0]}"
                )
        gap = max(self.machines[name].watch.longest_gap(start, end) for name in self.seats)
        for name in rows:
            self.row(name).check(
                "longest time in which the state of a running validator was not seen",
                f"{gap:.1f} s",
                f"at most {LONGEST_GAP} s",
                True if gap <= LONGEST_GAP else None,
            )
        if self.kind not in ("c", "d"):
            return
        unseen, stood = self.disk.longest_unseen(start, end), self.disk.stood(start, end)
        for name in rows:
            self.row(name).check(
                "longest time in which nobody looked at the disk of the host",
                f"{unseen:.1f} s",
                f"at most {SAME_STALL} s",
                True if unseen <= SAME_STALL else None,
            )
            self.row(name).tell(
                f"times in which the disk of the host stood, a flush above {SLOW_FLUSH} s, in UTC",
                shown_stalls(stood),
            )

    async def count(self, name: str):
        """Reads the counters of a validator. If that fails there is one reading less."""
        machine = self.machines[name]
        async with machine.packets_lock:
            asked = time.time()
            process = await asyncio.create_subprocess_exec(
                *inside(name, "nft", "-j", "list", "counters", "table", "inet", "watch"),
                stdout=asyncio.subprocess.PIPE,
            )
            try:
                output = (await asyncio.wait_for(process.communicate(), 5))[0]
            except TimeoutError:
                process.kill()
                await process.wait()
                return
            if process.returncode != 0:
                return
            with suppress(ValueError, KeyError, TypeError):
                values = {
                    item["counter"]["name"]: int(item["counter"]["packets"])
                    for item in json.loads(output)["nftables"]
                    if "counter" in item
                }
                machine.packets.add(asked, time.time(), values)
                self.packet_log.write(f"{asked:.3f} {name} {json.dumps(values)}\n")

    async def counted(self, *names: str) -> float:
        """A moment for which there is a reading of the counters."""
        now = time.time()
        await asyncio.gather(*map(self.count, names))
        return now

    async def sent(
        self, counter: str, start: Mapping[str, float], end: float | None = None
    ) -> dict[str, int | None]:
        """Packets of each validator from the first reading after its start until now."""
        end = await self.counted(*start) if end is None else end
        return {
            name: self.machines[name].packets.grew(counter, since, end)
            for name, since in start.items()
        }

    async def watch_packets(self, name: str):
        while True:
            await self.count(name)
            await asyncio.sleep(1)

    async def watch_the_run(self):
        while True:
            await asyncio.sleep(1)
            now = time.time()
            for machine in self.machines.values():
                pid = machine.node.process_id
                gone = pid is not None and not Path(f"/proc/{pid}").exists()
                if machine.running and gone and machine.name not in self.may_end:
                    self.stop_with(Stopped(f"{machine.name} ended by itself"))
            for chain in (-1, 0):
                grew = self.chain.grew[chain]
                last = max(self.watching_since, grew[-1] if grew else 0)
                if now - last > self.halt_limit:
                    self.stop_with(Stopped(f"chain {chain} stands for {now - last:.0f} s"))
            self.loads.append((now, os.getloadavg()[0]))
            self.load_log.write(f"{now:.0f} {self.loads[-1][1]:.0f}\n")
            # The other watches go on if this cannot be read. The end of the run looks again.
            with suppress(Exception):
                if full := self.table_was_full():
                    self.stop_with(full)
            # The last one, because the first reason counts.
            if free_space(self.out) < FREE_TO_GO_ON:
                self.stop_with(
                    NoRoom("no room on the disk: less than 50 GiB free. The data are kept")
                )

    def table_was_full(self) -> NoEvidence | None:
        """Whoever filled the table of neighbours: packets of this network may be lost since."""
        now = neighbour_table()
        self.most_neighbours = max(self.most_neighbours, now["entries"])
        lost = now["table_fulls"] - self.table_fulls
        if not lost:
            return None
        return NoEvidence(
            f"the machine's table of neighbours was full {lost} times ({now['entries']} entries "
            f"now, at most {now['thresh3']} that are not fixed), so packets may be lost"
        )

    def stop_with(self, reason: Stopped):
        if not self.stopped.done():
            self.stopped.set_result(reason)

    async def until(self, moment: float):
        while (left := moment - time.time()) > 0:
            await asyncio.sleep(min(left, 5))

    # A stage asks one of two questions about several nodes, and they must not be mixed up.
    #
    # "Did it happen in time?" is `wait_for`. For each node it is enough that it was seen once
    # within the limit, whenever that was. What the others said at that moment, or what it says
    # later, does not matter.
    #
    # "Is it so now?" is `isolated`, before a stage that needs isolated validators. All of them have
    # to say so at the same moment, and an old answer is none. How long each one took to get there
    # is the first question, and `entered_in_time` and the logs answer it.

    async def wait_for(
        self,
        row: Row,
        what: str,
        names: Iterable[str],
        look: Callable[[str], Awaitable[tuple[float, bool] | bool | None]],
        since: float,
        limit: float,
        judge: Callable[[Row, float | None], None] | None = None,
    ) -> float | None:
        """Did it happen in time? Asks again and again, all at once, until each one has said yes.
        `look` says None, or fails, when it could not look, and gives a time when it saw something
        earlier. It is judged once, also if the run is stopped before, by what was seen until then.
        After the limit one more no is enough; without any answer it goes on asking for a while."""
        looks = Looks(names, since, limit)

        def judge_it(row: Row):
            if judge is None:
                row.at_most(what, looks.took(), limit)
            else:
                judge(row, looks.took())

        async def one(name: str):
            asked = time.time()
            with suppress(Exception):
                seen = await look(name)
                if isinstance(seen, bool):
                    seen = (time.time() if seen else asked, seen)
                if seen is not None:
                    looks.add(name, *seen)

        with self.if_stopped(row, judge_it):
            while True:
                asked = time.time()
                _ = await asyncio.gather(*map(one, looks.open))
                late = in_time(looks.took(), limit) is False
                if not looks.open or late or asked >= since + limit + min(limit, SINGLE):
                    break
                await asyncio.sleep(0.5)
        judge_it(row)
        return looks.took()

    async def needed(
        self,
        row: Row,
        what: str,
        names: Iterable[str],
        look: Callable[[str], Awaitable[tuple[float, bool] | bool | None]],
        since: float,
        limit: float,
    ):
        """The same for what the stage cannot go on without."""
        took = await self.wait_for(row, what, names, look, since, limit)
        if took is None:
            raise NoEvidence(f"nobody could see in time: {what}")
        if took > limit:
            raise Stopped(f"not in time: {what}")

    def by_the_log(self, name: str, line: float | None, since: float, limit: float) -> float | None:
        """How long it took until the log of a validator had a line. That one is missing, or that
        there was no earlier one, says only a whole log."""
        certain = max(time.time(), line or 0) if self.machines[name].log_complete else None
        return how_long(since, limit, line, certain)

    def block_after(
        self, name: str, made: float | None, since: float, limit: float
    ) -> float | None:
        """The same for what `own_block` has just found, or not."""
        machine = self.machines[name]
        certain = machine.none_until if machine.sessions.complete else None
        return how_long(since, limit, made, certain)

    def returned_all(self, backs: Mapping[str, tuple[float, str] | None]) -> bool | None:
        """Whether all did. That one did not says only a whole log."""
        return all_there(
            True if back else False if self.machines[name].log_complete else None
            for name, back in backs.items()
        )

    def check_reasons(
        self,
        row: Row,
        what: str,
        backs: Mapping[str, tuple[float, str] | None],
        limit: str,
        right: Callable[[str], bool],
    ):
        reasons = {name: back[1] if back else "none" for name, back in backs.items()}
        good = all(right(back[1]) for back in backs.values() if back)
        row.check(what, reasons, limit, good and self.returned_all(backs))

    # Questions the rows ask.

    async def isolated(self, row: Row, names: Iterable[str], since: float, timeout: float = 900):
        """Are all of them isolated now? Waits until they are, and only then the stage goes on. Says
        when each one took the first step and the last, by its log."""
        names = list(names)
        deadline = time.time() + timeout
        times: dict[str, tuple[float, float]] = {}

        def now(name: str) -> bool | None:
            """By its last answer, unless that is old. Only what it says after the limit is a no."""
            machine = self.machines[name]
            if machine.state() is None:
                return None
            at, state, transport, _ = machine.states[-1]
            first, last = machine.left_for_isolation(since), machine.limited(since)
            if state == "isolated" and transport == "limited":
                if first is not None and last is not None:
                    times[name] = (first, last)
                    return True
                if not machine.log_complete:
                    return None
            return False if at >= deadline else None

        def judge(row: Row, together: bool | None = None):
            said = {name: now(name) for name in names}
            good = together or (False if False in said.values() else None)
            shown = "yes" if together else f"at the end {said}"
            row.check(f"isolated at the same time: {', '.join(names)}", shown, "yes", good)
            return good

        with self.if_stopped(row, judge):
            while True:
                asked = time.time()
                said = [now(name) for name in names]
                together = all(said) and asked <= deadline
                if together or False in said or asked >= deadline + LONGEST_GAP:
                    break
                await asyncio.sleep(0.5)
        good = judge(row, together)
        if good is None:
            raise NoEvidence(f"not seen isolated at the same time: {', '.join(names)}")
        if not good:
            raise Stopped(f"not isolated in time: {', '.join(names)}")
        self.note(f"isolated: {', '.join(names)}")
        return times

    async def return_of(self, name: str, since: float, timeout: float) -> tuple[float, str] | None:
        deadline = time.time() + timeout
        while True:
            late = time.time() >= deadline
            if (found := self.machines[name].returned(since)) or late:
                return found
            await asyncio.sleep(0.5)

    def leavers(self, names: Iterable[str], since: float, until: float = math.inf) -> Returns:
        """Who went back to the public network in that time, with the reason."""
        names = list(names)
        found = ((name, self.machines[name].returned(since)) for name in names)
        return Returns(
            [f"{name}: {back[1]}" for name, back in found if back and back[0] <= until],
            all(self.machines[name].log_complete for name in names),
        )

    def meanwhile(
        self,
        row: Row,
        names: Iterable[str],
        since: float,
        until: float = math.inf,
        interval: bool = True,
    ) -> Callable[[], None]:
        """Lays down that these do not go back and that the chains go on. A stage judges that at
        its end. If the room on the disk ends before, what has already happened still counts."""
        names = list(names)

        def broken():
            gone = self.leavers(names, since, until)
            if gone.found:
                row.check("returns before the run was stopped", gone, "none", False)
            longest = self.chain.interval(since, time.time()) if interval else None
            if longest is not None and longest > INTERVAL:
                row.at_most("longest time without a new block before the stop", longest, INTERVAL)

        self.so_far.append(broken)
        return broken

    @contextmanager
    def if_stopped(self, row: Row, judge: Callable[[Row], object]) -> Generator[None]:
        """For evidence that is there before the row can be judged by it. If the run is stopped
        until then, `judge` looks at what is known, and what has broken a limit still counts."""

        def broken():
            keep_failures(row, judge)

        self.so_far.append(broken)
        yield
        # After an exception it stays, for whoever ends the stage.
        self.so_far.remove(broken)

    def judge_entries(
        self,
        row: Row,
        since: float,
        allowed: Mapping[str, float],
        what: str,
        low: float,
        high: float,
    ):
        """Those that have left for the isolation, and those that should have by now. That a line is
        missing says so only in a whole log."""
        for name, at in allowed.items():
            left = self.machines[name].left_for_isolation(since)
            took = self.by_the_log(name, left, at, high)
            if left is not None or took is not None:
                row.within(what.format(name), took, low, high)

    async def entered_in_time(
        self,
        row: Row,
        since: float,
        allowed: Mapping[str, float],
        what: str,
        low: float,
        high: float,
        timeout: float,
    ) -> dict[str, tuple[float, float]]:
        """Waits until all are isolated. When each one left is judged at once, or, if the run is
        stopped before, as far as it is known."""

        def judge(trial: Row):
            self.judge_entries(trial, since, allowed, what, low, high)

        with self.if_stopped(row, judge):
            times = await self.isolated(row, allowed, since, timeout)
        for name, (left, _) in times.items():
            row.within(
                what.format(name), self.by_the_log(name, left, allowed[name], high), low, high
            )
        return times

    async def returns_in_time(
        self,
        row: Row,
        names: Sequence[str],
        since: float,
        timeout: Callable[[], float],
        what: str,
        origin: Callable[[], float],
        low: float,
        high: float,
        right: Callable[[str], bool],
        reason: str,
    ) -> dict[str, tuple[float, str] | None]:
        """Waits until all have gone back to the public network, and judges when and why."""

        def judge(trial: Row, whole: bool = False):
            backs = {name: self.machines[name].returned(since) for name in names}
            for name, back in backs.items():
                took = self.by_the_log(name, back and back[0], origin(), high)
                if back or whole or took is not None:
                    trial.within(what.format(name), took, low, high)
            backs = {name: back for name, back in backs.items() if back or whole}
            self.check_reasons(trial, "reasons", backs, reason, right)

        with self.if_stopped(row, judge):
            for name in names:
                _ = await self.return_of(name, since, timeout())
        judge(row, whole=True)
        return {name: self.machines[name].returned(since) for name in names}

    def nothing_outside(self, row: Row, since: Mapping[str, float]):
        """The same for packets to outside."""

        def broken():
            sent = {n: self.machines[n].packets.at_least("outside", t) for n, t in since.items()}
            if any(sent.values()):
                row.check("packets to outside before the run was stopped", sent, "0", False)

        self.so_far.append(broken)

    def nothing_from_outside(self, row: Row, name: str, since: float):
        def broken():
            got = self.machines[name].packets.at_least("answers", since)
            if got:
                row.check("packets from outside before the run was stopped", got, "0", False)

        self.so_far.append(broken)

    async def own_block(
        self, name: str, since: float, timeout: float = 60, only: int | None = None
    ) -> float | None:
        """When this validator first made a block that is in the chain, or in that chain `only`."""
        machine = self.machines[name]
        rejected: set[bytes] = set()
        machine.none_until = None
        deadline = time.time() + timeout
        while True:
            now = time.time()
            # Of these nobody knows yet: too new, or the chain could not be asked.
            open_ones: list[float] = []
            machine.unasked = False
            machine.read_logs()
            for at, workchain, shard, seqno, root_hash in list(machine.collated):
                if at < since or root_hash in rejected or only not in (None, workchain):
                    continue
                if seqno + 5 > self.chain.best[workchain]:
                    open_ones.append(at)
                    continue
                client = await self.machines[self.reader(name)].node.toslib_client()
                with suppress(Exception):
                    async with asyncio.timeout(5):
                        block = await client.lookup_block(workchain, shard, seqno)
                    if block.root_hash == root_hash:
                        machine.none_until = min([*open_ones, at])
                        return at
                    rejected.add(root_hash)
                    continue
                machine.unasked = True
                open_ones.append(at)
            machine.none_until = min([*open_ones, now])
            if now >= deadline:
                return None
            await asyncio.sleep(0.5)

    async def first_block(
        self, row: Row, what: str, name: str, since: float, limit: float, timeout: float
    ) -> float | None:
        """Whether it makes one in time, also if the run is stopped while it is waited for. When it
        made it: that is known only some blocks later."""
        made: float | None = None

        def judge(row: Row):
            row.at_most(what, self.block_after(name, made, since, limit), limit)

        with self.if_stopped(row, judge):
            made = await self.own_block(name, since, timeout)
        judge(row)
        return made

    def no_block(self, name: str, made: float | None) -> bool | None:
        """Whether it is certain that a validator made no block."""
        if made is not None:
            return False
        machine = self.machines[name]
        return True if machine.sessions.complete and not machine.unasked else None

    def reader(self, *without: str) -> str:
        """A validator that runs and has a height, to read the chain from."""
        best = self.chain.best[-1]
        for name in self.seats:
            height = self.machines[name].fresh_height()
            if name not in without and height and height[1] + 10 >= best:
                return name
        raise Stopped("no validator to read the chain from")

    def ports(self, name: str) -> set[int]:
        sockets = sh(*inside(name, "ss", "-lunH")).splitlines()
        return {int(line.split()[3].rsplit(":", 1)[1]) for line in sockets}

    async def lookup(self, identity: bytes, server: int, *more: str) -> bool:
        """Whether one of the DHT servers has an address of this identity."""
        config = self.machines["p"].node.directory / "config.global.json"
        port = next(self.lookup_ports)
        process = await asyncio.create_subprocess_exec(
            *inside("p", self.install.build_dir / "dht/dht-resolve", "-C", config),
            *("-s", str(server), "-p", str(port), "-k", identity.hex()),
            *("-n", "address", "-t", "8", *more),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        return await asyncio.wait_for(process.wait(), 30) == 0

    async def announced(self, name: str) -> list[str]:
        """The addresses that a relay or a public node has in the DHT, from each server."""
        found: list[str] = []
        for server in (0, 1):
            path = self.out / f"address-{name}-{server}.json"
            path.unlink(missing_ok=True)
            identity = self.machines[name].node._fullnode_key.id
            if await self.lookup(identity, server, "-j", str(path)):
                addresses = json.loads(path.read_text())["addrs"]
                found += [str(IPv4Address(address["ip"] % 2**32)) for address in addresses]
        return found

    async def in_dht(self, names: Iterable[str]) -> dict[str, bool | None]:
        """Whether the address of a node can be looked up. None if even the address of the
        public node cannot be, so that nothing follows from an empty answer."""

        def identities(name: str) -> list[bytes]:
            node = self.machines[name].node
            return [node.adnl_identity, node._fullnode_key.id]

        control = await asyncio.gather(
            *(self.lookup(identities("p")[1], server) for server in (0, 1))
        )

        async def one(name: str) -> bool | None:
            questions = [self.lookup(key, server) for server in (0, 1) for key in identities(name)]
            if any(await asyncio.gather(*questions)):
                return True
            return False if all(control) else None

        names = list(names)
        return dict(zip(names, await asyncio.gather(*map(one, names)), strict=True))

    async def check_addresses(
        self, row: Row, what: str, names: Sequence[str], since: float, limit: float
    ):
        """Whether all of them can be looked up again in time."""
        found: dict[str, bool | None] = dict.fromkeys(names)

        async def look(name: str) -> bool | None:
            found[name] = (await self.in_dht([name]))[name]
            return found[name]

        def judge(row: Row, took: float | None):
            row.check(what, found, "all", in_time(took, limit))

        _ = await self.wait_for(row, what, names, look, since, limit, judge)

    async def counted_by(self, name: str, metric: str) -> float:
        """What this validator has in this metric, not before now."""

        def fetch() -> tuple[str | None, str]:
            with urllib.request.urlopen(
                f"http://{self.ip(name)}:{METRICS_PORT}/metrics", timeout=5
            ) as answer:
                return answer.headers["X-TOS-Snapshot-Generation"], answer.read().decode()

        # The node counts at most every 15 s and answers from its last count until then. So the
        # first answer may be old. The next count begins after it.
        old: str | None = None

        async def new() -> str | None:
            nonlocal old
            try:
                generation, text = await asyncio.to_thread(fetch)
            except OSError:
                return None
            if old is None:
                old = generation
            return text if generation != old else None

        text = await eventually(f"a new count of {name}", new)
        values = re.findall(rf"^\S*{metric}\S* (\S+)", text, re.MULTILINE)
        if len(values) != 1:
            raise Stopped(f"{name} has no {metric}")
        return float(values[0])

    async def relayed(self, name: str) -> float:
        """User messages this validator got from relays since its start."""
        return await self.counted_by(name, "externals_from_relays_total")

    async def relayed_to_all(self, names: Sequence[str] | None = None) -> dict[str, float]:
        names = self.genesis_seats if names is None else names
        return dict(zip(names, await asyncio.gather(*map(self.relayed, names)), strict=True))

    async def on_chain(self, wallet: WalletV1) -> int:
        """The number of messages of a wallet, as a validator has it."""
        client = await self.machines[self.reader()].node.toslib_client()
        return (await WalletV1(client, wallet.address, wallet.key).current).seqno

    async def handed_in(self, sending: Awaitable[object]) -> bool | None:
        """Whether the public node took a message. Without an answer nobody knows that, and it may
        still arrive."""
        try:
            async with asyncio.timeout(LOOK):
                _ = await sending
            return True
        except Exception as error:
            said = str(error)
            silent = ("NETWORK", "TIMEOUT", "CANCELLED", "UNKNOWN: timeout")
            refused = said.startswith("LITE_SERVER_") and not said.startswith(
                tuple(f"LITE_SERVER_{word}" for word in silent)
            )
            self.note(
                f"a message {'is refused' if refused else 'gets no answer'}: {error!r} {said}"
            )
            return False if refused else None

    async def arrival(
        self, wallet: WalletV1, number: int, sent: float, timeout: float
    ) -> float | None:
        """How long a message took to get on chain, if it is seen there in time. Infinite if the
        chain does not have it when that is over. None if nobody knows, because the chain could not
        be asked then, or an answer that says it is there came too late. It ends `LOOK` seconds
        after the time at the latest."""
        limit = sent + timeout
        while (asked := time.time()) < limit + LOOK:
            there = None
            with suppress(Exception):
                async with asyncio.timeout(min(LOOK, limit + LOOK - asked)):
                    there = await self.on_chain(wallet) > number
            if there:
                took = time.time() - sent
                return took if took <= timeout else None
            if there is False and asked >= limit:
                return math.inf
            left = limit - time.time()
            await asyncio.sleep(min(1, left) if left > 0 else 1)
        return None

    async def small_message(self, wallet: WalletV1) -> tuple[int, Cell]:
        """A signed message that is ready to go, and its number."""
        number = await self.on_chain(wallet)
        body = begin_cell().store_bytes(secrets.token_bytes(8)).end_cell()
        return number, wallet.sign(transfer(wallet, wallet.address, body, TOS // 100), number)

    async def send_round(
        self, large: bool, timeout: float = 60, seen: list[float | None] | None = None
    ) -> list[float | None]:
        """One message from every user, sent to the public node. How long each one took, as `arrival`
        says it; infinite for a refused one. `seen` gets that as soon as it is known."""
        seen = [] if seen is None else seen

        async def one(wallet: WalletV1) -> float | None:
            body = begin_cell().store_bytes(secrets.token_bytes(8)).end_cell()
            if large:
                parts = [body] * (4 if self.under_load else 1)
                for _ in range(40):
                    parts = [
                        begin_cell()
                        .store_bytes(secrets.token_bytes(120))
                        .store_ref(part)
                        .end_cell()
                        for part in parts
                    ]
                whole = begin_cell()
                for part in parts:
                    whole = whole.store_ref(part)
                body = whole.end_cell() if len(parts) > 1 else parts[0]
            seqno = await self.on_chain(wallet)
            sent = time.time()
            message = transfer(wallet, wallet.address, body, TOS // 100)
            taken = await self.handed_in(wallet.send(message, seqno))
            self.refused += taken is not True
            if taken is False:
                return math.inf
            return await self.arrival(wallet, seqno, sent, timeout)

        async def told(wallet: WalletV1) -> float | None:
            seen.append(result := await one(wallet))
            return result

        return list(await asyncio.gather(*map(told, self.users)))

    async def check_messages(self, row: Row, small_rounds: int):
        before = await self.relayed_to_all()
        for large, rounds in ((False, small_rounds), (True, 1)):
            took: list[float | None] = []

            def judge(row: Row, large: bool = large, took: list[float | None] = took):
                row.check(
                    f"{'above 4096 bytes' if large else 'small'} messages on chain within 60 s",
                    arrivals(took),
                    "all",
                    all_arrived(took),
                )

            with self.if_stopped(row, judge):
                for _ in range(rounds):
                    _ = await self.send_round(large, seen=took)
            judge(row)
        after = await self.relayed_to_all()
        grew = {name: after[name] - before[name] for name in self.genesis_seats}
        row.check(
            "messages from relays, by validator", grew, "each above 0", min(grew.values()) > 0
        )

    async def check_public_reader(self, row: Row):
        """The public node has the results, though no validator talks to it."""

        async def same(_: str) -> bool:
            async with asyncio.timeout(SINGLE):
                for wallet in self.users:
                    if (await wallet.current).seqno != await self.on_chain(wallet):
                        return False
            return True

        what = "until the public node reads all results from its own database"
        _ = await self.wait_for(row, what, ["p"], same, time.time(), 60)

    # Setting up.

    @override
    async def vote(self, index, value, label):
        """Five of the six votes are enough, and the sixth would find nothing to vote on."""
        await self.until_all_know()
        nodes, owners = self.nodes, self.owners
        self.nodes, self.owners = nodes[:5], owners[:5]
        try:
            await super().vote(index, value, label)
        finally:
            self.nodes, self.owners = nodes, owners

    @override
    async def fund(self, blueprint, amount):
        await self.until_all_know()
        await super().fund(blueprint, amount)

    async def until_all_know(self):
        """A wallet that sends again as soon as the public node has its last message can be ahead
        of the validators: they refuse the new one by its number, and nobody sends it again. So
        all of them first have to have what the public node has."""
        head = (await self.client.get_masterchain_info()).last
        assert head is not None

        async def known():
            for name in self.seats:
                machine = self.machines[name]
                if machine.running:
                    progress = machine.fresh_progress()
                    if progress is None or min(progress.masterchain, progress.shards) < head.seqno:
                        return None
            return True

        await eventually(f"all validators have block {head.seqno}", known)

    async def until_all_answer(self, height: int, limit: float = 180):
        """The network waits for its first full node only. Any other may still be at the zero block
        then, and cannot answer for it: a read through its lite server would end the run."""
        late: dict[str, str] = dict.fromkeys(self.first_nodes, "not asked yet")

        async def answers(name: str):
            machine = self.machines[name]
            while name in late:
                try:
                    async with machine.client_lock:
                        client = await machine.node.toslib_client()
                        last = (await client.get_masterchain_info()).last
                except ToslibError as error:
                    if not str(error).startswith(("LITE_SERVER_NOTREADY", "LITE_SERVER_NETWORK")):
                        raise
                    late[name] = str(error)
                else:
                    if last is not None and last.seqno >= height:
                        del late[name]
                        return
                    late[name] = f"at block {last and last.seqno}"
                await asyncio.sleep(0.2)

        begun = time.time()
        try:
            async with asyncio.timeout(limit):
                _ = await asyncio.gather(*map(answers, list(late)))
        except TimeoutError as error:
            told = "; ".join(f"{name}: {why}" for name, why in late.items())
            raise Stopped(f"without block {height} after {limit:g} s: {told}") from error
        self.note(f"all nodes have block {height}, {time.time() - begun:.1f} s after the first")

    async def until_the_chain_hears(self, timeout: int = 120) -> str:
        """A node that has just started may send its messages to nobody yet. So the first one goes
        out until it has arrived. All of them have one number, so the chain takes only one."""

        def message() -> WalletMessage:
            body = begin_cell().store_bytes(secrets.token_bytes(8)).end_cell()
            return transfer(self.faucet, self.faucet.address, body, TOS // 100)

        what = "the chain hears the public node"
        return await self.until_taken(what, self.faucet, message, timeout)

    async def until_taken(
        self, what: str, wallet: WalletV1, message: Callable[[], WalletMessage], timeout: int = 120
    ) -> str:
        """Sends until the chain has it, every 3 s. `message` has to give new bytes each time, as a
        node hands on the same ones only once. The number is always the same, so only one counts."""
        first, begun = (await wallet.current).seqno, time.time()
        sent: list[float] = []

        async def taken():
            if (await wallet.current).seqno > first:
                return True
            if not sent or time.time() >= sent[-1] + 3:
                sent.append(time.time())
                await wallet.send(message(), first)
            return None

        def told(end: str) -> str:
            at = ", ".join(f"{t - begun:.1f}" for t in sent)
            return f"{end} after {time.time() - begun:.1f} s, sent at {at} s"

        try:
            await eventually(what, taken, timeout)
        except AssertionError:
            self.note(f"{what}: {told('nothing')}")
            raise
        self.note(f"{what}: {told('taken')}")
        return told("taken")

    async def stake_for(self, seats: Sequence[int], election: int):
        for seat in seats:
            await self.stake(seat, election)

        async def accepted():
            held = await self.participants()
            return True if held == {self.pools[seat].hash_part for seat in seats} else None

        await eventually(f"stakes of election {election}", accepted, 180)
        self.staked.add(election)

    def write_sources(self, *names: str):
        """The members that v4 may use as download sources."""
        ids = [self.machines[name].node.adnl_identity.hex() for name in names]
        new = self.sources_file.with_suffix(".new")
        new.write_text("".join(f"{i.upper()}\n{i}\n" for i in ids))
        new.replace(self.sources_file)

    @property
    def base_install(self) -> Install:
        """What makes the zero state, and the program of the DHT. The driver itself asks the nodes
        with the library of `install`: that of an older release refuses questions that it lacks."""
        return self.install

    def choose_programs(self):
        """Before the first node starts, and after the engine for tests is chosen."""

    async def first_order(self):
        """The nodes begin with isolation, but it is not to begin before the rows that look."""
        for name in self.seats:
            await self.set_isolation(False, name)

    async def set_up(self, net: Network):
        self._net = net
        config = net.config
        config.global_id = GLOBAL_ID
        config.global_version = 16
        config.shard_validators = len(self.genesis_seats)
        config.auth_network_tag = hashlib.sha256(b"isolation rehearsal").digest()
        config.enable_config_voting = True
        config.config_voting_min_wins = self.wins
        config.validator_economics_profile = True
        config.validator_election_stage_a_profile = True
        config.validator_election_stage_a_pq_genesis_count = len(self.genesis_seats)
        config.validator_election_stage_a_elected_for = self.elections.later
        config.validator_election_stage_a_start_before = self.elections.opens
        config.validator_election_stage_a_end_before = self.elections.closes
        config.bootstrap_validator_set_valid_for = self.elections.first
        config.validator_election_experiment_faucet_balance_nanotos = 800_000 * TOS

        wallet_code = self.code("wallet3")
        owners = [WalletV1Blueprint(-1) for _ in self.seats]
        operators = [WalletV3Blueprint(wallet_code) for _ in self.seats]
        hex_code = ROOT / "crypto/smartcont/single-nominator-pool/single-nominator-code.hex"
        pool_code = Cell.one_from_boc(bytes.fromhex(hex_code.read_text().strip()))
        pools = [
            make_pool_fixture(pool_code, owner.address, operator.address)
            for owner, operator in zip(owners, operators, strict=True)
        ]
        self.pools = [pool.address for pool in pools]

        for name in ("d1", "d2"):
            self.dhts[name] = net.create_dht_node()
        for name in (*self.seats, *self.outsiders, *self.public):
            node = net.create_full_node()
            for dht in self.dhts.values():
                node.announce_to(dht)
            self.machines[name] = Machine(name, node)
            if name in self.seats:
                seat = self.seat(name)
                make = (
                    make_deterministic_pq_initial_validator
                    if name in self.genesis_seats
                    else make_deterministic_pq_spare_validator
                )
                make(node, seat, validator_id=self.pools[seat].hash_part, algorithm_id=MLDSA44)
                self.nodes.append(node)
                self.quic_ports.append(node.transport_ports[0] + QUIC_PORT_OFFSET)
                count_packets(name, self.members, self.space.ip(self.relays[0]))
            else:
                node._local_config.validators = []
        if self.kind == "a" and self.test_engine is not None:
            self.space.engines["v4"] = self.test_engine
            self.write_sources(*self.seats)
        if self.waits != USUAL and self.test_engine is not None:
            self.space.engines |= dict.fromkeys(self.machines, self.test_engine)
        if self.under_load and self.test_engine is not None:
            for name in (*(self.seats if self.kind == "e" else self.loaders), *self.clients):
                self.space.engines[name] = self.test_engine
            for name in (*self.seats, *self.outsiders):
                self.space.delay(name, *(("rate", "1gbit") if name in self.seats else ()))
            for name in self.seats:
                self.machines[name].consensus = self.consensus
            for name in OTHER_THREE:
                self.stores[name] = Growing(self.machines[name].node.directory)

        self.choose_programs()
        for dht in self.dhts.values():
            await dht.run(StartOptions(threads=1, verbosity=1))
        await self.start(*self.first_nodes)
        await asyncio.wait_for(net.wait_mc_block(FIRST_HEIGHT), 180)
        await self.until_all_answer(FIRST_HEIGHT)
        self.watching_since = time.time()
        watchers = [self.watch_heights(name) for name in self.machines]
        watchers += [self.watch_states(name) for name in self.seats]
        watchers += [self.watch_progress(name) for name in self.seats]
        watchers += [self.watch_packets(name) for name in self.seats]
        if self.kind == "d":
            watchers.append(self.watch_the_line())
        if self.kind in ("c", "d"):
            watchers.append(self.watch_the_disk())
        self.watchers = [asyncio.create_task(w) for w in (*watchers, self.watch_the_run())]
        await self.first_order()

        # The public node never stops, so the wallets keep their client.
        async with self.machines["p"].client_lock:
            self._client = await self.machines["p"].node.toslib_client()
        self._faucet = net.zerostate.main_wallet(self.client)
        await self.until_the_chain_hears()
        for owner in owners:
            await self.fund(owner, 100 * TOS)
            self.owners.append(owner.materialize(self.client))
        for operator in operators:
            await self.fund(operator, 100 * TOS)
            self.wallets.append(operator.materialize(self.client))
        self.operators = list(self.wallets)
        relay_operator = WalletV3Blueprint(wallet_code)
        await self.fund(relay_operator, 100 * TOS)
        self._relay_operator = relay_operator.materialize(self.client)
        for pool in pools:
            await self.deploy(pool.state_init, POOL_FUNDS)
        for blueprint in [
            WalletV1Blueprint(0) for _ in range(6 if self.kind in ("b", "r") else 24)
        ]:
            await self.fund(blueprint, (100 if self.under_load else 5) * TOS)
            self.users.append(blueprint.materialize(self.client))
        rows = self.group.rows if self.group else ()
        # In a group only these have a relay that sends all the time.
        idle = self.under_load or (self.group and not {"A16", "B11"} & set(rows))
        for blueprint in [WalletV1Blueprint(0) for _ in range(0 if idle else STREAMERS)]:
            await self.fund(blueprint, 5 * TOS)
            self.streamers.append(blueprint.materialize(self.client))

        self.configure(make_private_dir("isolation-rehearsal"), RPC_PORT)
        for seat, wallet in enumerate(self.operators):
            await self.import_operator(f"operator-{seat + 1}", wallet)
            self.bind(seat, f"operator-{seat + 1}")
        await self.import_operator("relay-operator", self.relay_operator)
        await self.first_registry()

    async def first_registry(self):
        """The registry, with the operators of all validators and without an address."""
        code = self.code("validator-registry")
        empty = begin_cell().store_uint(2, 8).store_uint(0, 32).store_uint(0, 16).store_uint(0, 2)
        assert code.hash.hex() == VECTORS["code_hash"]
        address = await self.deploy(StateInit(code=code, data=empty.end_cell()), 20 * TOS)
        assert address == self.registry
        await self.vote(46, parameter_46(self.registry), "parameter 46")
        for seat in range(len(self.genesis_seats)):
            await self.owner_registers(seat, self.operators[seat])

    # The list of relays.

    async def signed(self, name: str, address: str | None) -> tuple[Path, list[Path]]:
        """A change that as many validators have signed as it needs, and no more: more than two
        thirds to give a relay an address, more than half to remove it. All have equal weight."""
        count = len(self.genesis_seats)
        change = await self.propose(self.relay_id(name), address)
        needed = count // 2 + 1 if address is None else 2 * count // 3 + 1
        return change, [await self.sign(change, seat) for seat in range(needed)]

    async def sign_and_submit(self, name: str, address: str | None):
        change, signatures = await self.signed(name, address)
        # The wallet may have sent the change before this one.
        await self.until_all_know()
        await self.submit_signed(name, address, change, signatures)

    async def submit_signed(
        self, name: str, address: str | None, change: Path, signatures: Sequence[Path]
    ):
        output = await self.submit(change, signatures)
        assert "Done" in output, output
        if address is None:
            del self.listed[name]
        else:
            self.listed[name] = address

    async def check_the_list(self, row: Row, what: str, since: float):
        """How long it takes until every validator has read the present list in the registry."""
        wanted = {self.relay_id(name): (at, True) for name, at in self.listed.items()}
        names = [name for name in self.seats if self.machines[name].running]

        async def has_it(name: str) -> bool:
            async with self.machines[name].console_lock, asyncio.timeout(4):
                answer = await self.status(self.machines[name].node)
            return relays_of(answer) == wanted

        _ = await self.wait_for(row, what, names, has_it, since, TAKEN_OVER)

    async def list_the_relays(self, row: Row):
        """The validators give every relay, and every client that makes load, its place in the
        registry. Nothing else says who is one, and where. The third one has to wait."""
        if self.with_red:
            details: dict[str, str] = {}

            async def says_so(name: str) -> bool:
                unmet = {u.condition: u.detail for u in (await self.isolation(name)).unmet}
                details[name] = unmet.get("relay", "met").lower()
                return details[name] == "none in the registry"

            def judge(row: Row, took: float | None):
                row.red("a relay while the registry has none", details, in_time(took, 60))

            _ = await self.wait_for(row, "", self.genesis_seats, says_so, time.time(), 60, judge)
        for name in self.outsiders:
            if name != THIRD:
                await self.sign_and_submit(name, self.relay_address(name))
        await self.check_the_list(row, "until all have the relays in their list", time.time())

    async def check_new_lists(
        self, row: Row, what: str, names: Sequence[str], written: float, since: float
    ) -> float:
        """How long after `since` all have limited their transport to a new list of addresses. The
        change was `written` before that. Says when that was, or when nobody waited any more."""

        def lines() -> list[float | None]:
            return [self.machines[name].limited(written) for name in names]

        while not all(lines()) and time.time() < since + TAKEN_OVER:
            await asyncio.sleep(0.5)
        found = [line and max(line, since) for line in lines()]
        took = [
            self.by_the_log(name, line, since, TAKEN_OVER)
            for name, line in zip(names, found, strict=True)
        ]
        row.at_most(what, slowest(took, TAKEN_OVER), TAKEN_OVER)
        return max(line for line in found if line) if all(found) else time.time()

    # The rows. A stage fills one or several of them.

    async def a1_all_off(self, name: str = "A1"):
        row = self.row(name)
        await self.list_the_relays(row)
        last = self.seat("v6")
        for seat in range(len(self.genesis_seats)):
            if seat != last:
                await self.set_address(seat, self.address(seat))
        if self.with_red:
            wanted = self.pools[last].hash_part.hex()

            async def names_it(name: str) -> bool:
                unmet = {u.condition: u.detail for u in (await self.isolation(name)).unmet}
                return wanted in unmet.get("registered", "").lower()

            def judge(row: Row, took: float | None):
                caught = in_time(took, 60)
                row.red("all name v6 while it has no address", caught, caught)

            _ = await self.wait_for(row, "", self.genesis_seats, names_it, time.time(), 60, judge)
        await self.set_address(last, self.address(last))

        async def only_off(name: str) -> bool:
            unmet = sorted(u.condition for u in (await self.isolation(name)).unmet)
            self.last_unmet[name] = unmet
            return unmet == ["not-off", "waiting"]

        def judge_unmet(row: Row, took: float | None):
            limit = "not-off and waiting on all six"
            row.check("unmet conditions", self.last_unmet, limit, in_time(took, 300))

        _ = await self.wait_for(
            row, "", self.genesis_seats, only_off, time.time(), 300, judge_unmet
        )

    async def a2_public(self):
        row, a5 = self.row("A2"), self.row("A5")
        start = await self.counted(*self.genesis_seats)
        _ = self.meanwhile(row, (), start)
        await self.until(start + 300)
        end = time.time()
        row.at_most("longest time without a new block", self.chain.interval(start, end), INTERVAL)
        outside = await self.sent("outside", dict.fromkeys(self.genesis_seats, start))
        found = await self.in_dht(self.genesis_seats)
        native = {n: self.native_open(n) for n in self.genesis_seats}
        row.check("packets to outside", outside, "above 0 for each", all_sent(outside.values()))
        row.check("addresses in the DHT", found, "all", all_there(found.values()))
        a5.red("the packet counter in the public network", outside, all_sent(outside.values()))
        a5.red("the lookup in the DHT in the public network", found, all_there(found.values()))
        a5.red("the port check in the public network", native, all(native.values()))

    def native_open(self, name: str) -> bool:
        return self.machines[name].node.transport_ports[0] in self.ports(name)

    async def a3_enter(self):
        row = self.row("A3")
        start = time.time()
        _ = self.meanwhile(row, self.genesis_seats, start)
        allowed: dict[str, float] = {}
        settle = self.waits.settle
        entry = (start, allowed, "{}, from auto to leaving", settle - 1, settle + 5)
        with self.if_stopped(row, lambda trial: self.judge_entries(trial, *entry)):
            for i, name in enumerate(self.others("v6")):
                await self.until(start + settle / 5 * i)
                allowed[name] = await self.set_isolation(True, name)
            await self.until(start + 1.5 * settle)
            state = self.machines["v6"].state()
            what = f"v6 is still off after {1.5 * settle:.0f} s"
            row.red(what, state, None if state is None else state == "public")
            allowed["v6"] = await self.set_isolation(True, "v6")
        times = await self.entered_in_time(row, *entry, 900)
        gone = self.leavers(self.genesis_seats, start)
        row.check("returns", gone, "none", gone.none)
        interval = self.chain.interval(start, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.entered = {name: last for name, (_, last) in times.items()}

    async def enter_together(self, row: Row, names: Sequence[str]):
        since, settle = await self.set_isolation(True, *names), self.waits.settle
        _ = await self.entered_in_time(
            *(row, since, dict.fromkeys(self.genesis_seats, since), "{}, from auto to leaving"),
            *(settle - 5, settle + 5, settle + 300),
        )

    async def a0_enter(self):
        await self.enter_together(self.row("A0"), self.genesis_seats)

    async def a19_stay(self):
        """Ten minutes in which all goes on as before."""
        row, names, begun = self.row("A19"), self.genesis_seats, time.time()
        _ = self.meanwhile(row, names, begun)
        since = dict.fromkeys(names, await self.counted(*names))
        self.nothing_outside(row, since)
        await self.check_messages(row, 1)
        for name in names:
            await self.first_block(row, f"until {name} makes a block", name, begun, 300, 300)
        await self.until(begun + 600)
        gone = self.leavers(names, begun)
        row.check("returns", gone, "none", gone.none)
        packets = await self.sent("outside", since)
        good = none_sent(packets.values())
        row.check("packets to outside", packets, "0 for each", good)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    async def a4_to_a7_stretch(self):
        """So long without a return that every old record in the DHT is gone."""
        a4, a5, a6, a7 = (self.row(name) for name in ("A4", "A5", "A6", "A7"))
        start = max(self.entered.values())
        since = {n: self.entered[n] + 1 for n in self.genesis_seats}
        _ = self.meanwhile(a4, self.genesis_seats, start)
        self.nothing_outside(a5, since)
        await self.until(start + 120)
        await self.check_messages(a6, 4)
        await self.check_public_reader(a6)

        await self.until(start + 300)

        async def makers(begun: float, when: str):
            made: list[bool | None] = []

            def judge(row: Row):
                what = f"validators with blocks in the {when} 5 min"
                row.check(what, made.count(True), "6", all_there(made))

            with self.if_stopped(a4, judge):
                for name in self.genesis_seats:
                    block = await self.own_block(name, begun, 60)
                    made.append(in_time(self.block_after(name, block, begun, 300), 300))
            judge(a4)

        await makers(start, "first")
        stopped = await self.halt("r1")
        one_relay = self.meanwhile(a7, self.genesis_seats, stopped, interval=False)
        await self.until(stopped + 90)
        await self.check_messages(a7, 1)
        await self.until(stopped + 300)
        gone = self.leavers(self.genesis_seats, stopped)
        a7.check("returns with one relay left", gone, "none", gone.none)
        self.so_far.remove(one_relay)
        await self.start("r1")

        await self.until(start + self.waits.record + 90)
        end = time.time()
        minutes = f"{(end - start) / 60:.0f} min"
        gone = self.leavers(self.genesis_seats, start)
        a4.check(f"returns in {minutes}", gone, "none", gone.none)
        interval = self.chain.interval(start, end)
        a4.at_most("longest time without a new block", interval, INTERVAL)
        await makers(end - 300, "last")

        packets = await self.sent("outside", since)
        a5.check(
            "packets to outside since the first count after the entry",
            packets,
            "0 for each",
            none_sent(packets.values()),
        )
        native = {n: self.native_open(n) for n in self.genesis_seats}
        a5.check("native ports open", native, "none", not any(native.values()))
        found = await self.in_dht(self.genesis_seats)
        unknown = None in found.values()
        good = False if any(found.values()) else None if unknown else True
        a5.check(f"addresses in the DHT {minutes} after the last entry", found, "none", good)

    async def a18_far_behind(self):
        """A relay was away for ten minutes, and the only public node it reaches was away as long.
        What it loads then, whole archives too, it has from the validators."""
        row, name, public = self.row("A18"), RELAY_MOVER, "p2"
        begun = time.time()
        stays = self.meanwhile(row, self.genesis_seats, begun)
        stopped = await self.halt(name, public)
        await self.until(stopped + AWAY)
        servers = [self.space.ip(server) for server in self.dhts]
        without = [self.ip(public), *servers]
        block_all_but(public, [self.ip(name), *servers])
        block_all_but(name, without)
        since = await self.start(name, public)
        await self.until(since + 20)
        before = low = await self.read_progress(name)
        if self.with_red:
            await self.until(since + 60)
            high = await self.read_progress(name)
            still = None
            if low is not None and high is not None:
                still = (low.masterchain, low.shards) == (high.masterchain, high.shards)
            row.red("with the public node alone nothing more is applied", (low, high), still)
            before = high
        # Anew, because a node that found nothing for a minute no longer asks for archives.
        await self.halt(name)
        block_all_but(name, [*without, *(self.ip(seat) for seat in self.genesis_seats)])
        # Only this level says what an import has brought.
        self.verbosity[name] = 3
        try:
            since = await self.start(name)
        finally:
            del self.verbosity[name]

        async def level(name: str) -> tuple[float, bool] | None:
            progress = await self.read_progress(name)
            if progress is None:
                return None
            least = min(progress.masterchain, progress.shards)
            return progress.at, least >= self.chain.best[-1] - IN_STEP

        what = f"until {name} is within {IN_STEP} blocks, from the validators alone"
        _ = await self.wait_for(row, what, [name], level, since, 600)
        log = self.machines[name].node.log_path.read_text(errors="replace")
        brought = imported(log, before.masterchain) if before is not None else None
        good = bool(brought) or None
        row.check("masterchain blocks that it took from whole archives", brought, "above 0", good)
        unblock(name)
        unblock(public)
        what = "until the public node is level again"
        await self.needed(row, what, [public], level, time.time(), 2 * CATCH_UP)
        gone = self.leavers(self.genesis_seats, begun)
        row.check("returns", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(stays)

    def move(self, name: str):
        """Gives the namespace and the configuration of a stopped node another address."""
        old, node = self.ip(name), self.machines[name].node
        self.moved.add(name)
        self.space.move(name, old, self.ip(name))
        path = node.directory / "config.json"
        document = json.loads(path.read_text())
        value = int(IPv4Address(self.ip(name)))
        value = value - 2**32 if value >= 2**31 else value
        document["addrs"][0]["ip"] = value
        path.write_text(json.dumps(document))
        # The file of a node that is no validator is written from this at each start.
        kept = node._local_config.addrs[0]
        if not isinstance(kept, tos_api.Engine_addr):
            raise Stopped(f"the address of {name} is not a plain one")
        kept.ip = value
        for address in (node._addr, node._liteserver_addr, node._engine_console_addr):
            address.ip = IPv4Address(self.ip(name))
        if name not in self.seats:
            return
        document = json.loads(self.config.read_text())
        server = f"node-{self.seat(name) + 1}"
        document["nodes"][server]["server_address"] = node._engine_console_addr.address
        self.write_config(document)

    async def a11_move(self):
        row, others, seat = self.row("A11"), self.others(MOVER), self.seat(MOVER)
        begun = await self.halt(MOVER)
        _ = self.meanwhile(row, others, begun)
        self.move(MOVER)
        # Its operator asks nobody else: the command talks to this node, which is new where it is.
        self.more_options[MOVER] = ["--json-rpc-address", f"127.0.0.1:{RPC_PORT}"]
        await self.start(MOVER)
        del self.more_options[MOVER]

        async def mismatch(_: str) -> bool:
            return (await self.status(self.machines[MOVER].node)).reason == "mismatch"

        what = "until v3 sees that its row is old"
        await self.needed(row, what, [MOVER], mismatch, time.time(), 180)
        if self.with_red:
            waited = await self.counted(*others)
            await self.until(waited + 120)
            made = await self.own_block(MOVER, waited, 1)
            dialled = await self.sent("moved", dict.fromkeys(others, waited))
            row.red(
                "blocks of v3 without the registration", made or "none", self.no_block(MOVER, made)
            )
            row.red("packets to its new address without it", dialled, none_sent(dialled.values()))
        else:
            await asyncio.sleep(5)
        written = await self.counted(*others)
        self.tosctl = self.beside(MOVER, self.plain_tosctl)
        try:
            output = await self.set_address(seat, self.address(seat))
        finally:
            self.tosctl = self.wrapper
        row.check(
            "registered through v3 itself, while the others are isolated",
            "Done" in output,
            "yes",
            "Done" in output,
        )
        what = "from the command until all five have a new list of addresses"
        _ = await self.check_new_lists(row, what, others, written, written)
        await self.first_block(row, "until v3 makes blocks again", MOVER, written, 180, 180)
        dialled = await self.sent("moved", dict.fromkeys(others, written))
        good = all_sent(dialled.values())
        row.check("packets to its new address", dialled, "above 0 for each", good)
        times = await self.isolated(row, [MOVER], written, self.waits.settle + 300)
        self.entered[MOVER] = times[MOVER][1]
        self.nothing_outside(row, {MOVER: times[MOVER][1] + 1})
        await self.until(times[MOVER][1] + 120)
        sent = await self.sent("outside", {MOVER: times[MOVER][1] + 1})
        what = "packets of v3 to outside since the first count after its entry"
        row.check(what, sent, "0", none_sent(sent.values()))
        gone = self.leavers(others, begun)
        row.check("returns of the others", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    async def a13_relay_moves(self):
        """Its operator says where it is now, and no validator has to sign that."""
        row, names = self.row("A13"), self.genesis_seats
        begun = await self.halt(RELAY_MOVER)
        _ = self.meanwhile(row, names, begun)
        self.move(RELAY_MOVER)
        started = await self.start(RELAY_MOVER)

        async def announces(name: str) -> bool | None:
            found = await self.announced(name)
            return set(found) == {self.ip(name)} if found else None

        what = "until it has only its new address in the DHT"
        _ = await self.wait_for(row, what, [RELAY_MOVER], announces, started, SEEN_AGAIN)
        if self.with_red:
            waited = await self.counted(*names)
            await self.until(waited + 60)
            sent = await self.sent("relay_moved", dict.fromkeys(names, waited))
            row.red("packets to its new address without it", sent, none_sent(sent.values()))
        written = await self.counted(*names)
        address = self.relay_address(RELAY_MOVER)
        output = await self.set_relay_address(self.relay_id(RELAY_MOVER), address)
        assert "Done" in output, output
        self.listed[RELAY_MOVER] = address
        await self.check_the_list(row, "from the command until all have its new address", written)
        await self.until(written + SEEN_AGAIN)
        sent = await self.sent("relay_moved", dict.fromkeys(names, written))
        row.check("packets to its new address", sent, "above 0 for each", all_sent(sent.values()))
        # Whoever does not see it at its new address by now has no relay any more in a minute.
        stopped = await self.halt(*self.others_of(RELAY_MOVER))
        async with self.public_keeps_up(row, RELAY_MOVER):
            await self.until(stopped + 90)
            await self.check_messages(row, 1)
            await self.until(stopped + 150)
        gone = self.leavers(names, begun)
        row.check("returns, at last with this relay alone", gone, "none", gone.none)
        await self.start(*self.others_of(RELAY_MOVER))
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    @asynccontextmanager
    async def public_keeps_up(self, row: Row, relay: str, *more: str) -> AsyncGenerator[None]:
        """From now on only this relay has the blocks from the validators. The public nodes have to
        go on with it alone. The nodes that tell their heights are itself, `more`, and the clients."""
        names, since = [relay, *more, "p", "p2"], time.time()

        def judge(row: Row, end: float | None = None):
            start, end = since + ALONE_AFTER, end or time.time()
            took = {
                name: self.chain.behind(self.machines[name].looks, start, end, KEEPS_UP)
                for name in names
            }
            row.check(
                f"the public nodes behind the validators, with {relay} as the only relay",
                {name: seconds(late) for name, late in took.items()},
                f"at most {KEEPS_UP} s for each",
                all_there(in_time(late, KEEPS_UP) for late in took.values()),
            )
            if more:
                # The other one gives them blocks as well.
                return
            # A node that has to download every block keeps up too, but gets no message to the relay.
            came = {name: self.machines[name].least_traffic(start, end) for name in ("p", "p2")}
            row.check(
                "packets in 50 s, at least, that the public nodes got in each public overlay",
                came,
                f"at least {BY_BROADCAST} for each",
                all_there(
                    None if least is None else min(least.values()) >= BY_BROADCAST
                    for least in came.values()
                ),
            )

        with self.if_stopped(row, judge):
            yield
            # A period that ended just before is told a moment later.
            end = time.time()
            await self.until(end + 2 * LATE_LINE)
        judge(row, end)

    def others_of(self, relay: str) -> list[str]:
        return [name for name in self.relays if name != relay]

    @asynccontextmanager
    async def steady(
        self,
        row: Row,
        relay: str,
        names: Iterable[str],
        changes: Callable[[], Sequence[float | None]],
        known: Callable[[str], float | None] | None = None,
    ) -> AsyncGenerator[PublicNode]:
        """Gives one relay a message every fifth of a second, from a while before what is done
        meanwhile until a while after it. All have to arrive, and none of these validators may refuse
        a packet of this relay, from the moment on at which it has it in its list. `changes` says
        when the changes were that it has to have sent across."""
        names, begun, node = list(names), time.time(), PublicNode(relay)

        def refused() -> dict[str, int | None]:
            since = {name: known(name) if known else begun for name in names}
            return {
                name: None
                if at is None
                else self.machines[name].refused(
                    self.relay_id(relay), at + HANDED_OVER * bool(known)
                )
                for name, at in since.items()
            }

        def judge(row: Row):
            judge_stream(row, relay, node.sent, SINGLE, MOST_SILENCE, changes(), COVERED)
            row.tell(
                f"what the messages of {relay} say here",
                "none is lost. Other public nodes may have brought them in: that it does so itself "
                "shows only where it is the only relay",
            )
            counts = refused()
            what = f"packets of {relay} that the internal overlays refused while it is in the list"
            row.check(what, counts, "0 for each", none_sent(counts.values()))

        async with self.machines[relay].client_lock:
            client = await self.machines[relay].node.toslib_client()
        wallets = [WalletV1(client, w.address, w.key) for w in self.streamers]
        with self.if_stopped(row, judge):
            streaming = asyncio.create_task(self.through(node, relay, wallets, STEADY))
            try:
                await self.until(time.time() + AROUND)
                yield node
                node.until = time.time() + AROUND
                await streaming
            finally:
                await ended(streaming)
        judge(row)

    def moments(
        self, names: Iterable[str], relay: str, since: float, removed: int, added: int
    ) -> list[float | None]:
        """When the internal network of each validator put this relay out and let it in. None for
        each time that its log does not have."""
        found: list[float | None] = []
        for name in names:
            for there, count in ((False, removed), (True, added)):
                times = self.machines[name].changed(self.relay_id(relay), since, there)
                found += [*times, *[None] * (count - len(times))]
        return found

    async def only_through(
        self, relay: str, wallets: Sequence[WalletV1], seen: list[float | None]
    ) -> list[float | None]:
        """One message from each wallet, given to this relay alone. One that the relay did not take
        says nothing about its way to the validators."""
        async with self.machines[relay].client_lock:
            client = await self.machines[relay].node.toslib_client()

        async def one(wallet: WalletV1) -> float | None:
            try:
                async with asyncio.timeout(LOOK):
                    number, body = await self.small_message(wallet)
            except Exception as error:
                self.note(f"no message through {relay}, its number is not known: {error!r}")
                return None
            sent = time.time()
            taken = await self.handed_in(wallet.send_external(body=body))
            if taken is False:
                return None
            took = await self.arrival(wallet, number, sent, SINGLE)
            return took if taken or took != math.inf else None

        async def told(wallet: WalletV1):
            seen.append(await one(wallet))

        _ = await asyncio.gather(*(told(WalletV1(client, w.address, w.key)) for w in wallets))
        return seen

    async def a16_steady(self):
        """One relay sends all the time, while the other one is removed and added again."""
        row, names, relay = self.row("A16"), self.genesis_seats, self.others_of(REMOVED)[0]
        begun = time.time()
        _ = self.meanwhile(row, names, begun)
        address = self.relay_address(REMOVED)

        def changes() -> list[float | None]:
            return self.moments(names, REMOVED, begun, CHANGES, CHANGES)

        # The one that comes and goes is a public node all the time, and may get no blocks elsewhere.
        async with self.public_keeps_up(row, relay, REMOVED):
            async with self.steady(row, relay, names, changes):
                await self.come_and_go(row, address)

        self.check_changes(row, names, REMOVED, begun, CHANGES)
        gone = self.leavers(names, begun)
        row.check("returns", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    async def come_and_go(self, row: Row, address: str):
        for number in range(1, CHANGES + 1):
            for what, at in (("removed", None), ("added again", address)):
                await self.sign_and_submit(REMOVED, at)
                what = f"until all have read that it is {what}, {number}"
                await self.check_the_list(row, what, time.time())

    def check_changes(self, row: Row, names: Iterable[str], relay: str, since: float, count: int):
        """Whether the internal network of each validator took over every one of the changes."""
        key = self.relay_id(relay)
        found: dict[str, str] = {}
        good: list[bool | None] = []
        for name in names:
            machine = self.machines[name]
            removed, added = (len(machine.changed(key, since, there)) for there in (False, True))
            found[name] = f"{removed}, {added}"
            whole = machine.relays_known
            good.append((removed, added) == (count, count) or (False if whole else None))
        what = f"how often its internal overlays put {relay} out, and let it in"
        row.check(what, found, f"{count}, {count} for each", all_there(good))

    async def a14_relay_removed(self):
        """It is cut off from all but the validators, and stands while it is removed. So it does not
        learn of that, and then goes on sending as a relay does."""
        row, names, other = self.row("A14"), self.genesis_seats, self.others_of(REMOVED)[0]
        begun = await self.counted(*names)
        _ = self.meanwhile(row, names, begun)
        block_all_but(REMOVED, [self.ip(name) for name in names])
        async with self.public_keeps_up(row, other):
            if self.with_red:
                took = await self.only_through(REMOVED, self.users[:4], [])
                what = "messages given only to it while it is in the list"
                row.red(what, arrivals(took), all_arrived(took))
                await self.until(begun + 60)
                sent = await self.sent("removed", dict.fromkeys(names, begun))
                row.red("packets to it before that", sent, all_sent(sent.values()))
                # It has to know the last messages of these users before it stands.
                await asyncio.sleep(LAST_PACKETS)
            with self.standing(REMOVED):
                before = await self.relayed_to_all(names)
                written = time.time()

                def changes() -> list[float | None]:
                    return self.moments(names, REMOVED, written, 1, 0)

                async with self.steady(row, other, names, changes):
                    await self.sign_and_submit(REMOVED, None)
                    done = time.time()
                    await self.check_the_list(row, "until it is in the list of none", done)
                    what = "until all let in only the addresses of a new list"
                    last = await self.check_new_lists(row, what, names, written, done)
                after = await self.relayed_to_all(names)
                grew = {name: after[name] - before[name] for name in names}
                row.tell("messages from relays that each counted, duplicates and others too", grew)
                await self.until(last + LAST_PACKETS)
            since = await self.counted(*names)
            took: list[float | None] = []

            def judge(row: Row):
                what = "messages given only to it afterwards, on chain"
                row.check(what, arrivals(took), "none", none_arrived(took) if took else None)

            with self.if_stopped(row, judge):
                _ = await self.only_through(REMOVED, self.users[4:8], took)
            judge(row)
            what = "messages given only to a relay that was removed (A14)"
            self.row("A16").red(what, arrivals(took), none_arrived(took))
            await self.until(since + 60)
            came = await self.sent("from_removed", dict.fromkeys(names, since))
            # Without any there was nothing to refuse.
            good = all_sent(came.values()) or None
            row.check("packets from it afterwards, before anybody decides", came, "above 0", good)
            sent = await self.sent("removed", dict.fromkeys(names, since))
            row.check("packets to it afterwards", sent, "0 for each", none_sent(sent.values()))
            counts = {n: self.machines[n].refused(self.relay_id(REMOVED), written) for n in names}
            row.tell(
                "packets that came as far as the internal overlays and were refused there", counts
            )
            await self.check_messages(row, 1)
        gone = self.leavers(names, begun)
        row.check("returns with the other relay", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    async def a15_last_relay_removed(self):
        """Nobody can stay without a relay. The one that was removed before still does not know of
        that. Its packets now reach the internal overlays, because the validators are public. It
        asks two of its neighbours in each second, by chance, until it has loaded the blocks that it
        missed. With a slow line it does not get them, and everybody has its turn."""
        row, names, last = self.row("A15"), self.genesis_seats, self.others_of(REMOVED)[0]
        begun = time.time()
        _ = self.meanwhile(row, (), begun)
        address, key = self.relay_address(last), self.relay_id(REMOVED)
        change = await self.signed(last, None)
        await self.until_all_know()
        with slow_line(REMOVED):
            written = time.time()
            # The public node may see the end of it only when the validators are back.
            submitting = asyncio.create_task(self.submit_signed(last, None, *change))
            try:
                backs = await self.returns_in_time(
                    *(row, names, written, lambda: NOBODY_LEFT + LOOK),
                    *("{}, from the submission to its return", lambda: written, 0, NOBODY_LEFT),
                    *(lambda reason: reason.startswith("relay"), "relay"),
                )
                await submitting
            finally:
                await ended(submitting)
            row.red_in("with the other relay left nobody returned", "A14", "returns with")
            await self.check_the_list(row, "then until the list of all is empty", time.time())
            since = {name: back[0] for name, back in backs.items() if back}

            def counts() -> dict[str, int | None]:
                return {name: self.machines[name].refused(key, at) for name, at in since.items()}

            until = max(since.values(), default=time.time()) + STILL_SENDS
            while not all_sent(counts().values()) and time.time() < until:
                await asyncio.sleep(1)
            refused = counts()
            # That there was none says only that none came.
            good = (len(since) == len(names) and all_sent(refused.values())) or None
            what = f"packets of {REMOVED} refused by the internal overlays after the return"
            row.check(what, refused, "above 0 for each", good)
            waited = time.time()
        await self.learns_of_its_removal(row, key, written, waited)

        # Beside that: the node says whom its overlays let in.
        def let_in(start: Mapping[str, float]) -> dict[str, int | None]:
            return {
                name: len(self.machines[name].changed(key, at, there=True))
                if self.machines[name].relays_known
                else None
                for name, at in start.items()
            }

        after, ever = let_in(since), let_in(dict.fromkeys(names, 0))
        good = none_sent(after.values()) if len(since) == len(names) else None
        what = f"how often the internal overlays let {REMOVED} in after the return"
        row.check(what, after, "0 for each", good)
        row.red("the same count since the beginning of the run", ever, all_sent(ever.values()))
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        unblock(REMOVED)
        added = time.time()
        await self.sign_and_submit(last, address)
        await self.isolated(row, names, added, self.waits.settle + 300)

    async def learns_of_its_removal(self, row: Row, key: str, written: float, line_back: float):
        """The removed relay has its line again, loads the blocks and puts itself out."""
        machine = self.machines[REMOVED]
        while not (at := machine.changed(key, written, there=False)):
            if time.time() > line_back + STILL_SENDS:
                break
            await asyncio.sleep(1)
        took = at[0] - line_back if at else None
        early = took is not None and took < 0
        row.tell(f"whether {REMOVED} learned of its removal already before that", early)
        # A line that is found by a late look counts by when it was written.
        if took is None:
            good = False if machine.relays_known else None
        else:
            good = took <= STILL_SENDS
        shown = "never" if took is None else seconds(took)
        what = f"from the end of the slow line until {REMOVED} knows of its removal"
        row.check(what, shown, f"at most {STILL_SENDS} s", good)

    async def a12_sources(self):
        row, others = self.row("A12"), self.others("v4")
        begun = time.time()
        _ = self.meanwhile(row, others, begun)
        if self.with_red:
            self.write_sources("v1")
            await self.until(begun + 150)
            gone = self.leavers(["v4"], begun)
            row.red("with one source left v4 stays", gone, gone.none)
        emptied = time.time()
        self.write_sources()
        backs = await self.returns_in_time(
            *(row, ["v4"], emptied, lambda: 120),
            *("from the last source to the return", lambda: emptied, FRESH - 3, FRESH + 8),
            *(lambda reason: reason.startswith("internal-sources"), "internal-sources"),
        )
        back = backs["v4"]
        self.write_sources(*self.seats)
        since = emptied + 10
        made = await self.own_block("v4", since, 5)
        # Without a return there is no such time, and the row has failed or says nothing already.
        while_away = max(0, back[0] - since) if back else 0
        took = self.block_after("v4", made, since, while_away) if back else None
        good = in_time(took, while_away)
        row.check("v4 made blocks while it had no source", good, "yes", good)
        gone = self.leavers(others, begun)
        row.check("returns of the others", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        await self.isolated(row, ["v4"], emptied + 1, self.waits.settle + 300)

    async def through(
        self, node: PublicNode, name: str, wallets: Sequence[WalletV1], every: float = EVERY
    ):
        """Sends a message through a public node every few seconds until `node.until`, and looks when
        it has a new block, until all messages are decided."""
        free = list(wallets)
        machine = self.machines[name]
        messages: set[asyncio.Task[None]] = set()

        async def one(wallet: WalletV1):
            try:
                async with asyncio.timeout(LOOK):
                    number, body = await self.small_message(wallet)
            except Exception as error:
                self.note(f"no message through {name}, its number is not known: {error!r}")
                free.append(wallet)
                return
            if time.time() >= node.until:
                return
            node.sent.append(message := Sent(time.time()))
            if await self.handed_in(wallet.send_external(body=body)) is False:
                message.took = math.inf
            else:
                message.took = await self.arrival(wallet, number, message.at, SINGLE)
            if message.took is not None:
                free.append(wallet)

        async def look():
            height = 0
            while True:
                seen = machine.fresh_height()
                if seen is not None and (not node.seen or seen[0] > node.seen[-1]):
                    node.seen.append(seen[0])
                    if seen[1] > height:
                        height = seen[1]
                        node.blocks.append(seen[0])
                    node.in_step = seen[1] >= self.chain.best[-1] - IN_STEP
                await asyncio.sleep(0.2)

        looking = asyncio.create_task(look())
        try:
            while time.time() < node.until:
                if free:
                    messages.add(asyncio.create_task(one(free.pop(0))))
                await asyncio.sleep(every)
            # Each one ends by itself in this time.
            latest = time.time() + SINGLE + 2 * LOOK
            while time.time() < latest and not all(task.done() for task in messages):
                await asyncio.sleep(0.5)
        finally:
            node.watched = time.time()
            await ended(looking, *messages)

    async def way_in_without_a_relay(
        self, row: Row, back: float, old: PublicNode, watching: asyncio.Task[None]
    ):
        """All validators are back in the public network, and there is still no relay. Users have to
        get in, and to see the chain, through a node that was there all the time and through one that
        is started now."""
        old.ready = back
        new = PublicNode("p2, started after the return")

        def judge(trial: Row):
            for node in (old, new):
                judge_way_in(trial, node, back, time.time())

        with self.if_stopped(row, judge):
            started = await self.start("p2")
            async with self.machines["p2"].client_lock:
                client = await self.machines["p2"].node.toslib_client()
            wallets = [WalletV1(client, w.address, w.key) for w in self.users[12:]]
            also = asyncio.create_task(self.through(new, "p2", wallets))

            async def in_step(_: str) -> tuple[float, bool] | None:
                return (new.seen[-1], bool(new.in_step)) if new.seen else None

            try:
                what = "p2, from its start until it is in step"
                took = await self.wait_for(row, what, ["p2"], in_step, started, CATCH_UP)
                new.ready = time.time() if in_time(took, CATCH_UP) else None
                old.until = new.until = max(back, new.ready or 0) + WAY_IN + LASTS
                _ = await asyncio.gather(watching, also)
            finally:
                await ended(watching, also)
        judge(row)

    async def a8_no_relay(self):
        a6, a7, a8 = (self.row(name) for name in ("A6", "A7", "A8"))
        begun = time.time()
        _ = self.meanwhile(a8, (), begun)
        await self.halt("p2")
        stopped = await self.halt(*self.relays)
        if self.with_red:
            await self.until(stopped + 5)
            refused = self.refused
            took = await self.send_round(False, 35)
            inside_still = self.leavers(self.genesis_seats, begun).none
            caught = none_arrived(took)
            # A message that the public node did not take would prove nothing about the relays. One
            # that arrived is enough, whatever became of the others.
            if caught is not False:
                caught = None if self.refused > refused else inside_still and caught
            a6.red("messages on chain without a relay", arrivals(took), caught)
        old = PublicNode("p, which ran all the time")
        watching = asyncio.create_task(self.through(old, "p", self.users[:12]))
        try:
            backs = await self.returns_in_time(
                *(a8, self.genesis_seats, begun, lambda: 120),
                *("{}, from the stop to its return", lambda: stopped, 50, 63),
                *(lambda reason: reason.startswith("relay"), "relay"),
            )
        except BaseException:
            await ended(watching)
            raise
        reasons = {name: back[1] if back else "none" for name, back in backs.items()}
        a7.red("without the second relay nobody stays", reasons, self.returned_all(backs))
        a8.red_in("with one relay left nobody returned", "A7", "returns with one relay left")
        last = max((back[0] for back in backs.values() if back), default=time.time())
        # At the same time: the way in may take longer than the two minutes for the addresses.
        what = "addresses in the DHT within 2 min"
        looking = asyncio.create_task(self.check_addresses(a8, what, self.genesis_seats, last, 120))
        try:
            await self.way_in_without_a_relay(a8, last, old, watching)
            await looking
        finally:
            await ended(looking, watching)
        interval = self.chain.interval(begun, time.time())
        a8.at_most("longest time without a new block", interval, INTERVAL)
        started = await self.start(*self.relays)
        await self.isolated(a8, self.genesis_seats, started, self.waits.settle + 300)

    async def a9_halt(self):
        a4, row = self.row("A4"), self.row("A9")
        rest, away = ["v1", "v2", "v3"], ["v4", "v5", "v6"]
        begun = time.time()
        if self.with_red:
            await self.halt("v5", "v6")
            before, since = self.chain.best[-1], time.time()
            await self.until(since + 100)
            grew = self.chain.best[-1] - before
            gone = self.leavers([*rest, "v4"], begun)
            goes_on = grew > 0 and time.time() - self.chain.grew[-1][-1] < 30
            if not goes_on and not self.chain.watched(since, time.time()):
                goes_on = None
            row.red(
                "with four of six the chain goes on and nobody returns",
                f"{grew} blocks, returns: {gone}",
                all_there([goes_on, gone.none]),
            )
            await self.halt("v4")
        else:
            await self.halt(*away)
        self.halt_limit = 3 * HALT
        halted = time.time()
        backs = await self.returns_in_time(
            *(row, rest, halted, lambda: 120, "{}, from the last block to its return"),
            *(lambda: self.chain.grew[-1][-1], FRESH - 2, FRESH + 4),
            *(lambda reason: reason.startswith("in-step"), "in-step"),
        )
        if self.with_red:

            async def too_few(name: str) -> bool:
                unmet = {u.condition for u in (await self.isolation(name)).unmet}
                return "reachable" in unmet

            def judge(row: Row, took: float | None):
                caught = in_time(took, 60)
                row.red("three of six are not enough", caught, caught)

            _ = await self.wait_for(self.row("A17"), "", rest, too_few, time.time(), 60, judge)
        gap = self.chain.interval(halted, time.time())
        a4.red("the interval of a halted chain", gap, None if gap is None else gap > INTERVAL)
        height = self.chain.best[-1]
        started = await self.start("v4")

        async def grows_again(_: str) -> tuple[float, bool]:
            return self.chain.asked[-1], self.chain.best[-1] > height + 5

        what = "until blocks come again, four of six up"
        await self.needed(row, what, ["the chain"], grows_again, started, HALT)
        self.halt_limit = HALT
        # The last one stays down for now.
        await self.start("v5")
        await self.check_hold(row, backs)
        await self.a17_one_down("v6")

    async def check_hold(self, row: Row, backs: Mapping[str, tuple[float, str] | None]):
        """Whoever was too far behind waits longer than usual, from its return on. In a run with
        short waits the rest of it may be no longer than the usual one, and then it says nothing."""
        states: dict[str, str] = {}
        good: list[bool | None] = []
        for name, back in backs.items():
            unmet = {u.condition: u.detail for u in (await self.isolation(name)).unmet}
            states[name] = unmet.get("waiting", "none")
            rest = back and back[0] + self.waits.hold - time.time() - 5
            if rest is None or rest <= self.waits.settle + 1:
                good.append(None)
            else:
                good.append(states[name] != "none" and int(states[name].split()[0]) >= rest)
        limit = f"the rest of {self.waits.hold} s from its return"
        row.check("the wait after it", states, limit, all_there(good))

    async def a17_one_down(self, down: str):
        """One that is down keeps nobody else public, and when it is back it goes in as well."""
        row, others = self.row("A17"), self.others(down)
        allowed = await self.set_isolation(True, *others)
        await self.isolated(row, others, allowed, self.waits.settle + 400)
        row.check(
            f"{down} was down meanwhile",
            not self.machines[down].running,
            "yes",
            not self.machines[down].running,
        )
        begun = time.time()
        _ = self.meanwhile(row, others, begun)
        await self.start(down)
        back = await self.set_isolation(True, down)
        await self.isolated(row, [down], back, self.waits.settle + 400)
        gone = self.leavers(others, begun)
        row.check("returns of the others", gone, "none", gone.none)

    async def turn_off(self, row: Row, name: str):
        """`off`, which needs nothing and nobody."""
        asked = time.time()
        await self.set_isolation(False, name)

        async def public(name: str) -> bool:
            return (await self.isolation(name)).state == "public"

        what = f"{name}, from the command to public"
        _ = await self.wait_for(row, what, [name], public, asked, 1)

    async def all_off(self, row: Row, names: Sequence[str], keep: str):
        begun = time.time()
        goes_on = self.meanwhile(row, (), begun)
        for name in names:
            await self.turn_off(row, name)
            await asyncio.sleep(5)
        if self.with_red:
            since = await self.set_isolation(True, keep)
            await self.until(since + 30)
            state = (await self.isolation(keep)).state
            row.red(f"{keep} got auto instead", state, state == "isolated")
        await self.check_addresses(row, "addresses in the DHT within 3 min", names, begun, 180)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(goes_on)

    async def a10_off(self):
        row = self.row("A10")
        await self.all_off(row, ["v3", "v4", "v5", "v6"], "v2")
        begun = time.time()
        _ = self.meanwhile(row, (), begun)
        await self.halt(*self.relays)
        await asyncio.gather(*(dht.stop() for dht in self.dhts.values()))
        still = self.machines["v1"].state()
        row.check(
            "v1 was isolated without relays and DHT before",
            still,
            "isolated",
            None if still is None else still == "isolated",
        )
        await self.turn_off(row, "v1")
        for dht in self.dhts.values():
            await dht.run(StartOptions(threads=1, verbosity=1))
        await self.start(*self.relays)
        await self.halt("v1")
        await self.start("v1")

        said = ("", list[str]())

        async def says_why(name: str) -> bool:
            nonlocal said
            status = await self.isolation(name)
            said = status.state, sorted(u.condition for u in status.unmet)
            return bool(status.unmet)

        what = "until v1 says why it is public"
        await self.needed(row, what, ["v1"], says_why, time.time(), 120)
        good = said[0] == "public" and "not-off" in said[1]
        row.check("v1 after a restart", f"{said[0]}, {said[1]}", "public, not-off", good)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    # The further rows. An operator registers a wrong address.

    async def registers(self, address: str) -> float:
        """The operator of `MISTAKEN` registers this address, through its own node."""
        written = await self.counted(*self.others(MISTAKEN))
        self.tosctl = self.beside(MISTAKEN, self.plain_tosctl)
        try:
            output = await self.set_address(self.seat(MISTAKEN), address)
        finally:
            self.tosctl = self.wrapper
        self.warned = "not this address" in output
        if "Done" not in output:
            raise Stopped(f"{MISTAKEN} could not register {address}")
        return written

    async def sees_its_mistake(self, row: Row, what: str, since: float):
        async def mismatch(_: str) -> bool:
            return (await self.status(self.machines[MISTAKEN].node)).reason == "mismatch"

        _ = await self.wait_for(row, what, [MISTAKEN], mismatch, since, TAKEN_OVER)

    async def without_blocks(self, rows: Sequence[Row], what: str, since: float):
        """The control of the rows in which it makes blocks: it makes none while the others have cut
        it off. What it made just before that may still get into the chain."""
        since += LAST_PACKETS
        await self.until(since + CUT_OFF)
        made = await self.own_block(MISTAKEN, since, 1)
        for row in rows:
            row.red(what, made or "none", self.no_block(MISTAKEN, made))

    def check_the_others(self, row: Row, since: float):
        gone = self.leavers(self.others(MISTAKEN), since)
        row.check("returns of the others", gone, "none", gone.none)
        interval = self.chain.interval(since, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    async def w1_wrong_address(self):
        row, others = self.row("W1"), self.others(MISTAKEN)
        begun = time.time()
        _ = self.meanwhile(row, others, begun)
        # From here on its operator asks nobody else.
        self.more_options[MISTAKEN] = ["--json-rpc-address", f"127.0.0.1:{RPC_PORT}"]
        await self.halt(MISTAKEN)
        await self.start(MISTAKEN)
        # A node that has just started may not have what the command asks for.
        await self.in_step_again(row, MISTAKEN, time.time(), 180)
        written = await self.registers(f"{NOBODY}:{self.quic_ports[self.seat(MISTAKEN)]}")
        row.check("the command warns of the address", self.warned, "yes", self.warned)
        await self.sees_its_mistake(row, f"until {MISTAKEN} says mismatch", written)
        await self.halt(MISTAKEN)
        started = await self.start(MISTAKEN)
        await self.first_block(
            row, f"until {MISTAKEN} makes a block in the public network", MISTAKEN, started, 60, 180
        )
        wrong = await self.counted_by(MISTAKEN, "registry_own_mismatch")
        row.check("the metric registry_own_mismatch", wrong, "1", wrong == 1)

        since, settle = await self.set_isolation(True, *self.genesis_seats), self.waits.settle
        times = await self.entered_in_time(
            *(row, since, dict.fromkeys(others, since), "{}, from auto to leaving"),
            *(settle - 5, settle + 5, settle + 300),
        )
        last = max(at for _, at in times.values())
        await self.without_blocks(
            [row, self.row("W2")], f"blocks of {MISTAKEN} after the others are isolated", last
        )
        status = await self.isolation(MISTAKEN)
        why = {u.condition: u.detail for u in status.unmet}
        good = status.state == "public" and "mismatch" in why.get("registered", "")
        shown = f"{status.state}, {why}"
        row.check(f"{MISTAKEN} stays public and says why", shown, "registered: mismatch", good)
        left = self.entries([MISTAKEN], since) or "none"
        row.check(f"entries of {MISTAKEN}", left, "none", self.none_entered([MISTAKEN], since))
        self.check_the_others(row, begun)

    async def in_step_again(self, row: Row, name: str, since: float, limit: float):
        """Whether a node is close to the head of the chain in time. It has to have a block that is
        newer than this question: one that gets none is close to it too, for a while."""
        known = self.chain.best[-1]

        async def in_step(name: str) -> tuple[float, bool] | None:
            height = self.machines[name].fresh_height()
            if height is None:
                return None
            return height[0], height[1] > known and height[1] >= self.chain.best[-1] - IN_STEP

        await self.needed(row, f"until {name} is in step", [name], in_step, since, limit)

    async def corrected(self, row: Row):
        """Its operator registers the right address."""
        others = self.others(MISTAKEN)
        written = await self.registers(self.address(self.seat(MISTAKEN)))
        what = "from the right address until all others have a new list"
        _ = await self.check_new_lists(row, what, others, written, written)
        what = f"until {MISTAKEN} makes blocks again"
        await self.first_block(row, what, MISTAKEN, written, 180, 180)
        _ = await self.isolated(row, [MISTAKEN], written, self.waits.settle + 300)
        await self.until(time.time() + STAYS_IN)
        gone = self.leavers([MISTAKEN], written)
        row.check(f"returns of {MISTAKEN} with the right address", gone, "none", gone.none)

    async def w2_corrected(self):
        row, begun = self.row("W2"), time.time()
        _ = self.meanwhile(row, self.others(MISTAKEN), begun)
        await self.corrected(row)
        self.check_the_others(row, begun)

    async def w3_w4_mistyped(self):
        """The wrong port comes before the address of another one: so each change is also one of the
        list of addresses, and the others show when they have it."""
        w3, w4, others = self.row("W3"), self.row("W4"), self.others(MISTAKEN)
        begun, seat = time.time(), self.seat(MISTAKEN)
        for row in (w3, w4):
            _ = self.meanwhile(row, others, begun)
        lists = "from the command until all others have a new list"

        written = await self.registers(f"{NOBODY}:{self.quic_ports[seat]}")
        backs = await self.returns_in_time(
            *(w3, [MISTAKEN], written, lambda: 120, "{}, from the command to its return"),
            *(lambda: written, 0, TAKEN_OVER),
            *(lambda reason: reason.startswith("registered"), "registered"),
        )
        listed = await self.check_new_lists(w3, lists, others, written, written)
        back = backs[MISTAKEN]
        if back is None:
            raise Stopped(f"{MISTAKEN} did not return")
        what = f"until {MISTAKEN} is level with the others, as a public node"
        _ = await self.check_level(w3, what, MISTAKEN, back[0], BACK_IN_STEP)
        what = f"blocks of {MISTAKEN} with the address of nobody"
        await self.without_blocks([w3], what, max(listed, back[0]))

        for wrong, address, let_in in (
            ("a wrong port", f"{self.ip(MISTAKEN)}:{self.quic_ports[seat] + 1}", True),
            ("the address of v5", self.address(self.seat("v5")), False),
        ):
            written = await self.registers(address)
            listed = await self.check_new_lists(w4, f"{wrong}: {lists}", others, written, written)
            what = f"{wrong}: until {MISTAKEN} says mismatch"
            await self.sees_its_mistake(w4, what, written)
            if let_in:
                await self.until(listed + CUT_OFF)
                made = await self.own_block(MISTAKEN, listed, 1)
                w4.tell(f"{wrong}: a block of {MISTAKEN}", "yes" if made else "none")
            else:
                what = f"{wrong}: blocks of {MISTAKEN}"
                await self.without_blocks([w4], what, listed)
            what = f"{wrong}: until v5 makes a block"
            await self.first_block(w4, what, "v5", listed, 60, 60)

        await self.corrected(w3)
        for row in (w3, w4):
            self.check_the_others(row, begun)

    async def relay_reasons(self, names: Iterable[str]) -> dict[str, str]:
        """What each of them says of the relays, in lower case, as the driver writes the ids."""
        found: dict[str, str] = {}
        for name in names:
            unmet = {u.condition: u.detail for u in (await self.isolation(name)).unmet}
            found[name] = unmet.get("relay", "met").lower()
        return found

    async def w5_wrong_relay(self):
        """While another relay works nobody notices. Without that one all are public, and have to
        stay so: isolated they would have no relay."""
        row, names, settle = self.row("W5"), self.genesis_seats, self.waits.settle
        begun, relay = time.time(), self.relay_id(WRONG_RELAY)
        right = self.relay_address(WRONG_RELAY)
        wrong = f"{NOBODY}:{right.rsplit(':', 1)[1]}"
        goes_on = self.meanwhile(row, names, begun)
        written = await self.counted(*names)
        output = await self.set_relay_address(relay, wrong)
        assert "Done" in output, output
        self.listed[WRONG_RELAY] = wrong
        await self.check_the_list(row, "until all have the wrong address", written)
        usable = relays_of(await self.status(self.machines["v1"].node))[relay][1]
        row.tell("the list calls the relay usable", usable)
        await self.check_messages(row, 1)
        await self.until(written + UNNOTICED)
        gone = self.leavers(names, begun)
        row.check("returns while the other relay works", gone, "none", gone.none)
        self.so_far.remove(goes_on)

        _ = self.meanwhile(row, (), begun)
        others = self.others_of(WRONG_RELAY)
        stopped = await self.halt(*others)
        backs = await self.returns_in_time(
            *(row, names, stopped, lambda: 120, "{}, from the stop to its return"),
            *(lambda: stopped, 50, 63),
            *(
                lambda reason: reason.startswith("relay") and relay in reason.lower(),
                "relay, its id",
            ),
        )
        back = max((at[0] for at in backs.values() if at), default=time.time())
        reasons = {name: at[1] if at else "none" for name, at in backs.items()}
        row.red("without the other relay nobody stays", reasons, self.returned_all(backs))

        async def names_it(name: str) -> bool:
            return f"{relay} {ELSEWHERE} {wrong}" in (await self.relay_reasons([name]))[name]

        what = "until all name the relay and its wrong address"
        _ = await self.wait_for(row, what, names, names_it, back, ASKS_AGAIN)
        # Whoever would go in for that relay would do so in this time.
        await self.until(max(time.time(), back + ASKS_AGAIN) + settle + 30)
        entered = self.entries(names, back)
        row.check(
            "entries with this relay alone",
            entered or "none",
            "none",
            self.none_entered(names, back),
        )
        shown = await self.relay_reasons(names)
        good = all(f"{relay} {ELSEWHERE}" in said for said in shown.values())
        row.check("what they say of the relays then", shown, "the same of all", good)

        written = await self.counted(*names)
        output = await self.set_relay_address(relay, right)
        assert "Done" in output, output
        self.listed[WRONG_RELAY] = right
        await self.check_the_list(row, "until all have the right address", written)
        times = await self.isolated(row, names, written, settle + 300)
        entered = max(at for _, at in times.values())
        # Longer than a relay counts as seen.
        await self.until(entered + FRESH + 30)
        gone = self.leavers(names, written)
        row.check("returns with this relay alone, at its right address", gone, "none", gone.none)
        await self.start(*others)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    def entries(self, names: Iterable[str], since: float) -> list[str]:
        """Who has left the public network since then."""
        return [name for name in names if self.machines[name].left_for_isolation(since) is not None]

    def none_entered(self, names: Sequence[str], since: float) -> bool | None:
        if self.entries(names, since):
            return False
        return all(self.machines[name].log_complete for name in names) or None

    # Without the DHT, and without what the nodes had written down of each other.

    def forget(self, name: str):
        """A node that is down loses the addresses it had stored. They stay in the run directory."""
        machine = self.machines[name]
        directory = machine.node.directory
        found = [directory / "adnl", directory / "overlays", *directory.glob("dht-*")]
        found = [path for path in found if path.exists()]
        if not any(path.name.startswith("dht-") for path in found):
            raise Stopped(f"{name} has no database of the DHT to lose")
        for path in found:
            path.rename(path.with_name(f"gone-{machine.starts}-{path.name}"))

    async def all_down(self) -> float:
        """Every validator, every relay and the DHT, and all that they knew of the others."""
        names = [*self.seats, *self.relays]
        self.halt_limit = 3 * HALT
        halted = await self.halt(*names)
        await asyncio.gather(*(dht.stop() for dht in self.dhts.values()))
        for name in names:
            self.forget(name)
        return halted

    async def dht_again(self) -> float:
        for dht in self.dhts.values():
            await dht.run(StartOptions(threads=1, verbosity=1))
        self.note("the DHT is back")
        return time.time()

    async def chain_goes_on(self, row: Row, what: str, since: float) -> float:
        """Waits until the masterchain and the shard have new blocks, and says since when they do."""
        before = dict(self.chain.best)

        async def grows(_: str) -> tuple[float, bool]:
            good = all(self.chain.best[chain] > height + 5 for chain, height in before.items())
            return self.chain.asked[-1], good

        await self.needed(row, what, ["the chain"], grows, since, HALT)
        return time.time()

    async def n1_without_addresses(self):
        """The control: with an empty registry nobody finds another one, until the DHT is back. The
        public nodes keep running for the driver, and nobody else can ask them for addresses."""
        row, public = self.row("N1"), ("p", "p2")
        for name in public:
            block_all_but(name, ())
        _ = await self.all_down()
        started = await self.start(*self.seats, *self.relays)
        # The last block before the stop is known by now.
        await self.until(started + 10)
        height, since = self.chain.best[-1], time.time()
        await self.until(since + FINDS_NOBODY)
        grew = self.chain.best[-1] - height
        still = grew == 0
        if still and not self.chain.watched(since, time.time()):
            still = None
        row.red("blocks without the DHT and without addresses in the registry", grew, still)
        again = await self.dht_again()
        _ = await self.chain_goes_on(row, "until blocks come again with the DHT", again)
        self.halt_limit = HALT
        for name in public:
            unblock(name)
        unblocked = time.time()
        for name in public:
            await self.in_step_again(row, name, unblocked, CATCH_UP)
        heard = await self.until_the_chain_hears(HEARS_AGAIN)
        row.tell("the first message through a public node that nobody could reach", heard)

    async def n1_all_again(self):
        """From here on the DHT is away until row N3, and so are the public nodes, which still know
        the addresses. A whole network that starts like this, but gets the DHT back, may need two or
        three minutes until its public nodes are told of new blocks and hand on messages: who finds
        nobody in the DHT asks it again only after 60 to 100 s."""
        row, names, settle = self.row("N1"), self.genesis_seats, self.waits.settle
        await self.halt("p", "p2")
        self.forget("p")
        self.forget("p2")
        _ = await self.all_down()
        started = await self.start(*self.seats, *self.relays)
        what = "until blocks come again without the DHT"
        since = await self.chain_goes_on(row, what, started)
        self.halt_limit = HALT
        # From here on, and not only once they are isolated.
        _ = self.meanwhile(row, names, since)
        times = await self.entered_in_time(
            *(row, started, dict.fromkeys(names, since), "{}, from the first blocks to leaving"),
            *(settle - 15, settle + 60, settle + 300),
        )
        await self.until(max(at for _, at in times.values()) + 60)
        gone = self.leavers(names, started)
        row.check("returns", gone, "none", gone.none)
        interval = self.chain.interval(since, time.time())
        row.at_most("longest time without a new block after that", interval, INTERVAL)

    async def as_before_n2(self):
        """After a row that did not end: all validators isolated and at work, with neither the DHT
        nor the public nodes. That is all that rows N2 and N3 begin with."""
        aside = Row("", "")
        up = [name for name, machine in self.machines.items() if machine.running]
        if {"p", "p2"} & set(up):
            raise Stopped("the public nodes still run")
        clear_block("v2")
        if down := [name for name in (*self.seats, *self.relays) if name not in up]:
            await self.start(*down)
        since = time.time()
        # Some may have gone in long ago.
        _ = await self.isolated(aside, self.genesis_seats, 0, self.waits.settle + 300)
        _ = await self.chain_goes_on(aside, "until blocks come", since)
        self.halt_limit = HALT

    async def n2_one_again(self):
        await self.restarts(self.row("N2"), self.forget, STAYS_IN)

    async def height_of(self, name: str) -> int | None:
        """The masterchain block that a node has. One that has none after the zero state says that it
        is not ready. None if it does not answer."""
        machine = self.machines[name]
        try:
            async with machine.client_lock, asyncio.timeout(LOOK):
                client = await machine.node.toslib_client()
                last = (await client.get_masterchain_info()).last
        except ToslibError as error:
            return 0 if str(error).startswith("LITE_SERVER_NOTREADY") else None
        except TimeoutError:
            return None
        return last and last.seqno

    async def n3_newcomer(self):
        row, names, begun = self.row("N3"), self.genesis_seats, time.time()
        goes_on = self.meanwhile(row, names, begun)
        started = await self.start(NEWCOMER)
        if self.with_red:
            await self.until(started + FINDS_NOBODY)
            height = await self.height_of(NEWCOMER)
            caught = None if height is None else height == 0
            row.red(f"the height of {NEWCOMER} without the DHT", height, caught)
        again = await self.dht_again()
        await self.start("p", "p2")
        await self.in_step_again(row, NEWCOMER, again, FIRST_CATCH_UP)
        if self.with_red:

            async def missing(name: str) -> bool | None:
                found = (await self.in_dht([name]))[name]
                return None if found is None else not found

            def judge(row: Row, took: float | None):
                caught = in_time(took, 60)
                row.red("the address of v1 in the DHT while it is isolated", caught, caught)

            _ = await self.wait_for(row, "", ["v1"], missing, time.time(), 60, judge)
        gone = self.leavers(names, begun)
        row.check("returns", gone, "none", gone.none)
        self.so_far.remove(goes_on)
        _ = self.meanwhile(row, self.others("v1"), begun)
        off = time.time()
        await self.turn_off(row, "v1")
        await self.check_addresses(
            row, "the address of v1 in the DHT within 3 min", ["v1"], off, 180
        )
        gone = self.leavers(self.others("v1"), begun)
        row.check("returns of the others", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    # Run B.

    async def b0_enter(self):
        await self.a1_all_off("B0")
        await self.enter_together(self.row("B0"), self.seats)

    async def b1_restart(self):
        await self.restarts(self.row("B1"))

    async def restarts(
        self, row: Row, prepare: Callable[[str], None] = lambda _: None, watched: float = 0
    ):
        """v2 alone, while the others are isolated. `prepare` is called each time when it is down.
        For the time `watched` after it has gone in all of them have to stay there."""
        rest = self.others("v2")
        begun = time.time()
        _ = self.meanwhile(row, rest, begun)
        if self.with_red:
            await self.halt("v2")
            prepare("v2")
            others = [name for name in self.seats if name != "v2"]
            keep = [self.space.ip(name) for name in self.space.names if name not in others]
            block_all_but("v2", keep)
            started = await self.start("v2")
            await self.until(started + 60)
            made = await self.own_block("v2", started, 1)
            unblock("v2")
            row.red("blocks of v2 without the members", made or "none", self.no_block("v2", made))
            since = time.time()
            what = "until v2 makes blocks once it may"
            await self.first_block(row, what, "v2", since, 180, 180)
        await self.halt("v2")
        prepare("v2")
        started = await self.start("v2")
        await self.first_block(row, "from its start to its first block", "v2", started, 60, 180)
        _ = await self.entered_in_time(
            *(row, started, {"v2": started}, "{}, from its start to leaving"),
            *(self.waits.settle, self.waits.settle + 60, self.waits.settle + 300),
        )
        if watched:
            await self.until(time.time() + watched)
            gone = self.leavers(["v2"], begun)
            row.check("returns of v2", gone, "none", gone.none)
        gone = self.leavers(rest, begun)
        row.check("returns of the others", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    async def paused(self, name: str, seconds: float) -> tuple[float, float]:
        begun = await self.counted(name)
        with self.standing(name):
            await self.until(begun + seconds)
        return begun, time.time()

    @contextmanager
    def standing(self, name: str) -> Generator[None]:
        """The node does nothing meanwhile, and then goes on from where it was."""
        pid = self.machines[name].node.process_id
        assert pid is not None
        self.machines[name].watch.leaves(time.time())
        os.kill(pid, signal.SIGSTOP)
        try:
            yield
        finally:
            os.kill(pid, signal.SIGCONT)
            self.machines[name].watch.is_back(time.time())

    def running_others(self, name: str) -> list[Machine]:
        return [self.machines[n] for n in self.others(name) if self.machines[n].running]

    async def check_level(
        self, row: Row, what: str, name: str, since: float, limit: float
    ) -> float | None:
        """Whether it is level with the others in time, in each of the two. If it is not, although
        that can be read of all, it is a failure and not a hole. The time when it was, in both."""
        parts = self.no_looks_yet(since, limit)

        def judge(row: Row):
            for looks in parts:
                row.at_most(f"{what}, {', '.join(looks.names)}", looks.took(), limit)

        # A little longer, for one more look at the end.
        latest = since + max(limit, 60) + LONGEST_GAP
        with self.if_stopped(row, judge):
            while time.time() < latest and any(looks.open for looks in parts):
                self.look_at_level(name, parts)
                await asyncio.sleep(0.3)
        judge(row)
        return self.level_since(parts)

    @staticmethod
    def no_looks_yet(since: float, limit: float) -> list[Looks]:
        return [Looks([part], since, limit) for part in ("masterchain", "shards")]

    def look_at_level(self, name: str, parts: Iterable[Looks]):
        own = self.machines[name].fresh_progress()
        others = [machine.fresh_progress() for machine in self.running_others(name)]
        for looks in parts:
            level = level_with(own, others, looks.since)
            for part in looks.names:
                good = level[part]
                if own is not None and good is not None:
                    looks.add(part, own.at, good)

    @staticmethod
    def level_since(parts: Sequence[Looks]) -> float | None:
        """When it was level in all of them, if it was."""
        reached = [at for looks in parts for at in looks.came.values()]
        return max(reached) if len(reached) == len(parts) else None

    async def return_or_level(
        self, name: str, begun: float, resumed: float, timeout: float
    ) -> tuple[tuple[float, str] | None, float | None]:
        """Waits until a validator that stood goes back to the public network, or is level with the
        others and has no reason to. The return, and otherwise when it was level."""
        parts = self.no_looks_yet(resumed, timeout)
        while time.time() < resumed + timeout:
            if back := self.machines[name].returned(begun):
                return back, None
            self.look_at_level(name, parts)
            if (level := self.level_since(parts)) is not None:
                # The line about a return may not be read yet.
                back = await self.return_of(name, begun, 3)
                return back, None if back else level
            await asyncio.sleep(0.3)
        return self.machines[name].returned(begun), None

    async def b2_b3_pause(self):
        b2, b3, rest = self.row("B2"), self.row("B3"), self.others("v4")
        before = time.time()
        _ = self.meanwhile(b2, ["v4"], before, interval=False)
        self.nothing_outside(b2, {"v4": before})
        begun, resumed = await self.paused("v4", 30)
        _ = await self.check_level(b2, "until v4 is level with the others", "v4", resumed, 30)
        await self.until(resumed + 90)
        gone = self.leavers(["v4"], begun)
        b2.check("returns of v4", gone, "none", gone.none)
        packets = await self.sent("outside", {"v4": begun})
        b2.check("packets to outside", packets, "0", none_sent(packets.values()))
        # From here on it is to go back.
        self.so_far.clear()

        _ = self.meanwhile(b3, rest, time.time(), interval=False)
        begun, resumed = await self.paused("v4", 90)
        backs = await self.returns_in_time(
            *(b3, ["v4"], begun, lambda: 120),
            *("from the end of the pause to the return", lambda: resumed, -math.inf, 10),
            *(lambda reason: reason.startswith("in-step"), "in-step"),
        )
        back = backs["v4"]
        reason = back[1] if back else "none"
        b2.red("a pause of 90 s", reason, self.returned_all(backs))
        b3.red("a pause of 30 s", gone, gone.none)
        await self.check_hold(b3, backs)
        await self.set_isolation(True, "v4")
        waiting = [u.detail for u in (await self.isolation("v4")).unmet if u.condition == "waiting"]
        good = bool(waiting) and int(waiting[0].split()[0]) <= self.waits.settle + 1
        b3.check("the wait after auto", waiting, f"at most {self.waits.settle + 1} s", good)
        gone = self.leavers(rest, begun)
        b3.check("returns of the others", gone, "none", gone.none)

    async def catch_up(self, row: Row, name: str, allowed: Sequence[str] | None):
        """Stops a validator for 15 minutes and lets it catch up, from `allowed` or from all. For
        the control it is up in the last two and a half of them, and reaches nobody."""
        begun, rest = time.time(), self.others(name)
        others_stay = self.meanwhile(row, rest, begun)
        stopped = await self.halt(name)
        machine = self.machines[name]
        await self.until(stopped + 900 - 150 * self.with_red)
        if self.with_red:
            block_all_but(name, ())
            since = await self.start(name)
            # It first looks for the others, for half a minute, and then applies what it has itself.
            await self.until(since + OWN_BLOCKS)
            low = machine.fresh_progress()
            await self.until(since + 150)
            high = machine.fresh_progress()
            # The others told the last block before its stop only a moment after it.
            top = self.chain.top_by(stopped + LAST_TOLD)
            what = "with everybody blocked it applies nothing that came after its stop"
            row.red(what, f"stopped at {top}, then {low}, {high}", got_nothing(top, low, high))
            self.check_missed(row, high)
        if allowed is not None:
            block_all_but(name, allowed)
        elif self.with_red:
            unblock(name)
        since = await self.counted(name)
        if allowed is not None:
            self.nothing_from_outside(row, name, since)
        if not self.with_red:
            await self.start(name)
        level = await self.check_level(row, "until it is within 5 blocks", name, since, 600)
        looked = time.time()
        behind_by: list[int | None] = []

        def judge(row: Row):
            worst = max((n for n in behind_by if n is not None), default=0)
            good = False if worst > 10 else None if None in behind_by else True
            row.check("farthest behind in the 2 min after", worst, "at most 10 blocks", good)

        with self.if_stopped(row, judge):
            while level is not None and time.time() < looked + 120:
                own = machine.fresh_progress()
                others = [other.fresh_progress() for other in self.running_others(name)]
                known = [other.masterchain for other in others if other is not None]
                hole = own is None or not known or len(known) < len(others)
                behind_by.append(None if hole or own is None else max(known) - own.shards)
                await asyncio.sleep(1)
        if level is not None:
            judge(row)
        answers = (await self.sent("answers", {name: since}))[name]
        if allowed is not None:
            unblock(name)
        gone = self.leavers(rest, begun)
        row.check("returns of the others", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.so_far.remove(others_stay)
        return answers

    def check_missed(self, row: Row, own: Progress | None):
        """How far it is behind when it may reach the others again: enough to have to catch up."""
        late = missed = None
        if own is not None:
            heights = zip(self.chain.grew[-1], self.chain.tops[-1], strict=True)
            passed = next((at for at, top in heights if top > own.masterchain), time.time())
            late, missed = time.time() - passed, self.chain.best[-1] - own.masterchain
        shown = f"{seconds(late)}, {missed} masterchain blocks"
        good = None if late is None else late > FRESH
        row.check("behind the others when it may reach them again", shown, f"above {FRESH} s", good)

    async def b4_catch_up(self):
        b4 = self.row("B4")
        members = [self.space.ip(name) for name in self.others("v5")]
        answers = await self.catch_up(b4, "v5", members)
        good = None if answers is None else answers == 0
        b4.check("packets from outside", answers, "0", good)

    async def b5_catch_up(self):
        b5 = self.row("B5")
        answers = await self.catch_up(b5, "v6", None)
        good = None if answers is None else answers > 0
        b5.check("packets from outside", answers, "above 0", good)

    async def active_set(self) -> dict[str, int]:
        value = decode_validator_set(await read_parameter(self.client, 34))
        return {"since": value["utime_since"], "until": value["utime_until"]}

    async def shard_session_lifetime(self) -> int:
        """In seconds, from the network's configuration."""
        cell = await read_parameter(self.client, 28)
        if cell is None:
            raise Stopped("the network says nothing about the sessions")
        value = cell.begin_parse()
        tag = value.load_uint(8)
        if tag == 0xC2:
            _ = value.load_uint(8)
        elif tag != 0xC1:
            raise Stopped(f"what the network says about the sessions has the unknown tag {tag:x}")
        _ = value.load_uint(32)
        if not (lifetime := value.load_uint(32)):
            raise Stopped("the network says that a session of a shard lasts no time")
        return lifetime

    async def change_the_set(self, seats: Sequence[int]) -> tuple[int, int]:
        """Votes a set in. Its beginning, and the end of the one before."""
        ends = (await self.active_set())["until"]
        opens = ends - self.elections.opens
        if time.time() > ends - self.elections.closes - self.elections.staking:
            raise Stopped("the election is over: the rows before it took too long")
        await self.until(opens)
        election = await eventually("an open election", self.new_election, 120)
        await self.stake_for(seats, election)
        return election, ends

    async def register_elected(self, name: str):
        """The registry takes a new account only if it is in the current set or in the next one."""
        row, seat = self.row("B9"), self.seat(name)
        account = self.pools[seat].hash_part.hex()

        async def elected():
            value = await read_parameter(self.client, 36)
            members = decode_validator_set(value)["validators"] if value is not None else ()
            return account in {m["controller_id_hex"] for m in members}

        # Made before, so that nothing but the sending comes between the new set and them.
        ready = [(wallet, *await self.small_message(wallet)) for wallet in self.users]
        deadline = time.time() + self.elections.opens
        while not await elected():
            if time.time() > deadline:
                raise Stopped(f"{name} did not get into the next set")
            await asyncio.sleep(0.02)
        seen = time.time()

        # The validators have just made their internal overlays anew. Each of these messages goes
        # out once, and none may get lost.
        out: list[float] = []
        refused = 0
        took: list[float | None] = []

        def judge(row: Row):
            judge_single(row, took, SINGLE)

        async def single(wallet: WalletV1, number: int, body: Cell):
            nonlocal refused
            sent = time.time()
            taken = await self.handed_in(wallet.send_external(body=body))
            if taken:
                out.append(time.time())
            else:
                refused += 1
            result = math.inf if taken is False else None
            took.append(result or await self.arrival(wallet, number, sent, SINGLE))

        operator = self.operators[seat]
        with self.if_stopped(row, judge):
            once = [asyncio.ensure_future(single(*message)) for message in ready]
            try:
                while len(out) + refused < len(ready):
                    await asyncio.sleep(0.01)
                # This one is repeated, as the rows after it need it.
                tries = await self.until_taken(
                    f"the order of {name}",
                    self.owners[seat],
                    lambda: self.owner_order(seat, operator),
                )
                row.tell(f"the order of {name}, repeated until the chain has it", tries)
                await self.until_registered(seat, operator)
                await self.set_address(seat, self.address(seat))
                await asyncio.gather(*once)
            finally:
                for task in once:
                    task.cancel()
        judge(row)
        made = await self.last_key_block()
        judge_window(row, made, seen, out, GAP)

    async def last_key_block(self) -> float | None:
        """When the last key block was collated, by the validator that did it."""
        with suppress(Exception):
            head = (await self.client.get_masterchain_info()).last
            assert head is not None
            header = await self.client.get_block_header(head)
            block = head
            if not header.is_key_block:
                number = header.prev_key_block_seqno
                block = await self.client.lookup_block(-1, head.shard, number)
            for name in self.seats:
                self.machines[name].read_logs()
                for at, workchain, _, _, root_hash in self.machines[name].collated:
                    if workchain == -1 and root_hash == block.root_hash:
                        return at
        return None

    async def b6_new_member(self):
        row, stay = self.row("B6"), self.others("v1")
        await self.isolated(row, self.genesis_seats, 0, 900)
        begun, lead = time.time(), self.waits.before_end
        _ = self.meanwhile(row, stay, begun)
        ends = (await self.active_set())["until"]

        def judge(row: Row, back: tuple[float, str] | None):
            took = self.by_the_log("v1", back and back[0], ends, 10 - lead)
            early = None if took is None else -took
            row.within("v1 returns before the end of its set", early, lead - 10, lead + 5)
            self.check_reasons(
                *(row, "reason", {"v1": back}, "member"),
                lambda reason: reason.startswith("member"),
            )

        def known(row: Row):
            back = self.machines["v1"].returned(begun)
            if back or self.by_the_log("v1", None, ends, 10 - lead) is not None:
                judge(row, back)

        with self.if_stopped(row, known):
            election, _ = await self.change_the_set(range(1, 7))
            await self.register_elected("v7")
            back = await self.return_of("v1", begun, ends + 60 - time.time())
        judge(row, back)

        async def active():
            return True if (await self.active_set())["since"] == election else None

        # A relay sends all the time while the sets change.
        steady, relay = self.row("B11"), self.relays[0]
        await self.until(ends - AROUND - SINGLE)
        before = await self.relayed_to_all(stay)
        await self.until(ends - AROUND)
        switched: float | None = None
        async with self.steady(steady, relay, stay, lambda: [ends, switched]):
            await eventually(
                "the new set is active", active, max(1, math.ceil(ends + 180 - time.time()))
            )
            switched = time.time()
        after = await self.relayed_to_all(stay)
        grew = {name: after[name] - before[name] for name in stay}
        steady.tell("messages from relays that each counted, duplicates and others too", grew)
        what = "from the new set to the first block of v7"
        await self.first_block(row, what, "v7", ends, 300, 300)
        _ = await self.entered_in_time(
            *(row, begun, {"v7": ends}, "from the new set to {} leaving"),
            *(self.waits.settle - 10, self.waits.settle + 90, self.waits.settle + 400),
        )
        gone = self.leavers(stay, begun)
        row.check("returns of v2 to v6", gone, "none", gone.none)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        steady.at_most("longest time without a new block", interval, INTERVAL)
        steady.check("returns of v2 to v6", gone, "none", gone.none)
        self.note(f"the second set began {switched - ends:.0f} s after its time")

    async def b10_first_signatures(self):
        """Three of the six validators sign that there is a third relay. That is not enough."""
        change = await self.propose(self.relay_id(THIRD), self.relay_address(THIRD))
        signatures = [await self.sign(change, self.seat(name)) for name in ("v2", "v3", "v4")]
        self.third = change, signatures, (await self.active_set())["since"]

    async def stays_in_step(self, row: Row, relay: str):
        """A node that was cut off gets there in leaps, and stands between them. While it lacks the
        shard its lite server takes no message. So it has to have both chains, and for a while."""
        since: float | None = None

        async def in_step(_: str) -> bool | None:
            nonlocal since
            # Until this look has shown that it still is. A look may also fail.
            began, since = since, None
            # It is no validator, whose progress is read all the time.
            progress = await self.read_progress(relay)
            if progress is None:
                return None
            least = min(progress.masterchain, progress.shards)
            if least < self.chain.best[-1] - IN_STEP:
                return False
            since = began or progress.at
            return progress.at - since >= STAYS_IN_STEP

        what = f"until {relay} has been in step for {STAYS_IN_STEP} s"
        await self.needed(row, what, [relay], in_step, time.time(), CATCH_UP)

    async def cut_off(
        self, row: Row, relay: str, reached: Sequence[str], wallets: Sequence[WalletV1]
    ) -> list[float | None]:
        """Messages given only to a node that reaches only these. All of those have to be isolated:
        a public one would hand the messages on. It gets no blocks from them and soon takes no
        message, so they go out right after the cut. One that it did not take says nothing: then it
        is let out until it is in step, and cut off again."""
        took: list[float | None] = [None] * len(wallets)
        until = time.time() + TO_BE_TAKEN
        while True:
            left = [i for i, one in enumerate(took) if one is None]
            block_all_but(relay, [self.ip(name) for name in reached])
            try:
                more = await asyncio.gather(
                    *(self.only_through(relay, [wallets[i]], []) for i in left)
                )
            finally:
                unblock(relay)
            for i, one in zip(left, more, strict=True):
                took[i] = one[0]
            await self.stays_in_step(row, relay)
            if None not in took or time.time() >= until:
                return took

    async def b10_third_relay(self):
        row, names = self.row("B10"), self.seats[1:]
        assert self.third is not None
        change, signatures, signed_in = self.third
        await self.isolated(row, names, 0, 60)
        begun = time.time()
        _ = self.meanwhile(row, names, begun)
        if self.with_red:
            # Not v1: it has left the set and is public, and hands on what it gets to the relays.
            took = await self.cut_off(row, THIRD, names, self.users[:4])
            what = f"messages given only to {THIRD} before it is in the list"
            row.red(what, arrivals(took), none_arrived(took))
            self.row("B11").red(f"{what} (B10)", arrivals(took), none_arrived(took))
        signatures = [*signatures, *[await self.sign(change, self.seat(n)) for n in ("v5", "v6")]]
        sets = signed_in, (await self.active_set())["since"]
        what = "the sets in which three and two validators signed"
        row.check(what, sets, "two sets", sets[0] != sets[1] or None)
        await self.until_all_know()
        key = self.relay_id(THIRD)

        def known(name: str) -> float | None:
            return min(self.machines[name].changed(key, begun, True), default=None)

        # It sends from before the submission on. Until a validator has it in its list, its messages
        # arrive by way of the other relays.
        submitted: float | None = None

        def changes() -> list[float | None]:
            return [submitted, *self.moments(names, THIRD, begun, 0, 1)]

        async with self.steady(row, THIRD, names, changes, known):
            submitted = time.time()
            await self.submit_signed(THIRD, self.relay_address(THIRD), change, signatures)
            await self.check_the_list(row, "until all have it in their list", time.time())
        took_over = {name: known(name) for name in names}
        early = {
            name: self.machines[name].refused(key, begun, (at or math.inf) + HANDED_OVER)
            for name, at in took_over.items()
        }
        row.tell(f"packets of {THIRD} refused before that", early)
        times = [at for at in took_over.values() if at]
        spread = f"{max(times) - min(times):.1f} s" if len(times) == len(names) else "not known"
        row.tell("from the first validator that let it in to the last", spread)
        # Whoever it does not reach has no relay any more in a minute.
        stopped = await self.halt(*self.others_of(THIRD))
        await self.until(stopped + 90)
        await self.check_messages(row, 1)
        await self.until(stopped + 150)
        gone = self.leavers(names, begun)
        row.check("returns, at last with this relay alone", gone, "none", gone.none)
        await self.start(*self.others_of(THIRD))
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)

    async def b7_member_without_address(self):
        row, members = self.row("B7"), self.seats[1:]
        await self.set_address(0, None)
        begun = time.time()
        _ = self.meanwhile(row, members, begun, (await self.active_set())["until"] - 2)
        election, ends = await self.change_the_set(range(7))
        wanted = self.pools[0].hash_part.hex()
        backs = await self.returns_in_time(
            *(row, members, begun, lambda: max(1, ends + 90 - time.time())),
            "{}, from the new set to its return",
            *(lambda: ends, -2, 30),
            *(lambda why: why.startswith("registered") and wanted in why.lower(),),
            "registered, naming v1",
        )
        reasons = {name: back[1] if back else "none" for name, back in backs.items()}
        gone = self.leavers(members, begun, ends - 2)
        row.check("returns before the new set", gone, "none", gone.none)
        await self.until(ends + AFTER_THE_CHANGE)
        interval = self.chain.interval(begun, time.time())
        row.at_most("longest time without a new block", interval, INTERVAL)
        self.row("B6").red("a new member without an address", reasons, self.returned_all(backs))
        row.red_in("a new member with an address", "B6", "returns of v2 to v6")
        assert (await self.active_set())["since"] == election

    async def b8_off(self):
        written = time.time()
        await self.set_address(0, self.address(0))
        await self.isolated(self.row("B8"), self.seats, written, self.waits.settle + 400)
        await self.all_off(self.row("B8"), [n for n in self.seats if n != "v2"], "v2")

    # Runs C and D.

    async def c0_enter(self, name: str = "C0"):
        """Isolates all, and meanwhile fills the chain: an empty block gives no full slices."""
        row = self.row(name)
        await self.list_the_relays(row)
        for seat in range(len(self.seats)):
            await self.set_address(seat, self.address(seat))
        after = self.chain.best[-1]
        since = await self.set_isolation(True, *self.seats)

        def made() -> list[int]:
            return self.whole_archives("p", after)

        async def fill():
            with suppress(Exception):
                await self.send_round(True, 30)
            await asyncio.sleep(0.1)

        filling = asyncio.create_task(until_enough(made, fill, self.archives, FILLING))
        try:
            # Judged before anything else may end the run.
            _ = await self.entered_in_time(
                *(row, since, dict.fromkeys(self.seats, since), "{}, from auto to leaving"),
                *(self.waits.settle - 5, self.waits.settle + 60, self.waits.settle + 300),
            )
            await filling
        finally:
            filling.cancel()
            await asyncio.gather(filling, return_exceptions=True)
        self.full = made()[: self.archives]

        async def stored():
            chains = ((name, chain) for name in ("v1", "p") for chain in (-1, 0))
            paths = [self.archive_of(*of, n) for of in chains for n in self.full]
            return True if all(path.exists() for path in paths) else None

        try:
            await eventually("v1 and the public node have the archives", stored, 300)
        except AssertionError as error:
            raise NoArchives(str(error)) from error
        sizes = [self.archive_of("v1", 0, n).stat().st_size for n in self.full]
        # If they were smaller the load would not fill the uplink, whatever the validator did.
        good = True if min(sizes) >= SLICE else None
        row.check("bytes in the shard archives", sizes, f"at least {SLICE} each", good)

    def whole_archives(self, name: str, after: int) -> list[int]:
        directory = self.machines[name].node.directory / "archive/packages"
        found = (path.name for path in directory.glob("arch[0-9]*/archive.*.pack"))
        return whole_archives(found, after, ARCHIVE)

    def archive_of(self, name: str, chain: int, seqno: int) -> Path:
        directory = self.machines[name].node.directory / "archive/packages"
        shard = "" if chain == -1 else f".{chain}_8000000000000000"
        return directory / f"arch{seqno // 100_000:04}" / f"archive.{seqno:05}{shard}.pack"

    def order(self, name: str, lines: Iterable[str]):
        target = self.machines["v1"].node.adnl_identity.hex()
        archives = [f"archive {n + ARCHIVE // 2}" for n in self.full]
        path = self.orders_of(name)
        new = path.with_suffix(".new")
        new.write_text("\n".join([f"target {target}", *archives, *lines]) + "\n")
        new.replace(path)

    def begin_load(self):
        """From the three other validators, over the connections that the consensus uses, and from
        a client: together they may use all that the limits allow."""
        ids = [
            f"block {block}"
            for chain in (-1, 0)
            for block in block_ids(self.archive_of("p", chain, self.full[0]).read_bytes())[:20]
        ]
        rates = [f"{what} {rate}" for what, rate in ASKED.items()]
        for name in self.loaders:
            self.order(name, [*ids, *rates])

    def end_load(self):
        for name in (*self.loaders, *self.clients):
            self.orders_of(name).unlink(missing_ok=True)

    def asked(self, start: float, end: float) -> dict[str, int] | None:
        """What the clients of the load asked for and got, together."""
        total: Counter[str] = Counter()
        for name in self.loaders:
            for chain in ("masterchain", "shard"):
                path = self.out / f"load-{name}.{chain}.log"
                counts = grown(path.read_text().splitlines(), start, end) if path.exists() else None
                if counts is None:
                    return None
                total.update(counts)
        return dict(total)

    def load_checks(
        self, sent: float, counts: Mapping[str, int] | None, start: float, end: float
    ) -> list[tuple[str, str, str, bool | None]]:
        """Whether the load was one. If not, nothing follows from the rest."""
        # A refused slice only fails. More than the allowance was asked for, so some were refused.
        # The slices and the blocks also have one allowance together. A lowered one for slices leaves
        # so much of it that all blocks are answered; else some of them have to be refused too.
        lowered = self.allowance < FULL_ALLOWANCE
        heavy = medium = False
        if counts is not None:
            most = self.allowance * (end - start)
            heavy = counts["slices asked"] > most and counts["slices failed"] > 0
            medium = counts["blocks answered" if lowered else "blocks empty"] > 0
        shown = str(counts) if counts else "not known"
        # Nearly all that it may give, if that is not enough for the line.
        least = min(0.8, 0.9 * self.allowance * SLICE / UPLINK)
        full = sent >= least or None
        wanted = "slices refused, and blocks answered" if lowered else "some of each"
        return [
            ("share of the uplink used", f"{sent:.3f}", f"at least {least:.2f}", full),
            ("slices and blocks refused", shown, wanted, (heavy and medium) or None),
        ]

    async def look(self, start: float, end: float, sent: int) -> Look:
        """What happened to v1 and to the network in that time."""
        record = {chain: self.chain.heights(chain, start, end) for chain in (-1, 0)}
        machines = [self.machines[name] for name in self.seats]
        # The validators write their session logs with a delay.
        for delay in (30, 60, 90):
            await self.until(end + delay)
            for machine in machines:
                machine.read_logs()
            if self.consensus.holds(record):
                break
        if self.consensus.unread or not all(machine.sessions.complete for machine in machines):
            raise Stopped("a session log has a hole")
        # What v1 is compared with comes from the three others only.
        others, share = self.others("v1"), sent / (UPLINK * (end - start))
        stood = self.disk.stood(start, end)

        def seen(without: bool) -> Look:
            return Look(
                self.consensus.period("v1", others, start, end, record, stood, without),
                behind(self.looks, "v1", others, start, end, stood if without else ()),
                *(share, start, end, stood),
            )

        look = seen(False)
        if stood:
            look.rest = seen(True)
        return look

    async def measure(self, seconds: float) -> tuple[float, float, int]:
        start, before = time.time(), self.space.sent_bytes("v1")
        await self.until(start + seconds)
        return start, time.time(), self.space.sent_bytes("v1") - before

    async def c_pair(self, name: str):
        row = self.row(name)
        begun = time.time()
        _ = self.meanwhile(row, self.seats, begun, interval=False)
        await self.until(begun + 60)
        quiet = await self.measure(PERIOD)
        self.begin_load()
        try:
            await self.until(time.time() + 60)
            loaded = await self.measure(PERIOD)
        finally:
            self.end_load()
        look = await self.look(*loaded)
        self.quiet_look = await self.look(*quiet)
        for check in self.load_checks(look.sent, self.asked(*loaded[:2]), *loaded[:2]):
            row.check(*check)
        pair = {"": (self.quiet_look, look)}
        for check in compare(pair):
            row.check(*check)
        row.tell(f"times without a block above {NAMED_GAP} s, in UTC", named_gaps(pair) or "none")
        gone = self.leavers(self.seats, begun)
        row.check("returns", gone, "none", gone.none)

    async def d_signatures(self):
        """Pairs of short periods, as many as were laid down, or until the disk has no room."""
        row = self.row("D1")
        begun = time.time()
        _ = self.meanwhile(row, self.seats, begun, interval=False)
        order = self.group.order if self.group else quiet_first()
        (self.out / "order.json").write_text(json.dumps({"quiet": order}))
        if self.group:
            self.wave_began = await self.wave_begins()
            await self.until(self.wave_began)
        why = "" if self.room_for(len(order), GROWTH) else self.no_room(len(order))
        if not why:
            why = await self.d_pairs(order)
            await self.find_the_rest()
        self.write_look()
        shown = why or len(self.seen)
        row.check("the pairs that were laid down", shown, "all of them", None if why else True)
        gone = self.leavers(self.seats, begun)
        row.check("returns", gone, "none", gone.none)
        pairs = self.pairs()
        self.tell_the_votes(row, pairs)
        if self.group:
            # The pairs of all networks together decide.
            return
        looks = {
            f"pair {number}": self.pair_looks[number]
            for number, pair in enumerate(self.seen, 1)
            if pair
        }
        if looks and not why:
            quiet, loaded = (Look.of_all([look[i] for look in looks.values()]) for i in (0, 1))
            for check in compare(looks):
                row.check(*check)
            row.tell(
                f"times without a block above {NAMED_GAP} s, in UTC", named_gaps(looks) or "none"
            )
            for told in certificates(quiet.period, loaded.period):
                row.tell(*told)
        row.tell(
            f"final certificates without its signature, more with load, mean of {len(pairs)} pairs; "
            f"{NO_CONDITION}",
            shown_loss(signature_loss(pairs)),
        )

    def tell_the_votes(self, row: Row, pairs: Sequence[Pair]):
        for number, what in enumerate(("without load", "with load")):
            whole = sum((pair[number] for pair in pairs if pair), Tally())
            seen = [pair[number] for pair in self.seen if pair]
            late = [late for period in seen for late in period.late]
            row.tell(f"its final votes {what}", self.votes(whole, late))
            queue = [q for q in self.queue if any(s.start <= q[0] <= s.end for s in seen)]
            waits = [seconds for _, seconds in queue]
            cast = [at for period in seen for at in period.cast.values()]
            measured = (
                share_of(waits, 0.5),
                share_of(waits),
                among_the_first(cast, []),
                among_the_first(cast, queue) if queue else None,
            )
            middle, most, alone, behind_it = (
                "not known" if value is None else f"{value:.4f}" for value in measured
            )
            row.tell(
                f"where they wait {what}",
                f"in the line, in seconds, up to {LINE_DELAY} of them its delay: median {middle}, "
                f"p95 {most}; share among the first three by when they were cast: {alone}, "
                f"and with the wait in the line: {behind_it}",
            )

    async def watch_the_line(self):
        """What waits in the line of v1, as the time that the line needs for it."""
        command = inside("v1", "tc", "-s", "-j", "qdisc", "show", "dev", "eth0")
        while True:
            at = time.time()
            shown = await asyncio.to_thread(sh, *command)
            self.queue.append((at, json.loads(shown)[0]["backlog"] / UPLINK))
            _ = self.line_log.write(f"{at:.3f} {self.queue[-1][1]:.6f}\n")
            await self.until(at + 0.5)

    async def watch_the_disk(self):
        """Writes a small file and flushes it, where the nodes of this network write. In a thread of
        its own: a flush takes as long as the disk stands, and reading the logs holds up the rest."""
        ended = threading.Event()
        threading.Thread(target=self.flush_until, args=(ended,), daemon=True).start()
        try:
            while True:
                await asyncio.sleep(60)
        finally:
            ended.set()

    def flush_until(self, ended: threading.Event):
        with (self.out / "disk.probe").open("wb", buffering=0) as file:
            while not ended.is_set():
                begun, since = time.time(), time.monotonic()
                _ = os.pwrite(file.fileno(), b"x" * 4096, 0)
                os.fsync(file.fileno())
                took = time.monotonic() - since
                self.disk.add(begun, took)
                _ = self.disk_log.write(f"{begun:.3f} {took:.4f}\n")
                _ = ended.wait(max(0, 1 / FLUSHES_A_SECOND - took))

    @staticmethod
    def votes(whole: Tally, late: Sequence[float]) -> str:
        if not whole.total:
            return "not known"
        text = (
            f"in the certificate {whole.counted / whole.total:.4f}, "
            f"cast but not among the three {whole.late / whole.total:.4f}, "
            f"not cast {whole.silent / whole.total:.4f}, "
            f"not in its log {whole.unlogged / whole.total:.4f}, "
            f"certificate not found {whole.unknown / whole.total:.4f}"
        )
        if late:
            middle, most = share_of(late, 0.5) or 0, share_of(late) or 0
            text += f"; after the first vote of the others: {middle:.4f} s, p95 {most:.4f} s"
        return text

    def pairs(self) -> list[Pair]:
        """From what the stores have shown until now."""

        def one(seen: Seen) -> Tally:
            stores = (
                {height: "v1" in names for height, names in found.items()}
                for found in self.certificates.values()
            )
            return tally(seen.heights, set(seen.voted), seen.unlogged, stores)

        return [pair and (one(pair[0]), one(pair[1])) for pair in self.seen]

    def room_for(self, pairs: int, growth: float) -> bool:
        needed = space_needed(FREE_TO_GO_ON, pairs * PAIR_SECONDS, growth)
        free = free_space(self.out)
        self.note(f"{free / GIB:.1f} GiB free, {needed / GIB:.1f} needed for {pairs} pairs")
        return free >= needed

    def no_room(self, pairs: int) -> str:
        return f"no room on the disk for {pairs} more after {len(self.seen)}; the data are kept"

    def switch_load(self, on: bool):
        if on != self.loading:
            self.begin_load() if on else self.end_load()
            self.loading, self.load_changed = on, time.time()

    async def wave_begins(self) -> float:
        """The moment that all networks of the wave read from the same files. A network that is
        alone would have its load whenever it likes, and not half of them at any time."""
        new = self.out / f"{READY}.new"
        new.write_text(repr(time.time()))
        new.replace(self.out / READY)
        files = {name: self.out.parent / name / READY for name in wave_of(self.name)}
        latest = time.time() + WAIT_FOR_THE_WAVE
        while missing := [name for name, file in files.items() if not file.exists()]:
            if time.time() > latest:
                raise NoEvidence(f"not ready to measure with the others: {', '.join(missing)}")
            await self.until(time.time() + 1)
        return max(float(file.read_text()) for file in files.values()) + ALL_KNOW

    async def d_pairs(self, order: Sequence[bool]) -> str:
        """Why it ended early, if it did. What a pair has shown is read while the next settles."""
        ended = time.time()
        try:
            for place, quiet in enumerate(order):
                if not self.room_for(1, GROWTH):
                    return self.no_room(1)
                found: dict[bool, tuple[float, float, int]] = {}
                for loaded in (not quiet, quiet):
                    self.switch_load(loaded)
                    begins = max(ended, self.load_changed) + SIGNATURE_SETTLE
                    if self.wave_began is not None:
                        second = loaded == quiet
                        begins = self.wave_began + period_begins(place, second)
                    await self.until(begins)
                    late = max(time.time(), self.load_changed + SIGNATURE_SETTLE) - begins
                    if self.wave_began is not None and late > TOGETHER_WITHIN:
                        return f"pair {place + 1} is {late:.1f} s behind the other networks"
                    found[loaded] = await self.measure(SIGNATURE_PERIOD)
                    ended = found[loaded][1]
                self.switch_load(place + 1 < len(order) and not order[place + 1])
                # The validators write their session logs with a delay.
                await self.until(ended + 30)
                if problem := await self.d_seen(quiet, found):
                    return problem
        finally:
            self.switch_load(False)
        return ""

    async def d_seen(self, quiet: bool, found: Mapping[bool, tuple[float, float, int]]) -> str:
        """Takes down one pair. What is kept of it is all that the verdict needs."""
        number = len(self.seen) + 1
        self.seen.append(None)
        machines = [self.machines[name] for name in self.seats]
        for machine in machines:
            machine.read_logs()
        if self.consensus.unread or not all(machine.sessions.complete for machine in machines):
            return f"a session log has a hole in pair {number}"
        both: list[Seen] = []
        problems: list[str] = []
        for loaded in (False, True):
            start, end, sent = found[loaded]
            share = sent / (UPLINK * (end - start))
            heights = self.chain.heights(-1, start, end)
            if heights is None:
                problems.append(f"nobody read the heights for {INTERVAL / 2} s")
            elif not heights:
                problems.append("no blocks")
            known = list(heights or ())
            both.append(Seen(start, end, share, known, [], set(known), []))
        self.match_votes(both)
        self.pair_looks[number] = [await self.look(*found[loaded]) for loaded in (False, True)]
        start, end, _ = found[True]
        counts = await asyncio.to_thread(self.asked, start, end)
        for what, measured, limit, good in self.load_checks(both[1].sent, counts, start, end):
            if not good:
                problems.append(f"{what}: {measured} ({limit})")
        record = {
            "pair": number,
            "quiet_first": quiet,
            "quiet": asdict(both[0]) | {"unlogged": sorted(both[0].unlogged)},
            "loaded": asdict(both[1]) | {"unlogged": sorted(both[1].unlogged)},
            "load": counts,
            "problems": problems,
        }
        with (self.out / "pairs.jsonl").open("a") as file:
            _ = file.write(json.dumps(record) + "\n")
        await self.read_certificates()
        # What the logs of the last pair did not have may be there now.
        last = self.seen[-2] if len(self.seen) > 1 else None
        self.match_votes(last or ())
        self.consensus.forget(min(seen.start for seen in both) - 60)
        if problems:
            return f"pair {number} was not measured: {'; '.join(problems)}"
        self.seen[-1] = (both[0], both[1])
        return ""

    def match_votes(self, periods: Iterable[Seen]):
        """Which blocks v1 voted for, as far as its log goes. The blocks are known without it."""
        slots, decided = self.consensus.slots(-1), self.consensus.decided
        for seen in periods:
            for height in sorted(seen.unlogged):
                slot = slots.get(height)
                if slot is None or slot not in self.consensus.accepted_by["v1"]:
                    continue
                seen.unlogged.remove(height)
                if slot not in decided["v1"]:
                    continue
                seen.voted.append(height)
                cast = {name: decided[name][slot] for name in decided if slot in decided[name]}
                seen.cast[height] = cast
                if first := [cast[name] for name in OTHER_THREE if name in cast]:
                    seen.late.append(cast["v1"] - min(first))

    async def read_certificates(self):
        """Whose signatures are in the certificates that the three others have stored since."""
        members = {pool.hash_part: name for pool, name in zip(self.pools, self.seats, strict=True)}

        def new(name: str) -> dict[int, list[str]]:
            found: dict[int, list[str]] = {}
            for entry, content in self.stores[name].entries():
                if match := re.match(r"proof_\(-1,[0-9a-f]+,(\d+)\)", entry):
                    if int(match[1]) not in self.certificates[name]:
                        found[int(match[1])] = sorted(members[v] for v in self.signers(content))
            return found

        for name in OTHER_THREE:
            found = await asyncio.to_thread(new, name)
            self.certificates[name].update(found)
            with (self.out / "certificates.jsonl").open("a") as file:
                for height, names in found.items():
                    _ = file.write(json.dumps([name, height, names]) + "\n")

    async def find_the_rest(self):
        """Certificates that were not there yet are looked for once more. What is still missing
        goes into the bounds."""
        if any(pair and any(tally.unknown for tally in pair) for pair in self.pairs()):
            await self.until(time.time() + 60)
            await self.read_certificates()

    def write_look(self):
        pairs = [pair and [asdict(tally) for tally in pair] for pair in self.pairs()]
        (self.out / "tallies.json").write_text(json.dumps(pairs, indent=1) + "\n")

    @staticmethod
    def signers(proof: bytes) -> set[bytes]:
        """The last reference of a proof is the set of signatures, by the ids of the validators."""
        signatures = Cell.one_from_boc(proof).refs[-1].begin_parse()
        if signatures.load_uint(8) != 0x13:
            raise Stopped("a proof has another kind of signatures")
        signatures.load_bits(32 + 32 + 32 + 64)
        return {value.load_bytes(32) for value in (signatures.load_dict(16) or {}).values()}

    async def c4_archives(self):
        row = self.row("C4")
        store = self.out / "archives"
        store.mkdir()
        wanted = [
            (store / f"{'masterchain' if chain == -1 else 'shard'}.{n + ARCHIVE // 2}", chain, n)
            for chain in (-1, 0)
            for n in self.full
        ]

        def compare_them(row: Row):
            problems: list[str] = []
            for path, chain, n in wanted:
                if path.exists():
                    right = block_ids(self.archive_of("p", chain, n).read_bytes())
                    if chain == -1 and len(right) != ARCHIVE:
                        raise Stopped("the public node itself has no whole archive")
                    found = archive_problems(path.read_bytes(), right)
                    problems += [f"{path.name}: {problem}" for problem in found]
            row.check(
                "blocks that differ from those of the public node", problems, "none", not problems
            )

        self.begin_load()
        try:
            await self.until(time.time() + 60)
            start, before = time.time(), self.space.sent_bytes("v1")
            # It asks v1 and nobody else.
            self.order("c2", [f"store {store}"])

            def in_time() -> float:
                """For the time in which the disk of the host stood there is as much more, but what
                comes only then says nothing."""
                now = time.time()
                return start + 600 + shared(self.disk.stood(start, now), start, now)

            with self.if_stopped(row, compare_them):
                while time.time() < in_time() and not all(path.exists() for path, _, _ in wanted):
                    await asyncio.sleep(1)
            end = time.time()
            sent = self.space.sent_bytes("v1") - before
        finally:
            self.end_load()
        there = [found for found in wanted if found[0].exists()]
        row.check(
            f"archives of each chain, out of {self.archives}, in {end - start:.0f} s",
            dict(Counter(chain for _, chain, _ in there)),
            "all within 600 s",
            False if len(there) < len(wanted) else True if end <= start + 601 else None,
        )
        share = sent / (UPLINK * (end - start))
        row.check(
            "share of the uplink used meanwhile",
            f"{share:.3f}",
            "at least 0.8",
            share >= 0.8 or None,
        )
        compare_them(row)
        if self.with_red and there:
            path, chain, n = there[0]
            spoilt = bytearray(path.read_bytes())
            spoilt[len(spoilt) // 2] ^= 1
            right = block_ids(self.archive_of("p", chain, n).read_bytes())
            found = archive_problems(bytes(spoilt), right)
            row.red("an archive with one wrong bit", found, bool(found))

    async def harmed(self) -> Look | None:
        """The red control of the pairs: a time with the same load, but with HARM on the line of v1.
        None if the delay or the load was not there. Then nothing follows from what breaks."""
        self.begin_load()
        try:
            self.space.change_delay("v1", HARMED)
            await self.until(time.time() + SIGNATURE_SETTLE)
            before = self.space.delay_of("v1")
            loaded = await self.measure(SIGNATURE_PERIOD)
            after = self.space.delay_of("v1")
        finally:
            self.end_load()
            self.space.change_delay("v1", DELAY)
        look = await self.look(*loaded)
        counts = await asyncio.to_thread(self.asked, *loaded[:2]) or {}
        asked = counts.get("slices asked", 0) / (loaded[1] - loaded[0])
        delayed = min(before, after) >= LINE_DELAY + HARM - 0.001
        there = delayed and asked > self.allowance and look.sent >= STILL_LOADED
        self.row("C5" if "C5" in self.rows_by_name else "C1").tell(
            f"whether the delay and the load were there: {'yes' if there else 'NO'}",
            f"{before:.3f} and {after:.3f} s on the line of v1 at the beginning and at the end, "
            f"with {LINE_DELAY + HARM:.3f} ordered; {asked:.0f} slices asked for in a second, above "
            f"{self.allowance}; share of the uplink used {look.sent:.3f}, at least {STILL_LOADED}",
        )
        return look if there else None

    def judge_the_control(
        self, quiet: Look, harmed: Look | None, rows: Iterable[str]
    ) -> list[Line]:
        """It counts only if the limit breaks that was named before. Another one may have been broken
        by something else."""
        lines = compare({"": (quiet, harmed)}) if harmed else []
        named = next((line for line in lines if line[0] == WHOLE_NETWORK), None)
        for name in rows:
            what = f"{HARM} s more on the line of v1 break the limit of {WHOLE_NETWORK}"
            caught = None if named is None or named[3] is None else not named[3]
            self.row(name).red(what, named[1] if named else "not there", caught)
        return lines

    async def c_harmed(self):
        assert self.quiet_look is not None
        rows = [name for name in self.rows_by_name if name not in ("C0", "C4")]
        _ = self.judge_the_control(self.quiet_look, await self.harmed(), rows)

    async def c5_delayed(self):
        """The same for the pairs of many networks."""
        row = self.row("C5")
        await self.until(time.time() + SIGNATURE_SETTLE)
        quiet = await self.look(*await self.measure(SIGNATURE_PERIOD))
        harmed = await self.harmed()
        lines = self.judge_the_control(quiet, harmed, ["C1"])
        for what, measured, _, good in lines:
            verdict = {True: "kept", False: "broken", None: "not decided"}[good]
            row.tell(f"{what}: {verdict}", measured)
        if harmed:
            gaps = named_gaps({"": (quiet, harmed)})
            row.tell(f"times without a block above {NAMED_GAP} s, in UTC", gaps or "none")

    # Run E.

    def answers_of(self, name: str) -> Path:
        """What this validator is to do with the requests of one other, and what it got."""
        return self.out / f"answers-{name}"

    def write_orders(self, asker: str):
        """All members write down what `asker` wants of them, and some also spoil the answers
        about one chain or both. A new mark says that this is in force, and what came before it."""
        self.marks += 1
        identity = self.machines[asker].node.adnl_identity.hex()
        for name in self.others(asker):
            faults = self.faults.get(name, {})
            lines = [f"asker {identity}", *(f"{c} {f}" for c, f in faults.items())]
            path = self.answers_of(name)
            new = path.with_suffix(".new")
            new.write_text("\n".join([*lines, f"mark {self.marks}"]) + "\n")
            new.replace(path)
        self.answers_of(asker).unlink(missing_ok=True)

    def answer_log(self, name: str) -> str:
        path = Path(f"{self.answers_of(name)}.log")
        return path.read_text() if path.exists() else ""

    async def order_answers(self, asker: str, faults: Mapping[str, Mapping[str, str]]):
        """Returns when all members do so. Each looks at every query it gets, so also at each ping.
        If one does not in time, nothing that is read from the logs later is known."""
        self.faults = faults
        self.write_orders(asker)
        wanted = f'"mark":"{self.marks}"'
        self.in_force = 0
        deadline = time.time() + 30
        while time.time() < deadline:
            if all(wanted in self.answer_log(name) for name in self.others(asker)):
                self.in_force = self.marks
                return
            await asyncio.sleep(0.3)

    async def new_answers(self, asker: str) -> list[Answer] | None:
        """Everything the members were asked for by `asker` since the orders came into force or
        since the last look, except pings. None if the log of one of them is not whole."""
        first = self.in_force
        self.write_orders(asker)
        self.in_force = 0
        deadline = time.time() + 30
        while True:
            logs = [
                read_answers(name, self.answer_log(name), str(first), str(self.marks))
                for name in self.others(asker)
            ]
            if all(log is not None for log in logs):
                self.in_force = self.marks
                return [answer for log in logs for answer in log or ()]
            if time.time() > deadline:
                return None
            await asyncio.sleep(0.5)

    def answers_so_far(self, asker: str, first: int) -> list[Answer]:
        """The same, as far as it is known now. For a run that ends here."""
        logs = {name: self.answer_log(name) for name in self.others(asker)}
        return [a for name, log in logs.items() for a in answers_until_now(name, log, str(first))]

    def downloads_of(self, name: str) -> list[Download]:
        """The blocks that it applied from its own downloads. One that is not here says nothing."""
        path = Path(f"{self.answers_of(name)}.applied")
        return (read_downloads(path.read_text()) or []) if path.exists() else []

    def forget_most_memory(self, name: str) -> int:
        """Bytes in memory now. The kernel begins anew to look for the most."""
        pid = self.machines[name].node.process_id
        Path(f"/proc/{pid}/clear_refs").write_text("5")
        return self.most_memory(name)

    def most_memory(self, name: str) -> int:
        status = Path(f"/proc/{self.machines[name].node.process_id}/status").read_text()
        found = re.search(r"^VmHWM:\s+(\d+) kB$", status, re.MULTILINE)
        if found is None:
            raise Stopped(f"the memory of {name} cannot be read")
        return int(found[1]) * 1024

    def check_cost(
        self,
        row: Row,
        what: str,
        answers: Sequence[Answer] | None,
        memory: int,
        back: float | None = None,
    ):
        """What the missing blocks cost the one that asked and those that were asked. `back` is when
        it returned to the public network, if it did."""
        found = None if answers is None else items(answers, back=back)
        requests = max((i.requests for i in found), default=0) if found is not None else None
        good = None if requests is None else requests <= MOST_REQUESTS
        row.check(f"{what}: most requests for one item", requests, f"at most {MOST_REQUESTS}", good)
        once = max((i.at_once for i in found), default=0) if found is not None else None
        # Of a function that is not in the table only the beginning of a request is known. That can
        # still be too many, but never few enough.
        unknown = sorted({a.function for a in answers or () if a.unknown_wait})
        good = None if once is None or unknown and once <= MOST_AT_ONCE else once <= MOST_AT_ONCE
        shown = f"{once} or more, unknown wait of functions {unknown}" if unknown else once
        row.check(f"{what}: most of them at once", shown, f"at most {MOST_AT_ONCE}", good)
        row.tell(
            f"{what}: requests in all, items, most at once",
            None
            if answers is None
            else (len(answers), len(found or ()), most_at_once(answers, back)),
        )
        # There is no growing pause between two attempts, so this is what a refusal costs.
        again = sorted(i.requests for i in found or () if i.not_at_once)
        row.tell(
            f"{what}: requests for each item refused by the limits or never served",
            f"{len(again)} items, median {median(again):.0f}, most {again[-1]}"
            if again
            else "none",
        )
        row.check(
            f"{what}: more memory than before",
            f"{memory / 2**20:.0f} MiB",
            f"at most {MOST_MEMORY / 2**20:.0f} MiB",
            memory <= MOST_MEMORY,
        )

    async def public_peers(self, name: str, since: float, timeout: float) -> dict[str, str]:
        """How long after `since` a validator first knew a living peer in the public overlay of each
        chain. Nothing in the node limits that time, so it is measured and not judged."""
        machine = self.machines[name]
        request = tos_api.Engine_validator_getOverlaysStatsRequest()
        first: dict[str, float] = {}
        while len(first) < 2 and time.time() < since + timeout:
            with suppress(Exception):
                async with machine.console_lock, asyncio.timeout(4):
                    answer = await machine.node.engine_console.request(request)
                for overlay in request.parse_result(answer).overlays:
                    scope = json.loads(overlay.scope)
                    if scope["type"] == "shard" and any(node.is_alive for node in overlay.nodes):
                        chain = "masterchain" if scope["workchain_id"] == -1 else "shard"
                        _ = first.setdefault(chain, time.time() - since)
            await asyncio.sleep(0.3)
        return {
            chain: f"{first[chain]:.1f} s" if chain in first else f"none in {timeout:.0f} s"
            for chain in ("masterchain", "shard")
        }

    async def after_the_return(
        self, row: Row, what: str, name: str, since: float, chains: Sequence[str] = ()
    ) -> float | None:
        """It has to become level. That it did so with downloads from the public network is a
        second question, for the chains that nobody inside gave it."""
        level, peers = await asyncio.gather(
            self.check_level(row, f"{what}: from the return until it is level", name, since, 120),
            self.public_peers(name, since, 120),
        )
        row.tell(f"{what}: from the return to the first public peer", peers)
        found = Counter(
            d.chain
            for d in self.downloads_of(name)
            if d.route == "public" and d.downloaded >= since
        )
        shown = dict(sorted(found.items()))
        for chain in chains:
            # They may also have come in a broadcast. Then it caught up, but not in this way.
            row.check(
                f"{what}: public downloads that it applied, {chain}",
                shown,
                "above 0",
                found[chain] > 0 or None,
            )
        if not chains:
            row.tell(f"{what}: public downloads that it applied", shown)
        return level

    async def miss_and_catch_up(self, row: Row, what: str) -> list[Answer] | None:
        """v4 stands for half a minute and gets what it missed from inside."""
        before, first = self.forget_most_memory("v4"), self.in_force

        def cost(row: Row):
            known = self.answers_so_far("v4", first)
            self.check_cost(row, what, known, self.most_memory("v4") - before)

        with self.if_stopped(row, cost):
            _, resumed = await self.paused("v4", MISSED)
            _ = await self.check_level(
                row, f"{what}: until v4 is level with the others", "v4", resumed, 30
            )
            await self.until(resumed + 60)
            answers = await self.new_answers("v4")
        self.check_cost(row, what, answers, self.most_memory("v4") - before)
        # What a member sent is not yet what v4 used: the blocks may also have come in a broadcast
        # or through the consensus. Then this says nothing about downloads.
        found = items(answers or (), self.downloads_of("v4"))
        used = Counter(item.chain for item in found if item.applied is not None)
        good = len(used) == 2 or None
        row.check(
            f"{what}: items from members that v4 applied",
            dict(sorted(used.items())),
            "some of each chain",
            good,
        )
        return answers

    async def e1_served(self):
        row = self.row("E1")
        since = time.time()
        _ = self.meanwhile(row, self.seats, since, interval=False)
        self.nothing_outside(row, {"v4": since})
        await self.order_answers("v4", {})
        _ = await self.miss_and_catch_up(row, "all serve")
        gone = self.leavers(self.seats, since)
        row.check("returns", gone, "none", gone.none)
        packets = await self.sent("outside", {"v4": since})
        row.check("packets of v4 to outside", packets, "0", none_sent(packets.values()))

    async def e2_overloaded(self):
        """Only v1 has anything for v4, and four others ask v1 for all that its limits allow."""
        row = self.row("E2")
        since = time.time()
        _ = self.meanwhile(row, self.seats, since, interval=False)
        self.nothing_outside(row, {"v4": since})
        nothing = {"masterchain": "missing", "shard": "missing"}
        await self.order_answers("v4", {"v2": nothing, "v3": nothing})
        answers: list[Answer] = []
        known, first = True, self.in_force

        def refused_then_applied(answers: Iterable[Answer]) -> list[Item]:
            # It may have asked just before a pause. The pause is no wait for an answer.
            watch = self.machines["v4"].watch
            found = items(answers, self.downloads_of("v4"), watch=watch)
            return [i for i in found if i.refused and i.applied is not None]

        def check_slowest(row: Row, after: Iterable[Item]):
            slowest = max((i.applied for i in after if i.applied is not None), default=None)
            row.at_most("the slowest of them, without the time in which v4 stood", slowest, 30)

        def judge(row: Row):
            check_slowest(row, refused_then_applied(self.answers_so_far("v4", first)))

        self.begin_load()
        try:
            await self.until(time.time() + 60)
            start, before = time.time(), self.space.sent_bytes("v1")
            with self.if_stopped(row, judge):
                for i in range(1, 4):
                    more = await self.miss_and_catch_up(row, f"pause {i}")
                    known &= more is not None
                    answers += more or ()
            end, sent = time.time(), self.space.sent_bytes("v1") - before
        finally:
            self.end_load()
        for check in self.load_checks(
            sent / (UPLINK * (end - start)), self.asked(start, end), start, end
        ):
            row.check(*check)
        found = items(answers, self.downloads_of("v4"))
        after = refused_then_applied(answers)
        chains = Counter(i.chain for i in after)
        good = known and len(chains) == 2 or None
        row.check(
            "items refused by the limits and then applied", dict(chains), "some of each", good
        )
        check_slowest(row, after)
        row.tell("items that no member served", sum(i.took is None for i in found))
        gone = self.leavers(self.seats, since)
        row.check("returns", gone, "none", gone.none)
        packets = await self.sent("outside", {"v4": since})
        row.check("packets of v4 to outside", packets, "0", none_sent(packets.values()))

    async def let_in_again(self, name: str):
        self.let_in[name] = await self.set_isolation(True, name)

    async def e_pings_only(self, name: str, chain: str):
        """The members answer pings and go on with the consensus, but one validator cannot use
        what they say about one chain. Another one each time: each needs ten minutes to be let in
        again. For the shard each stands while the next session begins."""
        row = self.row(name)
        lifetime = await self.shard_session_lifetime() if chain == "shard" else None
        turn = 0 if chain == "masterchain" else len(FAULTS)
        for i, fault in enumerate(FAULTS, turn):
            one = self.seats[i % len(self.seats)]
            rest = self.others(one)
            _ = await self.isolated(row, [one], self.let_in.get(one, 0), self.waits.settle + 300)
            others_stay = self.meanwhile(row, rest, time.time(), interval=False)
            what = f"{one}, {fault}"
            begin = time.time()
            if lifetime is not None:
                soonest = begin + ORDERED_BEFORE + CHANGE_AFTER
                begin = next_change(soonest, lifetime) - CHANGE_AFTER
                await self.until(begin - ORDERED_BEFORE)
            await self.order_answers(one, {member: {chain: fault} for member in rest})
            await self.until(begin)
            before, first = self.forget_most_memory(one), self.in_force

            def after_it(
                row: Row,
                answers: Sequence[Answer] | None,
                back: tuple[float, str] | None,
                one: str = one,
                what: str = what,
                before: int = before,
            ):
                if back is not None:
                    # All the others answer pings, and that is more than a few. So they are asked
                    # first even now, and the public network when they bring nothing. That it was
                    # asked is seen in what the validator applied.
                    asked, good = asked_after(answers, back[0], time.time())
                    row.check(f"{what}: requests to members after it", asked, "above 0", good)
                since = back[0] if back else None
                self.check_cost(row, what, answers, self.most_memory(one) - before, since)

            begun = time.time()

            def known(
                row: Row,
                judge: Callable[..., None] = after_it,
                one: str = one,
                first: int = first,
                begun: float = begun,
            ):
                judge(row, self.answers_so_far(one, first), self.machines[one].returned(begun))

            with self.if_stopped(row, known):
                begun, resumed = await self.paused(one, MISSED)
                back, level = await self.return_or_level(one, begun, resumed, 90)
                if back is not None:
                    took = self.by_the_log(one, back[0], begun, FRESH + 10)
                    row.within(f"{what}: from the pause to the return", took, FRESH - 5, FRESH + 10)
                    good = back[1].startswith("in-step")
                    row.check(f"{what}: reason", back[1], "in-step", good)
                # What the members do stays as it is: the rest has to come from the public network,
                # which is asked for each block after the members have failed.
                since = back[0] if back else level or resumed
                if level is None:
                    # If it neither returned nor became level, the row fails here.
                    _ = await self.after_the_return(row, what, one, since, (chain,))
                await self.until(since + 20)
                answers = await self.new_answers(one)
            if back is None:
                self.tell_no_return(row, what, one, chain, begun, resumed, level)
            if lifetime is not None:
                self.check_change(row, what, rest, begun, resumed)
            about = [answer for answer in answers or () if answer.chain == chain]
            touched = sum(answer.applied == fault for answer in about)
            shown = None if answers is None else touched
            row.check(f"{what}: answers spoilt", shown, "above 0", touched > 0 or None)
            # An answer too short to be spoilt, or one that slipped through, was of use.
            of_use = sum(a.usable and a.outcome == "served" and a.asked < since for a in about)
            good = None if answers is None or of_use else True
            shown = None if answers is None else of_use
            row.check(f"{what}: answers of use before the return", shown, "0", good)
            if back is not None and self.with_red:
                for other in ("E1", "E2"):
                    self.row(other).red(f"{what} ({chain})", back[1], touched > 0 or None)
            after_it(row, answers, back)
            gone = self.leavers(rest, begun)
            row.check(f"{what}: returns of the others", gone, "none", gone.none)
            await self.order_answers(one, {})
            await self.let_in_again(one)
            self.so_far.remove(others_stay)
        if self.with_red:
            row.red_in("the same pause while all serve", "E1", "returns")

    def tell_no_return(
        self,
        row: Row,
        what: str,
        name: str,
        chain: str,
        begun: float,
        resumed: float,
        level: float | None,
    ):
        """It got the blocks in another way and had no reason to return. That proves nothing."""
        shown = "none"
        if level is not None:
            number = -1 if chain == "masterchain" else 0
            made_up = self.consensus.made_up_for(name, number, begun, resumed)
            how = f"through the consensus, {made_up} blocks" if made_up else "in another way"
            shown = f"none, level {level - resumed:.1f} s after the pause: caught up {how}"
        row.check(f"{what}: the return", shown, "one", None)

    def check_change(
        self, row: Row, what: str, others: Iterable[str], begun: float, resumed: float
    ):
        """Whether a session of the shard began while the validator stood, by the logs of the others.
        If none did, it could catch up through the consensus."""
        changes = self.consensus.changes(0, begun, resumed)
        shown = (
            ", ".join(f"{at - begun:.1f} s after its beginning" for at in changes) or "none seen"
        )
        whole = all(self.machines[name].sessions.complete for name in others)
        if not whole or self.consensus.unread:
            shown += ", a session log has a hole"
        row.check(f"{what}: a new session in the pause", shown, "one", bool(changes) or None)

    async def e5_off(self):
        row, one = self.row("E5"), "v1"
        _ = await self.isolated(row, [one], self.let_in.get(one, 0), self.waits.settle + 300)
        nothing = {"masterchain": "refused", "shard": "refused"}
        await self.order_answers(one, {member: nothing for member in self.others(one)})
        begun, resumed = await self.paused(one, MISSED)
        await self.until(resumed + 5)
        state = (await self.isolation(one)).state
        if self.with_red:
            row.red("before the command", state, state == "isolated")
        told = await self.set_isolation(False, one)
        # The line may be written before the answer to the command is here.
        _ = await self.returns_in_time(
            *(row, [one], begun, lambda: 30),
            *("from the command to the return", lambda: told, -1, 1),
            *(lambda reason: reason.startswith("turned off by command"), "by command"),
        )
        _ = await self.after_the_return(row, one, one, told)
        answers = await self.new_answers(one)
        # It still asked for something and got nothing when the command came.
        refused = sum(
            answer.applied == "refused" and told - 5 <= answer.asked <= told
            for answer in answers or ()
        )
        good = (state == "isolated" and refused > 0) or None
        shown = None if answers is None else refused
        row.check("refused in the 5 s before the command", shown, "above 0", good)
        await self.order_answers(one, {})

    # The run.

    def plan(self) -> list[tuple[Callable[[], Awaitable[None]], dict[str, str]]]:
        """The stages of the whole run, or of a group, in the order in which that one has its rows."""
        if self.group is None:
            return self.whole_plan()
        chosen: list[tuple[Callable[[], Awaitable[None]], dict[str, str]]] = []
        done: set[str] = set()
        more = [
            (self.a0_enter, {"A0": "all isolated, for the rows after it"}),
            (self.a19_stay, {"A19": "ten minutes isolated"}),
            (self.c5_delayed, {"C5": f"the same load, and v1 is {HARM} s further away"}),
            (self.w1_wrong_address, {"W1": "one has a wrong address, and the others go in"}),
            (self.w2_corrected, {"W2": "its address is corrected, and it goes in"}),
            (
                self.w3_w4_mistyped,
                {
                    "W3": "an isolated validator gets a wrong address, and later the right one",
                    "W4": "it gets a wrong port, and then the address of another validator",
                },
            ),
            (self.w5_wrong_relay, {"W5": "a relay with a wrong address, alone at last"}),
            (self.n1_all_again, {"N1": "all start again without the DHT and without their caches"}),
            (self.n2_one_again, {"N2": "one starts again without them"}),
            (self.n3_newcomer, {"N3": "a new public node, while all are isolated"}),
        ]
        for name in self.group.rows:
            if name in done:
                continue
            if name == "B6" and "B10" in self.group.rows:
                chosen.append((self.b10_first_signatures, {}))
            if name == "A1" and "N1" in self.group.rows and self.with_red:
                chosen.append((self.n1_without_addresses, {}))
            stage, rows = next(s for s in (*self.whole_plan(), *more) if name in s[1])
            chosen.append((stage, rows))
            done |= rows.keys()
        assert done == set(self.group.rows), done ^ set(self.group.rows)
        return chosen

    def whole_plan(self) -> list[tuple[Callable[[], Awaitable[None]], dict[str, str]]]:
        if self.kind == "a":
            return [
                (self.a1_all_off, {"A1": "ready but off"}),
                (self.a2_public, {"A2": "the public baseline"}),
                (self.a3_enter, {"A3": "entering one by one"}),
                (
                    self.a4_to_a7_stretch,
                    {
                        "A4": "isolated for longer than the DHT keeps an address",
                        "A5": "nothing leads outside",
                        "A6": "user messages",
                        "A7": "one relay away",
                    },
                ),
                (self.a18_far_behind, {"A18": "a relay far behind loads from inside"}),
                (self.a13_relay_moves, {"A13": "a relay moves while all are isolated"}),
                (self.a11_move, {"A11": "a validator moves while the others are isolated"}),
                (self.a12_sources, {"A12": "no download source while consensus goes on"}),
                (self.a8_no_relay, {"A8": "both relays away"}),
                (self.a9_halt, {"A9": "a halted chain", "A17": "one is down, the others go in"}),
                (self.a16_steady, {"A16": "a relay sends while the other one comes and goes"}),
                (self.a14_relay_removed, {"A14": "a relay is removed while all are isolated"}),
                (self.a15_last_relay_removed, {"A15": "the last relay is removed"}),
                (self.a10_off, {"A10": "off"}),
            ]
        if self.kind == "c":
            pairs = [
                (
                    functools.partial(self.c_pair, f"C{i}"),
                    {f"C{i}": f"20 minutes of load, pair {i}"},
                )
                for i in range(1, PAIRS + 1)
            ]
            return [
                (self.c0_enter, {"C0": "isolated, with full archives to give"}),
                *pairs,
                (self.c4_archives, {"C4": "whole archives under the load"}),
                *([(self.c_harmed, {})] if self.with_red else []),
            ]
        if self.kind == "d":
            return [
                (
                    functools.partial(self.c0_enter, "D0"),
                    {"D0": "isolated, with full archives to give"},
                ),
                (self.d_signatures, {"D1": "pairs of periods without and with the load"}),
            ]
        if self.kind == "e":
            return [
                (
                    functools.partial(self.c0_enter, "E0"),
                    {"E0": "isolated, with full archives to give"},
                ),
                (self.e1_served, {"E1": "30 seconds missed, and all serve"}),
                (self.e2_overloaded, {"E2": "the same from one overloaded member"}),
                (
                    functools.partial(self.e_pings_only, "E3", "masterchain"),
                    {"E3": "pings only, for the masterchain"},
                ),
                (
                    functools.partial(self.e_pings_only, "E4", "shard"),
                    {"E4": "pings only, for the shard"},
                ),
                (self.e5_off, {"E5": "off while nobody serves"}),
            ]
        return [
            (self.b0_enter, {"B0": "entering together"}),
            (self.b1_restart, {"B1": "a restart"}),
            (self.b2_b3_pause, {"B2": "30 seconds behind", "B3": "90 seconds behind"}),
            (self.b4_catch_up, {"B4": "catching up from inside"}),
            (self.b5_catch_up, {"B5": "catching up from everywhere"}),
            (self.b10_first_signatures, {}),
            (
                self.b6_new_member,
                {
                    "B6": "a new member",
                    "B9": "messages right after a new set",
                    "B11": "a relay sends while the sets change",
                },
            ),
            (self.b10_third_relay, {"B10": "a third relay, signed for in two sets"}),
            (self.b7_member_without_address, {"B7": "a new member without an address"}),
            (self.b8_off, {"B8": "off after two elections"}),
        ]

    def judge_so_far(self):
        for broken in self.so_far:
            broken()

    async def guarded(self, stage: Awaitable[None]):
        """Runs a stage until it ends or something says that the run must not go on."""
        self.so_far.clear()
        task = asyncio.ensure_future(stage)
        await asyncio.wait(
            {task, self.stopped, *self.watchers}, return_when=asyncio.FIRST_COMPLETED
        )
        crashed = [w for w in self.watchers if w.done()]
        if not crashed and (task.done() or not self.stopped.done()):
            try:
                return await task
            except NoEvidence:
                self.judge_so_far()
                raise
        if self.stopped.done() and isinstance(self.stopped.result(), NoEvidence):
            self.judge_so_far()
        task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await task
        raise (
            self.stopped.result()
            if self.stopped.done()
            else Stopped(f"a watcher failed: {crashed[0].exception()!r}")
        )

    async def go_through(self, plan: list[tuple[Callable[[], Awaitable[None]], dict[str, str]]]):
        """One stage after the other, until one does not end. Rows N1 and N2 leave a network with
        which the next row can begin even then, if it is brought back into that state."""
        for stage, rows in plan:
            self.note(f"rows {', '.join(rows) or 'of the red controls'} begin")
            begun = time.time()
            self.spans |= dict.fromkeys(rows, (begun, math.inf))
            try:
                await self.guarded(stage())
            except Exception as error:
                if not rows or not rows.keys() <= {"N1", "N2"} or self.stopped.done():
                    raise
                self.spans |= dict.fromkeys(rows, (begun, time.time()))
                self.log.write(traceback.format_exc())
                self.note(f"{', '.join(rows)} did not end: {type(error).__name__}: {error}")
                try:
                    await self.guarded(self.as_before_n2())
                except Exception as other:
                    self.note(f"the next row cannot begin: {type(other).__name__}: {other}")
                    raise error from other
                self.ended |= dict.fromkeys(rows, error)
                continue
            self.spans |= dict.fromkeys(rows, (begun, time.time()))
            self.judge_the_watch(rows, begun, time.time())
            for name in rows:
                self.row(name).finished = True

    async def rehearse(self) -> bool:
        plan = self.plan()
        for _, rows in plan:
            self.rows_by_name |= {name: Row(name, title) for name, title in rows.items()}
        cause: Exception | None = None
        try:
            self.space.keep(self.programs(), self.out / "programs")
            table = neighbour_table()
            self.table_fulls = table["table_fulls"]
            self.note(f"the machine's table of neighbours before the start: {table}")
            self.space.create()
            self.space.prove_separation()
            async with Network(
                self.install,
                self.out / "network",
                genesis_install=self.base_install,
                base_port=23_500,
                process_backend=self.space,
                direct_node_logs=True,
            ) as net:
                try:
                    await self.guarded(self.set_up(net))
                    await self.go_through(plan)
                    if self.stopped.done():
                        raise self.stopped.result()
                except Exception as error:
                    # What the end of the network may add is not the reason.
                    cause = error
                    raise
                finally:
                    for watcher in self.watchers:
                        watcher.cancel()
                    await asyncio.gather(*self.watchers, return_exceptions=True)
        except Exception as error:
            cause = cause or error
            self.log.write(traceback.format_exc())
        cause = cause or next(iter(self.ended.values()), None)
        return self.report(self.unless_full(cause))

    def unless_full(self, cause: Exception | None) -> Exception | None:
        """Why the run ended. Nothing else is a reason once packets may have been lost."""
        try:
            full = self.table_was_full()
        except Exception as error:
            full = NoEvidence(f"the machine's table of neighbours cannot be read: {error}")
        self.note(f"at most {self.most_neighbours} entries in the machine's table of neighbours")
        if full is None or isinstance(cause, NoEvidence):
            return cause
        return NoEvidence(f"{full}; the run ended with: {cause or 'nothing else'}")

    def load_of(self, row: Row) -> str:
        """The machine is shared. Whether a gap comes from that, a person decides."""
        start, end = self.spans.get(row.name, (math.inf, math.inf))
        loads = [load for at, load in self.loads if start <= at <= end]
        return f"{min(loads):.0f} to {max(loads):.0f}, see load.log" if loads else "not known"

    def report(self, cause: Exception | None) -> bool:
        why = f"{type(cause).__name__}: {cause}" if cause else ""
        rows = list(self.rows_by_name.values())
        for row in rows:
            row.no_evidence = isinstance(self.ended.get(row.name, cause), NoEvidence)
        look_up(self.rows_by_name)
        verdicts = {
            row.name: row.part_verdict() if self.group else row.verdict(self.with_red)
            for row in rows
        }
        others = {
            name: {True: "PASS", False: "FAIL", None: "NOT DECIDED"}[row.part_good()]
            for name, row in self.for_others.items()
        }
        lines = [f"run {self.name}, red controls {'on' if self.with_red else 'OFF'}"]
        lines.append(f"the nodes wait, in seconds: {self.waits}")
        for row in rows:
            lines.append(f"{verdicts[row.name]:<12} {row.name:<4} {row.title}")
            if not row.finished:
                lines.append("               did not run to its end")
            if any(c.good is False and c.what.startswith(GAP_ROW) for c in row.checks):
                lines.append(
                    f"               the load of the machine meanwhile: {self.load_of(row)}"
                )
            if row.no_red:
                lines.append(f"               no red control: {row.no_red}")
            lines += describe(row)
        for name, row in self.for_others.items():
            lines += [f"{others[name]:<12} {name:<4} for the row of another group", *describe(row)]
        if why:
            went_on = cause in self.ended.values()
            lines.append(f"{'a row did not end' if went_on else 'the run stopped'}: {why}")
        result = outcome([*verdicts.values(), *others.values()], cause)
        kept = self.space.unchanged
        if not kept:
            lines.append("the programs were changed while the run was going on")
            result = "NOT DECIDED" if result == "PASS" else result
        passed = result == "PASS"
        if passed and self.with_red and self.group:
            lines.append("ISOLATION_GROUP_OK, and the joined result of all groups decides")
        elif passed and self.with_red:
            lines.append("ISOLATION_REHEARSAL_OK")
        elif passed:
            lines.append("not an acceptance: the red controls were not run")
        elif result == "NOT DECIDED":
            lines.append("ISOLATION_REHEARSAL_NOT_DECIDED")
        else:
            lines.append("ISOLATION_REHEARSAL_FAILED")
        if self.kind in ("c", "d") and not self.group:
            lines.append("not an acceptance under load: the joined pairs of the suite cd decide")
        text = "\n".join(lines)
        (self.out / "result.txt").write_text(text + "\n")
        document = {
            "run": self.name,
            "driver": self.driver,
            "campaign": self.campaign,
            "began": self.wave_began,
            "waits": self.waits.named,
            "programs": {copy.name: was for copy, was in self.space.copies.values()},
            "programs_kept": kept,
            "red_controls": self.with_red,
            "stopped": why,
            "result": result,
            "pairs": self.pairs_to_join(),
            "rows": [
                {
                    "row": r.name,
                    "title": r.title,
                    "verdict": (verdicts | others)[r.name],
                    "planned": r.name in verdicts,
                    "finished": r.finished,
                    "no_evidence": r.no_evidence,
                    "checks": [asdict(c) for c in r.checks],
                }
                for r in (*rows, *self.for_others.values())
            ],
        }
        (self.out / "result.json").write_text(json.dumps(document, indent=1) + "\n")
        self.note(text)
        return passed and self.with_red

    def pairs_to_join(self) -> list[list[dict[str, Any]] | None]:
        """Quiet and loaded, with all values: a percentile of many networks needs them."""
        if self.group is None or self.group.kind != "d":
            return []
        return [
            pair
            and [
                {"tally": asdict(tally), "look": asdict(look)}
                for tally, look in zip(pair, self.pair_looks[number], strict=True)
            ]
            for number, pair in enumerate(self.pairs(), 1)
        ]

    def programs(self) -> dict[str, Path]:
        """Those that the nodes run. With other waits than usual that is only the engine for tests."""
        found = {"dht-server": self.base_install.dht_server_exe}
        if self.waits == USUAL:
            found["validator-engine"] = self.install.validator_engine_exe
        if self.test_engine is not None:
            found["validator-engine-for-tests"] = self.test_engine
        return found


# Its own small world.


def enter_namespaces():
    """Starts again with user, network, mount and process namespaces of its own. Whatever runs in
    them ends with them, also if the driver is killed."""
    said = os.environ.pop(PARENT, None)
    if said is None:
        os.environ[PARENT] = str(announce_parent())
        flags = ("--user", "--map-root-user", "--net", "--mount", "--pid", "--fork")
        command = ["unshare", *flags, "--kill-child", "--mount-proc", sys.executable, *sys.argv]
        os.execvp(command[0], command)
    # Nothing is mounted and no link is made before this.
    prove_own_world(read_parent(said), namespaces(), os.getpid())
    end_by_signals_again()
    # tosctl keeps its files only where root or the user owns every directory above. Seen from
    # here the real root directory belongs to nobody, so there has to be another one.
    cwd = os.getcwd()
    sh("mount", "-t", "tmpfs", "tmpfs", "/run")
    root = Path("/run/root")
    root.mkdir()
    sh("mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", root)
    for entry in Path("/").iterdir():
        copy = root / entry.name
        if entry.is_symlink():
            copy.symlink_to(entry.readlink())
        elif entry.is_dir():
            copy.mkdir()
            if entry.name != "run":
                sh("mount", "--rbind", entry, copy)
    sh("mount", "-t", "tmpfs", "tmpfs", root / "run")
    (root / "private").mkdir(0o700)
    os.environ[PARENT_ENV] = "/private"
    os.chroot(root)
    os.chdir(cwd)


def contains(path: Path, text: bytes) -> bool:
    return text in path.read_bytes()


def main(make: type[IsolationRehearsal] = IsolationRehearsal, description: str | None = __doc__):
    """`make` is what knows the rows. The suite `rollout` has a driver of its own."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--run", choices=tuple(SWITCHES), required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--tosctl", type=Path, required=True)
    parser.add_argument("--stake-order-tool", type=Path, required=True)
    parser.add_argument(
        "--test-engine",
        type=Path,
        help="the validator engine built with TOS_INTERNAL_SOURCE_FAULT_INJECTION, for v4 of run a, "
        "with TOS_ARCHIVE_LOAD_CLIENT, for the nodes that make the load of runs c, d and e, "
        "with TOS_INTERNAL_ANSWER_FAULT_INJECTION, for the validators of run e, and with "
        "TOS_SHORT_WAITS, for all nodes of a group",
    )
    parser.add_argument(
        "--old-build",
        type=Path,
        help="the build of the release that the suite `rollout` begins with",
    )
    parser.add_argument("--out", type=Path, required=True, help="a new directory")
    parser.add_argument("--red-controls", action="store_true", help="run the red controls too")
    args = parser.parse_args()
    build = args.build.resolve()
    engine = build / "validator-engine/validator-engine"
    test_engine = args.test_engine and args.test_engine.resolve()
    if bool(wanted := SWITCHES[args.run]) != (test_engine is not None):
        parser.error(
            "a run needs --test-engine, but the whole b and the usual one must not have it"
        )
    old_build = args.old_build and args.old_build.resolve()
    rollout = args.run in GROUPS and GROUPS[args.run].kind == "r"
    if rollout != (old_build is not None) or rollout != (make is not IsolationRehearsal):
        parser.error("isolation_rollout.py runs the suite rollout, with --old-build, and only that")
    enter_namespaces()

    if test_engine is not None and not all(contains(test_engine, s.encode()) for s in wanted):
        parser.error("the test engine was built without a switch for this run")
    if any(contains(engine, s.encode()) for s in (SOURCES, LOAD, ANSWERS, WAITS)):
        parser.error("the ordinary engine contains a switch for tests")
    out = args.out.resolve()
    campaign = None
    if args.run in GROUPS and GROUPS[args.run].kind in ("c", "d"):
        try:
            campaign = campaign_of(args.run, out, driver_of(suite_of(args.run)))
        except NoCampaign as error:
            parser.error(str(error))
    out.parent.mkdir(parents=True, exist_ok=True)
    # Runs a and b and the groups of one suite may go on beside each other. What measures under load
    # wants to be alone with its suite.
    beside = args.run in ("a", "b", *GROUPS, *ALONE)
    suite = suite_of(args.run) or "ab"
    suites = {name: (out.parent / f"isolation-suite-{name}.lock").open("w") for name in SUITES}
    turn = (out.parent / "isolation-start.lock").open("w")
    lock = (out.parent / "isolation-rehearsal.lock").open("w")
    own = (out.parent / f"isolation-rehearsal-{args.run}.lock").open("w")
    try:
        fcntl.flock(lock, (fcntl.LOCK_SH if beside else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        fcntl.flock(own, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # One after the other, or two that start together would be in each other's way here.
        fcntl.flock(turn, fcntl.LOCK_EX)
        fcntl.flock(suites[suite], fcntl.LOCK_SH | fcntl.LOCK_NB)
        for other in suites.keys() - {suite}:
            fcntl.flock(suites[other], fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(suites[other], fcntl.LOCK_UN)
        turn.close()
    except BlockingIOError:
        parser.error("another run is going on")
    if free_space(out.parent) < FREE_TO_START[args.run]:
        parser.error(f"less than {FREE_TO_START[args.run] / GIB:.0f} GiB free")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out.mkdir()
    order_tool = args.stake_order_tool.resolve()

    async def rehearse() -> bool:
        rehearsal = make(
            args.run,
            build,
            args.tosctl.resolve(),
            order_tool,
            test_engine,
            out,
            args.red_controls,
            campaign,
        )
        rehearsal.old_build = old_build
        return await rehearsal.rehearse()

    sys.exit(0 if asyncio.run(rehearse()) else 1)


if __name__ == "__main__":
    main()
