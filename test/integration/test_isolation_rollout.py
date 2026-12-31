"""The rows of the rollout with a made-up network, to see that each of them can fail.

The driver is the real one: only the nodes, the chain and the commands of the operators are made up.
Needs the bindings, but no node and no right.
"""

import asyncio
import base64
import json
import math
import os
import sys
import tempfile
import unittest
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast, override
from unittest import mock

# The driver also imports from the scripts, which are found from the root of the sources.
sys.path.append(str(Path(__file__).resolve().parents[2]))
import isolation_catch_up as catch_up  # noqa: E402
import isolation_evidence as evidence  # noqa: E402
import isolation_rehearsal as rehearsal  # noqa: E402
import isolation_rollout as rollout  # noqa: E402
from isolation_evidence import Stopped  # noqa: E402
from pytosiq_core import begin_cell  # noqa: E402
from test_isolation_stages import Clock  # noqa: E402

SETTLE = evidence.SHORT.settle
# With these the driver looks at what a node keeps when it goes back.
OF_THE_DRIVER = {
    "set-state-serializer-enabled",
    "add-custom-overlay",
    "show-custom-overlays",
    "del-custom-overlay",
}


class Host:
    """A made-up node that goes in by the rule that matters here: a wait after all else was met."""

    def __init__(self, town: "Town", name: str):
        self.town: Town = town
        self.name: str = name
        self.running: bool = True
        self.isolated: bool = False
        self.off: bool = False
        self.met_since: float | None = None
        self.states: list[tuple[float, str, str, frozenset[str]]] = []
        self.lefts: list[float] = []
        self.backs: list[tuple[float, str]] = []
        self.log_complete: bool = True
        self.overlays: list[str] = []
        self.downloads: list[evidence.Download] = []
        self.quic: bool = False
        self.clients: bool = False
        self.height: tuple[float, int, int] | None = None
        directory = town.out / name
        directory.mkdir(exist_ok=True)
        self.node: Any = mock.Mock(
            process_id=1, directory=directory, log_path=directory / "log-of-now"
        )
        _ = (directory / "config.json").write_text(json.dumps({"adnl": [{"id": f"{name}="}]}))
        self.log: Any = mock.Mock(complete="cut" not in town.wrong)
        # The first block that it missed.
        self.missed: int = 0
        # What anybody sees at it, and until when it applies nothing.
        self.looks: list[tuple[float, int]] = []
        self.stands_until: float = 0

    @property
    def old(self) -> bool:
        return self.name in self.town.old

    def lacking(self) -> set[str]:
        town = self.town
        found: set[str] = set()
        if self.name not in town.with_option:
            found.add("option")
        if self.off:
            found.add("not-off")
        if town.registry_says() != "ok":
            found.add("registry")
        if self.name not in town.registered and "unasked" not in town.wrong:
            found.add("registered")
        if not town.relays_there and not {"early", "unasked"} & set(town.wrong):
            found.add("relay")
        return found

    def unmet(self) -> set[str]:
        return self.lacking() or (set() if self.isolated else {"waiting"})

    def look(self, now: float):
        """What the watchers of the driver write down."""
        top, applied = self.town.chain.best[-1], self.town.applied[self.name]
        self.looks.append((now, top))
        stands = now < self.stands_until
        if not (stands and "hidden" in self.town.wrong):
            applied.append((now, applied[-1][1] if stands and applied else top))

    def second(self, now: float):
        if not self.running or self.old:
            return
        if self.lacking():
            self.met_since = None
            if self.isolated and not ("deaf" in self.town.wrong and self.name == "v2"):
                self.isolated = False
                self.backs.append((now, "off"))
        else:
            self.met_since = self.met_since or now
            wait = SETTLE + {"hasty": -30, "late": 30}.get(self.town.manner(self.name), 0)
            if not self.isolated and now - self.met_since >= wait:
                self.isolated = True
                self.lefts.append(now)
        state, transport = ("isolated", "limited") if self.isolated else ("public", "open")
        self.states.append((now, state, transport, frozenset(self.unmet())))

    def read_logs(self):
        """They are all there."""

    def catch_up(self):
        """What the log says of the blocks that it missed, and what the engine for tests writes."""
        town, lines = self.town, list[str]()
        seconds = datetime.fromtimestamp(town.clock.now, UTC).strftime("%Y-%m-%d %H:%M:%S")
        servers = [n for n in town.hosts if n != self.name and town.hosts[n].running]
        servers = [n for n in servers if town.reached.get(self.name, servers).count(n)]
        # Those of the other release first.
        servers.sort(key=lambda n: (n in town.old) == self.old)
        member = "p" if self.old == ("p" in town.old) else "x"
        member = member if "own-kind" in town.wrong else servers[0]
        applied: list[str] = []

        def tell(actor: str, text: str):
            level = 2 if "silent" in town.wrong else 4
            lines.append(f"[ {level}][t 1][{seconds}.{len(lines):09}][a.cpp:1][!{actor}]\t{text}")

        for seqno in range(self.missed, town.chain.best[-1] + 1):
            if "nobody-asks" in town.wrong:
                break
            mc, root = f"w=-1 s=9223372036854775808 seq={seqno}", bytes([seqno % 256]) * 32
            before, short = f"[ w=-1 s=9223372036854775808 seq={seqno - 1} ]", root.hex().upper()
            whole = f"(-1,8000000000000000,{seqno}):{short}:{short}"
            if "refused" in town.wrong:
                tell("d", f"failed to download next blocks after {before} from {member}=: [Error]")
                continue
            apply, base = f"apply(-1,8000000000000000,{seqno})", base64.b64encode(root).decode()
            tell(apply, "already received" if "handed" in town.wrong else "storing block data")
            tell(apply, f"successfully finishing apply block query for {whole} in 0.1 s")
            tell("d", f"Downloaded block [ {mc} {base} {base} ]")
            tell("d", f"downloaded next blocks after {before} from {member}= up to [ {mc} ]")
            applied.append(whole)
        tell("x", "something else")
        _ = self.node.log_path.write_text("\n".join(lines))
        if not self.old and "unwritten" not in town.wrong:
            other = "other-bytes" in town.wrong
            self.downloads = [
                evidence.Download(f"x:{'00' * 32}:y" if other else one, "public", 1, 2)
                for one in applied
            ]

    def state(self) -> str | None:
        return self.states[-1][1] if self.running and self.states else None

    def left_for_isolation(self, since: float) -> float | None:
        return next((at for at in self.lefts if at >= since), None)

    def limited(self, since: float) -> float | None:
        return self.left_for_isolation(since)

    def returned(self, since: float) -> tuple[float, str] | None:
        return next((back for back in self.backs if back[0] >= since), None)


class MadeUpChain:
    """Grows by one block a second for each validator that makes blocks."""

    def __init__(self, town: "Town"):
        self.town: Town = town
        self.blocks: list[tuple[float, str]] = []

    @property
    def best(self) -> dict[int, int]:
        return {-1: len(self.blocks), 0: len(self.blocks)}

    @property
    def asked(self) -> list[float]:
        return [self.town.clock.now]

    def interval(self, start: float, end: float) -> float | None:
        marks = [start, *(at for at, _ in self.blocks if start < at < end), end]
        return max(b - a for a, b in zip(marks, marks[1:], strict=False))


class Operator:
    """The wallet of an operator. Only its number is asked for."""

    def __init__(self, numbers: list[int], seat: int):
        self.numbers: list[int] = numbers
        self.seat: int = seat

    async def state(self) -> Any:
        return mock.Mock(seqno=self.numbers[self.seat])

    @property
    def current(self) -> Awaitable[Any]:
        return self.state()


class Town(rollout.Rollout):
    """The rollout with nodes, a chain and commands that are made up. `wrong` is what is wrong."""

    wrong: tuple[str, ...] = ()
    clock: Clock = Clock()
    hosts: dict[str, Host] = {}
    registered: set[str] = set()
    relays_there: set[str] = set()
    # Parameter 46, and since when.
    value: bytes | None = None
    voted_at: float | None = None
    # By hash: the value, the wins, who voted in this round, and the set in which it last won.
    offers: dict[str, dict[str, Any]] = {}
    genesis: float = 0
    made_up: MadeUpChain = cast(Any, None)
    # With which stop the third validator is in trouble, and for how long.
    trouble: tuple[str, float] = "", 0
    # Of a node that is cut off: whom it reaches.
    reached: dict[str, list[str]] = {}
    # Each such time: who, and whom it reached.
    cuts: list[tuple[str, list[str]]] = []
    owed: float = 0
    # How often each voter looked at a proposal.
    offers_checked: dict[str, int] = {}
    # The commands of the operators, by their names and options.
    used: set[str] = set()

    def make(self, name: str, out: Path, wrong: tuple[str, ...]) -> "Town":
        self.name, self.out, self.private, self.wrong = name, out, out, wrong
        group = evidence.GROUPS[name]
        self.group, self.kind, self.waits = group, group.kind, group.waits
        self.elections, self.with_red = group.elections, True
        self.seats = self.genesis_seats = [f"v{i}" for i in range(1, 7)]
        self.relays, self.public = ["r1", "r2"], ["p2", "p"]
        names = (*self.seats, *self.relays, *self.public)
        self.clock, self.used = Clock(), set()
        self.genesis = self.clock.now
        self.old, self.with_option, self.may_end = set(), set(), set()
        self.verbosity, self.first_on, self.made = {}, 0, True
        self.wallet_locks = [asyncio.Lock() for _ in self.seats]
        self.rows_by_name, self.so_far, self.watchers = {}, [], []
        self.stopped = asyncio.get_running_loop().create_future()
        self.space = rehearsal.Namespaces(["d1", *names])
        self.dhts, self.reached, self.cuts = cast(Any, {"d1": None}), {}, []
        self.applied, self.away = defaultdict(list), defaultdict(list)
        # A short one is over before the node that is changed is in step again.
        self.trouble = {
            "lagging": ("v2", 1000),
            "passing": ("v2", 5),
            "hidden": ("v1", 20),
            "lagging-back": ("v1", 5),
            "lagging-then": ("v4", 5),
            "lagging-late": ("v6", 5),
            "lagging-at-last": ("v6", 5),
            "lagging-in": ("v4", 5),
        }.get(next(iter(wrong), ""), ("", 0))
        self.test_engine = Path("new")
        self._before = cast(
            Any, mock.Mock(validator_engine_exe=Path("old"), dht_server_exe=Path("old-dht"))
        )
        self.install = cast(Any, mock.Mock(validator_engine_exe=Path("new")))
        self.operators = cast(Any, [Operator([0] * 6, seat) for seat in range(6)])
        self.registered, self.relays_there, self.offers = set(), set(), {}
        self.offers_checked = {}
        self.value = self.voted_at = None
        self.hosts = {n: Host(self, n) for n in names}
        self.machines = cast(Any, self.hosts)
        self.made_up = MadeUpChain(self)
        self.chain = cast(Any, self.made_up)
        self.choose_programs()
        return self

    # The rules of this world.

    def manner(self, name: str) -> str:
        return next((f for f in ("hasty", "late") if f in self.wrong and name == "v3"), "")

    def registry_says(self) -> str:
        return "unset" if self.value is None else "stale" if "unread" in self.wrong else "ok"

    def set_number(self, when: float | None = None) -> int:
        """Which set of validators is active."""
        past = (when or self.clock.now) - self.genesis - self.elections.first
        return 0 if past < 0 else 1 + int(past // self.elections.later)

    def second(self):
        now = self.clock.now
        up = [n for n in self.seats if self.hosts[n].running]
        new = [n for n in up if n not in self.old]
        apart = "apart" in self.wrong and 1 < len(new) < len(self.seats)
        voted = self.voted_at is not None
        halted = "halt" in self.wrong and self.voted_at is not None and now < self.voted_at + 20
        if len(up) >= 5 and not apart and not halted:
            for name in up:
                if voted and "idle" in self.wrong and name == "v3":
                    continue
                if not (voted and name in self.old) or "careless" in self.wrong:
                    self.made_up.blocks.append((now, name))
        for name, host in self.hosts.items():
            if host.running:
                host.height = (now, self.chain.best[-1], 0)
                host.look(now)
            if name in self.seats:
                host.second(now)

    async def go(self, seconds: float):
        self.owed += seconds
        while self.owed >= 1:
            self.owed -= 1
            self.clock.now += 1
            self.second()
        await self.clock.real_sleep(0)

    # What the driver does with real nodes.

    @override
    def note(self, text: str):
        """Nobody reads it."""

    @override
    async def halt(self, *names: str) -> float:
        for name in names:
            host = self.hosts[name]
            host.running = host.isolated = False
            host.missed = self.chain.best[-1] + 1
            host.met_since = None
        who, how_long = self.trouble
        when = "lagging-in" not in self.wrong or bool(self.with_option)
        if [*names] == [who] and when:
            self.hosts["v3"].stands_until = self.clock.now + how_long
        await self.go(1)
        return self.clock.now

    @override
    async def start(self, *names: str) -> float:
        begun = self.clock.now
        await self.go(3)
        for name in names:
            self.hosts[name].running = True
            self.hosts[name].catch_up()
        return begun

    @override
    async def in_step_again(self, row: evidence.Row, name: str, since: float, limit: float):
        await self.go(5)
        if "stuck" in self.wrong and name == "v2" and name not in self.old:
            raise Stopped(f"not in time: until {name} is in step")

    @override
    async def own_block(
        self, name: str, since: float, timeout: float = 60, only: int | None = None
    ) -> float | None:
        end = self.clock.now + timeout
        while True:
            made = next((at for at, n in self.made_up.blocks if n == name and at >= since), None)
            if made is not None or self.clock.now >= end:
                break
            await self.go(1)
        if "late-word" in self.wrong and name == "v2" and self.away[name][-1][1] == math.inf:
            # It stands after its block, and is level again before anybody has found the block.
            self.hosts[name].stands_until = self.clock.now + 8
            await self.go(20)
        return made

    @override
    def block_after(
        self, name: str, made: float | None, since: float, limit: float
    ) -> float | None:
        return evidence.how_long(since, limit, made, self.clock.now)

    @override
    def no_block(self, name: str, made: float | None) -> bool | None:
        return made is None

    @override
    async def until_staked(self):
        await self.go(1)

    @override
    async def until_sent(self, seat: int, number: int):
        await self.go(1)

    @override
    async def active_set(self) -> dict[str, int]:
        first, later, number = self.elections.first, self.elections.later, self.set_number()
        ends = self.genesis + first + number * later
        return {"since": int(ends - (later if number else first)), "until": int(ends)}

    @override
    async def send_round(
        self, large: bool, timeout: float = 60, seen: list[float | None] | None = None
    ) -> list[float | None]:
        await self.go(5)
        inside = [self.hosts[n].isolated for n in self.seats]
        lost = "mute" in self.wrong and all(inside) or "lost" in self.wrong and not any(inside)
        took: list[float | None] = [float("inf") if lost else 5.0] * 6
        if seen is not None:
            seen += took
        return took

    @override
    async def relayed_to_all(self, names: Any = None) -> dict[str, float]:
        return dict.fromkeys(self.seats, self.clock.now)

    @override
    def downloads_of(self, name: str) -> list[evidence.Download]:
        return self.hosts[name].downloads

    def cut_from_others(self, name: str, allowed: Iterable[str]):
        self.reached[name] = [self.space.names[int(ip.split(".")[-1]) - 1] for ip in allowed]
        self.cuts.append((name, self.reached[name]))

    def reaches_all_again(self, name: str):
        del self.reached[name]

    @override
    def has_ended(self, name: str) -> bool:
        return not self.hosts[name].running

    @override
    def relay_id(self, name: str) -> str:
        return {"r1": "a1", "r2": "b2"}.get(name, "c3") * 32

    @override
    def relay_address(self, name: str) -> str:
        return "10.0.0.1:2000"

    @override
    def address(self, seat: int) -> str:
        return f"10.0.1.{seat}:2000"

    @override
    def has_clients(self, name: str) -> bool:
        return self.hosts[name].clients

    @override
    def quic_kept(self, name: str) -> bool:
        return self.hosts[name].quic

    @override
    def refuses(self, engine: Path, option: str) -> bool:
        return engine == Path("old") and "tolerant" not in self.wrong

    # The commands of the operators.

    @override
    async def console(self, name: str, command: str, before: bool = False) -> tuple[bool, str]:
        await self.go(0)
        host = self.hosts[name]
        what, *more = command.split()
        if not before:
            self.used.add(what)
        if not host.running:
            return False, "no connection"
        if what in ("show-registry", "isolation-status", "set-isolation") and host.old:
            return False, "unknown query"
        if what == "add-fast-sync-overlay-client":
            host.clients = before
            return host.old, ""
        if what == "set-state-serializer-enabled" and not host.old:
            host.clients = "hoards" in self.wrong
        if what == "add-custom-overlay":
            host.overlays.append(json.loads(Path(more[0]).read_text())["name"])
            host.quic = not host.old or "keeps-quic" in self.wrong
            if host.old:
                if "refuses-overlay" in self.wrong:
                    host.overlays.pop()
                return False, "conn ready\nFailed add-custom-overlay query: [Error : -1 : ]"
        if what == "del-custom-overlay":
            if more[0] not in host.overlays:
                return False, "no overlay in config"
            host.overlays.remove(more[0])
        if what == "show-custom-overlays":
            return True, "" if "forgets" in self.wrong else "\n".join(host.overlays)
        if what == "create-proposal-vote":
            # For a moment after a change the node still signs for the set before.
            knows = self.set_number(self.clock.now - rollout.SETTLED + 5)
            _ = Path(more[1]).write_text(f"{name} {more[0]} {knows}")
        if what == "set-isolation":
            host.off = more[0] == "off"
        if what == "isolation-status":
            unsaid = {"relay"} if "wordless" in self.wrong else set[str]()
            unmet = "".join(f"unmet={one}: see x=y\n" for one in sorted(host.unmet() - unsaid))
            return True, f"state={'isolated' if host.isolated else 'public'}\ntransport=x\n{unmet}"
        if what == "show-registry":
            return True, self.registry_of(name)
        return True, ""

    def registry_of(self, name: str) -> str:
        says = "unset" if "apart-46" in self.wrong and name == "r2" else self.registry_says()
        head = f"status={says} block=7 dial_only=no\ncontract=none balance=0\n"
        if self.value is None:
            return head
        there = name in self.registered
        relays = "".join(
            f"relay={self.relay_id(relay).upper()} address=1.1.1.1:2 usable=yes\n"
            for relay in sorted(self.relays_there)
        )
        reason = "none" if there else "no_row"
        missing = "" if there else "not_registered=AB\n"
        return f"{head}{missing}{relays}registered=x configured=y reason={reason}\n"

    @override
    async def the_contract(self, salt: int = 0) -> tuple[Path, Path, str]:
        init, value = self.out / f"{salt}.init.boc", self.out / f"{salt}.param46.boc"
        _ = init.write_bytes(b"init")
        _ = value.write_bytes(begin_cell().store_uint(salt, 8).end_cell().to_boc())
        return init, value, f"-1:{salt:064x}"

    @override
    async def deploy_registry(self, row: evidence.Row):
        await self.go(5)

    @override
    async def command(self, *args: Any, fails: str | None = None, answer: str = "") -> str:
        await self.go(1)
        words = [str(a) for a in args]
        name = " ".join(words[: 3 if words[0] == "vote" else 2])
        self.used |= {f"tosctl {name}", *(word for word in words if word.startswith("--"))}
        if words[:3] == ["vote", "offer", "create"]:
            output = self.new_offer(words)
        elif words[:3] == ["vote", "offer", "diff"]:
            offer = self.offers.get(words[4])
            output = "Proposal not found."
            if offer:
                output = f"  \x1b[1mVoters:\x1b[0m   {len(offer['voters'])}\n"
                output += f"  \x1b[1mWins / Losses:\x1b[0m   W={offer['wins']} / L=0"
        elif words[:2] == ["wallet", "send"]:
            self.hand_in(base64.b64decode(words[words.index("--body-boc") + 1]).decode())
            output = "OK Transfer sent"
        else:
            raise AssertionError(words)
        refused = output.startswith("error")
        assert refused == (fails is not None) and (fails or "") in output, output
        return output

    @override
    async def offer_check(
        self, name: str, digest: str, network: int = rollout.GLOBAL_ID
    ) -> tuple[bool, str]:
        await self.go(1)
        self.used |= {"tosctl vote offer check", "--hash", "--global-id"}
        self.offers_checked[name] = self.offers_checked.get(name, 0) + 1
        if "speechless" in self.wrong and name == "v4":
            return False, "error: cannot connect"
        offer, names = self.offers.get(digest), ["block", "proposal", "address", "global_id"]
        absent = offer is None or "slow" in self.wrong and self.offers_checked[name] % 3
        failed = {"proposal", "address"} if absent else set[str]()
        if offer and offer["value"] != (self.out / "0.param46.boc").read_bytes():
            failed |= set() if "gullible" in self.wrong else {"address"}
        if network != rollout.GLOBAL_ID and "any-network" not in self.wrong:
            failed.add("global_id")
        if "poor" in self.wrong and name == "v2" or "off-reason" in self.wrong:
            failed.add("block")
        checks = [{"name": one, "ok": one not in failed, "detail": ""} for one in names]
        output = json.dumps({"ok": not failed, "checks": checks}, indent=2)
        if failed:
            output += f"\nerror: do not vote: failed checks: {', '.join(sorted(failed))}"
        return not failed and not ("mute-exit" in self.wrong and name == "v4"), output

    def new_offer(self, words: list[str]) -> str:
        if "--assume-all-validators-upgraded" not in words and "willing" not in self.wrong:
            return (
                "error: ConfigParam 46 can be installed only after every validator supports its "
                "schema; pass --assume-all-validators-upgraded"
            )
        path = Path(words[words.index("--value-boc-file") + 1])
        salt = int(path.name.split(".")[0])
        digest = f"{salt + 10:064x}"
        if "--wallet" in words:
            kept = f"{99:064x}" if "swapped" in self.wrong and salt == 0 else digest
            value = path.read_bytes()
            self.offers[kept] = {"value": value, "wins": 0, "voters": set[str](), "won_in": -1}
        return "warning: read it\n" + json.dumps({"proposal_hash": digest})

    def hand_in(self, vote: str):
        name, digest, knew = vote.split()
        if int(knew) != self.set_number():
            return
        digest = digest.removeprefix("0x")
        offer = self.offers.get(digest)
        if "misled" in self.wrong:
            for other in self.offers.values():
                other["voters"].add(name)
        if offer is None or offer["won_in"] == self.set_number() or "unheard" in self.wrong:
            return
        offer["voters"].add(name)
        if len(offer["voters"]) < rollout.VOTERS:
            return
        offer["wins"] += 1
        offer["won_in"], offer["voters"] = self.set_number(), set()
        early = "one-round" in self.wrong
        if offer["wins"] >= (1 if early else self.wins):
            self.value, self.voted_at = offer["value"], self.clock.now
            if not early:
                del self.offers[digest]

    @override
    async def owner_registers(self, seat: int, operator: Any, address: str = "none"):
        await self.go(3)

    @override
    async def set_address(self, seat: int, address: Any, *args: Any, fails: Any = None) -> str:
        await self.go(5)
        if "forgotten" not in self.wrong or seat != 3:
            self.registered.add(self.seats[seat])
        return "Done"

    @override
    async def propose(self, relay: str, address: str | None) -> Path:
        await self.go(1)
        return Path(relay)

    @override
    async def sign(self, change: Path, seat: int) -> Path:
        return Path(str(seat))

    @override
    async def submit(self, change: Path, signatures: Any, fails: str | None = None) -> str:
        await self.go(3)
        assert (len(signatures) < 5) == (fails is not None)
        return f"error: {fails}" if fails else "Done"

    @override
    async def submit_signed(self, name: str, address: Any, change: Path, signatures: Any):
        assert "Done" in await self.submit(change, signatures)
        self.relays_there.add(name)

    async def parameter(self, _client: object, index: int) -> Any:
        assert index == 46
        await self.go(0)
        return None if self.value is None else rollout.Cell.one_from_boc(self.value)


class Absences(catch_up.CatchUp, Town):
    """The measurement in the made-up network. A node runs what it was started with."""

    # This one runs another program than the driver gave it, from the second look on.
    stranger: str = ""
    times_seen: int = 0

    @override
    def releases(self) -> dict[str, str]:
        self.space.copies = {Path(name): (Path("copy") / name, "") for name in ("old", "new")}
        self.times_seen += 1
        return super().releases()

    @override
    def program_of(self, name: str) -> Path | None:
        if name == self.stranger and self.times_seen > 1:
            return Path("copy/new")
        return Path("copy") / self.space.engines[name] if self.hosts[name].running else None


class Rows(unittest.IsolatedAsyncioTestCase):
    out: Path = Path()
    lines: list[str] = []
    used: set[str] = set()
    cuts: list[tuple[str, list[str]]] = []
    gave: str = ""

    @override
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)

    def town(self, name: str, *wrong: str) -> Town:
        return Town.__new__(Town).make(name, self.out, wrong)

    async def verdicts(self, name: str, *wrong: str) -> dict[str, str]:
        """The rows of a group, up to one that ends the run, as the report has them."""
        town = self.town(name, *wrong)

        async def eventually(
            label: str, check: Callable[[], Awaitable[Any]], timeout: int = 60
        ) -> Any:
            end = town.clock.now + timeout
            while (found := await check()) is None:
                if town.clock.now >= end:
                    raise AssertionError(f"timed out waiting for {label}")
                await town.go(1)
            return found

        plan = town.plan()
        for _, rows in plan:
            town.rows_by_name |= {n: evidence.Row(n, title) for n, title in rows.items()}
        self.gave = ""
        with (
            mock.patch.object(rehearsal.time, "time", town.clock.time),
            mock.patch.object(rehearsal.asyncio, "sleep", town.go),
            mock.patch.object(rollout, "eventually", eventually),
            mock.patch.object(rollout, "read_parameter", town.parameter),
            mock.patch.object(rollout, "block_all_but", town.cut_from_others),
            mock.patch.object(rollout, "unblock", town.reaches_all_again),
            mock.patch.object(Town, "client", None),
        ):
            for stage, rows in plan:
                town.so_far.clear()
                try:
                    await stage()
                except (Stopped, AssertionError) as error:
                    self.gave = str(error)
                    for broken in town.so_far:
                        broken()
                    break
                for n in rows:
                    town.rows_by_name[n].finished = True
        evidence.look_up(town.rows_by_name)
        self.used, self.cuts = town.used, town.cuts
        self.assertEqual(town.reached, {})
        every = town.rows_by_name.values()
        self.lines = [line for row in every for line in evidence.describe(row)]
        return {row.name: row.verdict(with_red=True) for row in every}

    def failed(self) -> str:
        return "\n".join([*(line for line in self.lines if " ok: " not in line), self.gave])

    async def test_all_goes_well(self):
        document = (Path(__file__).resolve().parents[2] / "doc/validator-registry.md").read_text()
        document = document.split("\n## Rollout\n")[1].split("\n## ")[0]
        for name in evidence.SUITES["rollout"]:
            with self.subTest(group=name):
                shown = await self.verdicts(name)
                self.assertEqual(set(shown.values()), {"PASS"}, self.failed())
                self.assertEqual(sorted(shown), sorted(evidence.GROUPS[name].rows))
                # An operator who follows the document does the same. What is not in it is there to
                # look at the files of the node, and to answer a question of the tool.
                missing = {one for one in self.used if one not in document}
                self.assertLessEqual(missing, {*OF_THE_DRIVER, "--yes"})
                self.assertGreater(len(self.used - missing), 9)
                # The first one that is upgraded cannot get a block from another new node.
                rest = ["d1", "p2", "r1", "r2", "v2", "v3", "v4", "v5", "v6"]
                self.assertEqual(self.cuts, [("v1", rest)] if name == "r-rollout" else [])

    async def test_what_is_wrong_is_found(self):
        """Each fault, the first row that has to see it, and what that one says."""
        cases = {
            # The releases do not work together.
            "apart": ("R1", "longest time without a new block"),
            "lost": ("R1", "with three old and three new validators"),
            "nobody-asks": ("R1", "v1, which is new, got from old nodes and applied: 0 of the"),
            "refused": ("R1", "v6, which is old, got from new nodes and applied: 0 of the"),
            "handed": ("R1", "v6, which is old, got from new nodes and applied: 0 of the"),
            "own-kind": ("R1", "v1, which is new, got from old nodes and applied: 0 of the"),
            "other-bytes": ("R1", "v1, which is new, got from old nodes and applied: 0 of the"),
            "lagging": ("R1", "fell behind while others were changed, first half: {'v3':"),
            "passing": ("R1", "fell behind while others were changed, first half: {'v3':"),
            "late-word": ("R1", "fell behind while others were changed, first half: {'v2':"),
            "lagging-then": ("R1", "fell behind while others were changed, second half: {'v3':"),
            "lagging-back": ("R2", "fell behind while others were changed, back and forth: {'v3':"),
            "stuck": ("R1", "until v2 is in step"),
            "tolerant": ("R2", "is refused by the old and by the new release"),
            "forgets": ("R2", "reads the custom overlay"),
            "hoards": ("R2", "after the new release wrote it: there"),
            "refuses-overlay": ("R2", "the old release has added the custom overlay: False"),
            "keeps-quic": ("R2", "after the old release wrote the file: there"),
            # The vote.
            "lagging-late": ("R3", "fell behind while others were changed, the last one: {'v3':"),
            "willing": ("R3", "proposal_hash"),
            "swapped": ("R4", "'v1': \"no vote, failed: ['proposal', 'address']\""),
            "poor": ("R4", "'v2': \"no vote, failed: ['block']\", 'v3': 'voted'"),
            "speechless": ("R4", "'v4': 'no vote, failed: None'"),
            "mute-exit": ("R4", "'v4': 'no vote, failed: []'"),
            "unheard": ("R4", "timed out waiting for round 1 is won"),
            "misled": ("R4", "votes and rounds of the other proposal after round 1"),
            "one-round": ("R4", "parameter 46 after round 1"),
            "halt": ("R4", "also while 46 came into force"),
            "unread": ("R4", "all read the registry"),
            "apart-46": ("R4", "the relays and the public nodes read it too"),
            # The registrations and the isolation.
            "forgotten": ("R6", "all validators are registered"),
            "early": ("R7", "has the option, and `relay` is not met"),
            "wordless": ("R7", "has the option, and `relay` is not met"),
            "unasked": ("R7", "has the option, and `registered` is not met"),
            "lagging-in": ("R7", "while others were changed, one restart after the other: {'v3':"),
            "hasty": ("R7", "v3, from the last condition to leaving"),
            "late": ("R7", "v3, from the last condition to leaving"),
            "mute": ("R7", "messages on chain"),
            "deaf": ("R8", "from the command to public"),
        }
        for fault, (row, words) in cases.items():
            with self.subTest(fault=fault):
                shown = await self.verdicts("r-rollout", fault)
                self.assertEqual(shown[row], "FAIL", self.failed())
                self.assertIn(words, self.failed())

    async def test_what_nobody_knows_is_not_decided(self):
        """Without a log that tells enough nobody knows where the blocks came from."""
        for fault, words in {
            "silent": "got from old nodes and applied: its log cannot tell",
            "cut": "got from new nodes and applied: its log cannot tell",
            "unwritten": "got from old nodes and applied: its log cannot tell",
            "hidden": "first half: {'v3': 'not seen for 2",
        }.items():
            with self.subTest(fault=fault):
                self.assertEqual((await self.verdicts("r-rollout", fault))["R1"], "NOT DECIDED")
                self.assertIn(words, self.failed())

    async def test_the_check_before_a_vote(self):
        """A check that lets a bad proposal through is found, and one that comes too early waits."""
        for fault, words in {
            "gullible": "round 1, a proposal with another address: voted for",
            "any-network": "round 1, another --global-id: voted for",
            "off-reason": "another address: refused for ['block', 'address']",
        }.items():
            with self.subTest(fault=fault):
                self.assertNotEqual((await self.verdicts("r-rollout", fault))["R4"], "PASS")
                self.assertIn(words, self.failed())
        reports = self.out / "offer-checks.jsonl"
        reports.unlink()
        self.assertEqual((await self.verdicts("r-rollout", "swapped"))["R4"], "FAIL")
        # Two controls, and five voters that ask for a while each.
        self.assertLess(len(reports.read_text().splitlines()), 7 * (rollout.REPEATS + 2))
        reports.unlink()
        self.assertEqual((await self.verdicts("r-rollout", "slow"))["R4"], "PASS", self.failed())
        kept = [json.loads(x) for x in reports.read_text().splitlines()]
        # Two rounds with five voters, and what was refused.
        voted = [one["voter"] for one in kept if one["may_vote"]]
        self.assertEqual(sorted(voted), sorted(["v1", "v2", "v3", "v4", "v5"] * 2))
        self.assertGreater(len(kept), 20)
        self.assertEqual(
            {one["network"] for one in kept}, {rollout.GLOBAL_ID, rollout.GLOBAL_ID - 1}
        )

    async def test_a_voter_asks_only_its_own_node(self):
        town = self.town("r-rollout")
        town.config, town.plain_tosctl = self.out / "all.json", Path("/bin/tosctl")
        nodes = {f"node-{i}": {"server_address": f"10.0.0.{i}:1"} for i in range(1, 7)}
        _ = town.config.write_text(json.dumps({"nodes": nodes, "chain_rpc": {}, "other": 1}))
        with mock.patch.object(Town, "beside", lambda *a: Path(f"{a[2]}-{a[1]}")):
            tosctl, config = town.voters_tosctl("v3")
            self.assertEqual(town.voters_tosctl("v3"), (tosctl, config))
        self.assertEqual(tosctl, Path("/bin/tosctl-v3"))
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        document = json.loads(config.read_text())
        self.assertEqual(document["nodes"], {"node-3": nodes["node-3"]})
        url = f"http://127.0.0.1:{rehearsal.RPC_PORT}/jsonRPC"
        self.assertEqual(document["chain_rpc"]["urls"], [url])

    async def test_the_one_that_was_forgotten(self):
        cases = {
            "careless": "masterchain blocks of v6, which is not",
            "halt": "for all others",
            "lagging-at-last": "while others were changed, all that are upgraded: {'v3':",
            "idle": "masterchain blocks of v3, which is upgraded",
        }
        for fault, words in cases.items():
            with self.subTest(fault=fault):
                self.assertEqual(await self.verdicts("r-left-behind", fault), {"R5": "FAIL"})
                self.assertIn(words, self.failed())

    def test_the_time_without_the_absences(self):
        for away, left in (
            ([], [(10, 50)]),
            ([(20, 30)], [(10, 20), (30, 50)]),
            ([(40, math.inf), (5, 12)], [(12, 40)]),
            ([(20, 30), (25, 27)], [(10, 20), (30, 50)]),
            ([(1, 10), (50, 60)], [(10, 50)]),
            ([(60, 70)], [(10, 50)]),
            ([(5, math.inf)], []),
        ):
            with self.subTest(away=away):
                self.assertEqual(rollout.without(10, 50, away), left)

    def test_one_bad_look_is_enough(self):
        tops = [(at, 2 * at) for at in range(100, 0, -1)]
        good = [(at, 2 * at - 1) for at in range(1, 101)]
        stood = [(at, 80 if 40 <= at < 60 else height) for at, height in good]
        spans = [(10, 90)]
        self.assertEqual(rollout.out_of_step(tops, good, spans), (1, 1))
        # It is level again long before the end.
        self.assertEqual(rollout.out_of_step(tops, stood, spans), (38, 1))
        self.assertEqual(rollout.out_of_step(tops, stood, [(10, 39), (60, 90)]), (1, 1))
        hidden = [look for look in good if not 40 <= look[0] < 60]
        self.assertEqual(rollout.out_of_step(tops, hidden, spans), (1, 21))
        self.assertEqual(rollout.out_of_step(tops, [], [(10, 20), (30, 90)]), (0, 60))
        self.assertEqual(rollout.out_of_step(tops, good[:50], spans), (1, 40))
        self.assertEqual(rollout.out_of_step([], good, spans), (0, 1))

    async def test_what_a_validator_applied_is_kept(self):
        town, answers = self.town("r-rollout"), [evidence.Progress(7, 9, 8), None]
        with mock.patch.object(
            rehearsal.IsolationRehearsal, "read_progress", mock.AsyncMock(side_effect=answers)
        ):
            self.assertEqual(await town.read_progress("v2"), answers[0])
            self.assertIsNone(await town.read_progress("v2"))
        self.assertEqual(town.applied["v2"], [(7, 8)])

    async def test_a_stall_counts_if_the_run_is_stopped_after_it(self):
        self.assertEqual((await self.verdicts("r-rollout", "passing", "stuck"))["R1"], "FAIL")
        self.assertIn("before the stop: validators that fell behind", self.failed())

    async def test_an_absence_ends_with_the_block_itself(self):
        """If it ended when the block is found in the chain, what is between would be hidden."""
        closes = rollout.Rollout.first_block

        async def when_found(town: Town, *args: Any) -> float | None:
            made = await closes(town, *args)
            absences = town.away[args[2]]
            if absences and absences[-1][1] == made:
                absences[-1] = (absences[-1][0], town.clock.now)
            return made

        self.assertEqual((await self.verdicts("r-rollout", "late-word"))["R1"], "FAIL")
        with mock.patch.object(Town, "first_block", when_found):
            self.assertEqual((await self.verdicts("r-rollout", "late-word"))["R1"], "PASS")

    async def test_the_driver_asks_with_the_new_library(self):
        """The library of the old release refuses the question for the height of a node. The rest of
        the network is made with the old one."""
        town = self.town("r-rollout")
        with (
            mock.patch.object(town, "space"),
            mock.patch.object(town, "note"),
            mock.patch.object(town, "log", create=True),
            mock.patch.object(town, "report", lambda cause: cause),
            mock.patch.object(rehearsal, "neighbour_table", lambda: {"table_fulls": 0}),
            mock.patch.object(town, "table_was_full", lambda: None),
            mock.patch.object(town, "ended", {}, create=True),
            mock.patch.object(town, "most_neighbours", 0, create=True),
            mock.patch.object(rehearsal, "Network", side_effect=Stopped("made")) as made,
        ):
            self.assertEqual(str(await town.rehearse()), "made")
        self.assertIs(made.call_args.args[0], town.install)
        self.assertIs(made.call_args.kwargs["genesis_install"], town.base_install)
        self.assertEqual(town.space.engines["d1"], Path("old-dht"))

    async def test_one_command_at_the_vault_at_a_time(self):
        town = self.town("r-rollout")
        town.vault_lock = asyncio.Lock()
        inside: list[int] = [0]

        async def alone(_self: object, number: int, **_: object) -> str:
            inside[0] += 1
            self.assertEqual(inside[0], 1)
            await asyncio.sleep(0)
            inside[0] -= 1
            return str(number)

        with mock.patch.object(rehearsal.IsolationRehearsal, "command", alone):
            said = await asyncio.gather(*(rollout.Rollout.command(town, n) for n in range(5)))
        self.assertEqual(said, ["0", "1", "2", "3", "4"])

    async def test_a_node_that_cannot_be_asked_ends_the_run(self):
        town = self.town("r-rollout")
        asked: list[str] = []

        async def refuse(name: str):
            asked.append(name)
            if name == "v3":
                raise ValueError("not a question for the console")

        with (
            mock.patch.object(town, "read_progress", refuse),
            self.assertRaisesRegex(ValueError, "not a question"),
        ):
            await town.first_order()
        self.assertEqual((asked, town.watchers), (["v1", "v2", "v3"], []))

    async def test_all_others_have_the_old_release_while_one_is_away(self):
        """Who runs what is in the result, before and after each absence."""

        def absences(stranger: str) -> Town:
            made = Absences.__new__(Absences)
            made.stranger = stranger
            return made.make("r-left-behind", self.out, ())

        names = "p p2 r1 r2 v1 v2 v3 v4 v5 v6"
        with mock.patch.dict(os.environ, {"ABSENCES": "30,120"}):
            with mock.patch.object(self, "town", lambda *_: absences("")):
                self.assertEqual(await self.verdicts("r-left-behind"), {"R5": "NOT DECIDED"})
            self.assertEqual(self.gave, "")
            told = [line for line in self.lines if "who runs which release" in line]
            self.assertEqual(len(told), 8)
            self.assertEqual(sum(f"old: {names} (" in line for line in told), 6)
            for name, line in (("v1", told[3]), ("v4", told[7])):
                rest = names.replace(f" {name}", "")
                self.assertIn(f"after {name}, new release", line)
                self.assertIn(f"new: {name}; old: {rest} (", line)
            for stranger in ("v5", "p"):
                with mock.patch.object(self, "town", lambda *_, s=stranger: absences(s)):
                    self.assertEqual(await self.verdicts("r-left-behind"), {"R5": "FAIL"})
                self.assertIn("not every other node runs the old release", self.gave)

    async def test_the_program_of_a_node_is_read_from_its_process(self):
        town = Absences.__new__(Absences).make("r-left-behind", self.out, ())
        process = await asyncio.create_subprocess_exec("sleep", "60")
        try:
            cast(Any, town.machines["v1"].node).process_id = process.pid
            # /proc/<pid>/cmdline is empty in the window between fork and exec, so a read
            # that races the spawn sees Path(""); wait for the exec to land before asserting.
            for _ in range(200):
                if catch_up.CatchUp.program_of(cast(Any, town), "v1") == Path("sleep"):
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(catch_up.CatchUp.program_of(cast(Any, town), "v1"), Path("sleep"))
        finally:
            process.kill()
            _ = await process.wait()
        self.assertIsNone(catch_up.CatchUp.program_of(cast(Any, town), "v1"))

    async def test_each_release_is_started_with_what_it_knows(self):
        town = self.town("r-rollout")
        given = rehearsal.StartOptions(args=["--validator-isolation", "--registry-allow-private"])
        self.assertEqual(town.old, {*town.seats, *town.relays, "p2"})
        rpc = ["--json-rpc-address", f"127.0.0.1:{rehearsal.RPC_PORT}"]
        with mock.patch.object(rehearsal.IsolationRehearsal, "options", lambda *_: given):
            self.assertEqual(list(town.options("v1").args), rpc)
            self.assertNotIn(rollout.ANSWERS, town.options("v1").env)
            town.run_with(False, "v1")
            self.assertEqual(town.space.engines["v1"], Path("new"))
            self.assertEqual(list(town.options("v1").args), ["--registry-allow-private", *rpc])
            self.assertIn(rollout.ANSWERS, town.options("v1").env)
            town.with_option.add("v1")
            self.assertEqual(list(town.options("v1").args), [*given.args, *rpc])
            self.assertEqual(list(town.options("r1").args), [])
        self.assertEqual(self.town("r-left-behind").old, {"v6", "p2"})

    async def test_the_stakes(self):
        """Each seat stakes once, again if it is not there after a while, and not while it is down."""
        town = self.town("r-rollout")
        held: set[bytes] = set()
        sent: list[int] = []
        numbers = [0] * 6

        async def stake(seat: int, _election: int):
            sent.append(seat)
            numbers[seat] += 1
            # The first one of the third seat is lost.
            if seat != 2 or sent.count(2) > 1:
                held.add(bytes([seat]))

        async def participants() -> set[bytes]:
            return set(held)

        async def election() -> int | None:
            return None if 7 in town.staked else 7

        for host in town.hosts.values():
            cast(Any, host).console_lock = asyncio.Lock()
        town.pools = cast(Any, [mock.Mock(hash_part=bytes([i])) for i in range(6)])
        town.staked, town.stakes = set(), {}
        town.operators = cast(Any, [Operator(numbers, seat) for seat in range(6)])
        town.hosts["v5"].running = False
        with (
            mock.patch.object(rollout.time, "time", town.clock.time),
            mock.patch.multiple(
                town, stake=stake, participants=participants, new_election=election
            ),
        ):
            await town.stake_the_rest()
            self.assertEqual(sent, [0, 1, 2, 3, 5])
            await town.stake_the_rest()
            self.assertEqual(sent, [0, 1, 2, 3, 5])
            town.hosts["v5"].running = True
            town.clock.now += 21
            await town.stake_the_rest()
            self.assertEqual(sent, [0, 1, 2, 3, 5, 2, 4])
            self.assertEqual(town.staked, set())
            await town.stake_the_rest()
            self.assertEqual(town.staked, {7})
            await town.stake_the_rest()
            self.assertEqual(len(sent), 7)

    async def test_no_round_near_a_change_of_the_set(self):
        for left, wanted in ((200, 0), (rollout.ROUND, 0), (rollout.ROUND - 10, 1)):
            with self.subTest(left=left):
                town = self.town("r-rollout")
                ends = int(town.genesis + town.elections.first)
                begins = (await town.active_set())["since"]
                town.clock.now = ends - left

                async def eventually(_: str, check: Callable[[], Awaitable[Any]], _limit: int):
                    while (found := await check()) is None:
                        await town.go(1)
                    return found

                with (
                    mock.patch.object(rollout.time, "time", town.clock.time),
                    mock.patch.object(rehearsal.asyncio, "sleep", town.go),
                    mock.patch.object(rollout, "eventually", eventually),
                ):
                    since = await town.time_for_a_round()
                self.assertEqual(since, ends if wanted else begins)
                self.assertGreaterEqual(town.clock.now, since + rollout.SETTLED)
                self.assertLess(town.clock.now - ends, rollout.SETTLED + 3)

    async def test_a_vote_and_a_stake_do_not_take_the_same_number(self):
        town, numbers, order = self.town("r-rollout"), [4] * 6, list[str]()
        town.operators = cast(Any, [Operator(numbers, seat) for seat in range(6)])

        async def send(*_: object):
            assert town.wallet_locks[2].locked()
            order.append("sent")

        async def until_sent(seat: int, number: int):
            assert town.wallet_locks[2].locked()
            order.append(f"{seat}: {number} is taken")

        with mock.patch.multiple(town, send=send, until_sent=until_sent):
            await town.cast(2, "aa")
        self.assertEqual(order, ["sent", "2: 4 is taken"])

    async def test_no_command_of_the_registry_beside_an_election(self):
        """The wallet of an operator has one number for both, and the stake is more important."""
        town = self.town("r-rollout")
        opens = town.genesis + town.elections.first - town.elections.opens
        open_until = opens + 40

        async def election() -> int | None:
            return 7 if opens <= town.clock.now < open_until else None

        async def eventually(_: str, check: Callable[[], Awaitable[Any]], timeout: int = 60):
            end = town.clock.now + timeout
            while await check() is None:
                assert town.clock.now < end
                town.clock.now += 1

        with (
            mock.patch.object(rollout.time, "time", town.clock.time),
            mock.patch.object(rollout, "eventually", eventually),
            mock.patch.object(town, "new_election", election),
        ):
            for begins, wanted in (
                (opens - 100, opens - 100),
                (opens - 20, open_until),
                (opens + 5, open_until),
                (open_until + 5, open_until + 5),
            ):
                with self.subTest(begins=begins - opens):
                    town.clock.now = begins
                    await rollout.Rollout.until_staked(town)
                    self.assertEqual(town.clock.now, wanted)

    def test_from_when_on_it_only_waited(self):
        def look(at: float, state: str, *unmet: str) -> tuple[float, str, str, frozenset[str]]:
            return at, state, "open", frozenset(unmet)

        looks = [
            look(1, "public", "waiting"),
            look(2, "public", "relay"),
            look(3, "public", "waiting"),
            look(4, "public", "waiting"),
            look(5, "isolated"),
        ]
        self.assertEqual(rollout.met_since(looks, 0, 4.5), 3)
        self.assertEqual(rollout.met_since(looks, 4, 4.5), 4)
        self.assertEqual(rollout.met_since(looks, 0, 1.5), 1)
        self.assertIsNone(rollout.met_since(looks, 0, 2.5))
        self.assertIsNone(rollout.met_since([], 0, 9))
        # The look of the moment at which it leaves takes nothing away, but an earlier stay does.
        self.assertEqual(rollout.met_since(looks, 0, 5), 3)
        self.assertEqual(rollout.met_since([*looks, look(6, "public", "waiting")], 0, 7), 6)

    def test_the_json_after_a_warning(self):
        for text in ('{"a": [1]}', 'warning: [x] {y}\n{"a": [1]}\nmore', '\n{\n"a": [1]}'):
            with self.subTest(text=text):
                self.assertEqual(rollout.document_in(text), {"a": [1]})
        self.assertEqual(rollout.document_in("x\n[]"), [])
        with self.assertRaises(ValueError):
            rollout.document_in("No active proposals")


if __name__ == "__main__":
    unittest.main()
