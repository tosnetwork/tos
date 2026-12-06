#!/usr/bin/env python3
"""Local-chain drills: validators without a ceremony ledger take custody before genesis.

LOCAL ONLY. Each drill boots a DHT node and PQ validators of a disposable local chain
(global id 3) in a new working directory, on ports away from any other local network on
the host. Nothing here touches a shared network, /data or a service.

The zerostate is generated with a generation time `--lead` seconds in the future, and
every node starts at once, so each one takes custody of its identity well before genesis.
A validator without a signing ledger has an unknown history: it must take a masterchain
block generated at least 91 s after its custody time as its fence block. The first such
block is the zerostate, whose shard configuration has no basechain yet.

Every verdict first checks that the drill exercised what it claims. A validator's custody
began before genesis only when its fence record shows t0 + 91 s at or before the genesis
time; the zerostate then qualified by time and had to be refused (the fix) or taken (the
defect) as its fence block.

Scenarios (--scenario):

  genesis   Four genesis validators. Three run the genesis ceremony and sign from the
            start (three of four is more than two thirds, so the chain runs without the
            target). The target, node 3, starts without a signing ledger.
              fix      the target's custody began before genesis, it refused the zerostate
                       as its fence block, its fence has a basechain lineage, no basechain
                       session was fenced for an absent workchain, and it signed in
                       basechain sessions.
              control  the target's custody began before genesis, its fence is the
                       zerostate over the masterchain alone, a basechain session was fenced
                       for the absent workchain, and it signed in no basechain session.

  handover  Four genesis validators that run the ceremony, and four incoming validators
            that are not genesis validators and have no ledger. The zerostate preloads the
            incoming four as the next validator set (ConfigParam 36), active `--handover`
            seconds after genesis; the configuration contract rotates to it on chain. The
            handover is the first basechain group an incoming validator starts; no genesis
            validator may sign in a session of the incoming set (signing in an older session
            after that instant is not excluded). Progress is read from blocks finalized in
            the masterchain: before the handover the basechain must advance by
            --min-finalized from its first observed block; after it, from a minute on, only
            blocks finalized by incoming sessions count, and the masterchain must advance by
            --min-finalized over at least two minutes.
              fix      every incoming validator shows the fix as in genesis and signs in a
                       basechain session of the incoming set, and the basechain advances by
                       at least --min-finalized after the handover.
              control  every incoming validator shows the defect as in genesis, with an
                       absent-workchain refusal in an incoming session it started; the
                       masterchain advances after the handover and the basechain does not:
                       the handover stall.

--mode control expects a build that accepts the zerostate as a fence block (the fix
reverted): the red control, which shows that the drill detects the defect.

Exit status. The drill exits 0 only when the run shows what its mode expects, and the
summary (drill-summary.json) is written either way.
  0  the expectation of the mode is met.
  1  the drill could not run or read its input (a DRILL_FAILED message says why).
  3  --mode fix: the expectation is not met.
  4  --mode control: the control did not show the defect it exists to show.
The same codes apply to --analyze-only, which recomputes the verdict from the logs.

Usage:
  uv run python test/integration/signing_pre_genesis_custody_drill.py --scenario genesis \\
      --mode fix --build BUILD_DIR --working-dir NEW_DIR [--lead 180] [--observe 900]
  uv run python test/integration/signing_pre_genesis_custody_drill.py --scenario handover \\
      --mode fix --build BUILD_DIR --working-dir NEW_DIR [--handover 420] [--observe 600]
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import calendar
import hashlib
import json
import logging
import re
import sys
import time
from pathlib import Path
from typing import Any

from tostester.install import Install
from tostester.network import FullNode, Network

TARGET = 3
BASECHAIN = "(0,8000000000000000)"
MASTERCHAIN = "(-1,8000000000000000)"

FENCE = re.compile(
    r"signing ledger: unknown history fenced at \((?P<wc>-?\d+),(?P<shard>[0-9a-fA-F]+),(?P<seqno>\d+)\)"
    r"\S* \(generated (?P<generated>\d+), waiting from (?P<t0>\d+)\) over (?P<n>\d+) lineages"
    r".*counters:(?P<counters>.*)$"
)
COUNTER = re.compile(r"(\(\S+\))=(\d+)")
REFUSED = re.compile(
    r"signing ledger: block (?P<block>\S+) cannot be the fence block of validator \S+: (?P<why>.*)$"
)
ZEROSTATE_REFUSED = "masterchain block 0 is the zerostate"
ADMISSION = re.compile(
    r"signing ledger: session (?P<session>[0-9A-Fa-f]{64}) of (?P<shard>\(\S+\)) catchain (?P<cc>\d+): "
    r"(?P<verdict>admitted|fenced)(?: \((?P<reason>.*)\))?"
)
ABSENT_BASECHAIN = "workchain 0 has no entry in the unknown-history fence"
OWN = re.compile(
    r"consensus: own signature: first (?P<kind>candidate|notarize vote|finalize vote|skip vote) "
    r"signed in session (?P<session>[0-9A-Fa-f]{64}) of (?P<shard>\(\S+\)) catchain (?P<cc>\d+)"
)
STARTED = re.compile(
    r"Started validator group (?P<shard>\(\S+\))\.(?P<cc>\d+):(?P<session>[A-Za-z0-9+/_=-]{43,44})"
)
# A block a session finalized, with its full id.
FINALIZE_BLOCK = re.compile(
    r"\[!valgroup\(0,8000000000000000\)\.(?P<cc>\d+)\.StateResolver\]\s*Published event \S*FinalizeBlock\S*\{"
    r".*?block=BlockCandidate\{id=(?P<block>\(0,8000000000000000,\d+\):[0-9A-F]{64}:[0-9A-F]{64})"
)
# A block finalized in the masterchain, published by the validator group of the session
# that produced it: the height each chain has reached, and in which session.
FINALIZED_IN_MC = re.compile(
    r"\[!valgroup(?P<group>\(-?\d+,[0-9a-fA-F]+\))\.(?P<cc>\d+)\]\s*Published event \S*BlockFinalizedInMasterchain"
    r"\S*\{block=(?P<block>\((?P<wc>-?\d+),8000000000000000,(?P<seqno>\d+)\):[0-9A-F]{64}:[0-9A-F]{64})"
)
STAMP = re.compile(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.(\d+)\]")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
HISTORY_MARGIN = 91


# Each node of the handover drill: four genesis validators and four incoming ones.
COHORT = 4
# The identity a node's ledger holds custody for, logged once per start.
CUSTODY = re.compile(r"signing ledger: custody of validator (?P<id>[0-9A-Fa-f]{64}) from")


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ANSI.sub("", line) for line in path.read_text(errors="replace").splitlines()]


def stamp(line: str) -> float | None:
    match = STAMP.search(line)
    if match is None:
        return None
    base = calendar.timegm(time.strptime(match.group(1), "%Y-%m-%d %H:%M:%S"))
    return base + float("0." + match.group(2))


def custody_of(lines: list[str], genesis_time: int) -> dict[str, Any]:
    """What one validator's log shows of its custody, fence and signing."""
    fences = []
    for line in lines:
        match = FENCE.search(line)
        if match:
            fences.append(
                {
                    "block_seqno": int(match["seqno"]),
                    "generated": int(match["generated"]),
                    "t0": int(match["t0"]),
                    "lineages": int(match["n"]),
                    "counters": dict(COUNTER.findall(match["counters"])),
                }
            )
    fence = fences[-1] if fences else None
    refusals = sorted({m["why"] for line in lines if (m := REFUSED.search(line))})
    own = sorted(
        {(m["shard"], int(m["cc"]), m["kind"]) for line in lines if (m := OWN.search(line))}
    )
    started = sorted(
        {int(m["cc"]) for line in lines if (m := STARTED.search(line)) and m["shard"] == BASECHAIN}
    )
    started_sessions = {
        session_hex(m["session"]): int(m["cc"])
        for line in lines
        if (m := STARTED.search(line)) and m["shard"] == BASECHAIN
    }
    signed_sessions = sorted(
        {
            m["session"].upper()
            for line in lines
            if (m := OWN.search(line)) and m["shard"] == BASECHAIN
        }
    )
    absent_sessions = sorted(
        {
            m["session"].upper()
            for line in lines
            if (m := ADMISSION.search(line))
            and m["shard"] == BASECHAIN
            and m["verdict"] == "fenced"
            and ABSENT_BASECHAIN in (m["reason"] or "")
        }
    )
    absent = sorted(
        {
            int(m["cc"])
            for line in lines
            if (m := ADMISSION.search(line))
            and m["shard"] == BASECHAIN
            and m["verdict"] == "fenced"
            and ABSENT_BASECHAIN in (m["reason"] or "")
        }
    )
    return {
        "fence": fence,
        "fences": len(fences),
        # Custody began early enough for the zerostate to qualify by time: it then had to be
        # refused (the fix) or taken (the defect) as the fence block.
        "custody_before_genesis": fence is not None
        and fence["t0"] + HISTORY_MARGIN <= genesis_time,
        "zerostate_refused": any(r.startswith(ZEROSTATE_REFUSED) for r in refusals),
        "fence_block_refusals": refusals[:10],
        "basechain_signed": sorted({o[1] for o in own if o[0] == BASECHAIN}),
        "masterchain_signed": sorted({o[1] for o in own if o[0] == MASTERCHAIN}),
        "basechain_fenced_absent": absent,
        "basechain_started": started,
        "basechain_started_sessions": started_sessions,
        "basechain_signed_sessions": signed_sessions,
        "basechain_fenced_absent_sessions": absent_sessions,
    }


def session_hex(text: str) -> str:
    """A session id as the manager logs it (base64) in the hex the ledger and pool log."""
    try:
        raw = base64.b64decode(text.replace("-", "+").replace("_", "/"))
    except (binascii.Error, ValueError):
        return ""
    return raw.hex().upper() if len(raw) == 32 else ""


def fixed(c: dict[str, Any]) -> list[str]:
    """Why a validator's custody does not show the fix; empty when it does."""
    why = []
    fence = c["fence"]
    if fence is None:
        return ["no fence recorded"]
    if not c["custody_before_genesis"]:
        why.append(f"custody from {fence['t0']} is not {HISTORY_MARGIN} s before genesis")
    if not c["zerostate_refused"]:
        why.append("the zerostate was never refused as the fence block")
    if fence["block_seqno"] == 0 or BASECHAIN not in fence["counters"]:
        why.append(f"the fence lacks the basechain: {fence}")
    if c["basechain_fenced_absent"]:
        why.append("a basechain session was fenced for an absent workchain")
    return why


def defective(c: dict[str, Any]) -> list[str]:
    """Why a validator's custody does not show the defect; empty when it does."""
    why = []
    fence = c["fence"]
    if fence is None:
        return ["no fence recorded"]
    if not c["custody_before_genesis"]:
        why.append(f"custody from {fence['t0']} is not {HISTORY_MARGIN} s before genesis")
    if fence["block_seqno"] != 0 or BASECHAIN in fence["counters"]:
        why.append(f"the fence is not the zerostate over the masterchain alone: {fence}")
    if not c["basechain_fenced_absent"]:
        why.append("no basechain session was fenced for an absent workchain")
    if c["basechain_signed"]:
        why.append(f"it signed in basechain sessions {c['basechain_signed']}")
    return why


# ===== genesis =====


def analyze_genesis(summary: dict[str, Any]) -> None:
    lines = read_lines(Path(summary["target_log"]))
    if not lines:
        raise SystemExit(f"DRILL_FAILED no target log at {summary['target_log']}")
    summary["target"] = custody_of(lines, summary["genesis_time"])


def judge_genesis(mode: str, summary: dict[str, Any]) -> int:
    target = summary["target"]
    if mode == "fix":
        why = fixed(target)
        if not target["basechain_signed"]:
            why.append("it never signed in a basechain session")
        if why:
            print(f"DRILL_FIX_NOT_SHOWN {why}")
            return 3
        print(
            f"DRILL_OK fence at masterchain block {target['fence']['block_seqno']} with the basechain; "
            f"basechain sessions signed: {target['basechain_signed']}"
        )
        return 0
    why = defective(target)
    if why:
        print(f"DRILL_CONTROL_GREEN the control did not show the defect: {why}")
        return 4
    print(
        "DRILL_CONTROL_OK fenced at the zerostate over the masterchain alone; basechain sessions "
        f"{target['basechain_fenced_absent']} fenced for the absent workchain; no basechain signature"
    )
    return 0


# ===== handover =====


def finalized_heights(all_lines: list[list[str]], workchain: int) -> list[tuple[float, int, str]]:
    """(time, seqno, block id) of every block of `workchain` finalized in the masterchain, as
    any node's validator groups published it. The publisher is not the producer: a group is
    told the tip from the masterchain state."""
    heights = []
    for lines in all_lines:
        for line in lines:
            match = FINALIZED_IN_MC.search(line)
            if match is None or int(match["wc"]) != workchain:
                continue
            at = stamp(line)
            if at is not None:
                heights.append((at, int(match["seqno"]), match["block"]))
    return sorted(heights)


def height_at(heights: list[tuple[float, int, str]], at: float) -> int | None:
    """The highest seqno finalized at or before `at`; None when nothing was observed by then."""
    seen = [h for t, h, _ in heights if t <= at]
    return max(seen) if seen else None


def handover_population(
    summary: dict[str, Any], incoming: list[list[str]], genesis: list[list[str]]
) -> list[str]:
    """Why the logs are not one complete log per drill node, or [] when they are: four
    genesis and four incoming logs, at distinct paths, each of exactly one validator,
    and no validator twice."""
    problems = []
    paths = [str(Path(p).resolve()) for p in summary["genesis_logs"] + summary["incoming_logs"]]
    if len(summary["genesis_logs"]) != COHORT or len(summary["incoming_logs"]) != COHORT:
        problems.append(
            f"expected {COHORT} genesis and {COHORT} incoming logs, got "
            f"{len(summary['genesis_logs'])} and {len(summary['incoming_logs'])}"
        )
    if len(set(paths)) != len(paths):
        problems.append("a log is listed twice")
    identities = []
    for path, lines in zip(summary["genesis_logs"] + summary["incoming_logs"], genesis + incoming):
        ids = {m["id"].upper() for line in lines if (m := CUSTODY.search(line))}
        if len(ids) != 1:
            problems.append(f"{path} holds custody for {len(ids)} validators, not one")
        identities.extend(ids)
    if len(set(identities)) != len(identities):
        problems.append("two logs are of the same validator")
    return problems


def log_span(lines: list[str]) -> tuple[float, float] | None:
    stamps = [t for line in lines if (t := stamp(line)) is not None]
    return (min(stamps), max(stamps)) if stamps else None


def analyze_handover(summary: dict[str, Any]) -> None:
    incoming = [read_lines(Path(p)) for p in summary["incoming_logs"]]
    genesis = [read_lines(Path(p)) for p in summary["genesis_logs"]]
    if not all(incoming) or not all(genesis):
        raise SystemExit("DRILL_FAILED a node log is missing")
    summary["population_problems"] = handover_population(summary, incoming, genesis)
    genesis_time = summary["genesis_time"]
    # The handover: the first basechain group an incoming validator started.
    started: list[tuple[float, int]] = []
    for lines in incoming:
        for line in lines:
            m = STARTED.search(line)
            at = stamp(line)
            if m is not None and m["shard"] == BASECHAIN and at is not None:
                started.append((at, int(m["cc"])))
    handover = min(started) if started else None
    summary["handover_observed_at"] = handover[0] if handover else None
    summary["incoming_first_basechain_cc"] = handover[1] if handover else None
    summary["incoming"] = [custody_of(lines, genesis_time) for lines in incoming]
    for path, c in zip(summary["incoming_logs"], summary["incoming"]):
        c["log"] = path
    if handover is None:
        summary["genesis_basechain_signed_in_incoming_sessions"] = []
        return
    # The basechain sessions of the incoming set, by full session id, as incoming nodes
    # started them.
    incoming_sessions = {
        sid: cc
        for c in summary["incoming"]
        for sid, cc in c["basechain_started_sessions"].items()
        if cc >= handover[1]
    }
    summary["incoming_basechain_sessions"] = incoming_sessions
    genesis_custody = [custody_of(lines, genesis_time) for lines in genesis]
    summary["genesis_basechain_signed_in_incoming_sessions"] = sorted(
        {
            sid
            for c in genesis_custody
            for sid in c["basechain_signed_sessions"]
            if sid in incoming_sessions
        }
    )
    every = incoming + genesis
    basechain = finalized_heights(every, 0)
    masterchain = finalized_heights(every, -1)
    # Blocks in flight at the handover are the old set's; measure from a minute later.
    settled = handover[0] + 60
    end = max((t for t, _, _ in masterchain), default=settled)
    # Blocks finalized by incoming sessions on incoming nodes, by full block id.
    incoming_finalized = {
        m["block"]
        for lines in incoming
        for line in lines
        if (m := FINALIZE_BLOCK.search(line)) and int(m["cc"]) >= handover[1]
    }
    at_settled = height_at(basechain, settled)
    # A claim that a node did not do something holds only over the span its log covers:
    # every log must run from before the handover to the end of the window.
    short = []
    for path, lines in zip(summary["genesis_logs"] + summary["incoming_logs"], genesis + incoming):
        span = log_span(lines)
        if span is None or span[0] > handover[0] or span[1] < end - 60:
            short.append(path)
    summary["logs_not_covering_window"] = short

    def fresh(heights: list[tuple[float, int, str]], at: float) -> bool:
        return any(at - 60 < t <= at for t, _, _ in heights)

    new_blocks = {
        (h, block)
        for t, h, block in basechain
        if settled < t <= end and at_settled is not None and h > at_settled
    }
    summary["observed"] = {
        "first_basechain": basechain[0][0] if basechain else None,
        "settled": settled,
        "end": end,
        "basechain_fresh_at_settled": fresh(basechain, settled),
        "basechain_fresh_at_end": fresh(basechain, end),
        "basechain_first": basechain[0][1] if basechain else None,
        "basechain_at_handover": height_at(basechain, handover[0]),
        "basechain_at_settled": at_settled,
        "basechain_at_end": height_at(basechain, end),
        "basechain_new_after_settled": len({h for h, _ in new_blocks}),
        "basechain_new_by_incoming_sessions": len(
            {h for h, block in new_blocks if block in incoming_finalized}
        ),
        "masterchain_at_settled": height_at(masterchain, settled),
        "masterchain_at_end": height_at(masterchain, end),
    }


def judge_handover(mode: str, summary: dict[str, Any], min_finalized: int) -> int:
    fail = 3 if mode == "fix" else 4
    if min_finalized <= 0:
        raise SystemExit("DRILL_FAILED --min-finalized must be positive")
    if summary.get("population_problems"):
        print(
            f"DRILL_NOT_OBSERVED the logs are not one per drill node: {summary['population_problems']}"
        )
        return fail
    if summary.get("incoming_first_basechain_cc") is None:
        print("DRILL_NO_HANDOVER no incoming validator started a basechain group")
        return fail
    # The claim about the outgoing set: none of its validators signs in a basechain session
    # of the incoming set, matched by full session id. Signing in an older session after the
    # handover instant is not excluded, nor is masterchain signing.
    if summary["genesis_basechain_signed_in_incoming_sessions"]:
        print(
            "DRILL_NO_HANDOVER genesis validators signed incoming basechain sessions "
            f"{summary['genesis_basechain_signed_in_incoming_sessions']}"
        )
        return fail
    if summary["logs_not_covering_window"]:
        print(
            "DRILL_NOT_OBSERVED these logs do not cover the handover and the window after it: "
            f"{summary['logs_not_covering_window']}"
        )
        return fail
    o = summary["observed"]
    missing = [
        k
        for k in (
            "basechain_first",
            "basechain_at_handover",
            "basechain_at_settled",
            "masterchain_at_settled",
            "masterchain_at_end",
        )
        if o[k] is None
    ]
    stale = [k for k in ("basechain_fresh_at_settled", "basechain_fresh_at_end") if not o[k]]
    if missing or stale or o["first_basechain"] > o["settled"] - 120:
        print(f"DRILL_NOT_OBSERVED checkpoints missing, stale or too late: {missing} {stale} {o}")
        return fail
    before = o["basechain_at_handover"] - o["basechain_first"]
    if before < min_finalized:
        print(
            f"DRILL_NO_PROGRESS_BEFORE the basechain advanced {before} blocks before the handover"
        )
        return fail
    masterchain_after = o["masterchain_at_end"] - o["masterchain_at_settled"]
    if o["end"] < o["settled"] + 120 or masterchain_after < min_finalized:
        print(
            f"DRILL_NOT_OBSERVED the masterchain advanced {masterchain_after} blocks over the window after the handover"
        )
        return fail
    incoming = summary["incoming"]
    base_cc = summary["incoming_first_basechain_cc"]
    sessions = summary["incoming_basechain_sessions"]
    after = o["basechain_new_by_incoming_sessions"]
    if mode == "fix":
        why = {c["log"]: fixed(c) for c in incoming if fixed(c)}
        silent = [
            c["log"] for c in incoming if not set(c["basechain_signed_sessions"]) & set(sessions)
        ]
        if why or silent:
            print(
                f"DRILL_FIX_NOT_SHOWN {why} never signed in an incoming basechain session: {silent}"
            )
            return 3
        if after < min_finalized:
            print(
                f"DRILL_BASECHAIN_STALLED incoming sessions finalized {after} new basechain blocks in the window "
                f"(< {min_finalized}): {o}"
            )
            return 3
        print(
            f"DRILL_OK the basechain advanced {before} blocks before the handover; incoming sessions finalized "
            f"{after} basechain blocks after it while the masterchain advanced {masterchain_after}; every incoming "
            f"validator refused the zerostate, fenced over the basechain and signed in it"
        )
        return 0
    why = {c["log"]: defective(c) for c in incoming if defective(c)}
    # Each incoming validator was refused for the absent workchain in an incoming session it
    # started itself, matched by full session id.
    unmatched = [
        c["log"]
        for c in incoming
        if not set(c["basechain_fenced_absent_sessions"])
        & {sid for sid, cc in c["basechain_started_sessions"].items() if cc >= base_cc}
    ]
    if why or unmatched:
        print(
            f"DRILL_CONTROL_GREEN incoming validators did not show the defect: {why} unmatched: {unmatched}"
        )
        return 4
    stalled = (
        o["basechain_at_end"] == o["basechain_at_settled"] and o["basechain_new_after_settled"] == 0
    )
    if not stalled:
        print(f"DRILL_CONTROL_GREEN the basechain advanced after the handover: {o}")
        return 4
    print(
        f"DRILL_CONTROL_OK handover stall: the basechain advanced {before} blocks before the handover and stayed at "
        f"{o['basechain_at_settled']} while the masterchain advanced {masterchain_after}"
    )
    return 0


# ===== the run =====


def validator_identity(name: str, index: int) -> tuple[bytes, bytes]:
    return (
        hashlib.sha256(f"pre-genesis-{name}-id-{index}".encode()).digest(),
        hashlib.sha256(f"pre-genesis-{name}-seed-{index}".encode()).digest(),
    )


async def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--scenario", choices=["genesis", "handover"], default="genesis")
    parser.add_argument("--mode", choices=["fix", "control"], required=True)
    parser.add_argument("--analyze-only", action="store_true")
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--working-dir", type=Path, required=True)
    parser.add_argument("--base-port", type=int, default=34200)
    parser.add_argument("--lead", type=int, default=180, help="seconds from start to genesis")
    parser.add_argument(
        "--handover", type=int, default=420, help="handover: seconds from genesis to the next set"
    )
    parser.add_argument(
        "--observe",
        type=int,
        default=None,
        help="seconds to observe after genesis (genesis, default 900) or after the handover (default 600)",
    )
    parser.add_argument("--min-finalized", type=int, default=20)
    parser.add_argument("--mc-lifetime", type=int, default=120)
    parser.add_argument("--shard-lifetime", type=int, default=60)
    args = parser.parse_args()
    if args.lead <= 91 + 10:
        raise SystemExit(
            "DRILL_FAILED --lead must exceed the 91 s history margin with room to start"
        )
    observe = (
        args.observe if args.observe is not None else (900 if args.scenario == "genesis" else 600)
    )

    working_dir = args.working_dir.resolve()

    def verdict(summary: dict[str, Any]) -> int:
        if summary["scenario"] == "genesis":
            analyze_genesis(summary)
            status = judge_genesis(args.mode, summary)
        else:
            analyze_handover(summary)
            status = judge_handover(args.mode, summary, args.min_finalized)
        (working_dir / "drill-summary.json").write_text(json.dumps(summary, indent=2))
        return status

    if args.analyze_only:
        summary = json.loads((working_dir / "drill-summary.json").read_text())
        if summary["scenario"] != args.scenario:
            raise SystemExit("DRILL_FAILED --scenario differs from the run's")
        return verdict(summary)
    working_dir.mkdir(parents=True, exist_ok=False)
    install = Install(args.build.resolve(), args.source.resolve())
    install.toslibjson.client_set_verbosity_level(1)
    logging.basicConfig(
        level=logging.INFO, format="[%(levelname)s][%(asctime)s][%(name)s] %(message)s"
    )
    log = logging.getLogger("drill")
    genesis_time = int(time.time()) + args.lead
    summary: dict[str, Any] = {
        "scenario": args.scenario,
        "mode": args.mode,
        "lead": args.lead,
        "observe": observe,
        "genesis_time": genesis_time,
        "working_dir": str(working_dir),
        "build": str(args.build.resolve()),
    }

    async with Network(install, working_dir, base_port=args.base_port) as network:
        config = network.config
        config.auth_network_tag = hashlib.sha256(
            f"TOS-AUTH-NETWORK-TAG-v1;network=pre-genesis-drill;global_id=3;epoch={int(time.time())}".encode()
        ).digest()
        config.genesis_time = genesis_time
        # A fixed genesis time needs a fixed wallet seed; this one is for the disposable chain.
        config.genesis_wallet_seed = hashlib.sha256(b"pre-genesis-drill-wallet").digest()
        config.shard_validators = 4
        config.split = 0
        config.mc_valgroup_lifetime = args.mc_lifetime
        config.shard_valgroup_lifetime = args.shard_lifetime
        dht = network.create_dht_node()
        genesis_nodes: list[FullNode] = []
        for index in range(4):
            node = network.create_full_node()
            node.make_initial_pq_validator(*validator_identity("validator", index))
            node.announce_to(dht)
            genesis_nodes.append(node)
        incoming_nodes: list[FullNode] = []
        if args.scenario == "genesis":
            genesis_nodes[TARGET].without_genesis_ceremony()
            summary["target_log"] = str(genesis_nodes[TARGET].log_path)
            ends_at = genesis_time + observe
        else:
            handover_at = genesis_time + args.handover
            config.bootstrap_next_validator_set_since = handover_at
            for index in range(4):
                node = network.create_full_node()
                node.make_next_set_pq_validator(*validator_identity("incoming", index))
                node.announce_to(dht)
                incoming_nodes.append(node)
            summary["handover_at"] = handover_at
            summary["genesis_logs"] = [str(n.log_path) for n in genesis_nodes]
            summary["incoming_logs"] = [str(n.log_path) for n in incoming_nodes]
            ends_at = handover_at + observe
        # Generated once, before any node starts; the nodes would otherwise race to make it.
        network._get_or_generate_zerostate()  # pyright: ignore[reportPrivateUsage]

        async with asyncio.TaskGroup() as group:
            group.create_task(dht.run())
            for node in genesis_nodes + incoming_nodes:
                group.create_task(node.run())
        started = time.time()
        summary["started_at"] = started
        log.info(f"nodes started {genesis_time - started:.0f}s before genesis")
        if genesis_time - started < 92:
            raise SystemExit("DRILL_FAILED the nodes started less than 92 s before genesis")

        await asyncio.sleep(max(0.0, ends_at - time.time()))
        for node in genesis_nodes + incoming_nodes:
            await node.stop()
        await dht.stop()

    return verdict(summary)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
