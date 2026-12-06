#!/usr/bin/env python3
"""Sensitivity controls for the handover verdict of signing_pre_genesis_custody_drill.py.

Each case edits a copy of the logs of a finished handover run (fix and control) in a way
that removes or corrupts evidence, and checks that the verdict then fails; the unedited
copies must still pass. Nothing in the run directories is changed.

    uv run python test/integration/signing_pre_genesis_custody_drill_controls.py \\
        --fix-dir <fix run> --control-dir <control run>

Exit 0 when every case gives its expected verdict.
"""

import argparse
import calendar
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DRILL = REPO / "test/integration/signing_pre_genesis_custody_drill.py"
WRONG = []


def stamp(line):
    m = re.search(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.", line)
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")) if m else None


def replay(name, src, mode, edit, expect):
    d = Path(tempfile.mkdtemp(prefix=f"drill-control-{name}-"))
    s = json.load(open(f"{src}/drill-summary.json"))
    s["mode"] = mode
    h = s["handover_at"]
    for key in ("incoming_logs", "genesis_logs"):
        new = []
        for p in s[key]:
            q = d / (Path(p).parent.name + ".log")
            with open(p, errors="replace") as fi, open(q, "w") as fo:
                for line in fi:
                    out = edit(line, h, Path(p).parent.name)
                    if out is not None:
                        fo.write(out)
            new.append(str(q))
        s[key] = new
    json.dump(s, open(d / "drill-summary.json", "w"))
    r = subprocess.run(
        [
            sys.executable,
            str(DRILL),
            "--scenario",
            "handover",
            "--mode",
            mode,
            "--analyze-only",
            "--build",
            "build",
            "--working-dir",
            str(d),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    last = (r.stdout.strip().splitlines() or [""])[-1][:200]
    print(
        f"{'PASS' if r.returncode == expect else 'WRONG'} {name}: exit={r.returncode} expect={expect} | {last}"
    )
    if r.returncode != expect:
        WRONG.append(name)
    shutil.rmtree(d, ignore_errors=True)


parser = argparse.ArgumentParser(
    description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
)
parser.add_argument("--fix-dir", required=True)
parser.add_argument("--control-dir", required=True)
cli = parser.parse_args()
C, F = cli.control_dir, cli.fix_dir
BC = "BlockFinalizedInMasterchain"


def drop_bc_after(line, h, node):
    t = stamp(line)
    return None if BC in line and "block=(0," in line and t and t > h else line


replay("control-bc-silent", C, "control", drop_bc_after, 4)


def drop_bc_at_end(line, h, node):
    t = stamp(line)
    return None if BC in line and "block=(0," in line and t and t > h + 300 else line


replay("control-bc-silent-late", C, "control", drop_bc_at_end, 4)


def swap_refusal_session(line, h, node):
    if "signing ledger: session" in line and "of (0,8000000000000000)" in line:
        return re.sub(r"session ([0-9A-F]{64})", "session " + "AB" * 32, line)
    return line


replay("control-refusal-other-session", C, "control", swap_refusal_session, 4)


def drop_incoming_finalize(line, h, node):
    return None if "FinalizeBlock" in line and "StateResolver" in line else line


replay("fix-no-producer-evidence", F, "fix", drop_incoming_finalize, 3)


def drop_incoming_signatures(line, h, node):
    return (
        None
        if "own signature: first" in line
        and "(0,8000000000000000)" in line
        and node in ("node5", "node6", "node7", "node8")
        else line
    )


replay("fix-incoming-never-signed", F, "fix", drop_incoming_signatures, 3)
replay("fix-unchanged", F, "fix", lambda l, h, n: l, 0)
replay("control-unchanged", C, "control", lambda l, h, n: l, 0)


def replay_summary(name, src, mode, mutate, expect, edit=lambda l, h, n: l):
    d = Path(tempfile.mkdtemp(prefix=f"drill-control-{name}-"))
    s = json.load(open(f"{src}/drill-summary.json"))
    s["mode"] = mode
    h = s["handover_at"]
    for key in ("incoming_logs", "genesis_logs"):
        new = []
        for p in s[key]:
            q = d / (Path(p).parent.name + ".log")
            if not q.exists():
                with open(p, errors="replace") as fi, open(q, "w") as fo:
                    for line in fi:
                        out = edit(line, h, Path(p).parent.name)
                        if out is not None:
                            fo.write(out)
            new.append(str(q))
        s[key] = new
    mutate(s)
    json.dump(s, open(d / "drill-summary.json", "w"))
    r = subprocess.run(
        [
            sys.executable,
            str(DRILL),
            "--scenario",
            "handover",
            "--mode",
            mode,
            "--analyze-only",
            "--build",
            "build",
            "--working-dir",
            str(d),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    last = (r.stdout.strip().splitlines() or [""])[-1][:200]
    print(
        f"{'PASS' if r.returncode == expect else 'WRONG'} {name}: exit={r.returncode} expect={expect} | {last}"
    )
    if r.returncode != expect:
        WRONG.append(name)
    shutil.rmtree(d, ignore_errors=True)


GENESIS_NODES = ("node1", "node2", "node3", "node4")


def truncate_genesis(line, h, node):
    t = stamp(line)
    return None if node in GENESIS_NODES and t and t >= h else line


replay_summary("fix-outgoing-truncated", F, "fix", lambda s: None, 3, truncate_genesis)
replay_summary(
    "fix-incoming-duplicated",
    F,
    "fix",
    lambda s: s.update(incoming_logs=[s["incoming_logs"][0]] * 4),
    3,
)
replay_summary("fix-genesis-empty", F, "fix", lambda s: s.update(genesis_logs=[]), 3)
replay_summary(
    "control-incoming-duplicated",
    C,
    "control",
    lambda s: s.update(incoming_logs=[s["incoming_logs"][0]] * 4),
    4,
)


def copy_as_other(s):
    # The fourth incoming path is a copy of the first: a distinct path, the same validator.
    src = Path(s["incoming_logs"][0])
    dup = src.with_name("copy.log")
    shutil.copy(src, dup)
    s["incoming_logs"] = s["incoming_logs"][:3] + [str(dup)]


replay_summary("fix-incoming-copied", F, "fix", copy_as_other, 3)

if WRONG:
    print(f"CONTROLS_FAILED {WRONG}")
    sys.exit(1)
print("CONTROLS_OK")
