#!/usr/bin/env python3
# Copyright (c) 2026, TOS Blockchain Teams
# SPDX-License-Identifier: LGPL-2.0-or-later
"""Checks the proofs in this directory. See README.md for what they claim.

  check.py theorems   build the Lean proofs, audit their axioms, compare the exported tables
  check.py bounded    model-check tos/quorum.h with ESBMC on both of its compiled paths
  check.py mutants    break each checked piece and require the check to fail
  check.py            all three
  check.py statements print the theorems, for lean/statements.txt after a deliberate change

`lake` and `esbmc` are taken from PATH.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORMAL = Path(__file__).resolve().parent
ROOT = FORMAL.parent
BUILD = FORMAL / "build"
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
STATEMENTS = FORMAL / "lean/statements.txt"
TABLES = ("decision-log", "quorum", "fees")
HARNESS = re.compile(r'^extern "C" void (\w+)\(\) \{', re.M)


def run(*command: str, cwd: Path = ROOT) -> tuple[int, str]:
    done = subprocess.run(
        command, cwd=cwd, text=True, capture_output=True, timeout=1800, check=False
    )
    return done.returncode, done.stdout + done.stderr


def fail(what: str, output: str = "") -> None:
    sys.exit(f"{output[-4000:]}\nFORMAL_CHECK_FAILED: {what}")


def statements(lean: Path) -> str:
    """Every audited theorem as Lean states it. The copy under version control keeps a claim from
    being dropped or weakened without a change that a reviewer sees."""
    names = re.findall(r"^#print axioms (\S+)$", (lean / "Axioms.lean").read_text(), re.M)
    source = "import Simplex\nimport Transfer\nset_option format.width 100\n"
    source += "".join(f"#check @{name}\n" for name in names)
    with tempfile.TemporaryDirectory() as scratch:
        file = Path(scratch) / "Statements.lean"
        file.write_text(source)
        code, output = run("lake", "env", "lean", str(file), cwd=lean)
    if code != 0:
        fail("every theorem has a statement", output)
    return output


def theorems(lean: Path = FORMAL / "lean") -> None:
    code, output = run("lake", "build", cwd=lean)
    if code != 0 or "declaration uses" in output:
        fail("the Lean proofs build, each with a proof", output)

    claimed = (lean / "Axioms.lean").read_text().count("#print axioms ")
    code, output = run("lake", "env", "lean", "Axioms.lean", cwd=lean)
    if code != 0:
        fail("every claimed theorem exists", output)
    flat = " ".join(output.split())
    audited = re.findall(
        r"'[\w.]+' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])", flat
    )
    if claimed == 0 or len(audited) != claimed:
        fail(f"all {claimed} theorems are audited, got {len(audited)}", output)
    extra = {a for axioms in audited for a in axioms.split(", ") if a} - STANDARD_AXIOMS
    if extra:
        fail(f"no axiom beyond the standard ones: {sorted(extra)}", output)

    if statements(lean) != STATEMENTS.read_text():
        fail(f"{STATEMENTS.name} lists the theorems and what each one says")

    for table in TABLES:
        code, output = run(str(lean / ".lake/build/bin/vectors"), table)
        if code != 0 or output != (FORMAL / "vectors" / f"{table}.txt").read_text():
            fail(f"vectors/{table}.txt is what the proved definitions print")
    print(f"theorems: {claimed} proved, {len(TABLES)} tables current")


def esbmc(harness: str, quorum_root: Path, *defines: str) -> tuple[int, str]:
    return run(
        "esbmc", str(FORMAL / "esbmc/quorum.cpp"), "-I", str(FORMAL / "esbmc/include"), "-I", str(quorum_root),
        *defines, "--function", harness, "--std", "c++20", "--unsigned-overflow-check", "--timeout", "600",
    )  # fmt: skip


def harnesses() -> list[str]:
    found = HARNESS.findall((FORMAL / "esbmc/quorum.cpp").read_text())
    if len(found) != 5:
        fail(f"five bounded proofs, found {len(found)}")
    return found


PATHS: tuple[tuple[str, ...], ...] = ((), ("-DTOS_QUORUM_FORCE_PORTABLE",))


def bounded() -> None:
    for defines in PATHS:
        for harness in harnesses():
            code, output = esbmc(harness, ROOT, *defines)
            if code != 0 or "VERIFICATION SUCCESSFUL" not in output:
                fail(f"{harness} {' '.join(defines)}", output)
    print(f"bounded: {len(harnesses()) * len(PATHS)} proofs over tos/quorum.h")


# One line of the header, what it becomes, and the proof that must then fail.
HEADER_MUTANTS = (
    ("(t * 2 + 2) / 3", "(t * 2) / 3", "threshold_is_least_two_thirds", PATHS[0]),
    ("((total_weight % 3) * 2 + 2) / 3", "((total_weight % 3) * 2) / 3", "threshold_is_least_two_thirds", PATHS[1]),
    ("return lhs >= rhs;", "return lhs > rhs;", "has_quorum_meets_threshold", PATHS[0]),
    ("static_cast<__uint128_t>(signed_weight) * 3", "signed_weight * 3", "has_quorum_meets_threshold", PATHS[0]),
    ("if (w > kMaxTotalValidatorWeight - acc)", "if (acc + w > kMaxTotalValidatorWeight)",
     "weights_add_exactly_or_not_at_all", PATHS[0]),
)  # fmt: skip


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    if text.count(old) != 1:
        fail(f"a mutant's line occurs once in {path.name}: {old}")
    path.write_text(text.replace(old, new))


def mutants() -> None:
    for old, new, harness, defines in HEADER_MUTANTS:
        header = BUILD / "mutant/tos/quorum.h"
        header.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "tos/quorum.h", header)
        replace_once(header, old, new)
        _, output = esbmc(harness, BUILD / "mutant", *defines)
        # A mutant must be refuted; one that no longer compiles proves nothing.
        if "VERIFICATION FAILED" not in output:
            fail(f"{harness} refutes `{new}`", output)
    # A theorem without a proof builds; both the build check and the audit must refuse it.
    lean = BUILD / "lean"
    shutil.copytree(FORMAL / "lean", lean, dirs_exist_ok=True)
    planted = "\ntheorem planted : 1 = 2 := sorry\n"
    for name, text in (
        ("Simplex/Quorum.lean", planted),
        ("Axioms.lean", planted + "#print axioms planted\n"),
    ):
        path = lean / name
        path.write_text(path.read_text() + text)
        try:
            theorems(lean)
        except SystemExit as refused:
            if "sorry" not in str(refused):
                raise
        else:
            fail(f"a theorem without a proof in {name} is refused")
        shutil.copyfile(FORMAL / "lean" / name, path)
    print(f"mutants: {len(HEADER_MUTANTS) + 2} refused")


def main() -> None:
    checks = {"theorems": theorems, "bounded": bounded, "mutants": mutants}
    chosen = sys.argv[1:] or list(checks)
    if chosen == ["statements"]:
        print(statements(FORMAL / "lean"), end="")
        return
    for name in chosen:
        if name not in checks:
            sys.exit(__doc__)
    for name in chosen:
        checks[name]()


if __name__ == "__main__":
    main()
