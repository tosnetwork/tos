#!/usr/bin/env python3
"""How long a node takes to be in step after an absence, with the old release and with the new one,
while all others have the old one.

A measurement, not a run of the suite. It takes the options of isolation_rollout.py with the group
`r-left-behind`. ABSENCES in the environment names the seconds, with commas between them.

All nodes begin with the old release. For each absence one validator comes back with the old release and
another one with the new one, which then goes back to the old one. Before and after each absence the
program that every node really runs is looked up, and the result says who ran what. If another node than
the one that is away does not run the old release, the measurement fails and ends.
"""

import os
import time
from pathlib import Path
from typing import override

import isolation_rehearsal as rehearsal
import isolation_rollout as rollout
from isolation_evidence import Row, Stopped

# These come back one after the other.
IN_TURN = ("v2", "v1", "v3", "v4", "v5", "v6")


class CatchUp(rollout.Rollout):
    @override
    def choose_programs(self):
        super().choose_programs()
        self.run_with(True, *self.machines)

    @override
    def whole_plan(self) -> list[rehearsal.Stage]:
        return [(self.compare_the_releases, {"R5": "how long until it is in step"})]

    def program_of(self, name: str) -> Path | None:
        """What this node runs, by its process and not by what the driver wanted."""
        pid = self.machines[name].node.process_id
        try:
            return Path(Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[0].decode())
        except OSError:
            return None

    def releases(self) -> dict[str, str]:
        assert self.test_engine is not None
        engines = {"old": self.base_install.validator_engine_exe, "new": self.test_engine}
        known = {self.space.copies[engine][0]: kind for kind, engine in engines.items()}
        found = {name: self.program_of(name) for name in self.machines}
        return {name: known.get(ran, "unknown") if ran else "none" for name, ran in found.items()}

    def check_who_runs_what(self, row: Row, when: str, wanted: dict[str, str]):
        """`wanted` names those that do not have the old release."""
        found = self.releases()
        kinds = sorted(set(found.values()))
        shown = "; ".join(
            f"{kind}: {' '.join(sorted(n for n in found if found[n] == kind))}" for kind in kinds
        )
        limit = ", ".join(f"{name}: {kind}" for name, kind in wanted.items())
        good = found == dict.fromkeys(found, "old") | wanted
        row.check(
            f"who runs which release, {when}", shown, f"all old{limit and f', {limit}'}", good
        )
        if not good:
            raise Stopped(f"{when} not every other node runs the old release: {shown}")

    async def compare_the_releases(self):
        row, begun = self.row("R5"), time.time()
        absences = [int(seconds) for seconds in os.environ["ABSENCES"].split(",")]
        turn = 0
        for absence in absences:
            for kind in ("old", "new"):
                name = IN_TURN[turn % len(IN_TURN)]
                turn += 1
                what = f"{name}, {kind} release, away for {absence} s"
                self.check_who_runs_what(row, f"before {what}", {})
                old = kind == "old"
                done = await self.exchange(row, name, old=old, away=absence, tell=4)
                row.tell(
                    f"{what} and {len(done.missed)} blocks", f"in step after {done.took:.1f} s"
                )
                self.note(f"{name} {kind} {absence} {len(done.missed)} {done.took:.1f}")
                self.check_who_runs_what(row, f"after {what}", {} if old else {name: kind})
                if not old:
                    _ = await self.exchange(row, name, old=True)
                await self.until(time.time() + 10)
        self.no_isolation(row, begun)


if __name__ == "__main__":
    # Nobody knows before how long it takes, so it is given time.
    rollout.BACK_IN_STEP = 900
    rehearsal.main(CatchUp, __doc__)
