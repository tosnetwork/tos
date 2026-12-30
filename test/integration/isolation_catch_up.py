#!/usr/bin/env python3
"""How long a node takes to be in step after an absence, with the old release and with the new one,
while all others have the old one.

A measurement, not a run of the suite. It takes the options of isolation_rollout.py with the group
`r-left-behind`. ABSENCES in the environment names the seconds, with commas between them.
"""

import os
import time
from typing import override

import isolation_rehearsal as rehearsal
import isolation_rollout as rollout

rollout.BACK_IN_STEP = 900


class CatchUp(rollout.Rollout):
    @override
    def whole_plan(self) -> list[rehearsal.Stage]:
        return [(self.compare_the_releases, {"R5": "how long until it is in step"})]

    async def compare_the_releases(self):
        row, begun = self.row("R5"), time.time()
        seats = iter(["v2", "v1", "v3", "v4", "v5", "v6"] * 3)
        for absence in map(int, os.environ["ABSENCES"].split(",")):
            for old in (True, False):
                name = next(seats)
                others = sorted(self.old - {name})
                done = await self.exchange(row, name, old=old, away=absence, only=others, tell=4)
                kind = "old" if old else "new"
                row.tell(
                    f"{name}, {kind} release, away for {absence} s and {len(done.missed)} blocks",
                    f"in step after {done.took:.0f} s",
                )
                self.note(f"{name} {kind} {absence} {len(done.missed)} {done.took:.1f}")
                if not old:
                    _ = await self.exchange(row, name, old=True)
                await self.until(time.time() + 10)
        self.no_isolation(row, begun)


if __name__ == "__main__":
    rehearsal.main(CatchUp, __doc__)
