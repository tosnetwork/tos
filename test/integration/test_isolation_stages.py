"""The stages of the rehearsal of the isolation when they have to end early.

The driver is the real one, with made-up nodes. Needs the bindings, but no node and no right.
"""

import asyncio
import sys
import tempfile
import time
import unittest
from collections.abc import Awaitable, Mapping
from pathlib import Path
from typing import Any, cast, override
from unittest import mock

# The driver also imports from the scripts, which are found from the root of the sources.
sys.path.append(str(Path(__file__).resolve().parents[2]))
import isolation_evidence as evidence  # noqa: E402
import isolation_rehearsal as rehearsal  # noqa: E402


class Node:
    """What the log of a validator says about it. Nothing here changes by itself."""

    def __init__(
        self,
        left: float | None = None,
        back: tuple[float, str] | None = None,
        log_complete: bool = True,
    ):
        self.log_complete: bool = log_complete
        self.left: float | None = left
        self.back: tuple[float, str] | None = back

    def left_for_isolation(self, since: float) -> float | None:
        return self.left if self.left is not None and self.left >= since else None

    def returned(self, since: float) -> tuple[float, str] | None:
        return self.back if self.back and self.back[0] >= since else None


class Stages(unittest.IsolatedAsyncioTestCase):
    IN_TIME: Mapping[str, float] = dict.fromkeys(("v1", "v2", "v3", "v4"), 600.0)
    out: Path = Path()

    @override
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)

    def driver(self, kind: str, nodes: Mapping[str, Node]) -> rehearsal.IsolationRehearsal:
        """Has rows, made-up nodes, and a chain that has just grown."""
        new = rehearsal.IsolationRehearsal.__new__(rehearsal.IsolationRehearsal)
        new.kind, new.with_red, new.out = kind, False, self.out
        new.seats = new.genesis_seats = list(nodes)
        new.machines = cast(Any, nodes)
        new.rows_by_name, new.so_far, new.watchers = {}, [], []
        new.stopped = asyncio.get_running_loop().create_future()
        new.chain = evidence.Chain()
        new.note = lambda _: None  # pyright: ignore[reportAttributeAccessIssue]
        return new

    async def end(
        self,
        driver: rehearsal.IsolationRehearsal,
        name: str,
        stage: Awaitable[None],
        full_after: float | None = None,
    ) -> str:
        """The verdict of the run if this stage ends it, by itself or because the disk is full."""
        row = driver.rows_by_name.setdefault(name, evidence.Row(name, ""))
        if full_after is not None:
            _ = asyncio.get_running_loop().call_later(
                full_after, driver.stopped.set_result, evidence.NoRoom("full")
            )
        with self.assertRaises(evidence.NoEvidence) as caught:
            await asyncio.wait_for(driver.guarded(stage), 20)
        row.no_evidence = True
        return evidence.outcome([row.verdict(with_red=False)], caught.exception)

    async def preparation(self, took: Mapping[str, float], all_isolated: bool = True) -> str:
        """Run C prepares its load. The isolation takes so long, and no archives come."""
        now = time.time()
        nodes = {name: Node(now + seconds) for name, seconds in took.items()}
        driver = self.driver("c", nodes)
        driver.rows_by_name["C0"] = evidence.Row("C0", "")
        driver.chain.best[-1] = 100

        async def isolated(*_: object, **__: object) -> dict[str, tuple[float, float]]:
            if not all_isolated:
                await asyncio.sleep(60)
            return {name: (now + seconds, now + seconds + 1) for name, seconds in took.items()}

        async def nothing(*_: object, **__: object) -> None:
            await asyncio.sleep(0)

        async def begun(*_: object) -> float:
            return now

        def archives(*_: object) -> list[int]:
            return []

        with (
            mock.patch.multiple(
                driver,
                isolated=isolated,
                set_isolation=begun,
                set_address=nothing,
                address=lambda _: "",
                send_round=nothing,
                whole_archives=archives,
            ),
            mock.patch.object(rehearsal, "FILLING", 0.3),
        ):
            full_after = None if all_isolated else 0.3
            return await self.end(driver, "C0", driver.c0_enter(), full_after)

    async def test_no_archives_do_not_hide_a_late_isolation(self):
        self.assertEqual(await self.preparation(self.IN_TIME), "NOT DECIDED")
        self.assertEqual(await self.preparation({**self.IN_TIME, "v2": 700.0}), "FAIL")

    async def test_nor_does_a_full_disk_while_the_others_are_waited_for(self):
        self.assertEqual(await self.preparation(self.IN_TIME, False), "NOT DECIDED")
        self.assertEqual(await self.preparation({**self.IN_TIME, "v2": 500.0}, False), "FAIL")

    async def test_a_return_that_was_seen_while_another_is_waited_for(self):
        now = time.time()
        for back, wanted in (
            (None, "NOT DECIDED"),
            ((now + 10, "relay: none"), "NOT DECIDED"),
            ((now + 90, "relay: none"), "FAIL"),
            ((now + 10, "member"), "FAIL"),
        ):
            driver = self.driver("a", {"v1": Node(), "v2": Node(back=back)})
            row = driver.rows_by_name["A8"] = evidence.Row("A8", "")

            async def stage(driver: Any = driver, row: evidence.Row = row):
                _ = await driver.returns_in_time(
                    *(row, ["v1", "v2"], now, lambda: 120, "{}, back", lambda at: at - now),
                    *(5, 63, lambda reason: reason.startswith("relay"), "relay"),
                )

            with self.subTest(back):
                self.assertEqual(await self.end(driver, "A8", stage(), 0.2), wanted)

    async def test_messages_that_were_lost_in_an_earlier_round(self):
        cases: list[tuple[list[float | None], str]] = [
            ([1.0, 2.0], "NOT DECIDED"),
            ([1.0, None], "FAIL"),
        ]
        for took, wanted in cases:
            driver = self.driver("a", {"v1": Node()})
            row = driver.rows_by_name["A6"] = evidence.Row("A6", "")
            rounds = iter([took])

            async def send(_: bool, seen: list[float | None]):
                if (found := next(rounds, None)) is None:
                    await asyncio.sleep(60)
                seen += found or []

            async def counts() -> dict[str, float]:
                return {"v1": 0.0}

            with (
                self.subTest(took),
                mock.patch.multiple(driver, send_round=send, relayed_to_all=counts),
            ):
                stage = driver.check_messages(row, 4)
                self.assertEqual(await self.end(driver, "A6", stage, 0.2), wanted)

    async def test_a_message_that_was_refused_while_another_is_on_its_way(self):
        for refused, wanted in ((False, "NOT DECIDED"), (True, "FAIL")):
            driver = self.driver("a", {"v1": Node()})
            row = driver.rows_by_name["A6"] = evidence.Row("A6", "")
            wallets = [mock.Mock(send=mock.AsyncMock()) for _ in range(2)]
            if refused:
                wallets[0].send.side_effect = ConnectionError("refused")
            driver.users, driver.under_load, driver.refused = cast(Any, wallets), False, 0
            with (
                self.subTest(refused),
                mock.patch.object(rehearsal, "transfer"),
                mock.patch.multiple(
                    driver,
                    on_chain=mock.AsyncMock(return_value=0),
                    relayed_to_all=mock.AsyncMock(return_value={"v1": 0.0}),
                ),
            ):
                stage = driver.check_messages(row, 1)
                self.assertEqual(await self.end(driver, "A6", stage, 0.2), wanted)

    async def test_a_missing_line_counts_only_in_a_whole_log(self):
        allowed = time.time() - 700
        for whole, wanted in ((True, "FAIL"), (False, "NOT DECIDED")):
            driver = self.driver("b", {"v1": Node(log_complete=whole)})
            row = driver.rows_by_name["B0"] = evidence.Row("B0", "")

            async def stage(driver: Any = driver, row: evidence.Row = row):
                entry = (row, allowed, {"v1": allowed}, "{}, from auto to leaving", 595, 605, 900)
                with mock.patch.object(driver, "isolated", lambda *_: asyncio.sleep(60)):
                    _ = await driver.entered_in_time(*entry)

            with self.subTest(whole):
                self.assertEqual(await self.end(driver, "B0", stage(), 0.2), wanted)

    async def test_blocks_that_came_too_late_for_one_chain(self):
        for took, wanted in ((1, "NOT DECIDED"), (31, "FAIL")):
            since = time.time() - 40
            driver = self.driver("b", {"v4": Node()})
            row = driver.rows_by_name["B2"] = evidence.Row("B2", "")
            cast(Any, driver.machines["v4"]).fresh_progress = lambda at=since + took: (
                evidence.Progress(at, 100, 0)
            )
            with (
                self.subTest(took),
                mock.patch.object(driver, "running_others", lambda _: []),
                mock.patch.object(
                    rehearsal, "level_with", lambda *_: {"masterchain": True, "shards": None}
                ),
            ):
                stage = cast(Awaitable[None], driver.check_level(row, "level", "v4", since, 30))
                self.assertEqual(await self.end(driver, "B2", stage, 0.2), wanted)

    async def test_what_cannot_be_judged_any_more_is_said_and_is_no_failure(self):
        row = evidence.Row("E1", "")

        def judge(trial: evidence.Row):
            trial.check("good", 1, "1", True)
            trial.red("control", 1, False)
            raise OSError("gone")

        evidence.keep_failures(row, judge)
        self.assertEqual([check.good for check in row.checks], [None])


if __name__ == "__main__":
    unittest.main()
