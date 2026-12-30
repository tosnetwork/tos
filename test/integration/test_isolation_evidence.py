#!/usr/bin/env python3
"""The rehearsal of the isolation must not take a hole in its evidence for a good result.

Needs no node, no right and no package.
"""

import asyncio
import base64
import hashlib
import json
import math
import os
import random
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, override
from unittest import mock

import isolation_evidence as evidence

HERE = Path(__file__).resolve().parent
OTHERS = ["v2", "v3", "v4"]
# Heights that every log of the sessions below has.
RECORD = {-1: range(25, 100)}


class Namespaces(unittest.TestCase):
    PARENT = {"user": "user:[1]", "net": "net:[2]", "mnt": "mnt:[3]", "pid": "pid:[4]"}
    OWN = {"user": "user:[5]", "net": "net:[6]", "mnt": "mnt:[7]", "pid": "pid:[8]"}

    def test_own_world(self):
        evidence.prove_own_world(self.PARENT, self.OWN, 1)

    def test_each_shared_namespace_is_refused(self):
        for kind in evidence.NAMESPACES:
            with self.subTest(kind), self.assertRaises(evidence.Stopped):
                evidence.prove_own_world(self.PARENT, self.OWN | {kind: self.PARENT[kind]}, 1)
            with self.subTest(f"unknown {kind}"), self.assertRaises(evidence.Stopped):
                said = {k: v for k, v in self.PARENT.items() if k != kind}
                evidence.prove_own_world(said, self.OWN, 1)

    def test_not_the_first_process(self):
        with self.assertRaises(evidence.Stopped):
            evidence.prove_own_world(self.PARENT, self.OWN, 2)

    def test_a_value_left_over_in_the_environment(self):
        with tempfile.TemporaryFile() as file:
            _ = file.write(json.dumps(self.PARENT).encode())
            _ = file.seek(0)
            for value in ("inside", "namespaces", "", "1", "987654", str(file.fileno())):
                with self.subTest(value), self.assertRaises(evidence.Stopped):
                    evidence.read_parent(value)

    def test_a_pipe_that_says_nothing(self):
        for said in (b"", b"[]", b"no"):
            reader, writer = os.pipe()
            os.write(writer, said)
            with self.subTest(said), self.assertRaises(evidence.Stopped):
                evidence.read_parent(str(reader))
            os.close(writer)

    def test_a_child_in_the_same_namespaces(self):
        """The whole way, without the namespaces: it has to be refused."""
        reader = evidence.announce_parent()
        code = (
            "import os, sys, isolation_evidence as e\n"
            "said = e.read_parent(sys.argv[1])\n"
            "assert said == e.namespaces()\n"
            "try:\n    e.prove_own_world(said, e.namespaces(), 1)\n"
            "except e.Stopped:\n    print('refused')\n"
        )
        done = subprocess.run(
            [sys.executable, "-B", "-c", code, str(reader)],
            cwd=HERE,
            env=os.environ | {"PYTHONPATH": str(HERE)},
            pass_fds=[reader],
            capture_output=True,
            text=True,
            check=True,
        )
        os.close(reader)
        self.assertEqual(done.stdout, "refused\n")


class Ending(unittest.TestCase):
    CHILD = (
        "import signal, subprocess, sys\n"
        "import isolation_evidence as e\n"
        "if sys.argv[1] == 'repaired':\n    e.end_by_signals_again()\n"
        "for number in (signal.SIGTERM, signal.SIGINT):\n"
        "    child = subprocess.Popen(['sleep', '0.5'])\n"
        "    child.send_signal(number)\n"
        "    print(child.wait())\n"
    )

    def ended(self, inherited: str, how: str) -> list[str]:
        """How two children end, started from a process that inherited this."""

        def inherit():
            for number in (signal.SIGTERM, signal.SIGINT):
                if inherited == "ignored":
                    signal.signal(number, signal.SIG_IGN)
                else:
                    signal.pthread_sigmask(signal.SIG_BLOCK, (number,))

        command = [sys.executable, "-B", "-c", self.CHILD, how]
        done = subprocess.run(
            command, cwd=HERE, check=True, capture_output=True, text=True, preexec_fn=inherit
        )
        return done.stdout.split()

    def test_nodes_end_when_they_are_told_to(self):
        for inherited in ("ignored", "blocked"):
            with self.subTest(inherited):
                self.assertEqual(self.ended(inherited, "repaired"), ["-15", "-2"])
                self.assertEqual(self.ended(inherited, "as it is"), ["0", "0"])


class CountersOfPackets(unittest.TestCase):
    @staticmethod
    def readings(*without: int, values=lambda at: 7) -> evidence.Counters:
        """One each second from 0 to 60, but not those in which nft failed."""
        counters = evidence.Counters()
        for at in range(61):
            if at not in without:
                counters.add(at, at + 0.1, {"outside": values(at)})
        return counters

    def test_nothing_sent(self):
        self.assertEqual(self.readings().grew("outside", 5, 50), 0)
        self.assertIs(evidence.none_sent([0, 0]), True)

    def test_something_sent(self):
        self.assertEqual(self.readings(values=lambda at: 7 + (at > 30)).grew("outside", 5, 50), 1)

    def test_what_was_sent_in_the_last_second_counts(self):
        counters = self.readings(values=lambda at: 7 + (at >= 50))
        self.assertEqual(counters.grew("outside", 5, 49.5), 1)

    def test_nft_fails_after_two_equal_readings(self):
        counters = self.readings(*range(7, 61))
        self.assertIsNone(counters.grew("outside", 5, 50))
        self.assertIsNone(evidence.none_sent([counters.grew("outside", 5, 50)]))

    def test_nft_fails_at_the_start_or_for_a_while(self):
        self.assertIsNone(self.readings(*range(0, 20)).grew("outside", 5, 50))
        self.assertIsNone(self.readings(*range(20, 35)).grew("outside", 5, 50))
        self.assertEqual(self.readings(20, 21, 22).grew("outside", 5, 50), 0)

    def test_a_packet_that_was_seen_is_not_forgotten(self):
        for counters, end in (
            (self.readings(*range(20, 35), values=lambda at: 7 + (at >= 15)), 50),
            (self.readings(*range(20, 61), values=lambda at: 7 + (at >= 15)), 50),
            (self.readings(values=lambda at: (at >= 15) if at < 30 else 0), 50),
        ):
            self.assertEqual(counters.grew("outside", 5, end), 1)
        # Not one that may have been sent after the end.
        after = self.readings(*range(40, 55), values=lambda at: 7 + (at >= 55))
        self.assertIsNone(after.grew("outside", 5, 42))

    def test_a_counter_that_begins_anew(self):
        counters = self.readings(values=lambda at: 7 if at < 30 else 0)
        self.assertIsNone(counters.grew("outside", 5, 50))
        self.assertIsNone(self.readings().grew("another", 5, 50))

    def test_what_follows(self):
        self.assertIs(evidence.none_sent([0, None, 1]), False)
        self.assertIsNone(evidence.none_sent([0, None]))
        self.assertIs(evidence.all_sent([3, 1]), True)
        self.assertIs(evidence.all_sent([0, None]), False)
        self.assertIsNone(evidence.all_sent([3, None]))


class Watching(unittest.TestCase):
    def test_not_knowing_neither_clears_nor_begins(self):
        wrong = evidence.Lacking()
        self.assertEqual(wrong.look(0, None), 0)
        self.assertEqual(wrong.look(10, True), 0)
        self.assertEqual(wrong.look(13, None), 0)
        self.assertEqual(wrong.look(16, True), 6)
        self.assertEqual(wrong.look(17, False), 0)
        self.assertEqual(wrong.look(18, True), 0)

    def test_gap(self):
        watch = evidence.Watch()
        watch.is_back(100)
        watch.seen += [101, 102, 103, 120, 121]
        self.assertEqual(watch.longest_gap(100, 122), 17)
        self.assertEqual(watch.longest_gap(100, 150), 29)
        # It was stopped for most of that time, so nobody could see it.
        watch.leaves(104)
        watch.is_back(119)
        self.assertEqual(watch.longest_gap(100, 122), 2)
        watch.leaves(122)
        self.assertEqual(watch.longest_gap(100, 150), 2)

    def test_never_seen(self):
        watch = evidence.Watch()
        watch.is_back(0)
        self.assertEqual(watch.longest_gap(100, 200), 100)

    def test_heights_nobody_asked_for(self):
        chain = evidence.Chain()
        for at in range(20):
            chain.seen(at, at, str(at).encode(), at)
        self.assertEqual(chain.interval(0, 19), 1)
        self.assertIsNone(chain.interval(0, 40))

    def test_a_halt_that_was_seen_is_not_forgotten(self):
        """The chain stands for 8 s while somebody looks each second; then, or before, nobody looks
        for 6 s."""

        def interval(halt: range, hole: range, end: float) -> float | None:
            chain, height = evidence.Chain(), 0
            for at in range(60):
                height += at not in halt
                if at not in hole:
                    chain.seen(at, height, bytes([height]), height)
            return chain.interval(0, end)

        nothing, late, early = range(0), range(30, 36), range(5, 11)
        for end in (32.0, 50.0):  # The stop comes in the hole, and the stage ends long after it.
            self.assertEqual(interval(range(15, 22), late, end), 8)
            self.assertIsNone(interval(nothing, late, end))
        self.assertEqual(interval(range(15, 22), early, 50), 8)
        # The hole itself proves no halt, nor do shorter times on both sides of it.
        self.assertIsNone(interval(range(27, 39), late, 50))
        self.assertEqual(interval(range(15, 22), nothing, 50), 8)


class Logs(unittest.TestCase):
    path: Path = Path()
    old: Path = Path()
    tail: evidence.Tail = evidence.Tail(Path("log"))

    @override
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "log"
        self.old = Path(directory.name) / "log.old"
        self.tail = evidence.Tail(self.path)
        self.addCleanup(self.tail.close)

    def write(self, text: str):
        with self.path.open("a") as file:
            file.write(text)

    def judged(self) -> bool | None:
        return evidence.Returns([], self.tail.complete).none

    def test_whole_lines(self):
        self.assertEqual(self.tail.lines(), [])
        self.assertIsNone(self.judged())
        self.write("one\ntw")
        self.assertEqual(self.tail.lines(), [b"one"])
        self.write("o\n")
        self.assertEqual(self.tail.lines(), [b"two"])
        self.assertIs(self.judged(), True)

    def test_a_new_file_that_is_already_longer(self):
        self.write("one\n")
        self.tail.lines()
        self.write("back to the public network\n")
        self.path.rename(self.old)
        self.write("isolated again\n" * 10)
        self.assertEqual(
            self.tail.lines(), [b"back to the public network", *[b"isolated again"] * 10]
        )
        self.assertIs(self.judged(), True)

    def test_two_rotations_between_two_looks(self):
        self.write("one\n")
        self.tail.lines()
        self.path.rename(self.old)
        self.write("nobody read this\n")
        self.path.rename(self.old)
        self.write("three\n")
        self.assertEqual(self.tail.lines(), [b"three"])
        self.assertIsNone(self.judged())

    def test_cut_short_or_removed(self):
        self.write("one\ntwo\n")
        self.tail.lines()
        self.path.write_text("x\n")
        self.assertEqual(self.tail.lines(), [b"x"])
        self.assertIsNone(self.judged())

    def test_cut_and_then_longer_than_before(self):
        """With and without the same first lines, and for more than what is remembered."""
        for keep, before in ((0, 1), (3, 1), (3, 4000), (3500, 4000)):
            with self.subTest(keep=keep, before=before):
                self.setUp()
                self.write("".join(f"line {n}\n" for n in range(before + 3)))
                self.tail.lines()
                self.assertTrue(self.tail.complete)
                start = "".join(f"line {n}\n" for n in range(keep))
                self.path.write_text(start + "back to the public network\n" + "isolated\n" * 9000)
                self.assertIn(b"back to the public network", self.tail.lines())
                self.assertFalse(self.tail.complete)
                self.assertIsNone(self.judged())

    def test_a_long_log_that_only_grows(self):
        for part in range(50):
            self.write(f"line {part} " + "x" * 500 + "\n")
            self.assertEqual(len(self.tail.lines()), 1)
        self.assertTrue(self.tail.complete)

    def test_a_return_that_was_seen_counts_in_any_case(self):
        self.assertIs(evidence.Returns(["v1: relay"], False).none, False)


class Verdicts(unittest.TestCase):
    @staticmethod
    def verdict(good: bool | None, caught: bool | None = True) -> str:
        row = evidence.Row("A5", "")
        row.finished = True
        row.check("what", 0, "0", good)
        row.red("its red control", 1, caught)
        return row.verdict(with_red=True)

    def test_verdicts(self):
        self.assertEqual(self.verdict(True), "PASS")
        self.assertEqual(self.verdict(None), "NOT DECIDED")
        self.assertEqual(self.verdict(False), "FAIL")
        self.assertEqual(self.verdict(True, None), "NOT DECIDED")
        self.assertEqual(self.verdict(True, False), "FAIL")


class NoRoomOnTheDisk(unittest.TestCase):
    """The end of the room says nothing about the nodes, and takes nothing back."""

    FULL = evidence.NoRoom("less than 50 GiB free")

    @staticmethod
    def row(good: bool | None, finished: bool) -> evidence.Row:
        row = evidence.Row("A5", "")
        row.finished, row.no_evidence = finished, True
        row.check("what", 0, "0", good)
        return row

    def test_a_row_that_was_cut_short(self):
        for good in (True, None):
            self.assertEqual(self.row(good, False).verdict(with_red=False), "NOT DECIDED")
        self.assertEqual(self.row(False, False).verdict(with_red=False), "FAIL")
        # One that had ended before keeps its verdict, and one that never began has none.
        self.assertEqual(self.row(True, True).verdict(with_red=False), "PASS")
        never = evidence.Row("A6", "")
        never.no_evidence = True
        self.assertEqual(never.verdict(with_red=True), "NOT DECIDED")

    def test_a_row_that_did_not_end_for_another_reason(self):
        row = self.row(True, False)
        row.no_evidence = False
        self.assertEqual(row.verdict(with_red=False), "FAIL")

    def test_the_run(self):
        good, open_, bad = ["PASS"] * 3, ["PASS", "NOT DECIDED"], ["PASS", "NOT DECIDED", "FAIL"]
        other = evidence.Stopped("a node ended by itself")
        for verdicts, stopped, wanted in (
            (good, None, "PASS"),
            (open_, None, "NOT DECIDED"),
            (bad, None, "FAIL"),
            (good, self.FULL, "NOT DECIDED"),
            (open_, self.FULL, "NOT DECIDED"),
            (bad, self.FULL, "FAIL"),
            (good, other, "FAIL"),
            (open_, other, "FAIL"),
            (good, ValueError("in the driver"), "FAIL"),
            ([], None, "NOT DECIDED"),
        ):
            with self.subTest((verdicts, stopped)):
                self.assertEqual(evidence.outcome(verdicts, stopped), wanted)

    def test_packets_that_were_seen_for_certain(self):
        counters = evidence.Counters()
        for at, count in ((0, 3), (1, 3), (60, 5), (61, 0), (62, 1)):
            counters.add(at, at, {"outside": count})
        counters.add(63, 63, {})
        self.assertEqual(counters.grew("outside", 0, 62), 3)
        self.assertEqual(counters.at_least("outside", 0), 3)
        self.assertEqual(counters.at_least("outside", 62), 0)


class ConsensusOfFour(unittest.TestCase):
    """A session of four leaders with windows of two slots and a block each half second."""

    def session(self, silent: range = range(0), slow: float = 0.0) -> evidence.Consensus:
        consensus = evidence.Consensus()
        for place, name in enumerate(("v1", "v2", "v3", "v4")):
            events: list[tuple[float, dict[str, Any]]] = [
                (
                    0,
                    {
                        "@type": "consensus.stats.id",
                        "workchain": -1,
                        "idx": place,
                        "total_validators": 4,
                        "slots_per_leader_window": 2,
                    },
                )
            ]
            for slot in range(400):
                if slot in silent:
                    continue
                at, candidate = slot / 2, {"slot": slot}
                block = {"id": {"workchain": -1, "seqno": slot + 1}}
                simplex = "consensus.simplex"
                events += [
                    (
                        at,
                        {
                            "@type": "consensus.stats.candidateReceived",
                            "id": candidate,
                            "block": block,
                        },
                    ),
                    (
                        at + 0.1 + (slow if name == "v1" else 0),
                        {
                            "@type": f"{simplex}.stats.voted",
                            "vote": {"@type": f"{simplex}.notarizeVote", "id": candidate},
                        },
                    ),
                    (at + 0.2, {"@type": "consensus.stats.blockAccepted", "id": candidate}),
                    (
                        at + 0.3,
                        {
                            "@type": f"{simplex}.stats.certObserved",
                            "vote": {"@type": f"{simplex}.finalizeVote", "id": candidate},
                        },
                    ),
                ]
            entries = [{"ts": at, "event": event} for at, event in events]
            line = {"@type": "consensus.stats.events", "id": "s", "events": entries}
            consensus.read(name, json.dumps(line, separators=(",", ":")).encode())
        return consensus

    def test_when_a_session_began(self):
        consensus = evidence.Consensus()

        def event(name: str, session: str, at: float, chain: int):
            told = {
                "@type": "consensus.stats.id",
                "workchain": chain,
                "idx": 0,
                "total_validators": 4,
                "slots_per_leader_window": 2,
            }
            line = {
                "@type": "consensus.stats.events",
                "id": session,
                "events": [{"ts": at, "event": told}],
            }
            consensus.read(name, json.dumps(line, separators=(",", ":")).encode())

        event("v2", "old", 100, 0)
        event("v2", "new", 350.5, 0)
        event("v3", "new", 350.4, 0)
        # The one that stood begins it later, and once more after a new start.
        event("v1", "new", 365, 0)
        event("v3", "new", 370, 0)
        event("v2", "other", 351, -1)
        self.assertEqual(consensus.changes(0, 335, 366), [350.4])
        self.assertEqual(consensus.changes(-1, 335, 366), [351])
        self.assertEqual(consensus.changes(0, 351, 380), [])
        self.assertEqual(consensus.changes(0, 300, 350.4), [])

    def test_what_a_validator_accepted_of_the_time_in_which_it_stood(self):
        consensus = self.session()
        self.assertEqual(consensus.made_up_for("v1", -1, 10, 20), 20)
        self.assertEqual(consensus.made_up_for("v1", 0, 10, 20), 0)
        consensus.accepted_by["v1"] = {("s", slot) for slot in range(30)}
        self.assertEqual(consensus.made_up_for("v1", -1, 10, 20), 10)

    @staticmethod
    def look(period: evidence.Period) -> evidence.Look:
        return evidence.Look(period, [0, 0, 1], 0.9)

    def test_a_quiet_time(self):
        period = self.session().period("v1", OTHERS, 10, 190, RECORD)
        self.assertAlmostEqual(period.receive_to_vote or 0, 0.1)
        self.assertAlmostEqual(period.received_to_final or 0, 0.3)
        self.assertAlmostEqual(period.interval[-1] or 0, 0.5)
        self.assertIsNone(period.interval[0])
        self.assertEqual(period.windows_skipped, 0)
        self.assertGreater(period.windows_led, 40)

    def test_its_window_is_skipped(self):
        # Window 80 belongs to the first of the four.
        consensus = self.session(silent=range(160, 162))
        self.assertEqual(consensus.period("v1", OTHERS, 10, 190, RECORD).windows_skipped, 1)
        self.assertEqual(
            consensus.period("v2", ["v1", "v3", "v4"], 10, 190, RECORD).windows_skipped, 0
        )

    def test_what_the_load_may_cost(self):
        quiet = self.session().period("v1", OTHERS, 10, 190, RECORD)

        def broken(look: evidence.Look) -> set[str]:
            lines = evidence.compare({"": (self.look(quiet), look)})
            return {what for what, _, _, good in lines if good is False}

        self.assertEqual(broken(self.look(quiet)), set())
        slow = self.session(slow=0.05).period("v1", OTHERS, 10, 190, RECORD)
        self.assertEqual(broken(self.look(slow)), {"from a candidate to the vote, p95"})
        halted = self.session(silent=range(160, 164)).period("v1", OTHERS, 10, 190, RECORD)
        self.assertIn("longest interval of chain -1", broken(self.look(halted)))
        self.assertIn("its windows without a block", broken(self.look(halted)))

    def test_the_others_are_silent(self):
        """The network must not be judged by the loaded validator alone."""
        whole = self.session()
        for silent in OTHERS:
            whole.accepted_by[silent].clear()
            period = whole.period("v1", OTHERS, 10, 190, RECORD)
            self.assertIsNone(period.receive_to_vote)
            self.assertIsNone(period.received_to_final)
            self.assertEqual((period.interval[-1], period.longest[-1]), (None, None))
            self.assertIsNone(period.skipped)
            whole = self.session()

    def test_it_did_not_vote(self):
        """A vote that never came must not make the others look quick."""
        consensus = self.session()
        for slot in range(100, 140):
            del consensus.voted["v1"]["s", slot]
        quiet = self.session().period("v1", OTHERS, 10, 190, RECORD)
        loaded = self.look(consensus.period("v1", OTHERS, 10, 190, RECORD))
        lines = evidence.compare({"": (self.look(quiet), loaded)})
        broken = {what for what, _, _, good in lines if good is False}
        self.assertEqual(broken, {"from a candidate to the vote, p95"})

    def test_without_the_times_in_which_the_disk_stood(self):
        """A block that was on its way then is left out, and so is a window without a block. Of the
        time between two blocks the rest still counts."""
        consensus = self.session(silent=range(160, 164))
        whole = consensus.period("v1", OTHERS, 10, 190, RECORD)
        ((chain, start, end, stood),) = [gap for gap in whole.long if gap[0] == -1]
        self.assertEqual((chain, stood, whole.windows_skipped), (-1, 0, 1))
        self.assertAlmostEqual(end - start, 2.5)
        for spans, skipped, longest in (
            # Only half a second of the gap is the disk's.
            ([(start + 1, start + 1.5)], 0, 2.0),
            ([(start - 5, end + 5)], 0, 0.5),
            ([(start - 20, start - 19)], 1, 2.5),
        ):
            with self.subTest(spans):
                with_them, rest = (
                    consensus.period("v1", OTHERS, 10, 190, RECORD, spans, w) for w in (False, True)
                )
                self.assertEqual(with_them.windows_skipped, 1)
                self.assertAlmostEqual(with_them.longest[-1] or 0, 2.5)
                self.assertEqual(rest.windows_skipped, skipped)
                self.assertAlmostEqual(rest.longest[-1] or 0, longest, places=5)
                self.assertEqual(whole.windows_led - rest.windows_led, 1 - skipped)
                own = [gap[3] for gap in with_them.long if gap[0] == -1]
                self.assertAlmostEqual(own[0], evidence.shared(spans, start, end))
        # One of the usual length stays what it is.
        self.assertAlmostEqual(whole.usual[-1] or 0, 0.5)
        # The edges count. Here the first block comes 1.2 s after the beginning.
        consensus = self.session(silent=range(20, 22))
        edge = consensus.period("v1", OTHERS, 10, 190, RECORD)
        self.assertEqual((edge.usual, edge.long), (edge.longest, []))
        self.assertGreater(edge.usual[-1] or 0, max(edge.gaps[-1]))
        usual = self.session().period("v1", OTHERS, 10, 190, RECORD, [(50.0, 50.4)], True)
        self.assertAlmostEqual(usual.interval[-1] or 0, 0.5)
        self.assertAlmostEqual(min(usual.gaps[-1]), 0.5)
        spans = [(100.0, 110.0)]
        rest = consensus.period("v1", OTHERS, 10, 190, RECORD, spans, True)
        for some, all_of_them in ((rest.votes, whole.votes), (rest.finals, whole.finals)):
            # Two blocks in a second.
            self.assertAlmostEqual(len(all_of_them) - len(some), 20, delta=2)
        # A vote that never came in such a time is not the load's either.
        del consensus.voted["v1"]["s", 205]
        self.assertIn(math.inf, consensus.period("v1", OTHERS, 10, 190, RECORD, spans).votes)
        rest = consensus.period("v1", OTHERS, 10, 190, RECORD, spans, True)
        self.assertNotIn(math.inf, rest.votes)

    def test_it_never_spoke_in_a_session(self):
        consensus = self.session(silent=range(160, 162))
        del consensus.sessions["s"].places["v1"]
        self.assertEqual(consensus.period("v1", OTHERS, 10, 190, RECORD).windows_skipped, 1)
        del consensus.sessions["s"].places["v2"]
        self.assertIsNone(consensus.period("v1", OTHERS, 10, 190, RECORD).skipped)

    def test_not_measured(self):
        quiet = self.session().period("v1", OTHERS, 10, 190, RECORD)
        nothing = evidence.Consensus().period("v1", OTHERS, 10, 190, RECORD)
        lines = evidence.compare({"": (self.look(quiet), evidence.Look(nothing, None, 0.0))})
        self.assertEqual({good for *_, good in lines}, {None})

    def test_a_broken_line(self):
        consensus = evidence.Consensus()
        consensus.read("v1", b'{"@type":"consensus.stats.events","id"')
        self.assertEqual(consensus.unread, 1)


class BehindTheOthers(unittest.TestCase):
    @staticmethod
    def looks(*unread: str, since: int = 0, until: int = 100, late: int = 0):
        """All at the height of the time in seconds, v1 `late` blocks behind."""
        return [
            (at + place / 10, name, at - (late if name == "v1" else 0))
            for at in range(100)
            for place, name in enumerate((*OTHERS, "v1"))
            if name not in unread or not since <= at < until
        ]

    def behind(self, looks: list[tuple[float, str, int]]) -> list[int] | None:
        return evidence.behind(looks, "v1", OTHERS, 10, 90)

    def test_behind(self):
        self.assertEqual(set(self.behind(self.looks()) or ()), {0})
        self.assertEqual(set(self.behind(self.looks(late=7)) or ()), {7})

    def test_only_the_loaded_one_can_be_read(self):
        self.assertIsNone(self.behind(self.looks(*OTHERS, late=7)))
        # Also from some moment on, when old heights of the others are still known.
        self.assertIsNone(self.behind(self.looks(*OTHERS, since=30, late=7)))

    def test_one_of_them_cannot_be_read(self):
        for name in (*OTHERS, "v1"):
            with self.subTest(name):
                self.assertIsNone(self.behind(self.looks(name)))
                self.assertIsNone(self.behind(self.looks(name, since=30, until=50)))
                self.assertIsNotNone(self.behind(self.looks(name, since=30, until=35)))


Pair = evidence.Pair
Tally = evidence.Tally


class Signatures(unittest.TestCase):
    """A period of 250 s has about 625 final blocks, so 1875 certificates in three stores."""

    TOTAL = 1875

    def pair(self, loss: float, unknown: int = 0, quiet: float = 1 / 3) -> tuple[Tally, Tally]:
        """The loaded period has that much more without its signature, in points of a share."""

        def period(share: float) -> Tally:
            without = round(share * self.TOTAL)
            return Tally(self.TOTAL - without - unknown, without, unknown=unknown)

        return period(quiet), period(quiet + loss)

    def look(self, middle: float, spread: float) -> list[Pair]:
        """As many pairs as a run has, half of them above the middle and half below."""
        half = evidence.PAIRS_OF_RUN // 2
        return [self.pair(middle + sign * spread) for sign in (-1, 1) for _ in range(half)]

    def test_the_t_distribution(self):
        for freedom, share, known in (
            (1, 0.95, 12.706),
            (2, 0.95, 4.303),
            (3, 0.95, 3.182),
            (4, 0.95, 2.776),
            (5, 0.99, 4.032),
            (27, 0.95, 2.052),
            (83, 0.95, 1.989),
        ):
            with self.subTest(freedom):
                self.assertAlmostEqual(evidence.student(freedom, share), known, places=3)

    def test_by_hand(self):
        interval = evidence.Interval.of([0.01, 0.03])
        assert interval is not None
        self.assertAlmostEqual(interval.mean, 0.02)
        self.assertAlmostEqual(
            interval.high - 0.02, evidence.student(1, 0.95) * 0.02 / 2**0.5 / 2**0.5
        )

    def test_the_difference_from_pair_to_pair_counts(self):
        # Inside each period nothing varies; from pair to pair the loss does.
        some = [self.pair(loss) for loss in (0, 0, 0.029)]
        loss = evidence.signature_loss(some)
        assert loss is not None
        self.assertLess(loss[0].mean, 0.01)
        self.assertGreater(loss[0].high, 0.04)

    def test_only_those_without_its_signature_are_missing(self):
        """With the load 2.5 points more are without it, and one certificate in 26 is not found,
        each of them one of those. What is left looks as if nothing had been lost."""
        heights = range(625)
        chance = random.Random(3)
        pairs: list[Pair] = []
        for _ in range(evidence.PAIRS_OF_RUN):
            both: list[Tally] = []
            for loaded in (False, True):
                stores: list[dict[int, bool]] = []
                for _ in OTHERS:
                    count = 208 + chance.randint(-4, 4) + (16 if loaded else 0)
                    without = chance.sample(heights, count)
                    store = {height: height not in without for height in heights}
                    for height in without[: 24 if loaded else 0]:
                        _ = store.pop(height)
                    stores.append(store)
                both.append(evidence.tally(heights, set(heights), (), stores))
            pairs.append((both[0], both[1]))
        found = [
            (loaded.late / (loaded.total - loaded.unknown) - quiet.late / quiet.total)
            for quiet, loaded in filter(None, pairs)
        ]
        left = evidence.Interval.of(found)
        assert left is not None
        self.assertLess(left.high, 0.01)
        loss = evidence.signature_loss(pairs)
        assert loss is not None
        self.assertGreater(loss[1].mean, 0.02)

    def test_missing_ones_in_the_quiet_period_count_too(self):
        # What is missing may have had no signature before either.
        pairs = self.look(0.03, 0.01)
        for number, pair in enumerate(pairs):
            assert pair is not None
            quiet, loaded = pair
            pairs[number] = (Tally(quiet.counted - 75, quiet.late, unknown=75), loaded)
        loss = evidence.signature_loss(pairs)
        assert loss is not None
        self.assertAlmostEqual(loss[0].mean, 0.03 - 75 / self.TOTAL, places=3)
        self.assertAlmostEqual(loss[1].mean, 0.03, places=3)

    def test_what_became_of_each_vote(self):
        stores = [{1: True, 2: False, 3: False}, {1: True, 2: True}]
        found = evidence.tally([1, 2, 3], {1, 2}, (), stores)
        self.assertEqual(found, Tally(counted=3, late=1, silent=1, unknown=1))
        self.assertAlmostEqual(found.least, 2 / 6)
        self.assertAlmostEqual(found.most, 3 / 6)
        # A log that does not come to a block says nothing about the vote, and hides no loss.
        found = evidence.tally([1, 2, 3], {2}, {3}, stores)
        self.assertEqual(found, Tally(counted=3, late=1, unlogged=1, unknown=1))
        self.assertAlmostEqual(found.least, 2 / 6)
        self.assertEqual(evidence.tally([1], set(), {1}, [{}, {}, {}]), Tally(unknown=3))

    def test_a_pair_that_was_not_measured(self):
        good = self.look(0.0, 0.01)
        empty: Pair = (Tally(), Tally(counted=1))
        for pairs in ([None, *good[1:]], [*good[1:], empty], [good[0]] * len(good)):
            self.assertIsNone(evidence.signature_loss(pairs))

    def test_the_order_is_laid_down(self):
        order = evidence.quiet_first()
        self.assertEqual(len(order), evidence.PAIRS_OF_RUN)
        self.assertEqual(order, evidence.quiet_first())
        self.assertEqual("".join("LQ"[quiet] for quiet in order[:12]), "LLLQLQLLQLLQ")

    def test_coverage(self):
        """The share changes from session to session, and by chance. In 95 of 100 runs the interval
        has to hold the truth."""
        chance = random.Random(1)
        runs, truth = 1500, 0.01
        by_chance = (2 / 9 / 625) ** 0.5
        held = 0
        for _ in range(runs):
            losses: list[float] = []
            for _ in range(evidence.PAIRS_OF_RUN):
                quiet, loaded = (
                    chance.gauss(0, 0.013) + chance.gauss(0, by_chance) for _ in range(2)
                )
                losses.append(truth + loaded - quiet)
            interval = evidence.Interval.of(losses)
            assert interval is not None
            held += interval.low <= truth <= interval.high
        self.assertGreater(held / runs, 0.935)
        self.assertLess(held / runs, 0.965)

    def test_room_on_the_disk(self):
        self.assertAlmostEqual(evidence.space_needed(50, 100, 2), 290)
        self.assertEqual(evidence.space_needed(50, 100, -1), 50)


class HeightsAndVotes(unittest.TestCase):
    def consensus(self) -> evidence.Consensus:
        found = evidence.Consensus()
        self.log(found, range(1, 11))
        return found

    @staticmethod
    def log(found: evidence.Consensus, slots: range):
        def event(name: str, at: float, kind: str, **more: Any):
            line = {"id": "s", "events": [{"ts": at, "event": {"@type": kind, **more}}]}
            found.read(name, json.dumps({"@type": "consensus.stats.events", **line}).encode())

        for slot in slots:
            block = {"id": {"workchain": -1, "seqno": 100 + slot}}
            for name in ("v1", *OTHERS):
                at = {"id": {"slot": slot}}
                event(name, slot, "consensus.stats.candidateReceived", block=block, **at)
                event(name, slot + 0.2, "consensus.stats.blockAccepted", **at)
                if name != "v1" or slot % 2:
                    vote = {"@type": "consensus.simplex.finalizeVote", **at}
                else:
                    vote = {"@type": "consensus.simplex.skipVote", "slot": slot}
                event(name, slot + 0.1, "consensus.simplex.stats.voted", vote=vote)

    @staticmethod
    def chain() -> evidence.Chain:
        """A look at the heights each second, and with each a new block until the tenth."""
        chain = evidence.Chain()
        for at in range(30):
            height = min(100 + at, 110)
            chain.seen(at + 0.5, height, bytes([height]), height)
        return chain

    def certificate(self, found: evidence.Consensus, slot: int, height: int, *names: str):
        """A block with a final certificate, that nobody has accepted."""
        block = {"id": {"workchain": -1, "seqno": height}}
        vote = {"@type": "consensus.simplex.finalizeVote", "id": {"slot": slot}}
        for place, name in enumerate(names or ("v1", *OTHERS)):
            for at, event in (
                (slot, {"@type": "consensus.stats.candidateReceived", "block": block}),
                (slot + 0.1 + place, {"@type": "consensus.simplex.stats.certObserved"}),
            ):
                event |= {"id": {"slot": slot}} if "block" in event else {"vote": vote}
                line = {"id": "s", "events": [{"ts": at, "event": event}]}
                found.read(name, json.dumps({"@type": "consensus.stats.events", **line}).encode())

    def test_the_last_block_of_a_session(self):
        """Nobody writes that it accepted that one, because the session ends before."""
        found = self.consensus()
        self.assertFalse(found.holds({-1: range(105, 112)}))
        self.certificate(found, 11, 111)
        self.assertTrue(found.holds({-1: range(105, 112)}))
        self.assertEqual(found.made()[("s", 11)], 11.1)
        period = found.period("v1", OTHERS, 4, 12, {-1: range(105, 112)})
        self.assertEqual((len(period.votes), period.votes[-1]), (8, math.inf))
        # A block between others, or two at the end, are no end of a session.
        self.certificate(found, 12, 112)
        self.assertFalse(found.holds({-1: range(105, 113)}))
        self.assertFalse(found.holds({-1: range(105, 112)}))
        found = self.consensus()
        found.accepted = {slot: at for slot, at in found.accepted.items() if slot[1] != 7}
        self.certificate(found, 7, 107)
        self.assertFalse(found.holds({-1: range(105, 111)}))

    def test_a_certificate_for_a_block_that_was_accepted_before(self):
        found = self.consensus()
        self.certificate(found, 11, 110)
        self.assertEqual(found.made(), found.accepted)

    def test_whose_certificates_come_later(self):
        found = self.consensus()
        found.sessions["s"] = evidence.Session(
            slots_per_window=2, leaders=4, places={"v1": 1, "v2": 0, "v3": 2, "v4": 3}
        )
        for slot in range(1, 11):
            # The order in which they have it: v1 is the second or the last.
            names = ("v2", "v1", "v3", "v4") if slot % 2 else ("v2", "v3", "v4", "v1")
            self.certificate(found, slot, 100 + slot, *names)
        period = found.period("v1", OTHERS, 0.5, 20, {-1: range(101, 111)})
        for values, wanted in (
            (period.finals, [0.1] * 10),
            (period.finals_of["own"], [1.1, 3.1] * 5),
            (period.finals_of["last"], [3.1, 2.1] * 5),
            # Its windows are the slots 2 and 3, and 10 and 11.
            (period.finals_of["led"], [0.1] * 3),
            (period.finals_of["not_led"], [0.1] * 7),
        ):
            self.assertEqual([round(value, 6) for value in values], wanted)
        # One that never got it is later than all others.
        del found.final_by["v3"][("s", 5)]
        period = found.period("v1", OTHERS, 0.5, 20, {-1: range(101, 111)})
        self.assertEqual(period.finals_of["last"].count(math.inf), 1)
        told = dict(evidence.certificates(period, evidence.Period()))
        self.assertEqual(len(told), 4)
        self.assertEqual(set(told.values()), {"not measured"})
        slower = replace(
            period, finals_of={k: [2 * x for x in v] for k, v in period.finals_of.items()}
        )
        told = dict(evidence.certificates(period, slower))
        own = told["from a candidate to the final certificate, p95, until v1 has the certificate"]
        self.assertEqual(own, "3.1 without, 6.2 with load, x2.00")

    def test_heights_come_from_the_chain(self):
        chain = self.chain()
        self.assertEqual(chain.heights(-1, 2.5, 8.6), range(103, 109))
        self.assertEqual(chain.heights(-1, 15, 20), range(111, 111))

    def test_the_top_at_a_time(self):
        chain = self.chain()
        self.assertEqual(chain.top_by(8.6), 108)
        self.assertEqual(chain.top_by(8), 107)
        # Nobody looked for a while before, or ever.
        self.assertIsNone(chain.top_by(40))
        self.assertIsNone(evidence.Chain().top_by(5))

    def test_what_a_node_without_a_way_to_anybody_applies(self):
        """It was stopped when the chain had block 292."""
        cases: list[tuple[str, int | None, int | None, int | None, bool | None]] = [
            ("it stands", 292, 290, 290, True),
            ("it had the last one itself", 292, 292, 292, True),
            ("one that came after its stop", 292, 293, 293, False),
            ("many", 292, 300, 1900, False),
            ("it still goes on", 292, 291, 292, False),
            ("its first look is missing", 292, None, 292, None),
            ("and it is too high", 292, None, 293, False),
            ("its last look is missing", 292, 292, None, None),
            ("nobody saw the chain", None, 292, 292, None),
            ("but it goes on", None, 291, 292, False),
        ]
        for name, top, low, high, wanted in cases:
            before, after = (evidence.Progress(0, n, n) if n else None for n in (low, high))
            with self.subTest(name):
                self.assertIs(evidence.got_nothing(top, before, after), wanted)
        shards = evidence.Progress(0, 292, 290), evidence.Progress(1, 292, 291)
        self.assertIs(evidence.got_nothing(292, *shards), False)

    def test_an_edge_that_nobody_saw(self):
        chain = self.chain()
        self.assertIsNone(chain.heights(-1, 0.2, 8))
        for late in (32.5, 40):
            self.assertIsNone(chain.heights(-1, 5, late))
        self.assertIsNone(evidence.Chain().heights(-1, 5, 8))
        self.assertIsNone(evidence.Chain().behind([], 5, 8, 60))
        holed = evidence.Chain()
        for at in range(30):
            if at not in (3, 4, 5):
                holed.seen(at, 100 + at, bytes([at]), at)
        # The hole is within, just before the start, and just before the end.
        for start, end in ((0, 20), (5.8, 20), (0, 5.8)):
            with self.subTest((start, end)):
                self.assertIsNone(holed.heights(-1, start, end))
        self.assertEqual(holed.heights(-1, 7, 20), range(108, 121))

    def test_late_lines_at_the_edges(self):
        """The logs have only the middle at first. The blocks at both edges count all the same,
        and the lines that come later change nothing about how many there are."""
        heights = self.chain().heights(-1, 0.5, 20)
        assert heights is not None
        self.assertEqual(heights, range(101, 111))
        store = {height: 103 <= height <= 108 for height in heights}
        found = evidence.Consensus()
        for part, unlogged in ((range(3, 9), {101, 102, 109, 110}), (range(1, 11), set[int]())):
            self.log(found, part)
            self.assertEqual(set(heights) - found.slots(-1).keys(), unlogged)
            self.assertIs(found.holds({-1: heights}), not unlogged)
            tally = evidence.tally(heights, (), unlogged, [store] * 3)
            self.assertEqual((tally.total, tally.counted), (30, 18))
            self.assertAlmostEqual(tally.least, 0.4)
            period = found.period("v1", OTHERS, 0, 20, {-1: heights})
            self.assertEqual(period.receive_to_vote is None, bool(unlogged))
        self.assertFalse(found.holds({-1: None}))
        # Certificates that nobody has at the edges are missing, not gone.
        middle = {height: True for height in range(103, 109)}
        self.assertEqual(evidence.tally(heights, (), (), [middle]).unknown, 4)

    def test_final_votes(self):
        found = self.consensus()
        self.assertEqual(sorted(slot for _, slot in found.decided["v1"]), [1, 3, 5, 7, 9])
        self.assertEqual(len(found.decided["v2"]), 10)
        self.assertFalse(found.voted["v1"])
        self.assertEqual(found.unread, 0)

    def test_forget(self):
        found = self.consensus()
        found.forget(8)
        self.assertEqual(list(found.slots(-1)), [108, 109, 110])
        for left in (found.accepted, found.blocks, found.received["v1"], found.decided["v2"]):
            self.assertEqual(sorted(slot for _, slot in left), [8, 9, 10])


class PackagesThatGrow(unittest.TestCase):
    def test_each_entry_once(self):
        data, _ = Archives.packed(b"one", b"two", b"three")
        every = [name for name, _ in evidence.package(data)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "archive" / "a.pack"
            path.parent.mkdir()
            growing = evidence.Growing(Path(directory))
            found: list[str] = []
            for end in (0, 3, 4, 10, 200, len(data) - 1, len(data), len(data)):
                _ = path.write_bytes(data[:end])
                new = [name for name, _ in growing.entries()]
                self.assertEqual(new, every[len(found) : len(found) + len(new)])
                found += new
            self.assertEqual(found, every)
            # It is removed by the node, and another one comes.
            path.unlink()
            _ = path.with_name("b.pack").write_bytes(data)
            self.assertEqual([name for name, _ in growing.entries()], every)

    def test_what_is_no_package(self):
        with tempfile.TemporaryDirectory() as directory:
            _ = (Path(directory) / "a.pack").write_bytes(b"something else")
            self.assertEqual(list(evidence.Growing(Path(directory)).entries()), [])


class Archives(unittest.TestCase):
    def test_whole_ones_begin_where_a_key_block_was(self):
        starts = (0, 100, 146, 246, 346, 446)
        names = [f"archive.{n:05}{of}.pack" for n in starts for of in ("", ".0_8000000000000000")]
        whole = evidence.whole_archives([*names[::-1], "archive.00546.index", "key.pack"], 0, 100)
        # The one from 100 has only 46 blocks, and the last one may still grow.
        self.assertEqual(whole, [146, 246, 346])
        self.assertEqual(evidence.whole_archives(names, 146, 100), [246, 346])
        self.assertEqual(evidence.whole_archives([], 0, 100), [])

    def test_a_chain_that_goes_on_without_new_packages_ends_the_wait(self):
        height = 300

        async def more():
            nonlocal height
            height += 1
            await asyncio.sleep(0)

        def made() -> list[int]:
            names = [f"archive.{n:05}.pack" for n in (0, 100, 200)]
            return evidence.whole_archives(names, -1, 100)

        async def run(wanted: int, seconds: float, more: Any):
            # Without a limit of its own this would hang and not fail.
            await asyncio.wait_for(evidence.until_enough(made, more, wanted, seconds), 10)

        with self.assertRaises(evidence.NoArchives) as caught:
            asyncio.run(run(10, 0.2, more))
        self.assertGreater(height, 310)
        self.assertIn("2 of 10 archives", str(caught.exception))
        # Also if what makes them never comes back.
        with self.assertRaises(evidence.NoArchives):
            asyncio.run(run(10, 0.2, asyncio.Event().wait))
        # That is no verdict, and never a good one.
        for verdicts, wanted in ((["PASS"], "NOT DECIDED"), (["PASS", "FAIL"], "FAIL")):
            self.assertEqual(evidence.outcome(verdicts, caught.exception), wanted)
        asyncio.run(run(2, 0.2, more))

    @staticmethod
    def packed(*contents: bytes) -> tuple[bytes, list[str]]:
        data, names = struct.pack("<I", evidence.PACKAGE), []
        for seqno, content in enumerate(contents, 1):
            digest = hashlib.sha256(content).hexdigest().upper()
            names.append(f"(-1,8000000000000000,{seqno}):{'A' * 64}:{digest}")
            for name in (f"block_{names[-1]}", f"proof_{names[-1]}"):
                first = evidence.ENTRY | len(name) << 16
                data += struct.pack("<II", first, len(content)) + name.encode() + content
        return data, names

    def test_right(self):
        data, names = self.packed(b"one", b"two")
        self.assertEqual(evidence.block_ids(data), names)
        self.assertEqual(evidence.archive_problems(data, names), [])

    def test_wrong(self):
        data, names = self.packed(b"one", b"two")
        spoilt = data.replace(b"two", b"twO")
        for what, found, wanted in (
            ("content", spoilt, names),
            ("a block too few", self.packed(b"one")[0], names),
            ("a block too many", data, names[:1]),
            ("cut", data[:-1], names),
            ("empty", b"", names),
        ):
            with self.subTest(what):
                self.assertTrue(evidence.archive_problems(found, wanted))


class CountsOfTheLoad(unittest.TestCase):
    @staticmethod
    def line(at: float, count: int) -> str:
        counts = {"asked": count, "failed": 0}
        return json.dumps({"at": at, "slices": counts, "blocks": counts})

    def test_counts(self):
        lines = [self.line(at, 10 * at) for at in range(61)]
        self.assertEqual((evidence.grown(lines, 10, 50) or {})["slices asked"], 410)

    def test_a_new_overlay_begins_at_zero(self):
        lines = [self.line(at, 10 * (at if at < 30 else at - 30)) for at in range(61)]
        self.assertEqual((evidence.grown(lines, 10, 50) or {})["slices asked"], 200 + 200)

    def test_a_silent_client(self):
        self.assertIsNone(evidence.grown([], 10, 50))
        self.assertIsNone(evidence.grown([self.line(at, at) for at in range(30)], 10, 50))


class DownloadsInALog(unittest.TestCase):
    LINE = (
        b"[ 4][t 2][2026-12-30 09:00:0%d.500000][download-route.cpp:158]\t"
        b"asking for %s in the %s network from %s"
    )

    def test_each_line_is_a_download(self):
        lines = [
            self.LINE % (1, b"block (0,8000000000000000,7):AB:CD", b"internal", b"F00D\x1b[0m"),
            self.LINE % (2, b"the blocks after (-1,8,7)", b"public", b"BEEF"),
            b"something else is asking for nothing",
            b"[ 4][t 2][2026-12-30 09:00:01.500000] another line",
        ]
        self.assertEqual(
            evidence.asks_in(lines),
            [
                evidence.Ask(
                    1798621201.5, "block (0,8000000000000000,7):AB:CD", "internal", "F00D"
                ),
                evidence.Ask(1798621202.5, "the blocks after (-1,8,7)", "public", "BEEF"),
            ],
        )

    def test_the_time_that_was_lost_inside(self):
        def ask(at: float, what: str, network: str) -> evidence.Ask:
            return evidence.Ask(at, what, network, "x")

        asks = [
            ask(7, "a", "public"),
            ask(1, "a", "internal"),
            ask(3, "a", "internal"),
            # Only one of the two networks was asked for these.
            ask(2, "b", "public"),
            ask(2, "c", "internal"),
            # The same thing once more, now without the members.
            ask(9, "a", "public"),
            ask(4, "d", "internal"),
            ask(4.5, "d", "public"),
        ]
        self.assertEqual(evidence.lost_inside(asks), [0.5, 6])
        self.assertEqual(evidence.lost_inside([]), [])

    HANDED = [
        # A block that the consensus had handed over before the download of it ended.
        "12:00:01.000000100][a.cpp:62][!apply(-1,8000000000000000,5)]\t"
        "running apply_block for (-1,8000000000000000,5)",
        "12:00:01.000000200][a.cpp:116][!apply(-1,8000000000000000,5)]\talready received",
    ]

    @staticmethod
    def one(
        seqno: int,
        *,
        storing: str = "02",
        finished: str = "03",
        ended: str = "04",
        root: str = "AB",
    ) -> list[str]:
        """The lines of the download of one block. The times are seconds of the same minute."""
        actor, mc = f"[!apply(-1,8000000000000000,{seqno})]", "w=-1 s=9223372036854775808 seq="
        name = base64.b64encode(b"\xab" * 32).decode()
        return [
            f"12:00:{storing}.100000000][a.cpp:1]{actor}\tstoring block data",
            f"12:00:{finished}.100000000][a.cpp:1]{actor}\tsuccessfully finishing apply block query "
            + f"for (-1,8000000000000000,{seqno}):{root * 32}:{'CD' * 32} in 0.1 s",
            f"12:00:{ended}.100000000][d.cpp:1][!d]\tDownloaded block [ {mc}{seqno} {name} {name} ]",
            f"12:00:{ended}.200000000][d.cpp:1][!d]\tdownloaded next blocks after "
            + f"[ {mc}{seqno - 1} ] from abc+/= up to [ {mc}{seqno} ]",
        ]

    @staticmethod
    def fetched(lines: Iterable[str], level: int = 4) -> list[tuple[int, str]] | None:
        whole = (f"[ {level}][t 1][2026-12-30 {line}\x1b[0m\n".encode() for line in lines)
        found = evidence.fetched_in(whole)
        return None if found is None else [(one.seqno, one.member) for one in found]

    def test_a_block_that_came_by_a_download(self):
        good = [(5, "abc+/=")]
        self.assertEqual(self.fetched(self.one(5)), good)
        for lines in (
            # Handed over by somebody else, or applied before it was stored or after the download.
            [*self.HANDED, *self.one(5)[1:]],
            self.one(5, storing="05"),
            self.one(5, finished="05"),
            # Another block of the same height, and one that was never applied.
            self.one(5, root="EF"),
            [line for line in self.one(5) if "finishing" not in line],
            # The download did not end well.
            self.one(5)[:3],
            [*self.one(5)[:2], self.one(5)[3]],
            ["12:00:01.000000000] nothing"],
        ):
            with self.subTest(lines=lines):
                self.assertEqual(self.fetched(lines), [])
        # Several blocks in one answer.
        many = [line for n in (5, 6) for line in self.one(n)[:3]]
        last = self.one(6)[3].replace("seq=5 ]", "seq=4 ]")
        self.assertEqual(self.fetched([*many, last]), [*good, (6, "abc+/=")])
        # A log that names no blocks says nothing.
        self.assertIsNone(self.fetched(self.one(5), level=2))
        self.assertIsNone(self.fetched([]))

    def test_who_gave_the_blocks(self):
        def one(seqno: int, member: str) -> evidence.Fetched:
            return evidence.Fetched(seqno, "AB", member, 1)

        names = {"a=": "v2", "b=": "p", "c=": "v3"}
        for fetched, gap, wanted in (
            ([one(5, "a="), one(6, "b=")], range(5, 9), True),
            ([one(6, "b="), one(7, "z=")], range(5, 9), False),
            # Blocks from before or after it was away do not count.
            ([one(4, "a="), one(9, "c=")], range(5, 9), False),
            ([], range(5, 9), False),
            (None, range(5, 9), None),
            ([one(5, "a=")], range(5, 5), None),
        ):
            row = evidence.Row("R1", "")
            evidence.judge_fetched(row, "x", gap, fetched, names, ["v2", "v3"])
            with self.subTest(fetched=fetched, gap=gap):
                self.assertIs(row.checks[0].good, wanted)
        self.assertEqual(evidence.root_of("(-1,8000000000000000,5):ab:CD"), "AB")

    def test_what_a_console_says(self):
        text = (
            "status=ok block=7 dial_only=no\nrelay=AB address=1.2.3.4:5 usable=yes\n"
            "relay=CD address=none usable=no\nregistered=x configured=y reason=no_row\n"
            "state=public\nunmet=not-off: the console said off=1\nunmet=waiting: 5 of 60 s\n"
        )
        found = evidence.fields_of(text)
        self.assertEqual(found["status"], ["ok"])
        self.assertEqual((found["relay"], found["usable"]), (["AB", "CD"], ["yes", "no"]))
        self.assertEqual((found["reason"], found["state"]), (["no_row"], ["public"]))
        self.assertEqual(found["unmet"], ["not-off", "waiting"])
        self.assertNotIn("off", found)
        self.assertEqual(evidence.fields_of("unknown query\n"), {})


class HowFar(unittest.TestCase):
    STATS: dict[str, str] = {
        "masterchainblock": "(-1,8000000000000000,120):AB:CD",
        "shardclientmasterchainseqno": "90",
    }

    def test_both_are_read(self):
        read = evidence.Progress.read
        self.assertEqual(read(7, self.STATS), evidence.Progress(7, 120, 90))
        for missing in self.STATS:
            self.assertIsNone(read(7, {k: v for k, v in self.STATS.items() if k != missing}))
        self.assertIsNone(read(7, self.STATS | {"masterchainblock": "(0,8000000000000000,9):A:B"}))

    def test_a_shard_client_that_stands(self):
        """The masterchain is level and the shards are not. One must not stand for the other."""
        others = [evidence.Progress(10, 120, 119)] * 3
        level = evidence.level_with(evidence.Progress(10, 120, 90), others, 5)
        self.assertEqual(level, {"masterchain": True, "shards": False})
        level = evidence.level_with(evidence.Progress(10, 90, 90), others, 5)
        self.assertEqual(level, {"masterchain": False, "shards": False})
        level = evidence.level_with(evidence.Progress(10, 115, 115), others, 5)
        self.assertEqual(level, {"masterchain": True, "shards": True})

    def test_what_was_not_read_at_that_time(self):
        good = evidence.Progress(10, 120, 120)
        unknown = {"masterchain": None, "shards": None}
        for own, others, since in (
            (None, [good], 5),
            (good, [], 5),
            (good, [good, None], 5),
            (good, [good], 10),
            (good, [good, evidence.Progress(6, 80, 80)], 5),
        ):
            self.assertEqual(evidence.level_with(own, others, since), unknown)


MC = "(-1,8000000000000000,5):A:B"
SHARD = "(0,8000000000000000,5):A:B"


class AnswersOfMembers(unittest.TestCase):
    @staticmethod
    def begin(number: int, at: float, **more: object) -> str:
        record: dict[str, object] = {
            "query": number,
            "at": at,
            "function": 7,
            "block": MC,
            "next": False,
            "ordered": "",
        }
        return json.dumps(record | more)

    @staticmethod
    def end(number: int, at: float, outcome: str = "served", applied: str = "") -> str:
        record = {"end": number, "at": at, "applied": applied, "outcome": outcome, "bytes": 1}
        return json.dumps(record)

    @staticmethod
    def mark(name: str, queries: int) -> str:
        return json.dumps({"mark": name, "at": 0, "queries": queries})

    def whole(self) -> list[str]:
        return [
            self.begin(1, 1),
            self.mark("a", 1),
            self.end(1, 2),
            self.begin(2, 3),
            self.begin(3, 4),
            self.end(3, 5),
            self.end(2, 6, "refused"),
            self.mark("b", 3),
            self.begin(4, 7),
        ]

    @staticmethod
    def read(lines: list[str], end: str = "\n") -> list[evidence.Answer] | None:
        return evidence.read_answers("v1", "\n".join(lines) + end, "a", "b")

    def test_what_is_known_before_the_last_mark(self):
        lines = self.whole()
        known = evidence.answers_until_now("v1", "\n".join(lines[:-2]) + "\n", "a")
        self.assertEqual([a.outcome for a in known], ["refused", "served"])
        # The end of the second is not there yet, and the last line is not whole.
        for text in ("\n".join(lines[:6]) + "\n", "\n".join(lines[:7])[:-5]):
            self.assertEqual(evidence.answers_until_now("v1", text, "a"), [])
        self.assertEqual(evidence.answers_until_now("v1", "", "a"), [])

    def test_between_two_marks(self):
        found = self.read(self.whole())
        assert found is not None
        self.assertEqual([(a.asked, a.done) for a in found], [(3, 6), (4, 5)])
        self.assertEqual(self.read([self.mark("a", 0), self.mark("b", 0)]), [])

    def test_every_line_between_them_counts(self):
        """Without any one of them nobody knows how many requests there were."""
        whole = self.whole()
        for i in (1, 3, 4, 5, 6, 7):
            self.assertIsNone(self.read(whole[:i] + whole[i + 1 :]), whole[i])
            self.assertIsNone(self.read(whole[:i] + [whole[i]] + whole[i:]), whole[i])
        # The beginning of the last one is missing, and none came after it.
        self.assertIsNone(self.read([*whole[:4], *whole[5:8]]))
        self.assertIsNone(self.read([]))
        self.assertIsNone(evidence.read_answers("v1", "", "a", "b"))

    def test_a_line_that_cannot_be_read(self):
        whole = self.whole()
        self.assertIsNone(self.read(whole, end=""))
        self.assertIsNone(self.read([*whole, whole[-1][:-5]]))
        self.assertIsNone(self.read([*whole, "7"]))
        without = json.loads(whole[5])
        del without["applied"]
        self.assertIsNone(self.read([*whole[:5], json.dumps(without), *whole[6:]]))

    def test_a_member_that_began_anew(self):
        self.assertIsNone(self.read([*self.whole()[:4], *self.whole()[:1], *self.whole()[4:]]))
        # Started again before it was asked anything more: that is not "no requests".
        self.assertIsNone(self.read([*self.whole()[:3], self.mark("b", 0)]))

    @staticmethod
    def answer(asked: float, done: float, outcome: str, **more: Any) -> evidence.Answer:
        values: dict[str, Any] = {
            "function": 7,
            "block": MC,
            "next": False,
            "ordered": "",
            "applied": "",
        }
        return evidence.Answer("v1", asked, done, outcome=outcome, **(values | more))

    def test_one_item(self):
        (item,) = evidence.items(
            [
                self.answer(10, 11, "refused"),
                self.answer(12, 13, "empty"),
                self.answer(14, 15.5, "served"),
                self.answer(16, 17, "refused"),
                self.answer(18, 19, "served"),
            ]
        )
        self.assertEqual(item, evidence.Item("masterchain", 5, 1, 1, 5.5, None))
        self.assertTrue(item.not_at_once)

    def test_items_are_told_apart(self):
        found = evidence.items(
            [
                self.answer(1, 2, "served"),
                self.answer(1, 2, "announced", function=8),
                self.answer(1, 2, "refused", block=SHARD),
            ]
        )
        self.assertEqual([i.chain for i in found], ["masterchain", "masterchain", "shard"])
        self.assertEqual([i.took for i in found], [1, 1, None])
        self.assertEqual([i.not_at_once for i in found], [False, False, True])

    def test_what_the_rehearsal_spoilt_was_not_served(self):
        for fault in ("wrong", "late"):
            (item,) = evidence.items([self.answer(1, 2, "served", ordered=fault, applied=fault)])
            self.assertIsNone(item.took)
            self.assertEqual((item.refused, item.not_at_once), (0, True))

    def test_what_was_only_to_be_spoilt_was_served(self):
        answer = self.answer(1, 2, "served", ordered="wrong")
        self.assertTrue(answer.usable)
        self.assertEqual(evidence.items([answer])[0].took, 1)

    def test_only_the_limits_count_as_refusal(self):
        (item,) = evidence.items([self.answer(1, 2, "refused", applied="refused")])
        self.assertEqual(item.refused, 0)

    def test_at_once(self):
        together = [self.answer(a, a + 2, "empty") for a in (1, 2, 3, 3.5, 9)]
        self.assertEqual(evidence.most_at_once(together), 3)
        after = [self.answer(1, 2, "empty"), self.answer(2, 3, "empty")]
        self.assertEqual(evidence.most_at_once(after), 1)
        refused = [self.answer(1, 3, "empty"), *[self.answer(2, 2, "refused")] * 2]
        self.assertEqual(evidence.most_at_once(refused), 3)
        self.assertEqual(evidence.most_at_once([]), 0)

    def test_what_was_held_back_counts_while_the_node_waits(self):
        next_ones, block = -136149440, -1542780418

        def late(times: Iterable[float], function: int, applied: str = "late") -> int:
            held = [
                self.answer(a, a + 12, "served", applied=applied, function=function) for a in times
            ]
            (item,) = evidence.items(held)
            return item.at_once

        self.assertEqual(late((0, 5, 10), next_ones), 1)
        # A request may arrive a little earlier than the one before it is given up.
        self.assertEqual(late((0, 4.9, 9.8), next_ones), 2)
        self.assertEqual(late((0, 5.1, 10.2), block), 2)
        # So many at the same moment are too many, whatever is done to the answers.
        for function in (next_ones, block, 7):
            self.assertEqual(late((0, 0, 0), function), 3)
        # Of others only the beginning is known, and of answers that were not held back the end.
        self.assertEqual(late((0, 5, 10), 7), 1)
        self.assertEqual(late((0, 5, 10), next_ones, applied=""), 3)
        # One that ended sooner is not open for longer.
        self.assertEqual(
            self.answer(0, 2, "failed", applied="late", function=block).open_until(), 2
        )

    def test_a_block_has_half_the_time_with_two_networks(self):
        block, key_blocks = evidence.BLOCK, 734223138

        def late(back: float | None, *times: float, function: int = block) -> int:
            held = [
                self.answer(a, a + 12, "served", applied="late", function=function) for a in times
            ]
            (item,) = evidence.items(held, back=back)
            self.assertEqual(evidence.most_at_once(held, back), item.at_once)
            return item.at_once

        # Members get five seconds, then the public network is asked.
        self.assertEqual(late(100, 100, 107.1, 114.2), 1)
        self.assertEqual(late(None, 100, 107.1, 114.2), 2)
        self.assertEqual(late(100, 100, 104.9), 2)
        # One that went out before the return keeps its time.
        self.assertEqual(late(100, 99, 107.1), 2)
        # Those for the next key blocks end after a second, before and after it.
        self.assertEqual(late(100, 90, 93.1, 96.7, 100.2, 103.3, function=key_blocks), 1)
        self.assertEqual(late(100, 100, 100.9, function=key_blocks), 2)

    def test_an_unknown_wait(self):
        self.assertTrue(self.answer(0, 12, "served", applied="late").unknown_wait)
        self.assertFalse(self.answer(0, 12, "served").unknown_wait)
        known = self.answer(0, 12, "served", applied="late", function=evidence.BLOCK)
        self.assertFalse(known.unknown_wait)

    def test_the_next_change_of_the_sessions(self):
        self.assertEqual(evidence.next_change(1000, 250), 1250)
        self.assertEqual(evidence.next_change(1249.9, 250), 1250)
        self.assertEqual(evidence.next_change(1250.1, 250), 1500)

    def test_the_numbers_of_the_functions(self):
        """They are the checksums of the lines in the scheme."""
        waits: dict[int, int] = {}
        names = {
            "downloadBlockFull": 10,
            "downloadNextBlockFull": 5,
            "downloadNextBlocksFull": 5,
            "prepareBlockProof": 1,
            "prepareKeyBlockProof": 1,
            "downloadBlockProof": 3,
            "downloadKeyBlockProof": 3,
            "downloadBlockProofLink": 3,
            "downloadKeyBlockProofLink": 3,
            "getNextKeyBlockIds": 1,
        }
        scheme = Path(__file__).parents[2] / "tl/generate/scheme/tos_api.tl"
        for line in scheme.read_text().splitlines():
            name = line.partition(" ")[0].removeprefix("tosNode.")
            if name in names:
                text = line.strip().removesuffix(";").replace("(", "").replace(")", "")
                number = zlib.crc32(text.encode())
                waits[number - (number >> 31 << 32)] = names[name]
        self.assertEqual(waits, evidence.ASKER_WAITS)

    def test_members_are_asked_after_the_return(self):
        before = self.answer(104, 105, "refused")
        after = self.answer(106, 107, "refused")
        self.assertEqual(evidence.asked_after([before, after], 100, 130), (1, True))
        self.assertEqual(evidence.asked_after([before], 100, 130), (0, False))
        # The run ended before it could have asked.
        self.assertEqual(evidence.asked_after([before], 100, 110), (0, None))
        self.assertEqual(evidence.asked_after(None, 100, 130), (None, None))

    @staticmethod
    def download(block: str = SHARD, route: str = "internal", at: float = 4) -> evidence.Download:
        return evidence.Download(block, route, at, at + 1)

    def test_served_is_not_yet_applied(self):
        """The node may have thrown the answer away and got the block in a broadcast."""
        served = self.answer(1, 3, "served", block=SHARD)
        (item,) = evidence.items([served])
        self.assertEqual((item.took, item.applied), (2, None))
        (item,) = evidence.items([served], [self.download()])
        self.assertEqual(item.applied, 4)

    def test_the_time_of_a_pause_is_no_wait_for_an_answer(self):
        """The node stood from 100 to 130. Only that is left out, and nothing before or after it."""
        watch = evidence.Watch()
        watch.is_back(0)
        watch.leaves(100)
        watch.is_back(130)
        for what, asked, applied, wanted in (
            ("asked just before the pause", 99.9, 131, 1.1),
            ("it waited long before the pause", 80, 145, 35),
            ("it waited long after the pause", 99.9, 165, 35.1),
            ("all of it before the pause", 60, 99, 39),
            ("all of it after the pause", 130.5, 170, 39.5),
        ):
            with self.subTest(what):
                served = self.answer(asked, applied - 1, "served", block=SHARD)
                came = [self.download(at=applied - 1)]
                (item,) = evidence.items([served], came, watch=watch)
                self.assertAlmostEqual(item.applied or 0, wanted)
                (item,) = evidence.items([served], came)
                self.assertAlmostEqual(item.applied or 0, applied - asked)

    def test_a_download_from_somewhere_else(self):
        served = self.answer(1, 3, "served", block=SHARD)
        for other in (
            self.download(route="public"),
            self.download(block=SHARD.replace(",5)", ",6)")),
            self.download(block=MC),
            self.download(at=0.5),
            self.download(at=30),
        ):
            self.assertFalse(evidence.came_from(other, served), other)
        for useless in (
            self.answer(1, 3, "empty", block=SHARD),
            self.answer(1, 3, "announced", block=SHARD),
            self.answer(1, 3, "served", block=SHARD, applied="wrong"),
        ):
            self.assertFalse(evidence.came_from(self.download(), useless), useless)

    def test_the_blocks_after_one(self):
        served = self.answer(1, 3, "served", next=True)
        for seqno, good in ((5, False), (6, True), (15, True), (16, False)):
            block = MC.replace(",5)", f",{seqno})")
            self.assertEqual(evidence.came_from(self.download(block), served), good)
        self.assertFalse(evidence.came_from(self.download(SHARD.replace(",5)", ",6)")), served))

    def test_the_downloads(self):
        line = json.dumps(
            {"block": SHARD, "route": "public", "downloaded": 4, "stored": 4.5, "applied": 5}
        )
        self.assertEqual(evidence.read_downloads(line + "\n"), [self.download(route="public")])
        self.assertEqual(evidence.read_downloads(""), [])
        self.assertIsNone(evidence.read_downloads(line))
        self.assertIsNone(evidence.read_downloads(line + "\n{}\n"))


class TheWayInWithoutARelay(unittest.TestCase):
    """The last validator is back at 100."""

    def judge(self, node: evidence.PublicNode, now: float = 200) -> list[bool | None]:
        row = evidence.Row("A8", "")
        evidence.judge_way_in(row, node, 100, now)
        return [check.good for check in row.checks if "without a limit" not in check.limit]

    def node(self, sent: list[evidence.Sent], **more: Any) -> evidence.PublicNode:
        good: dict[str, Any] = {
            **{"ready": 100, "blocks": list(range(100, 200)), "seen": list(range(100, 200))},
            "in_step": True,
        }
        return evidence.PublicNode("p", sent=sent, **{**good, **more})

    def messages(self, first: float, took: float | None = 1) -> list[evidence.Sent]:
        return [evidence.Sent(first + 5 * i, took) for i in range(evidence.ENOUGH)]

    def test_only_messages_after_the_limit_have_to_arrive(self):
        early = [evidence.Sent(at, math.inf) for at in (60, 99, 101, 109)]
        self.assertEqual(self.judge(self.node(early + self.messages(110))), [True] * 3)
        lost = evidence.Sent(110, math.inf)
        self.assertEqual(self.judge(self.node([lost, *self.messages(115)])), [False, True, True])

    def test_the_lost_ones_before_the_return_are_counted(self):
        row = evidence.Row("A8", "")
        early = [evidence.Sent(60, math.inf), evidence.Sent(80), evidence.Sent(99, 12)]
        evidence.judge_way_in(row, self.node(early), 100, 200)
        self.assertIn("lost by design", row.checks[0].what)
        self.assertEqual(row.checks[0].measured, "1 of 3, 1 not known, slowest 12 s")

    def test_too_few_messages_or_an_unknown_one_decide_nothing(self):
        self.assertIsNone(self.judge(self.node(self.messages(110)[1:]))[0])
        unknown = [*self.messages(110), evidence.Sent(165)]
        self.assertIsNone(self.judge(self.node(unknown))[0])
        # A lost one is one, whatever is not known of another.
        self.assertFalse(self.judge(self.node([*unknown, evidence.Sent(160, math.inf)]))[0])

    def test_messages_that_must_not_arrive(self):
        lost = math.inf
        for took, wanted in (
            ([lost, lost], True),
            ([lost, None], None),
            ([lost, 3.0], False),
            ([None, 3.0], False),
        ):
            self.assertEqual(evidence.none_arrived(took), wanted, took)

    def test_a_node_that_stands_still(self):
        sent = self.messages(110)
        for first, wanted in ((130, True), (132, False)):
            node = self.node(sent, blocks=[50, *range(first, 200)])
            self.assertEqual(self.judge(node), [True, wanted, True])
        # It stands still again later, and never comes back.
        node = self.node(sent, blocks=list(range(100, 160)), in_step=False)
        self.assertEqual(self.judge(node), [True, False, False])

    def test_where_nobody_could_look_nothing_is_decided(self):
        sent = self.messages(110)
        # No answer from 120 to 155, and then blocks again.
        times = [*range(100, 121), *range(155, 200)]
        node = self.node(sent, blocks=times, seen=times)
        self.assertEqual(self.judge(node), [True, None, True])
        # It was seen to stand still for 31 s, and then was not seen any more for a while.
        times = [*range(100, 121), *range(165, 200)]
        node = self.node(sent, blocks=times, seen=[*range(100, 152), *range(165, 200)])
        self.assertEqual(self.judge(node), [True, False, True])
        # The last answer said that it was in step, and that was long ago.
        times = list(range(100, 189))
        node = self.node(sent, blocks=times, seen=times)
        self.assertEqual(self.judge(node), [True, True, None])
        node = self.node(sent, blocks=times, seen=times, in_step=False)
        self.assertEqual(self.judge(node), [True, True, None])
        # Unless nobody looked any more, because all was decided.
        node = self.node(sent, blocks=times, seen=times, watched=190)
        self.assertEqual(self.judge(node, now=260), [True] * 3)

    def test_a_node_that_is_started_later_has_its_limits_from_then_on(self):
        before = [evidence.Sent(at, math.inf) for at in (110, 140, 159)]
        times = list(range(150, 230))
        node = self.node([*before, *self.messages(160)], ready=150, blocks=times, seen=times)
        self.assertEqual(self.judge(node, now=230), [True] * 3)
        never = self.node(before, ready=None, in_step=None)
        self.assertEqual(self.judge(never), [None] * 3)


class AStream(unittest.TestCase):
    def judged(
        self, sent: list[tuple[float, float | None]], changes: list[float | None]
    ) -> list[bool | None]:
        row = evidence.Row("A16", "")
        messages = [evidence.Sent(*message) for message in sent]
        evidence.judge_stream(row, "r2", messages, 60, 1, changes, 10)
        return [check.good for check in row.checks]

    @staticmethod
    def every_half_second(begin: float, end: float) -> list[tuple[float, float | None]]:
        return [(begin + i / 2, 1) for i in range(int((end - begin) * 2) + 1)]

    def test_all_have_to_arrive(self):
        sent = self.every_half_second(0, 40)
        for took, wanted in ((60, True), (math.inf, False), (None, None)):
            with self.subTest(took):
                self.assertEqual(self.judged([*sent, (40.5, took)], [15, 25]), [wanted, True])
        self.assertEqual(self.judged([], [15, 25]), [None, None])

    def test_it_has_to_send_across_every_change(self):
        cases: list[tuple[str, list[tuple[float, float]], list[float | None], bool | None]] = [
            ("from before to after", [(0, 40)], [15, 25], True),
            ("just long enough", [(5, 35)], [15, 25], True),
            ("it ends before the change", [(0, 14)], [15], None),
            ("it begins after the change", [(16, 40)], [15], None),
            ("it ends between two changes", [(0, 20)], [15, 25], None),
            ("it begins between two changes", [(20, 40)], [15, 25], None),
            ("it ends too soon after the last one", [(0, 30)], [15, 25], None),
            ("it begins too late before the first one", [(10, 40)], [15, 25], None),
            ("it is silent over the change", [(0, 14), (16, 40)], [15], None),
            ("a silence that does not matter", [(0, 40), (60, 70)], [15, 25], True),
            ("one change is not known", [(0, 40)], [15, None], None),
            ("none is", [(0, 40)], [], None),
        ]
        for name, parts, changes, wanted in cases:
            with self.subTest(name):
                sent = [message for part in parts for message in self.every_half_second(*part)]
                self.assertEqual(self.judged(sent, changes), [True, wanted])


class HowLong(unittest.TestCase):
    def test_only_what_was_missing_at_the_limit_is_too_late(self):
        for came, missing, wanted in (
            (105, None, 5),
            (160, 100, 60),
            (161, 160, 61),
            (161, 159, None),
            (161, None, None),
            (None, 160, math.inf),
            (None, 159, None),
            (None, None, None),
        ):
            with self.subTest(came=came, missing=missing):
                self.assertEqual(evidence.how_long(100, 60, came, missing), wanted)

    def test_the_slowest_of_several(self):
        for took, wanted in (
            ([1, 2], 2),
            ([1, None], None),
            ([math.inf, None], math.inf),
            ([61, None, 1], 61),
            ([], None),
        ):
            with self.subTest(took):
                self.assertEqual(evidence.slowest(took, 60), wanted)

    def test_what_was_seen_of_two(self):
        yes, no = True, False
        for first, second, wanted, left in (
            ([(110, yes)], [(120, yes)], 20, []),
            ([(110, yes)], [], None, ["v2"]),
            ([(110, yes)], [(159, no)], None, ["v2"]),
            ([(110, yes)], [(160, no)], math.inf, ["v2"]),
            ([], [(160, no)], math.inf, ["v1", "v2"]),
            # Once is enough, whatever comes later and whatever the other one says then.
            ([(110, yes), (115, no), (161, no)], [(105, no), (112, yes)], 12, []),
            ([(155, no), (161, yes)], [(112, yes)], None, []),
            ([(160, no), (161, yes)], [(112, yes)], 61, []),
            # Seen before the wait began.
            ([(90, yes)], [(95, yes)], 0, []),
        ):
            looks = evidence.Looks(("v1", "v2"), 100, 60)
            for name, seen in (("v1", first), ("v2", second)):
                for at, good in seen:
                    looks.add(name, at, good)
            with self.subTest(first=first, second=second):
                self.assertEqual(looks.took(), wanted)
                self.assertEqual(looks.open, left)

    def test_one_that_is_not_there_decides(self):
        for found, wanted in (
            ([True, True], True),
            ([True, None], None),
            ([False, None], False),
            ([], None),
        ):
            with self.subTest(found):
                self.assertIs(evidence.all_there(found), wanted)


class ManyNetworks(unittest.TestCase):
    """The pairs of run D from several networks, and what is joined from them."""

    @staticmethod
    def network(loss: float, slow: float = 1.0) -> list[Any]:
        """Two pairs of one network, which differ from each other but not from those of others."""
        pairs: list[Any] = []
        for number in range(evidence.PAIRS_OF_ONE):
            both: list[Any] = []
            for loaded in (False, True):
                late = 200 + round(1000 * (loss + (0.004 if number else -0.004)) if loaded else 0)
                factor = slow if loaded else 1.0
                period = evidence.Period(
                    [0.1 * factor] * 20,
                    100,
                    1,
                    {-1: [0.4] * 20, 0: [0.4] * 20},
                    {-1: 1.0, 0: 1.0},
                    [0.3 * factor] * 20,
                )
                look = evidence.Look(period, [0, 1], 0.9 if loaded else 0.1)
                tally = Tally(counted=1000 - late, late=late)
                both.append({"tally": asdict(tally), "look": asdict(look)})
            pairs.append(both)
        return pairs

    def results(self, loss: float = 0.0, slow: float = 1.0, lowered: float = 1.0) -> dict[str, Any]:
        results: dict[str, Any] = {}
        good = {"what": "x", "measured": "m", "limit": "l", "good": True, "red": False, "see": None}
        for number, (name, group) in enumerate(evidence.SUITES["cd"].items()):
            rows = [
                {"row": row, "title": row, "planned": True, "finished": True}
                | {"no_evidence": False, "checks": [good]}
                for row in group.rows
            ]
            if name == "c-archives":
                rows[1]["checks"] = [good, good | {"red": True}]
            if name == "c-delayed":
                rows.append(
                    {"row": "C1", "title": "", "planned": False, "finished": False}
                    | {"no_evidence": False, "checks": [good | {"red": True}]}
                )
            spread = 0.002 if number % 2 else -0.002
            factor = lowered if group.allowance == evidence.LOWERED_ALLOWANCE else slow
            pairs = self.network(loss + spread, factor) if group.kind == "d" else []
            result: dict[str, Any] = {"waits": {}, "programs": {}, "rows": rows}
            result |= {"pairs": pairs, "stopped": ""}
            result["driver"] = {"commit": "a" * 40, "plan": "p"}
            result["began"] = 1000.0 * group.wave if group.kind == "d" else None
            results[name] = result | {"result": "PASS", "red_controls": True, "programs_kept": True}
        # As they come from the files.
        return json.loads(json.dumps(results))

    def verdicts(self, results: dict[str, Any]) -> tuple[str, dict[str, str]]:
        joined = evidence.Joined("cd", results)
        rows = {name: row.verdict(with_red=True) for name, row in joined.rows.items()}
        self.assertEqual("ISOLATION_REHEARSAL_OK" in joined.text(), joined.verdict() == "PASS")
        return joined.verdict(), {name: v for name, v in rows.items() if v != "PASS"}

    def test_the_order(self):
        """At any time half of the networks have the load."""
        for suite, networks in (("look", 4), ("cd", 2 * evidence.NETWORKS)):
            orders = [g.order for g in evidence.SUITES[suite].values() if g.kind == "d"]
            self.assertEqual(len(orders), networks)
            for turn in zip(*orders, strict=True):
                self.assertEqual(sum(turn), networks / 2)
        one = evidence.balanced(1, 14, 2)
        self.assertEqual(one, evidence.balanced(1, 14, 2))
        self.assertNotEqual(one, evidence.balanced(2, 14, 2))

    def test_the_allowance_is_that_of_the_release(self):
        """It is read where the node has it. If it is not there, or twice, nothing is guessed."""
        line = "constexpr size_t k_default_ratelimit_heavy = 64;\n"
        self.assertEqual(evidence.default_allowance(f"a\n{line}b\n"), 64)
        self.assertEqual(evidence.HEAVY_ALLOWANCE, 64)
        for source in ("", line * 2, f"// {line}", line.replace("64", "kMany")):
            with self.assertRaises(ValueError):
                _ = evidence.default_allowance(source)

    def test_which_groups_give_less(self):
        """Half of the networks of run D give as little as the node accepts. The others of runs C, D
        and E give what they gave when they were measured, and all groups without that load what the
        release has by itself."""
        lowered = {
            name for name, g in evidence.GROUPS.items() if g.allowance == evidence.LOWERED_ALLOWANCE
        }
        wanted = {name for name in evidence.GROUPS if name.startswith(("l1-", "l2-", "less-"))}
        self.assertEqual(lowered, wanted)
        for name in evidence.GROUPS.keys() - lowered:
            group = evidence.GROUPS[name]
            under_load = group.kind in ("c", "d", "e")
            usual = evidence.FULL_ALLOWANCE if under_load else evidence.HEAVY_ALLOWANCE
            self.assertEqual(group.allowance, usual, name)

    def test_the_waves(self):
        """As many networks of one allowance as of the other in each, five at the most with those of
        run C. At any time one of each allowance has the load, and two networks have none: as many as
        it takes to say that the host stood. There is no third wave."""
        groups = evidence.SUITES["cd"]
        self.assertEqual({group.wave for group in groups.values()}, {1, 2})
        orders: list[tuple[bool, ...]] = []
        for wave in (1, 2):
            names = [name for name, group in groups.items() if group.wave == wave]
            self.assertLessEqual(len(names), 5)
            for allowance in (evidence.FULL_ALLOWANCE, evidence.LOWERED_ALLOWANCE):
                some = [
                    group.order
                    for name in names
                    if (group := groups[name]).kind == "d" and group.allowance == allowance
                ]
                self.assertEqual(len(some), 2)
                for turn in zip(*some, strict=True):
                    self.assertEqual(sum(turn), 1)
                orders += some
        self.assertEqual({len(order) for order in orders}, {evidence.PAIRS_OF_ONE})
        self.assertEqual(sum(map(len, orders)), 24)
        self.assertEqual(groups["c-delayed"].wave, 2)
        self.assertEqual({groups[name].kind for name in evidence.wave_of("d2-01")}, {"d"})

    def test_one_wave_alone_decides_nothing_of_the_load(self):
        """However good or bad it looks. The other one may not be left out."""
        for slow in (1.0, 1.3):
            for wave in (1, 2):
                results = {
                    name: result
                    for name, result in self.results(slow=slow, lowered=slow).items()
                    if evidence.GROUPS[name].wave == wave
                }
                joined = evidence.Joined("cd", results)
                self.assertEqual(joined.verdict(), "NOT DECIDED")
                for name in ("C1", "C1L"):
                    row = joined.rows[name]
                    self.assertEqual(row.verdict(with_red=True), "NOT DECIDED")
                    self.assertNotIn(evidence.WHOLE_NETWORK, [check.what for check in row.checks])

    def test_a_failure_of_either_wave_is_one_of_all(self):
        for name in ("d1-02", "d2-02"):
            results = self.results()
            for pair in results[name]["pairs"]:
                for period in (pair[1]["look"]["period"],):
                    period["longest"] = {"-1": 6.0, "0": 6.0}
            self.assertEqual(self.verdicts(results), ("FAIL", {"C1": "FAIL"}))

    DRIVER: Mapping[str, str] = {"commit": "a" * 40, "plan": "p"}

    def wave(self, campaign: evidence.Campaign, root: Path, wave: int, *left_out: str):
        """It begins, and all networks but these leave a result."""
        results = self.results(slow=1.3)
        for name in campaign.begin_wave(root, wave):
            (root / f"{wave}/{name}").mkdir()
            if name not in left_out:
                result = results[name] | {"run": name, "campaign": campaign.id}
                _ = (root / f"{wave}/{name}/result.json").write_text(json.dumps(result))

    @staticmethod
    def join(root: Path, *more: str) -> tuple[int, str, bool]:
        """What the program that joins says, with its status, and whether it wrote a result."""
        out = root / "joined.txt"
        command = [sys.executable, str(HERE / "isolation_join.py"), "--suite", "cd"]
        command += [*(more or ("--campaign", str(root))), "--out", str(out)]
        done = subprocess.run(command, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr, out.exists()

    def test_nothing_is_said_before_both_waves_have_begun(self):
        """Although what is there has failed."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            campaign = evidence.Campaign.begin("cd", root, self.DRIVER)
            # Not in another order either.
            with self.assertRaises(evidence.NoCampaign):
                _ = campaign.begin_wave(root, 2)
            for wave in (0, 1):
                if wave:
                    self.wave(campaign, root, wave)
                code, said, written = self.join(root)
                self.assertEqual((code, written), (2, False))
                self.assertIn("nothing is said before all waves have begun", said)
                self.assertNotIn("FAIL", said)
            self.wave(campaign, root, 2)
            code, said, written = self.join(root)
            self.assertEqual((code, written), (1, True))
            self.assertRegex(said, "FAIL +C1 ")

    def test_a_wave_that_did_not_come_to_its_end(self):
        """It has begun, so it is not run again. What it did not leave is not decided."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            campaign = evidence.Campaign.begin("cd", root, self.DRIVER)
            self.wave(campaign, root, 1, "l1-01", "c-archives")
            again = evidence.Campaign.read(root)
            self.assertEqual((again, again.begun(root)), (campaign, [1]))
            with self.assertRaises(evidence.NoCampaign):
                _ = again.begin_wave(root, 1)
            self.wave(again, root, 2)
            for wave in (1, 2, 3):
                with self.assertRaises(evidence.NoCampaign):
                    _ = again.begin_wave(root, wave)
            code, said, written = self.join(root)
            self.assertEqual((code, written), (1, True))
            self.assertIn("l1-01 has no result", said)
            for row in ("C1L", "C4"):
                self.assertRegex(said, f"NOT DECIDED +{row} ")

    def test_a_wave_whose_directory_was_deleted(self):
        """It is not run again under the same campaign. Its rows are not decided, and its start is
        said."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            campaign = evidence.Campaign.begin("cd", root, self.DRIVER)
            self.wave(campaign, root, 1)
            shutil.rmtree(root / "1")
            self.assertEqual(campaign.begun(root), [1])
            with self.assertRaises(evidence.NoCampaign):
                _ = campaign.begin_wave(root, 1)
            self.wave(campaign, root, 2)
            code, said, written = self.join(root)
            self.assertEqual((code, written), (1, True))
            for row in ("C1", "C1L", "C4"):
                self.assertRegex(said, f"NOT DECIDED +{row} ")
            for wave in (1, 2):
                self.assertRegex(said, f"started: wave {wave} [0-9T:-]+Z {campaign.id}")

    def test_waves_of_two_campaigns_are_not_joined(self):
        """Neither a whole wave of another one, nor a result, nor one of another driver."""
        with tempfile.TemporaryDirectory() as directory:
            roots = [Path(directory) / name for name in ("one", "other")]
            campaigns = [evidence.Campaign.begin("cd", root, self.DRIVER) for root in roots]
            self.assertNotEqual(campaigns[0].id, campaigns[1].id)
            with self.assertRaises(FileExistsError):
                _ = evidence.Campaign.begin("cd", roots[0], self.DRIVER)
            for root, campaign in zip(roots, campaigns, strict=True):
                for wave in (1, 2):
                    self.wave(campaign, root, wave)
            self.assertEqual(self.join(roots[0])[0], 1)
            (roots[0] / "joined.txt").unlink()
            result = roots[0] / "2/d2-01/result.json"
            mine, theirs = result.read_text(), (roots[1] / "2/d2-01/result.json").read_text()
            changed = [json.loads(mine) for _ in range(3)]
            changed[0]["driver"]["plan"] = "q"
            changed[1]["run"] = "d2-02"
            changed[2]["campaign"] = None
            for text in (theirs, *map(json.dumps, changed)):
                _ = result.write_text(text)
                code, said, written = self.join(roots[0])
                self.assertEqual((code, written), (2, False), said)
                self.assertIn("is not of this campaign, group and driver", said)
            _ = result.write_text(mine)
            shutil.rmtree(roots[0] / "2")
            _ = shutil.copytree(roots[1] / "2", roots[0] / "2")
            code, said, written = self.join(roots[0])
            self.assertEqual((code, written), (2, False))
            self.assertIn(f"is of the campaign {campaigns[1].id}", said)
            # By their names they are not taken at all.
            places = [str(root / f"{wave}/d{wave}-01") for wave, root in enumerate(roots, 1)]
            one_wave = ["--suite", "look", "--campaign", str(roots[1])]
            for more in (
                places,
                ["--campaign", str(roots[1]), *places],
                one_wave,
                [*one_wave, *places],
                ["--suite", "cd"],
            ):
                code, said, written = self.join(roots[0], *more)
                self.assertEqual((code, written), (2, False))
                self.assertIn("needs its campaign", said)

    def test_a_driver_that_is_not_as_it_was_committed_begins_no_campaign(self):
        for commit in ("a" * 40 + "-dirty", "not known"):
            with tempfile.TemporaryDirectory() as directory:
                driver = {"commit": commit, "plan": "p"}
                with self.assertRaises(evidence.NoCampaign):
                    _ = evidence.Campaign.begin("cd", Path(directory), driver)
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_for_which_campaign_a_network_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def refused(run: str, out: str, driver: Mapping[str, str] = self.DRIVER):
                with self.assertRaises(evidence.NoCampaign):
                    _ = evidence.campaign_of(run, root / out, driver)

            refused("d1-01", "1/d1-01")
            # A group of run C alone is for none.
            self.assertIsNone(evidence.campaign_of("c-delayed", root / "x/c-delayed", self.DRIVER))
            campaign = evidence.Campaign.begin("cd", root, self.DRIVER)
            _ = campaign.begin_wave(root, 1)
            for run in ("d1-01", "c-archives"):
                found = evidence.campaign_of(run, root / f"1/{run}", self.DRIVER)
                self.assertEqual(found, campaign.id)
            refused("d1-01", "1/d1-02")
            refused("d2-01", "1/d2-01")
            refused("d2-01", "2/d2-01")
            refused("d1-01", "1/d1-01", {"commit": "b" * 40, "plan": "p"})
            path = root / "1" / evidence.WAVE_LIST
            _ = path.write_text(path.read_text().replace(campaign.id, "0"))
            refused("d1-01", "1/d1-01")
            # A suite of one wave needs none.
            names = {"groups": evidence.wave_of("look-01")}
            (root / "look").mkdir()
            _ = (root / "look" / evidence.WAVE_LIST).write_text(json.dumps(names))
            look = root / "look/look-01"
            self.assertIsNone(evidence.campaign_of("look-01", look, self.DRIVER))
            # The others look for it by its name.
            refused("look-01", "look/elsewhere")

    def test_a_network_counts_once(self):
        """However alike its pairs are, they are not two proofs."""
        pairs = [
            [(Tally(counted=80, late=20), Tally(counted=80 - loss, late=20 + loss))] * 2
            for loss in (0, 2, 0, 2)
        ]
        found = evidence.loss_of_networks(pairs)
        assert found is not None
        alone = evidence.Interval.of([0.0, 0.02, 0.0, 0.02])
        self.assertEqual(str(found[0]), str(alone))
        self.assertIsNone(evidence.loss_of_networks([*pairs, []]))
        self.assertIsNone(evidence.loss_of_networks([*pairs, [None, pairs[0][0]]]))

    def test_all_good(self):
        self.assertEqual(self.verdicts(self.results()), ("PASS", {}))

    def test_the_signatures_are_told_and_not_judged(self):
        results = self.results(loss=0.3)
        self.assertEqual(self.verdicts(results), ("PASS", {}))
        rows = evidence.Joined("cd", results).rows
        for name in ("C1", "C1L"):
            told = [c for c in rows[name].checks if "without its signature" in c.what]
            self.assertEqual(len(told), 1)
            for words in ("since 30 December 2026", "owner", "wait in the line", "48 points"):
                self.assertIn(words, told[0].what)
            self.assertIn("95.0% between", told[0].measured)

    def test_the_load_makes_the_network_slow(self):
        """Each allowance has its own verdict, and no pair of one is counted for the other."""
        for slow, lowered, wanted in (
            (1.3, 1.0, {"C1": "FAIL"}),
            (1.0, 1.3, {"C1L": "FAIL"}),
            (1.3, 1.3, {"C1": "FAIL", "C1L": "FAIL"}),
        ):
            with self.subTest((slow, lowered)):
                results = self.results(slow=slow, lowered=lowered)
                self.assertEqual(self.verdicts(results), ("FAIL", wanted))

    def test_whether_the_check_tells_two_loads_apart(self):
        def told(**more: float) -> str:
            row = evidence.Joined("cd", self.results(**more)).rows["C1L"]
            what = "C1L against C1 shows whether the check tells two loads apart"
            return next(c.measured for c in row.checks if c.what.startswith(what))

        self.assertEqual(told(), "C1: none, C1L: none")
        words = told(slow=1.3)
        self.assertTrue(words.startswith("C1: ['") and words.endswith("C1L: none"), words)

    def test_too_few_pairs(self):
        results = self.results()
        for name in ("d1-01", "l1-02"):
            results[name]["pairs"] = results[name]["pairs"][:-1]
        verdict = self.verdicts(results)
        self.assertEqual(verdict, ("NOT DECIDED", {"C1": "NOT DECIDED", "C1L": "NOT DECIDED"}))

    def test_a_network_that_is_missing(self):
        for name, row in (("d2-01", "C1"), ("l2-01", "C1L")):
            results = self.results()
            del results[name]
            verdict, rows = self.verdicts(results)
            self.assertEqual((verdict, rows.keys()), ("NOT DECIDED", {"D0", "D1", row}))
            self.assertFalse(evidence.Joined("cd", results).rows[row].finished)

    def test_networks_that_did_not_measure_together(self):
        for began in (1001.0, None):
            results = self.results()
            results["l1-02"]["began"] = began
            self.assertEqual(self.verdicts(results), ("NOT DECIDED", {}))
        # Not one of them says when.
        results = self.results()
        for name in evidence.wave_of("d1-02"):
            results[name]["began"] = None
        self.assertEqual(self.verdicts(results), ("NOT DECIDED", {}))

    def test_results_of_another_driver(self):
        for change in ({"commit": "b" * 40}, {"plan": "q"}, {"commit": "a" * 40 + "-dirty"}):
            results = self.results()
            results["d2-02"]["driver"] |= change
            self.assertEqual(self.verdicts(results), ("NOT DECIDED", {}), change)
        results = self.results()
        for result in results.values():
            result["driver"]["commit"] += "-dirty"
        self.assertEqual(self.verdicts(results), ("NOT DECIDED", {}))
        for result in results.values():
            del result["driver"]
        self.assertEqual(self.verdicts(results), ("NOT DECIDED", {}))
        for commit, wanted in (("a" * 40, "PASS"), ("b" * 40, "NOT DECIDED")):
            joined = evidence.Joined("cd", self.results(), commit)
            self.assertEqual(joined.verdict(), wanted)

    def test_the_plan(self):
        """A limit, the order of the pairs or the load that is another one changes the digest."""
        plan = evidence.digest_of_plan("cd", {"UPLINK": 1})
        self.assertEqual(plan, evidence.digest_of_plan("cd", {"UPLINK": 1}))
        changed = [evidence.digest_of_plan("cd", {"UPLINK": 2})]
        with mock.patch.object(evidence, "LOWERED_ALLOWANCE", 30):
            changed.append(evidence.digest_of_plan("cd", {"UPLINK": 1}))
        one = evidence.SUITES["cd"]["d1-01"]
        other = replace(one, order=tuple(not first for first in one.order))
        with mock.patch.dict(evidence.SUITES["cd"], {"d1-01": other}):
            changed.append(evidence.digest_of_plan("cd", {"UPLINK": 1}))
        self.assertEqual(len({plan, *changed}), 4)

    def test_half_of_the_networks_have_the_load_at_any_time(self):
        """By the timetable, from the first change of the load to the end of the last period."""
        waves = [evidence.wave_of(name) for name in ("look-01", "d1-01", "l2-02")]
        self.assertEqual([len(wave) for wave in waves], [4, 4, 4])
        for wave in waves:
            orders = [evidence.GROUPS[name].order for name in wave]
            ends = 0.0
            for pair in range(len(orders[0])):
                for second in (False, True):
                    begins = evidence.period_begins(pair, second)
                    self.assertGreaterEqual(begins - ends, evidence.SIGNATURE_SETTLE)
                    self.assertEqual(sum(o[pair] == second for o in orders), len(wave) / 2)
                    ends = begins + evidence.SIGNATURE_PERIOD

    def test_a_pair_that_was_not_measured(self):
        results = self.results()
        results["d2-01"]["pairs"][1] = None
        verdict, rows = self.verdicts(results)
        self.assertEqual((verdict, rows.keys()), ("NOT DECIDED", {"C1"}))

    def test_one_bad_pair_is_named(self):
        """All together keep the limits."""
        results = self.results()
        results["d2-02"]["pairs"][1][1]["look"]["period"]["votes"][:2] = [9.0] * 2
        joined = evidence.Joined("cd", results)
        self.assertEqual(joined.verdict(), "PASS")
        self.assertIn("('d2-02, pair 2', ['from a candidate to the vote, p95", joined.text())

    def test_the_look_accepts_nothing(self):
        pairs = {name: self.network(0)[:1] for name in evidence.SUITES["look"]}
        joined = evidence.Joined("look", {})
        joined.judge_the_load("C1", pairs)
        self.assertEqual(joined.verdict(), "NOT DECIDED")

    def pair(self, *looks: Any) -> list[evidence.Look]:
        """Two periods, each with its long times without a block: how long, how much of it the disk
        stood, and when it began."""
        found: list[evidence.Look] = []
        for number, gaps in enumerate(looks):
            start = 1000.0 * number
            made = [
                [chain, start + at, start + at + took, stood]
                for took, stood, at in gaps
                for chain in (-1, 0)
            ]

            def period(least: float, stalls: bool = True, made: Any = made) -> evidence.Period:
                most = max([least, *(b - a - (0 if stalls else s) for _, a, b, s in made)])
                gaps = {-1: [0.4] * 20, 0: [0.4] * 20}
                usual: dict[int, float | None] = {-1: least, 0: least}
                args = ([0.1] * 20, 100, 0, gaps, {-1: most, 0: most}, [0.14] * 20)
                return evidence.Period(*args, long=made, usual=usual)

            look = evidence.Look(period(1.2), [0], 0.9, start, start + 500)
            look.stood = [(start + at, start + at + stood) for _, stood, at in gaps if stood]
            if any(stood for _, stood, _ in gaps):
                look.rest = evidence.Look(period(1.2, False), [0], 0.9, start, start + 500)
            found.append(look)
        # From a file and back.
        return [evidence.Look.read(json.loads(json.dumps(asdict(look)))) for look in found]

    def test_the_longest_interval_of_a_pair(self):
        """No row turns a failure into something good."""
        for quiet, loaded, wanted in (
            ([], [], True),
            ([], [(2.1, 0, 50)], True),
            ([], [(2.3, 0, 50)], False),
            # Only through the host.
            ([], [(6.8, 6.2, 50)], None),
            # What the load added to it, or what it did beside it.
            ([], [(9.8, 6.2, 50)], False),
            ([], [(6.8, 6.2, 50), (4.0, 0, 200)], False),
            # A stall without the load is no measure for what the load may do.
            ([(6.8, 6.2, 50)], [(6.9, 0, 50)], False),
            ([(6.8, 6.2, 50)], [(6.9, 6.2, 50)], None),
            ([(6.8, 6.2, 50)], [(2.1, 0, 50)], True),
            ([(6.8, 6.2, 50)], [(2.4, 0, 50)], False),
        ):
            with self.subTest((quiet, loaded)):
                self.longest(self.pair(quiet, loaded), [], wanted)

    def longest(self, pair: Any, elsewhere: Sequence[evidence.Look], wanted: bool | None):
        lines = evidence.compare({"one": pair}, {"one": elsewhere})
        for chain in (-1, 0):
            line = next(x for x in lines if x[0] == f"longest interval of chain {chain}")
            self.assertIs(line[3], wanted, line)
            if not wanted:
                self.assertIn("one: ", line[1])
        self.assertTrue(all(line[3] for line in lines if "longest" not in line[0]))

    def test_other_networks_that_stood_at_the_same_time(self):
        """Only the time that is common to two of them without load is the host's, and what is left
        has to keep the limit of 2.2 s."""
        six = [(6.0, 0, 50)]
        for loaded, others, wanted in (
            (six, [six, six], None),
            # One within the other, both ways.
            (six, [[(4.0, 0, 51)]] * 2, None),
            (six, [[(3.0, 0, 51)]] * 2, False),
            (six, [[(9.0, 0, 48)]] * 2, None),
            # As long, and only the ends touch.
            (six, [[(6.0, 0, 55.9)]] * 2, False),
            (six, [[(6.0, 0, 44.1)]] * 2, False),
            (six, [[(6.0, 0, 56)]] * 2, False),
            # Nobody without load, one, and two of which only one stood.
            (six, [], False),
            (six, [six], False),
            (six, [six, []], False),
            (six, [six, [], six], None),
            # Two that have too little in common with each other.
            (six, [[(4.0, 0, 50)], [(4.0, 0, 53)]], False),
            (six, [[(6.0, 0, 48)], [(6.0, 0, 51)]], False),
            (six, [[(5.0, 0, 50)], [(5.0, 0, 51)]], None),
            # Of two times one is its own.
            ([*six, (3.0, 0, 90)], [six, six], False),
            # A part is the disk's, and another the others'. Nothing counts twice.
            ([(6.0, 2.5, 50)], [[(2.0, 0, 53)]] * 2, None),
            ([(6.0, 2.5, 50)], [[(2.0, 0, 50.5)]] * 2, False),
        ):
            with self.subTest((loaded, others)):
                elsewhere = [self.pair([], gaps)[1] for gaps in others]
                self.longest(self.pair([], loaded), elsewhere, wanted)
        # A usual time breaks a limit below NAMED_GAP, and the long ones do not excuse it.
        quiet, loaded = self.pair([], six)
        quiet.period.longest = {-1: 0.3, 0: 0.3}
        idle = [self.pair([], six)[1]] * 2
        loaded.period.usual = {-1: 1.4, 0: 1.4}
        self.longest([quiet, loaded], idle, False)
        loaded.period.usual = {-1: 1.2, 0: 1.2}
        self.longest([quiet, loaded], idle, None)
        # Not known how long the usual ones were: that is no failure and nothing good, and it hides
        # no failure of a long one.
        loaded.period.usual = {-1: None, 0: None}
        self.longest([quiet, loaded], idle, None)
        self.longest([quiet, loaded], [], False)
        # It has to be the same chain.
        other = self.pair([], six)[1]
        other.period.long = [[-1 - gap[0], *gap[1:]] for gap in other.period.long if gap[0] == 0]
        lines = evidence.compare({"": self.pair([], six)}, {"": [other, other]})
        self.assertEqual([line[3] for line in lines[-2:]], [None, False])

    def test_a_network_without_load_stood_with_another(self):
        """It is one of the two itself. Such a time is no measure for what the load may do, and one
        that it had alone is."""
        pair = self.pair([(6.0, 0, 50)], [(5.0, 0, 50)])
        for others, wanted in (
            ([(6.0, 0, 50)], False),
            ([], True),
            ([(6.0, 0, 55.9)], True),
            ([(3.0, 0, 50)], False),
        ):
            with self.subTest(others):
                self.longest(pair, [self.pair(others, [])[0]], wanted)
        # What remains is the longest usual one, of 1.2 s, and no round number above it.
        for longest, wanted in ((2.4, False), (2.1, True)):
            for quiet, others in (([(6.0, 0, 50)], [(6.0, 0, 50)]), ([(6.0, 6.0, 50)], [])):
                pair = self.pair(quiet, [(longest, 0, 50)])
                self.longest(pair, [self.pair(others, [])[0]], wanted)
        # Not known: nothing can be said, however short the longest one with the load is.
        pair = self.pair([(6.0, 0, 50)], [])
        pair[0].period.usual = {-1: None, 0: None}
        self.longest(pair, [self.pair([(6.0, 0, 50)], [])[0]], None)

    def test_every_pair_has_to_keep_the_longest_interval(self):
        good, bad = self.pair([(6.8, 6.2, 50)], []), self.pair([], [(6.8, 0, 50)])
        for pairs, wanted in (
            ({"a": good}, True),
            ({"a": good, "b": bad}, False),
            ({"a": good, "b": self.pair([], [(6.8, 6.2, 50)])}, None),
            ({"a": bad, "b": self.pair([], [(6.8, 6.2, 50)])}, False),
        ):
            *_, line = evidence.compare(pairs)
            self.assertIs(line[3], wanted)
        gaps = evidence.named_gaps({"b": bad, "a": good}, {"b": [], "a": []})
        self.assertEqual(len(gaps), 4)
        self.assertIn("a without load, chain -1, 00:00:50 for 6.8 s: the disk", gaps[2])
        self.assertIn("stood 6.2 s", gaps[2])

    def test_a_limit_that_only_the_stalls_break(self):
        """What comes out another way without them is not decided, in both directions."""
        for whole, rest, wanted in (
            (0.3, 0.14, None),
            (0.14, 0.3, None),
            (0.3, 0.3, False),
            (0.14, 0.14, True),
        ):
            quiet, loaded = self.pair([], [(1.6, 1.0, 50)])
            assert loaded.rest is not None
            loaded.period.finals, loaded.rest.period.finals = [whole] * 20, [rest] * 20
            lines = evidence.compare({"": (quiet, loaded)})
            line = next(x for x in lines if x[0] == evidence.WHOLE_NETWORK)
            self.assertIs(line[3], wanted)
            self.assertEqual(evidence.WITHOUT_STALLS in line[1], wanted is None)

    def test_the_host_in_the_joined_result(self):
        """The networks of both allowances say what those without load had at the same moment."""

        def results(stood: float, others: bool) -> dict[str, Any]:
            found = self.results()
            for name, result in found.items():
                # The other wave was at another time, and nobody there says anything about this one.
                base = 100_000.0 * (evidence.GROUPS[name].wave - 1)
                for number, pair in enumerate(result["pairs"]):
                    for look, loaded in ((pair[0]["look"], False), (pair[1]["look"], True)):
                        # The first network has the load while the others do not.
                        first = loaded == (name == "d1-01")
                        look["start"] = base + 1000.0 * number + 500 * (not first)
                        look["end"] = look["start"] + 500
                        if number or not (name == "d1-01" and loaded or others and not loaded):
                            continue
                        rest = json.loads(json.dumps(look))
                        look["period"]["longest"] = {"-1": 6.8, "0": 6.8}
                        rest["period"]["longest"] = {"-1": 6.8 - stood, "0": 6.8 - stood}
                        for one in (look, rest):
                            long = [[c, base + 100, base + 106.8, stood] for c in (-1, 0)]
                            one["period"]["long"] = long
                            one["period"]["usual"] = {"-1": 1.0, "0": 1.0}
                            one["stood"] = [[base + 100, base + 100 + stood]]
                        if stood:
                            look["rest"] = rest
            return found

        for stood, others, wanted in (
            (0.0, False, "FAIL"),
            (6.0, False, "NOT DECIDED"),
            (0.0, True, "NOT DECIDED"),
        ):
            with self.subTest((stood, others)):
                verdict, rows = self.verdicts(results(stood, others))
                self.assertEqual((verdict, rows), (wanted, {"C1": wanted}))
        text = evidence.Joined("cd", results(0.0, True)).text()
        self.assertIn("d1-01, pair 1 with load, chain -1, 00:01:40 for 6.8 s", text)
        self.assertIn("stood 0.0 s of them, and at least 2 of 3 others without load 6.8 s", text)

    def test_a_look_at_who_is_behind_while_the_disk_stands(self):
        """It is left out, but there was one: that is no time without a look."""
        heights: list[tuple[float, str, int]] = []
        for second in range(0, 20):
            heights += [(second + 0.1, name, 10 + second) for name in OTHERS]
            heights.append((second + 0.2, "v1", 10 + second - (4 if 5 <= second < 15 else 0)))
        for stood, most, count in (([], 4, 20), ([(5, 15)], 0, 10), ([(5, 14)], 4, 11)):
            found = evidence.behind(heights, "v1", OTHERS, 0, 20, stood)
            assert found is not None
            self.assertEqual((max(found), len(found)), (most, count))

    def test_the_times_that_several_have_in_common(self):
        spans = [(0.0, 4.0), (1.0, 3.0), (2.0, 6.0), (8.0, 9.0), (9.0, 10.0)]
        self.assertEqual(evidence.merged(spans), [(0, 6), (8, 10)])
        self.assertEqual(evidence.in_so_many(spans, 1), [(0, 6), (8, 10)])
        self.assertEqual(evidence.in_so_many(spans, 2), [(1, 4)])
        self.assertEqual(evidence.in_so_many(spans, 3), [(2, 3)])
        self.assertEqual(evidence.in_so_many([], 1), [])

    def test_the_disk_of_the_host(self):
        disk = evidence.HostDisk()
        for begun, took in (
            (0, 0.01),
            (0.5, 0.25),
            (1, 0.3),
            (3.2, 0.4),
            (3.8, 0.01),
            (6, 1.0),
            (7.5, 0.01),
        ):
            disk.add(begun, took)
        # The first two are less than two seconds apart, and the third is not.
        self.assertEqual(disk.stood(0, 10), [(1, 3.6), (6, 7)])
        self.assertEqual(disk.stood(3, 5), [(1, 3.6)])
        self.assertEqual(disk.stood(3.7, 5.9), [])
        self.assertAlmostEqual(disk.longest_unseen(0, 7.6), 6 - 3.81)
        self.assertAlmostEqual(disk.longest_unseen(6.2, 6.8), 0)
        self.assertAlmostEqual(disk.longest_unseen(7.5, 12), 12 - 7.51)
        self.assertEqual(evidence.HostDisk().longest_unseen(0, 5), 5)
        self.assertAlmostEqual(evidence.shared([(1, 3), (6, 7)], 2, 6.5), 1.5)

    def test_periods_together(self):
        one = evidence.Period([1.0], 10, 1, {-1: [1.0], 0: [2.0]}, {-1: 1.0, 0: 2.0}, [3.0])
        two = evidence.Period([5.0], 30, 1, {-1: [4.0], 0: [2.0]}, {-1: 4.0, 0: 2.0}, [7.0])
        one.finals_of, two.finals_of = {"own": [1.0]}, {"own": [2.0], "led": [4.0]}
        # What one of them has not measured is not measured.
        both = evidence.Period.of_all([one, two])
        self.assertEqual((both.finals_of["own"], both.finals_of["led"]), ([1.0, 2.0], []))
        self.assertEqual((both.votes, both.finals), ([1.0, 5.0], [3.0, 7.0]))
        self.assertEqual((both.skipped, both.longest), (0.05, {-1: 4.0, 0: 2.0}))
        nothing = evidence.Period.of_all([one, evidence.Period()])
        empty: dict[str, list[float]] = {key: [] for key in evidence.FINALS}
        self.assertEqual(
            nothing, evidence.Period(windows_skipped=1, gaps={-1: [], 0: []}, finals_of=empty)
        )
        self.assertIsNone(nothing.skipped)

    def test_what_the_line_alone_would_cost(self):
        """v2 to v4 vote at 0, 10 and 20 ms. A store needs two of the three votes that come to it,
        so v1 has to be there before the second of the two others."""
        votes = [{"v1": 100.005, "v2": 100.0, "v3": 100.01, "v4": 100.02}]
        self.assertEqual(evidence.among_the_first(votes, []), 1)
        # Before 20 ms at v2 and v3, but not before 10 ms at v4.
        self.assertAlmostEqual(evidence.among_the_first(votes, [(99, 0.008)]) or 0, 2 / 3)
        self.assertEqual(evidence.among_the_first(votes, [(99, 0.05)]), 0)
        # What was read last before the vote counts.
        self.assertEqual(evidence.among_the_first(votes, [(99, 0.0), (101, 9.0)]), 1)
        self.assertIsNone(evidence.among_the_first([{"v1": 1.0, "v2": 1.0}], []))


class Groups(unittest.TestCase):
    """What the results of the groups say together."""

    @staticmethod
    def check(
        good: bool | None = True, red: bool = False, see: Any = None, what: str = "x"
    ) -> dict[str, Any]:
        return {"what": what, "measured": "m", "limit": "l", "good": good, "red": red, "see": see}

    def results(self, suite: str = "ab") -> dict[str, Any]:
        """Every row has a good check in its groups, and a red control in one of them."""
        done: set[str] = set()
        results: dict[str, Any] = {}
        for name, group in evidence.SUITES[suite].items():
            rows: list[dict[str, Any]] = []
            for row in group.rows:
                checks = [self.check(), *([] if row in done else [self.check(red=True)])]
                done.add(row)
                rows.append(
                    {"row": row, "title": row, "planned": True, "finished": True}
                    | {"no_evidence": False, "checks": checks}
                )
            results[name] = {"waits": {"settle": 60}, "programs": {"engine": "1"}, "rows": rows}
            results[name]["driver"] = {"commit": "a" * 40, "plan": "p"}
            results[name] |= {"result": "PASS", "stopped": "", "red_controls": True}
            results[name]["programs_kept"] = True
        return results

    @staticmethod
    def row(results: dict[str, Any], group: str, name: str) -> dict[str, Any]:
        return next(row for row in results[group]["rows"] if row["row"] == name)

    def verdicts(self, results: dict[str, Any]) -> tuple[str, set[str]]:
        """Of the whole, and which rows are not good."""
        joined = evidence.Joined("ab", results)
        bad = {n for n, row in joined.rows.items() if row.verdict(with_red=True) != "PASS"}
        self.assertEqual("ISOLATION_REHEARSAL_OK" in joined.text(), joined.verdict() == "PASS")
        return joined.verdict(), bad

    def test_all_good(self):
        self.assertEqual(self.verdicts(self.results()), ("PASS", set()))

    def test_a_group_that_is_missing(self):
        results = self.results()
        del results["b-inside"]
        self.assertEqual(self.verdicts(results), ("NOT DECIDED", {"B0", "B4"}))

    def test_the_further_rows_have_a_result_of_their_own(self):
        results = self.results("more")
        joined = evidence.Joined("more", results)
        self.assertEqual(joined.verdict(), "PASS")
        self.assertEqual({"W1", "W5", "N1", "N3"} - joined.rows.keys(), set())
        self.assertTrue(joined.text().startswith("more, "))
        self.row(results, "a-wrong-relay", "W5")["checks"][0]["good"] = False
        self.assertEqual(evidence.Joined("more", results).verdict(), "FAIL")
        del results["a-wrong-relay"]
        self.assertEqual(evidence.Joined("more", results).verdict(), "NOT DECIDED")

    def test_the_results_of_another_suite_are_refused(self):
        """The further rows say nothing about a whole run, and a whole run nothing about them."""
        for suite, group in (("ab", "a-wrong"), ("more", "a-halts")):
            with self.subTest(suite=suite), tempfile.TemporaryDirectory() as directory:
                at = Path(directory)
                (at / "result.json").write_text(json.dumps({"run": group}))
                command = [
                    sys.executable,
                    str(HERE / "isolation_join.py"),
                    "--suite",
                    suite,
                    directory,
                ]
                done = subprocess.run(
                    [*command, "--out", str(at / "joined.txt")], capture_output=True, text=True
                )
                self.assertEqual(done.returncode, 2)
                self.assertIn(f"{group}, which is no group of {suite}", done.stderr)
                self.assertFalse((at / "joined.txt").exists())

    def test_a_group_that_stopped(self):
        """Its last row did not end. Whether that is a failure says the reason."""
        for nothing, wanted in ((True, "NOT DECIDED"), (False, "FAIL")):
            results = self.results()
            self.row(results, "a-halts", "A10").update(finished=False, no_evidence=nothing)
            results["a-halts"] |= {"result": wanted, "stopped": "why"}
            with self.subTest(nothing=nothing):
                self.assertEqual(self.verdicts(results), (wanted, {"A10"}))

    def test_a_group_that_failed_although_its_rows_are_good(self):
        results = self.results()
        results["a-halts"] |= {"result": "FAIL", "stopped": "why"}
        self.assertEqual(self.verdicts(results), ("FAIL", set()))

    def test_a_group_that_is_not_good_for_itself(self):
        """Although all its rows came to their end and are good, and have their controls."""
        done = {"result": "NOT DECIDED", "stopped": "NoRoom: less than 50 GiB free"}
        for what in (
            done,
            {"result": "NOT DECIDED"},
            {"stopped": "why"},
            {"red_controls": False},
            {"programs_kept": False},
        ):
            results = self.results()
            if "red_controls" in what:
                # They have them from elsewhere.
                rows = results["b-everywhere"]["rows"]
                controls = [c for row in rows for c in row["checks"] if c["red"]]
                self.row(results, "b-everywhere", "B5")["checks"].pop()
                found = {"row": "B5", "title": "", "planned": False, "finished": False}
                found |= {"no_evidence": False, "checks": controls}
                results["b-inside"]["rows"].append(found)
            results["b-everywhere"] |= what
            with self.subTest(what=what):
                self.assertEqual(self.verdicts(results), ("NOT DECIDED", set()))
                self.row(results, "a-halts", "A9")["checks"][0]["good"] = False
                self.assertEqual(self.verdicts(results), ("FAIL", {"A9"}))

    def test_a_row_without_a_red_control(self):
        results = self.results()
        self.row(results, "a-stretch", "A7")["checks"].pop()
        self.assertEqual(self.verdicts(results), ("NOT DECIDED", {"A7"}))
        # Another group finds one for it, and the text says which.
        found: dict[str, Any] = {"row": "A7", "title": "", "planned": False, "finished": False}
        found |= {"no_evidence": False, "checks": [self.check(red=True)]}
        results["a-halts"]["rows"].append(found)
        self.assertEqual(self.verdicts(results), ("PASS", set()))
        self.assertIn("its red controls are from a-halts", evidence.Joined("ab", results).text())
        found["checks"][0]["good"] = False
        self.assertEqual(self.verdicts(results), ("FAIL", {"A7"}))

    def test_a_row_that_is_good_in_only_one_of_its_groups(self):
        for good, wanted in ((None, "NOT DECIDED"), (False, "FAIL")):
            results = self.results()
            self.row(results, "b-sets", "B6")["checks"][0]["good"] = good
            with self.subTest(good=good):
                self.assertEqual(self.verdicts(results), (wanted, {"B6"}))

    def test_a_control_that_another_row_decides(self):
        """As it is with one relay left: that is in another group."""
        for name, good, wanted in (
            ("returns", True, "PASS"),
            ("returns", False, "FAIL"),
            ("returns", None, "NOT DECIDED"),
            ("other", True, "NOT DECIDED"),
        ):
            results = self.results()
            see = self.check(None, red=True, see=["A7", "returns"])
            self.row(results, "a-halts", "A8")["checks"].append(see)
            self.row(results, "a-stretch", "A7")["checks"].append(self.check(good, what=name))
            with self.subTest(name=name, good=good):
                self.assertEqual(self.verdicts(results)[0], wanted)

    def test_groups_that_ran_with_something_else(self):
        for what, value in (("waits", {"settle": 600}), ("programs", {"engine": "2"})):
            results = self.results()
            results["a-halts"][what] = value
            with self.subTest(what=what):
                self.assertEqual(self.verdicts(results), ("NOT DECIDED", set()))

    def test_a_row_in_its_own_group(self):
        """Nobody misses a control there that is in another one, but one that is not caught counts."""
        for checks, finished, wanted in (
            ([self.check()], True, "PASS"),
            ([self.check(), self.check(None, red=True, see=("A7", "x"))], True, "PASS"),
            ([self.check(), self.check(False, red=True)], True, "FAIL"),
            ([self.check(None)], True, "NOT DECIDED"),
            ([self.check()], False, "FAIL"),
            ([], True, "NOT DECIDED"),
        ):
            row = evidence.Row("A8", "")
            row.checks = [evidence.Check(**check) for check in checks]
            row.finished = finished
            with self.subTest(checks=checks, finished=finished):
                self.assertEqual(row.part_verdict(), wanted)


if __name__ == "__main__":
    unittest.main()
