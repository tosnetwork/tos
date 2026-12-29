#!/usr/bin/env python3
"""The rehearsal of the isolation must not take a hole in its evidence for a good result.

Needs no node, no right and no package.
"""

import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any, override

import isolation_evidence as evidence

HERE = Path(__file__).resolve().parent
OTHERS = ["v2", "v3", "v4"]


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

    @staticmethod
    def look(period: evidence.Period) -> evidence.Look:
        return evidence.Look(period, [0, 0, 1], 0.9)

    def test_a_quiet_time(self):
        period = self.session().period("v1", OTHERS, 10, 190)
        self.assertAlmostEqual(period.receive_to_vote or 0, 0.1)
        self.assertAlmostEqual(period.received_to_final or 0, 0.3)
        self.assertAlmostEqual(period.interval[-1] or 0, 0.5)
        self.assertIsNone(period.interval[0])
        self.assertEqual(period.windows_skipped, 0)
        self.assertGreater(period.windows_led, 40)

    def test_its_window_is_skipped(self):
        # Window 80 belongs to the first of the four.
        consensus = self.session(silent=range(160, 162))
        self.assertEqual(consensus.period("v1", OTHERS, 10, 190).windows_skipped, 1)
        self.assertEqual(consensus.period("v2", ["v1", "v3", "v4"], 10, 190).windows_skipped, 0)

    def test_what_the_load_may_cost(self):
        quiet = self.session().period("v1", OTHERS, 10, 190)

        def broken(look: evidence.Look) -> set[str]:
            lines = evidence.compare(self.look(quiet), look)
            return {what for what, _, _, good in lines if good is False}

        self.assertEqual(broken(self.look(quiet)), set())
        slow = self.session(slow=0.05).period("v1", OTHERS, 10, 190)
        self.assertEqual(broken(self.look(slow)), {"from a candidate to the vote, p95"})
        halted = self.session(silent=range(160, 164)).period("v1", OTHERS, 10, 190)
        self.assertIn("longest interval of chain -1", broken(self.look(halted)))
        self.assertIn("its windows without a block", broken(self.look(halted)))

    def test_the_others_are_silent(self):
        """The network must not be judged by the loaded validator alone."""
        whole = self.session()
        for silent in OTHERS:
            whole.accepted_by[silent].clear()
            period = whole.period("v1", OTHERS, 10, 190)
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
        quiet = self.session().period("v1", OTHERS, 10, 190)
        lines = evidence.compare(
            self.look(quiet), self.look(consensus.period("v1", OTHERS, 10, 190))
        )
        broken = {what for what, _, _, good in lines if good is False}
        self.assertEqual(broken, {"from a candidate to the vote, p95"})

    def test_it_never_spoke_in_a_session(self):
        consensus = self.session(silent=range(160, 162))
        del consensus.sessions["s"].places["v1"]
        self.assertEqual(consensus.period("v1", OTHERS, 10, 190).windows_skipped, 1)
        del consensus.sessions["s"].places["v2"]
        self.assertIsNone(consensus.period("v1", OTHERS, 10, 190).skipped)

    def test_not_measured(self):
        quiet = self.session().period("v1", OTHERS, 10, 190)
        nothing = evidence.Consensus().period("v1", OTHERS, 10, 190)
        lines = evidence.compare(self.look(quiet), evidence.Look(nothing, None, 0.0))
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


Pair = tuple[evidence.TimeBlocks, evidence.TimeBlocks]


class Signatures(unittest.TestCase):
    """A period of 1200 s has four time blocks of about 750 final blocks each."""

    @staticmethod
    def pair(quiet: Sequence[float], loaded: Sequence[float]) -> Pair:
        return [(750 * s, 750) for s in quiet], [(750 * s, 750) for s in loaded]

    def test_the_t_distribution(self):
        for freedom, known in ((3, 3.182), (6, 2.447), (18, 2.101), (1000, 1.962)):
            self.assertAlmostEqual(evidence.student(freedom), known, delta=0.02)

    def test_time_blocks(self):
        signed = [(100 + at, 1.0 if at < 300 else 2 / 3) for at in range(1200)]
        blocks = evidence.in_time_blocks(signed, 100, 1300)
        self.assertEqual([n for _, n in blocks], [300] * 4)
        for (missing, _), wanted in zip(blocks, (0, 100, 100, 100), strict=True):
            self.assertAlmostEqual(missing, wanted)

    def test_by_hand(self):
        # The shares of one side are 0.1 and 0.3: variance 0.01 for their mean, one degree each.
        loss = evidence.signature_loss([([(10, 100), (30, 100)], [(20, 100), (40, 100)])])
        assert loss is not None
        self.assertAlmostEqual(loss.mean, 0.1)
        self.assertAlmostEqual(loss.high - loss.mean, evidence.student(2) * 0.02**0.5)

    def test_within_beyond_and_neither(self):
        quiet = (0.20, 0.21, 0.20, 0.21)
        for loaded, verdict in (
            ((0.201, 0.211, 0.201, 0.211), True),
            ((0.10, 0.11, 0.10, 0.11), True),
            ((0.24, 0.25, 0.24, 0.25), False),
            ((0.21, 0.22, 0.21, 0.22), None),
            ((0.10, 0.31, 0.12, 0.30), None),
        ):
            loss = evidence.signature_loss([self.pair(quiet, loaded)] * 3)
            with self.subTest(loaded):
                self.assertIs(evidence.judge_signatures(loss), verdict)

    def test_the_mean_counts_and_not_one_pair(self):
        quiet = (0.200, 0.201, 0.200, 0.201)
        worse, better = tuple(s + 0.02 for s in quiet), tuple(s - 0.02 for s in quiet)
        pairs = [self.pair(quiet, loaded) for loaded in (worse, better, quiet)]
        self.assertIs(evidence.judge_signatures(evidence.signature_loss(pairs[:1])), False)
        self.assertIs(evidence.judge_signatures(evidence.signature_loss(pairs)), True)

    def test_a_pair_that_was_not_measured(self):
        good = self.pair((0.2, 0.2), (0.2, 0.2))
        empty: Pair = ([(0, 0), (1, 5)], [(1, 5), (1, 5)])
        for pairs in ([], [good, None, good], [good, empty], [self.pair((0.2,), (0.2,))]):
            loss = evidence.signature_loss(pairs)
            self.assertIsNone(loss)
            self.assertIsNone(evidence.judge_signatures(loss))
            self.assertEqual(evidence.pairs_to_add(3, loss), 0)

    def test_more_pairs(self):
        # Neither decided; one leans to each side. Both get the same.
        for undecided in (evidence.Interval(0.0, -0.02, 0.02), evidence.Interval(0.02, 0.0, 0.04)):
            self.assertEqual(
                [evidence.pairs_to_add(done, undecided) for done in (3, 6, 9)], [3, 3, 0]
            )
        for decided in (evidence.Interval(0.0, 0.0, 0.0), evidence.Interval(0.05, 0.04, 0.06)):
            self.assertEqual(evidence.pairs_to_add(3, decided), 0)

    def test_blocks_that_hang_together(self):
        """The share changes from session to session. In 95 of 100 runs the interval still has to
        hold the truth; if each final block counted by itself it would be far too small."""
        chance = random.Random(1)
        truth, runs = 0.02, 400

        def signed(share: float) -> list[tuple[float, float]]:
            found: list[tuple[float, float]] = []
            for session in range(5):
                here = share + chance.gauss(0, 0.03)
                times = range(session * 250, min(1200, (session + 1) * 250))
                found += [(at, float(chance.random() >= here)) for at in times]
            return found

        def blocks(share: float) -> evidence.TimeBlocks:
            return evidence.in_time_blocks(signed(share), 0, 1200)

        held = 0
        for _ in range(runs):
            loss = evidence.signature_loss([(blocks(0.2), blocks(0.2 + truth)) for _ in range(3)])
            assert loss is not None
            held += loss.low <= truth <= loss.high
        self.assertGreater(held / runs, 0.91)
        self.assertLess(held / runs, 0.985)


class Archives(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
