"""Block scanner coverage when a liteserver advertises blocks before it can serve them."""

import asyncio
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import create_autospec, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "bench"), str(ROOT / "test/tostester/src")]

from pqbench import chain  # noqa: E402
from tosapi import toslib_api  # noqa: E402
from toslib.toslibjson import ToslibError  # noqa: E402

ACCOUNT = bytes(range(32))
NOT_FOUND = (
    "LITE_SERVER_NOTREADY: cannot find block (0,8000000000000000) seqno=12: ltdb: block not found"
)
# These two diagnostic heights are masterchain heights, independent of shard seqno 12.
LAG = NOT_FOUND + " (possibly out of sync: shard_client_seqno=200 ls_seqno=201)"


def rpc_error(message):
    return ToslibError(toslib_api.Error(code=500, message=message))


class ScanNode:
    """Advertises shard blocks 11 through 13. Individual block reads are scriptable."""

    def __init__(self, before_read):
        self.before_read = before_read
        self.calls = []
        self.completed_at = {}
        self.advertised_head = 13
        self.head_reads = []
        self.head_modes = []
        client = create_autospec(chain.PacedClient, instance=True)
        client.call.side_effect = self.call
        self.scanner = chain.Scanner(client, {ACCOUNT: "wallet"})
        self.scanner.last_seqno = 10
        self.scanner.track.add(ACCOUNT)

    async def call(self, method, *args, cost=1):
        if method == "get_masterchain_info_ext":
            self.head_modes.append(args[0])
            if args != (0,):
                raise AssertionError("legacy liteserver does not support shard-client mode")
            return SimpleNamespace(mode=0, capabilities=7, last=SimpleNamespace(seqno=201))
        if method == "get_shards":
            self.head_reads.append(self.advertised_head)
            head = SimpleNamespace(
                workchain=0, shard=chain.BASECHAIN_SHARD, seqno=self.advertised_head
            )
            return SimpleNamespace(shards=[head])
        seqno = args[2] if method == "lookup_block" else args[0].seqno
        self.calls.append((method, seqno))
        await self.before_read(method, seqno)
        if method == "lookup_block":
            return SimpleNamespace(seqno=seqno)
        if method == "get_block_header":
            return SimpleNamespace(gen_utime=1000 + seqno)
        if method == "get_block_transactions":
            self.completed_at[seqno] = time.time()
            if seqno == 13:
                self.scanner.stop()
            return [SimpleNamespace(account=ACCOUNT)]
        raise AssertionError(method)


class ScannerTests(unittest.IsolatedAsyncioTestCase):
    async def test_workload_head_evidence_uses_the_applied_full_block_ids(self):
        advertised = SimpleNamespace(seqno=14)
        applied = SimpleNamespace(
            workchain=-1,
            shard=chain.BASECHAIN_SHARD,
            seqno=13,
            root_hash=b"r" * 32,
            file_hash=b"f" * 32,
        )
        shard = SimpleNamespace(
            workchain=0,
            shard=chain.BASECHAIN_SHARD,
            seqno=12,
            root_hash=b"s" * 32,
            file_hash=b"g" * 32,
        )
        client = create_autospec(chain.PacedClient, instance=True)
        client.call.side_effect = [
            SimpleNamespace(mode=0, capabilities=15, last=advertised),
            SimpleNamespace(mode=1, capabilities=15, last=applied),
            SimpleNamespace(shards=[shard]),
        ]
        scanner = chain.Scanner(client, {}, capture_head_evidence=True)
        with patch.object(chain.time, "time_ns", side_effect=[100, 200]):
            await scanner.start_position()
        observed = scanner.head_observations
        self.assertEqual(len(observed), 1)
        self.assertEqual(
            (observed[0].masterchain_block, observed[0].shard_block),
            (
                f"(-1,8000000000000000,13):{applied.root_hash.hex()}:{applied.file_hash.hex()}",
                f"(0,8000000000000000,12):{shard.root_hash.hex()}:{shard.file_hash.hex()}",
            ),
        )
        self.assertEqual(observed[0].head_source, "shard_client")
        self.assertEqual((observed[0].started_unix_ns, observed[0].observed_unix_ns), (100, 200))
        self.assertEqual(client.call.await_args_list[-1].args, ("get_shards", applied))

    async def test_only_complete_head_requests_inside_send_window_are_marked_steady(self):
        block = SimpleNamespace(
            workchain=-1,
            shard=chain.BASECHAIN_SHARD,
            seqno=10,
            root_hash=b"r" * 32,
            file_hash=b"f" * 32,
        )
        shard = SimpleNamespace(**{**vars(block), "workchain": 0})
        client = create_autospec(chain.PacedClient, instance=True)
        client.call.side_effect = [
            SimpleNamespace(mode=0, capabilities=7, last=block),
            SimpleNamespace(shards=[shard]),
        ] * 5
        scanner = chain.Scanner(client, {}, capture_head_evidence=True)
        with patch.object(
            chain.time,
            "time_ns",
            side_effect=[
                90,
                110,
                100,
                200,
                190,
                220,
                210,
                230,
                180,
                170,
            ],
        ):
            for _ in range(5):
                await scanner.start_position()
        start = min(row.started_monotonic_ns for row in scanner.head_observations)
        end = max(row.observed_monotonic_ns for row in scanner.head_observations)
        report = scanner.workload_head_evidence(
            100e-9, 200e-9, steady_start_monotonic_ns=start, send_end_monotonic_ns=end
        )
        self.assertFalse(report["release_evidence_eligible"])
        self.assertEqual(
            [row["within_steady_window"] for row in report["observations"]],
            [False, True, False, False, False],
        )

    def test_wall_clock_rollback_does_not_count_a_drain_query(self):
        scanner = chain.Scanner(create_autospec(chain.PacedClient, instance=True), {})
        scanner.head_observations.append(
            chain.WorkloadHeadObservation(
                "masterchain", "shard", "shard_client", 140, 150, 1160, 1170
            )
        )
        report = scanner.workload_head_evidence(
            100e-9, 200e-9, steady_start_monotonic_ns=1000, send_end_monotonic_ns=1100
        )
        self.assertFalse(report["observations"][0]["within_steady_window"])

    async def test_start_and_stop_report_the_applied_head(self):
        advertised, applied = object(), object()
        shard = SimpleNamespace(workchain=0, shard=chain.BASECHAIN_SHARD, seqno=12)
        applied_info = SimpleNamespace(mode=1, capabilities=15, last=applied)
        shard_info = SimpleNamespace(shards=[shard])
        client = create_autospec(chain.PacedClient, instance=True)
        client.call.side_effect = [
            SimpleNamespace(mode=0, capabilities=15, last=advertised),
            applied_info,
            shard_info,
            applied_info,
            shard_info,
        ]
        scanner = chain.Scanner(client, {})
        self.assertIsNone(scanner.head_source)
        await scanner.start_position()
        scanner.stop()
        await scanner.run()
        self.assertEqual(scanner.last_seqno, 12)
        self.assertEqual(scanner.head_source, "shard_client")
        self.assertEqual(
            [call.args for call in client.call.await_args_list],
            [
                ("get_masterchain_info_ext", 0),
                ("get_masterchain_info_ext", 1),
                ("get_shards", applied),
                ("get_masterchain_info_ext", 1),
                ("get_shards", applied),
            ],
        )

    async def test_applied_head_error_does_not_fall_back_to_default(self):
        error = rpc_error("LITE_SERVER_NOTREADY: shard client state is not ready")
        client = create_autospec(chain.PacedClient, instance=True)
        client.call.side_effect = [SimpleNamespace(mode=0, capabilities=15, last=object()), error]
        scanner = chain.Scanner(client, {})
        with self.assertRaises(ToslibError) as raised:
            await scanner.start_position()
        self.assertIs(raised.exception, error)
        self.assertIsNone(scanner.last_seqno)
        self.assertIsNone(scanner.head_source)
        self.assertEqual(
            [call.args for call in client.call.await_args_list],
            [("get_masterchain_info_ext", 0), ("get_masterchain_info_ext", 1)],
        )

    async def test_advertised_reply_to_applied_head_request_is_rejected(self):
        advertised = SimpleNamespace(mode=0, capabilities=15, last=object())
        client = create_autospec(chain.PacedClient, instance=True)
        client.call.side_effect = [advertised, advertised]
        scanner = chain.Scanner(client, {})
        with self.assertRaisesRegex(RuntimeError, "head mode 0, requested 1"):
            await scanner.start_position()
        self.assertIsNone(scanner.head_source)

    async def test_retry_at_each_block_read_resumes_in_order_without_double_counting(self):
        for failing in ("lookup_block", "get_block_header", "get_block_transactions"):
            with self.subTest(failing=failing):
                attempts = 0
                first_retry_wait = []

                async def read(method, seqno):
                    nonlocal attempts
                    if (method, seqno) == (failing, 12):
                        attempts += 1
                        if attempts == 1:
                            asyncio.get_running_loop().call_soon(
                                lambda: first_retry_wait.append(time.time())
                            )
                        if attempts <= 2:
                            raise rpc_error(LAG)

                node = ScanNode(read)
                scanner = node.scanner
                await asyncio.wait_for(scanner.run(poll=0.001), timeout=3)
                self.assertIsNone(scanner.lag)
                self.assertEqual(scanner.last_seqno, 13)
                self.assertEqual(attempts, 3)
                self.assertEqual([row.seqno for row in scanner.rows], [11, 12, 13])
                for row in scanner.rows:
                    self.assertEqual((row.total, row.by_class), (1, {"wallet": 1}))
                    self.assertGreaterEqual(row.observed, node.completed_at[row.seqno])
                before, recovered, after = scanner.rows
                self.assertIsNone(before.lag_started_at)
                self.assertIsNone(after.lag_started_at)
                assert recovered.lag_started_at is not None
                self.assertGreaterEqual(recovered.lag_started_at, before.observed)
                self.assertLessEqual(recovered.lag_started_at, first_retry_wait[0])
                self.assertEqual(
                    scanner.first_seen[ACCOUNT], [row.observed for row in scanner.rows]
                )

    async def test_persistent_lag_preserves_contiguous_prefix_with_or_without_stop(self):
        for stop_during_lag in (False, True):
            with self.subTest(stop_during_lag=stop_during_lag):

                async def read(method, seqno):
                    if (method, seqno) == ("lookup_block", 12):
                        if stop_during_lag:
                            node.advertised_head = 15
                            node.scanner.stop()
                        raise rpc_error(LAG)

                node = ScanNode(read)
                scanner = node.scanner
                await asyncio.wait_for(scanner.run(poll=0.001, lag_timeout=0.05), timeout=1)
                self.assertEqual([row.seqno for row in scanner.rows], [11])
                self.assertEqual(scanner.first_seen[ACCOUNT], [scanner.rows[0].observed])
                self.assertEqual(scanner.last_seqno, 11)
                self.assertFalse(any(seqno == 13 for _, seqno in node.calls))
                assert scanner.lag is not None
                self.assertEqual(scanner.lag["first_missing_seqno"], 12)
                self.assertEqual(scanner.lag["last_scanned_seqno"], 11)
                self.assertEqual(
                    scanner.lag["advertised_head_seqno"], 15 if stop_during_lag else 13
                )
                self.assertEqual(scanner.lag["timeout_s"], 0.05)
                self.assertEqual(scanner.lag["error"], LAG)

    async def test_lag_deadline_bounds_an_unresponsive_retry(self):
        attempts = 0

        async def read(method, seqno):
            nonlocal attempts
            if (method, seqno) == ("lookup_block", 12):
                attempts += 1
                if attempts == 1:
                    raise rpc_error(LAG)
                await asyncio.Event().wait()

        scanner = ScanNode(read).scanner
        await asyncio.wait_for(scanner.run(poll=0.001, lag_timeout=0.5), timeout=2)
        self.assertEqual(attempts, 2)
        assert scanner.lag is not None
        self.assertEqual(scanner.lag["first_missing_seqno"], 12)
        self.assertEqual(scanner.last_seqno, 11)

    async def test_healthy_reads_do_not_consume_a_lag_budget(self):
        async def read(method, seqno):
            if (method, seqno) == ("lookup_block", 12):
                await asyncio.sleep(0.02)

        scanner = ScanNode(read).scanner
        await asyncio.wait_for(scanner.run(poll=0.001, lag_timeout=0.001), timeout=1)
        self.assertEqual(scanner.last_seqno, 13)
        self.assertIsNone(scanner.lag)

    async def test_new_lag_after_stop_shares_the_original_grace_period(self):
        async def read(method, seqno):
            if method != "lookup_block" or node.calls.count((method, seqno)) != 1:
                return
            if seqno == 11:
                node.scanner.stop()
                raise rpc_error(LAG.replace("seqno=12:", "seqno=11:"))
            if seqno == 12:
                # A healthy first read may take time. By the time this node signals lag
                # again, the stage has already waited out its original grace period.
                await asyncio.sleep(0.15)
                raise rpc_error(LAG)

        node = ScanNode(read)
        await asyncio.wait_for(node.scanner.run(poll=0.001, lag_timeout=0.1), timeout=2)
        self.assertEqual([row.seqno for row in node.scanner.rows], [11])
        self.assertEqual(node.calls.count(("lookup_block", 12)), 1)
        assert node.scanner.lag is not None
        self.assertEqual(node.scanner.lag["first_missing_seqno"], 12)

    async def test_stop_after_lag_scans_to_one_fresh_fixed_head(self):
        async def read(method, seqno):
            if method == "lookup_block" and seqno == 12 and node.calls.count((method, seqno)) == 1:
                node.scanner.stop()
                # While the original batch is outstanding, the node learns two more blocks.
                node.advertised_head = 15
                raise rpc_error(LAG)
            if method == "lookup_block" and seqno == 13:
                # The stop snapshot must already be fixed when the original batch finishes.
                node.advertised_head = 16

        node = ScanNode(read)
        await asyncio.wait_for(node.scanner.run(poll=0.001, lag_timeout=0.1), timeout=1)
        self.assertEqual(node.head_reads, [13, 15])
        self.assertEqual(node.head_modes, [0, 0])
        self.assertEqual(node.scanner.head_source, "advertised")
        self.assertEqual([row.seqno for row in node.scanner.rows], [11, 12, 13, 14, 15])
        self.assertEqual(node.scanner.last_seqno, 15)
        self.assertIsNone(node.scanner.lag)

    async def test_unrelated_errors_propagate_on_the_first_attempt(self):
        for error in (
            rpc_error(NOT_FOUND),  # Missing historical block without a shard lag indication.
            rpc_error("LITE_SERVER_NOTREADY: external message source rate limit exceeded"),
            rpc_error(LAG.replace("LITE_SERVER_NOTREADY", "LITE_SERVER_UNKNOWN")),
            RuntimeError(LAG),
            TimeoutError("unrelated transport timeout"),
        ):
            with self.subTest(error=error):

                async def read(method, seqno):
                    if (method, seqno) == ("lookup_block", 12):
                        raise error

                node = ScanNode(read)
                with self.assertRaises(type(error)) as raised:
                    await asyncio.wait_for(node.scanner.run(poll=0.001), timeout=1)
                self.assertIs(raised.exception, error)
                self.assertEqual(node.calls.count(("lookup_block", 12)), 1)

    async def test_final_head_rpc_error_survives_concurrent_block_timeout(self):
        async def read(method, seqno):
            node.scanner.stop()
            raise rpc_error(LAG)

        node = ScanNode(read)
        error = rpc_error("LITE_SERVER_UNKNOWN: cannot read masterchain info")
        with patch.object(
            node.scanner, "_shard_head", side_effect=[SimpleNamespace(seqno=13), error]
        ):
            with self.assertRaises(ToslibError) as raised:
                await asyncio.wait_for(node.scanner.run(poll=0.001, lag_timeout=0.05), timeout=1)
        self.assertIs(raised.exception, error)


if __name__ == "__main__":
    unittest.main()
