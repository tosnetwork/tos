import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pytosiq_core import HashMap, begin_cell
from tosapi.toslib_api import Error
from toslib.toslibjson import ToslibError
from tostester.n6_cluster import LITE_LOOKUP_STALE_ANCHOR


@pytest.mark.parametrize("fault", ["height", "count", "duration", "reason"])
def test_protocol_legacy_stop_requires_complete_evidence(monkeypatch, fault):
    root = Path(__file__).resolve().parents[4]
    monkeypatch.syspath_prepend(str(root))
    spec = importlib.util.spec_from_file_location(
        "pq_protocol_legacy", root / "test/integration/pq_mixed_election_rehearsal.py"
    )
    assert spec is not None and spec.loader is not None
    rehearsal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rehearsal)
    samples = [{"height": 20, "monotonic_ns": i * 1_000_000_000} for i in range(10)]
    reasons = ["protocol version is not supported by this build"]
    rehearsal.check_legacy_stop(samples, 20, reasons)
    if fault == "height":
        samples[-1]["height"] = 21
        message = "did not stop"
    elif fault == "count":
        samples = samples[:9]
        message = "incomplete"
    elif fault == "duration":
        samples[-1]["monotonic_ns"] -= 1
        message = "too short"
    else:
        reasons = []
        message = "did not log"
    with pytest.raises(AssertionError, match=message):
        rehearsal.check_legacy_stop(samples, 20, reasons)


def test_protocol_upgrade_gap_limit(monkeypatch):
    root = Path(__file__).resolve().parents[4]
    monkeypatch.syspath_prepend(str(root))
    spec = importlib.util.spec_from_file_location(
        "pq_protocol_gap", root / "test/integration/pq_mixed_election_rehearsal.py"
    )
    assert spec is not None and spec.loader is not None
    rehearsal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rehearsal)
    rehearsal.check_protocol_gap({"largest_gap_seconds": 3.0})
    with pytest.raises(AssertionError, match="3 s gap limit"):
        rehearsal.check_protocol_gap({"largest_gap_seconds": 3.000001})


def test_protocol_upgrade_preserves_both_entries(monkeypatch):
    root = Path(__file__).resolve().parents[4]
    monkeypatch.syspath_prepend(str(root))
    spec = importlib.util.spec_from_file_location(
        "pq_protocol_rehearsal", root / "test/integration/pq_mixed_election_rehearsal.py"
    )
    assert spec is not None and spec.loader is not None
    rehearsal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rehearsal)
    for quic in (False, True):
        for dictionary in (None, {0: 400, 1: 1000, 10: 250, 255: 123}):

            def entry(use_quic, slots):
                return (
                    begin_cell()
                    .store_uint(0x22, 8)
                    .store_uint(0, 5)
                    .store_uint(2, 2)
                    .store_bit(use_quic)
                    .store_uint(slots, 32)
                    .store_dict(
                        None
                        if dictionary is None
                        else HashMap(
                            8,
                            map_={
                                key: begin_cell().store_uint(value, 32).end_cell()
                                for key, value in dictionary.items()
                            },
                        ).serialize(),
                    )
                    .end_cell()
                )

            original = (
                begin_cell()
                .store_uint(0x10, 8)
                .store_bit(1)
                .store_ref(entry(quic, 4))
                .store_bit(1)
                .store_ref(entry(not quic, 9))
                .end_cell()
            )
            changed = rehearsal.with_consensus_protocol(original, 3)
            assert rehearsal.decode_governed_parameter(30, original) == (2, 2)
            assert rehearsal.decode_governed_parameter(30, changed) == (3, 3)
            assert changed.hash != original.hash
            assert rehearsal.with_consensus_protocol(changed, 2).hash == original.hash


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", [None, "height", "time", "workchain"])
async def test_protocol_witness_requires_a_new_post_switch_workchain_block(monkeypatch, fault):
    root = Path(__file__).resolve().parents[4]
    monkeypatch.syspath_prepend(str(root))
    spec = importlib.util.spec_from_file_location(
        "pq_protocol_frontier", root / "test/integration/pq_mixed_election_rehearsal.py"
    )
    assert spec is not None and spec.loader is not None
    rehearsal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rehearsal)
    head = SimpleNamespace(seqno=30)
    shard = SimpleNamespace(
        workchain=1 if fault == "workchain" else 0,
        shard=-(1 << 63),
        seqno=20 if fault == "height" else 40,
    )
    reader = SimpleNamespace(
        get_shards=AsyncMock(return_value=SimpleNamespace(shards=[shard])),
        get_block_header=AsyncMock(
            side_effect=[
                SimpleNamespace(gen_utime=101),
                SimpleNamespace(gen_utime=100 if fault == "time" else 101),
            ]
        ),
    )
    monkeypatch.setattr(rehearsal, "current_head", AsyncMock(return_value=head))
    result = await rehearsal.witness_frontier(reader, 30, {(0, -(1 << 63)): 20}, 100, workchain=0)
    assert result == ((head, [shard]) if fault is None else None)


@pytest.mark.asyncio
async def test_mixed_observer_retries_lookup_with_stale_anchor(monkeypatch):
    root = Path(__file__).resolve().parents[4]
    monkeypatch.syspath_prepend(str(root))
    # Load the script directly because CPython can provide its own test package.
    spec = importlib.util.spec_from_file_location(
        "pq_mixed_election_rehearsal", root / "test/integration/pq_mixed_election_rehearsal.py"
    )
    assert spec is not None and spec.loader is not None
    rehearsal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rehearsal)
    target = SimpleNamespace(workchain=-1, shard=-(1 << 63), seqno=24)
    shards = [
        SimpleNamespace(
            workchain=0, shard=-(1 << 63), seqno=23, root_hash=bytes(32), file_hash=bytes(32)
        )
    ]
    shard_result = SimpleNamespace(shards=shards)
    reader = SimpleNamespace(
        lookup_block=AsyncMock(
            side_effect=[ToslibError(Error(500, LITE_LOOKUP_STALE_ANCHOR)), target]
        ),
        get_shards=AsyncMock(return_value=shard_result),
    )
    reference = SimpleNamespace(get_shards=AsyncMock(return_value=shard_result))
    head = AsyncMock(return_value=target)
    monkeypatch.setattr(rehearsal, "current_head", head)
    observed = await rehearsal.Rehearsal.matching_observation(
        None, reader, reference, target, "rejoin"
    )
    assert observed == shards
    assert reader.lookup_block.await_count == head.await_count == 2
