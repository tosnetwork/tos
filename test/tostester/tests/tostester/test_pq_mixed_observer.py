import importlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tosapi.toslib_api import Error
from toslib.toslibjson import ToslibError
from tostester.n6_cluster import LITE_LOOKUP_STALE_ANCHOR


@pytest.mark.asyncio
async def test_mixed_observer_retries_lookup_with_stale_anchor(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[4]))
    rehearsal = importlib.import_module("test.integration.pq_mixed_election_rehearsal")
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
