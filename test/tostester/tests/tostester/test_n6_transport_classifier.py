from types import SimpleNamespace

import pytest
from tosapi import toslib_api
from toslib.toslibjson import ToslibError
from tostester.n6_cluster import _is_lite_transport_error, require_agreed_masterchain_block


@pytest.mark.parametrize(
    ("code", "message", "expected"),
    [
        (500, "LITE_SERVER_NETWORKtimeout for adnl query query", True),
        (500, "LITE_SERVER_NETWORK", True),
        (500, "NO_LITE_SERVERS", False),
        (500, "NOT_ENOUGH_FUNDS", False),
        (651, "not in db", False),
        (400, "LITE_SERVER_NETWORKtimeout for adnl query query", False),
        # toslib's last-block synchronisation wraps the transport error it hit.
        (
            500,
            "INTERNAL: get last block failed LITE_SERVER_NETWORKtimeout for adnl query query",
            True,
        ),
        (
            500,
            "INTERNAL: get last block failed LITE_SERVER_UNKNOWN: timeout(during last block synchronization)",
            True,
        ),
        (500, "INTERNAL: get last block failed LITE_SERVER_UNKNOWN: invalid proof", False),
        (500, "INTERNAL: get last block failed NO_LITE_SERVERS", False),
        (500, "INTERNAL: get last block failed LITE_SERVER_NOTREADY: node not synced", False),
        (500, "INTERNAL: LITE_SERVER_NETWORKtimeout for adnl query query", False),
        (400, "INTERNAL: get last block failed LITE_SERVER_NETWORKtimeout", False),
    ],
)
def test_real_toslib_transport_error_classifier(code: int, message: str, expected: bool) -> None:
    error = ToslibError(toslib_api.Error(code=code, message=message))
    assert _is_lite_transport_error(error) is expected


@pytest.mark.parametrize("error", [RuntimeError("failure"), ValueError("failure")])
def test_non_toslib_errors_are_not_transport_errors(error: BaseException) -> None:
    assert not _is_lite_transport_error(error)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message, retry",
    [
        ("LITE_SERVER_UNKNOWN: specified mc block is older than block's masterchain ref", True),
        ("LITE_SERVER_UNKNOWN: invalid proof", False),
    ],
)
async def test_masterchain_lookup_retries_only_exact_stale_anchor(message, retry):
    class Client:
        attempts = 0

        async def lookup_block(self, *, workchain, shard, seqno):
            self.attempts += 1
            if self.attempts == 1:
                raise ToslibError(toslib_api.Error(code=500, message=message))
            return SimpleNamespace(
                workchain=workchain,
                shard=shard,
                seqno=seqno,
                root_hash=bytes([1]) * 32,
                file_hash=bytes([2]) * 32,
            )

    client = Client()
    counters: dict[str, dict[str, int]] = {}

    async def lookup():
        return await require_agreed_masterchain_block(
            {"node": client},
            9,
            transport_retry_counts=counters,
            transport_retry_budget_seconds=1,
            transport_retry_delay_seconds=0,
        )

    if retry:
        assert await lookup() == f"(-1,8000000000000000,9):{'01' * 32}:{'02' * 32}"
        assert client.attempts == 2 and counters == {"node": {"lookup_block": 1}}
    else:
        with pytest.raises(ToslibError, match="invalid proof"):
            await lookup()
        assert client.attempts == 1 and counters == {}
