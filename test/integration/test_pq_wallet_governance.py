"""Check the exact ConfigParam 21 value submitted by the wallet rehearsal."""

import asyncio
from unittest.mock import create_autospec

import pytest
from contract import WalletV1
from pytosiq_core import Address, begin_cell
from toslib.client import ToslibClient

from test.integration.pq_mixed_election_rehearsal import (
    Rehearsal,
    gas_credit,
    proposal,
    with_gas_credit,
)


def prices(prefix, tag, credit):
    builder = begin_cell()
    if prefix:
        builder.store_uint(0xD1, 8).store_uint(100, 64).store_uint(667, 64)
    builder.store_uint(tag, 8).store_uint(436907, 64).store_uint(2_000_000, 64)
    if tag == 0xDE:
        builder.store_uint(3_000_000, 64)
    return (
        builder.store_uint(credit, 64)
        .store_uint(20_000_000, 64)
        .store_uint(100_000_000, 64)
        .store_uint(1_000_000_000, 64)
        .end_cell()
    )


@pytest.mark.parametrize(("prefix", "tag"), [(False, 0xDD), (True, 0xDE)])
def test_reprice_only_credit(prefix, tag):
    current = prices(prefix, tag, 20_000)
    assert gas_credit(current) == 20_000
    value = with_gas_credit(current, 32_000)
    assert value.hash == prices(prefix, tag, 32_000).hash
    assert gas_credit(value) == 32_000


def test_refuses_noncanonical_gas_prices():
    current = prices(True, 0xDE, 20_000)
    extra = begin_cell().store_slice(current.begin_parse()).store_bit(0).end_cell()
    with pytest.raises(ValueError, match="invalid CP21"):
        with_gas_credit(extra, 32_000)


def test_ordinary_vote_binds_previous_cp21_and_proposed_cell():
    current = prices(True, 0xDE, 20_000)
    updated = with_gas_credit(current, 32_000)
    digest, message = proposal(21, updated, current, critical=False)
    body = message.begin_parse()
    assert body.load_uint(32) == 0x6E565052
    body.skip_bits(64 + 32)
    change = body.load_ref()
    assert change.hash == digest
    assert not body.load_bit()
    assert body.remaining_bits == body.remaining_refs == 0
    proposal_body = change.begin_parse()
    assert proposal_body.load_uint(8) == 0xF3 and proposal_body.load_int(32) == 21
    proposed = proposal_body.load_maybe_ref()
    assert proposed is not None and proposed.hash == updated.hash
    assert proposal_body.load_bit() and proposal_body.load_bytes(32) == current.hash
    assert proposal_body.remaining_bits == proposal_body.remaining_refs == 0


def test_vote_refuses_a_changed_proven_base(tmp_path):
    def refuse_send(_):
        pytest.fail("sent a proposal based on a different CP21 layout")

    previous = prices(True, 0xDE, 20_000)
    rehearsal = Rehearsal(tmp_path, None, tmp_path)
    client = create_autospec(ToslibClient, instance=True)
    client.get_config_param.return_value = prices(False, 0xDD, 20_000)
    rehearsal._client = client
    faucet = create_autospec(WalletV1, instance=True)
    faucet.address = Address("-1:" + "55" * 32)
    faucet.send.side_effect = refuse_send
    with pytest.raises(AssertionError, match="changed since the proof"):
        asyncio.run(
            rehearsal.submit_votes(
                faucet, 21, with_gas_credit(previous, 32_000), "CP21", expected_current=previous
            )
        )
    client.get_config_param.assert_awaited_once_with(21)
    faucet.send.assert_not_awaited()
