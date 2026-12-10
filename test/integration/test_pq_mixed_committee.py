"""Offline checks for the seven-validator election and witness selections."""

import argparse
from types import SimpleNamespace

import pytest
from pq_mixed_election_rehearsal import target_committee, three_suite_witness_seats


@pytest.mark.parametrize("suite, identifier", [("mldsa44", 1), ("mldsa65", 6), ("mldsa87", 5)])
def test_target_committee_accepts_uniform_sets(suite, identifier):
    assert target_committee(",".join([suite] * 7)) == (identifier,) * 7


@pytest.mark.parametrize("value", ["mldsa44", ",".join(["mldsa44"] * 6 + ["unknown"])])
def test_target_committee_refuses_invalid_seats(value):
    with pytest.raises(argparse.ArgumentTypeError):
        target_committee(value)


def test_choose_quorum_that_requires_all_three_suites():
    wallets = [
        SimpleNamespace(address=SimpleNamespace(hash_part=bytes([i]) * 32)) for i in range(7)
    ]
    suite_ids = target_committee("mldsa87,mldsa65,mldsa44,mldsa44,mldsa65,mldsa87,mldsa44")
    committee = {
        "validators": [
            {
                "controller_id_hex": wallet.address.hash_part.hex(),
                "algorithm_id": suite,
                "weight": 1,
            }
            for wallet, suite in zip(wallets, suite_ids, strict=True)
        ]
    }
    assert three_suite_witness_seats(wallets, committee) == {0, 1, 2, 3, 4}
    committee["validators"][6]["weight"] = 10
    with pytest.raises(ValueError, match="requires? all five|require all five"):
        three_suite_witness_seats(wallets, committee)
