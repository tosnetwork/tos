"""Offline checks for the seven-validator election and witness selections."""

import argparse
import asyncio
import shlex
import struct
import sys
from types import SimpleNamespace

import pq_mixed_election_rehearsal as rehearsal
import pytest
from contract.pq_auth import byte_chain
from pq_mixed_election_rehearsal import (
    SUITE_LENGTH,
    audit_block_certificate,
    read_block_certificate,
    target_committee,
    three_suite_witness_seats,
    verify_first_config_vote,
    verify_single_complaint_vote,
)
from pytosiq_core import HashMap, begin_cell


@pytest.mark.parametrize("stored_seat", [3, 4])
def test_config_vote_counts_the_expected_current_seat(stored_seat):
    set_hash = bytes([2]) * 32
    proposal = begin_cell().store_uint(0xF3, 8).end_cell()
    voters = HashMap(16)
    voters.set_int_key(stored_seat, begin_cell().store_uint(200, 32).end_cell())
    record = (
        begin_cell()
        .store_uint(0xCE, 8)
        .store_uint(300, 32)
        .store_ref(proposal)
        .store_bit(1)
        .store_dict(voters.serialize())
        .store_int(80, 64)
        .store_bytes(set_hash)
        .store_uint(0, 24)
        .end_cell()
    )
    if stored_seat == 3:
        assert (
            verify_first_config_vote(record.begin_parse(), proposal.hash, set_hash, 3, 120, 10)
            == 80
        )
    else:
        with pytest.raises(AssertionError, match="unexpected Config voters"):
            verify_first_config_vote(record.begin_parse(), proposal.hash, set_hash, 3, 120, 10)


@pytest.mark.parametrize("result", ["valid", "wrong-validator", "missing-ballot"])
def test_complaint_ballot_uses_native_console(tmp_path, result):
    validator = bytes([1]) * 32
    complaint = bytes([2]) * 32
    boc = begin_cell().store_uint(0xBC, 8).end_cell().to_boc()
    reported_validator = complaint if result == "wrong-validator" else validator
    console = tmp_path / "native console.py"
    console.write_text(
        "from pathlib import Path\n"
        "import sys\n"
        "command, election, complaint, output = sys.argv[2].split()\n"
        "assert command == 'create-complaint-vote' and election == '17'\n"
        f"assert complaint == '0x{complaint.hex()}'\n"
        f"print('success: validator={reported_validator.hex().upper()}')\n"
        + (f"Path(output).write_bytes({bytes(boc)!r})\n" if result != "missing-ballot" else "")
    )
    console_command = shlex.join([sys.executable, str(console)])

    async def create():
        return await rehearsal.create_complaint_ballot(
            console_command, tmp_path, 17, complaint, validator
        )

    if result == "valid":
        assert asyncio.run(create()) == boc
    else:
        with pytest.raises(RuntimeError, match="unexpected validator|without writing a ballot"):
            asyncio.run(create())


@pytest.mark.parametrize("stored_weight", [70, 69])
def test_complaint_vote_counts_only_the_proven_current_seat(stored_weight):
    set_hash = bytes([2]) * 32
    complaint = begin_cell().store_uint(0xBC, 8).end_cell()
    voters = HashMap(16)
    voters.set_int_key(3, begin_cell().store_uint(200, 32).end_cell())
    record = (
        begin_cell()
        .store_uint(0x2D, 8)
        .store_ref(complaint)
        .store_dict(voters.serialize())
        .store_bytes(set_hash)
        .store_int(stored_weight, 64)
        .end_cell()
    )
    if stored_weight == 70:
        assert (
            verify_single_complaint_vote(record.begin_parse(), complaint.hash, set_hash, 3, 120, 10)
            == 70
        )
    else:
        with pytest.raises(AssertionError, match="complaint weight"):
            verify_single_complaint_vote(record.begin_parse(), complaint.hash, set_hash, 3, 120, 10)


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


@pytest.mark.parametrize("include_third_suite", [True, False])
def test_audit_exact_archived_workchain_certificate(tmp_path, include_third_suite):
    block = SimpleNamespace(
        workchain=0,
        shard=-(1 << 63),
        seqno=32,
        root_hash=b"\xab" * 32,
        file_hash=b"\xcd" * 32,
    )
    identities = [(bytes([i]) * 32, suite) for i, suite in enumerate((1, 5, 6, 1), start=1)]
    members = [
        {"controller_id_hex": identity.hex(), "algorithm_id": suite, "weight": 1 << 57}
        for identity, suite in identities
    ]
    # Replacing the sole 65 signer with another 44 signer keeps quorum weight intact.
    signers = identities[:3] if include_third_suite else [*identities[:2], identities[3]]
    expected_signers = {identity.hex() for identity, _suite in signers}
    entries = HashMap(16)
    for index, (identity, suite) in enumerate(signers):
        length = SUITE_LENGTH[suite]
        packed = begin_cell().store_uint(length, 32).store_ref(byte_chain(bytes(length))).end_cell()
        pair = begin_cell().store_bytes(identity).store_uint(suite, 16).store_ref(packed).end_cell()
        entries.set_int_key(index, pair)
    certificate = (
        begin_cell()
        .store_uint(0x13, 8)
        .store_uint(7, 32)
        .store_uint(8, 32)
        .store_uint(len(signers), 32)
        .store_uint(len(signers), 64)
        .store_dict(entries.serialize())
        .store_bytes(b"\x11" * 32)
        .store_uint(9, 32)
        .store_ref(begin_cell().end_cell())
        .end_cell()
        .to_boc()
    )
    name = f"signatures_(0,8000000000000000,32):{block.root_hash.hex()}:{block.file_hash.hex()}"
    package = tmp_path / "files/packages/temp.archive.0.0_8000000000000000.pack"
    package.parent.mkdir(parents=True)
    package.write_bytes(
        struct.pack("<III", 0xAE8FDD01, (len(name) << 16) | 0x1E8B, len(certificate))
        + name.upper().encode()
        + certificate
    )
    actual = read_block_certificate(tmp_path, block)
    assert actual is not None and actual == certificate
    if include_third_suite:
        audited = audit_block_certificate(
            actual, {"validators": members}, expected_signers, workchain=True
        )
        assert audited["weight_by_suite"] == {1: 1, 5: 1, 6: 1}
        assert (audited["weight"], audited["total_weight"]) == (3, 4)
    else:
        with pytest.raises(AssertionError, match="must contain all three suites"):
            audit_block_certificate(
                actual, {"validators": members}, expected_signers, workchain=True
            )
