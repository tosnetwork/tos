"""Offline checks for the seven-validator election and witness selections."""

import argparse
import asyncio
import base64
import shlex
import struct
import sys
from types import SimpleNamespace

import pq_mixed_election_rehearsal as rehearsal
import pytest
from contract.pq_auth import byte_chain
from pq_mixed_election_rehearsal import (
    CONSENSUS_SUITE_BITS,
    MLDSA44,
    MLDSA65,
    MLDSA87,
    SUITE_LENGTH,
    audit_block_certificate,
    read_block_certificate,
    target_committee,
    three_suite_witness_seats,
    verify_first_config_vote,
    verify_single_complaint_vote,
    witness_frontier,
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


@pytest.mark.parametrize("suite, identifier", [("mldsa44", 1), ("mldsa65", 5), ("mldsa87", 6)])
def test_target_committee_accepts_uniform_sets(suite, identifier):
    assert target_committee(",".join([suite] * 7)) == (identifier,) * 7


def test_v17_suite_order_preserves_admission_bits_and_signature_lengths():
    assert {
        (name, identifier, CONSENSUS_SUITE_BITS[identifier], SUITE_LENGTH[identifier])
        for name, identifier in (("mldsa44", MLDSA44), ("mldsa65", MLDSA65), ("mldsa87", MLDSA87))
    } == {
        ("mldsa44", 1, 0x01, 2420),
        ("mldsa65", 5, 0x04, 3309),
        ("mldsa87", 6, 0x02, 4627),
    }


@pytest.mark.parametrize("value", ["mldsa44", ",".join(["mldsa44"] * 6 + ["unknown"])])
def test_target_committee_refuses_invalid_seats(value):
    with pytest.raises(argparse.ArgumentTypeError):
        target_committee(value)


@pytest.mark.parametrize(
    ("roster", "run_witness"),
    [
        ("mldsa44,mldsa44,mldsa44,mldsa65,mldsa65,mldsa87,mldsa87", True),
        ("mldsa44,mldsa44,mldsa65,mldsa65,mldsa65,mldsa87,mldsa87", False),
    ],
)
def test_witness_drill_requires_its_exact_roster(roster, run_witness):
    assert rehearsal.supports_three_suite_witness(target_committee(roster)) is run_witness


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


def test_choose_witness_at_the_inclusive_quorum_boundary():
    wallets = [
        SimpleNamespace(address=SimpleNamespace(hash_part=bytes([i]) * 32)) for i in range(7)
    ]
    suites = target_committee("mldsa44,mldsa44,mldsa44,mldsa65,mldsa65,mldsa87,mldsa87")
    weights = [2, 2, 1, 1, 1, 1, 1]
    committee = {
        "validators": [
            {
                "controller_id_hex": wallet.address.hash_part.hex(),
                "algorithm_id": suite,
                "weight": weight,
            }
            for wallet, suite, weight in zip(wallets, suites, weights, strict=True)
        ]
    }
    live = three_suite_witness_seats(wallets, committee)
    active = sum(weights[seat] for seat in live)
    assert active == 6
    assert all(active - weights[seat] < 6 for seat in live)


def certificate_boc(signers, weight):
    entries = HashMap(16)
    for index, (identity, suite) in enumerate(signers):
        length = SUITE_LENGTH[suite]
        packed = begin_cell().store_uint(length, 32).store_ref(byte_chain(bytes(length))).end_cell()
        pair = begin_cell().store_bytes(identity).store_uint(suite, 16).store_ref(packed).end_cell()
        entries.set_int_key(index, pair)
    return (
        begin_cell()
        .store_uint(0x13, 8)
        .store_uint(7, 32)
        .store_uint(8, 32)
        .store_uint(len(signers), 32)
        .store_uint(weight, 64)
        .store_dict(entries.serialize())
        .store_bytes(b"\x11" * 32)
        .store_uint(9, 32)
        .store_ref(begin_cell().end_cell())
        .end_cell()
        .to_boc()
    )


def block_at(workchain, seqno):
    return SimpleNamespace(
        workchain=workchain,
        shard=-(1 << 63),
        seqno=seqno,
        root_hash=seqno.to_bytes(32),
        file_hash=bytes(32),
    )


@pytest.mark.parametrize(
    ("head", "head_time", "shard", "shard_time", "chosen"),
    [
        pytest.param(108, 1003, 51, 1001, True, id="first-block-after-the-stop"),
        pytest.param(108, 1003, 51, 1000, False, id="next-block-begun-before-the-stop"),
        # The workchain had run ahead of the height that the masterchain knew.
        pytest.param(108, 1003, 58, 1000, False, id="eighth-block-begun-before-the-stop"),
        pytest.param(108, 1003, 50, 1001, False, id="workchain-has-not-advanced"),
        pytest.param(107, 1003, 51, 1001, False, id="masterchain-below-the-target"),
        pytest.param(108, 1000, 51, 1001, False, id="masterchain-begun-before-the-stop"),
    ],
)
def test_witness_takes_only_blocks_begun_after_the_stop(head, head_time, shard, shard_time, chosen):
    master, work = block_at(-1, head), block_at(0, shard)
    times = {-1: head_time, 0: shard_time}

    class Reader:
        async def get_masterchain_info(self):
            return SimpleNamespace(last=master)

        async def get_shards(self, block):
            assert block is master
            return SimpleNamespace(shards=[work])

        async def get_block_header(self, block):
            return SimpleNamespace(gen_utime=times[block.workchain])

    # The seats stopped at 1000.4: a block stamped 1000 may be from before that moment.
    frontier = asyncio.run(witness_frontier(Reader(), 108, {(0, -(1 << 63)): 50}, 1000.4))
    assert frontier == ((master, [work]) if chosen else None)


def test_audit_names_the_signers_and_the_block_of_a_wrong_certificate():
    signers = [
        (bytes([i]) * 32, suite)
        for i, suite in enumerate((MLDSA44, MLDSA87, MLDSA65, MLDSA44), start=1)
    ]
    members = [
        {"controller_id_hex": identity.hex(), "algorithm_id": suite, "weight": 1}
        for identity, suite in signers
    ]
    names = [identity.hex() for identity, _ in signers]
    # The third seat signed without being expected, the fourth was expected and did not sign.
    with pytest.raises(AssertionError) as failure:
        audit_block_certificate(
            certificate_boc(signers[:3], 3),
            {"validators": members},
            {names[0], names[1], names[3]},
            block_at(0, 785),
        )
    text = str(failure.value)
    assert f"block {rehearsal.block_identity(block_at(0, 785))}, slot 9" in text
    assert f"expected {[names[0], names[1], names[3]]}, seen {names[:3]}" in text
    assert f"unexpected {[names[2]]}, missing {[names[3]]}" in text


def test_audit_accepts_certificate_at_exactly_two_thirds():
    signers = [
        (bytes([i]) * 32, suite) for i, suite in enumerate((MLDSA44, MLDSA87, MLDSA65), start=1)
    ]
    members = [
        {"controller_id_hex": identity.hex(), "algorithm_id": suite, "weight": weight}
        for (identity, suite), weight in zip([*signers, (bytes(32), 1)], [2, 1, 1, 2], strict=True)
    ]
    audited = audit_block_certificate(
        certificate_boc(signers, 4),
        {"validators": members},
        {identity.hex() for identity, _ in signers},
        block_at(-1, 32),
    )
    assert (audited["weight"], audited["total_weight"]) == (4, 6)


def test_rpc_receipt_rejects_a_changed_signature_of_the_same_size(monkeypatch):
    signers = [
        (bytes([i]) * 32, suite) for i, suite in enumerate((MLDSA44, MLDSA87, MLDSA65), start=1)
    ]
    members = [
        {"controller_id_hex": identity.hex(), "algorithm_id": suite, "weight": 1}
        for identity, suite in signers
    ]
    block = SimpleNamespace(
        workchain=-1, shard=-(1 << 63), seqno=809, root_hash=bytes(32), file_hash=bytes(32)
    )

    def encode(raw):
        return base64.b64encode(raw).decode()

    identity = {
        "workchain": block.workchain,
        "shard": str(block.shard),
        "seqno": block.seqno,
        "root_hash": encode(block.root_hash),
        "file_hash": encode(block.file_hash),
    }
    signatures = [
        {
            "validator_id": encode(signer),
            "algorithm_id": suite,
            "signature": encode(bytes(SUITE_LENGTH[suite])),
        }
        for signer, suite in signers
    ]
    result = {
        "@type": "blocks.blockSignatures.simplexPq",
        "id": identity,
        "proof": {"to": identity},
        "session_id": "session",
        "verification": {
            "status": "node_verified",
            "scope": "anchored_finality",
            "expected_session_id": "session",
            "total_weight": "3",
            "verified_weight": "3",
            "quorum_threshold": "2",
        },
        "signatures": signatures,
    }
    monkeypatch.setattr(rehearsal, "read_explorer_rpc", lambda *_: {"response": {"result": result}})
    args = (
        0,
        block,
        {"validators": members},
        {signer.hex() for signer, _suite in signers},
        certificate_boc(signers, 3),
    )
    assert rehearsal.read_explorer_finality(*args).get("certificate_sha256")
    signature = signatures[2]["signature"]
    assert isinstance(signature, str)
    payload = bytearray(base64.b64decode(signature))
    payload[0] ^= 1
    signatures[2]["signature"] = encode(payload)
    with pytest.raises(AssertionError, match="differ from archived certificate"):
        rehearsal.read_explorer_finality(*args)


@pytest.mark.parametrize("include_third_suite", [True, False])
def test_audit_exact_archived_workchain_certificate(tmp_path, include_third_suite):
    block = SimpleNamespace(
        workchain=0,
        shard=-(1 << 63),
        seqno=32,
        root_hash=b"\xab" * 32,
        file_hash=b"\xcd" * 32,
    )
    identities = [
        (bytes([i]) * 32, suite)
        for i, suite in enumerate((MLDSA44, MLDSA87, MLDSA65, MLDSA44), start=1)
    ]
    members = [
        {"controller_id_hex": identity.hex(), "algorithm_id": suite, "weight": 1 << 57}
        for identity, suite in identities
    ]
    # Replacing the sole 65 signer with another 44 signer keeps quorum weight intact.
    signers = identities[:3] if include_third_suite else [*identities[:2], identities[3]]
    expected_signers = {identity.hex() for identity, _suite in signers}
    certificate = certificate_boc(signers, len(signers))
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
            actual, {"validators": members}, expected_signers, block, workchain=True
        )
        assert audited["weight_by_suite"] == {MLDSA44: 1, MLDSA65: 1, MLDSA87: 1}
        assert (audited["weight"], audited["total_weight"]) == (3, 4)
    else:
        with pytest.raises(AssertionError, match="must contain all three suites"):
            audit_block_certificate(
                actual, {"validators": members}, expected_signers, block, workchain=True
            )
