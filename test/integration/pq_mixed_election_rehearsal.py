#!/usr/bin/env python3
"""Activate v17 and rehearse elections with a configured consensus committee."""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import replace
from itertools import combinations
from pathlib import Path
from typing import Any, NotRequired, TypedDict
from urllib.request import Request, urlopen

from contract import WalletV1, WalletV1Blueprint
from pytosiq_core import (
    Account,
    Address,
    Cell,
    CurrencyCollection,
    InternalMsgInfo,
    MessageAny,
    Transaction,
    WalletMessage,
    begin_cell,
)
from tosapi import tos_api
from tosapi.toslib_api import Internal_transactionId, Msg_dataRaw
from toslib.client import ToslibClient
from toslib.toslibjson import ToslibError
from tostester.install import Install, run_fift
from tostester.n6_cluster import (
    LITE_LOOKUP_STALE_ANCHOR,
    _structured_masterchain_timing,
    block_id_text,
)
from tostester.network import FullNode, Network, StartOptions, _retryable_startup_lite_error
from tostester.pq_election_fixture import (
    build_production_pool_stake_order,
    elector_body_from_pool_order,
    elector_reply,
)
from tostester.pq_initial_validator import (
    CONSENSUS_SUITE_BITS,
    CONSENSUS_SUITE_LENGTHS,
    MLDSA44,
    MLDSA65,
    MLDSA87,
    make_deterministic_pq_initial_validator,
)

from scripts.x02_config34_proof import decode_validator_set, unpack_pq_bytes

ROOT = Path(__file__).resolve().parents[2]
CONFIG = Address("-1:" + "55" * 32)
ELECTOR = Address("-1:" + "33" * 32)
TOS = 10**9
STAKE = 11_000 * TOS
FUNDING = 80_000 * TOS
SUITE_NAMES = {MLDSA44: "mldsa44", MLDSA65: "mldsa65", MLDSA87: "mldsa87"}
SUITE_LENGTH = {suite: lengths[1] for suite, lengths in CONSENSUS_SUITE_LENGTHS.items()}
REGISTER_COMPLAINT = 0x52674370
COMPLAINT_REGISTERED = 0xF2676350
PQ_COMPLAINT_VOTE = 0x5051636F
COMPLAINT_VOTE_COUNTED = 0xD6745241
PQ_CONFIG_VOTE = 0x5051766F
CONFIG_VOTE_COUNTED = 0xD6745242


def check_protocol_gap(result):
    # The first loopback maximum was 0.945056 s: twice that plus the configured
    # 1 s first-block timeout, rounded up, gives a 3 s limit for this fixture.
    assert result["largest_gap_seconds"] <= 3.0, "protocol activation exceeded the 3 s gap limit"


def check_legacy_stop(samples, activation, reasons):
    assert len(samples) >= 10, "legacy observation is incomplete"
    assert samples[-1]["monotonic_ns"] - samples[0]["monotonic_ns"] >= 9_000_000_000, (
        "legacy observation is too short"
    )
    assert all(sample["height"] == activation for sample in samples), (
        "legacy validator did not stop at activation"
    )
    assert reasons, "legacy node did not log its unsupported protocol refusal"


def target_committee(value):
    identifiers = {name: suite for suite, name in SUITE_NAMES.items()}
    try:
        committee = tuple(identifiers[name] for name in value.split(","))
    except KeyError as error:
        raise argparse.ArgumentTypeError(f"unknown consensus suite {error.args[0]}") from error
    if len(committee) != 7:
        raise argparse.ArgumentTypeError("target committee requires seven comma-separated suites")
    return committee


async def eventually[T](
    label: str, check: Callable[[], Awaitable[T | None]], timeout: int = 60
) -> T:
    try:
        async with asyncio.timeout(timeout):
            while True:
                result = await check()
                if result is not None:
                    return result
                await asyncio.sleep(0.5)
    except TimeoutError as error:
        raise AssertionError(f"timed out waiting for {label}") from error


async def read_parameter(client, index):
    try:
        return await client.get_config_param(index)
    except RuntimeError as error:
        if str(error) != f"live ConfigParam {index} is absent":
            raise
        return None


def decode_governed_parameter(index, cell):
    if cell is None:
        return None
    value = cell.begin_parse()
    if index == 8:
        assert value.load_uint(8) == 0xC4
        result = value.load_uint(32)
        value.load_uint(64)
    elif index == 21:
        return gas_credit(cell)
    elif index == 30:
        assert value.load_uint(8) == 0x10
        versions = []
        for _ in range(2):
            assert value.load_bit(), "both consensus entries must exist"
            entry = value.load_ref().begin_parse()
            assert entry.load_uint(8) == 0x22 and entry.load_uint(5) == 0
            versions.append(entry.load_uint(2))
            entry.load_bit()
            entry.load_uint(32)
            entry.load_dict(8)
            assert entry.remaining_bits == entry.remaining_refs == 0
        result = tuple(versions)
    elif index == 49:
        assert value.load_uint(8) == 0xA2
        result = value.load_uint(8)
    else:
        assert index == 50 and value.load_uint(8) == 0xA3
        result = (value.load_uint(64), value.load_uint(8), value.load_uint(1))
    assert value.remaining_bits == value.remaining_refs == 0
    return result


def with_consensus_protocol(cell, version):
    assert 0 <= version <= 3
    current = cell.begin_parse()
    assert current.load_uint(8) == 0x10
    result = begin_cell().store_uint(0x10, 8)
    for _ in range(2):
        assert current.load_bit(), "both consensus entries must exist"
        entry = current.load_ref().begin_parse()
        prefix = entry.load_bits(13)
        entry.load_uint(2)
        changed = begin_cell().store_bits(prefix).store_uint(version, 2).store_slice(entry)
        result.store_bit(1).store_ref(changed.end_cell())
    assert current.remaining_bits == current.remaining_refs == 0
    updated = result.end_cell()
    assert decode_governed_parameter(30, updated) == (version, version)
    return updated


def gas_credit_offset(cell):
    prices = cell.begin_parse()
    tag = prices.load_uint(8)
    prefix = 0
    if tag == 0xD1:
        prices.skip_bits(128)
        tag = prices.load_uint(8)
        prefix = 136
    fields = {0xDD: 6, 0xDE: 7}.get(tag)
    if fields is None or prices.remaining_bits != fields * 64 or prices.remaining_refs:
        raise ValueError("invalid CP21 GasLimitsPrices cell")
    return prefix + 8 + (192 if tag == 0xDE else 128)


def gas_credit(cell):
    prices = cell.begin_parse()
    prices.skip_bits(gas_credit_offset(cell))
    return prices.load_uint(64)


def with_gas_credit(cell, credit):
    prices = cell.begin_parse()
    prefix = prices.load_bits(gas_credit_offset(cell))
    prices.skip_bits(64)
    return begin_cell().store_bits(prefix).store_uint(credit, 64).store_slice(prices).end_cell()


def activated_version(current, version):
    value = current.begin_parse()
    assert value.load_uint(8) == 0xC4
    value.load_uint(32)
    capabilities = value.load_uint(64)
    assert value.remaining_bits == value.remaining_refs == 0
    return (
        begin_cell()
        .store_uint(0xC4, 8)
        .store_uint(version, 32)
        .store_uint(capabilities, 64)
        .end_cell()
    )


def admission(mask):
    return begin_cell().store_uint(0xA2, 8).store_uint(mask, 8).end_cell()


def retirement(sequence, mask):
    return (
        begin_cell()
        .store_uint(0xA3, 8)
        .store_uint(sequence, 64)
        .store_uint(mask, 8)
        .store_bit(0)
        .end_cell()
    )


def proposal(index, value, current, *, critical=True):
    proposal_cell = begin_cell().store_uint(0xF3, 8).store_int(index, 32).store_bit(1)
    proposal_cell.store_ref(value).store_bit(1).store_bytes(
        current.hash if current is not None else bytes(32)
    )
    digest = proposal_cell.end_cell()
    message = (
        begin_cell()
        .store_uint(0x6E565052, 32)
        .store_uint(0, 64)
        .store_uint(180, 32)
        .store_ref(digest)
        .store_bit(critical)
        .end_cell()
    )
    return digest.hash, message


def compiled_governance_code(install, contract, directory):
    directory.mkdir()
    run_fift(
        install,
        f'"PQ.fif" include\n"auto/{contract}-code.fif" include\n2 boc+>B "code.boc" B>file\n',
        directory,
    )
    return Cell.one_from_boc((directory / "code.boc").read_bytes())


def transfer(wallet, destination, body, amount):
    return WalletMessage(
        send_mode=3,
        message=MessageAny(
            info=InternalMsgInfo(
                ihr_disabled=True,
                bounce=False,
                bounced=False,
                src=wallet.address,
                dest=destination,
                value=CurrencyCollection(tomis=amount),
                ihr_fee=0,
                fwd_fee=0,
                created_lt=0,
                created_at=0,
            ),
            init=None,
            body=body,
        ),
    )


def proven_config(result, index):
    entry = next(entry for entry in result["config_params"] if entry["index"] == index)
    return Cell.one_from_boc(base64.b64decode(entry["boc"]))


def committee_members(committee):
    return {
        row["controller_id_hex"]: (
            row["algorithm_id"],
            row["consensus_key_id_hex"],
            row["adnl_id_hex"],
        )
        for row in committee["validators"]
    }


async def create_complaint_ballot(
    console_command: str, out: Path, election: int, complaint_hash: bytes, validator_id: bytes
) -> bytes:
    # The Python console client does not admit createComplaintVote.
    with tempfile.TemporaryDirectory(prefix="complaint-vote-", dir=out) as directory:
        filename = "ballot.boc"
        command = f"create-complaint-vote {election} 0x{complaint_hash.hex()} {filename}"
        result = await asyncio.to_thread(
            subprocess.run,
            [*shlex.split(console_command), "-c", command, "-t", "20"],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        output = result.stdout + "\n" + result.stderr
        reported = [
            line.strip().removeprefix("success: validator=").lower()
            for line in output.splitlines()
            if line.strip().startswith("success: validator=")
        ]
        if reported != [validator_id.hex()]:
            raise RuntimeError(
                f"Complaint vote console reported an unexpected validator: {output.strip()}"
            )
        try:
            return (Path(directory) / filename).read_bytes()
        except FileNotFoundError as error:
            raise RuntimeError(
                "Complaint vote console returned without writing a ballot"
            ) from error


def verify_single_complaint_vote(record, complaint_hash, set_hash, seat, total_weight, seat_weight):
    assert record.load_uint(8) == 0x2D
    assert record.load_ref().hash == complaint_hash
    voters = record.load_dict(16)
    assert voters is not None and set(voters) == {seat}, "unexpected Elector complaint voters"
    assert record.load_bytes(32) == set_hash, "complaint vote belongs to another validator set"
    weight = record.load_int(64)
    assert weight >= 0 and weight == total_weight * 2 // 3 - seat_weight, "wrong complaint weight"
    assert not record.remaining_bits and not record.remaining_refs
    return weight


def verify_first_config_vote(record, proposal_hash, set_hash, seat, total_weight, seat_weight):
    assert record.load_uint(8) == 0xCE
    record.skip_bits(32)  # Expiration.
    assert record.load_ref().hash == proposal_hash and record.load_bit()
    voters = record.load_dict(16)
    assert voters is not None and set(voters) == {seat}, "unexpected Config voters"
    weight = record.load_int(64)
    assert weight >= 0 and weight == total_weight * 3 // 4 - seat_weight, "wrong Config weight"
    assert record.load_bytes(32) == set_hash, "Config vote belongs to another validator set"
    assert record.remaining_bits == 24 and not record.remaining_refs  # Rounds, wins, losses.
    return weight


def require_mixed_quorum(committee):
    weights = {}
    for member in committee["validators"]:
        suite = member["algorithm_id"]
        weights[suite] = weights.get(suite, 0) + member["weight"]
    assert set(weights) == {MLDSA44, MLDSA87}, weights
    threshold = quorum_threshold(sum(weights.values()))
    assert all(weight < threshold for weight in weights.values()), weights
    return weights


def quorum_threshold(total_weight: int) -> int:
    # Match the inclusive threshold in tos/quorum.h.
    return (2 * total_weight + 2) // 3


def supports_three_suite_witness(suites):
    return Counter(suites) == {MLDSA44: 3, MLDSA65: 2, MLDSA87: 2}


def three_suite_witness_seats(wallets, committee):
    members = {row["controller_id_hex"]: row for row in committee["validators"]}
    by_suite = {MLDSA44: [], MLDSA65: [], MLDSA87: []}
    weights = {}
    for seat, wallet in enumerate(wallets):
        row = members[wallet.address.hash_part.hex()]
        by_suite[row["algorithm_id"]].append(seat)
        weights[seat] = row["weight"]
    if not supports_three_suite_witness(row["algorithm_id"] for row in members.values()):
        raise ValueError("the three-suite witness requires a 3/2/2 committee")
    threshold = quorum_threshold(sum(weights.values()))
    for pair in combinations(by_suite[MLDSA44], 2):
        for signer in by_suite[MLDSA87]:
            live = {*pair, *by_suite[MLDSA65], signer}
            active = sum(weights[seat] for seat in live)
            if active >= threshold and all(active - weights[seat] < threshold for seat in live):
                return live
    raise ValueError("the online seats do not require all five signers for a quorum")


def historical_identity(block):
    return {key: block[key] for key in ("workchain", "shard", "seqno", "root_hash", "file_hash")}


def block_identity(block):
    return (block.workchain, block.shard, block.seqno, block.root_hash.hex(), block.file_hash.hex())


def read_block_certificate(directory: Path, block) -> bytes | None:
    """Read the native archive entry keyed by the full block identity, including both hashes."""
    workchain, shard, seqno, root_hash, file_hash = block_identity(block)
    unsigned_shard = shard & ((1 << 64) - 1)
    name = f"signatures_({workchain},{unsigned_shard:016x},{seqno}):{root_hash}:{file_hash}"
    entry_name = name.encode()
    for path in (directory / "files/packages").glob("temp.archive.*.pack"):
        with path.open("rb") as package:
            limit = os.fstat(package.fileno()).st_size
            if limit < 4:
                continue  # The native writer may have just created this file.
            assert package.read(4) == struct.pack("<I", 0xAE8FDD01), path
            while package.tell() + 8 <= limit:
                header, size = struct.unpack("<II", package.read(8))
                assert header & 0xFFFF == 0x1E8B, path
                name_size = header >> 16
                next_entry = package.tell() + name_size + size
                if next_entry > limit:
                    break  # Ignore a record still being appended during this read.
                if package.read(name_size).lower() == entry_name:
                    assert 0 < size <= 2 << 20
                    return package.read(size)
                package.seek(next_entry)
    return None


class ArchivedCertificate(TypedDict):
    validator_set_hash: int
    catchain_seqno: int
    session_id: str
    slot: int
    candidate_cell_hash: str
    weight: int
    certificate_size: int
    certificate_sha256: str


def decode_block_certificate(
    certificate: bytes,
) -> tuple[ArchivedCertificate, dict[tuple[str, int], bytes]]:
    cell = Cell.one_from_boc(certificate).begin_parse()
    assert cell.load_uint(8) == 0x13, "expected a final Simplex PQ certificate"
    validator_set_hash = cell.load_uint(32)
    catchain_seqno = cell.load_uint(32)
    signer_count = cell.load_uint(32)
    stored_weight = cell.load_uint(64)
    signatures = cell.load_dict(16)
    session_id = cell.load_bytes(32).hex()
    slot = cell.load_uint(32)
    candidate_hash = cell.load_ref().hash.hex()
    assert cell.remaining_bits == cell.remaining_refs == 0
    assert signatures is not None and signer_count == len(signatures)
    parts = {}
    for signature in signatures.values():
        signer = signature.load_bytes(32).hex()
        suite = signature.load_uint(16)
        payload = unpack_pq_bytes(signature.load_ref())
        assert suite in SUITE_LENGTH and len(payload) == SUITE_LENGTH[suite]
        assert signature.remaining_bits == signature.remaining_refs == 0
        assert (signer, suite) not in parts, "duplicate archived signature"
        parts[signer, suite] = payload
    return {
        "validator_set_hash": validator_set_hash,
        "catchain_seqno": catchain_seqno,
        "session_id": session_id,
        "slot": slot,
        "candidate_cell_hash": candidate_hash,
        "weight": stored_weight,
        "certificate_size": len(certificate),
        "certificate_sha256": hashlib.sha256(certificate).hexdigest(),
    }, parts


def audit_block_certificate(
    certificate: bytes, committee, expected_signers: set[str], block, *, workchain: bool = False
):
    """Inspect the exact certificate the validator verified before writing it to its package."""
    archived, signatures = decode_block_certificate(certificate)
    members = {row["controller_id_hex"]: row for row in committee["validators"]}
    # The workchain uses the full committee in this fixture. The protocol
    # assigns each shard validator unit weight after choosing the subgroup.
    weights = {signer: 1 if workchain else row["weight"] for signer, row in members.items()}
    by_suite = {}
    seen = set()
    for signer, suite in signatures:
        assert signer not in seen and suite == members[signer]["algorithm_id"]
        seen.add(signer)
        by_suite[suite] = by_suite.get(suite, 0) + weights[signer]
    assert set(by_suite) == set(SUITE_NAMES), "certificate must contain all three suites"
    assert seen == expected_signers, (
        "certificate does not match the five witness seats: "
        f"block {block_identity(block)}, slot {archived['slot']}, "
        f"expected {sorted(expected_signers)}, seen {sorted(seen)}, "
        f"unexpected {sorted(seen - expected_signers)}, missing {sorted(expected_signers - seen)}"
    )
    total_weight = sum(weights.values())
    assert sum(by_suite.values()) == archived["weight"] >= quorum_threshold(total_weight)
    return {
        **archived,
        "validators": sorted(seen),
        "weight_by_suite": by_suite,
        "total_weight": total_weight,
    }


class ExplorerReceipt(TypedDict):
    method: str
    params: dict[str, object]
    http_status: int
    response_bytes: int
    response_sha256: str
    response: dict[str, Any]
    weight_by_suite: NotRequired[dict[int, int]]
    certificate_sha256: NotRequired[str]


def read_explorer_rpc(rpc_port: int, method: str, params: dict[str, object]) -> ExplorerReceipt:
    envelope = {
        "jsonrpc": "2.0",
        "id": 17,
        "method": method,
        "params": params,
    }
    request = Request(
        f"http://127.0.0.1:{rpc_port}/jsonRPC",
        data=json.dumps(envelope).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(request, timeout=35) as response:
        assert response.status == 200, response.status
        raw = response.read((17 << 20) + 1)
    assert len(raw) <= 17 << 20, "proof response exceeds the receipt budget"
    reply = json.loads(raw)
    assert reply["id"] == 17 and "result" in reply, reply
    return {
        "method": method,
        "params": params,
        "http_status": 200,
        "response_bytes": len(raw),
        "response_sha256": hashlib.sha256(raw).hexdigest(),
        "response": reply,
    }


def read_explorer_finality(
    rpc_port: int, block, committee, expected_signers: set[str], certificate: bytes
) -> ExplorerReceipt:
    receipt = read_explorer_rpc(
        rpc_port, "getMasterchainBlockSignatures", {"seqno": block.seqno, "with_proof": True}
    )
    result = receipt["response"]["result"]
    assert result["@type"] == "blocks.blockSignatures.simplexPq"
    identity = result["id"]
    assert identity["workchain"] == block.workchain and identity["seqno"] == block.seqno
    assert int(identity["shard"]) == block.shard
    assert base64.b64decode(identity["root_hash"], validate=True) == block.root_hash
    assert base64.b64decode(identity["file_hash"], validate=True) == block.file_hash
    assert result["proof"]["to"] == identity
    verification = result["verification"]
    assert verification["status"] == "node_verified"
    assert verification["scope"] == "anchored_finality"
    assert verification["expected_session_id"] == result["session_id"]
    members = {row["controller_id_hex"]: row for row in committee["validators"]}
    reported_signers = set()
    reported_signatures = {}
    weight_by_suite = {}
    for signature in result["signatures"]:
        signer = base64.b64decode(signature["validator_id"], validate=True).hex()
        member = members[signer]
        suite = signature["algorithm_id"]
        assert signer not in reported_signers and suite == member["algorithm_id"]
        reported_signers.add(signer)
        data = base64.b64decode(signature["signature"], validate=True)
        assert len(data) == SUITE_LENGTH[suite]
        reported_signatures[signer, suite] = data
        weight_by_suite[suite] = weight_by_suite.get(suite, 0) + member["weight"]
    archived, archived_signatures = decode_block_certificate(certificate)
    assert reported_signatures == archived_signatures, (
        "RPC signatures differ from archived certificate"
    )
    assert reported_signers == expected_signers and set(weight_by_suite) == set(SUITE_NAMES)
    total = sum(member["weight"] for member in members.values())
    assert int(verification["total_weight"]) == total
    assert int(verification["verified_weight"]) == sum(weight_by_suite.values())
    assert int(verification["quorum_threshold"]) == quorum_threshold(total)
    assert int(verification["verified_weight"]) >= int(verification["quorum_threshold"])
    receipt["weight_by_suite"] = weight_by_suite
    receipt["certificate_sha256"] = archived["certificate_sha256"]
    return receipt


async def current_head(client: ToslibClient):
    head = (await client.get_masterchain_info()).last
    assert head is not None
    return head


async def witness_frontier(
    reader, target_height, initial_shards, stopped_at, workchain: int | None = None
):
    """Return the masterchain head and the workchain blocks begun after the seats were stopped.

    Only the online seats can have signed these. Height alone does not show it.
    The heights noted after the stop come from the masterchain, and a workchain may already be up
    to eight blocks ahead of it, signed by the seats that are now offline. The generation time does
    show it: a leader stamps a block with the start of its slot and does not send it before that
    moment, so a stopped seat cannot have signed a block with a stamp later than the stop.
    The stamp is in whole seconds, rounded down, which only delays the choice. All nodes and this
    test use the clock of one host.
    """

    async def begun_after_stop(block):
        return (await reader.get_block_header(block)).gen_utime > stopped_at

    head = await current_head(reader)
    if head.seqno < target_height or not await begun_after_stop(head):
        return None
    advanced = [
        shard
        for shard in (await reader.get_shards(head)).shards
        if (workchain is None or shard.workchain == workchain)
        and shard.seqno > initial_shards.get((shard.workchain, shard.shard), head.seqno)
        and await begun_after_stop(shard)
    ]
    return (head, advanced) if advanced else None


class Rehearsal:
    def __init__(self, build, order_tool, out, legacy_build=None, genesis_install=None):
        self.install = Install(build, ROOT)
        self.legacy_install = Install(legacy_build, ROOT) if legacy_build is not None else None
        self.genesis_install = genesis_install
        self.verifier = build / "lite-client/proof-verify/tos-proof-verify"
        self.order_tool = order_tool
        self.out = out
        self.anchor = out / "anchor.json"
        self.lite = out / "lite-primary.json"
        self.nodes: list[FullNode] = []
        self.members: list[tuple[int, str, str]] = []
        self.wallets: list[WalletV1] = []
        self._client: ToslibClient | None = None

    @property
    def client(self) -> ToslibClient:
        assert self._client is not None
        return self._client

    async def prove(
        self,
        client: ToslibClient,
        lite,
        label,
        indices,
        block=None,
        *,
        expected_version=17,
        account=None,
    ):
        if block is None:
            block = await current_head(client)
        target = {
            "workchain": -1,
            "shard": "8000000000000000",
            "seqno": block.seqno,
            "root_hash": block.root_hash.hex(),
            "file_hash": block.file_hash.hex(),
        }
        request = self.out / f"{label}-request.json"
        query = {"mode": "historical", "target": target, "config_params": indices}
        if account is not None:
            query["account"] = f"{account.wc}:{account.hash_part.hex()}"
        request.write_text(json.dumps(query))
        process = await asyncio.create_subprocess_exec(
            self.verifier,
            "verify",
            "--anchor",
            self.anchor,
            "--request",
            request,
            "--liteserver",
            lite,
            "--save-material",
            self.out / f"{label}-material",
            "--timeout-seconds",
            "40",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()
        (self.out / f"{label}.json").write_bytes(stdout)
        (self.out / f"{label}.stderr").write_bytes(stderr)
        result = json.loads(stdout)
        assert process.returncode == 0 and result["status"] == "verified", (label, result)
        assert all(result["target"][key] == value for key, value in target.items()), label
        assert decode_governed_parameter(8, proven_config(result, 8)) == expected_version
        print(f"{label} verified at height {block.seqno}", flush=True)
        return result

    async def prove_live_checkpoint(self, verifier, state, label, *, material=None, reject=False):
        request = self.out / "upgrade-live-request.json"
        if not request.exists():
            request.write_text('{"mode":"live","max_age_seconds":300,"config_params":[8,34]}\n')
        args = [
            verifier,
            "verify",
            "--anchor",
            self.anchor,
            "--request",
            request,
            "--state",
            state,
        ]
        if material is None:
            args.extend(
                [
                    "--liteserver",
                    self.lite,
                    "--save-material",
                    self.out / f"{label}-material",
                    "--timeout-seconds",
                    "60",
                ]
            )
        else:
            args.extend(["--material", material])
        process = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()
        (self.out / f"{label}.json").write_bytes(stdout)
        (self.out / f"{label}.stderr").write_bytes(stderr)
        result = json.loads(stdout)
        if reject:
            assert process.returncode == 1 and result["status"] == "refused", (label, result)
            assert result["reason"].startswith(
                "proof chain response is not the expected lite API answer:"
            ), result
        else:
            assert process.returncode == 0 and result["status"] == "verified", (label, result)
        return result

    async def prove_persisted_abi(self, install, label, *, initialize=False, reject=False):
        state = self.out / "upgrade-abi-state"
        if initialize:
            state.mkdir(mode=0o700)
        result = await asyncio.create_subprocess_exec(
            sys.executable,
            ROOT / "test/integration/pq_checkpoint_abi.py",
            "--library",
            install.build_dir / "lite-client/proof-verify/libtosproofverify.so",
            "--evidence",
            self.out,
            "--label",
            label,
            *(["--initialize"] if initialize else []),
            *(["--reject"] if reject else []),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await result.communicate()
        (self.out / f"{label}-abi.json").write_bytes(stdout)
        (self.out / f"{label}-abi.stderr").write_bytes(stderr)
        assert result.returncode == 0, stderr.decode(errors="replace")

    async def verify_checkpoint_upgrade(self, net, upgraded, committee):
        state = self.out / "upgrade-live-state.json"
        first = await self.prove_live_checkpoint(self.verifier, state, "new-client-mixed")
        assert first["live"]["descends_from"] == historical_identity(upgraded["target"])
        assert first["target"]["seqno"] > upgraded["target"]["seqno"]
        actual = decode_validator_set(proven_config(first, 34))
        assert committee_members(actual) == committee_members(committee)
        assert decode_governed_parameter(8, proven_config(first, 8)) == 17
        await self.prove_persisted_abi(self.install, "new-client-mixed")
        saved_bytes = state.read_bytes()
        assert historical_identity(json.loads(saved_bytes)["head"]) == historical_identity(
            first["target"]
        )

        await asyncio.wait_for(net.wait_mc_block(first["target"]["seqno"] + 4), 120)
        # Capture the next checkpoint from a copy so both replays start from
        # the same already-persisted mixed head.
        capture_state = self.out / "checkpoint-capture.tmp"
        capture_state.write_bytes(saved_bytes)
        captured = await self.prove_live_checkpoint(
            self.verifier, capture_state, "reopened-client-mixed"
        )
        capture_state.unlink()
        good = self.out / "reopened-client-mixed-material"
        bad = self.out / "bad-checkpoint-material"
        shutil.copytree(good, bad)
        fragment = bad / "chain-0000.tl"
        payload = fragment.read_bytes()
        fragment.write_bytes(bytes([payload[0] ^ 1]) + payload[1:])
        await self.prove_live_checkpoint(
            self.verifier, state, "bad-checkpoint", material=bad, reject=True
        )
        assert state.read_bytes() == saved_bytes, "a refused proof replaced the checkpoint"
        await self.prove_persisted_abi(self.install, "bad-checkpoint", reject=True)

        reopened = await self.prove_live_checkpoint(
            self.verifier, state, "reopened-client-mixed-replay", material=good
        )
        assert reopened["target"] == captured["target"]
        assert reopened["live"]["descends_from"] == historical_identity(first["target"])
        assert reopened["target"]["seqno"] > first["target"]["seqno"]
        assert historical_identity(json.loads(state.read_bytes())["head"]) == historical_identity(
            reopened["target"]
        )
        await self.prove_persisted_abi(self.install, "reopened-client-mixed")

    async def submit_votes(
        self,
        faucet: WalletV1,
        index,
        value,
        label,
        *,
        critical=True,
        expected_current=None,
        audit_first_65=None,
    ):
        current = await read_parameter(self.client, index)
        if expected_current is not None:
            if current is None or current.hash != expected_current.hash:
                raise AssertionError(f"CP{index} changed since the proof")
            current = expected_current
        digest, body = proposal(index, value, current, critical=critical)
        await faucet.send(transfer(faucet, CONFIG, body, 10 * TOS))

        async def registered():
            state = await self.client.raw_get_account_state(CONFIG)
            data = Cell.one_from_boc(state.data).begin_parse()
            data.load_ref()
            return (data.load_dict(256) or {}).get(int.from_bytes(digest))

        await eventually(f"{label} proposal registration", registered)
        # Each validator signs the same proposal with its own installed consensus key.
        ballots = []
        for node, member in zip(self.nodes, self.members, strict=True):
            control = tos_api.Engine_validator_createProposalVoteRequest(
                ("0x" + digest.hex()).encode()
            )
            signed = control.parse_result(await node.engine_console.request(control))
            body = Cell.one_from_boc(signed.to_send)
            signature = body.begin_parse()
            signature.skip_bits(32 + 64 + 16 + 256)
            assert signature.load_ref().begin_parse().load_uint(32) == SUITE_LENGTH[member[0]]
            ballots.append(body)
        pending = list(zip(self.wallets, ballots, strict=True))
        if audit_first_65 is not None:
            seat = next(i for i, member in enumerate(self.members) if member[0] == MLDSA65)
            wallet, ballot = pending.pop(seat)
            await self.witness_first_config_vote(wallet, ballot, digest, audit_first_65, registered)
        for wallet, ballot in pending:
            await wallet.send(transfer(wallet, CONFIG, ballot, TOS))

    async def witness_first_config_vote(self, wallet, ballot, digest, committee, read_proposal):
        voter = next(
            row
            for row in committee["validators"]
            if row["controller_id_hex"] == wallet.address.hash_part.hex()
        )
        assert voter["algorithm_id"] == MLDSA65
        set_hash = bytes.fromhex(committee["cell_hash"])
        fields = ballot.begin_parse()
        assert fields.load_uint(32) == PQ_CONFIG_VOTE
        query = fields.load_uint(64)
        assert fields.load_uint(16) == voter["index"] and fields.load_bytes(32) == digest
        assert len(unpack_pq_bytes(fields.load_ref())) == SUITE_LENGTH[MLDSA65]
        assert not fields.remaining_bits and not fields.remaining_refs
        await wallet.send(transfer(wallet, CONFIG, ballot, TOS))

        async def receipt():
            for transaction in await self.recent_wallet_transactions(wallet):
                message = transaction.in_msg
                if (
                    message is None
                    or message.source is None
                    or not isinstance(message.msg_data, Msg_dataRaw)
                ):
                    continue
                address = message.source.account_address
                if not address or Address(address) != CONFIG:
                    continue
                answer = Cell.one_from_boc(message.msg_data.body).begin_parse()
                if answer.remaining_bits == 96 and not answer.remaining_refs:
                    op = answer.load_uint(32)
                    if answer.load_uint(64) == query:
                        return op
            return None

        op = await eventually("Config counts the first ML-DSA-65 ballot", receipt)
        assert op == CONFIG_VOTE_COUNTED, hex(op)
        status = await read_proposal()
        assert status is not None
        status_boc = status.to_cell().to_boc()
        total_weight = sum(row["weight"] for row in committee["validators"])
        remaining = verify_first_config_vote(
            status, digest, set_hash, voter["index"], total_weight, voter["weight"]
        )
        (self.out / "mldsa65-config-vote.json").write_text(
            json.dumps(
                {
                    "proposal_hash": digest.hex(),
                    "validator_set": set_hash.hex(),
                    "voter": voter,
                    "total_weight": total_weight,
                    "weight_remaining": remaining,
                    "receipt": {"query_id": query, "op": op},
                    "ballot_boc": base64.b64encode(ballot.to_boc()).decode(),
                    "proposal_status_boc": base64.b64encode(status_boc).decode(),
                },
                indent=2,
            )
            + "\n"
        )

    async def vote(
        self,
        faucet: WalletV1,
        label,
        index,
        value,
        expected,
        *,
        critical=True,
        expected_current=None,
        expected_version=17,
    ):
        await self.submit_votes(
            faucet, index, value, label, critical=critical, expected_current=expected_current
        )

        async def adopted():
            cell = await read_parameter(self.client, index)
            return True if decode_governed_parameter(index, cell) == expected else None

        await eventually(f"{label} adoption", adopted)
        proof = await self.prove(
            self.client, self.lite, label, sorted({8, 34, index}), expected_version=expected_version
        )
        proven = proven_config(proof, index)
        assert decode_governed_parameter(index, proven) == expected
        return proven

    async def protocol_vote(self, net, faucet, committee, observer):
        current = await read_parameter(self.client, 30)
        assert decode_governed_parameter(30, current) == (2, 2)
        before = await current_head(self.client)
        baseline = await self.prove(
            self.client, self.lite, "protocol-before", [8, 30, 34], before, expected_version=16
        )
        assert decode_governed_parameter(30, proven_config(baseline, 30)) == (2, 2)
        await self.vote(
            faucet,
            "protocol-adopted",
            30,
            with_consensus_protocol(current, 3),
            (3, 3),
            critical=False,
            expected_current=current,
            expected_version=16,
        )
        activation_observed_at = time.time()
        upper = (await current_head(self.client)).seqno
        lower = before.seqno + 1
        while lower < upper:
            middle = (lower + upper) // 2
            block = await self.client.lookup_block(-1, -(1 << 63), seqno=middle)
            proof = await self.prove(
                self.client,
                self.lite,
                f"protocol-search-{middle}",
                [8, 30],
                block,
                expected_version=16,
            )
            versions = decode_governed_parameter(30, proven_config(proof, 30))
            assert versions in ((2, 2), (3, 3))
            if versions == (3, 3):
                upper = middle
            else:
                lower = middle + 1
        activation = lower
        boundary = []
        for height, versions in ((activation - 1, (2, 2)), (activation, (3, 3))):
            block = await self.client.lookup_block(-1, -(1 << 63), seqno=height)
            proof = await self.prove(
                self.client,
                self.lite,
                f"protocol-boundary-{height}",
                [8, 30, 34],
                block,
                expected_version=16,
            )
            assert decode_governed_parameter(30, proven_config(proof, 30)) == versions
            assert committee_members(
                decode_validator_set(proven_config(proof, 34))
            ) == committee_members(committee)
            boundary.append(block)
        assert (await self.client.get_block_header(boundary[1])).is_key_block
        activation_shards = [
            shard
            for shard in (await self.client.get_shards(boundary[1])).shards
            if shard.workchain == 0
        ]
        assert activation_shards, "activation has no workchain 0 frontier"
        activation_frontier = {
            (shard.workchain, shard.shard): shard.seqno for shard in activation_shards
        }
        expected = {wallet.address.hash_part.hex() for wallet in self.wallets}
        assert len(expected) == len(self.nodes) == 4
        legacy_id = self.wallets[-1].address.hash_part.hex() if self.legacy_install else None
        required = expected - ({legacy_id} if legacy_id else set())
        seen = set()
        certificates = []
        old_session = None
        for offset in range(101):
            height = activation - 1 if offset == 0 else activation + offset
            await asyncio.wait_for(net.wait_mc_block(height), 120)
            block = await self.client.lookup_block(-1, -(1 << 63), seqno=height)

            async def stored():
                return next(
                    (
                        data
                        for node in self.nodes
                        if (data := read_block_certificate(node.directory, block)) is not None
                    ),
                    None,
                )

            certificate = await eventually(f"stored certificate {height}", stored)
            archived, signatures = decode_block_certificate(certificate)
            signers = {signer for signer, _ in signatures}
            assert signers <= expected
            assert len(signers) == len(signatures) >= 3
            assert all(suite == MLDSA44 for _, suite in signatures)
            weights = {row["controller_id_hex"]: row["weight"] for row in committee["validators"]}
            assert archived["weight"] == sum(weights[signer] for signer in signers)
            assert archived["weight"] >= quorum_threshold(sum(weights.values()))
            (self.out / f"protocol-certificate-{height}.boc").write_bytes(certificate)
            if offset == 0:
                old_session = archived["session_id"]
                continue
            assert archived["session_id"] != old_session, "old session reused after activation"
            assert legacy_id not in signers, "legacy seat signed a protocol three certificate"
            await self.prove(
                self.client,
                self.lite,
                f"protocol-signers-{height}",
                [8, 30, 34],
                block,
                expected_version=16,
            )
            seen.update(signers)
            certificates.append({"height": height, "signers": sorted(signers), **archived})
            if seen == required:
                break
        assert seen == required, (
            "not every supported seat signed in the first 100 post-activation blocks"
        )
        end = max(activation + 20, certificates[-1]["height"])
        await asyncio.wait_for(net.wait_mc_block(end), 120)
        reader = await observer.toslib_client()

        async def followed():
            return True if (await current_head(reader)).seqno >= end else None

        await eventually("observer follows protocol activation", followed, 120)
        witness_head, witness_shards = await eventually(
            "observer follows a workchain 0 block produced after the protocol switch",
            lambda: witness_frontier(
                reader, end, activation_frontier, activation_observed_at, workchain=0
            ),
            120,
        )
        target = await self.client.lookup_block(-1, -(1 << 63), seqno=end)
        followed_target = await reader.lookup_block(-1, -(1 << 63), seqno=end)
        assert block_identity(followed_target) == block_identity(target)
        lite = self.out / "protocol-observer-lite.json"
        lite.write_text(observer.liteserver_config.to_json())
        crossing = await self.prove(
            reader, lite, "protocol-crossing", [8, 30, 34], target, expected_version=16
        )
        assert crossing["start"]["seqno"] == 0 and crossing["target"]["seqno"] > activation
        assert any(block["seqno"] == activation for block in crossing["chain"]["key_blocks"]), (
            "forward proof chain skipped the activation key block"
        )
        assert decode_governed_parameter(30, proven_config(crossing, 30)) == (3, 3)
        blocks = {}
        for height in range(max(1, before.seqno - 10), end + 1):
            blocks[height] = await self.client.lookup_block(-1, -(1 << 63), seqno=height)
        identities = {height: block_id_text(block) for height, block in blocks.items()}

        async def measured():
            timings = _structured_masterchain_timing(
                {node.name: node.directory / "session-logs" for node in self.nodes}, identities
            )
            return timings if set(timings) == set(identities) else None

        timings = await eventually("complete final-certificate timing window", measured, 60)
        intervals = [
            {
                "from": height - 1,
                "to": height,
                "seconds": (
                    timings[height]["first_finalize_certificate_wall_unix_ns"]
                    - timings[height - 1]["first_finalize_certificate_wall_unix_ns"]
                )
                / 1e9,
            }
            for height in sorted(timings)[1:]
        ]
        assert all(row["seconds"] >= 0 for row in intervals)
        result = {
            "activation_height": activation,
            "before_height": before.seqno,
            "end_height": end,
            "signers": sorted(seen),
            "certificates": certificates,
            "intervals": intervals,
            "timings": timings,
            "largest_gap_seconds": max(row["seconds"] for row in intervals),
            "observer_target": crossing["target"],
            "activation_observed_at": activation_observed_at,
            "activation_shards": [block_identity(shard) for shard in activation_shards],
            "observer_shard_witness": {
                "head": block_identity(witness_head),
                "shards": [
                    {
                        "block": block_identity(shard),
                        "gen_utime": (await reader.get_block_header(shard)).gen_utime,
                    }
                    for shard in witness_shards
                ],
            },
            "proof_status": crossing["status"],
        }
        if legacy_id is not None:
            result["legacy"] = await self.protocol_legacy_recovery(net, activation, end, legacy_id)
        (self.out / "protocol-result.json").write_text(json.dumps(result, indent=2) + "\n")
        check_protocol_gap(result)
        print(
            "PROTOCOL_THREE_VOTE_OK",
            json.dumps(
                {
                    key: result[key]
                    for key in ("activation_height", "end_height", "largest_gap_seconds", "signers")
                }
            ),
            flush=True,
        )

    async def protocol_legacy_recovery(self, net, activation, end, legacy_id):
        node = self.nodes[-1]
        reader = await node.toslib_client()
        samples = []
        for _ in range(10):
            head = await current_head(reader)
            samples.append({"height": head.seqno, "monotonic_ns": time.monotonic_ns()})
            await asyncio.sleep(1)
        log = node.log_path.read_text(errors="replace")
        reasons = [
            line
            for line in log.splitlines()
            if "protocol version is not supported by this build" in line
            or "selected ConfigParam 30 protocol version is unsupported" in line
        ]
        check_legacy_stop(samples, activation, reasons)
        assert (await current_head(self.client)).seqno >= end > activation
        old_pid = node.process_id
        directory = node.directory
        await node.stop()
        shutil.copyfile(node.log_path, self.out / "protocol-legacy.log")
        shutil.copyfile(node.session_log_path, self.out / "protocol-legacy-session-logs.jsonl")
        (self.out / "protocol-legacy-stopped.json").write_text(
            json.dumps({"pid": old_pid, "samples": samples, "reasons": reasons}, indent=2) + "\n"
        )
        restart_height = (await current_head(self.client)).seqno
        await node.run(StartOptions(threads=1, verbosity=3))
        assert node.directory == directory and node.process_id != old_pid
        pids = json.loads((self.out / "node-pids.json").read_text())
        pids[node.name + "-upgraded"] = node.process_id
        (self.out / "node-pids.json").write_text(json.dumps(pids))
        upgraded = await node.toslib_client()

        async def caught_up():
            try:
                head = await current_head(upgraded)
            except ToslibError as error:
                if not _retryable_startup_lite_error(error):
                    raise
                return None
            return head if head.seqno >= restart_height + 5 else None

        await eventually("upgraded node catches up on its original database", caught_up, 120)
        for height in range(restart_height + 1, restart_height + 101):
            await asyncio.wait_for(net.wait_mc_block(height), 120)
            block = await self.client.lookup_block(-1, -(1 << 63), seqno=height)

            async def stored():
                return read_block_certificate(self.nodes[0].directory, block)

            certificate = await eventually(f"recovery certificate {height}", stored)
            archived, signatures = decode_block_certificate(certificate)
            if (legacy_id, MLDSA44) not in signatures:
                continue
            followed = await upgraded.lookup_block(-1, -(1 << 63), seqno=height)
            assert block_identity(followed) == block_identity(block)
            lite = self.out / "protocol-recovered-lite.json"
            lite.write_text(node.liteserver_config.to_json())
            proof = await self.prove(
                upgraded, lite, "protocol-recovered", [8, 30, 34], block, expected_version=16
            )
            assert decode_governed_parameter(30, proven_config(proof, 30)) == (3, 3)
            (self.out / "protocol-recovered-certificate.boc").write_bytes(certificate)
            return {
                "old_pid": old_pid,
                "new_pid": node.process_id,
                "stopped_samples": samples,
                "refusal": reasons[0],
                "restart_height": restart_height,
                "recovered_height": height,
                "certificate": archived,
                "signers": sorted(signer for signer, _ in signatures),
            }
        raise AssertionError("upgraded seat did not sign within 100 recovery blocks")

    async def wallet_governance(self, faucet, critical_params, global_id, namespace):
        fixture_file = self.out / "wallet-fixture.json"
        subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                ROOT / "tosctl/src/Cargo.toml",
                "--locked",
                "-p",
                "contracts",
                "--test",
                "wallet_self_pay_v2_sandbox",
                "export_self_pay_v2_governance_payment",
                "--",
                "--ignored",
                "--exact",
            ],
            check=True,
            env={
                **os.environ,
                "TOS_ROOT": str(ROOT),
                "FUNC_PATH": str(self.install.build_dir / "crypto/func"),
                "FIFT_PATH": str(self.install.build_dir / "crypto/fift"),
                "QSP_FIXTURE_GLOBAL_ID": str(global_id),
                "QSP_FIXTURE_NAMESPACE": namespace.hex(),
                "QSP_FIXTURE_DEADLINE": str(int(time.time()) + 1200),
                "QSP_FIXTURE_OUTPUT": str(fixture_file),
            },
        )
        fixture = json.loads(fixture_file.read_text())
        wallet = Address(fixture["wallet"])
        recipient = Address(fixture["recipient"])
        payment = bytes.fromhex(fixture["payment_boc"])
        payment_cell = Cell.one_from_boc(payment)
        assert wallet.wc == recipient.wc == 0 and wallet != recipient
        await faucet.send(transfer(faucet, wallet, begin_cell().end_cell(), 5 * TOS))

        async def funded():
            state = await self.client.raw_get_account_state(wallet)
            return True if state.balance == 5 * TOS and not state.code else None

        await eventually("uninitialized basechain wallet receives 5 TOS", funded)
        before = await current_head(self.client)
        old_wallet, old_recipient = await asyncio.gather(
            self.prove(self.client, self.lite, "wallet-funded", [8, 21], before, account=wallet),
            self.prove(
                self.client, self.lite, "recipient-before", [8, 21], before, account=recipient
            ),
        )
        funded_account = old_wallet["account"]
        funded_cell = Cell.one_from_boc(base64.b64decode(funded_account["state_boc"]))
        funded_state = Account.deserialize(funded_cell.begin_parse())
        assert funded_account["balance"] == str(5 * TOS)
        assert funded_state is not None and funded_state.storage.state.type_ == "account_uninit"
        assert old_recipient["account"]["exists"] is False
        current_prices = proven_config(old_wallet, 21)
        assert gas_credit(current_prices) == 20_000
        try:
            await self.client.raw_send_message(payment)
        except ToslibError as error:
            assert "inbound external message rejected by transaction" in str(error), str(error)
            assert "exitcode=-14," in str(error), str(error)
            (self.out / "wallet-before-admission.stderr").write_text(str(error))
        else:
            raise AssertionError("the node accepted the first payment under 20,000 gas")
        rejected = await self.prove(
            self.client, self.lite, "wallet-rejected-at-20000", [8, 21], account=wallet
        )
        assert proven_config(rejected, 21).hash == current_prices.hash
        assert rejected["account"]["state_hash"] == funded_account["state_hash"]
        assert rejected["account"]["last_trans_hash"] == funded_account["last_trans_hash"]

        prices = with_gas_credit(current_prices, 32_000)
        assert with_gas_credit(prices, 20_000).hash == current_prices.hash
        adopted = await self.vote(
            faucet,
            "set-cp21-credit-32000",
            21,
            prices,
            32_000,
            critical=21 in critical_params,
            expected_current=current_prices,
        )
        assert adopted.hash == prices.hash
        await self.client.raw_send_message(payment)

        async def paid():
            state = await self.client.raw_get_account_state(recipient)
            return True if state.balance == TOS else None

        await eventually("recipient receives 1 TOS from the first payment", paid)
        after = await current_head(self.client)
        new_wallet, new_recipient = await asyncio.gather(
            self.prove(
                self.client, self.lite, "wallet-paid-at-32000", [8, 21], after, account=wallet
            ),
            self.prove(self.client, self.lite, "recipient-paid", [8, 21], after, account=recipient),
        )
        account = new_wallet["account"]
        assert account["active"] is True and account["code_hash"] == fixture["code_hash"]
        assert new_recipient["account"]["balance"] == str(TOS)
        assert proven_config(new_wallet, 21).hash == prices.hash
        cursor = Internal_transactionId(
            account["last_trans_lt"], bytes.fromhex(account["last_trans_hash"])
        )
        history = await self.client.raw_get_transactions(wallet, cursor)
        raw = next(tx for tx in history.transactions if tx.transaction_id == cursor)
        transaction = Cell.one_from_boc(raw.data)
        assert transaction.hash == cursor.hash
        committed_input = transaction.begin_parse().load_ref().begin_parse().load_maybe_ref()
        assert committed_input is not None and committed_input.hash == payment_cell.hash
        parsed = Transaction.deserialize(transaction.begin_parse())
        assert not parsed.description.aborted and len(parsed.out_msgs) == 1
        outgoing = parsed.out_msgs[0].info
        assert outgoing.dest == recipient and outgoing.value.tomis == TOS
        (self.out / "wallet-first-payment-transaction.json").write_text(
            json.dumps({"hash": cursor.hash.hex(), "boc": raw.data.hex()})
        )
        print("V17_WALLET_CP21_GOVERNANCE_OK", flush=True)

    async def upgrade_governance(self, faucet, initial_block):
        genesis_install = self.genesis_install
        assert genesis_install is not None

        async def upgrade(index: int, contract: str, address: Address):
            old = compiled_governance_code(
                genesis_install, contract, self.out / f"old-{contract}-code"
            )
            new = compiled_governance_code(
                self.install, contract, self.out / f"new-{contract}-code"
            )
            assert old.hash != new.hash
            before = await self.prove(
                self.client,
                self.lite,
                f"old-{contract}-code",
                [8],
                initial_block,
                expected_version=16,
                account=address,
            )
            assert before["account"]["code_hash"] == old.hash.hex()

            value = begin_cell().store_ref(new)
            if index == -1001:
                value.store_bit(1)  # Invoke the new Elector's installation hook.
            label = f"upgrade-{contract}"
            await self.submit_votes(faucet, index, value.end_cell(), label)

            async def installed():
                state = await self.client.raw_get_account_state(address)
                return True if Cell.one_from_boc(state.code).hash == new.hash else None

            await eventually(f"{label} installation", installed)
            installed_block = await current_head(self.client)
            after = await self.prove(
                self.client,
                self.lite,
                label,
                [8],
                installed_block,
                expected_version=16,
                account=address,
            )
            assert after["account"]["code_hash"] == new.hash.hex()
            return new.hash.hex(), installed_block, after

        config_hash, _, _ = await upgrade(-1000, "config", CONFIG)
        _, installed_block, elector = await upgrade(-1001, "elector", ELECTOR)
        config = await self.prove(
            self.client,
            self.lite,
            "upgraded-governance-config",
            [8],
            installed_block,
            expected_version=16,
            account=CONFIG,
        )
        assert config["target"] == elector["target"]
        assert config["account"]["code_hash"] == config_hash
        account_cell = Cell.one_from_boc(base64.b64decode(config["account"]["state_boc"]))
        account = Account.deserialize(account_cell.begin_parse())
        assert account is not None
        state = account.storage.state.state_init
        assert state is not None and state.data is not None
        dictionary = state.data.begin_parse().load_ref().begin_parse().load_hashmap(32)
        assert dictionary is not None and 49 not in dictionary

    async def recent_wallet_transactions(self, wallet):
        account = await self.client.raw_get_account_state(wallet.address)
        if account.last_transaction_id is None:
            return []
        history = await self.client.raw_get_transactions(
            wallet.address, account.last_transaction_id
        )
        return history.transactions

    async def elector_receipt(self, wallet, query):
        return elector_reply(await self.recent_wallet_transactions(wallet), query)

    async def stake(self, seat, election, round_number, *, compare_explicit_key=False):
        node, wallet = self.nodes[seat], self.wallets[seat]
        expected_suite, expected_key, adnl = self.members[seat]
        authorization = tos_api.Engine_validator_createPqStakeAuthorizationRequest(
            election_date=election,
            max_factor=0x10000,
            adnl_addr=bytes.fromhex(adnl),
            src_addr=wallet.address.hash_part,
        )
        signed = authorization.parse_result(await node.engine_console.request(authorization))
        assert signed.validator_id == wallet.address.hash_part
        assert (signed.algorithm_id, signed.key_id.hex()) == (expected_suite, expected_key)
        if compare_explicit_key:
            explicit = tos_api.Engine_validator_createPqStakeAuthorizationWithKeyRequest(
                election_date=election,
                max_factor=authorization.max_factor,
                adnl_addr=authorization.adnl_addr,
                src_addr=authorization.src_addr,
                key_id=bytes.fromhex(expected_key),
            )
            checked = explicit.parse_result(await node.engine_console.request(explicit))
            assert checked.validator_id == signed.validator_id
            assert checked.algorithm_id == signed.algorithm_id
            assert checked.key_id == signed.key_id
            assert checked.public_key == signed.public_key
        query = 0x4D4C0000 + 16 * round_number + seat
        order = await asyncio.to_thread(
            build_production_pool_stake_order,
            self.order_tool,
            query_id=query,
            stake_amount=STAKE,
            stake_at=election,
            max_factor=authorization.max_factor,
            adnl_addr=authorization.adnl_addr,
            algorithm_id=signed.algorithm_id,
            public_key=signed.public_key,
            signature=signed.signature,
        )
        body = elector_body_from_pool_order(order)
        await wallet.send(transfer(wallet, ELECTOR, body, STAKE))

        result = await eventually(
            f"seat {seat + 1} stake in election {election}",
            lambda: self.elector_receipt(wallet, query),
            100,
        )
        assert result == (0xF374484C, 0), (seat, result)
        print(f"election {election}: seat {seat + 1} accepted suite {expected_suite}", flush=True)

    async def rotate(self, net, committee, round_number, rotations, *, legacy_run=False):
        election = committee["utime_until"]
        for seat, suite in rotations:
            node = self.nodes[seat]
            seed = self.out / "network" / f"seat-{seat + 1}-round-{round_number}.seed"
            await asyncio.to_thread(
                subprocess.run,
                [
                    self.install.pq_consensus_key_exe,
                    "generate",
                    seed,
                    "--algorithm",
                    SUITE_NAMES[suite],
                ],
                check=True,
                capture_output=True,
            )
            stage = tos_api.Engine_validator_addPqConsensusKeyRequest(str(seed), election, 0)
            successor = stage.parse_result(await node.engine_console.request(stage))
            self.members[seat] = (suite, successor.key_id.hex(), self.members[seat][2])
        expected = {
            wallet.address.hash_part.hex(): member
            for wallet, member in zip(self.wallets, self.members, strict=True)
        }

        async def open_election():
            account = await self.client.raw_get_account_state(ELECTOR)
            data = Cell.one_from_boc(account.data).begin_parse()
            if data.load_bit() and data.load_ref().begin_parse().load_uint(32) == election:
                return True
            return None

        await eventually(f"election {election} opens", open_election, 360)
        seats = range(len(self.nodes))
        if legacy_run and round_number == 1 and self.legacy_install is not None:
            # Obtain the old process's 44 authorization before the first 87 transaction.
            await self.stake(len(self.nodes) - 1, election, round_number)
            seats = range(len(self.nodes) - 1)
        async with asyncio.TaskGroup() as stakes:
            for index in seats:
                stakes.create_task(
                    self.stake(index, election, round_number, compare_explicit_key=not legacy_run)
                )

        async def has_expected(index):
            cell = await read_parameter(self.client, index)
            if cell is None:
                return None
            decoded = decode_validator_set(cell)
            if decoded["utime_since"] == election and committee_members(decoded) == expected:
                return decoded
            return None

        await eventually(f"election {election} successor set", lambda: has_expected(36), 360)
        queued = await self.prove(
            self.client, self.lite, f"rotation-{round_number}-queued", [8, 34, 36, 49]
        )
        assert committee_members(decode_validator_set(proven_config(queued, 36))) == expected
        active = await eventually(f"election {election} activation", lambda: has_expected(34), 180)
        activation_height = (await current_head(self.client)).seqno
        await asyncio.wait_for(net.wait_mc_block(activation_height + 8), 120)
        proof = await self.prove(
            self.client, self.lite, f"rotation-{round_number}-active", [8, 34, 49]
        )
        assert committee_members(decode_validator_set(proven_config(proof, 34))) == expected
        if legacy_run and round_number == 2:
            # Neither suite can sign a valid finality proof alone in the two-by-two set.
            weights = require_mixed_quorum(decode_validator_set(proven_config(proof, 34)))
            print(f"finalized with both suites required, installed weights {weights}", flush=True)
        return active

    async def witness_three_suites(self, net, options, committee, *, label="three-suite-witness"):
        live = three_suite_witness_seats(self.wallets, committee)
        stopped = [seat for seat in range(len(self.nodes)) if seat not in live]
        # Keep the proof reader online even when the first seat is not in the witness.
        proof_seat = min(live)
        reader = await self.nodes[proof_seat].toslib_client()
        lite = self.out / f"lite-{label}.json"
        lite.write_text(self.nodes[proof_seat].liteserver_config.to_json())
        offline = []
        try:
            for seat in stopped:
                await self.nodes[seat].stop()
                offline.append(seat)
            stopped_at = time.time()
            start = await current_head(reader)
            before = start.seqno
            target_height = before + 8
            initial_shards = {
                (shard.workchain, shard.shard): shard.seqno
                for shard in (await reader.get_shards(start)).shards
            }
            assert initial_shards, "expected workchain shards before the quorum witness"

            block, advanced = await eventually(
                "three-suite quorum masterchain and workchain advance",
                lambda: witness_frontier(reader, target_height, initial_shards, stopped_at),
                120,
            )
            proof = await self.prove(reader, lite, label, [8, 28, 34, 49], block)
            proven = decode_validator_set(proven_config(proof, 34))
            assert committee_members(proven) == committee_members(committee)
            assert three_suite_witness_seats(self.wallets, proven) == live
            catchain = proven_config(proof, 28).begin_parse()
            tag = catchain.load_uint(8)
            assert tag in (0xC1, 0xC2)
            if tag == 0xC2:
                catchain.skip_bits(8)
            catchain.skip_bits(96)
            shard_group = catchain.load_uint(32)
            assert proven["main"] == proven["total"] and shard_group >= proven["total"]
            expected_signers = {self.wallets[seat].address.hash_part.hex() for seat in live}
            certificates = {}
            for chain, certified_block in (("masterchain", block), ("workchain", advanced[0])):
                carrier = None
                for seat in sorted(live):
                    carrier = read_block_certificate(self.nodes[seat].directory, certified_block)
                    if carrier is not None:
                        break
                assert carrier is not None, f"finalized {chain} certificate was not stored"
                # Store it first: a certificate that fails the audit is the evidence to look at.
                (self.out / f"{label}-{chain}-certificate.boc").write_bytes(carrier)
                checked = audit_block_certificate(
                    carrier,
                    proven,
                    expected_signers,
                    certified_block,
                    workchain=chain == "workchain",
                )
                certificates[chain] = {"block": block_identity(certified_block), **checked}
            assert (
                certificates["masterchain"]["session_id"] != certificates["workchain"]["session_id"]
            )
            (self.out / f"{label}-online-seats.json").write_text(
                json.dumps(
                    {
                        "online": sorted(live),
                        "stopped": stopped,
                        "stopped_at": stopped_at,
                        "start": before,
                        "target": proof["target"],
                        "committee": proven,
                        "advanced_workchain_heads": [block_identity(shard) for shard in advanced],
                        "certificates": certificates,
                    },
                    indent=2,
                )
                + "\n"
            )
        finally:
            for seat in offline:
                await self.nodes[seat].run(options)
        await asyncio.wait_for(net.wait_mc_block(block.seqno + 5), 120)
        return block

    async def matching_observation(self, reader, reference, target, label):
        async def ready():
            try:
                last = await current_head(reader)
            except ToslibError as error:
                if not _retryable_startup_lite_error(error):
                    raise
                return None
            if last.seqno < target.seqno:
                return None
            try:
                return await reader.lookup_block(
                    workchain=target.workchain, shard=target.shard, seqno=target.seqno
                )
            except ToslibError as error:
                if error.code != 500 or str(error) != LITE_LOOKUP_STALE_ANCHOR:
                    raise
                return None

        adopted = await eventually(label, ready, 180)
        assert adopted == target, f"{label}: different masterchain block identity"
        expected = (await reference.get_shards(target)).shards
        actual = (await reader.get_shards(adopted)).shards
        assert expected and all(shard.seqno > 0 for shard in expected)
        assert sorted(block_identity(shard) for shard in actual) == sorted(
            block_identity(shard) for shard in expected
        ), f"{label}: different workchain frontier"
        return actual

    async def recover_mixed_committee(self, net, dht, options, committee):
        # Keep the wallet and governance provider on seat zero alive.
        seat = next(i for i, member in enumerate(self.members) if i and member[0] == MLDSA65)
        restarted = self.nodes[seat]
        reference = self.client
        await restarted.stop()
        before = await current_head(reference)

        async def advanced():
            head = await current_head(reference)
            return head if head.seqno >= before.seqno + 6 else None

        target = await eventually("committee advances during ML-DSA-65 restart", advanced, 120)
        await restarted.run(options)
        reader = await restarted.toslib_client()
        await self.matching_observation(reader, reference, target, "restarted ML-DSA-65 validator")
        # The exact restarted 65 seat participates in this required-signers quorum.
        witness = await self.witness_three_suites(net, options, committee, label="after-65-restart")

        observer = net.create_full_node()
        observer._local_config.validators = []
        observer.announce_to(dht)
        assert not any(
            (observer.directory / name).exists()
            for name in ("state", "celldb", "archive", "static")
        ), "observer must begin from an empty block and state database"
        with socket.socket() as rpc_address:
            rpc_address.bind(("127.0.0.1", 0))
            rpc_port = rpc_address.getsockname()[1]
        await observer._run(
            self.install.validator_engine_exe,
            observer._local_config,
            net.zerostate.as_validator_config(),
            replace(options, args=[*options.args, "--json-rpc-address", f"127.0.0.1:{rpc_port}"]),
        )
        observer_reader = await observer.toslib_client()
        shards = await self.matching_observation(
            observer_reader, reference, witness, "empty observer catches the mixed chain"
        )
        lite = self.out / "lite-empty-observer.json"
        lite.write_text(observer.liteserver_config.to_json())
        proof = await self.prove(observer_reader, lite, "empty-observer", [8, 34, 49], witness)
        assert committee_members(
            decode_validator_set(proven_config(proof, 34))
        ) == committee_members(committee)
        witnessed_seats = three_suite_witness_seats(self.wallets, committee)
        witness_signers = {self.wallets[seat].address.hash_part.hex() for seat in witnessed_seats}
        certificate = (self.out / "after-65-restart-masterchain-certificate.boc").read_bytes()
        receipt = await asyncio.to_thread(
            read_explorer_finality, rpc_port, witness, committee, witness_signers, certificate
        )
        cp34 = await asyncio.to_thread(
            read_explorer_rpc,
            rpc_port,
            "getConfigParam",
            {
                "param": 34,
                "block_id": receipt["response"]["result"]["id"],
                "include_decoded": True,
                "with_proof": True,
            },
        )
        config = cp34["response"]["result"]
        assert config["block_id"] == receipt["response"]["result"]["id"]
        assert config["state_proof"] and config["config_proof"]
        reported = decode_validator_set(
            Cell.one_from_boc(base64.b64decode(config["config"]["bytes"], validate=True))
        )
        assert reported["cell_hash"] == proven_config(proof, 34).hash.hex()
        assert {
            base64.b64decode(row["validator_id"], validate=True).hex(): (
                row["algorithm_id"],
                base64.b64decode(row["key_id"], validate=True).hex(),
                int(row["weight"]),
            )
            for row in config["validator_set"]["validators"]
        } == {
            row["controller_id_hex"]: (
                row["algorithm_id"],
                row["consensus_key_id_hex"],
                row["weight"],
            )
            for row in reported["validators"]
        }
        (self.out / "mixed-explorer-rpc-evidence.json").write_text(
            json.dumps([receipt, cp34], indent=2) + "\n"
        )
        (self.out / "recovery-evidence.json").write_text(
            json.dumps(
                {
                    "restarted_seat": seat,
                    "empty_observer": observer.name,
                    "target": proof["target"],
                    "shards": [block_identity(shard) for shard in shards],
                },
                indent=2,
            )
            + "\n"
        )
        return witness

    async def witness_mldsa65_complaint_vote(self, committee):
        election = committee["utime_since"]
        seat = next(index for index, member in enumerate(self.members) if member[0] == MLDSA65)
        wallet, node = self.wallets[seat], self.nodes[seat]
        voter = next(
            row
            for row in committee["validators"]
            if row["controller_id_hex"] == wallet.address.hash_part.hex()
        )
        assert voter["algorithm_id"] == MLDSA65
        target = next(row for row in committee["validators"] if row["algorithm_id"] == MLDSA44)
        total_weight = sum(row["weight"] for row in committee["validators"])
        assert voter["weight"] <= total_weight * 2 // 3, "the test ballot must remain below quorum"
        set_hash = bytes.fromhex(committee["cell_hash"])

        async def complaints():
            account = await self.client.raw_get_account_state(ELECTOR)
            data = Cell.one_from_boc(account.data).begin_parse()
            data.load_maybe_ref()  # Current election.
            data.load_maybe_ref()  # Credits.
            past = data.load_dict(32)
            assert past is not None and election in past
            entry = past[election]
            entry.skip_bits(32 + 32)
            assert entry.load_bytes(32) == set_hash
            entry.load_maybe_ref()  # Frozen participants.
            entry.load_coins()  # Total stake.
            entry.load_coins()  # Bonuses.
            return entry.load_dict(256) or {}

        assert not await complaints(), "the disposable election already contains complaints"
        register_query = 0x4D4C434F
        description = begin_cell().store_bytes(b"Disposable mixed-election vote witness").end_cell()
        request = (
            begin_cell()
            .store_uint(REGISTER_COMPLAINT, 32)
            .store_uint(register_query, 64)
            .store_uint(election, 32)
            .store_uint(0xBC, 8)
            .store_bytes(bytes.fromhex(target["controller_id_hex"]))
            .store_ref(description)
            .store_uint(0, 32 + 8 + 256)
            .store_coins(0)
            .store_coins(1_000 * TOS)
            .store_uint(0, 32)
            .end_cell()
        )
        await wallet.send(transfer(wallet, ELECTOR, request, 500 * TOS))
        registered = await eventually(
            "Elector registers the disposable complaint",
            lambda: self.elector_receipt(wallet, register_query),
        )
        assert registered == (COMPLAINT_REGISTERED, REGISTER_COMPLAINT), registered
        (complaint_id,) = await complaints()
        complaint_hash = complaint_id.to_bytes(32, "big")

        signed_ballot = await create_complaint_ballot(
            node.engine_console_cmd, self.out, election, complaint_hash, wallet.address.hash_part
        )
        body = Cell.one_from_boc(signed_ballot)
        ballot = body.begin_parse()
        assert ballot.load_uint(32) == PQ_COMPLAINT_VOTE
        vote_query = ballot.load_uint(64)
        assert ballot.load_uint(16) == voter["index"]
        assert ballot.load_uint(32) == election and ballot.load_bytes(32) == complaint_hash
        assert len(unpack_pq_bytes(ballot.load_ref())) == SUITE_LENGTH[MLDSA65]
        assert not ballot.remaining_bits and not ballot.remaining_refs
        await wallet.send(transfer(wallet, ELECTOR, body, TOS))
        counted = await eventually(
            "Elector counts the ML-DSA-65 ballot", lambda: self.elector_receipt(wallet, vote_query)
        )
        assert counted == (COMPLAINT_VOTE_COUNTED, PQ_COMPLAINT_VOTE), counted
        record = (await complaints())[complaint_id]
        record_boc = record.to_cell().to_boc()
        remaining = verify_single_complaint_vote(
            record, complaint_hash, set_hash, voter["index"], total_weight, voter["weight"]
        )
        (self.out / "mldsa65-complaint-vote.json").write_text(
            json.dumps(
                {
                    "election_id": election,
                    "complaint_hash": complaint_hash.hex(),
                    "validator_set": set_hash.hex(),
                    "voter": voter,
                    "total_weight": total_weight,
                    "weight_remaining": remaining,
                    "receipt": {"query_id": vote_query, "op": counted[0], "detail": counted[1]},
                    "ballot_boc": base64.b64encode(signed_ballot).decode(),
                    "complaint_status_boc": base64.b64encode(record_boc).decode(),
                },
                indent=2,
            )
            + "\n"
        )

    async def retire_mldsa65(self, net, faucet, committee, historical, options):
        freeze = CONSENSUS_SUITE_BITS[MLDSA65]
        await self.submit_votes(
            faucet, 50, retirement(1, freeze), "freeze-65", audit_first_65=committee
        )

        async def freeze_at_head():
            value = decode_governed_parameter(50, await read_parameter(self.client, 50))
            return value if isinstance(value, tuple) and value[:2] == (1, freeze) else None

        await eventually("ML-DSA-65 freeze committed", freeze_at_head)
        proof = await self.prove(self.client, self.lite, "freeze-65", [8, 34, 49, 50])
        committed = decode_governed_parameter(50, proven_config(proof, 50))
        assert isinstance(committed, tuple) and committed[:2] == (1, freeze)
        rotations = [
            (seat, MLDSA87) for seat, member in enumerate(self.members) if member[0] == MLDSA65
        ]
        current = decode_validator_set(proven_config(proof, 34))
        assert committee_members(current) == committee_members(committee)
        successor = await self.rotate(net, current, 2, rotations)
        assert all(member["algorithm_id"] != MLDSA65 for member in successor["validators"])

        async def acknowledged():
            value = await freeze_at_head()
            return value if value == (1, freeze, 1) else None

        await eventually("Elector acknowledges the ML-DSA-65 freeze", acknowledged)
        admitted = CONSENSUS_SUITE_BITS[MLDSA44] | CONSENSUS_SUITE_BITS[MLDSA87]
        await self.vote(faucet, "retire-65", 49, admission(admitted), admitted)
        await self.vote(faucet, "clear-65-freeze", 50, retirement(2, 0), (2, 0, 0))

        # Reopen a former 65 validator while keeping the seat-zero reference online.
        seat = next(index for index, _ in rotations if index != 0)
        restarted = self.nodes[seat]
        await restarted.stop()
        before = await current_head(self.client)
        await asyncio.wait_for(net.wait_mc_block(before.seqno + 5), 120)
        target = await current_head(self.client)
        await restarted.run(options)
        reader = await restarted.toslib_client()
        await self.matching_observation(
            reader, self.client, target, "restarted former ML-DSA-65 validator"
        )
        lite = self.out / "lite-retired-65-restarted.json"
        lite.write_text(restarted.liteserver_config.to_json())

        head = await self.prove(reader, lite, "retired-65-restarted-head", [8, 34, 49, 50], target)
        assert decode_governed_parameter(49, proven_config(head, 49)) == admitted
        assert decode_governed_parameter(50, proven_config(head, 50)) == (2, 0, 0)
        assert committee_members(
            decode_validator_set(proven_config(head, 34))
        ) == committee_members(successor)

        replay = await self.prove(reader, lite, "retired-65-history", [8, 34, 49], historical)
        assert decode_governed_parameter(49, proven_config(replay, 49)) == admitted | freeze
        historical_set = decode_validator_set(proven_config(replay, 34))
        assert committee_members(historical_set) == committee_members(committee)

    async def repair_legacy_node(
        self, net: Network, reader: ToslibClient, lite: Path, options: StartOptions
    ):
        assert self.legacy_install is not None
        node = self.nodes[-1]
        target = await current_head(self.client)
        canonical = await self.prove(self.client, self.lite, "legacy-cutover", [8, 34, 49], target)
        # Replay the same authenticated bytes with the original verifier to distinguish
        # an unsupported certificate from a general networking or startup failure.
        verifier = await asyncio.create_subprocess_exec(
            self.legacy_install.build_dir / "lite-client/proof-verify/tos-proof-verify",
            "verify",
            "--anchor",
            self.anchor,
            "--request",
            self.out / "legacy-cutover-request.json",
            "--material",
            self.out / "legacy-cutover-material",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await verifier.communicate()
        (self.out / "legacy-cutover-refusal.json").write_bytes(stdout)
        (self.out / "legacy-cutover-refusal.stderr").write_bytes(stderr)
        refusal = json.loads(stdout)
        assert verifier.returncode == 1 and refusal["status"] == "refused", refusal
        assert refusal["reason"] == (
            "proof chain is malformed: invalid lite signature set: pq tl: unsupported_algorithm"
        ), refusal

        samples = []
        deadline = asyncio.get_running_loop().time() + 25
        while asyncio.get_running_loop().time() < deadline:
            try:
                head = await asyncio.wait_for(current_head(reader), 5)
            except TimeoutError:
                samples.append({"timeout_seconds": 5})
            except ToslibError as error:
                if not _retryable_startup_lite_error(error):
                    raise
                samples.append({"error_code": error.code, "message": str(error)})
            else:
                samples.append({"height": head.seqno})
                assert head.seqno < target.seqno, (
                    "legacy process reached the cutover target",
                    samples,
                )
            await asyncio.sleep(1)
        (self.out / "legacy-observations.json").write_text(
            json.dumps({"target": canonical["target"], "legacy_samples": samples}, indent=2) + "\n"
        )
        assert samples and "height" in samples[-1], (
            "legacy validator did not serve a live head at the end of the cutover window",
            samples,
        )

        await node.stop()
        shutil.copyfile(node.log_path, self.out / "legacy-node.log")
        await node.run(options)
        repaired = await node.toslib_client()
        await asyncio.wait_for(net.wait_mc_block(target.seqno + 3), 120)

        async def caught_up():
            try:
                head = await current_head(repaired)
            except ToslibError as error:
                if not _retryable_startup_lite_error(error):
                    raise
                return None
            return head if head.seqno >= target.seqno + 3 else None

        head = await eventually(
            "upgraded validator catches up on the same database", caught_up, 120
        )
        replay = await self.prove(repaired, lite, "legacy-repaired-cutover", [8, 34, 49], target)
        for field in ("anchor", "target", "config_params"):
            assert replay[field] == canonical[field], field
        await self.prove(repaired, lite, "legacy-repaired-head", [8, 34, 49], head)
        print("V17_PARTIAL_UPGRADE_FORWARD_REPAIR_OK", flush=True)

    async def run(self, base_port, *, wallet_governance=False, target=None, protocol_upgrade=False):
        if protocol_upgrade:
            self.install.toslibjson.client_set_verbosity_level(3)
        blueprints = [WalletV1Blueprint(-1) for _ in range(4 if target is None else len(target))]
        options = StartOptions(threads=1, verbosity=3)
        async with Network(
            self.install,
            self.out / "network",
            base_port=base_port,
            genesis_install=self.genesis_install,
        ) as net:
            config = net.config
            config.global_id = -879844
            config.global_version = 16
            config.shard_validators = len(blueprints)
            config.auth_network_tag = hashlib.sha256(
                b"isolated mixed v17 election rehearsal"
            ).digest()
            config.enable_config_voting = True
            config.deployment_fee_schedule = wallet_governance
            config.validator_economics_profile = True
            config.validator_election_stage_a_profile = True
            if target is not None:
                config.validator_election_stage_a_pq_genesis_count = len(blueprints)
            config.validator_election_stage_a_start_before = 220
            config.bootstrap_validator_set_valid_for = 300
            config.validator_election_experiment_faucet_balance_nanotos = (
                400_000 * TOS if target is None else FUNDING * len(target) + 80_000 * TOS
            )
            dht = net.create_dht_node()
            for seat, blueprint in enumerate(blueprints):
                node = net.create_full_node()
                make_deterministic_pq_initial_validator(
                    node, seat, validator_id=blueprint.address.hash_part, algorithm_id=MLDSA44
                )
                node.announce_to(dht)
                key = node.pq_initial_validator
                assert key is not None
                self.nodes.append(node)
                self.members.append((MLDSA44, key.key_id.hex(), key.adnl_id.hex()))

            observer = None
            if protocol_upgrade:
                observer = net.create_full_node()
                observer.announce_to(dht)

            await dht.run(options)
            for node in self.nodes:
                if node is self.nodes[-1] and self.legacy_install is not None:
                    await node.run(
                        StartOptions(install=self.legacy_install, threads=1, verbosity=3)
                    )
                else:
                    await node.run(options)
            if observer is not None:
                await observer.run(options)
                (self.out / "node-pids.json").write_text(
                    json.dumps(
                        {node.name: node.process_id for node in [dht, *self.nodes, observer]}
                    )
                )
            await asyncio.wait_for(net.wait_mc_block(4), 120)
            self._client = await self.nodes[0].toslib_client()
            self.lite.write_text(self.nodes[0].liteserver_config.to_json())
            self.anchor.write_bytes(
                subprocess.check_output(
                    [self.verifier, "anchor", "--zerostate", net.zerostate.masterchain.file]
                )
            )
            initial_block = await current_head(self.client)
            initial = await self.prove(
                self.client, self.lite, "initial", [8, 10, 34], initial_block, expected_version=16
            )
            critical = (
                proven_config(initial, 10)
                .begin_parse()
                .load_hashmap(32, value_deserializer=lambda _: True)
            )
            assert critical is not None and 8 in critical, "CP8 must require a critical vote"
            committee = decode_validator_set(proven_config(initial, 34))
            assert committee_members(committee) == {
                blueprint.address.hash_part.hex(): member
                for blueprint, member in zip(blueprints, self.members, strict=True)
            }
            assert await read_parameter(self.client, 49) is None
            legacy = None
            if self.legacy_install is not None:
                legacy_node = self.nodes[-1]
                legacy_reader = await legacy_node.toslib_client()
                legacy_lite = self.out / "lite-legacy.json"
                legacy_lite.write_text(legacy_node.liteserver_config.to_json())

                async def legacy_ready():
                    try:
                        head = await current_head(legacy_reader)
                    except ToslibError as error:
                        if not _retryable_startup_lite_error(error):
                            raise
                        return None
                    return head if head.seqno >= initial_block.seqno else None

                await eventually("legacy validator serves the all-44 chain", legacy_ready, 120)
                legacy_initial = await self.prove(
                    legacy_reader,
                    legacy_lite,
                    "legacy-all-44",
                    [8, 34],
                    initial_block,
                    expected_version=16,
                )
                assert legacy_initial["target"] == initial["target"]
                legacy = (legacy_reader, legacy_lite)
            faucet = net.zerostate.main_wallet(self.client)
            for blueprint in blueprints:
                wallet = await faucet.deploy(blueprint, CurrencyCollection(tomis=FUNDING))

                async def funded():
                    account = await self.client.raw_get_account_state(wallet.address)
                    return True if account.balance > 70_000 * TOS else None

                await eventually(f"wallet {wallet.address} funding", funded)
                self.wallets.append(wallet)

            if protocol_upgrade:
                assert observer is not None
                await self.protocol_vote(net, faucet, committee, observer)
                return

            current_version = await read_parameter(self.client, 8)
            assert decode_governed_parameter(8, current_version) == 16
            if self.genesis_install is not None:
                await self.upgrade_governance(faucet, initial_block)
            existing = None
            if target is not None and set(target) == set(SUITE_NAMES):
                assert self.genesis_install is not None
                legacy_proof = (
                    self.genesis_install.build_dir / "lite-client/proof-verify/tos-proof-verify"
                )
                existing = await self.prove_live_checkpoint(
                    legacy_proof, self.out / "upgrade-live-state.json", "old-client-v16"
                )
                assert decode_governed_parameter(8, proven_config(existing, 8)) == 16
                state = json.loads((self.out / "upgrade-live-state.json").read_text())
                assert historical_identity(state["head"]) == historical_identity(existing["target"])
                held = decode_validator_set(proven_config(existing, 34))
                assert committee_members(held) == committee_members(committee)
                await self.prove_persisted_abi(
                    self.genesis_install, "old-client-v16", initialize=True
                )
            await self.vote(faucet, "activate-v17", 8, activated_version(current_version, 17), 17)
            if wallet_governance:
                await self.wallet_governance(
                    faucet, critical, config.global_id, config.auth_network_tag
                )
                return
            if target is not None:
                # Retain 44 through the v16 genesis and initial v17 election.
                mask = sum(CONSENSUS_SUITE_BITS[suite] for suite in {*target, MLDSA44})
                await self.vote(faucet, "admit-target", 49, admission(mask), mask)
                rotations = [(seat, suite) for seat, suite in enumerate(target) if suite != MLDSA44]
                committee = await self.rotate(net, committee, 1, rotations)
                actual = {
                    row["controller_id_hex"]: row["algorithm_id"] for row in committee["validators"]
                }
                expected = {
                    wallet.address.hash_part.hex(): suite
                    for wallet, suite in zip(self.wallets, target, strict=True)
                }
                assert actual == expected
                print("V17_TARGET_COMMITTEE_INSTALLED", json.dumps(actual), flush=True)
                if supports_three_suite_witness(target):
                    await self.witness_mldsa65_complaint_vote(committee)
                    await self.witness_three_suites(net, options, committee)
                    assert existing is not None
                    await self.verify_checkpoint_upgrade(net, existing, committee)
                    historical = await self.recover_mixed_committee(net, dht, options, committee)
                    await self.retire_mldsa65(net, faucet, committee, historical, options)
                return
            await self.vote(faucet, "admit-both", 49, admission(3), 3)
            for seat in range(4):
                committee = await self.rotate(
                    net, committee, seat + 1, [(seat, MLDSA87)], legacy_run=True
                )
                if seat == 0 and legacy is not None:
                    await self.repair_legacy_node(net, *legacy, options)
            await self.vote(faucet, "freeze-44", 50, retirement(1, 1), (1, 1, 1))
            await self.vote(faucet, "retire-44", 49, admission(2), 2)
            await self.vote(faucet, "clear-freeze", 50, retirement(2, 0), (2, 0, 0))

            restarted = self.nodes[-1]
            await restarted.stop()
            before = (await current_head(self.client)).seqno
            await asyncio.wait_for(net.wait_mc_block(before + 5), 120)
            await restarted.run(options)
            reader = await restarted.toslib_client()
            lite = self.out / "lite-restarted.json"
            lite.write_text(restarted.liteserver_config.to_json())

            async def caught_up():
                try:
                    info = await reader.get_masterchain_info()
                except ToslibError as error:
                    if not _retryable_startup_lite_error(error):
                        raise
                    return None
                head = info.last
                return head if head is not None and head.seqno >= before + 5 else None

            head = await eventually("restarted validator catches up", caught_up, 120)
            new = await self.prove(reader, lite, "restarted-head", [8, 34, 49], head)
            assert decode_governed_parameter(49, proven_config(new, 49)) == 2
            old_request = json.loads((self.out / "initial-request.json").read_text())
            target = old_request["target"]
            old = tos_api.TosNode_blockIdExt(
                workchain=-1,
                shard=-(1 << 63),
                seqno=target["seqno"],
                root_hash=bytes.fromhex(target["root_hash"]),
                file_hash=bytes.fromhex(target["file_hash"]),
            )
            replay = await self.prove(
                reader, lite, "restarted-44-history", [8, 34], old, expected_version=16
            )
            assert replay["target"] == initial["target"]
            print("V17_MIXED_ELECTION_REHEARSAL_OK", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--stake-order-tool", type=Path)
    parser.add_argument(
        "--protocol-upgrade",
        action="store_true",
        help="vote both consensus entries from protocol 2 to 3 instead of the v17 drill",
    )
    parser.add_argument("--legacy-build", type=Path)
    parser.add_argument("--legacy-genesis", type=Path, nargs=2, metavar=("BUILD", "SOURCE"))
    parser.add_argument("--wallet-governance", action="store_true")
    parser.add_argument(
        "--target-committee",
        type=target_committee,
        metavar="SUITE,SUITE,...",
        help="seven target suites in seat order after v16-to-v17 activation",
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--base-port", type=int, default=29840)
    args = parser.parse_args()
    if not args.protocol_upgrade and args.stake_order_tool is None:
        parser.error("--stake-order-tool is required for the election drill")
    if args.protocol_upgrade and (
        args.legacy_genesis or args.wallet_governance or args.target_committee
    ):
        parser.error(
            "--protocol-upgrade requires the current genesis builder and no other governance drill"
        )
    if args.target_committee and (args.wallet_governance or args.legacy_build):
        parser.error("--target-committee is incompatible with the legacy-node and wallet drills")
    if args.target_committee and not args.legacy_genesis:
        parser.error("--target-committee requires the original v16 genesis and proof build")
    out = args.out.resolve()
    out.mkdir(parents=True)
    genesis_install = Install(*args.legacy_genesis) if args.legacy_genesis else None
    run = Rehearsal(
        args.build.resolve(),
        args.stake_order_tool.resolve() if args.stake_order_tool is not None else None,
        out,
        args.legacy_build,
        genesis_install,
    ).run(
        args.base_port,
        wallet_governance=args.wallet_governance,
        target=args.target_committee,
        protocol_upgrade=args.protocol_upgrade,
    )
    asyncio.run(asyncio.wait_for(run, 600) if args.protocol_upgrade else run)


if __name__ == "__main__":
    main()
