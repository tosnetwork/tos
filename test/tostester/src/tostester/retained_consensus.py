"""Capture the public consensus evidence from a retained ML-DSA-65 test chain."""

import asyncio
import base64
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal

from pytosiq_core import Cell
from pytosiq_core.tlb.config import ConfigParam8

from .pq_initial_validator import CONSENSUS_SUITE_BITS, CONSENSUS_SUITE_LENGTHS, MLDSA44, MLDSA65
from .zerostate import NetworkConfig, PqInitialValidator

SYNC_HANG_SECONDS = 400
BLOCK_ID_FIELDS = ("workchain", "shard", "seqno", "root_hash", "file_hash")


def configure_retained_consensus(config: NetworkConfig, suite: str) -> int:
    if suite == "mldsa44":
        return MLDSA44
    if suite != "mldsa65":
        raise ValueError(f"unknown retained consensus suite {suite!r}")
    config.global_version = 17
    config.pq_consensus_suites = CONSENSUS_SUITE_BITS[MLDSA65]
    return MLDSA65


async def capture_single_mldsa65_receipt(
    rpc_call: Callable[..., dict[str, Any]],
    endpoint: str,
    held: PqInitialValidator,
    output: Path,
) -> None:
    def call(method: str, *, endpoint: str, **params: Any) -> dict[str, Any]:
        del endpoint
        return rpc_call(method, **params)

    await capture_mldsa65_receipt(call, (endpoint,), held, output, expected_views=1)


def block_identity(block: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(block[field] for field in BLOCK_ID_FIELDS)


def check_finality_carrier(row: dict[str, Any]) -> None:
    """Match the RPC projection to the last forward link of the node-verified proof."""
    from pytosiq_core.tl.generator import TlGenerator, TlSchemas

    def decode(value: str) -> bytes:
        return base64.b64decode(value, validate=True)

    raw = decode(row["proof"]["bytes"])
    schema = TlSchemas(TlGenerator.with_default_schemas().generate().list, auto_deserialize=False)
    proof, consumed = schema.deserialize(raw)
    if (
        not isinstance(proof, dict)
        or proof.get("@type") != "liteServer.partialBlockProof"
        or consumed != len(raw)
        or proof["complete"] is not True
        or not proof["steps"]
        or schema.serialize(proof["@type"], proof) != raw
    ):
        raise ValueError("ML-DSA-65 receipt: invalid partial block proof")
    link = proof["steps"][-1]
    block = row["id"]
    target = (
        block["workchain"],
        int(block["shard"]),
        block["seqno"],
        decode(block["root_hash"]).hex(),
        decode(block["file_hash"]).hex(),
    )
    if (
        link["@type"] != "liteServer.blockLinkForward"
        or block_identity(link["to"]) != target
        or block_identity(proof["to"]) != target
    ):
        raise ValueError("ML-DSA-65 receipt: proof target differs")
    carrier = link["signatures"]
    if (
        carrier["@type"] != "liteServer.signatureSet.simplexPq"
        or carrier["session_id"] != decode(row["session_id"]).hex()
        or carrier["slot"] != row["slot"]
        or carrier["candidate"] != decode(row["candidate"])
        or carrier["signatures"]
        != [
            {
                "validator_id": decode(sig["validator_id"]).hex(),
                "algorithm_id": sig["algorithm_id"],
                "signature": decode(sig["signature"]),
            }
            for sig in row["signatures"]
        ]
    ):
        raise ValueError("ML-DSA-65 receipt: raw signature carrier differs")


async def capture_mldsa65_receipt(
    rpc_call: Callable[..., dict[str, Any]],
    endpoints: Sequence[str],
    held: PqInitialValidator,
    output: Path,
    *,
    expected_views: Literal[1, 3] = 3,
) -> None:
    """Read the policy, roster and finality from the requested live nodes."""
    if (
        len(endpoints) != expected_views
        or len(set(endpoints)) != expected_views
        or held.algorithm_id != MLDSA65
    ):
        raise ValueError("ML-DSA-65 receipt requires the requested independent live nodes")

    async def read(endpoint: str, method: str, **params: Any) -> dict[str, Any]:
        response = await asyncio.to_thread(rpc_call, method, endpoint=endpoint, **params)
        result = response.get("result")
        if not isinstance(result, dict) or "error" in response:
            raise ValueError(f"ML-DSA-65 receipt: {method} failed on {endpoint}")
        return result

    # Share one deadline across all endpoints, including slow peer discovery.
    deadline = asyncio.get_running_loop().time() + SYNC_HANG_SECONDS

    async def synced_head(endpoint: str) -> dict[str, Any]:
        last = None
        timeout = asyncio.timeout_at(deadline)
        try:
            async with timeout:
                while True:
                    last = (await read(endpoint, "getMasterchainInfo"))["last"]
                    if last["seqno"] >= 1:
                        return last
                    # A peer may not retry its first discovery for 60 to 100 seconds.
                    await asyncio.sleep(0.5)
        except TimeoutError as error:
            status = "no response" if last is None else f"last seqno={last['seqno']}"
            if not timeout.expired():
                raise TimeoutError(
                    f"ML-DSA-65 receipt: getMasterchainInfo timed out on {endpoint} ({status})"
                ) from error
            reason = "no response" if last is None else f"never left genesis ({status})"
            raise ValueError(
                f"ML-DSA-65 receipt: deadline expired for {endpoint}: {reason}"
            ) from error

    heads = [await synced_head(endpoint) for endpoint in endpoints]
    target = min(heads, key=lambda block: block["seqno"])
    identity = block_identity(target)
    if target["workchain"] != -1 or target["seqno"] < 1:
        raise ValueError("ML-DSA-65 receipt requires a finalized masterchain block")
    primary = endpoints[0]
    config = {
        number: await read(
            primary,
            "getConfigParam",
            block_id=target,
            param=number,
            include_decoded=True,
            with_proof=True,
        )
        for number in (8, 34, 49)
    }
    for number, row in config.items():
        if (
            block_identity(row["block_id"]) != identity
            or not row.get("state_proof")
            or not row.get("config_proof")
        ):
            raise ValueError(
                f"ML-DSA-65 receipt: CP{number} is not anchored at the witnessed block"
            )
    version = Cell.one_from_boc(base64.b64decode(config[8]["config"]["bytes"], validate=True))
    policy = Cell.one_from_boc(
        base64.b64decode(config[49]["config"]["bytes"], validate=True)
    ).begin_parse()
    if (
        ConfigParam8.deserialize(version.begin_parse()).version != 17
        or policy.load_uint(16) != (0xA200 | CONSENSUS_SUITE_BITS[MLDSA65])
        or policy.remaining_bits
        or policy.remaining_refs
    ):
        raise ValueError("ML-DSA-65 receipt did not observe v17 and exclusive ML-DSA-65 admission")
    members = config[34]["validator_set"]["validators"]
    if (
        len(members) != 1
        or members[0]["algorithm_id"] != MLDSA65
        or base64.b64decode(members[0]["validator_id"], validate=True) != held.validator_id
        or base64.b64decode(members[0]["key_id"], validate=True) != held.key_id
    ):
        raise ValueError("ML-DSA-65 receipt: CP34 does not identify the fixture validator")

    finality = {
        endpoint: await read(
            endpoint, "getMasterchainBlockSignatures", block_id=target, with_proof=True
        )
        for endpoint in endpoints
    }
    for endpoint, row in finality.items():
        verification = row["verification"]
        signatures = row["signatures"]
        if (
            row["@type"] != "blocks.blockSignatures.simplexPq"
            or block_identity(row["id"]) != identity
            or block_identity(row["proof"]["to"]) != identity
            or verification["status"] != "node_verified"
            or verification["scope"] != "anchored_finality"
            or verification["expected_session_id"] != row["session_id"]
            or row["session_id"] != finality[primary]["session_id"]
            or int(verification["verified_weight"]) != int(members[0]["weight"])
            or int(verification["total_weight"]) != int(members[0]["weight"])
            or len(signatures) != 1
            or signatures[0]["algorithm_id"] != MLDSA65
            or base64.b64decode(signatures[0]["validator_id"], validate=True) != held.validator_id
            or len(base64.b64decode(signatures[0]["signature"], validate=True))
            != CONSENSUS_SUITE_LENGTHS[MLDSA65][1]
            or signatures != finality[primary]["signatures"]
        ):
            raise ValueError(f"ML-DSA-65 receipt: finality differs on {endpoint}")
        check_finality_carrier(row)
    output.write_text(
        json.dumps({"block_id": target, "config": config, "finality": finality}, indent=2) + "\n"
    )
