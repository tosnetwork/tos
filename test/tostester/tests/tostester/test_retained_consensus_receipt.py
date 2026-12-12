import base64
from copy import deepcopy
from typing import Any

import pytest
from pytosiq_core import Builder
from tostester.retained_consensus import capture_mldsa65_receipt, configure_retained_consensus
from tostester.zerostate import NetworkConfig, PqInitialValidator


def encoded(value):
    return base64.b64encode(value).decode()


def fixture_results():
    block = {
        "workchain": -1,
        "shard": "-9223372036854775808",
        "seqno": 5,
        "root_hash": encoded(b"r" * 32),
        "file_hash": encoded(b"f" * 32),
    }
    held = PqInitialValidator(b"v" * 32, b"k" * 32, b"p" * 1952, b"a" * 32, 6)
    member = {
        "validator_id": encoded(held.validator_id),
        "key_id": encoded(held.key_id),
        "algorithm_id": 6,
        "weight": "1",
    }
    results = {
        8: Builder().store_uint(0xC4, 8).store_uint(17, 32).store_uint(0, 64).end_cell(),
        34: Builder().store_uint(0x12, 8).end_cell(),
        49: Builder().store_uint(0xA204, 16).end_cell(),
    }
    config: dict[int, dict[str, Any]] = {
        number: {
            "block_id": block,
            "config": {"bytes": encoded(cell.to_boc())},
            "state_proof": "proof",
            "config_proof": "proof",
        }
        for number, cell in results.items()
    }
    config[34]["validator_set"] = {"validators": [member]}
    finality: dict[str, Any] = {
        "@type": "blocks.blockSignatures.simplexPq",
        "id": block,
        "proof": {"to": block},
        "session_id": encoded(b"s" * 32),
        "signatures": [{**member, "signature": encoded(b"x" * 3309)}],
        "verification": {
            "status": "node_verified",
            "scope": "anchored_finality",
            "total_weight": "1",
            "verified_weight": "1",
            "expected_session_id": encoded(b"s" * 32),
        },
    }
    return held, block, config, finality


def test_select_retained_consensus_without_overwriting_the_legacy_defaults():
    config = NetworkConfig()
    assert configure_retained_consensus(config, "mldsa44") == 1
    assert config.global_version == 16 and config.pq_consensus_suites is None
    with pytest.raises(ValueError, match="unknown retained consensus suite"):
        configure_retained_consensus(config, "typo")
    assert config.global_version == 16 and config.pq_consensus_suites is None
    assert configure_retained_consensus(config, "mldsa65") == 6
    assert config.global_version == 17 and config.pq_consensus_suites == 4


@pytest.mark.parametrize(
    "control", ["valid", "single-validator", "wrong-key", "wrong-block", "wrong-suite"]
)
@pytest.mark.asyncio
async def test_retained_consensus_receipt(tmp_path, control):
    held, block, config, certificate = fixture_results()
    endpoints = (
        ("primary",) if control == "single-validator" else ("primary", "observer1", "observer2")
    )

    def rpc(method, *, endpoint, **params):
        assert endpoint in endpoints
        if method == "getMasterchainInfo":
            return {
                "result": {
                    "last": {
                        **block,
                        "seqno": 6 if len(endpoints) == 3 and endpoint == "primary" else 5,
                    }
                }
            }
        assert params["block_id"] == block and params["with_proof"] is True
        if method == "getConfigParam":
            assert params["include_decoded"] is True
            value = deepcopy(config[params["param"]])
            if params["param"] == 34 and control == "wrong-key":
                value["validator_set"]["validators"][0]["key_id"] = encoded(b"z" * 32)
            return {"result": value}
        assert method == "getMasterchainBlockSignatures"
        value = deepcopy(certificate)
        if endpoint == "observer2" and control == "wrong-block":
            value["proof"]["to"]["file_hash"] = encoded(b"x" * 32)
        if endpoint == "observer2" and control == "wrong-suite":
            value["signatures"][0]["algorithm_id"] = 1
        return {"result": value}

    path = tmp_path / "consensus-receipt.json"
    if control.startswith("wrong-"):
        with pytest.raises(ValueError, match="ML-DSA-65 receipt"):
            await capture_mldsa65_receipt(rpc, endpoints, held, path)
        assert not path.exists()
    else:
        await capture_mldsa65_receipt(
            rpc, endpoints, held, path, expected_views=1 if control == "single-validator" else 3
        )
        assert path.is_file()
