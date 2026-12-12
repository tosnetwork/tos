"""Deterministic post-quantum initial validators for repository test networks."""

from __future__ import annotations

import hashlib
from typing import Protocol

MLDSA44 = 1
MLDSA65 = 5
MLDSA87 = 6
CONSENSUS_SUITE_LENGTHS = {MLDSA44: (1312, 2420), MLDSA87: (2592, 4627), MLDSA65: (1952, 3309)}
CONSENSUS_SUITE_BITS = {MLDSA44: 1, MLDSA87: 2, MLDSA65: 4}


class InitialPqValidatorNode(Protocol):
    def make_initial_pq_validator(
        self, validator_id: bytes, seed: bytes, *, algorithm_id: int = MLDSA44
    ) -> None: ...


class SparePqValidatorNode(Protocol):
    def make_noninitial_pq_validator(
        self, validator_id: bytes, seed: bytes, *, algorithm_id: int = MLDSA44
    ) -> None: ...


_DOMAIN = b"tos-test-pq-initial-validator-v1\x00"


def deterministic_pq_initial_validator_seed(index: int) -> bytes:
    """Return the stable test-only consensus seed for one initial validator."""
    if isinstance(index, bool) or not 0 <= index < 2**32:
        raise ValueError(f"post-quantum initial validator index is outside uint32: {index!r}")
    encoded_index = index.to_bytes(4, "big")
    return hashlib.sha256(_DOMAIN + b"consensus-seed\x00" + encoded_index).digest()


def _deterministic_identity(index: int, validator_id: bytes | None) -> tuple[bytes, bytes]:
    seed = deterministic_pq_initial_validator_seed(index)
    encoded_index = index.to_bytes(4, "big")
    if validator_id is None:
        validator_id = hashlib.sha256(_DOMAIN + b"validator-id\x00" + encoded_index).digest()
    if len(validator_id) != 32:
        raise ValueError("post-quantum validator id must be 32 bytes")
    return validator_id, seed


def make_deterministic_pq_initial_validator(
    node: InitialPqValidatorNode,
    index: int,
    *,
    validator_id: bytes | None = None,
    algorithm_id: int = MLDSA44,
) -> None:
    """Provision a stable Genesis key, optionally bound to the account that stakes for it."""
    validator_id, seed = _deterministic_identity(index, validator_id)
    node.make_initial_pq_validator(validator_id, seed, algorithm_id=algorithm_id)


def make_deterministic_pq_spare_validator(
    node: SparePqValidatorNode, index: int, *, validator_id: bytes, algorithm_id: int = MLDSA44
) -> None:
    """Configure node custody for a later election without changing Genesis."""
    validator_id, seed = _deterministic_identity(index, validator_id)
    node.make_noninitial_pq_validator(validator_id, seed, algorithm_id=algorithm_id)
