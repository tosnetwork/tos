"""Inspect real Genesis cells used by the native init-block join fixture."""

import os
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
import tostester.zerostate as zerostate_module
from pytosiq_core import ShardStateUnsplit
from pytosiq_core.boc.deserialize import Boc
from pytosiq_core.tlb.tlb import require
from tostester.install import Install
from tostester.pq_initial_validator import (
    MLDSA44,
    MLDSA65,
    MLDSA87,
    deterministic_pq_initial_validator_seed,
)
from tostester.zerostate import NetworkConfig, PqInitialValidator, create_zerostate

REPO = Path(__file__).resolve().parents[4]
BUILD = Path(os.environ.get("TOS_BUILD_DIR", REPO / "build"))
GENESIS_TIME = 1_789_427_711
LIFETIME = 3 * (1 << 17)
CONFIG = NetworkConfig(
    genesis_time=GENESIS_TIME,
    genesis_wallet_seed=bytes([0x63]) * 32,
    auth_network_tag=bytes([0x84]) * 32,
    bootstrap_validator_set_valid_for=LIFETIME,
    bootstrap_next_validator_set_since=GENESIS_TIME + 1,
)
VALIDATOR = PqInitialValidator(bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 1312, bytes([4]) * 32)


def generate(directory, config=CONFIG, algorithm_id=MLDSA44):
    directory.mkdir()
    directory.chmod(0o700)
    install = Install(BUILD, REPO)
    key_file = directory / "validator.seed"
    command = [install.pq_consensus_key_exe, "import", key_file]
    seed = deterministic_pq_initial_validator_seed(1).hex() + "\n"
    if algorithm_id != MLDSA44:
        command = [
            install.pq_consensus_key_exe,
            "generate",
            key_file,
            "--algorithm",
            {MLDSA65: "mldsa65", MLDSA87: "mldsa87"}[algorithm_id],
        ]
        seed = None
    generated = subprocess.run(
        command,
        input=seed,
        text=True,
        capture_output=True,
        check=True,
    )
    public = dict(line.split(maxsplit=1) for line in generated.stdout.splitlines() if " " in line)
    validator = replace(
        VALIDATOR,
        key_id=bytes.fromhex(public["key_id"]),
        public_key=bytes.fromhex(public["public"]),
        algorithm_id=algorithm_id,
    )
    genesis = create_zerostate(install, directory, config, [], [validator])
    root = Boc(genesis.masterchain.file.read_bytes()).deserialize()[0]
    state = require(ShardStateUnsplit.deserialize(root.begin_parse()))
    return require(require(state.custom).config.config)


def assert_next_set(config):
    assert 36 in config, "preloaded next PQ set is absent"
    for number, since in ((34, GENESIS_TIME), (36, GENESIS_TIME + 1)):
        header = config[number].copy()
        assert header.load_uint(8) == 0x12
        assert header.load_uint(32) == since
        assert header.load_uint(32) == since + LIFETIME
        assert header.load_uint(16) == header.load_uint(16) == 1
        assert header.load_uint(64) == 17
        entries = require(header.load_dict(16))
        assert sorted(entries) == [0]
        assert entries[0].load_uint(8) == 0xB3
        assert header.remaining_bits == header.remaining_refs == 0
    # Encoded validator descriptors and dictionary links stay identical; only the
    # set interval changes. The live fixture tests the configuration transaction.
    a, b = config[34].copy(), config[36].copy()
    a.load_uint(8 + 32 + 32)
    b.load_uint(8 + 32 + 32)
    assert a.to_cell().hash == b.to_cell().hash


def test_genesis_preloads_next_pq_set_and_keeps_default_absent(tmp_path):
    assert_next_set(generate(tmp_path / "next"))
    ordinary = generate(
        tmp_path / "ordinary", replace(CONFIG, bootstrap_next_validator_set_since=None)
    )
    assert 36 not in ordinary
    assert 49 not in ordinary


def test_voting_genesis_marks_global_version_mandatory_and_critical(tmp_path):
    config = generate(tmp_path / "voting", replace(CONFIG, enable_config_voting=True))
    for number in (9, 10):
        members = config[number].copy().load_hashmap(32, value_deserializer=lambda _: True)
        assert members is not None and 8 in members


@pytest.mark.parametrize("wins", [None, 1, 2])
def test_voting_genesis_needs_as_many_won_rounds_as_asked(tmp_path, wins):
    asked = {} if wins is None else {"config_voting_min_wins": wins}
    config = generate(tmp_path / "wins", replace(CONFIG, enable_config_voting=True, **asked))
    header = config[11].copy()
    assert header.load_uint(8) == 0x91
    for _ in ("ordinary", "critical"):
        setup = header.load_ref().begin_parse()
        # The tag and the rounds in all are before it, and the rounds that may be lost behind it.
        assert setup.load_uint(8) == 0x36
        fields = [setup.load_uint(8) for _ in range(4)]
        assert fields == [wins or 1, 8, wins or 1, 8]


@pytest.mark.parametrize("wins", [0, 9, True, "2"])
def test_voting_genesis_refuses_other_numbers_of_won_rounds(tmp_path, wins):
    with pytest.raises(ValueError):
        generate(
            tmp_path / "refused",
            replace(CONFIG, enable_config_voting=True, config_voting_min_wins=wins),
        )


@pytest.mark.parametrize("algorithm, mask, key_size", [(MLDSA87, 2, 2592), (MLDSA65, 4, 1952)])
def test_genesis_records_single_v17_suite_and_descriptor(tmp_path, algorithm, mask, key_size):
    config = generate(
        tmp_path / "single-suite",
        replace(CONFIG, global_version=17, pq_consensus_suites=mask),
        algorithm_id=algorithm,
    )
    assert config[8].copy().load_uint(40) == ((0xC4 << 32) | 17)
    policy = config[49].copy()
    assert policy.load_uint(16) == (0xA200 | mask)
    assert policy.remaining_bits == policy.remaining_refs == 0
    for number in (34, 36):
        header = config[number].copy()
        header.load_uint(168)
        validator = require(header.load_dict(16))[0]
        assert validator.load_uint(8) == 0xB3
        validator.load_uint(256)
        assert validator.load_uint(16) == algorithm
        assert validator.load_ref().begin_parse().load_uint(32) == key_size


def test_missing_next_set_mutation_is_detected(tmp_path, monkeypatch):
    template = zerostate_module._TEMPLATE
    assert template.count("{next_validator_set}") == 1
    with monkeypatch.context() as context:
        context.setattr(zerostate_module, "_TEMPLATE", template.replace("{next_validator_set}", ""))
        with pytest.raises(AssertionError, match="preloaded next PQ set is absent"):
            assert_next_set(generate(tmp_path / "mutated"))
    assert_next_set(generate(tmp_path / "restored"))


@pytest.mark.parametrize("global_id", [1, 2, 4])
def test_next_set_refuses_nonlocal_networks_before_fift(tmp_path, global_id):
    with pytest.raises(ValueError, match="requires fixed local PQ Genesis"):
        create_zerostate(
            Install(BUILD, REPO), tmp_path, replace(CONFIG, global_id=global_id), [], [VALIDATOR]
        )


@pytest.mark.parametrize("since", [True, GENESIS_TIME, GENESIS_TIME - 1, 1 << 32])
def test_next_set_refuses_invalid_start_before_fift(tmp_path, since):
    with pytest.raises(ValueError, match="after Genesis and fit uint32"):
        create_zerostate(
            Install(BUILD, REPO),
            tmp_path,
            replace(CONFIG, bootstrap_next_validator_set_since=since),
            [],
            [VALIDATOR],
        )


@pytest.mark.parametrize("since", [GENESIS_TIME + LIFETIME, (1 << 32) - 1])
def test_next_set_refuses_gaps_or_expiry_overflow(tmp_path, since):
    with pytest.raises(ValueError, match="overlap the initial set and fit uint32"):
        create_zerostate(
            Install(BUILD, REPO),
            tmp_path,
            replace(CONFIG, bootstrap_next_validator_set_since=since),
            [],
            [VALIDATOR],
        )


@pytest.mark.parametrize(
    ("version", "policy", "algorithm", "error"),
    [
        (16, 2, MLDSA87, "^Genesis consensus suite policy requires global version 17$"),
        (17, 0, MLDSA44, "suite mask must admit known suites"),
        (17, 8, MLDSA44, "suite mask must admit known suites"),
        (17, 4, MLDSA44, "suite is not admitted"),
        (17, 3, MLDSA65, "suite is not admitted"),
        (16, None, MLDSA87, "suite is not admitted"),
        (17, 1, MLDSA87, "suite is not admitted"),
        (17, 2, 1, "suite is not admitted"),
        (17, 3, 7, "unknown Genesis consensus suite"),
    ],
)
def test_genesis_refuses_invalid_consensus_suite_policy(
    tmp_path, version, policy, algorithm, error
):
    config = replace(
        CONFIG,
        global_version=version,
        pq_consensus_suites=policy,
        auth_network_tag=CONFIG.auth_network_tag if version >= 16 else None,
    )
    validator = replace(VALIDATOR, algorithm_id=algorithm)
    with pytest.raises(ValueError, match=error):
        create_zerostate(Install(BUILD, REPO), tmp_path, config, [], [validator])
