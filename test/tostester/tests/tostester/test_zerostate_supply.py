"""Regression tests for the development and validator-economics zerostates."""

import hashlib
import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import tostester.zerostate as zerostate_module
from pytosiq_core import ShardStateUnsplit
from pytosiq_core.boc.deserialize import Boc
from pytosiq_core.tlb.config import (
    ConfigParam0,
    ConfigParam2,
    ConfigParam4,
    ConfigParam5,
    ConfigParam8,
    ConfigParam9,
    ConfigParam10,
    ConfigParam13,
    ConfigParam14,
    ConfigParam15,
    ConfigParam16,
    ConfigParam17,
    ConfigParam18,
    ConfigParam20,
    ConfigParam21,
    ConfigParam28,
    ConfigParam34,
)
from pytosiq_core.tlb.tlb import require
from tostester.install import Install
from tostester.key import Key
from tostester.network import NetworkConfig
from tostester.zerostate import (
    PqInitialValidator,
    SimplexConsensusConfig,
    _launch_validator_counts,
    create_zerostate,
)

REPO = Path(__file__).resolve().parents[4]
# Matches test/integration/test_basic.py's convention: CI's build step
# (assembly/native/build-ubuntu-shared.sh) always builds into `build`, not
# `build-remove-workchains-full` (a local-dev-only directory name used by
# some scripts/*.py e2e scripts). TOS_BUILD_DIR still overrides for local use.
BUILD_DIR = Path(os.environ.get("TOS_BUILD_DIR", REPO / "build"))
NANOTOS_PER_TOS = 1_000_000_000
EXPECTED_TOTAL_SUPPLY_TOS = 5_000_000_000
EXPECTED_BOOTSTRAP_WALLET_TOS = 80_151
EXPECTED_SYSTEM_CONTRACTS_TOS = 500 + 500  # Elector + configuration contract
EXPECTED_VALIDATOR_GENESIS_SUPPLY_TOS = (
    EXPECTED_BOOTSTRAP_WALLET_TOS + EXPECTED_SYSTEM_CONTRACTS_TOS
)
EXPECTED_VALIDATOR_EXPERIMENT_FAUCET_TOS = 136_120
EXPECTED_VALIDATOR_COUNT = 4
EXPECTED_SIMPLEX_PARAMS = (400, 4, 1000, 250)
EXPECTED_SIMPLEX_PROTOCOL_VERSION = 2
EXPECTED_MAINNET_GENESIS_UTIME = 1_789_434_000
# The canonical genesis script pins the Root address of the .tos contracts as
# they were when the auction start time was compiled into the code. The start
# time is now deployment data, so a Root address exists only once a start time
# is chosen, and the vector corpus Root (start time 1798761600) is a different
# address. Genesis is not changed together with the contracts: this value is
# what the script carries today, and it is re-derived with
# crypto/smartcont/dns/deploy/gen-deploy.fif when the launch instant is decided.
EXPECTED_DNS_ROOT_ID = "280e2d46c2bea67664609ad2df6db55ef92dd257ff5b16c3317eed59fa649a32"
DNS_VECTORS = json.loads((REPO / "domains/packages/protocol/test/vectors.json").read_text())


@pytest.fixture(autouse=True)
def explicit_test_namespace(monkeypatch):
    monkeypatch.setenv("TOS_AUTH_NETWORK_TAG", bytes(range(32)).hex())


def test_launch_validator_count_boundary_is_explicit():
    assert _launch_validator_counts(21, 21) == {
        "max_validators": 21,
        "max_main_validators": 21,
        "min_validators": 21,
    }
    with pytest.raises(ValueError, match="genesis validator count 22 exceeds.*cap 21"):
        _launch_validator_counts(22, 21)


def test_genesis_installs_no_stake_admission_policy(tmp_path):
    """Any account may stake; Genesis carries no code admission parameter for stakers."""
    zerostate = create_zerostate(
        Install(BUILD_DIR, REPO),
        tmp_path,
        NetworkConfig(),
        [Key()],
    )
    state = _load_masterchain_state(zerostate.masterchain.file)
    assert 47 not in _config_cells(state)
    assert 47 not in require(_config(state, 9, ConfigParam9).mandatory_params)
    assert 47 not in require(_config(state, 10, ConfigParam10).critical_params)


def test_local_genesis_builds_21_validators_and_refuses_22_before_fift(tmp_path):
    install = Install(BUILD_DIR, REPO)
    keys = [Key() for _ in range(21)]
    config = NetworkConfig(shard_validators=21)
    accepted_dir = tmp_path / "accepted-21"
    accepted_dir.mkdir()
    state = _load_masterchain_state(
        create_zerostate(install, accepted_dir, config, keys).masterchain.file
    )
    limits = _config(state, 16, ConfigParam16)
    validators = _config(state, 34, ConfigParam34).cur_validators
    assert (limits.max_validators, limits.max_main_validators) == (21, 21)
    assert (validators.total, validators.main) == (21, 21)

    with pytest.raises(ValueError, match="genesis validator count 22 exceeds.*cap 21"):
        create_zerostate(
            install,
            tmp_path / "refused-22",
            NetworkConfig(shard_validators=21),
            [Key() for _ in range(22)],
        )


def _load_masterchain_state(path: Path) -> ShardStateUnsplit:
    root_cell = Boc(path.read_bytes()).deserialize()[0]
    state = ShardStateUnsplit.deserialize(root_cell.begin_parse())
    assert state is not None
    return state


def _config_cells(state: ShardStateUnsplit):
    assert state.custom is not None
    assert state.custom.config.config is not None
    return state.custom.config.config


def _positive_account_balances(state: ShardStateUnsplit) -> list[int]:
    assert isinstance(state.accounts, tuple)
    accounts, _extras = state.accounts
    return sorted(
        shard_account.account.storage.balance.tomis
        for shard_account in accounts.values()
        if shard_account.account is not None and shard_account.account.storage.balance.tomis > 0
    )


def _config(state: ShardStateUnsplit, param: int, scheme):
    return scheme.deserialize(_config_cells(state)[param].copy())


def _create_state_command(script: Path) -> list[str]:
    """Run create-state against source scripts and generated contract includes."""
    if script == REPO / "crypto/smartcont/gen-zerostate.fif":
        # Supply a public test namespace explicitly to the production template.
        return _create_state_command(Path(__file__).with_name("genesis-with-test-auth.fif"))
    return [
        str(BUILD_DIR / "crypto/create-state"),
        "-I",
        str(REPO / "crypto/fift/lib"),
        "-I",
        str(BUILD_DIR / "crypto/smartcont"),
        "-I",
        str(REPO / "crypto/smartcont"),
        "-s",
        str(script),
    ]


def _mainnet_genesis_env() -> dict[str, str]:
    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = str(EXPECTED_MAINNET_GENESIS_UTIME)
    return env


def test_genesis_simplex_parameters_use_v2_with_ton_mainnet_pacing():
    simplex = SimplexConsensusConfig()
    actual = (
        simplex.target_block_rate_ms,
        simplex.slots_per_leader_window,
        simplex.first_block_timeout_ms,
        simplex.max_leader_window_desync,
    )
    assert actual == EXPECTED_SIMPLEX_PARAMS

    genesis = (REPO / "crypto/smartcont/gen-zerostate.fif").read_text()
    assert genesis.count("<b x{22} s, 0 5 u, 2 2 u, 1 1 u, 4 32 u, swap dict, b>") == 1
    assert genesis.count("<b x{22} s, 0 5 u, 2 2 u, 1 1 u, 16 32 u, swap dict, b>") == 1
    assert genesis.count("<b 400 32 u, b> <s 0 rot 8 udict! drop") == 2
    assert simplex.protocol_version == EXPECTED_SIMPLEX_PROTOCOL_VERSION
    assert simplex.use_quic


def test_local_genesis_total_supply_is_exactly_five_billion_tos(tmp_path):
    install = Install(BUILD_DIR, REPO)
    zerostate = create_zerostate(install, tmp_path, NetworkConfig(), [Key()])

    state = _load_masterchain_state(zerostate.masterchain.file)

    total_nanotos = require(state.total_balance).tomis
    assert total_nanotos == EXPECTED_TOTAL_SUPPLY_TOS * NANOTOS_PER_TOS, (
        "genesis total supply must be exactly 5,000,000,000 TOS, got "
        f"{total_nanotos} nanotos ({total_nanotos / NANOTOS_PER_TOS} TOS)"
    )


def test_ordinary_local_profile_can_explicitly_extend_bootstrap_validator_set(tmp_path):
    install = Install(BUILD_DIR, REPO)
    zerostate = create_zerostate(
        install,
        tmp_path,
        NetworkConfig(bootstrap_validator_set_valid_for=86_400),
        [Key()],
    )

    state = _load_masterchain_state(zerostate.masterchain.file)
    validator_set = _config(state, 34, ConfigParam34).cur_validators
    assert validator_set.utime_until - validator_set.utime_since == 86_400


@pytest.mark.parametrize("duration", [False, 0, -1, 0x1_0000_0000])
def test_bootstrap_validator_set_lifetime_rejects_invalid_duration(tmp_path, duration):
    install = Install(BUILD_DIR, REPO)
    with pytest.raises(ValueError, match="bootstrap validator-set lifetime"):
        create_zerostate(
            install,
            tmp_path,
            NetworkConfig(bootstrap_validator_set_valid_for=duration),
            [Key()],
        )


def test_validator_economics_profile_requires_exactly_four_keys(tmp_path):
    install = Install(BUILD_DIR, REPO)
    config = NetworkConfig(validator_economics_profile=True)

    with pytest.raises(ValueError, match="exactly four genesis validators"):
        create_zerostate(install, tmp_path, config, [Key()] * 3)

    duplicate = Key()
    with pytest.raises(ValueError, match="unique genesis validator keys"):
        create_zerostate(install, tmp_path, config, [duplicate] * 4)

    pq_validator = PqInitialValidator(
        validator_id=b"v" * 32,
        key_id=b"k" * 32,
        public_key=b"p" * 1312,
        adnl_id=b"a" * 32,
    )
    with pytest.raises(ValueError, match="exactly four genesis validators"):
        create_zerostate(install, tmp_path, config, [], [pq_validator] * 3)
    with pytest.raises(ValueError, match="unique genesis validator keys"):
        create_zerostate(install, tmp_path, config, [], [pq_validator] * 4)


def test_stage_a_explicit_seven_pq_genesis_preserves_legacy_policy(tmp_path):
    install = Install(BUILD_DIR, REPO)
    config = NetworkConfig(
        global_id=-879844,
        validator_economics_profile=True,
        validator_election_stage_a_profile=True,
        validator_election_stage_a_start_before=220,
        bootstrap_validator_set_valid_for=300,
        shard_validators=7,
    )
    validators = []
    for index in range(1, 8):
        public_key = bytes([index + 20]) * 1312
        key_id = hashlib.sha256(b"TOS-PQ-CONSENSUS-KEY-v1\x01\x00" + public_key).digest()
        validators.append(
            PqInitialValidator(
                validator_id=bytes([index]) * 32,
                key_id=key_id,
                public_key=public_key,
                adnl_id=bytes([index + 30]) * 32,
            )
        )
    with pytest.raises(ValueError, match="exactly four genesis validators"):
        create_zerostate(install, tmp_path, config, [], validators)
    config.validator_election_stage_a_pq_genesis_count = 7
    with pytest.raises(ValueError, match="validator count must match the explicit count"):
        create_zerostate(install, tmp_path, config, [], validators[:-1])
    zerostate = create_zerostate(install, tmp_path, config, [], validators)
    state = _load_masterchain_state(zerostate.masterchain.file)
    assert _decoded_pq_weights(state) == (7, 7, 119, [17] * 7)
    vset = _config_cells(state)[34].copy()
    assert vset.load_uint(8) == 0x12
    since = vset.load_uint(32)
    assert vset.load_uint(32) - since == 300
    assert _config(state, 8, ConfigParam8).version == 16
    assert _config(state, 15, ConfigParam15).elections_start_before == 220
    assert _config(state, 16, ConfigParam16).min_validators == 4
    assert 49 not in _config_cells(state)


def test_validator_election_stage_a_profile_is_isolated_and_accelerated(tmp_path):
    install = Install(BUILD_DIR, REPO)

    with pytest.raises(
        ValueError,
        match="Stage A profile requires validator economics profile",
    ):
        create_zerostate(
            install,
            tmp_path / "invalid",
            NetworkConfig(validator_election_stage_a_profile=True),
            [Key()],
        )

    keys = [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
    config = NetworkConfig(
        shard_validators=EXPECTED_VALIDATOR_COUNT,
        validator_economics_profile=True,
        validator_election_stage_a_profile=True,
    )
    stage_a_dir = tmp_path / "stage-a"
    stage_a_dir.mkdir()
    zerostate = create_zerostate(install, stage_a_dir, config, keys)
    state = _load_masterchain_state(zerostate.masterchain.file)

    assert (
        require(state.total_balance).tomis
        == EXPECTED_VALIDATOR_GENESIS_SUPPLY_TOS * NANOTOS_PER_TOS
    )
    assert _positive_account_balances(state) == [
        500 * NANOTOS_PER_TOS,
        500 * NANOTOS_PER_TOS,
        EXPECTED_BOOTSTRAP_WALLET_TOS * NANOTOS_PER_TOS,
    ]

    param15 = _config(state, 15, ConfigParam15)
    assert (
        param15.validators_elected_for,
        param15.elections_start_before,
        param15.elections_end_before,
        param15.stake_held_for,
    ) == (300, 180, 60, 180)

    validator_set = _config(state, 34, ConfigParam34).cur_validators
    assert validator_set.utime_until - validator_set.utime_since == 600

    # The accelerated profile must retain the production candidate's
    # validator count, stake rules, rewards, minter, and catchain settings.
    assert _config(state, 16, ConfigParam16).min_validators == 4
    assert _config(state, 17, ConfigParam17).min_stake == (10_000 * NANOTOS_PER_TOS)
    rewards = _config(state, 14, ConfigParam14)
    assert rewards.masterchain_block_fee == 39_496_630
    assert rewards.basechain_block_fee == 23_233_312
    assert (
        _config(state, 2, ConfigParam2).minter_addr == _config(state, 0, ConfigParam0).config_addr
    )
    catchain = _config(state, 28, ConfigParam28)
    assert (
        catchain.mc_catchain_lifetime,
        catchain.shard_catchain_lifetime,
        catchain.shard_validators_lifetime,
        catchain.shard_validators_num,
    ) == (250, 250, 1000, 21)


def test_stage_a_can_extend_only_the_bootstrap_set_without_changing_election_params(tmp_path):
    install = Install(BUILD_DIR, REPO)
    config = NetworkConfig(
        shard_validators=EXPECTED_VALIDATOR_COUNT,
        validator_economics_profile=True,
        validator_election_stage_a_profile=True,
        bootstrap_validator_set_valid_for=1200,
    )
    zerostate = create_zerostate(
        install, tmp_path, config, [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
    )
    state = _load_masterchain_state(zerostate.masterchain.file)
    validator_set = _config(state, 34, ConfigParam34).cur_validators
    assert validator_set.utime_until - validator_set.utime_since == 1200
    param15 = _config(state, 15, ConfigParam15)
    assert (
        param15.validators_elected_for,
        param15.elections_start_before,
        param15.elections_end_before,
        param15.stake_held_for,
    ) == (300, 180, 60, 180)


def test_f01_stage_a_start_override_is_encoded_in_genesis_param15(tmp_path):
    install = Install(BUILD_DIR, REPO)
    config = NetworkConfig(
        shard_validators=EXPECTED_VALIDATOR_COUNT,
        validator_economics_profile=True,
        validator_election_stage_a_profile=True,
        validator_election_stage_a_start_before=240,
    )
    genesis_dir = tmp_path / "f01-extended"
    genesis_dir.mkdir()
    zerostate = create_zerostate(
        install, genesis_dir, config, [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
    )
    state = _load_masterchain_state(zerostate.masterchain.file)
    param15 = _config(state, 15, ConfigParam15)
    assert (
        param15.validators_elected_for,
        param15.elections_start_before,
        param15.elections_end_before,
        param15.stake_held_for,
    ) == (300, 240, 60, 180)
    assert (
        _config(state, 34, ConfigParam34).cur_validators.utime_until
        - (_config(state, 34, ConfigParam34).cur_validators.utime_since)
        == 600
    )
    for start in (False, 60, 300, 301):
        with pytest.raises(ValueError, match="Stage A election start"):
            create_zerostate(
                install,
                tmp_path / f"bad-{start}",
                NetworkConfig(
                    validator_economics_profile=True,
                    validator_election_stage_a_profile=True,
                    validator_election_stage_a_start_before=start,
                ),
                [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)],
            )
    with pytest.raises(ValueError, match="requires the Stage A profile"):
        create_zerostate(
            install,
            tmp_path / "not-stage-a",
            NetworkConfig(validator_election_stage_a_start_before=240),
            [Key()],
        )


def test_stage_a_lifecycle_can_extend_elected_sets_without_changing_other_params(tmp_path):
    install = Install(BUILD_DIR, REPO)
    config = NetworkConfig(
        shard_validators=EXPECTED_VALIDATOR_COUNT,
        validator_economics_profile=True,
        validator_election_stage_a_profile=True,
        bootstrap_validator_set_valid_for=1200,
        validator_election_stage_a_elected_for=600,
    )
    zerostate = create_zerostate(
        install, tmp_path, config, [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
    )
    state = _load_masterchain_state(zerostate.masterchain.file)
    validator_set = _config(state, 34, ConfigParam34).cur_validators
    assert validator_set.utime_until - validator_set.utime_since == 1200
    param15 = _config(state, 15, ConfigParam15)
    assert (
        param15.validators_elected_for,
        param15.elections_start_before,
        param15.elections_end_before,
        param15.stake_held_for,
    ) == (600, 180, 60, 180)


@pytest.mark.parametrize("duration", [False, 0, 240, 0x1_0000_0000])
def test_stage_a_elected_set_override_rejects_invalid_duration(tmp_path, duration):
    with pytest.raises(ValueError, match="Stage A elected-set duration"):
        create_zerostate(
            Install(BUILD_DIR, REPO),
            tmp_path,
            NetworkConfig(
                shard_validators=EXPECTED_VALIDATOR_COUNT,
                validator_economics_profile=True,
                validator_election_stage_a_profile=True,
                validator_election_stage_a_elected_for=duration,
            ),
            [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)],
        )


def test_elected_set_override_is_rejected_outside_stage_a(tmp_path):
    with pytest.raises(ValueError, match="requires the Stage A profile"):
        create_zerostate(
            Install(BUILD_DIR, REPO),
            tmp_path,
            NetworkConfig(
                validator_economics_profile=True,
                validator_election_stage_a_elected_for=600,
            ),
            [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)],
        )


def test_validator_economics_without_stage_a_rejects_bootstrap_lifetime_override(tmp_path):
    install = Install(BUILD_DIR, REPO)
    config = NetworkConfig(
        validator_economics_profile=True,
        bootstrap_validator_set_valid_for=1200,
    )
    with pytest.raises(ValueError, match="ordinary local or Stage A profile"):
        create_zerostate(
            install, tmp_path, config, [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
        )


def test_validator_election_experiment_faucet_override_is_stage_a_or_b_only(tmp_path):
    install = Install(BUILD_DIR, REPO)
    keys = [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
    experiment_balance = EXPECTED_VALIDATOR_EXPERIMENT_FAUCET_TOS * NANOTOS_PER_TOS

    with pytest.raises(ValueError, match="requires the Stage A or Stage B profile"):
        create_zerostate(
            install,
            tmp_path / "not-stage-a",
            NetworkConfig(
                validator_economics_profile=True,
                validator_election_experiment_faucet_balance_nanotos=(experiment_balance),
            ),
            keys,
        )
    with pytest.raises(ValueError, match="faucet balance must be positive"):
        create_zerostate(
            install,
            tmp_path / "invalid-balance",
            NetworkConfig(
                validator_economics_profile=True,
                validator_election_stage_a_profile=True,
                validator_election_experiment_faucet_balance_nanotos=0,
            ),
            keys,
        )

    experiment_dir = tmp_path / "experiment"
    experiment_dir.mkdir()
    zerostate = create_zerostate(
        install,
        experiment_dir,
        NetworkConfig(
            shard_validators=EXPECTED_VALIDATOR_COUNT,
            validator_economics_profile=True,
            validator_election_stage_a_profile=True,
            validator_election_experiment_faucet_balance_nanotos=experiment_balance,
        ),
        keys,
    )
    state = _load_masterchain_state(zerostate.masterchain.file)

    assert require(state.total_balance).tomis == experiment_balance + 1_000 * NANOTOS_PER_TOS
    assert _positive_account_balances(state) == [
        500 * NANOTOS_PER_TOS,
        500 * NANOTOS_PER_TOS,
        experiment_balance,
    ]


def test_stage_b_genesis_applies_the_faucet_and_keeps_production_timing(tmp_path):
    install = Install(BUILD_DIR, REPO)
    keys = [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
    faucet = 96_080 * NANOTOS_PER_TOS

    with pytest.raises(ValueError, match="Stage B profile requires validator economics"):
        create_zerostate(
            install,
            tmp_path / "stage-b-without-economics",
            NetworkConfig(validator_election_stage_b_profile=True),
            keys,
        )
    with pytest.raises(ValueError, match="Stage B profile requires validator economics"):
        create_zerostate(
            install,
            tmp_path / "stage-a-and-b",
            NetworkConfig(
                validator_economics_profile=True,
                validator_election_stage_a_profile=True,
                validator_election_stage_b_profile=True,
            ),
            keys,
        )

    stage_b_dir = tmp_path / "stage-b"
    stage_b_dir.mkdir()
    zerostate = create_zerostate(
        install,
        stage_b_dir,
        NetworkConfig(
            shard_validators=EXPECTED_VALIDATOR_COUNT,
            validator_economics_profile=True,
            validator_election_stage_b_profile=True,
            validator_election_experiment_faucet_balance_nanotos=faucet,
        ),
        keys,
    )
    state = _load_masterchain_state(zerostate.masterchain.file)

    assert require(state.total_balance).tomis == faucet + 1_000 * NANOTOS_PER_TOS
    assert _positive_account_balances(state) == [
        500 * NANOTOS_PER_TOS,
        500 * NANOTOS_PER_TOS,
        faucet,
    ]
    param15 = _config(state, 15, ConfigParam15)
    assert (
        param15.validators_elected_for,
        param15.elections_start_before,
        param15.elections_end_before,
        param15.stake_held_for,
    ) == (65_536, 32_768, 8_192, 32_768)


def test_validator_economics_profile_matches_bootstrap_spec(tmp_path):
    install = Install(BUILD_DIR, REPO)
    keys = [Key() for _ in range(EXPECTED_VALIDATOR_COUNT)]
    config = NetworkConfig(
        shard_validators=EXPECTED_VALIDATOR_COUNT,
        validator_economics_profile=True,
    )
    zerostate = create_zerostate(install, tmp_path, config, keys)
    state = _load_masterchain_state(zerostate.masterchain.file)

    assert (
        require(state.total_balance).tomis
        == EXPECTED_VALIDATOR_GENESIS_SUPPLY_TOS * NANOTOS_PER_TOS
    )
    assert _positive_account_balances(state) == [
        500 * NANOTOS_PER_TOS,
        500 * NANOTOS_PER_TOS,
        EXPECTED_BOOTSTRAP_WALLET_TOS * NANOTOS_PER_TOS,
    ]

    config_address = _config(state, 0, ConfigParam0).config_addr
    minter_address = _config(state, 2, ConfigParam2).minter_addr
    assert minter_address == config_address
    assert 3 not in _config_cells(state)

    param10 = _config(state, 10, ConfigParam10)
    assert 3 in require(param10.critical_params)
    assert 4 in require(param10.critical_params)
    # The localnet carries the same blackhole and critical ConfigParam 5.
    assert 5 in require(param10.critical_params)
    burning = _config(state, 5, ConfigParam5)
    assert burning.blackhole_addr == b"\xff" * 32
    assert (burning.fee_burn_nom, burning.fee_burn_denom) == (0, 1)

    # Every wallet contract compares the signed global_id against
    # ConfigParam 19 and fails closed when it is absent, so no configuration
    # without it may ever be installed (mandatory) and changing it must take
    # a critical-proposal vote.
    param9 = _config(state, 9, ConfigParam9)
    assert 19 in require(param9.mandatory_params)
    assert 19 in require(param10.critical_params)
    assert 19 in _config_cells(state)

    param14 = _config(state, 14, ConfigParam14)
    assert param14.masterchain_block_fee == 39_496_630
    assert param14.basechain_block_fee == 23_233_312

    param15 = _config(state, 15, ConfigParam15)
    assert (
        param15.validators_elected_for,
        param15.elections_start_before,
        param15.elections_end_before,
        param15.stake_held_for,
    ) == (65_536, 32_768, 8_192, 32_768)

    param16 = _config(state, 16, ConfigParam16)
    assert (
        param16.max_validators,
        param16.max_main_validators,
        param16.min_validators,
    ) == (21, 21, 4)

    param17 = _config(state, 17, ConfigParam17)
    assert (
        param17.min_stake,
        param17.max_stake,
        param17.min_total_stake,
        param17.max_stake_factor,
    ) == (
        10_000 * NANOTOS_PER_TOS,
        10_000_000 * NANOTOS_PER_TOS,
        40_000 * NANOTOS_PER_TOS,
        1 << 16,
    )

    param28 = _config(state, 28, ConfigParam28)
    assert (
        param28.mc_catchain_lifetime,
        param28.shard_catchain_lifetime,
        param28.shard_validators_lifetime,
        param28.shard_validators_num,
    ) == (250, 250, 1000, 21)

    validator_set = _config(state, 34, ConfigParam34).cur_validators
    assert validator_set.total == EXPECTED_VALIDATOR_COUNT
    assert validator_set.main == EXPECTED_VALIDATOR_COUNT
    assert validator_set.utime_until - validator_set.utime_since == 131_072
    assert validator_set.total_weight == EXPECTED_VALIDATOR_COUNT * 17
    for index, key in enumerate(keys):
        validator = require(validator_set.list)[index]
        assert validator.type_ == "validator_addr"
        assert validator.public_key.pubkey == key.public_key.key
        assert validator.adnl_addr == key.id
        assert validator.weight == 17


def _punishment_config(state) -> dict[str, int]:
    """Decode ConfigParam 40, which the vendored TLB library does not model."""
    cs = _config_cells(state)[40].copy()
    tag = cs.load_uint(8)
    assert tag == 0x01, f"unexpected MisbehaviourPunishmentConfig tag {tag:#x}"
    flat = cs.load_uint(cs.load_uint(4) * 8)
    decoded = {
        "default_flat_fine": flat,
        "default_proportional_fine": cs.load_uint(32),
        "severity_flat_mult": cs.load_uint(16),
        "severity_proportional_mult": cs.load_uint(16),
        "unpunishable_interval": cs.load_uint(16),
        "long_interval": cs.load_uint(16),
        "long_flat_mult": cs.load_uint(16),
        "long_proportional_mult": cs.load_uint(16),
        "medium_interval": cs.load_uint(16),
        "medium_flat_mult": cs.load_uint(16),
        "medium_proportional_mult": cs.load_uint(16),
    }
    assert cs.remaining_bits == 0
    return decoded


def _punishment_tier(config: dict[str, int], severe: bool, interval: int) -> tuple[int, int]:
    """Mirror compute_punishment() in lite-client/lite-client.cpp."""
    flat = config["default_flat_fine"]
    part = config["default_proportional_fine"]
    if severe:
        flat = flat * config["severity_flat_mult"] >> 8
        part = part * config["severity_proportional_mult"] >> 8
    if interval >= config["long_interval"]:
        flat = flat * config["long_flat_mult"] >> 8
        part = part * config["long_proportional_mult"] >> 8
    elif interval >= config["medium_interval"]:
        flat = flat * config["medium_flat_mult"] >> 8
        part = part * config["medium_proportional_mult"] >> 8
    return flat, part


def _write_pq_manifest(directory, count=4):
    import re

    directory.chmod(0o700)
    records = []
    for index in range(count):
        seed = hashlib.sha256(f"disposable-genesis-{index}".encode()).hexdigest()
        proc = subprocess.run(
            [
                str(BUILD_DIR / "crypto/pq/tos-pq-consensus-key"),
                "import",
                str(directory / f"pq-{index}.seed"),
            ],
            input=seed + "\n",
            text=True,
            capture_output=True,
            check=True,
        )
        public_match = re.search(r"^public\s+([0-9a-f]+)$", proc.stdout, re.M)
        key_match = re.search(r"^key_id\s+([0-9a-f]+)$", proc.stdout, re.M)
        assert public_match is not None and key_match is not None
        public = bytes.fromhex(public_match[1])
        key_id = bytes.fromhex(key_match[1])
        validator_id = hashlib.sha256(f"staking-account-{index}".encode()).digest()
        adnl = hashlib.sha256(f"adnl-{index}".encode()).digest()
        records.append((validator_id, adnl, public, key_id))
    (directory / "validator-pq.pub").write_bytes(b"".join(c + a + p for c, a, p, _ in records))
    return records


def test_canonical_genesis_sets_a_stake_proportional_punishment_schedule(tmp_path):
    """Without ConfigParam 40 the punishment path falls back to a flat fine with
    no proportional component, so a validator's required own funds stop scaling
    with the stake it controls. Pooled-stake contracts read this parameter to
    size that requirement, so genesis must ship a real schedule."""
    _write_pq_manifest(tmp_path)
    command = _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif")
    subprocess.run(
        command,
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )

    state = _load_masterchain_state(tmp_path / "zerostate.boc")
    punishment = _punishment_config(state)

    assert punishment == {
        "default_flat_fine": 62_500_000_000,
        "default_proportional_fine": 1 << 24,
        "severity_flat_mult": 640,
        "severity_proportional_mult": 1024,
        "unpunishable_interval": 1000,
        "long_interval": 49152,
        "long_flat_mult": 4096,
        "long_proportional_mult": 4096,
        "medium_interval": 16384,
        "medium_flat_mult": 1024,
        "medium_proportional_mult": 1024,
    }

    short, medium, long = 2000, 20000, 60000
    assert _punishment_tier(punishment, False, short) == (
        62_500_000_000,
        1 << 24,
    )
    assert _punishment_tier(punishment, False, medium) == (
        250 * NANOTOS_PER_TOS,
        1 << 26,
    )
    assert _punishment_tier(punishment, False, long) == (
        1000 * NANOTOS_PER_TOS,
        1 << 28,
    )
    assert _punishment_tier(punishment, True, short) == (
        156_250_000_000,
        1 << 26,
    )
    assert _punishment_tier(punishment, True, medium) == (
        625 * NANOTOS_PER_TOS,
        1 << 28,
    )
    assert _punishment_tier(punishment, True, long) == (
        2500 * NANOTOS_PER_TOS,
        1 << 30,
    )

    # Every threshold has to fit a uint16 and stay inside one validation round,
    # otherwise the tier it guards can never be reached.
    elected_for = _config(state, 15, ConfigParam15).validators_elected_for
    for field in ("unpunishable_interval", "medium_interval", "long_interval"):
        assert 0 < punishment[field] < 1 << 16
        assert punishment[field] < elected_for
    assert (
        punishment["unpunishable_interval"]
        < punishment["medium_interval"]
        < punishment["long_interval"]
    )

    # The worst tier is what a pooled-stake contract must reserve against.
    worst_flat, worst_part = _punishment_tier(punishment, True, long)
    required = worst_flat + (100_000 * NANOTOS_PER_TOS) * worst_part // (1 << 32)
    assert required == 27_500 * NANOTOS_PER_TOS


def _out_msg_queue_size_limits(state) -> tuple[int, int]:
    """Decode the outbound-queue limits at the end of ConfigParam 43 v3."""
    cs = _config_cells(state)[43].copy()
    assert cs.load_uint(8) == 0x03, "genesis must write SizeLimitsConfig v3"
    cs.load_bits(32 * 3 + 16 + 32 + 16)  # v1 fields
    cs.load_bits(32 * 5 + 8 + 32)  # v2 fields
    if cs.load_bit():
        cs.load_uint(32)  # max_transaction_library_loads
    cs.load_bits(32 * 2)  # max_total_msg_bits, max_total_msg_cells
    hard, soft = cs.load_uint(32), cs.load_uint(32)
    assert cs.remaining_bits == 0 and cs.remaining_refs == 0
    return hard, soft


def test_canonical_genesis_bounds_the_outbound_message_queue(tmp_path):
    """Check the serialized queue limits, not an aggregate capacity bound.

    Transactions on different accounts can share logical time, so lt_delta
    cannot establish how many non-deferrable messages fit in the queue gap.
    """
    _write_pq_manifest(tmp_path)
    subprocess.run(
        _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif"),
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )
    state = _load_masterchain_state(tmp_path / "zerostate.boc")
    hard, soft = _out_msg_queue_size_limits(state)
    assert (hard, soft) == (18000, 12000)
    assert hard > soft > 0


def test_canonical_genesis_script_accepts_only_four_validator_keys(tmp_path):
    keys = _write_pq_manifest(tmp_path)

    command = _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif")
    subprocess.run(
        command,
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )

    state = _load_masterchain_state(tmp_path / "zerostate.boc")
    assert state.gen_utime == EXPECTED_MAINNET_GENESIS_UTIME
    assert (
        require(state.total_balance).tomis
        == EXPECTED_VALIDATOR_GENESIS_SUPPLY_TOS * NANOTOS_PER_TOS
    )
    assert _positive_account_balances(state) == [
        500 * NANOTOS_PER_TOS,
        500 * NANOTOS_PER_TOS,
        EXPECTED_BOOTSTRAP_WALLET_TOS * NANOTOS_PER_TOS,
    ]
    assert (
        _config(state, 2, ConfigParam2).minter_addr == _config(state, 0, ConfigParam0).config_addr
    )
    assert _config(state, 4, ConfigParam4).dns_root_addr_hex == EXPECTED_DNS_ROOT_ID
    # the pin predates the current contracts; see EXPECTED_DNS_ROOT_ID
    assert DNS_VECTORS["root_address"].removeprefix("-1:") != EXPECTED_DNS_ROOT_ID
    assert 3 not in _config_cells(state)
    canonical_rewards = _config(state, 14, ConfigParam14)
    assert canonical_rewards.masterchain_block_fee == 39_496_630
    assert canonical_rewards.basechain_block_fee == 23_233_312
    assert _config(state, 16, ConfigParam16).min_validators == 4
    election = _config(state, 15, ConfigParam15)
    initial = _config_cells(state)[34].copy()
    initial.load_uint(8)
    since, until = initial.load_uint(32), initial.load_uint(32)
    assert until - since == 21_600
    assert 0 < election.elections_end_before < election.elections_start_before <= until - since
    assert _config(state, 17, ConfigParam17).max_stake_factor == 1 << 16
    canonical_catchain = _config(state, 28, ConfigParam28)
    assert (
        canonical_catchain.mc_catchain_lifetime,
        canonical_catchain.shard_catchain_lifetime,
        canonical_catchain.shard_validators_lifetime,
        canonical_catchain.shard_validators_num,
    ) == (250, 250, 1000, 21)
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "genesis_config34", REPO / "scripts/x02_config34_proof.py"
    )
    assert spec is not None and spec.loader is not None
    decoder: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(decoder)
    decode_validator_set = decoder.decode_validator_set

    assert _config(state, 8, ConfigParam8).version == 16
    validator_set = decode_validator_set(_config_cells(state)[34].copy().to_cell())
    assert validator_set["total"] == EXPECTED_VALIDATOR_COUNT
    for actual, (validator_id, adnl, public, key_id) in zip(validator_set["validators"], keys):
        assert actual["public_key_sha256"] == hashlib.sha256(public).hexdigest()
        assert actual["algorithm_id"] == 1
        # The pinned Config34 decoder names the validator id field controller_id_hex.
        assert actual["controller_id_hex"] == validator_id.hex()
        assert actual["adnl_id_hex"] == adnl.hex()
        assert actual["consensus_key_id_hex"] == key_id.hex()
        assert actual["weight"] == 17
    assert 47 not in _config_cells(state)
    assert 8 in require(_config(state, 9, ConfigParam9).mandatory_params)
    assert 8 in require(_config(state, 10, ConfigParam10).critical_params)
    assert 47 not in require(_config(state, 9, ConfigParam9).mandatory_params)
    assert 47 not in require(_config(state, 10, ConfigParam10).critical_params)

    (tmp_path / "validator-pq.pub").write_bytes(b"".join(c + a + p for c, a, p, _ in keys[:3]))
    failed = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )
    assert failed.returncode != 0
    assert "exactly four 1376-byte records" in failed.stderr + failed.stdout

    (tmp_path / "validator-pq.pub").write_bytes((keys[0][0] + keys[0][1] + keys[0][2]) * 4)
    failed = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )
    assert failed.returncode != 0
    assert "genesis PQ identities, public keys and ADNL IDs must be unique" in (
        failed.stderr + failed.stdout
    )


def _elector_tick_schedule(state, timestamp):
    """Execute the generated Elector's real tick transaction and read its election."""
    import base64
    import ctypes
    import sys

    from pytosiq_core import HashMap
    from pytosiq_core.tlb.account import ShardAccount
    from pytosiq_core.tlb.transaction import Transaction

    cells = _config_cells(state)
    config = require(
        HashMap(
            32,
            value_serializer=lambda value, builder: builder.store_ref(value.copy().to_cell()),
            map_=cells,
        ).serialize()
    )
    elector_id = cells[1].copy().load_bytes(32)
    accounts, _ = state.accounts
    elector = next(
        entry
        for entry in accounts.values()
        if entry.account is not None and entry.account.addr.hash_part == elector_id
    )
    suffix = "dylib" if sys.platform == "darwin" else "so"
    lib = ctypes.CDLL(str(BUILD_DIR / "emulator" / f"libemulator.{suffix}"))
    lib.transaction_emulator_create.argtypes = [ctypes.c_char_p, ctypes.c_int]
    lib.transaction_emulator_create.restype = ctypes.c_void_p
    lib.transaction_emulator_destroy.argtypes = [ctypes.c_void_p]
    lib.string_destroy.argtypes = [ctypes.c_void_p]
    lib.transaction_emulator_set_unixtime.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.transaction_emulator_set_unixtime.restype = ctypes.c_bool
    lib.transaction_emulator_set_lt.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.transaction_emulator_set_lt.restype = ctypes.c_bool
    tick = lib.transaction_emulator_emulate_tick_tock_transaction
    tick.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_bool]
    tick.restype = ctypes.c_void_p
    emulator = lib.transaction_emulator_create(base64.b64encode(config.to_boc()), 0)
    assert emulator, "native emulator must accept the generated genesis config"
    try:
        assert lib.transaction_emulator_set_unixtime(emulator, timestamp)
        assert lib.transaction_emulator_set_lt(emulator, 1_000_000)
        raw = tick(emulator, base64.b64encode(elector.serialize().to_boc()), False)
        assert raw
        try:
            result = json.loads(ctypes.string_at(raw))
        finally:
            lib.string_destroy(raw)
    finally:
        lib.transaction_emulator_destroy(emulator)
    assert result["success"], result
    transaction = Transaction.deserialize(
        Boc(base64.b64decode(result["transaction"])).deserialize()[0].begin_parse()
    )
    assert transaction.description.compute_ph.success
    assert not transaction.description.aborted
    after = ShardAccount.deserialize(
        Boc(base64.b64decode(result["shard_account"])).deserialize()[0].begin_parse()
    )
    data = require(require(require(after.account).storage.state.state_init).data).begin_parse()
    election = data.load_maybe_ref()
    if election is None:
        return None
    schedule = election.begin_parse()
    return schedule.load_uint(32), schedule.load_uint(32)


def test_canonical_first_election_finishes_within_bootstrap_term(tmp_path):
    _write_pq_manifest(tmp_path)
    subprocess.run(
        _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif"),
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )
    state = _load_masterchain_state(tmp_path / "zerostate.boc")
    params = _config(state, 15, ConfigParam15)
    current = _config_cells(state)[34].copy()
    current.load_uint(8)
    since, until = current.load_uint(32), current.load_uint(32)
    opening = max(since, until - params.elections_start_before)
    if opening > since:
        assert _elector_tick_schedule(state, opening - 1) is None
    for tick_delay in (0, 1, 59):
        elect_at, elect_close = require(_elector_tick_schedule(state, opening + tick_delay))
        assert elect_at == until, "first election must not extend the bootstrap term"
        assert elect_close == until - params.elections_end_before
        assert since < elect_close < elect_at


@pytest.mark.parametrize(
    ("original", "replacement", "reason"),
    [
        (
            "16384 constant elections_start_before",
            "32768 constant elections_start_before",
            "first election would extend the bootstrap validator term",
        ),
        (
            "21600 constant orig_vset_valid_for",
            "8192 constant orig_vset_valid_for",
            "first election would extend the bootstrap validator term",
        ),
        (
            "8192 constant elections_end_before",
            "16384 constant elections_end_before",
            "first election must have a positive bidding window",
        ),
        (
            "8192 constant elections_end_before",
            "0 constant elections_end_before",
            "first election must close before validator rotation",
        ),
    ],
)
def test_canonical_genesis_rejects_unsafe_first_election_schedule(
    tmp_path, original, replacement, reason
):
    _write_pq_manifest(tmp_path)
    source = (REPO / "crypto/smartcont/gen-zerostate.fif").read_text()
    assert source.count(original) == 1
    candidate = tmp_path / "invalid-schedule.fif"
    candidate.write_text(
        "0x"
        + bytes(range(32)).hex()
        + " constant quantum-network-tag\n"
        + source.replace(original, replacement).split("\n", 1)[1]
    )
    result = subprocess.run(
        _create_state_command(candidate),
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
        timeout=60,
    )
    assert result.returncode != 0
    assert reason in result.stderr + result.stdout
    assert not (tmp_path / "basestate0.boc").exists()
    assert not (tmp_path / "zerostate.boc").exists()


def test_canonical_genesis_rejects_a_different_timestamp(tmp_path):
    _write_pq_manifest(tmp_path)
    env = _mainnet_genesis_env()
    env["SOURCE_DATE_EPOCH"] = str(EXPECTED_MAINNET_GENESIS_UTIME + 1)
    failed = subprocess.run(
        _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif"),
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert failed.returncode != 0
    assert "SOURCE_DATE_EPOCH must be 1789434000" in (failed.stderr + failed.stdout)


def test_validator_rewards_are_the_only_native_tos_issuance_path(tmp_path):
    _write_pq_manifest(tmp_path)
    command = _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif")
    subprocess.run(
        command,
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )

    state = _load_masterchain_state(tmp_path / "zerostate.boc")
    rewards = _config(state, 14, ConfigParam14)
    assert rewards.masterchain_block_fee > 0
    assert rewards.basechain_block_fee > 0
    assert all(param not in _config_cells(state) for param in (90, 91, 92, 93))

    collator = (REPO / "validator/impl/collator.cpp").read_text()
    validator = (REPO / "validator/impl/validate-query.cpp").read_text()
    assert "value_flow_.created = block::CurrencyCollection{masterchain_create_fee_}" in collator
    assert "basechain_create_fee_ >> tos::shard_prefix_length(shard_)" in collator
    assert "if (s == 1 && curr_id)" in collator
    assert "if (s == 1 && curr_id)" in validator
    assert "value_flow_.minted != to_mint" in validator
    assert "native TOS may only be issued through validator block rewards" in validator


def test_canonical_genesis_makes_global_id_mandatory_and_critical(tmp_path):
    """GLOBALID (used by every wallet's anti-replay check) throws when ConfigParam 19
    is absent, so the canonical genesis must forbid installing a configuration
    without it and must require a critical vote to change it."""
    _write_pq_manifest(tmp_path)
    command = _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif")
    subprocess.run(
        command,
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )

    state = _load_masterchain_state(tmp_path / "zerostate.boc")
    assert 19 in _config_cells(state)
    assert 19 in require(_config(state, 9, ConfigParam9).mandatory_params)
    assert 19 in require(_config(state, 10, ConfigParam10).critical_params)


def _canonical_state(directory: Path) -> ShardStateUnsplit:
    """Generate the canonical genesis under the test namespace and load it."""
    _write_pq_manifest(directory)
    subprocess.run(
        _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif"),
        cwd=directory,
        check=True,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )
    return _load_masterchain_state(directory / "zerostate.boc")


def test_bootstrap_wallet_amount_matches_its_derivation():
    """Pin the inputs of the bootstrap wallet amount, not just the result.

    These are dated measurements from the 2026-10-28 bootstrap budget analysis
    of the epoch-5 bootstrap path, not values derived from chain configuration:
    each validator receives 20,000 TOS of overlapping-election principal plus a
    25 TOS fee allowance, the wallet keeps a 50 TOS margin, and the wallet's own
    eight funding transfers plus the final sweep were budgeted at 0.028622334
    TOS, rounded up to whole TOS. Changing any one of them without the others
    must fail here.
    """
    validators = 4
    principal_tos = 20_000
    fee_allowance_tos = 25
    margin_tos = 50
    wallet_fees_nanotos = 28_622_334
    wallet_fees_tos = -(-wallet_fees_nanotos // NANOTOS_PER_TOS)
    assert wallet_fees_tos == 1
    assert (
        validators * (principal_tos + fee_allowance_tos) + margin_tos + wallet_fees_tos
        == EXPECTED_BOOTSTRAP_WALLET_TOS
    )
    assert EXPECTED_VALIDATOR_GENESIS_SUPPLY_TOS == 81_151


def test_canonical_genesis_sets_burning_config(tmp_path):
    """ConfigParam 5 names the masterchain blackhole and burns no fees.

    It must be critical: an ordinary vote that moved the blackhole onto a
    spendable account would destroy that account's inbound value, and a
    non-zero fee burn would change validator income. It is deliberately not
    mandatory: removing it only restores the 0/1 default.
    """
    state = _canonical_state(tmp_path)
    burning = _config(state, 5, ConfigParam5)
    assert burning.blackhole_addr == b"\xff" * 32
    assert (burning.fee_burn_nom, burning.fee_burn_denom) == (0, 1)
    assert 5 in require(_config(state, 10, ConfigParam10).critical_params)
    assert 5 not in require(_config(state, 9, ConfigParam9).mandatory_params)


@pytest.mark.parametrize(
    ("arguments", "error"),
    [
        ("0 1", None),
        ("1 1", None),
        ("2 1", "fee burn numerator must not exceed the denominator"),
        ("0 0", "fee burn denominator must be at least 1"),
        ("-1 1", "fee burn numerator must not be negative"),
        ("0 4294967296", "fee burn denominator must fit 32 bits"),
    ],
)
def test_burning_config_word_refuses_invalid_ratios(tmp_path, arguments, error):
    script = tmp_path / "burning.fif"
    script.write_text(
        f'256 1<<1- 15 / 15 * {arguments} config.burning!\n."burning config written" cr\n'
    )
    result = subprocess.run(
        _create_state_command(script), cwd=tmp_path, capture_output=True, text=True
    )
    output = result.stdout + result.stderr
    if error is None:
        assert result.returncode == 0, output
        assert "burning config written" in output
    else:
        assert result.returncode != 0
        assert error in output
        assert "burning config written" not in output


def test_canonical_genesis_complaint_pricing(tmp_path):
    state = _canonical_state(tmp_path)
    pricing = _config(state, 13, ConfigParam13)
    assert (pricing.deposit, pricing.bit_price, pricing.cell_price) == (
        1 * NANOTOS_PER_TOS,
        1,
        500,
    )


def test_canonical_genesis_storage_prices(tmp_path):
    """Exactly one entry, effective since 0, with cell-only basechain rent."""
    state = _canonical_state(tmp_path)
    prices = _config(state, 18, ConfigParam18)
    assert list(prices) == [0]
    entry = prices[0]
    assert (
        entry.utime_since,
        entry.bit_price_ps,
        entry.cell_price_ps,
        entry.mc_bit_price_ps,
        entry.mc_cell_price_ps,
    ) == (0, 0, 135, 1000, 500_000)


def _emulate_internal_message(config_cells, destination: bytes, value: int):
    """Deliver a non-bounce internal message with no body to a nonexistent
    masterchain account through the native emulator, under a given config."""
    import base64
    import ctypes
    import sys

    from pytosiq_core import Address, Cell, HashMap
    from pytosiq_core.tlb.account import ShardAccount
    from pytosiq_core.tlb.block import CurrencyCollection
    from pytosiq_core.tlb.transaction import InternalMsgInfo, MessageAny, Transaction

    config = require(
        HashMap(
            32,
            value_serializer=lambda item, builder: builder.store_ref(item.copy().to_cell()),
            map_=config_cells,
        ).serialize()
    )
    message = MessageAny(
        info=InternalMsgInfo(
            ihr_disabled=True,
            bounce=False,
            bounced=False,
            src=Address((-1, b"\x11" * 32)),
            dest=Address((-1, destination)),
            value=CurrencyCollection(value),
            ihr_fee=0,
            fwd_fee=0,
            created_lt=1_000_000,
            created_at=EXPECTED_MAINNET_GENESIS_UTIME,
        ),
        init=None,
        body=Cell.empty(),
    ).serialize()
    absent = ShardAccount(None, b"\x00" * 32, 0).serialize()

    suffix = "dylib" if sys.platform == "darwin" else "so"
    lib = ctypes.CDLL(str(BUILD_DIR / "emulator" / f"libemulator.{suffix}"))
    lib.transaction_emulator_create.argtypes = [ctypes.c_char_p, ctypes.c_int]
    lib.transaction_emulator_create.restype = ctypes.c_void_p
    lib.transaction_emulator_destroy.argtypes = [ctypes.c_void_p]
    lib.string_destroy.argtypes = [ctypes.c_void_p]
    lib.transaction_emulator_set_unixtime.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.transaction_emulator_set_unixtime.restype = ctypes.c_bool
    lib.transaction_emulator_set_lt.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.transaction_emulator_set_lt.restype = ctypes.c_bool
    emulate = lib.transaction_emulator_emulate_transaction
    emulate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    emulate.restype = ctypes.c_void_p
    emulator = lib.transaction_emulator_create(base64.b64encode(config.to_boc()), 0)
    assert emulator, "native emulator must accept the generated genesis config"
    try:
        assert lib.transaction_emulator_set_unixtime(emulator, EXPECTED_MAINNET_GENESIS_UTIME + 60)
        assert lib.transaction_emulator_set_lt(emulator, 2_000_000)
        raw = emulate(
            emulator,
            base64.b64encode(absent.to_boc()),
            base64.b64encode(message.to_boc()),
        )
        assert raw
        try:
            result = json.loads(ctypes.string_at(raw))
        finally:
            lib.string_destroy(raw)
    finally:
        lib.transaction_emulator_destroy(emulator)
    assert result["success"], result
    transaction = Transaction.deserialize(
        Boc(base64.b64decode(result["transaction"])).deserialize()[0].begin_parse()
    )
    after = ShardAccount.deserialize(
        Boc(base64.b64decode(result["shard_account"])).deserialize()[0].begin_parse()
    )
    return transaction, after


def test_genesis_blackhole_destroys_inbound_value(tmp_path):
    """Value sent to the ConfigParam 5 blackhole is burned, not credited.

    This is what makes the bootstrap wallet's final mode 128+32 sweep a burn.
    The same message under the same configuration without ConfigParam 5 is
    credited to an ordinary new account, which shows the emulator is applying
    the parameter rather than refusing the message for some other reason.
    """
    state = _canonical_state(tmp_path)
    cells = dict(_config_cells(state))
    # The published sweep destination, not whatever the configuration names.
    blackhole = b"\xff" * 32
    value = 5 * NANOTOS_PER_TOS

    burned, account = _emulate_internal_message(cells, blackhole, value)
    # The account has no code, so the compute phase is skipped either way; what
    # differs is whether the credit phase credits the value.
    assert burned.description.credit_ph.credit.tomis == 0
    assert burned.total_fees.tomis == 0
    assert burned.end_status.type_ == "nonexist"
    assert account.account is None, "the blackhole account must stay nonexistent"

    cells.pop(5, None)
    credited, account = _emulate_internal_message(cells, blackhole, value)
    assert credited.description.credit_ph.credit.tomis == value
    assert require(account.account).storage.balance.tomis == value


def test_legacy_classical_key_helper_defaults_to_four_keys(tmp_path):
    command = [
        str(BUILD_DIR / "crypto/fift"),
        "-I",
        str(REPO / "crypto/fift/lib"),
        "-s",
        str(REPO / "scripts/gen-validator-keys.fif"),
    ]
    subprocess.run(command, cwd=tmp_path, check=True, capture_output=True, text=True)

    assert (tmp_path / "validator-keys.pub").stat().st_size == 128
    for index in range(1, EXPECTED_VALIDATOR_COUNT + 1):
        assert (tmp_path / f"val-key-{index}").stat().st_size == 32


@pytest.mark.parametrize("field", [0, 1, 2])
def test_canonical_pq_genesis_rejects_individual_identity_reuse(tmp_path, field):
    keys = _write_pq_manifest(tmp_path)
    records = [list(row[:3]) for row in keys]
    records[1][field] = records[0][field]
    (tmp_path / "validator-pq.pub").write_bytes(b"".join(b"".join(row) for row in records))
    failed = subprocess.run(
        _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif"),
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env=_mainnet_genesis_env(),
    )
    assert failed.returncode != 0
    assert (
        "genesis PQ identities, public keys and ADNL IDs must be unique"
        in failed.stderr + failed.stdout
    )


def test_canonical_pq_genesis_rejects_classical_manifest(tmp_path):
    classic = b"".join(Key().public_key.key for _ in range(4))
    (tmp_path / "validator-keys.pub").write_bytes(classic)
    command = _create_state_command(REPO / "crypto/smartcont/gen-zerostate.fif")
    missing = subprocess.run(
        command, cwd=tmp_path, capture_output=True, text=True, env=_mainnet_genesis_env()
    )
    assert missing.returncode != 0
    assert "validator-pq.pub" in missing.stderr + missing.stdout
    (tmp_path / "validator-pq.pub").write_bytes(classic)
    short = subprocess.run(
        command, cwd=tmp_path, capture_output=True, text=True, env=_mainnet_genesis_env()
    )
    assert short.returncode != 0
    assert "exactly four 1376-byte records" in short.stderr + short.stdout


@pytest.mark.parametrize("version", [0, 14, 15])
def test_pq_genesis_rejects_legacy_vm_version(tmp_path, version):
    pq = PqInitialValidator(bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 1312, bytes([4]) * 32)
    with pytest.raises(ValueError, match="PQ genesis requires global version 16"):
        create_zerostate(
            Install(BUILD_DIR, REPO),
            tmp_path,
            NetworkConfig(global_version=version, auth_network_tag=None),
            [],
            [pq],
        )


def test_public_pq_manifest_packer_roundtrip_and_rejections(tmp_path):
    keys = _write_pq_manifest(tmp_path)
    records = [
        dict(validator_id=v.hex(), adnl_id=a.hex(), public_key=p.hex()) for v, a, p, _ in keys
    ]
    source = tmp_path / "operators.json"
    source.write_text(json.dumps(records))
    dest = tmp_path / "packed.pub"
    import sys

    command = [
        sys.executable,
        str(REPO / "scripts/prepare-pq-genesis-manifest.py"),
        str(source),
        str(dest),
    ]
    subprocess.run(command, check=True, capture_output=True)
    assert dest.read_bytes() == (tmp_path / "validator-pq.pub").read_bytes()
    assert subprocess.run(command, capture_output=True).returncode != 0
    dest.unlink()
    records[1]["validator_id"] = records[0]["validator_id"]
    source.write_text(json.dumps(records))
    assert subprocess.run(command, capture_output=True).returncode != 0
    assert not dest.exists()


def test_canonical_genesis_auth_policy_profile_is_explicit(tmp_path):
    network_tag = bytes(range(32))
    baseline_wc = None
    baseline_mc = None
    for label, enabled, admission in (
        ("default16", True, False),
        ("admission16", True, True),
    ):
        directory = tmp_path / label
        directory.mkdir()
        _write_pq_manifest(directory)
        (directory / "main-wallet.pk").write_bytes(b"\x53" * 32)
        network_tag = bytes.fromhex("42" * 32) if admission else bytes(range(32))
        wrapper = directory / "profile.fif"
        wrapper.write_text(
            (f"0x{network_tag.hex()} constant quantum-network-tag\n" if enabled else "")
            + ("true constant quantum-admission-candidate\n" if admission else "")
            + f'"{REPO / "crypto/smartcont/gen-zerostate.fif"}" include\n'
        )
        subprocess.run(
            _create_state_command(wrapper),
            cwd=directory,
            check=True,
            capture_output=True,
            env=_mainnet_genesis_env(),
        )
        state = _load_masterchain_state(directory / "zerostate.boc")
        cfg = _config_cells(state)
        assert ConfigParam8.deserialize(cfg[8].copy()).version == 16
        mc_gas = ConfigParam20.deserialize(cfg[20].copy())
        wc_gas = ConfigParam21.deserialize(cfg[21].copy())
        assert mc_gas.other is not None and wc_gas.other is not None
        assert mc_gas.other.gas_credit == 10000
        assert wc_gas.other.gas_credit == 20000
        wc_fields = dict(vars(wc_gas.other))
        wc_fields.pop("gas_credit")
        wc_fields.update(flat_gas_limit=wc_gas.flat_gas_limit, flat_gas_price=wc_gas.flat_gas_price)
        mc_fields = dict(vars(mc_gas.other))
        mc_fields.update(flat_gas_limit=mc_gas.flat_gas_limit, flat_gas_price=mc_gas.flat_gas_price)
        if baseline_wc is None:
            baseline_wc, baseline_mc = wc_fields, mc_fields
        assert wc_fields == baseline_wc, "candidate changed another basechain gas field"
        assert mc_fields == baseline_mc, "candidate changed a masterchain gas field"
        assert (48 in cfg) == enabled
        assert (48 in require(ConfigParam9.deserialize(cfg[9].copy()).mandatory_params)) == enabled
        assert (48 in require(ConfigParam10.deserialize(cfg[10].copy()).critical_params)) == enabled
        if enabled:
            record = cfg[48].copy()
            assert record.load_uint(8) == 0xA1
            assert record.load_bytes(32) == network_tag
            assert record.load_uint(64) == record.load_uint(16) == 0
            assert record.load_dict(8) is None
            assert (
                record.load_bytes(32).hex()
                == "5e4380aedc95f8cb72de55f7506de0269b47c03ad1d1ed0e5184c332544262c0"
            )
            assert record.remaining_bits == record.remaining_refs == 0


def _generate_admission_candidate(directory, source):
    directory.mkdir()
    _write_pq_manifest(directory)
    (directory / "main-wallet.pk").write_bytes(b"\x53" * 32)
    template = directory / "candidate-template.fif"
    template.write_text(source)
    wrapper = directory / "candidate.fif"
    wrapper.write_text(
        "0x" + "42" * 32 + " constant quantum-network-tag\n"
        "true constant quantum-admission-candidate\n"
        f'"{template}" include\n'
    )
    result = subprocess.run(
        _create_state_command(wrapper),
        cwd=directory,
        capture_output=True,
        env=_mainnet_genesis_env(),
    )
    (directory / "generation.stdout.raw").write_bytes(result.stdout)
    (directory / "generation.stderr.raw").write_bytes(result.stderr)
    result.check_returncode()
    return require(_load_masterchain_state(directory / "zerostate.boc").custom).config.config


def _assert_admission_candidate(cfg):
    assert ConfigParam8.deserialize(cfg[8].copy()).version == 16, "candidate version"
    assert require(ConfigParam21.deserialize(cfg[21].copy()).other).gas_credit == 20000, (
        "candidate credit"
    )
    assert require(ConfigParam20.deserialize(cfg[20].copy()).other).gas_credit == 10000, (
        "masterchain credit"
    )


@pytest.mark.parametrize("boundary", ["version", "credit"])
def test_admission_candidate_parameter_mutation_is_detected(tmp_path, boundary):
    source = (REPO / "crypto/smartcont/gen-zerostate.fif").read_text()
    if boundary == "version":
        anchor, replacement = "16 capCreateStats", "17 capCreateStats"
    else:
        anchor, replacement = "2 *M 2 *M 20000 20 *M", "2 *M 2 *M 10000 20 *M"
    assert source.count(anchor) == 1
    mutated = _generate_admission_candidate(
        tmp_path / "mutated", source.replace(anchor, replacement)
    )
    with pytest.raises(AssertionError, match="candidate " + boundary):
        _assert_admission_candidate(mutated)
    _assert_admission_candidate(_generate_admission_candidate(tmp_path / "restored", source))


@pytest.mark.parametrize("admission", [False, True])
def test_genesis_requires_namespace_before_generating_keys(tmp_path, admission):
    wrapper = tmp_path / "missing-tag.fif"
    profile = "true constant quantum-admission-candidate\n" if admission else ""
    wrapper.write_text(profile + f'"{REPO / "crypto/smartcont/gen-zerostate.fif"}" include\n')
    result = subprocess.run(
        _create_state_command(wrapper),
        cwd=tmp_path,
        capture_output=True,
        env=_mainnet_genesis_env(),
    )
    assert result.returncode != 0
    assert b"Version 16 Genesis requires an explicit AUTH network tag" in result.stderr
    assert not (tmp_path / "main-wallet.pk").exists()
    (tmp_path / "guarded.stderr.raw").write_bytes(result.stderr)

    # Removing the early guard must make this boundary check fail, even if a
    # later configuration validation eventually rejects the missing policy.
    source = (REPO / "crypto/smartcont/gen-zerostate.fif").read_text()
    guard = 'def? quantum-network-tag not abort"Version 16 Genesis requires an explicit AUTH network tag"'
    assert source.count(guard) == 1
    mutated = tmp_path / "without-guard.fif"
    mutated.write_text(
        source[: source.index(guard)]
        + "// Controlled deletion of all early namespace guards.\n"
        + source[
            source.index(
                "// =====================================================================",
                source.index(guard),
            ) :
        ]
    )
    wrapper.write_text(profile + f'"{mutated}" include\n')
    result = subprocess.run(
        _create_state_command(wrapper),
        cwd=tmp_path,
        capture_output=True,
        env=_mainnet_genesis_env(),
    )
    (tmp_path / "unguarded.stderr.raw").write_bytes(result.stderr)
    with pytest.raises(AssertionError, match="early namespace guard"):
        assert b"Version 16 Genesis requires an explicit AUTH network tag" in result.stderr, (
            "early namespace guard"
        )
    assert (tmp_path / "main-wallet.pk").exists(), "unguarded candidate reached custody generation"


@pytest.mark.parametrize(
    "definition,admission,error",
    [
        ("-1", False, "AUTH network tag must fit uint256"),
        ("0x" + "43" * 32, True, "Quantum candidate requires the frozen 0x42 AUTH namespace"),
    ],
)
def test_canonical_bad_namespace_refused_before_custody(tmp_path, definition, admission, error):
    wrapper = tmp_path / "bad-namespace.fif"
    wrapper.write_text(
        f"{definition} constant quantum-network-tag\n"
        + ("true constant quantum-admission-candidate\n" if admission else "")
        + f'"{REPO / "crypto/smartcont/gen-zerostate.fif"}" include\n'
    )
    result = subprocess.run(
        _create_state_command(wrapper),
        cwd=tmp_path,
        capture_output=True,
        env=_mainnet_genesis_env(),
    )
    assert result.returncode != 0
    assert error.encode() in result.stderr
    assert not (tmp_path / "main-wallet.pk").exists()
    assert not (tmp_path / "zerostate.boc").exists()


def test_admission_candidate_localnet_matches_generated_canonical_gas_fields(tmp_path, monkeypatch):
    canonical = _generate_admission_candidate(
        tmp_path / "canonical", (REPO / "crypto/smartcont/gen-zerostate.fif").read_text()
    )
    config = NetworkConfig(
        global_version=16,
        auth_network_tag=bytes.fromhex("42" * 32),
        quantum_admission_candidate=True,
        deployment_fee_schedule=True,
        genesis_time=EXPECTED_MAINNET_GENESIS_UTIME,
        genesis_wallet_seed=b"\x53" * 32,
    )

    def generate_and_compare(local_dir):
        local_dir.mkdir()
        local = create_zerostate(Install(BUILD_DIR, REPO), local_dir, config, [Key()])
        cfg = require(_load_masterchain_state(local.masterchain.file).custom).config.config
        _assert_admission_candidate(cfg)
        for param in (20, 21):
            assert require(cfg)[param].to_cell().hash == require(canonical)[param].to_cell().hash, (
                f"ConfigParam {param} differs"
            )

    generate_and_compare(tmp_path / "local")
    original = zerostate_module.fee_schedule_for

    def wrong_credit(cfg):
        schedule = original(cfg)
        assert " 20000 " in schedule["gas_prices"]
        schedule["gas_prices"] = schedule["gas_prices"].replace(" 20000 ", " 10000 ")
        return schedule

    with monkeypatch.context() as context:
        context.setattr(zerostate_module, "fee_schedule_for", wrong_credit)
        with pytest.raises(AssertionError, match="candidate credit"):
            generate_and_compare(tmp_path / "mutated-credit")
    generate_and_compare(tmp_path / "restored")


@pytest.mark.parametrize(
    "change",
    [
        {"global_version": 17},
        {"global_version": 19},
        {"deployment_fee_schedule": False},
        {"auth_network_tag": None},
        {"auth_network_tag": bytes.fromhex("43" * 32)},
        {"quantum_admission_candidate": "yes"},
    ],
)
def test_admission_candidate_localnet_rejects_incompatible_profile(tmp_path, change):
    config = NetworkConfig(
        global_version=16,
        auth_network_tag=bytes.fromhex("42" * 32),
        quantum_admission_candidate=True,
        deployment_fee_schedule=True,
    )
    with pytest.raises(ValueError, match="Quantum admission candidate"):
        create_zerostate(Install(BUILD_DIR, REPO), tmp_path, replace(config, **change), [Key()])
    assert not (tmp_path / "main-wallet.pk").exists()


def test_admission_candidate_localnet_validation_deletion_is_detected(tmp_path, monkeypatch):
    config = NetworkConfig(
        global_version=17,
        auth_network_tag=bytes.fromhex("42" * 32),
        quantum_admission_candidate=True,
        deployment_fee_schedule=True,
        genesis_time=EXPECTED_MAINNET_GENESIS_UTIME,
        genesis_wallet_seed=b"\x53" * 32,
    )

    def require_rejection(directory):
        directory.mkdir()
        try:
            create_zerostate(Install(BUILD_DIR, REPO), directory, config, [Key()])
        except ValueError as error:
            assert "Quantum admission candidate" in str(error)
            assert not (directory / "main-wallet.pk").exists()
            return
        raise AssertionError("incompatible candidate reached genesis generation")

    require_rejection(tmp_path / "baseline")
    original = zerostate_module.fee_schedule_for
    with monkeypatch.context() as context:
        context.setattr(
            zerostate_module,
            "fee_schedule_for",
            lambda cfg: original(replace(cfg, quantum_admission_candidate=False)),
        )
        with pytest.raises(
            AssertionError, match="incompatible candidate reached genesis generation"
        ):
            require_rejection(tmp_path / "mutated")
    require_rejection(tmp_path / "restored")


def _pq_fixture_validators(count, directory=None):
    if directory is not None:
        return [
            PqInitialValidator(validator_id, key_id, public, adnl)
            for validator_id, adnl, public, key_id in _write_pq_manifest(directory, count)
        ]
    # Validation-only inputs must be rejected before key or state tools are invoked.
    return [
        PqInitialValidator(
            validator_id=index.to_bytes(32, "big"),
            key_id=(index + 100).to_bytes(32, "big"),
            public_key=bytes([index + 1]) * 1312,
            adnl_id=(index + 200).to_bytes(32, "big"),
        )
        for index in range(count)
    ]


def _decoded_pq_weights(state):
    cell = _config_cells(state)[34].copy()
    assert cell.load_uint(8) == 0x12
    cell.skip_bits(64)
    count = cell.load_uint(16)
    main = cell.load_uint(16)
    total_weight = cell.load_uint(64)

    def weight(value):
        assert value.load_uint(8) == 0xB3
        value.skip_bits(256 + 16 + 256)
        value.load_ref()
        return value.load_uint(64)

    weights = cell.load_dict(16, value_deserializer=weight)
    return count, main, total_weight, [weights[i] for i in range(count)]


@pytest.mark.parametrize("count", [7, 21])
def test_pq_genesis_preserves_explicit_unequal_weights(tmp_path, count):
    weights = tuple(range(1, count + 1))
    config = NetworkConfig(shard_validators=count, pq_validator_weights=weights)
    state = _load_masterchain_state(
        create_zerostate(
            Install(BUILD_DIR, REPO), tmp_path, config, [], _pq_fixture_validators(count, tmp_path)
        ).masterchain.file
    )
    assert _decoded_pq_weights(state) == (count, count, sum(weights), list(weights))


@pytest.mark.parametrize(
    "weights",
    [(0,), (True,), (-1,), (1 << 64,), (1, 2), (1 << 63, 1 << 63), (((1 << 64) - 1) // 3 + 1,)],
)
def test_pq_genesis_refuses_invalid_explicit_weights_before_fift(tmp_path, monkeypatch, weights):
    def unexpected(*args, **kwargs):
        raise AssertionError("invalid weights reached create-state")

    monkeypatch.setattr(subprocess, "run", unexpected)
    count = 2 if weights == (1 << 63, 1 << 63) else 1
    with pytest.raises(ValueError, match="PQ validator weights"):
        create_zerostate(
            Install(BUILD_DIR, REPO),
            tmp_path,
            NetworkConfig(pq_validator_weights=weights),
            [],
            _pq_fixture_validators(count),
        )


def test_pq_weights_require_a_pq_genesis(tmp_path):
    with pytest.raises(ValueError, match="PQ validator weights"):
        create_zerostate(
            Install(BUILD_DIR, REPO), tmp_path, NetworkConfig(pq_validator_weights=(1,)), [Key()]
        )


def test_default_pq_genesis_keeps_uniform_weight_seventeen(tmp_path):
    count = 7
    state = _load_masterchain_state(
        create_zerostate(
            Install(BUILD_DIR, REPO),
            tmp_path,
            NetworkConfig(shard_validators=count),
            [],
            _pq_fixture_validators(count, tmp_path),
        ).masterchain.file
    )
    assert _decoded_pq_weights(state) == (count, count, 17 * count, [17] * count)


def test_explicit_pq_weights_refuse_public_networks(tmp_path):
    with pytest.raises(ValueError, match="PQ validator weights"):
        create_zerostate(
            Install(BUILD_DIR, REPO),
            tmp_path,
            NetworkConfig(global_id=2, pq_validator_weights=(1,)),
            [],
            _pq_fixture_validators(1),
        )


def test_pq_genesis_accepts_protocol_weight_cap(tmp_path):
    cap = ((1 << 64) - 1) // 3
    state = _load_masterchain_state(
        create_zerostate(
            Install(BUILD_DIR, REPO),
            tmp_path,
            NetworkConfig(pq_validator_weights=(cap,)),
            [],
            _pq_fixture_validators(1, tmp_path),
        ).masterchain.file
    )
    assert _decoded_pq_weights(state) == (1, 1, cap, [cap])
