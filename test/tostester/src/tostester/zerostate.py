import os
from dataclasses import dataclass, field
from pathlib import Path

import nacl.signing
from contract import Provider, WalletV1
from pytosiq_core import Address, Builder, Cell
from pytosiq_core.boc.deserialize import Boc
from tosapi import tos_api

from .install import Install, run_fift
from .key import Key
from .pq_initial_validator import CONSENSUS_SUITE_BITS, CONSENSUS_SUITE_LENGTHS, MLDSA44
from .pq_launch_limits import (
    MAX_MASTERCHAIN_COMMITTEE,
    MAX_SHARD_COMMITTEE,
    MAX_TOTAL_VALIDATORS,
)

NANOTOS_PER_TOS = 1_000_000_000
# Bootstrap main wallet of the validator-economics profile, identical to
# main_wallet_genesis_balance in crypto/smartcont/gen-zerostate.fif.
VALIDATOR_ECONOMICS_FAUCET_TOS = 80_151
# Elector (500 TOS) plus configuration contract (500 TOS).
VALIDATOR_ECONOMICS_SYSTEM_TOS = 1_000


def _launch_validator_counts(validator_count: int, minimum: int) -> dict[str, int]:
    """Construct Param16 from the enforced cap, refusing before Fift sees it."""
    if validator_count > MAX_MASTERCHAIN_COMMITTEE:
        raise ValueError(
            f"genesis validator count {validator_count} exceeds the enforced launch cap "
            f"{MAX_MASTERCHAIN_COMMITTEE}"
        )
    if not 1 <= minimum <= MAX_MASTERCHAIN_COMMITTEE:
        raise ValueError(
            f"minimum validator count {minimum} is outside the enforced launch range "
            f"1..{MAX_MASTERCHAIN_COMMITTEE}"
        )
    return {
        "max_validators": MAX_TOTAL_VALIDATORS,
        "max_main_validators": MAX_MASTERCHAIN_COMMITTEE,
        "min_validators": minimum,
    }


def _shard_json_repr(shard: int):
    if shard >= (1 << 63):
        return shard - (1 << 64)
    return shard


@dataclass
class SimplexConsensusConfig:
    target_block_rate_ms: int = 400
    slots_per_leader_window: int = 4
    first_block_timeout_ms: int = 1000
    max_leader_window_desync: int = 250
    protocol_version: int = 2
    use_quic: bool = True


def _auth_namespace_from_environment() -> bytes | None:
    value = os.environ.get("TOS_AUTH_NETWORK_TAG")
    if value is None:
        return None
    if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ValueError("AUTH network tag must be exactly 64 hexadecimal digits")
    return bytes.fromhex(value)


@dataclass
class NetworkConfig:
    # Explicit immutable inputs for reproducible Genesis generation. Both must
    # be supplied together; ordinary local testnets preserve their old defaults.
    genesis_time: int | None = None
    genesis_wallet_seed: bytes | None = field(default=None, repr=False)
    # TEST-HARNESS chain discriminator.  Three preserves the historical local
    # genesis byte-for-byte; isolated same-key multi-genesis experiments must
    # choose another int32 so stake and vote signatures cannot cross replay.
    global_id: int = 3
    monitor_min_split: int = 0
    split: int = 0
    # Basechain ConfigParam 12 beyond the forced depth. The defaults keep the historical
    # local genesis byte-for-byte: max_split None means max_split = split (no organic
    # split), timings (delay, interval, min interval, max delay) of 20/20/10/1000 s and
    # persistent_state_split_depth 0. The canonical genesis (crypto/smartcont/
    # gen-zerostate.fif) uses max_split 2, 100/100/30/1000 s and depth 4.
    max_split: int | None = None
    split_merge_timings: tuple[int, int, int, int] = (20, 20, 10, 1000)
    persistent_state_split_depth: int = 0
    global_version: int = 16
    # Optional ConfigParam 49 for disposable version-17 consensus rehearsals.
    pq_consensus_suites: int | None = None
    # Mandatory public namespace for every version-16 Genesis. No implicit tag;
    # the test harness also accepts an explicitly supplied environment value.
    auth_network_tag: bytes | None = field(default_factory=_auth_namespace_from_environment)
    # Explicit version-16 admission candidate; requires the deployment fee table.
    quantum_admission_candidate: bool = False
    # Test-only funded basechain genesis; allocation is deducted from the faucet.
    basechain_fixture: bytes | None = field(default=None, repr=False)
    shard_validators: int = 1  # DEV-SPECIFIC: single-validator bootstrap rehearsal
    # Explicit isolated PQ quorum fixtures; None preserves the existing weight 17.
    pq_validator_weights: tuple[int, ...] | None = None
    block_limit_mul: int = 1
    # Opt-in: ConfigParams 22/23 exactly as the canonical genesis sets them
    # (crypto/smartcont/gen-zerostate.fif), instead of the development profile
    # below. Performance measurements use it; it cannot combine with block_limit_mul.
    production_block_limits: bool = False
    # With production_block_limits: replace only the basechain (ConfigParam 23) byte limits,
    # as (underload, soft, hard) bytes. Gas, lt and the masterchain stay canonical.
    production_basechain_bytes: tuple[int, int, int] | None = None
    mc_valgroup_lifetime: int = 100000  # DEV: long lifetime for local testnet stability
    mc_consensus: SimplexConsensusConfig | None = field(
        default_factory=SimplexConsensusConfig
    )  # Simplex enabled
    shard_valgroup_lifetime: int = 100000  # DEV: long lifetime for local testnet stability
    shard_consensus: SimplexConsensusConfig | None = field(
        default_factory=SimplexConsensusConfig
    )  # Simplex enabled
    shard_validators_lifetime: int = 100000  # DEV: long lifetime for local testnet
    # TEST-ONLY: normally a one-validator local chain uses a one-hour
    # bootstrap validator set. Long-running ordinary tests and accelerated
    # Stage A fixtures may opt in to a different first-set lifetime; this
    # does not change ConfigParam 15 or subsequent election durations.
    # None preserves the historical genesis bytes.
    bootstrap_validator_set_valid_for: int | None = None
    # TEST-ONLY: preload the same PQ identities as ConfigParam 36 with a later
    # activation time. The configuration contract rotates them on chain, creating
    # a real key block for persistent-state bootstrap fixtures. Requires a fixed
    # local Genesis; ordinary networks leave the next set absent.
    bootstrap_next_validator_set_since: int | None = None
    # TEST-ONLY by default: a cheap gas and forwarding schedule, so that a
    # test's wallets never run out of play money. Two kinds of harness must
    # not use it and must ask for the deployment schedule instead -- the one
    # `crypto/smartcont/gen-zerostate.fif` writes:
    #
    #   * anything that measures what a transaction costs. The test schedule
    #     prices gas at a round 10 nanotos and the deployment at 6.666, so a
    #     fee measured here is a fee on a chain nobody runs -- and note which
    #     way round that is: since the basechain price was cut tenfold on
    #     2026-09-21 the test schedule is the *dearer* of the two per gas, so
    #     a cost measured here is an overstatement rather than the flattering
    #     understatement it used to be. Either way it is the wrong number;
    #   * anything running a contract whose own gas ceiling is above the cheap
    #     schedule's 1,000,000 per-transaction limit. SETGASLIMIT cannot raise
    #     a transaction above the network's limit, so such a contract is not
    #     slow here, it is refused.
    deployment_fee_schedule: bool = False
    # Test-only CP21 credit override for the version-17 Quantum CLI release check.
    quantum_v17_cli_credit: bool = False
    # Test-only CP21 credit override at the CLI's minimum version-17 RESCUE credit.
    quantum_v17_rescue_credit: bool = False
    validator_economics_profile: bool = False
    validator_election_stage_a_profile: bool = False
    # Test-only PQ bootstrap size for Stage A. The economics profile defaults to four seats.
    validator_election_stage_a_pq_genesis_count: int | None = None
    # TEST-ONLY: the unaccelerated Stage B rehearsal. It keeps every production
    # timing and economics value and only allows the explicit faucet override,
    # because its wallets need more than the production bootstrap balance.
    validator_election_stage_b_profile: bool = False
    # TEST-ONLY: extend the elected-set period for a lifecycle that must
    # recover an old stake before it can submit another order. None preserves
    # the Stage A 300/180/60/180 election schedule.
    validator_election_stage_a_elected_for: int | None = None
    # TEST-ONLY: F01 can open the accelerated election earlier so four serial
    # pool orders and a restarted fourth validator fit before Elector close.
    # None preserves the ordinary Stage A 300/180/60/180 ConfigParam 15.
    validator_election_stage_a_start_before: int | None = None
    # TEST-ONLY: closes the accelerated election earlier, so that the next set is
    # known long before it takes office. None preserves the ordinary 60 seconds.
    validator_election_stage_a_end_before: int | None = None
    # TEST-ONLY: an accelerated validator-election application experiment may
    # need a larger local faucet than the canonical 100,000-TOS validator
    # bootstrap.  None preserves the canonical/default zerostate exactly.
    validator_election_experiment_faucet_balance_nanotos: int | None = None
    # ConfigParam 4: masterchain account id of the .tos DNS root resolver.
    # None (default) leaves the parameter unset so resolvers fail closed; a
    # profile may pin the counterfactual address of a root deployed at runtime.
    dns_root_addr: int | None = None
    # ConfigParam 11 (ConfigVotingSetup): the default carries mainnet-like
    # values (min_store_sec = 1e6 s, min_wins = 2), under which a proposal
    # can never be accepted on a single-validator localnet whose validator
    # set never rotates. A profile opts into a single-round-friendly
    # override (60 s minimum storage, one win) to rehearse governance
    # activation of ordinary parameters.
    enable_config_voting: bool = False
    # In how many rounds a proposal has to win under that profile. A round lasts as long as one
    # validator set, so more than one needs a set that changes.
    config_voting_min_wins: int = 1


@dataclass
class WorkchainState:
    file: Path
    file_hash: bytes
    root_hash: bytes


@dataclass
class Zerostate:
    masterchain: WorkchainState
    shardchain: WorkchainState
    main_wallet_key: nacl.signing.SigningKey
    main_wallet_address: Address

    def as_block(self):
        return tos_api.TosNode_blockIdExt(
            workchain=-1,
            shard=_shard_json_repr(0x8000_0000_0000_0000),
            seqno=0,
            root_hash=self.masterchain.root_hash,
            file_hash=self.masterchain.file_hash,
        )

    def as_validator_config(self):
        return tos_api.Validator_config_global(zero_state=self.as_block())

    def main_wallet(self, provider: Provider) -> WalletV1:
        return WalletV1(provider, self.main_wallet_address, self.main_wallet_key)


@dataclass(frozen=True)
class PqInitialValidator:
    validator_id: bytes
    key_id: bytes
    public_key: bytes
    adnl_id: bytes
    algorithm_id: int = MLDSA44


def _pq_byte_chain(data: bytes) -> Cell:
    parts = [data[offset : offset + 127] for offset in range(0, len(data), 127)]
    tail = Builder().store_bytes(parts[-1]).end_cell()
    for part in reversed(parts[:-1]):
        tail = Builder().store_bytes(part).store_ref(tail).end_cell()
    return tail


def _pq_validator_descriptor(validator: PqInitialValidator, weight: int) -> Cell:
    if not all(
        len(value) == 32 for value in (validator.validator_id, validator.key_id, validator.adnl_id)
    ):
        raise ValueError("post-quantum validator identities must be 32 bytes")
    lengths = CONSENSUS_SUITE_LENGTHS.get(validator.algorithm_id)
    if lengths is None or len(validator.public_key) != lengths[0]:
        raise ValueError("invalid Genesis consensus public key length for its suite")
    packed_key = (
        Builder()
        .store_uint(len(validator.public_key), 32)
        .store_ref(_pq_byte_chain(validator.public_key))
        .end_cell()
    )
    return (
        Builder()
        .store_uint(0xB3, 8)
        .store_bytes(validator.validator_id)
        .store_uint(validator.algorithm_id, 16)
        .store_bytes(validator.key_id)
        .store_ref(packed_key)
        .store_uint(weight, 64)
        .store_bytes(validator.adnl_id)
        .end_cell()
    )


_TEMPLATE = """
"TosUtil.fif" include
"Asm.fif" include
"Lists.fif" include
"FiftExt.fif" include

256 1<<1- 15 / constant AllOnes

wc_master setworkchain
{global_id} setglobalid   // TOS dev global_id

// Initial state of Workchain 0 (Basic workchain)

{basechain_state}

{{ <b x{{a7}} s, 5 roll 32 u, 4 roll 8 u, 3 roll 8 u, rot 8 u, x{{e000}} s,
  3 roll 256 u, rot 256 u, 0 32 u, x{{1}} s, -1 32 i, 0 64 u, x{{0}} s, {split_merge_delay} 32 u, {split_merge_interval} 32 u, {min_split_merge_interval} 32 u, {max_split_merge_delay} 32 u, {persistent_state_split_depth} 8 u, b>
  dup isWorkchainDescr? not abort"invalid WorkchainDescr created"
  <s swap workchain-dict @ 32 idict!+ 0= abort"cannot add workchain"
  workchain-dict !
}} : add-std-workchain-v2

dup dup 31 boc+>B dup "basestate0.boc" B>file
Bhashu dup =: basestate0_fhash 256 u>B "basestate0.fhash" B>file
hashu dup =: basestate0_rhash 256 u>B "basestate0.rhash" B>file
basestate0_rhash basestate0_fhash {genesis_now} {monitor_min_split} {split} {max_split} 0 add-std-workchain-v2

config.workchains!

// Genesis balances reserved for system contracts, carved out of the fixed
// 5 B TOS total supply. Defined once here and reused at both the
// main-wallet subtraction below and each contract's own register_smc call,
// so the total is correct by construction instead of relying on
// independently-maintained literals staying in sync.
{smc3_genesis_balance} constant smc3_genesis_balance
{elector_genesis_balance} constant elector_genesis_balance
{config_genesis_balance} constant config_genesis_balance

// SmartContract #1 (Simple wallet)

<{{ SETCP0 DUP IFNOTRET // return if recv_internal
   DUP 85143 INT EQUAL IFJMP:<{{ // "seqno" get-method
     DROP c4 PUSHCTR CTOS 32 PLDU  // cnt
   }}>
   INC 32 THROWIF  // fail unless recv_external
   512 INT LDSLICEX DUP 32 PLDU   // sign cs cnt
   c4 PUSHCTR CTOS 32 LDU 256 LDU ENDS  // sign cs cnt cnt' pubk
   s1 s2 XCPU            // sign cs cnt pubk cnt' cnt
   EQUAL 33 THROWIFNOT   // ( seqno mismatch? )
   s2 PUSH HASHSU        // sign cs cnt pubk hash
   s0 s4 s4 XC2PU        // pubk cs cnt hash sign pubk
   CHKSIGNU              // pubk cs cnt ?
   34 THROWIFNOT         // signature mismatch
   ACCEPT
   SWAP 32 LDU NIP 8 LDU LDREF ENDS      // pubk cnt mode msg
   SWAP SENDRAWMSG       // pubk cnt ; ( message sent )
   INC NEWC 32 STU 256 STU ENDC c4 POPCTR
}}>c
// code
<b 0 32 u,
   "main-wallet.pk" load-generate-keypair drop
   B,
b> // data
Libs{{
  x{{ABACABADABACABA}} s>c public_lib
  x{{1234}} x{{5678}} |_ s>c private_lib
}}Libs  // libraries
{main_wallet_genesis_balance}
// balance selected by NetworkConfig (development faucet or validator bootstrap)
0 // split_depth
0 // ticktock
AllOnes 0 * // address
6 // mode: create+setaddr
register_smc
dup make_special dup constant smc1_addr
Masterchain over
2dup ."wallet address = " .addr cr 2dup 6 .Addr cr
"main-wallet.addr" save-address-verbose

// SmartContract #3
PROGRAM{{
  recv_internal x{{}} PROC
  run_ticktock PROC:<{{
    c4 PUSHCTR CTOS 32 LDU 256 LDU ENDS
    NEWC ROT INC 32 STUR OVER 256 STUR ENDC
    c4 POPCTR
    // first 32 bits of persistent data have been increased
    // remaining 256 bits with an address have been fetched
    // create new empty message with 0.1 Tomis to that address
    NEWC b{{00100010011111111}} STSLICECONST TUCK 256 STU
    100000000 INT STTOMIS  // store 0.1 Tomis
    1 4 + 4 + 64 + 32 + 1+ 1+ INT STZEROES ENDC
    // send raw message from Cell
    ZERO SENDRAWMSG
    -17 INT 256 STIR 130000000 INT STTOMIS
    107 INT STZEROES ENDC
    ZERO // another message with 0.13 Tomis to account -17
    NEWC b{{11000100100000}} "test" $>s |+ STSLICECONST
    123456789 INT STTOMIS
    107 INT STZEROES "Hello, world!" $>s STSLICECONST ENDC
    ZERO SENDRAWMSG SENDRAWMSG // external message to address "test"
  }}>
}}END>c
// code
<b x{{11EF55AA}} s, smc1_addr 256 u, b> // data
// empty_cell // libraries
Libs{{
  x{{ABACABADABACABA}} s>c public_lib
  x{{1234}} x{{5678}} |_ s>c public_lib
}}Libs  // libraries
smc3_genesis_balance // balance
0 // split_depth
3 // ticktock: tick
2 // mode: create
register_smc
dup make_special dup constant smc3_addr
."address = " 64x. cr


/*
 *
 * SmartContract #4 (elector)
 *
 */
"auto/elector-code.fif" include   // code in separate source file
<b 0 1 1+ 1+ 4 + 32 + u, 0 256 u, b>  // data: dict dict dict tomis uint32 uint256
empty_cell  // libraries
elector_genesis_balance  // balance
0 // split_depth
2 // ticktock: tick
AllOnes 3 * // address: -1:333...333
6 // mode: create + setaddr
register_smc
dup make_special dup constant smc4_addr dup constant elector_addr
Masterchain swap
."elector smart contract address = " 2dup .addr cr 2dup 7 .Addr cr
"elector" +".addr" save-address-verbose

/*
 *
 * Configuration Parameters
 *
 */
// version capabilities (Native Registry SHA256C requires version 14)
{global_version} capCreateStats capBounceMsgBody or capReportVersion or capShortDequeue or capStoreOutMsgQueueSize or capMsgMetadata or capDeferMessages or config.version!
// ConfigParam 19: global_id (must match setglobalid above)
<b globalid@ 32 i, b> 19 config!
// max-validators max-main-validators min-validators
{max_validators} {max_main_validators} {min_validators} config.validator_num!
// min-stake max-stake min-total-stake max-factor
{min_stake} {max_stake} {min_total_stake} {max_stake_factor} config.validator_stake_limits!
// elected-for elect-start-before elect-end-before stakes-frozen-for
{election_params} config.election_params!
// misbehaviour punishment schedule (ConfigParam 40), matching the canonical
// genesis in crypto/smartcont/gen-zerostate.fif. Contracts that hold pooled
// stake read this parameter to size the own funds a validator must reserve,
// so a local network without it exercises a fallback rather than the real
// guard. Interval tiers scale with the profile's validation round.
{punishment_params} config.punishment_params!
// config-addr = -1:5555...5555
AllOnes 5 * constant config_addr
config_addr config.config_smc!
// elector-addr
elector_addr config.elector_smc!

// 1 sg* 100 sg* 1000 sg* 1000000 sg* config.storage_prices!  // old values (too high)
// Same single since-0 entry as crypto/smartcont/gen-zerostate.fif: cell-only
// basechain rent, masterchain rent unchanged.
0 135 1000 500000 config.storage_prices!
config.special!

// gas_price gas_limit special_gas_limit gas_credit block_gas_limit freeze_due_limit delete_due_limit flat_gas_limit flat_gas_price
{gas_prices}
{mc_gas_prices}
// lump_price bit_price cell_price ihr_factor first_frac next_frac
{fwd_prices}
{mc_fwd_prices}
// mc-cc-lifetime sh-cc-lifetime sh-val-lifetime sh-val-num mc-shuffle
{mc_valgroup_lifetime} {shard_valgroup_lifetime} {shard_validators_lifetime} {shard_validators_per_group} true config.catchain_params!

// round-candidates next-cand-delay-ms consensus-timeout-ms fast-attempts attempt-duration cc-max-deps max-block-size max-collated-size new-cc-ids
// proto-version catchain-max-blocks-coeff
<b x{{d9}} s, 1 8 u, 3 8 u, 2000 32 u, 16000 32 u, 3 32 u, 8 32 u, 4 32 u, 4 *Mi 32 u, 4 *Mi 32 u, 5 16 u, 0 32 u, b>
29 config!
// 3 2000 16000 3 8 4 960 *Mi 960 *Mi true config.consensus_params!

{{ <b x{{5e}} s, 3 roll param_limits, rot param_limits, swap param_limits,
  x{{d3}} s, 200000 32 u, 30 32 u, b>
}} : make-block-limits-v2

{block_limits}

{masterchain_block_reward} {basechain_block_reward} config.block_create_fees!
// smc1_addr config.collector_smc!
{minter_address} config.minter_smc!

// ConfigParam 4 (dns_root_addr): empty unless the profile pins a DNS root.
// The pinned address may be the counterfactual address of a root deployed at
// runtime; clients fail closed while the account does not exist.
{dns_config_param}

// ConfigParam 5, as in gen-zerostate.fif: no fee burning (0/1) and the
// masterchain blackhole -1:ffff...ffff, whose inbound value is destroyed.
AllOnes 15 * constant blackhole_addr
blackhole_addr 0 1 config.burning!


// No genesis extra-currency minting. PoW/test givers are not registered in
// either profile; the validator-economics profile also has no native premine.

// ConfigParam 19 (global_id) is mandatory and critical, as in gen-zerostate.fif:
// every wallet contract fails closed without it.
( 0 1 {version_voting_membership}9 10 12 14 15 16 17 18 19 20 21 22 23 24 25 28 34 {auth_policy_membership} ) config.mandatory_params!
// ConfigParam 84 (recognized settlement assets) is critical and absent at
// genesis, as in gen-zerostate.fif.
( -999 -1000 -1001 0 1 3 4 5 {version_voting_membership}9 10 12 14 15 16 17 19 32 34 36 {auth_policy_membership} 84 ) config.critical_params!
{auth_policy_param}{pq_consensus_policy_param}

// [ min_tot_rounds max_tot_rounds min_wins max_losses min_store_sec max_store_sec bit_pps cell_pps ]
// first for ordinary proposals, then for critical proposals
_( 2 3 2 2 1000000 10000000 1 500 )
_( 4 7 4 2 5000000 20000000 2 1000 )
config.param_proposals_setup!

// Governance-rehearsal override of ConfigParam 11 (must come AFTER the
// default setup above): min_store_sec drops to 60s and min_wins to 1 so a
// single-validator localnet can carry an ordinary proposal to acceptance
// in one voting round. Empty unless the profile opts in.
{voting_config_param}

// deposit bit_pps cell_pps (as in gen-zerostate.fif)
TM$1 1 500 config.complaint_prices!

{validators}
{genesis_now} dup {original_vset_valid_for} + {mc_validators} config.validators!
{next_validator_set}

{new_consensus_config}
config.new_consensus_params_all!

{{
  =: data
  <b @' data B, b> <s
    // b{{00000}} // old
    b{{00000000}} // new
}} : collator-entry
{{ -rot dup sbits rot swap [[ <{{ DICTSET }}>s ]] 0 runvmx abort"dict-insert failed" }} : dict-insert

/*
 *
 * SmartContract #5 (Configuration smart contract)
 *
 */
"auto/config-code.fif" include   // code in separate source file
<b configdict ref,  // initial configuration
   dictnew dict,   // vote dict
b> // data
empty_cell  // libraries
config_genesis_balance  // balance
0 1 config_addr 6 register_smc  // tock
dup set_config_smc
Masterchain swap
."config smart contract address = " 2dup .addr cr 2dup 7 .Addr cr
"config-master" +".addr" save-address-verbose
// Other data

/*
 *
 *  Create state
 *
 */

{expected_genesis_supply}
allocated-balance <> abort"unexpected native balance in generated zerostate"
create_state
dup 31 boc+>B dup "zerostate.boc" B>file
Bhashu dup =: zerostate_fhash 256 u>B "zerostate.fhash" B>file
hashu dup =: zerostate_rhash 256 u>B "zerostate.rhash" B>file
"""


def _punishment_params(election_params: str) -> str:
    """ConfigParam 40 arguments scaled to a profile's validation round.

    The base pair is the mildest tier and the multipliers, in 1/256 units,
    scale it up: severity by x2.5 flat and x4 proportional, medium by x4, long
    by x16, so the worst tier lands on TM$2500 plus a quarter of the stake.
    Those values are fixed; the interval thresholds are not, because a
    threshold at or above the round length guards a tier nothing can reach.
    Local profiles run rounds measured in minutes, so the tiers move with them.
    """
    elected_for = int(election_params.split()[0])
    unpunishable = max(1, min(elected_for // 64, 1000))
    medium = max(unpunishable + 1, elected_for // 4)
    long = max(medium + 1, (elected_for * 3) // 4)
    if long >= 1 << 16:
        raise ValueError(
            f"punishment interval {long} does not fit the uint16 field; "
            "the profile's validation round is too long to scale from"
        )
    return f"TM$62.5 16777216 640 1024 {unpunishable} {long} 4096 4096 {medium} 1024 1024"


def fee_schedule_for(config: "NetworkConfig") -> dict[str, str]:
    """The four ConfigParam 20/21/24/25 lines the zerostate is rendered with.

    The deployment's schedule is `crypto/smartcont/gen-zerostate.fif`'s, copied
    rather than imported because that file is Fift meant for `create-state` and
    this one is a template. The pair is compared by
    `tests/tostester/test_zerostate_fee_schedule.py`, so a change to one that
    is not made to the other fails rather than quietly producing a localnet
    whose fees are nobody's.
    """
    if type(config.quantum_admission_candidate) is not bool:
        raise ValueError("Quantum admission candidate flag must be boolean")
    if config.quantum_admission_candidate and (
        config.global_version != 16
        or not config.deployment_fee_schedule
        or not isinstance(config.auth_network_tag, bytes)
        or len(config.auth_network_tag) != 32
        or config.auth_network_tag != bytes.fromhex("42" * 32)
    ):
        raise ValueError(
            "Quantum admission candidate requires version 16, deployment fees and the frozen 0x42 AUTH network tag"
        )
    if (config.quantum_v17_cli_credit or config.quantum_v17_rescue_credit) and (
        config.global_version != 17 or not config.deployment_fee_schedule
    ):
        raise ValueError("Quantum CLI credit fixture requires version 17 and deployment fees")
    if config.quantum_v17_cli_credit and config.quantum_v17_rescue_credit:
        raise ValueError("Quantum CLI credit fixtures are mutually exclusive")
    if config.deployment_fee_schedule:
        if config.quantum_v17_cli_credit:
            credit = 32000
        elif config.quantum_v17_rescue_credit:
            credit = 25500
        else:
            credit = 20000
        return {
            "gas_prices": f"436907 2 *M 2 *M {credit} 20 *M TM$0.1 TM$1.0 100 667 config.gas_prices!",
            "mc_gas_prices": "32768000 1 *M 70 *M 10000 2500000 TM$0.1 TM$1.0 100 50000"
            " config.mc_gas_prices!",
            "fwd_prices": "66667 4369067 436906667 3/2 sg*/ 1/3 sg*/ 1/3 sg*/ config.fwd_prices!",
            "mc_fwd_prices": "500000 32768000 3276800000 3/2 sg*/ 1/3 sg*/ 1/3 sg*/"
            " config.mc_fwd_prices!",
        }
    return {
        "gas_prices": "// DEV-SPECIFIC: cheaper gas for tests (deployment: 436907/32768000)\n"
        "10 sg* 1 *M dup   20000 1000 *M TM$0.1 TM$1.0 100 1000 config.gas_prices!",
        "mc_gas_prices": "10 sg* 1 *M 20 *M 10000 1000 *M TM$0.1 TM$1.0 100 1000 config.mc_gas_prices!",
        "fwd_prices": "// DEV-SPECIFIC: cheaper forwarding for tests (deployment: 66667/500000)\n"
        "100 10 sg* 10 sg* 3/2 sg*/ 1/3 sg*/ 1/3 sg*/ config.fwd_prices!",
        "mc_fwd_prices": "100 10 sg* 10 sg* 3/2 sg*/ 1/3 sg*/ 1/3 sg*/ config.mc_fwd_prices!",
    }


def basechain_fixture_balance(encoded: bytes, global_id: int) -> int:
    """Check the fixture envelope and aggregate allocation; native genesis checks its dictionary."""
    if not isinstance(encoded, bytes) or not 1 <= len(encoded) <= 64 * 1024 * 1024:
        raise ValueError("basechain fixture size")
    roots = Boc(encoded).deserialize()
    if len(roots) != 1:
        raise ValueError("basechain fixture root count")
    root = roots[0]
    if root.is_exotic or root.level_mask.mask != 0:
        raise ValueError("basechain fixture must be ordinary level zero")
    s = root.begin_parse()
    if (
        s.load_uint(32) != 0x9023AFE2
        or s.load_int(32) != global_id
        or s.load_uint(8) != 0
        or s.load_int(32) != 0
    ):
        raise ValueError("basechain fixture identity")
    s.skip_bits(64)
    if s.load_uint(32) != 0 or s.load_uint(32) != 0:
        raise ValueError("basechain fixture must be genesis")
    s.skip_bits(32 + 64 + 32)
    if s.load_bit() or s.load_bit() or s.remaining_bits or s.remaining_refs != 3:
        raise ValueError("basechain fixture state shape")
    accounts = root.refs[1].begin_parse()
    if accounts.load_bit() != 1 or accounts.load_uint(5) != 0:
        raise ValueError("basechain fixture account aggregate")
    allocated = accounts.load_coins()
    if (
        allocated <= 0
        or accounts.load_bit()
        or accounts.remaining_bits
        or accounts.remaining_refs != 1
    ):
        raise ValueError("basechain fixture balance shape")
    totals = root.refs[2].begin_parse()
    totals.skip_bits(128)
    if totals.load_coins() != allocated or totals.load_bit() or totals.load_coins() != 0:
        raise ValueError("basechain fixture balance mismatch")
    if (
        totals.load_bit()
        or totals.load_bit()
        or totals.load_bit()
        or totals.remaining_bits
        or totals.remaining_refs
    ):
        raise ValueError("unsupported basechain fixture extras")
    return allocated


_DEV_BLOCK_LIMITS = """// DEV-SPECIFIC: higher gas limits for tests (production: mc=2.5M, base=20M)
128 *Ki 512 *Ki {mul} * 1 *Mi {mul} * triple  // bytes: underload soft hard
2000000 100000000 100000000 triple  // gas: underload soft hard
1000 500000 1000000 triple        // lt: underload soft hard
triple dup
untriple make-block-limits 22 config!
untriple make-block-limits 23 config!"""

# The canonical genesis values (gen-zerostate.fif): masterchain, then basechain.
_PRODUCTION_BLOCK_LIMITS = """128 *Ki 512 *Ki 1 *Mi triple      // masterchain bytes: underload soft hard
500000 1000000 2500000 triple     // masterchain gas
1000 5000 10000 triple            // masterchain lt
triple untriple make-block-limits 22 config!
256 *Ki 1 *Mi 2 *Mi triple        // basechain bytes: underload soft hard
2000000 10000000 20000000 triple  // basechain gas
1000 5000 10000 triple            // basechain lt
triple untriple make-block-limits 23 config!"""


def _basechain_split_fift(config: "NetworkConfig") -> dict[str, int]:
    """The basechain descriptor's split fields, checked; the defaults reproduce the old genesis."""

    def small(name: str, value: object, top: int) -> int:
        if type(value) is not int or not 0 <= value <= top:
            raise ValueError(f"{name} must be an integer in [0, {top}], not {value!r}")
        return value

    split = small("split", config.split, 60)
    max_split = small("max_split", split if config.max_split is None else config.max_split, 60)
    if max_split < split:
        raise ValueError(f"max_split {max_split} is below split {split}")
    small("monitor_min_split", config.monitor_min_split, split)
    timings = config.split_merge_timings
    if not (isinstance(timings, tuple) and len(timings) == 4):
        raise ValueError("split_merge_timings must be (delay, interval, min interval, max delay)")
    delay, interval, min_interval, max_delay = (
        small(f"split_merge_timings[{i}]", v, (1 << 32) - 1) for i, v in enumerate(timings)
    )
    if min(delay, interval, min_interval, max_delay) == 0:
        raise ValueError("split/merge timings must be positive")
    return {
        "max_split": max_split,
        "split_merge_delay": delay,
        "split_merge_interval": interval,
        "min_split_merge_interval": min_interval,
        "max_split_merge_delay": max_delay,
        "persistent_state_split_depth": small(
            "persistent_state_split_depth", config.persistent_state_split_depth, 63
        ),
    }


def _block_limits_fift(config: "NetworkConfig") -> str:
    if config.production_block_limits:
        if config.block_limit_mul != 1:
            raise ValueError("production block limits cannot be combined with block_limit_mul")
        if config.production_basechain_bytes is None:
            return _PRODUCTION_BLOCK_LIMITS
        underload, soft, hard = config.production_basechain_bytes
        if not 0 < underload <= soft <= hard <= 4 << 20:
            raise ValueError("basechain bytes must satisfy 0 < underload <= soft <= hard <= 4 MiB")
        canonical = "256 *Ki 1 *Mi 2 *Mi triple        // basechain bytes: underload soft hard"
        if _PRODUCTION_BLOCK_LIMITS.count(canonical) != 1:
            raise ValueError("canonical basechain byte limits not found")
        return _PRODUCTION_BLOCK_LIMITS.replace(
            canonical, f"{underload} {soft} {hard} triple  // basechain bytes: underload soft hard"
        )
    if type(config.block_limit_mul) is not int or config.block_limit_mul < 1:
        raise ValueError("block_limit_mul must be a positive integer")
    return _DEV_BLOCK_LIMITS.format(mul=config.block_limit_mul)


def create_zerostate(
    install: Install,
    state_dir: Path,
    config: NetworkConfig,
    validator_keys: list[Key],
    pq_validators: list[PqInitialValidator] | None = None,
    next_pq_validators: list[PqInitialValidator] | None = None,
) -> Zerostate:
    fee_schedule = fee_schedule_for(config)
    if config.global_version >= 16:
        if not isinstance(config.auth_network_tag, bytes) or len(config.auth_network_tag) != 32:
            raise ValueError("version 16 Genesis requires an explicit 32-byte AUTH network tag")
        auth_policy_param = f"0x{config.auth_network_tag.hex()} config.auth_policy!"
        auth_policy_membership = "48"
    else:
        if config.auth_network_tag is not None:
            raise ValueError("AUTH network tag requires Genesis version 16 or newer")
        auth_policy_param = ""
        auth_policy_membership = ""
    fixed_time = config.genesis_time
    wallet_seed = config.genesis_wallet_seed
    if (fixed_time is None) != (wallet_seed is None):
        raise ValueError("fixed Genesis requires both time and wallet seed")
    if fixed_time is not None:
        if type(fixed_time) is not int or not 0 <= fixed_time <= 0xFFFF_FFFF:
            raise ValueError("Genesis time must fit uint32")
        if not isinstance(wallet_seed, bytes) or len(wallet_seed) != 32:
            raise ValueError("Genesis wallet seed must be exactly 32 bytes")
    pq_validators = [] if pq_validators is None else pq_validators
    suites = config.pq_consensus_suites
    pq_consensus_policy_param = ""
    if suites is not None:
        if config.global_version < 17:
            raise ValueError("Genesis consensus suite policy requires global version 17")
        known_suites = sum(CONSENSUS_SUITE_BITS.values())
        if type(suites) is not int or suites <= 0 or suites & ~known_suites:
            raise ValueError("Genesis consensus suite mask must admit known suites")
        if validator_keys:
            raise ValueError("Genesis consensus suite policy requires PQ validators")
        pq_consensus_policy_param = f"\n<b x{{a2}} s, {suites} 8 u, b> 49 config!"
    admitted_suites = CONSENSUS_SUITE_BITS[MLDSA44] if suites is None else suites
    for validator in pq_validators:
        suite_bit = CONSENSUS_SUITE_BITS.get(validator.algorithm_id)
        if suite_bit is None:
            raise ValueError("unknown Genesis consensus suite")
        if not admitted_suites & suite_bit:
            raise ValueError("Genesis consensus suite is not admitted")
    validator_count = len(validator_keys) + len(pq_validators)
    weights = config.pq_validator_weights
    if weights is not None:
        if (
            config.global_id != 3
            or not pq_validators
            or validator_keys
            or not isinstance(weights, tuple)
            or len(weights) != len(pq_validators)
            or any(type(weight) is not int or not 0 < weight < (1 << 64) for weight in weights)
            or sum(weights) > ((1 << 64) - 1) // 3
        ):
            raise ValueError(
                "PQ validator weights require an isolated global-id-3 PQ genesis, "
                "one positive uint64 per validator, and a protocol-capped total"
            )
    if not 1 <= config.shard_validators <= MAX_SHARD_COMMITTEE:
        raise ValueError(
            f"shard validator count {config.shard_validators} is outside the enforced launch "
            f"range 1..{MAX_SHARD_COMMITTEE}"
        )
    if pq_validators and config.global_version < 16:
        raise ValueError("PQ genesis requires global version 16 or newer")
    if pq_validators and validator_keys:
        raise ValueError(
            "a bootstrap validator set cannot mix classical and post-quantum descriptors"
        )
    if config.validator_election_stage_a_profile and not config.validator_economics_profile:
        raise ValueError("validator election Stage A profile requires validator economics profile")
    if config.validator_election_stage_b_profile and (
        not config.validator_economics_profile or config.validator_election_stage_a_profile
    ):
        raise ValueError(
            "validator election Stage B profile requires validator economics profile without Stage A"
        )
    stage_a_elected_for = config.validator_election_stage_a_elected_for
    if stage_a_elected_for is not None:
        if not config.validator_election_stage_a_profile:
            raise ValueError("elected-set duration override requires the Stage A profile")
        if (
            isinstance(stage_a_elected_for, bool)
            or not isinstance(stage_a_elected_for, int)
            or not 240 < stage_a_elected_for <= 0xFFFF_FFFF
        ):
            raise ValueError(
                "Stage A elected-set duration must exceed the election lead and close periods"
            )
    stage_a_start_before = config.validator_election_stage_a_start_before
    if stage_a_start_before is not None:
        if not config.validator_election_stage_a_profile:
            raise ValueError("election start override requires the Stage A profile")
        if (
            isinstance(stage_a_start_before, bool)
            or not isinstance(stage_a_start_before, int)
            or not 60 < stage_a_start_before < (stage_a_elected_for or 300)
        ):
            raise ValueError(
                "Stage A election start must be between close and elected-set duration"
            )
    stage_a_end_before = config.validator_election_stage_a_end_before
    if stage_a_end_before is not None:
        if not config.validator_election_stage_a_profile:
            raise ValueError("election end override requires the Stage A profile")
        if (
            isinstance(stage_a_end_before, bool)
            or not isinstance(stage_a_end_before, int)
            or not 0 < stage_a_end_before < (stage_a_start_before or 180)
        ):
            raise ValueError("Stage A election must end after its start and before the next set")
    bootstrap_valid_for = config.bootstrap_validator_set_valid_for
    if bootstrap_valid_for is not None:
        if config.validator_economics_profile and not config.validator_election_stage_a_profile:
            raise ValueError(
                "bootstrap validator-set lifetime override requires the ordinary local or Stage A profile"
            )
        if (
            isinstance(bootstrap_valid_for, bool)
            or not isinstance(bootstrap_valid_for, int)
            or not 0 < bootstrap_valid_for <= 0xFFFF_FFFF
        ):
            raise ValueError(
                "bootstrap validator-set lifetime must be a positive uint32 duration in seconds"
            )
    next_since = config.bootstrap_next_validator_set_since
    if next_pq_validators and next_since is None:
        raise ValueError("a distinct next validator set needs bootstrap_next_validator_set_since")
    if next_pq_validators:
        genesis_ids = {validator.validator_id for validator in pq_validators}
        next_ids = [validator.validator_id for validator in next_pq_validators]
        if len(set(next_ids)) != len(next_ids) or genesis_ids & set(next_ids):
            raise ValueError(
                "the next validator set must be distinct identities outside the Genesis set"
            )
        if len(next_pq_validators) > MAX_MASTERCHAIN_COMMITTEE:
            raise ValueError(
                f"next validator count {len(next_pq_validators)} exceeds the enforced launch cap "
                f"{MAX_MASTERCHAIN_COMMITTEE}"
            )
        if validator_keys:
            raise ValueError("a distinct next validator set requires a post-quantum Genesis set")
        for validator in next_pq_validators:
            suite_bit = CONSENSUS_SUITE_BITS.get(validator.algorithm_id)
            if suite_bit is None:
                raise ValueError("unknown consensus suite in the next validator set")
            if not admitted_suites & suite_bit:
                raise ValueError("a consensus suite of the next validator set is not admitted")
    if next_since is not None:
        if config.global_id != 3 or fixed_time is None or not pq_validators:
            raise ValueError("preloaded next validator set requires fixed local PQ Genesis")
        if type(next_since) is not int or not fixed_time < next_since <= 0xFFFF_FFFF:
            raise ValueError("next validator set must start after Genesis and fit uint32")
    experiment_faucet_balance = config.validator_election_experiment_faucet_balance_nanotos
    if experiment_faucet_balance is not None:
        if not (
            config.validator_election_stage_a_profile or config.validator_election_stage_b_profile
        ):
            raise ValueError(
                "validator election experiment faucet override requires the Stage A or Stage B profile"
            )
        if (
            isinstance(experiment_faucet_balance, bool)
            or not isinstance(experiment_faucet_balance, int)
            or experiment_faucet_balance <= 0
        ):
            raise ValueError(
                "validator election experiment faucet balance must be positive integer nanotos"
            )
    stage_a_pq_genesis_count = config.validator_election_stage_a_pq_genesis_count
    if stage_a_pq_genesis_count is not None:
        if not config.validator_election_stage_a_profile or not pq_validators:
            raise ValueError("validator count override requires the Stage A PQ genesis profile")
        if (
            type(stage_a_pq_genesis_count) is not int
            or not 4 <= stage_a_pq_genesis_count <= MAX_MASTERCHAIN_COMMITTEE
            or stage_a_pq_genesis_count != validator_count
        ):
            raise ValueError("Stage A PQ genesis validator count must match the explicit count")
    elif config.validator_economics_profile and validator_count != 4:
        raise ValueError("validator economics profile requires exactly four genesis validators")
    profile_public_keys = (
        [key.public_key.key for key in validator_keys]
        if validator_keys
        else [validator.public_key for validator in pq_validators]
    )
    if config.validator_economics_profile and len(set(profile_public_keys)) != validator_count:
        raise ValueError("validator economics profile requires unique genesis validator keys")

    validator_counts = _launch_validator_counts(
        validator_count,
        4
        if config.validator_economics_profile
        else max(1, min(validator_count, config.shard_validators)),
    )

    keys: list[str] = []
    for key in validator_keys:
        keys.append(
            f"B{{{key.public_key.key.hex()}}} B{{{key.id.hex()}}} 256 B>u@ 17 add-adnl-validator"
        )
    for index, validator in enumerate(pq_validators):
        weight = 17 if weights is None else weights[index]
        descriptor_name = f"pq-validator-{index}.boc"
        _ = (state_dir / descriptor_name).write_bytes(
            _pq_validator_descriptor(validator, weight).to_boc()
        )
        keys.append(f'{weight} "{descriptor_name}" file>B B>boc register-validator')

    if config.validator_economics_profile:
        profile = {
            "smc3_genesis_balance": "0",
            "elector_genesis_balance": "TM$500",
            "config_genesis_balance": "TM$500",
            "main_wallet_genesis_balance": f"TM${VALIDATOR_ECONOMICS_FAUCET_TOS}",
            "expected_genesis_supply": (
                f"TM${VALIDATOR_ECONOMICS_FAUCET_TOS + VALIDATOR_ECONOMICS_SYSTEM_TOS}"
            ),
            **validator_counts,
            "min_stake": "TM$10000",
            "max_stake": "TM$10000000",
            "min_total_stake": "TM$40000",
            "max_stake_factor": "sg~1",
            "election_params": "65536 32768 8192 32768",
            "masterchain_block_reward": "TM$0.039496630",
            "basechain_block_reward": "TM$0.023233312",
            "minter_address": "config_addr",
            "mc_valgroup_lifetime": 250,
            "shard_valgroup_lifetime": 250,
            "shard_validators_lifetime": 1000,
            "shard_validators_per_group": MAX_SHARD_COMMITTEE,
            "original_vset_valid_for": 131072,
        }
        if config.validator_election_stage_a_profile:
            # TEST-ONLY: preserve all production economics, validator-count,
            # stake, reward, and contract settings while shortening only the
            # election timing and original validator-set lifetime. Never use
            # this profile to generate a production zerostate.
            profile["election_params"] = (
                f"{stage_a_elected_for or 300} {stage_a_start_before or 180} "
                f"{stage_a_end_before or 60} 180"
            )
            profile["original_vset_valid_for"] = 600
            if bootstrap_valid_for is not None:
                profile["original_vset_valid_for"] = bootstrap_valid_for
        # TEST-ONLY faucet: the Stage A and Stage B rehearsals fund their
        # wallets from it; timing above is unchanged by it.
        if experiment_faucet_balance is not None:
            profile["main_wallet_genesis_balance"] = str(experiment_faucet_balance)
            profile["expected_genesis_supply"] = str(
                experiment_faucet_balance + VALIDATOR_ECONOMICS_SYSTEM_TOS * NANOTOS_PER_TOS
            )
    else:
        profile = {
            "smc3_genesis_balance": "TM$1",
            "elector_genesis_balance": "TM$10",
            "config_genesis_balance": "TM$10",
            "main_wallet_genesis_balance": (
                "TM$5000000000 smc3_genesis_balance - "
                "elector_genesis_balance - config_genesis_balance -"
            ),
            "expected_genesis_supply": "TM$5000000000",
            **validator_counts,
            "min_stake": "TM$10000",
            "max_stake": "TM$100000",
            "min_total_stake": "TM$10000",
            "max_stake_factor": "sg~10",
            "election_params": "86400 4000 600 1000",
            "masterchain_block_reward": "TM$1.7",
            "basechain_block_reward": "TM$1",
            "minter_address": "smc1_addr",
            "mc_valgroup_lifetime": config.mc_valgroup_lifetime,
            "shard_valgroup_lifetime": config.shard_valgroup_lifetime,
            "shard_validators_lifetime": config.shard_validators_lifetime,
            "shard_validators_per_group": config.shard_validators,
            "original_vset_valid_for": 3600,
        }
        if bootstrap_valid_for is not None:
            profile["original_vset_valid_for"] = bootstrap_valid_for

    election_params = profile["election_params"]
    assert isinstance(election_params, str)
    profile["punishment_params"] = _punishment_params(election_params)

    next_validator_set = ""
    if next_since is not None:
        valid_for = profile["original_vset_valid_for"]
        assert isinstance(valid_for, int)
        assert fixed_time is not None
        if next_since >= fixed_time + valid_for or next_since + valid_for > 0xFFFF_FFFF:
            raise ValueError("next validator set must overlap the initial set and fit uint32")
        next_count = validator_count
        if next_pq_validators:
            # TEST-ONLY: other identities than the Genesis set, so that the rotation on chain
            # is a handover to validators that were never genesis validators.
            lines = ["dictnew 0 validator-dict 2!", "validators-weight 0!"]
            for index, validator in enumerate(next_pq_validators):
                descriptor_name = f"pq-next-validator-{index}.boc"
                _ = (state_dir / descriptor_name).write_bytes(
                    _pq_validator_descriptor(validator, 17).to_boc()
                )
                lines.append(f'17 "{descriptor_name}" file>B B>boc register-validator')
            next_validator_set = "\n".join(lines) + "\n"
            next_count = len(next_pq_validators)
        next_validator_set += (
            f"<b x{{12}} s, {next_since} 32 u, {next_since + valid_for} 32 u, "
            f"validator# 16 u, {next_count} 16 u, "
            "validators-weight @ 64 u, validator-dict @ first dict, b> 36 config!"
        )

    new_consensus_config = ""
    for consensus_config in (config.mc_consensus, config.shard_consensus):
        if isinstance(consensus_config, SimplexConsensusConfig):
            new_consensus_config += (
                "dictnew\n"
                f"<b {consensus_config.target_block_rate_ms} 32 u, b> <s 0 rot 8 udict! drop\n"
                f"<b {consensus_config.first_block_timeout_ms} 32 u, b> <s 1 rot 8 udict! drop\n"
                f"<b {consensus_config.max_leader_window_desync} 32 u, b> <s 10 rot 8 udict! drop\n"
                "<b x{22} s, 0 5 u, "
                f"{consensus_config.protocol_version} 2 u, "
                f"{int(consensus_config.use_quic)} 1 u, "
                f"{consensus_config.slots_per_leader_window} 32 u, "
                "swap dict, b>\n"
            )
        else:
            new_consensus_config += "null\n"

    if config.dns_root_addr is not None:
        dns_config_param = f"<b 0x{config.dns_root_addr:064x} 256 u, b> 4 config!\n"
    else:
        dns_config_param = ""

    if config.enable_config_voting:
        # cfg_vote_setup#91 with identical normal/critical ConfigProposalSetup
        # (cfg_prop_setup#36: min_tot_rounds max_tot_rounds min_wins max_losses
        # min_store_sec max_store_sec bit_price cell_price). min_wins = 1, the default
        # here, lets a single validator's vote accept an ordinary proposal in one round.
        wins = config.config_voting_min_wins
        if isinstance(wins, bool) or not isinstance(wins, int) or not 1 <= wins <= 8:
            raise ValueError("a proposal needs between one and eight won rounds")
        prop_setup = (
            f"<b x{{36}} s, {wins} 8 u, 8 8 u, {wins} 8 u, 8 8 u, "
            "60 32 u, 31622400 32 u, 1 32 u, 500 32 u, b>"
        )
        voting_config_param = f"<b x{{91}} s, {prop_setup} ref, {prop_setup} ref, b> 11 config!\n"
    else:
        voting_config_param = ""

    if config.global_id < -(1 << 31) or config.global_id >= (1 << 31):
        raise ValueError("global_id must fit a signed int32")

    basechain_state = "0 mkemptyShardState"
    if config.basechain_fixture is not None:
        if not config.quantum_admission_candidate or config.validator_economics_profile:
            raise ValueError("funded basechain fixture requires isolated Quantum candidate profile")
        allocated = basechain_fixture_balance(config.basechain_fixture, config.global_id)
        # The three ordinary system allocations consume 21 TOS independently.
        if allocated > (5_000_000_000 - 21) * NANOTOS_PER_TOS:
            raise ValueError("basechain fixture exceeds available genesis allocation")
        with (state_dir / "basechain-fixture.boc").open("xb") as output:
            output.write(config.basechain_fixture)
        basechain_state = (
            '"basechain-fixture.boc" file>B B>boc dup isShardState? '
            'not abort"invalid basechain fixture"'
        )
        wallet_balance = profile["main_wallet_genesis_balance"]
        assert isinstance(wallet_balance, str)
        profile["main_wallet_genesis_balance"] = wallet_balance + f" {allocated} -"
        genesis_supply = profile["expected_genesis_supply"]
        assert isinstance(genesis_supply, str)
        profile["expected_genesis_supply"] = genesis_supply + f" {allocated} -"

    if wallet_seed is not None:
        # Refuse existing custody files rather than replacing an old run's key.
        # Fift's load-generate-keypair consumes this exact raw 32-byte seed.
        with (state_dir / "main-wallet.pk").open("xb") as wallet_file:
            (state_dir / "main-wallet.pk").chmod(0o600)
            wallet_file.write(wallet_seed)

    run_fift(
        install,
        _TEMPLATE.format(
            basechain_state=basechain_state,
            genesis_now="now" if fixed_time is None else str(fixed_time),
            monitor_min_split=config.monitor_min_split,
            split=config.split,
            **_basechain_split_fift(config),
            global_id=config.global_id,
            global_version=config.global_version,
            auth_policy_param=auth_policy_param,
            pq_consensus_policy_param=pq_consensus_policy_param,
            auth_policy_membership=auth_policy_membership,
            version_voting_membership="8 " if config.enable_config_voting else "",
            block_limits=_block_limits_fift(config),
            validators="\n".join(keys),
            mc_validators=len(keys),
            next_validator_set=next_validator_set,
            new_consensus_config=new_consensus_config,
            dns_config_param=dns_config_param,
            voting_config_param=voting_config_param,
            **fee_schedule,
            **profile,
        ),
        state_dir,
        env={**os.environ, "SOURCE_DATE_EPOCH": str(fixed_time)}
        if fixed_time is not None
        else None,
        retain_script=fixed_time is not None,
    )

    pk = (state_dir / "main-wallet.pk").read_bytes()
    addr_file = (state_dir / "main-wallet.addr").read_bytes()
    addr_hash = addr_file[:32]
    addr_wc = int.from_bytes(addr_file[32:36], "big", signed=True)

    return Zerostate(
        masterchain=WorkchainState(
            file=state_dir / "zerostate.boc",
            file_hash=(state_dir / "zerostate.fhash").read_bytes(),
            root_hash=(state_dir / "zerostate.rhash").read_bytes(),
        ),
        shardchain=WorkchainState(
            file=state_dir / "basestate0.boc",
            file_hash=(state_dir / "basestate0.fhash").read_bytes(),
            root_hash=(state_dir / "basestate0.rhash").read_bytes(),
        ),
        main_wallet_key=nacl.signing.SigningKey(pk),
        main_wallet_address=Address((addr_wc, addr_hash)),
    )
