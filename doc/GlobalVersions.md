# TOS Global Versions

Global versioning is controlled by `ConfigParam 8`, defined in [block.tlb](../crypto/block/block.tlb).

This source tree advertises `SUPPORTED_VERSION = 17` in
[`global-version.h`](../common/global-version.h). That is a binary capability;
the active version of a network is its on-chain ConfigParam 8.

It enables protocol capability bits and gates behavior across validators, contracts, and VM execution.

Current-network test fixtures use version 16, including the native authentication
emulator. Minimum-version compatibility tests and future-version rejection tests
select their versions explicitly. Recorded configuration BOCs and historical
measurements retain the version actually observed; changing a fixture default
never changes an existing network.

PredictionMarket V1 permits risk-increasing operations only at versions 14, 15
and 16. Its contract and CLI keep the same explicit allowlist. Later versions
continue to reject new exposure while allowing withdrawals and other exit
operations on already activated markets. The production-BOC sandbox exercises
the current version and the future-version rejection/withdrawal boundary.

AI actor protocol primitives that affect consensus-visible behavior, such as scheduled task timeouts, delivery failure records, supervision, or new execution semantics, must be gated through the same global-version and capability process.

## Why It Matters

`ConfigParam 8` is one of the most operationally sensitive settings in the chain:

- it changes feature availability
- it can affect validator acceptance rules
- it may unlock new VM behavior
- it often needs careful rollout coordination

## What the Value Contains

At a high level, the stored object includes:

- protocol version
- capability flags

See [block.tlb](../crypto/block/block.tlb) for the authoritative layout.

## How to Inspect It

Use the lite client:

```bash
cd build
./lite-client/lite-client -C /data/tos-global.json -c "getconfig 8"
```

## Upgrade Guidance

- Treat version bumps as coordinated network changes.
- Review related validator and VM code paths before activation.
- Test changes in a non-production environment first.
- Record both the old value and the intended replacement before voting.
- Document whether the change affects agent accounts, task actors, service actors, verifier actors, or workflow message handling.

## Related Docs

- [ConfigParam.md](ConfigParam.md)
- [ai-actors.md](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/ai-actors.md)
- [block.tlb](../crypto/block/block.tlb)
## Version 6

### New TVM instructions
* `GETGASFEE` (`gas_used is_mc - price`) - calculates gas fee.
* `GETSTORAGEFEE` (`cells bits seconds is_mc - price`) - calculates storage fees (only current StoragePrices entry is used).
* `GETFORWARDFEE` (`cells bits is_mc - price`) - calculates forward fee.
* `GETPRECOMPILEDGAS` (`- x`) - returns gas usage for the current contract if it is precompiled, `null` otherwise.
* `GETORIGINALFWDFEE` (`fwd_fee is_mc - orig_fwd_fee`) - calculate `fwd_fee * 2^16 / first_frac`. Can be used to get the original `fwd_fee` of the message.
* `GETGASFEESIMPLE` (`gas_used is_mc - price`) - same as `GETGASFEE`, but without flat price (just `(gas_used * price) / 2^16`).
* `GETFORWARDFEESIMPLE` (`cells bits is_mc - price`) - same as `GETFORWARDFEE`, but without lump price (just `(bits*bit_price + cells*cell_price) / 2^16`).

`gas_used`, `cells`, `bits`, `time_delta` are integers in range `0..2^63-1`.

#### Cell operations
Operations for working with Merkle proofs, where cells can have non-zero level and multiple hashes.
* `CLEVEL` (`cell - level`) - returns level of the cell.
* `CLEVELMASK` (`cell - level_mask`) - returns level mask of the cell.
* `i CHASHI` (`cell - hash`) - returns `i`th hash of the cell.
* `i CDEPTHI` (`cell - depth`) - returns `i`th depth of the cell.
* `CHASHIX` (`cell i - hash`) - returns `i`th hash of the cell.
* `CDEPTHIX` (`cell i - depth`) - returns `i`th depth of the cell.

`i` is in range `0..3`.

### Other changes
* `GLOBALID` gets `ConfigParam 19` from the tuple, not from the config dict. This decreases gas usage.
* `SENDMSG` gets `ConfigParam 24/25` (message prices) from the tuple, not from the config dict, and also uses `ConfigParam 43` to get max_msg_cells.


## Version 7
__Enabled in mainnet on 2024-04-18__

Explicitly nullify `due_payment` after due reimbursement.

## Version 8
__Enabled in mainnet on 2024-08-25__

- Check mode on invalid `action_send_msg`. Ignore action if `IGNORE_ERROR` (+2) bit is set, bounce if `BOUNCE_ON_FAIL` (+16) bit is set.
- Slightly change random seed generation to fix mix of `addr_rewrite` and `addr`.
- Fill in `skipped_actions` for both invalid and valid messages with `IGNORE_ERROR` mode that can't be sent.
- Allow unfreeze through external messages.
- Don't use user-provided `fwd_fee` and `ihr_fee` for internal messages.

## Version 9
__Enabled in mainnet on 2025-02-13__

### c7 tuple
c7 tuple parameter number **13** (previous blocks info tuple) now has the third element. It contains ids of the 16 last masterchain blocks with seqno divisible by 100.
Example: if the last masterchain block seqno is `19071` then the list contains block ids with seqnos `19000`, `18900`, ..., `17500`.

### New TVM instructions
- `SECP256K1_XONLY_PUBKEY_TWEAK_ADD` (`key tweak - 0 or f x y -1`) - performs [`secp256k1_xonly_pubkey_tweak_add`](https://github.com/bitcoin-core/secp256k1/blob/master/include/secp256k1_extrakeys.h#L120).
`key` and `tweak` are 256-bit unsigned integers. 65-byte public key is returned as `uint8 f`, `uint256 x, y` (as in `ECRECOVER`). Gas cost: `1276`.
- `mask SETCONTCTRMANY` (`cont - cont'`) - takes continuation, performs the equivalent of `c[i] PUSHCTR SWAP c[i] SETCONTCNR` for each `i` that is set in `mask` (mask is in `0..255`).
- `SETCONTCTRMANYX` (`cont mask - cont'`) - same as `SETCONTCTRMANY`, but takes `mask` from stack.
- `PREVMCBLOCKS_100` returns the third element of the previous block info tuple (see above).

### Other changes
- Fix `RAWRESERVE` action with flag `4` (use original balance of the account) by explicitly setting `original_balance` to `balance - msg_balance_remaining`.
  - Previously it did not work if storage fee was greater than the original balance.
- Jumps to nested continuations of depth more than 8 consume 1 gas for eact subsequent continuation (this does not affect most of TVM code).
- Support extra currencies in reserve action with `+2` mode.
- Fix exception code in some TVM instructions: now `stk_und` has priority over other error codes.
  - `PFXDICTADD`, `PFXDICTSET`, `PFXDICTREPLACE`, `PFXDICTDEL`, `GETGASFEE`, `GETSTORAGEFEE`, `GETFORWARDFEE`, `GETORIGINALFWDFEE`, `GETGASFEESIMPLE`, `GETFORWARDFEESIMPLE`, `HASHEXT`
- Now setting the contract code to a library cell does not consume additional gas on execution of the code.
- Temporary increase gas limit for some accounts (`override_gas_limit` in `transaction.cpp` contains the list of accounts).
- Fix recursive jump to continuations with non-null control data.

## Version 10
__Enabled in mainnet on 2025-05-07__

### Extra currencies
- Internal messages cannot carry more than 2 different extra currencies. The limit can be changed in size limits config (`ConfigParam 43`).
- Amount of an extra currency in an output action "send message" can be zero.
  - In action phase zero values are automatically deleted from the dictionary before sending.
  - However, the size of the extra currency dictionary in the "send message" action should not be greater than 2 (or the value in size limits config).
- Extra currency dictionary is not counted in message size and does not affect message fees.
- Message mode `+64` (carry all remaining message balance) is now considered as "carry all remaining TOS from message balance".
- Message mode `+128` (carry all remaining account balance) is now considered as "carry all remaining TOS from account balance".
- Message mode `+32` (delete account if balance is zero) deletes account if it has zero TOS, regardless of extra currencies.
  - Deleted accounts with extra currencies become `account_uninit`, extra currencies remain on the account.
- `SENDMSG` in TVM calculates message size and fees without extra currencies, uses new `+64` and `+128` mode behavior.
  - `SENDMSG` does not check the number of extra currencies.
- Extra currency dictionary is not counted in the account size and does not affect storage fees.
  - Accounts with already existing extra currencies will get their sizes recomputed without EC only after modifying `AccountState`.
- Reserve action cannot reserve extra currencies.
Reserve modes `+1`, `+4` and `+8` ("reserve all except", "add original balance" and "negate amount") now only affect TOS, but not extra currencies.

### Anycast addresses and address rewrite
- Anycast addresses are not allowed in `dest` of internal and external messages.
- `addr_var` are not allowed in `dest` of external messages.
  - Note: as before, `addr_var` in `dest` of internal messages are automatically replaced with `addr_std`.
- TVM instructions `LDMSGADDR(Q)`, `PARSEMSGADDR(Q)`, `REWRITESTDADDR(Q)`, `REWRITEVARADDR(Q)` no more support anycast addresses and `addr_var`.
- `addr:MsgAddressInt` in `Account` cannot be an anycast address.
  - Therefore, `src` of outbound messages cannot be an anycast address.
  - Existing accounts with anycast addresses change to non-anycast addresses in the first transaction.
- When deploying an account with `fixed_prefix_length` in `StateInit` of the message (it was called `split_depth` before), the first `fixed_prefix_length` bits of the address are not compared against the state hash.
  - This allows deploying an account to an arbitrary shard regardless of the hash of state init.
  - `fixed_prefix_length` remains in the account state.
  - `fixed_prefix_length` of the account can be at most 8. The limit can be changed in size limits config (`ConfigParam 43`).

### TVM changes
- `SENDMSG` calculates messages size and fees without extra currencies, uses new +64 and +128 mode behavior.
  - `SENDMSG` does not check the number of extra currencies.
- New instruction `GETEXTRABALANCE` (`id - amount`). Takes id of the extra currency (integer in range `0..2^32-1`), returns the amount of this extra currency on the account balance.
  - This is equivalent to taking the extra currency dictionary (`BALANCE SECOND`), loading value (`UDICTGET`) and parsing it (`LDVARUINT32`). If `id` is not present in the dictionary, `0` is returned.
  - `GETEXTRABALANCE` has special gas cost that allows writing gas-efficient code with predictable gas usage even if there are a lot of different extra currencies.
  - The full gas cost of `GETEXTRABALANCE` is `26` (normal instruction cost) plus gas for loading cells (up to `3300` if the dictionary has maximum depth).
  - However, the first `5` executions of `GETEXTRABALANCE` cost at most `26+200` gas units. All subsequent executions cost the full price.
  - `RUNVM` interacts with this instructions in the following way:
    - Without "isolate gas" mode, the child VM shares `GETEXTRABALANCE` counter with the parent vm.
    - With "isolate gas" mode, in the beginning of `RUNVM` the parent VM spends full gas for all already executed `GETEXTRABALANCE` and resets the counter.
- `LDMSGADDR(Q)`, `PARSEMSGADDR(Q)`, `REWRITESTDADDR(Q)`, `REWRITEVARADDR(Q)` no more support anycast addresses and `addr_var`.
- Fixed bug in `RUNVM` caused by throwing out-of-gas exception with "isolate gas" enabled.
- Fixed setting gas limits in `RUNVM` after consuming "free gas" (e.g. after `CHKSIGN` instructions).

### Other changes
- Exceeding state limits in transaction now reverts `end_lt` back to `start_lt + 1` and collects action fines.

## Version 11
__Enabled in mainnet on 2025-07-05__

### c7 tuple
**c7** tuple extended from 17 to 18 elements:
* **17**: tuple with inbound message parameters. Asm opcode: `INMSGPARAMS`.
  * The tuple contains:
    * `bounce` (boolean)
    * `bounced` (boolean)
    * `src_addr` (slice)
    * `fwd_fee` (int)
    * `created_lt` (int)
    * `created_at` (int)
    * `orig_value` (int) - this is sometimes different from the value in `INCOMINGVALUE` and TVM stack because of storage fees
    * `value` (int) - same as in `INCOMINGVALUE` and TVM stack.
    * `value_extra` (cell or null) - same as in `INCOMINGVALUE`.
    * `state_init` (cell or null)
  * For external messages, tick-tock transactions and get methods: `bounce`, `bounced`, `fwd_fee`, `created_lt`, `created_at`, `orig_value`, `value` are 0, `value_extra` is null.
  * For tick-tock transactions and get methods: `src_addr` is `addr_none`.

### New TVM instructions
- `x GETPARAMLONG` - same as `x GETPARAM`, but `x` is in range `[0..254]`. Gas cost: `34`.
- `x INMSGPARAM` - equivalent to `INMSGPARAMS` `x INDEX`. Gas cost: `26`.
  - Aliases: `INMSG_BOUNCE`, `INMSG_BOUNCED`, `INMSG_SRC`, `INMSG_FWDFEE`, `INMSG_LT`, `INMSG_UTIME`, `INMSG_ORIGVALUE`, `INMSG_VALUE`, `INMSG_VALUEEXTRA`, `INMSG_STATEINIT`.

### New account storage stat
Along with the storage stat (cells and bits count), each account now stores the hash of the **storage dict**.

**Storage dict** is the dictionary that stores refcnt for each cell in the account state.
This is required to help computing storage stats in the future, after collator-validator separation.

### Other changes
- Fix returning `null` as `c4` and `c5` (when VM state is not committed) in `RUNVM`.
- In new internal messages `ihr_disabled` is automatically set to `1`, `ihr_fee` is always zero.

## Version 12

### Extra message flags and new bounce format
Field `ihr_fee:Tomis` in internal message is now called `extra_flags:(VarUInteger 16)` (it's the same format).
This field does not represent fees. `ihr_fee` is always zero since version 11, so this field was essentially unused.

`(extra_flags & 1) = 1` enables the new bounce format for the message. The bounced message contains information about the transaction.
If `(extra_flags & 3) = 3`, the bounced message contains the whole body of the original message. Otherwise, only the bits from the root of the original body are returned.

All other bits in `extra_flags` are reserved for future use and are not allowed now (internal messages with flags other than `0..3` are invalid).

When the message with new bounce flag is bounced, the bounced message body has the following format (`new_bounce_body`):
```
_ value:CurrencyCollection created_lt:uint64 created_at:uint32 = NewBounceOriginalInfo;
_ gas_used:uint32 vm_steps:uint32 = NewBounceComputePhaseInfo;

new_bounce_body#fffffffe
    original_body:^Cell
    original_info:^NewBounceOriginalInfo
    bounced_by_phase:uint8 exit_code:int32
    compute_phase:(Maybe NewBounceComputePhaseInfo)
    = NewBounceBody;
```
- `original_body` - cell that contains the body of the original message. If `extra_flags & 2` then the whole body is returned, otherwise it is only the root without refs.
- `original_info` - value, lt and unixtime of the original message.
- `bounced_by_phase`:
  - `0` - compute phase was skipped. `exit_code` denotes the skip reason:
    - `exit_code = -1` - no state (account is uninit or frozen, and no state init is present in the message).
    - `exit_code = -2` - bad state (account is uninit or frozen, and state init in the message has the wrong hash).
    - `exit_code = -3` - no gas.
    - `exit_code = -4` - account is suspended.
  - `1` - compute phase failed. `exit_code` is the value from the compute phase.
  - `2` - action phase failed. `exit_code` is the value from the action phase.
- `exit_code` - 32-bit exit code, see above.
- `compute_phase` - exists if it was not skipped (`bounced_by_phase > 0`):
  - `gas_used`, `vm_steps` - same as in `TrComputePhase` of the transaction.

The bounced message has the same 0th and 1st bits in `extra_flags` as the original message.

### New TVM instructions
- `BTOS` (`b - s`) - same as `ENDC CTOS`, but without gas cost for cell creation and loading. Gas cost: `26`.
- `HASHBU` (`b - hash`) - same as `ENDC HASHCU`, but without gas cost for cell creation. Gas cost: `26`.
- `LDSTDADDR` (`s - a s'`) - loads `addr_std$10`, if address is not `addr_std`, throws an error 9 (`cannot load a MsgAddressInt`). Gas cost: `26`.
- `LDSTDADDRQ` (`s - a s' -1 or s 0`) - quiet version of `LDSTDADDR`. Gas cost: `26`.
- `LDOPTSTDADDR` (`s - a s or null s`) - loads `addr_std$10` or `addr_none$00`, if address is `addr_none$00` pushes a Null, if address is not `addr_std` or `addr_none`, throws an error 9 (`cannot load a MsgAddressInt`). Gas cost: `26`.
- `LDOPTSTDADDRQ` (`s - (a s' -1 or null s' -1) or s 0`) - quiet version of `LDOPTSTDADDR`. Gas cost: `26`.
- `STSTDADDR` (`s b - b'`) - stores `addr_std$10`, if address is not `addr_std`, throws an error 9 (`cannot load a MsgAddressInt`). Gas cost: `26`.
- `STSTDADDRQ` (`s b - b' 0 or s b -1`) - quiet version of `STSTDADDR`. Gas cost: `26`.
- `STOPTSTDADDR` (`s b - b'`) - stores `addr_std$10` or Null. Null is stored as `addr_none$00`, if address is not `addr_std`, throws an error 9 (`cannot load a MsgAddressInt`). Gas cost: `26`.
- `STOPTSTDADDRQ` (`s b - b' 0 or s b -1`) - quiet version of `STOPTSTDADDR`. Gas cost: `26`.

### Other TVM changes
- `SENDMSG` instruction treats `extra_flags` field accordingly (see above).

### Other changes
- Account size in masterchain is now limited to `2048` cells. This can be configured in size limits config (`ConfigParam 43`).
  - The previous limit was the same as in basechain (`65536`).

## Version 13

### TVM changes
- Instructions `LSHIFT`, `RSHIFT`, `LSHIFTDIV`, `MULRSHIFT`, `POW2`, `AND`, `OR` now correctly return an error (or `NaN`, if quiet) when one of the arguments is `NaN` (or out of bounds for shifts).

### Transaction changes
- `end_status` of a transaction is now correctly set to `uninit` when the account is frozen with `frozen_hash` equal to its address.
- Message flag `+2` now correctly works when sending fails because of invalid `src` (code `35`), invalid libraries in `StateInit` or invalid mode.
- Fix `fwd_fee` for bounced messages with extra currencies: now extra currency dict is not charged.
- Correctly set `destroyed` flag in transaction when the account is deleted in storage phase.

### Other changes
- Block timestamps are now non-strictly increasing. Block timestamp now can be equal to the timestamp of:
  - Previous block
  - Reference masterchain block
  - Top shard block (in masterchain)

## Version 14

Not yet activated on any TOS network (`ConfigParam 8` stays below `14` until all validators run
binaries that support it). The node binary supports it; see the near-term rollout notes at the
end of this file for the activation plan.

### TVM changes
- `SHA256C` (`cell - hash`) hashes the byte strings in a canonical,
  byte-aligned snake-cell chain independently of chunk boundaries. The chain
  is limited to one continuation reference per cell, 512 cells, and 2 MiB.
- `SENDMSG` no longer uses user-provided `fwd_fee` / `ihr_fee` as a lower bound for the returned
  fee estimate of an internal message. This aligns the compute-phase estimate with action-phase
  behavior, which has been ignoring those fields since version 8. Previously a large `fwd_fee`
  written into the message cell could inflate the value returned by `SENDMSG` (and its
  estimate-only mode `+1024`) arbitrarily, while the action phase still charged only the
  recomputed network price.
- `RIST255_MUL` and `RIST255_QMUL` now accept the identity element (integer `0`) and return `0`
  in that case. They also validate point `x` and number `n` on all paths. Previously, libsodium's
  non-zero return code (which it also uses to signal "result is identity") was misinterpreted as
  "invalid x or n".
- `ECRECOVER` now accepts Ethereum legacy recovery bytes `v = 27` and `v = 28`, normalizing them
  to raw recovery ids `0` and `1`.
- `CHKSIGNS` and `CHKSIGNU` now reject the canonical Ed25519 identity public key (`01 00..00`,
  that is, `2^248`) and the zero public key before invoking the verifier and return `false`. The
  check is a fixed 32-byte comparison and does not affect gas. This is directly relevant to the
  native AI-actor contracts (Agent Account, Task Escrow, Proof Attestation), which all use
  `CHKSIGNU` to verify controller/attestor signatures.
- Quiet `RSHIFT`/`MODPOW2` compound opcodes now return `NaN` instead of throwing `range_chk` when
  their stack-provided shift argument is `NaN` or out of range.
- `LSHIFT` and similar invoked with `NaN` return `NaN`, not zero.
- The savelist-writing opcodes `SETCONTCTR`, `SETCONTCTRX`, `SETRETCTR`, `SETALTCTR`, `SAVECTR`,
  `SAVEALTCTR`, `SETCONTCTRMANY`, and `SETCONTCTRMANYX` now silently do nothing when the targeted
  savelist slot is already filled (as required by the TVM whitepaper). Earlier they threw
  `type_chk` in that case.

### Transaction changes
- When the action phase fails with bounce-on-fail, bounce now returns the whole remaining
  message balance from before the action phase, instead of whatever was left after partially
  processed actions.
- TOS-specific (not part of the reference implementation's version 14): deploy activation after
  a StateInit message now requires the compute phase to have committed successfully (`success`),
  rather than merely accepted gas (`accepted`). Before version 14, an account could be deployed by
  a message that accepted gas but then threw during compute, matching the legacy behavior of the
  reference implementation. See `compute_phase_can_activate_account` in `crypto/block/transaction.cpp`.

## Version 15

Not yet activated on any TOS network, same as version 14 above.

### Transaction changes
- Libraries:
  - The `change_library` action can only be performed by governance (special) contracts.
  - Private libraries (mode `+1`) can no longer be added at all, by anyone.
  - Private/account libraries (message-init and account-state library cells) are no longer added
    to the TVM library search context; only the global governance-controlled library dictionary
    is available to `CALLREF`/library lookups. `LiteQuery::finish_runSmcMethod` mirrors this for
    read-only get-method calls.
  - An account cannot be deployed (from `acc_uninit`) with a non-null library dictionary in its
    `StateInit`. Unfreezing an existing frozen account with libraries is still allowed.
- When action phase fails, the action fine is now collected for all successful messages processed
  before the failure as well (`ActionPhase::fail_action_fine`), not just the one that failed.
  Closes a way to submit a large batch of actions that partially succeed and then deliberately
  fail the last one to dodge the fine on the successful ones.
- Total bits/cells across all outgoing messages of a transaction are now limited to
  `5242880` bits / `20480` cells (`SizeLimitsConfig` v3, `max_total_msg_bits` /
  `max_total_msg_cells`, configured in `ConfigParam 43`). Older v1/v2 `ConfigParam 43` records
  fall back to these same defaults.

## Version 16: unified development baseline

The execution features listed below are enabled at version 16, the
genesis version: ML-DSA-44, Falcon-512 padded, the generic `PQCHECKSIG_SUITE`
instruction (suites 1–4), `LMSCHECKFEEHASH`, all three Poseidon2 instructions,
the `c7[18]` import-statistics element and the frozen-account recovery fix.

At version 16 and later, read-only getters expose `c7[18]` as `null` because
they do not authenticate an external-message import. This applies to emulator,
LiteServer, control and proof-verification getter contexts. Earlier versions
retain their original tuple layout.

Authorization-policy configuration uses the same version-16 baseline:
ConfigParam 48 must be present and valid, and must belong to both the mandatory
and critical parameter lists (ConfigParams 9 and 10). Fresh Genesis generation
requires an explicit 32-byte AUTH namespace, including ordinary test networks.
The Quantum admission candidate retains its explicit namespace and fee profile
without raising the protocol version above 16.

This changes execution under version 16: existing development-chain history
requires the original binary, or a fresh genesis for the consolidated baseline.
No running network is migrated by this source change.

Activation on a particular network must be checked against its ConfigParam 8.

### New TVM instructions
- `PQCHECKSIG_MLDSA44` (`message context signature public_key - valid`) - FIPS 204
  Pure ML-DSA-44 verification over canonical ordinary byte-chain cells. 1312-byte key,
  2420-byte signature, message up to 8192 bytes, context up to 255 bytes. Gas: priced as
  the Ed25519 check (shared per-transaction counter, 10 free, then 4,000 each), plus
  ordinary cell loads. Versions 0-15 reject the opcode as invalid (exit 6). See
  [tvm-mldsa44.md](tvm-mldsa44.md).

### Transaction changes
- Unfreezing is validated less strictly. An incoming `StateInit` that revives a
  **frozen** account no longer has to satisfy `check_addr_rewrite_length`; version 15
  applies that test to every account status. Uninitialized accounts are unaffected.
  See `crypto/block/transaction.cpp`, the `global_version < 16` branch.

### Poseidon2 permutation and hash

Activation on a particular network must be checked against its ConfigParam 8.

### New TVM instructions
- `POSEIDON2_PERM8` (`a0 a1 a2 a3 a4 a5 a6 a7 - b0 b1 b2 b3 b4 b5 b6 b7`) - the
  Poseidon2 permutation over the BLS12-381 scalar field, `t=8`, S-box `x^5`,
  `RF=8`, `RP=57`. Every input must already be a canonical field element:
  a negative value, a value that does not fit in 256 unsigned bits, and a value
  at or above the modulus are all rejected with a range check (exit 5). Nothing
  is reduced, because a silent reduction would let two different stack values
  hash the same.
- `POSEIDON2_HASH7` (`domain x0 x1 x2 x3 x4 x5 x6 - h`) - the same permutation
  with the domain constant in lane 0, returning lane 0 of the result. There is
  no capacity element and no padding convention beyond that sentence.

Both cost 2,800 gas in the current frozen tariff, and are rejected as invalid (exit 6)
at versions 0-15. `PQCHECKSIG_MLDSA44` keeps its own minimum of
16; all five new instructions share the same development baseline.

The parameters are frozen against a pinned upstream commit and are not loaded at
runtime. Both VMs rebuild the same manifest byte stream from their own vendored
tables and compare its SHA-256, so a constant that differs between them cannot
pass unnoticed. See [../crypto/poseidon2/PROVENANCE.md](../crypto/poseidon2/PROVENANCE.md).

Adding a permutation to the instruction set is a genesis-time decision in
practice: doing it after a network starts is a hard fork, and the contracts that
need it cannot be priced without it.

Poseidon2 adds no separate transaction-engine change.

### Poseidon2 Merkle path

Activation on a particular network must be checked against its ConfigParam 8.

### New TVM instructions
- `POSEIDON2_PATH7` (`leaf domain path index depth - root`) - folds a Merkle
  authentication path of `depth` levels in an arity-seven tree, one
  `POSEIDON2_HASH7` a level with `domain` in lane 0. At each level the running
  value takes the position given by that level's base-seven digit of `index`
  and the six siblings fill the rest in ascending child position, so a witness
  whose siblings are reordered produces a different root.

  It computes nothing `POSEIDON2_HASH7` cannot: it is that instruction in a
  loop, and exists because the loop around it in FunC costs more than the
  hashing inside it.

  `path` is a chain of cells, two to a level, each exactly 768 bits holding
  three canonical field elements and carrying one reference except the second
  cell of the last level, which carries none. Everything it reads is supplied
  by the sender and everything is checked:

  - cells are loaded through the ordinary loader, so a pruned branch or a
    library cell is refused rather than read -- a path forged out of pruned
    branches would otherwise be accepted by every caller at once;
  - a sibling at or above the modulus is rejected with a range check (exit 5),
    never reduced;
  - a cell of the wrong length or reference count is refused (exit 9);
  - `depth` must be between 1 and 64, and an `index` with a digit left over
    after `depth` divisions is refused rather than silently folded;
  - gas is charged per level as the level is read, so an oversized path is
    paid for on the way in.

  It costs 500 base gas plus 3,000 per level, with ordinary cell-load charges.
  The current tariff is pinned in both VM implementations; target-hardware
  qualification remains part of release validation.

Rejected as invalid (exit 6) at versions 0-15. `POSEIDON2_PERM8` and
`POSEIDON2_HASH7` keep their minimum of 16 and `PQCHECKSIG_MLDSA44` its 16.

PATH7 adds no separate transaction-engine change.

### Falcon-512 padded, generic suite and fee verification

- `PQCHECKSIG_FALCON512_PADDED` (`F93101`) consumes message/signature/public-key
  Cells, uses the fixed original Falcon-512 padded profile and returns a TVM
  boolean. It charges 20,000 base gas plus one gas per decoded byte and ordinary
  instruction/cell loads. See [the frozen profile](falcon512-profile-v1.json) and
  [implementation and remaining gates](wallet-falcon-fndsa.md).
- `PQCHECKSIG_SUITE` (`F93102`, `message context signature public_key suite - valid`)
  dispatches suite 1 ML-DSA-44, suite 2 Falcon-512 padded, suite 3
  SLH-DSA-SHA2-128s, and suite 4 the one-level HSS/LMS fee verifier.
  Suite 2 shares `F93101`'s version gate.
- Suite 3 charges a flat 4,500 gas after the stack and type checks and before
  reading any operand cell, then ordinary cell
  loads; there is no per-byte charge. Valid, invalid and malformed signatures
  cost the same up to the point of failure. One complete check with operands
  pushed on the stack costs 11,039 gas
  (`test/rescue-fee-gate/suite-expected.tsv`, row `s3-valid`).
- One top-level execution, together with all of its child VMs (`RUNVM`, isolated
  or not), may make at most one suite 3 attempt. The attempt is taken after the
  suite is dispatched and before the base charge, and it is not given back when
  the check returns false, its operands are malformed, or it runs out of gas. A
  second attempt fails with a range check (exit 5) before its base charge and
  before any operand is loaded. The count (`slh_counter`) is passed to every
  child VM, including isolated ones, and copied back to the parent whenever the
  parent resumes after the child, before the parent is charged for the child's
  gas.
  Any future mechanism that creates a VM state inside an execution must carry
  `slh_counter` the same way.
- The suite 3 tariff assumes validators verify with SHA-NI, which is a hardware
  requirement ([Validator.md](Validator.md#cpu-instruction-set)). It covers about
  409 µs of verification at 37 ns per gas. If the adversarial worst case measured
  on release hardware exceeds that, the base charge must be raised, up to 7,145,
  which keeps the minimal rescue wallet under a credit of 18,000 gas.
  These figures are the version 16 tariff. From version 17 the base charge is
  9,000; see the version 17 section.
- `LMSCHECKFEEHASH` (`F93103`, `hash leaf signature public_key - valid`) is the
  fixed H20/W4 fee-admission profile. See [tvm-lms-fee-hash.md](tvm-lms-fee-hash.md).

All three are rejected as invalid (exit 6) at versions 0-15. The Falcon and
LMS tariffs are prototype values pending reference-hardware calibration and
protocol approval. The SLH-DSA tariff is calibrated on a SHA-NI host, but it
still has to be confirmed on release hardware, as described above. Profile
acceptance bytes cannot later be reinterpreted as formal FN-DSA.

### c7 tuple

**c7** tuple extended from 18 to 19 elements:
* **18**: `null | [1, incoming_message_hash, cells, bits]` - complete import
  statistics of the inbound external message of an ordinary, non-special
  transaction; null for internal messages, tick/tock, getters and compute-only
  contexts. See [tvm-lms-fee-hash.md](tvm-lms-fee-hash.md).

### Block validity and queue limits of the epoch-5 genesis

The epoch-5 genesis starts with the following rules, adopted from the upstream
v2026.10 release into this baseline without a version gate. A network started
before they were added (epoch 4) does not satisfy them and is not migrated.

- **Outbound message queue limits.** `SizeLimitsConfig` v3 (`ConfigParam 43`) ends
  with `out_msg_queue_size_hard_limit` and `out_msg_queue_size_soft_limit`. The genesis
  sets 18000 and 12000. A v3 record without the two fields is refused, and v1/v2 records
  use 18000 and 12000.
  - Once a shard's outbound queue reaches the hard limit, the collator defers new
    outputs (including those of special accounts) to the dispatch queue and stops
    dispatch-queue processing. Foreign transit imports also wait for a free slot;
    final local deliveries and requeues of the shard's own messages can continue.
  - Validation rejects a new queue larger than the hard limit or the previous size,
    whichever is greater, and accepts deferral of any message once the previous queue is
    above the soft limit.
  - A shard whose queue is above half the hard limit cannot request a merge.
- **Canonical labels in the outbound queue.** Validation rejects a new `OutMsgQueue`
  dictionary written with non-canonical labels. TVM dictionary instructions are
  unchanged.
- **Exact `enqueued_lt`.** A new message, or one released from the dispatch queue, must
  be enqueued at its `emitted_lt`, and a transit message at the block's `start_lt`.
- **Aligned `start_lt`.** A block's `start_lt` must be a multiple of the logical-time
  alignment. Split/merge information expires when `now >= fsm_utime_end`, matching the
  collator.
- **External messages to precompiled contracts.** An external message is affordable when
  the precompiled gas usage fits `gas_max`; it used to be compared with `gas_limit`,
  which is 0 before acceptance, so every such message was skipped. On the VM fallback an
  unaccepted external runs on credit alone (gas limit 0, credit up to the precompiled
  limit), as in an ordinary compute phase, instead of the limit plus an equal credit. The
  Rust executor follows the same rule.

## Capability flags versus version bumps

Both are set in `ConfigParam 8`, and neither is enforced by refusing to run. A node
whose configuration names a version or a capability it does not implement logs an
error and keeps collating and validating -- see the `get_global_version() >
supported_version()` and `get_capabilities() & ~supported_capabilities()` checks in
`validator/impl/collator.cpp` and `validator/impl/validate-query.cpp`, which warn and
fall through. A configuration ahead of its binaries therefore fails as diverging
execution, not as a refusal to start, which is why the rollout order below is not
optional.

Which mechanism a change belongs to follows from what it does, not from how large it
is. A capability bit suits a **discrete feature** that can be present or absent without
altering how existing transactions and instructions behave. A version bump suits a
change to **existing version-gated transaction or VM semantics** -- including adding an
instruction, because the opcode table gates every instruction it has by version and by
nothing else.

That distinction has a hard consequence in this codebase: the VM cannot see the
capability mask at all. `OpcodeInstr` offers `require_version(int)` and no capability
equivalent, and `crypto/vm/` contains no reference to capabilities. Gating an
instruction on a bit would mean plumbing the mask into the VM in both implementations
and inventing a second gate that roughly ninety existing version-gated instructions do
not use. The Rust VM has a `check_capability` helper with no callers, which is not the
same as having the mechanism.

## Version 17: ML-DSA-87 validator signatures

`PQCHECKSIG_SUITE` accepts suite 6 (Pure ML-DSA-87) from version 17. The
instruction expects a 2,592-byte public key and a 4,627-byte signature in
canonical ordinary-cell byte chains. Message and context limits are 8,192
and 255 bytes, respectively. The VM charges 12,000 gas before verification
and one gas per message byte in addition to ordinary cell-load charges.
This initial tariff needs target-host calibration before public activation.
Suite 5 (Pure ML-DSA-65) is also available from version 17 in this build.
It expects a 1,952-byte public key and a 3,309-byte signature, with the
same message and context limits. Its initial charge is 8,000 base gas
and one gas per message byte, in addition to ordinary cell-load charges.
The shorter operands lower the cold cell-load charge. The compute tariff
requires minimum-hardware calibration before public activation.
Existing suites keep their version gates. Consensus membership
and election policy are governed separately from VM availability.

From version 17, suite 3 (SLH-DSA-SHA2-128s) charges 9,000 base gas.
Versions below 17 keep 4,500, so no version 16 result changes. The operand
cell charges and the single-attempt limit shared with child VMs are the same
at both versions. The complete stack-prepared check is 11,039 gas at
version 16 and 15,539 gas at version 17 (rows `s3-valid` and `s3-v17-valid`
in `test/rescue-fee-gate/suite-expected.tsv`, and `s3-valid-v17` in
`test/rescue-fee-gate/mldsa87-expected.tsv`). At version 17 a gas limit
from 34 through 9,033 runs out at the base charge (rows
`s3-v17-out-of-gas-v16-base` and `s3-v17-out-of-gas-base-last`); a limit
below 34 runs out earlier, at opcode dispatch. The
version 17 tariff covers about 575 µs of verification at 37 ns per gas. This
VM tariff applies to all three quantum wallet recovery profiles.
ConfigParam 21 is independent.

A reduced charge of 2,500 base gas was measured and rejected. It was measured
on a disposable local version 17 chain and with a paired VM calibration
harness. At 2,500 gas, suite 3 used about 1.84 times (median) to 2.1 times
(p99) the CPU per unit of gas of paid ML-DSA-44 checks. Blocks filled with
suite 3 checks raised the p99 basechain validation time from 266 ms to
375 ms against a 400 ms block cadence. Suites 5 and 6 measured 0.84 and
0.95 and keep their charges.

The version 17 charge of 9,000 follows measurement: on two hosts a suite 3
check charged 4,500 used about 1.2 to 1.5 times the CPU per charged gas of
the paid ML-DSA-44 (suite 1) baseline, and a base charge of about 9,000
aligns the two. Calibration has not been accepted: every run so far ended in
review, and the acceptance calibration at 9,000 is still to be run. Before
v17 activation, measure verification cost and sustained admission capacity
on the minimum supported validator hardware, and confirm the suite 3 charge
from that measurement.

ConfigParam 49 encodes the validator signature policy as
`pq_consensus_policy_v1#a2 suites:uint8`. An absent parameter admits ML-DSA-44
only. Bits 0, 1 and 2 admit ML-DSA-44, ML-DSA-87 and ML-DSA-65 respectively.
The allowed masks are 1 through 7. An explicit policy requires global version 17 or later. Governance
cannot delete an installed policy or lower the version below 17 while it is
present. Install the approved v17 activation build and matching contracts
across the committee while CP8 is at v16. Activate v17 by critical CP8 vote
and wait for the version to be committed before proposing suite admission. At v16 the VM
still returns the original unknown-suite result for suites 5 and 6.

A policy change must accommodate every current and next validator set,
including temporary sets. The Elector checks the policy before accepting a
new stake. Governance may add suites. Removing a suite requires an Elector
acknowledgement committed under ConfigParam 50 and a check of the pending
election in the new masterchain state. Previous sets remain available for
historical proof verification.

### BLS multi-scalar multiplication

From version 17, `BLS_G1_MULTIEXP` and `BLS_G2_MULTIEXP` skip operands
whose point is the point at infinity before the batch is computed. Up to
version 16, a batch of 2 to 31 operands that contained the point at infinity
could return an incorrect result. Only the first entry of each precomputed
row survived the shared inversion. A verifier with an identity
commitment in its fixed key could therefore accept a false proof.
Single-operand calls and batches of 32 or more operands were not affected.

From version 17, a call with two or more operands decodes every operand,
as before, and multiplies the remaining operands with the batched routine,
even when only one remains. That routine is exact for every decodable point,
including points outside the prime-order subgroup, for which the
single-point multiplication of `BLS_G1_MUL` and `BLS_G2_MUL` gives a
different result. A call with one operand keeps its earlier behavior: with a
zero scalar its point is not decoded. Gas is unchanged and is charged for the
full operand count. Version 16 execution is unchanged, so earlier blocks
replay with their recorded results.

`crypto/test/fift/bls_multiexp_exceptional.fif` checks both versions. The
conformance family `vm/bls-multiexp-infinity` pins the C++ results at
versions 16 and 17, and the same fixtures compare the tosctl VM.

## Rollout plan

Raising the active version on a live TOS network is a consensus-level change and must not be
done by bumping `SUPPORTED_VERSION` on a subset of nodes -- that would let different validators
compute different results for the same transaction and fork the chain. Note that the constant
cannot prevent this in either direction: a node whose configuration is ahead of it runs anyway,
and raising it activates nothing. The safe sequence:

1. Ship a node binary whose `SUPPORTED_VERSION` covers the target -- the ceiling this binary is
   capable of executing, currently 17 -- while `ConfigParam 8` on every live network stays at
   its current active version.
2. Get every validator upgraded to such a binary before touching `ConfigParam 8`. This is the
   step that actually protects the network, because nothing downstream will refuse on its own.
3. Adopt the target version through a critical ConfigParam 8 vote after the whole
   committee implements it. Confirm the new version in a finalized block.
4. Mainnet activation happens last, after the target version has proven stable on a public
   testnet.

### Version 17 activation build

Pin one release with ML-DSA-44, ML-DSA-65, ML-DSA-87, the version 17
suite 3 tariff and the version 17 BLS multi-scalar multiplication described
above. A build without that change still runs version 17, but it computes
different `BLS_G1_MULTIEXP` and `BLS_G2_MULTIEXP` results, so mixing it with
the pinned release can fork the chain after CP8 activates. Before the vote,
confirm that the pinned revision contains the change: `test-fift` passes
`bls_multiexp_exceptional.fif`, and the release's conformance reference
matches `vm/bls-multiexp-infinity`. The recorded binary digests must come from
that revision. Record the release and per-platform binary digests for the
entire validator committee and check the matching releases on participating
archive nodes, lite servers and proof consumers. Confirm committee
acknowledgments before submitting the CP8 vote.

Keep CP8 at version 16 while installing the release and its matching Config
and Elector code. CP8 version 17 enables TVM suites 5 (ML-DSA-65) and
6 (ML-DSA-87) even when CP49 admits only ML-DSA-44. Earlier experimental
v17 builds assigned 5 to ML-DSA-87 and either rejected 6 or assigned it
to ML-DSA-65. Some also charged 2,500 or 4,500 for suite 3 at version 17
instead of 9,000.
Mixing these builds can change transaction results, gas and state hashes.

This rollout starts from v16. A chain already using the draft v17 numbering
needs a separate activation and migration plan or a fresh genesis. Never
reinterpret old certificates or wallet state under the new IDs. Consensus
key IDs bind the numeric suite. Generate fresh tagged keys for 65 and 87
(file format version 2) and regenerate the matching descriptors. The raw
32-byte ML-DSA-44 seed format and CP49/CP50 masks are unchanged.
Standalone RTOS validation is tracked separately.

Prepare a release manifest with the TOS revision, platform and SHA-256 for
each installed artifact. Record the on-chain cell hash as well as the file
digest for each governance code BOC.

| Artifact | Source |
|---|---|
| Validator, lite client and `tos-pq-consensus-key` | Platform node release and its `BUILD-INFO` |
| `tos-pq-vote`, Fift and its includes | Matching full tool release or the `tos-pq-vote` and `fift` build targets |
| `tos-proof-verify` and the `libtosproofverify` C ABI | Matching `tos-proof-verify` and `tos-proof-embedded` build targets |
| Config and Elector code BOCs | Generated Config and Elector Fift sources from the same build, assembled by its Fift binary |

From a fresh installation, generate and show disposable ML-DSA-65 and
ML-DSA-87 keys and check that both commands print the expected identity. Use
each key to sign a configuration vote for an isolated test chain. Confirm the
installed proof CLI and C ABI verify a proof containing all three suites
from the test chain's trusted genesis anchor. Check that the operator tooling and the explorer agree with
the proven ConfigParam 34 descriptors. Record the tested platform digests and
the expected Config and Elector cell hashes before the live activation
vote. See the [validator operator guide](validator-operator-guide.md#1-install-the-tools)
for the key and vote commands.

For the 15 -> 16 transition specifically, `tools/pq/activation.py` validates a proposal against
this sequence -- evidence bound to one release, explicit owner approvals, and a roster in which
every validator acknowledges the binary it runs -- and emits an unsigned `ConfigParam 8` payload.
A validated proposal is not an activation. The proposal checker and its tests
are under [`tools/pq/`](../tools/pq/) and [`test/pq-readiness/`](../test/pq-readiness/).
