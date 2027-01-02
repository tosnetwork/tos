# Validator Operator Guide

This guide takes an operator from a synchronized node to a post-quantum (PQ)
validator that stands in elections, and covers what has to be done to keep it
there: key rotation, consensus-database cleanup, upgrades, configuration votes
and the global config's init block.

It is generic: it names no network, host, port or amount. Take those from the
network you join. Resource sizing, retention flags and memory tuning are in
[Validator.md](Validator.md); the node itself is described in
[FullNode.md](FullNode.md); the container image is described in
[docker/README.md](../docker/README.md).

For the coordinated public testnet, start with the
[tos-ops onboarding and monitoring guide](https://github.com/tosnetwork/tos-ops/blob/main/testnet/OPERATOR.md#start-here).
It covers host preparation, the coordinator handoffs, and how to check sync
and election duties.

## Keys and where they live

A PQ validator has two independent authorities. Keep them apart.

| Authority | Created with | Lives on | Signs |
|---|---|---|---|
| Consensus key | `tos-pq-consensus-key generate` | the validator host, readable only by the node's service account | blocks, stake authorizations, configuration and complaint votes |
| Wallet keys | `tosctl key add` (vault) | wherever the operator's wallets are kept | transfers, including the stake itself |

The validator is named by its staking account: the masterchain account that
sends the stake to the elector. That is the operator's wallet when it stakes
directly, or a nominator pool when the stake comes from one. Its account id is
the validator id the chain records. The Elector requires an authorization
signed by the consensus key over that account, the election, the weight factor
and the node's ADNL address. The key's algorithm must be admitted by the chain's
finalized [ConfigParam 49](ConfigParam.md#configparam-49) and available for new
candidates under [ConfigParam 50](ConfigParam.md#configparam-50).

## 1. Install the tools

Use the tools built from the TOS release selected for your network. The
[Linux node archive](../assembly/native/build-node-binaries.sh) ships
`tos-pq-consensus-key`. The [node image](../Dockerfile) ships both key and
vote tools in `/usr/local/bin`. The [macOS tools package](tos-release-policy.md#macos-binaries)
includes both tools on Apple silicon. Intel Mac operators can build them
from source. Both are local provisioning tools and use POSIX file
permissions. Deploy the validator on Ubuntu 24.04 or 26.04 LTS on x86-64 or arm64.

| Tool | Purpose | Source build target |
|---|---|---|
| `tos-pq-consensus-key` | Create, inspect, back up and bind the consensus key to a stopped node | `tos-pq-consensus-key` |
| `tos-pq-vote` | Sign configuration votes, complaint votes and stake authorizations | `tos-pq-vote` |
| `tos-proof-verify` | Verify a saved proof bundle from the network's trusted genesis anchor | `tos-proof-verify` |

The release operator can supply the governance and proof tools separately from
the node archive. See [the v17 activation build](GlobalVersions.md#version-17-activation-build)
for the required artifacts and checks before enabling ML-DSA-87.

## 2. Run a full node first

Start the node as a full node and let it synchronize ([FullNode.md](FullNode.md)).
Run it as a dedicated service account: every key check below compares file
ownership with the user that runs the node.

The engine holds `<db>/config.json.lock` for as long as it runs. A second
engine started on the same database, or started while a tool edits the
configuration, exits with status 2 and names the lock.

A validator serves no public queries. Do not configure lite servers on it, and
if it runs the JSON-RPC server, bind `--json-rpc-address` to loopback.
Wallets and explorers use separate RPC nodes.

## 3. Generate the consensus key

Check ConfigParam 49 and ConfigParam 50 in a finalized masterchain block
before generating a key for an election. An absent ConfigParam 49 admits
ML-DSA-44. The following example uses that default. Run it on the validator
host as the node's service account.

```bash
umask 077
install -d -m 700 KEYDIR
tos-pq-consensus-key generate KEYDIR/pq-consensus.seed
tos-pq-consensus-key show KEYDIR/pq-consensus.seed
```

If the chain admits ML-DSA-87 for new candidates, select the same algorithm in
both commands:

```bash
tos-pq-consensus-key generate KEYDIR/pq-consensus.seed --algorithm mldsa87
tos-pq-consensus-key show KEYDIR/pq-consensus.seed --algorithm mldsa87
```

Both print `algorithm`, `key_id` and the `public` key in hex; neither prints
the seed. `generate` refuses to replace an existing file. The node, and every
tool that reads the seed, accepts it only if it is a regular file (not a
symbolic link), owned by the reading user, with no group or other permission
bits, in a directory that is not group- or world-writable. The default
ML-DSA-44 format is 32 bytes. ML-DSA-87 uses a 40-byte tagged format.

Back the seed up encrypted and offline. The only command that writes the seed
is `export`, and it writes only to a pipe or socket, never to a terminal or a
file:

```bash
tos-pq-consensus-key export KEYDIR/pq-consensus.seed | ENCRYPT > BACKUP
```

`ENCRYPT` stands for the encryption program you use. Restore with
`DECRYPT < BACKUP | tos-pq-consensus-key import KEYFILE`. Keep the entire export
so the restore preserves the suite and key identity. The export contains 64 hex
digits for ML-DSA-44 and 80 for ML-DSA-87.

## 4. Choose the staking account

The staking account is the validator's identity on chain. Pick it before
binding the node, because the node signs every stake authorization for it and
the elector refuses a stake signed for any other account:

- **A wallet.** A masterchain operator wallet (`tosctl config wallet add`, or a
  wallet created with `--workchain -1`) sends the stake itself, with the stake
  as the message value.
- **A single-nominator pool.** The pool holds the principal and sends it; the
  operator wallet sends only the fees. Its address is derived from its owner
  and its validator wallet, so it is fixed before deployment
  (`tosctl config pool add`, or `tosctl deploy pool` to deploy it). Fund the
  pool from its owner.

A consensus key stands for one staking account per election: the elector
refuses a stake whose key another member already uses.

## 5. Bind the node to the staking account

Stop the node, then, as the node's service account:

```bash
tos-pq-consensus-key bind-node DB_ROOT KEYDIR/pq-consensus.seed VALIDATOR_ID
```

`DB_ROOT` is the node's `-D` directory; the tool edits `DB_ROOT/config.json`.
`VALIDATOR_ID` is the staking account's id, as 64 hex digits or
`-1:<64 hex digits>`. The key path must be absolute; the key is checked under
the node's own rules. The tool:

- holds `DB_ROOT/config.json.lock` for the whole edit, and the cell database's
  `LOCK` when it exists, so it refuses while the node runs;
- refuses a leftover `config.json.tmp` (decide which file is correct first),
  a configuration with content the engine's schema would drop, a symbolic
  link, and a file owned by another user;
- refuses a different existing binding unless `--replace` is given; an
  identical binding is a no-op;
- keeps the file's mode and group, and writes through a temporary file,
  `fsync` and rename.

| Exit status | Meaning |
|---|---|
| 0 | bound, or already bound |
| 1 | refused; nothing was written |
| 2 | usage error |
| 3 | written, but the directory flush failed: run `sync` before relying on it |

Start the node. For every consensus key it holds it logs
`post-quantum consensus custody: validator_id <hex> key_id <hex> valid_from <t>
expire_at <t>` at start-up, in the same lower-case hex that
`tos-pq-consensus-key show` prints,
and stops instead of starting as an observer if the key cannot be
loaded. In the container image the binding is made from `VALIDATOR_ID` and
`PQ_CONSENSUS_KEY_FILE`; see [docker/README.md](../docker/README.md#run-a-validator).

## 6. Stand in elections

Configure `tosctl` ([tosctl README](../tosctl/src/node-control/README.md)): the
node's control connection (`config node add`), the validator wallet
(`config wallet add`), the pool if there is one (`config pool add`, or
`deploy pool`), and the binding (`config bind add`, with `--pool` when a pool
stakes). Pass a raw masterchain address to `--to`, `--owner` or `--address` of
these commands either as `--flag -1:<hex>` or `--flag=-1:<hex>`; address flags
accept a value starting with a hyphen, and refuse anything that is not an
address.

Enable the binding (`tosctl config elections enable NODE`) and run
`tosctl service`. Its elections task asks the node to sign each stake
authorization with the consensus key for the binding's staking account, so the
node must be bound to that account and running; it refuses, before any wallet
message, an authorization the node made for another account. Without a pool it
sends the stake from the wallet to the elector; with a pool it sends the pool
the order and only the fees. `tosctl config wallet stake --binding NODE` does
the same once, by hand.

The task does not create temporary validator keys: on the PQ chain the node is
matched to its validator-set entry only through the consensus key. For each
election it does ask the node for a new ADNL address, the one the stake names,
and attaches it to a new Ed25519 permanent-key entry. That entry never signs.
It is the task's record of the election (a restarted task finds the address it
staked with by the election date), and the node removes it after the term. Its
log reads `generate new validator key`. Recovered stakes are credited to the
staking account, and the task asks the elector for them after each validation
round.

## 7. Retired consensus databases

Each validator-set session leaves a RocksDB directory under `<db>/consensus/`.
The engine deletes a retired session's directory once it is provably obsolete;
this is on by default and needs no flag. `--disable-validator-consensus-cleanup`
keeps them (for forensics) and makes the disk grow without bound. See
[Validator.md](Validator.md#retired-consensus-databases) for the conditions and
log lines.

## 8. Rotate the consensus key

A node can hold several consensus keys for its validator at once, so a
rotation from key A to key B needs no downtime. Each key has a window:
`valid_from` is the first election date (unix time) it signs stakes for, and
`expire_at` (0: never) is when the node stops using it at all. The node picks
the key per signature:

- a validator group, and a vote cast as a member of a set, use the key that
  set's descriptor records for this validator, and no other held key;
- a stake for an election uses the held key whose `valid_from` is the greatest
  not after the election date, with no override:
  `create-stake-authorization-with-key` only asserts which key that is, and is
  refused, naming the scheduled key, if the schedule assigns another;
- an expired key is used for nothing, and an older key is never substituted
  for it.

Two keys valid from the same election date, the same key twice, more than
eight keys, or a configuration whose keys have all expired are refused, by the
node at start-up, by the console, and by the offline tool. So is a removal that
would leave only expired keys.

`expire_at` is a hard deadline: from that second on the key signs nothing,
including in a validator group that is already running with it. A signature
whose computation crosses the deadline is discarded, and once the node has seen
the key expired it never signs with it again in that process, even if the clock
is stepped back, a new copy of the seed is added from another file, or the key
is removed and added again. That memory lasts for the life of the process only:
a node restarted with its wall clock rolled back before a configured key's
`expire_at` loads that key again by its window. The deadline is read from the host's wall clock, so clock skew
shifts it by the skew: run NTP. Set it after
the `utime_until` of every set that lists the key, or leave it at 0 and remove
the key instead (step 6).

In `config.json` a single key valid for every election is written as
`consensus_key_file`; any other set of keys is written in `keys` alone, with
`consensus_key_file` empty, and the node refuses a file that states both, or
that names a window field it does not know or leaves one out. The console
makes one key change at a time and reports a change as made only once the new
configuration is flushed to disk.

1. Check ConfigParam 49 and ConfigParam 50 for the successor algorithm. Generate
   `NEXT.seed` offline and note its `key_id` (B). Use
   `tos-pq-consensus-key generate NEXT.seed --algorithm mldsa87` for an 87 key,
   or `tos-pq-consensus-key generate NEXT.seed --algorithm mldsa44` for a 44 key.
2. Move the key: `tos-pq-consensus-key export NEXT.seed | ENCRYPT > MEDIUM`
   offline, then `DECRYPT < MEDIUM | tos-pq-consensus-key import
   KEYDIR/pq-consensus-next.seed` on the host.
3. Add B beside A, valid from the next election's date E (any time after the
   current election's date works):
   - running node, no restart: in `validator-engine-console`,
     `add-pq-consensus-key KEYDIR/pq-consensus-next.seed E 0`;
   - stopped node: `tos-pq-consensus-key add-node-key DB_ROOT
     KEYDIR/pq-consensus-next.seed E`.

   Confirm with `get-pq-consensus-keys` (or `tos-pq-consensus-key
   list-node-keys DB_ROOT`) that both keys are held.
4. The stake for election E is signed with B and carries B; nothing else
   changes, the staking account stays the same. Confirm the elector accepted
   it. Until then, A keeps signing every block and vote of the running set.
5. Keep A until its last set's `utime_until` has passed, the previous, current
   and next validator sets (including temporary sets in ConfigParams 32–37)
   no longer list A, and no stake or open complaint obligation depends on A.
   Confirm the active set lists this validator with B.
6. Remove A: `del-pq-consensus-key <A key_id>` on the running node (it refuses
   while a current, previous or next set lists A, and refuses the last key),
   or `tos-pq-consensus-key remove-node-key DB_ROOT <A key_id or file>` on a
   stopped one (it cannot see validator sets: check step 5 yourself).
7. Keep B's seed where the node reads it and in its encrypted offline backup.
   Delete `NEXT.seed`, `MEDIUM` and A's seed file; destroy A's backup when you
   no longer need to be able to sign with A.

`bind-node` refuses a node that holds more than one key, even with
`--replace`: remove the extra keys first.

## 9. Refresh the global config's init block

A node or client proves its way forward from the global config's
`validator.init_block` through every later key block. Nodes drop old key
blocks with the rest of their archive, so a global config whose init block is
the zero state stops working for newcomers. Whoever publishes a network's
global config refreshes it to a recent key block, at least as often as the
shortest archive retention among the network's public lite servers:

```bash
python3 scripts/refresh-global-config-init-block.py \
  --rpc http://127.0.0.1:PORT/jsonRPC --global-id GLOBAL_ID \
  CURRENT-global.config.json NEW-global.config.json
```

It reads the trusted node's `getMasterchainInfo`, `getBlockHeader` and
`lookupBlock`, and writes a new file (never overwriting one). Selection walks
backwards to the newest persistent-state key block that is at least one hour
old and has more than eight hours of persistent-state life remaining. The
first key block after genesis is compared with the zerostate's timestamp:
a key block in the genesis period is not a persistent-state boundary. Only
the input config's own init block has no predecessor for this comparison.

When the predecessor is the zerostate, the script reads its timestamp through
`getProofQuery`'s forward proof, checking the state root against the configured
zerostate. If the source cannot serve that proof, or no eligible key block
exists yet, the script refuses and writes nothing. A too-young candidate's
refusal gives its earliest retry time. Wait for a new-period key block to age
one hour and retry; timestamp selection does **not** prove that its persistent
state has finished serializing or is being served.

It also refuses mismatched zero-state or block identities, headers from another
network, and rollback or replacement of an existing init block at the same
height. The node is trusted, not fully proven: compare its full block id with
a second trusted node, and authenticate the published file through the release
that carries it. A chain with no eligible key block is not refreshed to the
zerostate as a fallback.

## 10. Upgrade a validator

For upgrades that preserve the active consensus and VM rules, upgrade one
validator at a time and keep the quorum. See
[Validator.md](Validator.md#recommended-upgrade-procedure). Stop the old
process completely before starting the new one; while it still holds
`<db>/config.json.lock` the new one exits with status 2. Read the release notes
for changed defaults: for example, consensus-database cleanup is now on unless
`--disable-validator-consensus-cleanup` is given, and the two cleanup flags
together are refused with status 2. The change process is in
[tos-upgrade-process.md](tos-upgrade-process.md).

For the release that adds ML-DSA-87, deploy the version-17-capable binary
while the network still runs version 16. Follow the
[activation and rotation procedure](#12-rehearse-and-verify-an-ml-dsa-44-to-ml-dsa-87-migration)
for the separate governance votes.

## 11. Configuration proposals and votes

Protocol changes are activated by configuration votes.

- Create a proposal with `tosctl vote offer create --param N` and one of
  `--value-boc`, `--value-boc-file` or `--remove`. It prices the proposal from
  live ConfigParam 11 and refuses locally what the configuration contract would
  refuse: a parameter listed in ConfigParam 10 without `--critical`, a parameter
  listed in ConfigParam 9 that does not name the value it replaces
  (`--bind-current` or `--if-hash-equal`), and a value that does not decode as
  the parameter's type. `--skip-value-check` overrides the type check except
  for ConfigParam 30: its exact decode and consensus rollout check always apply,
  including when that flag is given. Raising either the masterchain or shard
  consensus version requires `--assume-all-validators-upgraded`; adding a
  previously absent entry requires the same confirmation at any version.
  An equal or lower version in an existing entry needs no such confirmation.
  With `--wallet` it sends from a configured masterchain wallet after confirmation;
  without it, it prints the body and value for an external masterchain wallet.
- List proposals with `tosctl vote offer ls` and inspect one with
  `tosctl vote offer diff --hash HASH`. Both read at one masterchain block. The
  list comes from the contract's `list_proposals` getter; when that answer is
  larger than the client's 1 MiB response limit, or the getter returns exit
  code 13 (which it does once its walk over many proposals outgrows the node's
  get-method gas, around 130 small proposals), the list is read instead from
  the contract's stored account at the same block. A dictionary too large for
  both is refused with an error naming both limits; a partial list is never
  shown. Reading such a dictionary needs paginated or incremental state reads,
  which `tosctl` does not have yet.
- Vote with the consensus key, on the validator host, as the node's service
  account:

  ```bash
  tos-pq-vote config KEYFILE GLOBAL_ID SET_ID_HEX VALIDATOR_ID_HEX IDX PROPOSAL_HEX
  ```

  `SET_ID_HEX` is the hash of the current ConfigParam 34 cell, `IDX` this
  validator's index in it, and `VALIDATOR_ID_HEX` the staking account id. The tool
  prints a message body; send it from a wallet as an internal message to the
  configuration contract (ConfigParam 0). The contract refuses, before it checks
  the signature, a vote that brings less than the masterchain compute fee for
  the voting key's suite. The contract computes this minimum from 4,000 gas for
  ML-DSA-44 or 19,000 gas for ML-DSA-87, using the chain's masterchain fee
  schedule. Add enough value to cover the rest of the transaction.
  `tosctl vote offer cast` does not send PQ votes: it explains why and stops.

A proposal passes after enough rounds in which validators holding strictly
more than three quarters of the total weight voted for it (exactly three
quarters does not win a round: the contract starts the round at
floor(3W/4) remaining weight and requires it to go below zero); the number of rounds and the
proposal lifetime come from ConfigParam 11 (separately for critical
parameters).

### Complaint votes

Read ConfigParam 1 (Elector address) and ConfigParam 34 (current set) from the
same finalized masterchain block. Use a lite client anchored to that chain to
look up a registered complaint with
`runmethod ELECTOR BLOCK list_complaints ELECTION_ID`. Use the hash of the
registered complaint, encoded as 64 hexadecimal digits including any leading
zeros. The election ID is the election named by the complaint. The key file
and voter index come from the current set.

```bash
tos-pq-vote complaint KEYFILE GLOBAL_ID SET_ID_HEX VALIDATOR_ID_HEX IDX ELECTION_ID COMPLAINT_HEX
```

The command prints a base64 message body. Send it from a wallet as an
internal message to the Elector. Its verification fee floor is the same as
for a configuration vote for the selected suite. After the transaction is
finalized, run `show_complaint ELECTION_ID COMPLAINT_HASH` on the Elector at
the finalized block and check that the voter index is recorded. Pass the hash
as an integer to the get method. If the current set changed before your vote
was recorded, derive the index, set hash and key from the new set.

## 12. Rehearse and verify an ML-DSA-44 to ML-DSA-87 migration

Use a disposable chain with its own genesis anchor, ports, database directories,
and funded staking accounts. Keep a verifier anchored to that genesis and retain
the last proof from the all-44 set. Upgrade every validator to the version-17
binary while CP8 is still at version 16. Verify that every upgraded node follows
the all-44 chain. Complete the two contract upgrades below before the CP8
vote. For CP8, build a `#c4` cell with version 17 and the existing 64-bit
capability mask. Use a critical, current-hash-bound proposal. Wait for a
finalized masterchain proof showing CP8 at version 17, then propose the mixed
CP49 policy in a later block. Keep a proof for the pre-activation state for
replay checks. At v16, TVM still uses the historical rejection of suites 5 and 6.
Inventory applications with version allowlists before the CP8 vote.
PredictionMarket V1 permits new risk only through v16 and preserves its exit
operations after the transition.

### Upgrade the on-chain governance contracts at v16

Build the candidate release's `create-state` and `gen_fif` targets to generate
`auto/config-code.fif` and `auto/elector-code.fif` under
`BUILD/crypto/smartcont`. Assemble both code cells using the release's Fift
and `PQ.fif` and record their cell hashes. Read CP0 and CP1 and verify the
current Config and Elector account code hashes from the same finalized
masterchain block. For an account proof, use a historical `tos-proof-verify`
request with `account` set to the corresponding masterchain address and
`config_params` including 8. Check `account.active`, `account.code_hash` and
the proven CP8 version. Keep CP8 at 16 and CP49 absent for both upgrades.

1. If Config needs an upgrade, use
   `crypto/smartcont/create-config-upgrade-proposal.fif` with the candidate
   `auto/config-code.fif` to create the critical `-1000` proposal body.
   Send the body as a funded internal message to CP0, and have validators
   vote using their current ML-DSA-44 keys. Use the chain's CP11 procedure
   from section 11. Verify that the finalized CP0 account has the candidate
   Config code hash and that CP8 is still 16 before proceeding.
2. If Elector needs an upgrade, use
   `crypto/smartcont/create-elector-upgrade-proposal.fif` with the candidate
   `auto/elector-code.fif` to create the critical `-1001` proposal body.
   Send and vote through CP0. The Config contract sends the installation
   message to CP1. Verify that the finalized CP1 account has the candidate
   Elector code hash. Proposal acceptance by itself does not establish
   that the Elector has installed the code.
3. Verify both finalized code hashes again at the same masterchain height,
   along with CP8 at 16 and CP49 still absent. Retain these proofs and the
   two proposal hashes before moving to the CP8 activation.

For each proposal script, use `-H` with the current proposal-parameter cell
hash, or `-H 0` if that parameter is absent. This binds the proposal to the
configuration cell. Verify the actual contract code hash through the account
proof. Use an expiration that covers the configured critical voting rounds.

### Activate v17 and rotate the validators

Create the proposal values with Fift. These sequence numbers assume CP50 has
never been used. If it already exists, read it first and use strictly increasing
sequence numbers for the freeze and its cancellation.

```fift
<b x{a2} s, 3 8 u, b> 2 boc+>B "admit-both.boc" B>file
<b x{a3} s, 1 64 u, 1 8 u, 0 1 u, b> 2 boc+>B "freeze-44.boc" B>file
<b x{a2} s, 2 8 u, b> 2 boc+>B "admit-87.boc" B>file
<b x{a3} s, 2 64 u, 0 8 u, 0 1 u, b> 2 boc+>B "clear-freeze.boc" B>file
```

For the v17 activation, submit the CP8 BOC with `--param 8 --critical
--bind-current`. For each subsequent change, substitute its parameter number
and file in this example. The command prints the proposal body and value
unless a sender wallet is supplied.

```bash
tosctl vote offer create --config REHEARSAL.json --param 49 \
  --value-boc-file admit-both.boc --bind-current --assume-all-validators-upgraded
```

At each voting round, take the CP34 cell hash, validator indices and key IDs
from the same finalized block. Sign with each key listed in that set using the
command in [Configuration proposals and votes](#11-configuration-proposals-and-votes).
Check the recorded proposal and its vote weight. After adoption, record the
masterchain block ID and inspect the final parameter value before proceeding.

Use `getconfigfrom BLOCK 8 19 32 34 35 36 37 49 50` in a lite client anchored
to the rehearsal chain. To obtain `SET_ID_HEX`, save that block's config with
`saveconfig config.boc BLOCK`, then run this Fift script with `config.boc` as
its first argument. It prints the representation hash of the CP34 cell.

```fift
34 $1 file>B B>boc 32 udict@ not abort"CP34 missing"
ref@ hashu 256 u>B Bx. cr
```

1. Adopt `admit-both.boc` as CP49. Confirm mask 3 and record the first block
   where a finalized state shows it.
2. Select one seat and an election date before registering that seat. Generate its successor using
   `tos-pq-consensus-key generate NEXT.seed --algorithm mldsa87` and read back
   its public identity with `tos-pq-consensus-key show NEXT.seed --algorithm mldsa87`.
   Use the key schedule in [the rotation procedure](#8-rotate-the-consensus-key)
   to keep the old key serving the active set and make the successor sign the
   stake for that election. Keep the same staking account. Verify the Elector
   receipt, the successor's suite and key ID in CP36, and then its activation
   in CP34. Verify finality through the handover and a proposal vote signed
   by the successor once it is active. Repeat one seat per election.
3. After CP34 and CP36, including any temporary sets in CP35 or CP37, contain
   only suite 6, adopt `freeze-44.boc` as CP50. Verify that the Elector's
   acknowledgement for the same sequence and mask is committed before
   proposing `admit-87.boc` as CP49. A pending election can delay the
   acknowledgement until its accepted 44 candidates clear.
4. After confirming CP49 mask 2, adopt `clear-freeze.boc` as CP50. In the next
   election check the outcome of a correctly signed 44 stake and a comparable
   87 stake from a test account with an unused transport identity. Record the
   Elector replies and the accepted candidate's key ID. Retain the public
   identities and old proofs. Keep private keys needed by current or previous
   sets and for the lifetime of any open complaint obligations.
5. Restart an isolated verifier from the original genesis anchor. Check that
   it can authenticate the retained all-44 proof, a mixed-set proof, and a proof
   after retirement. Compare finalized block IDs from independent nodes across
   each boundary. A running validator's local height alone does not establish
   that a verifier can follow all three epochs.

## Exit statuses at a glance

| Program | Status | Meaning |
|---|---|---|
| `validator-engine` | 2 | option error, both cleanup flags given, or `<db>/config.json.lock` held by another process |
| `tos-pq-consensus-key bind-node` | 1 / 3 | refused, nothing written / written but not confirmed durable |
| container entrypoint | 4 | validator role refused (see [docker/README.md](../docker/README.md#run-a-validator)) |
