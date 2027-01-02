# TOS Upgrade Process

Version: v1.0

## 1. Purpose

This document defines how TOS introduces, reviews, stages, deploys, and rolls back changes to protocol behavior, public APIs, and operator-facing surfaces.

It answers the questions that operators and integrators must be able to resolve before any upgrade:

> What is changing? How will it affect me? How long do I have to prepare? What happens if it goes wrong?

This document is the operational counterpart to [tos-release-policy.md](tos-release-policy.md), which defines stability levels and compatibility promises. This document defines the process that enforces those promises.

This document complements:

- [tos-release-policy.md](tos-release-policy.md) -- stability levels, compatibility windows, deprecation policy
- [tos-standards-map.md](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/tos-standards-map.md) -- which surfaces are standards and who owns them
- [ai-actors.md](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/ai-actors.md) -- AI actor workflow direction

## 2. Change Categories

Not all changes carry the same coordination burden. TOS classifies changes into three categories, each with distinct review, staging, and deployment requirements.

### 2.1 Protocol Changes

Protocol changes affect consensus, execution, or on-chain governance rules. They require validator set coordination because nodes running incompatible protocol versions cannot reach consensus.

Examples:

- consensus rule changes (block validation, shard splitting, message routing)
- new TVM opcodes or changes to existing opcode behavior
- config parameter modifications (validator set size, election parameters, gas limits)
- new or modified system contracts (elector, config, minter)
- changes to the block or state serialization format
- changes to proof structure or validation logic
- native task, agent, service, or verifier contracts that become part of a protocol-governed workflow

Protocol changes are the highest-risk category. A botched protocol change can halt the network.

### 2.2 API Changes

API changes affect the JSON-RPC surface that wallets, backends, explorers, and SDKs depend on. They range from safe additive changes to high-risk breaking changes.

**Backward-compatible (low risk):**

- new JSON-RPC methods
- new optional fields in existing responses
- new error codes for previously undocumented failure modes
- new agent, task, service, verifier, or workflow inspection methods

**Breaking (high risk):**

- removal of existing JSON-RPC methods
- removal or renaming of response fields
- changes to the meaning of existing response fields
- changes to error code values or semantics
- behavior changes behind unchanged method names (silent drift)

Silent drift is the most dangerous form of API change because consumers cannot detect it programmatically. Any change to method behavior that could cause a correct consumer to produce wrong results must be treated as breaking.

### 2.3 Operator Changes

Operator changes affect the `tosctl` CLI, node configuration, service management, or key management workflows that validators and infrastructure teams depend on.

**Additive (low risk):**

- new `tosctl` subcommands
- new optional config fields with safe defaults
- new diagnostic or inspection commands
- new `tosctl` commands for agent accounts, task contracts, service actors, or verifier workflows

**Breaking (high risk):**

- removal or renaming of `tosctl` subcommands or flags
- changes to config schema that invalidate existing config files
- changes to key management workflows (key paths, formats, rotation procedures)
- changes to service management behavior (startup, shutdown, signal handling)
- changes to machine-readable output format (JSON output shape changes)

### 2.4 AI Actor Workflow Changes

AI actor workflow changes affect agent account contracts, task escrow contracts, service actors, verifier actors, workflow message formats, and the SDK or CLI surfaces that operate them.

**Additive (low to medium risk):**

- new experimental task message types
- new optional metadata fields
- new verifier evidence reference formats
- new read-only inspection commands

**Breaking or high risk:**

- changes to task settlement semantics
- changes to agent spending-limit interpretation
- changes to service actor authorization checks
- changes to verifier decision meaning
- changes that make an existing workflow replayable, unbounded, or unauditable

Any workflow change that can move funds, accept results, reject results, or alter task ownership must receive security review before release.

Required AI actor upgrade evidence:

- updated message catalog when message fields or opcodes change
- updated contract guidelines when state or settlement behavior changes
- updated threat model when trust boundaries change
- updated testing matrix when a new lifecycle path is introduced
- local testnet evidence for restart, catch-up, and workflow reconstruction

## 3. Stability Levels

Every public surface affected by a change has a stability level defined in [tos-release-policy.md](tos-release-policy.md). The stability level determines the compatibility obligations that apply to changes.

### Level 1 (Stable)

The surface is part of the canonical TOS path and may be relied on by serious ecosystem users.

- Breaking changes require a deprecation window of at least 2 release cycles.
- A migration guide must be published before the breaking change ships.
- Compatibility review is mandatory before release.

### Level 2 (Supported)

The surface is supported and intended for real use, but may still evolve materially.

- Breaking changes require documentation and owner review.
- A deprecation window of at least 1 release cycle is expected.
- Migration notes must be published when changes materially affect real users.

### Level 3 (Experimental)

The surface exists for testing and iteration, not broad dependency.

- May change or disappear without a formal deprecation window.
- Changes must still be recorded in release notes or experimental notes.
- Must not be presented as the canonical path.

## 4. Change Process

Every change to a public surface follows a five-stage process: proposal, review, staging, release, and deprecation (when applicable). The depth of each stage scales with the risk of the change.

### 4.1 Proposal

The author creates a proposal document in `doc/proposals/` describing:

- **What changes.** Precise description of affected methods, fields, commands, config parameters, or protocol rules.
- **Why.** Rationale for the change. What problem does it solve? What happens if it is not made?
- **Compatibility impact.** Which consumers are affected? Is the change additive or breaking? Which stability levels are involved?
- **Migration path.** What must consumers do to adapt? Can the old and new behavior coexist during a transition period?
- **Affected stability levels.** Explicit list of surfaces and their current stability levels.
- **Rollback plan.** How the change can be reverted if deployment fails or causes unexpected problems.

For low-risk additive changes to Level 2 or Level 3 surfaces, the proposal may be abbreviated to a section in the pull request description rather than a standalone document. For protocol changes and breaking changes to Level 1 surfaces, a standalone proposal document is required.

### 4.2 Review

Every change proposal must pass the relevant reviews before staging:

- **Compatibility impact review.** Which consumers are affected? Wallets? Operators? Indexers? SDKs? The reviewer must identify concrete downstream impact, not abstract risk categories.
- **Security review.** Required for all protocol changes and any change that affects signing, key management, or permission semantics.
- **API contract review.** Required for any change to JSON-RPC method names, request/response shapes, error codes, or behavior. Must verify that the change is consistent with the OpenAPI spec (`doc/openapi.yaml`).
- **Operator workflow review.** Required for any change to `tosctl` commands, config schema, or service management behavior.
- **Owner approval.** The owner of the affected standards family (as defined in [tos-standards-map.md](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/tos-standards-map.md)) must approve the change.

### 4.3 Staging

All changes must be deployed to testnet before mainnet. There are no exceptions for "trivial" changes.

**Minimum staging requirements:**

| Change category | Testnet duration | Test requirements |
|---|---|---|
| Protocol changes | At least 1 full validation cycle | 4-node testnet consensus validation; must demonstrate that upgraded and non-upgraded nodes handle the transition correctly |
| API changes | At least 1 testnet deployment cycle | Must pass the full JSON-RPC regression suite |
| Operator changes | At least 1 testnet deployment cycle | Must pass the affected `tosctl` workflow tests |

**Additional staging requirements for protocol changes:**

- Demonstrate mixed-build operation before activation, and the expected stop of unsupported builds after activation. Upgrade every consumer before activating a consensus protocol version on a live network.
- Demonstrate that the rollback path works if the upgrade must be reverted.
- Verify that the config parameter voting mechanism correctly activates the change at the intended block or time.

### 4.4 Release

The release mechanism depends on the change category.

**Protocol changes:**

1. Binary containing the new protocol logic is released and made available to every consumer.
2. Every validator, full node and finality-proof verifier upgrades its binary. The new protocol logic remains dormant until activated.
3. A config parameter proposal is created with `tosctl vote offer create` (see [section 7](#7-config-parameter-changes)).
4. Validators vote with their consensus keys (`tos-pq-vote config`).
5. When the proposal has passed the number of voting rounds ConfigParam 11 requires, the config parameter change takes effect and the new protocol logic activates.

This two-phase approach separates binary deployment from activation. It requires readiness checks for every consumer before voting.

Between steps 2 and 3, inspect the build commits reported by `liteServer.getNodeBuildRecords`; see "For operators" in [node-build-record.md](node-build-record.md#for-operators). Its `supported_version` field is the global version from ConfigParam 8, not the consensus protocol version from ConfigParam 30. Map each reported build commit to its consensus support. Records are self-reported and do not establish readiness of unreported full nodes or proof verifiers.

### Activating a consensus protocol version

The four-validator loopback transition is exercised by
`test/integration/pq_mixed_election_rehearsal.py --protocol-upgrade`. A separate manual
run also checks a partial upgrade and recovery, using a pre-upgrade build:

```sh
PYTHONPATH=. uv run python test/integration/pq_mixed_election_rehearsal.py \
  --build build --protocol-upgrade --legacy-build "$BASE_BUILD" \
  --out build/protocol-legacy-recovery
```

`BASE_BUILD` must contain the validator executable from a revision supporting only
protocol versions through 2. The script records the old node's unsupported-version
refusal and stationary head, checks that the other three validators keep finalizing,
then restarts the old node with the current build on the same database. Recovery passes
only when that node catches up and its seat signs a later certificate. Output directories
must be new. The PID record includes both incarnations of the restarted node.
This stays a manual run because it needs two builds; CI runs the ordinary transition
with four current validators.

Before voting to raise either ConfigParam 30 entry, every validator, full node
and program that verifies finality proofs must run a build supporting the target
version. This includes embedded verification libraries. Confirm readiness by
build commit, not the global `supported_version` field of node build records.
Keep canonical genesis at version 2; installing a build supporting version 3
does not itself activate version 3.

Before any live vote, the actual operator tool must successfully round-trip
ConfigParam 30 proposals containing version 2 and version 3, preserving each
proposal's cell hash through decoding and re-encoding. Test both masterchain and
shard entries. Both successful round trips are prerequisites to voting; do not
bypass value checks to submit a proposal. The `tosctl` on this revision cannot
perform these required round trips yet. Wait for the separate ConfigParam 30
codec update and verify it with the operator tool that will submit the vote.

A build that does not support the activated version cannot validate subsequent
blocks or finality proofs for the affected committee. A shard-only change leaves
masterchain proof selection on the masterchain entry of ConfigParam 30.
If validators with more than one third of the affected committee's weight have
not upgraded, that committee stops finalizing. If the masterchain committee stops,
a vote cannot undo the activation while the masterchain is stopped. These
committee-specific effects do not relax the fleet-wide readiness requirement above.

Rolling back the consensus version requires another vote. It works only while
all nodes run builds supporting both versions and the chain can still finalize
blocks. A binary rollback to a build that lacks the active version is not a
protocol rollback. Rehearse the forward switch and rollback before a live vote.

**API changes:**

1. Binary update containing the new API behavior is released.
2. Operators update their validator-engine binaries.
3. New behavior is available immediately after restart.
4. Release notes document all API changes, with breaking changes highlighted.

**Operator changes:**

1. New `tosctl` version is released.
2. Operators update `tosctl`.
3. Release notes and changelog document all command, flag, and output changes.

**Node binaries:**

Validators upgrade one at a time, keeping the quorum, as described in [Validator.md](Validator.md#recommended-upgrade-procedure). The old process must have exited before the new one starts: the engine holds `<db>/config.json.lock` and a second engine on the same database exits with status 2. Release notes must call out changed defaults; for example, deletion of retired validator consensus databases is on by default and `--disable-validator-consensus-cleanup` turns it off. The operator steps for a post-quantum validator are in [validator-operator-guide.md](validator-operator-guide.md).

**Global config:**

A release refreshes `validator.init_block` with
`scripts/refresh-global-config-init-block.py` to the newest key block that starts
a persistent-state period, is at least one hour old, and has more than eight
hours of persistent-state life left. The first key block after genesis is
compared with the zerostate time, not treated as having no predecessor; only
the input config's init block is exempt from that comparison. If no eligible
block or zerostate timestamp evidence is available, the tool refuses without
writing. Timestamp eligibility does not establish snapshot availability. See
[the operator procedure](validator-operator-guide.md#9-refresh-the-global-configs-init-block)
for source checks and retry guidance. The release authenticates the refreshed
file by digest and attestation; the tool does not authenticate its node.

### 4.5 Deprecation

When a surface is being replaced or removed, the deprecation process applies.

**Level 1 surfaces:**

- Minimum 2 release cycles deprecation window.
- Deprecated surface must continue to function during the deprecation window.
- Deprecated surface must emit runtime warnings (log warnings for API methods, CLI warnings for commands).
- Migration guide must be published at the start of the deprecation window, not at the end.
- Removal only after the deprecation window expires.

**Level 2 surfaces:**

- Minimum 1 release cycle deprecation window.
- Deprecated surface should emit warnings where practical.
- Migration notes must be published.

**Level 3 surfaces:**

- May be removed without a formal deprecation window.
- Removal must be documented in release notes.

**For all levels:**

- Deprecated features must be listed in release notes with the expected removal timeline.
- The replacement path must be documented before the deprecated path is removed.
- Deprecation does not mean abandonment -- the deprecated surface must remain functional until removal.

## 5. Rollback

Every change must have a rollback plan before deployment. The plan must be documented in the proposal and tested during staging.

### 5.1 Protocol Change Rollback

- Revert the config parameter change via a new validator vote (`tosctl vote offer create` to propose the revert, then votes signed with `tos-pq-vote config`).
- The binary must support both the old and new protocol behavior, controlled by the config parameter, so that reverting the config parameter is sufficient.
- If the binary cannot support both behaviors, the rollback plan must include a binary rollback to the previous version.

### 5.2 Binary Rollback

- Roll back to the previous binary version of validator-engine.
- Operator must verify that the previous binary version is compatible with the current chain state (block height, config parameters).
- Binary rollback does not revert config parameter changes. If both are needed, the config parameter must be reverted separately.

### 5.3 API Change Rollback

- Backward-compatible additions (new methods, new fields) never need rollback. They can be left in place even if unused.
- Breaking changes must have a documented revert plan before deployment. The revert plan must describe how to restore the previous behavior without data loss.
- If a breaking change cannot be cleanly reverted, it must not be deployed without explicit acknowledgment of this risk in the proposal.

### 5.4 Operator Change Rollback

- Roll back to the previous version of `tosctl`.
- Config file changes that are backward-compatible (new optional fields) do not need rollback.
- Config schema changes that invalidate existing files must include a migration script or tool.

### 5.5 Emergency Rollback

In cases involving security vulnerabilities, consensus failures, data corruption, or network-halting bugs:

- The core team may execute a rollback within hours without completing the full proposal process.
- The emergency action must still be documented after the fact, including: what was reverted, why, what the impact was, and what follow-up is planned.
- Emergency rollback authority does not extend to permanent changes. Once the emergency is resolved, normal process resumes.
- Emergency handling must not become a routine shortcut for poor planning.

## 6. Communication

Operators and integrators must be able to learn about changes without monitoring source code.

### 6.1 Release Notes

Each binary release must include release notes that identify:

- **New surfaces:** newly added methods, commands, config fields, or protocol features, with their stability level.
- **Changed surfaces:** behavior changes to existing surfaces, with compatibility impact.
- **Breaking changes:** highlighted clearly (not buried in a list of minor changes). Must include: what broke, who is affected, and what to do.
- **Deprecated surfaces:** listed with the expected removal timeline and the replacement path.
- **Removed surfaces:** listed with the reason for removal and the replacement.
- **Migration guidance:** step-by-step instructions for adapting to breaking changes.

### 6.2 Advance Notice

- Protocol changes requiring validator coordination must be announced at least 1 validation cycle before the config vote begins.
- Breaking changes to Level 1 surfaces must be announced at the start of the deprecation window, not at the point of removal.

### 6.3 Post-Incident Reports

- Emergency rollbacks must be followed by a written incident report within 72 hours.
- The report must describe: what happened, what was done, what the impact was, and what changes to the process are needed.

## 7. Config Parameter Changes

Config parameters are the protocol's runtime settings. They control consensus rules, economic parameters, and governance behavior without requiring a binary update.

### 7.1 Mechanism

1. A config parameter change proposal is created and paid for: `tosctl vote offer create --param N` with `--value-boc`, `--value-boc-file` or `--remove`. The proposal's price comes from live ConfigParam 11. A parameter listed in ConfigParam 10 needs `--critical`; a parameter listed in ConfigParam 9 must name the value it replaces (`--bind-current` or `--if-hash-equal`). The proposal must come from a masterchain wallet (`--wallet`, or an external masterchain wallet sending the printed body and value).
2. Validators review it (`tosctl vote offer ls`, `tosctl vote offer diff --hash HASH`) and vote. A vote is signed with the validator's ML-DSA-44 consensus key: `tos-pq-vote config KEYFILE GLOBAL_ID SET_ID_HEX VALIDATOR_ID_HEX IDX PROPOSAL_HEX` prints the message body, which a wallet sends to the configuration contract with enough value to pay for the signature check. `tosctl vote offer cast` does not send post-quantum votes. See [validator-operator-guide.md](validator-operator-guide.md#13-configuration-proposals-and-votes).
3. A voting round is won when validators holding strictly more than three quarters of the current set's total weight have voted for the proposal (exactly three quarters is not enough: the contract starts the round at floor(3W/4) remaining weight and requires it to go below zero). The proposal passes after the number of won rounds, and fails after the number of lost rounds, that ConfigParam 11 sets (separately for critical parameters).
4. The new value is installed when the proposal passes; parameters read at a boundary (election cycle, validator set switch) take effect from there.

### 7.2 Parameter Risk Tiers

Not all config parameters carry equal risk. Changes should be scrutinized proportionally.

**Critical parameters (highest scrutiny):**

- Validator set size and composition rules
- Election parameters (stake requirements, election timing)
- Global version (ConfigParam 8) -- activates new protocol features
- Gas limits and fee parameters that affect transaction economics

**Standard parameters:**

- Workchain configuration
- Catchain parameters
- Storage fee parameters

**Operational parameters (lower scrutiny):**

- Validator address updates
- Temporary parameter adjustments within established ranges

### 7.3 Review Expectations

- Critical parameter changes should be accompanied by a proposal document explaining the rationale and expected impact.
- Standard parameter changes should be documented in the vote proposal message.
- All parameter changes should be announced to the validator community before voting begins.

## 8. Current Versioning

TOS does not yet use semantic versioning. The current version identifiers are:

| Surface | Version identifier | Example |
|---|---|---|
| Binary | Git commit hash | `8e4a75a9` |
| API | OpenAPI spec version | `1.0.0` |
| Global execution version | ConfigParam 8 (global_version) | integer version number |
| Consensus protocol version | ConfigParam 30, per masterchain/shard entry | 0, 1, 2 or 3 |

A formal semantic versioning policy may be introduced in Q3. Until then, binary compatibility is determined by the release notes. ConfigParam 8 selects the global execution version; ConfigParam 30 independently selects the consensus protocol version.

## 9. Stability Level of This Document

This process document is **Level 2 (Supported)**.

It is intended for real use by operators and integrators planning for upgrades. It will evolve as TOS governance matures. Changes to this process document follow their own review cycle: proposed changes should be documented in a pull request, reviewed by the core team, and announced in release notes.
