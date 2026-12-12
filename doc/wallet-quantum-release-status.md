# Quantum wallet release status

Updated 2026-12-12. The self-pay section below is current. The sections from
"Module and fee-vault design (being retired)" onward describe the earlier
module/fee-vault design; they and their evidence keep their recorded source
boundaries (pre-merge continuation of 2026-10-06, updated 2026-10-22).

## Direction

The **self-pay Quantum wallet** pays its own fees and accepts PRIMARY and
RESCUE external messages directly, one transaction per operation. PRIMARY uses
ML-DSA-44 in v1, ML-DSA-87 in v2, and ML-DSA-65 in v3. The v2 and v3 profiles
require protocol v17. All three use SLH-DSA-SHA2-128s for RESCUE. See the
[self-pay ABI and gas requirements](wallet-quantum-self-pay.md). The
module/fee-vault design below is being retired: its only
external entry, the LMS fee vault, admits RESCUE requests only (PRIMARY is
refused with 1818) and at most four fee-paid externals per vault per hour, and
no product depends on it. Its source notes, including the fee vault's
NOT RELEASE READY note, leave the tree with that code.

## Self-pay wallet: current state

The original self-pay wallet is merged into main. The release gates below apply
to the self-pay profiles, including the v3 candidate.

- **Merged.** PR [302](https://github.com/tosnetwork/tos/pull/302) was merged on
  2026-10-26 as `6d9271292` after third-party review and CI. PR
  [312](https://github.com/tosnetwork/tos/pull/312) exposes its public state in
  the explorer RPC; PR [315](https://github.com/tosnetwork/tos/pull/315) adds
  transaction receipts.
- **Clients.** The iOS and Android wallets released as v1.0.4 (2026-11-03) use
  the self-pay wallet. Their acceptance ran against local chains and
  simulators, not physical devices or production signing.
- **Gas.** ML-DSA-44 verification is charged like Ed25519 since PR
  [283](https://github.com/tosnetwork/tos/pull/283) (`df37dac54`). Local
  measurements: PRIMARY execute 13,269 gas; RESCUE execute 19,546.
- **Admission.** Node external-message admission follows the upstream
  limits (PR [272](https://github.com/tosnetwork/tos/pull/272), `ea95763ec`);
  the separate work budget stays opt-in and off. The public testnet runs at the
  20,000 basechain external gas credit.

Open before release:

| Gate | What remains |
| --- | --- |
| Independent review | Independent source and cryptography security review of the self-pay contract and its client signing paths. |
| Mainnet namespace | The production AUTH namespace (ConfigParam 48) for mainnet is not chosen yet. |
| Operator path | A `tosctl` build with `pq-wallet` can create each profile with `wallet create --type quantum`, restore it with `wallet self-pay-restore`, and sign or broadcast with `wallet self-pay-send`. A prefunded wallet deploys with its first successful payment. Broadcast requires an explicit network pin. V3 awaits final isolated-chain acceptance and release approval. |
| Live network | A public-testnet acceptance of PRIMARY execute, RESCUE execute, invalid signature, stale nonce or epoch, expired deadline and underfunded wallet has not run yet. |
| Devices | Physical-device and production-signing acceptance of the mobile clients. |
| Activation | Explicit approval of the self-pay wallet as the deployed default. |

Left in place, as a separate decision: version 16 still enables the LMS fee
features the retired fee vault needed. These are the `LMSCHECKFEEHASH`
instruction (F93103), suite 4 of `PQCHECKSIG_SUITE`, and the c7[18]
incoming-import element, together with their tariffs. Self-pay uses none of
them. Version 16 is the genesis version and these features are live on running
chains, so removing them changes the VM and needs a new global version or a new
genesis. Retiring the fee-vault contracts does not touch them.

## Module and fee-vault design (being retired)

### Current state

The module/fee-vault Quantum wallet is **merged into main but not released**.

- **Merged.** PR [138](https://github.com/tosnetwork/tos/pull/138) was merged on
  2026-10-08 as `dac83b644`. The Falcon-512 AUTH module, PR
  [131](https://github.com/tosnetwork/tos/pull/131), was merged on 2026-10-03 as
  `4bd0ae3e4`; its profile is experimental (see [Falcon profile](wallet-falcon-fndsa.md)).
- **Wallet design.** A V5R1-equivalent wallet in workchain 0 with an ML-DSA-44
  PRIMARY key and an SLH-DSA-SHA2-128s protection and recovery key. READY and
  REQUIRED remain distinct. The LMS fee profile authorizes the specified fee
  classes and grants no wallet asset authority.
- **Not approved.** Merging is not release approval. Production custody,
  default activation and deployment remain unapproved; the fee vault source
  (`crypto/smartcont/wallet-quantum-fee-vault.fc`) still carries its NOT
  RELEASE READY note.

Changes on main since the merge that affect the wallet:

| Change | Effect |
| --- | --- |
| PR [226](https://github.com/tosnetwork/tos/pull/226) (`a103efa12`, 2026-10-16) | Every feature, including the PQ suites, the LMS fee-hash instruction and `c7[18]`, opens at global version 16, the genesis version. ConfigParam 48 (AUTH policy) is mandatory from version 16, so a genesis needs an explicit AUTH namespace. |
| PR [266](https://github.com/tosnetwork/tos/pull/266) (`37768f0bb`, 2026-10-21) | The basechain external gas credit is 20,000 in genesis and in the Rust defaults; the masterchain credit stays 10,000. |

Still open beyond the release gates:

- **Operator path.** `tosctl wallet-pq` creates keys with a 24-word backup,
  prepares identities, restores, inspects and signs offline. It does not
  deploy a wallet or broadcast; deployment exists only in the JS SDK and test
  scripts. Adding deployment and submission to tosctl was decided on
  2026-10-21 and is not implemented yet.
- **Live network.** No public-network test of the authorization modes (valid,
  invalid primary, invalid rescue, underfunded module, stale authority) has
  passed yet.

The pre-merge continuation started from `8251ca8679f5212bf7325d3ee0ae46a9994584c8`.
Its result indexes bind their actual working-tree sources by SHA-256; they do
not relabel earlier runs as final-head CI. The
[implementation record](wallet-quantum-implementation.md) retains earlier results
at their own source boundaries.

### Release gates

| Gate | Current implementation and evidence | Remaining acceptance boundary |
| --- | --- | --- |
| R0 | A reproducible candidate bundle includes ordinary wallet/module/vault code, exact source, ConfigParams, TL-B, opcode/error definitions, SDK codecs and available public crypto/KDF/wire vectors. Changes to code, file set, configuration identity and review status have semantic controls. | Authenticate the final deployment namespace and complete release bundle; complete the required vector inventory and independent review. A locally supplied code pin or reproducible candidate is not release approval. |
| R1 | Both VM implementations, fixed H20/W4 fee verification and the actual generated version-18 profile have local transaction evidence. Thirty-one selected successful fee requests have matching G−1/G and historical 10,000 controls. | Complete ACVP/interop, re-signed legal maximum inputs, cold/adversarial envelopes, hardware pricing and final-head architecture CI. Selected paths are not a universal bound. |
| Quantum | Full V5 action engine, strict PQ-only receiver, immutable module/vault pairing, monotonic retirement and same-wallet successor installation. The current selected generated-config corpus has 138 matching transactions, plus 19 PRIMARY/SLH module-delivery transactions. | Revalidate every required design and gas boundary on the frozen release; finish the legal maximum-input and failure matrices. Keep activation separate from test configuration selection. |
| R3 | Rust SDK/CLI custody, durable journals, staged deployment, dual POP receipts and migration are implemented. Local native execution covers two consecutive installed-route promotions, encrypted restarts, exact retries and recipient payments. Fourteen guard groups exercise tuple/checkpoint binding, retained journals/history, portable export and capacity preflights. | Complete deployed proof acquisition, funding/readiness/finality, full device-loss acceptance and iOS/Android integration. Local test adapters and public fixture custody do not establish those production workflows. |
| R4 | PR 138 was merged on 2026-10-08 (`dac83b644`); merging is not release approval. Rescue and admission workflows retain their evidence artifacts. | Relevant final-head CI, independent source/crypto security review, dependency acceptance and explicit deployment/default-switch approval. |

### Configuration and protocol versions

| Selection | Version | Basechain credit | Masterchain credit | Meaning |
| --- | --- | --- | --- | --- |
| New canonical genesis and Rust defaults | 16 | 20,000 | 10,000 | Default profile for newly generated configurations |
| Explicit generated admission candidate | 16 | 20,000 | 10,000 | Same credit; requires the frozen AUTH namespace; basechain transaction/block gas limits are 2,000,000/20,000,000 |

`BlockchainConfig::with_config` loads the actual generated cells.
`default_with_global_version(16)` selects the unified instruction baseline and
20,000 basechain credit. The native external-message emulator uses CP20/CP21
when configuration is supplied; without it, the basechain/masterchain credit
defaults are 20,000/10,000. Explicit VM limits still override this selection.
Deriving the limits from CP20/CP21 is a deliberate divergence from the inherited
emulator, which grants every external message a fixed 1,000,000 gas and 10,000
credit. Two consequences for callers: a raw c7 whose address slot holds neither
a null entry, an empty slice nor an internal address with a 256-bit account
(`addr_std` with or without anycast, or a 256-bit `addr_var`) is refused for an
external run — `addr_none`, a truncated address or a non-slice entry — where the
inherited emulator would execute it at the fixed credit (no in-tree caller
supplies such a context; a null or empty slot means no address and the Args
workchain applies); and the emulator's credit is
`min(credit, limit)` without regard to the account balance, whereas a real
transaction also bounds gas by the balance, so emulator acceptance is necessary
but not sufficient for on-chain acceptance of a poorly funded account.
The generated-configuration tests also compare the cached price threshold;
the loading control injects a historical 10,000-credit fallback so it still
fails at the candidate credit assertion after the default change.

Existing chains retain their installed configuration. Historical receipts and
BOCs retain their measured profiles. These defaults do not authorize a public
network launch: admission work protections, release acceptance and activation
approval remain prerequisites.

G01's configuration-selection semantics are explicit. Its publication and
activation condition remains open: approved release configuration and published
client defaults must be selected together after the required gates. Generating
a BOC does not alter a running network.

Every native and Rust introduction gate is at version 16, the genesis version:
suite/ML-DSA, the fixed LMS fee-hash operation, the `c7[18]` import context and
both dedicated and generic Falcon paths. Version controls prove refusal at 15 and
acceptance at 16. New ordinary and Quantum candidate Genesis configurations
also use version 16, including mandatory ConfigParam 48 and its explicit AUTH
namespace. Historical version-18 measurements below remain evidence of the
original measured configuration; they are not relabelled as version-16 results.

### Selected generated-config transaction evidence

The unchanged generated ConfigParams BOC is the baseline. Each G−1/G probe is
explicitly a credit-only variant; the historical control uses 10,000. Other
configuration parameters and gas-price fields are preserved.

| Profile | Matching transactions | Successful fee externals | Largest minimum credit G | Largest complete fee-vault gas |
| --- | --- | --- | --- | --- |
| AUTH | 26 | 6 | 12,600 | 14,641 |
| PRIMARY POP | 24 | 6 | 13,190 | 15,231 |
| SLH POP | 24 | 6 | 13,190 | 15,231 |
| Recovery | 64 | 13 | 13,515 | 15,556 |

All 31 selected fee externals match across both VMs at G−1, G and historical
10,000. Over-credit rejection returns no committed transaction or account
update. Recovery exercises actual recipient data/balance changes and old-route
refusal. Deleting lock or migration handling in a private compiler copy fails
the corresponding state assertion.

The additional module-delivery run has 15 transactions using the unchanged
candidate and four using a separately identified ConfigParam 48 retirement
control. The actual recipient-update deletion fails its delivery assertion.
The original diagnostic run remains supported and also passes its 19 cases.
These internally funded inputs are test fixtures, not a live PRIMARY payer or
network deployment result.

The selected 15,556 full fee-vault gas maximum and 13,515 minimum credit maximum
measure different boundaries. Neither is a universal maximum or the complete
SLH module/recipient transaction cost. See the
[current corpus evidence](../test/wallet-quantum/release-corpus-20261006.json) and
[G01–G15 coverage ledger](../test/wallet-quantum/RELEASE_CORPUS.md).

### Node admission scope

The real checker sets `stop_on_accept_message=true`; ACCEPT and a successful
SETGASLIMIT stop that checker execution. Full post-ACCEPT transaction execution
has a different gas bound. The earlier 436 checker / 116,106 full-transaction
probe demonstrates that distinction at its recorded source, not a CPU rate.

The generated-state harness preserves the entire canonical version-18
ConfigParams and special-account list while adding synthetic funded ordinary
accounts and a shard descriptor. The configuration dictionary root is
`afef08859af185ea675446c6570db8b41a3639e467989eda26553527348d0726`,
matching the transaction corpus. All six local Clang Release cases pass through
the actual pool/checker path: ACCEPT, SETGASLIMIT and insufficient SETGASLIMIT
in both workchains. This probe stops at 3,932 gas for ACCEPT and 4,004 for
SETGASLIMIT. A limit of 1 refuses after 4,004 actual VM gas and 82 steps even
though the outward failure diagnostic reports `gas_used=0`; that field does
not indicate zero admission work.

Four independent source controls remove the stop flag, select the wrong
workchain's prices, skip shared charging, or ignore the SETGASLIMIT operand.
Their nine targeted executions compile and fail the intended semantic
assertions. Every restoration passes all six checker tests. The final pool
14, budget 11, manager 1, options and CLI profile/refusal checks also pass.
See [the generated-state index](../test/wallet-quantum/generated-checker-20261006.json)
for source, binary and trace identities. These are local source-bound results;
the relevant final-head architecture CI is still required.

Actual HTTP/ADNL listeners, a live state database, mixed attacker/recovery
traffic, cold-state CPU/RSS, p95/p99, hardware-calibrated rates/bursts and
supported-profile rollout remain open. Local work-budget rejection must remain
separate from block consensus validity. See
[admission implementation and controls](../test/wallet-quantum/ADMISSION_WORK.md).

### Design acceptance coverage ledger

All owner design IDs remain in scope. A row lists work that can be reviewed;
it does not mark the entire requirement passed at this head.

| Design tests | Reviewable work | Remaining scope |
| --- | --- | --- |
| T01–T05 | Native/Rust suite runners, public vectors, parser/charging controls and generated-config transactions | Full pinned ACVP and independent interop, all input boundaries, worst-supported pricing and final-head coverage |
| T06–T08 | PQ-only role/kind/policy/retirement matrix and delayed PRIMARY refusal | Complete final frozen-release matrix and guard sensitivity |
| T09 | Separate KDF roles, native mnemonic vectors, encrypted custody and key POP APIs | Independent backup ceremony and integrated production recovery acceptance |
| T10–T11 | Strict identity validation and atomic same-wallet successor installation | Complete final-head failure, purge, counters and all-branch rejection matrix |
| T12 | Actual native/dual-VM wallet and recipient fixtures; SDK/CLI orchestration | Full client creation-to-spend lifecycle, iOS/Android, both architectures and live network execution |
| T13 | Canary explicitly deferred by design | Preserve its later release gate; no canary or bounty-support claim |
| T14 | Parser/VM controls and stated trusted-consensus assumption | All-entry fuzzing and explicit governance/dependency acceptance |
| T15–T18 | Lock/counter/TTL/workchain, retirement and canonical pairing tests | Complete final-release StateInit and policy/rotation matrix |
| T19–T20 | Funded dual POP, authenticated receipt API, fresh challenges and staged migration | Deployed proof acquisition, funding/readiness/outage handling and complete recovery drill |
| T21 | Exact selected fee G−1/G and unchanged-candidate replay; old 10,000 refuses | Complete legal maximum-input pre-ACCEPT fit and approved deployment profile |
| T22–T24 | Suite parity, fixed H20/W4 encoding, slot/terminal tests and V5 coexistence controls | Full final-head VM/mobile coverage and release/default-switch approval |
| T25 | Durable journal/cache, exclusive ownership, restore barriers and rejection of active/retained fee keys | Complete historical/cross-wallet provenance, remote clone/old-device behavior and power-loss coverage; public history is not an unforgeable global registry |
| T26–T27 | Real fee/action/bounce, paired preparation, dual POP and staged migration | Complete accepted-failure, reserve/setup, exhaustion and rollover matrix on the frozen profile |
| T28 | Mnemonic-derived H20 reconstruction, encrypted restore and exact cached retry components | Integrated loss drill with authenticated live state, competing devices, reserve/readiness and purge/fresh-tree handling |

### Evidence and CI interpretation (pre-merge, 2026-10-06)

This section records the pre-merge review of PR 138. The completed CI for continuation head
`18349b79b401d249db0c464d99d81b7218f1f33b` establishes the following source-bound
results. It also identifies four integration issues addressed by the follow-on
changes; these results do not certify a later commit.

| Workflow at `18349b79` | Observed result and follow-on change |
| --- | --- |
| [External admission work boundaries](https://github.com/tosnetwork/tos/actions/runs/37486477919) | Both architectures passed, including the generated-state checker controls. |
| [Quantum genesis and trusted-state validation](https://github.com/tosnetwork/tos/actions/runs/37486477477) | Both architectures passed. |
| [Experimental rescue context parity](https://github.com/tosnetwork/tos/actions/runs/37486477438) | x86 completed successfully. ARM passed the client migration and 14 rotation guard groups, then exceeded its explicit 150-minute job timeout while building the native ingress target. The follow-on matrix permits 180 minutes on ARM and preserves 150 on x86, with all steps retained. ARM's unexecuted ingress and tail checks remain unpassed at this head. |
| [Lint](https://github.com/tosnetwork/tos/actions/runs/37486477783) | The Clang 21 strict full build passed. Hygiene failed on 13 C++ formatting diffs; the skipped Python check concealed nine additional Ruff formatting diffs. The follow-on edits use those exact formatter versions and preserve Python ASTs and mutation anchors. This job tested merge `7f5891dd5ba886aa55b9e452bf44adc78c64e93b`. |
| [Falcon wallet AUTH](https://github.com/tosnetwork/tos/actions/runs/37486477573) | ARM's selected steps passed. x86 reached the disposable version-19 genesis without the required AUTH network tag, so its four real-chain delivery cases did not run. The launcher now accepts an explicit 32-byte namespace; the workflow supplies a public test value. Existing genesis version/tag guards remain in force. |
| [Smart contract sandboxes](https://github.com/tosnetwork/tos/actions/runs/37486477855) | The agent-account suite reported 30 passed and one failed at merge `7f5891dd...`. Its old eight-cell fixture expected an oversized external import to enter the VM. The revised test requires the exact import rejection, unchanged account state and successful reuse of the original signature after restoring limits. |
| [Source hygiene](https://github.com/tosnetwork/tos/actions/runs/37486477436), [Branch PQ chain and Python tests](https://github.com/tosnetwork/tos/actions/runs/37486477843), [tosctl service](https://github.com/tosnetwork/tos/actions/runs/37486477930) | Reported success at this continuation head; retain their own tested checkout boundaries. |

The ARM timeout budget is based on one observed run, not a measured upper bound
or an ARM completion result. The [timeout receipt](../test/wallet-quantum/ci-rescue-timeout-20261006.json)
preserves the explicit check annotation and separates completed work from the
unexecuted tail. The [format lineage](../test/wallet-quantum/format-lineage-20261006.json)
preserves the earlier source hashes instead of rewriting historical evidence.
Refreshing the candidate manifest changes only the formatted `native.py` entry:
all code/configuration identities and the other 73 files reproduce unchanged,
and all 18 bundle outcomes pass again. See the
[explicit refresh record](../test/wallet-quantum/review-format-refresh-20261006.json).

The follow-on normal native build uses Clang 18 Release with QUIC enabled and
Werror disabled. Options, 11 budget tests, 14 pool tests, one manager test, six
generated-state checker cases and five CLI boundaries pass. This is separate
from the parent-head Clang 21 Werror CI result. No historical C++ source controls
were recounted in this normal run; see the
[format baseline index](../test/wallet-quantum/ci-format-baseline-20261006.json).

The oversized external fixture does not cover the contract's post-accept exit
1713. The separate internal-AUTH test
`test_module_request_rejected_after_acceptance_is_consumed_not_bounced` retains
that reachable boundary. Launcher and sandbox regression evidence, source
controls and real-chain execution scope are recorded in the
[integration index](../test/wallet-quantum/ci-launcher-sandbox-20261006.json).
The final local namespace suite passes all eight tests, including the actual
launcher entrypoint. The agent-account sandbox passes all 31 tests and requires
one successful recipient VM transaction with the expected deployed code on
retry. Four Python source controls, one external-import Rust control and one
private native FunC control each reach their named assertion after successful
parsing or compilation; restoring the original source returns the respective
eight-test, 31-test and one-test baselines to green. The rejected full-suite
Python mutation attempt with a fixture setup error is excluded from these
semantic-control results.

The disposable chain now creates a real version-19 genesis and passes all four
Falcon live cases (FunC/Tolk, modes 2 and 3), including actual recipient balance
changes, nonce 1 and replay exit 1804. Its public genesis confirms namespace
`0x46` repeated 32 times and global ID 3. This operator-controlled chain is
separate from the version-18/global-ID-1/namespace-`0x42` reviewed candidate and
does not establish production checkpoint authentication or release pricing.
These executions used the working-tree overlay on `18349b79`; their indexes
bind the exercised source bytes and do not label the unmodified parent as
passing. Final restored static checks pass for all 194 selected Python files
and the Rust workspace.

The [closeout index](../test/wallet-quantum/ci-closeout-20261006.json) maps each
changed boundary to its required checks and retains the observed parent-head
workflow conclusions.

| Changed boundary | Required validation |
| --- | --- |
| C++ formatting and admission option/checker paths | Changed-line Clang formatting, strict build, normal native tests and relevant admission/rescue architecture jobs |
| Python formatting and the frozen compiler adapter | Pinned Ruff checks, AST/anchor equivalence, independently rebuilt candidate and rescue bundle controls |
| Localnet namespace parsing and actual launcher entrypoint | Namespace regression tests and their semantic controls; Falcon's disposable version-19 chain and real delivery cases |
| External import size rejection and signature retry | Agent-account sandbox suite and the import-guard sensitivity result; contract sandbox CI |
| ARM job time budget | Complete rescue architecture jobs with the original checks retained |

On a pull request, the rescue and admission workflows check out the PR's actual head SHA. Their
source-mutating controls must run sequentially; a build failure is never a
semantic red result. Generated-config transactions and the new PRIMARY and
review-bundle checks are wired into rescue CI. Other repository workflows may
continue testing merge compatibility.

Previous successful runs and the handoff-head runs are historical evidence once
new code is pushed. Queued, running or cancelled jobs do not certify the final
head. During review, the body of PR 138 recorded its current head and observed workflow states.
Large public trees, custody journals and repeated raw logs are not committed.
Small indexes retain source hashes, commands and targeted failure receipts;
rescue CI artifacts have 14-day retention and admission artifacts have 90-day
retention. A scratch path alone is not a durable independent evidence source.

The earlier V5R1 compatibility audit remains pinned to its own source: 266
cases and three semantic controls, with frozen code hash
`47527d7483a0d15309661a8328539150bf35b496776c62eb60485af5211c9a9d`.
See [that historical audit](../test/wallet-quantum/current-compatibility-20261006.json).
Earlier manifest-runner and serial fee-journal CI repairs remain in their
linked implementation records; they do not replace the current gates.
