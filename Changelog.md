## 2027.01 Update

Tagged `v2027.01` on commit `e03a7fc1b1cdbf620e2fadc93314a0d35a3cbb07`. It follows `v2026.12` and is the release for the TOS mainnet. It moves overlay traffic and the downloads between overlay peers to QUIC, and no longer serves the download transport that `v2026.12` uses, so every node of a network upgrades together (item 1), and it supports global version 17 (item 2). Release assets are still Linux only, for x86-64 and arm64.

No asset is renamed or removed. Additive: `tos-wallet-tools-linux-x86_64.tar.gz` and `tos-wallet-tools-linux-arm64.tar.gz`, the opt-in quantum wallet tools (item 7).

1. Networking, **breaking**: overlay messages and queries, and the download of blocks, proofs, states and archives from overlay peers, use QUIC streams. The older overlay download path is removed, and validators no longer send full-block broadcasts at finalization. Finding peer addresses through the DHT, and downloads from a configured master node, still use ADNL. A node of `v2026.12` cannot download from a node of this release as an overlay peer, and a successful ping between them does not show that it can. Upgrade validators, full nodes and observers of one network together, and make sure the QUIC UDP port is reachable as well as the ADNL port. Failed outbound connections back off per peer, and half-open inbound connections are capped. A node can relay blocks to the public overlays with `--public-rebroadcast` (off by default) and `--public-rebroadcast-fanout`.
2. Global version 17: `SUPPORTED_VERSION` is 17. From version 17 `PQCHECKSIG_SUITE` accepts suite 5 (ML-DSA-65) and suite 6 (ML-DSA-87), both can be admitted for validator consensus keys by governance, and suite 3 (SLH-DSA-SHA2-128s) charges 9,000 base gas instead of 4,500. Also from version 17, `BLS_G1_MULTIEXP` and `BLS_G2_MULTIEXP` skip the point at infinity: up to version 16 a batch of 2 to 31 operands that contains it can return a wrong result, so a contract that verifies pairing proofs should run on a version 17 network.
3. Consensus: a validator can validate the next block before the parent is stored, so slow storage delays its votes less. This needs the state before the parent to be at hand, and on the masterchain also the parent's finality certificate; otherwise, for example after a restart, it still waits for storage. A storage that is stuck shows up in the finalization backlog. The scans of the dispatch queue and of library publishers in a proposed state stop at the first wrong entry, and the scans of accounts, balances and shards are bounded, so repeated cells can no longer hold them up.
4. Synchronization: a node starting from a recent state opens the imported state reliably. When a part of a state download gets no answer in time, or its idle connection expires, the node asks for that part again up to twice and keeps what it already has; after that, or if the serving peer resets the stream or cannot be reached again, the download starts over. Archive import retries a failed shard download without restarting the whole import, and can prefetch archive files (`--archive-prefetch`, 0 to 4, off by default).
5. JSON-RPC, all read-only: `getVersion` reports the build and role of the answering process; `getBlockProduction` reports the block counters of the validator set at one fixed block, with `stats` null for a member that has no counters in that block's state; `getValidatorNodeInfos` lists the build that validator nodes report about themselves, with `record` null for a member the answering node holds no report for. That report is for display only: consensus does not read it. `--json-rpc-source-budget` gives one source address its own request budget.
6. `tosctl`: post-quantum validator membership is tracked across election terms, and removing a binding that is still in use is refused. The Rust VM's dictionary operations are iterative and check key lengths and dictionary labels more strictly. The explorer indexer reads ahead, paces its reads and can catch up by archive replay. It keeps writing when its database is being read or a commit fails. The `.tos` auction start time is chosen when the contracts are deployed.
7. Quantum wallet tools: a separate archive holds a `tosctl` built with the quantum wallet commands and the matching `tos-proof-verify`. See `doc/wallet-quantum-self-pay.md`. The operator package keeps the default `tosctl`.
8. Hosts: a validator database must be on NVMe storage. `doc/Validator.md` has the current requirements for CPU, bandwidth and ports, and for the hosts that may validate. Supported hosts run Ubuntu 24.04 or 26.04 LTS.
9. Formal checks: Lean proofs cover agreement within one consensus session and the conservation of money in modelled transfers and blocks, and CI compares selected parts of the source with the proved rules. `formal/README.md` states what is proved, what is assumed and what is outside the model.

To verify a download, check it against `SHA256SUMS` and check `release-provenance.json` with `gh attestation verify`, as described under "Attestations" in `doc/tos-release-policy.md`.

## 2026.12 Update

Tagged `v2026.12`. It follows `v2026.11-1` and is the release for the December public testnet. It changes the overlay broadcast boundary, so every node upgrades together (item 2), adds a critical configuration parameter that every validator must support before it is set (item 3), and removes one `tosctl` output format (item 6). The Native Registry stays at its v1 release. Release assets are still Linux only, for x86-64 and arm64.

No asset is renamed or removed. Additive: `LICENSE`, `THIRD_PARTY_NOTICES.md` and `gsl-2.7.1-source.tar`, published once from the x86-64 node build and also present as members of `tos-node-linux-<arch>.zip`; a new build-record line `gsl_package`, and `TOS_STATIC_GSL=ON` in the `flags` line; read the record by line prefix, not by position.

1. Release build: the node binaries link GSL statically, so one release loads on Ubuntu 24.04 and on 26.04, whose GSL libraries have different sonames. The release publishes the corresponding source of the one GSL package version it links, `gsl-2.7.1-source.tar` (the Ubuntu source package of `libgsl-dev` `2.7.1+dfsg-6ubuntu2`), with the licence notices in `THIRD_PARTY_NOTICES.md`. The node build and the AppImage builds refuse any other `libgsl-dev` version. The AppImage tool archives still bundle the shared GSL library. `doc/tos-release-policy.md` records that the attestation identity was confirmed on `v2026.11-1`.
2. Networking: the largest overlay broadcast sent as a single signed broadcast rises from 768 to 4,096 bytes, so an ordinary external message signed with a post-quantum key (about 2.8 KB) is no longer split into FEC parts. Senders change; receivers already accepted simple broadcasts of any size. A version 1 overlay certificate, which carries no flags, now allows FEC broadcasts only if its maximum size is above 4,096 bytes (before: 768), so old and new nodes disagree on a certificate whose maximum size is from 769 to 4,096 bytes; certificates the node issues itself (16 MiB) are unaffected. Upgrade every node together. `doc/Validator.md` now requires `net.core.rmem_max = 33554432` on a node host, because the node's 16 MiB UDP receive buffer is otherwise capped at the kernel default and datagrams are dropped under load.
3. ConfigParam 84, the recognized settlement assets: a validator-governed list, keyed by token master account, of the bridged tokens that settlement contracts accept, with each token's status, decimals, code hashes, origin and per-actor liability cap; a value holds at most 16 entries. It is critical from genesis and absent at genesis, so a new network starts with no recognized asset. **Every validator must run this release before any ConfigParam 84 value is proposed:** a node without the 84 schema refuses the whole configuration and its collator stops. `tosctl vote offer create --param 84` therefore refuses unless `--assume-all-validators-upgraded` is passed, and on a network started before this release it refuses a value until the live ConfigParam 10 lists 84, which needs a critical vote first. `tosctl` decodes ConfigParam 84 and builds or checks a value for a configuration vote, and the JSON-RPC explorer serves it as a typed config parameter.
4. Token bridge: the bridge token wallet supports reported transfers. A payer learns the outcome of each payout (delivered, refused by the receiving wallet, or bounced) as an authenticated report, and refusals stay recorded until cleared. The oracle multisigs may only send bounceable votes, without StateInit and with a bounded value, to an immutable allowlist of masterchain bridges fixed when the multisig is deployed, and no longer depend on a configuration parameter for that check. The source-chain bridge contract has per-token lock caps (total exposure, per lock, per fixed hour and per fixed day), changed only by an oracle vote. A token without caps cannot be locked, so every deployment must set caps for each token before its first lock. The bridge security notes now require a pinned, reviewed release of the exact build instead of external audits; the other pre-production conditions (oracle key ceremony, caps, monitoring, governance activation, canary and production signer) are unchanged. The new wallet code changes every token wallet, minter and bridge address, and the coin bridge's code hash changes because its reward operation now pays the address the vote names. The bridges remain experimental and testnet-only.
5. Token-rail Service Actor (`tos-service-actor-token-v1`): a Service Actor whose calls are funded by a token transfer and whose payouts are reported transfers, admitting only tokens that ConfigParam 84 lists. `tosctl agent service-token` builds, checks and sends its calls and operator operations against the state of one masterchain block. A separate test-only build of each Service Actor (`-test` release manifests) shortens the minimum windows to 600 seconds for test networks; the release builds and their code hashes are unchanged.
6. `tosctl`:
   - `wallet send --valid-until <unix seconds>` sets the signed message's expiry, which must be between 10 and 3,600 seconds after the local clock, checked before the prompt and again before signing. Without the option the expiry is the local clock plus 120 seconds, as before. A V1R3 wallet, whose messages carry no expiry, refuses `--valid-until` and `--build-only`.
   - `wallet send --build-only`, and the `--build-only` of the domain commands, emit `tosctl.wallet-prepared-send.v2`, which always carries `valid_until`. The v1 output is removed: this is a breaking change for anything that reads it.
   - The stake max factor accepts 1.0 to 100.0, like the Fift tool. The default stays 3.0, ConfigParam 17 still caps the effective factor, and the value is now rounded to the nearest encoding instead of truncated.
   - `agent service send` prints the signed wallet message's seqno, expiry and hash before broadcasting it.
7. Fixes: when the ADNL external server refuses an asynchronously completed query, it now closes the connection in order, as the read path already did, instead of stopping at once with answers still queued. The kqueue and epoll pollers skip pending events of a descriptor that is unsubscribed during the same dispatch batch. This fixes an intermittent `validator-engine` crash on macOS, and on Linux a use-after-free when a callback closes another descriptor of the same batch.
8. Platforms: macOS (Apple silicon and Intel), Windows (client tools only), WebAssembly (contract tools) and Android (toslib as a JNI library) build from source and are built in CI; macOS is also tested in CI, while on Windows the client tools are compiled and three of them are only started with `-V` to check the commit they report; nothing is tested there. macOS on Apple silicon is now a permitted validator host, built from source, with the ARMv8 SHA2 backend and the same deployment receipt; `doc/Validator.md`, "macOS validators", has what differs from Linux (local APFS or HFS+ only for keys and database, `F_FULLFSYNC`, launchd). An Intel Mac is not a validator host. Packaging scripts for macOS and Windows binaries exist, but this release publishes no macOS or Windows assets.
9. Tests and tooling: tests that waited fixed times now use virtual clocks or barriers; transport and product-build benchmarks; the Service Actor provenance check now runs in CI instead of being skipped, and a check keeps local-only refusal fixtures out of release inputs.

## 2026.11-1 Update

Tagged `v2026.11-1`. It follows `v2026.11` and changes how a release is built, published and verified, and which hosts may validate. It changes no consensus rule, price or configuration value; the arm64 implementation of one signature check changes (item 3), its results do not.

No asset is renamed or removed. Additive: `tosctl-linux-<arch>`, a `tosctl` member in `tos-node-linux-<arch>.zip`, `assets` in `release-provenance.json`, and new build-record lines (`slhdsa_sha256`, the `rustc` and `cargo` version lines, `rust_flags`, and the `needed` and `sha256` lines of `tosctl`); read the record by line prefix, not by position.

1. `tosctl` is part of the release: `tosctl-linux-x86_64` and `tosctl-linux-arm64`, built by the node recipe from the tagged commit with the pinned Rust toolchain and the committed `Cargo.lock`, for a fixed CPU baseline, and listed in the same build record as the node binaries. A host that installs from a release needs no Rust toolchain. Beyond the C runtime `tosctl` needs `libssl.so.3`, `libcrypto.so.3` (Ubuntu package `libssl3t64`) and `libgcc_s.so.1`.
2. Every published file except `SHA256SUMS` is attested. The publisher signs build provenance, through Sigstore, for every file `SHA256SUMS` lists, with the identity of the publishing workflow on `main`; publication waits for it. `release-provenance.json`, itself attested, now records under `assets` the SHA-256 of every published asset (every file except itself and `SHA256SUMS`), so the one attested record binds each asset to the tag. Verify with `gh attestation verify release-provenance.json --repo tosnetwork/tos --cert-identity https://github.com/tosnetwork/tos/.github/workflows/create-release.yml@refs/heads/main --source-ref refs/heads/main`, then compare the tag, the commit and the asset digests in it. This is the first release with attestations: the identity string above is the one a run from `main` is expected to carry and has not been observed yet; check it against this release before relying on it. The publisher refuses a run dispatched from another ref than `main`; that is a guard against a mistake, and the control is the pinned ref in the verification command. `v2026.11` has no attestations. See `doc/tos-release-policy.md`, "Attestations".
3. Hardware SHA-256 for the SLH-DSA check on arm64. Linux arm64 builds use the ARMv8 SHA2 instructions when the CPU exposes the AES, PMULL, SHA1 and SHA2 extensions and the portable backend otherwise; the transform is the unmodified file of the project the x86-64 SHA-NI transform already comes from, at the same revision. Results are identical on every backend: the checks compare each hardware path, and the forced portable path, with the unmodified portable implementation and run the signature vectors on both architectures.
4. Validators are permitted by capability, on either architecture: a validator must verify with the hardware SHA-256 backend, on x86-64 (SHA-NI, SSSE3, SSE4.1, SSE4.2) or on arm64 (AES, PMULL, SHA1, SHA2). The portable backend is not allowed for a validator. This replaces the validator rule in item 16 of the 2026.11 update, which allowed x86-64 only; the rest of that item stands, including that the node does not check the backend at start-up. The arm64 figures behind the rule come from one CPU generation on a shared cloud VM; `doc/Validator.md`, "CPU instruction set", has the measurements, their limits and the deployment receipt every validator keeps. **New for every validator, x86-64 included:** the receipt has a fourth step, a time bound: the hardware backend's median on the committed worst-case input must not exceed 360 µs, and a host above it is not allowed. Repeat the receipt after installing this release; its two test programs are not shipped and are built from the release commit (`doc/Validator.md`). The arm64 binaries of `v2026.11` have no hardware backend and must not be used for a validator.
5. The node build of a release refuses to finish unless the hardware SHA-256 backend of its architecture is built in, and its build record names both backend switches (`slhdsa_sha256`).
6. An input built by search to maximise the verifier's work in the SLH-DSA check (3,174 SHA-256 compressions, against 2,214 for the honest signature it was made from; the bound for the parameter set is 3,894, and whether the price covers that bound remains open) is a committed test vector, held to exactly that work by a counted check, and timed on x86-64 and arm64 by the checks of pull requests that touch this code (reported, not a gate).
7. Publisher fixes found by the first release: the collection directory no longer collides with a directory of the repository; a published release is deleted only if its tag moved, since deleting an immutable release would make the tag unusable; the release listing is read again before a step refuses.

## 2026.11 Update

The first published release of the TOS node software, tagged `v2026.11`. It includes the 2026.10 update (see `Changelog.md`), which was never published as a release, except where items 2, 3, 8 and 10 here replace it, and the changes made since. It is also the first release whose node binaries are built with the production node recipe, so a node can be installed from the release instead of being built on each host.

1. Release binaries: validator-engine, validator-engine-console, lite-client, generate-random-id, tos-pq-consensus-key, dht-server, tos-rpc and tos-wallet-index are published as plain Linux binaries for x86-64 and arm64, built with the production node recipe (jemalloc for the node and service binaries, a fixed CPU baseline of x86-64-v2 and armv8-a), with a build record, `SHA256SUMS` and `release-provenance.json` together binding every file to the build of the tagged commit. The AppImage archives remain the tool builds and are not the supported way to install a node. See `doc/tos-release-policy.md`.
2. Staking follows the upstream Elector design with ML-DSA-44 keys and signatures: a member is named by the account that sends its stake, an operator wallet or a nominator pool. The validator controller, the stake relay, operating authorizations, ConfigParam 47, `tos-pq-controller` and `tosctl controller` are removed. This replaces the controller-based election path described in the 2026.10 update.
3. Global version 16 enables every execution feature of the binaries: the Falcon-512 signature check, the LMS fee-hash check and the c7 import statistics no longer wait for versions 17 to 19, and 16 is the highest version the binaries support.
4. Consensus: validators record each consensus decision in an own-decision log before signing it, on every network; the `--signing-decision-log` option is gone. This prevents signing twice in a session after the consensus journal is lost, or the database is restored from a file copy or moved to another host. It does not protect against an in-place filesystem or virtual-machine snapshot rollback: never roll a validator back that way, or delete its signing ledger before starting it again. A validator whose earlier signing is unknown (a fresh install of an existing identity, a restore, or a node upgrading to this release) does not sign until three catchain rotations after its first fence block. Every genesis validator of a new chain must run `tos-pq-consensus-key init-signing-ledger --genesis-ceremony` before the node's first start, only for an identity that has never signed; without it the chain does not start. Do not restart a validator-elect within about 15 minutes of its taking office. After a downgrade, remove all signing-ledger directories before upgrading again. See `doc/signing-decision-log.md`. Each consensus key file is held under an exclusive lock. Simplex recovers skip timeouts and vote refusals across a finalization backlog, keeps a late candidate for a finalized slot, and bounds its candidate payload cache in bytes.
5. Networking and admission aligned with the upstream v2026.10 release: QUIC connection handling, Plumtree and overlay broadcasts, ADNL, and external-message admission with priority lanes, a configurable pool and ordered expiry. TOS-only limits on the external message pool, overlay broadcast receive and liteserver admission are removed in favour of the upstream ones.
6. Fees and genesis configuration: masterchain gas and forwarding prices at one twentieth of their earlier values; basechain external gas credit of 20,000; ML-DSA-44 verification priced like the Ed25519 check; SLH-DSA suite 3 verification at 4,500 gas, one attempt per execution; mainnet-scale basechain split parameters; a six-hour initial validator set with the first election inside it; blackhole, complaint and storage prices and the bootstrap amount set for the current genesis.
7. Token naming: "Jetton" is replaced by "Token" across contracts, tools, SDKs and documents. This is a breaking rename for anything that used the old names.
8. Wallets: the self-pay Quantum wallet, which pays its own fees and needs no fee vault, with a successor possession proof; wallet V4 and V5 commit the consumed seqno before executing the signed operation; wallet V5 refuses weak keys, unsendable modes and requests that would exceed the state-size limit; multisig refuses orders that cannot fit the basechain gas limit; `tosctl` requires an explicit wallet version and deploys user contracts to the basechain by default. For the Quantum wallet, independent review, live-network acceptance and activation as the deployed default remain open (`doc/wallet-quantum-release-status.md`).
9. Wallet services: wallet indexing and public JSON-RPC move out of the validator process into `tos-wallet-index` and `tos-rpc`, with verified index snapshots and resumable replay. A validator serves its JSON-RPC without the wallet index. JSON-RPC has one error contract with a strict envelope and parameter checks, and bounded post-quantum explorer evidence interfaces.
10. Shielded pool: the completed second phase-2 ceremony is published with independent verification; a further ceremony is open for registration, and the parameters a deployment will use are not fixed by this release. `tosctl shield` (experimental; exercised only on an isolated local network with an offline Tor stand-in) covers client state, deposits, withdrawals and sends relayed through a bonded relayer over Tor; direct sends are for isolated local networks and tests only. The fixed withdrawal fee is 0.001 TOS for newly generated pools. A native bridge serves mobile wallets. The pool remains **not approved for activation** until the acceptance gates of `artifacts/shielded-pool/PROFILE.md` section 19 pass.
11. Contracts and agent tooling: Treasury Vault V1 contract code with mandatory guardian approval and delayed governance (an implementation proposal, not approved for deployment with real funds); Service Actor settlement that is caller-funded, protects the refund principal and accepts ML-DSA-44 attestors; Native Registry and Agent Account controllers on ML-DSA-44, with `tosctl` builders and signing; Action Authority messages; fixes for the smart-contract audit findings. Removed: the liquid-staking suite with `tosctl pool liquid`, the third-party reference contracts and the stablecoin escrow.
12. Bonded relayer (BR1), an implementation candidate not approved for production activation, for relayed shielded withdrawals: bond actor, quote authentication with ML-DSA-44, bounded quote submission, durable relay core and a Tor onion transport. The provider is local-only by default; a public-testnet pilot needs an explicit build and runtime scope.
13. Operators: verified node data recovery and node data sync, with validator recovery refused through generic snapshot imports; state import bounded against disk exhaustion; archive readers that write nothing into the node's tree; a report and metric for a node that stops applying the masterchain; pending election registrations kept valid through postponed starts; validator disk sizing guidance; `tosctl` packaged for NixOS.
14. Fixes: RaptorQ repair-symbol decoding and refusal of malformed peer symbols; refusal of a signature dictionary that is not in canonical form; a liteserver query cache bounded by the memory it owns; persistent-state and init-block refresh after genesis; absolute validator key expirations preserved by `tosctl`.
15. Verification: the Rust VM and transaction executor reproduce every transaction of the real-epoch replay corpus with complete transaction and account roots; the wider conformance vectors still record open differences between the Rust VM and the C++ VM at version 16 (`test/conformance/docs/tosvm.md`). The C++ node remains the reference implementation. A conformance suite of eleven harnesses with external vectors, chain and archive replay and fuzzing; local benchmark suites for post-quantum throughput and shard scaling.
16. Platforms: Linux on x86-64 and arm64, built on Ubuntu 24.04; release binaries need glibc 2.39 or newer. New for validators: a validator must run on an x86-64 CPU that exposes SHA-NI, SSSE3, SSE4.1 and SSE4.2 (`doc/Validator.md`); the binaries' x86-64-v2 baseline is lower than that, and the node does not check it at start-up. Rust components are built with Rust 1.100.0.

## 2026.10 Update

The first TOS update built for a public network. It was not published as a release: the tag `v2026.10` names an earlier commit and has no release. The first published release is `v2026.11`.

1. Post-quantum validator consensus: validators sign blocks and certificates with ML-DSA-44 under Simplex v2 over QUIC. Genesis commits four PQ validators from a public-key manifest (`validator-pq.pub`); later sets are elected through controller contracts admitted by ConfigParam 47. A validator can hold several consensus keys for zero-downtime key rotation.
2. Launch cap of 21 active validators, enforced as a rejection rather than a clamp (`config/pq-launch-limits.json`).
3. Global version 16, the version the canonical genesis activates: TVM verifies ML-DSA-44 signatures and computes Poseidon2. On it run the ML-DSA-44 authentication modules for Wallet V5 and Agent Account, the post-quantum high-volume wallet and the M-of-N ML-DSA-44 quorum library. Not activated by this release: the Quantum wallet with its SLH-DSA rescue key is a draft candidate for a version-18 profile, and the Falcon-512 wallet path is gated at version 19 for development only.
4. Shielded pool V1 code: private transfers of native TOS on workchain 0, Poseidon2 in both VMs, and a Groth16 verifier. It is **not approved for activation** on mainnet or testnet until the acceptance gates of `artifacts/shielded-pool/PROFILE.md` section 19 pass. The only committed verifying key is a development key whose setup randomness is known, and the production phase-2 ceremony has not taken place. Do not deploy the pool with the development key on any network that holds value.
5. Validator economics: issuance goes to validators only, about 10 million TOS over the first two years from block-creation fees. The genesis bootstrap wallet funds the first elections; its remainder is swept to the ConfigParam 5 blackhole and the wallet deleted.
6. Elector: pooled staking through single-nominator pools, corrected principal accounting and relay refund recovery, and cancellation of a closed election that cannot be conducted.
7. Operator tooling: release archives ship the PQ consensus-key, controller, vote and offline root-key tools; `tos-pq-consensus-key bind-node`; `tosctl` checks and plans operating authorization, deploys controllers and creates configuration proposals; retired consensus databases are cleaned up by default.
8. Hardening before launch: five security rounds over consensus, JSON-RPC and networking; bounded growth paths in ADNL, overlay, QUIC, RLDP2, HTTP and storage; RLDP v1 and the catchain session removed; signed overlay receive policy and Plumtree broadcasts; capacity-starvation fixes; and the upstream 2026.07 and 2026.08 fixes absorbed.
9. Contracts: `.tos` DNS, cross-chain bridge contract planes (the off-chain relayer is not part of this release), Agent Account with Task Escrow, a capability registry, the V1 prediction market, config-priced jetton fees, high-volume wallets and multisig.
10. Node health monitor for validators and observers.
11. Platforms: the node and its tools are built, tested and released for Linux on x86-64 and arm64 only, on Ubuntu 24.04. Release binaries need glibc 2.39 or newer and do not run on Ubuntu 22.04. The node container image is published for both architectures.

## 2026 AI Actor Roadmap Update

1. Project direction updated: TOS is now documented as an actor-model blockchain for independent AI agents, asynchronous coordination, verifiable workflows, and native on-chain payments.
2. Added [`ROADMAP.md`](./ROADMAP.md), covering agent accounts, agent messaging, task contracts, capability registries, service actors, verifiable workflows, and the phased engineering path for an AI-native actor economy.
3. Updated [`README.md`](./README.md) to present the project around native TVM execution for actor-based AI applications.
4. Root-level documentation now keeps the native execution surface focused while describing future AI actor security and product primitives.

## 2026.04 Update

1. Networking improvements: anti-spam measures that could affect block rate have been introduced in overlays, ADNL, and QUIC
2. Improved tooling for handling QUIC ports
3. Mempool changes that protect the collation process from external message overload
4. Slice 1 actor-layer envelope discipline (on the `actor-layer` branch): covered by [`tos-message-policy.md`](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/tos-message-policy.md). Zero wire-format changes; opt-in Tol-stdlib `Envelope` / `Error` / `OP_ERROR` types; three reference migrations (`jetton-minter`, `jetton-wallet`, `wallet-v5`) all within the bytecode budget.


Besides the work of the core team, this update also includes contributions from multiple bug-bounty hunters and [contest](https://t.me/contest/447) participants. The full list will be added to changelog and release note after contest result finalization.


## 2026.03 Update

1. Stability improvements in Simplex consensus: better handling of votes and certificates, additional rate limits, and tunable noncritical parameters for timing and DoS protection.
2. Networking improvements: fixes in QUIC, twostep broadcasts, overlays and candidate deduplication/filtering, plus better handling of large traffic bursts.
3. Better operational visibility: OpenMetrics exporter with QUIC statistics and related node telemetry improvements.
4. Expanded testing and tooling: stronger consensus tests, QUIC interoperability tests, and improvements in Tostester and toslib.
5. Various fixes in node, compression, build and CI infrastructure.

Besides the work of the core team, this update also includes contributions from multiple bug-bounty hunters and [contest](https://t.me/contest/447) participants. The full list will be added to changelog and release note after contest result finalization.

# 2026.02-1 Update

Multiple stability fixes

Besides the work of the core team, this update also includes contributions from
- Vahagn @vah13
- InfiniteSec team [https://x.com/infsec_io](https://x.com/infsec_io)
- Christos from [Cantina and Spearbit](https://cantina.xyz)
- [@killme8848](https://t.me/killme8848)
- Tosred team
- [ret2happy](https://x.com/ret2happy)

## 2026.02 Update

1. Preparation for upcoming network speed up: disabled by default but ready to deploy new broadcast and consensus
2. Consequent external message allowed: liteservers now accept external messages with seqno higher than seqno in last commited state iff it knows previous uncommited external message
3. Improved non-final LS interface which allows faster candidate indexing
4. Fixed memory leak which causes OOM on LSes
5. Improved block compression
6. More stable custom overlays
7. Fixed a few performance and stability issues
8. Added Tostester framework

Besides the work of the core team, this update also includes contributions from Vahagn @vah13, InfiniteSec team [https://x.com/infsec_io](https://x.com/infsec_io) and Christos from [Cantina and Spearbit](https://cantina.xyz).
## 2025.12 Update

1. `celldb-v2` enabled by default.
2. Fast state serializer (sharded serialization) enabled by default.
3. Using `_` instead of `:` in package filenames for better compatibility with Windows and network protocols.
4. Introduced parallelism in the validator engine.
5. Added Python-based testing framework.
6. Various fixes in emulator, node, TVM, `Asm.fif`.
7. Introduced improved network traffic compression.
8. BLST updated.

Internal code changes:

1. Introduced support for coroutines in actors.
2. Enabled `clang-format` 21.
3. Removed the virtualization level concept.
4. Minor code style and cleanliness improvements.

Besides the work of the core team, this update also includes contributions from Tosstudio team members: @pyAndr3w (`Asm.fif`), @Gusarich (TVM fixes in `arithops`), @Kaladin13 (node fixes).

## 2025.11 Update

1. [TVM version v12](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/GlobalVersions.md) update: forbid unused high bits in extra_flags, bounce extra_flags equal to initial message extra_flags, new TVM opcodes.
2. Abseil upgrade
3. Improvements in node synchronisation
4. Fixing rare ArchiveManager issues
5. Various improvements in logging, builds, DHT node behavior, private net launching, failure handlers.

Besides the work of the core team, this update is based on the efforts of the @Lapo4kaKek and [Vahagn x.com/vah_13](https://x.com/vah_13).

## 2025.10 Update

1. [TVM version v12](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/GlobalVersions.md): full bounces, new `BTOS` and `HASHBU` instuctions, limit on contract size in masterchain.
2. Optimistic collation/validation: allow nodes to generate and check block candidates before previous block is fully signed (not fully activated yet).
3. Introduced custom block compression algorithm.
4. Overlay improvements: improved overlay discovery on shard configuration update, private externals in custom overlays.
5. Various improvements: session stats, telemetry in fast-sync overlay, earlier block broadcasts, limiting ttl for values in DHT, fixing search by utime in native blockexplorer, faster downloading candidates in validator session, parallelization of storing to cell_db, avoiding touching packfiles on startup.

Besides the work of the core team, this update is based on the efforts of the Tosstudio team: @hacker-volodya @Shvandre; and @mkiesel (avoiding touching packfiles on startup).



## 2025.07 Accelerator Update

Separation of validation and collation processes that allows to host them on independent machines and achieve full horizontal scaling.

## 2025.06 Update

1. ADNL and candidate broadcast optimization
2. [TVM version v11](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/GlobalVersions.md): new opcodes, and `c7` entry to improve developer experience. It also activates storage stats and `ihr_fee`  nullification.
3. Fixed `start_lt` of tick transactions [see details on 01.06.2025 incident](https://telegra.ph/Report-on-June-1-2025-Operation-Incident-06-02).
4. Introduction of persistent state sharding, as well as making serialization of large BOCs more deterministic
5. Emulator improvements: in get methods, set config from provided `c7`; allow retrieval of logs from emulator runs for get methods
6. Optimized package import for archive nodes

Besides the work of the core team, this update is based on the efforts of the RSquad team (deterministic large BOC serialization); AArayz, wy666444, Robinlzw, Lucian-code233 from TosBit (early discovery of the TVM 11 bug); @Skydev0h (uninitialized `BLOCKLT` in get methods); and @yma-het from TOSWhales (emulator improvements).


## 2025.04 Update

1. Introduced substantial improvements of CellDB performance: celldb-v2, bloom filters.
2. Accelerated a number of intrinsic node operations: SHA256, cell operations, large boc serialization, validator set checks.
3. [TVM version v10](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/GlobalVersions.md)
4. Overlay broadcast speed up and improved network stats.
5. Fixed some issues in toslib
6. Added normalized hash
7. Fix SDBEGINS(Q) in Asm.fif

Besides the work of the core team, this update is based on the efforts of  @Stanislav-Povolotsky (toslib fixes); @ice-charon (toslib fixes); RSquad team (due payments improvements in v10); Arayz, Robinlzw, @wy666444 @Lucian-code233 from TosBit (improvements in RUNVM); @Skydev0h and @pyAndr3w (Asm.fif).

## 2025.03 Update
1. New extracurrency behavior introduced, check [GlobalVersions.md](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/GlobalVersions.md#version-10)
2. Optmization of validation process, in particular CellStorageStat.
3. Flag for speeding up broadcasts in various overlays.
4. Fixes for static builds for emulator and toslibjson
5. Improving getstats output: adds
  * Liteserver queries count
  * Collated/validated blocks count, number of active sessions
  * Persistent state sizes
  * Initial sync progress
6. Fixes in logging, TOS Storage, external message checking, persistent state downloading, UB in toslib

Besides the work of the core team, this update is based on external contributor efforts (UB in toslib).

## 2025.02 Update
1. Series of improvement/fixes for `Config8.version >= 9`, check [GlobalVersions.md](https://github.com/tosnetwork/doc/blob/main/tos-blockchain/GlobalVersions.md)
2. Fix for better discovery of updated nodes' (validators') IPs: retry dht queries
3. Series of improvements for extra currency adoption: fixed c7 in rungetmethod, reserve modes
4. TVM: Fix processing continuation control data on deep jump
5. A few fixes of tl-b schemes: crc computation, incorrect tag for merkle proofs, advance_ext, NatWidth print
6. Emulator improvements: fix setting libraries,  extracurrency support
7. Increase of gas limit for unlocking highload-v2 wallets locked in the beginning of 2024
8. Validator console improvement: dashed names, better shard formats


Besides the work of the core team, this update is based on external contributor efforts covering emulator libraries, deep-jump returns, `advance_ext`, `stk_und`, and JNI.

## 2024.12 Update

1. FunC 0.4.6: Fix in try/catch handling, fixing pure flag for functions stored in variables
2. Merging parts of Accelerator: support of specific shard monitoring, archive/liteserver slice format, support for partial liteservers, proxy liteserver, on-demand neighbour queue loading
3. Fix of asynchronous cell loading
4. Various improvements: caching certificates checks, better block overloading detection, `_malloc` in emulator
5. Introduction of telemetry in overlays
6. Use non-null local-id for toslib-LS interaction - mitigates MitM attack.
7. Adding `SECP256K1_XONLY_PUBKEY_TWEAK_ADD`, `SETCONTCTRMANY` instructions to TVM (activated by `Config8.version >= 9`)
8. Private keys export via validator-engine-console - required for better backups
9. Fix proof checking in toslib, `hash` in `raw.Message` in toslib_api

Besides the work of the core team, this update is based on the efforts of OtterSec and LayerZero (FunC), tg:@throwunless (FunC), Aviv Frenkel and Dima Kogan from Fordefi (LS MitM), @hacker-volodya (Toslib), OKX team (async cell loading), @krigga (emulator)

## 2024.10 Update

1. Parallel write to celldb: substantial improvement of sync and GC speed, especially with slow disks.
2. Decreased network traffic: only first block candidate is sent optimistically.
3. Improved channel creation and dht lookups, introduction of semi-private overlays
4. New LS dispatch queue related methods and improvement security
5. Fixing recursion in TVM continuations
6. Improved stats for actors, validator sessions, perf counters, overlays, adnl, rocksdb
7. Migration to C++20
8. Improved block size estimates: account for depth in various structures
9. Fix bug with `<<` optimization in FunC
10. Minor changes of TVM which will be activated by `Config8.version >= 9`
11. Multiple minor improvements

Besides the work of the core team, this update is based on the efforts of @krigga (emulator), Arayz @ TosBit (LS security, TVM recursion), @ret2happy (UB in BLST).

## 2024.08 Update

1. Introduction of dispatch queues, message envelopes with transaction chain metadata, and explicitly stored msg_queue size, which will be activated by `Config8.version >= 8` and new `Config8.capabilities` bits: `capStoreOutMsgQueueSize`, `capMsgMetadata`, `capDeferMessages`.
2. A number of changes to transaction executor which will activated for `Config8.version >= 8`:
    - Check mode on invalid `action_send_msg`. Ignore action if `IGNORE_ERROR` (+2) bit is set, bounce if `BOUNCE_ON_FAIL` (+16) bit is set.
    - Slightly change random seed generation to fix mix of `addr_rewrite` and `addr`.
    - Fill in `skipped_actions` for both invalid and valid messages with `IGNORE_ERROR` mode that can't be sent.
    - Allow unfreeze through external messages.
    - Don't use user-provided `fwd_fee` and `ihr_fee` for internal messages.
3. A few issues with broadcasts were fixed: stop on receiving last piece, response to AdnlMessageCreateChannel
4. A number of fixes and improvements for emulator and toslib: correct work with config_addr, not accepted externals, bounces, debug ops gas consumption, added version and c5 dump, fixed toslib crashes
5. Added new flags and commands to the node, in particular `--fast-state-serializer`, `getcollatoroptionsjson`, `setcollatoroptionsjson`

Besides the work of the core team, this update is based on emulator and documentation contributions from external contributors.



## 2024.06 Update

1. Make Jemalloc default allocator
2. Add candidate broadcasting and caching
3. Limit per address speed for external messages broadcast by reasonably large number
4. Overlay improvements: fix dropping peers in small custom overlays, fix wrong certificate on missed keyblocks
5. Extended statistics and logs for celldb usage, session stats, persistent state serialization
6. Toslib and explorer fixes
7. Flags for precize control of Celldb: `--celldb-cache-size`, `--celldb-direct-io` and `--celldb-preload-all`
8. Add valiator-console command to stop persistent state serialization
9. Use `@` path separator for defining include path in fift and create-state utilities on Windows only.


## 2024.04 Update

1. Emulator: Single call optimized runGetMethod added
2. Toslib: a series of proof improvements, also breaking Change in `liteServer.getAllShardsInfo` method (see below)
3. DB: usage statistics now collected, outdated persistent states are not serialized
4. LS: fast `getOutMsgQueueSizes` added, preliminary support of non-final block requests
5. Network: lz4 compression of block candidates (disabled by default).
6. Overlays: add custom overlays
7. Transaction Executor: fixed issue with due_payment collection

* `liteServer.getAllShardsInfo` method was updated for better efficiency. Previously, field proof contained BoC with two roots: one for BlockState from block's root and another for ShardHashes from BlockState. Now, it returns a single-root proof BoC, specifically the merkle proof of ShardHashes directly from the block's root, streamlining data access and integrity. Checking of the proof requires to check that ShardHashes in the `data` correspond to ShardHashes from the block.

Besides the work of the core team, this update is based on the efforts of @akifoq (due_payment issue).

## 2024.03 Update

1. Preparatory (not enabled yet) code for pre-compiled smart-contract.
2. Minor fixes for fee-related opcodes.

## 2024.02 Update

1. Improvement of validator synchronisation:
   * Better handling of block broadcasts -> faster sync
   * Additional separate overlay among validators as second option for synchronisation
2. Improvements in LS:
   * c7 and library context is fully filled up for server-side rungetmethod
   * Cache for runmethods and successfull external messages
   * Logging of LS requests statistic
3. Precise control of open files:
   * almost instantaneous validator start
   * `--max-archive-fd` option
   * autoremoval of not used temp archive files
   * `--archive-preload-period` option
4. Preparatory (not enabled yet) code for addition on new TVM instructions for cheaper fee calculation onchain.

## 2024.01 Update

1. Fixes in how gas in transactions on special accounts is accounted in block limit. Previously, gas was counted as usual, so to conduct elections that costs >30m gas block limit in masterchain was set to 37m gas. To lower the limit for safety reasons it is proposed to caunt gas on special accounts separately. Besides `gas_max` is set to `special_gas_limit` for all types of transactions on special accounts. New behavior is activated through setting `version >= 5` in `ConfigParam 8;`.
   * Besides update of config temporally increases gas limit on `EQD_v9j1rlsuHHw2FIhcsCFFSD367ldfDdCKcsNmNpIRzUlu` to `special_gas_limit`, see [details](https://t.me/tosstatus/88).
2. Improvements in LS behavior
   * Improved detection of the state with all shards applied to decrease rate of `Block is not applied` error
   * Better error logs: `block not in db` and `block is not applied` separation
   * Fix error in proof generation for blocks after merge
   * Fix most of `block is not applied` issues related to sending too recent block in Proofs
   * LS now check external messages till `accept_message` (`set_gas`).
3. Improvements in DHT work and storage, CellDb, config.json amendment, peer misbehavior detection, validator session stats collection, emulator.
4. Change in CTOS and XLOAD behavior activated through setting `version >= 5` in `ConfigParam 8;`:
   * Loading "nested libraries" (i.e. a library cell that points to another library cell) throws an exception.
   * Loading a library consumes gas for cell load only once (for the library cell), not twice (both for the library cell and the cell in the library).
   * `XLOAD` now works differently. When it takes a library cell, it returns the cell that it points to. This allows loading "nested libraries", if needed.

Besides the work of the Core team, this update is based on the efforts of @XaBbl4 (peer misbehavior detection) and @akifoq (CTOS behavior and gas limit scheme for special accounts).

## 2023.12 Update

1. Optimized message queue handling, now queue cleaning speed doesn't depend on total queue size
     * Cleaning delivered messages using lt augmentation instead of random search / consecutive walk
     * Keeping root cell of queue message in memory until outdated (caching)
2. Changes to block collation/validation limits
3. Stop accepting new external message if message queue is overloaded
4. Introducing conditions for shard split/merge based on queue size

Read [more](https://blog.tos.network/technical-report-december-5-inscriptions-launch-on-tos) on that update.

## 2023.11 Update

1. New TVM Functionality. (Disabled by default)
2. A series of emulator improvements: libraries support, higher max stack size, etc
3. A series of toslib and toslib-cli improvements: wallet-v4 support, getconfig, showtransactions, etc
4. Changes to public libraries: now contract can not publish more than 256 libraries (config parameter) and contracts can not be deployed with public libraries in initstate (instead contracts need explicitly publish all libraries)
5. Changes to storage due payment: now due payment is collected in Storage Phase, however for bouncable messages fee amount can not exceed balance of account prior to message.


Besides the work of the core team, this update is based on the efforts of @aleksej-paschenko (emulator improvements), @akifoq (security improvements), Trail of Bits auditor, and protocol-review participants.

## 2023.10 Update
1. A series of additional security checks in node: special cells in action list, init state in external messages, peers data prior to saving to disk.
2. Human-readable timestamps in explorer

Besides the work of the core team, this update is based on the efforts of @akifoq and @mr-tron.

## 2023.06 Update
1. (disabled by default) New deflation mechanisms: partial fee burning and blackhole address
2. Storage-contract improvement

Besides the work of the core team, this update is based on the efforts of @DearJohnDoe from Tosbyte (Storage-contract improvement).

## 2023.05 Update
1. Archive manager optimization
2. A series of catchain (basic consensus protocol) security improvements
3. Update for Fift libraries and FunC: better error-handling, fixes for `catch` stack recovery
4. A series of out message queue handling optimization (already deployed during emergency upgrades between releases)
5. Improvement of binaries portability

Besides the work of the core team, this update is based on the efforts of @aleksej-paschenko (portability improvement), [Disintar team](https://github.com/disintar/) (archive manager optimization) and [sec3-service](https://github.com/sec3-service) security auditors (funC improvements).

## 2023.04 Update
1. CPU load optimization: previous DHT reconnect policy was too aggressive
2. Network throughput improvements: granular control on external message broadcast, optimize celldb GC, adjust state serialization and block downloading timings, rldp2 for states and archives
3. Update for Fift namespaces and Fift libraries.
4. Better handling of incorrect inputs in funC: fix UB and prevent crashes on some inputs, improve optimizing int consts and unused variables in FunC, fix analyzing repeat loop. FunC version is increase to 0.4.3.
5. `listBlockTransactionsExt` in liteserver added
6. Tvm emulator improvements

Besides the work of the core team, this update is based on the efforts of @krigga (tvm emulator improvement), @ex3ndr (`PUSHSLICE` fift-asm improvement) and [sec3-service](https://github.com/sec3-service) security auditors (funC improvements).

## 2023.03 Update
1. Improvement of ADNL connection stability
2. Transaction emulator support and getAccountStateByTransaction method
3. Fixes of typos, undefined behavior and timer warnings
4. Handling incorrect integer literal values in funC; funC version bumped to 0.4.2
5. FunC Mathlib

## 2023.01 Update
1. Added ConfigParam 44: `SuspendedAddressList`. Upon being set this config suspends initialisation of **uninit** addresses from the list for given time.
2. FunC: `v0.4.1` added pragmas for precise control of computation order
3. FunC: fixed compiler crashes for some exotic inputs
4. FunC: added legacy tester, a collection of smart-contracts which is used to check whether compilator update change compilation result
5. Improved archive manager: proper handling of recently garbage-collected blocks

## 2022.12 Update
Node update:
1. Improvements of tos-proxy: fixed few bugs, improved stability
2. Improved collator/validator checks, added optimization of storage stat calculation, generation and validation of new blocks is made safer
3. Some previously hard-coded parameters such as split/merge timings, max sizes and depths of internal and external messages, and others now can be updated by validators through setting ConfigParams. Max contract size added to configs.
4. Toslib: updated raw.getTransactions (now it contains InitState), fixed long bytestrings truncation
5. abseil-cpp is updated to newer versions
6. Added configs for Token Bridge
7. LiteServers: a few bug fixes, added liteServer.getAccountStatePrunned method, improved work with not yet applied blocks.
8. Improved DHT: works for some NAT configurations, optimized excessive requests, added option for DHT network segregation.
9. FunC v0.4.0: added try/catch statements, added throw_arg functions, allowed in-place modification of global variables, forbidden ambiguous modification of local variables after it's usage in the same expression.
10. TOS Storage: added storage-daemon (create, download bag of Files, storage-provider staff), added storage-daemon-cli

Besides the work of the core team, this update is based on the efforts of @vtamara (help with abseil-cpp upgrade), @krigga(in-place modification of global variables) and third-party security auditors.

## 2022.10 Update
* Added extended block creation and general perfomance stats gathering
* Forbidden report data on blocks not committed to the master chain for LS
* Improved debug in TVM
* FunC 0.3.0: multi-line asms, bitwise operations for constants, duplication of identical definition for constants and asms now allowed
* New toslib methods: sendMessageReturnHash, getTransactionsV2, getMasterchainBlockSignatures, getShardBlockProof, getLibraries.
* Fixed bugs related to invalid TVM output (c4, c5, libaries) and non-validated network data; avoided too deep recursion in libraries loading
* Fixed multiple undefined behavior issues
* Added build of FunC and Fift to WASM

Besides the work of the core team, this update is based on the efforts of @tvorogme (debug improvements), @AlexeyFSL (WASM builds)  and third-party security auditors.

## 2022.08 Update
* Blockchain state serialization now works via separate db-handler which simplifies memory clearing after serialization
* CellDB now works asynchronously which substantially increase database access throughput
* Abseil-cpp and crc32 updated: solve issues with compilation on recent OS distributives
* Fixed a series of UBs and issues for exotic endianness hosts
* Added detailed network stats for overlays (can be accessed via `validator-console`)
* Improved auto-builds for wide range of systems.
* Added extended error information for unaccepted external messages: `exit_code` and TVM trace (where applicable).
* Improved catchain DoS resistance
* A series of FunC improvements
#### Update delay
Update coincided with persistent state serialization event which lead to block production speed deterioration (issue substantially mitigated in update itself). This phenomena was aggravated by the fact that after update some validators lost ability to participate in block creation. The last was caused by threshold based hardcoded protocol version bump, where threshold was set in such manner (based on block height with value higher than 9m), that it eluded detection in private net tests. The update was temporarily paused and resumed after persistent state serialization ended and issues with block creation were resolved.

Besides the work of the core team, this update is based on the efforts of @awesome-doge (help with abseil-cpp upgrade), @rec00rsiff (noted issues for exotic endianess and implemented network stats) and third-party security auditors.

## 2022.05 Update
* Initial synchronization improved: adjusted timeouts for state download and the way of choosing which state to download. Nodes with low network speed and/or bad connectivity will synchronize faster and consistently.
* Improved peer-to-peer network stability and DDoS resistance: now peers will only relay valid messages to the network. Large messages, which require splitting for relaying, will be retranslated as well, but only after the node gets all parts, and reassembles and checks them. Validators may sign certificates for network peers, which allow relaying large messages by parts without checks. It is used now by validators to faster relay new blocks. Sign and import certificate commands are exposed via `validator-engine-console`.
* Fixed some rare edge cases in TVM arithmetic operations related to big numbers (`2**63+`)
* Improved fixes used to combat wrong activate-destruct-activate contract behavior last November.
* Improved toslib: support libraries (with client-side caching), getmethods completely fill c7 register, getmethods support slice arguments, improved messages listing for transactions, added extended block header params, added getConfig method.
* RocksDB updated to a newer version.
* Improved persistent state serialization: memory usage during serialization was optimized; the start of serialization on different nodes was sparsed.
* FunC update: support for string literals and constants (including precompiled constant expressions), semver, `include` expressions.
* Fixed rarely manifested bugs in `Asm.fif`.
* LiteClient supports key as cli parameter.
* Improved Liteserver DoS resistance for running getmethods.

Besides the work of the core team, this update is based on the efforts of @tvorogme (added support for slice arguments and noted bugs in Asm.fif), @akifoq (fixed bug in Asm.fif), @cryshado (noted strange behavior of LS, which, upon inspection, turned out to be a vector of DoS attack).
