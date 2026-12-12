# TOS Blockchain

[![x86-64 build](https://github.com/tosnetwork/tos/actions/workflows/build-tos-linux-x86-64-shared.yml/badge.svg?branch=main&event=push)](https://github.com/tosnetwork/tos/actions/workflows/build-tos-linux-x86-64-shared.yml?query=branch%3Amain)
[![arm64 build](https://github.com/tosnetwork/tos/actions/workflows/build-tos-linux-arm64-shared.yml/badge.svg?branch=main&event=push)](https://github.com/tosnetwork/tos/actions/workflows/build-tos-linux-arm64-shared.yml?query=branch%3Amain)
[![Lint](https://github.com/tosnetwork/tos/actions/workflows/build-tos-linux-x86-64-werror.yml/badge.svg?branch=main&event=push)](https://github.com/tosnetwork/tos/actions/workflows/build-tos-linux-x86-64-werror.yml?query=branch%3Amain)
[![PQ chain and Python tests](https://github.com/tosnetwork/tos/actions/workflows/branch-chain-python.yml/badge.svg?branch=main&event=push)](https://github.com/tosnetwork/tos/actions/workflows/branch-chain-python.yml?query=branch%3Amain)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)

**Post-quantum consensus, wallets and contracts. Shielded native-asset transfers.**

TOS is an open-source Layer-1 blockchain with a masterchain, shardchains and
native TVM smart-contract execution. Its canonical genesis uses **ML-DSA-44
validator signatures**. The v17 activation build enables **ML-DSA-65** and **ML-DSA-87** verification
in the TVM and lets governance admit either for validator consensus. The TVM also
supports Falcon-512, SLH-DSA-SHA2-128s and an LMS fee profile. The PQ wallets
use dedicated authorization, recovery and fee profiles. The shielded pool
combines zero-knowledge transaction proofs with
**post-quantum note authorization and encrypted note delivery**.

[Technical overview (PDF)](doc/pq.pdf) · [Overview source](doc/pq.tex) ·
[Documentation](doc/README.md) · [Build guide](BUILD.md)

## Security by layer

Different mechanisms protect different things. TOS does not treat a PQ
signature as a claim that every wallet, network connection or proof system is
quantum resistant.

| Layer | Implemented mechanism | What it protects |
| --- | --- | --- |
| Validator consensus | ML-DSA-44 (ID 1) by default. ML-DSA-65 (ID 6) and ML-DSA-87 (ID 5) when admitted by chain governance | Authenticity of PQ validator consensus signatures |
| Validator stake | Authorization with an admitted consensus suite, bound to the staking account, election and ADNL | A stake registers only for the account that sends it and the key that signed it |
| Contract verification | Native `PQCHECKSIG_SUITE` for suites 1–4 from version 16 and suites 5 and 6 from version 17, plus dedicated `PQCHECKSIG_MLDSA44`, `PQCHECKSIG_FALCON512_PADDED` and `LMSCHECKFEEHASH` | Explicit PQ authorization in contracts that use it |
| Quantum wallet | ML-DSA-44 primary key by default. ML-DSA-87 (v2) and ML-DSA-65 (v3) are selectable from v17. All profiles use a separate SLH-DSA-SHA2-128s protection and recovery key | Asset authority and recovery of a PQ-only wallet |
| Wallet fees | LMS fee profile (hash-based, stateful) | Payment of the specified fee classes only; no asset authority |
| Shielded note spending | One-time ML-DSA-44 key per note | Authorization bound to the private transaction intent |
| Shielded note delivery | ML-KEM-768 + XChaCha20-Poly1305 | Confidential, authenticated delivery of note secrets |
| Shielded transaction validity | Groth16 over BLS12-381; Poseidon2 commitments and trees | Private witness verification, value constraints and double-spend prevention |

**Boundary:** Groth16 is pairing based and is **not a post-quantum proof
system**. The V1 profile defers a PQ-soundness migration. PQ consensus and
note encryption do not turn the complete privacy system into a fully
quantum-resistant protocol. Network metadata and transparent transfers also
remain visible within their respective interfaces.

## Post-quantum signature suites

The canonical genesis starts at global version 16 with TVM suites 1–4.
Global version 17 activates suites 5 and 6. The verifier enforces each suite's input bounds and gas schedule.

| Suite | Algorithm | Used by | Status |
| --- | --- | --- | --- |
| 1 | ML-DSA-44 (FIPS 204) | Validator consensus keys, Quantum wallet primary key, one-time shielded note keys | Canonical |
| 2 | Falcon-512, padded original profile | Falcon wallet authorization module | Experimental; formal FN-DSA will be a separately versioned profile |
| 3 | SLH-DSA-SHA2-128s (FIPS 205) | Quantum wallet protection and recovery key | Implemented |
| 4 | LMS fee profile | Quantum wallet fee authorization | Implemented; authorizes fees only |
| 5 | ML-DSA-87 (FIPS 204) | Validator consensus keys, stake authorizations, validator votes and v2 Quantum wallet primary key | Available in the TVM from global version 17. Validator use requires ConfigParam 49 admission |
| 6 | ML-DSA-65 (FIPS 204) | Validator consensus keys, stake authorizations, validator votes and v3 Quantum wallet primary key | Available in the TVM from global version 17. Validator use requires ConfigParam 49 admission |

The wallet suites are implemented and tested in this repository. Production
custody and default activation depend on the release gates in the
[Quantum wallet status](doc/wallet-quantum-release-status.md) and the
[Falcon profile](doc/wallet-falcon-fndsa.md). Do not infer that those gates are
complete from this README.

## Post-quantum consensus from genesis

The canonical genesis profile uses:

- ConfigParam 8 **version 16** and four equally weighted PQ validators;
- `validator_pq#b3` descriptors with **ML-DSA-44** public keys;
- **Simplex version 2 over QUIC**, distinct from the VM/global protocol version;
- independent staking-account, consensus-key and ADNL transport identities;
- elections in which a wallet or nominator pool stakes directly with the Elector.

ML-DSA-44 public keys are 1,312 bytes and signatures are 2,420 bytes.
ML-DSA-65 public keys are 1,952 bytes and signatures are 3,309 bytes.
ML-DSA-87 public keys are 2,592 bytes and signatures are 4,627 bytes.
Certificates and proofs checked across a rotation use the suite recorded in
each validator's descriptor.
The canonical generator rejects the legacy classical bootstrap key file.

Operators supply public identities through `validator-pq.pub`; private keys
remain with their operators. See the [PQ genesis ceremony and parameters](doc/validator-genesis-bootstrap.md)
and [validator guide](doc/Validator.md). To join the coordinated public testnet,
follow the [tos-ops operator guide](https://github.com/tosnetwork/tos-ops/blob/main/testnet/OPERATOR.md#start-here).
Wallets and administrative paths must
be assessed separately: a PQ validator set does not automatically replace their
authentication schemes. Accounts gain PQ protection by using the PQ wallets
described above.

### Governed migration to ML-DSA-87

An absent ConfigParam 49 admits ML-DSA-44 only. CP49 controls validator admission.
Deploy the version-17 binary and matching Config and Elector contracts on the
version-16 chain while it is still all-44. Once the validator committee runs
the new binary, activate global version 17 through a critical ConfigParam 8
vote. Verify the activation in a finalized masterchain block, then propose
ConfigParam 49 to admit both validator suites.
`PQCHECKSIG_SUITE` keeps its version-16 behavior when replaying blocks under
the old version.
Operators can then keep their staking accounts and rotate their consensus keys
at election boundaries. To retire ML-DSA-44, governance first freezes new 44
registrations through ConfigParam 50 and waits for Elector to acknowledge that
no accepted 44 candidate remains. A later ConfigParam 49 vote can remove 44
after all current, next and temporary validator sets have moved to 87.
Historical proofs remain verifiable under their original validator sets.

The production rollout limits masterchain committees to 21 validators
throughout the migration. The Simplex carrier can fit an individual certificate
with up to 400 signers, and standalone full-node proof downloads have a 4 MiB
response limit.

Use `tos-pq-consensus-key generate KEYFILE --algorithm mldsa87` to create a
successor key and `tos-pq-consensus-key show KEYFILE --algorithm mldsa87` to
read back its public identity. See the [migration runbook](doc/validator-operator-guide.md#12-rehearse-and-verify-an-ml-dsa-44-to-ml-dsa-87-migration)
and [ConfigParam 49 and 50](doc/ConfigParam.md#configparam-49).

## Privacy with shielded TOS

The V1 pool is a native-TOS contract on workchain 0. It uses commitments to
represent notes, nullifiers to reject repeated spends, and proofs to validate
transactions without exposing the private note witness.

```text
Transparent TOS  ── deposit ──>  Shielded notes
                                      │
                              private transfer
                                      │
Transparent TOS  <─ withdraw ──  Shielded notes
```

The implemented profile has a fixed **two-input, three-output** transaction
shape. Real and dummy output payloads have the same length. Recipients scan
chain-delivered encrypted data to recover their notes; one-time PQ keys
separate note spending authority from public account signatures.

Privacy has a defined scope:

- Private note values and ownership witnesses are verified inside the circuit.
- Deposits, withdrawals, public payout amounts/recipients, fees, commitments,
  nullifiers and transaction timing are not all hidden. Public entry and exit
  flows can permit correlation.
- Network anonymity, traffic-analysis resistance and protection from a
  compromised wallet are not supplied by the pool.
- Recipient descriptors are single-use. The V1 viewing key is reused within an
  execution domain, so collaborating senders can recognize that off-chain key.
- Multi-asset notes, arbitrary transaction shapes and a PQ proof backend are
  outside the V1 scope.

See the [frozen implementation profile](artifacts/shielded-pool/PROFILE.md),
[circuit implementation](tools/shielded-pool-circuit/README.md),
[wallet implementation](tools/shielded-pool-wallet/) and
[ceremony procedure](artifacts/shielded-pool/CEREMONY.md).

### Deployment status

The pool profile explicitly gates public-network activation on its acceptance
requirements. Repository code and local tests are not deployment approval.
**Development proving/verifying keys are derived from a known seed and must
never secure real funds.** Production use requires a verified ceremony,
matching circuit/profile/code identities, funded operation and completion of
the profile's acceptance gates. Do not infer that these gates are complete
from this README.

## Execution and node infrastructure

TOS executes contracts in TVM using cells, messages and deterministic gas
accounting. Contracts can use native cryptographic instructions, but must
still handle asynchronous receipts, bounced messages, replay protection and
fund ownership correctly.

The node stack includes validator and full-node processes, sharded-chain
validation, ADNL/DHT/overlay networking, JSON-RPC and Lite Client interfaces.
Fift, FunC and Tol support contract development; Rust tooling supports node
control and operator workflows. Health tooling exposes observations and
coverage gaps: missing telemetry is not a healthy zero.

Supported validator hosts run Ubuntu 24.04 or 26.04 LTS on x86-64 or arm64. macOS supports
wallet, CLI, SDK and developer workflows. See [validator requirements](doc/Validator.md)
and [macOS development builds](BUILD.md#macos-development-build).

## Build and explore

Follow [BUILD.md](BUILD.md) for dependencies and the supported compiler profile.
A minimal out-of-source build is:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target validator-engine create-state gen_fif -j2
```

Rust operator tooling:

```bash
cd tosctl/src
cargo build --locked
```

Network deployment settings, for the local development network as well as
production, are maintained outside this repository. Local wallet and ceremony
fixtures are never production keys.

## Repository map

| Path | Contents |
| --- | --- |
| `crypto/pq/` | PQ identities, signing, verification and key provisioning, including ML-DSA-87 consensus |
| `crypto/vm/pqops.*` | TVM PQ signature instructions |
| `crypto/smartcont/` | Contracts (including the Quantum and Falcon wallets), shielded primitives and canonical genesis |
| `validator/`, `validator-engine/` | Consensus, chain validation and node services |
| `tools/shielded-pool-{circuit,wallet,ceremony,genesis}/` | Privacy circuit, wallet, setup and deployment tools |
| `tools/node-health-monitor/` | Bounded collection and health query services |
| `tosctl/`, `lite-client/` | Operator and chain client tooling |
| `doc/` | In-tree specifications, manuals and papers |
| `artifacts/shielded-pool/` | Frozen profile and deployment inputs |

Additional documentation is maintained in [tosnetwork/doc](https://github.com/tosnetwork/doc/tree/main/tos-blockchain).
For this checkout, start with the [in-tree index](doc/README.md) and
[global-version rules](doc/GlobalVersions.md).

## Technical overview and license

[`doc/pq.pdf`](doc/pq.pdf) explains the architecture, privacy flow and security
boundaries. Rebuild it from [`doc/pq.tex`](doc/pq.tex) with
`bash scripts/build-pq-paper.sh` (requires `pdflatex`).

TOS is licensed under the [GNU General Public License v3.0](LICENSE).
