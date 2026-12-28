# TOS Documentation

What belongs here: the base-layer **specifications**, the formal **papers**, and
the **manuals** for running and testing a node — documents you read to answer a
question about how the chain works or how to operate it.

What does not: implementation receipts, test fixtures, runbooks for individual
projects, readiness snapshots, proposals or draft plans. Test inputs belong
with tests; deployment records and their frozen profiles belong in `artifacts/`.

## Specifications

| Document | What it covers |
| --- | --- |
| [ConfigParam.md](ConfigParam.md) | Configuration parameters and their meanings |
| [Currency.md](Currency.md) | Currency units and amount formats |
| [DNS.md](DNS.md) | TOS DNS records and resolution |
| [GlobalVersions.md](GlobalVersions.md) | Global protocol versions and the capabilities each enables |
| [TosSites.md](TosSites.md) | TOS sites and the RLDP HTTP proxy |
| [validator-registry.md](validator-registry.md) | The contract that holds the validators' transport addresses: messages, rights, amounts, deployment |
| [Zerostate.md](Zerostate.md) | Zerostate format |
| [openapi.yaml](openapi.yaml) | The REST surface. **Do not move or remove:** a running node advertises `https://github.com/tosnetwork/tos/blob/main/doc/openapi.yaml` from its `/api-info` endpoint |

## Post-quantum authentication

| Document | What it covers |
| --- | --- |
| [tvm-mldsa44.md](tvm-mldsa44.md) | The native ML-DSA-44 verification instruction: opcode, ABI, canonical operand encoding, gas, version gating, vendored backend |
| [mldsa44-auth-module.md](mldsa44-auth-module.md) | The immutable authentication module: exact signed bytes, funding failure classes, deployment and rotation boundary |

## Running and testing a node

| Document | What it covers |
| --- | --- |
| [FullNode.md](FullNode.md) | Running a full node |
| [LiteClient.md](LiteClient.md) | Using the lite client |
| [Validator.md](Validator.md) | Running a validator |
| [validator-genesis-bootstrap.md](validator-genesis-bootstrap.md) | Post-quantum genesis validator bootstrap and `validator-pq.pub` |
| [tosctl-shield.md](tosctl-shield.md) | Using the shielded pool client in `tosctl`: what it hides, prerequisites, commands, relayed sends, state, the NixOS package, evidence and limits |

## Release process

| Document | What it covers |
| --- | --- |
| [tos-release-policy.md](tos-release-policy.md) | What a release is and what it must satisfy |
| [tos-upgrade-process.md](tos-upgrade-process.md) | How a change reaches a running network |

## Papers

Each is kept with its TeX source where one exists.

| Paper | Subject |
| --- | --- |
| [pq.pdf](pq.pdf) ([tex](pq.tex)) | Current overview: post-quantum authentication, shielded transfers, and deployment boundaries |
| [The-TOS-Protocol.pdf](The-TOS-Protocol.pdf) ([docx](The-TOS-Protocol.docx)) | The protocol |
| [tblkch.tex](tblkch.tex) | The block chain |
| [tvm.tex](tvm.tex) | The virtual machine |
| [catchain.pdf](catchain.pdf) ([tex](catchain.tex)) | Catchain consensus |
| [simplex.pdf](simplex.pdf) ([tex](simplex.tex)) | Simplex consensus |
| [fiftbase.pdf](fiftbase.pdf) ([tex](fiftbase.tex)) | The Fift language |
| [func_v0.4.6.pdf](func_v0.4.6.pdf) ([tex](func_v0.4.6.tex)) | The FunC language |
| [tol.pdf](tol.pdf) ([tex](tol.tex)) | The Tol language |

The shielded pool's byte-frozen implementation profile and genesis manifest
are in [`artifacts/shielded-pool/`](../artifacts/shielded-pool/). Its ceremony
operator runbook is in [`artifacts/phase2/`](../artifacts/phase2/).

## Compiler guidance

| Document | What it covers |
| --- | --- |
| [tol-compiler-diagnostics.md](tol-compiler-diagnostics.md) | Fixed getter IDs, query correlation warnings, and symbolic inline assembly |
