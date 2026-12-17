# tosctl Rust VM and executor as a conformance target

`tosctl/src/executor/examples/conformance-target.rs` (harness code in
`tosctl/src/executor/examples/conformance_harnesses/`) runs the same vectors against the Rust VM
(`tos_vm`) and executor (`tos_executor`) that check the C++ node. It speaks the line protocol of the
README: `conformance-target --info` and `conformance-target <harness>`, one context JSON per stdin
line, one effects JSON per stdout line.

| Harness | Rust path | Set up as |
|---|---|---|
| `vm` | `Engine::setup_checked` + `execute` | `ref/harness-vm.cpp`: c7 the given tuple or an empty one, c4 the given data or an empty cell, c3 quitting with 11 unless flag bit 0 (then c3 is the code, and flag bit 1 pushes an implicit 0), `Gas::new(limit, credit, max)`, each library collection a 256-bit dictionary, `set_block_version(global_version)`, engine capabilities 0. Out of gas is reported as -14, custom codes as they are. Final stack texts follow `stack_entry_text` in `ref/common.cpp`. |
| `txn` | `OrdinaryTransactionExecutor` / `TickTockTransactionExecutor` | the transaction emulator: `block_lt` is `lt` aligned down to 1 000 000, `last_tr_lt` is `lt`, signatures are checked, the new ShardAccount carries the transaction hash and logical time. A contract that does not accept an external message is `rejected` with its exit code (0 when compute was skipped); every other executor error is `error`. |

Refused (`harness_error`), never approximated:

- anything the reference refuses as well: malformed JSON or BOC, missing or out-of-range fields, a
  code or slice value that is an exotic cell (the reference cannot load it outside the VM), a c7
  that is not a tuple, too deep or too long stack values, more than four library collections,
  previous blocks that are neither a tuple nor null, a configuration the executor cannot read;
- fields the schemas do not define;
- a vm gas limit plus credit past 63 bits (the reference adds them without a check);
- a txn configuration whose global version is not 16: the Rust executor is aligned with the C++
  node at version 16 only.

A panic inside the VM or executor is answered with `{"implementation_panic": true}`, which no harness
accepts, so the runner counts it as a mismatch. `--info` reports the commit the package build script
recorded and always `"dirty": true`: the build script cannot tell whether the tree was clean, so this
target can compare fixtures but never fill them.

## Running

```
# needs cargo; the toolchain is pinned by rust-toolchain.toml
CARGO_TARGET_DIR=tosctl/src/target cargo build --release --locked \
    --manifest-path tosctl/src/Cargo.toml -p tos_executor --example conformance-target
T=tosctl/src/target/release/examples/conformance-target
python3 test/conformance/runner/conformance.py run --target $T test/conformance/vectors
python3 test/conformance/migrate/rel02.py chain build/emulator/test-epoch-replay $T test/rel02/corpus
python3 test/conformance/runner/tosvm_controls.py $T test/conformance/vectors
```

`parts/tosvm.cmake` adds these as ctests labelled `rust-target` when configured with `-DCONFORMANCE_RUST_TARGET=ON` and cargo is found
(`conformance-tosvm-build`, `-vectors`, `-dict-depth`, `-controls`, and `-rel02-chain` when `test-epoch-replay` is a
target); the adapter is built into `build/test/conformance/tosvm-target`:

```
cd build && ctest -L rust-target --output-on-failure
```

`ctest -L` takes a regular expression, so `ctest -L conformance` selects these tests too; use
`ctest -L '^conformance$'` for the C++ lane alone.

`tosvm_controls.py` shows the comparison can fail: the adapter's output with `gas_used` of the first vm
response corrupted must be exactly one mismatch, and a context the adapter refuses must be counted as
refused. Pointed at the C++ reference the second control fails, since the reference runs that context.

## Current result

| Lane | Result |
|---|---|
| `vm/vm-endstate` (128 fixtures, 127 at version 16, 1 at version 8) | compared 128, equal 128, mismatched 0, refused 0, skipped 0 |
| REL-02 chain (576: 172 ordinary, 202 tick, 202 tock) | 576 checked against the chain, 0 differences |
| REL-02 contexts, full effects against the C++ reference (including the ShardAccount hash) | 576 equal |

There is no frozen `txn` family yet, so the `txn` harness is exercised by the chain lane only.

## Result with all vm vectors (2026-11-13)

With every vm family in the tree, `conformance-tosvm-vectors` runs 144,975 vm
fixtures: 136,264 equal, 8,711 mismatched, 0 refused, 0 skipped. Every mismatch is in a family whose
contexts were converted from the other implementation's tests; all tree-sourced families are equal:

| Family | Mismatched |
|---|---|
| rtos-sendmsg | 5,346 |
| rtos-opcode-stack | 1,334 |
| rtos-bchk | 912 |
| rtos-decode-matrix | 750 |
| rtos-continuation-save | 143 |
| rtos-opcode-gates | 112 |
| rtos-poseidon2 | 75 |
| rtos-decode-vectors | 38 |
| rtos-lms-fee | 1 |

Fields: stack 7,330, gas_used 5,089, exit_code 4,202, committed/c4/c5 3,418, steps 962 (a fixture can
differ in several). These are divergences of the tosctl VM from the C++ VM, not fixture defects; the lane
is red until they are fixed in the tosctl VM. The REL-02 chain lane (txn) is 576/576.

By global version (the network runs 16, and the tosctl VM only has to equal the C++ VM at 16):

| Version | Mismatched | Families |
|---|---|---|
| below 16 | 6,305 | not defects under that ruling |
| 17 and above | 1,699 | rtos-sendmsg (v19 packing cases) and others; not active on the network |
| exactly 16 | 707 | rtos-opcode-stack 667 (dictionary get on null roots), rtos-poseidon2 25, rtos-decode-matrix 12, rtos-decode-vectors 3 |

The 707 version-16 differences are defects of the tosctl VM against the C++ reference. Fixing them is tosctl VM
work, separate from this suite.

The codepage-0 instruction sweep (`vm-opcode-sweep`, 10,836 fixtures, all version 16) adds 35 differences: 21 in the
0xcf builder/store range, 12 in the 0xd7 slice range and 2 in 0xf2.
The guided-fuzzing family (`vm-fuzz-guided`, 7,573 fixtures) adds 109 more differences.

## BLS multi-scalar multiplication family

`vm/bls-multiexp-infinity` (44 fixtures, each context at versions 16 and 17, generated by
`migrate/vm_bls_multiexp.py`) runs `BLS_G1_MULTIEXP` and `BLS_G2_MULTIEXP` with the point at infinity,
batches that shrink to one operand, a decodable point outside the prime-order subgroup, invalid encodings
and, on G1, a point of order 3. Against the tosctl VM (reference `0126e5313`): compared 44, equal 29,
mismatched 15.

| Fixtures | Mismatched | Cause |
|---|---|---|
| version 17, two or more operands | 0 of 18 | both VMs use the batched routine and agree |
| version 16, infinity in a batch | 7 | the C++ VM loses the other operands; the tosctl VM, built with a newer blst, does not |
| one-operand calls, both versions | 8 | the C++ VM multiplies a single operand with the subgroup-only single-point routine and does not decode it when the scalar is zero; the tosctl VM always decodes and uses the batched routine |

At version 17 only 4 fixtures differ, all of them one-operand calls. Both groups are defects of the tosctl VM against
the C++ reference (it must equal the C++ VM at version 16), and fixing them is tosctl VM work.

## Dictionary family

`vm-dict-depth` (7,417 fixtures, all version 16) runs every dictionary instruction family on dictionaries of
every key-length class up to the deepest legal ones (a fork at every bit of a 1023-bit key). It also covers
empty dictionaries (the zero-bit one included), prefix-heavy and sparse sets, prefix-code dictionaries,
non-canonical labels, dictionaries read with a key length other than the one they were built with, damaged
nodes deep in the tree, `SUBDICT*` on a pruned root or pruned child (with and without the gas to load it),
`SUBDICT*` prefix widths at and past each key kind's limit, and gas that runs out mid-operation.
`migrate/vm_dict_depth.py` generates the contexts (its docstring has the fill recipe); the effects come only from
the C++ reference. The family is the frozen sample of a local differential of 1,052,426 cases (the generator's
`full` and `campaign` profiles and their gas sweeps).

`conformance-tosvm-dict-depth` runs this family alone against the tosctl VM, and it must stay at 0 mismatches.
tosctl `main` before the dictionary conformance PRs (#555–#563) mismatched 1,496 of these fixtures. With all of
them it mismatches none, and the full differential goes from 333,182 mismatches to 0.
