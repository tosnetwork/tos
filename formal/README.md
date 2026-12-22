# Formal verification

What the consensus must never do is decide two histories. This directory proves that one session of
one validator set cannot, under stated assumptions, and ties the proof to the code that runs.

A proof about a model says nothing about a node, and a check of a node's source reaches only
bounded inputs. So the work is split where each method is strong:

| Layer | Method | Reach |
| --- | --- | --- |
| The protocol | Lean 4 proofs (`lean/`) | any committee, any weights, any schedule, any length of run |
| The arithmetic and rules in the source | model checking of the source itself (`esbmc/`; Kani in the Rust node) | every 64-bit input |
| The link between them | complete tables printed by the proved definitions (`vectors/`) | every state of a slot |

Both nodes read the same tables in their unit tests, so each is held to the proved rule and
through it to the other.

## Run

    python3 formal/check.py

needs `lake` (Lean, version in `lean/lean-toolchain`) and `esbmc` 8.9 on `PATH`; the versions and
checksums CI uses are in `.github/workflows/formal.yml`. The tables are replayed on the node's
decision log by `test-signing-ledger`. To print them again after changing a definition:

    cd formal/lean && lake build && .lake/build/bin/vectors decision-log > ../vectors/decision-log.txt

A changed table is a changed protocol: update the Rust node's copy in the same step.

## What is proved

Assume Byzantine validators hold less than one third of the weight, and signatures cannot be
forged. Then in every run (`lean/Simplex/Protocol.lean`):

- **Agreement** (`agreement`): of two finalized candidates one is an ancestor of the other or they
  are the same. A slot finalizes one candidate (`finalized_unique`) and a finalized slot is never
  skipped (`finalized_not_skipped`).
- **Nothing is lost** (`notarized_extends`): whatever is notarized after a finalized candidate
  descends from it.
- **No slot gets stuck** (`can_skip`, `slot_settles`, `parent_exists`): an honest validator can
  always skip a slot it has not voted to finalize; once an honest quorum has done one or the other
  the slot is notarized or skipped; and then there is a parent for the next one. This is the
  absence of deadlock, not a bound on time.

For one validator over any number of crashes (`Journal.lean`, `Signer.lean`):

- **It never signs two conflicting votes** (`never_signs_conflict`), and every signature it
  released was durable first (`signed_is_durable`). This is what the protocol proof assumes of an
  honest validator (`log_admits_free`).

Of the source, for every 64-bit weight and on both compiled paths of `tos/quorum.h`: the threshold
is exactly the least weight of two thirds, `has_quorum` is the same test, and a weight is added to
a sum exactly or refused.

## Why a green result means something

- The assumptions can hold: `Witness.finalizes_two_slots` is a run, with a Byzantine validator,
  that finalizes two candidates.
- The bound is exact: `Witness.one_third_breaks_safety` is a run with exactly one third Byzantine
  that finalizes two candidates in one slot. **A committee of three equal validators tolerates no
  Byzantine one**; four tolerate one.
- The log's rule is needed: `Journal.forgetting_is_unsafe` signs a conflict when a write whose
  outcome is unknown is treated as not made.
- The checks can fail: `check.py mutants` breaks the header five ways and plants theorems without
  a proof, and requires each to be refused.

## What is not proved

- Anything across sessions: that the next validator set starts from what this one finalized.
- That the key signs nowhere else. A second process with the same key, a restored copy of the log,
  or votes from before the log existed are outside the model; the node guards against them with its
  ledger identity and the fence for unknown history, which ordinary tests cover.
- That the actors in `validator/consensus/simplex` take only the steps of the model. The conflict
  rule and the threshold are tied to the source; the parent rule of `PoolImpl` was compared by
  reading, and the guards of the vote actor are covered by ordinary tests.
- That the disk keeps what it has acknowledged. The log is proved over that assumption.
- Anything about time: how soon a slot settles depends on the network and the timeouts. A
  validator whose write of a skip vote fails does not sign it before a restart, so until then it is
  not one of the quorum `slot_settles` speaks of.
- `checked_add_validator_weight` for a sum already above the cap. The total of a validator set
  starts at zero and grows only through it, so none is; the weights of votes are added without it
  and stay below that total because each validator counts once.
- The signatures (ML-DSA-44), the virtual machine, transaction and fee accounting, the shielded
  pool, and the cell codec. None of these has a proof here.
