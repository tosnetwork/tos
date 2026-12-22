/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Runs that exist. A safety theorem whose assumptions no run satisfies says nothing, and a bound
that is not tight hides what is given up at its edge; the runs here rule both out.
-/
import Simplex.Trace

namespace Simplex.Witness
open Simplex.System Simplex.Trace

/-- A candidate's parent is the candidate with hash `0` one slot below it. -/
def parentOf (c : Cand Nat) : Option (Cand Nat) :=
  if c.slot = 0 then none else some ⟨c.slot - 1, 0⟩

def a : Cand Nat := ⟨0, 0⟩
def b : Cand Nat := ⟨1, 0⟩
def a' : Cand Nat := ⟨0, 1⟩

/-- `n` validators of weight one, the last `f` of them Byzantine. -/
def equal (n f : Nat) : Setting Nat := ⟨n, fun _ => 1, fun i => decide (n ≤ i.val + f), parentOf⟩

/-- Validators 0, 1 and 2 of four sign `v`, on top of `L`. -/
def all3 {f : Nat} (v : Vote Nat) (L : Votes (equal 4 f)) : Votes (equal 4 f) :=
  ((2 : Fin 4), v) :: ((1 : Fin 4), v) :: ((0 : Fin 4), v) :: L

def twoSlots : Votes (equal 4 1) :=
  all3 (.finalize b) <| all3 (.notarize b) <| all3 (.finalize a) <| all3 (.notarize a) []

/-- The safety theorems are not vacuous: with one of four validators Byzantine, which is within
the bound, two consecutive candidates are finalized in one run. -/
theorem finalizes_two_slots :
    (equal 4 1).system.committee.SafeFaults (equal 4 1).system.byz ∧
      Reachable twoSlots.state ∧
      Cert twoSlots.state (.finalize a) ∧ Cert twoSlots.state (.finalize b) := by
  refine ⟨?_, valid_reachable _ (by decide), (certB_iff _ _).1 (by decide),
    (certB_iff _ _).1 (by decide)⟩
  apply Committee.safeFaults_of_third
  simp only [Committee.total, Committee.weigh, Setting.system]
  rw [← weighB_eq (equal 4 1).weight (equal 4 1).byz _ (fun _ => Iff.rfl),
    ← weighB_eq (equal 4 1).weight (fun _ => true) _ (fun _ => by simp)]
  decide

def split : Votes (equal 3 1) := show List (Fin 3 × Vote Nat) from
  [(1, .finalize a'), (0, .finalize a), (1, .notarize a'), (0, .notarize a),
    (2, .finalize a'), (2, .finalize a), (2, .notarize a'), (2, .notarize a)]

/-- **The bound is tight.** With one of three equal validators Byzantine, exactly one third, two
different candidates of one slot are both finalized. An "at least two thirds" threshold tolerates
strictly less than one third: a committee of three equal members tolerates no Byzantine one. -/
theorem one_third_breaks_safety :
    Reachable split.state ∧ Cert split.state (.finalize a) ∧ Cert split.state (.finalize a') ∧
      a.slot = a'.slot ∧ a ≠ a' :=
  ⟨valid_reachable _ (by decide), (certB_iff _ _).1 (by decide), (certB_iff _ _).1 (by decide),
    rfl, by decide⟩

def bothCertified : Votes (equal 4 0) :=
  all3 (.skip 1) <| all3 (.notarize b) <| all3 (.notarize a) []

/-- **A slot can have two ready parents**, with every validator honest. Slot 1 is both notarized
and skipped, which the vote rules allow: its validators notarized the candidate and then timed
out. A leader that holds only the skip certificate builds slot 2 on slot 0; one that holds the
notarization builds on slot 1. A node must therefore accept a candidate on any ready parent:
accepting only the highest one it knows refuses proposals that are valid. -/
theorem two_ready_parents :
    (∀ i, ¬ (equal 4 0).system.byz i) ∧ Reachable bothCertified.state ∧
      ParentReady bothCertified.state (some a) 2 ∧
      ParentReady bothCertified.state (some b) 2 :=
  ⟨by intro i; have := i.isLt; simp [equal, Setting.system] at *; omega, valid_reachable _ (by decide),
    readyB_ready (by decide), readyB_ready (by decide)⟩

end Simplex.Witness
