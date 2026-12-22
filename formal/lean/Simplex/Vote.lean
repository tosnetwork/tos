/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Votes, the pairs one validator must never sign together, and the per-slot index the nodes use
to refuse the second vote of such a pair.
-/

namespace Simplex

/-- A candidate block. The hash commits to the block and to its parent. -/
structure Cand (H : Type) where
  slot : Nat
  hash : H
  deriving DecidableEq, Repr

inductive Vote (H : Type) where
  | notarize (c : Cand H)
  | finalize (c : Cand H)
  | skip (slot : Nat)
  deriving DecidableEq, Repr

variable {H : Type}

def Vote.slot : Vote H → Nat
  | .notarize c => c.slot
  | .finalize c => c.slot
  | .skip s => s

/-- Two votes of one validator that prove misbehaviour. A skip beside a notarize is allowed. -/
def Conflict : Vote H → Vote H → Prop
  | .notarize a, .notarize b => a.slot = b.slot ∧ a ≠ b
  | .finalize a, .finalize b => a.slot = b.slot ∧ a ≠ b
  | .notarize a, .finalize b => a.slot = b.slot ∧ a ≠ b
  | .finalize a, .notarize b => a.slot = b.slot ∧ a ≠ b
  | .finalize a, .skip s => a.slot = s
  | .skip s, .finalize a => a.slot = s
  | .notarize _, .skip _ => False
  | .skip _, .notarize _ => False
  | .skip _, .skip _ => False

theorem Conflict.symm {u v : Vote H} (h : Conflict u v) : Conflict v u := by
  cases u <;> cases v <;> simp_all [Conflict] <;> exact fun e => h.2 e.symm

theorem Conflict.irrefl (v : Vote H) : ¬ Conflict v v := by
  cases v <;> simp [Conflict]

theorem Conflict.same_slot {u v : Vote H} (h : Conflict u v) : u.slot = v.slot := by
  cases u <;> cases v <;> simp_all [Conflict, Vote.slot]

/-- What a node has decided in one slot. -/
structure SlotIndex (H : Type) where
  notarize : Option H := none
  finalize : Option H := none
  skip : Bool := false
  deriving DecidableEq, Repr

inductive Verdict where
  | new | same | conflict
  deriving DecidableEq, Repr

/-- A vote with its slot left out: what the per-slot index sees. -/
inductive SlotVote (H : Type) where
  | notarize (h : H)
  | finalize (h : H)
  | skip
  deriving DecidableEq, Repr

def SlotVote.at (s : Nat) : SlotVote H → Vote H
  | .notarize h => .notarize ⟨s, h⟩
  | .finalize h => .finalize ⟨s, h⟩
  | .skip => .skip s

variable [DecidableEq H]

/-- The check a node makes before it records a decision, case by case as the nodes write it. -/
def SlotIndex.check (x : SlotIndex H) : SlotVote H → Verdict
  | .notarize h =>
    match x.notarize with
    | some a => if a = h then .same else .conflict
    | none =>
      match x.finalize with
      | some b => if b = h then .new else .conflict
      | none => .new
  | .finalize h =>
    match x.finalize with
    | some b => if b = h then .same else .conflict
    | none =>
      if x.skip then .conflict
      else
        match x.notarize with
        | some a => if a = h then .new else .conflict
        | none => .new
  | .skip => if x.skip then .same else if x.finalize.isSome then .conflict else .new

def SlotIndex.apply (x : SlotIndex H) : SlotVote H → SlotIndex H
  | .notarize h => { x with notarize := some h }
  | .finalize h => { x with finalize := some h }
  | .skip => { x with skip := true }

/-- The votes an index stands for. -/
def SlotIndex.Has (x : SlotIndex H) : SlotVote H → Prop
  | .notarize h => x.notarize = some h
  | .finalize h => x.finalize = some h
  | .skip => x.skip = true

/-- The index holds no conflicting pair. -/
def SlotIndex.Consistent (x : SlotIndex H) (s : Nat) : Prop :=
  ∀ u v, x.Has u → x.Has v → ¬ Conflict (u.at s) (v.at s)

/-- `same` means exactly that the decision is already recorded. -/
theorem SlotIndex.check_same_iff (x : SlotIndex H) (v : SlotVote H) :
    x.check v = .same ↔ x.Has v := by
  cases v <;> simp only [check, Has] <;> (repeat' split) <;> simp_all

/-- `conflict` means exactly that a recorded decision conflicts with this one. -/
theorem SlotIndex.check_conflict_iff (x : SlotIndex H) (s : Nat) (hx : x.Consistent s)
    (v : SlotVote H) :
    x.check v = .conflict ↔ ∃ u, x.Has u ∧ Conflict (u.at s) (v.at s) := by
  constructor
  · intro h
    obtain ⟨n, f, k⟩ := x
    cases v with
    | notarize a =>
      cases n with
      | some b => exact ⟨.notarize b, rfl, by simp_all [check, Conflict, SlotVote.at]⟩
      | none =>
        cases f with
        | some b => exact ⟨.finalize b, rfl, by simp_all [check, Conflict, SlotVote.at]⟩
        | none => simp [check] at h
    | finalize a =>
      cases f with
      | some b => exact ⟨.finalize b, rfl, by simp_all [check, Conflict, SlotVote.at]⟩
      | none =>
        cases k with
        | true => exact ⟨.skip, rfl, by simp [Conflict, SlotVote.at]⟩
        | false =>
          cases n with
          | some b => exact ⟨.notarize b, rfl, by simp_all [check, Conflict, SlotVote.at]⟩
          | none => simp [check] at h
    | skip =>
      cases f with
      | some b => exact ⟨.finalize b, rfl, by simp [Conflict, SlotVote.at]⟩
      | none => cases k <;> simp [check] at h
  · intro ⟨u, hu, hc⟩
    cases hv : x.check v with
    | conflict => rfl
    | same => exact absurd hc (hx u v hu ((x.check_same_iff v).1 hv))
    | new =>
      exfalso
      obtain ⟨n, f, k⟩ := x
      cases v <;> cases u <;> cases n <;> cases f <;> cases k <;>
        simp only [check, Has, Conflict, SlotVote.at] at hv hu hc <;>
        (repeat' split at hv) <;> simp_all

theorem SlotIndex.has_apply {x : SlotIndex H} {v u : SlotVote H} (hv : x.check v = .new) :
    (x.apply v).Has u ↔ x.Has u ∨ u = v := by
  obtain ⟨n, f, k⟩ := x
  cases v <;> cases u <;> cases n <;> cases f <;> cases k <;>
    simp only [check] at hv <;> (repeat' split at hv) <;>
    simp_all [apply, Has] <;> exact eq_comm

omit [DecidableEq H] in
theorem SlotIndex.consistent_empty (s : Nat) : ({} : SlotIndex H).Consistent s := by
  intro u v hu; cases u <;> simp [Has] at hu

/-- Recording only what `check` calls new never puts a conflicting pair in the index. -/
theorem SlotIndex.Consistent.apply {x : SlotIndex H} {s : Nat} (hx : x.Consistent s)
    {v : SlotVote H} (hv : x.check v = .new) : (x.apply v).Consistent s := by
  have hno : ∀ u, x.Has u → ¬ Conflict (u.at s) (v.at s) := fun u hu hc => by
    have := (x.check_conflict_iff s hx v).2 ⟨u, hu, hc⟩
    simp [hv] at this
  intro a b ha hb
  rcases (has_apply hv).1 ha with ha | ha <;> rcases (has_apply hv).1 hb with hb | hb
  · exact hx a b ha hb
  · exact hb ▸ hno a ha
  · exact fun hc => hno b hb (ha ▸ hc.symm)
  · exact ha ▸ hb ▸ Conflict.irrefl _

/-- Feed a sequence of requests to an index; the verdict of each, in order. -/
def SlotIndex.run (x : SlotIndex H) : List (SlotVote H) → List Verdict
  | [] => []
  | v :: vs =>
    let r := x.check v
    r :: run (if r = .new then x.apply v else x) vs

end Simplex
