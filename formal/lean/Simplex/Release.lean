/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

From a decision to the signature that leaves the node.

`Journal.lean` is about decisions. Signing is randomized, so two signatures of one vote are two
different objects, and peers may hold either. This file adds the second write of the signing path:
intent durable, sign, signature durable, release. It proves that every signature that leaves the
node is on its disk, that a vote leaves with one signature only, over all restarts, and that votes
that left do not conflict. `Journal.Node.signed` counts a vote as soon as its signature exists.
-/
import Simplex.Journal

namespace Simplex.Release

open Journal (Node)

/-- `log`: the decisions. For each decision, `stored`: the signature on the disk; `pending`: the
signature handed to storage, whose outcome is open; `known`: the signature the running node knows
to be on the disk. `released`: every signature that ever left the node, over all runs. -/
structure Signer (D S : Type) where
  log : Node D
  stored : D → Option S
  pending : D → Option S
  known : D → Option S
  released : D → S → Prop

variable {D S : Type} [DecidableEq D] (conflict : D → D → Prop)

def set (f : D → Option S) (d : D) (s : Option S) : D → Option S := fun e => if e = d then s else f e

def Signer.initial : Signer D S :=
  ⟨Node.initial, fun _ => none, fun _ => none, fun _ => none, fun _ _ => False⟩

inductive Step : Signer D S → Signer D S → Prop
  /-- The decision log takes a step that signs nothing and forgets no decision it knows. The rest of
  the node goes on as it was. -/
  | decide {n l} (h : Journal.Step conflict n.log l) (hs : l.signed = n.log.signed)
      (hr : ∀ d, n.log.known d → l.known d) : Step n { n with log := l }
  /-- A known decision without a signature is signed and the signature handed to storage. -/
  | sign {n} (d s) (hr : n.log.stopped = false) (hk : n.log.known d) (hn : n.known d = none)
      (hp : n.pending d = none) :
      Step n { n with log := { n.log with signed := fun e => n.log.signed e ∨ e = d }
                      pending := set n.pending d (some s) }
  /-- Storage makes the signature durable, whether or not anyone still waits for it. -/
  | land {n d s} (h : n.pending d = some s) : Step n { n with stored := set n.stored d (some s) }
  /-- Storage confirms the write. A write that fails or runs out of time is not a step: it stays
  pending, and in this run the decision is not signed again. -/
  | confirm {n d s} (hp : n.pending d = some s) (h : n.stored d = some s) :
      Step n { n with known := set n.known d (some s), pending := set n.pending d none }
  /-- A signature known to be durable leaves the node, any number of times. -/
  | release {n d s} (h : n.known d = some s) :
      Step n { n with released := fun e t => n.released e t ∨ (e = d ∧ t = s) }
  /-- The process dies at any point and starts again from the disk. -/
  | crash {n l} (h : Journal.Step conflict n.log l) (hl : l.known = n.log.disk)
      (hs : l.signed = n.log.signed) :
      Step n { n with log := l, pending := fun _ => none, known := n.stored }

inductive Reachable : Signer D S → Prop
  | start : Reachable Signer.initial
  | step {n m} (h : Reachable n) (hs : Step conflict n m) : Reachable m

structure Good (n : Signer D S) : Prop where
  log : Journal.Reachable conflict n.log
  known_stored : ∀ d s, n.known d = some s → n.stored d = some s
  released_stored : ∀ d s, n.released d s → n.stored d = some s
  pending_new : ∀ d s, n.pending d = some s → n.known d = none ∧ ∀ t, n.stored d = some t → t = s
  stored_known : ∀ d s, n.stored d = some s → n.known d = some s ∨ n.pending d = some s
  stored_signed : ∀ d s, n.stored d = some s → n.log.signed d
  pending_signed : ∀ d s, n.pending d = some s → n.log.signed d

variable {conflict}

theorem Reachable.good {n : Signer D S} (h : Reachable conflict n) : Good conflict n := by
  induction h with
  | start => exact ⟨.start, by simp [Signer.initial], by simp [Signer.initial],
      by simp [Signer.initial], by simp [Signer.initial], by simp [Signer.initial],
      by simp [Signer.initial]⟩
  | @step n m _ hs g =>
    cases hs with
    | decide h hs _ =>
      exact ⟨g.log.step h, g.known_stored, g.released_stored, g.pending_new, g.stored_known,
        fun d s hd => hs ▸ g.stored_signed d s hd, fun d s hd => hs ▸ g.pending_signed d s hd⟩
    | sign d s hr hk hn hp =>
      have no : ∀ t, n.stored d ≠ some t := fun t ht =>
        (g.stored_known d t ht).elim (by simp [hn]) (by simp [hp])
      refine ⟨g.log.step (.sign hr hk), g.known_stored, g.released_stored, ?_, ?_,
        fun e t he => .inl (g.stored_signed e t he), ?_⟩
      · intro e t he
        by_cases hed : e = d
        · subst hed; exact ⟨hn, fun u hu => (no u hu).elim⟩
        · simp only [set, hed, ite_false] at he; exact g.pending_new e t he
      · intro e t he
        by_cases hed : e = d
        · subst hed; exact (no t he).elim
        · simpa [set, hed] using g.stored_known e t he
      · intro e t he
        by_cases hed : e = d
        · exact .inr hed
        · simp only [set, hed, ite_false] at he; exact .inl (g.pending_signed e t he)
    | @land d s hp =>
      have ⟨hn, hu⟩ := g.pending_new d s hp
      have keep : ∀ e t, n.stored e = some t → set n.stored d (some s) e = some t := fun e t he => by
        by_cases hed : e = d
        · subst hed; simp [set, hu t he]
        · simpa [set, hed] using he
      refine ⟨g.log, fun e t he => keep e t (g.known_stored e t he),
        fun e t he => keep e t (g.released_stored e t he), ?_, ?_, ?_, g.pending_signed⟩
      · intro e t he
        refine ⟨(g.pending_new e t he).1, fun u hu' => ?_⟩
        by_cases hed : e = d
        · subst hed; simp only [set, ite_true] at hu'; exact Option.some.inj (hu'.symm.trans (hp.symm.trans he))
        · simp only [set, hed, ite_false] at hu'; exact (g.pending_new e t he).2 u hu'
      · intro e t he
        by_cases hed : e = d
        · subst hed; simp only [set, ite_true] at he; exact .inr (hp.trans he)
        · simp only [set, hed, ite_false] at he; exact g.stored_known e t he
      · intro e t he
        by_cases hed : e = d
        · subst hed; exact g.pending_signed e s hp
        · simp only [set, hed, ite_false] at he; exact g.stored_signed e t he
    | @confirm d s hp hd =>
      refine ⟨g.log, ?_, g.released_stored, ?_, ?_, g.stored_signed, ?_⟩
      · intro e t he
        by_cases hed : e = d
        · subst hed; simp only [set, ite_true] at he; exact hd.trans he
        · simp only [set, hed, ite_false] at he; exact g.known_stored e t he
      · intro e t he
        by_cases hed : e = d
        · subst hed; simp [set] at he
        · simp only [set, hed, ite_false] at he ⊢; exact g.pending_new e t he
      · intro e t he
        by_cases hed : e = d
        · subst hed; simp only [set, ite_true]; exact .inl (hd.symm.trans he)
        · simpa [set, hed] using g.stored_known e t he
      · intro e t he
        by_cases hed : e = d
        · subst hed; simp [set] at he
        · simp only [set, hed, ite_false] at he; exact g.pending_signed e t he
    | release h =>
      refine ⟨g.log, g.known_stored, ?_, g.pending_new, g.stored_known, g.stored_signed,
        g.pending_signed⟩
      rintro e t (he | ⟨rfl, rfl⟩)
      · exact g.released_stored e t he
      · exact g.known_stored _ _ h
    | crash h _ hs =>
      exact ⟨g.log.step h, fun _ _ h => h, g.released_stored, by simp, fun _ _ h => .inl h,
        fun d s hd => hs ▸ g.stored_signed d s hd, by simp⟩

/-- **What left the node is on its disk**, so a restart finds it again. -/
theorem released_is_stored {n : Signer D S} (h : Reachable conflict n) {d : D} {s : S}
    (hr : n.released d s) : n.stored d = some s := h.good.released_stored d s hr

/-- **A vote leaves with one signature only**, over all restarts. -/
theorem released_once {n : Signer D S} (h : Reachable conflict n) {d : D} {s t : S}
    (hs : n.released d s) (ht : n.released d t) : s = t :=
  Option.some.inj ((released_is_stored h hs).symm.trans (released_is_stored h ht))

/-- **Votes that left the node do not conflict.** -/
theorem released_never_conflict (irrefl : ∀ d, ¬ conflict d d)
    (symm : ∀ d e, conflict d e → conflict e d) {n : Signer D S} (h : Reachable conflict n)
    {d e : D} {s t : S} (hd : n.released d s) (he : n.released e t) : ¬ conflict d e :=
  Journal.never_signs_conflict irrefl symm h.good.log
    (h.good.stored_signed d s (released_is_stored h hd))
    (h.good.stored_signed e t (released_is_stored h he))

/-- A sound node does release: it signs, dies before the write, signs again and sends the second
signature once that one is durable. -/
theorem release_happens (conflict : D → D → Prop) (d : D) (s t : S) :
    ∃ n : Signer D S, Reachable conflict n ∧ n.released d t ∧ (s ≠ t → ¬ n.released d s) := by
  have s0 : Reachable conflict (Signer.initial : Signer D S) := .start
  have s1 := s0.step (.decide (.submit d rfl rfl fun _ h => h.elim) rfl fun _ h => h)
  have s2 := s1.step (.decide (.land d (.inr rfl)) rfl fun _ h => h)
  have s3 := s2.step (.decide (.confirm (d := d) rfl (.inr rfl)) rfl fun _ h => .inl h)
  have s4 := s3.step (.sign d s rfl (.inr rfl) rfl rfl)
  have s5 := s4.step (.crash .crash rfl rfl)
  have s6 := s5.step (.sign d t rfl (.inr rfl) rfl rfl)
  have s7 := s6.step (.land (d := d) (s := t) (by simp [set]))
  have s8 := s7.step (.confirm (d := d) (s := t) (by simp [set]) (by simp [set]))
  have s9 := s8.step (.release (d := d) (s := t) (by simp [set]))
  exact ⟨_, s9, .inr ⟨rfl, rfl⟩, fun hne hs => hne (released_once s9 hs (.inr ⟨rfl, rfl⟩))⟩

/-! ### The second write is needed

The same node, except that a signature may leave as soon as it exists. Two signatures of one vote
then leave it: the first is lost in a crash before it is durable, and the node signs again. -/

inductive EarlyReachable (conflict : D → D → Prop) : Signer D S → Prop
  | start : EarlyReachable conflict Signer.initial
  | step {n m} (h : EarlyReachable conflict n) (hs : Step conflict n m) : EarlyReachable conflict m
  | early {n d s} (h : EarlyReachable conflict n) (hp : n.pending d = some s) :
      EarlyReachable conflict { n with released := fun e t => n.released e t ∨ (e = d ∧ t = s) }

theorem early_release_is_unsafe (conflict : D → D → Prop) (d : D) (s t : S) :
    ∃ n : Signer D S, EarlyReachable conflict n ∧ n.released d s ∧ n.released d t := by
  have s0 : EarlyReachable conflict (Signer.initial : Signer D S) := .start
  have s1 := s0.step (.decide (.submit d rfl rfl fun _ h => h.elim) rfl fun _ h => h)
  have s2 := s1.step (.decide (.land d (.inr rfl)) rfl fun _ h => h)
  have s3 := s2.step (.decide (.confirm (d := d) rfl (.inr rfl)) rfl fun _ h => .inl h)
  have s4 := s3.step (.sign d s rfl (.inr rfl) rfl rfl)
  have s5 := s4.early (d := d) (s := s) (by simp [set])
  have s6 := s5.step (.crash .crash rfl rfl)
  have s7 := s6.step (.sign d t rfl (.inr rfl) rfl rfl)
  have s8 := s7.early (d := d) (s := t) (by simp [set])
  exact ⟨_, s8, .inl (.inr ⟨rfl, rfl⟩), .inr ⟨rfl, rfl⟩⟩

end Simplex.Release
