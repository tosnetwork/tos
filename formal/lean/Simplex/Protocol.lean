/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The protocol as a transition system over the set of all votes ever signed.

The state is global: a certificate exists as soon as a quorum of votes for it has been signed,
whether or not anybody has collected them. An honest node acts on certificates it holds, which
are among those that exist, so every schedule of delays, losses, reorderings and restarts of the
network is a run of this system. Byzantine validators sign anything at any time.
-/
import Simplex.Quorum
import Simplex.Vote

namespace Simplex

variable {H : Type}

/-- One validator set in one session. `parentOf` is a function because the hash of a candidate
commits to its parent; a hash collision is outside the model. -/
structure System (H : Type) where
  committee : Committee
  byz : Fin committee.n → Prop
  parentOf : Cand H → Option (Cand H)

namespace System

variable (Y : System H)

/-- `S i v`: validator `i` has signed `v`. -/
abbrev State := Fin Y.committee.n → Vote H → Prop

variable {Y}

/-- A certificate for `v` can be formed. -/
def Cert (S : Y.State) (v : Vote H) : Prop := Y.committee.Quorum fun i => S i v

/-- The condition under which a node may notarize a candidate: its parent is certified and every
slot between the two is skipped. A candidate with no parent stands on the start of the session. -/
def ParentReady (S : Y.State) (p : Option (Cand H)) (slot : Nat) : Prop :=
  match p with
  | none => ∀ s, s < slot → Cert S (.skip s)
  | some p =>
    p.slot < slot ∧ (Cert S (.notarize p) ∨ Cert S (.finalize p)) ∧
      ∀ s, p.slot < s → s < slot → Cert S (.skip s)

def sign (S : Y.State) (i : Fin Y.committee.n) (v : Vote H) : Y.State :=
  fun j u => S j u ∨ (j = i ∧ u = v)

/-- No vote `i` has signed conflicts with `v`: what its decision log establishes. -/
def Free (S : Y.State) (i : Fin Y.committee.n) (v : Vote H) : Prop :=
  ∀ u, S i u → ¬ Conflict u v

inductive Step : Y.State → Y.State → Prop
  | byzantine {S i} (v) (hi : Y.byz i) : Step S (sign S i v)
  | notarize {S i c} (hf : Free S i (.notarize c)) (hp : ParentReady S (Y.parentOf c) c.slot) :
      Step S (sign S i (.notarize c))
  | finalize {S i c} (hf : Free S i (.finalize c)) (hn : S i (.notarize c))
      (hc : Cert S (.notarize c)) : Step S (sign S i (.finalize c))
  | skip {S i s} (hf : Free S i (.skip s)) : Step S (sign S i (.skip s))

inductive Reachable : Y.State → Prop
  | start : Reachable fun _ _ => False
  | step {S T} (hS : Reachable S) (hT : Step S T) : Reachable T

/-! ### Invariants of honest validators -/

theorem Cert.sign {S : Y.State} {v : Vote H} (h : Cert S v) (i u) : Cert (sign S i u) v :=
  h.mono fun _ hj => Or.inl hj

theorem ParentReady.sign {S : Y.State} {p : Option (Cand H)} {slot : Nat}
    (h : ParentReady S p slot) (i u) : ParentReady (System.sign S i u) p slot := by
  cases p with
  | none => exact fun s hs => (h s hs).sign i u
  | some p =>
    exact ⟨h.1, h.2.1.elim (fun x => .inl (x.sign i u)) (fun x => .inr (x.sign i u)),
      fun s h1 h2 => (h.2.2 s h1 h2).sign i u⟩

/-- What every reachable state guarantees about an honest validator. -/
structure Honest (S : Y.State) : Prop where
  /-- It never signed two conflicting votes. -/
  consistent : ∀ i, ¬ Y.byz i → ∀ u v, S i u → S i v → ¬ Conflict u v
  /-- It finalizes only what it notarized. -/
  finalize_notarized : ∀ i, ¬ Y.byz i → ∀ c, S i (.finalize c) → S i (.notarize c)
  /-- It notarized only on a ready parent. -/
  notarize_ready : ∀ i, ¬ Y.byz i → ∀ c, S i (.notarize c) → ParentReady S (Y.parentOf c) c.slot

theorem consistent_sign {S : Y.State} {i : Fin Y.committee.n} {w : Vote H} (hS : Honest S)
    (hf : ¬ Y.byz i → Free S i w) :
    ∀ j, ¬ Y.byz j → ∀ u v, System.sign S i w j u → System.sign S i w j v → ¬ Conflict u v := by
  intro j hj u v hu hv
  rcases hu with hu | ⟨rfl, rfl⟩ <;> rcases hv with hv | ⟨h1, h2⟩
  · exact hS.consistent j hj u v hu hv
  · subst h1; subst h2; exact hf hj u hu
  · exact fun hc => hf hj v hv hc.symm
  · subst h2; exact Conflict.irrefl _

theorem Reachable.honest {S : Y.State} (h : Reachable S) : Honest S := by
  induction h with
  | start => exact ⟨fun _ _ _ _ h => h.elim, fun _ _ _ h => h.elim, fun _ _ _ h => h.elim⟩
  | step _ hT hS =>
    cases hT with
    | @byzantine i v hi =>
      refine ⟨consistent_sign hS fun h => absurd hi h, ?_, ?_⟩
      · rintro j hj c (hc | ⟨rfl, _⟩)
        · exact .inl (hS.finalize_notarized j hj c hc)
        · exact absurd hi hj
      · rintro j hj c (hc | ⟨rfl, _⟩)
        · exact (hS.notarize_ready j hj c hc).sign _ _
        · exact absurd hi hj
    | @notarize i c hf hp =>
      refine ⟨consistent_sign hS fun _ => hf, ?_, ?_⟩
      · rintro j hj d (hd | ⟨_, h⟩)
        · exact .inl (hS.finalize_notarized j hj d hd)
        · cases h
      · rintro j hj d (hd | ⟨_, h⟩)
        · exact (hS.notarize_ready j hj d hd).sign _ _
        · cases h; exact hp.sign _ _
    | @finalize i c hf hn _ =>
      refine ⟨consistent_sign hS fun _ => hf, ?_, ?_⟩
      · rintro j hj d (hd | ⟨rfl, h⟩)
        · exact .inl (hS.finalize_notarized j hj d hd)
        · cases h; exact .inl hn
      · rintro j hj d (hd | ⟨_, h⟩)
        · exact (hS.notarize_ready j hj d hd).sign _ _
        · cases h
    | @skip i s hf =>
      refine ⟨consistent_sign hS fun _ => hf, ?_, ?_⟩
      · rintro j hj d (hd | ⟨_, h⟩)
        · exact .inl (hS.finalize_notarized j hj d hd)
        · cases h
      · rintro j hj d (hd | ⟨_, h⟩)
        · exact (hS.notarize_ready j hj d hd).sign _ _
        · cases h

/-! ### Safety -/

/-- `Descends a b`: `b` is `a` or a descendant of `a`. -/
inductive Descends (Y : System H) (a : Cand H) : Cand H → Prop
  | refl : Descends Y a a
  | child {b p} (hp : Y.parentOf b = some p) (h : Descends Y a p) : Descends Y a b

section
variable {S : Y.State} (hb : Y.committee.SafeFaults Y.byz) (hS : Reachable S)
include hb hS

/-- Certificates for two conflicting votes never both exist. -/
theorem no_conflicting_certs {u v : Vote H} (hu : Cert S u) (hv : Cert S v) : ¬ Conflict u v := by
  obtain ⟨i, hi, h1, h2⟩ := hu.honest_overlap hb hv
  exact hS.honest.consistent i hi u v h1 h2

/-- A finalized slot is never skipped. -/
theorem finalized_not_skipped {c : Cand H} (hc : Cert S (.finalize c)) :
    ¬ Cert S (.skip c.slot) := fun hk =>
  no_conflicting_certs hb hS hc hk (by simp [Conflict])

/-- At most one candidate of a slot is notarized. -/
theorem notarized_unique {a b : Cand H} (ha : Cert S (.notarize a)) (hb' : Cert S (.notarize b))
    (hs : a.slot = b.slot) : a = b := Classical.byContradiction fun hne =>
  no_conflicting_certs hb hS ha hb' ⟨hs, hne⟩

/-- At most one candidate of a slot is finalized. -/
theorem finalized_unique {a b : Cand H} (ha : Cert S (.finalize a)) (hb' : Cert S (.finalize b))
    (hs : a.slot = b.slot) : a = b := Classical.byContradiction fun hne =>
  no_conflicting_certs hb hS ha hb' ⟨hs, hne⟩

/-- A certified candidate, notarized or finalized, was notarized by an honest validator. -/
theorem certified_honest {c : Cand H} (hc : Cert S (.notarize c) ∨ Cert S (.finalize c)) :
    ∃ i, ¬ Y.byz i ∧ S i (.notarize c) := by
  rcases hc with hc | hc
  · exact hc.honest_member hb
  · obtain ⟨i, hi, h⟩ := hc.honest_member hb
    exact ⟨i, hi, hS.honest.finalize_notarized i hi c h⟩

/-- Once `a` is finalized, everything an honest validator ever notarizes in a later slot descends
from `a`. This is the step that carries safety from one slot to the whole chain. -/
theorem notarized_descends {a : Cand H} (ha : Cert S (.finalize a)) :
    ∀ n (b : Cand H), b.slot = n → a.slot < n →
      (∃ i, ¬ Y.byz i ∧ S i (.notarize b)) → Descends Y a b := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
    rintro b rfl hlt ⟨i, hi, hn⟩
    have hready := hS.honest.notarize_ready i hi b hn
    cases hp : Y.parentOf b with
    | none =>
      rw [hp] at hready
      exact absurd (hready a.slot hlt) (finalized_not_skipped hb hS ha)
    | some p =>
      rw [hp] at hready
      obtain ⟨h1, h2, h3⟩ := hready
      refine .child hp ?_
      rcases Nat.lt_trichotomy p.slot a.slot with h | h | h
      · exact absurd (h3 a.slot h hlt) (finalized_not_skipped hb hS ha)
      · -- the parent sits in the finalized slot, so it is `a`
        have : p = a := Classical.byContradiction fun hne => by
          rcases h2 with h2 | h2
          · exact no_conflicting_certs hb hS h2 ha ⟨h, hne⟩
          · exact no_conflicting_certs hb hS h2 ha ⟨h, hne⟩
        exact this ▸ .refl
      · exact ih p.slot h1 p rfl h (certified_honest hb hS h2)

/-- **Agreement.** Of any two finalized candidates, the one in the later slot descends from the
other: finalized candidates form one chain, for any number of validators, any weights, any
Byzantine behaviour within the bound and any network schedule. -/
theorem agreement {a b : Cand H} (ha : Cert S (.finalize a)) (hb' : Cert S (.finalize b))
    (hs : a.slot ≤ b.slot) : Descends Y a b := by
  rcases Nat.lt_or_eq_of_le hs with h | h
  · exact notarized_descends hb hS ha b.slot b rfl h (certified_honest hb hS (.inr hb'))
  · exact finalized_unique hb hS ha hb' h ▸ .refl

/-- A notarized candidate above a finalized one descends from it, so a node that builds on any
notarized tip never abandons finalized history. -/
theorem notarized_extends {a b : Cand H} (ha : Cert S (.finalize a)) (hb' : Cert S (.notarize b))
    (hs : a.slot < b.slot) : Descends Y a b :=
  notarized_descends hb hS ha b.slot b rfl hs (certified_honest hb hS (.inl hb'))

end

/-! ### Progress -/

/-- A slot is settled when it is notarized or skipped; nodes then move on. -/
def Settled (S : Y.State) (s : Nat) : Prop :=
  (∃ c : Cand H, c.slot = s ∧ Cert S (.notarize c)) ∨ Cert S (.skip s)

/-- **No slot gets stuck.** Let the live honest validators carry a quorum, and let the skip
timeout of slot `s` have expired at each of them, so that each has skipped the slot unless it has
voted to finalize it. Then the slot is settled. No timing assumption beyond that is used: this is
the statement that the votes nodes hold cannot lock each other out. -/
theorem slot_settles {S : Y.State} {s : Nat} {live : Fin Y.committee.n → Prop}
    (hq : Y.committee.Quorum live)
    (hexp : ∀ i, live i → S i (.skip s) ∨ ∃ c : Cand H, c.slot = s ∧ S i (.finalize c))
    (hfin : ∀ i, live i → ∀ c, S i (.finalize c) → Cert S (.notarize c)) : Settled S s := by
  by_cases h : ∃ i, live i ∧ ∃ c : Cand H, c.slot = s ∧ S i (.finalize c)
  · obtain ⟨i, hi, c, hc, hf⟩ := h
    exact .inl ⟨c, hc, hfin i hi c hf⟩
  · exact .inr (hq.mono fun i hi => (hexp i hi).resolve_right fun hf => h ⟨i, hi, hf⟩)

/-- The hypothesis `hfin` above holds of every honest validator in every reachable state. -/
theorem finalize_has_notarization {S : Y.State} (hS : Reachable S) :
    ∀ i, ¬ Y.byz i → ∀ c, S i (.finalize c) → Cert S (.notarize c) := by
  induction hS with
  | start => exact fun _ _ _ h => h.elim
  | step _ hT ih =>
    intro j hj d hd
    cases hT with
    | byzantine v hi =>
      rcases hd with hd | ⟨rfl, _⟩
      · exact (ih j hj d hd).sign _ _
      · exact absurd hi hj
    | notarize _ _ =>
      rcases hd with hd | ⟨_, h⟩
      · exact (ih j hj d hd).sign _ _
      · cases h
    | finalize _ _ hc =>
      rcases hd with hd | ⟨_, h⟩
      · exact (ih j hj d hd).sign _ _
      · cases h; exact hc.sign _ _
    | skip _ =>
      rcases hd with hd | ⟨_, h⟩
      · exact (ih j hj d hd).sign _ _
      · cases h

/-- **There is always something to build on.** When every slot below `s` is settled, some parent
is ready for slot `s`, so the leader of `s` can propose a candidate that nodes may notarize. -/
theorem parent_exists {S : Y.State} :
    ∀ s, (∀ t, t < s → Settled S t) → ∃ p, ParentReady S p s := by
  intro s
  induction s with
  | zero => exact fun _ => ⟨none, fun t ht => absurd ht (Nat.not_lt_zero t)⟩
  | succ s ih =>
    intro h
    rcases h s (Nat.lt_succ_self s) with ⟨c, rfl, hc⟩ | hk
    · exact ⟨some c, Nat.lt_succ_self _, .inl hc, fun t h1 h2 => by omega⟩
    · obtain ⟨p, hp⟩ := ih fun t ht => h t (Nat.lt_succ_of_lt ht)
      refine ⟨p, ?_⟩
      cases p with
      | none =>
        intro t ht
        rcases Nat.lt_succ_iff_lt_or_eq.1 ht with ht | rfl
        · exact hp t ht
        · exact hk
      | some p =>
        refine ⟨Nat.lt_succ_of_lt hp.1, hp.2.1, fun t h1 h2 => ?_⟩
        rcases Nat.lt_succ_iff_lt_or_eq.1 h2 with h2 | rfl
        · exact hp.2.2 t h1 h2
        · exact hk

end System
end Simplex
