/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Weighted quorums: the two-thirds threshold and the overlap of two quorums.
Everything here holds for any number of validators and any weights.
-/

namespace Simplex

/-- The least weight that is at least two thirds of `total`, as the nodes compute it. -/
def threshold (total : Nat) : Nat := (2 * total + 2) / 3

/-- The node's two forms of the quorum test, a threshold and a product, are the same test. -/
theorem threshold_le_iff (signed total : Nat) :
    threshold total ≤ signed ↔ 2 * total ≤ 3 * signed := by
  unfold threshold; omega

theorem threshold_le_total (total : Nat) : threshold total ≤ total := by
  unfold threshold; omega

/-- Below one third of Byzantine weight the overlap of two quorums is not all Byzantine. -/
theorem third_below_overlap {byz total : Nat} (h : 3 * byz < total) :
    byz + total < 2 * threshold total := by
  unfold threshold; omega

/-- A committee: `n` validators, each with a weight. -/
structure Committee where
  n : Nat
  weight : Fin n → Nat

open Classical in
/-- The weight, over the list `l`, of the validators satisfying `p`. -/
noncomputable def weighList {n : Nat} (w : Fin n → Nat) (p : Fin n → Prop) :
    List (Fin n) → Nat
  | [] => 0
  | i :: l => (if p i then w i else 0) + weighList w p l

theorem weighList_mono {n : Nat} (w : Fin n → Nat) {p q : Fin n → Prop}
    (h : ∀ i, p i → q i) (l : List (Fin n)) : weighList w p l ≤ weighList w q l := by
  induction l with
  | nil => simp [weighList]
  | cons i l ih =>
    simp only [weighList]
    by_cases hp : p i
    · simp only [hp, h i hp, ite_true]; omega
    · simp only [hp, ite_false]; omega

/-- Inclusion and exclusion, as the inequality that is needed. -/
theorem weighList_overlap {n : Nat} (w : Fin n → Nat) (p q : Fin n → Prop)
    (l : List (Fin n)) :
    weighList w p l + weighList w q l ≤
      weighList w (fun _ => True) l + weighList w (fun i => p i ∧ q i) l := by
  induction l with
  | nil => simp [weighList]
  | cons i l ih =>
    simp only [weighList]
    by_cases hp : p i <;> by_cases hq : q i <;> simp [hp, hq] <;> omega

theorem weighList_union {n : Nat} (w : Fin n → Nat) (p q : Fin n → Prop)
    (l : List (Fin n)) :
    weighList w (fun i => p i ∨ q i) l ≤ weighList w p l + weighList w q l := by
  induction l with
  | nil => simp [weighList]
  | cons i l ih =>
    simp only [weighList]
    by_cases hp : p i <;> by_cases hq : q i <;> simp [hp, hq] <;> omega

namespace Committee

noncomputable def weigh (C : Committee) (p : Fin C.n → Prop) : Nat :=
  weighList C.weight p (List.finRange C.n)

noncomputable def total (C : Committee) : Nat := C.weigh fun _ => True

/-- The signers `p` reach the quorum threshold. -/
def Quorum (C : Committee) (p : Fin C.n → Prop) : Prop := threshold C.total ≤ C.weigh p

theorem Quorum.mono {C : Committee} {p q : Fin C.n → Prop} (hp : C.Quorum p)
    (h : ∀ i, p i → q i) : C.Quorum q :=
  Nat.le_trans hp (weighList_mono C.weight h _)

/-- The exact fault bound for safety: Byzantine weight below the least overlap of two quorums. -/
def SafeFaults (C : Committee) (byz : Fin C.n → Prop) : Prop :=
  C.weigh byz + C.total < 2 * threshold C.total

/-- The usual assumption implies the exact bound. -/
theorem safeFaults_of_third {C : Committee} {byz : Fin C.n → Prop}
    (h : 3 * C.weigh byz < C.total) : C.SafeFaults byz :=
  third_below_overlap h

/-- Two quorums share an honest validator. -/
theorem Quorum.honest_overlap {C : Committee} {byz p q : Fin C.n → Prop}
    (hb : C.SafeFaults byz) (hp : C.Quorum p) (hq : C.Quorum q) :
    ∃ i, ¬ byz i ∧ p i ∧ q i := by
  apply Classical.byContradiction
  intro hne
  have hsub : ∀ i, (p i ∧ q i) → byz i := fun i hi =>
    Classical.byContradiction fun hbi => hne ⟨i, hbi, hi.1, hi.2⟩
  have h1 := weighList_overlap C.weight p q (List.finRange C.n)
  have h2 := weighList_mono C.weight hsub (List.finRange C.n)
  unfold SafeFaults at hb
  unfold Quorum at hp hq
  unfold total weigh at *
  omega

/-- A quorum has an honest member. -/
theorem Quorum.honest_member {C : Committee} {byz p : Fin C.n → Prop}
    (hb : C.SafeFaults byz) (hp : C.Quorum p) : ∃ i, ¬ byz i ∧ p i := by
  obtain ⟨i, h1, h2, _⟩ := hp.honest_overlap hb hp
  exact ⟨i, h1, h2⟩

end Committee
end Simplex
