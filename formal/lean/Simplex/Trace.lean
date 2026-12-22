/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

An executable check of a recorded sequence of votes, proved sound: a trace it accepts is a run
of the protocol, so every theorem of `Protocol.lean` applies to it.
-/
import Simplex.Protocol

namespace Simplex.Trace

/-- A `System` whose parts can be computed. -/
structure Setting (H : Type) where
  n : Nat
  weight : Fin n → Nat
  byz : Fin n → Bool
  parentOf : Cand H → Option (Cand H)

variable {H : Type}

def Setting.system (X : Setting H) : System H :=
  ⟨⟨X.n, X.weight⟩, fun i => X.byz i = true, X.parentOf⟩

/-- Votes in the order they were signed, the latest first. -/
abbrev Votes (X : Setting H) := List (Fin X.n × Vote H)

def Votes.state {X : Setting H} (L : Votes X) : X.system.State :=
  fun (i : Fin X.n) v => List.Mem (i, v) L

def weighB {n : Nat} (w : Fin n → Nat) (p : Fin n → Bool) : List (Fin n) → Nat
  | [] => 0
  | i :: l => (if p i then w i else 0) + weighB w p l

theorem weighB_eq {n : Nat} (w : Fin n → Nat) (p : Fin n → Bool) (q : Fin n → Prop)
    (h : ∀ i, p i = true ↔ q i) (l : List (Fin n)) : weighB w p l = weighList w q l := by
  induction l with
  | nil => rfl
  | cons i l ih =>
    simp only [weighB, weighList, ih]
    by_cases hq : q i
    · simp [hq, (h i).2 hq]
    · simp [hq, mt (h i).1 hq]

def quorumB (X : Setting H) (p : Fin X.n → Bool) : Bool :=
  threshold (weighB X.weight (fun _ => true) (List.finRange X.n)) ≤
    weighB X.weight p (List.finRange X.n)

theorem quorumB_iff (X : Setting H) (p : Fin X.n → Bool) (q : Fin X.n → Prop)
    (h : ∀ i, p i = true ↔ q i) : quorumB X p = true ↔ X.system.committee.Quorum q := by
  simp only [quorumB, decide_eq_true_eq, Committee.Quorum, Committee.total, Committee.weigh,
    Setting.system, weighB_eq X.weight p q h, weighB_eq X.weight (fun _ => true) (fun _ => True)
      (fun _ => by simp)]

variable [DecidableEq H]

def certB {X : Setting H} (L : Votes X) (v : Vote H) : Bool :=
  quorumB X fun i => decide ((i, v) ∈ L)

theorem certB_iff {X : Setting H} (L : Votes X) (v : Vote H) :
    certB L v = true ↔ System.Cert L.state v :=
  quorumB_iff X _ _ fun _ => decide_eq_true_iff

def conflictB : Vote H → Vote H → Bool
  | .notarize a, .notarize b | .finalize a, .finalize b
  | .notarize a, .finalize b | .finalize a, .notarize b => a.slot == b.slot && a != b
  | .finalize a, .skip s | .skip s, .finalize a => a.slot == s
  | .notarize _, .skip _ | .skip _, .notarize _ | .skip _, .skip _ => false

theorem conflictB_iff (u v : Vote H) : conflictB u v = true ↔ Conflict u v := by
  cases u <;> cases v <;> simp [conflictB, Conflict]

def freeB {X : Setting H} (L : Votes X) (i : Fin X.n) (v : Vote H) : Bool :=
  L.all fun e => e.1 != i || !conflictB e.2 v

theorem freeB_free {X : Setting H} {L : Votes X} {i : Fin X.n} {v : Vote H}
    (h : freeB L i v = true) : System.Free L.state i v := by
  intro u hu hc
  have := List.all_eq_true.1 h (i, u) hu
  simp [(conflictB_iff u v).2 hc] at this

def readyB {X : Setting H} (L : Votes X) (p : Option (Cand H)) (slot : Nat) : Bool :=
  match p with
  | none => (List.range slot).all fun s => certB L (.skip s)
  | some p =>
    decide (p.slot < slot) && (certB L (.notarize p) || certB L (.finalize p)) &&
      (List.range slot).all fun s => decide (s ≤ p.slot) || certB L (.skip s)

theorem readyB_ready {X : Setting H} {L : Votes X} {p : Option (Cand H)} {slot : Nat}
    (h : readyB L p slot = true) : System.ParentReady L.state p slot := by
  cases p with
  | none =>
    intro s hs
    exact (certB_iff L _).1 (List.all_eq_true.1 h s (List.mem_range.2 hs))
  | some p =>
    simp only [readyB, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h
    refine ⟨h.1.1, h.1.2.imp (certB_iff L _).1 (certB_iff L _).1, fun s h1 h2 => ?_⟩
    have := List.all_eq_true.1 h.2 s (List.mem_range.2 h2)
    simp only [Bool.or_eq_true, decide_eq_true_eq] at this
    exact (certB_iff L _).1 (this.resolve_left (by omega))

/-- Whether validator `i` may sign `v` after the votes `L`. -/
def allowed {X : Setting H} (L : Votes X) (i : Fin X.n) (v : Vote H) : Bool :=
  X.byz i || (freeB L i v &&
    match v with
    | .notarize c => readyB L (X.parentOf c) c.slot
    | .finalize c => decide ((i, .notarize c) ∈ L) && certB L (.notarize c)
    | .skip _ => true)

def valid {X : Setting H} : Votes X → Bool
  | [] => true
  | (i, v) :: L => valid L && allowed L i v

omit [DecidableEq H] in
theorem state_cons {X : Setting H} (L : Votes X) (i : Fin X.n) (v : Vote H) :
    Votes.state ((i, v) :: L) = System.sign (Votes.state L) i v := by
  funext j u
  exact propext ((List.mem_cons (a := ((j, u) : Fin X.n × Vote H)) (b := (i, v)) (l := L)).trans
    ⟨fun h => h.elim (fun h => .inr (Prod.mk.inj h)) .inl,
      fun h => h.elim .inr fun h => .inl (Prod.ext h.1 h.2)⟩)

theorem step_of_allowed {X : Setting H} {L : Votes X} {i : Fin X.n} {v : Vote H}
    (h : allowed L i v = true) : System.Step (Votes.state L) (System.sign (Votes.state L) i v) := by
  unfold allowed at h
  rw [Bool.or_eq_true] at h
  rcases h with h | h
  · exact .byzantine v h
  · rw [Bool.and_eq_true] at h
    cases v with
    | notarize c => exact .notarize (freeB_free h.1) (readyB_ready h.2)
    | finalize c =>
      have h2 := h.2
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h2
      exact .finalize (freeB_free h.1) h2.1 ((certB_iff L _).1 h2.2)
    | skip s => exact .skip (freeB_free h.1)

/-- **A trace the checker accepts is a run of the protocol.** -/
theorem valid_reachable {X : Setting H} :
    ∀ L : Votes X, valid L = true → System.Reachable L.state
  | [], _ => by
    have : Votes.state ([] : Votes X) = fun _ _ => False := by
      funext i v; exact propext ⟨fun h => (List.not_mem_nil h).elim, fun h => h.elim⟩
    rw [this]; exact .start
  | (i, v) :: L, h => by
    simp only [valid, Bool.and_eq_true] at h
    rw [state_cons]
    exact .step (valid_reachable L h.1) (step_of_allowed h.2)

end Simplex.Trace
