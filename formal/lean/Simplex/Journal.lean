/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

One validator's decision log across slow writes, failed writes and crashes.

`Protocol.lean` assumes an honest validator never signs two conflicting votes. A node that
restarts has only its disk to know what it signed, so that assumption is a claim about the order
of its writes and signatures. This file states the discipline both nodes follow and proves the
claim for every interleaving of requests, storage outcomes and crashes.

Assumptions: a record storage has confirmed survives every crash and is never rolled back, and no
other process signs with the key.
-/

namespace Simplex.Journal

/-- `disk`: records that would be found after a crash now. `flying`: records handed to storage
whose outcome is open; any of them may reach the disk at any moment until a crash. `known`: the
decisions the running node has in memory. `waiting`: the write the node is waiting for.
`stopped`: this run signs nothing more. `signed`: every vote ever signed, over all runs. -/
structure Node (D : Type) where
  disk : D → Prop
  flying : D → Prop
  known : D → Prop
  waiting : Option D
  stopped : Bool
  signed : D → Prop

variable {D : Type} (conflict : D → D → Prop)

def Node.initial : Node D :=
  ⟨fun _ => False, fun _ => False, fun _ => False, none, false, fun _ => False⟩

inductive Step : Node D → Node D → Prop
  /-- A decision is handed to storage: only with no write outstanding and no conflict in memory. -/
  | submit {n} (d) (hs : n.stopped = false) (hw : n.waiting = none)
      (hc : ∀ e, n.known e → ¬ conflict e d) :
      Step n { n with flying := fun e => n.flying e ∨ e = d, waiting := some d }
  /-- Storage makes a record durable, whether or not anyone still waits for it. -/
  | land {n} (d) (hf : n.flying d) : Step n { n with disk := fun e => n.disk e ∨ e = d }
  /-- Storage confirms the write; only now does the node take the decision into memory. A wait
  that runs out is not a step: the write simply stays outstanding. -/
  | confirm {n d} (hw : n.waiting = some d) (hd : n.disk d) :
      Step n { n with known := fun e => n.known e ∨ e = d, waiting := none }
  /-- Storage reports a failure with an unknown outcome: the node signs nothing more. The record
  may still land. -/
  | failUnknown {n d} (hw : n.waiting = some d) :
      Step n { n with waiting := none, stopped := true }
  /-- The failed write was cut from the log again and the log was read back as it was before. -/
  | failErased {n d} (hw : n.waiting = some d) (hn : ¬ n.known d) :
      Step n { n with waiting := none
                      flying := fun e => n.flying e ∧ e ≠ d
                      disk := fun e => n.disk e ∧ e ≠ d }
  /-- A known decision is signed, any number of times. -/
  | sign {n d} (hs : n.stopped = false) (hk : n.known d) :
      Step n { n with signed := fun e => n.signed e ∨ e = d }
  /-- The process dies at any point and starts again from the disk. -/
  | crash {n} : Step n { n with flying := fun _ => False, known := n.disk
                                waiting := none, stopped := false }

inductive Reachable : Node D → Prop
  | start : Reachable Node.initial
  | step {n m} (h : Reachable n) (hs : Step conflict n m) : Reachable m

/-- The invariant. `w` is the one record that may be on the disk, or on its way there, without
the node knowing it. While the node runs, it is the write the node waits for. -/
structure Good (n : Node D) (w : Option D) : Prop where
  known_disk : ∀ d, n.known d → n.disk d
  signed_known : ∀ d, n.signed d → n.known d
  known_consistent : ∀ d e, n.known d → n.known e → ¬ conflict d e
  disk_bound : ∀ d, n.disk d → n.known d ∨ w = some d
  flying_bound : ∀ d, n.flying d → n.known d ∨ w = some d
  open_free : ∀ d e, w = some d → n.known e → ¬ conflict e d
  open_waiting : n.stopped = false → w = n.waiting
  waiting_runs : ∀ d, n.waiting = some d → n.stopped = false

variable {conflict}

theorem Reachable.good (irrefl : ∀ d, ¬ conflict d d) (symm : ∀ d e, conflict d e → conflict e d)
    {n : Node D} (h : Reachable conflict n) : ∃ w, Good conflict n w := by
  induction h with
  | start => exact ⟨none, by constructor <;> simp [Node.initial]⟩
  | step _ hs ih =>
    obtain ⟨w, g⟩ := ih
    cases hs with
    | submit d hst hw hc =>
      have hwn : w = none := (g.open_waiting hst).trans hw
      subst hwn
      refine ⟨some d, g.known_disk, g.signed_known, g.known_consistent, ?_, ?_, ?_,
        fun _ => rfl, fun _ _ => hst⟩
      · exact fun e he => (g.disk_bound e he).elim .inl (by simp)
      · rintro e (he | rfl)
        · exact (g.flying_bound e he).elim .inl (by simp)
        · exact .inr rfl
      · rintro a e ha he; cases ha; exact hc e he
    | land d hf =>
      refine ⟨w, fun e he => .inl (g.known_disk e he), g.signed_known, g.known_consistent, ?_,
        g.flying_bound, g.open_free, g.open_waiting, g.waiting_runs⟩
      rintro e (he | rfl)
      · exact g.disk_bound e he
      · exact g.flying_bound e hf
    | @confirm d hw hd =>
      have hwd : w = some d := (g.open_waiting (g.waiting_runs d hw)).trans hw
      subst hwd
      have key : ∀ {P : Prop} e, (P ∨ some d = some e) → P ∨ e = d := fun e h =>
        h.imp_right fun h => (Option.some.inj h).symm
      refine ⟨none, ?_, fun e he => .inl (g.signed_known e he), ?_,
        fun e he => .inl (key e (g.disk_bound e he)),
        fun e he => .inl (key e (g.flying_bound e he)), by simp, fun _ => rfl, by simp⟩
      · rintro e (he | rfl)
        · exact g.known_disk e he
        · exact hd
      · rintro a b (ha | rfl) (hb | rfl)
        · exact g.known_consistent a b ha hb
        · exact g.open_free _ a rfl ha
        · exact fun hc => g.open_free _ b rfl hb (symm _ _ hc)
        · exact irrefl _
    | failUnknown hw =>
      exact ⟨w, g.known_disk, g.signed_known, g.known_consistent, g.disk_bound, g.flying_bound,
        g.open_free, by simp, by simp⟩
    | @failErased d hw hn =>
      have hwd : w = some d := (g.open_waiting (g.waiting_runs d hw)).trans hw
      subst hwd
      have cut : ∀ {P : Prop} e, e ≠ d → (P ∨ some d = some e) → P := fun e hne h =>
        h.resolve_right fun h => hne (Option.some.inj h).symm
      refine ⟨none, fun e he => ⟨g.known_disk e he, fun h => hn (h ▸ he)⟩, g.signed_known,
        g.known_consistent, fun e he => .inl (cut e he.2 (g.disk_bound e he.1)),
        fun e he => .inl (cut e he.2 (g.flying_bound e he.1)), by simp, fun _ => rfl, by simp⟩
    | sign hst hk =>
      refine ⟨w, g.known_disk, ?_, g.known_consistent, g.disk_bound, g.flying_bound,
        g.open_free, g.open_waiting, g.waiting_runs⟩
      rintro e (he | rfl)
      · exact g.signed_known e he
      · exact hk
    | crash =>
      refine ⟨none, fun _ h => h, fun e he => g.known_disk e (g.signed_known e he), ?_,
        fun _ h => .inl h, fun _ h => h.elim, by simp, fun _ => rfl, by simp⟩
      intro a b ha hb
      rcases g.disk_bound a ha with ha | ha <;> rcases g.disk_bound b hb with hb | hb
      · exact g.known_consistent a b ha hb
      · exact g.open_free b a hb ha
      · exact fun hc => g.open_free a b ha hb (symm _ _ hc)
      · cases ha.symm.trans hb; exact irrefl _

/-- **A validator never signs two conflicting decisions**, whatever storage does and however
often it crashes. -/
theorem never_signs_conflict (irrefl : ∀ d, ¬ conflict d d)
    (symm : ∀ d e, conflict d e → conflict e d) {n : Node D} (h : Reachable conflict n) {d e : D}
    (hd : n.signed d) (he : n.signed e) : ¬ conflict d e := by
  obtain ⟨_, g⟩ := h.good irrefl symm
  exact g.known_consistent d e (g.signed_known d hd) (g.signed_known e he)

/-- Every signature is backed by a durable record of its decision at the time it exists, and ever
after. That the signature itself is durable before it leaves the node is in `Release.lean`. -/
theorem signed_is_durable (irrefl : ∀ d, ¬ conflict d d)
    (symm : ∀ d e, conflict d e → conflict e d) {n : Node D} (h : Reachable conflict n) {d : D}
    (hd : n.signed d) : n.disk d := by
  obtain ⟨_, g⟩ := h.good irrefl symm
  exact g.known_disk d (g.signed_known d hd)

/-- A journal the node itself wrote always loads: it holds no conflicting pair, so a restart
never refuses its own records. -/
theorem disk_is_consistent (irrefl : ∀ d, ¬ conflict d d)
    (symm : ∀ d e, conflict d e → conflict e d) {n : Node D} (h : Reachable conflict n) {d e : D}
    (hd : n.disk d) (he : n.disk e) : ¬ conflict d e := by
  obtain ⟨_, g⟩ := (Reachable.step h .crash).good irrefl symm
  exact g.known_consistent d e hd he

/-! ### The guard on an outstanding write is needed

The same node, except that a wait that runs out is taken for a write that did not happen: the
node drops it and goes on. Two conflicting decisions then reach its disk. After a restart it
either signs both, as here, or must refuse its own journal and stop voting. -/

inductive ForgetfulStep (conflict : D → D → Prop) : Node D → Node D → Prop
  | sound {n m} (h : Step conflict n m) : ForgetfulStep conflict n m
  | forget {n d} (hw : n.waiting = some d) : ForgetfulStep conflict n { n with waiting := none }

inductive ForgetfulReachable (conflict : D → D → Prop) : Node D → Prop
  | start : ForgetfulReachable conflict Node.initial
  | step {n m} (h : ForgetfulReachable conflict n) (hs : ForgetfulStep conflict n m) :
      ForgetfulReachable conflict m

theorem forgetting_is_unsafe (conflict : D → D → Prop) (a b : D) :
    ∃ n : Node D, ForgetfulReachable conflict n ∧ n.signed a ∧ n.signed b := by
  have s0 : ForgetfulReachable conflict (Node.initial : Node D) := .start
  have s1 := s0.step (.sound (.submit a rfl rfl fun _ h => h.elim))
  have s2 := s1.step (.forget (d := a) rfl)
  have s3 := s2.step (.sound (.submit b rfl rfl fun _ h => h.elim))
  have s4 := s3.step (.sound (.land b (.inr rfl)))
  have s5 := s4.step (.sound (.confirm (d := b) rfl (.inr rfl)))
  have s6 := s5.step (.sound (.sign (d := b) rfl (.inr rfl)))
  have s7 := s6.step (.sound (.land a (.inl (.inr rfl))))
  have s8 := s7.step (.sound .crash)
  have s9 := s8.step (.sound (.sign (d := a) rfl (.inr rfl)))
  exact ⟨_, s9, .inr rfl, .inl (.inr rfl)⟩

end Simplex.Journal
