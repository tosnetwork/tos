/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Messages between shards. A shard does not list the messages it has processed: it keeps a few records, each
saying "everything of these addresses up to this time and hash that the masterchain block of this number could
see". A validator reads the queues of its neighbours against the records before and after a block, and a message
has to be imported exactly when the records after the block count it and those before do not. Here it is derived
from these rules that a message is imported once, never twice and never passed over.
-/
import Transfer.Printed

namespace Transfer.Queue

/-! ### Shards -/

/-- The addresses that begin with the same bits: those that give `index` when the last `free` bits are cut off. -/
structure Shard where
  free : Nat
  index : Nat
  deriving Repr, DecidableEq

def Shard.has (s : Shard) (address : Nat) : Prop := address / 2 ^ s.free = s.index

/-- The first shard is the second or was split into it. -/
def Shard.above (p c : Shard) : Prop := c.free ≤ p.free ∧ c.index / 2 ^ (p.free - c.free) = p.index

theorem Shard.above_refl (s : Shard) : s.above s := ⟨Nat.le_refl _, by simp⟩

theorem Shard.above_has {p c : Shard} (h : p.above c) {a : Nat} (ha : c.has a) : p.has a := by
  unfold above has at *
  obtain ⟨le, h⟩ := h
  rw [← ha, Nat.div_div_eq_div_mul, ← Nat.pow_add, Nat.add_sub_cancel' le] at h
  exact h

theorem Shard.above_trans {p c d : Shard} (h : p.above c) (h' : c.above d) : p.above d := by
  unfold above at *
  obtain ⟨le, h⟩ := h
  obtain ⟨le', h'⟩ := h'
  refine ⟨Nat.le_trans le' le, ?_⟩
  rw [← h', Nat.div_div_eq_div_mul, ← Nat.pow_add] at h
  have : c.free - d.free + (p.free - c.free) = p.free - d.free := by omega
  rw [this] at h
  exact h

/-- Two shards that share an address are one, or one of them was split into the other. -/
theorem Shard.meet {s t : Shard} {a : Nat} (hs : s.has a) (ht : t.has a) (le : t.free ≤ s.free) : s.above t := by
  unfold has at *
  refine ⟨le, ?_⟩
  rw [← ht, Nat.div_div_eq_div_mul, ← Nat.pow_add, Nat.add_sub_cancel' le]
  exact hs

/-! ### Messages and records -/

/-- A place in the one order in which all messages are processed. -/
structure Place where
  time : Nat
  hash : Nat
  deriving Repr, DecidableEq

def Place.upTo (x y : Place) : Prop := x.time < y.time ∨ (x.time = y.time ∧ x.hash ≤ y.hash)

theorem Place.upTo_refl (x : Place) : x.upTo x := .inr ⟨rfl, Nat.le_refl _⟩

theorem Place.upTo_trans {x y z : Place} (h : x.upTo y) (h' : y.upTo z) : x.upTo z := by
  unfold upTo at *; omega

theorem Place.upTo_total (x y : Place) : x.upTo y ∨ y.upTo x := by
  unfold upTo; omega

structure Msg where
  place : Place
  /-- Where it is, and where it goes next. -/
  now : Nat
  next : Nat
  /-- Both are in one workchain. -/
  near : Bool
  /-- When it was put into the queue it is in. -/
  queued : Nat
  deriving Repr, DecidableEq

structure Record where
  shard : Shard
  /-- The masterchain block that it was made with. -/
  seqno : Nat
  upTo : Place
  deriving Repr, DecidableEq

/-- `ends n a`: when the last block ended that masterchain block `n` knows of the shard with address `a`. -/
abbrev Ends := Nat → Nat → Nat

/-- The record counts the message as processed. -/
def Record.did (ends : Ends) (r : Record) (m : Msg) : Prop :=
  m.place.upTo r.upTo ∧ r.shard.has m.next ∧
    ((m.near = true ∧ r.shard.has m.now) ∨ m.queued < ends r.seqno m.now)

/-- The first record says all that the second one says. -/
def Record.covers (r s : Record) : Prop :=
  r.shard.above s.shard ∧ s.seqno ≤ r.seqno ∧ s.upTo.upTo r.upTo

theorem Record.covers_refl (r : Record) : r.covers r :=
  ⟨r.shard.above_refl, Nat.le_refl _, r.upTo.upTo_refl⟩

theorem Record.covers_trans {r s t : Record} (h : r.covers s) (h' : s.covers t) : r.covers t :=
  ⟨Shard.above_trans h.1 h'.1, Nat.le_trans h'.2.1 h.2.1, Place.upTo_trans h'.2.2 h.2.2⟩

/-- A later masterchain block knows no earlier end of a shard. -/
def Grows (ends : Ends) : Prop := ∀ {n k : Nat} (a : Nat), n ≤ k → ends n a ≤ ends k a

theorem Record.covers_did {ends : Ends} (grows : Grows ends) {r s : Record} (h : r.covers s) {m : Msg}
    (hm : s.did ends m) : r.did ends m := by
  obtain ⟨above, seqno, upTo⟩ := h
  obtain ⟨place, next, seen⟩ := hm
  refine ⟨Place.upTo_trans place upTo, Shard.above_has above next, ?_⟩
  cases seen with
  | inl h => exact .inl ⟨h.1, Shard.above_has above h.2⟩
  | inr h => exact .inr (Nat.lt_of_lt_of_le h (grows _ seqno))

/-! ### What a shard keeps -/

def did (ends : Ends) (l : List Record) (m : Msg) : Prop := ∃ r ∈ l, r.did ends m

def covers (l k : List Record) : Prop := ∀ s ∈ k, ∃ r ∈ l, r.covers s

theorem covers_trans {l k j : List Record} (h : covers l k) (h' : covers k j) : covers l j := by
  intro t ht
  obtain ⟨s, hs, hst⟩ := h' t ht
  obtain ⟨r, hr, hrs⟩ := h s hs
  exact ⟨r, hr, Record.covers_trans hrs hst⟩

/-- **What was processed stays so**, as long as the new records cover the old ones, which both nodes check. The
nodes report the contrary as impossible. -/
theorem never_undone {ends : Ends} (grows : Grows ends) {old new : List Record} (h : covers new old) {m : Msg}
    (hm : did ends old m) : did ends new m := by
  obtain ⟨s, hs, hm⟩ := hm
  obtain ⟨r, hr, hrs⟩ := h s hs
  exact ⟨r, hr, Record.covers_did grows hrs hm⟩

/-- **Dropping records that others cover changes nothing.** -/
theorem compact_same {ends : Ends} (grows : Grows ends) {l kept : List Record} (some_of : ∀ r ∈ kept, r ∈ l)
    (rest : covers kept l) (m : Msg) : did ends kept m ↔ did ends l m := by
  constructor
  · rintro ⟨r, hr, hm⟩; exact ⟨r, some_of r hr, hm⟩
  · exact never_undone grows rest

/-- The check of an update: the new records cover the old ones, and at most `z` says anything new. -/
def Update (old new : List Record) (z : Record) : Prop :=
  covers new old ∧ ∀ r ∈ new, r ≠ z → ∃ s ∈ old, s.covers r

/-- **What the block processed is at or before the place it claims.** -/
theorem new_is_claimed {ends : Ends} (grows : Grows ends) {old new : List Record} {z : Record}
    (h : Update old new z) {m : Msg} (after : did ends new m) (before : ¬ did ends old m) :
    m.place.upTo z.upTo := by
  obtain ⟨r, hr, hm⟩ := after
  by_cases hz : r = z
  · exact hz ▸ hm.1
  · obtain ⟨s, hs, hsr⟩ := h.2 r hr hz
    exact absurd ⟨s, hs, Record.covers_did grows hsr hm⟩ before

/-- **What it left comes after that place**, of the messages that it could see, so that the queues are
processed in order and none is passed over. -/
theorem left_is_later {ends : Ends} {new : List Record} {z : Record} (hz : z ∈ new) {m : Msg}
    (to_us : z.shard.has m.next) (seen : m.queued < ends z.seqno m.now) (left : ¬ did ends new m) :
    ¬ m.place.upTo z.upTo :=
  fun h => left ⟨z, hz, h, to_us, .inr seen⟩

/-! ### Block after block -/

/-- The records of a shard after each block, each covering those before. -/
def History (states : Nat → List Record) : Prop := ∀ n, covers (states (n + 1)) (states n)

theorem History.covers {states : Nat → List Record} (h : History states) {n k : Nat} (le : n ≤ k) :
    Queue.covers (states k) (states n) := by
  induction k with
  | zero => obtain rfl : n = 0 := by omega
            exact fun s hs => ⟨s, hs, s.covers_refl⟩
  | succ k ih =>
    by_cases hk : n = k + 1
    · subst hk; exact fun s hs => ⟨s, hs, s.covers_refl⟩
    · exact covers_trans (h k) (ih (by omega))

/-- The rule of both nodes for a message of a neighbour's queue: block `n` has a record of its import exactly when
the records count it after the block and did not before. -/
def Imported (ends : Ends) (states : Nat → List Record) (n : Nat) (m : Msg) : Prop :=
  did ends (states (n + 1)) m ∧ ¬ did ends (states n) m

/-- **A message is not imported twice.** -/
theorem imported_once {ends : Ends} (grows : Grows ends) {states : Nat → List Record} (h : History states)
    {m : Msg} {n k : Nat} (first : Imported ends states n m) (again : Imported ends states k m) : n = k := by
  rcases Nat.lt_trichotomy n k with lt | eq | lt
  · exact absurd (never_undone grows (h.covers lt) first.1) again.2
  · exact eq
  · exact absurd (never_undone grows (h.covers lt) again.1) first.2

/-- **One that counts as processed was imported**, by exactly one block. So a neighbour that drops it from its
queue, which it may only do once it counts, drops nothing that did not arrive. -/
theorem processed_was_imported {ends : Ends} (grows : Grows ends) {states : Nat → List Record}
    (h : History states) {m : Msg} {n : Nat} (new : ¬ did ends (states 0) m) (now : did ends (states n) m) :
    ∃ k, k < n ∧ Imported ends states k m ∧ ∀ j, Imported ends states j m → j = k := by
  induction n with
  | zero => exact absurd now new
  | succ n ih =>
    by_cases before : did ends (states n) m
    · obtain ⟨k, lt, hk⟩ := ih before
      exact ⟨k, by omega, hk⟩
    · exact ⟨n, by omega, ⟨now, before⟩, fun j hj => imported_once grows h hj ⟨now, before⟩⟩

/-! ### When shards split and merge -/

/-- **After a merge** the records of both halves together cover those of each. -/
theorem merge_covers {l k kept : List Record} (rest : covers kept (l ++ k)) : covers kept l ∧ covers kept k :=
  ⟨fun s hs => rest s (List.mem_append_left _ hs), fun s hs => rest s (List.mem_append_right _ hs)⟩

/-- The part of a record that is for one half of the shard. A record of a smaller shard stays as it is. -/
def Record.cut (r : Record) (half : Shard) : Record := if r.shard.free ≤ half.free then r else { r with shard := half }

/-- **After a split** the part of a record for a half still counts the messages for that half that it counted,
if the masterchain knew of the block that queued them. One that was counted only for being sent inside the old
shard has left that shard's own queue in the block that imported it. -/
theorem split_keeps {ends : Ends} {r : Record} {half : Shard} {m : Msg} (h : r.did ends m)
    (to_half : half.has m.next) (seen : m.queued < ends r.seqno m.now) : (r.cut half).did ends m := by
  unfold Record.cut
  split
  · exact h
  · exact ⟨h.1, to_half, .inr seen⟩

/-- And counts no other. -/
theorem split_adds_none {ends : Ends} {r : Record} {half : Shard} {m : Msg}
    (meet : r.shard.above half ∨ half.above r.shard) (h : (r.cut half).did ends m) : r.did ends m := by
  unfold Record.cut at h
  split at h
  · exact h
  · rename_i more
    have part : r.shard.above half := meet.resolve_right fun a => more a.1
    obtain ⟨place, next, seen⟩ := h
    refine ⟨place, Shard.above_has part next, ?_⟩
    cases seen with
    | inl h => exact .inl ⟨h.1, Shard.above_has part h.2⟩
    | inr h => exact .inr h

/-- **What was imported before a split is not imported again after it** by the half that it is for. The first
records of the half cover the parts of the last ones for it, which is what is proved of the source. `seen` is the
rule that a neighbour's message only counts once the masterchain knows of the block that queued it. -/
theorem once_over_split {ends : Ends} (grows : Grows ends) {before after : Nat → List Record} (h : History before)
    (h' : History after) {n : Nat} {half : Shard}
    (split : ∀ r ∈ before n, r.shard.above half ∨ half.above r.shard → ∃ s ∈ after 0, s.covers (r.cut half))
    {m : Msg} (to_half : half.has m.next) (seen : ∀ r ∈ before n, r.did ends m → m.queued < ends r.seqno m.now)
    {i j : Nat} (lt : i < n) (first : Imported ends before i m) : ¬ Imported ends after j m := by
  intro again
  obtain ⟨r, hr, hm⟩ := never_undone grows (h.covers (by omega : i + 1 ≤ n)) first.1
  have meet : r.shard.above half ∨ half.above r.shard := by
    rcases Nat.le_total half.free r.shard.free with le | le
    · exact .inl (Shard.meet hm.2.1 to_half le)
    · exact .inr (Shard.meet to_half hm.2.1 le)
  obtain ⟨s, hs, c⟩ := split r hr meet
  have start : did ends (after 0) m := ⟨s, hs, Record.covers_did grows c (split_keeps hm to_half (seen r hr hm))⟩
  exact again.2 (never_undone grows (h'.covers (Nat.zero_le j)) start)

/-- **Nor what either half imported before a merge**, by the shard that they became. -/
theorem once_over_merge {ends : Ends} (grows : Grows ends) {one other after : Nat → List Record} (h : History one)
    (h' : History after) {n k : Nat} (merge : covers (after 0) (one n ++ other k)) {m : Msg} {i j : Nat} (lt : i < n)
    (first : Imported ends one i m) : ¬ Imported ends after j m := by
  intro again
  have last := never_undone grows (h.covers (by omega : i + 1 ≤ n)) first.1
  exact again.2 (never_undone grows (h'.covers (Nat.zero_le j)) (never_undone grows (merge_covers merge).1 last))

end Transfer.Queue

/-! ### The rules as they are printed for the checkers of the sources

A shard is written as one number: its first bits, a one, and noughts. `size` is how many addresses begin with
the same bits, `2 ^ free`. -/

namespace Transfer.Printed

open Term Queue

def hasRule : Rule :=
  ⟨"has", "1: the address is in the shard, 0: it is not.", ["size", "shard", "address"],
    .ifEq (.div (.arg 2) (.arg 0)) (.div (.arg 1) (.arg 0)) (.lit 1) (.lit 0)⟩

def aboveRule : Rule :=
  ⟨"above", "1: the first shard is the second or was split into it, 0: not.",
    ["size", "shard", "part_size", "part"],
    .ifLt (.arg 0) (.arg 2) (.lit 0)
      (.ifEq (.div (.arg 3) (.arg 0)) (.div (.arg 1) (.arg 0)) (.lit 1) (.lit 0))⟩

def upToRule : Rule :=
  ⟨"up_to", "1: the first place is the second or before it, 0: it is after it.",
    ["time", "hash", "to_time", "to_hash"],
    .ifLt (.arg 0) (.arg 2) (.lit 1)
      (.ifEq (.arg 0) (.arg 2) (.ifLt (.arg 3) (.arg 1) (.lit 0) (.lit 1)) (.lit 0))⟩

def countsRule : Rule :=
  ⟨"counts", "1: a record counts the message as processed, 0: it does not.",
    ["up_to", "has_next", "near", "has_now", "queued", "end"],
    .ifEq (.arg 0) (.lit 0) (.lit 0) (.ifEq (.arg 1) (.lit 0) (.lit 0)
      (.ifLt (.arg 4) (.arg 5) (.lit 1) (.ifEq (.arg 2) (.lit 0) (.lit 0) (.arg 3))))⟩

def coversRule : Rule :=
  ⟨"covers", "1: the first record says all that the second one says, 0: it does not.",
    ["above", "seqno", "other_seqno", "other_up_to"],
    .ifEq (.arg 0) (.lit 0) (.lit 0) (.ifLt (.arg 1) (.arg 2) (.lit 0) (.arg 3))⟩

def queueRules : List Rule := [hasRule, aboveRule, upToRule, countsRule, coversRule]

/-- The shard that a number stands for, when it is known how many bits are free. -/
def shardOf (free number : Nat) : Shard := ⟨free, number / 2 ^ free⟩

theorem has_is_printed (free number address : Nat) :
    (shardOf free number).has address ↔ hasRule.apply [2 ^ free, number, address] = 1 := by
  simp only [Shard.has, shardOf, Rule.apply, hasRule, Term.eval, List.getD_cons_zero, List.getD_cons_succ]
  split <;> simp_all

theorem above_is_printed (free number partFree part : Nat) :
    (shardOf free number).above (shardOf partFree part) ↔
      aboveRule.apply [2 ^ free, number, 2 ^ partFree, part] = 1 := by
  simp only [Shard.above, shardOf, Rule.apply, aboveRule, Term.eval, List.getD_cons_zero, List.getD_cons_succ]
  by_cases h : partFree ≤ free
  · have le : ¬ 2 ^ free < 2 ^ partFree := Nat.not_lt.2 (Nat.pow_le_pow_right (by omega) h)
    have same : part / 2 ^ partFree / 2 ^ (free - partFree) = part / 2 ^ free := by
      rw [Nat.div_div_eq_div_mul, ← Nat.pow_add, Nat.add_sub_cancel' h]
    rw [if_neg le, same]
    split <;> simp_all
  · have lt : 2 ^ free < 2 ^ partFree := Nat.pow_lt_pow_right (by omega) (by omega)
    rw [if_pos lt]
    simp [h]

theorem upTo_is_printed (x y : Place) : x.upTo y ↔ upToRule.apply [x.time, x.hash, y.time, y.hash] = 1 := by
  simp only [Place.upTo, Rule.apply, upToRule, Term.eval, List.getD_cons_zero, List.getD_cons_succ]
  split
  · simp_all
  · split
    · split <;> simp <;> omega
    · simp; omega

/-- `counts` puts the parts together as a record counts a message. -/
theorem counts_is_printed {u n k w q e : Nat} {upTo next near now : Prop} (hu : upTo ↔ u = 1) (hn : next ↔ n = 1)
    (hk : near ↔ k = 1) (hw : now ↔ w = 1) (u1 : u ≤ 1) (n1 : n ≤ 1) (k1 : k ≤ 1) :
    (upTo ∧ next ∧ ((near ∧ now) ∨ q < e)) ↔ countsRule.apply [u, n, k, w, q, e] = 1 := by
  rw [hu, hn, hk, hw]
  simp only [Rule.apply, countsRule, Term.eval, List.getD_cons_zero, List.getD_cons_succ]
  split
  · simp_all
  · split
    · simp_all
    · split
      · simp; omega
      · split <;> simp_all <;> omega

/-- `covers` puts the parts together as one record covers another. -/
theorem covers_is_printed {a q r u : Nat} {above upTo : Prop} (ha : above ↔ a = 1) (hu : upTo ↔ u = 1)
    (a1 : a ≤ 1) : (above ∧ r ≤ q ∧ upTo) ↔ coversRule.apply [a, q, r, u] = 1 := by
  rw [ha, hu]
  simp only [Rule.apply, coversRule, Term.eval, List.getD_cons_zero, List.getD_cons_succ]
  split
  · simp_all
  · split
    · simp; omega
    · constructor
      · exact fun h => h.2.2
      · exact fun h => ⟨by omega, by omega, h⟩

end Transfer.Printed
