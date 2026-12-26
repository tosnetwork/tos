/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

How a state is written into cells, and what an equal root says. Every value has one way to be written, and what was
written can be read back in one way only. So two nodes that agree on the root of a state agree on the state, unless
two different texts with one hash are among those that were hashed for the two roots. That is not assumed away, but
stated. That such texts exist somewhere would say nothing: there are more texts than hashes.
-/
import Transfer.Queue

namespace Transfer.Encoding

/-! ### Numbers -/

/-- The last `width` bits of a number, the highest first. -/
def bits : Nat → Nat → List Bool
  | 0, _ => []
  | w + 1, n => bits w (n / 2) ++ [n % 2 == 1]

@[simp] theorem bits_length (w n : Nat) : (bits w n).length = w := by
  induction w generalizing n with
  | zero => rfl
  | succ w ih => simp [bits, ih]

theorem bits_once {w n m : Nat} (hn : n < 2 ^ w) (hm : m < 2 ^ w) (h : bits w n = bits w m) : n = m := by
  induction w generalizing n m with
  | zero => simp at hn hm; omega
  | succ w ih =>
    simp only [bits] at h
    obtain ⟨high, low⟩ := List.append_inj h (by simp)
    have := ih (by rw [Nat.pow_succ] at hn; omega) (by rw [Nat.pow_succ] at hm; omega) high
    simp only [List.cons.injEq, and_true] at low
    have : n % 2 = m % 2 := by
      rcases Nat.mod_two_eq_zero_or_one n with a | a <;> rcases Nat.mod_two_eq_zero_or_one m with b | b <;>
        simp_all
    omega

/-- How many bits a number has. -/
def size (n : Nat) : Nat := if n = 0 then 0 else n.log2 + 1

theorem lt_size (n : Nat) : n < 2 ^ size n := by
  unfold size
  split
  · simp_all
  · exact Nat.lt_log2_self

theorem size_le {n w : Nat} (h : n < 2 ^ w) : size n ≤ w := by
  unfold size
  split
  · omega
  · rename_i ne
    exact (Nat.log2_lt ne).2 h

/-- How many whole bytes a number has. -/
def bytes (n : Nat) : Nat := (size n + 7) / 8

theorem lt_bytes (n : Nat) : n < 2 ^ (8 * bytes n) :=
  Nat.lt_of_lt_of_le (lt_size n) (Nat.pow_le_pow_right (by omega) (by unfold bytes; omega))

/-- A length in bytes whose first byte is not nought is the only one that is written. -/
theorem bytes_least {n b : Nat} (fits : n < 2 ^ (8 * b)) (full : b = 0 ∨ 2 ^ (8 * (b - 1)) ≤ n) : b = bytes n := by
  have le : bytes n ≤ b := by have := size_le fits; unfold bytes; omega
  rcases full with h | h
  · omega
  · have : 8 * (b - 1) < 8 * bytes n :=
      (Nat.pow_lt_pow_iff_right (by omega)).1 (Nat.lt_of_le_of_lt h (lt_bytes n))
    omega

/-! ### Cells -/

inductive Cell where
  | mk (special : Bool) (data : List Bool) (refs : List Cell)

/-- What is written into a cell: bits and cells. -/
abbrev Slice := List Bool × List Cell

def Slice.then (a b : Slice) : Slice := (a.1 ++ b.1, a.2 ++ b.2)

theorem Slice.then_assoc (a b c : Slice) : (a.then b).then c = a.then (b.then c) := by simp [Slice.then]

theorem Slice.then_nil (a : Slice) : a.then ([], []) = a := by simp [Slice.then]

def cellOf (s : Slice) : Cell := .mk false s.1 s.2

theorem cellOf_once {a b : Slice} (h : cellOf a = cellOf b) : a = b := by
  simp only [cellOf, Cell.mk.injEq, true_and] at h
  exact Prod.ext h.1 h.2

/-- A way to write values. `ok` tells which ones it is for, and what is written is read back in one way only,
whatever follows it. -/
structure Codec (α : Type) where
  write : α → Slice
  ok : α → Prop
  once : ∀ {a b : α} {r s : Slice}, ok a → ok b → (write a).then r = (write b).then s → a = b ∧ r = s

/-- Nothing but some known bits. -/
def tag (known : List Bool) : Codec Unit where
  write _ := (known, [])
  ok _ := True
  once _ _ h := by
    simp only [Slice.then, Prod.mk.injEq, List.append_cancel_left_eq, List.nil_append] at h
    exact ⟨rfl, Prod.ext h.1 h.2⟩

def nat (width : Nat) : Codec Nat where
  write n := (bits width n, [])
  ok n := n < 2 ^ width
  once ha hb h := by
    simp only [Slice.then, Prod.mk.injEq, List.nil_append] at h
    obtain ⟨same, rest⟩ := List.append_inj h.1 (by simp)
    exact ⟨bits_once ha hb same, Prod.ext rest h.2⟩

/-- The length in bytes, then the bytes. -/
def amount (width : Nat) : Codec Nat where
  write n := (bits width (bytes n) ++ bits (8 * bytes n) n, [])
  ok n := bytes n < 2 ^ width
  once {a b r s} ha hb h := by
    simp only [Slice.then, Prod.mk.injEq, List.nil_append, List.append_assoc] at h
    obtain ⟨long, rest⟩ := List.append_inj h.1 (by simp)
    have long := bits_once ha hb long
    obtain ⟨same, rest⟩ := List.append_inj rest (by simp [long])
    rw [long] at same
    have fits := lt_bytes a
    rw [long] at fits
    exact ⟨bits_once fits (lt_bytes b) same, Prod.ext rest h.2⟩

/-- Any cell, whatever is in it. -/
def anyCell : Codec Cell where
  write c := ([], [c])
  ok _ := True
  once _ _ h := by
    simp only [Slice.then, Prod.mk.injEq, List.nil_append, List.cons_append, List.cons.injEq] at h
    exact ⟨h.2.1, Prod.ext h.1 h.2.2⟩

def pair {α β : Type} (x : Codec α) (y : Codec β) : Codec (α × β) where
  write p := (x.write p.1).then (y.write p.2)
  ok p := x.ok p.1 ∧ y.ok p.2
  once ha hb h := by
    rw [Slice.then_assoc, Slice.then_assoc] at h
    obtain ⟨first, rest⟩ := x.once ha.1 hb.1 h
    obtain ⟨second, rest⟩ := y.once ha.2 hb.2 rest
    exact ⟨Prod.ext first second, rest⟩

infixr:65 " & " => pair

/-- A one and the left value, or a nought and the right one. -/
def either {α β : Type} (x : Codec α) (y : Codec β) : Codec (α ⊕ β) where
  write
    | .inl a => Slice.then ([true], []) (x.write a)
    | .inr b => Slice.then ([false], []) (y.write b)
  ok
    | .inl a => x.ok a
    | .inr b => y.ok b
  once {a b r s} ha hb h := by
    rcases a with a | a <;> rcases b with b | b <;> simp only [Slice.then_assoc] at h
    · have h : (x.write a).then r = (x.write b).then s := by simpa [Slice.then] using h
      obtain ⟨same, rest⟩ := x.once ha hb h
      exact ⟨by rw [same], rest⟩
    · simp [Slice.then] at h
    · simp [Slice.then] at h
    · have h : (y.write a).then r = (y.write b).then s := by simpa [Slice.then] using h
      obtain ⟨same, rest⟩ := y.once ha hb h
      exact ⟨by rw [same], rest⟩

/-- A one and the value, or a nought. -/
def maybe {α : Type} (x : Codec α) : Codec (Option α) where
  write a := (either x (tag [])).write (a.elim (.inr ()) .inl)
  ok a := ∀ v, a = some v → x.ok v
  once {a b _ _} ha hb h := by
    have ok : ∀ a : Option α, (∀ v, a = some v → x.ok v) → (either x (tag [])).ok (a.elim (.inr ()) .inl) := by
      intro a ha
      cases a with
      | none => trivial
      | some v => exact ha v rfl
    obtain ⟨same, rest⟩ := (either x (tag [])).once (ok a ha) (ok b hb) h
    refine ⟨?_, rest⟩
    cases a <;> cases b <;> simp_all

/-- The value in a cell of its own. -/
def ref {α : Type} (x : Codec α) : Codec α where
  write a := ([], [cellOf (x.write a)])
  ok := x.ok
  once ha hb h := by
    obtain ⟨same, rest⟩ := anyCell.once trivial trivial h
    have same := cellOf_once same
    exact ⟨(x.once (r := ([], [])) (s := ([], [])) ha hb (by rw [same])).1, rest⟩

/-! ### Labels

A dictionary with keys of some length writes the bits that all keys under an edge share. There are three ways to
write them, and the node takes the shortest, the first of two as short. -/

/-- How many noughts and ones it takes to say a length up to `most`. -/
def lengthBits (most : Nat) : Nat := size most

def allSame (l : List Bool) : Bool := l = List.replicate l.length (l.headD false)

/-- `len` times one bit, in two bits, the bit and a length. -/
def sameLabel (most : Nat) (bit : Bool) (len : Nat) : List Bool := [true, true, bit] ++ bits (lengthBits most) len
def longLabel (most : Nat) (l : List Bool) : List Bool := [true, false] ++ bits (lengthBits most) l.length ++ l
def shortLabel (l : List Bool) : List Bool := [false] ++ List.replicate l.length true ++ [false] ++ l

def label (most : Nat) (l : List Bool) : List Bool :=
  if allSame l ∧ 1 < l.length ∧ lengthBits most + 1 < 2 * l.length then sameLabel most (l.headD false) l.length
  else if lengthBits most < l.length then longLabel most l
  else shortLabel l

theorem ones_once {n m : Nat} {r s : List Bool}
    (h : List.replicate n true ++ false :: r = List.replicate m true ++ false :: s) : n = m ∧ r = s := by
  induction n generalizing m with
  | zero => cases m with
    | zero => simpa using h
    | succ m => simp [List.replicate_succ] at h
  | succ n ih => cases m with
    | zero => simp [List.replicate_succ] at h
    | succ m =>
      simp only [List.replicate_succ, List.cons_append, List.cons.injEq, true_and] at h
      obtain ⟨a, b⟩ := ih h
      exact ⟨by omega, b⟩

theorem label_once {most : Nat} {l k r s : List Bool} (hl : l.length ≤ most) (hk : k.length ≤ most)
    (h : label most l ++ r = label most k ++ s) : l = k ∧ r = s := by
  have small : ∀ {x : List Bool}, x.length ≤ most → x.length < 2 ^ lengthBits most :=
    fun h => Nat.lt_of_le_of_lt h (lt_size most)
  have long : ∀ {l k : List Bool}, l.length ≤ most → k.length ≤ most →
      longLabel most l ++ r = longLabel most k ++ s → l = k ∧ r = s := by
    intro l k hl hk h
    simp only [longLabel, List.append_assoc, List.append_cancel_left_eq] at h
    obtain ⟨len, rest⟩ := List.append_inj h (by simp)
    exact List.append_inj rest (bits_once (small hl) (small hk) len)
  have short : ∀ {l k : List Bool}, shortLabel l ++ r = shortLabel k ++ s → l = k ∧ r = s := by
    intro l k h
    simp only [shortLabel, List.append_assoc, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
    obtain ⟨len, rest⟩ := ones_once h
    exact List.append_inj rest len
  unfold label at h
  by_cases p : allSame l ∧ 1 < l.length ∧ lengthBits most + 1 < 2 * l.length <;>
    by_cases q : allSame k ∧ 1 < k.length ∧ lengthBits most + 1 < 2 * k.length
  · rw [if_pos p, if_pos q] at h
    simp only [sameLabel, List.append_assoc, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
    obtain ⟨bit, h⟩ := h
    obtain ⟨len, rest⟩ := List.append_inj h (by simp)
    have len := bits_once (small hl) (small hk) len
    have a := of_decide_eq_true p.1
    have b := of_decide_eq_true q.1
    exact ⟨by rw [a, b, bit, len], rest⟩
  · rw [if_pos p, if_neg q] at h
    split at h <;> simp [sameLabel, longLabel, shortLabel] at h
  · rw [if_neg p, if_pos q] at h
    split at h <;> simp [sameLabel, longLabel, shortLabel] at h
  · rw [if_neg p, if_neg q] at h
    by_cases c : lengthBits most < l.length <;> by_cases d : lengthBits most < k.length
    · rw [if_pos c, if_pos d] at h; exact long hl hk h
    · rw [if_pos c, if_neg d] at h; simp [longLabel, shortLabel] at h
    · rw [if_neg c, if_pos d] at h; simp [longLabel, shortLabel] at h
    · rw [if_neg c, if_neg d] at h; exact short h

theorem label_shortest (most : Nat) (l : List Bool) :
    (label most l).length ≤ (longLabel most l).length ∧ (label most l).length ≤ (shortLabel l).length ∧
      (allSame l → l ≠ [] → (label most l).length ≤ (sameLabel most (l.headD false) l.length).length) := by
  unfold label
  split
  · simp [sameLabel, longLabel, shortLabel]; omega
  · rename_i no
    refine ⟨?_, ?_, fun same ne => ?_⟩
    · split <;> simp [longLabel, shortLabel]; omega
    · split <;> simp [longLabel, shortLabel]; omega
    · have := List.length_pos_iff.2 ne
      have : ¬(1 < l.length ∧ lengthBits most + 1 < 2 * l.length) := fun h => no ⟨same, h⟩
      split <;> simp [sameLabel, longLabel, shortLabel] <;> omega

/-! ### Dictionaries -/

/-- An edge with its label, and at the end of it a value or two edges, the nought first. -/
inductive Tree (α : Type) where
  | leaf (label : List Bool) (value : α)
  | fork (label : List Bool) (zero one : Tree α)

/-- All keys have `n` bits. -/
def Tree.fits {α : Type} : Nat → Tree α → Prop
  | n, .leaf l _ => l.length = n
  | n, .fork l a b => l.length < n ∧ a.fits (n - l.length - 1) ∧ b.fits (n - l.length - 1)

/-- The rest of a key after a label, if it begins with it. -/
def rest : List Bool → List Bool → Option (List Bool)
  | [], key => some key
  | _ :: _, [] => none
  | b :: l, c :: key => if b = c then rest l key else none

theorem rest_some {l key r : List Bool} : rest l key = some r ↔ key = l ++ r := by
  induction l generalizing key with
  | nil => simp [rest, eq_comm]
  | cons b l ih => cases key with
    | nil => simp [rest]
    | cons c key =>
      simp only [rest]
      split
      · rename_i e; simp [ih, e]
      · rename_i e; simp; intro x; exact absurd x.symm e

def Tree.find {α : Type} : Tree α → List Bool → Option α
  | .leaf l v, key => if key = l then some v else none
  | .fork l a b, key => match rest l key with
    | some (false :: key) => a.find key
    | some (true :: key) => b.find key
    | _ => none

theorem Tree.some_key {α : Type} {n : Nat} : (t : Tree α) → t.fits n → ∃ key v, key.length = n ∧ t.find key = some v
  | .leaf l v, h => ⟨l, v, h, by simp [Tree.find]⟩
  | .fork l a b, h => by
    obtain ⟨key, v, len, found⟩ := a.some_key h.2.1
    refine ⟨l ++ false :: key, v, ?_, ?_⟩
    · have := h.1; simp [len]; omega
    · have : rest l (l ++ false :: key) = some (false :: key) := rest_some.2 rfl
      simp [Tree.find, this, found]

theorem Tree.find_fork {α : Type} (l : List Bool) (a b : Tree α) (key : List Bool) :
    (Tree.fork l a b).find (l ++ false :: key) = a.find key ∧ (Tree.fork l a b).find (l ++ true :: key) = b.find key := by
  have h : ∀ c, rest l (l ++ c :: key) = some (c :: key) := fun c => rest_some.2 rfl
  simp [Tree.find, h]

/-- What is found under a fork has its label and one more bit. -/
theorem Tree.under {α : Type} {l key : List Bool} {a b : Tree α} {v : α} (h : (Tree.fork l a b).find key = some v) :
    ∃ c r, key = l ++ c :: r := by
  simp only [Tree.find] at h
  split at h
  · rename_i e; exact ⟨_, _, rest_some.1 e⟩
  · rename_i e; exact ⟨_, _, rest_some.1 e⟩
  · cases h

/-- Two labels that both begin a key with a nought after the first of them, and one with a one: the second label is
no longer than the first. -/
theorem no_longer {l k x y : List Bool} {r s : List Bool} (h : l ++ false :: x = k ++ r) (h' : l ++ true :: y = k ++ s) :
    ∃ m, l = k ++ m := by
  induction l generalizing k with
  | nil => cases k with
    | nil => exact ⟨[], rfl⟩
    | cons c k =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at h h'
      have := h.1.trans h'.1.symm
      cases this
  | cons b l ih => cases k with
    | nil => exact ⟨b :: l, rfl⟩
    | cons c k =>
      simp only [List.cons_append, List.cons.injEq] at h h'
      obtain ⟨m, e⟩ := ih h.2 h'.2
      exact ⟨m, by rw [h.1, e]; rfl⟩

/-- There is one tree for each finite map: two that find the same are the same. -/
theorem Tree.same {α : Type} : (t u : Tree α) → {n : Nat} → t.fits n → u.fits n →
    (∀ key, key.length = n → t.find key = u.find key) → t = u
  | .leaf l v, .leaf k w, n, ht, hu, h => by
    have := h l ht
    simp only [Tree.find, if_true] at this
    split at this
    · rename_i e; cases this; rw [e]
    · cases this
  | .leaf l v, .fork k a b, n, ht, hu, h => by
    obtain ⟨x, vx, lx, fx⟩ := a.some_key hu.2.1
    obtain ⟨y, vy, ly, fy⟩ := b.some_key hu.2.2
    have hk := hu.1
    have p := h (k ++ false :: x) (by simp [lx]; omega)
    have q := h (k ++ true :: y) (by simp [ly]; omega)
    rw [(Tree.find_fork k a b x).1, fx] at p
    rw [(Tree.find_fork k a b y).2, fy] at q
    simp only [Tree.find] at p q
    split at p <;> split at q
    · rename_i e f
      have := List.append_cancel_left (e.trans f.symm)
      simp at this
    all_goals simp_all
  | .fork k a b, .leaf l v, n, hu, ht, h => by
    obtain ⟨x, vx, lx, fx⟩ := a.some_key hu.2.1
    obtain ⟨y, vy, ly, fy⟩ := b.some_key hu.2.2
    have hk := hu.1
    have p := h (k ++ false :: x) (by simp [lx]; omega)
    have q := h (k ++ true :: y) (by simp [ly]; omega)
    rw [(Tree.find_fork k a b x).1, fx] at p
    rw [(Tree.find_fork k a b y).2, fy] at q
    simp only [Tree.find] at p q
    split at p <;> split at q
    · rename_i e f
      have := List.append_cancel_left (e.trans f.symm)
      simp at this
    all_goals simp_all
  | .fork l a b, .fork k c d, n, ht, hu, h => by
    have begins : ∀ {l k : List Bool} {a b c d : Tree α}, (Tree.fork l a b).fits n →
        (∀ key, key.length = n → (Tree.fork l a b).find key = (Tree.fork k c d).find key) → ∃ m, l = k ++ m := by
      intro l k a b c d ht h
      obtain ⟨x, vx, lx, fx⟩ := a.some_key ht.2.1
      obtain ⟨y, vy, ly, fy⟩ := b.some_key ht.2.2
      have hl := ht.1
      have p := h (l ++ false :: x) (by simp [lx]; omega)
      have q := h (l ++ true :: y) (by simp [ly]; omega)
      rw [(Tree.find_fork l a b x).1, fx] at p
      rw [(Tree.find_fork l a b y).2, fy] at q
      obtain ⟨_, _, p⟩ := Tree.under p.symm
      obtain ⟨_, _, q⟩ := Tree.under q.symm
      exact no_longer p q
    obtain ⟨m, e⟩ := begins ht h
    obtain ⟨m', e'⟩ := begins hu (fun key len => (h key len).symm)
    have same : l = k := by
      have := congrArg List.length e
      have := congrArg List.length e'
      simp only [List.length_append] at *
      have : m = [] := List.length_eq_zero_iff.1 (by omega)
      rw [e, this, List.append_nil]
    subst same
    have hl := ht.1
    have left : a = c := Tree.same a c ht.2.1 hu.2.1 (fun key len => by
      have := h (l ++ false :: key) (by simp [len]; omega)
      rwa [(Tree.find_fork l a b key).1, (Tree.find_fork l c d key).1] at this)
    have right : b = d := Tree.same b d ht.2.2 hu.2.2 (fun key len => by
      have := h (l ++ true :: key) (by simp [len]; omega)
      rwa [(Tree.find_fork l a b key).2, (Tree.find_fork l c d key).2] at this)
    rw [left, right]

/-- What a dictionary keeps at every edge of all the values under it, such as the sum of the balances. -/
structure Total (α ε : Type) where
  codec : Codec ε
  one : α → ε
  add : ε → ε → ε

def Tree.total {α ε : Type} (x : Total α ε) : Tree α → ε
  | .leaf _ v => x.one v
  | .fork _ a b => x.add (a.total x) (b.total x)

/-- Every value, and every total, can be written. -/
def Tree.ok {α ε : Type} (c : Codec α) (x : Total α ε) : Tree α → Prop
  | .leaf l v => c.ok v ∧ x.codec.ok ((Tree.leaf l v).total x)
  | .fork l a b => a.ok c x ∧ b.ok c x ∧ x.codec.ok ((Tree.fork l a b).total x)

def Tree.write {α ε : Type} (c : Codec α) (x : Total α ε) : Nat → Tree α → Slice
  | n, .leaf l v => Slice.then (label n l, []) ((x.codec.write (x.one v)).then (c.write v))
  | n, .fork l a b =>
    let m := n - l.length - 1
    Slice.then (label n l, [cellOf (a.write c x m), cellOf (b.write c x m)])
      (x.codec.write (x.add (a.total x) (b.total x)))

theorem Tree.once {α ε : Type} (c : Codec α) (x : Total α ε) : (t u : Tree α) → {n : Nat} → {r s : Slice} →
    t.fits n → u.fits n → t.ok c x → u.ok c x → (t.write c x n).then r = (u.write c x n).then s → t = u ∧ r = s
  | .leaf l v, .leaf k w, n, r, s, ht, hu, ot, ou, h => by
    simp only [Tree.write, Slice.then_assoc] at h
    have cut : label n l ++ _ = label n k ++ _ := congrArg Prod.fst h
    obtain ⟨same, bits⟩ := label_once (Nat.le_of_eq ht) (Nat.le_of_eq hu) cut
    have refs := congrArg Prod.snd h
    simp only [Slice.then, List.nil_append] at refs
    have h : (x.codec.write (x.one v)).then ((c.write v).then r) = (x.codec.write (x.one w)).then ((c.write w).then s) :=
      Prod.ext bits refs
    obtain ⟨_, h⟩ := x.codec.once ot.2 ou.2 h
    obtain ⟨value, h⟩ := c.once ot.1 ou.1 h
    exact ⟨by rw [same, value], h⟩
  | .leaf l v, .fork k a b, n, r, s, ht, hu, _, _, h => by
    simp only [Tree.write, Slice.then_assoc] at h
    have cut : label n l ++ _ = label n k ++ _ := congrArg Prod.fst h
    have same := (label_once (Nat.le_of_eq ht) (Nat.le_of_lt hu.1) cut).1
    have := hu.1
    simp only [Tree.fits] at ht
    rw [← same] at this; omega
  | .fork k a b, .leaf l v, n, r, s, hu, ht, _, _, h => by
    simp only [Tree.write, Slice.then_assoc] at h
    have cut : label n k ++ _ = label n l ++ _ := congrArg Prod.fst h
    have same := (label_once (Nat.le_of_lt hu.1) (Nat.le_of_eq ht) cut).1
    have := hu.1
    simp only [Tree.fits] at ht
    rw [same] at this; omega
  | .fork l a b, .fork k d e, n, r, s, ht, hu, ot, ou, h => by
    simp only [Tree.write, Slice.then_assoc] at h
    have cut : label n l ++ _ = label n k ++ _ := congrArg Prod.fst h
    obtain ⟨same, bits⟩ := label_once (Nat.le_of_lt ht.1) (Nat.le_of_lt hu.1) cut
    subst same
    have refs := congrArg Prod.snd h
    simp only [Slice.then, List.cons_append, List.nil_append, List.cons.injEq] at refs
    have left := (Tree.once c x a d (r := ([], [])) (s := ([], [])) ht.2.1 hu.2.1 ot.1 ou.1
      (by rw [cellOf_once refs.1])).1
    have right := (Tree.once c x b e (r := ([], [])) (s := ([], [])) ht.2.2 hu.2.2 ot.2.1 ou.2.1
      (by rw [cellOf_once refs.2.1])).1
    have h : (x.codec.write (x.add (a.total x) (b.total x))).then r =
        (x.codec.write (x.add (d.total x) (e.total x))).then s := Prod.ext bits refs.2.2
    exact ⟨by rw [left, right], (x.codec.once ot.2.2 ou.2.2 h).2⟩

/-- A dictionary with no empty form, for keys of `n` bits. -/
def tree {α ε : Type} (n : Nat) (c : Codec α) (x : Total α ε) : Codec (Tree α) where
  write := Tree.write c x n
  ok t := t.fits n ∧ t.ok c x
  once ha hb h := Tree.once c x _ _ ha.1 hb.1 ha.2 hb.2 h

/-- Nothing is kept at an edge. -/
def noTotal {α : Type} : Total α Unit := ⟨tag [], fun _ => (), fun _ _ => ()⟩

def dict {α : Type} (n : Nat) (c : Codec α) : Codec (Option (Tree α)) := maybe (ref (tree n c noTotal))

/-- A dictionary with a total, which is written after it once more; `none` is the total of no values. -/
def summed {α ε : Type} (n : Nat) (c : Codec α) (x : Total α ε) (none : ε) : Codec (Option (Tree α)) where
  write t := ((maybe (ref (tree n c x))).write t).then (x.codec.write (t.elim none (·.total x)))
  ok t := (maybe (ref (tree n c x))).ok t ∧ x.codec.ok (t.elim none (·.total x))
  once {a b _ _} ha hb h := by
    rw [Slice.then_assoc, Slice.then_assoc] at h
    obtain ⟨same, h⟩ := (maybe (ref (tree n c x))).once ha.1 hb.1 h
    subst same
    exact ⟨rfl, (x.codec.once ha.2 hb.2 h).2⟩

/-! ### The root of a cell -/

/-- What the hash of a cell is taken of: how many cells it holds, how many bits, the bits filled up to whole bytes, and
of each cell in it how deep it is and its hash. -/
def filled (data : List Bool) : List Bool :=
  if data.length % 8 = 0 then data else data ++ true :: List.replicate (7 - data.length % 8) false

def text (special : Bool) (data : List Bool) (inner : List (Nat × List Bool)) : List Bool :=
  bits 8 (inner.length + if special then 8 else 0) ++
    bits 8 (2 * (data.length / 8) + if data.length % 8 = 0 then 0 else 1) ++ filled data ++
    (inner.map fun c => bits 16 c.1).flatten ++ (inner.map (·.2)).flatten

theorem filled_length (data : List Bool) :
    (filled data).length = 8 * (data.length / 8 + if data.length % 8 = 0 then 0 else 1) := by
  unfold filled
  split <;> simp <;> omega

theorem filling_once {a b : List Bool} {i j : Nat}
    (h : a ++ true :: List.replicate i false = b ++ true :: List.replicate j false) : a = b := by
  have h := congrArg List.reverse h
  simp only [List.reverse_append, List.reverse_cons, List.reverse_replicate, List.append_assoc, List.cons_append,
    List.nil_append] at h
  have cut : ∀ {n m : Nat} {r s : List Bool},
      List.replicate n false ++ true :: r = List.replicate m false ++ true :: s → r = s := by
    intro n
    induction n with
    | zero => intro m r s h; cases m with
      | zero => simpa using h
      | succ m => simp [List.replicate_succ] at h
    | succ n ih => intro m r s h; cases m with
      | zero => simp [List.replicate_succ] at h
      | succ m =>
        simp only [List.replicate_succ, List.cons_append, List.cons.injEq, true_and] at h
        exact ih h
  exact List.reverse_inj.1 (cut h)

theorem flatten_once {w : Nat} : {a b : List (List Bool)} → a.length = b.length → (∀ x ∈ a, x.length = w) →
    (∀ x ∈ b, x.length = w) → a.flatten = b.flatten → a = b
  | [], [], _, _, _, _ => rfl
  | x :: a, y :: b, len, ha, hb, h => by
    simp only [List.flatten_cons] at h
    obtain ⟨first, h⟩ := List.append_inj h (by rw [ha x (by simp), hb y (by simp)])
    rw [first, flatten_once (by simpa using len) (fun z hz => ha z (by simp [hz])) (fun z hz => hb z (by simp [hz])) h]

theorem text_once {p q : Bool} {a b : List Bool} {c d : List (Nat × List Bool)} (la : a.length < 1024)
    (lb : b.length < 1024) (lc : c.length ≤ 4) (ld : d.length ≤ 4) (hc : ∀ x ∈ c, x.2.length = 256)
    (hd : ∀ x ∈ d, x.2.length = 256) (h : text p a c = text q b d) : p = q ∧ a = b ∧ c.map (·.2) = d.map (·.2) := by
  simp only [text, List.append_assoc] at h
  obtain ⟨first, h⟩ := List.append_inj h (by simp)
  obtain ⟨second, h⟩ := List.append_inj h (by simp)
  have first := bits_once (by split <;> omega) (by split <;> omega) first
  have second := bits_once (by split <;> omega) (by split <;> omega) second
  have kind : p = q := by cases p <;> cases q <;> simp at first ⊢ <;> omega
  have count : c.length = d.length := by subst kind; split at first <;> omega
  have whole : (a.length % 8 = 0 ↔ b.length % 8 = 0) ∧ a.length / 8 = b.length / 8 := by
    split at second <;> split at second <;> constructor <;> omega
  obtain ⟨data, h⟩ := List.append_inj h (by
    rw [filled_length, filled_length, whole.2]; simp [whole.1])
  have depths : ∀ e : List (Nat × List Bool), (e.map fun c => bits 16 c.1).flatten.length = 16 * e.length := by
    intro e; induction e with
    | nil => rfl
    | cons x e ih => simp only [List.map_cons, List.flatten_cons, List.length_append, bits_length, ih, List.length_cons]; omega
  obtain ⟨_, h⟩ := List.append_inj h (by rw [depths, depths, count])
  refine ⟨kind, ?_, flatten_once (w := 256) (by simp [count]) ?_ ?_ h⟩
  · unfold filled at data
    split at data <;> split at data
    · exact data
    · simp_all
    · simp_all
    · exact filling_once data
  · intro x hx; obtain ⟨y, hy, e⟩ := List.mem_map.1 hx; rw [← e]; exact hc y hy
  · intro x hx; obtain ⟨y, hy, e⟩ := List.mem_map.1 hx; rw [← e]; exact hd y hy

mutual
def Cell.depth : Cell → Nat
  | .mk _ _ refs => depths refs
def depths : List Cell → Nat
  | [] => 0
  | c :: refs => max (c.depth + 1) (depths refs)
end

mutual
/-- The hash of a cell, for any way to hash a text into 256 bits. -/
def Cell.root (hash : List Bool → List Bool) : Cell → List Bool
  | .mk special data refs => hash (text special data (inner hash refs))
def inner (hash : List Bool → List Bool) : List Cell → List (Nat × List Bool)
  | [] => []
  | c :: refs => (c.depth, c.root hash) :: inner hash refs
end

mutual
/-- What a cell can hold. -/
def Cell.fits : Cell → Prop
  | .mk _ data refs => data.length < 1024 ∧ refs.length ≤ 4 ∧ allFit refs
def allFit : List Cell → Prop
  | [] => True
  | c :: refs => c.fits ∧ allFit refs
end

mutual
/-- The texts that are hashed for the root of a cell. -/
def Cell.texts (hash : List Bool → List Bool) : Cell → List (List Bool)
  | .mk special data refs => text special data (inner hash refs) :: allTexts hash refs
def allTexts (hash : List Bool → List Bool) : List Cell → List (List Bool)
  | [] => []
  | c :: refs => c.texts hash ++ allTexts hash refs
end

/-- A text of the first list and another one of the second have one hash. -/
def Clash (hash : List Bool → List Bool) (l k : List (List Bool)) : Prop :=
  ∃ s ∈ l, ∃ t ∈ k, s ≠ t ∧ hash s = hash t

theorem Clash.mono {hash : List Bool → List Bool} {l k l' k' : List (List Bool)} (h : Clash hash l k)
    (hl : ∀ x ∈ l, x ∈ l') (hk : ∀ x ∈ k, x ∈ k') : Clash hash l' k' := by
  obtain ⟨s, hs, t, ht, e⟩ := h
  exact ⟨s, hl s hs, t, hk t ht, e⟩

theorem inner_length (hash : List Bool → List Bool) (refs : List Cell) : (inner hash refs).length = refs.length := by
  induction refs with
  | nil => simp [inner]
  | cons c refs ih => simp [inner, ih]

theorem inner_hashes {hash : List Bool → List Bool} (h256 : ∀ x, (hash x).length = 256) (refs : List Cell) :
    ∀ x ∈ inner hash refs, x.2.length = 256 := by
  induction refs with
  | nil => simp [inner]
  | cons c refs ih =>
    intro x hx
    simp only [inner, List.mem_cons] at hx
    rcases hx with e | hx
    · rw [e]; cases c; simp [Cell.root, h256]
    · exact ih x hx

mutual
/-- One root, one cell with all that is in it: or two texts that were hashed for the two roots clash. -/
theorem Cell.same_root {hash : List Bool → List Bool} (h256 : ∀ x, (hash x).length = 256) :
    (c d : Cell) → c.fits → d.fits → c.root hash = d.root hash →
      c = d ∨ Clash hash (c.texts hash) (d.texts hash)
  | .mk p a refs, .mk q b others, hc, hd, h => by
    simp only [Cell.root] at h
    by_cases same : text p a (inner hash refs) = text q b (inner hash others)
    · obtain ⟨kind, data, hashes⟩ := text_once hc.1 hd.1 (by rw [inner_length]; exact hc.2.1)
        (by rw [inner_length]; exact hd.2.1) (inner_hashes h256 refs) (inner_hashes h256 others) same
      rcases same_roots h256 refs others hc.2.2 hd.2.2 hashes with e | e
      · exact .inl (by rw [kind, data, e])
      · exact .inr (e.mono (fun x hx => by simp [Cell.texts, hx]) (fun x hx => by simp [Cell.texts, hx]))
    · exact .inr ⟨_, by simp [Cell.texts], _, by simp [Cell.texts], same, h⟩
theorem same_roots {hash : List Bool → List Bool} (h256 : ∀ x, (hash x).length = 256) :
    (c d : List Cell) → allFit c → allFit d → (inner hash c).map (·.2) = (inner hash d).map (·.2) →
      c = d ∨ Clash hash (allTexts hash c) (allTexts hash d)
  | [], [], _, _, _ => .inl rfl
  | [], _ :: _, _, _, h => by simp [inner] at h
  | _ :: _, [], _, _, h => by simp [inner] at h
  | c :: cs, d :: ds, hc, hd, h => by
    simp only [inner, List.map_cons, List.cons.injEq] at h
    rcases c.same_root h256 d hc.1 hd.1 h.1 with e | e
    · rcases same_roots h256 cs ds hc.2 hd.2 h.2 with e' | e'
      · exact .inl (by rw [e, e'])
      · exact .inr (e'.mono (fun x hx => by simp [allTexts, hx]) (fun x hx => by simp [allTexts, hx]))
    · exact .inr (e.mono (fun x hx => by simp [allTexts, hx]) (fun x hx => by simp [allTexts, hx]))
end

/-- What one root says of anything that is written into a cell. -/
theorem same_root_same_value {α : Type} (x : Codec α) {hash : List Bool → List Bool}
    (h256 : ∀ t, (hash t).length = 256) {a b : α} (ha : x.ok a) (hb : x.ok b) (fa : (cellOf (x.write a)).fits)
    (fb : (cellOf (x.write b)).fits) (h : (cellOf (x.write a)).root hash = (cellOf (x.write b)).root hash) :
    a = b ∨ Clash hash ((cellOf (x.write a)).texts hash) ((cellOf (x.write b)).texts hash) := by
  rcases Cell.same_root h256 _ _ fa fb h with e | e
  · exact .inl (x.once (r := ([], [])) (s := ([], [])) ha hb (by rw [cellOf_once e])).1
  · exact .inr e

/-! ### The state of a shard -/

/-- What a codec writes. -/
abbrev Codec.Value {α : Type} (_ : Codec α) : Type := α

/-- An amount of up to fifteen bytes, and the other currencies by their number. -/
def coins : Codec Nat := amount 4
def currencies := coins & dict 32 (amount 5)

/-- The number of bits of an address that are rewritten, and what they are. -/
def rewritten : Codec (Nat × Nat) where
  write p := (bits 5 p.1 ++ bits p.1 p.2, [])
  ok p := p.1 < 2 ^ 5 ∧ p.2 < 2 ^ p.1
  once {a b r s} ha hb h := by
    simp only [Slice.then, Prod.mk.injEq, List.nil_append, List.append_assoc] at h
    obtain ⟨long, rest⟩ := List.append_inj h.1 (by simp)
    have long := bits_once ha.1 hb.1 long
    obtain ⟨same, rest⟩ := List.append_inj rest (by simp [long])
    have fits := ha.2
    rw [long] at same fits
    exact ⟨Prod.ext long (bits_once fits hb.2 same), Prod.ext rest h.2⟩

/-- An account has an address of the usual length. -/
def address := tag [true, false] & maybe rewritten & nat 8 & nat 256

/-- Cells and bits; the hash of the list of them if there is one; when rent was last paid; what is owed. -/
def storageInfo := (amount 3 & amount 3) & (tag [false, false] & maybe (nat 256)) & nat 32 & maybe coins

/-- The fixed prefix, whether it runs by the clock, the code, the data and the libraries. -/
def stateInit := maybe (nat 5) & maybe (nat 2) & maybe anyCell & maybe anyCell & maybe anyCell

/-- Active with its code and data, or frozen with a hash of them, or never used. -/
def accountState := either stateInit (maybe (nat 256))

def account := maybe (address & storageInfo & nat 64 & currencies & accountState)

/-- An account, and the hash and the time of its last transaction. -/
def shardAccount := ref account & nat 256 & nat 64

/-- Of the accounts under an edge the longest fixed prefix and the sum of the balances. How they are added is not
told here: whichever way it is, it is the same for equal accounts. -/
structure Adding where
  prefixed : shardAccount.Value → (nat 5 & currencies).Value
  balances : (nat 5 & currencies).Value → (nat 5 & currencies).Value → (nat 5 & currencies).Value
  sent : (nat 64 & anyCell).Value → Nat
  first : (dict 64 (nat 64 & anyCell) & nat 48).Value → Nat

def accounts (x : Adding) := summed 256 shardAccount ⟨nat 5 & currencies, x.prefixed, x.balances⟩ (0, 0, none)

/-- A message in a queue: when it was put there, and its envelope. -/
def enqueued := nat 64 & anyCell

/-- What is kept of messages is the earliest time. -/
def earliest {α : Type} (one : α → Nat) : Total α Nat := ⟨nat 64, one, min⟩

/-- Messages that wait for their turn, by the account they come from and by their time. -/
def waiting (x : Adding) := summed 256 (dict 64 enqueued & nat 48) (earliest x.first) 0

/-- The messages that are to leave, the records of those that came, and the messages that wait. -/
def queues (x : Adding) :=
  summed 352 enqueued (earliest x.sent) 0 & dict 96 (nat 64 & nat 256) &
    maybe (tag [false, false, false, false] & waiting x & maybe (nat 48))

/-- A public library, and who publishes it. -/
def library := tag [false, false] & anyCell & tree 256 (tag []) noTotal

/-- The state of a shard. What only the masterchain keeps is one cell here. -/
def state (x : Adding) :=
  tag (bits 32 0x9023afe2) & nat 32 & (tag [false, false] & nat 6 & nat 32 & nat 64) & nat 32 & nat 32 & nat 32 & nat 64 &
    nat 32 & ref (queues x) & nat 1 & ref (accounts x) &
    ref (nat 64 & nat 64 & currencies & currencies & dict 256 library & maybe (nat 64 & nat 32 & nat 256 & nat 256)) &
    maybe anyCell

/-- **Two states with one root are one state**, or two different texts that were hashed for the two roots have one
hash. -/
theorem same_root_same_state (x : Adding) {hash : List Bool → List Bool} (h256 : ∀ t, (hash t).length = 256)
    {a b : (state x).Value} (ha : (state x).ok a) (hb : (state x).ok b) (fa : (cellOf ((state x).write a)).fits)
    (fb : (cellOf ((state x).write b)).fits)
    (h : (cellOf ((state x).write a)).root hash = (cellOf ((state x).write b)).root hash) :
    a = b ∨ Clash hash ((cellOf ((state x).write a)).texts hash) ((cellOf ((state x).write b)).texts hash) :=
  same_root_same_value (state x) h256 ha hb fa fb h

/-- Dictionaries that find the same under every key are written into the same cells: neither the order in which the
values were put there nor those that were deleted leave a trace. -/
theorem same_finds_same_cells {α ε : Type} {n : Nat} (c : Codec α) (x : Total α ε) {t u : Tree α} (ht : t.fits n)
    (hu : u.fits n) (h : ∀ key, key.length = n → t.find key = u.find key) :
    (tree n c x).write t = (tree n c x).write u := by
  rw [Tree.same t u ht hu h]

end Transfer.Encoding

/-! ### The rules as they are printed for the checkers of the sources -/

namespace Transfer.Printed

open Term Encoding

def labelRule : Rule :=
  ⟨"label", "How a label is written, 0: its length in ones, 1: its length as a number, 2: one bit and the length.",
    ["same", "len", "width"],
    .ifEq (.arg 0) (.lit 0) (.ifLt (.arg 2) (.arg 1) (.lit 1) (.lit 0))
      (.ifLt (.lit 1) (.arg 1)
        (.ifLt (.add (.arg 2) (.lit 1)) (.mul (.lit 2) (.arg 1)) (.lit 2) (.ifLt (.arg 2) (.arg 1) (.lit 1) (.lit 0)))
        (.ifLt (.arg 2) (.arg 1) (.lit 1) (.lit 0)))⟩

def bytesRule : Rule :=
  ⟨"bytes", "How many bytes hold a number of so many bits.", ["bits"], .div (.add (.arg 0) (.lit 7)) (.lit 8)⟩

def firstRule : Rule :=
  ⟨"first", "The first byte that a cell is hashed with.", ["cells", "special"],
    .add (.arg 0) (.mul (.lit 8) (.arg 1))⟩

def secondRule : Rule :=
  ⟨"second", "The second byte that a cell is hashed with.", ["bits"],
    .add (.mul (.lit 2) (.div (.arg 0) (.lit 8)))
      (.ifEq (.mul (.lit 8) (.div (.arg 0) (.lit 8))) (.arg 0) (.lit 0) (.lit 1))⟩

def encodingRules : List Rule := [labelRule, bytesRule, firstRule, secondRule]

theorem label_is_printed (most : Nat) (l : List Bool) :
    label most l = match labelRule.apply [if allSame l then 1 else 0, l.length, lengthBits most] with
      | 0 => shortLabel l
      | 1 => longLabel most l
      | _ => sameLabel most (l.headD false) l.length := by
  simp only [Rule.apply, labelRule, Term.eval, List.getD_cons_zero, List.getD_cons_succ, label]
  by_cases a : allSame l = true <;> by_cases b : 1 < l.length <;>
    by_cases c : lengthBits most + 1 < 2 * l.length <;> by_cases d : lengthBits most < l.length <;> simp [a, b, c, d]

theorem bytes_is_printed (n : Nat) : bytes n = bytesRule.apply [size n] := rfl

theorem head_is_printed (special : Bool) (data : List Bool) (inner : List (Nat × List Bool)) :
    text special data inner =
      bits 8 (firstRule.apply [inner.length, if special then 1 else 0]) ++ bits 8 (secondRule.apply [data.length]) ++
        filled data ++ (inner.map fun c => bits 16 c.1).flatten ++ (inner.map (·.2)).flatten := by
  have first : firstRule.apply [inner.length, if special then 1 else 0] = inner.length + if special then 8 else 0 := by
    cases special <;> simp [Rule.apply, firstRule, Term.eval]
  have second : secondRule.apply [data.length] =
      2 * (data.length / 8) + if data.length % 8 = 0 then 0 else 1 := by
    simp only [Rule.apply, secondRule, Term.eval, List.getD_cons_zero]
    congr 1
    by_cases h : data.length % 8 = 0
    · rw [if_pos h, if_pos (by omega)]
    · rw [if_neg h, if_neg (by omega)]
  rw [first, second]; rfl

end Transfer.Printed
