/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

What is in a message that goes back, and how much of it is paid for.

The price of a bounce depends on its size, and the size on its body: a node that builds another body
charges another fee. The body has one of three forms. `body` gives its bits and references,
`paidCells` the cells that are paid for, and `layout` whether the body stays in the root.
`always_fits`: a returned message can always be written. A node that could not write it would have
no transaction for a message that is already in its queue.
-/
import Transfer.Receive

namespace Transfer

/-- What a cell holds. -/
def cellBits : Nat := 1023
def cellRefs : Nat := 4

/-- What the sender asks for with the flags of its message. -/
inductive Form where
  /-- Nothing but the header: the chain does not return bodies. -/
  | empty
  /-- A mark and the start of the body. -/
  | short
  /-- The root of the body, with what became of the message. -/
  | root
  /-- The whole body, with what became of the message. -/
  | full
  deriving DecidableEq, Repr

/-- Flag 1 asks for the new form and flag 2 for the whole body; flag 2 alone asks for nothing. -/
def form (returnsBodies : Bool) (flags : Nat) : Form :=
  if flags % 2 = 1 then if flags / 2 % 2 = 1 then .full else .root
  else if returnsBodies then .short else .empty

structure Shape where
  bits : Nat
  refs : Nat
  deriving DecidableEq, Repr

/-- The body of the returned message. `had`: the bits of the root of the body that came.
`ran`: the contract was started, so that there is gas and steps to tell. -/
def body (f : Form) (had : Nat) (ran : Bool) : Shape :=
  match f with
  | .empty => ⟨0, 0⟩
  | .short => ⟨32 + min had 256, 0⟩
  | .root | .full => ⟨32 + 8 + 32 + 1 + if ran then 32 + 32 else 0, 2⟩

/-- The cells of the bounce that are paid for: those below its root. `original` is the body that
came, `rootOnly` its root without what hangs below, `told` the cell with the value and the time, and
`shared` what `told` has in common with the one that is returned: no cell is paid for twice. -/
def paidCells (f : Form) (original rootOnly told shared : Size) : Size :=
  match f with
  | .empty | .short => ⟨0, 0⟩
  | .root => ⟨rootOnly.cells + told.cells - shared.cells, rootOnly.bits + told.bits - shared.bits⟩
  | .full => ⟨original.cells + told.cells - shared.cells, original.bits + told.bits - shared.bits⟩

/-- What the header takes. An amount is four bits of length and so many bytes. `src` and `dst` are the
bits of the addresses, `value` and `fee` the bytes of the amounts, `flags` the byte of the flags. -/
structure Header where
  src : Nat
  dst : Nat
  value : Nat
  extras : Bool
  flags : Nat
  fee : Nat

/-- Up to and with the bit that says that no state comes along. -/
def Header.shape (h : Header) : Shape :=
  ⟨4 + h.src + h.dst + (4 + 8 * h.value) + 1 + (4 + 8 * h.flags) + (4 + 8 * h.fee) + 64 + 32 + 1,
    h.extras.toNat⟩

/-- An address of a chain of ours is 267 bits. A value has at most 15 bytes, a fee fits a word. -/
structure Header.Ours (h : Header) : Prop where
  src : h.src = 267
  dst : h.dst = 267
  value : h.value ≤ 15
  flags : h.flags ≤ 1
  fee : h.fee ≤ 8

/-- The body stays in the root when it fits there with the bit that says so. -/
def fitsInside (h b : Shape) : Bool :=
  decide (h.bits + 1 + b.bits ≤ cellBits) && decide (h.refs + b.refs ≤ cellRefs)

/-- The root of the message. -/
def layout (h b : Shape) : Shape :=
  if fitsInside h b then ⟨h.bits + 1 + b.bits, h.refs + b.refs⟩ else ⟨h.bits + 1, h.refs + 1⟩

def Shape.Fits (s : Shape) : Prop := s.bits ≤ cellBits ∧ s.refs ≤ cellRefs

theorem body_fits (f : Form) (had : Nat) (ran : Bool) : (body f had ran).Fits := by
  cases f <;> cases ran <;> simp only [body, Shape.Fits, cellBits, cellRefs] <;> simp <;> omega

/-- **A returned message can always be written**, whatever came and whatever became of it. -/
theorem always_fits {h : Header} (ours : h.Ours) (f : Form) (had : Nat) (ran : Bool) :
    (layout h.shape (body f had ran)).Fits := by
  obtain ⟨hs, hd, hv, hf, he⟩ := ours
  unfold layout
  split
  · rename_i i
    simp only [fitsInside, Bool.and_eq_true, decide_eq_true_eq] at i
    exact i
  · have : h.extras.toNat ≤ 1 := by cases h.extras <;> decide
    simp only [Shape.Fits, Header.shape, cellBits, cellRefs, hs, hd]
    omega

/-- The new form never leaves the root of the message, so that a contract finds it in one place. -/
theorem told_in_root {h : Header} (ours : h.Ours) (f : Form) (new : f = .root ∨ f = .full)
    (had : Nat) (ran : Bool) : fitsInside h.shape (body f had ran) = true := by
  obtain ⟨hs, hd, hv, hf, he⟩ := ours
  have : h.extras.toNat ≤ 1 := by cases h.extras <;> decide
  rcases new with rfl | rfl <;> cases ran <;>
    simp only [fitsInside, body, Header.shape, cellBits, cellRefs, hs, hd, Bool.and_eq_true,
      decide_eq_true_eq] <;> simp <;> omega

/-- The short form may leave it: the largest header and the longest start do not fit together. -/
theorem short_may_leave : ∃ h : Header, h.Ours ∧ fitsInside h.shape (body .short 256 true) = false :=
  ⟨⟨267, 267, 15, true, 1, 8⟩, ⟨rfl, rfl, by decide, by decide, by decide⟩, by decide⟩

/-- **Where the body lies does not change the price**: only what is below the body is paid for, and the
short form pays for nothing but the lump. -/
theorem short_costs_the_lump (p : MsgPrices) (original rootOnly told shared : Size) :
    p.forward (paidCells .short original rootOnly told shared) = p.lump := by
  simp [paidCells, MsgPrices.forward, shiftUp]

/-- To ask for the root costs at most what it costs to ask for everything. -/
theorem root_is_cheaper (p : MsgPrices) {original rootOnly told shared : Size}
    (cells : rootOnly.cells ≤ original.cells) (bits : rootOnly.bits ≤ original.bits) :
    p.forward (paidCells .root original rootOnly told shared) ≤
      p.forward (paidCells .full original rootOnly told shared) := by
  simp only [paidCells, MsgPrices.forward, shiftUp]
  refine Nat.add_le_add_left (Nat.div_le_div_right (Nat.add_le_add_right (Nat.add_le_add ?_ ?_) _)) _
  · exact Nat.mul_le_mul_left _ (by omega)
  · exact Nat.mul_le_mul_left _ (by omega)

/-! ### The rules -/

namespace Printed

open Term

def isNew : Rule :=
  ⟨"is_new", "1: the sender asks for the new form, 0: it does not.", ["flags"],
    .sub (.arg 0) (.mul (.div (.arg 0) (.lit 2)) (.lit 2))⟩

def isFull : Rule :=
  ⟨"is_full", "1: the new form has the whole body, 0: it has the root of it.", ["flags"],
    .sub (.div (.arg 0) (.lit 2)) (.mul (.div (.div (.arg 0) (.lit 2)) (.lit 2)) (.lit 2))⟩

def shortBits : Rule :=
  ⟨"short_bits", "The bits of a body with a mark and the start of the one that came.", ["had"],
    .add (.lit 32) (.ifLt (.lit 256) (.arg 0) (.lit 256) (.arg 0))⟩

def toldBits : Rule :=
  ⟨"told_bits", "The bits of a body of the new form.", ["ran"],
    .add (.lit 73) (.ifEq (.arg 0) (.lit 0) (.lit 0) (.lit 64))⟩

def stays : Rule :=
  ⟨"stays", "1: the body stays in the root of the message, 0: it gets a cell of its own.",
    ["head_bits", "head_refs", "bits", "refs"],
    .ifLt (.lit 1023) (.add (.add (.arg 0) (.lit 1)) (.arg 2)) (.lit 0)
      (.ifLt (.lit 4) (.add (.arg 1) (.arg 3)) (.lit 0) (.lit 1))⟩

def returnedRules : List Rule := [isNew, isFull, shortBits, toldBits, stays]

theorem form_is_printed (returnsBodies : Bool) (flags : Nat) :
    Transfer.form returnsBodies flags =
      if isNew.apply [flags] = 1 then if isFull.apply [flags] = 1 then .full else .root
      else if returnsBodies then .short else .empty := by
  have new : isNew.apply [flags] = flags % 2 := by simp [Rule.apply, isNew, eval]; omega
  have full : isFull.apply [flags] = flags / 2 % 2 := by simp [Rule.apply, isFull, eval]; omega
  simp only [form, new, full]

theorem body_is_printed (f : Form) (had : Nat) (ran : Bool) :
    (body f had ran).bits = match f with
      | .empty => 0
      | .short => shortBits.apply [had]
      | .root | .full => toldBits.apply [ran.toNat] := by
  cases f <;> cases ran <;> simp only [body, Rule.apply, shortBits, toldBits, eval] <;> simp <;>
    split <;> omega

theorem inside_is_printed (h b : Shape) :
    stays.apply [h.bits, h.refs, b.bits, b.refs] = 1 ↔ fitsInside h b = true := by
  have fits : fitsInside h b = true ↔ h.bits + 1 + b.bits ≤ 1023 ∧ h.refs + b.refs ≤ 4 := by
    simp only [fitsInside, Bool.and_eq_true, decide_eq_true_eq]
    exact Iff.rfl
  rw [fits]
  change (if 1023 < h.bits + 1 + b.bits then 0 else if 4 < h.refs + b.refs then 0 else 1) = 1 ↔ _
  by_cases hb : 1023 < h.bits + 1 + b.bits
  · rw [ite_eq_left hb]; omega
  · by_cases hr : 4 < h.refs + b.refs
    · rw [ite_eq_right hb, ite_eq_left hr]; omega
    · rw [ite_eq_right hb, ite_eq_right hr]; omega

end Printed

end Transfer
