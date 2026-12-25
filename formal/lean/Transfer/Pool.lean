/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

What the shielded pool owes and what it holds. Users pay in and get notes, move value between notes,
and take it out again; a payment out that fails comes back and becomes a note once more. The contract keeps
one number, what it owes, and never less than that and a floor in its balance.

It checks the balance as it stands in the transaction. Two things take from it that no check sees: the
rent of the account between transactions, and the gas of a payment that comes back too small to
be worth a note. `Path.covers` accounts for both, and `recovery_is_taken` says how much rent a payment on
its way can stand before the pool refuses to take it back. A refusal there is final: what bounced
does not bounce again.

Which notes there are, that a spent note is spent once and that a transfer makes no value is what the
proofs of the notes and the circuit say; here a transfer changes nothing that is owed.
-/
import Transfer.Printed

namespace Transfer.Pool

/-- The leaves of the tree of notes. -/
def leaves : Nat := 2 ^ 32

structure State where
  /-- What the notes that are not spent are worth. -/
  owed : Nat
  /-- What must stay in the balance beside that; it never changes. -/
  floor : Nat
  /-- The leaves that are used, and those that are held for payments that can come back. -/
  used : Nat
  held : Nat
  deriving Repr, DecidableEq

/-- The balance and the state after a transaction, with what is sent. -/
structure Done where
  balance : Nat
  state : State
  sent : Nat
  deriving Repr, DecidableEq

/-- Whether the tree has leaves for so many new notes, and for so many more that are held. -/
def room (s : State) (outputs holds : Nat) : Bool :=
  decide (s.used + outputs + s.held + holds ≤ leaves)

/-- What a pool must have, with the most that its gas can cost beside it. -/
def backed (balance most owed floor : Nat) : Bool := decide (owed + floor + most ≤ balance)

/-- `value` came with a deposit of `amount`. `balance` has the value in it; the gas costs `most` or less,
in the end `gas`. -/
def deposit (s : State) (balance value amount most gas : Nat) : Option Done :=
  if amount + most ≤ value ∧ room s 1 0 ∧ backed balance most (s.owed + amount) s.floor then
    some ⟨balance - gas, { s with owed := s.owed + amount, used := s.used + 1 }, 0⟩
  else none

/-- Two notes become three, with what is owed as it was. -/
def move (s : State) (balance value most gas : Nat) : Option Done :=
  if most ≤ value ∧ room s 3 0 ∧ backed balance most s.owed s.floor then
    some ⟨balance - gas, { s with used := s.used + 3 }, 0⟩
  else none

/-- `out` is paid to somebody. `fee` was agreed for it and stays; `forward` is what sending costs. The
last condition is of the actions, after the gas: if it does not hold there is no transaction. -/
def withdraw (s : State) (balance value out fee forward most gas : Nat) : Option Done :=
  let owed := s.owed - out - fee
  if most ≤ value ∧ room s 3 1 ∧ forward ≤ fee ∧ out + fee ≤ s.owed ∧
      backed balance most owed s.floor ∧ owed + s.floor + out + forward ≤ balance - gas then
    some ⟨balance - gas - out - forward, { s with owed := owed, used := s.used + 3, held := s.held + 1 }, out⟩
  else none

/-- Money for the floor and the rent. -/
def topUp (s : State) (balance value most gas : Nat) : Option Done :=
  if most ≤ value then some ⟨balance - gas, s, 0⟩ else none

/-- `value` of a payment came back. It pays the most that taking it back can cost. If it is not worth more,
there is no note and nothing is checked. -/
def recover (s : State) (balance value most gas : Nat) : Option Done :=
  if s.held = 0 then none
  else if value ≤ most then some ⟨balance - gas, { s with held := s.held - 1 }, 0⟩
  else if backed balance most (s.owed + (value - most)) s.floor then
    some ⟨balance - gas, { s with owed := s.owed + (value - most), used := s.used + 1, held := s.held - 1 }, 0⟩
  else none

/-- What the balance has beside what must be there. -/
def Covers (s : State) (balance more : Nat) : Prop := s.owed + s.floor + more ≤ balance

/-! ### One operation -/

/-- **A deposit is backed**, and by its own money: the balance grows by no less than what is owed. -/
theorem deposit_backed {s : State} {balance value amount most gas : Nat} {d : Done} (hg : gas ≤ most)
    (hb : value ≤ balance) (h : deposit s balance value amount most gas = some d) :
    Covers d.state d.balance 0 ∧ d.state.owed = s.owed + amount ∧
      (balance - value) + amount + (most - gas) ≤ d.balance := by
  unfold deposit at h
  split at h
  · rename_i c; obtain ⟨c1, _, c3⟩ := c
    cases h
    simp only [backed, decide_eq_true_eq] at c3
    simp only [Covers, true_and]
    omega
  · cases h

theorem move_backed {s : State} {balance value most gas : Nat} {d : Done} (hg : gas ≤ most)
    (hb : value ≤ balance) (h : move s balance value most gas = some d) :
    Covers d.state d.balance 0 ∧ d.state.owed = s.owed ∧ (balance - value) + (most - gas) ≤ d.balance := by
  unfold move at h
  split at h
  · rename_i c; obtain ⟨c1, _, c3⟩ := c
    cases h
    simp only [backed, decide_eq_true_eq] at c3
    simp only [Covers, true_and]
    omega
  · cases h

/-- **A payment out is backed after the money has left**, and takes from what is owed all that it takes from
the balance: the sum paid, and a fee that is no less than what the sending cost. -/
theorem withdraw_backed {s : State} {balance value out fee forward most gas : Nat} {d : Done}
    (hg : gas ≤ most) (hb : value ≤ balance)
    (h : withdraw s balance value out fee forward most gas = some d) :
    Covers d.state d.balance 0 ∧ d.sent = out ∧ d.state.owed + out + fee = s.owed ∧
      d.state.held = s.held + 1 ∧
      (balance - value) + (most - gas) ≤ d.balance + out + forward ∧ forward ≤ fee := by
  unfold withdraw at h
  simp only at h
  split at h
  · rename_i c; obtain ⟨c1, _, c3, c4, _, c6⟩ := c
    cases h
    unfold Covers
    refine ⟨?_, rfl, ?_, rfl, ?_, c3⟩ <;> simp only <;> omega
  · cases h

/-- **A payment that came back and became a note is backed**, by what came and not by others. -/
theorem recover_backed {s : State} {balance value most gas : Nat} {d : Done} (hg : gas ≤ most)
    (worth : most < value) (h : recover s balance value most gas = some d) :
    Covers d.state d.balance 0 ∧ d.state.owed + most = s.owed + value := by
  unfold recover at h
  split at h
  · cases h
  · split at h
    · omega
    · split at h
      · rename_i c
        cases h
        simp only [backed, decide_eq_true_eq] at c
        simp only [Covers]
        omega
      · cases h

/-- There is always a leaf for it: the leaves that are held are never used by others. -/
theorem recover_has_room {s : State} (h : s.used + s.held ≤ leaves) (some_held : s.held ≠ 0) :
    s.used + 1 + (s.held - 1) ≤ leaves := by omega

/-- **It is taken back exactly if the pool had, before it came, all that it must have.** Not a coin more
is asked for, and not a coin less. -/
theorem recover_taken_iff {s : State} {before value most gas : Nat} (worth : most < value)
    (some_held : s.held ≠ 0) :
    (recover s (before + value) value most gas).isSome ↔ Covers s before 0 := by
  have : ¬ value ≤ most := by omega
  simp only [recover, some_held, this, ite_false, backed, decide_eq_true_eq, Covers]
  split <;> simp <;> omega

/-! ### Any number of them -/

/-- The pool with its balance, how many payments of it can still come back, and the rent that it has paid. -/
structure World where
  state : State
  balance : Nat
  flying : Nat
  rent : Nat
  deriving Repr, DecidableEq

/-- What is the same in every transaction: gas costs no more than its limit, and a payment out leaves so much
of what it was charged for gas unspent that it pays for a return without a note. -/
structure Prices where
  most : Nat
  spare : Nat
  back : Nat
  back_paid : back ≤ spare

/-- One transaction. Rent goes first; then a message brings its value. -/
inductive Step (p : Prices) : World → World → Prop
  | rent {w r} (h : r ≤ w.balance) : Step p w { w with balance := w.balance - r, rent := w.rent + r }
  | deposit {w value amount most gas d} (hg : gas ≤ most)
      (h : deposit w.state (w.balance + value) value amount most gas = some d) :
      Step p w { w with state := d.state, balance := d.balance }
  | move {w value most gas d} (hg : gas ≤ most)
      (h : move w.state (w.balance + value) value most gas = some d) :
      Step p w { w with state := d.state, balance := d.balance }
  | withdraw {w value out fee forward gas d} (hg : gas + p.spare ≤ p.most)
      (h : withdraw w.state (w.balance + value) value out fee forward p.most gas = some d) :
      Step p w { w with state := d.state, balance := d.balance, flying := w.flying + 1 }
  | topUp {w value most gas d} (hg : gas ≤ most)
      (h : topUp w.state (w.balance + value) value most gas = some d) :
      Step p w { w with state := d.state, balance := d.balance }
  /-- A payment came back. -/
  | recover {w value gas d} (hg : gas ≤ p.back) (one : 0 < w.flying)
      (h : recover w.state (w.balance + value) value p.back gas = some d) :
      Step p w { w with state := d.state, balance := d.balance, flying := w.flying - 1 }
  /-- A payment stayed where it was sent; the pool does not hear of it. -/
  | arrived {w} (one : 0 < w.flying) : Step p w { w with flying := w.flying - 1 }
  /-- Money that stays without an order that is carried out. A payment that came back and was refused is this
  and `arrived`. -/
  | gift {w value gas} (hg : gas ≤ value) : Step p w { w with balance := w.balance + value - gas }

inductive Path (p : Prices) : World → World → Prop
  | refl (w) : Path p w w
  | step {u v w} (h : Path p u v) (s : Step p v w) : Path p u w

/-- What the pool holds, with the rent that it has paid put back, is what it must hold, the cost of
every return that can still come, and `more`. -/
def World.Covered (p : Prices) (w : World) (more : Nat) : Prop :=
  w.state.owed + w.state.floor + p.back * w.flying + more ≤ w.balance + w.rent

theorem Step.covers {p : Prices} {v w : World} {more : Nat} (h : v.Covered p more) (s : Step p v w) :
    w.Covered p more := by
  have paid := p.back_paid
  unfold World.Covered at *
  cases s with
  | rent h' => simp only; omega
  | @deposit _ _ _ _ d hg h' =>
    have ⟨_, h2, h3⟩ := deposit_backed hg (by omega) h'
    have floor : d.state.floor = v.state.floor := by
      unfold Pool.deposit at h'; split at h' <;> cases h'; rfl
    simp only [floor]; omega
  | @move _ _ _ d hg h' =>
    have ⟨_, h2, h3⟩ := move_backed hg (by omega) h'
    have floor : d.state.floor = v.state.floor := by
      unfold Pool.move at h'; split at h' <;> cases h'; rfl
    simp only [floor]; omega
  | @withdraw _ _ _ _ _ d hg h' =>
    have ⟨_, _, h3, _, h5, h6⟩ := withdraw_backed (by omega) (by omega) h'
    have floor : d.state.floor = v.state.floor := by
      unfold Pool.withdraw at h'; simp only at h'; split at h' <;> cases h'; rfl
    simp only [floor, Nat.mul_add, Nat.mul_one]; omega
  | topUp hg h' =>
    unfold Pool.topUp at h'
    split at h' <;> cases h'
    simp only; omega
  | recover hg one h' =>
    have less : p.back * (v.flying - 1) + p.back = p.back * v.flying := by
      rw [← Nat.mul_succ]; congr 1; omega
    unfold Pool.recover at h'
    split at h'
    · cases h'
    · split at h'
      · cases h'; simp only; omega
      · split at h' <;> cases h'
        simp only; omega
  | arrived one =>
    have less : p.back * (v.flying - 1) + p.back = p.back * v.flying := by
      rw [← Nat.mul_succ]; congr 1; omega
    simp only; omega
  | gift hg => simp only; omega

/-- **Over any number of transactions, in any order, only rent takes from what backs the notes.** -/
theorem Path.covers {p : Prices} {v w : World} {more : Nat} (h : v.Covered p more) (s : Path p v w) :
    w.Covered p more := by
  induction s with
  | refl => exact h
  | step _ s ih => exact s.covers ih

/-- **A payment that comes back is taken**, as long as the rent since the pool was seen covered is no more than
what it had beside and the cost of one return. What is asked of the world is at the start only. -/
theorem recovery_is_taken {p : Prices} {v w : World} {more value gas : Nat} (start : v.Covered p more)
    (s : Path p v w) (flies : 0 < w.flying) (some_held : w.state.held ≠ 0) (worth : p.back < value)
    (rent : w.rent ≤ more + p.back) :
    (recover w.state (w.balance + value) value p.back gas).isSome := by
  have h := s.covers start
  have one : p.back ≤ p.back * w.flying := Nat.le_mul_of_pos_right _ flies
  unfold World.Covered at h
  exact (recover_taken_iff worth some_held).2 (by unfold Covers; omega)

/-- A leaf is held for every payment that can come back, and those in use and those held fit the tree. -/
def World.Room (w : World) : Prop := w.flying ≤ w.state.held ∧ w.state.used + w.state.held ≤ leaves

theorem Step.room {p : Prices} {v w : World} (h : v.Room) (s : Step p v w) : w.Room := by
  unfold World.Room at *
  cases s with
  | rent _ => exact h
  | deposit _ h' =>
    unfold Pool.deposit at h'
    split at h' <;> cases h'
    rename_i c; have := c.2.1
    simp only [Pool.room, decide_eq_true_eq] at this
    simp only; omega
  | move _ h' =>
    unfold Pool.move at h'
    split at h' <;> cases h'
    rename_i c; have := c.2.1
    simp only [Pool.room, decide_eq_true_eq] at this
    simp only; omega
  | withdraw _ h' =>
    unfold Pool.withdraw at h'
    simp only at h'
    split at h' <;> cases h'
    rename_i c; have := c.2.1
    simp only [Pool.room, decide_eq_true_eq] at this
    simp only; omega
  | topUp _ h' =>
    unfold Pool.topUp at h'
    split at h' <;> cases h'
    exact h
  | recover _ one h' =>
    unfold Pool.recover at h'
    split at h'
    · cases h'
    · split at h'
      · cases h'; simp only; omega
      · split at h' <;> cases h'
        simp only; omega
  | arrived one => simp only; omega
  | gift _ => exact h

/-- **So a payment that comes back finds its leaf**, however full the tree is. -/
theorem Path.room {p : Prices} {v w : World} (h : v.Room) (s : Path p v w) : w.Room := by
  induction s with
  | refl => exact h
  | step _ s ih => exact s.room ih

/-- **The bound is needed.** A pool that is covered pays 100 out; then more rent is due than it has beside,
and the payment that comes back is refused. Nobody has a note for it. -/
theorem rent_can_refuse :
    ∃ (s : State) (d : Done), withdraw s 1010 10 100 5 5 10 9 = some d ∧ Covers d.state d.balance 0 ∧
      recover d.state (d.balance - 2 + 90) 90 1 1 = none :=
  ⟨⟨900, 100, 0, 0⟩, _, rfl, by unfold Covers; decide, by decide⟩

/-! ### The rules -/

namespace Printed

open Transfer.Printed Transfer.Printed.Term

def fundedRule : Rule :=
  ⟨"funded", "1: the value pays for the amount and the most that the gas can cost, 0: it does not.",
    ["value", "amount", "most"], .ifLt (.arg 0) (.add (.arg 1) (.arg 2)) (.lit 0) (.lit 1)⟩

def roomRule : Rule :=
  ⟨"room", "1: the tree has leaves for the new notes and for all that are held, 0: it has not.",
    ["used", "outputs", "held", "holds"],
    .ifLt (.lit 4294967296) (.add (.add (.add (.arg 0) (.arg 1)) (.arg 2)) (.arg 3)) (.lit 0) (.lit 1)⟩

def backedRule : Rule :=
  ⟨"backed", "1: the balance has what is owed, the floor and the most that the gas can cost, 0: it has not.",
    ["balance", "most", "owed", "floor"],
    .ifLt (.arg 0) (.add (.add (.arg 2) (.arg 3)) (.arg 1)) (.lit 0) (.lit 1)⟩

def payableRule : Rule :=
  ⟨"payable", "1: so much is owed that the sum and its fee can be paid, and the fee pays for sending, 0: not.",
    ["owed", "out", "fee", "forward"],
    .ifLt (.arg 2) (.arg 3) (.lit 0) (.ifLt (.arg 0) (.add (.arg 1) (.arg 2)) (.lit 0) (.lit 1))⟩

def paidRule : Rule :=
  ⟨"paid", "What is owed after a payment and its fee.", ["owed", "out", "fee"],
    .sub (.sub (.arg 0) (.arg 1)) (.arg 2)⟩

def noteRule : Rule :=
  ⟨"note", "What the note of a payment that came back is worth; 0: there is none.", ["value", "most"],
    .ifLt (.arg 1) (.arg 0) (.sub (.arg 0) (.arg 1)) (.lit 0)⟩

def poolRules : List Rule := [fundedRule, roomRule, backedRule, payableRule, paidRule, noteRule, sum]

theorem funded_is_printed (value amount most : Nat) :
    (fundedRule.apply [value, amount, most] = 1) = (amount + most ≤ value) := by
  simp only [Rule.apply, fundedRule, eval, List.getD_cons_zero, List.getD_cons_succ]
  split <;> simp <;> omega

theorem room_is_printed (s : State) (outputs holds : Nat) :
    roomRule.apply [s.used, outputs, s.held, holds] = (room s outputs holds).toNat := by
  have all : leaves = 4294967296 := rfl
  simp only [Rule.apply, roomRule, eval, List.getD_cons_zero, List.getD_cons_succ, room]
  split <;> rename_i h
  · rw [decide_eq_false (by omega)]; rfl
  · rw [decide_eq_true (by omega)]; rfl

theorem backed_is_printed (balance most owed floor : Nat) :
    backedRule.apply [balance, most, owed, floor] = (backed balance most owed floor).toNat := by
  simp only [Rule.apply, backedRule, eval, List.getD_cons_zero, List.getD_cons_succ, backed]
  split <;> rename_i h
  · rw [decide_eq_false (by omega)]; rfl
  · rw [decide_eq_true (by omega)]; rfl

theorem payable_is_printed (owed out fee forward : Nat) :
    (payableRule.apply [owed, out, fee, forward] = 1) = (forward ≤ fee ∧ out + fee ≤ owed) := by
  simp only [Rule.apply, payableRule, eval, List.getD_cons_zero, List.getD_cons_succ]
  split
  · simp; omega
  · split <;> simp <;> omega

/-- The operations put together from the printed rules, as the proof over the contract does it. -/
def deposited (s : State) (balance value amount most gas : Nat) : Option Done :=
  let owed := sum.apply [s.owed, amount]
  if fundedRule.apply [value, amount, most] = 1 ∧ roomRule.apply [s.used, 1, s.held, 0] = 1 ∧
      backedRule.apply [balance, most, owed, s.floor] = 1 then
    some ⟨balance - gas, { s with owed := owed, used := s.used + 1 }, 0⟩
  else none

def withdrawn (s : State) (balance value out fee forward most gas : Nat) : Option Done :=
  let owed := paidRule.apply [s.owed, out, fee]
  if fundedRule.apply [value, 0, most] = 1 ∧ roomRule.apply [s.used, 3, s.held, 1] = 1 ∧
      payableRule.apply [s.owed, out, fee, forward] = 1 ∧ backedRule.apply [balance, most, owed, s.floor] = 1 ∧
      owed + s.floor + out + forward ≤ balance - gas then
    some ⟨balance - gas - out - forward, { s with owed := owed, used := s.used + 3, held := s.held + 1 }, out⟩
  else none

def recovered (s : State) (balance value most gas : Nat) : Option Done :=
  let note := noteRule.apply [value, most]
  let owed := sum.apply [s.owed, note]
  if s.held = 0 then none
  else if note = 0 then some ⟨balance - gas, { s with held := s.held - 1 }, 0⟩
  else if backedRule.apply [balance, most, owed, s.floor] = 1 then
    some ⟨balance - gas, { s with owed := owed, used := s.used + 1, held := s.held - 1 }, 0⟩
  else none

theorem one_is_true (b : Bool) : (b.toNat = 1) = (b = true) := by cases b <;> simp

theorem deposit_is_printed (s : State) (balance value amount most gas : Nat) :
    deposited s balance value amount most gas = deposit s balance value amount most gas := by
  have plus (x y : Nat) : sum.apply [x, y] = x + y := rfl
  simp only [deposited, deposit, plus, funded_is_printed, room_is_printed, backed_is_printed, one_is_true]

theorem withdraw_is_printed (s : State) (balance value out fee forward most gas : Nat) :
    withdrawn s balance value out fee forward most gas =
      withdraw s balance value out fee forward most gas := by
  have minus : paidRule.apply [s.owed, out, fee] = s.owed - out - fee := rfl
  simp only [withdrawn, withdraw, minus, funded_is_printed, room_is_printed, backed_is_printed,
    payable_is_printed, one_is_true, Nat.zero_add, and_assoc]

theorem recover_is_printed (s : State) (balance value most gas : Nat) :
    recovered s balance value most gas = recover s balance value most gas := by
  have plus (x y : Nat) : sum.apply [x, y] = x + y := rfl
  have worth : noteRule.apply [value, most] = if most < value then value - most else 0 := rfl
  simp only [recovered, recover, plus, worth, backed_is_printed, one_is_true]
  by_cases h : most < value
  · have h1 : ¬ value ≤ most := by omega
    have h2 : ¬ value - most = 0 := by omega
    simp only [h, h1, h2, ite_true, ite_false]
  · have h1 : value ≤ most := by omega
    simp only [h, h1, ite_true, ite_false]

end Printed

end Transfer.Pool
