/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The receiving side of a transfer that fails: rent, credit, gas, the fine of a failed action phase,
and what goes back to the sender. `run` has no fine, because in it a failed send ends without a
bounce. A contract can ask for one (send mode 16), and then the fine comes out of what is returned.

`received` is stated with the steps of `run` and is `run` when there is no fine
(`received_is_run`). The printed rules at the end are its steps for the tests of both nodes.
-/
import Transfer.Conservation
import Transfer.Printed
import Transfer.Debt

namespace Transfer

variable {A : Type}

/-- What a failed message leaves behind. -/
structure Received (A : Type) where
  balance : Nat
  owed : Nat
  rentFee : Nat
  gasFee : Nat
  fine : Nat
  /-- The part of the forwarding fee of the bounce that this transaction collects. -/
  backFee : Nat
  bounce : Bounce
  out : Option (Msg A)
  deriving Repr

def Received.fees (r : Received A) : Nat := r.rentFee + r.gasFee + r.fine + r.backFee

/-- The message `m` fails after `gas` and `fine`. `returned`: the failure is one that is answered
with a bounce, if the message allows it. The node cannot take more than the balance. -/
def received (p : Prices A) (self : A) (balance rent : Nat) (m : Msg A) (gas fine : Nat)
    (returned : Bool) (size : Size) : Option (Received A) :=
  match fund p balance rent (.internal m) with
  | none => none
  | some f =>
    let spent := gas + fine
    if f.balance < spent then none
    else if m.bounce && returned then
      let r := sendBack p self (f.balance - spent) f.remaining spent m size
      some ⟨r.1, f.owed, f.rentFee, gas, fine, r.2.1, r.2.2.1, r.2.2.2⟩
    else some ⟨f.balance - spent, f.owed, f.rentFee, gas, fine, 0, .none, none⟩

/-- Without a fine this is the transaction of `run`. -/
theorem received_is_run (p : Prices A) (self : A) (balance : Nat) (m : Msg A) (o : Observed A)
    (used : Nat) (h : o.compute = .failed used) :
    run p self balance (.internal m) o =
      (received p self balance o.rent m (p.gas.fee used) 0 true o.bounceSize).map fun r =>
        ⟨r.balance, r.owed, 0, r.rentFee, r.gasFee, r.backFee, .none, r.bounce, r.out⟩ := by
  unfold run received
  cases hb : m.bounce <;> simp only [fund, hb, h, Nat.add_zero, Bool.and_true, ite_true, ite_false,
    Bool.false_eq_true] <;> split <;> rfl

/-- A skipped message is one that failed for no gas. -/
theorem received_is_skipped (p : Prices A) (self : A) (balance : Nat) (m : Msg A) (o : Observed A)
    (h : o.compute = .skipped) :
    run p self balance (.internal m) o =
      (received p self balance o.rent m 0 0 true o.bounceSize).map fun r =>
        ⟨r.balance, r.owed, 0, r.rentFee, r.gasFee, r.backFee, .none, r.bounce, r.out⟩ := by
  unfold run received
  cases hb : m.bounce <;> simp [fund, hb, h]

/-- **A failed message conserves money**, whatever was spent and whether it goes back or not. -/
theorem received_conserves {p : Prices A} (hp : p.Sane) {self : A} {balance rent : Nat} {m : Msg A}
    {gas fine : Nat} {returned : Bool} {size : Size} {r : Received A}
    (h : received p self balance rent m gas fine returned size = some r) :
    balance + m.value = r.balance + heldBy r.out + r.fees := by
  unfold received at h
  split at h
  · cases h
  · rename_i f hf
    have ⟨hc, hr⟩ := fund_conserves hf
    have h0 : f.importFee = 0 := by
      unfold fund at hf; simp only at hf; split at hf <;> cases hf <;> rfl
    simp only [Inbound.credit] at hc h
    split at h
    · cases h
    · split at h
      · cases h
        have := sendBack_conserves hp self (b := f.balance - (gas + fine))
          (remaining := f.remaining) (gas := gas + fine) (by omega) m size
        simp only [Received.fees]; omega
      · cases h; simp only [heldBy, Received.fees]; omega

/-- **After a bounce the account is as before the message, less the rent.** Gas, fine and forwarding
fee all came out of the value. So a node may put back the balance it had after the rent. -/
theorem bounced_restores {p : Prices A} {self : A} {balance rent : Nat} {m : Msg A} {gas fine : Nat}
    {returned : Bool} {size : Size} {r : Received A}
    (h : received p self balance rent m gas fine returned size = some r) (hs : r.bounce = .sent) :
    r.balance = balance - r.rentFee ∧ r.rentFee ≤ balance := by
  unfold received at h
  cases hb : m.bounce with
  | false =>
    simp only [fund, hb, Bool.false_and, Bool.false_eq_true, ite_false] at h
    split at h <;> cases h
    cases hs
  | true =>
    simp only [fund, hb, Bool.true_and, ite_true, sendBack] at h
    split at h
    · cases h
    · split at h
      · by_cases short : m.value < gas + fine + (p.route m.src).forward size
        · simp only [short, ite_true] at h; cases h; cases hs
        · simp only [short, ite_false] at h; cases h; simp only; omega
      · cases h; cases hs

/-- What is returned is never more than what came, and nothing is returned that does not pay for
its own way. -/
theorem returned_within_value {p : Prices A} {self : A} {balance rent : Nat} {m x : Msg A}
    {gas fine : Nat} {returned : Bool} {size : Size} {r : Received A}
    (h : received p self balance rent m gas fine returned size = some r) (hx : r.out = some x) :
    x.value + (p.route m.src).forward size + gas + fine = m.value ∧
      x.dst = m.src ∧ x.src = self ∧ x.bounce = false ∧ x.bounced = true := by
  unfold received at h
  cases hb : m.bounce with
  | false =>
    simp only [fund, hb, Bool.false_and, Bool.false_eq_true, ite_false] at h
    split at h <;> cases h
    cases hx
  | true =>
    simp only [fund, hb, Bool.true_and, ite_true] at h
    split at h
    · cases h
    · split at h
      · cases h
        simp only [sendBack] at hx
        split at hx
        · cases hx
        · cases hx; simp only [and_self, and_true]; omega
      · cases h; cases hx

/-! ### The rules -/

namespace Printed

open Term

def due : Rule :=
  ⟨"due", "The rent for a time, and what was owed before.",
    ["bit", "cell", "cells", "bits", "seconds", "owed"],
    .add (.div (.add (.mul (.add (.mul (.arg 0) (.arg 3)) (.mul (.arg 1) (.arg 2))) (.arg 4))
      (.lit 65535)) (.lit 65536)) (.arg 5)⟩

def gasFee : Rule :=
  ⟨"gas_fee", "The fee for gas.", ["limit", "flat", "price", "used"],
    .ifLt (.arg 0) (.arg 3)
      (.add (.arg 1) (.div (.add (.mul (.arg 2) (.sub (.arg 3) (.arg 0))) (.lit 65535)) (.lit 65536)))
      (.arg 1)⟩

def lesser : Rule :=
  ⟨"lesser", "The lesser of two amounts.", ["a", "b"], .ifLt (.arg 1) (.arg 0) (.arg 1) (.arg 0)⟩

def returns : Rule :=
  ⟨"returns", "1: the rest of the value pays for a bounce, 0: it does not.",
    ["remaining", "spent", "fee"], .ifLt (.arg 0) (.add (.arg 1) (.arg 2)) (.lit 0) (.lit 1)⟩

def receiveRules : List Rule := [due, gasFee, lesser, returns, freezes, deletes, forward, first, left, sum]

theorem due_eq (p : RentPrices) (s : Size) (seconds owed : Nat) :
    due.apply [p.bit, p.cell, s.cells, s.bits, seconds, owed] = p.due s seconds owed := rfl

theorem gasFee_eq (p : GasPrices) (used : Nat) :
    gasFee.apply [p.flatLimit, p.flatPrice, p.price, used] = p.fee used := by
  simp only [Rule.apply, gasFee, eval, GasPrices.fee, shiftUp, List.getD_cons_zero,
    List.getD_cons_succ]
  split <;> split <;> first | rfl | omega

theorem lesser_eq (a b : Nat) : lesser.apply [a, b] = min a b := by
  simp only [Rule.apply, lesser, eval, List.getD_cons_zero, List.getD_cons_succ]
  split <;> omega

/-- The rules put together, in the order in which the tests of the nodes call them. -/
def receiving (p : Prices A) (self : A) (balance rent : Nat) (m : Msg A) (gas fine : Nat)
    (returned : Bool) (size : Size) : Option (Received A) :=
  let has := if m.bounce then balance else sum.apply [balance, m.value]
  let paid := lesser.apply [rent, has]
  let owed := left.apply [rent, paid]
  let funded := if m.bounce then sum.apply [left.apply [has, paid], m.value]
    else left.apply [has, paid]
  let spent := sum.apply [gas, fine]
  if funded < spent then none
  else
    let b := left.apply [funded, spent]
    if m.bounce && returned then
      let price := p.route m.src
      let fee := forward.apply [price.lump, price.bit, price.cell, size.cells, size.bits]
      if returns.apply [m.value, spent, fee] = 1 then
        let mine := first.apply [price.firstFrac, fee]
        let back := left.apply [m.value, spent]
        some ⟨left.apply [b, back], owed, paid, gas, fine, mine, .sent,
          some ⟨self, m.src, left.apply [back, fee], left.apply [fee, mine], false, true⟩⟩
      else some ⟨b, owed, paid, gas, fine, 0, .noFunds, none⟩
    else some ⟨b, owed, paid, gas, fine, 0, .none, none⟩

/-- The printed rules are `received`, for every input. -/
theorem received_is_printed (p : Prices A) (self : A) (balance rent : Nat) (m : Msg A)
    (gas fine : Nat) (returned : Bool) (size : Size) :
    receiving p self balance rent m gas fine returned size =
      received p self balance rent m gas fine returned size := by
  have back (a b c : Nat) : (returns.apply [a, b, c] = 1) = ¬ a < b + c := by
    simp only [Rule.apply, returns, eval, List.getD_cons_zero, List.getD_cons_succ]
    by_cases h : a < b + c <;> simp [h]
  have plus (a b : Nat) : sum.apply [a, b] = a + b := rfl
  have minus (a b : Nat) : left.apply [a, b] = a - b := rfl
  unfold receiving received
  simp only [lesser_eq, forward_eq, first_eq, back, plus, minus]
  cases hb : m.bounce
  · simp [fund, hb]
  · cases returned
    · simp [fund, hb]
    · simp only [fund, hb, Bool.and_self, ite_true, sendBack]
      by_cases h : m.value < gas + fine + (p.route m.src).forward size <;> simp [h]

/-- An external message brings nothing: the account pays for it, and then for its rent. -/
def importing (p : Prices A) (balance rent : Nat) (size : Size) : Option Funded :=
  let fee := forward.apply [p.msg.lump, p.msg.bit, p.msg.cell, size.cells, size.bits]
  if balance < fee then none
  else
    let has := left.apply [balance, fee]
    let paid := lesser.apply [rent, has]
    some ⟨left.apply [has, paid], left.apply [rent, paid], fee, paid, 0⟩

/-- The printed rules are `fund` of an external message, for every input. -/
theorem importing_is_printed (p : Prices A) (balance rent : Nat) (size : Size) :
    importing p balance rent size = fund p balance rent (.external size) := by
  have minus (a b : Nat) : left.apply [a, b] = a - b := rfl
  simp only [importing, fund, lesser_eq, forward_eq, minus]

end Printed

end Transfer
