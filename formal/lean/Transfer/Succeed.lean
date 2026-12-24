/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

A message whose contract succeeds, and whose actions do too. What the actions send away and what they
pay in fees is a matter of each action; here are the two sums of it. Nothing goes back.
-/
import Transfer.Receive

namespace Transfer

variable {A : Type}

/-- What became of a message that succeeded. -/
structure Succeeded where
  balance : Nat
  owed : Nat
  rentFee : Nat
  gasFee : Nat
  actionFee : Nat
  /-- What is on its way to others, with the fees that it still holds. -/
  sent : Nat
  deriving Repr

def Succeeded.fees (s : Succeeded) : Nat := s.rentFee + s.gasFee + s.actionFee

/-- The message `m` succeeds after `gas`, and its actions send `sent` away and pay `fee`. They cannot
take more than there is. -/
def succeeded (p : Prices A) (balance rent : Nat) (m : Msg A) (gas sent fee : Nat) :
    Option Succeeded :=
  match fund p balance rent (.internal m) with
  | none => none
  | some f =>
    if f.balance < gas + (sent + fee) then none
    else some ⟨f.balance - gas - (sent + fee), f.owed, f.rentFee, gas, fee, sent⟩

/-- **A message that succeeds conserves money**, whatever its actions do. -/
theorem succeeded_conserves {p : Prices A} {balance rent : Nat} {m : Msg A} {gas sent fee : Nat}
    {s : Succeeded} (h : succeeded p balance rent m gas sent fee = some s) :
    balance + m.value = s.balance + s.sent + s.fees := by
  cases hb : m.bounce <;> simp only [succeeded, fund, hb, ite_true, ite_false, Bool.false_eq_true]
    at h <;> split at h <;> cases h <;> simp only [Succeeded.fees] <;> omega

/-- Without an action this is the transaction of `run`. -/
theorem succeeded_is_run (p : Prices A) (self : A) (balance : Nat) (m : Msg A) (o : Observed A)
    (used : Nat) (h : o.compute = .done used none) :
    run p self balance (.internal m) o =
      (succeeded p balance o.rent m (p.gas.fee used) 0 0).map fun s =>
        ⟨s.balance, s.owed, 0, s.rentFee, s.gasFee, s.actionFee, .none, .none, none⟩ := by
  cases hb : m.bounce <;> simp only [run, succeeded, fund, hb, h, ite_true, ite_false,
    Bool.false_eq_true, Nat.add_zero, Nat.sub_zero] <;> split <;> rfl

/-- With a send it is too: what the send takes from the balance is what the message holds and the fee
that is collected. So the rules of a send give both numbers. -/
theorem succeeded_is_send {p : Prices A} (hp : p.Sane) (self : A) (balance : Nat) (m : Msg A)
    (o : Observed A) (used : Nat) (s : Send A) {r : Outcome A}
    (h : o.compute = .done used (some s)) (hr : run p self balance (.internal m) o = some r) :
    succeeded p balance o.rent m (p.gas.fee used) (heldBy r.out) r.sendFee =
      some ⟨r.balance, r.owed, r.rentFee, r.gasFee, r.sendFee, heldBy r.out⟩ := by
  cases hb : m.bounce <;> simp only [run, fund, hb, h, ite_true, ite_false, Bool.false_eq_true]
    at hr <;> split at hr <;> cases hr <;>
    (rename_i enough
     simp only [succeeded, fund, hb, ite_true, ite_false, Bool.false_eq_true]
     generalize hbal : _ - p.gas.fee used = b at *
     have c := send_conserves hp self b s
     rw [ite_eq_right (by omega)]
     congr 2
     omega)

namespace Printed

/-- The rules put together, in the order in which the proofs over the source call them. -/
def succeeding (balance rent value : Nat) (bounce : Bool) (gas sent fee : Nat) :
    Option Succeeded :=
  let has := if bounce then balance else sum.apply [balance, value]
  let paid := lesser.apply [rent, has]
  let owed := left.apply [rent, paid]
  let funded := if bounce then sum.apply [left.apply [has, paid], value] else left.apply [has, paid]
  let taken := sum.apply [sent, fee]
  if funded < sum.apply [gas, taken] then none
  else some ⟨left.apply [left.apply [funded, gas], taken], owed, paid, gas, fee, sent⟩

/-- The printed rules are `succeeded`, for every input. -/
theorem succeeded_is_printed (p : Prices A) (balance rent : Nat) (m : Msg A) (gas sent fee : Nat) :
    succeeding balance rent m.value m.bounce gas sent fee =
      succeeded p balance rent m gas sent fee := by
  have plus (a b : Nat) : sum.apply [a, b] = a + b := rfl
  have minus (a b : Nat) : left.apply [a, b] = a - b := rfl
  cases hb : m.bounce <;> simp [succeeding, succeeded, fund, hb, plus, minus, lesser_eq]

end Printed

end Transfer
