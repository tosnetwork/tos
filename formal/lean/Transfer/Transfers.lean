/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

What a transfer does on each of its paths. A wallet takes a signed external message and sends one
message. In mode 3 it pays the forwarding fee itself and an amount it does not have is not an error;
in modes 0 and 2 the fee comes out of the amount. Rent is assumed to be covered by the balance.
-/
import Transfer.Conservation

namespace Transfer

variable {A : Type} {p : Prices A} {self : A} {b : Nat}

/-- What the wallet can still spend when its contract has run. -/
def spendable (p : Prices A) (b : Nat) (size : Size) (rent gasUsed : Nat) : Nat :=
  b - p.msg.forward size - rent - p.gas.fee gasUsed

/-- The wallet covers the import of the message, the rent and the gas. -/
def Covers (p : Prices A) (b : Nat) (size : Size) (rent gasUsed : Nat) : Prop :=
  p.msg.forward size + rent + p.gas.fee gasUsed ≤ b

/-- **A transfer that is sent**, the wallet paying the forwarding fee. The message carries the whole amount asked for. The wallet pays
the amount, the forwarding fee and its own fees, and nothing more. -/
theorem transfer_sent {size : Size} {rent used : Nat} {s : Send A} {bs : Size}
    (hc : Covers p b size rent used) (hm : s.payFees = true)
    (hb : s.value + (p.route s.dst).forward s.size ≤ spendable p b size rent used) :
    ∃ r, run p self b (.external size) ⟨rent, .done used (some s), bs⟩ = some r ∧
      r.action = .sent ∧
      r.out = some ⟨self, s.dst, s.value, (p.route s.dst).forward s.size - r.sendFee, s.bounce, false⟩ ∧
      r.balance = spendable p b size rent used - s.value - (p.route s.dst).forward s.size ∧
      r.fees = p.msg.forward size + rent + p.gas.fee used +
        (p.route s.dst).first ((p.route s.dst).forward s.size) := by
  unfold Covers at hc
  unfold spendable at *
  have h1 : ¬ b < p.msg.forward size := by omega
  have h2 : min rent (b - p.msg.forward size) = rent := by omega
  have h3 : ¬ b - p.msg.forward size - rent < p.gas.fee used := by omega
  have h4 : ¬ b - p.msg.forward size - rent - p.gas.fee used <
      s.value + (p.route s.dst).forward s.size := by omega
  refine ⟨_, by simp only [run, fund, h1, h2, h3, send, hm, h4, ite_false, ite_true, Bool.not_true,
    Bool.false_and, Bool.false_or, decide_false, Bool.false_eq_true]; rfl, rfl, ?_, ?_, ?_⟩
  · simp only [Option.some.injEq, Msg.mk.injEq, true_and, and_true]; omega
  · simp only; omega
  · simp only [Outcome.fees]

/-- **A transfer that is sent, the fee coming out of the amount.** The wallet pays the amount and its
own fees; the message carries the amount less the whole forwarding fee. -/
theorem transfer_sent_from_value {size : Size} {rent used : Nat} {s : Send A} {bs : Size}
    (hc : Covers p b size rent used) (hm : s.payFees = false)
    (hv : (p.route s.dst).forward s.size ≤ s.value)
    (hb : s.value ≤ spendable p b size rent used) :
    ∃ r, run p self b (.external size) ⟨rent, .done used (some s), bs⟩ = some r ∧
      r.action = .sent ∧
      r.out = some ⟨self, s.dst, s.value - (p.route s.dst).forward s.size,
        (p.route s.dst).forward s.size - r.sendFee, s.bounce, false⟩ ∧
      r.balance = spendable p b size rent used - s.value ∧
      r.fees = p.msg.forward size + rent + p.gas.fee used +
        (p.route s.dst).first ((p.route s.dst).forward s.size) := by
  unfold Covers at hc
  unfold spendable at *
  have h1 : ¬ b < p.msg.forward size := by omega
  have h2 : min rent (b - p.msg.forward size) = rent := by omega
  have h3 : ¬ b - p.msg.forward size - rent < p.gas.fee used := by omega
  have h4 : ¬ b - p.msg.forward size - rent - p.gas.fee used < s.value := by omega
  have h5 : ¬ s.value < (p.route s.dst).forward s.size := by omega
  refine ⟨_, by simp only [run, fund, h1, h2, h3, send, hm, h4, h5, ite_false, Bool.not_false,
    Bool.true_and, Bool.false_or, decide_false, Bool.false_eq_true]; rfl, rfl, rfl, rfl, rfl⟩

/-- **A transfer the wallet cannot pay for.** No message is sent. The wallet pays for the import,
the rent, the gas and a fine for the cells of the message; this is a transaction and not a refusal.
What happens to the wallet's data is not said here. Without `ignoreErrors` the action phase fails,
with the same effect on money. -/
theorem transfer_unfunded {size : Size} {rent used : Nat} {s : Send A} {bs : Size}
    (hc : Covers p b size rent used) (hm : s.payFees = true)
    (hb : spendable p b size rent used < s.value + (p.route s.dst).forward s.size) :
    ∃ r, run p self b (.external size) ⟨rent, .done used (some s), bs⟩ = some r ∧
      r.action = (if s.ignoreErrors then .ignored else .noFunds) ∧ r.out = none ∧
      r.balance = spendable p b size rent used - r.sendFee ∧
      r.sendFee = (p.route s.dst).fine s.size (spendable p b size rent used) := by
  unfold Covers at hc
  unfold spendable at *
  have h1 : ¬ b < p.msg.forward size := by omega
  have h2 : min rent (b - p.msg.forward size) = rent := by omega
  have h3 : ¬ b - p.msg.forward size - rent < p.gas.fee used := by omega
  exact ⟨_, by simp only [run, fund, h1, h2, h3, send, hm, hb, ite_false, ite_true, Bool.not_true,
    Bool.false_and, Bool.false_or, decide_true]; rfl, rfl, rfl, rfl, rfl⟩

/-- **A refusal changes nothing**: a wallet that cannot pay for the import of the message, whose
contract does not accept it, or that has no contract yet, makes no transaction. -/
theorem refused_import {size : Size} {o : Observed A} (h : b < p.msg.forward size) :
    run p self b (.external size) o = none := by
  simp [run, fund, h]

theorem refused_contract {size : Size} {rent : Nat} {bs : Size} :
    run p self b (.external size) ⟨rent, .refused, bs⟩ = none := by
  unfold run; split <;> rfl

theorem refused_absent {size : Size} {rent : Nat} {bs : Size} :
    run p self b (.external size) ⟨rent, .skipped, bs⟩ = none := by
  unfold run; split <;> rfl

/-- **A transfer that arrives.** The receiver gains the value of the message less its own rent and
gas. -/
theorem transfer_received {m : Msg A} {rent used : Nat} {bs : Size} (hr : rent ≤ b)
    (hg : p.gas.fee used ≤ b - rent + m.value) :
    ∃ r, run p self b (.internal m) ⟨rent, .done used none, bs⟩ = some r ∧ r.out = none ∧
      r.balance + rent + p.gas.fee used = b + m.value ∧ r.fees = rent + p.gas.fee used := by
  unfold run fund
  cases hb : m.bounce
  · have h2 : min rent (b + m.value) = rent := by omega
    have h3 : ¬ b + m.value - rent < p.gas.fee used := by omega
    exact ⟨_, by simp only [hb, h2, h3, ite_false, Bool.false_eq_true]; rfl, rfl, by simp only; omega,
      by simp only [Outcome.fees]; omega⟩
  · have h2 : min rent b = rent := by omega
    have h3 : ¬ b - rent + m.value < p.gas.fee used := by omega
    exact ⟨_, by simp only [hb, h2, h3, ite_false, ite_true]; rfl, rfl, by simp only; omega,
      by simp only [Outcome.fees]; omega⟩

/-- The gas of a failed or skipped compute phase. -/
def failure (used : Option Nat) : Compute A := match used with | none => .skipped | some g => .failed g
def failureFee (p : Prices A) : Option Nat → Nat | none => 0 | some g => p.gas.fee g

/-- **A transfer that fails and bounces.** What is left of the value after the receiver's gas and
the forwarding fee goes back to the sender; the receiver is left with its balance less its rent.
The message sent back cannot bounce again. -/
theorem transfer_bounced {m : Msg A} {rent : Nat} {used : Option Nat} {bs : Size}
    (hm : m.bounce = true) (hr : rent ≤ b) (hv : failureFee p used + (p.route m.src).forward bs ≤ m.value) :
    ∃ r back, run p self b (.internal m) ⟨rent, failure used, bs⟩ = some r ∧ r.out = some back ∧
      r.balance + rent = b ∧ back.dst = m.src ∧ back.bounce = false ∧ back.bounced = true ∧
      back.value + failureFee p used + (p.route m.src).forward bs = m.value := by
  have h2 : min rent b = rent := by omega
  cases used with
  | none =>
    simp only [failureFee] at hv
    have h4 : ¬ m.value < 0 + (p.route m.src).forward bs := by omega
    refine ⟨_, _, by simp only [run, fund, failure, hm, h2, sendBack, h4, Nat.not_lt_zero, ite_false, ite_true]; rfl, rfl, ?_, rfl, rfl, rfl, ?_⟩
      <;> simp only [failureFee] <;> omega
  | some g =>
    simp only [failureFee] at hv
    have h3 : ¬ b - rent + m.value < p.gas.fee g := by omega
    have h4 : ¬ m.value < p.gas.fee g + (p.route m.src).forward bs := by omega
    refine ⟨_, _, by simp only [run, fund, failure, hm, h2, h3, sendBack, h4, ite_false, ite_true]; rfl, rfl, ?_, rfl, rfl, rfl, ?_⟩
      <;> simp only [failureFee] <;> omega

/-- **A transfer that fails and may not bounce.** Nothing is sent back; the receiver keeps the
value less its rent and gas. -/
theorem transfer_kept {m : Msg A} {rent : Nat} {used : Option Nat} {bs : Size}
    (hm : m.bounce = false) (hr : rent ≤ b) (hg : failureFee p used ≤ b - rent + m.value) :
    ∃ r, run p self b (.internal m) ⟨rent, failure used, bs⟩ = some r ∧ r.out = none ∧
      r.balance + rent + failureFee p used = b + m.value := by
  have h2 : min rent (b + m.value) = rent := by omega
  cases used with
  | none =>
    exact ⟨_, by simp only [run, fund, failure, hm, h2, Nat.not_lt_zero, ite_false, Bool.false_eq_true]; rfl, rfl,
      by simp only [failureFee]; omega⟩
  | some g =>
    simp only [failureFee] at hg
    have h3 : ¬ b + m.value - rent < p.gas.fee g := by omega
    exact ⟨_, by simp only [run, fund, failure, hm, h2, h3, ite_false, Bool.false_eq_true]; rfl, rfl,
      by simp only [failureFee]; omega⟩

end Transfer
