/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The other currencies of a message. The node keeps them in a dictionary from a currency to an amount,
and adds and subtracts them currency by currency, so what follows is about any one of them. No fee is
ever taken in one: what came is kept, sent on, or goes back whole.
-/
import Transfer.Succeed

namespace Transfer

variable {A : Type}

/-- Where the amount of one other currency is after a transaction. -/
structure Carried where
  kept : Nat
  /-- In the message that goes back to the sender. -/
  back : Nat
  /-- In the messages of the actions. -/
  sent : Nat
  deriving Repr, DecidableEq

/-- The account had `had` and the message, which fails, brought `came`. It goes back with a bounce that
is sent and stays with the account otherwise, also when the bounce lacks funds. -/
def carried (b : Bounce) (had came : Nat) : Carried :=
  match b with
  | .sent => ⟨had, came, 0⟩
  | _ => ⟨had + came, 0, 0⟩

/-- The message succeeds, and its actions send `sent` away. They cannot send more than there is. -/
def carriedOn (had came sent : Nat) : Option Carried :=
  if had + came < sent then none else some ⟨had + came - sent, 0, sent⟩

/-- **A failed message conserves every other currency**, and nothing is taken for fees. -/
theorem carried_conserves (b : Bounce) (had came : Nat) :
    had + came = (carried b had came).kept + (carried b had came).back + (carried b had came).sent := by
  cases b <;> simp [carried]

/-- **So does one that succeeds.** -/
theorem carriedOn_conserves {had came sent : Nat} {c : Carried} (h : carriedOn had came sent = some c) :
    had + came = c.kept + c.back + c.sent := by
  unfold carriedOn at h
  split at h <;> cases h
  simp only; omega

/-- What goes back has a message to go in: there is one exactly when the bounce is sent. -/
theorem back_has_a_message {p : Prices A} {self : A} {balance rent : Nat} {m : Msg A} {gas fine : Nat}
    {returned : Bool} {size : Size} {r : Received A}
    (h : received p self balance rent m gas fine returned size = some r) (had came : Nat) :
    (carried r.bounce had came).back = if r.out.isSome then came else 0 := by
  unfold received at h
  split at h
  · cases h
  · simp only at h
    split at h
    · cases h
    · split at h
      · cases h
        simp only [sendBack]
        split <;> simp [carried]
      · cases h; simp [carried]

/-- An account that is deleted for its debt held none, of whichever currency: none is destroyed. `any` is what
the node asks, whether there is some of any of them. -/
theorem deleted_held_none {K : Type} {l : DebtLimits} {active any : Bool} {owed : Nat} {has : K → Nat}
    (asks : ∀ k, 0 < has k → any = true) (h : fate l active any owed = .deleted) (k : K) : has k = 0 := by
  cases Nat.eq_zero_or_pos (has k) with
  | inl none => exact none
  | inr some =>
    rw [asks k some] at h
    exact absurd h (extras_are_kept l active owed)

namespace Printed

/-- The rules put together, in the order in which the proofs over the source call them. -/
def carrying (goesBack : Bool) (had came : Nat) : Carried :=
  let all := sum.apply [had, came]
  if goesBack then ⟨left.apply [all, came], came, 0⟩ else ⟨all, 0, 0⟩

/-- The printed rules are `carried`, for every input. -/
theorem carried_is_printed (b : Bounce) (had came : Nat) :
    carrying (b matches .sent) had came = carried b had came := by
  have plus (x y : Nat) : sum.apply [x, y] = x + y := rfl
  have minus (x y : Nat) : left.apply [x, y] = x - y := rfl
  cases b <;> simp [carrying, carried, plus, minus]

end Printed

end Transfer
