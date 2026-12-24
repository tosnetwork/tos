/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

What becomes of an account that cannot pay its rent. An active one is frozen above a first limit; one
without a running contract is deleted above a second, unless it holds extra currencies, which would
be lost with it. Nothing else changes the state here, and no TOMI is destroyed at this point: such
an account has paid all the TOMI that it had (`changed_has_nothing`). A frozen account may still hold
extra currencies. What is credited later is not in here.
-/
import Transfer.Printed

namespace Transfer

inductive Fate where
  | kept
  | frozen
  | deleted
  deriving Repr, DecidableEq

structure DebtLimits where
  freeze : Nat
  delete : Nat
  deriving Repr

/-- `active`: the account has a contract that can run. `extras`: it holds extra currencies. `owed`: the
rent that it could not pay. -/
def fate (l : DebtLimits) (active extras : Bool) (owed : Nat) : Fate :=
  if active then if l.freeze < owed then .frozen else .kept
  else if !extras && decide (l.delete < owed) then .deleted else .kept

/-- Who pays the rent keeps the account, whatever the limits are. -/
theorem payer_is_kept (l : DebtLimits) (active extras : Bool) {rent has : Nat} (h : rent ≤ has) :
    fate l active extras (rent - min rent has) = .kept := by
  have : rent - min rent has = 0 := by omega
  cases active <;> cases extras <;> simp [fate, this]

/-- **An account that is frozen or deleted has no TOMI left.** All of its TOMI went into the rent, so a
deletion destroys none. This says nothing of extra currencies, which a frozen account keeps and
which keep an account from being deleted (`extras_are_kept`). -/
theorem changed_has_nothing {l : DebtLimits} {active extras : Bool} {rent has : Nat}
    (h : fate l active extras (rent - min rent has) ≠ .kept) :
    min rent has = has ∧ has - min rent has = 0 := by
  by_cases paid : rent ≤ has
  · exact absurd (payer_is_kept l active extras paid) h
  · omega

/-- An account with extra currencies is never deleted for its debt. -/
theorem extras_are_kept (l : DebtLimits) (active : Bool) (owed : Nat) :
    fate l active true owed ≠ .deleted := by
  cases active <;> simp only [fate, Bool.not_true, Bool.false_and, ite_true, ite_false,
    Bool.false_eq_true, ne_eq, reduceCtorEq, not_false_eq_true]
  split <;> simp

/-- A contract is not deleted at once: it is frozen first, and a frozen account can be brought back. -/
theorem active_is_not_deleted (l : DebtLimits) (extras : Bool) (owed : Nat) :
    fate l true extras owed ≠ .deleted := by
  simp only [fate, ite_true]; split <;> simp

/-- More debt never helps. -/
theorem fate_is_monotone (l : DebtLimits) (active extras : Bool) {owed more : Nat} (h : owed ≤ more)
    (hk : fate l active extras more = .kept) : fate l active extras owed = .kept := by
  cases active <;> cases extras <;> simp [fate] at hk ⊢ <;> omega

namespace Printed

open Term

def freezes : Rule :=
  ⟨"freezes", "1: a contract that owes this is frozen, 0: it is not.", ["owed", "limit"],
    .ifLt (.arg 1) (.arg 0) (.lit 1) (.lit 0)⟩

def deletes : Rule :=
  ⟨"deletes", "1: an account without a contract that runs is deleted, 0: it is not.",
    ["extras", "owed", "limit"],
    .ifEq (.arg 0) (.lit 0) (.ifLt (.arg 2) (.arg 1) (.lit 1) (.lit 0)) (.lit 0)⟩

/-- The rules put together, as the proofs over the source call them. -/
def fate (l : DebtLimits) (active extras : Bool) (owed : Nat) : Fate :=
  if active then if freezes.apply [owed, l.freeze] = 1 then .frozen else .kept
  else if deletes.apply [extras.toNat, owed, l.delete] = 1 then .deleted else .kept

/-- The printed rules are `fate`, for every input. -/
theorem fate_is_printed (l : DebtLimits) (active extras : Bool) (owed : Nat) :
    fate l active extras owed = Transfer.fate l active extras owed := by
  have over (a b : Nat) : ((if a < b then 1 else 0) = 1) = (a < b) := by
    by_cases h : a < b <;> simp [h]
  cases active <;> cases extras <;>
    simp [Rule.apply, fate, freezes, deletes, eval, Transfer.fate, over]

end Printed

end Transfer
