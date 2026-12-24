/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

What a transaction leaves of the account.

The phases say what became of the account; `kept` says what is written of it. `nothing_is_lost`: an
account that is gone held nothing. `way_back`: of a frozen account the hash of its state stays known,
also where it is not written because it is the address, so that the state can be put back.
-/
import Transfer.Returned

namespace Transfer

/-- What an account is, in the state of a chain. -/
inductive Standing where
  /-- There is no account. -/
  | none
  /-- It has a balance and no state. -/
  | uninit
  /-- It has the hash of the state it had. -/
  | frozen
  | active
  deriving DecidableEq, Repr

/-- What is written. `s`: what the phases left, where an account that was deleted is none.
`empty`: it holds no value of any currency. `own`: the hash it is frozen to is its address. -/
def kept (s : Standing) (empty own : Bool) : Standing :=
  match s with
  | .none | .uninit => if empty then .none else .uninit
  | .frozen => if own then .uninit else .frozen
  | .active => .active

/-- What the transaction tells of it. Before version 13 an account frozen to its address was told as
frozen, though it is written without a state. -/
def told (version : Nat) (s : Standing) (empty own : Bool) : Standing :=
  if version < 13 ∧ s = .frozen then .frozen else kept s empty own

/-- The hash that a state must have to be put in the place of what is written. -/
def awaited (written : Standing) (address hash : Nat) : Option Nat :=
  match written with
  | .none | .active => Option.none
  | .uninit => some address
  | .frozen => some hash

/-- **Nothing is lost**: where no account is left there was nothing in it. -/
theorem nothing_is_lost {s : Standing} {empty own : Bool} (h : kept s empty own = .none) :
    empty = true := by
  cases s <;> cases empty <;> cases own <;> simp_all [kept]

/-- **The way back**: what is written of a frozen account waits for the state it was frozen with. -/
theorem way_back (empty : Bool) (address hash : Nat) :
    awaited (kept .frozen empty (decide (hash = address))) address hash = some hash := by
  by_cases h : hash = address <;> simp [kept, awaited, h]

/-- An account that has a contract keeps it, whatever it holds. -/
theorem active_is_kept (empty own : Bool) : kept .active empty own = .active := rfl

/-- From version 13 a transaction tells what is written. -/
theorem told_is_kept {version : Nat} (h : 13 ≤ version) (s : Standing) (empty own : Bool) :
    told version s empty own = kept s empty own := by
  have : ¬(version < 13 ∧ s = .frozen) := by omega
  simp [told, this]

/-- To write what was written changes nothing, unless an account that has no state holds nothing. -/
theorem kept_again (s : Standing) (own : Bool) :
    kept (kept s false own) false own = kept s false own := by
  cases s <;> cases own <;> rfl

/-! ### The rules -/

namespace Printed

open Term

/-- The numbers by which the rules know them. -/
def standing : Standing → Nat
  | .none => 0
  | .uninit => 1
  | .frozen => 2
  | .active => 3

def keptTerm (s empty own : Term) : Term :=
  .ifLt s (.lit 2) (.ifEq empty (.lit 0) (.lit 1) (.lit 0))
    (.ifEq s (.lit 2) (.ifEq own (.lit 0) (.lit 2) (.lit 1)) (.lit 3))

def keptRule : Rule :=
  ⟨"kept", "What is written of an account. 0: nothing, 1: no state, 2: the hash of its state, 3: its state.",
    ["ended", "empty", "own"], keptTerm (.arg 0) (.arg 1) (.arg 2)⟩

def toldRule : Rule :=
  ⟨"told", "What the transaction tells of it, by the same numbers.", ["version", "ended", "empty", "own"],
    .ifLt (.arg 0) (.lit 13)
      (.ifEq (.arg 1) (.lit 2) (.lit 2) (keptTerm (.arg 1) (.arg 2) (.arg 3)))
      (keptTerm (.arg 1) (.arg 2) (.arg 3))⟩

def keptRules : List Rule := [keptRule, toldRule]

theorem kept_is_printed (s : Standing) (empty own : Bool) :
    standing (kept s empty own) = keptRule.apply [standing s, empty.toNat, own.toNat] := by
  cases s <;> cases empty <;> cases own <;> rfl

theorem told_is_printed (version : Nat) (s : Standing) (empty own : Bool) :
    standing (told version s empty own) =
      toldRule.apply [version, standing s, empty.toNat, own.toNat] := by
  have tells : toldRule.apply [version, standing s, empty.toNat, own.toNat] =
      if version < 13 then
        if standing s = 2 then 2 else keptRule.apply [standing s, empty.toNat, own.toNat]
      else keptRule.apply [standing s, empty.toNat, own.toNat] := rfl
  rw [tells, ← kept_is_printed]
  by_cases h : version < 13 <;> cases s <;> simp [told, standing, h]

end Printed

end Transfer
