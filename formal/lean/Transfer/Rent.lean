/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later
-/
import Transfer.Receive

/-!
# Rent while prices change

An account pays for every second at the price in force in that second. `accrued` says that and
nothing else. The nodes do not count seconds: they add up, for each price, the time it was in force.
`charged_is_accrued` proves that this is the same, for any number of prices and any times.
-/

namespace Transfer

/-- A price and the time from which it holds, until the next one does. -/
structure Period where
  since : Nat
  price : RentPrices

def RentPrices.rate (p : RentPrices) (s : Size) : Nat := p.bit * s.bits + p.cell * s.cells

/-- Prices start one after the other; a configuration with others is refused. -/
def Ordered : List Period → Prop
  | [] => True
  | [_] => True
  | p :: q :: rest => p.since < q.since ∧ Ordered (q :: rest)

/-- What second `t` costs: a price is in force from its start to the start of the next, and before
the first price nothing is due. -/
def rateAt : List Period → Size → Nat → Nat
  | [], _, _ => 0
  | [p], s, t => if p.since ≤ t then p.price.rate s else 0
  | p :: q :: rest, s, t =>
    if q.since ≤ t then rateAt (q :: rest) s t else if p.since ≤ t then p.price.rate s else 0

/-- The sum of `f` over `n` seconds from `start`. -/
def over (f : Nat → Nat) (start : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => over f start n + f (start + n)

/-- What is due for the time from `paid` to `now`, in parts of 65536, rounded once. -/
def accrued (ps : List Period) (s : Size) (paid now : Nat) : Nat :=
  shiftUp (over (rateAt ps s) paid (now - paid))

/-- The seconds that `[start, stop)` and `[since, till)` share. -/
def shared (start stop since till : Nat) : Nat := min stop till - max start since

/-- For each price, the time it was in force. -/
def charged (s : Size) (paid now : Nat) : List Period → Nat
  | [] => 0
  | [p] => p.price.rate s * shared paid now p.since now
  | p :: q :: rest =>
    p.price.rate s * shared paid now p.since q.since + charged s paid now (q :: rest)

theorem over_congr {f g : Nat → Nat} {start : Nat} :
    ∀ n, (∀ t, start ≤ t → t < start + n → f t = g t) → over f start n = over g start n
  | 0, _ => rfl
  | n + 1, h => by
    simp only [over]
    rw [over_congr n fun t lo hi => h t lo (by omega), h (start + n) (by omega) (by omega)]

theorem over_add (f g : Nat → Nat) (start : Nat) :
    ∀ n, over (fun t => f t + g t) start n = over f start n + over g start n
  | 0 => rfl
  | n + 1 => by simp only [over, over_add f g start n]; omega

/-- A constant that holds for a while counts as often as there are seconds in it. -/
theorem over_window (r start since till : Nat) :
    ∀ n, over (fun t => if since ≤ t ∧ t < till then r else 0) start n =
      r * shared start (start + n) since till
  | 0 => by
    have : shared start (start + 0) since till = 0 := by unfold shared; omega
    rw [this]; rfl
  | n + 1 => by
    simp only [over, over_window r start since till n]
    by_cases h : since ≤ start + n ∧ start + n < till
    · have : shared start (start + (n + 1)) since till =
          shared start (start + n) since till + 1 := by unfold shared; omega
      rw [this, ite_eq_left h, Nat.mul_add, Nat.mul_one]
    · have : shared start (start + (n + 1)) since till =
          shared start (start + n) since till := by unfold shared; omega
      rw [this, ite_eq_right h, Nat.add_zero]

theorem rateAt_before {s : Size} {t : Nat} :
    ∀ {p : Period} {rest : List Period}, Ordered (p :: rest) → t < p.since →
      rateAt (p :: rest) s t = 0
  | p, [], _, h => by simp only [rateAt]; rw [ite_eq_right (by omega)]
  | p, q :: rest, o, h => by
    have : p.since < q.since := o.1
    simp only [rateAt]; rw [ite_eq_right (by omega), ite_eq_right (by omega)]

/-- Adding up the time each price was in force is charging every second at its price. -/
theorem charged_is_over (s : Size) (paid n : Nat) :
    ∀ ps, Ordered ps → charged s paid (paid + n) ps = over (rateAt ps s) paid n
  | [], _ => by
    have none : ∀ n, over (rateAt [] s) paid n = 0 := by
      intro n
      induction n with
      | zero => rfl
      | succ n ih => simp only [over, ih]; rfl
    exact (none n).symm
  | [p], _ => by
    simp only [charged]
    rw [← over_window]
    exact over_congr n fun t _ hi => by simp only [rateAt, hi, and_true]
  | p :: q :: rest, o => by
    simp only [charged]
    rw [charged_is_over s paid n (q :: rest) o.2, ← over_window, ← over_add]
    refine over_congr n fun t _ _ => ?_
    by_cases h : q.since ≤ t
    · simp only [rateAt, h, ite_true]
      rw [ite_eq_right (by omega), Nat.zero_add]
    · rw [rateAt_before o.2 (by omega)]
      simp only [rateAt, h, ite_false, Nat.add_zero]
      by_cases i : p.since ≤ t
      · rw [ite_eq_left ⟨i, by omega⟩, ite_eq_left i]
      · rw [ite_eq_right (by omega), ite_eq_right i]

theorem charged_is_accrued {ps : List Period} (o : Ordered ps) (s : Size) {paid now : Nat}
    (h : paid ≤ now) : shiftUp (charged s paid now ps) = accrued ps s paid now := by
  have := charged_is_over s paid (now - paid) ps o
  rw [show paid + (now - paid) = now by omega] at this
  rw [this, accrued]

/-- With one price, in force since before the last payment, it is the rent of the transfer rules. -/
theorem accrued_is_due (p : Period) (s : Size) {paid now : Nat} (h : p.since ≤ paid)
    (later : paid ≤ now) : accrued [p] s paid now = p.price.due s (now - paid) 0 := by
  rw [← charged_is_accrued (ps := [p]) trivial s later]
  have : shared paid now p.since now = now - paid := by unfold shared; omega
  simp only [charged, this, RentPrices.due, RentPrices.rate, Nat.add_zero]

/-- Paying in between costs nothing but the rounding: it never makes the rent less, and at most one
unit more. -/
theorem accrued_split (ps : List Period) (s : Size) {paid mid now : Nat} (a : paid ≤ mid)
    (b : mid ≤ now) :
    accrued ps s paid now ≤ accrued ps s paid mid + accrued ps s mid now ∧
      accrued ps s paid mid + accrued ps s mid now ≤ accrued ps s paid now + 1 := by
  have join (f : Nat → Nat) (start m : Nat) :
      ∀ n, over f start (m + n) = over f start m + over f (start + m) n := by
    intro n
    induction n with
    | zero => rfl
    | succ n ih =>
      rw [← Nat.add_assoc]; simp only [over, ih]
      rw [Nat.add_assoc start m n]; omega
  have := join (rateAt ps s) paid (mid - paid) (now - mid)
  rw [show mid - paid + (now - mid) = now - paid by omega,
    show paid + (mid - paid) = mid by omega] at this
  unfold accrued shiftUp
  omega

namespace Printed

open Term

def later : Rule :=
  ⟨"later", "The later of two times.", ["a", "b"], .ifLt (.arg 0) (.arg 1) (.arg 1) (.arg 0)⟩

def earlier : Rule :=
  ⟨"earlier", "The earlier of two times.", ["a", "b"], .ifLt (.arg 0) (.arg 1) (.arg 0) (.arg 1)⟩

def between : Rule :=
  ⟨"between", "The seconds from start to stop, if there are any.", ["start", "stop"],
    .ifLt (.arg 0) (.arg 1) (.sub (.arg 1) (.arg 0)) (.lit 0)⟩

def rentFor : Rule :=
  ⟨"rent_for", "What a price comes to in some seconds, in parts of 65536.",
    ["bit", "cell", "cells", "bits", "seconds"],
    .mul (.add (.mul (.arg 0) (.arg 3)) (.mul (.arg 1) (.arg 2))) (.arg 4)⟩

def roundUp : Rule :=
  ⟨"round_up", "The rent for all prices, rounded once.", ["total"],
    .div (.add (.arg 0) (.lit 65535)) (.lit 65536)⟩

def rentRules : List Rule := [later, earlier, between, rentFor, roundUp]

/-- The seconds from `start` to `stop` in which a price held, from `since` till the next one. -/
def inForce (start stop since till : Nat) : Nat :=
  between.apply [later.apply [start, since], earlier.apply [stop, till]]

theorem inForce_eq (start stop since till : Nat) :
    inForce start stop since till = shared start stop since till := by
  simp only [inForce, Rule.apply, between, later, earlier, eval, List.getD_cons_zero,
    List.getD_cons_succ, shared]
  repeat' split
  all_goals omega

/-- The rules put together, as the proofs over the nodes call them. -/
def rent (s : Size) (paid now : Nat) : List Period → Nat
  | [] => 0
  | [p] => rentFor.apply [p.price.bit, p.price.cell, s.cells, s.bits,
      inForce paid now p.since now]
  | p :: q :: rest => rentFor.apply [p.price.bit, p.price.cell, s.cells, s.bits,
      inForce paid now p.since q.since] + rent s paid now (q :: rest)

theorem rent_is_charged (s : Size) (paid now : Nat) :
    ∀ ps, rent s paid now ps = charged s paid now ps
  | [] => rfl
  | [p] => by simp only [rent, charged, inForce_eq]; rfl
  | p :: q :: rest => by
    simp only [rent, charged, inForce_eq, rent_is_charged s paid now (q :: rest)]; rfl

/-- The printed rules charge every second at the price in force, and round once. -/
theorem rent_is_printed {ps : List Period} (o : Ordered ps) (s : Size) {paid now : Nat}
    (h : paid ≤ now) : roundUp.apply [rent s paid now ps] = accrued ps s paid now := by
  rw [rent_is_charged, ← charged_is_accrued o s h]; rfl

end Printed

end Transfer
