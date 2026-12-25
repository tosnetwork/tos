/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The steps of `attempt` and `finish` as terms of a small language that is printed in C++ and in Rust. The checkers
of both nodes' sources compare each function with the printed one, so nobody copies a rule by hand.

`eval` is the meaning of a term on natural numbers. The theorems below say that each rule means the
definition it is named after, and `settle_is_printed`, `attempt_is_printed` and `finish_is_printed`
that the rules together are those definitions. The
printer is not proved: it writes one operator for each constructor, on 128-bit numbers, and the
checkers show that no operator overflows or divides by zero on any input they compare.
-/
import Transfer.Attempt

namespace Transfer.Printed

inductive Term where
  | arg (index : Nat)
  | lit (value : Nat)
  | add (a b : Term)
  | sub (a b : Term)
  | mul (a b : Term)
  | div (a b : Term)
  /-- `a` when `x < y`, else `b`. -/
  | ifLt (x y a b : Term)
  /-- `a` when `x = y`, else `b`. -/
  | ifEq (x y a b : Term)

structure Rule where
  name : String
  /-- What it computes, for the printed comment. -/
  what : String
  params : List String
  body : Term

def Term.eval (args : List Nat) : Term → Nat
  | .arg i => args.getD i 0
  | .lit n => n
  | .add a b => a.eval args + b.eval args
  | .sub a b => a.eval args - b.eval args
  | .mul a b => a.eval args * b.eval args
  | .div a b => a.eval args / b.eval args
  | .ifLt x y a b => if x.eval args < y.eval args then a.eval args else b.eval args
  | .ifEq x y a b => if x.eval args = y.eval args then a.eval args else b.eval args

def Rule.apply (r : Rule) (args : List Nat) : Nat := r.body.eval args

/-! ### The rules -/

open Term

def look : Rule :=
  ⟨"look", "What each cell of a message that is not sent costs.", ["cell"],
    .div (.div (.arg 0) (.lit 65536)) (.lit 4)⟩

def funds : Rule :=
  ⟨"funds", "What may be spent on reading.", ["pay_fees", "balance", "value"],
    .ifEq (.arg 0) (.lit 0) (.ifLt (.arg 1) (.arg 2) (.arg 1) (.arg 2)) (.arg 1)⟩

def share : Rule :=
  ⟨"share", "The cells that the funds pay for, when a cell costs anything.", ["funds", "look"],
    .div (.arg 0) (.arg 1)⟩

/-- The share is a parameter, so that a checker which cannot divide can leave it open. -/
def allowed : Rule :=
  ⟨"allowed", "The cells that the funds allow to be read.", ["look", "limit", "funds", "share"],
    .ifEq (.arg 0) (.lit 0) (.arg 1)
      (.ifLt (.arg 2) (.mul (.arg 1) (.arg 0)) (.arg 3) (.arg 1))⟩

def fine : Rule :=
  ⟨"fine", "What the cells that were read cost.", ["look", "allowed", "cells"],
    .mul (.arg 0) (.ifLt (.arg 2) (.arg 1) (.arg 2) (.arg 1))⟩

def forward : Rule :=
  ⟨"forward", "The forwarding fee.", ["lump", "bit", "cell", "cells", "bits"],
    .add (.arg 0) (.div (.add (.add (.mul (.arg 1) (.arg 4)) (.mul (.arg 2) (.arg 3)))
      (.lit 65535)) (.lit 65536))⟩

def first : Rule :=
  ⟨"first", "The part of the fee that the sending transaction collects.", ["first_frac", "fee"],
    .div (.mul (.arg 1) (.arg 0)) (.lit 65536)⟩

def debit : Rule :=
  ⟨"debit", "What leaves the account.", ["pay_fees", "value", "fee"],
    .ifEq (.arg 0) (.lit 0) (.arg 1) (.add (.arg 1) (.arg 2))⟩

def verdict : Rule :=
  ⟨"verdict", "0: sent, 1: refused unread, 2: refused unpaid.",
    ["allowed", "cells", "balance", "debit", "fee"],
    .ifLt (.arg 0) (.arg 1) (.lit 1)
      (.ifLt (.arg 3) (.arg 4) (.lit 2) (.ifLt (.arg 2) (.arg 3) (.lit 2) (.lit 0)))⟩

def left : Rule :=
  ⟨"left", "What remains of the whole; no more than the whole is taken.", ["whole", "taken"],
    .sub (.arg 0) (.arg 1)⟩

def sum : Rule :=
  ⟨"sum", "What two amounts come to.", ["a", "b"], .add (.arg 0) (.arg 1)⟩

def tooBig : Rule :=
  ⟨"too_big", "1: one message is above what the funds or a limit allow, 0: it is not.",
    ["allowed", "cells", "bit_limit", "bits", "depth_limit", "depth"],
    .ifLt (.arg 0) (.arg 1) (.lit 1)
      (.ifLt (.arg 2) (.arg 3) (.lit 1) (.ifLt (.arg 4) (.arg 5) (.lit 1) (.lit 0)))⟩

def tooMuch : Rule :=
  ⟨"too_much", "1: with this one, all messages are above a limit, 0: they are not.",
    ["cell_limit", "used_cells", "cells", "bit_limit", "used_bits", "bits"],
    .ifLt (.arg 0) (.add (.arg 1) (.arg 2)) (.lit 1)
      (.ifLt (.arg 3) (.add (.arg 4) (.arg 5)) (.lit 1) (.lit 0))⟩

def answer : Rule :=
  ⟨"answer", "0: sent, 1: refused and skipped, otherwise the result of the refusal.",
    ["code", "ignore_errors"],
    .ifEq (.arg 0) (.lit 0) (.lit 0) (.ifEq (.arg 1) (.lit 0) (.arg 0) (.lit 1))⟩

def rules : List Rule :=
  [look, funds, share, allowed, fine, forward, first, debit, verdict, left, sum, tooBig, tooMuch,
    answer]

/-! ### They mean what they are named after -/

theorem look_eq (p : MsgPrices) : look.apply [p.cell] = p.look := rfl

theorem funds_eq (pay : Bool) (balance value : Nat) :
    funds.apply [pay.toNat, balance, value] = lookFunds pay balance value := by
  cases pay <;> simp [Rule.apply, funds, eval, lookFunds]
  split <;> omega

theorem allowed_eq (each limit funds : Nat) :
    allowed.apply [each, limit, funds, share.apply [funds, each]] = allowance each limit funds := by
  simp only [Rule.apply, allowed, share, eval, allowance, List.getD_cons_zero, List.getD_cons_succ]
  split
  · rfl
  · split <;> split <;> first | rfl | omega

theorem fine_eq (look allowed cells : Nat) :
    fine.apply [look, allowed, cells] = look * min allowed cells := by
  simp only [Rule.apply, fine, eval, List.getD_cons_zero, List.getD_cons_succ]
  congr 1
  split <;> omega

theorem forward_eq (p : MsgPrices) (cells bits : Nat) :
    forward.apply [p.lump, p.bit, p.cell, cells, bits] = p.forward ⟨cells, bits⟩ := rfl

theorem first_eq (p : MsgPrices) (fee : Nat) :
    first.apply [p.firstFrac, fee] = p.first fee := rfl

/-- The first part is within the fee, so the rest of it is what `left` says. -/
theorem first_within_fee (firstFrac fee : Nat) (h : firstFrac ≤ 65536) :
    first.apply [firstFrac, fee] ≤ fee := by
  show fee * firstFrac / 65536 ≤ fee
  exact Nat.div_le_of_le_mul (by rw [Nat.mul_comm 65536]; exact Nat.mul_le_mul_left fee h)

/-- The rules put together, in the order in which a checker calls them. -/
def together (p : MsgPrices) (limit balance value : Nat) (payFees : Bool) (cells bits : Nat) :
    Trial :=
  let pay := payFees.toNat
  let each := look.apply [p.cell]
  let spend := funds.apply [pay, balance, value]
  let read := allowed.apply [each, limit, spend, share.apply [spend, each]]
  let cost := fine.apply [each, read, cells]
  let fee := forward.apply [p.lump, p.bit, p.cell, cells, bits]
  let mine := first.apply [p.firstFrac, fee]
  let whole := debit.apply [pay, value, fee]
  match verdict.apply [read, cells, balance, whole, fee] with
  | 0 => .sent whole (left.apply [whole, fee]) mine (left.apply [fee, mine]) cost
  | 1 => .refused .unread cost
  | _ => .refused .unpaid cost

/-- The printed rules are `settle`, for every input. -/
theorem settle_is_printed (p : MsgPrices) (limit balance value : Nat) (payFees : Bool)
    (cells bits : Nat) :
    together p limit balance value payFees cells bits =
      settle p limit balance value payFees cells bits := by
  unfold together settle
  simp only [look_eq, funds_eq, allowed_eq, fine_eq, forward_eq, first_eq]
  generalize allowance p.look limit (lookFunds payFees balance value) = read
  generalize p.forward ⟨cells, bits⟩ = fee
  by_cases stopped : read < cells
  · simp [Rule.apply, verdict, eval, stopped]
  · cases payFees
    · by_cases h : value < fee
      · simp [Rule.apply, verdict, debit, eval, stopped, h]
      · by_cases h' : balance < value <;>
          simp [Rule.apply, verdict, debit, left, eval, stopped, h, h']
    · have covers : ¬ value + fee < fee := by omega
      by_cases h' : balance < value + fee <;>
        simp [Rule.apply, verdict, debit, left, eval, stopped, covers, h']

/-- An attempt put together from the printed rules. The root adds one cell and its own bits. -/
def attempted (p : MsgPrices) (l : Limits) (book : Book) (value : Nat) (payFees : Bool)
    (x : Layout) : Option End :=
  let each := look.apply [p.cell]
  let spend := funds.apply [payFees.toNat, book.balance, value]
  let read := allowed.apply [each, l.cells, spend, share.apply [spend, each]]
  let cost := fine.apply [each, read, x.cells]
  if tooBig.apply [read, x.cells, l.bits, x.bits, l.depth, x.depth] = 1 then
    some (.refused .tooBig cost)
  else match together p l.cells book.balance value payFees x.cells x.bits with
    | .refused _ cost => some (.refused .unpaid cost)
    | .sent debit net mine rest reserve => match x.root with
      | none => none
      | some root =>
        let cells := sum.apply [x.cells, 1]
        let bits := sum.apply [x.bits, root]
        if tooMuch.apply [l.allCells, book.cells, cells, l.allBits, book.bits, bits] = 1 then
          some (.refused .tooMuch cost)
        else some (.sent debit net mine rest reserve cells bits)

theorem attempt_is_printed (p : MsgPrices) (l : Limits) (book : Book) (value : Nat)
    (payFees : Bool) (x : Layout) :
    attempted p l book value payFees x = attempt p l book value payFees x := by
  have big (a b c d e f : Nat) : (tooBig.apply [a, b, c, d, e, f] = 1) = (a < b ∨ c < d ∨ e < f) := by
    simp only [Rule.apply, tooBig, eval, List.getD_cons_zero, List.getD_cons_succ]
    by_cases h : a < b <;> by_cases h' : c < d <;> by_cases h'' : e < f <;> simp [h, h', h'']
  have much (a b c d e f : Nat) :
      (tooMuch.apply [a, b, c, d, e, f] = 1) = (a < b + c ∨ d < e + f) := by
    simp only [Rule.apply, tooMuch, eval, List.getD_cons_zero, List.getD_cons_succ]
    by_cases h : a < b + c <;> by_cases h' : d < e + f <;> simp [h, h']
  unfold attempted attempt
  simp only [look_eq, funds_eq, allowed_eq, fine_eq, settle_is_printed, big, much]
  rfl

def Result.number : Result → Nat
  | .sent => 0
  | .skipped => 1
  | .failed code => code

/-- Finishing put together from the printed rules. -/
def finished (book : Book) (ignoreErrors : Bool) : End → Book × Nat
  | .sent debit _ mine rest reserve cells bits =>
    ({ book with
        balance := left.apply [book.balance, debit]
        collected := sum.apply [book.collected, mine]
        forwarding := sum.apply [book.forwarding, sum.apply [mine, rest]]
        reserve := sum.apply [book.reserve, reserve]
        cells := sum.apply [book.cells, cells]
        bits := sum.apply [book.bits, bits] }, answer.apply [0, ignoreErrors.toNat])
  | .refused why cost =>
    ({ book with
        balance := left.apply [book.balance, cost]
        fines := sum.apply [book.fines, cost]
        skipped := sum.apply [book.skipped, ignoreErrors.toNat] },
      answer.apply [why.code, ignoreErrors.toNat])

theorem finish_is_printed (book : Book) (ignoreErrors : Bool) (e : End) :
    finished book ignoreErrors e =
      ((book.finish ignoreErrors e).1, Result.number (book.finish ignoreErrors e).2) := by
  cases e with
  | sent => rfl
  | refused why cost => cases ignoreErrors <;> cases why <;> rfl

/-! ### Printing -/

/-- The operators that differ between the two languages. -/
structure Syntax where
  lit : Nat → String
  choose : String → String → String → String

def cpp : Syntax :=
  ⟨fun n => s!"u128\{{n}}", fun c a b => s!"({c} ? {a} : {b})"⟩

def rust : Syntax :=
  ⟨fun n => s!"{n}", fun c a b => s!"(if {c} \{ {a} } else \{ {b} })"⟩

def Term.show (s : Syntax) (params : List String) : Term → String
  | .arg i => params.getD i "missing_parameter"
  | .lit n => s.lit n
  | .add a b => s!"({a.show s params} + {b.show s params})"
  | .sub a b => s!"({a.show s params} - {b.show s params})"
  | .mul a b => s!"({a.show s params} * {b.show s params})"
  | .div a b => s!"({a.show s params} / {b.show s params})"
  | .ifLt x y a b =>
    s.choose s!"{x.show s params} < {y.show s params}" (a.show s params) (b.show s params)
  | .ifEq x y a b =>
    s.choose s!"{x.show s params} == {y.show s params}" (a.show s params) (b.show s params)

def cppOf (source space : String) (rules : List Rule) : List String :=
  [s!"// Printed by formal/lean from Transfer/{source}.lean; do not edit.",
   "#pragma once", "", s!"namespace {space} \{", "", "using u128 = __uint128_t;"] ++
  rules.flatMap (fun r =>
    let params := ", ".intercalate (r.params.map ("u128 " ++ ·))
    let body := s!"  return {r.body.show cpp r.params};"
    -- A formatter would break a longer line, and the file would no longer be what is printed.
    let lines := if body.length ≤ 120 then [body] else ["  // clang-format off", body, "  // clang-format on"]
    ["", s!"// {r.what}", s!"inline u128 {r.name}({params}) \{"] ++ lines ++ ["}"]) ++
  ["", s!"}  // namespace {space}"]

def cppFile : List String := cppOf "Printed" "rules" rules

def rustOf (source : String) (rules : List Rule) : List String :=
  [s!"// Printed by formal/lean of the reference repository from Transfer/{source}.lean; do not edit."] ++
  rules.flatMap fun r =>
    let params := ", ".intercalate (r.params.map (· ++ ": u128"))
    ["", s!"/// {r.what}", s!"pub fn {r.name}({params}) -> u128 \{",
     s!"    {r.body.show rust r.params}", "}"]

def rustFile : List String := rustOf "Printed" rules

end Transfer.Printed
