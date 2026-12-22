/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

One plain send as a node carries it out: it lays the message out, reads it, settles the amounts and
packs it, and lays it out again when it does not fit a cell. `send` has no limits on the size of a
message; a node does, and refuses a message above them even when it is paid for. This file says what
every such attempt comes to, how it changes the running amounts of the action phase, and when it is
`send`.

Which layouts a node tries, in which order, and what it counts in each are inputs. A node that runs
out of layouts has no end here.
-/
import Transfer.Conservation
import Transfer.Settle

namespace Transfer

/-- The limits of the configuration: on one message, and on all messages of an action phase. -/
structure Limits where
  cells : Nat
  bits : Nat
  depth : Nat
  allCells : Nat
  allBits : Nat
  deriving Repr, DecidableEq

/-- One way to lay the message out: what a reader counts below its root, and the bits of the root,
if everything that belongs into the root fits. -/
structure Layout where
  cells : Nat
  bits : Nat
  depth : Nat
  root : Option Nat
  deriving Repr, DecidableEq

/-- The running amounts of an action phase. -/
structure Book where
  balance : Nat
  fines : Nat
  /-- Collected by this transaction. -/
  collected : Nat
  /-- All forwarding fees, the collected part included. -/
  forwarding : Nat
  /-- Due for sent messages, should the phase fail later on. -/
  reserve : Nat
  cells : Nat
  bits : Nat
  skipped : Nat
  deriving Repr, DecidableEq

inductive Why where
  /-- Result 40: more than the funds or a limit allow for one message. -/
  | tooBig
  /-- Result 37: the funds do not reach for sending it. -/
  | unpaid
  /-- Result 47: more than the limits allow for all messages. -/
  | tooMuch
  deriving Repr, DecidableEq

def Why.code : Why → Nat
  | .tooBig => 40
  | .unpaid => 37
  | .tooMuch => 47

inductive End where
  /-- `cells` and `bits` are those of the whole message, its root included. -/
  | sent (debit net mine rest reserve cells bits : Nat)
  | refused (why : Why) (fine : Nat)
  deriving Repr, DecidableEq

/-- One attempt; `none` when the message has to be laid out differently. -/
def attempt (p : MsgPrices) (l : Limits) (book : Book) (value : Nat) (payFees : Bool)
    (x : Layout) : Option End :=
  let allowed := allowance p.look l.cells (lookFunds payFees book.balance value)
  let fine := p.look * min allowed x.cells
  if allowed < x.cells ∨ l.bits < x.bits ∨ l.depth < x.depth then some (.refused .tooBig fine)
  else match settle p l.cells book.balance value payFees x.cells x.bits with
    | .refused _ fine => some (.refused .unpaid fine)
    | .sent debit net mine rest reserve => match x.root with
      | none => none
      | some root =>
        if l.allCells < book.cells + (x.cells + 1) ∨ l.allBits < book.bits + (x.bits + root) then
          some (.refused .tooMuch fine)
        else some (.sent debit net mine rest reserve (x.cells + 1) (x.bits + root))

/-- The first attempt that ends. A layout that did not fit leaves nothing behind. -/
def firstEnd (p : MsgPrices) (l : Limits) (book : Book) (value : Nat) (payFees : Bool) :
    List Layout → Option End
  | [] => none
  | x :: rest => match attempt p l book value payFees x with
    | some e => some e
    | none => firstEnd p l book value payFees rest

inductive Result where
  | sent
  | skipped
  | failed (code : Nat)
  deriving Repr, DecidableEq

/-- The one place where an end changes the running amounts. -/
def Book.finish (book : Book) (ignoreErrors : Bool) : End → Book × Result
  | .sent debit _ mine rest reserve cells bits =>
    ({ book with
        balance := book.balance - debit
        collected := book.collected + mine
        forwarding := book.forwarding + (mine + rest)
        reserve := book.reserve + reserve
        cells := book.cells + cells
        bits := book.bits + bits }, .sent)
  | .refused why fine =>
    let fined := { book with balance := book.balance - fine, fines := book.fines + fine }
    if ignoreErrors then ({ fined with skipped := book.skipped + 1 }, .skipped)
    else (fined, .failed why.code)

/-- What an end says about the amounts and the message of `send`. -/
def End.outcome {A : Type} (self : A) (b : Nat) (s : Send A) :
    End → Nat × Nat × Action × Option (Msg A)
  | .sent debit net mine rest _ _ _ =>
    (b - debit, mine, .sent, some ⟨self, s.dst, net, rest, s.bounce, false⟩)
  | .refused _ fine => (b - fine, fine, if s.ignoreErrors then .ignored else .noFunds, none)

/-- An attempt that meets no limit is `send`. Funds that stop the reader are no limit: such a
message is refused by `send` as well. -/
theorem attempt_is_send {A : Type} (p : Prices A) (self : A) (l : Limits) (book : Book)
    (s : Send A) (x : Layout) (e : End) (size : s.size = ⟨x.cells, x.bits⟩)
    (cells : x.cells ≤ l.cells) (bits : x.bits ≤ l.bits) (depth : x.depth ≤ l.depth)
    (ends : attempt (p.route s.dst) l book s.value s.payFees x = some e)
    (within : ∀ fine, e ≠ .refused .tooMuch fine) :
    e.outcome self book.balance s = send p self book.balance s := by
  have key := settle_is_send p self book.balance l.cells s (by rw [size]; exact cells)
  rw [size] at key
  rw [← key]
  unfold attempt at ends
  simp only at ends
  by_cases stopped :
      allowance (p.route s.dst).look l.cells (lookFunds s.payFees book.balance s.value) < x.cells
  · simp only [stopped, true_or, ite_true, Option.some.injEq] at ends
    subst ends
    simp [settle, stopped, Trial.outcome, End.outcome]
  · have fits : ¬(allowance (p.route s.dst).look l.cells
        (lookFunds s.payFees book.balance s.value) < x.cells ∨ l.bits < x.bits ∨
        l.depth < x.depth) := by omega
    rw [ite_eq_right fits] at ends
    generalize settle (p.route s.dst) l.cells book.balance s.value s.payFees x.cells x.bits = t
      at ends ⊢
    cases t with
    | refused why fine =>
      simp only [Option.some.injEq] at ends
      subst ends
      rfl
    | sent debit net mine rest reserve =>
      cases hr : x.root with
      | none => simp [hr] at ends
      | some root =>
        simp only [hr] at ends
        split at ends
        · simp only [Option.some.injEq] at ends
          exact absurd ends.symm (within _)
        · simp only [Option.some.injEq] at ends
          subst ends
          rfl

/-- What an end says it takes is there, and adds up. -/
def End.Sound (balance : Nat) : End → Prop
  | .sent debit net mine rest reserve _ _ =>
    debit ≤ balance ∧ debit = net + (mine + rest) ∧ reserve ≤ balance
  | .refused _ fine => fine ≤ balance

def Trial.Sound (balance : Nat) : Trial → Prop
  | .sent debit net mine rest reserve =>
    debit ≤ balance ∧ debit = net + (mine + rest) ∧ reserve ≤ balance
  | .refused _ fine => fine ≤ balance

theorem settle_sound (p : MsgPrices) (hp : p.firstFrac ≤ 65536) (limit balance value : Nat)
    (payFees : Bool) (cells bits : Nat) :
    (settle p limit balance value payFees cells bits).Sound balance := by
  have most : p.look * min (allowance p.look limit (lookFunds payFees balance value)) cells
      ≤ balance := by
    refine Nat.le_trans (fine_within_funds p limit cells _) ?_
    unfold lookFunds
    split <;> omega
  have part := first_le p hp (p.forward ⟨cells, bits⟩)
  unfold settle
  simp only
  generalize p.look * min (allowance p.look limit (lookFunds payFees balance value)) cells = fine
    at most ⊢
  generalize p.first (p.forward ⟨cells, bits⟩) = mine at part ⊢
  generalize p.forward ⟨cells, bits⟩ = fee at part ⊢
  by_cases stopped : allowance p.look limit (lookFunds payFees balance value) < cells
  · rw [ite_eq_left stopped]; exact most
  · rw [ite_eq_right stopped]
    cases payFees
    · by_cases poor : value < fee ∨ balance < value
      · simp [poor]; exact most
      · simp [poor, Trial.Sound]; omega
    · by_cases poor : balance < value + fee
      · simp [poor]; exact most
      · simp [poor, Trial.Sound]; omega

theorem attempt_sound (p : MsgPrices) (hp : p.firstFrac ≤ 65536) (l : Limits) (book : Book)
    (value : Nat) (payFees : Bool) (x : Layout) (e : End)
    (ends : attempt p l book value payFees x = some e) : e.Sound book.balance := by
  have most : p.look * min (allowance p.look l.cells (lookFunds payFees book.balance value)) x.cells
      ≤ book.balance := by
    refine Nat.le_trans (fine_within_funds p l.cells x.cells _) ?_
    unfold lookFunds
    split <;> omega
  have sums := settle_sound p hp l.cells book.balance value payFees x.cells x.bits
  unfold attempt at ends
  simp only at ends
  split at ends
  · simp only [Option.some.injEq] at ends
    subst ends
    exact most
  · generalize settle p l.cells book.balance value payFees x.cells x.bits = t at ends sums
    cases t with
    | refused why fine =>
      simp only [Option.some.injEq] at ends
      subst ends
      exact sums
    | sent debit net mine rest reserve =>
      cases hr : x.root with
      | none => simp [hr] at ends
      | some root =>
        simp only [hr] at ends
        split at ends <;> (simp only [Option.some.injEq] at ends; subst ends)
        · exact most
        · exact sums

/-- The value that an end moves out of the account and of the fees. -/
def End.net : End → Nat
  | .sent _ net _ _ _ _ _ => net
  | .refused _ _ => 0

/-- Finishing neither makes nor loses value: what leaves the balance is the fine, the fees and what
the message carries. -/
theorem finish_conserves (book : Book) (ignoreErrors : Bool) (e : End)
    (sound : e.Sound book.balance) :
    let after := (book.finish ignoreErrors e).1
    after.balance + after.fines + after.forwarding + e.net =
      book.balance + book.fines + book.forwarding := by
  cases e with
  | sent => simp only [End.Sound, Book.finish, End.net] at sound ⊢; omega
  | refused => cases ignoreErrors <;> simp [End.Sound, Book.finish, End.net] at sound ⊢ <;> omega

/-- The end of a whole send is that of the first layout that ends, from the untouched amounts:
every layout before it did not fit. -/
theorem firstEnd_is_first (p : MsgPrices) (l : Limits) (book : Book) (value : Nat)
    (payFees : Bool) (xs : List Layout) (e : End) :
    firstEnd p l book value payFees xs = some e ↔
      ∃ before x after, xs = before ++ x :: after ∧
        (∀ y ∈ before, attempt p l book value payFees y = none) ∧
        attempt p l book value payFees x = some e := by
  induction xs with
  | nil => simp [firstEnd]
  | cons x rest ih =>
    unfold firstEnd
    cases h : attempt p l book value payFees x with
    | some e' =>
      constructor
      · intro same
        exact ⟨[], x, rest, rfl, by simp, by rw [h]; exact same⟩
      · rintro ⟨before, y, after, split, none, ends⟩
        cases before with
        | nil =>
          simp only [List.nil_append, List.cons.injEq] at split
          rw [← split.1, h] at ends
          exact ends
        | cons z more =>
          simp only [List.cons_append, List.cons.injEq] at split
          have := none z (by simp)
          rw [← split.1, h] at this
          cases this
    | none =>
      simp only
      rw [ih]
      constructor
      · rintro ⟨before, y, after, split, none, ends⟩
        refine ⟨x :: before, y, after, by simp [split], ?_, ends⟩
        intro z hz
        rcases List.mem_cons.1 hz with rfl | hz
        · exact h
        · exact none z hz
      · rintro ⟨before, y, after, split, none, ends⟩
        cases before with
        | nil =>
          simp only [List.nil_append, List.cons.injEq] at split
          rw [← split.1, h] at ends
          cases ends
        | cons z more =>
          simp only [List.cons_append, List.cons.injEq] at split
          exact ⟨more, y, after, split.2, fun w hw => none w (by simp [hw]), ends⟩

theorem settle_reserves (p : MsgPrices) (limit balance value : Nat) (payFees : Bool)
    (cells bits : Nat) {debit net mine rest reserve : Nat}
    (h : settle p limit balance value payFees cells bits = .sent debit net mine rest reserve) :
    reserve = p.look * min (allowance p.look limit (lookFunds payFees balance value)) cells := by
  unfold settle at h
  simp only at h
  generalize (if payFees then value + p.forward ⟨cells, bits⟩ else value) = d at h
  split at h
  · cases h
  · split at h
    · cases h
    · simp only [Trial.sent.injEq] at h
      exact h.2.2.2.2.symm

/-- A sent message reserves what looking at it cost, and its size is that of the layout. -/
theorem reserve_is_the_fine (p : MsgPrices) (l : Limits) (book : Book) (value : Nat)
    (payFees : Bool) (x : Layout) {debit net mine rest reserve cells bits : Nat}
    (ends : attempt p l book value payFees x = some (.sent debit net mine rest reserve cells bits)) :
    reserve = p.look * x.cells ∧ cells = x.cells + 1 ∧ ∃ root, x.root = some root ∧
      bits = x.bits + root := by
  unfold attempt at ends
  simp only at ends
  split at ends
  · simp at ends
  · rename_i fits
    have held := @settle_reserves p l.cells book.balance value payFees x.cells x.bits
    rw [Nat.min_eq_right (by omega)] at held
    generalize settle p l.cells book.balance value payFees x.cells x.bits = t at ends held
    cases t with
    | refused why fine => simp at ends
    | sent d n m r f =>
      cases hr : x.root with
      | none => simp [hr] at ends
      | some root =>
        simp only [hr] at ends
        split at ends
        · simp at ends
        · simp only [Option.some.injEq, End.sent.injEq] at ends
          obtain ⟨_, _, _, _, hf, hc, hb⟩ := ends
          exact ⟨by rw [← hf]; exact held rfl, hc.symm, root, rfl, hb.symm⟩

/-- A reader that stops for lack of funds has counted only a part of the message, and need not know
the rest: whatever it reports, the end is that of `send` for the whole message. -/
theorem stopped_is_send {A : Type} (p : Prices A) (self : A) (l : Limits) (book : Book)
    (s : Send A) (seen : Layout) (whole : s.size.cells ≤ l.cells)
    (more : allowance (p.route s.dst).look l.cells (lookFunds s.payFees book.balance s.value) <
      s.size.cells)
    (stopped : allowance (p.route s.dst).look l.cells (lookFunds s.payFees book.balance s.value) <
      seen.cells) :
    ∃ e, attempt (p.route s.dst) l book s.value s.payFees seen = some e ∧
      e.outcome self book.balance s = send p self book.balance s := by
  refine ⟨.refused .tooBig ((p.route s.dst).look * allowance (p.route s.dst).look l.cells
    (lookFunds s.payFees book.balance s.value)), ?_, ?_⟩
  · unfold attempt
    simp only
    rw [ite_eq_left (Or.inl stopped), Nat.min_eq_left (Nat.le_of_lt stopped)]
  · rw [← settle_is_send p self book.balance l.cells s whole]
    unfold settle
    simp only
    rw [ite_eq_left more, Nat.min_eq_left (Nat.le_of_lt more)]
    rfl

/-- A message above a limit is refused as too big even when the funds do not reach either. -/
theorem size_comes_first (p : MsgPrices) (l : Limits) (book : Book) (value : Nat) (payFees : Bool)
    (x : Layout) (above : l.cells < x.cells ∨ l.bits < x.bits ∨ l.depth < x.depth) :
    ∃ fine, attempt p l book value payFees x = some (.refused .tooBig fine) := by
  have := allowance_le p.look l.cells (lookFunds payFees book.balance value)
  unfold attempt
  simp only
  rw [ite_eq_left (by omega)]
  exact ⟨_, rfl⟩

end Transfer
