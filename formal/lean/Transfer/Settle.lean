/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The amounts of one plain send in the order in which a node works them out, and the proof that they
are those of `send`. A node first decides how many cells of the message its funds let it read, then
reads, then settles. `send` knows the whole message; a node that stops reading does not, so what it
decides may only depend on having stopped.

The result is a trial: the node may still pack the message differently and try again, or undo the
action phase. `reserve` is what a sent message adds to the fine if the phase fails later on.
-/
import Transfer.Rules

namespace Transfer

/-- What a node charges for each cell of a message it does not send. -/
def MsgPrices.look (p : MsgPrices) : Nat := p.cell / 65536 / 4

/-- The cells that `funds` allow to be read, at most `limit`. Free cells need no division. -/
def allowance (each limit funds : Nat) : Nat :=
  if each = 0 then limit
  else if limit * each ≤ funds then limit
  else funds / each

/-- The funds a node may spend on reading. -/
def lookFunds (payFees : Bool) (balance value : Nat) : Nat :=
  if payFees then balance else min balance value

inductive Refusal where
  /-- Result 40: the funds do not reach for reading the message. -/
  | unread
  /-- Result 37: they do not reach for sending it. -/
  | unpaid
  deriving Repr, DecidableEq

inductive Trial where
  | sent (debit net mine rest reserve : Nat)
  | refused (why : Refusal) (fine : Nat)
  deriving Repr, DecidableEq

/-- One trial. `cells` is what the reader counted; above the allowance it has stopped. -/
def settle (p : MsgPrices) (limit balance value : Nat) (payFees : Bool) (cells bits : Nat) :
    Trial :=
  let allowed := allowance p.look limit (lookFunds payFees balance value)
  let fine := p.look * min allowed cells
  if allowed < cells then .refused .unread fine
  else
    let fee := p.forward ⟨cells, bits⟩
    let debit := if payFees then value + fee else value
    if (!payFees && value < fee) || balance < debit then .refused .unpaid fine
    else .sent debit (debit - fee) (p.first fee) (fee - p.first fee) fine

/-- What `send` says about the amounts and the message of a trial. -/
def Trial.outcome {A : Type} (self : A) (b : Nat) (s : Send A) :
    Trial → Nat × Nat × Action × Option (Msg A)
  | .sent debit net mine rest _ =>
    (b - debit, mine, .sent, some ⟨self, s.dst, net, rest, s.bounce, false⟩)
  | .refused _ fine => (b - fine, fine, if s.ignoreErrors then .ignored else .noFunds, none)

theorem allowance_le (each limit funds : Nat) : allowance each limit funds ≤ limit := by
  unfold allowance
  split
  · exact Nat.le_refl _
  · split
    · exact Nat.le_refl _
    · rename_i h0 h
      exact Nat.le_of_lt (Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; omega))

/-- The allowance without a division: it is paid for, and one more cell is not. A checker that
cannot divide proves these three facts about the node's quotient instead. -/
theorem allowance_unique {each limit funds q : Nat} (h0 : each ≠ 0) (hl : q ≤ limit)
    (paid : q * each ≤ funds) (most : q = limit ∨ funds < (q + 1) * each) :
    q = allowance each limit funds := by
  have pos : 0 < each := Nat.pos_of_ne_zero h0
  unfold allowance
  rw [ite_eq_right h0]
  split
  · rename_i h
    rcases most with rfl | m
    · rfl
    · have : limit < q + 1 := Nat.lt_of_mul_lt_mul_right (Nat.lt_of_le_of_lt h m)
      omega
  · rename_i h
    rcases most with rfl | m
    · exact absurd paid h
    · have a : q ≤ funds / each := (Nat.le_div_iff_mul_le pos).2 paid
      have b : funds / each < q + 1 := (Nat.div_lt_iff_lt_mul pos).2 m
      omega

/-- Within the limit, the fine is that of the rules. -/
theorem fine_is_the_rule (p : MsgPrices) {limit cells : Nat} (bits funds : Nat)
    (fits : cells ≤ limit) :
    p.look * min (allowance p.look limit funds) cells = p.fine ⟨cells, bits⟩ funds := by
  show _ = p.look * min cells (funds / p.look)
  unfold allowance
  split
  · rename_i h; simp [h]
  · rename_i h0
    split
    · rename_i h
      have : limit ≤ funds / p.look := (Nat.le_div_iff_mul_le (Nat.pos_of_ne_zero h0)).2 h
      rw [Nat.min_eq_right fits, Nat.min_eq_left (Nat.le_trans fits this)]
    · rw [Nat.min_comm]

/-- A fine never exceeds the funds it was limited by, so taking it cannot fail. -/
theorem fine_within_funds (p : MsgPrices) (limit cells funds : Nat) :
    p.look * min (allowance p.look limit funds) cells ≤ funds := by
  by_cases h0 : p.look = 0
  · simp [h0]
  · have : allowance p.look limit funds * p.look ≤ funds := by
      unfold allowance
      rw [ite_eq_right h0]
      split
      · assumption
      · exact Nat.div_mul_le_self _ _
    calc p.look * min (allowance p.look limit funds) cells
        ≤ p.look * allowance p.look limit funds := Nat.mul_le_mul_left _ (Nat.min_le_left _ _)
      _ = allowance p.look limit funds * p.look := Nat.mul_comm _ _
      _ ≤ funds := this

/-- Reading a message costs no more than sending it. -/
theorem look_le_forward (p : MsgPrices) (s : Size) : s.cells * p.look ≤ p.forward s := by
  have h : p.look * 65536 ≤ p.cell := by unfold MsgPrices.look; omega
  have h1 : p.look * 65536 * s.cells ≤ p.cell * s.cells := Nat.mul_le_mul_right _ h
  have h2 : p.look * 65536 * s.cells = s.cells * p.look * 65536 := by
    rw [Nat.mul_comm (p.look * 65536), Nat.mul_assoc]
  unfold MsgPrices.forward shiftUp
  omega

/-- Funds that stop the reader do not pay the fee. -/
theorem unread_is_unpaid (p : MsgPrices) {limit funds : Nat} {s : Size} (fits : s.cells ≤ limit)
    (stopped : allowance p.look limit funds < s.cells) : funds < p.forward s := by
  refine Nat.lt_of_lt_of_le ?_ (look_le_forward p s)
  unfold allowance at stopped
  split at stopped
  · omega
  · rename_i h0
    split at stopped
    · omega
    · exact (Nat.div_lt_iff_lt_mul (Nat.pos_of_ne_zero h0)).1 stopped

/-- For every balance, value, price, mode and message within the limit, a trial gives the balance,
fee, result and message of `send`. -/
theorem settle_is_send {A : Type} (p : Prices A) (self : A) (b limit : Nat) (s : Send A)
    (fits : s.size.cells ≤ limit) :
    (settle (p.route s.dst) limit b s.value s.payFees s.size.cells s.size.bits).outcome self b s =
      send p self b s := by
  obtain ⟨dst, value, bounce, payFees, ignoreErrors, size⟩ := s
  simp only at fits ⊢
  have hf := fine_is_the_rule (p.route dst) size.bits (lookFunds payFees b value) fits
  have short := unread_is_unpaid (p.route dst) (funds := lookFunds payFees b value) fits
  unfold settle send
  simp only [hf]
  by_cases stopped : allowance (p.route dst).look limit (lookFunds payFees b value) < size.cells
  · have lacking := short stopped
    rw [ite_eq_left stopped]
    cases payFees
    · have : value < (p.route dst).forward size ∨ b < value := by
        simp only [lookFunds] at lacking
        simp at lacking
        omega
      simp [Trial.outcome, lookFunds, this]
    · have : b < value + (p.route dst).forward size := by
        simp only [lookFunds] at lacking
        simp at lacking
        omega
      simp [Trial.outcome, lookFunds, this]
  · rw [ite_eq_right stopped]
    cases payFees
    · by_cases h : value < (p.route dst).forward size ∨ b < value <;>
        simp [Trial.outcome, lookFunds, h]
    · by_cases h : b < value + (p.route dst).forward size <;>
        simp [Trial.outcome, lookFunds, h]

/-- What a stopped reader decides does not depend on the part it has not read: any two messages
above the allowance get the same trial. -/
theorem stopped_reader_decides (p : MsgPrices) (limit b value : Nat) (payFees : Bool)
    {cells cells' : Nat} (bits bits' : Nat)
    (h : allowance p.look limit (lookFunds payFees b value) < cells)
    (h' : allowance p.look limit (lookFunds payFees b value) < cells') :
    settle p limit b value payFees cells bits = settle p limit b value payFees cells' bits' := by
  unfold settle
  simp only [ite_eq_left h, ite_eq_left h', Nat.min_eq_left (Nat.le_of_lt h), Nat.min_eq_left (Nat.le_of_lt h')]

end Transfer
