/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The money of a whole block. A block declares its flow: what the accounts had and have, what came in and
went out in messages, the fees, what was created, minted, recovered and burned. Both nodes accept it only
if the two sides are equal and each number is the sum over the block. Here the equation is derived: it holds
of every block whose transactions conserve money and whose messages are recorded as the rules say, so that
an honest block is never refused for it and an accepted block neither makes money nor loses any.
-/
import Transfer.Journey

namespace Transfer.Block

/-! ### How a message is recorded -/

/-- What a record adds to the sums of a block. -/
structure Counted where
  /-- To the fees. -/
  fee : Nat
  /-- To what came in, or for a message that leaves, to what went out. -/
  moved : Nat
  deriving Repr, DecidableEq

/-- How a message came. -/
inductive Came where
  /-- From outside the chain. -/
  | outside
  /-- Sent in this block. -/
  | here
  /-- From a queue, to an account of this block. -/
  | delivered
  /-- From a queue, to go on. `charge` is the fee of this leg. -/
  | passing (charge : Nat)
  deriving Repr, DecidableEq

/-- `left` is what the message still has to pay for forwarding. -/
def Came.counted (value left : Nat) : Came → Option Counted
  | .outside => some ⟨0, 0⟩
  | .here => some ⟨left, 0⟩
  | .delivered => some ⟨left, value + left⟩
  | .passing charge => if charge ≤ left then some ⟨charge, value + left⟩ else none

/-- What a message counts that goes to a queue. One to the outside or delivered in the block counts nothing. -/
def went (queued : Bool) (value left : Nat) : Nat := if queued then value + left else 0

/-- **A message that passes through leaves what it brought, less the charge.** -/
theorem passing_conserves {value left charge : Nat} {c : Counted}
    (h : (Came.passing charge).counted value left = some c) :
    c.moved = went true value (left - charge) + c.fee := by
  simp only [Came.counted] at h
  split at h
  · simp only [Option.some.injEq] at h
    subst h
    simp only [went, ite_true]
    omega
  · simp at h

/-- **What one block counts as gone, the next counts as come**: nothing is lost between them. -/
theorem queued_then_delivered (value left : Nat) :
    (Came.delivered.counted value left).map Counted.moved = some (went true value left) := rfl

/-! ### A block, message by message -/

/-- The sums so far. -/
structure Sums where
  accounts : Nat
  imported : Nat
  exported : Nat
  importFees : Nat
  transactionFees : Nat
  /-- Sent to the account that burns what it gets. -/
  destroyed : Nat
  /-- Held by messages of this block that no record has taken yet. -/
  onTheWay : Nat
  /-- Brought by a message to an account that has not had its transaction yet. -/
  waiting : Nat

/-- One entry of a block. -/
inductive Step : Sums → Sums → Prop
  /-- A message sent in this block, to an account of this block. -/
  | here {s value left c} (h : Came.here.counted value left = some c) (held : value + left ≤ s.onTheWay) :
      Step s { s with
        onTheWay := s.onTheWay - (value + left), waiting := s.waiting + value,
        importFees := s.importFees + c.fee, imported := s.imported + c.moved }
  /-- A message from a queue, to an account of this block. -/
  | delivered {s value left c} (h : Came.delivered.counted value left = some c) :
      Step s { s with
        waiting := s.waiting + value,
        importFees := s.importFees + c.fee, imported := s.imported + c.moved }
  /-- A message from a queue that goes on. -/
  | passing {s value left charge c} (h : (Came.passing charge).counted value left = some c) :
      Step s { s with
        importFees := s.importFees + c.fee, imported := s.imported + c.moved,
        exported := s.exported + went true value (left - charge) }
  /-- A message sent in this block goes to a queue. -/
  | queued {s value left} (held : value + left ≤ s.onTheWay) :
      Step s { s with
        onTheWay := s.onTheWay - (value + left), exported := s.exported + went true value left }
  /-- A transaction. `h` is what both nodes check of each, and what the transactions of this theory keep. -/
  | transaction {s before after value sent fees burnt} (has : before ≤ s.accounts) (brought : value ≤ s.waiting)
      (h : before + value = after + sent + fees + burnt) :
      Step s { s with
        accounts := s.accounts - before + after, waiting := s.waiting - value,
        onTheWay := s.onTheWay + sent, transactionFees := s.transactionFees + fees,
        destroyed := s.destroyed + burnt }

inductive Path : Sums → Sums → Prop
  | refl (s) : Path s s
  | step {s t u} : Path s t → Step t u → Path s u

/-- What there is, wherever it is. -/
def Sums.out (s : Sums) : Nat :=
  s.accounts + s.exported + s.importFees + s.transactionFees + s.destroyed + s.onTheWay + s.waiting

/-- **No entry makes money or loses any**: what more there is came in. -/
theorem Step.conserves {s t : Sums} (h : Step s t) : t.out + s.imported = s.out + t.imported := by
  cases h with
  | here h held => simp only [Came.counted, Option.some.injEq] at h; subst h; simp only [Sums.out]; omega
  | delivered h => simp only [Came.counted, Option.some.injEq] at h; subst h; simp only [Sums.out]; omega
  | passing h => have := passing_conserves h; simp only [Sums.out]; omega
  | queued held => simp only [Sums.out, went, ite_true]; omega
  | transaction has brought h => simp only [Sums.out]; omega

theorem Path.conserves {s t : Sums} (h : Path s t) : t.out + s.imported = s.out + t.imported := by
  induction h with
  | refl => rfl
  | step _ h ih => have := h.conserves; omega

/-! ### The flow that a block declares -/

structure Flow where
  before : Nat
  after : Nat
  imported : Nat
  exported : Nat
  collected : Nat
  feesImported : Nat
  recovered : Nat
  created : Nat
  minted : Nat
  burned : Nat

/-- What the nodes check: the two sides are equal. -/
def Flow.inside (f : Flow) : Nat := f.before + f.imported + f.feesImported + f.created + f.minted + f.recovered
def Flow.outside (f : Flow) : Nat := f.after + f.exported + f.collected + f.burned

/-- The part of the fees that is burned, `num` of every `denom`. -/
def burnt (num denom fees : Nat) : Nat := fees * num / denom

theorem burnt_le {num denom : Nat} (h : num ≤ denom) (fees : Nat) : burnt num denom fees ≤ fees := by
  unfold burnt
  rcases Nat.eq_zero_or_pos denom with rfl | pos
  · simp
  · exact Nat.div_le_of_le_mul (by rw [Nat.mul_comm denom]; exact Nat.mul_le_mul_left fees h)

/-- The rule for the fees of a block. `reward` is the part of the imported ones that shards created. -/
def collected (feesImported created transactions imports burnedFees : Nat) : Nat :=
  feesImported + created + transactions + imports - burnedFees

/-- What is burned of the fees: of its own and of the imported ones, each rounded down. -/
def burnedFees (num denom transactions imports feesImported reward : Nat) : Nat :=
  burnt num denom (transactions + imports) + burnt num denom (feesImported - reward)

theorem burnedFees_le {num denom : Nat} (h : num ≤ denom) (transactions imports feesImported reward : Nat) :
    burnedFees num denom transactions imports feesImported reward ≤ transactions + imports + feesImported := by
  have h1 := burnt_le h (transactions + imports)
  have h2 := burnt_le h (feesImported - reward)
  unfold burnedFees
  omega

/-- The flow of a block that starts with `before` in its accounts and ends with the sums `t`. Money recovered
and minted is brought by a message of its own, so it waits when the block starts. -/
def declared (before recovered minted created feesImported fees : Nat) (t : Sums) : Flow where
  before := before
  after := t.accounts
  imported := t.imported
  exported := t.exported
  collected := collected feesImported created t.transactionFees t.importFees fees
  feesImported := feesImported
  recovered := recovered
  created := created
  minted := minted
  burned := fees + t.destroyed

/-- The sums before the first entry. -/
def start (before recovered minted : Nat) : Sums := ⟨before, 0, 0, 0, 0, 0, 0, recovered + minted⟩

/-- **An honest block passes.** Once every message of the block has its record and its transaction, the
declared flow is equal on both sides. -/
theorem block_balances {before recovered minted created feesImported fees : Nat} {t : Sums}
    (h : Path (start before recovered minted) t) (placed : t.onTheWay = 0) (done : t.waiting = 0)
    (some_fees : fees ≤ feesImported + created + t.transactionFees + t.importFees) :
    (declared before recovered minted created feesImported fees t).inside =
      (declared before recovered minted created feesImported fees t).outside := by
  have := h.conserves
  simp only [Sums.out, start, declared, Flow.inside, Flow.outside, collected] at *
  omega

/-- **An accepted block neither makes money nor loses any.** With what the validators are owed carried on as
both nodes check it, all the money after the block is what there was, with what was created, minted and
imported, without what was burned. -/
theorem accepted_conserves {f : Flow} {owed owes : Nat} (equal : f.inside = f.outside)
    (carried : owes + f.recovered = owed + f.collected) :
    f.after + f.exported + owes + f.burned =
      f.before + f.imported + owed + f.feesImported + f.created + f.minted := by
  simp only [Flow.inside, Flow.outside] at equal
  omega

/-- A flow that is off by anything is refused: with the other sums as they are, only one number of what the
accounts have after the block is accepted. -/
theorem only_one_after {f g : Flow} (hf : f.inside = f.outside) (hg : g.inside = g.outside)
    (same : f.inside = g.inside) (out : f.exported + f.collected + f.burned = g.exported + g.collected + g.burned) :
    f.after = g.after := by
  simp only [Flow.outside] at *
  omega

/-! ### The transactions of this theory are entries of a block -/

/-- A message in transit holds its value and what is left to pay. -/
theorem run_is_an_entry {A : Type} {p : Prices A} (hp : p.Sane) {self : A} {b : Nat} {m : Inbound A}
    {o : Observed A} {r : Outcome A} (h : run p self b m o = some r) {s : Sums} (has : b ≤ s.accounts)
    (brought : m.credit ≤ s.waiting) :
    Step s { s with
      accounts := s.accounts - b + r.balance, waiting := s.waiting - m.credit,
      onTheWay := s.onTheWay + heldBy r.out, transactionFees := s.transactionFees + r.fees,
      destroyed := s.destroyed + 0 } :=
  .transaction has brought (by have := run_conserves hp h; omega)

end Transfer.Block

/-! ### The rules as they are printed for the checkers of the sources -/

namespace Transfer.Printed

open Term

/-- Kinds: 0 from outside, 1 sent in this block, 2 delivered from a queue, 3 passing through. -/
def importFeeRule : Rule :=
  ⟨"import_fee", "What a message that comes adds to the fees. Kinds: 0 outside, 1 here, 2 delivered, 3 passing.",
    ["kind", "left", "charge"], .ifEq (.arg 0) (.lit 0) (.lit 0) (.ifEq (.arg 0) (.lit 3) (.arg 2) (.arg 1))⟩

def importedRule : Rule :=
  ⟨"imported", "What a message that comes adds to what came in.", ["kind", "value", "left"],
    .ifLt (.arg 0) (.lit 2) (.lit 0) (.add (.arg 1) (.arg 2))⟩

def exportedRule : Rule :=
  ⟨"exported", "What a message that goes to a queue adds to what went out.", ["value", "left"],
    .add (.arg 0) (.arg 1)⟩

def insideRule : Rule :=
  ⟨"inside", "One side of the flow of a block.",
    ["before", "imported", "fees_imported", "created", "minted", "recovered"],
    .add (.add (.add (.add (.add (.arg 0) (.arg 1)) (.arg 2)) (.arg 3)) (.arg 4)) (.arg 5)⟩

def outsideRule : Rule :=
  ⟨"outside", "The other side.", ["after", "exported", "collected", "burned"],
    .add (.add (.add (.arg 0) (.arg 1)) (.arg 2)) (.arg 3)⟩

def burntRule : Rule :=
  ⟨"burnt", "The part of fees that is burned.", ["num", "denom", "fees"], .div (.mul (.arg 2) (.arg 0)) (.arg 1)⟩

def collectedRule : Rule :=
  ⟨"collected", "The fees that a block collects.", ["fees_imported", "created", "transactions", "imports", "burned"],
    .sub (.add (.add (.add (.arg 0) (.arg 1)) (.arg 2)) (.arg 3)) (.arg 4)⟩

def blockRules : List Rule :=
  [importFeeRule, importedRule, exportedRule, insideRule, outsideRule, burntRule, collectedRule]

def kindOf : Block.Came → Nat
  | .outside => 0
  | .here => 1
  | .delivered => 2
  | .passing _ => 3

def chargeOf : Block.Came → Nat
  | .passing c => c
  | _ => 0

theorem counted_is_printed {m : Block.Came} {value left : Nat} {c : Block.Counted}
    (h : m.counted value left = some c) :
    c.fee = importFeeRule.apply [kindOf m, left, chargeOf m] ∧
      c.moved = importedRule.apply [kindOf m, value, left] := by
  cases m <;> simp only [Block.Came.counted] at h
  case passing =>
    split at h
    · simp only [Option.some.injEq] at h; subst h; exact ⟨rfl, rfl⟩
    · simp at h
  all_goals cases h; exact ⟨rfl, rfl⟩

theorem went_is_printed (value left : Nat) : Block.went true value left = exportedRule.apply [value, left] := rfl

theorem flow_is_printed (f : Block.Flow) :
    f.inside = insideRule.apply [f.before, f.imported, f.feesImported, f.created, f.minted, f.recovered] ∧
      f.outside = outsideRule.apply [f.after, f.exported, f.collected, f.burned] := ⟨rfl, rfl⟩

theorem burnt_is_printed (num denom fees : Nat) :
    Block.burnt num denom fees = burntRule.apply [num, denom, fees] := rfl

theorem collected_is_printed (i c t m b : Nat) :
    Block.collected i c t m b = collectedRule.apply [i, c, t, m, b] := rfl

end Transfer.Printed
