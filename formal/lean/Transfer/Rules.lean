/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

What one transaction does with money, for a transfer of the native coin. Amounts are in the
smallest unit. The rules follow the phases of `crypto/block/transaction.cpp`:

  import     an external message is paid for by the account        unpack_input_msg
  storage    rent up to now, and what was still owed              prepare_storage_phase
  credit     the value of an internal message is added            prepare_credit_phase
  compute    gas; the contract accepts, fails or is skipped       prepare_compute_phase
  action     the contract sends at most one message               prepare_action_phase
  bounce     the value of a failed message is sent back           prepare_bounce_phase

What the virtual machine did, the size of messages and the rent are inputs (`Observed`): the rules
say what follows from them. Outside the scope are extra currencies, special accounts, the burn
address, more than one action, accounts frozen or deleted for debt, messages above the size limits
(the node does not send them, `send` does not know them) and amounts beyond the 120 bits of a coin
field.
-/

namespace Transfer

/-- Prices for messages (configuration parameters 24 and 25). -/
structure MsgPrices where
  lump : Nat
  bit : Nat
  cell : Nat
  firstFrac : Nat
  deriving Repr

/-- Prices for gas (configuration parameters 20 and 21). -/
structure GasPrices where
  flatLimit : Nat
  flatPrice : Nat
  price : Nat
  deriving Repr

/-- Rent for one second (configuration parameter 18), for a single period of prices. -/
structure RentPrices where
  bit : Nat
  cell : Nat
  deriving Repr

/-- What one account pays. A message costs what the masterchain charges when either end is there,
so its price depends on where it goes; an external message is priced by the account's own chain. -/
structure Prices (A : Type) where
  msg : MsgPrices
  route : A → MsgPrices
  gas : GasPrices

/-- Cells and bits that are paid for; the root cell of a message is not. -/
structure Size where
  cells : Nat
  bits : Nat
  deriving Repr, DecidableEq

/-- `x / 2^16`, rounded up. -/
def shiftUp (x : Nat) : Nat := (x + 65535) / 65536

def MsgPrices.forward (p : MsgPrices) (s : Size) : Nat :=
  p.lump + shiftUp (p.bit * s.bits + p.cell * s.cells)

/-- The part of a forwarding fee that the sending transaction collects. -/
def MsgPrices.first (p : MsgPrices) (fee : Nat) : Nat := fee * p.firstFrac / 65536

def GasPrices.fee (p : GasPrices) (used : Nat) : Nat :=
  if used ≤ p.flatLimit then p.flatPrice else p.flatPrice + shiftUp (p.price * (used - p.flatLimit))

/-- What an account of size `s` owes after `seconds` when it already owed `owed`. -/
def RentPrices.due (p : RentPrices) (s : Size) (seconds owed : Nat) : Nat :=
  shiftUp ((p.bit * s.bits + p.cell * s.cells) * seconds) + owed

/-- An internal message in transit. It carries its value and the rest of its forwarding fee. -/
structure Msg (A : Type) where
  src : A
  dst : A
  value : Nat
  fwdFee : Nat
  bounce : Bool
  bounced : Bool
  deriving Repr, DecidableEq

inductive Inbound (A : Type) where
  | external (size : Size)
  | internal (m : Msg A)
  deriving Repr

/-- The transfer a contract asks for: send mode 1 is `payFees`, mode 2 `ignoreErrors`. -/
structure Send (A : Type) where
  dst : A
  value : Nat
  bounce : Bool
  payFees : Bool
  ignoreErrors : Bool
  size : Size
  deriving Repr

/-- What the contract did with the message. -/
inductive Compute (A : Type) where
  /-- An external message the contract did not accept. -/
  | refused
  /-- No code was run: there is none, or no gas to run it. An external message is then refused. -/
  | skipped
  | failed (gas : Nat)
  | done (gas : Nat) (send : Option (Send A))
  deriving Repr

structure Observed (A : Type) where
  /-- Rent since the last transaction and what was owed before. -/
  rent : Nat
  compute : Compute A
  bounceSize : Size
  deriving Repr

inductive Action where
  | none | sent | ignored | noFunds
  deriving Repr, DecidableEq

inductive Bounce where
  | none | sent | noFunds
  deriving Repr, DecidableEq

/-- An accepted transaction. The four fees are all it takes out of circulation. -/
structure Outcome (A : Type) where
  balance : Nat
  owed : Nat
  importFee : Nat
  rentFee : Nat
  gasFee : Nat
  sendFee : Nat
  action : Action
  bounce : Bounce
  out : Option (Msg A)
  deriving Repr

def Outcome.fees {A : Type} (o : Outcome A) : Nat := o.importFee + o.rentFee + o.gasFee + o.sendFee

/-- The value a message holds while in transit. -/
def Msg.held {A : Type} (m : Msg A) : Nat := m.value + m.fwdFee

def heldBy {A : Type} : Option (Msg A) → Nat
  | none => 0
  | some m => m.held

def Inbound.credit {A : Type} : Inbound A → Nat
  | .external _ => 0
  | .internal m => m.value

/-- The state of an account after import, storage and credit. -/
structure Funded where
  balance : Nat
  owed : Nat
  importFee : Nat
  rentFee : Nat
  /-- What is left of the message's value, for a bounce. -/
  remaining : Nat

variable {A : Type}

/-- Import, storage and credit. A message that can bounce is credited after the rent is paid, so
that rent never touches its value; any other message is credited first. -/
def fund (p : Prices A) (balance rent : Nat) : Inbound A → Option Funded
  | .external size =>
    let fee := p.msg.forward size
    if balance < fee then none
    else
      let paid := min rent (balance - fee)
      some ⟨balance - fee - paid, rent - paid, fee, paid, 0⟩
  | .internal m =>
    if m.bounce then
      let paid := min rent balance
      some ⟨balance - paid + m.value, rent - paid, 0, paid, m.value⟩
    else
      let paid := min rent (balance + m.value)
      some ⟨balance + m.value - paid, rent - paid, 0, paid, min m.value (balance + m.value - paid)⟩

/-- What a message that is not sent costs for being looked at: a quarter of the price of each of
its cells, as far as the funds for it reach. -/
def MsgPrices.fine (p : MsgPrices) (s : Size) (funds : Nat) : Nat :=
  let each := p.cell / 65536 / 4
  each * min s.cells (funds / each)

/-- The action phase for one send, from balance `b`: the balance after it, the fee collected, the
result and the message. A message within the size limits is not sent only for lack of funds; with
too few funds even to look at it the node reports result 40 instead of 37. -/
def send (p : Prices A) (self : A) (b : Nat) (s : Send A) : Nat × Nat × Action × Option (Msg A) :=
  let price := p.route s.dst
  let fee := price.forward s.size
  let needed := if s.payFees then s.value + fee else s.value
  if (!s.payFees && s.value < fee) || b < needed then
    let fine := price.fine s.size (if s.payFees then b else min b s.value)
    (b - fine, fine, if s.ignoreErrors then .ignored else .noFunds, none)
  else
    let mine := price.first fee
    (b - needed, mine, .sent,
      some ⟨self, s.dst, needed - fee, fee - mine, s.bounce, false⟩)

/-- The bounce phase for a failed message `m` with `remaining` of its value, of which `gas` was
spent, from balance `b`. -/
def sendBack (p : Prices A) (self : A) (b remaining gas : Nat) (m : Msg A) (size : Size) :
    Nat × Nat × Bounce × Option (Msg A) :=
  let price := p.route m.src
  let fee := price.forward size
  if remaining < gas + fee then (b, 0, .noFunds, none)
  else
    let mine := price.first fee
    (b - (remaining - gas), mine, .sent,
      some ⟨self, m.src, remaining - gas - fee, fee - mine, false, true⟩)

/-- The transaction of account `self` with balance `balance` on message `msg`. `none`: the message
is refused and nothing changes. The virtual machine cannot use more gas than the balance pays for;
an observation that says so is no transaction either. -/
def run (p : Prices A) (self : A) (balance : Nat) (msg : Inbound A) (o : Observed A) :
    Option (Outcome A) :=
  match fund p balance o.rent msg with
  | none => none
  | some f =>
    let fail (gas : Nat) : Option (Outcome A) :=
      if f.balance < gas then none
      else match msg with
        | .external _ =>
          some ⟨f.balance - gas, f.owed, f.importFee, f.rentFee, gas, 0, .none, .none, none⟩
        | .internal m =>
          if m.bounce then
            let r := sendBack p self (f.balance - gas) f.remaining gas m o.bounceSize
            some ⟨r.1, f.owed, f.importFee, f.rentFee, gas, r.2.1, .none, r.2.2.1, r.2.2.2⟩
          else some ⟨f.balance - gas, f.owed, f.importFee, f.rentFee, gas, 0, .none, .none, none⟩
    match o.compute with
    | .refused => none
    | .skipped => match msg with
      | .external _ => none
      | .internal _ => fail 0
    | .failed used => fail (p.gas.fee used)
    | .done used none =>
      let gas := p.gas.fee used
      if f.balance < gas then none
      else some ⟨f.balance - gas, f.owed, f.importFee, f.rentFee, gas, 0, .none, .none, none⟩
    | .done used (some s) =>
      let gas := p.gas.fee used
      if f.balance < gas then none
      else
        let r := send p self (f.balance - gas) s
        some ⟨r.1, f.owed, f.importFee, f.rentFee, gas, r.2.1, r.2.2.1, .none, r.2.2.2⟩

end Transfer
