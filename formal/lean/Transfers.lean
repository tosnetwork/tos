/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Computes what the proved rules expect of a list of transactions, for `../transfer/replay.py`.
Each line of the input is one command; after each transaction one line of results is printed.

  prices CHAIN  LUMP BIT CELL FIRST_FRAC  FLAT_LIMIT FLAT_PRICE GAS_PRICE  RENT_BIT RENT_CELL
  start                                       an empty network
  account NAME CHAIN BALANCE
  external NAME CELLS BITS  RENT  COMPUTE     the message has that size
  deliver RENT  COMPUTE  CELLS BITS           the first message in transit; the size of a bounce
  CHAIN:    0, or 1 for the masterchain
  RENT:     CELLS BITS SECONDS OWED
  COMPUTE:  refused | skipped | failed GAS | done GAS
          | send GAS TO VALUE BOUNCE PAY_FEES IGNORE_ERRORS CELLS BITS
-/
import Transfer

open Transfer

structure ChainPrices where
  msg : MsgPrices
  gas : GasPrices
  rent : RentPrices

structure World where
  base : Option ChainPrices := none
  master : Option ChainPrices := none
  names : List String := []
  onMaster : String → Bool := fun _ => false
  net : Net String := ⟨fun _ => 0, [], 0⟩

abbrev Parser := StateT (List String) (Except String)

def word : Parser String := do
  match ← get with
  | [] => throw "a word is missing"
  | w :: l => set l; return w

def num : Parser Nat := do
  let w ← word
  match w.toNat? with
  | some n => return n
  | none => throw s!"not a number: {w}"

def flag : Parser Bool := do
  match ← num with
  | 0 => return false
  | 1 => return true
  | n => throw s!"not a flag: {n}"

def size : Parser Size := return ⟨← num, ← num⟩

def compute : Parser (Compute String) := do
  match ← word with
  | "refused" => return .refused
  | "skipped" => return .skipped
  | "failed" => return .failed (← num)
  | "done" => return .done (← num) none
  | "send" =>
    let gas ← num
    return .done gas (some ⟨← word, ← num, ← flag, ← flag, ← flag, ← size⟩)
  | w => throw s!"unknown compute phase: {w}"

/-- The rent of an account's chain, and what the account pays. -/
def World.pricesOf (w : World) (self : String) : Option (RentPrices × Prices String) := do
  let base ← w.base
  let master ← w.master
  let own := if w.onMaster self then master else base
  let route := fun dst => if w.onMaster self || w.onMaster dst then master.msg else base.msg
  return (own.rent, ⟨own.msg, route, own.gas⟩)

def showMsg : Option (Msg String) → String
  | none => "null"
  | some m => s!"\{\"src\":\"{m.src}\",\"dst\":\"{m.dst}\",\"value\":{m.value}," ++
      s!"\"fwd_fee\":{m.fwdFee},\"bounce\":{m.bounce},\"bounced\":{m.bounced}}"

def showAction : Action → String
  | .none => "none" | .sent => "sent" | .ignored => "ignored" | .noFunds => "no_funds"

def showBounce : Bounce → String
  | .none => "none" | .sent => "sent" | .noFunds => "no_funds"

def showOutcome (self : String) (r : Outcome String) (total : Nat) : String :=
  s!"\{\"outcome\":\"accepted\",\"self\":\"{self}\",\"balance\":{r.balance},\"owed\":{r.owed}," ++
  s!"\"import_fee\":{r.importFee},\"rent_fee\":{r.rentFee},\"gas_fee\":{r.gasFee}," ++
  s!"\"send_fee\":{r.sendFee},\"fees\":{r.fees},\"action\":\"{showAction r.action}\"," ++
  s!"\"bounce\":\"{showBounce r.bounce}\",\"out\":{showMsg r.out},\"total\":{total}}"

def execute (w : World) (self : String) (m : Inbound String) (o : Observed String)
    (rest : List (Msg String)) (arrived : Nat) : IO World := do
  let some (_, p) := w.pricesOf self | throw (.userError "no prices")
  match run p self (w.net.balance self) m o with
  | none =>
    IO.println s!"\{\"outcome\":\"refused\",\"self\":\"{self}\",\"total\":{w.net.total w.names}}"
    return w
  | some r =>
    let net := w.net.apply self r rest arrived
    IO.println (showOutcome self r (net.total w.names))
    return { w with net }

def command (w : World) : Parser (IO World) := do
  match ← word with
  | "prices" =>
    let onMaster ← flag
    let msg : MsgPrices := ⟨← num, ← num, ← num, ← num⟩
    let gas : GasPrices := ⟨← num, ← num, ← num⟩
    let rent : RentPrices := ⟨← num, ← num⟩
    if msg.firstFrac > 65536 then throw "a first part above the whole"
    let chain := some ⟨msg, gas, rent⟩
    return pure (if onMaster then { w with master := chain } else { w with base := chain })
  | "start" => return pure { base := w.base, master := w.master }
  | "account" =>
    let name ← word
    let onMaster ← flag
    let balance ← num
    if name ∈ w.names then throw s!"{name} twice"
    return pure { w with
      names := name :: w.names
      onMaster := fun a => if a = name then onMaster else w.onMaster a
      net := { w.net with balance := update w.net.balance name balance } }
  | "external" =>
    let name ← word
    if name ∉ w.names then throw s!"unknown {name}"
    let s ← size
    let o ← observed name
    return execute w name (.external s) ⟨o.1, o.2, ⟨0, 0⟩⟩ w.net.transit 0
  | "deliver" =>
    match w.net.transit with
    | [] => throw "nothing in transit"
    | m :: rest =>
      if m.dst ∉ w.names then throw s!"unknown {m.dst}"
      let o ← observed m.dst
      let bounce ← size
      return execute w m.dst (.internal m) ⟨o.1, o.2, bounce⟩ rest m.fwdFee
  | c => throw s!"unknown command: {c}"
where
  observed (self : String) : Parser (Nat × Compute String) := do
    let some (rent, _) := w.pricesOf self | throw "no prices"
    let s ← size
    return (rent.due s (← num) (← num), ← compute)

partial def loop (w : World) (input : IO.FS.Stream) : IO Unit := do
  let line ← input.getLine
  if line.isEmpty then return
  match (command w).run (line.trimAscii.toString.splitOn " ") with
  | .ok (next, []) => loop (← next) input
  | .ok (_, _) => throw (.userError s!"trailing words: {line}")
  | .error e => throw (.userError s!"{e}: {line}")

def main : IO Unit := do loop {} (← IO.getStdin)
