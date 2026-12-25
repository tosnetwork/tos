/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Prints the vectors that hold the nodes to the proved rules (`../vectors/*.txt`).

decision-log: every sequence of one to four votes in one slot, over the candidate hashes A, B
and C, with the verdict on each vote. A slot takes at most two decisions, so four requests reach
every state of the index and put every request to it. The index only compares hashes for
equality, so three of them stand for any number.

quorum: thresholds at the small totals, around powers of two and at the ends of the weight range.

fees: what a message, the gas and the rent cost, by the definitions the transfer theorems use. The
prices are those of the replayed configuration for both chains and odd ones that make every rounding
visible; the amounts lie on and around every boundary: nothing, one more, a full cell, the message
size limits, the flat gas limit.

  forward LUMP BIT CELL FIRST_FRACTION CELLS BITS : FEE FIRST_PART
  gas FLAT_LIMIT FLAT_PRICE PRICE USED : FEE
  rent BIT CELL CELLS BITS SECONDS : DUE

settlement: what one send comes to, by the definition `settle_is_send` is about, for funds on and
around every point where the answer changes and for a reader that has stopped.

  LUMP BIT CELL FIRST_FRACTION LIMIT BALANCE VALUE PAY_FEES CELLS BITS :
      ALLOWANCE (sent DEBIT NET MINE REST RESERVE | unread FINE | unpaid FINE)

attempts: one attempt of a send and the running amounts after it, by `attempt` and `finish`. A BOOK
is BALANCE FINES COLLECTED FORWARDING RESERVE CELLS BITS SKIPPED, a RESULT 0 for sent, 1 for skipped
or the code of the refusal, and NET REST what the message carries.

  LUMP BIT CELL FIRST_FRACTION LIMIT BIT_LIMIT DEPTH_LIMIT ALL_CELLS ALL_BITS BOOK VALUE PAY_FEES
      IGNORE_ERRORS CELLS BITS DEPTH ROOT_BITS : RESULT BOOK NET REST

rules.h, rules.rs: the same definition as source for the checkers (`Transfer/Printed.lean`).
-/
import Transfer.Block
import Transfer.Queue
import Transfer.Encoding
import Transfer.Pool
import Simplex.Quorum
import Simplex.Vote
import Transfer.Printed
import Transfer.Receive
import Transfer.Rent
import Transfer.Returned
import Transfer.Kept

open Simplex

def hashes : List Char := ['A', 'B', 'C']

def requests : List (SlotVote Char) :=
  hashes.map .notarize ++ hashes.map .finalize ++ [.skip]

def sequences : Nat → List (List (SlotVote Char))
  | 0 => [[]]
  | n + 1 => requests.flatMap fun v => (sequences n).map (v :: ·)

def showVote : SlotVote Char → String
  | .notarize h => s!"N{h}"
  | .finalize h => s!"F{h}"
  | .skip => "S"

def showVerdict : Verdict → String
  | .new => "new" | .same => "same" | .conflict => "conflict"

def decisionLines : List String :=
  ([1, 2, 3, 4].flatMap sequences).map fun vs =>
    " ".intercalate (vs.map showVote) ++ " : " ++
      " ".intercalate ((({} : SlotIndex Char).run vs).map showVerdict)

/-- The largest total weight the protocol admits. -/
def maxTotal : Nat := (2 ^ 64 - 1) / 3

def totals : List Nat :=
  ((List.range 65) ++ [97, 98, 99, 100, 101] ++
    ([31, 32, 53, 60, 62].flatMap fun k => [2 ^ k - 1, 2 ^ k, 2 ^ k + 1]) ++
    [maxTotal - 2, maxTotal - 1, maxTotal])

def around (x : Nat) : List Nat := [x - 1, x, x + 1]

def msgPrices : List Transfer.MsgPrices :=
  [⟨66667, 4369067, 436906667, 21845⟩, ⟨500000, 32768000, 3276800000, 21845⟩,
   ⟨0, 0, 0, 0⟩, ⟨0, 1, 65535, 65535⟩, ⟨7, 65537, 1, 1⟩, ⟨2 ^ 40 + 1, 2 ^ 33 - 1, 2 ^ 40 - 1, 32768⟩]

def forwardLines : List String :=
  msgPrices.flatMap fun p =>
    ([0, 1, 2, 3, 7, 64] ++ around 8192).flatMap fun cells =>
      ([0, 1, 7, 96, 848] ++ around 1023 ++ [65535, 65536] ++ around (2 ^ 21)).map fun bits =>
        let fee := p.forward ⟨cells, bits⟩
        s!"forward {p.lump} {p.bit} {p.cell} {p.firstFrac} {cells} {bits} : {fee} {p.first fee}"

def gasPrices : List Transfer.GasPrices :=
  [⟨100, 667, 436907⟩, ⟨100, 50000, 32768000⟩, ⟨0, 0, 1⟩, ⟨0, 0, 0⟩, ⟨1000, 5, 65535⟩,
   ⟨1, 1, 65537⟩, ⟨100, 2 ^ 40, 2 ^ 40 - 1⟩]

def gasLines : List String :=
  gasPrices.flatMap fun p =>
    ([0, 1, 2] ++ around 100 ++ around 1000 ++ [2558] ++ around 65536 ++ [1000000, 70000000]).map
      fun used => s!"gas {p.flatLimit} {p.flatPrice} {p.price} {used} : {p.fee used}"

def rentPrices : List Transfer.RentPrices :=
  [⟨0, 135⟩, ⟨1000, 500000⟩, ⟨0, 0⟩, ⟨1, 0⟩, ⟨65535, 65537⟩]

def rentLines : List String :=
  rentPrices.flatMap fun p =>
    [⟨0, 0⟩, ⟨1, 1⟩, ⟨1, 1023⟩, ⟨3, 1315⟩, ⟨65536, 2 ^ 26⟩].flatMap fun (s : Transfer.Size) =>
      [0, 1, 2, 65535, 65536, 86400, 2 ^ 31].map fun t =>
        s!"rent {p.bit} {p.cell} {s.cells} {s.bits} {t} : {p.due s t 0}"

def showTrial : Transfer.Trial → String
  | .sent debit net mine rest reserve => s!"sent {debit} {net} {mine} {rest} {reserve}"
  | .refused .unread fine => s!"unread {fine}"
  | .refused .unpaid fine => s!"unpaid {fine}"

/-- Cell limits, each with messages below, at and above it. -/
def limitedSizes : List (Nat × Transfer.Size) :=
  ([⟨0, 0⟩, ⟨1, 96⟩, ⟨3, 1315⟩, ⟨8192, 2 ^ 21⟩, ⟨8193, 2 ^ 21⟩].map fun s => (8192, s)) ++
    [(0, ⟨0, 0⟩), (0, ⟨1, 96⟩), (1, ⟨1, 96⟩), (1, ⟨3, 1315⟩), (100, ⟨100, 4096⟩), (100, ⟨102, 4096⟩)]

def settlementLines : List String :=
  msgPrices.flatMap fun p =>
    limitedSizes.flatMap fun (limit, s) =>
      let fee := p.forward s
      let look := p.look * s.cells
      [false, true].flatMap fun pay =>
        (([0, 1000000000, 2 ^ 120 - 1] ++ around look ++ around fee).eraseDups).flatMap fun value =>
          (([0, 2 ^ 121 - 1] ++ around look ++ around value ++ around (value + fee)).eraseDups).map
            fun balance =>
              let allowed := Transfer.allowance p.look limit (Transfer.lookFunds pay balance value)
              let trial := Transfer.settle p limit balance value pay s.cells s.bits
              s!"{p.lump} {p.bit} {p.cell} {p.firstFrac} {limit} {balance} {value} {pay.toNat} " ++
                s!"{s.cells} {s.bits} : {allowed} {showTrial trial}"

def showBook (b : Transfer.Book) : String :=
  s!"{b.balance} {b.fines} {b.collected} {b.forwarding} {b.reserve} {b.cells} {b.bits} {b.skipped}"

/-- One message of three cells against every limit, from an empty and from a used book. -/
def attemptLines : List String :=
  let books : List Transfer.Book := [⟨0, 0, 0, 0, 0, 0, 0, 0⟩, ⟨0, 7, 11, 13, 17, 19, 23, 2⟩]
  let root := 200
  (msgPrices.take 3).flatMap fun p =>
    [(3, 1315, 2), (0, 0, 0)].flatMap fun (cells, bits, depth) =>
      let fee := p.forward ⟨cells, bits⟩
      let fine := p.look * cells
      books.flatMap fun empty =>
        let exact : Transfer.Limits :=
          ⟨8192, bits, depth, empty.cells + cells + 1, empty.bits + bits + root⟩
        let limits := [exact, { exact with cells := 2 }, { exact with bits := bits - 1 },
          { exact with depth := depth - 1 }, { exact with allCells := empty.cells + cells },
          { exact with allBits := empty.bits + bits + root - 1 }]
        limits.eraseDups.flatMap fun l =>
          [(false, false), (false, true), (true, false), (true, true)].flatMap fun (pay, ignore) =>
            [fee - 1, fee, fee + 5].eraseDups.flatMap fun value =>
              let needed := if pay then value + fee else value
              [0, fine, needed - 1, needed, 2 ^ 121 - 1].eraseDups.map fun balance =>
                let book := { empty with balance }
                let given := s!"{p.lump} {p.bit} {p.cell} {p.firstFrac} {l.cells} {l.bits} " ++
                  s!"{l.depth} {l.allCells} {l.allBits} {showBook book} {value} {pay.toNat} " ++
                  s!"{ignore.toNat} {cells} {bits} {depth} {root} : "
                match Transfer.attempt p l book value pay ⟨cells, bits, depth, some root⟩ with
                | none => given ++ "none"
                | some e =>
                  let (after, result) := book.finish ignore e
                  let carried := match e with
                    | .sent _ net _ rest _ _ _ => s!"{net} {rest}"
                    | .refused _ _ => "0 0"
                  given ++ s!"{Transfer.Printed.Result.number result} {showBook after} {carried}"

def main (args : List String) : IO UInt32 := do
  match args with
  | ["decision-log"] => decisionLines.forM IO.println; return 0
  | ["quorum"] => totals.forM fun t => IO.println s!"{t} {threshold t}"; return 0
  | ["fees"] => (forwardLines ++ gasLines ++ rentLines).forM IO.println; return 0
  | ["rules.h"] => Transfer.Printed.cppFile.forM IO.println; return 0
  | ["rules.rs"] => Transfer.Printed.rustFile.forM IO.println; return 0
  | ["receive.h"] => (Transfer.Printed.cppOf "Receive" "receive_rules" Transfer.Printed.receiveRules).forM IO.println; return 0
  | ["rent.h"] => (Transfer.Printed.cppOf "Rent" "rent_rules" Transfer.Printed.rentRules).forM IO.println; return 0
  | ["rent.rs"] => (Transfer.Printed.rustOf "Rent" Transfer.Printed.rentRules).forM IO.println; return 0
  | ["receive.rs"] => (Transfer.Printed.rustOf "Receive" Transfer.Printed.receiveRules).forM IO.println; return 0
  | ["returned.h"] => (Transfer.Printed.cppOf "Returned" "returned_rules" Transfer.Printed.returnedRules).forM IO.println; return 0
  | ["returned.rs"] => (Transfer.Printed.rustOf "Returned" Transfer.Printed.returnedRules).forM IO.println; return 0
  | ["kept.h"] => (Transfer.Printed.cppOf "Kept" "kept_rules" Transfer.Printed.keptRules).forM IO.println; return 0
  | ["kept.rs"] => (Transfer.Printed.rustOf "Kept" Transfer.Printed.keptRules).forM IO.println; return 0
  | ["block.h"] => (Transfer.Printed.cppOf "Block" "block_rules" Transfer.Printed.blockRules).forM IO.println; return 0
  | ["encoding.h"] => (Transfer.Printed.cppOf "Encoding" "encoding_rules" Transfer.Printed.encodingRules).forM IO.println; return 0
  | ["encoding.rs"] => (Transfer.Printed.rustOf "Encoding" Transfer.Printed.encodingRules).forM IO.println; return 0
  | ["queue.h"] => (Transfer.Printed.cppOf "Queue" "queue_rules" Transfer.Printed.queueRules).forM IO.println; return 0
  | ["queue.rs"] => (Transfer.Printed.rustOf "Queue" Transfer.Printed.queueRules).forM IO.println; return 0
  | ["block.rs"] => (Transfer.Printed.rustOf "Block" Transfer.Printed.blockRules).forM IO.println; return 0
  | ["pool.h"] => (Transfer.Printed.cppOf "Pool" "pool_rules" Transfer.Pool.Printed.poolRules).forM IO.println; return 0
  | ["attempts"] => attemptLines.forM IO.println; return 0
  | ["settlement"] => settlementLines.forM IO.println; return 0
  | _ => IO.eprintln "usage: vectors decision-log | quorum | fees | settlement | attempts | rules.h | rules.rs | receive.h | receive.rs | rent.h | rent.rs | returned.h | returned.rs | kept.h | kept.rs | pool.h | block.h | block.rs | queue.h | queue.rs | encoding.h | encoding.rs"; return 2
