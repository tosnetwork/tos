/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Prints the vectors that hold the nodes to the proved rules (`../vectors/*.txt`).

decision-log: every sequence of one to four votes in one slot, over the candidate hashes A, B
and C, with the verdict on each vote. A slot takes at most two decisions, so four requests reach
every state of the index and put every request to it. The index only compares hashes for
equality, so three of them stand for any number.

quorum: thresholds at the small totals, around powers of two and at the ends of the weight range.
-/
import Simplex.Quorum
import Simplex.Vote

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

def main (args : List String) : IO UInt32 := do
  match args with
  | ["decision-log"] => decisionLines.forM IO.println; return 0
  | ["quorum"] => totals.forM fun t => IO.println s!"{t} {threshold t}"; return 0
  | _ => IO.eprintln "usage: vectors decision-log | quorum"; return 2
