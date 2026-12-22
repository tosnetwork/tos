/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Every path is reached: one concrete run for each, with the prices of the basechain. The assumptions
of the theorems in `Transfers.lean` can therefore be met.
-/
import Transfer.Transfers

namespace Transfer.Witness

def prices : Prices Bool :=
  let msg : MsgPrices := ⟨66666, 4369067, 436906667, 21845⟩
  ⟨msg, fun _ => msg, ⟨100, 500, 327680⟩⟩

def coin : Nat := 1000000000
def transfer (dst : Bool) (value : Nat) : Send Bool := ⟨dst, value, true, true, true, ⟨1, 96⟩⟩
def sent (dst bounce : Bool) : Msg Bool := ⟨false, dst, coin, 50000, bounce, false⟩

def shape (r : Option (Outcome Bool)) : Option (Action × Bounce × Option Bool) :=
  r.map fun r => (r.action, r.bounce, r.out.map (·.dst))

/-- The wallet, `false`, holds 50 coins and is asked to send. -/
def wallet (s : Send Bool) := run prices false (50 * coin) (.external ⟨3, 1064⟩) ⟨900, .done 2558 (some s), ⟨0, 0⟩⟩
/-- Account `to` holds 5 coins and takes one more. -/
def receiver (to bounce : Bool) (c : Compute Bool) := run prices to (5 * coin) (.internal (sent to bounce)) ⟨900, c, ⟨0, 0⟩⟩

example : shape (wallet (transfer true coin)) = some (.sent, .none, some true) := by decide
example : shape (wallet (transfer false coin)) = some (.sent, .none, some false) := by decide
example : shape (wallet (transfer true (1000 * coin))) = some (.ignored, .none, none) := by decide
example : shape (receiver true true (.done 62 none)) = some (.none, .none, none) := by decide
example : shape (receiver false true (.done 62 none)) = some (.none, .none, none) := by decide
example : shape (receiver true true (.failed 80)) = some (.none, .sent, some false) := by decide
example : shape (receiver true true .skipped) = some (.none, .sent, some false) := by decide
example : shape (receiver true false (.failed 80)) = some (.none, .none, none) := by decide

example : Covers prices (50 * coin) ⟨3, 1064⟩ 900 2558 := by unfold Covers; decide

end Transfer.Witness
