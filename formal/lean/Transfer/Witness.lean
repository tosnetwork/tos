/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The assumptions of the theorems in `Transfers.lean` can be met: one transfer followed from the
wallet to its end on each main path, with the basechain prices of the replay's configuration. Each
transaction takes the message that the one before it sent. The replay covers more paths: refusals,
other send modes, unpaid rent and a bounce without funds.
-/
import Transfer.Transfers

namespace Transfer.Witness

def prices : Prices Bool :=
  let msg : MsgPrices := ⟨66667, 4369067, 436906667, 21845⟩
  ⟨msg, fun _ => msg, ⟨100, 667, 436907⟩⟩

def coin : Nat := 1000000000

/-- The wallet, `false`, has 50 coins and is asked to send. -/
def wallet (dst : Bool) (value : Nat) (bounce : Bool) : Option (Outcome Bool) :=
  run prices false (50 * coin) (.external ⟨1, 848⟩)
    ⟨900, .done 2558 (some ⟨dst, value, bounce, true, true, ⟨1, 96⟩⟩), ⟨0, 0⟩⟩

/-- Account `self` with `balance` takes the message that `before` sent. -/
def deliver (self : Bool) (balance : Nat) (c : Compute Bool) (before : Option (Outcome Bool)) :
    Option (Outcome Bool) := do
  let m ← (← before).out
  if m.dst = self then run prices self balance (.internal m) ⟨900, c, ⟨0, 0⟩⟩ else none

def after (r : Option (Outcome Bool)) : Nat := (r.map (·.balance)).getD 0
def shape (r : Option (Outcome Bool)) : Option (Action × Bounce × Option Bool) :=
  r.map fun r => (r.action, r.bounce, r.out.map (·.dst))

example : Covers prices (50 * coin) ⟨1, 848⟩ 900 2558 := by unfold Covers; decide

/-- Sent and received. -/
example : let sent := wallet true coin true
    shape sent = some (.sent, .none, some true) ∧
    shape (deliver true (5 * coin) (.done 62 none) sent) = some (.none, .none, none) := by decide

/-- To oneself: the receiver starts from the balance the sender ended with. -/
example : let sent := wallet false coin true
    shape sent = some (.sent, .none, some false) ∧
    shape (deliver false (after sent) (.done 62 none) sent) = some (.none, .none, none) := by decide

/-- Not enough money. -/
example : shape (wallet true (1000 * coin) true) = some (.ignored, .none, none) := by decide

/-- Failed, sent back and received by the sender, for a contract that fails and for none. -/
example : ∀ c ∈ [Compute.failed 120, .skipped],
    let sent := wallet true coin true
    let back := deliver true (5 * coin) c sent
    shape back = some (.none, .sent, some false) ∧
    shape (deliver false (after sent) (.done 62 none) back) = some (.none, .none, none) := by
  intro c hc
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl <;> decide

/-- Failed and kept. -/
example : shape (deliver true (5 * coin) (.failed 120) (wallet true coin false)) =
    some (.none, .none, none) := by decide

end Transfer.Witness
