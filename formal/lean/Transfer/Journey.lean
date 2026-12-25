/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

A transfer from its first transaction to its last: sent, in transit, received, and returned if it
fails. The proofs over the source take one transaction at a time and assume things of what it starts
from: that balance and value fit an amount together, and what a message that came back looks like.
Here each of these follows from the transaction before.
-/
import Transfer.Extras

namespace Transfer

variable {A : Type}

/-! ### What the proofs over the source assume holds at every step -/

section Net

variable [DecidableEq A]

omit [DecidableEq A] in
theorem le_sum_map {B : Type} (f : B → Nat) : ∀ {l : List B} {b : B}, b ∈ l → f b ≤ (l.map f).sum
  | [], _, h => by cases h
  | c :: l, b, h => by
    simp only [List.map_cons, List.sum_cons]
    rcases List.mem_cons.1 h with rfl | h
    · omega
    · have := le_sum_map f h; omega

omit [DecidableEq A] in
/-- An account and a message on its way hold together no more than there is. -/
theorem Net.holds_within {n : Net A} {as : List A} {a : A} {m : Msg A} (ha : a ∈ as)
    (hm : m ∈ n.transit) : n.balance a + m.value + m.fwdFee ≤ n.total as := by
  have h1 := le_sum_map n.balance ha
  have h2 := le_sum_map Msg.held hm
  simp only [Net.total, Msg.held] at *
  omega

/-- **Balance and value fit.** If all the money of the network fits an amount at the start, then before
every transaction what an account holds and what a message brings fit one together. So the proofs over
the source, which assume this of the numbers they start from, speak of every transaction. -/
theorem Net.Path.fits {p : A → Prices A} (hp : ∀ a, (p a).Sane) {as : List A} (hn : as.Nodup)
    {m n : Net A} (h : Path p as m n) {limit : Nat} (all : m.total as < limit) {a : A} (ha : a ∈ as)
    {x : Msg A} (hx : x ∈ n.transit) : n.balance a + x.value < limit := by
  have := n.holds_within ha hx
  rw [h.conserves hp hn] at this
  omega

omit [DecidableEq A] in
/-- What one transaction sends: from the account that it is of, and if it came back it cannot do so
again. -/
theorem run_sends {p : Prices A} {self : A} {b : Nat} {m : Inbound A} {o : Observed A} {r : Outcome A}
    (h : run p self b m o = some r) {x : Msg A} (hx : r.out = some x) :
    x.src = self ∧ (x.bounced = true → x.bounce = false) := by
  have back {b remaining gas : Nat} {q : Msg A} {size : Size}
      (hy : (sendBack p self b remaining gas q size).2.2.2 = some x) :
      x.src = self ∧ (x.bounced = true → x.bounce = false) := by
    unfold sendBack at hy
    simp only at hy
    split at hy
    · cases hy
    · cases hy; exact ⟨rfl, fun _ => rfl⟩
  have out {b : Nat} {s : Send A} (hy : (send p self b s).2.2.2 = some x) :
      x.src = self ∧ (x.bounced = true → x.bounce = false) := by
    unfold send at hy
    simp only at hy
    split at hy <;> split at hy <;> first
      | (cases hy; done)
      | (cases hy; exact ⟨rfl, fun e => (Bool.false_ne_true e).elim⟩)
  unfold run at h
  split at h
  · cases h
  · simp only at h
    split at h
    · cases h
    · cases m with
      | external size => cases h
      | internal q =>
        simp only [Nat.not_lt_zero, ite_false] at h
        split at h <;> cases h
        · exact back hx
        · cases hx
    · split at h
      · cases h
      · split at h
        · cases h; cases hx
        · split at h <;> cases h
          · exact back hx
          · cases hx
    · split at h
      · cases h
      · cases h; cases hx
    · split at h
      · cases h
      · cases h; exact out hx

/-- **What came back does not come back again**, at any point of any run. -/
theorem Net.Path.returned_once {p : A → Prices A} {as : List A} {m n : Net A} (h : Path p as m n)
    (start : ∀ x ∈ m.transit, x.bounced = true → x.bounce = false) :
    ∀ x ∈ n.transit, x.bounced = true → x.bounce = false := by
  induction h with
  | refl => exact start
  | step _ s ih =>
    intro x hx
    cases s with
    | external _ hr =>
      rcases List.mem_append.1 hx with new | old
      · exact (run_sends hr (Option.mem_toList.1 new)).2
      · exact ih x old
    | deliver _ ht hr =>
      rcases List.mem_append.1 hx with new | old
      · exact (run_sends hr (Option.mem_toList.1 new)).2
      · refine ih x ?_
        rw [ht]
        rcases List.mem_append.1 old with l | r
        · exact List.mem_append.2 (.inl l)
        · exact List.mem_append.2 (.inr (List.mem_cons_of_mem _ r))

end Net

/-! ### There and back

Here with every charge that the proofs over the source know: rent that is not covered, a fine of the
actions, and any price of the way back. -/

/-- A message that may not bounce, as one that came back, sends nothing when it fails. -/
theorem received_sends_nothing {p : Prices A} {self : A} {balance rent : Nat} {m : Msg A}
    {gas fine : Nat} {returned : Bool} {size : Size} {r : Received A} (hm : m.bounce = false)
    (h : received p self balance rent m gas fine returned size = some r) : r.out = none := by
  unfold received at h
  simp only [fund, hm, Bool.false_and, Bool.false_eq_true, ite_false] at h
  split at h <;> cases h
  rfl

/-- An account takes a message, sends none, and ends with `after`: its contract succeeds with it, or fails
and nothing goes back. -/
inductive Stays (p : Prices A) (self : A) (balance : Nat) (x : Msg A) : Nat → Nat → Prop
  | succeeds {rent gas fee : Nat} {s : Succeeded} (h : succeeded p balance rent x gas 0 fee = some s) :
      Stays p self balance x s.balance s.fees
  | fails {rent gas fine : Nat} {returned : Bool} {size : Size} {r : Received A}
      (h : received p self balance rent x gas fine returned size = some r) (none_back : r.out = none) :
      Stays p self balance x r.balance r.fees

theorem Stays.conserves {p : Prices A} (hp : p.Sane) {self : A} {balance after fees : Nat} {x : Msg A}
    (h : Stays p self balance x after fees) : balance + x.value = after + fees := by
  cases h with
  | succeeds h =>
    have h1 := succeeded_conserves h
    rename_i s
    have none_sent : s.sent = 0 := by
      unfold succeeded at h
      split at h
      · cases h
      · split at h <;> cases h
        rfl
    omega
  | fails h none_back =>
    have h1 := received_conserves hp h
    rw [none_back] at h1
    simpa only [heldBy, Nat.add_zero] using h1

/-- A message that came back stays wherever it fails: nothing need be assumed of it. -/
theorem returned_stays {p : Prices A} {self : A} {balance rent : Nat} {x : Msg A}
    {gas fine : Nat} {returned : Bool} {size : Size} {r : Received A} (hx : x.bounce = false)
    (h : received p self balance rent x gas fine returned size = some r) :
    Stays p self balance x r.balance r.fees :=
  .fails h (received_sends_nothing hx h)

/-- **A transfer that fails, over all of its steps.** The sender ended its transaction with `left` and
put `m` on its way; the receiver, another account, could not use it and sent `x` back; the sender took
`x`. Then `x` goes to the sender, cannot come back again, and is what came less gas, fine and the price
of the way. The receiver has lost its rent and nothing else. Of both accounts together only fees are gone:
the rest of the forwarding fee of `m`, those of the receiver, the rest of the fee of `x`, and those of
the last transaction. -/
theorem there_and_back {p q : Prices A} (hp : p.Sane) (hq : q.Sane) {sender receiver : A}
    {left held rent gas fine after last : Nat} {returned : Bool} {size : Size} {m x : Msg A}
    {r : Received A} (hm : m.src = sender)
    (there : received q receiver held rent m gas fine returned size = some r) (hx : r.out = some x)
    (back : Stays p sender left x after last) :
    x.dst = sender ∧ x.bounce = false ∧ x.bounced = true ∧
    x.value + (q.route sender).forward size + gas + fine = m.value ∧
    r.balance = held - r.rentFee ∧
    left + held + m.held = after + r.balance + (m.fwdFee + r.fees + x.fwdFee + last) := by
  have ⟨hv, hd, _, hb, hd'⟩ := returned_within_value there hx
  have h1 := received_conserves hq there
  have h2 := back.conserves hp
  have sent : r.bounce = .sent := by
    unfold received at there
    split at there
    · cases there
    · simp only at there
      split at there
      · cases there
      · split at there
        · cases there
          simp only [sendBack] at hx ⊢
          split at hx
          · cases hx
          · rename_i short; simp only [short, ite_false]
        · cases there; cases hx
  have ⟨h3, _⟩ := bounced_restores there sent
  rw [hx] at h1
  simp only [heldBy, Msg.held] at *
  subst hm
  exact ⟨hd, hb, hd', by omega, h3, by omega⟩

/-- **The same to oneself.** The receiver starts from what the sender was left with, and the sender from
what the receiver was left with: one account loses the fees and its rent. -/
theorem there_and_back_to_oneself {p : Prices A} (hp : p.Sane) {self : A}
    {left rent gas fine after last : Nat} {returned : Bool} {size : Size} {m x : Msg A}
    {r : Received A} (there : received p self left rent m gas fine returned size = some r)
    (hx : r.out = some x) (back : Stays p self r.balance x after last) :
    left + m.held = after + (m.fwdFee + r.fees + x.fwdFee + last) := by
  have ⟨_, _, _, hb, _⟩ := returned_within_value there hx
  have h1 := received_conserves hp there
  have h2 := back.conserves hp
  rw [hx] at h1
  simp only [heldBy, Msg.held] at *
  omega

/-- **A failed transfer from the first transaction to the last.** The sender had `had`, took a message
from outside and sent `m`; the receiver, another account, could not use it and sent `x` back; the
sender took `x`. All that the two accounts have lost are the fees of the three transactions and what was
left of the two forwarding fees. -/
theorem failed_transfer {p q : Prices A} (hp : p.Sane) (hq : q.Sane) {sender receiver : A}
    {had held rent gas fine after last : Nat} {returned : Bool} {size sizeIn : Size} {o : Observed A}
    {s : Outcome A} {m x : Msg A} {r : Received A}
    (first : run p sender had (.external sizeIn) o = some s) (hm : s.out = some m)
    (there : received q receiver held rent m gas fine returned size = some r) (hx : r.out = some x)
    (back : Stays p sender s.balance x after last) :
    had + held = after + r.balance + (s.fees + m.fwdFee + r.fees + x.fwdFee + last) := by
  have h1 := run_conserves hp first
  have ⟨_, _, _, _, _, h2⟩ := there_and_back hp hq (run_sends first hm).1 there hx back
  rw [hm] at h1
  simp only [heldBy, Inbound.credit] at h1
  omega

/-- **A transfer that arrives and stays**, whether the receiver's contract succeeds with it or fails
without sending it back. -/
theorem arrived_transfer {p q : Prices A} (hp : p.Sane) (hq : q.Sane) {sender receiver : A}
    {had held after last : Nat} {sizeIn : Size} {o : Observed A} {s : Outcome A} {m : Msg A}
    (first : run p sender had (.external sizeIn) o = some s) (hm : s.out = some m)
    (there : Stays q receiver held m after last) :
    m.src = sender ∧ had + held = s.balance + after + (s.fees + m.fwdFee + last) := by
  have h1 := run_conserves hp first
  have h2 := there.conserves hq
  rw [hm] at h1
  simp only [heldBy, Inbound.credit, Msg.held] at h1
  exact ⟨(run_sends first hm).1, by omega⟩

/-- **Another currency comes back whole.** Of the `had` that the sender had, `came` went with a message that the receiver
sent back: all of it comes back, and when the sender has received it, it has `had` again. -/
theorem whole_again {p q : Prices A} {sender receiver : A} {had came held left rent gas fine rent' gas' fine' h : Nat}
    {returned returned' : Bool} {size size' : Size} {m x : Msg A} {r r' : Received A} (_ : came ≤ had)
    (there : received q receiver held rent m gas fine returned size = some r) (hx : r.out = some x)
    (back : received p sender left rent' x gas' fine' returned' size' = some r') :
    (carried r.bounce h came).back = came ∧
      (carried r'.bounce (had - came) (carried r.bounce h came).back).kept = had := by
  have h1 := back_has_a_message there h came
  rw [hx] at h1
  simp only [Option.isSome_some, ite_true] at h1
  have ⟨_, _, _, hb, _⟩ := returned_within_value there hx
  have none := received_sends_nothing hb back
  have h2 := back_has_a_message back (had - came) came
  rw [none] at h2
  have h3 := carried_conserves r'.bounce (had - came) came
  have h4 : (carried r'.bounce (had - came) came).sent = 0 := by cases r'.bounce <;> rfl
  simp only [Option.isSome_none, Bool.false_eq_true, ite_false] at h2
  rw [h1]
  exact ⟨rfl, by omega⟩

end Transfer
