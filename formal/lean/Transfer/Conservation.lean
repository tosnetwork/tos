/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

Money is neither made nor lost: first in one transaction, then over every run of a network of
accounts with any number of messages in transit.
-/
import Transfer.Rules

namespace Transfer

variable {A : Type}

/-- Prices under which a forwarding fee is split into two parts of itself. -/
def Prices.Sane (p : Prices A) : Prop := ∀ a, (p.route a).firstFrac ≤ 65536

theorem first_le (p : MsgPrices) (hp : p.firstFrac ≤ 65536) (fee : Nat) : p.first fee ≤ fee := by
  unfold MsgPrices.first
  exact Nat.div_le_of_le_mul (by rw [Nat.mul_comm 65536]; exact Nat.mul_le_mul_left _ hp)

theorem fund_conserves {p : Prices A} {b rent : Nat} {m : Inbound A} {f : Funded}
    (h : fund p b rent m = some f) :
    b + m.credit = f.balance + f.importFee + f.rentFee ∧ f.remaining ≤ f.balance := by
  unfold fund at h
  cases m with
  | external size =>
    simp only [Inbound.credit] at *
    split at h
    · cases h
    · cases h; simp only; omega
  | internal m =>
    simp only [Inbound.credit] at *
    split at h <;> cases h <;> simp only <;> omega

theorem fine_le (p : MsgPrices) (s : Size) (funds : Nat) : p.fine s funds ≤ funds := by
  unfold MsgPrices.fine
  exact Nat.le_trans (Nat.mul_le_mul_left _ (Nat.min_le_right _ _)) (Nat.mul_div_le _ _)

theorem send_conserves {p : Prices A} (hp : p.Sane) (self : A) (b : Nat) (s : Send A) :
    b = (send p self b s).1 + (send p self b s).2.1 + heldBy (send p self b s).2.2.2 := by
  have hf := first_le _ (hp s.dst) ((p.route s.dst).forward s.size)
  unfold send
  cases hs : s.payFees <;> simp only [Bool.not_true, Bool.not_false, Bool.false_and,
    Bool.true_and, Bool.false_or, Bool.or_eq_true, decide_eq_true_eq, ite_true, ite_false,
    Bool.false_eq_true]
  all_goals
    split
    · have := fine_le (p.route s.dst) s.size b
      have := fine_le (p.route s.dst) s.size (min b s.value)
      simp only [heldBy]; omega
    · simp only [heldBy, Msg.held]; omega

theorem sendBack_conserves {p : Prices A} (hp : p.Sane) (self : A) {b remaining gas : Nat}
    (hb : remaining ≤ b + gas) (m : Msg A) (size : Size) :
    b = (sendBack p self b remaining gas m size).1 + (sendBack p self b remaining gas m size).2.1 +
      heldBy (sendBack p self b remaining gas m size).2.2.2 := by
  have hf := first_le _ (hp m.src) ((p.route m.src).forward size)
  unfold sendBack
  simp only
  split
  · simp [heldBy]
  · simp only [heldBy, Msg.held]; omega

/-- **One transaction conserves money.** The balance and the credited value become the new balance,
the message sent and the fees; each fee is counted once. -/
theorem run_conserves {p : Prices A} (hp : p.Sane) {self : A} {b : Nat} {m : Inbound A}
    {o : Observed A} {r : Outcome A} (h : run p self b m o = some r) :
    b + m.credit = r.balance + heldBy r.out + r.fees := by
  unfold run at h
  split at h
  · cases h
  · rename_i f hf
    have ⟨hc, hr⟩ := fund_conserves hf
    simp only at h
    split at h
    · cases h
    · -- skipped
      cases m with
      | external size => cases h
      | internal m =>
        simp only [Nat.not_lt_zero, ite_false, Nat.sub_zero] at h
        split at h
        · cases h
          have := sendBack_conserves hp self (b := f.balance) (remaining := f.remaining)
            (gas := 0) (by omega) m o.bounceSize
          simp only [Outcome.fees]; omega
        · cases h; simp only [heldBy, Outcome.fees]; omega
    · -- failed
      rename_i used _
      split at h
      · cases h
      · split at h
        · cases h; simp only [heldBy, Outcome.fees]; omega
        · split at h
          · cases h
            have := sendBack_conserves hp self (b := f.balance - p.gas.fee used)
              (remaining := f.remaining) (gas := p.gas.fee used) (by omega) (by assumption)
              o.bounceSize
            simp only [Outcome.fees]; omega
          · cases h; simp only [heldBy, Outcome.fees]; omega
    · split at h
      · cases h
      · cases h; simp only [heldBy, Outcome.fees]; omega
    · rename_i used s _
      split at h
      · cases h
      · cases h
        have := send_conserves hp self (f.balance - p.gas.fee used) s
        simp only [Outcome.fees]; omega

/-! ### A network of accounts -/

/-- Balances by address, messages in transit, and the fees that left both. An address has one
balance, so a transfer to oneself is one account and not two. -/
structure Net (A : Type) where
  balance : A → Nat
  transit : List (Msg A)
  fees : Nat

variable [DecidableEq A]

def update (f : A → Nat) (a : A) (x : Nat) : A → Nat := fun b => if b = a then x else f b

/-- Money at the addresses `as`, in transit and in fees. -/
def Net.total (as : List A) (n : Net A) : Nat :=
  (as.map n.balance).sum + (n.transit.map Msg.held).sum + n.fees

def Net.apply (n : Net A) (self : A) (r : Outcome A) (rest : List (Msg A)) (arrived : Nat) : Net A :=
  ⟨update n.balance self r.balance, r.out.toList ++ rest, n.fees + arrived + r.fees⟩

/-- One transaction of an account of `as`: on an external message, or on any message in transit,
in any order. Each account has the prices of its own chain. On delivery the rest of the forwarding
fee is taken out of transit. -/
inductive Net.Step (p : A → Prices A) (as : List A) : Net A → Net A → Prop
  | external {n self size o r} (ha : self ∈ as) (h : run (p self) self (n.balance self) (.external size) o = some r) :
      Step p as n (n.apply self r n.transit 0)
  | deliver {n m before after o r} (ha : m.dst ∈ as) (ht : n.transit = before ++ m :: after)
      (h : run (p m.dst) m.dst (n.balance m.dst) (.internal m) o = some r) :
      Step p as n (n.apply m.dst r (before ++ after) m.fwdFee)

inductive Net.Path (p : A → Prices A) (as : List A) : Net A → Net A → Prop
  | refl (n) : Path p as n n
  | step {l m n} (h : Path p as l m) (s : Step p as m n) : Path p as l n

theorem sum_update {f : A → Nat} {a : A} {x : Nat} :
    ∀ {as : List A}, as.Nodup → a ∈ as →
      ((as.map (update f a x)).sum + f a = (as.map f).sum + x)
  | [], _, h => by cases h
  | b :: l, hn, h => by
    have ⟨hb, hl⟩ := List.nodup_cons.1 hn
    simp only [List.map_cons, List.sum_cons]
    by_cases hab : a = b
    · subst hab
      have : l.map (update f a x) = l.map f :=
        List.map_congr_left fun c hc => by
          have : c ≠ a := fun e => hb (e ▸ hc)
          simp [update, this]
      simp only [this, update, ite_true]; omega
    · have := sum_update (x := x) (f := f) hl ((List.mem_cons.1 h).resolve_left hab)
      have hba : update f a x b = f b := by simp [update, Ne.symm hab]
      rw [hba]; omega

omit [DecidableEq A] in
theorem sum_toList (o : Option (Msg A)) : (o.toList.map Msg.held).sum = heldBy o := by
  cases o <;> simp [heldBy]

/-- **Every step conserves money.** -/
theorem Net.Step.conserves {p : A → Prices A} (hp : ∀ a, (p a).Sane) {as : List A} (hn : as.Nodup) {m n : Net A}
    (h : Step p as m n) : n.total as = m.total as := by
  cases h with
  | external ha h =>
    have h1 := run_conserves (hp _) h
    rename_i self size o r
    have h2 := sum_update (f := m.balance) (x := r.balance) hn ha
    simp only [Net.total, Net.apply, List.map_append, List.sum_append, sum_toList]
    simp only [Inbound.credit] at h1
    omega
  | deliver ha ht h =>
    have h1 := run_conserves (hp _) h
    rename_i msg before after o r
    have h2 := sum_update (f := m.balance) (x := r.balance) hn ha
    simp only [Net.total, Net.apply, ht, List.map_append, List.sum_append, sum_toList,
      List.map_cons, List.sum_cons]
    simp only [Inbound.credit, Msg.held] at *
    omega

/-- **Every run conserves money**, whatever the order of delivery. -/
theorem Net.Path.conserves {p : A → Prices A} (hp : ∀ a, (p a).Sane) {as : List A} (hn : as.Nodup) {m n : Net A}
    (h : Path p as m n) : n.total as = m.total as := by
  induction h with
  | refl => rfl
  | step _ s ih => rw [s.conserves hp hn, ih]

/-- When nothing is left in transit, the accounts together have lost exactly the fees. For a
transfer to oneself `as` is one address: its loss is the fees and nothing else. -/
theorem Net.Path.settled {p : A → Prices A} (hp : ∀ a, (p a).Sane) {as : List A} (hn : as.Nodup) {m n : Net A}
    (h : Path p as m n) (hm : m.transit = []) (hm' : m.fees = 0) (ht : n.transit = []) :
    (as.map m.balance).sum = (as.map n.balance).sum + n.fees := by
  have := h.conserves hp hn
  simp only [Net.total, hm, hm', ht, List.map_nil, List.sum_nil] at this
  omega

end Transfer
