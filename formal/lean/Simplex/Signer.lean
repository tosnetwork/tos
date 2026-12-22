/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The decision log and the protocol, joined: what the log proves is what the protocol assumes.
-/
import Simplex.Journal
import Simplex.Protocol

namespace Simplex

variable {H : Type}

/-- A validator that signs only through its decision log never signs two conflicting votes, over
all its restarts. -/
theorem log_never_signs_conflict {n : Journal.Node (Vote H)}
    (h : Journal.Reachable Conflict n) {u v : Vote H} (hu : n.signed u) (hv : n.signed v) :
    ¬ Conflict u v :=
  Journal.never_signs_conflict Conflict.irrefl (fun _ _ => Conflict.symm) h hu hv

/-- **The assumption of the protocol is met.** When the votes of `i` are those its log signed, and
the log admits a further vote `v` for signature, `v` is free of conflicts in the sense
`System.Step` requires. -/
theorem log_admits_free {Y : System H} {S : Y.State} {i : Fin Y.committee.n}
    {n : Journal.Node (Vote H)} (h : Journal.Reachable Conflict n)
    (hS : ∀ u, S i u → n.signed u) {v : Vote H} (hr : n.stopped = false) (hk : n.known v) :
    System.Free S i v := fun u hu =>
  log_never_signs_conflict (h.step (.sign hr hk)) (.inl (hS u hu)) (.inr rfl)

end Simplex
