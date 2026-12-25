/-
Copyright (c) 2026, TOS Blockchain Teams
SPDX-License-Identifier: LGPL-2.0-or-later

The theorems `formal/README.md` claims. `formal/check.py` runs this file and refuses any axiom
beyond Lean's three standard ones, `sorry` in particular.
-/
import Simplex
import Transfer

#print axioms Simplex.threshold_le_iff
#print axioms Simplex.Committee.Quorum.honest_member
#print axioms Simplex.SlotIndex.check_same_iff
#print axioms Simplex.SlotIndex.check_conflict_iff
#print axioms Simplex.SlotIndex.Consistent.apply
#print axioms Simplex.System.agreement
#print axioms Simplex.System.finalized_unique
#print axioms Simplex.System.finalized_not_skipped
#print axioms Simplex.System.notarized_extends
#print axioms Simplex.System.can_skip
#print axioms Simplex.System.slot_settles
#print axioms Simplex.System.parent_exists
#print axioms Simplex.Journal.never_signs_conflict
#print axioms Simplex.Journal.signed_is_durable
#print axioms Simplex.Journal.forgetting_is_unsafe
#print axioms Simplex.log_admits_free
#print axioms Simplex.Trace.valid_reachable
#print axioms Simplex.Witness.finalizes_two_slots
#print axioms Simplex.Witness.one_third_breaks_safety
#print axioms Simplex.Witness.two_ready_parents
#print axioms Simplex.Release.released_is_stored
#print axioms Simplex.Release.released_once
#print axioms Simplex.Release.released_never_conflict
#print axioms Simplex.Release.release_happens
#print axioms Simplex.Release.early_release_is_unsafe
#print axioms Transfer.run_conserves
#print axioms Transfer.Net.Step.conserves
#print axioms Transfer.Net.Path.conserves
#print axioms Transfer.Net.Path.settled
#print axioms Transfer.transfer_sent
#print axioms Transfer.transfer_sent_from_value
#print axioms Transfer.transfer_unfunded
#print axioms Transfer.refused_import
#print axioms Transfer.refused_contract
#print axioms Transfer.refused_absent
#print axioms Transfer.transfer_received
#print axioms Transfer.transfer_bounced
#print axioms Transfer.transfer_kept
#print axioms Transfer.allowance_unique
#print axioms Transfer.fine_within_funds
#print axioms Transfer.unread_is_unpaid
#print axioms Transfer.settle_is_send
#print axioms Transfer.stopped_reader_decides
#print axioms Transfer.Printed.settle_is_printed
#print axioms Transfer.Printed.first_within_fee
#print axioms Transfer.attempt_is_send
#print axioms Transfer.attempt_sound
#print axioms Transfer.finish_conserves
#print axioms Transfer.firstEnd_is_first
#print axioms Transfer.reserve_is_the_fine
#print axioms Transfer.stopped_is_send
#print axioms Transfer.size_comes_first
#print axioms Transfer.Printed.attempt_is_printed
#print axioms Transfer.Printed.finish_is_printed
#print axioms Transfer.payer_is_kept
#print axioms Transfer.changed_has_nothing
#print axioms Transfer.extras_are_kept
#print axioms Transfer.active_is_not_deleted
#print axioms Transfer.fate_is_monotone
#print axioms Transfer.Printed.fate_is_printed
#print axioms Transfer.received_is_run
#print axioms Transfer.received_is_skipped
#print axioms Transfer.received_conserves
#print axioms Transfer.bounced_restores
#print axioms Transfer.returned_within_value
#print axioms Transfer.Printed.received_is_printed
#print axioms Transfer.Printed.importing_is_printed
#print axioms Transfer.body_fits
#print axioms Transfer.always_fits
#print axioms Transfer.told_in_root
#print axioms Transfer.short_may_leave
#print axioms Transfer.Printed.form_is_printed
#print axioms Transfer.Printed.body_is_printed
#print axioms Transfer.Printed.inside_is_printed
#print axioms Transfer.nothing_is_lost
#print axioms Transfer.way_back
#print axioms Transfer.active_is_kept
#print axioms Transfer.told_is_kept
#print axioms Transfer.kept_again
#print axioms Transfer.Printed.kept_is_printed
#print axioms Transfer.Printed.told_is_printed
#print axioms Transfer.succeeded_conserves
#print axioms Transfer.succeeded_is_run
#print axioms Transfer.succeeded_is_send
#print axioms Transfer.Printed.succeeded_is_printed
#print axioms Transfer.carried_conserves
#print axioms Transfer.carriedOn_conserves
#print axioms Transfer.back_has_a_message
#print axioms Transfer.deleted_held_none
#print axioms Transfer.Printed.carried_is_printed
#print axioms Transfer.Printed.due_eq
#print axioms Transfer.Printed.gasFee_eq
#print axioms Transfer.charged_is_accrued
#print axioms Transfer.accrued_is_due
#print axioms Transfer.accrued_split
#print axioms Transfer.Printed.rent_is_printed
