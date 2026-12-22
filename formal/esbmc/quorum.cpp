/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// Proofs over tos/quorum.h itself, for every 64-bit weight. Run by formal/check.sh, once as
// the header compiles on a 64-bit target and once with TOS_QUORUM_FORCE_PORTABLE.
#include <cassert>
#include <cstdint>

#include "tos/quorum.h"

extern "C" std::uint64_t nondet_ulong();
extern "C" void __ESBMC_assume(bool);

using u64 = std::uint64_t;
using u128 = __uint128_t;

// The threshold is the least weight that is at least two thirds of the total.
extern "C" void threshold_is_least_two_thirds() {
  u64 total = nondet_ulong();
  u64 threshold = tos::quorum_threshold(total);
  assert(u128{threshold} * 3 >= u128{total} * 2);
  assert(threshold == 0 || u128{threshold - 1} * 3 < u128{total} * 2);
  assert(threshold <= total);
}

// has_quorum and quorum_threshold are the same test.
extern "C" void has_quorum_meets_threshold() {
  u64 signed_weight = nondet_ulong();
  u64 total = nondet_ulong();
  assert(tos::has_quorum(signed_weight, total) == (u128{signed_weight} * 3 >= u128{total} * 2));
  assert(tos::has_quorum(signed_weight, total) == (signed_weight >= tos::quorum_threshold(total)));
}

// Both ways to compute the threshold agree.
extern "C" void portable_threshold_agrees() {
  u64 total = nondet_ulong();
  assert(tos::quorum_threshold(total) == tos::quorum_threshold_portable(total));
}

// Two quorums overlap in more weight than a Byzantine third.
extern "C" void quorums_overlap_beyond_a_third() {
  u64 total = nondet_ulong();
  u64 byzantine = nondet_ulong();
  __ESBMC_assume(u128{byzantine} * 3 < total);
  assert(u128{byzantine} + total < u128{tos::quorum_threshold(total)} * 2);
}

// From a sum within the cap, a weight is added exactly or refused, and the sum stays within the
// cap. Every sum starts at zero, so by induction every accepted sum is exact.
extern "C" void weights_add_exactly_or_not_at_all() {
  u64 sum = nondet_ulong();
  u64 weight = nondet_ulong();
  __ESBMC_assume(sum <= tos::kMaxTotalValidatorWeight);
  u64 before = sum;
  bool admissible = weight != 0 && u128{before} + weight <= tos::kMaxTotalValidatorWeight;
  assert(tos::checked_add_validator_weight(sum, weight) == admissible);
  assert(sum == (admissible ? before + weight : before));
}
