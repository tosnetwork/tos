/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>
#include <utility>

#include "block/send-settlement.h"

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();

namespace td {
using uint64 = std::uint64_t;
}

using namespace block::settlement;

struct Ref {
  Amount value;
  bool missing;
  bool is_null() const {
    return missing;
  }
};

// Model a fresh integer import or a failed conversion.
static bool failed_import;
static Ref amount(Amount x) {
  const bool missing = nondet_bool();
  failed_import |= missing;
  return {x, missing};
}

struct Output {
  unsigned count, message;
  void push_back(unsigned x) {
    ++count;
    message = x;
  }
};

struct Phase {
  struct {
    Ref tomis;
  } remaining_balance;
  Ref action_fine, total_action_fees, total_fwd_fees, fail_action_fine;
  td::uint64 tot_msg_bits, tot_msg_cells;
  int skipped_actions, msgs_created;
  td::uint64 end_lt;
  Output out_msgs;
};

struct Choice {
  bool ignore_errors;
};

struct Outcome {
  bool handled;
  int code;
  Outcome() : handled(false), code(-1) {
  }
  Outcome(int n) : handled(true), code(n) {
  }
};

// check.py extracts this entire tail directly from the production retry lambda.
static Outcome publish(Phase& ap, Book before, Choice d, Ending end, unsigned packed) {
#include <publication.inc>
}

static Amount arbitrary() {
  return Amount{nondet_ulong()} << 64 | nondet_ulong();
}

extern "C" void publication() {
  const auto time = nondet_ulong();
  if (time == ~td::uint64{0})
    return;
  Book before{};
  before.balance = arbitrary();
  Phase ap{};
  ap.end_lt = time;
  ap.remaining_balance.tomis.value = before.balance;
  const Choice d{nondet_bool()};
  const auto code = nondet_bool()   ? Code::sent
                    : nondet_bool() ? Code::too_big
                    : nondet_bool() ? Code::unpaid
                                    : Code::too_much;
  const Ending end{
      true,        code == Code::sent, code,          arbitrary(), arbitrary(), arbitrary() >> 8, arbitrary() >> 8,
      arbitrary(), nondet_ulong(),     nondet_ulong()};
  const auto token = nondet_uint();
  const auto outcome = publish(ap, before, d, end, token);
  const bool sent = code == Code::sent;
  const Amount cost = sent ? end.debit : end.fine;
  assert(outcome.handled == (cost <= before.balance && !failed_import));
  const bool delivered = sent && outcome.handled;
  const bool refused = !sent && outcome.handled;
  if (outcome.handled) {
    assert(cost <= before.balance);
    assert(outcome.code == (sent || d.ignore_errors ? 0 : static_cast<int>(code)));
  }
  assert(!ap.remaining_balance.tomis.missing && !ap.action_fine.missing && !ap.total_action_fees.missing &&
         !ap.total_fwd_fees.missing && !ap.fail_action_fine.missing);
  assert(ap.remaining_balance.tomis.value == before.balance - (outcome.handled ? cost : 0));
  assert(ap.action_fine.value == (refused ? end.fine : 0));
  assert(ap.total_action_fees.value == (delivered ? end.mine : 0));
  assert(ap.total_fwd_fees.value == (delivered ? end.mine + end.rest : 0));
  assert(ap.fail_action_fine.value == (delivered ? end.fine : 0));
  assert(ap.tot_msg_bits == (delivered ? end.bits : 0));
  assert(ap.tot_msg_cells == (delivered ? end.cells : 0));
  assert(ap.skipped_actions == (refused && d.ignore_errors));
  assert(ap.msgs_created == delivered && ap.end_lt == time + delivered);
  assert(ap.out_msgs.count == delivered && ap.out_msgs.message == (delivered ? token : 0));
}
