/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <algorithm>
#include <cassert>
#include <utility>

#include "block/send-settlement.h"

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();
using namespace block::settlement;

// Non-null, non-negative amounts after successful publication.
namespace td {
using RefInt256 = Amount;
}
#include <cap.inc>

struct Coin {
  Amount n;
  Coin* operator->() {
    return this;
  }
  int sgn() const {
    return n != 0;
  }
  operator Amount() const {
    return n;
  }
  void operator-=(Amount fine) {
    n -= fine;
  }
};
struct Balance {
  Coin tomis;
  bool is_valid() const {
    return true;
  }
  bool is_zero() const {
    return !tomis.n;
  }
  void operator+=(Balance x) {
    tomis.n += x.tomis.n;
  }
};
struct ActionPhase {
  enum { acst_deleted = 1 };
  int result_arg, result_code, acc_status_change;
  bool action_list_invalid, need_bounce_on_fail, no_funds, bounce, acc_delete_req, success;
  Amount action_fine, fail_action_fine, total_action_fees;
  Balance remaining_balance, reserved_balance;
  std::uint64_t end_lt;
  unsigned out_msgs;
  struct CodeRef {
    bool not_null() const {
      return false;
    }
  } new_code;
};
struct Account {
  enum { acc_deleted, acc_uninit };
};
struct Quiet {
  template <class T>
  Quiet operator<<(T) const {
    return {};
  }
};
#define LOG(x) \
  Quiet {      \
  }
#define FAIL_UNLESS(x) assert(x)

struct Context {
  struct {
    int global_version;
    bool action_fine_enabled, extra_currency_v2;
  } cfg;
  ActionPhase ap;
  unsigned out_msgs;
  Amount total_fees;
  Balance balance;
  std::uint64_t start_lt, end_lt;
  int msg_balance_remaining, msg_balance_remaining_before_actions;
  ActionPhase::CodeRef new_code;
  struct Compute {
    unsigned new_data;
  }* compute_phase;
  unsigned new_data;
  int acc_status;
  bool was_deleted;
  bool limited;

  // Abstract a successful size query. No code or library changes.
  int enforce_state_limits() {
    if (limited) {
      ap.result_code = 50;
      new_data = 0;
      return 0;
    }
    return 1;
  }

  // Includes the single-action block and the end of the function.
#include <completion.inc>
};

static Amount coins() {
  return (Amount{nondet_ulong()} << 56) | (nondet_ulong() >> 8);
}

extern "C" void completion() {
  Context c{};
  c.ap.result_code = -1;  // prepare_action_phase resets this only on completion.
  Context::Compute compute{1};
  c.compute_phase = &compute;
  c.cfg = {17, true, true};
  c.limited = nondet_bool();
  c.start_lt = nondet_ulong();
  if (c.start_lt > ~std::uint64_t{0} - 2)
    return;
  c.end_lt = c.start_lt + 1;
  const auto code = nondet_bool()   ? Code::sent
                    : nondet_bool() ? Code::unpaid
                    : nondet_bool() ? Code::too_big
                                    : Code::too_much;
  const bool ignored = nondet_bool();
  const bool sent = code == Code::sent;
  const bool failure = !sent && !ignored;
  const bool succeeds = !failure && !c.limited;
  const bool delivered = sent && succeeds;
  const Amount funds = coins(), debit = coins(), charge = coins(), fine = coins();
  if ((sent ? debit : fine) > funds)
    return;
  const auto token = nondet_uint();
  c.balance.tomis.n = funds;
  c.ap.end_lt = c.end_lt + sent;
  c.ap.out_msgs = sent ? token : 0;
  c.ap.total_action_fees = sent ? charge : 0;
  c.ap.action_fine = sent ? 0 : fine;
  c.ap.fail_action_fine = sent ? fine : 0;
  c.ap.remaining_balance.tomis.n = funds - (sent ? debit : fine);
  const int result = failure ? static_cast<int>(code) : 0;
  const bool ok = c.complete(result);
  assert(ok && c.ap.success == succeeds && !c.ap.bounce && !c.was_deleted);
  assert(c.ap.result_code == (c.limited ? 50 : result));
  assert(c.ap.no_funds == (failure && code == Code::unpaid));
  assert(c.out_msgs == (delivered ? token : 0));
  assert(c.new_data == succeeds);
  assert(c.end_lt == c.start_lt + 1 + delivered);
  const Amount capped = fine < funds ? fine : funds;
  assert(c.ap.action_fine == (delivered ? 0 : capped));
  assert(c.total_fees == (delivered ? charge : capped));
  assert(c.ap.total_action_fees == c.total_fees);
  assert(c.balance.tomis.n == funds - (delivered ? debit : capped));
}
