/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// Proofs over crypto/block/send-settlement.h itself, for every price and amount in its range: each
// function fits its result and is the rule that Lean printed into ../rules/settlement.h. That those
// rules are the settlement of the transfer rules is the theorem settle_is_printed. Run by
// formal/check.py.
#include <cassert>
#include <cstdint>

#include "block/send-settlement.h"
#include "rules/settlement.h"

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();
extern "C" void __ESBMC_assume(bool);

using namespace block::settlement;
using u64 = std::uint64_t;
using u128 = __uint128_t;

static u128 any_amount() {
  return u128{nondet_ulong()} << 64 | nondet_ulong();
}

struct Inputs {
  Prices p;
  Request r;
};

static Inputs in_range_inputs() {
  Inputs in{{nondet_ulong(), nondet_ulong(), nondet_ulong(), nondet_uint()},
            {any_amount(), any_amount(), nondet_bool(), nondet_ulong()}};
  __ESBMC_assume(in_range(in.p, in.r));
  return in;
}

static bool same(const Trial& a, const Trial& b) {
  return a.result == b.result && a.debit == b.debit && a.net == b.net && a.mine == b.mine && a.rest == b.rest &&
         a.fine == b.fine;
}

extern "C" void allowance_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u128 look = rules::look(p.cell);
  assert(look_price(p) == look);
  u128 funds = rules::funds(r.pay_fees, r.balance, r.value);
  u128 share = look == 0 ? u128{0} : rules::share(funds, look);
  assert(allowance(p, r) == rules::allowed(look, r.limit, funds, share));
}

extern "C" void forward_fee_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u64 cells = nondet_ulong();
  u64 bits = nondet_ulong();
  __ESBMC_assume(cells <= r.limit && bits <= kMaxBits);
  u64 fee = 0;
  assert(forward_fee(p, cells, bits, fee));
  assert(fee == rules::forward(p.lump, p.bit, p.cell, cells, bits));
}

extern "C" void first_part_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u64 fee = nondet_ulong();
  assert(first_part(p, fee) == rules::first(p.first_frac, fee));
}

// The end of a message that was read, for any fine, fee and first part within the fee, as the theorem
// first_within_fee says it is.
extern "C" void ending_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u128 fee = nondet_ulong();
  u128 mine = any_amount();
  u128 fine = any_amount();
  __ESBMC_assume(mine <= fee);
  u64 allowed = nondet_ulong();
  u64 cells = nondet_ulong();
  __ESBMC_assume(cells <= allowed);
  u128 debit = rules::debit(r.pay_fees, r.value, fee);
  u128 verdict = rules::verdict(allowed, cells, r.balance, debit, fee);
  assert(verdict == 0 || verdict == 2);
  Trial rule{Result::unpaid, 0, 0, 0, 0, fine};
  if (verdict == 0) {
    rule = {Result::sent, debit, rules::left(debit, fee), mine, rules::left(fee, mine), fine};
  }
  assert(same(settle_fee(r, fee, mine, fine), rule));
}

// settle is made of those pieces: a reader that stopped pays for its allowance, a message that was
// read goes on to its own fee. The count may be anything: a reader can pass the limit more than once.
extern "C" void settle_joins_the_pieces() {
  auto [p, r] = in_range_inputs();
  u64 allowed = nondet_ulong();
  u64 cells = nondet_ulong();
  u64 bits = nondet_ulong();
  __ESBMC_assume(allowed <= r.limit && bits <= kMaxBits);
  bool stopped = allowed < cells;
  // Having stopped comes before every question of money.
  assert(stopped == (rules::verdict(allowed, cells, r.balance, any_amount(), any_amount()) == 1));
  u128 fine = rules::fine(look_price(p), allowed, cells);
  Trial rule{Result::unread, 0, 0, 0, 0, fine};
  if (!stopped) {
    u64 fee = 0;
    assert(forward_fee(p, cells, bits, fee));
    rule = settle_fee(r, fee, first_part(p, fee), fine);
  }
  assert(same(settle(p, r, allowed, cells, bits), rule));
}
