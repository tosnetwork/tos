/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// Proofs over crypto/block/send-settlement.h itself, for every price and amount in its range: each
// function fits its result and is the definition of the same step in lean/Transfer/Settle.lean, written out here with
// the divisions and roundings of those definitions. Run by formal/check.py.
#include <cassert>
#include <cstdint>

#include "block/send-settlement.h"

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

// allowance, with lookFunds and MsgPrices.look.
extern "C" void allowance_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u128 funds = r.pay_fees ? r.balance : r.balance < r.value ? r.balance : r.value;
  u128 each = p.cell / 65536 / 4;
  u128 rule = each == 0 ? r.limit : r.limit * each <= funds ? r.limit : funds / each;
  assert(look_price(p) == each);
  assert(allowance(p, r) == rule);
}

// MsgPrices.forward.
extern "C" void forward_fee_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u64 cells = nondet_ulong();
  u64 bits = nondet_ulong();
  __ESBMC_assume(cells <= r.limit && bits <= kMaxBits);
  u128 rule = p.lump + (u128{p.bit} * bits + u128{p.cell} * cells + 65535) / 65536;
  u64 fee = 0;
  assert(forward_fee(p, cells, bits, fee));
  assert(fee == rule);
}

// MsgPrices.first.
extern "C" void first_part_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u64 fee = nondet_ulong();
  u128 mine = first_part(p, fee);
  assert(mine == u128{fee} * p.first_frac / 65536);
  assert(mine <= fee);
}

// The branches of settle after the message was read, for every fee and first part that the proofs
// above allow, and any fine.
extern "C" void ending_is_the_rule() {
  auto [p, r] = in_range_inputs();
  u128 fee = nondet_ulong();
  u128 mine = any_amount();
  u128 fine = any_amount();
  __ESBMC_assume(mine <= fee);
  u128 debit = r.pay_fees ? r.value + fee : r.value;
  bool refused = (!r.pay_fees && r.value < fee) || r.balance < debit;
  Trial rule = refused ? Trial{Result::unpaid, 0, 0, 0, 0, fine}
                       : Trial{Result::sent, debit, debit - fee, mine, fee - mine, fine};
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
  u128 fine = u128{look_price(p)} * (cells < allowed ? cells : allowed);
  Trial rule{Result::unread, 0, 0, 0, 0, fine};
  if (allowed >= cells) {
    u64 fee = 0;
    assert(forward_fee(p, cells, bits, fee));
    rule = settle_fee(r, fee, first_part(p, fee), fine);
  }
  assert(same(settle(p, r, allowed, cells, bits), rule));
}
