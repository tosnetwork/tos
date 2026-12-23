/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// Proofs over crypto/block/send-settlement.h itself, for every price and amount in its range: each
// function fits its result and is the rule that Lean printed into ../rules/settlement.h. That those
// rules are one attempt of a send is the theorems settle_is_printed, attempt_is_printed and
// finish_is_printed. Run by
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
  if (look != 0 && funds < wide_mul(r.limit, look_price(p))) {
    assert(funds < (u128{1} << 43));
    assert(static_cast<u64>(funds) == funds);
  }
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

static Limits any_limits() {
  Limits l{nondet_ulong(), nondet_ulong(), nondet_ulong(), nondet_ulong()};
  __ESBMC_assume(l.bits <= kMaxBits);
  return l;
}

static bool same(const Ending& a, const Ending& b) {
  return a.fits == b.fits && a.packed == b.packed && a.code == b.code && a.debit == b.debit && a.net == b.net &&
         a.mine == b.mine && a.rest == b.rest && a.fine == b.fine && a.cells == b.cells && a.bits == b.bits;
}

// The size of a message is judged first; one that passes is settled, whatever was counted.
extern "C" void reading_ends_by_the_rule() {
  auto [p, r] = in_range_inputs();
  Limits l = any_limits();
  Seen seen{nondet_ulong(), nondet_ulong(), nondet_ulong()};
  u64 allowed = nondet_ulong();
  __ESBMC_assume(allowed <= r.limit);
  bool big = rules::too_big(allowed, seen.cells, l.bits, seen.bits, l.depth, seen.depth) == 1;
  Ending got = end_reading(p, r, l, allowed, seen);
  if (big) {
    assert(same(got, {true, false, Code::too_big, 0, 0, 0, 0, rules::fine(look_price(p), allowed, seen.cells), 0, 0}));
    return;
  }
  Trial t = settle(p, r, allowed, seen.cells, seen.bits);
  assert(t.result == Result::sent || t.result == Result::unpaid);
  Ending rule{true, false, Code::unpaid, 0, 0, 0, 0, t.fine, 0, 0};
  if (t.result == Result::sent) {
    rule = {true, false, Code::sent, t.debit, t.net, t.mine, t.rest, t.fine, seen.cells, seen.bits};
  }
  assert(same(got, rule));
}

// An amount of a running total. No total comes near this.
static u128 any_total() {
  u128 amount = any_amount();
  __ESBMC_assume(amount < u128{1} << 126);
  return amount;
}

static Book any_book() {
  return {any_total(), any_total(), any_total(), any_total(), any_total(), any_total(), any_total(), any_total()};
}

// A message that was read and paid for, with any amounts.
static Ending any_unpacked() {
  return {true,        false,       Code::sent,  any_total(),    any_total(),
          any_total(), any_total(), any_total(), nondet_ulong(), nondet_ulong()};
}

extern "C" void packing_ends_by_the_rule() {
  Limits l = any_limits();
  Book book = any_book();
  Ending e = any_unpacked();
  u64 root = nondet_ulong();
  Ending rule = e;
  rule.packed = true;
  rule.cells = rules::sum(e.cells, 1);
  rule.bits = rules::sum(e.bits, root);
  if (rules::too_much(l.all_cells, book.cells, rule.cells, l.all_bits, book.bits, rule.bits) == 1) {
    rule = {true, false, Code::too_much, 0, 0, 0, 0, e.fine, 0, 0};
  }
  assert(same(end_packing(l, book, e, root), rule));
}

// Every other end is final: packing changes nothing.
extern "C" void a_refusal_is_not_packed() {
  Ending e = any_unpacked();
  e.packed = nondet_bool();
  e.code = nondet_bool() ? Code::unpaid : Code::too_big;
  assert(same(end_packing(any_limits(), any_book(), e, nondet_ulong()), e));
}

// Every field of the book, for an end that takes no more than the balance, as the theorem
// attempt_sound says of every attempt.
extern "C" void finishing_is_the_rule() {
  Book book = any_book();
  bool ignore = nondet_bool();
  Ending e = any_unpacked();
  unsigned which = nondet_uint();
  // Production refusals are unpacked. Cover both flags for refusals.
  e.packed = which == 0 || nondet_bool();
  Book rule = book;
  if (which == 0) {
    __ESBMC_assume(e.debit <= book.balance);
    rule.balance = rules::left(book.balance, e.debit);
    rule.collected = rules::sum(book.collected, e.mine);
    rule.forwarding = rules::sum(book.forwarding, rules::sum(e.mine, e.rest));
    rule.reserve = rules::sum(book.reserve, e.fine);
    rule.cells = rules::sum(book.cells, e.cells);
    rule.bits = rules::sum(book.bits, e.bits);
  } else {
    __ESBMC_assume(e.fine <= book.balance);
    e.code = which == 1 ? Code::unpaid : which == 2 ? Code::too_big : Code::too_much;
    rule.balance = rules::left(book.balance, e.fine);
    rule.fines = rules::sum(book.fines, e.fine);
    rule.skipped = rules::sum(book.skipped, ignore);
  }
  Book out{};
  assert(finish(book, ignore, e, out));
  assert(out.balance == rule.balance && out.fines == rule.fines && out.collected == rule.collected);
  assert(out.forwarding == rule.forwarding && out.reserve == rule.reserve);
  assert(out.cells == rule.cells && out.bits == rule.bits && out.skipped == rule.skipped);
  assert(u128{static_cast<unsigned>(answer(e.code, ignore))} == rules::answer(static_cast<unsigned>(e.code), ignore));
}

// Nothing is finished from an end with an amount that does not fit, or before the message is packed.
extern "C" void an_open_end_is_not_finished() {
  Ending e = any_unpacked();
  e.fits = nondet_bool();
  e.packed = nondet_bool();
  e.code = nondet_bool() ? Code::sent : Code::unpaid;
  __ESBMC_assume(!e.fits || (e.code == Code::sent && !e.packed));
  Book out{};
  assert(!finish(any_book(), nondet_bool(), e, out));
}

static Amount any_amount_at_all() {
  return Amount{nondet_ulong()} << 64 | nondet_ulong();
}

static Book any_book_at_all() {
  return {any_amount_at_all(), any_amount_at_all(), any_amount_at_all(), any_amount_at_all(),
          any_amount_at_all(), any_amount_at_all(), any_amount_at_all(), any_amount_at_all()};
}

// Outside every range: what is booked did not wrap, and what is not booked left the book alone. The
// book is changed in place, as a caller may do.
extern "C" void nothing_wraps_unseen() {
  Ending e{nondet_bool(),       false,
           Code::sent,          any_amount_at_all(),
           any_amount_at_all(), any_amount_at_all(),
           any_amount_at_all(), any_amount_at_all(),
           any_amount_at_all(), any_amount_at_all()};
  if (nondet_bool()) {
    e.code = Code::unpaid;
  }
  const Book before = any_book_at_all();
  u64 root = nondet_ulong();
  const Ending end = end_packing(any_limits(), before, e, root);
  if (e.code == Code::sent) {
    // With the root, and with what was sent before: whether all four sums are what they should be.
    const Amount cells = e.cells + 1;
    const Amount bits = e.bits + root;
    const bool whole = cells != 0 && bits >= e.bits && before.cells + cells >= cells && before.bits + bits >= bits;
    assert(end.fits == (e.fits && whole) || end.code == Code::too_much);
    assert(end.code == Code::sent || (e.fits && whole));
    assert(end.code != Code::sent || (end.cells == cells && end.bits == bits));
  }
  const bool ignore = nondet_bool();
  Book book = before;
  if (!finish(book, ignore, end, book)) {
    assert(book.balance == before.balance && book.fines == before.fines && book.collected == before.collected);
    assert(book.forwarding == before.forwarding && book.reserve == before.reserve && book.cells == before.cells);
    assert(book.bits == before.bits && book.skipped == before.skipped);
    return;
  }
  assert(end.fits && book.balance <= before.balance && book.fines >= before.fines);
  assert(book.collected >= before.collected && book.skipped >= before.skipped);
  assert(book.cells >= before.cells && book.bits >= before.bits && book.reserve >= before.reserve);
  assert(book.forwarding >= before.forwarding);
  // Each change is the one that was asked for.
  const bool sent = end.code == Code::sent;
  const Amount fee = book.forwarding - before.forwarding;
  assert(before.balance - book.balance == (sent ? end.debit : end.fine));
  assert(book.fines - before.fines == (sent ? 0 : end.fine));
  assert(book.collected - before.collected == (sent ? end.mine : 0));
  assert(sent ? fee >= end.mine && fee - end.mine == end.rest : fee == 0);
  assert(book.reserve - before.reserve == (sent ? end.fine : 0));
  assert(book.cells - before.cells == (sent ? end.cells : 0));
  assert(book.bits - before.bits == (sent ? end.bits : 0));
  assert(book.skipped - before.skipped == (!sent && ignore ? 1 : 0));
}
