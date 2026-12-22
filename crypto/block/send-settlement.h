/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <concepts>
#include <cstdint>

// The amounts of one plain send: what the account may spend on reading the message, and what
// sending it or refusing it costs.
//
// A result is a trial. The caller may still pack the message differently and try again, or undo the
// action phase; nothing here changes any state. The header has no dependencies, so formal/check.py
// can check it as compiled.
namespace block::settlement {

using Amount = unsigned __int128;

// Prices of messages, as the configuration gives them.
struct Prices {
  std::uint64_t lump;
  std::uint64_t bit;
  std::uint64_t cell;
  std::uint32_t first_frac;
};

// The sender's funds and the plain send it asks for.
struct Request {
  Amount balance;
  Amount value;
  bool pay_fees;
  std::uint64_t limit;  // the most cells a message may have
};

enum class Result {
  sent,
  unread,    // it has more cells than the funds or the limit allow to be read
  unpaid,    // the funds do not reach for sending it
  overflow,  // an amount does not fit; never in range
};

struct Trial {
  Result result;
  // Of a sent message: what leaves the account, what arrives, and the two parts of the fee.
  Amount debit;
  Amount net;
  Amount mine;
  Amount rest;
  // Due now for a refused message; for a sent one, due if the action phase fails later.
  Amount fine;
};

// The most bits a message in range may have.
inline constexpr std::uint64_t kMaxBits = std::uint64_t{1} << 21;

// Whether the amounts are in the range this header is proved for: no amount below then overflows,
// and every result is that of the transfer rules.
constexpr bool in_range(const Prices& p, const Request& r) {
  return p.lump < (std::uint64_t{1} << 62) && p.bit < (std::uint64_t{1} << 48) && p.cell < (std::uint64_t{1} << 48) &&
         p.first_frac <= (std::uint32_t{1} << 16) && r.balance < (Amount{1} << 121) && r.value < (Amount{1} << 120) &&
         r.limit <= (std::uint64_t{1} << 13);
}

// The sum in `out`, and whether it fits. One that does not is not to be used.
constexpr bool checked_add(Amount a, Amount b, Amount& out) {
  out = a + b;
  return out >= a;
}

// The difference in `out`, or false when it is below zero.
constexpr bool checked_sub(Amount a, Amount b, Amount& out) {
  if (a < b) {
    return false;
  }
  out = a - b;
  return true;
}

// The product of two numbers of at most 64 bits always fits 128 bits.
template <std::unsigned_integral Factor>
  requires(sizeof(Factor) <= sizeof(std::uint64_t))
constexpr Amount wide_mul(std::uint64_t a, Factor b) {
  return Amount{a} * b;
}

// What each cell of a message that is not sent costs.
constexpr std::uint64_t look_price(const Prices& p) {
  return (p.cell >> 16) / 4;
}

// The cells of the message that the funds allow to be read.
constexpr std::uint64_t allowance(const Prices& p, const Request& r) {
  const Amount funds = r.pay_fees || r.balance < r.value ? r.balance : r.value;
  const std::uint64_t each = look_price(p);
  if (each == 0 || funds >= wide_mul(r.limit, each)) {
    return r.limit;
  }
  // Below the price of `limit` cells, so the quotient is below the limit.
  return static_cast<std::uint64_t>(funds / each);
}

// The forwarding fee of a message in `out`, and whether it fits. One that does not is not to be used.
constexpr bool forward_fee(const Prices& p, std::uint64_t cells, std::uint64_t bits, std::uint64_t& out) {
  Amount price = 0;
  Amount rounded = 0;
  Amount fee = 0;
  const bool price_fits = checked_add(wide_mul(p.bit, bits), wide_mul(p.cell, cells), price);
  const bool rounded_fits = checked_add(price, 0xffff, rounded);
  const bool fee_fits = checked_add(rounded >> 16, p.lump, fee);
  out = static_cast<std::uint64_t>(fee);
  return price_fits && rounded_fits && fee_fits && fee >> 64 == 0;
}

// The part of a forwarding fee that the sending transaction collects.
constexpr Amount first_part(const Prices& p, std::uint64_t fee) {
  return wide_mul(fee, p.first_frac) >> 16;
}

// The end of a trial, for a message that was read.
constexpr Trial settle_fee(const Request& r, Amount fee, Amount mine, Amount fine) {
  Amount debit = 0;
  Amount rest = 0;
  if (!checked_add(r.value, r.pay_fees ? fee : 0, debit) || !checked_sub(fee, mine, rest)) {
    return {Result::overflow, 0, 0, 0, 0, 0};
  }
  Amount net = 0;
  if (!checked_sub(debit, fee, net) || r.balance < debit) {
    return {Result::unpaid, 0, 0, 0, 0, fine};
  }
  return {Result::sent, debit, net, mine, rest, fine};
}

// One trial, for a message in which `cells` and `bits` were counted. A reader that passed
// `allowed`, the allowance, has stopped there.
constexpr Trial settle(const Prices& p, const Request& r, std::uint64_t allowed, std::uint64_t cells,
                       std::uint64_t bits) {
  const Amount fine = wide_mul(look_price(p), cells < allowed ? cells : allowed);
  if (allowed < cells) {
    return {Result::unread, 0, 0, 0, 0, fine};
  }
  std::uint64_t fee = 0;
  if (!forward_fee(p, cells, bits, fee)) {
    return {Result::overflow, 0, 0, 0, 0, 0};
  }
  return settle_fee(r, fee, first_part(p, fee), fine);
}

}  // namespace block::settlement
