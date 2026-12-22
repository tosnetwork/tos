/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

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
  unread,  // it has more cells than the funds or the limit allow to be read
  unpaid,  // the funds do not reach for sending it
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

// Whether the amounts are in the range this header is proved for. A caller must not use the other
// functions outside it.
constexpr bool in_range(const Prices& p, const Request& r) {
  return p.lump < (std::uint64_t{1} << 62) && p.bit < (std::uint64_t{1} << 48) && p.cell < (std::uint64_t{1} << 48) &&
         p.first_frac <= (std::uint32_t{1} << 16) && r.balance < (Amount{1} << 121) && r.value < (Amount{1} << 120) &&
         r.limit <= (std::uint64_t{1} << 13);
}

// What each cell of a message that is not sent costs.
constexpr std::uint64_t look_price(const Prices& p) {
  return (p.cell >> 16) / 4;
}

// The cells of the message that the funds allow to be read.
constexpr std::uint64_t allowance(const Prices& p, const Request& r) {
  const Amount funds = r.pay_fees || r.balance < r.value ? r.balance : r.value;
  const std::uint64_t each = look_price(p);
  if (funds >= r.limit * each) {
    return r.limit;
  }
  // The price of the whole message is above the funds, so neither factor is zero.
  return static_cast<std::uint64_t>(funds / each);
}

// The forwarding fee of a message.
constexpr std::uint64_t forward_fee(const Prices& p, std::uint64_t cells, std::uint64_t bits) {
  return p.lump + static_cast<std::uint64_t>((Amount{p.bit} * bits + Amount{p.cell} * cells + 0xffff) >> 16);
}

// The part of a forwarding fee that the sending transaction collects.
constexpr Amount first_part(const Prices& p, std::uint64_t fee) {
  return (Amount{fee} * p.first_frac) >> 16;
}

// The end of a trial, for a message that was read.
constexpr Trial settle_fee(const Request& r, Amount fee, Amount mine, Amount fine) {
  const Amount debit = r.pay_fees ? r.value + fee : r.value;
  if (debit < fee || r.balance < debit) {
    return {Result::unpaid, 0, 0, 0, 0, fine};
  }
  return {Result::sent, debit, debit - fee, mine, fee - mine, fine};
}

// One trial, for a message in which `cells` and `bits` were counted. A reader that passed
// `allowed`, the allowance, has stopped there.
constexpr Trial settle(const Prices& p, const Request& r, std::uint64_t allowed, std::uint64_t cells,
                       std::uint64_t bits) {
  const Amount fine = look_price(p) * (cells < allowed ? cells : allowed);
  if (allowed < cells) {
    return {Result::unread, 0, 0, 0, 0, fine};
  }
  const std::uint64_t fee = forward_fee(p, cells, bits);
  return settle_fee(r, fee, first_part(p, fee), fine);
}

}  // namespace block::settlement
