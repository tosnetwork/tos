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
  // Only narrow after the full-width comparison. For in_range inputs,
  // each < 2^30 and limit <= 2^13, so funds < 2^43 on this branch.
  // A 64-bit divide also avoids a compiler runtime dependency on Windows.
  return static_cast<std::uint64_t>(funds) / each;
}

// What reading `cells` of a message costs when it is not sent. A reader that passed `allowed` has
// read no more than that for which the funds were there.
constexpr Amount read_fine(const Prices& p, std::uint64_t allowed, std::uint64_t cells) {
  return wide_mul(look_price(p), cells < allowed ? cells : allowed);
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
  const Amount fine = read_fine(p, allowed, cells);
  if (allowed < cells) {
    return {Result::unread, 0, 0, 0, 0, fine};
  }
  std::uint64_t fee = 0;
  if (!forward_fee(p, cells, bits, fee)) {
    return {Result::overflow, 0, 0, 0, 0, 0};
  }
  return settle_fee(r, fee, first_part(p, fee), fine);
}

// The limits beside `Request::limit`: on one message, and on all messages of an action phase.
struct Limits {
  std::uint64_t bits;
  std::uint64_t depth;
  std::uint64_t all_cells;
  std::uint64_t all_bits;
};

// What a reader counted below the root of the message.
struct Seen {
  std::uint64_t cells;
  std::uint64_t bits;
  std::uint64_t depth;
};

// The running amounts of an action phase.
struct Book {
  Amount balance;
  Amount fines;
  Amount collected;   // fees of this transaction
  Amount forwarding;  // all forwarding fees, the collected part included
  Amount reserve;     // due for sent messages if the phase fails later
  Amount cells;
  Amount bits;
  Amount skipped;
};

// The result codes of the action phase.
enum class Code : std::uint32_t { sent = 0, skipped = 1, unpaid = 37, too_big = 40, too_much = 47 };

// What an attempt comes to. While `packed` is false and the code is `sent`, the message is still to
// be packed, and `cells` and `bits` are without its root.
struct Ending {
  bool fits;  // whether every amount does; if not, nothing else here is to be used
  bool packed;
  Code code;
  Amount debit;
  Amount net;
  Amount mine;
  Amount rest;
  Amount fine;
  Amount cells;
  Amount bits;
};

constexpr Ending refusal(Code code, Amount fine) {
  return {true, false, code, 0, 0, 0, 0, fine, 0, 0};
}

// Whether one message is above what the funds or a limit allow. This comes before any question of
// money, and bounds the bits that `settle` is given.
constexpr bool too_big(const Limits& l, std::uint64_t allowed, const Seen& seen) {
  return allowed < seen.cells || l.bits < seen.bits || l.depth < seen.depth;
}

// The attempt up to the point where the message is packed.
constexpr Ending end_reading(const Prices& p, const Request& r, const Limits& l, std::uint64_t allowed,
                             const Seen& seen) {
  if (too_big(l, allowed, seen)) {
    return refusal(Code::too_big, read_fine(p, allowed, seen.cells));
  }
  const Trial t = settle(p, r, allowed, seen.cells, seen.bits);
  if (t.result == Result::unpaid) {
    return refusal(Code::unpaid, t.fine);
  }
  return {t.result == Result::sent, false, Code::sent, t.debit, t.net, t.mine, t.rest, t.fine, seen.cells, seen.bits};
}

// The attempt once the message is packed under a root of `root_bits`. A message that does not fit
// under one is laid out again instead, from the start.
constexpr Ending end_packing(const Limits& l, const Book& book, const Ending& e, std::uint64_t root_bits) {
  if (e.code != Code::sent || e.packed) {
    return e;
  }
  Ending done = e;
  done.packed = true;
  Amount all_cells = 0;
  Amount all_bits = 0;
  const bool cells_fit = checked_add(e.cells, 1, done.cells) && checked_add(book.cells, done.cells, all_cells);
  const bool bits_fit = checked_add(e.bits, root_bits, done.bits) && checked_add(book.bits, done.bits, all_bits);
  done.fits = e.fits && cells_fit && bits_fit;
  if (done.fits && (l.all_cells < all_cells || l.all_bits < all_bits)) {
    return refusal(Code::too_much, e.fine);
  }
  return done;
}

// What the action phase reports. A refusal that is ignored is skipped; its fine is due all the same.
constexpr Code answer(Code code, bool ignore_errors) {
  return code != Code::sent && ignore_errors ? Code::skipped : code;
}

// The one change of the running amounts, in `out`, and whether it can be made. If not, `out` is
// untouched, also when it is `book` itself.
constexpr bool finish(const Book& book, bool ignore_errors, const Ending& e, Book& out) {
  Book after = book;
  bool fits = e.fits;
  if (e.code != Code::sent) {
    fits = fits && checked_sub(book.balance, e.fine, after.balance) && checked_add(book.fines, e.fine, after.fines) &&
           checked_add(book.skipped, ignore_errors ? 1 : 0, after.skipped);
  } else {
    Amount fee = 0;
    fits = fits && e.packed && checked_sub(book.balance, e.debit, after.balance) &&
           checked_add(book.collected, e.mine, after.collected) && checked_add(e.mine, e.rest, fee) &&
           checked_add(book.forwarding, fee, after.forwarding) && checked_add(book.reserve, e.fine, after.reserve) &&
           checked_add(book.cells, e.cells, after.cells) && checked_add(book.bits, e.bits, after.bits);
  }
  if (fits) {
    out = after;
  }
  return fits;
}

}  // namespace block::settlement
