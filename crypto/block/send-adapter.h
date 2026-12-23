/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once
#include "block/send-settlement.h"

namespace block::settlement {
// Use the original, unmasked action mode and list shape. Address and message
// validation must already have succeeded. A miss leaves the old path untouched.
struct Context {
  int version;
  std::uint32_t mode;
  std::uint64_t actions;
  bool original_send;
  bool internal;
  bool special;
  bool fines_enabled;
  bool custom_fees_disabled;
  bool account_extra;
  bool message_extra;
  bool from_mc;
  bool to_mc;
  Prices master;
  Prices base;
  std::uint64_t max_cells;
  Limits limits;
};

struct Dispatch {
  bool admitted;
  Prices prices;
  Request request;
  Limits limits;
  bool ignore_errors;
};

struct Converted {
  bool valid;
  Amount value;
};

// The arbitrary precision implementation is a trust boundary. Require a
// successful unsigned export of the original value before composing its bytes.
template <typename Integer>
Converted convert(const Integer& n) {
  unsigned char bytes[16]{};
  if (!n.is_valid() || !n.unsigned_fits_bits(128) || !n.export_bytes(bytes, sizeof(bytes), false)) {
    return {};
  }
  Amount result = 0;
  for (unsigned char byte : bytes) {
    result = (result << 8) | byte;
  }
  return {true, result};
}

struct Funding {
  Converted balance;
  Converted value;
};

template <typename Currency>
Funding funding(const Currency& account, const Currency& message) {
  return {convert(*account.tomis), convert(*message.tomis)};
}

template <typename Storage>
Seen counts(const Storage& stat, unsigned depth) {
  return {stat.cells, stat.bits, depth};
}

constexpr Dispatch dispatch(const Context& c, const Book& book, Converted balance, Converted value) {
  if (c.version != 17 || (c.mode & ~3U) != 0 || c.actions != 1 || !c.original_send || !c.internal || c.special ||
      !c.fines_enabled || !c.custom_fees_disabled || c.account_extra || c.message_extra || c.limits.bits > kMaxBits ||
      book.fines || book.collected || book.forwarding || book.reserve || book.cells || book.bits || book.skipped ||
      !balance.valid || !value.valid || book.balance != balance.value) {
    return {};
  }
  Prices prices = c.from_mc || c.to_mc ? c.master : c.base;
  Request request{balance.value, value.value, (c.mode & 1) != 0, c.max_cells};
  if (!in_range(prices, request)) {
    return {};
  }
  return {true, prices, request, c.limits, (c.mode & 2) != 0};
}
}  // namespace block::settlement
