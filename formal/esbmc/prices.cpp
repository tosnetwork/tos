/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The price of gas and of a message. The functions of block/transaction.cpp and the
// 128-bit number of td/utils/uint128.h are the text of the node; the wide number
// that the price of gas is computed with is a model.
#include <cassert>
#include <cstdint>
#include <limits>
#include <rules/receive.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" unsigned short nondet_ushort();
#define CHECK(x) assert(x)

using Wide = unsigned __int128;
namespace td {
using uint64 = std::uint64_t;
using int64 = std::int64_t;
#include <uint128.inc>
using uint128 = uint128_intrinsic;

struct RefInt256 {
  Wide n;
};
inline RefInt256 make_refint(uint64 n) {
  return {n};
}
// Towards zero for a mode of -1, to the nearest for 0, up for 1.
inline RefInt256 rshift(RefInt256 x, int bits, int mode) {
  assert(bits == 16 && mode == 1);
  return {(x.n + 0xffff) >> 16};
}
}  // namespace td
// The node takes the plain number as signed.
inline td::RefInt256 operator*(td::RefInt256 x, long long y) {
  assert(y >= 0);
  return {x.n * static_cast<td::uint64>(y)};
}
inline td::RefInt256 operator+(td::RefInt256 x, long long y) {
  assert(y >= 0);
  return {x.n + static_cast<td::uint64>(y)};
}

struct MsgPrices {
  td::uint64 lump_price, bit_price, cell_price;
  unsigned first_frac;
  td::uint64 compute_fwd_fees(td::uint64 cells, td::uint64 bits) const;
  td::uint64 get_first_part(td::uint64 total) const;
};
struct ComputePhaseConfig {
  td::uint64 flat_gas_limit, flat_gas_price;
  td::RefInt256 gas_price256;
  td::RefInt256 compute_gas_price(td::uint64 gas_used) const;
};
#include <prices.inc>

// The node drops what does not fit 64 bits, so for a price that does.
extern "C" void message_price() {
  const MsgPrices p{nondet_ulong(), nondet_ulong(), nondet_ulong(), 0};
  const std::uint64_t cells = nondet_uint(), bits = nondet_uint();
  const auto rule = receive_rules::forward(p.lump_price, p.bit_price, p.cell_price, cells, bits);
  __ESBMC_assume(rule <= UINT64_MAX);
  assert(p.compute_fwd_fees(cells, bits) == rule);
}

extern "C" void first_part() {
  const MsgPrices p{0, 0, 0, nondet_ushort()};
  const std::uint64_t fee = nondet_ulong();
  assert(p.get_first_part(fee) == receive_rules::first(p.first_frac, fee));
}

// A product of two free 64-bit numbers is beyond the solver. The prices in use have 30 bits.
extern "C" void gas_price() {
  const std::uint64_t price = nondet_uint(), used = nondet_uint();
  const ComputePhaseConfig cfg{nondet_uint(), nondet_ulong(), {price}};
  __ESBMC_assume(cfg.flat_gas_price <= INT64_MAX);
  assert(cfg.compute_gas_price(used).n == receive_rules::gas_fee(cfg.flat_gas_limit, cfg.flat_gas_price, price, used));
}
