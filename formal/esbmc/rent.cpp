/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The rent of an account under a history of prices. The two functions are the text of
// block/transaction.cpp; the wide number and the list of prices are models.
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <rules/rent.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();
#define FAIL_UNLESS(x) assert(x)

using Wide = __int128;
constexpr std::size_t kPrices = 4;

namespace tos {
using UnixTime = unsigned;
}

namespace td {
using uint64 = std::uint64_t;
struct BigInt256 {
  Wide n;
  BigInt256& mul_short(long long y) {
    n *= y;
    return *this;
  }
  BigInt256& normalize() {
    return *this;
  }
  BigInt256& operator+=(const BigInt256& x) {
    n += x.n;
    return *this;
  }
  int sgn() const {
    return n < 0 ? -1 : n > 0;
  }
};
struct RefInt256 {
  bool present{false};
  BigInt256 value{0};
  RefInt256() = default;
  RefInt256(bool, long long n) : present(true), value{n} {
  }
  BigInt256& unique_write() {
    return value;
  }
};
inline RefInt256 zero_refint() {
  return {true, 0};
}
// Towards zero for a mode of -1, to the nearest for 0, up for 1.
inline RefInt256 rshift(RefInt256 x, int bits, int mode) {
  assert(x.present && bits == 16 && mode == 1);
  x.value.n = (x.value.n + 0xffff) / 0x10000;
  return x;
}
}  // namespace td

struct StorageUsed {
  td::uint64 cells, bits;
};

namespace std {
template <class T>
struct vector {
  T at[kPrices];
  size_t count;
  size_t size() const {
    return count;
  }
  bool empty() const {
    return !count;
  }
  const T& operator[](size_t i) const {
    assert(i < count);
    return at[i];
  }
};
template <class T>
T max(T a, T b) {
  return a < b ? b : a;
}
template <class T>
T min(T a, T b) {
  return b < a ? b : a;
}
}  // namespace std

namespace block {
struct StoragePrices {
  tos::UnixTime valid_since;
  td::uint64 bit_price, cell_price, mc_bit_price, mc_cell_price;
  static td::RefInt256 compute_storage_fees(tos::UnixTime now, const std::vector<block::StoragePrices>& pricing,
                                            const StorageUsed& storage_used, tos::UnixTime last_paid, bool is_special,
                                            bool is_masterchain);
};
#include <rent.inc>
}  // namespace block

// Every product stays below 2^121. The prices in use have 19 bits, and a block takes no state that comes near.
static std::uint64_t price() {
  const std::uint64_t n = nondet_ulong();
  __ESBMC_assume(n < std::uint64_t{1} << 40);
  return n;
}

static std::uint64_t used() {
  const std::uint64_t n = nondet_ulong();
  __ESBMC_assume(n < std::uint64_t{1} << 48);
  return n;
}

// The node reads the prices from a dictionary by their start, so they come in its order.
static void rent(std::size_t count) {
  std::vector<block::StoragePrices> prices;
  prices.count = count;
  for (std::size_t i = 0; i < count; i++) {
    prices.at[i] = {nondet_uint(), price(), price(), price(), price()};
    if (i) {
      __ESBMC_assume(prices.at[i - 1].valid_since < prices.at[i].valid_since);
    }
  }
  const StorageUsed storage{used(), used()};
  const tos::UnixTime now = nondet_uint(), paid = nondet_uint();
  const bool special = nondet_bool(), masterchain = nondet_bool();
  const auto fee = block::StoragePrices::compute_storage_fees(now, prices, storage, paid, special, masterchain);
  assert(fee.present);

  rent_rules::u128 total = 0;
  for (std::size_t i = 0; i < count; i++) {
    const auto& p = prices.at[i];
    const auto seconds =
        rent_rules::in_force(paid, now, p.valid_since, i + 1 < count ? prices.at[i + 1].valid_since : now);
    total += rent_rules::rent_for(masterchain ? p.mc_bit_price : p.bit_price,
                                  masterchain ? p.mc_cell_price : p.cell_price, storage.cells, storage.bits, seconds);
  }
  // An account that has never paid, as a new one, starts to owe with this transaction.
  const auto rule = paid && !special ? rent_rules::round_up(total) : 0;
#ifdef REACHABLE
  const bool hard_case = count && paid > prices.at[0].valid_since && now > prices.at[count - 1].valid_since && rule > 1;
  assert(!hard_case);
#endif
  assert(fee.value.n == static_cast<Wide>(rule));
}

extern "C" void no_price() {
  rent(0);
}

extern "C" void one_price() {
  rent(1);
}

extern "C" void two_prices() {
  rent(2);
}

extern "C" void three_prices() {
  rent(3);
}

extern "C" void four_prices() {
  rent(4);
}
