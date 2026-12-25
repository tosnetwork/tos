/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The rent of an account under a history of prices. The three functions are the text of
// block/transaction.cpp; the wide number and the list of prices are models.
//
// It is proved in two steps, as a solver does not take the products and the times at once:
// what one price comes to in some seconds, and, for any such amounts, which seconds each
// price gets and that the sum is rounded once.
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <rules/rent.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();
extern "C" __int128 nondet_int128();
#define FAIL_UNLESS(x) assert(x)

using Wide = __int128;
#ifndef PRICES
#define PRICES 8
#endif
constexpr std::size_t kPrices = PRICES;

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
  assert(x.present && bits == 16 && (mode == 1 || mode == -1));
  x.value.n = (x.value.n + (mode == 1 ? 0xffff : 0)) / 0x10000;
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
#include <partial.inc>

// Stands for the function above in the text of the sum.
static struct {
  const StoragePrices* first;
  const StorageUsed* storage;
  bool masterchain;
  bool seen[kPrices];
  tos::UnixTime seconds[kPrices];
  Wide amount[kPrices];
} parts;
static bool any_payment(td::BigInt256& payment, tos::UnixTime delta, const StoragePrices& prices,
                        const StorageUsed& storage_used, bool is_mc) {
  assert(&storage_used == parts.storage && is_mc == parts.masterchain);
  const std::size_t i = &prices - parts.first;
  assert(i < kPrices && !parts.seen[i]);
  parts.seen[i] = true;
  parts.seconds[i] = delta;
  payment.n += parts.amount[i];
  return true;
}
#define add_partial_storage_payment any_payment
#include <sum.inc>
#undef add_partial_storage_payment

struct Account {
  StorageUsed storage_used;
  tos::UnixTime last_paid;
  bool is_special, masterchain;
  bool is_masterchain() const {
    return masterchain;
  }
  td::RefInt256 compute_storage_fees(tos::UnixTime now, const std::vector<block::StoragePrices>& pricing) const;
};
#include <account.inc>
}  // namespace block
using block::parts;

// What a price comes to stays below 2^121: two products of 40, 48 and 32 bits. The sum of eight
// stays below 2^124. The prices in
// use have 19 bits.
static Wide below(unsigned width) {
  const Wide n = nondet_int128();
  __ESBMC_assume(n >= 0 && n < Wide{1} << width);
  return n;
}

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

static void one_period(const StorageUsed& storage, unsigned seconds) {
  const block::StoragePrices p{nondet_uint(), price(), price(), price(), price()};
  const bool masterchain = nondet_bool();
  const Wide before = below(124);
  td::BigInt256 total{before};
  assert(block::add_partial_storage_payment(total, seconds, p, storage, masterchain));
  const auto rule = masterchain
                        ? rent_rules::rent_for(p.mc_bit_price, p.mc_cell_price, storage.cells, storage.bits, seconds)
                        : rent_rules::rent_for(p.bit_price, p.cell_price, storage.cells, storage.bits, seconds);
  assert(total.n == before + static_cast<Wide>(rule));
#ifdef REACHABLE
  const bool hard_case = masterchain && rule > UINT64_MAX;
  assert(!hard_case);
#endif
}

extern "C" void any_time() {
  one_period({used(), used()}, nondet_uint());
}

// None or one bit of `width`.
static std::uint64_t bit(unsigned width) {
  const unsigned n = nondet_uint();
  __ESBMC_assume(n <= width);
  return n == width ? 0 : std::uint64_t{1} << n;
}

// In integers a number that is cut to fewer bits stays what it was. With real widths the
// solver does not take free factors, so here two of the three have one bit.
extern "C" void any_width() {
  one_period({bit(48), bit(48)}, static_cast<unsigned>(bit(32)));
}

// The node reads the prices from a dictionary by their start, so they come in its order.
extern "C" void every_period() {
  std::vector<block::StoragePrices> prices;
  const std::size_t count = nondet_uint();
  __ESBMC_assume(count <= kPrices);
  prices.count = count;
  for (std::size_t i = 0; i < kPrices; i++) {
    prices.at[i] = {nondet_uint(), nondet_ulong(), nondet_ulong(), nondet_ulong(), nondet_ulong()};
    __ESBMC_assume(!i || i >= count || prices.at[i - 1].valid_since < prices.at[i].valid_since);
    parts.seen[i] = false;
    parts.seconds[i] = 0;
    parts.amount[i] = below(121);
  }
  const tos::UnixTime now = nondet_uint(), paid = nondet_uint();
  const bool special = nondet_bool(), masterchain = nondet_bool();
  parts.first = prices.at;
  const block::Account account{{nondet_ulong(), nondet_ulong()}, paid, special, masterchain};
  parts.storage = &account.storage_used;
  parts.masterchain = masterchain;
  const auto fee = account.compute_storage_fees(now, prices);
  assert(fee.present);

  // An account that has never paid, as a new one, starts to owe with this transaction.
  const bool owes = paid && !special;
  rent_rules::u128 total = 0;
  for (std::size_t i = 0; i < count; i++) {
    const auto till = i + 1 < count ? prices.at[i + 1].valid_since : now;
    const auto seconds =
        rent_rules::between(rent_rules::later(paid, prices.at[i].valid_since), rent_rules::earlier(now, till));
    assert(parts.seconds[i] == (owes ? seconds : 0));
    // No seconds cost nothing: rent_for multiplies by them.
    if (owes && seconds) {
      total += parts.amount[i];
    }
  }
#ifdef REACHABLE
  const bool hard_case = count == kPrices && paid > prices.at[0].valid_since &&
                         now > prices.at[count - 1].valid_since && total > UINT64_MAX && total % 65536;
  assert(!hard_case);
#endif
  assert(fee.value.n == static_cast<Wide>(rent_rules::round_up(total)));
}
