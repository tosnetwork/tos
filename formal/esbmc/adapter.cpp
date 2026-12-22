/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>

#include "block/send-adapter.h"

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" int nondet_int();
extern "C" bool nondet_bool();
using namespace block::settlement;

static Amount amount() {
  return Amount{nondet_ulong()} << 64 | nondet_ulong();
}

static Prices prices() {
  return {nondet_ulong(), nondet_ulong(), nondet_ulong(), nondet_uint()};
}

extern "C" void plain_send_domain() {
  Context c{
      nondet_int(),  nondet_uint(), nondet_ulong(), nondet_bool(),
      nondet_bool(), nondet_bool(), nondet_bool(),  nondet_bool(),
      nondet_bool(), nondet_bool(), nondet_bool(),  nondet_bool(),
      prices(),      prices(),      nondet_ulong(), {nondet_ulong(), nondet_ulong(), nondet_ulong(), nondet_ulong()}};
  Book book{amount(), amount(), amount(), amount(), amount(), amount(), amount(), amount()};
  Converted balance{nondet_bool(), amount()}, value{nondet_bool(), amount()};
  Prices p = !c.from_mc && !c.to_mc ? c.base : c.master;
  bool eligible = c.version == 17 && c.mode <= 3 && c.actions == 1 && c.original_send && c.internal && !c.special &&
                  c.fines_enabled && c.custom_fees_disabled && !c.account_extra && !c.message_extra &&
                  book.fines == 0 && book.collected == 0 && book.forwarding == 0 && book.reserve == 0 &&
                  book.cells == 0 && book.bits == 0 && book.skipped == 0 && balance.valid && value.valid &&
                  book.balance == balance.value && (book.balance >> 121) == 0 && (value.value >> 120) == 0 &&
                  (p.lump >> 62) == 0 && (p.bit >> 48) == 0 && (p.cell >> 48) == 0 && p.first_frac <= 65536 &&
                  c.max_cells <= 8192 && c.limits.bits <= 2097152;
  Dispatch d = dispatch(c, book, balance, value);
  assert(d.admitted == eligible);
  if (d.admitted) {
    assert(d.prices.lump == p.lump && d.prices.bit == p.bit && d.prices.cell == p.cell &&
           d.prices.first_frac == p.first_frac);
    assert(d.request.balance == book.balance && d.request.value == value.value && d.request.limit == c.max_cells &&
           d.request.pay_fees == (c.mode == 1 || c.mode == 3) && d.ignore_errors == (c.mode >= 2));
    assert(d.limits.bits == c.limits.bits && d.limits.depth == c.limits.depth &&
           d.limits.all_cells == c.limits.all_cells && d.limits.all_bits == c.limits.all_bits);
  }
}

// Model the three big integer queries independently, including export failure.
struct Integer {
  Amount x;
  bool valid, fits, exports;
  bool is_valid() const {
    return valid;
  }
  bool unsigned_fits_bits(int width) const {
    return width == 128 && fits;
  }
  bool export_bytes(unsigned char* out, unsigned size, bool sign) const {
    if (size != 16 || sign || !exports) {
      return false;
    }
    for (unsigned i = 0; i < 16; ++i) {
      out[15 - i] = static_cast<unsigned char>(x >> (8 * i));
    }
    return true;
  }
};

extern "C" void unsigned_conversion() {
  Integer n{amount(), nondet_bool(), nondet_bool(), nondet_bool()};
  Converted v = convert(n);
  assert(v.valid == (n.valid && n.fits && n.exports));
  assert(!v.valid || v.value == n.x);
}

struct Currency {
  const Integer* tomis;
};
struct Storage {
  std::uint64_t cells, bits;
};

extern "C" void native_fields() {
  Integer account{amount(), true, true, true};
  Integer message{amount(), true, true, true};
  Funding f = funding(Currency{&account}, Currency{&message});
  assert(f.balance.valid && f.balance.value == account.x);
  assert(f.value.valid && f.value.value == message.x);
  Storage stat{nondet_ulong(), nondet_ulong()};
  unsigned depth = nondet_uint();
  Seen s = counts(stat, depth);
  assert(s.cells == stat.cells && s.bits == stat.bits && s.depth == depth);
}
