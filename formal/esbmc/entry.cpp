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

// The unpacker, presence queries and original integer queries are external inputs.
struct Integer {
  Amount value;
  bool missing, valid, fits, exports;
  bool is_null() const {
    return missing;
  }
  const Integer& operator*() const {
    assert(!missing);
    return *this;
  }
  bool is_valid() const {
    return valid;
  }
  bool unsigned_fits_bits(int width) const {
    return width == 128 && fits;
  }
  bool export_bytes(unsigned char* out, unsigned size, bool sign) const {
    if (!exports || size != 16 || sign)
      return false;
    for (unsigned i = 0; i < 16; ++i)
      out[15 - i] = static_cast<unsigned char>(value >> (8 * i));
    return true;
  }
};

struct Extra {
  bool present;
  bool not_null() const {
    return present;
  }
};

struct CurrencyCollection {
  Integer tomis;
  Extra extra;
  bool readable;
  bool unpack(const CurrencyCollection& input) {
    *this = input;
    return input.readable;
  }
};

struct Sign {
  int value;
  int sgn() const {
    return value;
  }
};

struct Phase {
  int tot_actions, skipped_actions;
  std::uint64_t tot_msg_bits, tot_msg_cells;
  const Sign *action_fine, *total_action_fees, *total_fwd_fees, *fail_action_fine;
  CurrencyCollection remaining_balance;
};

struct MsgPrices {
  std::uint64_t lump_price, bit_price, cell_price;
  unsigned first_frac;
};

struct Config {
  int global_version;
  bool message_skip_enabled, action_fine_enabled, disable_custom_fess;
  MsgPrices fwd_mc, fwd_std;
  struct {
    unsigned max_msg_cells, max_msg_bits, max_total_msg_cells, max_total_msg_bits;
  } size_limits;
};

struct Account {
  bool is_special, master;
  bool is_masterchain() const {
    return master;
  }
};

struct Info {
  bool ihr_disabled;
  CurrencyCollection value;
};

struct RawValue {
  unsigned refs;
  unsigned size_refs() const {
    return refs;
  }
};

struct Captured {
  unsigned mode;
  bool extra;
};

// Two source statements on either side of message validation. Inputs here
// represent the original action and the value before currency normalization.
static Captured capture(unsigned mode, bool ext_msg, unsigned refs) {
  const struct {
    unsigned mode;
  } act_rec{mode};
  const RawValue raw{refs};
  const struct {
    const RawValue* value;
  } info{&raw};
#include <entry-inputs.inc>
  return {original_mode, had_extra};
}

static Dispatch enter(const Phase& ap, const Config& cfg, Account account, const Info& info, const bool* use_plain,
                      unsigned original_mode, bool ext_msg, bool had_extra, bool to_mc) {
  constexpr unsigned max_allowed_merkle_depth = 2;
  if (
#include <entry-guard.inc>
  ) {
#include <entry-body.inc>
    return d;
  }
  return {};
}

static CurrencyCollection currency() {
  return {{Amount{nondet_ulong()} << 64 | nondet_ulong(), nondet_bool(), nondet_bool(), nondet_bool(), nondet_bool()},
          {nondet_bool()},
          nondet_bool()};
}

static MsgPrices schedule() {
  return {nondet_ulong(), nondet_ulong(), nondet_ulong(), nondet_uint()};
}

static bool convertible(const Integer& n) {
  return !n.missing && n.valid && n.fits && n.exports;
}

extern "C" void entry() {
  const Sign fine{nondet_int()}, action{nondet_int()}, forwarding{nondet_int()}, reserve{nondet_int()};
  const Phase ap{nondet_int(), nondet_int(), nondet_ulong(), nondet_ulong(), &fine,
                 &action,      &forwarding,  &reserve,       currency()};
  const Config cfg{nondet_int(),
                   nondet_bool(),
                   nondet_bool(),
                   nondet_bool(),
                   schedule(),
                   schedule(),
                   {nondet_uint(), nondet_uint(), nondet_uint(), nondet_uint()}};
  const Info info{nondet_bool(), currency()};
  const Account account{nondet_bool(), nondet_bool()};
  const bool direct = nondet_bool(), enabled = nondet_bool(), external = nondet_bool(), destination = nondet_bool();
  const unsigned mode = nondet_uint(), refs = nondet_uint();
  const Captured original = capture(mode, external, refs);
  const Dispatch result =
      enter(ap, cfg, account, info, direct ? &enabled : nullptr, original.mode, external, original.extra, destination);
  const MsgPrices price = !destination && !account.master ? cfg.fwd_std : cfg.fwd_mc;
  const auto& limits = cfg.size_limits;
  const Integer balance = ap.remaining_balance.tomis, value = info.value.tomis;
  const bool eligible = direct && enabled && (mode & ~3U) == 0 && cfg.global_version == 17 && !external &&
                        info.ihr_disabled && cfg.message_skip_enabled && refs == 0 && ap.tot_actions == 1 &&
                        !account.is_special && cfg.action_fine_enabled && cfg.disable_custom_fess &&
                        !ap.remaining_balance.extra.present && !info.value.extra.present && info.value.readable &&
                        !fine.value && !action.value && !forwarding.value && !reserve.value && !ap.tot_msg_cells &&
                        !ap.tot_msg_bits && !ap.skipped_actions && convertible(balance) && convertible(value) &&
                        (balance.value >> 121) == 0 && (value.value >> 120) == 0 && (price.lump_price >> 62) == 0 &&
                        (price.bit_price >> 48) == 0 && (price.cell_price >> 48) == 0 && price.first_frac <= 65536 &&
                        limits.max_msg_cells <= 8192 && limits.max_msg_bits <= 2097152;
  assert(result.admitted == eligible);
  if (eligible) {
    assert(result.request.balance == balance.value && result.request.value == value.value);
    assert(result.request.pay_fees == (mode == 1 || mode == 3) && result.ignore_errors == (mode >= 2));
    assert(result.prices.lump == price.lump_price && result.prices.bit == price.bit_price &&
           result.prices.cell == price.cell_price && result.prices.first_frac == price.first_frac);
    assert(result.request.limit == limits.max_msg_cells && result.limits.bits == limits.max_msg_bits &&
           result.limits.depth == 2 && result.limits.all_bits == limits.max_total_msg_bits &&
           result.limits.all_cells == limits.max_total_msg_cells);
  }
}
