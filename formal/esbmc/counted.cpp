/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// What one message adds to the sums of a block, by the way it came or goes, and what part of fees is burned. The
// functions are the text of the node; cells are models that know what each of them holds and in which order.
#include <cassert>
#include <cstdint>

using u128 = unsigned __int128;
#include <rules/block.h>

extern "C" u128 nondet_uint128();
extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();

using Int = __int128;
inline Int amount() {
  const u128 n = nondet_uint128();
  __ESBMC_assume(n < u128{1} << 120);
  return static_cast<Int>(n);
}

namespace std {
template <class T>
T&& move(T& x) {
  return static_cast<T&&>(x);
}
}  // namespace std

namespace td {
struct RefInt256 {
  Int n = 0;
  bool there = false;
  bool is_null() const {
    return !there;
  }
  bool not_null() const {
    return there;
  }
};
inline RefInt256 zero_refint() {
  return {0, true};
}
inline RefInt256 make_refint(unsigned long long n) {
  return {static_cast<Int>(n), true};
}
inline int cmp(const RefInt256& a, const RefInt256& b) {
  assert(a.there && b.there);
  return a.n < b.n ? -1 : a.n > b.n;
}
}  // namespace td
using td::cmp;
inline td::RefInt256 operator+(td::RefInt256 a, td::RefInt256 b) {
  assert(a.there && b.there);
  return {a.n + b.n, true};
}
inline td::RefInt256 operator*(td::RefInt256 a, unsigned b) {
  assert(a.there && a.n >= 0);
  return {static_cast<Int>(static_cast<u128>(a.n) * b), true};
}
inline td::RefInt256 operator/(td::RefInt256 a, td::RefInt256 b) {
  // Neither is below nought, so a division without signs is the same, and the solver has one kind of it.
  assert(a.there && b.there && a.n >= 0 && b.n > 0);
  return {static_cast<Int>(static_cast<u128>(a.n) / static_cast<u128>(b.n)), true};
}

// The message and its record.
struct {
  Int value, left, extra_flags, fee;
  unsigned extra;
  bool whole;
} m;

namespace vm {
// What a cell holds, and how far it was read.
struct CellSlice {
  enum What { None, Record, Envelope, Message, Value, Extra, Amount } what = None;
  int kind = 0, bits = 0, refs = 0;
  Int n = 0;
  CellSlice& write() {
    return *this;
  }
  bool not_null() const {
    return what != None;
  }
  int size_refs() const;
  bool have(unsigned bits_, unsigned refs_ = 0) const;
  bool advance(int by) {
    assert(what == Record);
    bits += by;
    return m.whole;
  }
  CellSlice fetch_ref();
};
using Cell = CellSlice;
struct CellBuilder {
  // First the fees, for a message that came, then coins, then the other currencies.
  Int put[2] = {0, 0};
  int amounts = 0;
  unsigned extra = 0;
  bool extra_put = false;
  bool append_cellslice_bool(CellSlice from) {
    if (from.what == CellSlice::Extra) {
      assert(!extra_put);
      extra = m.extra;
      return extra_put = true;
    }
    assert(from.what == CellSlice::Amount);
    return coins(from.n);
  }
  bool coins(Int n) {
    assert(amounts < 2 && !extra_put && n >= 0);
    if (n >= Int{1} << 120) {
      return false;
    }
    put[amounts++] = n;
    return true;
  }
};
}  // namespace vm
template <class T>
using Ref = T;

enum {
  msg_import_ext,
  msg_import_ihr,
  msg_import_imm,
  msg_import_fin,
  msg_import_tr,
  msg_discard_fin,
  msg_discard_tr,
  msg_import_deferred_fin,
  msg_import_deferred_tr,
  msg_export_ext,
  msg_export_imm,
  msg_export_new,
  msg_export_tr,
  msg_export_deq,
  msg_export_deq_short,
  msg_export_tr_req,
  msg_export_deq_imm,
  msg_export_new_defer,
  msg_export_deferred_tr
};
inline int tag_bits(int kind) {
  return kind == msg_import_deferred_fin || kind == msg_import_deferred_tr || kind == msg_export_new_defer ||
                 kind == msg_export_deferred_tr
             ? 5
             : 3;
}
inline int cells(int kind) {
  return kind == msg_export_imm ? 3 : kind == msg_export_deq ? 1 : kind == msg_export_deq_short ? 0 : 2;
}
inline int vm::CellSlice::size_refs() const {
  assert(what == Record && bits == tag_bits(kind));
  return cells(kind) - refs;
}
inline bool vm::CellSlice::have(unsigned bits_, unsigned refs_) const {
  assert(what == Record && bits == 0 && bits_ >= 3 && refs_ == static_cast<unsigned>(cells(kind)));
  return m.whole;
}
// The first cell of a record is the envelope.
inline vm::CellSlice vm::CellSlice::fetch_ref() {
  assert(what == Record && refs < cells(kind));
  return {refs++ == 0 ? Envelope : Extra};
}
inline vm::CellSlice load_cell_slice(vm::CellSlice cell) {
  assert(cell.what == vm::CellSlice::Envelope || cell.what == vm::CellSlice::Message);
  return cell;
}

struct Tomis {
  // The fee of a record, after its cells; or the coins of a value, before its other currencies.
  bool as_integer_skip_to(vm::CellSlice& cs, td::RefInt256& to) const {
    if (cs.what == vm::CellSlice::Value) {
      cs.what = vm::CellSlice::Extra;
      to = {m.value, true};
      return true;
    }
    assert(cs.what == vm::CellSlice::Record && cs.refs == cells(cs.kind) && cs.bits == tag_bits(cs.kind));
    to = {m.fee, m.whole};
    return m.whole;
  }
  td::RefInt256 as_integer_skip(vm::CellSlice& cs) const {
    td::RefInt256 to;
    as_integer_skip_to(cs, to);
    return to;
  }
  td::RefInt256 as_integer(vm::CellSlice cs) const {
    assert(cs.what == vm::CellSlice::Amount);
    return {cs.n, true};
  }
  vm::CellSlice fetch(vm::CellSlice& cs) const {
    td::RefInt256 n;
    return as_integer_skip_to(cs, n) ? vm::CellSlice{vm::CellSlice::Amount, 0, 0, 0, n.n} : vm::CellSlice{};
  }
  bool store_integer_ref(vm::CellBuilder& cb, td::RefInt256 n) const {
    assert(n.there);
    return cb.coins(n.n);
  }
};
const Tomis t_Tomis;
struct MsgEnvelope {
  struct Record {
    vm::CellSlice msg, fwd_fee_remaining;
  };
  bool unpack(vm::CellSlice cs, Record& to) const {
    assert(cs.what == vm::CellSlice::Envelope);
    to = {{vm::CellSlice::Message}, {vm::CellSlice::Amount, 0, 0, 0, m.left}};
    return m.whole;
  }
};
const MsgEnvelope t_MsgEnvelope;
struct Message {
  bool extract_info(vm::CellSlice cs) const {
    assert(cs.what == vm::CellSlice::Message);
    return m.whole;
  }
};
const Message t_Message;
struct CommonMsgInfo {
  struct Record_int_msg_info {
    vm::CellSlice value, extra_flags;
  };
  bool unpack(vm::CellSlice cs, Record_int_msg_info& to) const {
    assert(cs.what == vm::CellSlice::Message);
    to = {{vm::CellSlice::Value}, {vm::CellSlice::Amount, 0, 0, 0, m.extra_flags}};
    return m.whole;
  }
};
const CommonMsgInfo t_CommonMsgInfo;
struct ExtraCurrencyCollection {
  bool null_value(vm::CellBuilder& cb) const {
    assert(!cb.extra_put);
    return cb.extra_put = true;
  }
};
const ExtraCurrencyCollection t_ExtraCurrencyCollection;
struct CurrencyCollection {
  bool null_value(vm::CellBuilder& cb) const {
    return cb.coins(0) && t_ExtraCurrencyCollection.null_value(cb);
  }
};
const CurrencyCollection t_CurrencyCollection;
struct ImportFees {
  bool null_value(vm::CellBuilder& cb) const {
    return cb.coins(0) && t_CurrencyCollection.null_value(cb);
  }
};
const ImportFees t_ImportFees;

struct InMsg {
  int get_tag(const vm::CellSlice& cs) const {
    return cs.kind;
  }
  bool get_import_fees(vm::CellBuilder& cb, vm::CellSlice& cs, int global_version) const;
};
struct OutMsg {
  int get_tag(const vm::CellSlice& cs) const {
    return cs.kind;
  }
  bool get_export_value(vm::CellBuilder& cb, vm::CellSlice& cs, int global_version) const;
};
struct BurningConfig {
  unsigned fee_burn_num, fee_burn_denom;
#include <burnt.inc>
};
#include <counted.inc>

inline void hard_case() {
#ifdef REACHABLE
  assert(!"reached");
#endif
}
inline int message(int first, int last) {
  m = {amount(), amount(), amount(), amount(), nondet_uint(), nondet_bool()};
  const unsigned kind = nondet_uint();
  __ESBMC_assume(kind >= static_cast<unsigned>(first) && kind <= static_cast<unsigned>(last));
  return static_cast<int>(kind);
}
// Since version 12 a message has no fee for direct delivery.
inline int version() {
  const unsigned version = nondet_uint();
  __ESBMC_assume(version >= 12 && version < 1000);
  return static_cast<int>(version);
}

extern "C" void came() {
  const int kind = message(msg_import_ext, msg_import_deferred_tr);
  __ESBMC_assume(kind != msg_discard_fin && kind != msg_discard_tr);
  vm::CellSlice cs{vm::CellSlice::Record, kind};
  vm::CellBuilder cb;
  const bool counted = InMsg{}.get_import_fees(cb, cs, version());
  const bool outside = kind == msg_import_ext, here = kind == msg_import_imm;
  const bool passing = kind == msg_import_tr || kind == msg_import_deferred_tr;
  const int way = outside ? 0 : here ? 1 : passing ? 3 : 2;
  // A message that was held back and goes on pays nothing for it. One that is delivered pays all that is left.
  const Int charge = kind == msg_import_tr ? m.fee : 0;
  // The record of a message of this block names the fee itself; that it is what the envelope has left is
  // checked elsewhere.
  const Int left = here ? m.fee : m.left;
  // What came has to fit an amount.
  const bool fits = here || m.value + left < Int{1} << 120;
  const bool allowed =
      outside || (m.whole && fits && kind != msg_import_ihr && (here || (passing ? charge <= left : m.fee == left)));
  assert(counted == allowed && "which records are counted");
  if (counted) {
    hard_case();
    assert(cb.amounts == 2 && cb.extra_put);
    assert(static_cast<u128>(cb.put[0]) == block_rules::import_fee(way, left, charge) &&
           "the fees of a message that came");
    assert(static_cast<u128>(cb.put[1]) == block_rules::imported(way, m.value, left) && "what came with a message");
    assert(cb.extra == (way >= 2 ? m.extra : 0) && "the other currencies that came");
  }
}

extern "C" void went() {
  const int kind = message(msg_export_ext, msg_export_deferred_tr);
  vm::CellSlice cs{vm::CellSlice::Record, kind};
  vm::CellBuilder cb;
  const bool counted = OutMsg{}.get_export_value(cb, cs, version());
  const bool queued = kind == msg_export_new || kind == msg_export_tr || kind == msg_export_tr_req ||
                      kind == msg_export_new_defer || kind == msg_export_deferred_tr;
  const bool fits = !queued || m.value + m.left < Int{1} << 120;
  assert(counted == (m.whole && fits) && "which records are counted");
  if (counted) {
    hard_case();
    assert(cb.amounts == 1 && cb.extra_put);
    assert(static_cast<u128>(cb.put[0]) == (queued ? block_rules::exported(m.value, m.left) : 0) &&
           "what went with a message");
    assert(cb.extra == (queued ? m.extra : 0) && "the other currencies that went");
  }
}

extern "C" void burned_part() {
  const BurningConfig config{nondet_uint(), nondet_uint()};
  __ESBMC_assume(config.fee_burn_denom > 0 && config.fee_burn_num <= config.fee_burn_denom);
  const std::uint64_t fees = nondet_ulong();
  const td::RefInt256 part = config.calculate_burned_fees(td::RefInt256{static_cast<Int>(fees), true});
  hard_case();
  assert(part.there &&
         static_cast<u128>(part.n) == block_rules::burnt(config.fee_burn_num, config.fee_burn_denom, fees) &&
         "what is burned");
}
