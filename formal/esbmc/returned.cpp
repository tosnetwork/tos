/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// What is in a message that goes back. All of `prepare_bounce_phase` is the text of the
// node, up to what it logs. Cells are models: a builder keeps what was written, in order,
// and holds the node to what a cell can hold.
#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>

using u128 = unsigned __int128;
#include <rules/returned.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" bool nondet_bool();
extern "C" unsigned nondet_uint();
extern "C" int nondet_int();
extern "C" __int128 nondet_int128();

// What a piece of a cell is. The first are slices that were not taken apart.
enum Kind {
  kNone,
  kBody,
  kBodyRoot,
  kSource,
  kRewritten,
  kDestination,
  kValue,
  kNumber,
  kAmount,
  kExtras,
  kRef,
  kBuilder
};

namespace td {
struct RefInt256 {
  __int128 n = 0;
  bool there = true;
  bool not_null() const {
    return there;
  }
  bool operator<(int x) const {
    return n < x;
  }
  bool signed_fits_bits(int bits) const {
    return bits == 64 && n >= INT64_MIN && n <= INT64_MAX;
  }
  long long to_long() const {
    return static_cast<long long>(n);
  }
  bool get_bit(unsigned bit) const {
    return (n >> bit) & 1;
  }
  const RefInt256* operator->() const {
    return this;
  }
  RefInt256& operator-=(const RefInt256& x) {
    n -= x.n;
    return *this;
  }
  RefInt256& operator+=(const RefInt256& x) {
    n += x.n;
    return *this;
  }
};
RefInt256 operator&(const RefInt256& a, const RefInt256& b) {
  return {a.n & b.n};
}
RefInt256 make_refint(unsigned long long x) {
  return {static_cast<__int128>(x)};
}
}  // namespace td

namespace tol {
#include <mask.inc>
}

constexpr int kPieces = 14;
constexpr int kCells = 6;

// The cells that a builder was given. No cell here has more than two.
struct Refs {
  int first = 0, second = 0;
  unsigned count = 0;
  void push(int cell) {
    assert(count < 2);
    (count == 0 ? first : second) = cell;
    ++count;
  }
};
struct Slice {
  Kind kind = kNone;
  unsigned bits = 0, refs = 0;
  const Slice* operator->() const {
    return this;
  }
  Slice as_bitslice() const {
    return {kind == kBody ? kBodyRoot : kNone, bits, 0};
  }
  int prefetch_ref() const {
    return kind == kValue && refs != 0 ? -kExtras : 0;
  }
};
// Cells are numbered from one; a cell below another one is a model of its own. What was
// written is in plain arrays, which the checker follows best.
static Kind kinds[kCells * kPieces];
static __int128 values[kCells * kPieces];
static unsigned widths[kCells * kPieces];
static int pieces[kCells];
static unsigned bits_of[kCells], below[kCells];
static Refs given[kCells];
static int made = 0;

namespace vm {
struct CellRef {
  int id = 0;
};
using ::Refs;
// A builder writes to its cell from the start; the node takes each one once.
struct CellBuilder {
  int id;
  CellBuilder() : id(++made) {
    assert(id < kCells);
  }
  bool put(Kind kind, __int128 value, unsigned bits, unsigned refs) {
    assert(bits_of[id] + bits <= 1023 && below[id] + refs <= 4 && pieces[id] < kPieces);
    const int at = id * kPieces + pieces[id]++;
    kinds[at] = kind;
    values[at] = value;
    widths[at] = bits;
    bits_of[id] += bits;
    below[id] += refs;
    return true;
  }
  bool store_long_bool(long long value, unsigned bits) {
    return put(kNumber, bits == 64 ? value : value & ((1LL << (bits & 63)) - 1), bits, 0);
  }
  CellBuilder& store_long(long long value, unsigned bits) {
    assert(store_long_bool(value, bits));
    return *this;
  }
  bool store_bool_bool(bool value) {
    return put(kNumber, value, 1, 0);
  }
  bool append_cellslice_bool(const Slice& s) {
    return put(s.kind, 0, s.bits, s.refs);
  }
  CellBuilder& append_cellslice(const Slice& s) {
    assert(append_cellslice_bool(s));
    return *this;
  }
  CellBuilder& store_bits(const Slice& s) {
    return append_cellslice(s);
  }
  CellBuilder& append_bitslice(const Slice& s) {
    return append_cellslice(s);
  }
  bool store_cell(int cell) {
    given[id].push(cell);
    return put(kRef, cell, 0, 1);
  }
  CellBuilder& store_ref(CellRef ref) {
    assert(store_cell(ref.id));
    return *this;
  }
  CellRef finalize_novm() const {
    return {id};
  }
  bool finalize_to(CellRef& out) {
    out = finalize_novm();
    return true;
  }
  unsigned size() const {
    return bits_of[id];
  }
  unsigned size_refs() const {
    return below[id];
  }
  Refs get_refs() const {
    return given[id];
  }
  bool can_extend_by(std::size_t bits, unsigned refs) const {
    return bits_of[id] + bits <= 1023 && below[id] + refs <= 4;
  }
  // The body in one piece; its own pieces are looked at where it was built.
  bool append_builder_bool(const CellBuilder& b) {
    return put(kBuilder, b.id, bits_of[b.id], below[b.id]);
  }
  bool store_builder_ref_bool(const CellBuilder& b) {
    return store_cell(b.id);
  }
};

// The message that came: its header, its state, one bit that says where the body is, the body.
static unsigned had_bits, had_refs;
static bool body_apart;
struct CellSlice {
  int stage = 0;  // 0: the whole message, 1: after the header, 2: after the state, 3: the body
  bool have(unsigned bits) const {
    return stage == 2 && bits == 1;
  }
  bool have_refs(int refs) const {
    return refs <= (body_apart ? 1 : static_cast<int>(had_refs));
  }
  unsigned long long prefetch_ulong(unsigned bits) const {
    assert(stage == 2 && bits == 1);
    return body_apart;
  }
  unsigned long long fetch_ulong(unsigned bits) {
    assert(stage == 2 && bits == 1);
    stage = 3;
    return body_apart;
  }
  int prefetch_ref() const {
    assert(stage == 3 && body_apart);
    return kBody;
  }
  unsigned size() const {
    assert(stage == 3);
    return had_bits;
  }
  Slice prefetch_bits(int bits) const {
    assert(stage == 3 && bits >= 0 && static_cast<unsigned>(bits) <= had_bits);
    return {kBodyRoot, static_cast<unsigned>(bits), 0};
  }
};
struct Message {
  bool is_null() const {
    return false;
  }
};
CellSlice load_cell_slice(Message) {
  return {};
}
CellSlice load_cell_slice(int cell) {
  assert(cell == kBody);
  return {3};
}

// What the node counts for the price. Each count gives any new size; what is counted is held.
static int counted_bodies, counted_extras, extras_cell;
static unsigned long long all_cells, all_bits;
static Refs counted;
struct CellStorageStat {
  unsigned long long cells = 0, bits = 0;
  void count() {
    cells = all_cells = nondet_ulong();
    bits = all_bits = nondet_ulong();
  }
  void add_used_storage(int ref) {
    assert(ref == 0 || ref == -kExtras);
    extras_cell = ref;
    counted_extras++;
    count();
  }
  void add_used_storage(const Refs& refs) {
    counted = refs;
    counted_bodies++;
    count();
  }
};
}  // namespace vm

namespace block {
struct CurrencyCollection {
  td::RefInt256 tomis;
  bool extra = false;
  bool is_valid() const {
    return tomis.n >= 0;
  }
  CurrencyCollection& operator-=(const CurrencyCollection& x) {
    tomis -= x.tomis;
    extra = extra && !x.extra;
    return *this;
  }
  CurrencyCollection& operator-=(const td::RefInt256& x) {
    tomis -= x;
    return *this;
  }
  CurrencyCollection& operator+=(const td::RefInt256& x) {
    tomis += x;
    return *this;
  }
  bool store(vm::CellBuilder& cb) const;
};
namespace tlb {
// Four bits of length and the bytes that the amount needs.
unsigned width(__int128 n) {
  unsigned bits = 4;
  for (unsigned byte = 0; byte < 16; ++byte) {
    bits += (n >> (8 * byte)) != 0 ? 8 : 0;
  }
  return bits;
}
struct Amounts {
  bool store_integer_ref(vm::CellBuilder& cb, const td::RefInt256& x) const {
    return x.n >= 0 && width(x.n) <= 124 && cb.put(kAmount, x.n, width(x.n), 0);
  }
  bool store_long(vm::CellBuilder& cb, long long x) const {
    return store_integer_ref(cb, td::RefInt256{x});
  }
};
static const Amounts t_Tomis;
}  // namespace tlb
bool CurrencyCollection::store(vm::CellBuilder& cb) const {
  return tlb::t_Tomis.store_integer_ref(cb, tomis) && cb.put(kExtras, extra, 1, extra);
}
}  // namespace block

struct Info {
  bool ihr_disabled, bounce, bounced;
  Slice src, dest, value;
  std::uint64_t created_lt;
  std::uint32_t created_at;
};
static Info came;
namespace gen {
struct Message {
  struct Record {};
};
struct CommonMsgInfo {
  using Record_int_msg_info = Info;
};
struct State {
  bool skip(vm::CellSlice& cs) const {
    assert(cs.stage == 1);
    cs.stage = 2;
    return true;
  }
};
static const State t_Maybe_Either_StateInit_Ref_StateInit;
}  // namespace gen
namespace tlb {
bool unpack(vm::CellSlice& cs, Info& info) {
  assert(cs.stage == 0);
  cs.stage = 1;
  info = came;
  return true;
}
}  // namespace tlb

struct ComputePhase {
#include <reasons.inc>
  int skip_reason;
  bool success;
  td::RefInt256 gas_fees;
  std::uint64_t gas_used;
  int exit_code, vm_steps;
};
struct ActionPhase {
  int result_code;
  td::RefInt256 action_fine;
};
struct BouncePhase {
  bool ok = false, nofunds = false;
  unsigned long long msg_bits = 0, msg_cells = 0, fwd_fees = 0, fwd_fees_collected = 0;
  vm::CellRef out_msg;
};

static unsigned long long price, first;
static bool dearer;
struct MsgPrices {
  bool master;
  unsigned long long compute_fwd_fees(unsigned long long cells, unsigned long long bits) const {
    assert(master == dearer);
    assert(cells == vm::all_cells && bits == vm::all_bits);
    return price;
  }
  unsigned long long get_first_part(unsigned long long fee) const {
    assert(fee == price);
    return first;
  }
};
struct ActionPhaseConfig {
  int bounce_msg_body, global_version;
  bool extra_currency_v2;
  MsgPrices fwd_std{false}, fwd_mc{true};
  const MsgPrices& fetch_msg_prices(bool master) const {
    return master ? fwd_mc : fwd_std;
  }
};
struct Account {
  bool master;
  bool is_masterchain() const {
    return master;
  }
};

namespace std {
template <class T>
struct Owned {
  T held;
  bool there = false;
  T& operator*() {
    return held;
  }
  T* operator->() {
    return &held;
  }
  explicit operator bool() const {
    return there;
  }
  void reset() {
    there = false;
  }
};
template <class T>
Owned<T> make_unique() {
  return {T{}, true};
}
}  // namespace std

struct Out {
  unsigned long long count = 0;
  int last = 0;
  unsigned long long size() const {
    return count;
  }
  void push_back(vm::CellRef ref) {
    ++count;
    last = ref.id;
  }
};

static bool address_ok, to_master;
bool check_rewrite_dest_addr(Slice& dest, const ActionPhaseConfig&, bool* to_mc) {
  assert(dest.kind == kSource);
  dest.kind = kRewritten;
  *to_mc = to_master;
  return address_ok;
}

#define FAIL_UNLESS(x) assert(x)
#define LOG(x) Nothing()
struct Nothing {
  template <class T>
  Nothing& operator<<(const T&) {
    return *this;
  }
};

struct Transaction {
  vm::Message in_msg;
  Slice in_msg_body;
  Info in_msg_info;
  bool bounce_enabled, new_bounce_format = false, new_bounce_format_full_body = false;
  td::RefInt256 in_msg_extra_flags;
  std::Owned<BouncePhase> bounce_phase;
  std::Owned<ComputePhase> compute_phase;
  std::Owned<ActionPhase> action_phase;
  Account account;
  block::CurrencyCollection msg_balance_remaining, balance, total_fees;
  std::uint64_t start_lt, end_lt;
  std::uint32_t now;
  Out out_msgs;

  void read_flags() {
#include <flags.inc>
  }
#include <bounce.inc>
};

static bool holds(int c, int at, Kind kind, __int128 value, unsigned bits) {
  return at < pieces[c] && kinds[c * kPieces + at] == kind && values[c * kPieces + at] == value &&
         widths[c * kPieces + at] == bits;
}

// How far the message got: it did not run, it ran and failed, or its actions were tried.
enum Phase { kNotRun, kRan, kActed };

template <unsigned flags, Phase phase>
void goes_back(bool returns_bodies) {
  constexpr bool is_new = (flags & 1) != 0, is_full = (flags & 2) != 0;
  constexpr bool ran = phase != kNotRun, acted = phase == kActed;
  static_assert(ComputePhase::sk_no_state == 1 && ComputePhase::sk_bad_state == 2 && ComputePhase::sk_no_gas == 3 &&
                ComputePhase::sk_suspended == 4);
  assert(returned_rules::is_new(flags) == is_new && returned_rules::is_full(flags) == is_full);
  vm::had_bits = nondet_uint();
  vm::had_refs = nondet_uint();
  vm::body_apart = nondet_bool();
  __ESBMC_assume(vm::had_bits <= 1023 && vm::had_refs <= 4);
  price = nondet_ulong();
  first = nondet_ulong();
  __ESBMC_assume(price <= INT64_MAX && first <= price);
  address_ok = nondet_bool();
  to_master = nondet_bool();

  Transaction t;
  const bool extras = nondet_bool();
  __int128 value = nondet_int128(), more = nondet_int128(), gas = nondet_int128(), fine = nondet_int128();
  constexpr __int128 kMost = static_cast<__int128>(1) << 119;
  __ESBMC_assume(value >= 0 && value < kMost && more >= 0 && more < kMost && gas >= 0 && gas < kMost && fine >= 0 &&
                 fine < kMost);
  came.src = {kSource, 267, 0};
  came.dest = {kDestination, 267, 0};
  came.value = {kValue, block::tlb::width(value) + 1, extras};
  came.created_lt = nondet_ulong();
  came.created_at = nondet_uint();
  came.bounce = true;
  came.ihr_disabled = nondet_bool();
  came.bounced = nondet_bool();
  t.in_msg_info = came;
  t.in_msg_body = {kBody, vm::had_bits, vm::had_refs};
  t.bounce_enabled = nondet_bool();
  t.in_msg_extra_flags = {static_cast<__int128>(flags)};
  t.read_flags();
  t.compute_phase = {{}, true};
  t.compute_phase->skip_reason = ran ? static_cast<int>(ComputePhase::sk_none) : nondet_int();
  __ESBMC_assume(ran || (t.compute_phase->skip_reason >= 1 && t.compute_phase->skip_reason <= 4));
  t.compute_phase->success = acted;
  t.compute_phase->gas_fees = {gas, ran};
  t.compute_phase->gas_used = nondet_ulong();
  t.compute_phase->exit_code = nondet_int();
  t.compute_phase->vm_steps = nondet_int();
  t.action_phase = {{nondet_int(), {fine, nondet_bool()}}, acted};
  t.account.master = nondet_bool();
  dearer = to_master || t.account.master;
  t.msg_balance_remaining = {{value}, extras};
  t.balance = {{value + more}, extras || nondet_bool()};
  t.start_lt = nondet_ulong();
  t.end_lt = nondet_ulong();
  t.now = nondet_uint();
  t.out_msgs.count = nondet_uint();
  __ESBMC_assume(t.start_lt < (1ULL << 63) && t.end_lt < (1ULL << 63) && t.out_msgs.count <= 255);
  const Transaction before = t;

  ActionPhaseConfig cfg;
  cfg.bounce_msg_body = returns_bodies ? 256 : 0;
  cfg.global_version = nondet_int();
  cfg.extra_currency_v2 = nondet_bool();
  __ESBMC_assume(cfg.global_version >= 12 && cfg.global_version <= 17);

  const bool done = t.prepare_bounce_phase(cfg);

  assert(done == (before.bounce_enabled && address_ok));
  assert(static_cast<bool>(t.bounce_phase) == done);
  if (!done) {
    assert(t.out_msgs.count == before.out_msgs.count && t.balance.tomis.n == before.balance.tomis.n);
    assert(t.total_fees.tomis.n == before.total_fees.tomis.n && t.end_lt == before.end_lt);
    return;
  }
  // What is paid for: the cells below the body, and the extra currencies by the old rules.
  assert(vm::counted_bodies == 1);
  const bool pays_extras = !cfg.extra_currency_v2 || cfg.global_version < 13;
  assert(vm::counted_extras == pays_extras);
  assert(vm::extras_cell == (pays_extras && extras ? -kExtras : 0));
  assert(t.bounce_phase->msg_cells == vm::all_cells && t.bounce_phase->msg_bits == vm::all_bits);
  assert(vm::counted.count == (is_new ? 2 : 0));
  const __int128 after_gas = ran ? value - gas : value;
  const __int128 funds = acted && t.action_phase->action_fine.there ? after_gas - fine : after_gas;
  assert(t.bounce_phase->nofunds == (funds < static_cast<__int128>(price)));
  assert(t.bounce_phase->ok == !t.bounce_phase->nofunds);
  if (t.bounce_phase->nofunds) {
    assert(t.out_msgs.count == before.out_msgs.count && t.end_lt == before.end_lt);
    assert(t.balance.tomis.n == before.balance.tomis.n && t.total_fees.tomis.n == before.total_fees.tomis.n);
    return;
  }

  // The header: who and what, and the time of this transaction.
  // Cells are numbered as they are begun: the body, the two below it, the message.
  constexpr int body = 1, original = 2, told = 3, message = is_new ? 4 : 2;
  assert(t.out_msgs.count == before.out_msgs.count + 1);
  assert(t.out_msgs.last == message && t.bounce_phase->out_msg.id == message);
  assert(t.end_lt == before.end_lt + 1);
  const __int128 left = funds - static_cast<__int128>(price);
  assert(holds(message, 0, kNumber, 5, 4));
  assert(holds(message, 1, kDestination, 0, 267));
  assert(holds(message, 2, kRewritten, 0, 267));
  assert(holds(message, 3, kAmount, left, block::tlb::width(left)));
  assert(holds(message, 4, kExtras, extras, 1));
  assert(holds(message, 5, kAmount, flags, block::tlb::width(flags)));
  assert(holds(message, 6, kAmount, price - first, block::tlb::width(price - first)));
  assert(holds(message, 7, kNumber, static_cast<long long>(before.start_lt + 1 + before.out_msgs.count), 64));
  assert(holds(message, 8, kNumber, before.now, 32));
  assert(holds(message, 9, kNumber, 0, 1));

  // Where the body is.
  unsigned head_bits = 0;
  for (int i = 0; i < 10; ++i) {
    head_bits += widths[message * kPieces + i];
  }
  const u128 bits = is_new           ? returned_rules::told_bits(ran)
                    : returns_bodies ? returned_rules::short_bits(vm::had_bits)
                                     : 0;
  const bool stays = returned_rules::stays(head_bits, extras, bits, is_new ? 2 : 0) == 1;
  assert(pieces[message] == 12 && holds(message, 10, kNumber, !stays, 1));
  assert(kinds[message * kPieces + 11] == (stays ? kBuilder : kRef) && values[message * kPieces + 11] == body);
  assert(bits_of[body] == bits && below[body] == (is_new ? 2U : 0U));

  // What is in it.
  if (!is_new) {
    assert(pieces[body] == (returns_bodies ? 2 : 0));
    assert(!returns_bodies || holds(body, 0, kNumber, 0xffffffff, 32));
    assert(!returns_bodies || holds(body, 1, kBodyRoot, 0, static_cast<unsigned>(bits) - 32));
  } else {
    assert(pieces[body] == (ran ? 8 : 6));
    assert(holds(body, 0, kNumber, 0xfffffffe, 32));
    assert(kinds[body * kPieces + 1] == kRef && kinds[body * kPieces + 2] == kRef);
    assert(given[body].first == original && given[body].second == told);
    assert(vm::counted.first == original && vm::counted.second == told);
    assert(pieces[original] == 1 && holds(original, 0, is_full ? kBody : kBodyRoot, 0, vm::had_bits));
    assert(below[original] == (is_full ? vm::had_refs : 0));
    assert(pieces[told] == 3 && holds(told, 0, kValue, 0, came.value.bits));
    assert(holds(told, 1, kNumber, static_cast<long long>(came.created_lt), 64));
    assert(holds(told, 2, kNumber, came.created_at, 32));
    const int code = !ran    ? -before.compute_phase.held.skip_reason
                     : acted ? before.action_phase.held.result_code
                             : before.compute_phase.held.exit_code;
    assert(holds(body, 3, kNumber, phase, 8));
    assert(holds(body, 4, kNumber, static_cast<std::uint32_t>(code), 32));
    assert(holds(body, 5, kNumber, ran, 1));
    assert(!ran || holds(body, 6, kNumber, static_cast<std::uint32_t>(before.compute_phase.held.gas_used), 32));
    assert(!ran || holds(body, 7, kNumber, static_cast<std::uint32_t>(before.compute_phase.held.vm_steps), 32));
  }
#ifdef REACHABLE
  const bool hard_case = extras && left > 0 && first > 0 && price > first && vm::had_bits == 1023 && vm::had_refs == 4;
  assert(!hard_case);
#endif
}

#define GOES_BACK(name, returns_bodies, flags) \
  extern "C" void name##_not_run() {           \
    goes_back<flags, kNotRun>(returns_bodies); \
  }                                            \
  extern "C" void name##_ran() {               \
    goes_back<flags, kRan>(returns_bodies);    \
  }                                            \
  extern "C" void name##_acted() {             \
    goes_back<flags, kActed>(returns_bodies);  \
  }
GOES_BACK(empty, false, 0)
GOES_BACK(shortened, true, 0)
// The second flag alone changes nothing.
GOES_BACK(idle_flag, nondet_bool(), 2)
GOES_BACK(root, nondet_bool(), 1)
GOES_BACK(full, nondet_bool(), 3)
