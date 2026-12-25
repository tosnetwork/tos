/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// What a transaction leaves of the account: what `compute_state` writes, what the transaction
// tells, and what `commit` hands to the next transaction of the block. Both are the text of the
// node, except for its logs, for the count of the cells and for the check against the schema. Cells are models: a builder keeps
// what was written, in order, and holds the node to what a cell can hold.
#include <cassert>
#include <cstdint>
#include <utility>

using u128 = unsigned __int128;
#include <rules/kept.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" bool nondet_bool();
extern "C" unsigned nondet_uint();
extern "C" int nondet_int();
extern "C" __int128 nondet_int128();

enum Kind { kNone, kNumber, kAmount, kExtras, kSize, kHash, kAddress, kRef, kStorage };

constexpr int kPieces = 11;
constexpr int kCells = 8;
// Cells are numbered from one. What was written is in plain arrays, which the checker follows best.
static Kind kinds[kCells * kPieces];
static __int128 values[kCells * kPieces];
static unsigned widths[kCells * kPieces];
static int pieces[kCells];
static unsigned bits_of[kCells], below[kCells];
static int made = 0;

struct Hash {
  std::uint64_t n = 0;
  Hash bits() const {
    return *this;
  }
  bool operator==(const Hash& x) const {
    return n == x.n;
  }
  int to_hex(int = 256) const {
    return 0;
  }
};

// The transaction that is committed, and the hash of the one state that is frozen.
constexpr int kRoot = -1;
static Hash root_hash, made_hash;
static int hashed = 0;

struct Cell {
  int id = 0;
  bool not_null() const {
    return id != 0;
  }
  void clear() {
    id = 0;
  }
  const Cell* operator->() const {
    return this;
  }
  Hash get_hash() const {
    if (id == kRoot) {
      return root_hash;
    }
    hashed = id;
    return made_hash;
  }
};

struct Slice {
  Kind kind = kNone;
  int cell = 0;
  unsigned skipped = 0;
  void clear() {
    *this = Slice{};
  }
  Slice& unique_write() {
    return *this;
  }
  bool skip_ext(unsigned ext) {
    skipped = ext;
    return true;
  }
};

namespace td {
struct RefInt256 {
  __int128 n = 0;
  bool there = true;
  bool not_null() const {
    return there;
  }
};
int sgn(const RefInt256& x) {
  return x.n > 0 ? 1 : x.n < 0 ? -1 : 0;
}
template <class T>
struct Ref : T {
  template <class NoVm>
  Ref(bool, NoVm, const Cell& of) {
    this->kind = kStorage;
    this->cell = of.id;
  }
};
}  // namespace td

template <class T>
struct Optional {
  T held{};
  bool there = false;
  explicit operator bool() const {
    return there;
  }
  bool operator!() const {
    return !there;
  }
  T& value() {
    return held;
  }
};

namespace vm {
struct NoVm {};
using CellSlice = ::Slice;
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
  bool store_bits_bool(const Hash& hash) {
    return put(kHash, hash.n, 256, 0);
  }
  bool store_maybe_ref(const ::Cell& cell) {
    return put(kRef, cell.id, 1, cell.id != 0);
  }
  bool append_cellslice_bool(const CellSlice& s) {
    assert(s.skipped == 0);
    return s.kind == kStorage ? put(s.kind, s.cell, bits_of[s.cell], below[s.cell]) : put(s.kind, s.cell, 267, 0);
  }
  // The builder is empty afterwards and can begin another cell.
  ::Cell finalize() {
    const int done = id;
    id = ++made;
    return {done};
  }
  bool finalize_to(::Cell& out) {
    out = finalize();
    return true;
  }
  unsigned size_ext() const {
    return bits_of[id] + (below[id] << 16);
  }
};
Slice load_cell_slice_ref(const ::Cell& cell) {
  return {kStorage, cell.id};
}
}  // namespace vm
using vm::load_cell_slice_ref;

// A length of `head` bits and the bytes that the number needs.
static unsigned width(__int128 n, unsigned head) {
  unsigned bits = head;
  for (unsigned byte = 0; byte < 16; ++byte) {
    bits += (n >> (8 * byte)) != 0 ? 8 : 0;
  }
  return bits;
}

namespace block {
namespace tlb {
struct Amounts {
  bool store_integer_ref(vm::CellBuilder& cb, const td::RefInt256& x) const {
    return x.n >= 0 && width(x.n, 4) <= 124 && cb.put(kAmount, x.n, width(x.n, 4), 0);
  }
};
static const Amounts t_Tomis;
}  // namespace tlb
bool store_UInt7(vm::CellBuilder& cb, unsigned long long x) {
  return x < (1ULL << 48) && cb.put(kSize, x, width(x, 3), 0);
}
struct CurrencyCollection {
  td::RefInt256 tomis;
  int extra = 0;
  bool is_zero() const {
    return tomis.n == 0 && extra == 0;
  }
  bool store(vm::CellBuilder& cb) const {
    return tlb::t_Tomis.store_integer_ref(cb, tomis) && cb.put(kExtras, extra, 1, extra != 0);
  }
};
}  // namespace block

struct Used {
  unsigned long long cells = 0, bits = 0;
};
struct Counter {
  int id = 0;
  void apply_child_stat(Counter&& child) {
    id = child.id;
  }
};
struct SerializeConfig {
  int global_version;
  bool disable_anycast;
};

#define FAIL_UNLESS(x) assert(x)
#define LOG(x) Nothing()
struct Nothing {
  template <class T>
  Nothing& operator<<(const T&) {
    return *this;
  }
};

struct Account {
  enum { acc_nonexist = 0, acc_uninit = 1, acc_frozen = 2, acc_active = 3, acc_deleted = 4 };
  int status;
  Hash addr, addr_orig, addr_rewrite, state_hash, last_trans_hash_;
  bool addr_rewrite_length_set, tick, tock;
  int addr_rewrite_length, fixed_prefix_length;
  Slice my_addr, my_addr_exact, storage, inner_state;
  unsigned long long last_trans_lt_, last_trans_end_lt_;
  unsigned last_paid;
  Used storage_used;
  Optional<Counter> account_storage_stat;
  Optional<Hash> storage_dict_hash;
  block::CurrencyCollection balance;
  td::RefInt256 due_payment;
  Cell total_state, code, data, library;
  int pushed = 0;
  unsigned long long pushed_lt = 0;

  bool init_rewrite_addr(int, const Hash&) {
    assert(false);
    return false;
  }
  void push_transaction(const Cell& root, unsigned long long lt) {
    pushed = root.id;
    pushed_lt = lt;
  }
#include <account.inc>
};

struct Transaction {
  Account& account;
  int acc_status;
  bool was_activated, was_created, was_frozen, was_deleted;
  bool force_remove_anycast_address = false, orig_addr_rewrite_set = false;
  int new_addr_rewrite_length = -1;
  Hash orig_addr_rewrite, frozen_hash;
  bool new_tick, new_tock;
  int new_fixed_prefix_length;
  unsigned long long start_lt, end_lt;
  unsigned last_paid;
  block::CurrencyCollection balance;
  td::RefInt256 due_payment;
  Cell new_code, new_data, new_library, new_total_state, root;
  Slice new_storage, new_inner_state, my_addr;
  Used new_storage_used;
  Optional<Counter> new_account_storage_stat;
  Optional<Hash> new_storage_dict_hash;

  // What is counted is not looked at here. Only a state with cells below it can have a dictionary.
  void count_storage() {
    new_storage_used = {nondet_ulong(), nondet_ulong()};
    __ESBMC_assume(new_storage_used.cells < (1ULL << 48) && new_storage_used.bits < (1ULL << 48));
    new_storage_dict_hash = {{nondet_ulong()}, nondet_bool()};
    __ESBMC_assume(!new_storage_dict_hash || acc_status == Account::acc_active);
    new_account_storage_stat = {{7}, nondet_bool()};
  }
#include <commit.inc>
#include <state.inc>
};

static bool holds(int c, int at, Kind kind, __int128 value, unsigned bits) {
  return at < pieces[c] && kinds[c * kPieces + at] == kind && values[c * kPieces + at] == value &&
         widths[c * kPieces + at] == bits;
}

// A state from piece `at`; `mark` is the bit of an active account in front of it.
static void holds_state(int c, int at, bool mark, const Transaction& before) {
  const int prefix = before.new_fixed_prefix_length;
  const int flags = before.new_tick * 2 + before.new_tock;
  const unsigned one = mark;
  assert(holds(c, at, kNumber, prefix ? (one << 6) + 32 + prefix : (one << 1), (prefix ? 6 : 1) + one));
  assert(holds(c, at + 1, kNumber, flags ? 4 + flags : 0, flags ? 3 : 1));
  assert(holds(c, at + 2, kRef, before.new_code.id, 1));
  assert(holds(c, at + 3, kRef, before.new_data.id, 1));
  assert(holds(c, at + 4, kRef, before.new_library.id, 1));
  assert(pieces[c] == at + 5);
}

// What the phases left. A frozen account was so before the transaction or froze in it.
enum Ended { kDeleted, kUninit, kFroze, kWasFrozen, kActive };

template <Ended ended>
void leaves() {
  constexpr unsigned standing = ended == kDeleted ? 0 : ended == kUninit ? 1 : ended == kActive ? 3 : 2;
  root_hash = {nondet_ulong()};
  made_hash = {nondet_ulong()};

  // An account whose address is not rewritten.
  Account acc;
  acc.status = nondet_int();
  __ESBMC_assume(acc.status >= Account::acc_nonexist && acc.status <= Account::acc_active);
  acc.addr = acc.addr_orig = acc.addr_rewrite = {nondet_ulong()};
  acc.addr_rewrite_length = 0;
  // What an earlier transaction left there has to go.
  acc.fixed_prefix_length = nondet_int();
  acc.storage_dict_hash = {{nondet_ulong()}, nondet_bool()};
  acc.storage_used = {nondet_ulong(), nondet_ulong()};
  acc.storage = {kStorage, 6};
  acc.inner_state = {kStorage, 6};
  acc.balance = {{nondet_int128()}, nondet_bool() ? 8 : 0};
  acc.code = {nondet_bool() ? 21 : 0};
  acc.data = {nondet_bool() ? 22 : 0};
  acc.library = {nondet_bool() ? 23 : 0};
  acc.total_state = {24};
  acc.tick = nondet_bool();
  acc.tock = nondet_bool();
  acc.last_trans_hash_ = {nondet_ulong()};
  acc.last_trans_lt_ = nondet_ulong();
  acc.state_hash = {nondet_ulong()};
  acc.my_addr = {kAddress, 3};
  acc.my_addr_exact = {kAddress, 1};
  acc.last_trans_end_lt_ = nondet_ulong();
  acc.account_storage_stat = {{5}, nondet_bool()};
  acc.due_payment = {nondet_int128(), nondet_bool()};
  acc.last_paid = nondet_uint();

  Transaction t{acc};
  t.acc_status = ended == kDeleted  ? Account::acc_deleted
                 : ended == kUninit ? Account::acc_uninit
                 : ended == kActive ? Account::acc_active
                                    : Account::acc_frozen;
  t.was_frozen = ended == kFroze;
  t.was_deleted = ended == kDeleted && nondet_bool();
  // An account that was deleted on request while it holds other currencies is one without a state.
  t.was_activated = nondet_bool();
  t.was_created = nondet_bool();
  t.frozen_hash = ended == kWasFrozen ? acc.state_hash : Hash{nondet_ulong()};
  t.new_tick = nondet_bool();
  t.new_tock = nondet_bool();
  t.new_fixed_prefix_length = nondet_int();
  __ESBMC_assume(t.new_fixed_prefix_length >= 0 && t.new_fixed_prefix_length <= 31);
  t.start_lt = nondet_ulong();
  t.end_lt = nondet_ulong();
  __ESBMC_assume(acc.last_trans_end_lt_ <= t.start_lt && t.start_lt < t.end_lt);
  t.last_paid = nondet_uint();
  __int128 value = nondet_int128(), debt = nondet_int128();
  constexpr __int128 kMost = static_cast<__int128>(1) << 120;
  __ESBMC_assume(value >= 0 && value < kMost && debt >= 0 && debt < kMost);
  t.balance = {{value}, nondet_bool() ? 9 : 0};
  __ESBMC_assume(ended != kUninit || !t.was_activated || !t.balance.is_zero());
  t.was_deleted = t.was_deleted || (ended == kUninit && t.was_activated);
  t.due_payment = {debt, nondet_bool()};
  t.new_code = {nondet_bool() ? 11 : 0};
  t.new_data = {nondet_bool() ? 12 : 0};
  t.new_library = {nondet_bool() ? 13 : 0};
  t.my_addr = {kAddress, 2};
  t.root = {kRoot};
  // So it is in every account whose contract ran.
  t.force_remove_anycast_address = nondet_bool();
  t.new_addr_rewrite_length = t.force_remove_anycast_address ? 0 : -1;
  t.orig_addr_rewrite_set = t.force_remove_anycast_address && nondet_bool();
  const Transaction before = t;

  SerializeConfig cfg{nondet_int(), true};
  __ESBMC_assume(cfg.global_version >= 12 && cfg.global_version <= 17);
  const bool empty = value == 0 && t.balance.extra == 0;
  const Hash hash = ended == kFroze ? made_hash : acc.state_hash;
  const bool own = hash == acc.addr;
  const u128 left = kept_rules::kept(standing, empty, own);
  const u128 told = kept_rules::told(cfg.global_version, standing, left);

  assert(t.compute_state(cfg));

  // What the transaction tells of the account.
  vm::CellBuilder status;
  assert(acc.store_acc_status(status, t.acc_status));
  constexpr int kTold[] = {3, 0, 1, 2};
  assert(holds(status.id, 0, kNumber, kTold[static_cast<int>(told)], 2));

  const int total = t.new_total_state.id;
  const int storage = 1;
  if (left == 0) {
    assert(pieces[total] == 1 && holds(total, 0, kNumber, 0, 1));
  } else {
    int at = 0;
    assert(holds(total, at++, kNumber, 1, 1));
    assert(holds(total, at++, kAddress, 2, 267));
    assert(holds(total, at++, kSize, t.new_storage_used.cells, width(t.new_storage_used.cells, 3)));
    assert(holds(total, at++, kSize, t.new_storage_used.bits, width(t.new_storage_used.bits, 3)));
    const bool dictionary = static_cast<bool>(t.new_storage_dict_hash);
    assert(holds(total, at++, kNumber, dictionary, 3));
    assert(!dictionary || holds(total, at++, kHash, t.new_storage_dict_hash.held.n, 256));
    assert(holds(total, at++, kNumber, before.last_paid, 32));
    const bool owes = before.due_payment.there && debt != 0;
    assert(holds(total, at++, kNumber, owes, 1));
    assert(!owes || holds(total, at++, kAmount, debt, width(debt, 4)));
    assert(kinds[total * kPieces + at] == kStorage && values[total * kPieces + at] == storage);
    assert(pieces[total] == at + 1);

    assert(holds(storage, 0, kNumber, static_cast<long long>(before.end_lt), 64));
    assert(holds(storage, 1, kAmount, value, width(value, 4)));
    assert(holds(storage, 2, kExtras, before.balance.extra, 1));
    if (left == 3) {
      holds_state(storage, 3, true, before);
    } else {
      assert(holds(storage, 3, kNumber, left - 1, 2));
      assert(pieces[storage] == (left == 2 ? 5 : 4));
      assert(left == 1 || holds(storage, 4, kHash, hash.n, 256));
    }
  }
  // The hash an account is frozen to is the one of the state it had.
  assert(hashed == (ended == kFroze ? 2 : 0));
  if (ended == kFroze) {
    holds_state(2, 0, false, before);
  }
  const Slice state = t.new_inner_state;
  const bool had_count = acc.account_storage_stat.there, counted_anew = t.new_account_storage_stat.there;

  // What the next transaction of the block finds.
  assert(t.commit(acc).id == kRoot);
  assert(acc.pushed_lt == before.start_lt);
  // Only an active account has a state inside.
  assert(state.kind == (left == 3 ? kStorage : kNone));
  assert(left != 3 || state.cell == storage);
  assert(acc.inner_state.kind == state.kind);
  // What was counted last is what the next count starts from.
  assert(acc.account_storage_stat.there == (had_count || counted_anew));
  assert(!acc.account_storage_stat || acc.account_storage_stat.held.id == (counted_anew ? 7 : 5));
  assert(acc.pushed == kRoot && acc.last_trans_hash_ == root_hash);
  assert(acc.status == static_cast<int>(told));
  assert(acc.total_state.id == total);
  assert(acc.balance.tomis.n == value && acc.balance.extra == before.balance.extra);
  assert(acc.due_payment.there == before.due_payment.there && acc.due_payment.n == debt);
  assert(acc.last_paid == before.last_paid);
  assert(acc.last_trans_lt_ == before.start_lt && acc.last_trans_end_lt_ == before.end_lt);
  if (left == 0) {
    assert(acc.storage.kind == kNone);
    assert(acc.storage_used.cells == 0 && acc.storage_used.bits == 0);
    assert(!acc.storage_dict_hash);
    assert(acc.my_addr.cell == 1);
  } else {
    assert(acc.storage.cell == storage && acc.storage.skipped == 0);
    assert(acc.storage_used.cells == t.new_storage_used.cells && acc.storage_used.bits == t.new_storage_used.bits);
    assert(acc.storage_dict_hash.there == t.new_storage_dict_hash.there);
    assert(!acc.storage_dict_hash || acc.storage_dict_hash.held == t.new_storage_dict_hash.held);
    // Without a state the address goes back to the one that is not rewritten.
    assert(acc.my_addr.cell == (told >= 2 ? 2 : 1));
    assert(acc.inner_state.kind == state.kind && acc.inner_state.cell == state.cell &&
           acc.inner_state.skipped == state.skipped);
  }
  const bool active = left == 3;
  assert(acc.code.id == (active ? before.new_code.id : 0) && acc.data.id == (active ? before.new_data.id : 0) &&
         acc.library.id == (active ? before.new_library.id : 0));
  assert(acc.tick == (active && before.new_tick) && acc.tock == (active && before.new_tock));
  assert(acc.fixed_prefix_length == (active ? before.new_fixed_prefix_length : 0));
  // What can be put in its place: a state with this hash. An active account keeps the one it had.
  assert(acc.state_hash == (active || told == 2 ? hash : acc.addr));
  // The state inside starts after the time, the value and the bit of an active account.
  assert(!active || state.skipped == 64 + width(value, 4) + 1 + 1 + ((before.balance.extra != 0) << 16));
}

extern "C" void deleted() {
  leaves<kDeleted>();
}
extern "C" void uninit() {
  leaves<kUninit>();
}
extern "C" void froze() {
  leaves<kFroze>();
}
extern "C" void was_frozen() {
  leaves<kWasFrozen>();
}
extern "C" void active() {
  leaves<kActive>();
}
