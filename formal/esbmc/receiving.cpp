/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// What a message does to the account it reaches, up to the bounce. The phases that move
// money, and the order in which the collator and the validator run them, are the
// text of the node; amounts, cells and the compute phase are models.
#include <cassert>
#include <cstddef>
#include <cstdint>

using u128 = unsigned __int128;
#include <rules/receive.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" bool nondet_bool();
extern "C" unsigned nondet_uint();

using Int = __int128;
extern "C" Int nondet_int128();

// Amounts have 120 bits. A shift would leave linear arithmetic.
constexpr std::uint64_t kHalf = 1152921504606846976;
constexpr Int kBound = Int{kHalf} * kHalf * 16;

namespace td {
// A signed amount, or none. Taking the value leaves none, as a reference does.
struct RefInt256 {
  Int n = 0;
  bool there = false;
  RefInt256() = default;
  RefInt256(Int n, bool there) : n(n), there(there) {
  }
  RefInt256(const RefInt256&) = default;
  RefInt256& operator=(const RefInt256&) = default;
  RefInt256(RefInt256&& other) : n(other.n), there(other.there) {
    other.there = false;
  }
  RefInt256& operator=(RefInt256&& other) {
    n = other.n;
    there = other.there;
    if (this != &other) {
      other.there = false;
    }
    return *this;
  }
  bool is_null() const {
    return !there;
  }
  bool not_null() const {
    return there;
  }
  // The proofs run in integers without a width, so a sum has to fit one.
  Int value() const {
    assert(there && n > -kBound && n < kBound);
    return n;
  }
  const RefInt256* operator->() const {
    assert(there);
    return this;
  }
  bool signed_fits_bits(int bits) const {
    assert(bits == 64);
    return n >= INT64_MIN && n <= INT64_MAX;
  }
  int sgn() const {
    return value() < 0 ? -1 : value() > 0;
  }
  long long to_long() const {
    return static_cast<long long>(n);
  }
  RefInt256& operator+=(const RefInt256& other) {
    n = value() + other.value();
    return *this;
  }
  RefInt256& operator-=(const RefInt256& other) {
    n = value() - other.value();
    return *this;
  }
};
inline RefInt256 zero_refint() {
  return {0, true};
}
inline RefInt256 make_refint(unsigned long long n) {
  return {static_cast<Int>(n), true};
}
inline int sgn(const RefInt256& x) {
  return x.value() < 0 ? -1 : x.value() > 0;
}
}  // namespace td

// By value, as in the node: a moved argument is gone.
inline td::RefInt256 operator+(td::RefInt256 a, td::RefInt256 b) {
  return {a.value() + b.value(), true};
}
inline td::RefInt256 operator-(td::RefInt256 a, td::RefInt256 b) {
  return {a.value() - b.value(), true};
}
inline bool operator<=(const td::RefInt256& a, const td::RefInt256& b) {
  return a.value() <= b.value();
}
inline bool operator<(const td::RefInt256& a, const td::RefInt256& b) {
  return a.value() < b.value();
}
inline bool operator>(const td::RefInt256& a, const td::RefInt256& b) {
  return a.value() > b.value();
}
inline bool operator<(const td::RefInt256& a, int b) {
  return a.value() < b;
}

namespace std {
template <class T>
T&& move(T& x) {
  return static_cast<T&&>(x);
}
inline td::RefInt256 min(const td::RefInt256& a, const td::RefInt256& b) {
  return b < a ? b : a;
}
// The one owner of a phase record.
template <class T>
struct Owned {
  T phase;
  bool there = false;
  T* operator->() {
    assert(there);
    return &phase;
  }
  T& operator*() {
    return *operator->();
  }
  explicit operator bool() const {
    return there;
  }
};
template <class T>
Owned<T> make_unique() {
  return {T{}, true};
}
}  // namespace std

#include <cap.inc>

// The other currencies: the amount of one, whichever it is, and what all the rest come to. The dictionary
// of the node adds and subtracts them one by one and has no entry for an amount of nothing.
struct Extra {
  Int one = 0, rest = 0;
  bool is_null() const {
    return one == 0 && rest == 0;
  }
  bool not_null() const {
    return !is_null();
  }
  void clear() {
    one = rest = 0;
  }
  bool operator==(const Extra& other) const {
    return one == other.one && rest == other.rest;
  }
};
inline Extra operator+(Extra a, Extra b) {
  return {a.one + b.one, a.rest + b.rest};
}

namespace block {
// A balance below zero is not valid.
struct CurrencyCollection {
  td::RefInt256 tomis;
  Extra extra;
  CurrencyCollection() = default;
  CurrencyCollection(td::RefInt256 tomis) : tomis(tomis) {
  }
  CurrencyCollection(int tomis, Extra extra) : tomis(tomis, true), extra(extra) {
  }
  bool is_valid() const {
    return tomis.not_null();
  }
  bool is_zero() const {
    return tomis.sgn() == 0 && extra.is_null();
  }
  void set_zero() {
    *this = CurrencyCollection{};
    tomis.there = true;
  }
  CurrencyCollection& operator+=(const CurrencyCollection& other) {
    extra = extra + other.extra;
    return *this += other.tomis;
  }
  CurrencyCollection& operator-=(const CurrencyCollection& other) {
    if (extra.one < other.extra.one || extra.rest < other.extra.rest) {
      tomis.there = false;
    }
    extra = {extra.one - other.extra.one, extra.rest - other.extra.rest};
    return *this -= other.tomis;
  }
  CurrencyCollection& operator+=(td::RefInt256 other) {
    if (is_valid() && other.not_null()) {
      tomis.n += other.n;
    } else {
      tomis.there = false;
    }
    return *this;
  }
  CurrencyCollection& operator-=(td::RefInt256 other) {
    if (is_valid() && other.not_null() && tomis.n >= other.n) {
      tomis.n -= other.n;
    } else {
      tomis.there = false;
    }
    return *this;
  }
};
}  // namespace block

struct Quiet {
  template <class T>
  Quiet operator<<(T) const {
    return {};
  }
};
#define LOG(x) \
  Quiet {      \
  }
#define FAIL_UNLESS(x) assert(x)

// Any text of an error message.
struct Text {
  Text() = default;
  Text(const char*) {
  }
  template <class T>
  Text operator<<(T) const {
    return {};
  }
  bool empty() const {
    return true;
  }
};
inline Text operator+(Text, Text) {
  return {};
}
#pragma clang diagnostic ignored "-Wreserved-user-defined-literal"
inline Text operator""s(const char*, std::size_t) {
  return {};
}
namespace td {
struct Status {
  static bool Error(int, Text) {
    return false;
  }
};
}  // namespace td
#define PSLICE() \
  Text {         \
  }
struct Account {
  enum { acc_nonexist, acc_uninit, acc_frozen, acc_active, acc_deleted };
  bool is_special;
  unsigned last_paid;
  td::RefInt256 accrued;
  int workchain;
  unsigned asked;
  int status;
  unsigned state_hash;
  td::RefInt256 compute_storage_fees(unsigned time, int) const {
    assert(time == asked);
    return accrued;
  }
};
struct StoragePhaseConfig {
  const int* pricing;
  td::RefInt256 freeze_due_limit, delete_due_limit;
  bool enable_due_payment;
  int global_version;
};
struct ActionPhaseConfig {
  int global_version;
  bool action_fine_enabled, extra_currency_v2;
  int workchains, size_limits;
};
// The accounts of the proofs run on the usual machine.
inline bool has_custom_compute_phase(int, int) {
  return false;
}
// Code or data, by a number.
struct Cell {
  unsigned id;
  bool not_null() const {
    return id != 0;
  }
};
namespace vm {
using ::Cell;
}
namespace td {
template <class T>
using Ref = T;
}
struct AccountStorageStat {
  enum { errorcode_limits_exceeded = 7 };
};
// Whether a state is above its limits. That the count itself breaks is not covered.
struct LimitsStatus {
  bool above;
  bool is_error() const {
    return above;
  }
  int code() const {
    return AccountStorageStat::errorcode_limits_exceeded;
  }
  Text move_as_error() const {
    return {};
  }
};
struct StoragePhase {
  td::RefInt256 fees_collected, fees_due;
  unsigned last_paid_updated;
  bool is_special, deleted, frozen;
};
struct CreditPhase {
  td::RefInt256 due_fees_collected;
  block::CurrencyCollection credit;
};
struct ComputePhase {
  enum { sk_none, sk_no_state };
  int skip_reason;
  bool success, accepted;
  td::RefInt256 gas_fees;
  int exit_code;
  unsigned long long vm_steps, gas_used;
  Text vm_log;
  Cell new_data;
};
namespace block {
using ::ComputePhase;
}
struct ActionPhase {
  enum { acst_unchanged, acst_frozen, acst_deleted };
  int result_arg, result_code, acc_status_change;
  bool need_bounce_on_fail, bounce, state_exceeds_limits, acc_delete_req, success;
  td::RefInt256 action_fine, fail_action_fine, total_action_fees;
  block::CurrencyCollection remaining_balance, reserved_balance;
  Cell new_code;
  unsigned end_lt, out_msgs;
};
struct BouncePhase {
  bool ok, nofunds;
  unsigned long long fwd_fees, fwd_fees_collected;
  unsigned out_msg;
};

// `outgrown`: every action succeeded, and the state is then above its limits.
enum Outcome { skipped, failed, fined, fined_and_returned, outgrown, succeeded };
struct Inputs {
  Outcome outcome;
  std::uint64_t price, first, cells, bits;
  td::RefInt256 gas, fine, fine_on_fail;
  // Of actions that succeeded: the fees without the fines, what is left and what is reserved.
  td::RefInt256 collected, remaining, reserved;
  bool delete_req;
  Extra extras_left;
  unsigned out_msgs, new_code, end_lt;
  // An external message is paid for by the account, which can still refuse it.
  bool external, accepted;
  std::uint64_t import_fee;
};

// prices.cpp has the proof of the price and of its first part.
struct Prices {
  Inputs in;
  unsigned long long compute_fwd_fees(unsigned long long cells, unsigned long long bits) const {
    assert(cells == in.cells && bits == in.bits);
    return in.price;
  }
  unsigned long long get_first_part(unsigned long long fee) const {
    assert(fee == in.price);
    return in.first;
  }
};

struct Transaction {
  using CurrencyCollection = block::CurrencyCollection;
  Inputs in;
  Account account;
  block::CurrencyCollection balance, msg_balance_remaining, total_fees;
  td::RefInt256 due_payment;
  unsigned now, last_paid;
  int acc_status;
  bool bounce_enabled, was_deleted, was_frozen;
  std::Owned<StoragePhase> storage_phase;
  std::Owned<CreditPhase> credit_phase;
  std::Owned<ComputePhase> compute_phase;
  std::Owned<ActionPhase> action_phase;
  std::Owned<BouncePhase> bounce_phase;
  block::CurrencyCollection funds, value_seen, returned;
  unsigned sent, start_lt, end_lt, out_msgs;
  Cell new_code, new_data, new_library, changed_library;
  int new_account_storage_stat;
  unsigned frozen_hash;

  // The end of the constructor.
  void arrive() {
#include <arrives.inc>
  }
#include <storage.inc>
  // The default is the text of block/transaction.h.
  bool prepare_storage_phase(const StoragePhaseConfig& cfg, bool force_collect) {
    const bool adjust_msg_value =
#include <default.inc>
        ;
    return prepare_storage_phase(cfg, force_collect, adjust_msg_value);
  }
#include <credit.inc>

  // From where the price of an external message is known.
  bool import_external(const ActionPhaseConfig* cfg) {
    struct {
      unsigned long long first, second;
    } fees_c{in.import_fee, nondet_ulong()};
    td::RefInt256 in_fwd_fee;
    // clang-format off
#include <import.inc>
#include <paid.inc>
    // clang-format on
    return true;
  }

  // Any charge for gas that the balance covers.
  bool prepare_compute_phase(int) {
    funds = balance;
    value_seen = msg_balance_remaining;
    compute_phase = std::make_unique<ComputePhase>();
    if (in.outcome == skipped) {
      compute_phase->skip_reason = ComputePhase::sk_no_state;
      compute_phase->accepted = false;
      return true;
    }
    compute_phase->accepted = !in.external || in.outcome != failed || in.accepted;
    compute_phase->success = in.outcome != failed;
    compute_phase->new_data = {nondet_uint()};
    compute_phase->gas_fees = in.gas;
    __ESBMC_assume(in.gas.n <= balance.tomis.n);
    total_fees += in.gas;
    balance -= in.gas;
    return balance.is_valid();
  }

  // The state of a failed action phase is above the limits or not, too.
  LimitsStatus check_state_limits(int, int) {
    return {in.outcome == outgrown || (in.outcome == fined_and_returned && !action_phase->need_bounce_on_fail)};
  }
  // Any action phase from where the node books it: one that fails, with the fines
  // so far and the fine of the failed action, or one with no action left. The
  // actions may have taken what they liked from the value.
  bool prepare_action_phase(const ActionPhaseConfig& cfg) {
    action_phase = std::make_unique<ActionPhase>();
    ActionPhase& ap = *action_phase;
    ap.action_fine = in.fine;
    ap.fail_action_fine = in.fine_on_fail;
    ap.need_bounce_on_fail = in.outcome == fined_and_returned && nondet_bool();
    ap.total_action_fees = in.collected;
    ap.remaining_balance = in.remaining;
    ap.remaining_balance.extra = in.extras_left;
    ap.reserved_balance = in.reserved;
    ap.acc_delete_req = in.delete_req;
    ap.out_msgs = in.out_msgs;
    ap.new_code = {in.new_code};
    ap.end_lt = in.end_lt;
    ap.result_arg = nondet_int();
    ap.result_code = nondet_int();
    // Only a bounce that was asked for brings a message back from a special account.
    __ESBMC_assume(!account.is_special || in.outcome != fined_and_returned || ap.need_bounce_on_fail);
    // clang-format off
#include <limits.inc>
    msg_balance_remaining.tomis.n = nondet_ulong();
    msg_balance_remaining.extra = {nondet_ulong(), nondet_ulong()};
    // An action may have changed the libraries.
    new_library = changed_library = {nondet_uint()};
    if (in.outcome < outgrown) {
#include <fine.inc>
    }
#include <done.inc>
    // clang-format on
  }

  bool prepare_bounce_phase(const ActionPhaseConfig& cfg) {
    bounce_phase = std::make_unique<BouncePhase>();
    BouncePhase& bp = *bounce_phase;
    const Prices msg_prices{in};
    const struct {
      unsigned long long cells, bits;
    } sstat{in.cells, in.bits};
#include <bounce.inc>
    returned = msg_balance;
    sent++;
    bp.ok = true;
    return true;
  }
};

struct Address {
  Text to_hex() const {
    return {};
  }
};
#define PSTRING() \
  Text {          \
  }

struct Order {
  Transaction* trans;
  Transaction* trs;
  struct {
    StoragePhaseConfig storage_phase_cfg_;
    int compute_phase_cfg_;
    ActionPhaseConfig action_phase_cfg_;
  } vq_;
  Address addr;
  struct {
    int workchain;
    Address addr;
  }* acc;
  unsigned lt;
  bool external;
  bool reject_query(Text) const {
    return false;
  }

  bool collate() {
    const StoragePhaseConfig* storage_phase_cfg = &vq_.storage_phase_cfg_;
    const int* compute_phase_cfg = &vq_.compute_phase_cfg_;
    const ActionPhaseConfig* action_phase_cfg = &vq_.action_phase_cfg_;
#include <collate.inc>
    return true;
  }
  bool validate() {
    bool need_credit_phase = false;
    // clang-format off
#include <credited.inc>
    // clang-format on
#include <validate.inc>
    return true;
  }
};

static td::RefInt256 coins() {
  const Int n = nondet_int128();
  __ESBMC_assume(n >= 0 && n < Int{kHalf} * kHalf);
  return {n, true};
}
// Any amounts of other currencies, or none.
static Extra others() {
  return {coins().n, coins().n};
}
static u128 amount(const td::RefInt256& x) {
  assert(x.not_null() && x.n >= 0);
  return static_cast<u128>(x.value());
}

static void follows(Outcome outcome, bool bounce, bool collate, bool external = false, bool special = false) {
  const u128 limit = u128{kHalf} * kHalf;
  Transaction t{};
  t.in = {outcome,       nondet_ulong(), nondet_ulong(), nondet_ulong(), nondet_ulong(), coins(),  coins(),
          coins(),       coins(),        coins(),        coins(),        nondet_bool(),  others(), nondet_uint(),
          nondet_uint(), nondet_uint(),  external,       nondet_bool(),  nondet_ulong()};
  // The node compares the price of a bounce as a signed number.
  __ESBMC_assume(t.in.price <= INT64_MAX && t.in.first <= t.in.price);
  const td::RefInt256 balance = coins(), value = coins(), owed_before = coins(), accrued = coins();
  __ESBMC_assume(amount(balance) + amount(value) < limit);
  __ESBMC_assume(amount(owed_before) + amount(accrued) < limit);
  // rent.cpp has the proof that a special account accrues no rent.
  __ESBMC_assume(!special || amount(accrued) == 0);
  __ESBMC_assume(!external || amount(value) == 0);
  const unsigned now = nondet_uint(), paid_before = nondet_uint();
  __ESBMC_assume(paid_before <= now);
  t.account = {special, paid_before, accrued, 0, now};
  // What the account has of other currencies and what the message brings.
  const Extra had = others(), came = others();
  __ESBMC_assume(!external || came.is_null());
  t.balance = balance;
  // Before the text above an external message has no value yet.
  if (!external) {
    t.msg_balance_remaining = value;
    t.msg_balance_remaining.extra = came;
  }
  t.total_fees = td::zero_refint();
  t.due_payment = owed_before;
  t.now = now;
  t.last_paid = paid_before;
  t.new_account_storage_stat = 1;
  t.bounce_enabled = bounce;
  const unsigned old_code = nondet_uint(), old_data = nondet_uint();
  t.new_code = {old_code};
  t.new_data = {old_data};
  const unsigned old_library = nondet_uint();
  t.new_library = {old_library};
  t.start_lt = nondet_uint();
  __ESBMC_assume(t.start_lt < 1000000);
  // An account that is not there is one without a state.
  const bool absent = nondet_bool();
  const int status = nondet_int();
  __ESBMC_assume(status == Account::acc_active || status == Account::acc_uninit || status == Account::acc_frozen);
  t.balance.extra = had;
  // It holds nothing. It has never paid, or paid now and was then deleted in the same block, and so
  // accrues no rent: rent.cpp has the proof. In the second case it can owe.
  __ESBMC_assume(!absent ||
                 (status == Account::acc_uninit && had.is_null() && amount(balance) == 0 && amount(accrued) == 0));
  t.account.status = absent ? Account::acc_nonexist : status;
  t.account.state_hash = nondet_uint();
  t.arrive();
  const int pricing = 0;
  const td::RefInt256 freeze = td::make_refint(nondet_ulong()), remove = td::make_refint(nondet_ulong());
  Order order{&t, &t, {{&pricing, freeze, remove, true, 17}, 0, {17, true, true, 0, 0}}, {}, nullptr, 0, external};
  // The limits on a state are not for a special account.
  if (special && outcome == outgrown) {
    outcome = succeeded;
  }

  // The rules, in the order of `Transfer.Printed.receiving`.
  const u128 rent = amount(accrued) + amount(owed_before);
  const u128 import = external && !special ? t.in.import_fee : 0;
  if (external) {
    const bool pays = t.import_external(&order.vq_.action_phase_cfg_);
    assert(pays == (amount(balance) >= import));
    if (!pays) {
      return;
    }
  }
  const u128 before = receive_rules::left(amount(balance), import);
  const u128 has = bounce ? before : receive_rules::sum(before, amount(value));
  const u128 paid = receive_rules::lesser(rent, has);
  const u128 owed = receive_rules::left(rent, paid);
  const bool active = status == Account::acc_active;
  const bool freezes = !special && active && receive_rules::freezes(owed, amount(freeze));
  // The value is credited before the rent if the message is not to come back.
  const Extra together = had + came;
  const bool extras = bounce ? had.not_null() : together.not_null();
  const bool deletes = !special && !active && receive_rules::deletes(extras, owed, amount(remove));
  const u128 after_rent = receive_rules::left(has, paid);
  const u128 funds = bounce ? receive_rules::sum(after_rent, amount(value)) : after_rent;

  const u128 gas = outcome == skipped ? 0 : amount(t.in.gas);
  __ESBMC_assume(gas <= funds);
  const u128 fine =
      outcome < fined || outcome == succeeded
          ? 0
          : receive_rules::lesser(amount(t.in.fine) + amount(t.in.fine_on_fail), receive_rules::left(funds, gas));
  // What the actions of a message that succeeded send away, and what they pay.
  const u128 away = amount(coins()), action_fees = amount(t.in.collected) + amount(t.in.fine);
  const u128 taken = receive_rules::sum(away, action_fees), kept = amount(t.in.remaining) + amount(t.in.reserved);
  if (outcome == succeeded) {
    // The books of the actions: what is not taken is still there. An account asks to be deleted only
    // by a send that takes all of it.
    __ESBMC_assume(gas + taken + kept == funds && (!t.in.delete_req || kept == 0));
    __ESBMC_assume(t.in.extras_left.one <= together.one && t.in.extras_left.rest <= together.rest);
  }
  const bool gone = outcome == succeeded && t.in.delete_req;
  const u128 spent = receive_rules::sum(gas, fine);
  const bool returned = bounce && outcome != fined && outcome != succeeded;
  const bool goes_back = returned && receive_rules::returns(amount(value), spent, t.in.price) == 1;

  // An external message that is not accepted makes no transaction.
  const bool taken_in = !external || (outcome != skipped && (outcome != failed || t.in.accepted));
  assert((collate ? order.collate() : order.validate()) == taken_in);
  if (!taken_in) {
#ifdef REACHABLE
    const bool hard_case = import > 0 && outcome == skipped;
    assert(!hard_case);
#endif
    return;
  }

  assert(amount(t.storage_phase->fees_collected) == paid);
  // What a special account cannot pay stays as it was; the transaction tells the rest of it.
  const u128 owes = special && owed > 0 ? amount(owed_before) : owed;
  assert(amount(t.storage_phase->fees_due) == owed && amount(t.due_payment) == owes);
  assert(t.last_paid == (special ? 0 : now) && t.storage_phase->last_paid_updated == t.last_paid);
  if (gone) {
    assert(t.acc_status == (t.in.extras_left.not_null() ? Account::acc_uninit : Account::acc_deleted));
    assert(t.action_phase->acc_status_change == ActionPhase::acst_deleted);
  } else {
    assert(t.acc_status == (deletes ? Account::acc_deleted : freezes ? Account::acc_frozen : status));
    assert(outcome < fined || t.action_phase->acc_status_change == ActionPhase::acst_unchanged);
  }
  assert(t.frozen_hash == (status == Account::acc_frozen ? t.account.state_hash : 0));
  assert(t.storage_phase->frozen == freezes && t.storage_phase->deleted == deletes);
  assert(t.was_frozen == freezes && t.was_deleted == (deletes || gone));
  // The rule `carried` of every other currency: all of it goes back, or it stays. None pays a fee.
  const u128 all = receive_rules::sum(static_cast<u128>(had.one), static_cast<u128>(came.one));
  const u128 stays = goes_back ? receive_rules::left(all, static_cast<u128>(came.one)) : all;
  assert(outcome == succeeded || static_cast<u128>(t.balance.extra.one) == stays);
  assert(t.balance.extra == (outcome == succeeded ? t.in.extras_left : goes_back ? had : together));
  assert(t.returned.extra == (goes_back ? came : Extra{}));
  assert(t.total_fees.extra.is_null());
  assert(t.funds.extra == together && t.value_seen.extra == came);
  assert(external || t.credit_phase->credit.extra == came);
  assert(outcome < fined || t.action_phase->success == (outcome == succeeded));
  assert(t.out_msgs == (outcome == succeeded ? t.in.out_msgs : 0));
  if (outcome == succeeded) {
    assert(t.new_data.id == t.compute_phase->new_data.id);
    assert(t.new_code.id == (t.in.new_code ? t.in.new_code : old_code));
    assert(t.end_lt == t.in.end_lt);
    assert(t.action_phase->result_code == 0 && t.action_phase->result_arg == 0);
  } else if (outcome == outgrown) {
    assert(t.end_lt == t.start_lt + 1 && t.action_phase->end_lt == t.start_lt + 1);
    assert(t.action_phase->result_code == 50);
  }
  assert(outcome == succeeded || (t.new_data.id == old_data && t.new_code.id == old_code));
  // Changed libraries stay when an action fails, unless the state is above its limits.
  const bool acted = outcome >= fined, above = acted && t.action_phase->state_exceeds_limits;
  assert(above == (outcome == outgrown || (outcome == fined_and_returned && !t.action_phase->need_bounce_on_fail)));
  assert(t.new_library.id == (acted && !above ? t.changed_library.id : old_library));
  assert(t.new_account_storage_stat == !above);
  assert(outcome >= outgrown || t.end_lt == t.start_lt + 1);
  assert(external || amount(t.credit_phase->due_fees_collected) == 0);
  const u128 fined_for = outcome == succeeded ? amount(t.in.fine) : fine;
  const u128 booked = outcome == succeeded ? action_fees : fine;
  assert(outcome < fined || amount(t.action_phase->action_fine) == fined_for);
  assert(outcome < fined || amount(t.action_phase->total_action_fees) == booked);
  assert(static_cast<bool>(t.credit_phase) == !external);
  assert(external || amount(t.credit_phase->credit.tomis) == amount(value));
  assert(amount(t.funds.tomis) == funds);
  assert(amount(t.value_seen.tomis) == (bounce ? amount(value) : receive_rules::lesser(amount(value), funds)));
  assert(static_cast<bool>(t.bounce_phase) == returned);
  // One message with the rest of the value, or none.
  const u128 back = goes_back ? receive_rules::left(amount(value), spent) : 0;
  assert(t.sent == goes_back && (!goes_back || amount(t.returned.tomis) == receive_rules::left(back, t.in.price)));
  if (returned) {
    assert(t.bounce_phase->ok == goes_back && t.bounce_phase->nofunds == !goes_back);
  }
  u128 left = receive_rules::left(funds, spent), fees = import + paid + spent;
  if (outcome == succeeded) {
    left = receive_rules::left(left, taken);
    fees += action_fees;
  }
  if (goes_back) {
    left = receive_rules::left(left, back);
    fees += t.in.first;
    assert(t.bounce_phase->fwd_fees_collected == t.in.first);
    assert(t.bounce_phase->fwd_fees == receive_rules::left(t.in.price, t.in.first));
  }
  assert(amount(t.balance.tomis) == left);
  assert(amount(t.total_fees.tomis) == fees);
#ifdef REACHABLE
  const bool hard_case = bounce ? (goes_back && owed > 0) || (outcome == fined && fine > 0) ||
                                      (outcome == succeeded && away > 0 && action_fees > 0 && amount(t.in.reserved) > 0)
                         : external ? import > 0 && gas > 0 && amount(accrued) == amount(owed_before)
                                    : amount(value) > funds;
  assert(!hard_case);
#endif
}

#define PROOFS(name, outcome)                \
  extern "C" void name##_bounce_collated() { \
    follows(outcome, true, true);            \
  }                                          \
  extern "C" void name##_plain_collated() {  \
    follows(outcome, false, true);           \
  }                                          \
  extern "C" void name##_bounce_checked() {  \
    follows(outcome, true, false);           \
  }                                          \
  extern "C" void name##_plain_checked() {   \
    follows(outcome, false, false);          \
  }
PROOFS(skipped, skipped)
PROOFS(failed, failed)
PROOFS(fined, fined)
PROOFS(returned, fined_and_returned)
PROOFS(outgrown, outgrown)
PROOFS(succeeded, succeeded)

// By either order of the phases.
#define MORE_PROOFS(name, outcome)                               \
  extern "C" void name##_external() {                            \
    follows(outcome, false, nondet_bool(), true, nondet_bool()); \
  }                                                              \
  extern "C" void name##_special_bounce() {                      \
    follows(outcome, true, nondet_bool(), false, true);          \
  }                                                              \
  extern "C" void name##_special_plain() {                       \
    follows(outcome, false, nondet_bool(), false, true);         \
  }
MORE_PROOFS(skipped, skipped)
MORE_PROOFS(failed, failed)
MORE_PROOFS(fined, fined)
MORE_PROOFS(returned, fined_and_returned)
MORE_PROOFS(outgrown, outgrown)
MORE_PROOFS(succeeded, succeeded)
