/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The money of a whole block, as the validator checks it: what each kind of message counts, the declared flow
// against the sums over the block, the fees with what is burned of them, and what the validators are owed. Those
// functions and the arithmetic of the currencies are the text of the node; numbers, cells and dictionaries are models.
#include <cassert>
#include <cstddef>
#include <cstdint>

using u128 = unsigned __int128;
#include <rules/block.h>

using Int = __int128;
extern "C" Int nondet_int128();
extern "C" bool nondet_bool();
extern "C" int nondet_int();

// Amounts have 120 bits. A shift would leave linear arithmetic.
constexpr std::uint64_t kHalf = 1152921504606846976;
constexpr Int kAmount = Int{kHalf} * kHalf;
constexpr Int kBound = kAmount * 32;

inline Int amount() {
  Int n = nondet_int128();
  __ESBMC_assume(n >= 0 && n < kAmount);
  return n;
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
  RefInt256() = default;
  RefInt256(bool there, Int n) : n(n), there(there) {
  }
  RefInt256(const RefInt256&) = default;
  RefInt256& operator=(const RefInt256&) = default;
  // Taking the value leaves none, as a reference does.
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
  void clear() {
    there = false;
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
  bool is_valid() const {
    return true;
  }
  RefInt256& operator+=(RefInt256 other) {
    n = value() + other.value();
    return *this;
  }
  RefInt256& operator-=(RefInt256 other) {
    n = value() - other.value();
    return *this;
  }
};
inline RefInt256 zero_refint() {
  return {true, 0};
}
inline RefInt256 make_refint(unsigned long long n) {
  return {true, static_cast<Int>(n)};
}
inline int sgn(const RefInt256& x) {
  return x.value() < 0 ? -1 : x.value() > 0;
}
inline int cmp(const RefInt256& a, const RefInt256& b) {
  return a.value() < b.value() ? -1 : a.value() > b.value();
}
}  // namespace td
using td::cmp;
inline td::RefInt256 operator+(td::RefInt256 a, td::RefInt256 b) {
  return {true, a.value() + b.value()};
}
inline td::RefInt256 operator-(td::RefInt256 a, td::RefInt256 b) {
  return {true, a.value() - b.value()};
}

// The parts of the fees that are burned: first of the block's own fees, then of what shards hand on. That the text
// computes the rule is a proof of its own; here each part is any amount that the fees have.
struct Part {
  Int of, is;
};
Part parts[2];
int burnt;
constexpr int kNum = 3, kDenom = 7;
struct Product {
  td::RefInt256 x;
};
inline Product operator*(td::RefInt256 x, unsigned num) {
  assert(num == kNum);
  return {x};
}
inline td::RefInt256 operator/(Product p, const td::RefInt256& denom) {
  assert(denom.value() == kDenom);
  assert(burnt < 2);
  const Part& part = parts[burnt++];
  assert(p.x.value() == part.of && "what the burned part is of");
  return {true, part.is};
}

// The other currencies: the amount of one, whichever it is, and what all the rest come to. The dictionary of the
// node adds and subtracts them one by one and has no entry for an amount of nothing. Equal cells are equal
// dictionaries, so the two numbers are the hash.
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
  const Extra* operator->() const {
    return this;
  }
  Extra get_hash() const {
    return *this;
  }
  bool operator==(const Extra& other) const {
    return one == other.one && rest == other.rest;
  }
};
inline Extra any_extra() {
  return {amount(), amount()};
}

// Any text of an error message.
struct Text {
  Text() = default;
  Text(const char*) {
  }
  template <class T>
  Text operator<<(T) const {
    return {};
  }
  Text str() const {
    return {};
  }
};
inline Text operator+(Text, Text) {
  return {};
}
#pragma clang diagnostic ignored "-Wreserved-user-defined-literal"
inline Text operator""s(const char*, std::size_t) {
  return {};
}
#define LOG(x) \
  Text {       \
  }
#define PSTRING() \
  Text {          \
  }
namespace std {
using ostringstream = Text;
}
namespace td {
inline Text dec_string(const RefInt256&) {
  return {};
}
}  // namespace td
inline bool reject_query(Text) {
  return false;
}
#define REJECT_UNLESS(x) assert(x)

struct Root;
namespace block {
struct CurrencyCollection {
  td::RefInt256 tomis;
  Extra extra;
  CurrencyCollection() = default;
  explicit CurrencyCollection(td::RefInt256 tomis, Extra extra = {}) : tomis(tomis), extra(extra) {
  }
  bool is_valid() const {
    return tomis.not_null();
  }
  bool is_zero() const {
    return is_valid() && extra.is_null() && !td::sgn(tomis);
  }
  bool has_extra() const {
    return extra.not_null();
  }
  bool invalidate() {
    extra.clear();
    tomis.clear();
    return false;
  }
  Text to_str() const {
    return {};
  }
  bool operator==(const CurrencyCollection& other) const;
  bool operator!=(const CurrencyCollection& other) const {
    return !operator==(other);
  }
  static bool add(const CurrencyCollection& a, const CurrencyCollection& b, CurrencyCollection& c);
  static bool add(const CurrencyCollection& a, CurrencyCollection&& b, CurrencyCollection& c);
  static bool sub(const CurrencyCollection& a, const CurrencyCollection& b, CurrencyCollection& c);
  static bool sub(const CurrencyCollection& a, CurrencyCollection&& b, CurrencyCollection& c);
  CurrencyCollection& operator+=(const CurrencyCollection& other);
  CurrencyCollection& operator+=(CurrencyCollection&& other);
  CurrencyCollection operator+(const CurrencyCollection& other) const;
  CurrencyCollection operator+(CurrencyCollection&& other) const;
  CurrencyCollection operator+(td::RefInt256 other_tomis);
  CurrencyCollection operator-(const CurrencyCollection& other) const;
  CurrencyCollection operator-(CurrencyCollection&& other) const;
  bool unpack(Root root);
  bool validate_unpack(Root root);
};
}  // namespace block
using block::CurrencyCollection;
inline CurrencyCollection any_money() {
  return CurrencyCollection{td::RefInt256{true, amount()}, any_extra()};
}

// The sum that stands at the root of a dictionary: over the accounts it follows a depth of five bits, over the
// messages that came the sum of their fees. Whether each entry adds up to it is not covered here.
struct Root {
  enum { Accounts, Came, Plain } kind;
  CurrencyCollection sum;
  td::RefInt256 fees;
  bool readable, past;
  Root& write() {
    return *this;
  }
  bool advance(int bits) {
    assert(kind == Accounts && !past && bits == 5);
    past = true;
    return true;
  }
};
inline Root plain(const CurrencyCollection& sum) {
  return {Root::Plain, sum, {}, nondet_bool(), true};
}
inline bool block::CurrencyCollection::unpack(Root root) {
  assert(root.past);
  if (!root.readable) {
    return invalidate();
  }
  *this = root.sum;
  return true;
}
inline bool block::CurrencyCollection::validate_unpack(Root root) {
  return unpack(root);
}
struct Dictionary {
  Root root;
  const Dictionary* operator->() const {
    return this;
  }
  Root get_root_extra() const {
    return root;
  }
};

struct Tomis {
  bool as_integer_skip_to(Root& root, td::RefInt256& to) const {
    assert(root.kind == Root::Came && !root.past);
    root.past = true;
    if (!root.readable) {
      return false;
    }
    to = root.fees;
    return true;
  }
};
namespace vm {
struct Cell {
  bool readable;
};
struct NoVmOrd {};
struct CellSlice {
  bool readable;
  CellSlice(NoVmOrd, Cell cell) : readable(cell.readable) {
  }
  bool is_valid() const {
    return readable;
  }
  bool empty_ext() const {
    return true;
  }
};
}  // namespace vm
template <class T>
using Ref = T;
namespace block {
namespace tlb {
const Tomis t_Tomis;
}
namespace gen {
struct ShardFeeCreated {
  struct Record {
    Root fees, create;
  };
};
}  // namespace gen
struct ShardFees {
  Root fees, create;
};
// What the block declares. That its cells hold these amounts and nothing else is not covered here.
struct ValueFlow {
  CurrencyCollection from_prev_blk, to_next_blk, imported, exported, fees_collected, fees_imported, recovered, created,
      minted, burned;
  bool is_valid() const {
    return from_prev_blk.is_valid() && minted.is_valid();
  }
  bool validate() const;
  bool fetch(vm::CellSlice&) const {
    return true;
  }
  void show(Text) const {
  }
};
struct BurningConfig {
  unsigned fee_burn_num, fee_burn_denom;
#include <burning.inc>
};
}  // namespace block
namespace tlb {
inline bool csr_unpack(block::ShardFees from, block::gen::ShardFeeCreated::Record& to) {
  to = {from.fees, from.create};
  return true;
}
}  // namespace tlb

inline bool add_extra_currency(Extra a, Extra b, Extra& c) {
  c = {a.one + b.one, a.rest + b.rest};
  return true;
}
inline bool sub_extra_currency(Extra a, Extra b, Extra& c) {
  c = {a.one - b.one, a.rest - b.rest};
  return a.one >= b.one && a.rest >= b.rest;
}

namespace tos {
inline int shard_prefix_length(int shard) {
  return shard;
}
}  // namespace tos
// What a shard gets of the reward: half for every split. The harness gives the number.
td::RefInt256 base_reward, shard_reward;
int depth;
inline td::RefInt256 operator>>(const td::RefInt256& reward, int splits) {
  assert(reward.value() == base_reward.value() && splits == depth);
  return shard_reward;
}

constexpr int basechainId = 0;
struct State {
  Dictionary account_dict_;
  CurrencyCollection total_validator_fees_;
};
struct Config {
  block::BurningConfig get_burning_config() const {
    return {kNum, kDenom};
  }
};
struct Id {
  Text to_str() const {
    return {};
  }
};
struct FeesDictionary {
  block::ShardFees sums;
  const FeesDictionary* operator->() const {
    return this;
  }
  block::ShardFees get_root_extra() const {
    return sums;
  }
};
struct Message {
  bool there;
  bool is_null() const {
    return !there;
  }
  bool not_null() const {
    return there;
  }
};
struct NewState {
  struct {
    Root total_balance, total_validator_fees;
  } r1;
};
struct Mint {
  CurrencyCollection amount;
  bool known;
};

struct ValidateQuery {
  bool master;
  int workchain_, shard_;
  Id id_;
  block::ValueFlow value_flow_;
  State ps_, ns_;
  Dictionary in_msg_dict_, out_msg_dict_, account_blocks_dict_;
  FeesDictionary fees_import_dict_;
  Message recover_create_msg_, mint_msg_;
  td::RefInt256 masterchain_create_fee_, basechain_create_fee_, import_fees_;
  CurrencyCollection transaction_fees_, import_created_;
  CurrencyCollection total_burned_{td::zero_refint()}, fees_burned_{td::zero_refint()};
  Config* config_;
  Mint mint;
  bool is_masterchain() const {
    return master;
  }
  int workchain() const {
    return workchain_;
  }
  bool compute_minted_amount(CurrencyCollection& to) const {
    to = mint.amount;
    return mint.known;
  }
  bool unpack_precheck_value_flow(Ref<vm::Cell> value_flow_root);
  bool postcheck_value_flow();
  bool shard_fees();
  bool new_state(NewState info);
};
using ValueFlow = block::ValueFlow;
using td::sgn;
#include <flow.inc>

inline bool same(const CurrencyCollection& a, const CurrencyCollection& b) {
  return a.tomis.n == b.tomis.n && a.extra == b.extra;
}
inline bool nothing(const CurrencyCollection& a) {
  return a.tomis.n == 0 && a.extra.one == 0 && a.extra.rest == 0;
}
inline CurrencyCollection coins(Int n) {
  return CurrencyCollection{td::RefInt256{true, n}};
}
inline u128 u(Int n) {
  return static_cast<u128>(n);
}
inline bool balanced(Int before, Int imported, Int fees, Int created, Int minted, Int recovered, Int after,
                     Int exported, Int collected, Int burned) {
  return block_rules::inside(u(before), u(imported), u(fees), u(created), u(minted), u(recovered)) ==
         block_rules::outside(u(after), u(exported), u(collected), u(burned));
}
inline bool balanced(const block::ValueFlow& f) {
#define EACH(x)                                                                                                    \
  balanced(f.from_prev_blk.x, f.imported.x, f.fees_imported.x, f.created.x, f.minted.x, f.recovered.x, f.to_next_blk.x, \
           f.exported.x, f.fees_collected.x, f.burned.x)
  return EACH(tomis.n) && EACH(extra.one) && EACH(extra.rest);
#undef EACH
}

inline void hard_case() {
#ifdef REACHABLE
  assert(!"reached");
#endif
}

// A block of one kind of chain, with any declared flow, any sums and any amounts to be minted and rewarded.
inline void flow(bool master, int workchain) {
  Config config;
  ValidateQuery q;
  q.config_ = &config;
  q.master = master;
  q.workchain_ = workchain;
  q.shard_ = depth = nondet_int();
  block::ValueFlow& f = q.value_flow_;
  f.from_prev_blk = any_money();
  f.to_next_blk = any_money();
  f.imported = any_money();
  f.exported = any_money();
  f.fees_collected = any_money();
  f.fees_imported = any_money();
  f.recovered = any_money();
  f.created = any_money();
  f.minted = any_money();
  f.burned = any_money();
  const block::ValueFlow declared = f;

  const CurrencyCollection before = any_money(), after = any_money(), came = any_money(), left = any_money(),
                           paid = any_money(), owed = any_money(), owes = any_money(), balance = any_money(),
                           shard_paid = any_money(), shard_made = any_money();
  const Int import_fees = amount();
  // A shard makes a part of the fees that it hands on.
  __ESBMC_assume(shard_made.tomis.n <= shard_paid.tomis.n && shard_made.extra.one <= shard_paid.extra.one &&
                 shard_made.extra.rest <= shard_paid.extra.rest);
  q.ps_ = {{{Root::Accounts, before, {}, nondet_bool(), false}}, owed};
  q.ns_ = {{{Root::Accounts, after, {}, nondet_bool(), false}}, {}};
  q.in_msg_dict_ = {{Root::Came, came, td::RefInt256{true, import_fees}, nondet_bool(), false}};
  q.out_msg_dict_ = {plain(left)};
  q.account_blocks_dict_ = {plain(paid)};
  q.fees_import_dict_ = {{plain(shard_paid), plain(shard_made)}};
  const bool readable = q.ps_.account_dict_.root.readable && q.ns_.account_dict_.root.readable &&
                        q.in_msg_dict_.root.readable && q.out_msg_dict_.root.readable &&
                        q.account_blocks_dict_.root.readable;
  const bool shards_readable = q.fees_import_dict_.sums.fees.readable && q.fees_import_dict_.sums.create.readable;
  const NewState info = {{plain(balance), plain(owes)}};
  const bool state_readable = info.r1.total_balance.readable && info.r1.total_validator_fees.readable;
  q.recover_create_msg_ = {nondet_bool()};
  q.mint_msg_ = {nondet_bool()};
  const Int master_reward = amount(), reward = amount(), part = amount();
  q.masterchain_create_fee_ = {true, master_reward};
  q.basechain_create_fee_ = base_reward = {true, reward};
  shard_reward = {true, part};
  q.mint = {any_money(), nondet_bool()};
  const Int own = master ? amount() : 0, of_shards = master ? amount() : 0;
  parts[0] = {paid.tomis.n + import_fees, own};
  parts[1] = {shard_paid.tomis.n - shard_made.tomis.n, of_shards};
  __ESBMC_assume(own <= parts[0].of && of_shards <= parts[1].of);
  burnt = 0;

  // In the order of the node. Only the masterchain destroys what an account of it gets.
  const Int destroyed = master ? amount() : 0;
  const vm::Cell root{nondet_bool()};
  bool taken = q.unpack_precheck_value_flow(root);
  if (taken) {
    q.total_burned_ += coins(destroyed);
    taken = (!master || q.shard_fees()) && q.new_state(info) && q.postcheck_value_flow();
  }

  // What the rules ask of the declared flow.
  const Int created = master ? master_reward : workchain == 0 ? part : 0;
  const Int burned = own + of_shards;
  const Int collected = static_cast<Int>(block_rules::collected(
      u(declared.fees_imported.tomis.n), u(created), u(paid.tomis.n), u(import_fees),
      // A flow that declares less than the shards hand on is wrong anyhow; the rule is not asked of it.
      burned <= declared.fees_imported.tomis.n + created + paid.tomis.n + import_fees ? u(burned) : 0));
  const bool sums = same(declared.from_prev_blk, before) && same(declared.to_next_blk, after) &&
                    same(declared.imported, came) && same(declared.exported, left);
  const bool fees = declared.fees_collected.tomis.n == collected &&
                    declared.fees_collected.extra.one == declared.fees_imported.extra.one + paid.extra.one &&
                    declared.fees_collected.extra.rest == declared.fees_imported.extra.rest + paid.extra.rest;
  const bool special = q.recover_create_msg_.there == !nothing(declared.recovered) &&
                       q.mint_msg_.there == !nothing(declared.minted);
  const bool only_master = master ? declared.minted.tomis.n == 0 && q.mint.known && same(declared.minted, q.mint.amount) &&
                                        same(declared.fees_imported, shard_paid) && shards_readable
                                  : nothing(declared.minted) && nothing(declared.recovered) &&
                                        nothing(declared.fees_imported);
  const bool carried = same(balance, after) && owes.tomis.n + declared.recovered.tomis.n ==
                                                   owed.tomis.n + declared.fees_collected.tomis.n &&
                       owes.extra.one + declared.recovered.extra.one ==
                           owed.extra.one + declared.fees_collected.extra.one &&
                       owes.extra.rest + declared.recovered.extra.rest ==
                           owed.extra.rest + declared.fees_collected.extra.rest;
  const bool right = balanced(declared) && sums && same(declared.created, coins(created)) && special && only_master &&
                     fees && same(declared.burned, coins(burned + destroyed)) && carried;
  const bool all_read = root.readable && readable && state_readable;
  if (taken) {
    hard_case();
  }
  assert((!taken || right) && "a block that is accepted has the flow of the rules");
  assert((taken || !right || !all_read) && "a block with the flow of the rules is not refused");
}

extern "C" void masterchain() {
  flow(true, -1);
}
extern "C" void basechain() {
  flow(false, 0);
}
extern "C" void other_chain() {
  flow(false, 1);
}
