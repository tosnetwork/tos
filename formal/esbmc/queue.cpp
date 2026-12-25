/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// Which messages of its neighbours a shard has processed: the records that say so, how a block may change them, and
// what a validator asks of each message in the queues. The functions are the text of the node; lists, cells and
// dictionaries are models, and a hash is a number, since only its order matters.
#include <cassert>
#include <cstddef>
#include <cstdint>

using u128 = unsigned __int128;
#include <rules/queue.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" int nondet_int();
extern "C" bool nondet_bool();

struct Quiet {
  template <class T>
  Quiet operator<<(const T&) const {
    return {};
  }
};
#define LOG(x) \
  Quiet {      \
  }
#define FLOG(x) if (Quiet sb; false)
inline int verbosity;
struct Text {
  Text() = default;
  Text(const char*) {
  }
  template <class T>
  Text operator<<(const T&) const {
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
#define PSTRING() \
  Text {          \
  }
inline bool reject_query(Text) {
  return false;
}
inline bool fatal_error(Text) {
  return false;
}
inline bool fatal_error(int, Text) {
  return false;
}
#define REJECT_UNLESS(x) \
  if (!(x))              \
  return false

namespace std {
template <class T>
T&& move(T& x) {
  return static_cast<T&&>(x);
}
template <class T>
const T& max(const T& a, const T& b) {
  return a < b ? b : a;
}
template <class T>
const T& min(const T& a, const T& b) {
  return b < a ? b : a;
}
constexpr int kRoom = 4;
template <class T>
struct vector {
  T at[kRoom];
  int n = 0;
  vector() = default;
  vector(size_t size, T each) : n(static_cast<int>(size)) {
    assert(size <= kRoom);
    for (int i = 0; i < kRoom; i++) {
      at[i] = each;
    }
  }
  T* begin() {
    return at;
  }
  T* end() {
    return at + n;
  }
  const T* begin() const {
    return at;
  }
  const T* end() const {
    return at + n;
  }
  size_t size() const {
    return static_cast<size_t>(n);
  }
  T& operator[](size_t i) {
    assert(i < size());
    return at[i];
  }
  void resize(size_t size) {
    assert(size <= this->size());
    n = static_cast<int>(size);
  }
  // Only at the end, which is all that is asked of it.
  void insert(T* where, const T* from, const T* to) {
    assert(where == end());
    for (; from < to; ++from) {
      assert(n < kRoom);
      at[n++] = *from;
    }
  }
};
template <class T>
void sort(T* begin, T* end) {
  for (T* i = begin; i < end; ++i) {
    for (T* j = i; j > begin && *j < *(j - 1); --j) {
      T x = *j;
      *j = *(j - 1);
      *(j - 1) = x;
    }
  }
}
}  // namespace std

namespace td {
using uint64 = std::uint64_t;
using uint32 = std::uint32_t;
struct Hash {
  std::uint64_t n;
  bool operator<(const Hash& other) const {
    return n < other.n;
  }
  bool operator==(const Hash& other) const {
    return n == other.n;
  }
  bool operator!=(const Hash& other) const {
    return n != other.n;
  }
  Text to_hex() const {
    return {};
  }
  Hash bits() const {
    return *this;
  }
};
using Bits256 = Hash;
// A key of a queue: the way of the message, and from its bit 96 on the hash.
struct ConstBitPtr {
  Hash hash;
  // As wide as the hash, so that the checker adds no filling to the type.
  std::int64_t from;
  ConstBitPtr operator+(int bits) const {
    return {hash, from + bits};
  }
  Text to_hex(int = 0) const {
    return {};
  }
};
inline bool operator<(const Hash& a, const ConstBitPtr& b) {
  return a.n < b.hash.n;
}
#include <bits.inc>
}  // namespace td
namespace tos {
using ShardId = std::uint64_t;
using AccountIdPrefix = std::uint64_t;
using LogicalTime = std::uint64_t;
using BlockSeqno = std::uint32_t;
struct ShardIdFull {
  int workchain;
  ShardId shard;
  bool operator==(const ShardIdFull& other) const {
    return workchain == other.workchain && shard == other.shard;
  }
  bool operator!=(const ShardIdFull& other) const {
    return !(*this == other);
  }
};
#define CHECK(x) assert(x)
struct AccountIdPrefixFull {
  int workchain;
  AccountIdPrefix account_id_prefix;
};
#include <shard.inc>
}  // namespace tos

namespace vm {
struct CellSlice {
  bool readable;
};
struct Envelope {
  td::Hash hash;
  const Envelope* operator->() const {
    return this;
  }
  td::Hash get_hash() const {
    return hash;
  }
};
}  // namespace vm
// A record of a message in one of the two lists of a block.
struct Entry {
  bool there;
  int tag;
  vm::Envelope envelope;
  bool is_null() const {
    return !there;
  }
  bool not_null() const {
    return there;
  }
  const Entry& operator*() const {
    assert(there);
    return *this;
  }
  const Entry* operator->() const {
    return this;
  }
  vm::Envelope prefetch_ref() const {
    assert(there);
    return envelope;
  }
};
struct EnqueuedMessage {
  EnqueuedMessage& write() {
    return *this;
  }
};
template <class T>
struct RefOf {
  using type = EnqueuedMessage;
};
template <class T>
using Ref = typename RefOf<T>::type;

// The message that is asked about, and whether its cell can be read and has the key.
struct {
  tos::AccountIdPrefixFull now, next;
  tos::LogicalTime time, queued;
  td::Hash hash;
  vm::Envelope envelope;
  bool readable, keyed;
} letter;

namespace block {
struct EnqueuedMsgDescr {
  tos::AccountIdPrefixFull cur_prefix_, next_prefix_;
  tos::LogicalTime lt_, enqueued_lt_;
  td::Bits256 hash_;
  vm::Envelope msg_env_;
  bool same_workchain() const {
    return cur_prefix_.workchain == next_prefix_.workchain;
  }
  bool unpack(EnqueuedMessage&) {
    // Field by field: the checker lays out a temporary of this type at an address that it then refuses.
    cur_prefix_ = letter.now;
    next_prefix_ = letter.next;
    lt_ = letter.time;
    enqueued_lt_ = letter.queued;
    hash_ = letter.hash;
    msg_env_ = letter.envelope;
    return letter.readable;
  }
  bool check_key(td::ConstBitPtr) const {
    return letter.keyed;
  }
};
// When the last block of the shard with an address ended, as the masterchain block of the record knows it.
struct EndOf {
  std::uint64_t end;
  std::uint64_t operator()(const tos::AccountIdPrefixFull& address) const {
    assert(address.workchain == letter.now.workchain && address.account_id_prefix == letter.now.account_id_prefix);
    return end;
  }
};
struct MsgProcessedUpto {
  tos::ShardId shard;
  tos::BlockSeqno mc_seqno;
  tos::LogicalTime last_inmsg_lt;
  td::Bits256 last_inmsg_hash;
  EndOf compute_shard_end_lt;
#include <before.inc>
  bool contains(const MsgProcessedUpto& other) const&;
  bool contains(tos::ShardId other_shard, tos::LogicalTime other_lt, td::ConstBitPtr other_hash,
                tos::BlockSeqno other_mc_seqno) const&;
  bool already_processed(const EnqueuedMsgDescr& msg) const;
};
struct MsgProcessedUptoCollection {
  tos::ShardIdFull owner;
  bool valid;
  std::vector<MsgProcessedUpto> list;
  bool compactify();
  bool split(tos::ShardIdFull new_owner);
  bool combine_with(const MsgProcessedUptoCollection& other);
  bool is_reduced() const;
  bool contains(const MsgProcessedUpto& other) const;
  bool contains(const MsgProcessedUptoCollection& other) const;
  const MsgProcessedUpto* is_simple_update_of(const MsgProcessedUptoCollection& other, bool& ok) const;
  bool already_processed(const EnqueuedMsgDescr& msg) const;
};
#include <processed.inc>
}  // namespace block

/// What is asked of a message in a queue ///
struct In {
  enum { msg_import_ext, msg_import_imm, msg_import_fin, msg_import_tr, kTags };
};
struct Out {
  enum { msg_export_ext, msg_export_new, msg_export_deq, msg_export_deq_short, msg_export_deq_imm, kTags };
};
namespace block {
namespace gen {
struct InMsg : In {
  int get_tag(const Entry& e) const {
    return e.tag;
  }
};
struct OutMsg : Out {
  struct Record_msg_export_deq_short {
    td::Hash msg_env_hash;
  };
  struct Record_msg_export_deq {
    vm::Envelope out_msg;
  };
  int get_tag(const Entry& e) const {
    return e.tag;
  }
};
const InMsg t_InMsg;
const OutMsg t_OutMsg;
}  // namespace gen
}  // namespace block
namespace tlb {
inline bool csr_unpack(const Entry& e, block::gen::OutMsg::Record_msg_export_deq_short& to) {
  to = {e.envelope.hash};
  return e.tag == Out::msg_export_deq_short;
}
inline bool csr_unpack(const Entry& e, block::gen::OutMsg::Record_msg_export_deq& to) {
  to = {e.envelope};
  return e.tag == Out::msg_export_deq;
}
}  // namespace tlb
struct Dictionary {
  Entry entry;
  const Dictionary* operator->() const {
    return this;
  }
  Entry lookup(td::ConstBitPtr key, int bits) const {
    assert(key.from == 96 && bits == 256 && key.hash == letter.hash);
    return entry;
  }
};
// Whether the records of a state count the message. What makes them do so is a proof of its own.
struct Records {
  bool did;
  const Records* operator->() const {
    return this;
  }
  bool already_processed(const block::EnqueuedMsgDescr&) const {
    return did;
  }
  Text to_str() const {
    return {};
  }
};
struct State {
  Records processed_upto_;
};
namespace block {
struct McShardDescr {
  struct {
    Text to_str() const {
      return {};
    }
  } blk_;
};
}  // namespace block
struct ValidateQuery {
  tos::ShardIdFull shard_;
  State ps_, ns_;
  Dictionary in_msg_dict_, out_msg_dict_;
  tos::LogicalTime claimed_proc_lt_;
  td::Bits256 claimed_proc_hash_;
  bool check_neighbor_outbound_message(Ref<vm::CellSlice> enq_msg, tos::LogicalTime lt, td::ConstBitPtr key,
                                       const block::McShardDescr& nb, bool& unprocessed, bool& processed_here,
                                       td::Bits256& msg_hash);
};
#include <neighbour.inc>

inline void hard_case() {
#ifdef REACHABLE
  assert(!"reached");
#endif
}

inline bool upto(std::uint64_t time, td::Hash hash, std::uint64_t to_time, td::Hash to_hash) {
  return queue_rules::up_to(time, hash.n, to_time, to_hash.n) == 1;
}

// A number that stands for a shard has its last one at bit `free - 1`. Each length is taken on its own, so that
// the divisions of the rule are by numbers.
extern "C" void shards() {
  const std::uint64_t p = nondet_ulong(), c = nondet_ulong(), a = nondet_ulong();
  const unsigned p_free = nondet_uint(), c_free = nondet_uint();
  __ESBMC_assume(p_free >= 1 && p_free <= 64 && c_free >= 1 && c_free <= 64);
  bool p_right = false, c_right = false;
  for (unsigned free = 1; free <= 64; free++) {
    const std::uint64_t last = std::uint64_t{1} << (free - 1);
    p_right = p_right || (free == p_free && (p & ((last << 1) - 1)) == last);
    c_right = c_right || (free == c_free && (c & ((last << 1) - 1)) == last);
  }
  __ESBMC_assume(p_right && c_right);
  hard_case();
  const bool has = tos::shard_contains(p, a), above = tos::shard_is_ancestor(p, c);
  for (unsigned free = 1; free <= 64; free++) {
    if (free == p_free) {
      const u128 size = u128{1} << free;
      assert(has == (queue_rules::has(size, p, a) == 1) && "which addresses a shard has");
      // Only whether it is larger counts of the size of the part.
      const u128 part = c_free > free ? size * 2 : size;
      assert(above == (queue_rules::above(size, p, part, c) == 1) && "which shard was split into which");
    }
  }
}

block::MsgProcessedUpto any_record() {
  return {nondet_ulong(), nondet_uint(), nondet_ulong(), {nondet_ulong()}, {nondet_ulong()}};
}
void any_letter() {
  letter = {{nondet_int(), nondet_ulong()},
            {nondet_int(), nondet_ulong()},
            nondet_ulong(),
            nondet_ulong(),
            {nondet_ulong()},
            {{nondet_ulong()}},
            nondet_bool(),
            nondet_bool()};
}
inline block::EnqueuedMsgDescr message() {
  return {letter.now, letter.next, letter.time, letter.queued, letter.hash, letter.envelope};
}
inline bool covers(const block::MsgProcessedUpto& r, const block::MsgProcessedUpto& s) {
  return queue_rules::covers(tos::shard_is_ancestor(r.shard, s.shard), r.mc_seqno, s.mc_seqno,
                             upto(s.last_inmsg_lt, s.last_inmsg_hash, r.last_inmsg_lt, r.last_inmsg_hash)) == 1;
}
inline bool counts(const block::MsgProcessedUpto& r) {
  return queue_rules::counts(upto(letter.time, letter.hash, r.last_inmsg_lt, r.last_inmsg_hash),
                             tos::shard_contains(r.shard, letter.next.account_id_prefix),
                             letter.now.workchain == letter.next.workchain,
                             tos::shard_contains(r.shard, letter.now.account_id_prefix), letter.queued,
                             r.compute_shard_end_lt.end) == 1;
}

extern "C" void one_record() {
  any_letter();
  const block::MsgProcessedUpto r = any_record(), s = any_record();
  hard_case();
  assert(r.already_processed(message()) == counts(r) && "what a record counts");
  assert(r.contains(s) == covers(r, s) && "what a record covers");
  assert(r.contains(s.shard, s.last_inmsg_lt, {s.last_inmsg_hash, 0}, s.mc_seqno) == covers(r, s) &&
         "what a record covers, by its parts");
}

constexpr int kMost = 3;
block::MsgProcessedUptoCollection any_records() {
  block::MsgProcessedUptoCollection l;
  l.owner = {nondet_int(), nondet_ulong()};
  l.valid = true;
  l.list.n = nondet_int();
  __ESBMC_assume(l.list.n >= 0 && l.list.n <= kMost);
  for (int i = 0; i < kMost; i++) {
    l.list.at[i] = any_record();
  }
  return l;
}
inline bool covered(const block::MsgProcessedUptoCollection& by, const block::MsgProcessedUpto& r) {
  bool found = false;
  for (int i = 0; i < kMost; i++) {
    found = found || (i < by.list.n && covers(by.list.at[i], r));
  }
  return found;
}
inline bool same(const block::MsgProcessedUpto& r, const block::MsgProcessedUpto& s) {
  return r.shard == s.shard && r.mc_seqno == s.mc_seqno && r.last_inmsg_lt == s.last_inmsg_lt &&
         r.last_inmsg_hash == s.last_inmsg_hash;
}

// Whether the new records are the old ones with at most one more, and which it is.
extern "C" void update() {
  const block::MsgProcessedUptoCollection before = any_records(), after = any_records();
  bool ok = nondet_bool();
  const block::MsgProcessedUpto* found = after.is_simple_update_of(before, ok);
  bool all = true;
  int more = 0, which = -1;
  for (int i = 0; i < kMost; i++) {
    all = all && (i >= before.list.n || covered(after, before.list.at[i]));
    if (i < after.list.n && !covered(before, after.list.at[i])) {
      more++;
      which = which < 0 ? i : which;
    }
  }
  assert(ok == (all && more <= 1) && "which update is taken");
  if (ok) {
    hard_case();
    assert((found != nullptr) == (more == 1) && "whether there is a new record");
    assert((!found || same(*found, after.list.at[which])) && "which record is new");
  }
}

extern "C" void reduced() {
  block::MsgProcessedUptoCollection l = any_records();
  l.valid = nondet_bool();
  bool none = l.valid;
  for (int i = 0; i < kMost; i++) {
    for (int j = 0; j < kMost; j++) {
      none = none && !(i != j && i < l.list.n && j < l.list.n && covers(l.list.at[i], l.list.at[j]));
    }
  }
  hard_case();
  assert(l.is_reduced() == none && "whether one record covers another");
}

// What is left are some of the records, and they cover all of them.
extern "C" void compacted() {
  block::MsgProcessedUptoCollection l = any_records();
  const block::MsgProcessedUptoCollection before = l;
  assert(l.compactify());
  hard_case();
  assert(l.list.n <= before.list.n);
  for (int i = 0; i < kMost; i++) {
    assert((i >= before.list.n || covered(l, before.list.at[i])) && "what is left covers every record");
    if (i < l.list.n) {
      bool from = false;
      for (int j = 0; j < kMost; j++) {
        from = from || (j < before.list.n && same(l.list.at[i], before.list.at[j]));
      }
      assert(from && "what is left was there");
    }
  }
}

inline bool is_shard(tos::ShardId s) {
  return s != 0;
}
inline block::MsgProcessedUpto cut(block::MsgProcessedUpto r, tos::ShardId half) {
  if (!tos::shard_is_ancestor(half, r.shard)) {
    r.shard = half;
  }
  return r;
}

// The records of a part of the shard: what is left covers the part of each old record, and is such a part.
extern "C" void after_split() {
  block::MsgProcessedUptoCollection l = any_records();
  const block::MsgProcessedUptoCollection before = l;
  const tos::ShardIdFull half{nondet_int(), nondet_ulong()};
  __ESBMC_assume(is_shard(l.owner.shard) && is_shard(half.shard));
  for (int i = 0; i < kMost; i++) {
    __ESBMC_assume(is_shard(l.list.at[i].shard));
  }
  const bool part =
      before.owner.workchain == half.workchain && tos::shard_is_ancestor(before.owner.shard, half.shard);
  assert(l.split(half) == part && "which shard can be split into which");
  if (!part || before.owner.shard == half.shard) {
    return;
  }
  hard_case();
  assert(l.owner == half && "whose records they are");
  assert(l.list.n <= before.list.n);
  bool meets[kMost];
  for (int i = 0; i < kMost; i++) {
    const tos::ShardId s = before.list.at[i].shard;
    meets[i] = i < before.list.n && (tos::shard_is_ancestor(s, half.shard) || tos::shard_is_ancestor(half.shard, s));
    assert((!meets[i] || covered(l, cut(before.list.at[i], half.shard))) && "the part of each record is covered");
  }
  for (int i = 0; i < kMost; i++) {
    bool from = i >= l.list.n;
    for (int j = 0; j < kMost; j++) {
      from = from || (meets[j] && same(l.list.at[i], cut(before.list.at[j], half.shard)));
    }
    assert(from && "each is the part of a record");
  }
}

// The records of two halves together, up to three: they cover those of both, and no other is there.
extern "C" void after_merge() {
  block::MsgProcessedUptoCollection l = any_records();
  const block::MsgProcessedUptoCollection before = l, other = any_records();
  __ESBMC_assume(before.list.n + other.list.n <= kMost);
  const tos::ShardId a = before.owner.shard, b = other.owner.shard;
  __ESBMC_assume(is_shard(a) && is_shard(b));
  const tos::ShardId last = a & (~a + 1);
  const bool halves = (a ^ b) == last << 1 && (b & (~b + 1)) == last && last << 1 != 0;
  const bool fit = before.owner.workchain == other.owner.workchain && (a == b || halves);
  assert(l.combine_with(other) == fit && "which shards can be merged");
  if (!fit) {
    return;
  }
  hard_case();
  assert((a == b ? l.owner.shard == a
                 : tos::shard_is_ancestor(l.owner.shard, a) && tos::shard_is_ancestor(l.owner.shard, b) &&
                       (l.owner.shard & (~l.owner.shard + 1)) == last << 1) &&
         "whose records they are");
  for (int i = 0; i < kMost; i++) {
    assert((i >= before.list.n || covered(l, before.list.at[i])) && "the records of the first half are covered");
    assert((i >= other.list.n || covered(l, other.list.at[i])) && "the records of the second half are covered");
    bool from = i >= l.list.n;
    for (int j = 0; j < kMost; j++) {
      from = from || (j < before.list.n && same(l.list.at[i], before.list.at[j])) ||
             (j < other.list.n && same(l.list.at[i], other.list.at[j]));
    }
    assert(from && "each is a record of a half");
  }
}

extern "C" void some_record() {
  any_letter();
  const block::MsgProcessedUptoCollection l = any_records();
  bool any = false;
  for (int i = 0; i < kMost; i++) {
    any = any || (i < l.list.n && counts(l.list.at[i]));
  }
  hard_case();
  assert(l.already_processed(message()) == (l.owner.workchain == letter.next.workchain &&
                                            tos::shard_contains(l.owner.shard, letter.next.account_id_prefix) && any) &&
         "what a shard has processed");
}

// One message of a neighbour's queue, with any records of it in the block.
extern "C" void one_message() {
  any_letter();
  ValidateQuery q;
  q.shard_ = {nondet_int(), nondet_ulong()};
  const bool before = nondet_bool(), after = nondet_bool();
  q.ps_ = {{before}};
  q.ns_ = {{after}};
  const Entry in{nondet_bool(), nondet_int(), {{nondet_ulong()}}}, out{nondet_bool(), nondet_int(), {{nondet_ulong()}}};
  __ESBMC_assume(in.tag >= 0 && in.tag < In::kTags && out.tag >= 0 && out.tag < Out::kTags);
  q.in_msg_dict_ = {in};
  q.out_msg_dict_ = {out};
  q.claimed_proc_lt_ = nondet_ulong();
  q.claimed_proc_hash_ = {nondet_ulong()};
  const std::uint64_t time = nondet_ulong();
  bool unprocessed = nondet_bool(), here = nondet_bool();
  td::Bits256 hash{nondet_ulong()};
  const bool taken = q.check_neighbor_outbound_message({}, time, {letter.hash, 0}, {}, unprocessed, here, hash);

  const bool ours =
      q.shard_.workchain == letter.next.workchain && tos::shard_contains(q.shard_.shard, letter.next.account_id_prefix);
  const bool from_us =
      q.shard_.workchain == letter.now.workchain && tos::shard_contains(q.shard_.shard, letter.now.account_id_prefix);
  const bool brought = in.there && (in.tag == In::msg_import_fin || in.tag == In::msg_import_tr);
  const bool taken_out = out.there && (out.tag == Out::msg_export_deq || out.tag == Out::msg_export_deq_short) &&
                         out.envelope.hash == letter.envelope.hash;
  const bool claimed = q.claimed_proc_lt_ && upto(time, letter.hash, q.claimed_proc_lt_, q.claimed_proc_hash_);
  const bool right = before  ? after && !in.there && (!from_us || taken_out)
                     : after ? claimed && brought && in.envelope.hash == letter.envelope.hash
                             : !brought && !claimed;
  assert(taken == (letter.readable && letter.keyed && letter.time == time && ours && right) &&
         "which messages of a queue pass");
  if (taken) {
    hard_case();
    assert(unprocessed == !after && "what is still to come");
    assert(here == (after && !before) && "what this block brought");
    assert(hash == letter.hash);
  }
}
