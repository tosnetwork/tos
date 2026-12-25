/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// The walk of a validator over the queues of its neighbours, up to where the block claims to have processed them. The
// walk is the text of the node. What it asks of each message is what the proof `one_message` of `queue.cpp` shows, and
// the merged queues are a model: some messages in the order of their places. That the queue of every neighbour is given to
// the merger is proved; that it gives out all of their messages, and in order, is not.
#include <cassert>
#include <cstddef>
#include <cstdint>

using u128 = unsigned __int128;
#include <rules/queue.h>

extern "C" std::uint64_t nondet_ulong();
extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();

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
#define LOG(x) \
  Text {       \
  }
#define FLOG(x) if (Text sb; false)
const int verbosity = 0;
inline bool reject_query(Text) {
  return false;
}
#define REJECT_UNLESS(x) assert(x)

namespace td {
struct Bits256 {
  std::uint64_t n;
  bool operator==(const Bits256& other) const {
    return n == other.n;
  }
  Text to_hex() const {
    return {};
  }
  Bits256 cbits() const {
    return *this;
  }
};
using ConstBitPtr = Bits256;
}  // namespace td

// The messages of all the queues, and what the block and the records say of each.
constexpr int kMost = 3;
struct Message {
  std::uint64_t time, hash;
  bool before, after, brought;
} queue[kMost];
int waiting;
// Records of imports that belong to no message of a queue.
unsigned strangers;
std::uint64_t claimed_time, claimed_hash;

struct Place {
  int at;
  bool not_null() const {
    return true;
  }
};
struct Current {
  std::uint64_t lt;
  td::Bits256 key;
  Place msg;
  int source;
  const Current* operator->() const {
    return this;
  }
  explicit operator bool() const {
    return true;
  }
};
struct Tag {
  int tag;
  const Tag& operator*() const {
    return *this;
  }
};
namespace vm {
struct CellSlice {};
}  // namespace vm
template <class T>
using Ref = Tag;
struct Shard {
  std::uint64_t shard;
};
struct Neighbour {
  struct {
    Text to_str() const {
      return {};
    }
  } blk_;
  std::uint64_t id, outmsg_root;
  bool disabled_;
  std::uint64_t top_block_id() const {
    return id;
  }
  int workchain() const {
    return 0;
  }
  Shard shard() const {
    return {id};
  }
};
constexpr int kNeighbours = 2;
struct Neighbours {
  Neighbour all[kNeighbours];
  const Neighbour& at(int) const {
    return all[0];
  }
  const Neighbour* begin() const {
    return all;
  }
  const Neighbour* end() const {
    return all + kNeighbours;
  }
};
namespace td {
template <int n>
struct BitArray {
  struct Bits {
    Bits operator+(int) const {
      return {};
    }
    void store_int(int, int) {
    }
    void store_uint(std::uint64_t, int) {
    }
  };
  Bits bits() {
    return {};
  }
};
}  // namespace td
namespace std {
template <class T>
struct vector {
  T at[kNeighbours];
  int n = 0;
  template <class... A>
  void emplace_back(A... a) {
    assert(n < kNeighbours);
    at[n++] = T{a...};
  }
};
template <class T>
T&& move(T& x) {
  return static_cast<T&&>(x);
}
}  // namespace std
Neighbours neighbours;
namespace block {
namespace gen {
struct InMsg {
  enum { msg_import_ext, msg_import_imm, msg_import_fin, msg_import_tr };
  int get_tag(const Tag& t) const {
    return t.tag;
  }
};
const InMsg t_InMsg;
struct EnqueuedMsg {
  void print(Text, Place) const {
  }
};
const EnqueuedMsg t_EnqueuedMsg;
}  // namespace gen
struct OutputQueueMerger {
  struct Neighbor {
    std::uint64_t block, root;
    bool disabled;
  };
  int at = 0;
  OutputQueueMerger(int, std::vector<Neighbor> queues) {
    assert(queues.n == kNeighbours && "the queue of every neighbour is read");
    for (int i = 0; i < kNeighbours; i++) {
      const Neighbour& one = neighbours.all[i];
      assert(queues.at[i].block == one.id && queues.at[i].root == one.outmsg_root &&
             queues.at[i].disabled == one.disabled_ && "the queue of every neighbour is read");
    }
  }
  bool is_eof() const {
    return at >= waiting;
  }
  Current extract_cur() const {
    assert(at < waiting);
    Message m{};
    for (int i = 0; i < kMost; i++) {
      if (i == at) {
        m = queue[i];
      }
    }
    return {m.time, {m.hash}, {at}, 0};
  }
  void next() {
    at++;
  }
};
}  // namespace block
// The records of messages that came, of which some are of messages from a queue.
struct Imports {
  const Imports* operator->() const {
    return this;
  }
  template <class F>
  bool check_for_each_extra(F f) const {
    for (int i = 0; i < kMost; i++) {
      if (i < waiting && queue[i].brought) {
        f(Tag{nondet_bool() ? block::gen::InMsg::msg_import_fin : block::gen::InMsg::msg_import_tr}, Tag{0},
          td::Bits256{0}, 256);
      } else if (nondet_bool()) {
        f(Tag{nondet_bool() ? block::gen::InMsg::msg_import_ext : block::gen::InMsg::msg_import_imm}, Tag{0},
          td::Bits256{0}, 256);
      }
    }
    for (unsigned i = 0; i < 2; i++) {
      if (i < strangers) {
        f(Tag{block::gen::InMsg::msg_import_fin}, Tag{0}, td::Bits256{0}, 256);
      }
    }
    return true;
  }
};
inline bool reached(std::uint64_t time, std::uint64_t hash) {
  return claimed_time && queue_rules::up_to(time, hash, claimed_time, claimed_hash) == 1;
}
struct ValidateQuery {
  Imports in_msg_dict_;
  Neighbours neighbors_;
  int shard_;
  std::uint64_t claimed_proc_lt_;
  td::Bits256 claimed_proc_hash_;
  bool check_neighbor_outbound_message(Place msg, std::uint64_t, td::Bits256, Neighbour, bool& unprocessed, bool& here,
                                       td::Bits256& hash) const {
    // Copied from its place, so that no reference is left to the solver.
    Message m{};
    for (int i = 0; i < kMost; i++) {
      if (i == msg.at) {
        m = queue[i];
      }
    }
    unprocessed = !m.after;
    here = m.after && !m.before;
    hash = {m.hash};
    return m.before  ? m.after && !m.brought
           : m.after ? m.brought && reached(m.time, m.hash)
                     : !m.brought && !reached(m.time, m.hash);
  }
  bool check_in_queue();
};
#include <walk.inc>

extern "C" void walk() {
  waiting = static_cast<int>(nondet_uint());
  __ESBMC_assume(waiting >= 0 && waiting <= kMost);
  strangers = nondet_uint();
  __ESBMC_assume(strangers <= 2);
  claimed_time = nondet_ulong();
  claimed_hash = nondet_ulong();
  bool right = strangers == 0;
  for (int i = 0; i < kMost; i++) {
    queue[i] = {nondet_ulong(), nondet_ulong(), nondet_bool(), false, nondet_bool()};
    __ESBMC_assume(queue[i].time > 0);
    // The queues are read in order, and no two messages have one place.
    __ESBMC_assume(i == 0 ||
                   queue_rules::up_to(queue[i].time, queue[i].hash, queue[i - 1].time, queue[i - 1].hash) == 0);
    // The records count what they did before, and nothing new after the claimed place (`new_is_claimed` of the theory).
    // A message up to that place may still not count, if it was queued too late.
    const bool up_to = reached(queue[i].time, queue[i].hash);
    queue[i].after = queue[i].before || (up_to && nondet_bool());
    right = right &&
            (i >= waiting || (queue[i].brought == (queue[i].after && !queue[i].before) && (queue[i].after || !up_to)));
  }
  for (int i = 0; i < kNeighbours; i++) {
    neighbours.all[i].id = nondet_ulong();
    neighbours.all[i].outmsg_root = nondet_ulong();
    neighbours.all[i].disabled_ = nondet_bool();
  }
  ValidateQuery q{{}, neighbours, 0, claimed_time, {claimed_hash}};
  const bool taken = q.check_in_queue();
#ifdef REACHABLE
  assert(!(taken && waiting == kMost && queue[1].brought && !queue[2].after));
#endif
  assert((!taken || right) && "a block that is accepted brought each message that counts, and no other");
  assert((taken || !right) && "a block that did is not refused");
}
