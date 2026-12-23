/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <algorithm>
#include <cassert>
#include <limits>
#include <utility>

extern "C" bool nondet_bool();
extern "C" unsigned nondet_uint();
extern "C" unsigned long long nondet_ull();

namespace td {
using uint32 = unsigned;
struct Status {
  static Status Error(const char*) {
    return {};
  }
};
template <class T>
struct Result {
  bool error;
  T value;
  Result(Status) : error(true), value{} {
  }
  Result(T x) : error(false), value(x) {
  }
};
template <class T>
struct Span {};

// The only keys are the identities of the leaf and its parent.
template <class K, class V>
struct HashMap {
  struct Entry {
    V second;
  };
  struct Insert {
    Entry* first;
    bool second;
  };
  Entry entries[2]{};
  bool used[2]{};
  Insert emplace(K id, V initial) {
    assert(id < 2);
    bool fresh = !used[id];
    if (fresh) {
      entries[id].second = initial;
      used[id] = true;
    }
    return {&entries[id], fresh};
  }
  V& operator[](K id) {
    assert(id < 2 && used[id]);
    return entries[id].second;
  }
  void clear() {
    used[0] = used[1] = false;
  }
};
}  // namespace td

#define TRY_RESULT(name, expr)         \
  auto name##_result = (expr);         \
  if (name##_result.error) {           \
    return td::Status::Error("child"); \
  }                                    \
  auto name = name##_result.value

namespace vm {
template <class T>
struct Ref {
  T value;
  bool is_null() const {
    return false;
  }
  const T* operator->() const {
    return &value;
  }
  const T& operator*() const {
    return value;
  }
  T& unique_write() {
    return value;
  }
};
struct NoVm {};
struct CellTraits {
  enum class SpecialType { Ordinary, MerkleProof, MerkleUpdate };
};
using Kind = CellTraits::SpecialType;
struct Cell {
  using Hash = unsigned;
  unsigned id;
  Hash get_hash() const {
    return id;
  }
};
struct Node {
  unsigned bits;
  Kind kind;
};
static Node nodes[4];
static bool reverse;
// Node 0 is a leaf, node 1 references it. The body slice (2) references
// both in either order. The optional initializer slice (3) references 1.
struct CellSlice {
  unsigned id, at;
  bool unique;
  CellSlice(unsigned i, bool u) : id(i), at(0), unique(u) {
  }
  CellSlice(NoVm, Ref<Cell> c) : id(c.value.id), at(0), unique(true) {
  }
  bool is_unique() const {
    return unique;
  }
  unsigned size() const {
    return nodes[id].bits;
  }
  unsigned size_refs() const {
    return (id == 3 ? 1 : id) - at;
  }
  Kind special_type() const {
    return nodes[id].kind;
  }
  Ref<Cell> prefetch_ref(unsigned i) const {
    assert(i < size_refs());
    return {{id == 3 ? 1U : id == 1 ? 0U : reverse ? at + i : 1U - (at + i)}};
  }
  Ref<Cell> fetch_ref() {
    auto child = prefetch_ref(0);
    ++at;
    return child;
  }
};
#include <stat.inc>
}  // namespace vm

using namespace vm;
static unsigned bump(unsigned id) {
  return nodes[id].kind == Kind::Ordinary ? 0 : 1;
}

static Node arbitrary() {
  return {nondet_uint() & 1023, static_cast<Kind>(nondet_uint() % 3)};
}

extern "C" void storage() {
  nodes[0] = arbitrary();
  nodes[1] = arbitrary();
  nodes[2] = arbitrary();
  nodes[3] = arbitrary();
  reverse = nondet_bool();
  bool init = nondet_bool();
  auto limit = nondet_ull();
  CellStorageStat stat(limit);
  unsigned leaf = bump(0);
  unsigned parent = leaf + bump(1);
  if (init) {
    auto result = stat.add_used_storage(Ref<CellSlice>{CellSlice(3, nondet_bool())}, true, 3);
    assert(result.error == (limit < 2));
    if (!result.error) {
      assert(result.value.max_merkle_depth == parent + bump(3));
    }
  }
  // The production caller stops immediately on exhaustion.
  if (!init || limit >= 2) {
    auto result = stat.add_used_storage(Ref<CellSlice>{CellSlice(2, nondet_bool())}, true, 3);
    assert(result.error == (limit < 2));
    if (!result.error) {
      assert(result.value.max_merkle_depth == parent + bump(2));
    }
  }
  unsigned first = (!init && reverse) ? 0 : 1;
  assert(stat.cells == (limit == 0 ? 1 : 2));
  assert(stat.bits == (limit == 0 ? 0 : limit == 1 ? nodes[first].bits : nodes[0].bits + nodes[1].bits));
  assert(stat.seen.used[first]);
  assert(stat.seen.used[1 - first] == (limit > 0));
  assert(stat.seen.entries[0].second.max_merkle_depth == (limit >= 2 || (limit == 1 && first == 0) ? leaf : 0));
  assert(stat.seen.entries[1].second.max_merkle_depth == (limit >= 2 ? parent : 0));
}
