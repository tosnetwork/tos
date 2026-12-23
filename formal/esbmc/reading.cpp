/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <algorithm>
#include <cassert>

#include "block/send-adapter.h"

extern "C" bool nondet_bool();
extern "C" unsigned nondet_uint();
extern "C" std::uint64_t nondet_ulong();

using namespace block::settlement;

// A part supplies the cumulative counts returned by the storage reader
// after that call, including any partial counts on error.
struct Part {
  unsigned id;
  bool absent, error;
  std::uint64_t cells, bits;
  unsigned max_merkle_depth;
  bool is_null() const {
    return absent;
  }
  bool is_error() const {
    return error;
  }
  const Part& ok() const {
    assert(!error);
    return *this;
  }
};
struct Message {
  Part init, body;
};
static unsigned visits;
static std::uint64_t reader_limit;

namespace vm {
struct CellStorageStat {
  std::uint64_t cells, bits;
  CellStorageStat(std::uint64_t limit) : cells(0), bits(0) {
    reader_limit = limit;
  }
  Part add_used_storage(Part part, bool deduplicate, unsigned skip_root) {
    visits = visits * 10 + (deduplicate && skip_root == 3 ? part.id : 9);
    cells = part.cells;
    bits = part.bits;
    return part;
  }
};
}  // namespace vm

// Observe the arguments at the boundary of the separate end_reading proof.
struct Input {
  bool called;
  std::uint64_t allowed;
  Seen seen;
  bool fits;
};
static Input input;
struct Choice {
  int prices, request, limits;
};
static std::uint64_t budget_value;
static std::uint64_t allowance(int prices, int request) {
  assert(prices == 1 && request == 2);
  return budget_value;
}
static Input end_reading(int prices, int request, int limits, std::uint64_t allowed, Seen seen) {
  assert(prices == 1 && request == 2 && limits == 3);
  input.called = true;
  input.allowed = allowed;
  input.seen = seen;
  return input;
}
// In the original optional<int> lambda, returning zero ends the action
// successfully. Only an empty return selects the original handler.
struct Outcome {
  enum class Path { fallback, returned, next };
  Path path;
  Outcome() : path(Path::fallback) {
  }
  Outcome(int) : path(Path::returned) {
  }
  explicit Outcome(Path p) : path(p) {
  }
};

static Outcome read_parts(const Choice& d, const Message& msg) {
#include <reading.inc>
  return Outcome(Outcome::Path::next);
}
static Part arbitrary(unsigned id) {
  return {id, nondet_bool(), nondet_bool(), nondet_ulong(), nondet_ulong(), nondet_uint()};
}

extern "C" void reading() {
  const auto a = arbitrary(1);
  const auto b = arbitrary(2);
  budget_value = nondet_ulong();
  input.fits = nondet_bool();
  const Outcome result = read_parts({1, 2, 3}, {a, b});
  const bool first = !a.absent;
  const bool second = !b.absent && (!first || !a.error);
  const auto cells = second ? b.cells : first ? a.cells : 0;
  const auto bits = second ? b.bits : first ? a.bits : 0;
  const unsigned x = first && !a.error ? a.max_merkle_depth : 0;
  const unsigned y = second && !b.error ? b.max_merkle_depth : 0;
  const bool failed = (first && a.error) || (second && b.error);
  assert(reader_limit == budget_value);
  assert(visits == (second ? (first ? 12 : 2) : (first ? 1 : 0)));
  assert(input.called == (!failed || cells > budget_value));
  assert(result.path == (input.called && input.fits ? Outcome::Path::next : Outcome::Path::fallback));
  if (input.called) {
    assert(input.allowed == budget_value);
    assert(input.seen.cells == cells && input.seen.bits == bits);
    assert(input.seen.depth == (x > y ? x : y));
  }
}
