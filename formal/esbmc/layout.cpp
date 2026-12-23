/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>
#include <utility>

extern "C" unsigned nondet_uint();
extern "C" bool nondet_bool();

// A token identifies the ordered payload bits and references together.
// A linked field holds the same payload in its only child.
struct Field {
  unsigned tag, width, bits, refs, token;
  bool linked;
  unsigned size_refs() const {
    return linked ? 1 : refs;
  }
  unsigned size_ext() const {
    return width + (linked ? 0 : bits) + (size_refs() << 16);
  }
  unsigned prefetch_ulong(unsigned n) const {
    assert(n == width);
    return tag;
  }
  unsigned fetch_ulong(unsigned n) {
    assert(n == width);
    width = 0;
    return tag;
  }
  Field& write() {
    return *this;
  }
  Field* operator->() {
    return this;
  }
};

struct Message {
  Field init, body;
};
static unsigned calls, fail_at;

template <typename T>
struct Ref {
  T value;
};
namespace vm {
using Cell = Field;
struct CellBuilder {
  Field value{};
  unsigned step{};
  bool append_cellslice_bool(Field f) {
    assert(!step && !f.width && !f.linked);
    value = f;
    step = 1;
    return ++calls != fail_at;
  }
  bool finalize_to(Ref<Cell>& dest) {
    assert(step == 1 || step == 4);
    dest.value = value;
    step = step == 1 ? 2 : 5;
    return ++calls != fail_at;
  }
  bool store_long_bool(unsigned tag, unsigned width) {
    assert(step == 2);
    value.tag = tag;
    value.width = width;
    step = 3;
    return ++calls != fail_at;
  }
  bool store_ref_bool(Ref<Cell> payload) {
    assert(step == 3 && !payload.value.linked && !payload.value.width);
    value.token = payload.value.token;
    value.bits = payload.value.bits;
    value.refs = payload.value.refs;
    value.linked = true;
    step = 4;
    return ++calls != fail_at;
  }
};
static Field load_cell_slice_ref(Ref<Cell> c) {
  return c.value;
}
}  // namespace vm

struct Quiet {
  template <typename T>
  Quiet operator<<(const T&) const {
    return {};
  }
};
#define LOG(x) \
  Quiet {      \
  }
#define PSTRING() \
  Quiet {         \
  }
#include <layout_errors.inc>

static int rearrange(Message& msg, int& redoing) {
#include <layout.inc>
  return 0;
}

static bool preserved(Field f, Field before, bool move, unsigned tag) {
  return f.tag == (move ? tag : before.tag) && f.width == before.width && f.linked == (move || before.linked) &&
         f.bits == before.bits && f.refs == before.refs && f.token == before.token;
}

extern "C" void layout() {
  const unsigned attempt = nondet_uint() % 3;
  const unsigned init_kind = nondet_uint() % 3;
  const bool absent = init_kind == 0;
  const bool referenced = init_kind == 2;
  const bool indirect = nondet_bool();
  Field init{
      absent ? 0u : referenced ? 3u : 2u, absent ? 1u : 2u, absent ? 0u : nondet_uint() % (referenced ? 1024 : 1022),
      absent ? 0u : nondet_uint() % 5,    nondet_uint(),    referenced};
  Field body{indirect ? 1u : 0u, 1u,      nondet_uint() % (indirect ? 1024 : 1023), nondet_uint() % 5,
             nondet_uint(),      indirect};
  const bool can_move = !absent && !referenced && init.refs > 1;
  const bool bad_tag = can_move && nondet_bool();
  if (bad_tag)
    init.tag = 1;
  const bool first = attempt != 0 && can_move;
  const unsigned effective = attempt == 1 && !can_move ? 2u : attempt;
  const bool second = effective == 2 && !indirect && (body.bits || body.refs);
  const unsigned steps = 5u * first + 5u * second;
  fail_at = nondet_uint() % 11;
  Message msg{init, body};
  int redoing = static_cast<int>(attempt);
  const int result = rearrange(msg, redoing);
  const bool invalid = first && bad_tag;
  const bool failed = fail_at && fail_at <= steps;
  assert(result == (invalid || failed ? -666 : 0));
  assert(calls == (invalid ? 0 : failed ? fail_at : steps));
  assert(redoing == static_cast<int>(effective));
  if (!result) {
    assert(preserved(msg.init, init, first, 3));
    assert(preserved(msg.body, body, second, 1));
  }
}
