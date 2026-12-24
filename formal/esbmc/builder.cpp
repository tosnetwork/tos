/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>
#include <cstddef>
#include <utility>

extern "C" unsigned nondet_uint();
extern "C" long long nondet_longlong();

struct Cell;
struct CellSlice;
template <class T>
struct Ref {
  unsigned id;
  bool is_null() const {
    return id == 0;
  }
  bool not_null() const {
    return id != 0;
  }
};
template <>
struct Ref<CellSlice> {
  const CellSlice *ptr;
  bool not_null() const {
    return ptr != nullptr;
  }
  const CellSlice &operator*() const {
    return *ptr;
  }
};
namespace td {
#include <pointers.inc>
}  // namespace td

// These are identities after virtualization, independent of any usage wrapper.
struct DecodedChild {
  Ref<Cell> ref;
  Ref<Cell> virtualize(unsigned) const {
    return ref;
  }
};
struct SourceCell {
  unsigned char data[128];
  DecodedChild refs[4];
  const unsigned char *get_data() const {
    return data;
  }
  const DecodedChild *get_ref(unsigned i) const {
    assert(i < 4);
    return &refs[i];
  }
};

static unsigned tracked, indices[4];
struct Tree {
  bool enabled;
  bool empty() const {
    return !enabled;
  }
  unsigned create_child(unsigned i) const {
    return i;
  }
};
struct UsageCell {
  static Ref<Cell> create(Ref<Cell> ref, unsigned index) {
    assert(tracked < 4);
    indices[tracked++] = index;
    return ref;
  }
};

struct CellSlice {
  const SourceCell *cell;
  Tree tree_node;
  unsigned bits_st, refs_st, bits_en, refs_en;
  unsigned child_effective_level() const {
    return 0;
  }
  Ref<Cell> prefetch_ref(unsigned) const;
#include <slice_header.inc>
};
#include <prefetch.inc>

// Observe the final pointer overload reached by the actual BitPtr bridge.
struct Writes {
  unsigned copies, stores, copy_offset, copy_length, offset, length;
  unsigned long long word;
  const unsigned char *source;
  int start;
};
static Writes writes;
static unsigned char *buffer;
namespace td {
struct Slice {
  unsigned char *data;
  unsigned bytes;
};
struct Span {
  Ref<Cell> *ptr;
  unsigned count;
};
static Span mutable_span(Ref<Cell> *ptr, unsigned count) {
  return {ptr, count};
}
template <class T>
struct Result {
  T value;
  bool is_error() const {
    return false;
  }
  int error() const {
    assert(false);
    return 0;
  }
  T ok() const {
    return value;
  }
  T move_as_ok() {
    return value;
  }
};
namespace bitstring {
static void bits_memcpy(unsigned char *dst, int offset, const unsigned char *src, int start, std::size_t length) {
  assert(dst == buffer);
  ++writes.copies;
  writes.source = src;
  writes.start = start;
  writes.copy_offset = offset;
  writes.copy_length = length;
}
#include <bridge.inc>
static void bits_store_long_top(unsigned char *data, unsigned offset, unsigned long long word, unsigned length) {
  assert(data == buffer);
  ++writes.stores;
  writes.offset = offset;
  writes.length = length;
  writes.word = word;
}
}  // namespace bitstring
}  // namespace td

struct Creation {
  unsigned bits, count, copies, stores;
  bool special;
  Ref<Cell> refs[4];
};
static Creation made[2];
static unsigned created;
struct Cell {
  enum { max_refs = 4, max_bytes = 128, max_bits = 1023 };
  static td::Result<Ref<Cell>> create(td::Slice data, unsigned bits, td::Span refs, bool special) {
    assert(created < 2 && data.data == buffer && data.bytes == 128);
    assert(bits <= 1023 && refs.count <= 4);
    auto &out = made[created];
    out.bits = bits;
    out.count = refs.count;
    out.special = special;
    out.copies = writes.copies;
    out.stores = writes.stores;
    for (unsigned i = 0; i < refs.count; ++i) {
      out.refs[i] = refs.ptr[i];
    }
    return {{++created}};
  }
};
using DataCell = Cell;
struct References {
  Ref<Cell> slots[4];
  Ref<Cell> *data() {
    return slots;
  }
  Ref<Cell> &operator[](unsigned i) {
    assert(i < 4);
    return slots[i];
  }
};

// The production constructor counts live instances. The retry runs without
// a VM registration hook and DataCell::create above always succeeds.
struct Counter {
  void add(int) {
  }
};
static Counter get_thread_safe_counter() {
  return {};
}
struct VmStateInterface {
  static VmStateInterface *get() {
    return nullptr;
  }
  void register_cell_create() {
    assert(false);
  }
  void register_new_cell(Ref<Cell> &) {
    assert(false);
  }
};
struct CellWriteError {};
struct Quiet {
  template <class T>
  void operator<<(T) const {
    assert(false);
  }
};
#define LOG(x) Quiet()
#define CHECK(x) assert(x)

struct CellBuilder {
  unsigned bits, refs_cnt;
  References refs;
  unsigned char data[Cell::max_bytes];
  CellBuilder();
  bool can_extend_by(std::size_t, unsigned) const;
  bool can_extend_by(std::size_t) const;
  bool prepare_reserve(std::size_t);
  bool store_long_bool(long long, unsigned);
  CellBuilder &store_long(long long, unsigned);
  CellBuilder &store_long_top(unsigned long long, unsigned);
  bool store_ref_bool(Ref<Cell>);
  bool append_cellslice_bool(const CellSlice &);
  bool append_cellslice_bool(Ref<CellSlice>);
  td::Result<Ref<DataCell>> finalize_novm_nothrow(bool);
  void ensure_throw(bool cond) const {
    assert(cond);
  }
  Ref<DataCell> finalize_novm(bool special);
  Ref<DataCell> finalize(bool special);
#include <builder_header.inc>
};
#include <builder.inc>

static Ref<Cell> child() {
  const unsigned id = nondet_uint();
  return {id ? id : 1u};
}
struct Payload {
  unsigned bits, count;
  Ref<Cell> refs[4];
};
static Payload payload() {
  return {nondet_uint() % 1024, nondet_uint() % 5, {child(), child(), child(), child()}};
}
static CellSlice view(const SourceCell &src, const Payload &p) {
  const unsigned b = nondet_uint() % 1024;
  const unsigned r = nondet_uint() % 5;
  return {&src, {bool(nondet_uint() % 2)}, b, r, b + p.bits, r + p.count};
}

extern "C" void append_slice() {
  const Payload prefix = payload(), tail = payload();
  CellBuilder b;
  b.bits = prefix.bits;
  b.refs_cnt = prefix.count;
  buffer = b.data;
  for (unsigned i = 0; i < 4; ++i) {
    b.refs[i] = prefix.refs[i];
  }
  const SourceCell src{{}, {{tail.refs[0]}, {tail.refs[1]}, {tail.refs[2]}, {tail.refs[3]}}};
  const CellSlice slice = view(src, tail);
  if (slice.bits_en > 1023 || slice.refs_en > 4) {
    return;
  }
  const bool present = nondet_uint() % 2;
  const bool fits = present && prefix.bits + tail.bits <= 1023 && prefix.count + tail.count <= 4;
  const bool ok = b.append_cellslice_bool(Ref<CellSlice>{present ? &slice : nullptr});
  assert(ok == fits);
  assert(b.bits == prefix.bits + (fits ? tail.bits : 0));
  assert(b.refs_cnt == prefix.count + (fits ? tail.count : 0));
  assert(writes.copies == unsigned(fits) && writes.stores == 0);
  assert(tracked == (fits && slice.tree_node.enabled ? tail.count : 0));
  for (unsigned i = 0; i < tracked; ++i) {
    assert(indices[i] == slice.refs_st + i);
  }
  if (fits) {
    assert(writes.start >= 0 && unsigned(writes.start) + writes.copy_length <= 1023);
    assert(writes.copy_offset + writes.copy_length <= 1023);
    assert(writes.source == src.data && writes.start == int(slice.bits_st) && writes.copy_offset == prefix.bits &&
           writes.copy_length == tail.bits);
  }
  for (unsigned i = 0; i < 4; ++i) {
    if (fits && i >= prefix.count && i < b.refs_cnt) {
      assert(b.refs[i].id == tail.refs[slice.refs_st + i - prefix.count].id);
    } else {
      assert(b.refs[i].id == prefix.refs[i].id);
    }
  }
}

extern "C" void store_field() {
  const Payload prefix = payload();
  CellBuilder b;
  b.bits = prefix.bits;
  b.refs_cnt = prefix.count;
  buffer = b.data;
  for (unsigned i = 0; i < 4; ++i) {
    b.refs[i] = prefix.refs[i];
  }
  const long long value = nondet_longlong();
  const unsigned n = nondet_uint();
  const bool fits = n <= 64 && prefix.bits + n <= 1023;
  const bool wrote = b.store_long_bool(value, n);
  assert(wrote == fits);
  assert(writes.stores == unsigned(fits) && writes.copies == 0);
  if (fits) {
    assert(writes.offset == prefix.bits && writes.length == n);
    if (!n) {
      assert(writes.word == 0);
    } else {
      const auto mask = ~0ULL >> (64 - n);
      assert((writes.word >> (64 - n)) == (static_cast<unsigned long long>(value) & mask));
      assert(n == 64 || (writes.word & (~0ULL >> n)) == 0);
    }
  }
  Ref<Cell> ref{nondet_uint()};
  const bool link = ref.id && prefix.count < 4;
  const bool stored = b.store_ref_bool(ref);
  assert(stored == link);
  assert(writes.stores == unsigned(fits) && writes.copies == 0);
  assert(b.bits == prefix.bits + (fits ? n : 0));
  assert(b.refs_cnt == prefix.count + unsigned(link));
  for (unsigned i = 0; i < 4; ++i) {
    assert(b.refs[i].id == (link && i == prefix.count ? ref.id : prefix.refs[i].id));
  }
}

extern "C" void link_field() {
  const Payload tail = payload();
  const SourceCell src{{}, {{tail.refs[0]}, {tail.refs[1]}, {tail.refs[2]}, {tail.refs[3]}}};
  const CellSlice slice = view(src, tail);
  if (slice.bits_en > 1023 || slice.refs_en > 4) {
    return;
  }
  const bool init = nondet_uint() % 2;
  CellBuilder cb;
  assert(cb.bits == 0);
  assert(cb.refs_cnt == 0);
  buffer = cb.data;
  Ref<Cell> cell{};
  struct Message {
    Ref<CellSlice> init, body;
  } msg{{init ? &slice : nullptr}, {init ? nullptr : &slice}};
  bool ok;
  if (init) {
    ok =
#include <link_init.inc>
        ;
  } else {
    ok =
#include <link_body.inc>
        ;
  }
  assert(ok && created == 2 && cell.id == 2);
  assert(writes.copy_offset == 0 && writes.copy_length == tail.bits);
  assert(tracked == (slice.tree_node.enabled ? tail.count : 0));
  for (unsigned i = 0; i < tracked; ++i) {
    assert(indices[i] == slice.refs_st + i);
  }
  assert(made[0].copies == 1 && made[0].stores == 0);
  assert(made[1].copies == 1 && made[1].stores == 1);
  assert(!made[0].special && !made[1].special);
  assert(made[0].bits == tail.bits && made[0].count == tail.count);
  for (unsigned i = 0; i < tail.count; ++i) {
    assert(made[0].refs[i].id == tail.refs[slice.refs_st + i].id);
  }
  assert(writes.copies == 1 && writes.source == src.data && writes.start == int(slice.bits_st) && writes.stores == 1);
  assert(writes.word == (init ? 0xc000000000000000ULL : 0x8000000000000000ULL));
  assert(writes.offset == 0 && writes.length == (init ? 2u : 1u));
  assert(made[1].bits == writes.length && made[1].count == 1 && made[1].refs[0].id == 1);
  assert(cb.bits == 0 && cb.refs_cnt == 0);
}
