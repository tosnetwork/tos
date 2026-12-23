/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" unsigned nondet_uint();
using std::size_t;
namespace td {
using uint8 = unsigned char;
using uint32 = unsigned;
using uint16 = unsigned short;
static unsigned count_leading_zeroes32(unsigned mask) {
  assert(mask < 8);
  return mask >= 4 ? 29 : mask >= 2 ? 30 : mask ? 31 : 32;
}
static unsigned count_bits32(unsigned mask) {
  return (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1);
}
}  // namespace td
struct Cell {
  enum class SpecialType { Ordinary = 0 };
};
template <class T>
struct Ref {
  unsigned id;
};
using CellHash = unsigned char[32];
namespace detail {
#include <info.inc>
}  // namespace detail
#include <mask.inc>
struct Counter {
  void add(unsigned) const {
  }
};
struct DataCell : Cell {
  static Counter get_thread_safe_counter() {
    return {};
  }
  enum { max_level = 3, hash_bytes = 32, depth_bytes = 2 };
  DataCell(int, size_t, SpecialType, LevelMask, bool, bool);
  int serialize(unsigned char *, int, bool) const;
#include <accessors.inc>
#include <fields.inc>
  Ref<Cell> refs_[4]{};
  char trailer_[4 * sizeof(detail::LevelInfo) + 128]{};
};
#include <construct.inc>
#include <serialize.inc>

struct Checker {
  unsigned mask;
  LevelMask level_mask() const {
    return LevelMask{mask};
  }
};

struct Input {
  unsigned char bytes[128];
  const unsigned char *data() const {
    return bytes;
  }
};

extern "C" void created_data() {
  const int bit_length = int(nondet_uint() % 1024);
  const unsigned count = nondet_uint() % 5;
  const unsigned mask = nondet_uint() % 8;
  const unsigned levels = 1 + (mask > 0) + (mask > 1) + (mask > 3);
  const unsigned skip = sizeof(detail::LevelInfo) * levels;
  const Checker checker{mask};
#include <offset.inc>
  assert(level_info_size == skip);
  DataCell cell(bit_length, count, Cell::SpecialType::Ordinary, checker.level_mask(), false, false);
  Input data;
  Ref<Cell> refs[4];
  for (unsigned i = 0; i < 128; ++i) {
    data.bytes[i] = static_cast<unsigned char>(nondet_uint());
  }
  for (unsigned i = 0; i < 4; ++i) {
    refs[i].id = nondet_uint();
  }
#include <payload.inc>
#include <refs.inc>
  assert(cell.get_bits() == unsigned(bit_length) && cell.get_refs_cnt() == count);
  assert(cell.level_ + 1 == levels && cell.get_level_mask().get_mask() == mask);
  assert(cell.get_data() == reinterpret_cast<const unsigned char *>(cell.trailer_ + skip));
  const unsigned child = nondet_uint();
  if (child < count) {
    assert(cell.get_ref(child).id == refs[child].id);
  } else {
    assert(cell.get_ref(child).id == 0);
  }
  // Check exactly the stored bytes. Unallocated suffixes have no content obligation.
  const unsigned whole = unsigned(bit_length) / 8;
  const unsigned tail = unsigned(bit_length) % 8;
  const unsigned stop = 128u >> tail;
  for (unsigned i = 0; i < 128; ++i) {
    if (i < whole) {
      assert(cell.get_data()[i] == data.bytes[i]);
    } else if (i == whole && tail != 0) {
      const unsigned prefix = data.bytes[i] & (256u - 2 * stop);
      assert(cell.get_data()[i] == (prefix | stop));
    }
  }
}

extern "C" void wire_data() {
  const unsigned bits = nondet_uint() % 1024;
  const unsigned count = nondet_uint() % 5;
  const unsigned mask = nondet_uint() % 8;
  DataCell cell(int(bits), count, Cell::SpecialType::Ordinary, LevelMask{mask}, false, false);
  unsigned char out[130], before[130];
  for (unsigned i = 0; i < 128; ++i) {
    cell.trailer_[sizeof(detail::LevelInfo) * (cell.level_ + 1) + i] = static_cast<char>(nondet_uint());
  }
  for (unsigned i = 0; i < 130; ++i) {
    before[i] = out[i] = static_cast<unsigned char>(nondet_uint());
  }
  const unsigned size = 2 + (bits + 7) / 8;
  const unsigned capacity = nondet_uint() % 131;
  const int n = cell.serialize(out, int(capacity), false);
  const bool fits = capacity >= size;
  assert(n == (fits ? int(size) : 0));
  assert(out[0] == (fits ? count + 32 * mask : before[0]));
  assert(out[1] == (fits ? 2 * (bits / 8) + (bits % 8 != 0) : before[1]));
  for (unsigned i = 0; i < 128; ++i) {
    if (fits && i + 2 < size) {
      assert(out[i + 2] == cell.get_data()[i]);
    } else {
      assert(out[i + 2] == before[i + 2]);
    }
  }
}
