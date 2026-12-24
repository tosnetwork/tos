/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "td/utils/as.h"

extern "C" unsigned nondet_uint();
extern "C" unsigned long long nondet_ulonglong();

namespace td {
#include <swap.inc>
namespace bitstring {
#define CHECK(x) assert(x)
#include <word.inc>
#undef CHECK
}  // namespace bitstring
}  // namespace td

extern "C" void store_bits() {
  static_assert(sizeof(unsigned long long) == 8);
  unsigned char output[128];
  for (unsigned i = 0; i < 128; ++i) {
    output[i] = static_cast<unsigned char>(nondet_uint());
  }
  const unsigned offset = nondet_uint() % 1024;
  const unsigned width = nondet_uint() % 65;
  if (offset + width > 1023) {
    return;
  }
  const auto word = nondet_ulonglong();
  // Quantify over every output bit, including unused padding and the old prefix.
  const unsigned bit = nondet_uint() % 1024;
  const unsigned mask = 128u >> (bit % 8);
  const bool before = output[bit / 8] & mask;
  td::bitstring::bits_store_long_top(output, offset, word, width);
  const bool inside = bit >= offset && bit < offset + width;
  const bool expected = inside ? ((word >> (63 - (bit - offset))) & 1u) : before;
  assert(bool(output[bit / 8] & mask) == expected);
}
