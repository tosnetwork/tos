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

namespace td {
#include <swap.inc>
namespace bitstring {
#include <copy.inc>
}  // namespace bitstring
}  // namespace td

extern "C" void copy_bits() {
  static_assert(sizeof(unsigned) == 4 && sizeof(unsigned long long) == 8);
  unsigned char src[128], dst[128];
  for (unsigned i = 0; i < 128; ++i) {
    src[i] = static_cast<unsigned char>(nondet_uint());
    dst[i] = static_cast<unsigned char>(nondet_uint());
  }
  const unsigned from = nondet_uint() % 1024;
  const unsigned to = nondet_uint() % 1024;
#if !defined(COPY_GROUP) || COPY_GROUP < -2 || COPY_GROUP > 31
#error Invalid copy group
#elif COPY_GROUP == -2
  const unsigned len = nondet_uint() % 1024;
  if (from % 8 != to % 8) {
    return;
  }
#elif COPY_GROUP == -1
  const unsigned len = nondet_uint() % 8;
  if (from % 8 == to % 8 || from % 8 + len >= 8) {
    return;
  }
#else
  // The first source byte is followed by exactly COPY_GROUP words and a symbolic tail.
  const unsigned len = 8 - from % 8 + 32 * COPY_GROUP + nondet_uint() % 32;
  if (from % 8 == to % 8) {
    return;
  }
#endif
  if (from + len > 1023 || to + len > 1023) {
    return;
  }

#ifdef CHECK_SOURCE_END
  // End the available source immediately after the last byte of the slice.
  // This includes the one-past pointer for a zero-length slice at offset zero.
  const unsigned bytes = (from + len + 7) / 8;
  assert(bytes <= 128);
  td::bitstring::bits_memcpy(dst, to, src + (128 - bytes), from, len);
#else
  // Select any physical bit, including padding. Read both expectations before the call.
  const unsigned bit = nondet_uint() % 1024;
  const bool inside = bit >= to && bit < to + len;
  const unsigned at = inside ? from + (bit - to) : 0;
  const unsigned mask = 128u >> (bit % 8);
  const bool before = dst[bit / 8] & mask;
  const bool input = src[at / 8] & (128u >> (at % 8));
  td::bitstring::bits_memcpy(dst, to, src, from, len);
  const bool result = dst[bit / 8] & mask;
  assert(result == (inside ? input : before));
#endif
}
