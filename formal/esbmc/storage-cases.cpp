/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include "storage.cpp"
static unsigned len, flags, next_kind, next_flag, calls;
static unsigned long long cap;
extern "C" unsigned nondet_uint() {
  constexpr unsigned lengths[][4] = {
      {0, 0, 0, 0}, {1023, 1023, 1023, 1023}, {1, 1023, 0, 7}, {1023, 0, 1, 7}, {9, 4, 2, 1}};
  unsigned i = calls++;
  if (i % 2 == 0)
    return lengths[len][i / 2];
  unsigned v = next_kind % 3;
  next_kind /= 3;
  return v;
}
extern "C" bool nondet_bool() {
  return (flags >> (next_flag++)) & 1;
}
extern "C" unsigned long long nondet_ull() {
  return cap;
}
int main() {
  unsigned cases = 0;
  for (len = 0; len < 5; ++len)
    for (unsigned kinds = 0; kinds < 81; ++kinds)
      for (flags = 0; flags < 16; ++flags)
        for (auto limit : {0ULL, 1ULL, 2ULL, 3ULL, ~0ULL}) {
          cap = limit;
          calls = next_flag = 0;
          next_kind = kinds;
          storage();
          assert(calls == 8);
          ++cases;
        }
  assert(cases == 32400);
}
