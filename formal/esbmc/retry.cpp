/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cassert>

extern "C" int nondet_int();
extern "C" bool nondet_bool();

struct Result {
  bool handled;
  int code;
  explicit operator bool() const {
    return handled;
  }
  int operator*() const {
    assert(handled);
    return code;
  }
  Result operator()() const {
    return *this;
  }
};

// The two handlers supply an independent outcome for each layout.
static Result plain[3];
static int original[3];
static unsigned count;
static bool enabled[3];

static int try_action_send_msg(int cs, int ap, int cfg, int layout, bool* use_plain) {
  assert(cs == 1 && ap == 2 && cfg == 3);
  assert(layout >= 0 && layout < 3 && count == static_cast<unsigned>(layout));
  enabled[count++] = *use_plain;
  if (*use_plain) {
    const auto attempt = plain[layout];
#include <fallback.inc>
  }
  return original[layout];
}

static int run() {
  const int cs = 1, ap = 2, cfg = 3;
  int err_code = 34;
  do {
#include <retry.inc>
  } while (false);
  return err_code;
}

extern "C" void retry() {
  for (unsigned i = 0; i < 3; ++i) {
    plain[i] = {nondet_bool(), nondet_int()};
    original[i] = nondet_int();
  }
  const int result = run();
  const int first = plain[0].handled ? plain[0].code : original[0];
  const bool second_plain = plain[0].handled && plain[1].handled;
  const int second = second_plain ? plain[1].code : original[1];
  const int last = second_plain && plain[2].handled ? plain[2].code : original[2];
  assert(count == (first != -2 ? 1 : second != -2 ? 2 : 3));
  assert(enabled[0]);
  assert(count < 2 || enabled[1] == plain[0].handled);
  assert(count < 3 || enabled[2] == second_plain);
  assert(result == (first != -2 ? first : second != -2 ? second : last));
}
