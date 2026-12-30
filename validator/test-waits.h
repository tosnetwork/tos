/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <map>
#include <string>

#include "td/utils/Slice.h"
#include "td/utils/Status.h"

namespace tos {

// Test builds only. TOS_TEST_ISOLATION_WAITS shortens waits of the node, so that a rehearsal need not sit them out:
// `settle=60,before_end=60,hold=180,record=300`, in whole seconds. It names all four, and none can be made longer
// than usual. Without the variable every wait is as usual.

// The waits that `text` sets.
td::Result<std::map<std::string, double>> parse_test_waits(td::Slice text);
// For the start of the node: says once which waits are in force, or what is wrong with them.
td::Status check_test_waits();
// The wait as the test sets it, or else `usual`.
double test_wait(td::Slice name, double usual);

}  // namespace tos
