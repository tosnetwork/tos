/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// What tos/quorum.h takes from the real header, for the model checker only.
// test-signing-ledger.cpp asserts that the real type is the same one.
#pragma once
#include <cstdint>
namespace tos {
using ValidatorWeight = std::uint64_t;
}
