/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

// A reading of the node build record cache as the lite-server query
// `liteServer.getNodeBuildRecords` carries it, in both directions: the node
// writes it and a read interface, possibly in another process, reads it.
//
// The answer is unproven. It is the answering node's view at its own clock,
// it names no block and carries no proof, and the records in it are what
// validators said about themselves. The reader below checks that an answer is
// well formed and consistent with itself; it cannot check that it is true.
//
// The answer carries no state of a seat. A reader computes it from the
// answer's own clock value and the record's `issued_at` with `record_state`,
// so one rule and one instant decide every seat of both sets.

#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "td/utils/buffer.h"

#include "build-record.h"

namespace tos::nodeinfo {

// The fixed fields of an answer, and one seat with a record, in bytes.
inline constexpr std::size_t kReadingHeaderBytes = 72;
inline constexpr std::size_t kReadingSeatBytes = 96;
// The longest answer a node can give: every seat of the cache listed in both
// sets, each with a record. A longer one is not an answer of this query.
inline constexpr std::size_t kMaxReadingBytes = kReadingHeaderBytes + 2 * kCacheCapacity * kReadingSeatBytes;

// The boxed `liteServer.nodeBuildRecords` for a reading. A seat's state is
// not written; a seat is written with a record exactly when it holds one.
td::BufferSlice serialize_reading(const CacheReading &reading);

// Reads an answer back. Each seat's state is computed at the answer's `now`.
// An error for anything a node of this protocol does not send: bytes that are
// not exactly one such object, an unknown mode bit, a negative count, an
// answer without loaded sets that lists a seat, states a count or claims to
// be warm, more seats in a set than the cache has, or a record whose fields
// are outside the ranges a record is accepted with, its receive time
// included. An answer with loaded sets that is not yet warm is a good one.
td::Result<CacheReading> parse_reading(td::Slice answer);

}  // namespace tos::nodeinfo
