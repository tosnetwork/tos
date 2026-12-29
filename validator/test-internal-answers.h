/*
    This file is part of TOS Blockchain Library.

    TOS Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TOS Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TOS Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include "adnl/adnl-node-id.hpp"
#include "adnl/adnl-query-answer.h"
#include "tos/tos-types.h"

// Compiled only with TOS_INTERNAL_ANSWER_FAULT_INJECTION, for a test: a member of the internal overlays
// that answers pings and takes part in the consensus, but gives one other member no data, or bad data.
namespace tos::validator::fullnode {

// Of use only if TOS_TEST_INTERNAL_ANSWERS names a file. The file is read again for each query, and
// nothing is changed while it does not exist. Its lines:
//
//   asker <identity, hexadecimal>    the only one whose queries are touched and written down
//   masterchain <fault>              what is done to its queries about blocks of the masterchain
//   shard <fault>                    the same for all other blocks
//   mark <word>                      written to the log once, when the lines above are in force
//
// The faults: `refused`, no answer at all, as when the limits leave no room even for a refusal;
// `missing`, the answer of a node that does not have it; `wrong`, the right answer with one wrong bit;
// `late`, the right answer after the asker has given up. Without a line the node answers as it does.
//
// Each query of the asker, except pings, has a number and becomes two lines in <file>.log: one when it
// comes, one when it has been answered, with what was really done to the answer. A mark says how many
// there were before it. So a line that is missing, or a query that is still open, can be seen. Every
// query of every member, pings too, makes the node look for a new mark.
//
// Returns false if the query is answered. Otherwise the node goes on with the promise, which may have
// been replaced.
bool touch_answer_for_test(adnl::AdnlNodeIdShort src, const td::BufferSlice &query,
                           td::Promise<adnl::AdnlQueryAnswer> &promise);

}  // namespace tos::validator::fullnode
