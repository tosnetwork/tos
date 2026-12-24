/*
    This file is part of TOS Blockchain.

    TOS Blockchain is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

// getValidatorNodeInfos: the node build records one node holds for the
// current and the next validator set, as that node read the sets last.
//
// The server asks the lite-server query path one question,
// liteServer.getNodeBuildRecords, and writes what the answer says. Nothing in
// the answer is proven: it is the answering node's own view at its own clock,
// and every record in it is what a validator reported about itself. The
// method takes no block and gives no verdict: it counts and lists, and it
// never states a share, a threshold or a readiness.
//
// This header holds the parts that work on an answer's bytes alone, so they
// can be tested without a server:
//
//   read_answer                  the answer as a reading, or why it is refused
//   render_validator_node_infos  the exact bytes of the result
//
// Refusals are block_production::Failure statuses, so both versioned methods
// answer their errors through one mapping.

#include <cstddef>
#include <functional>
#include <string>

#include "nodeinfo/build-record-lite.h"
#include "nodeinfo/build-record.h"
#include "td/utils/Slice.h"
#include "td/utils/Status.h"

#include "json-rpc-server-production.h"

namespace tos::validator_node_infos {

// Seats one set of the result may list: the protocol's ceiling on the size of
// a validator set, the same bound getBlockProduction applies. A node can hold
// a larger set, read from a state made for another build; it is refused as a
// resource error and never cut.
inline constexpr std::size_t kMaxMembers = block_production::kMaxMembers;
// The longest answer the query path may hand over. A longer one is refused
// before it is parsed.
inline constexpr std::size_t kMaxAnswerBytes = nodeinfo::kMaxReadingBytes;
// Absolute deadline of one call, separate from the server's per-query
// timeout, which may be disabled.
inline constexpr double kCallDeadlineSeconds = 20.0;
// Requests of this method in flight in the whole process, over every
// listener. There is no queue behind it: a request past the cap is refused.
inline constexpr unsigned kMaxRequestsInFlight = 16;
// Queries of this method one server has handed to the query path and not yet
// got back. A call that ends at its deadline leaves its query with the node;
// this bound holds whatever the calls do.
inline constexpr std::size_t kMaxQueriesOutstanding = 16;

// The bounds a server instance applies. Production servers use the defaults;
// only tests change them. The member limit and the answer's size bound are
// not here: they are part of what the method accepts.
struct Limits {
  std::size_t max_queries_outstanding = kMaxQueriesOutstanding;
  double call_deadline_seconds = kCallDeadlineSeconds;
  // A test seam, empty on a production server. When set, a request runs it
  // as the answer arrives, before it reads its deadline.
  std::function<void()> before_completion;
};

// The reading an answer of liteServer.getNodeBuildRecords carries.
// Errors: resource_limit (the answer is longer than any answer of the query);
// evidence_invalid (it is not one well-formed answer of that query, or it
// contradicts itself; see nodeinfo::parse_reading).
td::Result<nodeinfo::CacheReading> read_answer(td::Slice answer);

// The result, members in this fixed order and with no whitespace:
//   {"zero_state_file_hash":"<Base64>","backend_instance":"<64 lowercase hex>",
//    "now":N,"key_block_seqno":N|null,"cache_warm":B,"cache_warm_since":N|null,
//    "incomplete":B,"left_out":N,"unlisted":N,"current":SET|null,"next":SET|null}
//   SET = {"validators":[SEAT,...],"summary":
//     {"total":TALLY,"none":TALLY,"stale":TALLY,
//      "by_supported_version":[{"supported_version":N,"seats":N,"weight":"<decimal>"},...],
//      "by_build":[{"client":N,"commit":"<40 lowercase hex>"|null,"seats":N,"weight":"<decimal>"},...]}}
//   SEAT = {"validator_id":"<64 lowercase hex>","weight":"<decimal>","state":"fresh"|"stale"|"none",
//     "record":{"client":N,"commit":"<40 lowercase hex>"|null,"supported_version":N,
//               "issued_at":N,"received_at":N}|null}
//   TALLY = {"seats":N,"weight":"<decimal>"}
//
// Seats keep the order of their set. `record` is null exactly for a seat in
// state none. An all-zero commit is an unknown build and is written as null,
// in a seat and in `by_build` alike. A seat that is not fresh is counted
// under no version and no build. `current` is null exactly while the cache is
// cold; `next` is null while it is cold or the next set is not decided, and
// an empty decided set is written as a set with no validators. The two sets
// are summarized apart and nothing adds them. No share, threshold or verdict
// is written.
//
// Errors: resource_limit when a set lists more than kMaxMembers seats, or
// when a count or a weight sum of a summary does not fit its type; then no
// part of the result is given.
td::Result<std::string> render_validator_node_infos(const nodeinfo::CacheReading &reading);

}  // namespace tos::validator_node_infos
