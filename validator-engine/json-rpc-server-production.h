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

// getBlockProduction: the block-creation counters of the validators listed in
// ConfigParam 34 of one masterchain block's post-state.
//
// The server reads nothing from a state directly. It fixes a block, asks the
// lite-server query path for the configuration answer and for one statistics
// answer per member, and accepts each answer only after verifying its two
// proofs against the fixed block. This header holds the parts that work on an
// answer's bytes alone, so they can be tested without a server:
//
//   read_config_answer       time, statistics header and ConfigParam 34 members
//   classify_point_lookup    one member's row, or the proof that it has none
//   render_block_production  the exact bytes of the result
//   ResultCache              finished results, bounded by count and by bytes

#include <atomic>
#include <cstddef>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

#include "crypto/pq/pq-launch-limits.h"
#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "td/utils/int_types.h"
#include "tos/tos-types.h"

#include "json-rpc-contract.h"

namespace tos::block_production {

// The contract version a cached result was produced under: the version of the
// versioned method set, which getVersion reports as `rpc_api` on a server
// that offers all of the set.
inline constexpr int kContractVersion = json_rpc::kRpcApiVersion;

// ─── Bounds ─────────────────────────────────────────────────────────────
// Every value below except the member bound is provisional. The byte caps
// were sized from offline verification of synthetic states far larger than a
// set the protocol admits (a configuration answer of about 1.5 MB at 1,000
// post-quantum members; a statistics data proof under 2 kB in a dictionary of
// a million rows) and are to be settled by measuring the serving side.

// Members of ConfigParam 34 one answer may list. A larger set is refused as a
// resource error; the list is never cut. It is the protocol's launch ceiling
// on the size of a validator set, so it covers every set this build admits for
// its validator and observer groups, and it moves with the protocol. A state
// can be read whose set is larger -- one made for another build, or an old
// one -- and it is refused here although the node can load it. The bound is
// not read from the chain's validator-count parameter.
inline constexpr std::size_t kMaxMembers = tos::pq::launch_limits::max_total_validators;
// Statistics lookups one computation keeps in flight.
inline constexpr std::size_t kMaxLookupsInFlight = 16;
// Queries of this method -- the one that fixes a block, the configuration
// query and the statistics lookups together -- that one server has handed to
// the query path and not yet got back. A computation that ends early leaves
// its queries with the node, so the windows of successive computations add up;
// this bound is what holds whatever the computations do. It leaves room for
// every computation's full window (kMaxComputations * kMaxLookupsInFlight)
// and for sixteen requests fixing their block at the same moment.
inline constexpr std::size_t kMaxQueriesOutstanding = 80;
// Per-proof caps: a block header proof, the configuration proof (the members'
// descriptors dominate it), and the statistics data proof (one dictionary
// path).
inline constexpr std::size_t kMaxHeaderProofBytes = 4u << 10;
inline constexpr std::size_t kMaxConfigProofBytes = 3u << 20;
inline constexpr std::size_t kMaxStatsDataProofBytes = 4u << 10;
// Room for the fields of an answer other than its proofs.
inline constexpr std::size_t kAnswerEnvelopeBytes = 256;
// The answer that fixes the block carries a block id and, for a lookup by
// height, a header proof.
inline constexpr std::size_t kMaxResolveAnswerBytes = 64u << 10;
// Answer bytes one computation may receive in total. The answers for one block
// are the same on every attempt, so a block that needs more is refused as a
// resource error and not as something a retry could change.
inline constexpr std::size_t kRequestByteBudget = 8u << 20;
// Absolute deadline of one call, from its arrival to its answer. It is
// separate from the server's per-query timeout, which guards a single query
// and may be disabled.
inline constexpr double kCallDeadlineSeconds = 20.0;
// getBlockProduction requests in flight in the whole process, over every
// listener. There is no queue behind it: a request past the cap is refused.
inline constexpr unsigned kMaxRequestsInFlight = 64;
// Distinct blocks one server computes at a time.
inline constexpr std::size_t kMaxComputations = 4;
// Requests that may wait on one block's computation, the first included.
inline constexpr std::size_t kMaxWaitersPerBlock = 32;
// Finished results kept, by count and by total bytes.
inline constexpr std::size_t kCacheMaxEntries = 64;
inline constexpr std::size_t kCacheMaxBytes = 16u << 20;

// The bounds a server instance applies. Production servers use the defaults;
// only tests change them, to reach a bound without a thousand-member state or
// a twenty-second wait. The per-proof caps and the member limit are not here:
// they are part of what the method accepts.
struct Limits {
  std::size_t max_lookups_in_flight = kMaxLookupsInFlight;
  std::size_t max_queries_outstanding = kMaxQueriesOutstanding;
  std::size_t request_byte_budget = kRequestByteBudget;
  double call_deadline_seconds = kCallDeadlineSeconds;
  std::size_t max_computations = kMaxComputations;
  std::size_t max_waiters_per_block = kMaxWaitersPerBlock;
  std::size_t cache_max_entries = kCacheMaxEntries;
  std::size_t cache_max_bytes = kCacheMaxBytes;
  // A test seam, empty on a production server. When set, a request runs it as
  // the result for its block arrives, before it reads its deadline, so a test
  // can let the deadline pass at exactly that point, while the request's alarm
  // is still undelivered.
  std::function<void()> before_completion;
};

// ─── Failures ───────────────────────────────────────────────────────────
// Every refusal below is a td::Status whose code is one of these, so a caller
// answers with the right error kind without reading any message.
enum class Failure : int {
  // An answer names a block other than the fixed one, in any field.
  block_id_mismatch = 1,
  // An answer is not the kind asked for, or its proofs do not verify against
  // the fixed block, or a cell the reader needs is pruned from them.
  evidence_invalid,
  // The proofs verify but what they prove cannot be decoded.
  state_invalid,
  // A bound of this method is exceeded.
  resource_limit,
  // The state has no ConfigParam 34.
  config_param_absent,
  // The state records no creator statistics.
  stats_not_recorded,
  // The statistics use the augmented encoding, which is not read.
  stats_format_unsupported,
  // The block or its state is outside what the node serves.
  block_unavailable,
  // The node could not answer in time; the same request can succeed later.
  upstream_unavailable,
  // The server is at one of its concurrency bounds.
  rate_limited,
  // A failure with no more specific kind.
  internal,
};
td::Status refusal(Failure kind, td::Slice message);
// The error kind a failure is answered with. A status that carries no failure
// code is an internal error.
const json_rpc::ErrorKind &error_kind(const td::Status &status);
// The error a lite-server query ends with when its own time limit passes. It
// reaches this method as the code and message of a serialized error answer.
inline constexpr int kLiteQueryTimeoutCode = -503;
inline constexpr const char *kLiteQueryTimeoutMessage = "timeout";
// The failure for an error reported by the query path, classified the way the
// contract classifies it: garbage-collected data is unavailable for good,
// a timeout, a cancellation or a not-ready answer can succeed later, anything
// else is internal. One more error can succeed later: the lite-server query's
// own timeout, recognised by exactly the code and the whole message above.
// Neither that code with another message nor that message under another code
// is a timeout. No other message text is interpreted, apart from the two
// garbage-collection markers the node itself defines, which decide first.
td::Status upstream_failure(const td::Status &cause, td::Slice what);

// ─── Outstanding queries ────────────────────────────────────────────────

// Counts the queries of this method that the query path holds, against a
// fixed bound. A slot is taken before a query is posted and travels with it
// inside the completion callback handed to the query path, so it is returned
// when that callback is invoked or destroyed -- when the query has completed
// or can no longer complete -- and at no other time. In particular the end of
// the request or computation that sent the query returns nothing.
//
// The count is atomic: slots are taken on the sending actors and returned on
// whichever thread completes the query. A slot keeps the budget alive.
class QueryBudget : public std::enable_shared_from_this<QueryBudget> {
 public:
  using Slot = std::shared_ptr<void>;
  static std::shared_ptr<QueryBudget> create(std::size_t limit);
  QueryBudget(const QueryBudget &) = delete;
  QueryBudget &operator=(const QueryBudget &) = delete;
  // One slot, or null when `limit` slots are out. Destroying the last copy of
  // a slot returns it.
  Slot acquire();
  std::size_t outstanding() const {
    return outstanding_.load(std::memory_order_relaxed);
  }

 private:
  explicit QueryBudget(std::size_t limit) : limit_(limit) {
  }
  const std::size_t limit_;
  std::atomic<std::size_t> outstanding_{0};
};

// ─── The configuration answer ───────────────────────────────────────────

// The fields of a liteServer.configInfo answer, as received.
struct ConfigAnswer {
  td::int32 mode{0};
  BlockIdExt id;
  td::Slice state_proof;
  td::Slice config_proof;
};

struct Member {
  td::Bits256 validator_id;
  td::uint64 weight{0};
};

enum class StatsEncoding { not_recorded, ordinary, augmented };

struct ConfigView {
  // gen_utime of the state the fixed block commits to.
  td::uint32 block_utime{0};
  StatsEncoding encoding{StatsEncoding::not_recorded};
  // The members of ConfigParam 34 in descriptor order, with their raw
  // weights. Filled only when `encoding` is ordinary: nothing else is going to
  // be looked up.
  std::vector<Member> members;
};

// Verifies the answer against `block` and reads the view above from the state
// it proves. The state and its masterchain extension are unpacked with the
// node's own schema unpackers -- the same calls the answering side made while
// it built the proof -- so every cell a legal layout needs is present.
// ConfigParam 34 is read by number; the "current validator set" selector,
// which prefers the temporary set, is not used.
//
// Errors: block_id_mismatch; evidence_invalid (wrong mode, bad proof, pruned
// cell); state_invalid (not a masterchain state of that height, unknown
// statistics constructor, undecodable set, zero or duplicate member id);
// config_param_absent; resource_limit (a proof over its size bound, or more
// than kMaxMembers). The member bound is applied to the total the set
// declares before the set is decoded, and to the decoded list again.
td::Result<ConfigView> read_config_answer(const BlockIdExt &block, const ConfigAnswer &answer);

// ─── One statistics answer ──────────────────────────────────────────────

// The mode of a point lookup: bit 0 sends the start key, bit 1 includes the
// start key itself in the walk.
inline constexpr td::int32 kPointLookupMode = 3;

// The fields of a liteServer.validatorStats answer, as received.
struct StatsAnswer {
  td::int32 mode{0};
  BlockIdExt id;
  td::int32 count{0};
  bool complete{false};
  td::Slice state_proof;
  td::Slice data_proof;
};

struct Counter {
  td::uint64 total{0};
  td::uint32 last_updated{0};
  bool operator==(const Counter &other) const {
    return total == other.total && last_updated == other.last_updated;
  }
};

struct MemberStats {
  Counter mc_blocks;
  Counter shard_blocks;
  bool operator==(const MemberStats &other) const {
    return mc_blocks == other.mc_blocks && shard_blocks == other.shard_blocks;
  }
};

enum class LookupOutcome {
  // The key has a row.
  row,
  // The key has no row; the proof shows the first key above it.
  absent_with_successor,
  // The key has no row and no key follows it; this includes an empty
  // dictionary.
  absent_at_end,
};

struct PointLookup {
  LookupOutcome outcome{LookupOutcome::absent_at_end};
  // The row's values, for `row` only. A successor's values are never copied.
  MemberStats stats;
};

// Classifies the answer to getValidatorStats(mode=3, limit=1, start_after=key)
// for `block`. Exactly the three outcomes above are results; a pruned path, a
// different mode, or a count/complete pair that contradicts what the proof
// shows is an error and never "no row".
td::Result<PointLookup> classify_point_lookup(const BlockIdExt &block, const StatsAnswer &answer,
                                              const td::Bits256 &key);

// ─── The result ─────────────────────────────────────────────────────────

struct Row {
  td::Bits256 validator_id;
  td::uint64 weight{0};
  // Empty: the member has no row, written as null.
  std::optional<MemberStats> stats;
};

// The result, members in this fixed order and with no whitespace:
//   {"block":{...},"block_utime":N,"validators":[
//     {"validator_id":"<64 lowercase hex>","weight":"<decimal>","stats":
//       {"mc_blocks":{"total":"<decimal>","last_updated":N},
//        "shard_blocks":{"total":"<decimal>","last_updated":N}}},
//     {"validator_id":"...","weight":"...","stats":null}]}
// `block` is written by the block-object writer every other method uses.
// Validators are ordered by validator_id as 32 unsigned bytes ascending,
// whatever order `rows` is in.
std::string render_block_production(const BlockIdExt &block, td::uint32 block_utime, std::vector<Row> rows);

// ─── Finished results ───────────────────────────────────────────────────

// Successful results by block, least recently used first out. An entry is the
// result alone, never a request id. Not synchronized: its owner is the server
// actor.
//
// The byte bound is a bound on memory, so an entry is charged the capacity of
// the string it keeps and not the length of its text. The string kept is a
// compact copy, built from the text alone: a rendered result arrives in a
// buffer that grew as it was written and can be far larger than what it holds.
class ResultCache {
 public:
  ResultCache(std::size_t max_entries, std::size_t max_bytes);
  // The result for `block`, marking it most recently used; null when absent.
  std::shared_ptr<const std::string> find(const BlockIdExt &block);
  // Copies `result` into a compact shared string and returns it; never
  // null. The copy is kept for `block`, and entries are evicted until both
  // bounds hold, unless its capacity alone is over the byte bound: then it is
  // returned without being kept and nothing is evicted.
  std::shared_ptr<const std::string> store(const BlockIdExt &block, std::string result);
  std::size_t entries() const {
    return index_.size();
  }
  // The sum of the capacities of the kept strings; at most the byte bound.
  std::size_t bytes() const {
    return bytes_;
  }

 private:
  // The whole block id -- height and both hashes -- and the contract version.
  using Key = std::tuple<BlockIdExt, int>;
  struct Entry {
    Key key;
    std::shared_ptr<const std::string> result;
  };
  static Key key_of(const BlockIdExt &block);
  // What an entry is charged, on the way in and on the way out alike.
  static std::size_t charge_of(const std::string &kept);
  void erase(std::list<Entry>::iterator it);

  std::size_t max_entries_;
  std::size_t max_bytes_;
  std::size_t bytes_{0};
  // Most recently used first.
  std::list<Entry> lru_;
  std::map<Key, std::list<Entry>::iterator> index_;
};

}  // namespace tos::block_production
