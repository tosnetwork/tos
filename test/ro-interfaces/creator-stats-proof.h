/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// Test-side verification of the two lite-server answers a block-production reader is built
// from: the creator-statistics answer (a pair of Merkle proofs, not rows) and the
// configuration answer (whose proofs already expose the statistics header of the state).
//
// Everything here works from the serialized answer and the block id the caller fixed
// beforehand. Nothing reads the original state.
//
// Each acceptance rule can be switched off by name. That exists only so a test can show the
// rule is load-bearing: with the rule off, a named check must turn red.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "tos/tos-types.h"
#include "vm/cells.h"

namespace ro_verify {

struct Counters {
  td::uint32 last_updated{0};
  td::uint64 total{0};
  td::uint64 cnt2048{0};
  td::uint64 cnt65536{0};
  bool operator==(const Counters& other) const {
    return last_updated == other.last_updated && total == other.total && cnt2048 == other.cnt2048 &&
           cnt65536 == other.cnt65536;
  }
};

struct CreatorRow {
  Counters mc_blocks;
  Counters shard_blocks;
  bool operator==(const CreatorRow& other) const {
    return mc_blocks == other.mc_blocks && shard_blocks == other.shard_blocks;
  }
};

using KeyedRow = std::pair<td::Bits256, CreatorRow>;

// The fields of a liteServer.validatorStats answer, exactly as received.
struct StatsReply {
  td::int32 mode{0};
  tos::BlockIdExt id;
  td::int32 count{0};
  bool complete{false};
  std::string state_proof;
  std::string data_proof;
};

// The fields of a liteServer.configInfo answer, exactly as received.
struct ConfigReply {
  td::int32 mode{0};
  tos::BlockIdExt id;
  std::string state_proof;
  std::string config_proof;
};

// Error codes carried by the td::Status of every refusal, so a test can tell which rule fired.
enum ErrorCode : int {
  kBlockIdMismatch = 701,
  kModeMismatch = 702,
  kBadProof = 703,
  kPrunedPath = 704,
  kMetadataContradiction = 705,
  kStatsNotRecorded = 706,
  kStatsFormatUnsupported = 707,
  kMalformed = 708,
  kRowBudgetExceeded = 709,
  kPageBoundExceeded = 710,
};

enum class Rule : unsigned {
  // The answer's block id equals the fixed block in every field, file hash included.
  FullBlockId,
  // The answer echoes the mode that was sent.
  ReplyMode,
  // The first proof is a header of the fixed block.
  HeaderProof,
  // The second proof's root is the state that header commits to.
  DataRoot,
  // The replayed lookup includes the start key itself.
  AllowEqual,
  // The replayed lookup runs on a copy of the key, because the lookup overwrites its argument.
  KeyCopy,
  // The lookup result is branched on before any row is decoded.
  BranchFirst,
  // count and complete agree with what the replay found.
  Metadata,
  // A pruned cell on the walked path is an error, never "no such key".
  PrunedIsError,
  // A state whose statistics flag is clear is reported as such, not as an empty dictionary.
  StatsFlag,
  // The statistics constructor tag is checked before the dictionary is read.
  StatsTag,
  // A paged traversal ends on the answer's own complete field, not on a zero cursor.
  RealComplete,
  // A traversal never retains more rows than its budget; a page that would is refused whole.
  RowBudget,
  // A traversal never follows a server for more pages than its bound.
  PageBound,
};

class Rules {
 public:
  static Rules all() {
    return Rules{};
  }
  Rules without(Rule rule) const {
    Rules res = *this;
    res.off_ |= 1u << static_cast<unsigned>(rule);
    return res;
  }
  bool on(Rule rule) const {
    return (off_ & (1u << static_cast<unsigned>(rule))) == 0;
  }

 private:
  unsigned off_{0};
};

const char* rule_name(Rule rule);
bool parse_rule(td::Slice name, Rule& rule);
std::vector<Rule> all_rules();

enum class StatsEncoding { NotRecorded, Ordinary, Augmented };
const char* stats_encoding_name(StatsEncoding encoding);

// What the header of a masterchain state says about creator statistics. Read from the
// state root, its masterchain extension and the auxiliary cell of that extension only.
struct StateStatsHeader {
  td::uint32 gen_utime{0};
  td::uint32 seqno{0};
  unsigned flags{0};
  StatsEncoding encoding{StatsEncoding::NotRecorded};
  // Constructor tag as stored; zero when the flag is clear.
  unsigned tag{0};
  // Meaningful for Ordinary and Augmented only.
  bool dict_empty{true};
  td::Ref<vm::Cell> dict_root;
};

// Verifies the two proofs of a configuration answer against `block` and reads the statistics
// header. `block` is not compared with any answer id here; see check_config_reply_id.
td::Result<StateStatsHeader> read_stats_header_from_config_proof(const tos::BlockIdExt& block, td::Slice state_proof,
                                                                 td::Slice config_proof, Rules rules = Rules::all());

// Full comparison of the answer id with the fixed block, then the above.
td::Result<StateStatsHeader> read_stats_header_from_config_reply(const tos::BlockIdExt& block, const ConfigReply& reply,
                                                                 Rules rules = Rules::all());

struct ValidatorMember {
  td::Bits256 validator_id;
  td::uint64 weight{0};
};

// Members of ConfigParam 34 as proven by a configuration answer for `block`. The parameter
// is read by number; the "current set" selector, which prefers the temporary set, is not used.
td::Result<std::vector<ValidatorMember>> read_cp34_members(const tos::BlockIdExt& block, const ConfigReply& reply);

enum class Outcome { Hit, AbsentWithSuccessor, AbsentNoSuccessor };
const char* outcome_name(Outcome outcome);

struct PointLookup {
  Outcome outcome{Outcome::AbsentNoSuccessor};
  // The first key strictly greater than the requested one; set for AbsentWithSuccessor only.
  td::Bits256 successor;
  // Set for Hit only. A successor's values are never copied here.
  CreatorRow row;
};

// Classifies the answer to getValidatorStats(mode=3, limit=1, start_after=key) for `block`.
// Exactly three results are possible; everything else is an error.
td::Result<PointLookup> classify_point_lookup(const tos::BlockIdExt& block, const StatsReply& reply,
                                              const td::Bits256& key, Rules rules = Rules::all());

struct StatsPage {
  std::vector<KeyedRow> rows;
  bool complete{false};
};

// Verifies one page of a traversal. `sent_mode`, `limit` and `start_after` are the request.
td::Result<StatsPage> verify_stats_page(const tos::BlockIdExt& block, const StatsReply& reply, int sent_mode, int limit,
                                        const td::Bits256& start_after, Rules rules = Rules::all());

struct Traversal {
  std::vector<KeyedRow> rows;
  int pages{0};
  // The complete field of every answer, in order.
  std::vector<bool> complete_flags;
};

using StatsFetcher = std::function<td::Result<StatsReply>(int mode, int limit, const td::Bits256& start_after)>;

// A traversal keeps every row it reads, so its memory grows with the dictionary. A valid
// dictionary can be far larger than a diagnostic should hold; this many rows is roughly
// 25 MB of retained rows.
constexpr std::size_t kDefaultMaxTraversalRows = std::size_t{1} << 18;
// A dictionary of 256-bit keys cannot be walked in more pages than this by a correct
// server; the bound only stops a reader from following a server that never completes.
constexpr int kDefaultMaxTraversalPages = 1 << 22;

struct TraversalLimits {
  // Most rows a traversal may retain. A page that would go past it is refused before any of
  // its rows is kept, with kRowBudgetExceeded; the rows are never silently cut short.
  std::size_t max_rows{kDefaultMaxTraversalRows};
  // Most pages a traversal may request; one more is refused with kPageBoundExceeded.
  int max_pages{kDefaultMaxTraversalPages};
};

// Reads the whole dictionary page by page. The first request carries no start key and
// includes the smallest key; later requests continue strictly after the last key seen.
td::Result<Traversal> traverse_all(const tos::BlockIdExt& block, const StatsFetcher& fetch, int limit,
                                   Rules rules = Rules::all(), TraversalLimits limits = TraversalLimits{});

// Unsigned lexicographic order of two 256-bit keys: negative, zero or positive.
int compare_keys(const td::Bits256& a, const td::Bits256& b);

}  // namespace ro_verify
