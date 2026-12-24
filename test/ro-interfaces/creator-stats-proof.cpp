/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <cstring>

#include "block/check-proof.h"
#include "block/mc-config.h"
#include "td/utils/format.h"
#include "vm/boc.h"
#include "vm/cells/CellSlice.h"
#include "vm/cells/MerkleProof.h"
#include "vm/dict.h"
#include "vm/excno.hpp"

#include "creator-stats-proof.h"

namespace ro_verify {

namespace {

struct RuleName {
  Rule rule;
  const char* name;
};

const RuleName kRuleNames[] = {
    {Rule::FullBlockId, "full-block-id"}, {Rule::ReplyMode, "reply-mode"},   {Rule::HeaderProof, "header-proof"},
    {Rule::DataRoot, "data-root"},        {Rule::AllowEqual, "allow-equal"}, {Rule::KeyCopy, "key-copy"},
    {Rule::BranchFirst, "branch-first"},  {Rule::Metadata, "metadata"},      {Rule::PrunedIsError, "pruned-is-error"},
    {Rule::StatsFlag, "stats-flag"},      {Rule::StatsTag, "stats-tag"},     {Rule::RealComplete, "real-complete"},
    {Rule::RowBudget, "row-budget"},      {Rule::PageBound, "page-bound"},
};

td::Status refuse(ErrorCode code, td::Slice message) {
  return td::Status::Error(code, message);
}

constexpr unsigned kShardStateTag = 0x9023afe2u;
constexpr unsigned kMcStateExtraTag = 0xcc26;
constexpr unsigned kOrdinaryStatsTag = 0x17;
constexpr unsigned kAugmentedStatsTag = 0x34;
constexpr unsigned kCreatorInfoTag = 4;

bool fetch_u32(vm::CellSlice& cs, td::uint32& value) {
  unsigned long long raw = 0;
  if (!cs.fetch_ulong_bool(32, raw)) {
    return false;
  }
  value = static_cast<td::uint32>(raw);
  return true;
}

bool fetch_u64(vm::CellSlice& cs, td::uint64& value) {
  unsigned long long raw = 0;
  if (!cs.fetch_ulong_bool(64, raw)) {
    return false;
  }
  value = raw;
  return true;
}

bool fetch_counters(vm::CellSlice& cs, Counters& counters) {
  return fetch_u32(cs, counters.last_updated) && fetch_u64(cs, counters.total) && fetch_u64(cs, counters.cnt2048) &&
         fetch_u64(cs, counters.cnt65536);
}

// Decodes one row and requires that nothing follows it. A null value is not a row.
bool decode_row(const td::Ref<vm::CellSlice>& value, CreatorRow& row) {
  if (value.is_null()) {
    return false;
  }
  vm::CellSlice cs = *value;
  unsigned long long tag = 0;
  return cs.fetch_ulong_bool(4, tag) && tag == kCreatorInfoTag && fetch_counters(cs, row.mc_blocks) &&
         fetch_counters(cs, row.shard_blocks) && cs.empty_ext();
}

// The decoding a careless reader would do: an absent value "decodes" to two zero counters.
bool decode_row_lenient(const td::Ref<vm::CellSlice>& value, CreatorRow& row) {
  if (value.is_null()) {
    row = CreatorRow{};
    return true;
  }
  return decode_row(value, row);
}

// Parses the statistics header by hand from the three cells that hold it. The schema fields
// before the statistics are skipped by their fixed widths, so a change of layout shows up as
// a refusal here instead of being absorbed by a shared decoder.
td::Result<StateStatsHeader> parse_state_header(const td::Ref<vm::Cell>& state_root, Rules rules) {
  StateStatsHeader header;
  vm::CellSlice state = vm::load_cell_slice(state_root);
  unsigned long long tag = 0;
  if (!(state.fetch_ulong_bool(32, tag) && tag == kShardStateTag)) {
    return refuse(kMalformed, "state root is not an unsplit shard state");
  }
  // global_id:int32, shard_id (2 + 6 + 32 + 64 bits)
  unsigned long long shard_head = 0;
  long long workchain = 0;
  if (!(state.advance(32) && state.fetch_ulong_bool(8, shard_head) && state.fetch_long_bool(32, workchain) &&
        state.advance(64))) {
    return refuse(kMalformed, "state header is too short");
  }
  if (shard_head != 0 || workchain != tos::masterchainId) {
    return refuse(kMalformed, "state does not belong to the masterchain");
  }
  // seq_no, vert_seq_no, gen_utime, then gen_lt:uint64, min_ref_mc_seqno:uint32, before_split
  if (!(fetch_u32(state, header.seqno) && state.advance(32) && fetch_u32(state, header.gen_utime) &&
        state.advance(64 + 32 + 1))) {
    return refuse(kMalformed, "state header is too short");
  }
  unsigned long long has_custom = 0;
  if (!(state.fetch_ulong_bool(1, has_custom) && state.empty() && state.size_refs() == 3 + has_custom)) {
    return refuse(kMalformed, "state header has an unexpected shape");
  }
  if (!has_custom) {
    return refuse(kMalformed, "state carries no masterchain extension");
  }

  vm::CellSlice extra = vm::load_cell_slice(state.prefetch_ref(3));
  unsigned long long shard_hashes_present = 0;
  if (!(extra.fetch_ulong_bool(16, tag) && tag == kMcStateExtraTag && extra.fetch_ulong_bool(1, shard_hashes_present) &&
        extra.advance(256))) {
    return refuse(kMalformed, "masterchain extension has an unexpected shape");
  }
  // References: [shard hashes root], configuration dictionary, auxiliary cell, and then
  // whatever the global balance needs.
  const unsigned aux_index = static_cast<unsigned>(shard_hashes_present) + 1;
  if (extra.size_refs() < aux_index + 1) {
    return refuse(kMalformed, "masterchain extension has no auxiliary cell");
  }
  // global_balance:CurrencyCollection closes the cell: an amount of up to 15 bytes, then an
  // optional dictionary of other currencies, which costs one more reference when present.
  // The dictionary is only skipped, never opened; a proof may prune it.
  {
    vm::CellSlice balance = extra;
    unsigned long long amount_bytes = 0;
    unsigned long long other_currencies_present = 0;
    if (!(balance.advance_refs(aux_index + 1) && balance.fetch_ulong_bool(4, amount_bytes) &&
          balance.advance(static_cast<unsigned>(amount_bytes) * 8) &&
          balance.fetch_ulong_bool(1, other_currencies_present) &&
          (!other_currencies_present || balance.advance_refs(1)))) {
      return refuse(kMalformed, "global balance of the masterchain extension is truncated");
    }
    if (!balance.empty_ext()) {
      return refuse(kMalformed, "masterchain extension carries data after its global balance");
    }
  }

  vm::CellSlice aux = vm::load_cell_slice(extra.prefetch_ref(aux_index));
  unsigned long long flags = 0;
  unsigned long long prev_blocks_present = 0;
  unsigned long long last_key_block_present = 0;
  // flags:(## 16), validator_info (32 + 32 + 1), prev_blocks (1 [+ ref] + extra 1 + 64),
  // after_key_block, last_key_block (1 [+ 64 + 32 + 256 + 256])
  if (!(aux.fetch_ulong_bool(16, flags) && aux.advance(65) && aux.fetch_ulong_bool(1, prev_blocks_present) &&
        (!prev_blocks_present || aux.advance_refs(1)) && aux.advance(65 + 1) &&
        aux.fetch_ulong_bool(1, last_key_block_present) && (!last_key_block_present || aux.advance(608)))) {
    return refuse(kMalformed, "auxiliary cell of the masterchain extension is too short");
  }
  if (flags > 1) {
    return refuse(kMalformed, "masterchain extension has unknown flags");
  }
  header.flags = static_cast<unsigned>(flags);
  if (!(flags & 1)) {
    if (!aux.empty_ext()) {
      return refuse(kMalformed, "statistics flag is clear but data follows");
    }
    if (rules.on(Rule::StatsFlag)) {
      header.encoding = StatsEncoding::NotRecorded;
      return header;
    }
    // Rule off: a clear flag is read as an empty ordinary dictionary.
    header.encoding = StatsEncoding::Ordinary;
    header.tag = kOrdinaryStatsTag;
    return header;
  }
  unsigned long long stats_tag = 0;
  if (!aux.fetch_ulong_bool(8, stats_tag)) {
    return refuse(kMalformed, "statistics flag is set but the statistics are missing");
  }
  header.tag = static_cast<unsigned>(stats_tag);
  if (rules.on(Rule::StatsTag) && stats_tag != kOrdinaryStatsTag && stats_tag != kAugmentedStatsTag) {
    return refuse(kMalformed, PSLICE() << "unknown statistics constructor tag " << stats_tag);
  }
  if (!aux.fetch_maybe_ref(header.dict_root)) {
    return refuse(kMalformed, "statistics dictionary header is truncated");
  }
  header.dict_empty = header.dict_root.is_null();
  if (rules.on(Rule::StatsTag) && stats_tag == kAugmentedStatsTag) {
    // The augmented form carries a 32-bit value next to the root.
    if (!(aux.advance(32) && aux.empty_ext())) {
      return refuse(kMalformed, "augmented statistics header has an unexpected length");
    }
    header.encoding = StatsEncoding::Augmented;
    return header;
  }
  if (rules.on(Rule::StatsTag) && !aux.empty_ext()) {
    return refuse(kMalformed, "ordinary statistics header has an unexpected length");
  }
  header.encoding = StatsEncoding::Ordinary;
  return header;
}

// Deserializes and verifies the two proofs of an answer, returning the virtualized state root.
td::Result<td::Ref<vm::Cell>> verified_state_root(const tos::BlockIdExt& block, td::Slice state_proof,
                                                  td::Slice data_proof, Rules rules) {
  auto r_data = vm::std_boc_deserialize(data_proof);
  if (r_data.is_error()) {
    return refuse(kMalformed, PSLICE() << "cannot deserialize the state data proof: " << r_data.error().message());
  }
  auto r_virt = vm::MerkleProof::virtualize(r_data.move_as_ok());
  if (r_virt.is_error()) {
    return refuse(kBadProof, PSLICE() << "state data is not a Merkle proof: " << r_virt.error().message());
  }
  auto virt_root = r_virt.move_as_ok();
  if (!rules.on(Rule::HeaderProof)) {
    return virt_root;
  }
  auto r_hash = block::check_state_proof(block, state_proof);
  if (r_hash.is_error()) {
    return refuse(kBadProof,
                  PSLICE() << "state proof does not verify against the fixed block: " << r_hash.error().message());
  }
  if (rules.on(Rule::DataRoot) && r_hash.ok() != virt_root->get_hash().bits()) {
    return refuse(kBadProof, "state data root is not the state the block header commits to");
  }
  return virt_root;
}

template <class T, class F>
td::Result<T> guarded(F&& body) {
  try {
    return body();
  } catch (vm::VmVirtError& err) {
    return refuse(kPrunedPath, PSLICE() << "a cell needed by the reader is pruned from the proof: " << err.get_msg());
  } catch (vm::VmError& err) {
    return refuse(kMalformed, PSLICE() << "cell error while reading the proof: " << err.get_msg());
  }
}

td::Status check_reply_id(const tos::BlockIdExt& block, const tos::BlockIdExt& reply_id) {
  if (reply_id != block) {
    return refuse(kBlockIdMismatch,
                  PSLICE() << "answer refers to block " << reply_id.to_str() << " instead of " << block.to_str());
  }
  return td::Status::OK();
}

}  // namespace

const char* rule_name(Rule rule) {
  for (const auto& entry : kRuleNames) {
    if (entry.rule == rule) {
      return entry.name;
    }
  }
  return "unknown";
}

bool parse_rule(td::Slice name, Rule& rule) {
  for (const auto& entry : kRuleNames) {
    if (name == td::Slice(entry.name)) {
      rule = entry.rule;
      return true;
    }
  }
  return false;
}

std::vector<Rule> all_rules() {
  std::vector<Rule> res;
  for (const auto& entry : kRuleNames) {
    res.push_back(entry.rule);
  }
  return res;
}

const char* stats_encoding_name(StatsEncoding encoding) {
  switch (encoding) {
    case StatsEncoding::NotRecorded:
      return "not-recorded";
    case StatsEncoding::Ordinary:
      return "ordinary";
    case StatsEncoding::Augmented:
      return "augmented";
  }
  return "unknown";
}

const char* outcome_name(Outcome outcome) {
  switch (outcome) {
    case Outcome::Hit:
      return "hit";
    case Outcome::AbsentWithSuccessor:
      return "absent-with-successor";
    case Outcome::AbsentNoSuccessor:
      return "absent-no-successor";
  }
  return "unknown";
}

int compare_keys(const td::Bits256& a, const td::Bits256& b) {
  return std::memcmp(a.data(), b.data(), 32);
}

td::Result<StateStatsHeader> read_stats_header_from_config_proof(const tos::BlockIdExt& block, td::Slice state_proof,
                                                                 td::Slice config_proof, Rules rules) {
  auto res = guarded<StateStatsHeader>([&]() -> td::Result<StateStatsHeader> {
    TRY_RESULT(root, verified_state_root(block, state_proof, config_proof, rules));
    return parse_state_header(root, rules);
  });
  if (res.is_error() && res.error().code() == kPrunedPath && !rules.on(Rule::PrunedIsError)) {
    // Rule off: a header that cannot be read is taken to mean "nothing recorded".
    return StateStatsHeader{};
  }
  return res;
}

td::Result<StateStatsHeader> read_stats_header_from_config_reply(const tos::BlockIdExt& block, const ConfigReply& reply,
                                                                 Rules rules) {
  if (rules.on(Rule::FullBlockId)) {
    TRY_STATUS(check_reply_id(block, reply.id));
  }
  return read_stats_header_from_config_proof(block, reply.state_proof, reply.config_proof, rules);
}

td::Result<std::vector<ValidatorMember>> read_cp34_members(const tos::BlockIdExt& block, const ConfigReply& reply) {
  TRY_STATUS(check_reply_id(block, reply.id));
  return guarded<std::vector<ValidatorMember>>([&]() -> td::Result<std::vector<ValidatorMember>> {
    TRY_RESULT(root, verified_state_root(block, reply.state_proof, reply.config_proof, Rules::all()));
    auto r_config = block::Config::extract_from_state(root, 0);
    if (r_config.is_error()) {
      return refuse(kMalformed, PSLICE() << "cannot read the configuration: " << r_config.error().message());
    }
    auto param = r_config.ok()->get_config_param(34);
    if (param.is_null()) {
      return refuse(kMalformed, "configuration parameter 34 is absent from the proof");
    }
    auto r_set = block::Config::unpack_validator_set(std::move(param));
    if (r_set.is_error()) {
      return refuse(kMalformed, PSLICE() << "cannot decode configuration parameter 34: " << r_set.error().message());
    }
    std::vector<ValidatorMember> members;
    for (const auto& descr : r_set.ok()->list) {
      members.push_back(ValidatorMember{descr.validator_id.value, descr.weight});
    }
    return members;
  });
}

td::Result<PointLookup> classify_point_lookup(const tos::BlockIdExt& block, const StatsReply& reply,
                                              const td::Bits256& key, Rules rules) {
  constexpr int kPointMode = 3;
  if (rules.on(Rule::FullBlockId)) {
    TRY_STATUS(check_reply_id(block, reply.id));
  }
  if (rules.on(Rule::ReplyMode) && reply.mode != kPointMode) {
    return refuse(kModeMismatch,
                  PSLICE() << "answer carries mode " << reply.mode << ", a point lookup sends " << kPointMode);
  }
  auto res = guarded<PointLookup>([&]() -> td::Result<PointLookup> {
    TRY_RESULT(root, verified_state_root(block, reply.state_proof, reply.data_proof, rules));
    TRY_RESULT(header, parse_state_header(root, rules));
    if (header.encoding == StatsEncoding::NotRecorded) {
      return refuse(kStatsNotRecorded, "the state does not record creator statistics");
    }
    if (header.encoding == StatsEncoding::Augmented) {
      return refuse(kStatsFormatUnsupported, "creator statistics use the augmented encoding");
    }
    vm::Dictionary dict{header.dict_root, 256};
    // The lookup rewrites its key argument with the key it found.
    td::Bits256 probe = key;
    auto value = dict.lookup_nearest_key(probe, true, rules.on(Rule::AllowEqual));
    // Rule off: the rewritten key is compared with itself, so any found row looks like a hit.
    const td::Bits256& wanted = rules.on(Rule::KeyCopy) ? key : probe;

    PointLookup lookup;
    if (!rules.on(Rule::BranchFirst) && value.is_null() && decode_row_lenient(value, lookup.row)) {
      // Rule off: the row is decoded before the lookup result is examined, and an absent
      // value decodes without complaint.
      lookup.outcome = Outcome::Hit;
      return lookup;
    }
    if (value.is_null()) {
      if (rules.on(Rule::Metadata) && !(reply.count == 0 && reply.complete)) {
        return refuse(kMetadataContradiction, PSLICE() << "the proof shows no row at or after the key, but the answer "
                                                          "declares count="
                                                       << reply.count << " complete=" << reply.complete);
      }
      lookup.outcome = Outcome::AbsentNoSuccessor;
      return lookup;
    }
    if (rules.on(Rule::Metadata) && !(reply.count == 1 && !reply.complete)) {
      return refuse(kMetadataContradiction,
                    PSLICE() << "the proof shows a row at or after the key, but the answer declares count="
                             << reply.count << " complete=" << reply.complete);
    }
    const int order = compare_keys(probe, wanted);
    if (order < 0) {
      return refuse(kMalformed, "the lookup returned a key below the requested one");
    }
    if (order > 0) {
      lookup.outcome = Outcome::AbsentWithSuccessor;
      lookup.successor = probe;
      return lookup;
    }
    if (!decode_row(value, lookup.row)) {
      return refuse(kMalformed, PSLICE() << "invalid statistics row for key " << key.to_hex());
    }
    lookup.outcome = Outcome::Hit;
    return lookup;
  });
  if (res.is_error() && res.error().code() == kPrunedPath && !rules.on(Rule::PrunedIsError)) {
    // Rule off: a path that cannot be walked is taken to mean "no such key".
    return PointLookup{};
  }
  return res;
}

td::Result<StatsPage> verify_stats_page(const tos::BlockIdExt& block, const StatsReply& reply, int sent_mode, int limit,
                                        const td::Bits256& start_after, Rules rules) {
  if (rules.on(Rule::FullBlockId)) {
    TRY_STATUS(check_reply_id(block, reply.id));
  }
  if (rules.on(Rule::ReplyMode) && reply.mode != sent_mode) {
    return refuse(kModeMismatch, PSLICE()
                                     << "answer carries mode " << reply.mode << ", the request sent " << sent_mode);
  }
  // The server never returns more than this many rows in one answer.
  constexpr int kServerPageCap = 1000;
  const int effective_limit = limit < kServerPageCap ? limit : kServerPageCap;
  if (reply.count < 0 || reply.count > effective_limit) {
    return refuse(kMetadataContradiction,
                  PSLICE() << "answer declares " << reply.count << " rows for a limit of " << effective_limit);
  }
  if (!reply.complete && reply.count != effective_limit) {
    return refuse(kMetadataContradiction, "answer is incomplete but shorter than the limit");
  }
  return guarded<StatsPage>([&]() -> td::Result<StatsPage> {
    TRY_RESULT(root, verified_state_root(block, reply.state_proof, reply.data_proof, rules));
    TRY_RESULT(header, parse_state_header(root, rules));
    if (header.encoding == StatsEncoding::NotRecorded) {
      return refuse(kStatsNotRecorded, "the state does not record creator statistics");
    }
    if (header.encoding == StatsEncoding::Augmented) {
      return refuse(kStatsFormatUnsupported, "creator statistics use the augmented encoding");
    }
    vm::Dictionary dict{header.dict_root, 256};
    StatsPage page;
    page.complete = reply.complete;
    // Without a start key the walk begins at the zero key. Only mode 1 of the low two bits
    // excludes the start key itself.
    td::Bits256 cursor = (sent_mode & 1) ? start_after : td::Bits256::zero();
    bool allow_eq = (sent_mode & 3) != 1;
    for (int i = 0; i < reply.count; i++) {
      const td::Bits256 before = cursor;
      auto value = dict.lookup_nearest_key(cursor, true, allow_eq);
      if (value.is_null()) {
        return refuse(kMetadataContradiction,
                      PSLICE() << "only " << i << " rows are provable out of " << reply.count << " declared");
      }
      const int order = compare_keys(cursor, before);
      if (order < 0 || (order == 0 && !allow_eq)) {
        return refuse(kMalformed, "the walk did not advance");
      }
      CreatorRow row;
      if (!decode_row(value, row)) {
        return refuse(kMalformed, PSLICE() << "invalid statistics row for key " << cursor.to_hex());
      }
      page.rows.emplace_back(cursor, row);
      allow_eq = false;
    }
    if (reply.complete) {
      td::Bits256 probe = cursor;
      if (dict.lookup_nearest_key(probe, true, allow_eq).not_null()) {
        return refuse(kMetadataContradiction, "answer declares the walk complete, but the proof shows a further row");
      }
    }
    return page;
  });
}

td::Result<Traversal> traverse_all(const tos::BlockIdExt& block, const StatsFetcher& fetch, int limit, Rules rules,
                                   TraversalLimits limits) {
  Traversal traversal;
  td::Bits256 cursor = td::Bits256::zero();
  int mode = 0;
  for (;;) {
    if (rules.on(Rule::PageBound) && traversal.pages >= limits.max_pages) {
      return refuse(kPageBoundExceeded,
                    PSLICE() << "the traversal did not complete within the bound of " << limits.max_pages << " pages");
    }
    TRY_RESULT(reply, fetch(mode, limit, cursor));
    TRY_RESULT(page, verify_stats_page(block, reply, mode, limit, cursor, rules));
    // Checked before any row of the page is kept. The subtraction cannot wrap: the rows
    // retained so far never exceed the budget, which is what this check maintains.
    if (rules.on(Rule::RowBudget) &&
        (traversal.rows.size() > limits.max_rows || page.rows.size() > limits.max_rows - traversal.rows.size())) {
      return refuse(kRowBudgetExceeded, PSLICE() << "the traversal stopped at its row budget: " << traversal.rows.size()
                                                 << " rows retained, the next page carries " << page.rows.size()
                                                 << ", the budget is " << limits.max_rows
                                                 << " rows; the dictionary was not read to its end");
    }
    traversal.pages++;
    traversal.complete_flags.push_back(page.complete);
    for (auto& row : page.rows) {
      if (!traversal.rows.empty() && compare_keys(row.first, traversal.rows.back().first) <= 0) {
        return refuse(kMalformed, "pages are not in strictly increasing key order");
      }
      traversal.rows.push_back(row);
    }
    if (!page.rows.empty()) {
      cursor = page.rows.back().first;
    }
    if (rules.on(Rule::RealComplete)) {
      if (page.complete) {
        return traversal;
      }
    } else if (page.complete || cursor.is_zero()) {
      // Rule off: a zero cursor after a page is read as "complete", which is how a reader
      // that resets its cursor on completion can be fooled when the first row is the zero key.
      return traversal;
    }
    if (page.rows.empty()) {
      return refuse(kMetadataContradiction, "an incomplete page carried no rows");
    }
    mode = 1;
  }
}

}  // namespace ro_verify
