/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// Point lookups of creator statistics and the statistics header of a configuration answer,
// checked on states built in-process.
//
// Without arguments every case must pass. With `--control <rule>` the named acceptance rule
// of the verifier is switched off and the run succeeds only if exactly the cases that depend
// on that rule turn red: a rule whose removal changes nothing is not being tested.
#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "block/block-auto.h"
#include "block/block.h"
#include "ro-interfaces/creator-stats-proof.h"
#include "ro-interfaces/synthetic-mc-state.h"
#include "ro-interfaces/timing-verdict.h"
#include "td/utils/misc.h"
#include "vm/boc.h"
#include "vm/cells/CellSlice.h"
#include "vm/cells/MerkleProof.h"
#include "vm/dict.h"
#include "vm/excno.hpp"

namespace {

using ro_synth::ChainPoint;
using ro_synth::key_from_hex;
using ro_synth::sample_row;
using ro_synth::StateSpec;
using ro_synth::StatsKind;
using ro_verify::KeyedRow;
using ro_verify::Outcome;
using ro_verify::Rule;
using ro_verify::Rules;
using ro_verify::StatsReply;

struct Suite {
  Rules rules;
  int total = 0;
  std::set<std::string> failed;

  void check(const std::string& name, bool ok, const std::string& detail = "") {
    ++total;
    std::printf("RO_CASE %s %s%s%s\n", name.c_str(), ok ? "PASS" : "FAIL", detail.empty() ? "" : " : ", detail.c_str());
    if (!ok) {
      failed.insert(name);
    }
  }

  // The verifier must refuse with exactly this code.
  template <class T>
  void expect_error(const std::string& name, const td::Result<T>& res, int code) {
    if (res.is_ok()) {
      check(name, false, "accepted");
    } else {
      check(name, res.error().code() == code,
            PSTRING() << "code " << res.error().code() << " : " << res.error().message());
    }
  }
};

template <class T>
T must(td::Result<T> res, const char* what) {
  if (res.is_error()) {
    std::printf("RO_SETUP_FAILURE %s : %s\n", what, res.error().to_string().c_str());
    std::exit(3);
  }
  return res.move_as_ok();
}

// A proof of `state_root` holding exactly the cells `reader` loads.
std::string proof_of(const td::Ref<vm::Cell>& state_root, const std::function<void(td::Ref<vm::Cell>)>& reader) {
  vm::MerkleProofBuilder builder{state_root};
  reader(builder.root());
  return must(builder.extract_proof_boc(), "extract proof").as_slice().str();
}

std::vector<KeyedRow> sorted_rows(std::vector<KeyedRow> rows) {
  std::sort(rows.begin(), rows.end(),
            [](const KeyedRow& a, const KeyedRow& b) { return ro_verify::compare_keys(a.first, b.first) < 0; });
  return rows;
}

const ro_verify::CreatorRow* find_row(const std::vector<KeyedRow>& rows, const td::Bits256& key) {
  for (const auto& row : rows) {
    if (row.first == key) {
      return &row.second;
    }
  }
  return nullptr;
}

ro_verify::StatsFetcher fetcher(const ChainPoint& point) {
  return [&point](int mode, int limit, const td::Bits256& start_after) {
    return ro_synth::serve_validator_stats(point, mode, limit, start_after);
  };
}

StatsReply point_reply(const ChainPoint& point, const td::Bits256& key) {
  return must(ro_synth::serve_validator_stats(point, 3, 1, key), "point lookup answer");
}

struct Keys {
  td::Bits256 zero = td::Bits256::zero();
  td::Bits256 a = key_from_hex("10");
  // differs from `a` in the last bit only
  td::Bits256 a_next = key_from_hex("1000000000000000000000000000000000000000000000000000000000000001");
  // two keys sharing their first 248 bits
  td::Bits256 p = key_from_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00");
  td::Bits256 p_next = key_from_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80");
  td::Bits256 max = key_from_hex("f0");
};

std::vector<KeyedRow> main_rows(const Keys& k) {
  std::vector<KeyedRow> rows = {
      {k.zero, sample_row(0)}, {k.a, sample_row(1)},      {k.a_next, sample_row(2)},
      {k.p, sample_row(3)},    {k.p_next, sample_row(4)}, {k.max, sample_row(5)},
  };
  // A total beyond the range a double represents exactly.
  rows[3].second.mc_blocks.total = (1ULL << 63) + 12345;
  // One side that never produced anything.
  rows[4].second.mc_blocks = ro_verify::Counters{};
  return rows;
}

std::vector<ro_verify::ValidatorMember> small_members(const Keys& k) {
  return {{k.a, 3}, {k.p_next, 5}, {key_from_hex("c0"), 7}};
}

void run_point_lookups(Suite& s, const Keys& k, const ChainPoint& point, const std::vector<KeyedRow>& expected) {
  const auto full = must(ro_verify::traverse_all(point.id, fetcher(point), 1000), "reference traversal");

  auto expect_hit = [&](const std::string& name, const td::Bits256& key) {
    auto reply = point_reply(point, key);
    auto res = ro_verify::classify_point_lookup(point.id, reply, key, s.rules);
    const auto* wanted = find_row(expected, key);
    const auto* paged = find_row(full.rows, key);
    bool ok = res.is_ok() && res.ok().outcome == Outcome::Hit && wanted != nullptr && paged != nullptr &&
              res.ok().row == *wanted && res.ok().row == *paged && reply.mode == 3 && reply.count == 1 &&
              !reply.complete;
    s.check(name, ok,
            res.is_error() ? res.error().to_string()
                           : PSTRING() << ro_verify::outcome_name(res.ok().outcome) << " count=" << reply.count
                                       << " complete=" << reply.complete);
  };
  auto expect_successor = [&](const std::string& name, const td::Bits256& key, const td::Bits256& successor) {
    auto reply = point_reply(point, key);
    auto res = ro_verify::classify_point_lookup(point.id, reply, key, s.rules);
    bool ok = res.is_ok() && res.ok().outcome == Outcome::AbsentWithSuccessor && res.ok().successor == successor &&
              res.ok().row == ro_verify::CreatorRow{} && reply.count == 1 && !reply.complete;
    s.check(name, ok,
            res.is_error() ? res.error().to_string() : std::string(ro_verify::outcome_name(res.ok().outcome)));
  };
  auto expect_no_successor = [&](const std::string& name, const ChainPoint& where, const td::Bits256& key) {
    auto reply = point_reply(where, key);
    auto res = ro_verify::classify_point_lookup(where.id, reply, key, s.rules);
    bool ok = res.is_ok() && res.ok().outcome == Outcome::AbsentNoSuccessor && reply.count == 0 && reply.complete;
    s.check(name, ok,
            res.is_error() ? res.error().to_string() : std::string(ro_verify::outcome_name(res.ok().outcome)));
  };

  expect_hit("hit-zero-key", k.zero);
  expect_hit("hit-ordinary-key", k.a);
  expect_hit("hit-adjacent-key", k.a_next);
  expect_hit("hit-long-common-prefix", k.p);
  expect_hit("hit-long-common-prefix-sibling", k.p_next);
  // The last row is still count=1, complete=false: the server stops at the limit without
  // looking further.
  expect_hit("hit-last-row", k.max);

  expect_successor("absent-successor-between", key_from_hex("20"), k.p);
  expect_successor("absent-successor-adjacent-below",
                   key_from_hex("0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), k.a);
  expect_successor("absent-successor-after-adjacent-pair",
                   key_from_hex("1000000000000000000000000000000000000000000000000000000000000002"), k.p);
  expect_successor("absent-successor-inside-common-prefix",
                   key_from_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff40"), k.p_next);
  expect_successor("absent-successor-is-last-row", key_from_hex("e0"), k.max);

  expect_no_successor("absent-no-successor-above-max", point,
                      key_from_hex("f000000000000000000000000000000000000000000000000000000000000001"));
  expect_no_successor("absent-no-successor-all-ones", point,
                      key_from_hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));

  StateSpec empty_spec;
  empty_spec.seqno = 2000;
  const auto empty_point = must(ro_synth::build_chain_point(empty_spec), "empty dictionary state");
  expect_no_successor("absent-no-successor-empty-dictionary", empty_point, k.a);
  expect_no_successor("absent-no-successor-empty-dictionary-zero-key", empty_point, k.zero);

  StateSpec zero_only_spec;
  zero_only_spec.seqno = 2001;
  zero_only_spec.rows = {{k.zero, sample_row(9)}};
  const auto zero_only = must(ro_synth::build_chain_point(zero_only_spec), "zero-key-only state");
  {
    auto reply = point_reply(zero_only, k.zero);
    auto res = ro_verify::classify_point_lookup(zero_only.id, reply, k.zero, s.rules);
    s.check("hit-zero-key-only-dictionary",
            res.is_ok() && res.ok().outcome == Outcome::Hit && res.ok().row == sample_row(9));
  }
  expect_no_successor("absent-no-successor-zero-key-only-dictionary", zero_only,
                      key_from_hex("0000000000000000000000000000000000000000000000000000000000000001"));
  {
    auto t = ro_verify::traverse_all(zero_only.id, fetcher(zero_only), 1, s.rules);
    s.check("traversal-zero-key-only-page-length-1",
            t.is_ok() && t.ok().rows.size() == 1 && t.ok().pages == 2 &&
                t.ok().complete_flags == std::vector<bool>{false, true},
            t.is_error() ? t.error().to_string() : PSTRING() << "pages=" << t.ok().pages);
  }
}

// The two bounds of a traversal: rows retained and pages requested. Each has a case at the
// bound, which passes, and one past it, which is refused with the code of that bound alone.
void run_traversal_limits(Suite& s, const Keys& k, const ChainPoint& point, const std::vector<KeyedRow>& expected) {
  const int n = static_cast<int>(expected.size());
  // The budget is the size of the main dictionary, so the fixture stays a handful of rows.
  ro_verify::TraversalLimits budget;
  budget.max_rows = expected.size();
  StateSpec spec;
  spec.seqno = 2002;
  spec.rows = main_rows(k);
  spec.rows.emplace_back(key_from_hex("f8"), sample_row(6));
  spec.cp34 = small_members(k);
  const auto one_more = must(ro_synth::build_chain_point(spec), "state one row past the budget");
  auto detail = [](const td::Result<ro_verify::Traversal>& t) {
    return t.is_error() ? t.error().to_string()
                        : PSTRING() << "rows=" << t.ok().rows.size() << " pages=" << t.ok().pages;
  };
  // Whole dictionary in one page, a page that straddles the budget, and pages that reach the
  // budget exactly before the one that passes it.
  for (int limit : {1000, 4, 2}) {
    const std::string suffix = PSTRING() << "-page-length-" << limit;
    auto at = ro_verify::traverse_all(point.id, fetcher(point), limit, s.rules, budget);
    s.check("traversal-rows-exactly-at-budget" + suffix, at.is_ok() && at.ok().rows == expected, detail(at));
    auto over = ro_verify::traverse_all(one_more.id, fetcher(one_more), limit, s.rules, budget);
    s.expect_error("traversal-rows-one-past-budget" + suffix, over, ro_verify::kRowBudgetExceeded);
  }
  {
    // The refusal says what happened; it is not the page-bound or a metadata error.
    auto over = ro_verify::traverse_all(one_more.id, fetcher(one_more), 4, s.rules, budget);
    const std::string message = over.is_error() ? over.error().message().str() : std::string();
    s.check("traversal-row-budget-error-names-the-budget",
            over.is_error() && message.find("row budget") != std::string::npos &&
                message.find(PSTRING() << "the budget is " << budget.max_rows << " rows") != std::string::npos &&
                message.find("not read to its end") != std::string::npos,
            message);
  }
  {
    // A zero budget still reads an empty dictionary and refuses the first row of any other.
    ro_verify::TraversalLimits none;
    none.max_rows = 0;
    StateSpec empty_spec;
    empty_spec.seqno = 2003;
    empty_spec.cp34 = small_members(k);
    const auto empty = must(ro_synth::build_chain_point(empty_spec), "empty state");
    auto on_empty = ro_verify::traverse_all(empty.id, fetcher(empty), 1000, s.rules, none);
    s.check("traversal-zero-budget-empty-dictionary", on_empty.is_ok() && on_empty.ok().rows.empty(), detail(on_empty));
    s.expect_error("traversal-zero-budget-non-empty-dictionary",
                   ro_verify::traverse_all(point.id, fetcher(point), 1, s.rules, none), ro_verify::kRowBudgetExceeded);
  }
  {
    // Two rows a page: every full page is incomplete, and a last, empty one says complete.
    const int needed = n / 2 + 1;
    ro_verify::TraversalLimits pages;
    pages.max_pages = needed;
    auto at = ro_verify::traverse_all(point.id, fetcher(point), 2, s.rules, pages);
    s.check("traversal-pages-exactly-at-bound",
            n % 2 == 0 && at.is_ok() && at.ok().rows == expected && at.ok().pages == needed, detail(at));
    pages.max_pages = needed - 1;
    s.expect_error("traversal-pages-one-past-bound",
                   ro_verify::traverse_all(point.id, fetcher(point), 2, s.rules, pages), ro_verify::kPageBoundExceeded);
  }
}

// The verdict of a timing run of the live probe, which no registered test runs.
void run_timing_verdicts(Suite& s) {
  using ro_timing::Verdict;
  const std::size_t huge = static_cast<std::size_t>(-1);
  s.check("timing-all-samples-answered-passes", ro_timing::verdict(400, 400, 0) == Verdict::Passed);
  s.check("timing-single-sample-answered-passes", ro_timing::verdict(1, 1, 0) == Verdict::Passed);
  s.check("timing-one-failed-sample-fails", ro_timing::verdict(400, 399, 1) == Verdict::Failed);
  s.check("timing-every-sample-failed-fails", ro_timing::verdict(400, 0, 400) == Verdict::Failed);
  // Failures are decisive on their own, whatever the answered count says.
  s.check("timing-failure-beside-a-full-answered-count-fails", ro_timing::verdict(400, 400, 1) == Verdict::Failed);
  s.check("timing-missing-answers-fail", ro_timing::verdict(400, 399, 0) == Verdict::Failed);
  s.check("timing-no-answers-at-all-fail", ro_timing::verdict(400, 0, 0) == Verdict::Failed);
  s.check("timing-more-answers-than-requested-fail", ro_timing::verdict(400, 401, 0) == Verdict::Failed);
  s.check("timing-zero-requested-is-skipped", ro_timing::verdict(0, 0, 0) == Verdict::Skipped);
  s.check("timing-zero-requested-with-counts-fails",
          ro_timing::verdict(0, 1, 0) == Verdict::Failed && ro_timing::verdict(0, 0, 1) == Verdict::Failed);
  s.check("timing-largest-counts-do-not-wrap", ro_timing::verdict(huge, huge, 0) == Verdict::Passed &&
                                                   ro_timing::verdict(huge, huge, huge) == Verdict::Failed &&
                                                   ro_timing::verdict(huge, 1, huge) == Verdict::Failed);
  s.check("timing-verdict-names-differ",
          std::set<std::string>{ro_timing::verdict_name(Verdict::Passed), ro_timing::verdict_name(Verdict::Failed),
                                ro_timing::verdict_name(Verdict::Skipped)} ==
              std::set<std::string>{"PASSED", "FAILED", "SKIPPED"});
}

void run_traversals(Suite& s, const Keys& k, const ChainPoint& point, const std::vector<KeyedRow>& expected) {
  const int n = static_cast<int>(expected.size());
  {
    auto t = ro_verify::traverse_all(point.id, fetcher(point), 1000, s.rules);
    s.check("traversal-single-page",
            t.is_ok() && t.ok().rows == expected && t.ok().pages == 1 && t.ok().complete_flags.back());
  }
  {
    // First row is the zero key, one row per page, more rows follow. A reader that takes a
    // zero cursor for completion stops after the first page.
    auto first = must(ro_synth::serve_validator_stats(point, 0, 1, td::Bits256::zero()), "first page");
    auto t = ro_verify::traverse_all(point.id, fetcher(point), 1, s.rules);
    std::vector<bool> flags(n, false);
    flags.push_back(true);
    s.check(
        "traversal-zero-key-first-page-length-1",
        first.count == 1 && !first.complete && t.is_ok() && t.ok().rows == expected && t.ok().pages == n + 1 &&
            t.ok().complete_flags == flags && t.ok().rows.front().first.is_zero(),
        t.is_error() ? t.error().to_string() : PSTRING() << "rows=" << t.ok().rows.size() << " pages=" << t.ok().pages);
  }
  {
    // A page that is exactly full is not complete; only the next, empty page says so.
    auto t = ro_verify::traverse_all(point.id, fetcher(point), n, s.rules);
    s.check("traversal-exactly-full-page", t.is_ok() && t.ok().rows == expected && t.ok().pages == 2 &&
                                               t.ok().complete_flags == std::vector<bool>{false, true});
  }
  {
    auto t = ro_verify::traverse_all(point.id, fetcher(point), n + 1, s.rules);
    s.check("traversal-page-one-longer-than-dictionary", t.is_ok() && t.ok().rows == expected && t.ok().pages == 1);
  }
  run_traversal_limits(s, k, point, expected);
  {
    // Counter-example: mode 1 excludes the start key, so asking for an existing key with it
    // returns the next row instead.
    auto reply = must(ro_synth::serve_validator_stats(point, 1, 1, k.a), "mode 1 answer");
    auto page = ro_verify::verify_stats_page(point.id, reply, 1, 1, k.a, s.rules);
    s.check("mode-1-skips-an-exact-hit", reply.mode == 1 && page.is_ok() && page.ok().rows.size() == 1 &&
                                             page.ok().rows[0].first == k.a_next && !(page.ok().rows[0].first == k.a));
  }
  {
    // Mode 2 carries no start key and includes the zero key.
    auto reply = must(ro_synth::serve_validator_stats(point, 2, 1, k.max), "mode 2 answer");
    auto page = ro_verify::verify_stats_page(point.id, reply, 2, 1, k.max, s.rules);
    s.check("mode-2-starts-at-zero-key",
            page.is_ok() && page.ok().rows.size() == 1 && page.ok().rows[0].first.is_zero());
  }
}

void run_refusals(Suite& s, const Keys& k, const ChainPoint& point, const ChainPoint& other) {
  const auto hit = point_reply(point, k.a);
  const auto none = point_reply(point, key_from_hex("ff"));

  {
    auto reply = hit;
    reply.id.file_hash.as_slice()[5] ^= 1;
    s.expect_error("refuse-reply-file-hash-differs", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kBlockIdMismatch);
  }
  {
    auto reply = hit;
    reply.id.id.seqno += 1;
    s.expect_error("refuse-reply-seqno-differs", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kBlockIdMismatch);
  }
  {
    auto reply = must(ro_synth::serve_validator_stats(point, 0, 1000, td::Bits256::zero()), "page");
    reply.id.file_hash.as_slice()[31] ^= 0x80;
    s.expect_error("refuse-page-file-hash-differs",
                   ro_verify::verify_stats_page(point.id, reply, 0, 1000, td::Bits256::zero(), s.rules),
                   ro_verify::kBlockIdMismatch);
  }
  {
    // A genuine mode 1 answer for the same key, offered as the answer to a point lookup.
    auto reply = must(ro_synth::serve_validator_stats(point, 1, 1, k.a), "mode 1 answer");
    s.expect_error("refuse-point-answer-with-mode-1", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kModeMismatch);
    s.expect_error("refuse-page-answer-with-other-mode",
                   ro_verify::verify_stats_page(point.id, reply, 3, 1, k.a, s.rules), ro_verify::kModeMismatch);
  }
  {
    // Both proofs belong to another block; only the id was rewritten.
    auto reply = point_reply(other, k.a);
    reply.id = point.id;
    s.expect_error("refuse-proofs-of-another-block", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kBadProof);
  }
  {
    // The header is the fixed block's, the data is another state's.
    auto reply = hit;
    reply.data_proof = point_reply(other, k.a).data_proof;
    s.expect_error("refuse-data-of-another-state", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kBadProof);
  }
  {
    auto reply = hit;
    reply.count = 0;
    reply.complete = true;
    s.expect_error("refuse-hit-declared-as-empty", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kMetadataContradiction);
    reply = hit;
    reply.complete = true;
    s.expect_error("refuse-hit-declared-complete", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kMetadataContradiction);
    reply = hit;
    reply.count = 2;
    s.expect_error("refuse-hit-declared-as-two-rows", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kMetadataContradiction);
    reply = none;
    reply.count = 1;
    reply.complete = false;
    s.expect_error("refuse-no-successor-declared-as-row",
                   ro_verify::classify_point_lookup(point.id, reply, key_from_hex("ff"), s.rules),
                   ro_verify::kMetadataContradiction);
  }
  {
    // Same root, valid proof, but for a key in another part of the dictionary: the path of
    // the key actually asked about is pruned.
    auto reply = point_reply(point, k.max);
    s.expect_error("refuse-pruned-target-path", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kPrunedPath);
  }
  {
    // Only the successor's own path is present. Seeing a larger leaf does not show that
    // nothing lies between it and the key.
    const auto between = key_from_hex("1000000000000000000000000000000000000000000000000000000000000002");
    auto reply = point_reply(point, between);
    reply.data_proof = proof_of(point.state_root, [&](td::Ref<vm::Cell> root) {
      auto dict = block::get_block_create_stats_dict(std::move(root));
      CHECK(dict && dict->lookup(k.p).not_null());
    });
    s.expect_error("refuse-successor-leaf-without-path",
                   ro_verify::classify_point_lookup(point.id, reply, between, s.rules), ro_verify::kPrunedPath);
  }
  {
    auto reply = hit;
    reply.data_proof.resize(reply.data_proof.size() / 2);
    s.expect_error("refuse-truncated-data-proof", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kMalformed);
    reply = hit;
    reply.data_proof.clear();
    s.expect_error("refuse-empty-data-proof", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kMalformed);
    reply = hit;
    reply.state_proof.resize(reply.state_proof.size() - 1);
    s.expect_error("refuse-truncated-state-proof", ro_verify::classify_point_lookup(point.id, reply, k.a, s.rules),
                   ro_verify::kBadProof);
  }
}

// Loads the state root, its masterchain extension and optionally the auxiliary cell.
void read_header_cells(const td::Ref<vm::Cell>& root, bool with_aux) {
  auto state = vm::load_cell_slice(root);
  auto extra = vm::load_cell_slice(state.prefetch_ref(3));
  // The synthetic states have no shard hashes, so the references are the configuration, the
  // auxiliary cell, and then whatever the layout under test adds.
  if (with_aux && extra.size_refs() >= 2) {
    vm::load_cell_slice(extra.prefetch_ref(1));
  }
}

bool is_pruned(const td::Ref<vm::Cell>& cell) {
  try {
    vm::load_cell_slice(cell);
    return false;
  } catch (vm::VmVirtError&) {
    return true;
  }
}

void run_config_proof_cases(Suite& s, const Keys& k) {
  const auto members = small_members(k);
  auto make = [&](td::uint32 seqno, StatsKind kind, std::vector<KeyedRow> rows) {
    StateSpec spec;
    spec.seqno = seqno;
    spec.gen_utime = 1798000000u + seqno;
    spec.stats = kind;
    spec.rows = std::move(rows);
    spec.cp34 = members;
    return must(ro_synth::build_chain_point(spec), "state for a configuration proof case");
  };
  const auto rows = main_rows(k);
  const auto not_recorded = make(3000, StatsKind::NotRecorded, {});
  const auto ordinary_empty = make(3001, StatsKind::Ordinary, {});
  const auto ordinary = make(3002, StatsKind::Ordinary, rows);
  const auto augmented = make(3003, StatsKind::Augmented, rows);
  const auto augmented_empty = make(3004, StatsKind::Augmented, {});
  const auto unknown_tag = make(3005, StatsKind::UnknownTag, rows);

  // The synthetic states are what the schema says a state is, except the deliberately bad one.
  s.check("synthetic-states-are-schema-valid",
          block::gen::t_ShardStateUnsplit.validate_ref(1 << 20, not_recorded.state_root) &&
              block::gen::t_ShardStateUnsplit.validate_ref(1 << 20, ordinary_empty.state_root) &&
              block::gen::t_ShardStateUnsplit.validate_ref(1 << 20, ordinary.state_root) &&
              block::gen::t_ShardStateUnsplit.validate_ref(1 << 20, augmented.state_root) &&
              block::gen::t_ShardStateUnsplit.validate_ref(1 << 20, augmented_empty.state_root) &&
              !block::gen::t_ShardStateUnsplit.validate_ref(1 << 20, unknown_tag.state_root));

  // What the statistics query alone can say: the same refusal for three different states.
  {
    auto a = ro_synth::serve_validator_stats(not_recorded, 3, 1, k.a);
    auto b = ro_synth::serve_validator_stats(augmented, 3, 1, k.a);
    auto c = ro_synth::serve_validator_stats(unknown_tag, 3, 1, k.a);
    s.check("statistics-query-cannot-tell-the-cause",
            a.is_error() && b.is_error() && c.is_error() && a.error().message() == b.error().message() &&
                a.error().message() == c.error().message(),
            a.is_error() ? a.error().message().str() : "answered");
  }

  auto config_reply = [&](const ChainPoint& point) {
    return must(ro_synth::serve_config_params(point, {34}), "configuration answer");
  };
  auto expect_header = [&](const std::string& name, const ChainPoint& point, ro_verify::StatsEncoding encoding,
                           unsigned flags, unsigned tag, bool dict_empty) {
    auto reply = config_reply(point);
    auto res = ro_verify::read_stats_header_from_config_reply(point.id, reply, s.rules);
    bool ok = res.is_ok() && res.ok().encoding == encoding && res.ok().flags == flags && res.ok().tag == tag &&
              res.ok().gen_utime == 1798000000u + point.id.seqno() && res.ok().seqno == point.id.seqno() &&
              (encoding == ro_verify::StatsEncoding::NotRecorded || res.ok().dict_empty == dict_empty);
    s.check(name, ok,
            res.is_error() ? res.error().to_string()
                           : PSTRING() << ro_verify::stats_encoding_name(res.ok().encoding)
                                       << " flags=" << res.ok().flags << " tag=" << res.ok().tag << " gen_utime="
                                       << res.ok().gen_utime << " config_proof_bytes=" << reply.config_proof.size());
    return res;
  };

  expect_header("config-proof-statistics-not-recorded", not_recorded, ro_verify::StatsEncoding::NotRecorded, 0, 0,
                true);
  expect_header("config-proof-ordinary-empty", ordinary_empty, ro_verify::StatsEncoding::Ordinary, 1, 0x17, true);
  {
    auto res =
        expect_header("config-proof-ordinary-non-empty", ordinary, ro_verify::StatsEncoding::Ordinary, 1, 0x17, false);
    // The configuration query never read the statistics, so their dictionary is not in its
    // proof: the header is readable, the rows are not.
    s.check("config-proof-ordinary-rows-stay-pruned",
            res.is_ok() && res.ok().dict_root.not_null() && is_pruned(res.ok().dict_root));
  }
  {
    auto res = expect_header("config-proof-augmented-non-empty", augmented, ro_verify::StatsEncoding::Augmented, 1,
                             0x34, false);
    s.check("config-proof-augmented-rows-stay-pruned",
            res.is_ok() && res.ok().dict_root.not_null() && is_pruned(res.ok().dict_root));
  }
  expect_header("config-proof-augmented-empty", augmented_empty, ro_verify::StatsEncoding::Augmented, 1, 0x34, true);

  {
    // The time comes from the state the proof opens, so another state gives another time.
    auto a = ro_verify::read_stats_header_from_config_reply(ordinary.id, config_reply(ordinary), s.rules);
    auto b = ro_verify::read_stats_header_from_config_reply(ordinary_empty.id, config_reply(ordinary_empty), s.rules);
    s.check("config-proof-time-follows-the-state",
            a.is_ok() && b.is_ok() && a.ok().gen_utime == 1798003002u && b.ok().gen_utime == 1798003001u);
  }
  {
    // The node itself refuses to answer for a tag it cannot parse, so such a proof can only
    // be hand-made. It is still a bad state, not a missing one.
    auto served = ro_synth::serve_config_params(unknown_tag, {34});
    auto reply = config_reply(ordinary);
    reply.id = unknown_tag.id;
    reply.state_proof = must(ro_synth::serve_state_root_proof(unknown_tag), "state root proof");
    reply.config_proof =
        proof_of(unknown_tag.state_root, [](td::Ref<vm::Cell> root) { read_header_cells(root, true); });
    s.check("config-query-refuses-unknown-tag", served.is_error());
    s.expect_error("config-proof-unknown-tag",
                   ro_verify::read_stats_header_from_config_reply(unknown_tag.id, reply, s.rules),
                   ro_verify::kMalformed);
  }
  {
    // Other currencies in the global balance put a reference after the auxiliary cell. That
    // is a legal state: the node serves it, the header reads as usual and rows are found.
    StateSpec spec;
    spec.seqno = 3006;
    spec.gen_utime = 1798000000u + spec.seqno;
    spec.rows = rows;
    spec.cp34 = members;
    spec.extension = ro_synth::ExtensionLayout::OtherCurrencies;
    const auto with_currencies = must(ro_synth::build_chain_point(spec), "state with other currencies");
    s.check("state-with-other-currencies-is-schema-valid",
            block::gen::t_ShardStateUnsplit.validate_ref(1 << 20, with_currencies.state_root));
    expect_header("config-proof-global-balance-with-other-currencies", with_currencies,
                  ro_verify::StatsEncoding::Ordinary, 1, 0x17, false);
    auto reply = ro_synth::serve_validator_stats(with_currencies, 3, 1, rows.front().first);
    auto lookup = reply.is_ok()
                      ? ro_verify::classify_point_lookup(with_currencies.id, reply.ok(), rows.front().first, s.rules)
                      : td::Result<ro_verify::PointLookup>(reply.error().clone());
    s.check("point-lookup-with-other-currencies", lookup.is_ok() && lookup.ok().outcome == ro_verify::Outcome::Hit,
            lookup.is_error() ? lookup.error().to_string() : std::string());
  }
  for (auto layout : {ro_synth::ExtensionLayout::AuxiliaryMissing, ro_synth::ExtensionLayout::TrailingReference}) {
    // Neither layout is a state the node would serve, so the proof is hand-made. Both are
    // malformed states, not states without statistics.
    const bool missing = layout == ro_synth::ExtensionLayout::AuxiliaryMissing;
    StateSpec spec;
    spec.seqno = missing ? 3007 : 3008;
    spec.gen_utime = 1798000000u + spec.seqno;
    spec.rows = rows;
    spec.cp34 = members;
    spec.extension = layout;
    const auto bad = must(ro_synth::build_chain_point(spec), "state with a malformed extension");
    auto reply = config_reply(ordinary);
    reply.id = bad.id;
    reply.state_proof = must(ro_synth::serve_state_root_proof(bad), "state root proof");
    reply.config_proof = proof_of(bad.state_root, [](td::Ref<vm::Cell> root) { read_header_cells(root, true); });
    s.expect_error(missing ? "config-proof-auxiliary-cell-missing" : "config-proof-reference-after-global-balance",
                   ro_verify::read_stats_header_from_config_reply(bad.id, reply, s.rules), ro_verify::kMalformed);
  }
  {
    // Same root, auxiliary cell pruned: the flag cannot be read, which is not "flag clear".
    auto reply = config_reply(ordinary);
    reply.config_proof = proof_of(ordinary.state_root, [](td::Ref<vm::Cell> root) { read_header_cells(root, false); });
    s.expect_error("config-proof-auxiliary-cell-pruned",
                   ro_verify::read_stats_header_from_config_reply(ordinary.id, reply, s.rules), ro_verify::kPrunedPath);
  }
  {
    auto reply = config_reply(ordinary);
    bool all_refused = true;
    std::string detail;
    for (std::size_t keep : {reply.config_proof.size() - 1, reply.config_proof.size() / 2, std::size_t{40},
                             std::size_t{1}, std::size_t{0}}) {
      auto cut = reply;
      cut.config_proof.resize(keep);
      auto res = ro_verify::read_stats_header_from_config_reply(ordinary.id, cut, s.rules);
      if (res.is_ok() || res.error().code() != ro_verify::kMalformed) {
        all_refused = false;
        detail += PSTRING() << " keep=" << keep << (res.is_ok() ? " accepted" : " wrong code");
      }
    }
    s.check("config-proof-truncated-bytes", all_refused, detail);
    auto cut = reply;
    cut.state_proof.resize(cut.state_proof.size() / 2);
    s.expect_error("config-proof-truncated-state-proof",
                   ro_verify::read_stats_header_from_config_reply(ordinary.id, cut, s.rules), ro_verify::kBadProof);
  }
  {
    auto reply = config_reply(ordinary);
    reply.id.file_hash.as_slice()[0] ^= 1;
    s.expect_error("config-reply-file-hash-differs",
                   ro_verify::read_stats_header_from_config_reply(ordinary.id, reply, s.rules),
                   ro_verify::kBlockIdMismatch);
  }
  {
    auto reply = config_reply(not_recorded);
    reply.id = ordinary.id;
    s.expect_error("config-proofs-of-another-block",
                   ro_verify::read_stats_header_from_config_reply(ordinary.id, reply, s.rules), ro_verify::kBadProof);
    reply = config_reply(ordinary);
    reply.config_proof = config_reply(not_recorded).config_proof;
    s.expect_error("config-proof-of-another-state",
                   ro_verify::read_stats_header_from_config_reply(ordinary.id, reply, s.rules), ro_verify::kBadProof);
  }
  {
    // A statistics answer cannot exist for these states, so the data proof is the header
    // proof of the configuration answer. The classifier must name the cause, not report the
    // key as absent.
    StatsReply reply;
    reply.mode = 3;
    reply.count = 0;
    reply.complete = true;
    auto fill = [&](const ChainPoint& point) {
      auto config = config_reply(point);
      reply.id = point.id;
      reply.state_proof = config.state_proof;
      reply.data_proof = config.config_proof;
    };
    fill(not_recorded);
    s.expect_error("point-lookup-on-state-without-statistics",
                   ro_verify::classify_point_lookup(not_recorded.id, reply, k.a, s.rules),
                   ro_verify::kStatsNotRecorded);
    fill(augmented);
    s.expect_error("point-lookup-on-augmented-statistics",
                   ro_verify::classify_point_lookup(augmented.id, reply, k.a, s.rules),
                   ro_verify::kStatsFormatUnsupported);
  }
  {
    // The member list is ConfigParam 34 even when the temporary set, ConfigParam 35, exists.
    StateSpec spec;
    spec.seqno = 3010;
    spec.rows = rows;
    spec.cp34 = members;
    spec.cp35 = {{key_from_hex("aa"), 1}, {key_from_hex("bb"), 1}};
    const auto point = must(ro_synth::build_chain_point(spec), "state with both validator sets");
    auto res = ro_verify::read_cp34_members(point.id, must(ro_synth::serve_config_params(point, {34}), "answer"));
    bool ok = res.is_ok() && res.ok().size() == members.size();
    for (std::size_t i = 0; ok && i < members.size(); i++) {
      ok = res.ok()[i].validator_id == members[i].validator_id && res.ok()[i].weight == members[i].weight;
    }
    s.check("members-come-from-config-param-34", ok, res.is_error() ? res.error().to_string() : "");
  }
}

void run_all(Suite& s) {
  const Keys k;
  StateSpec spec;
  spec.rows = main_rows(k);
  spec.cp34 = small_members(k);
  const auto point = must(ro_synth::build_chain_point(spec), "main state");
  StateSpec other_spec = spec;
  other_spec.seqno = spec.seqno + 1;
  other_spec.rows[1].second.mc_blocks.total += 1;
  const auto other = must(ro_synth::build_chain_point(other_spec), "other state");
  const auto expected = sorted_rows(spec.rows);

  // The hand-built state is read by the node's own decoder the way the reader under test
  // reads it.
  {
    auto dict = block::get_block_create_stats_dict(point.state_root);
    bool ok = dict != nullptr;
    for (const auto& row : expected) {
      block::DiscountedCounter mc_cnt, shard_cnt;
      ok = ok && block::unpack_CreatorStats(dict->lookup(row.first), mc_cnt, shard_cnt) &&
           mc_cnt.total == row.second.mc_blocks.total && shard_cnt.total == row.second.shard_blocks.total &&
           mc_cnt.last_updated == row.second.mc_blocks.last_updated;
    }
    s.check("synthetic-rows-match-node-decoder", ok);
  }

  run_point_lookups(s, k, point, expected);
  run_traversals(s, k, point, expected);
  run_refusals(s, k, point, other);
  run_config_proof_cases(s, k);
  run_timing_verdicts(s);
}

// The cases that must turn red, and no others, when a rule is switched off.
const std::map<std::string, std::set<std::string>>& expected_red() {
  static const std::map<std::string, std::set<std::string>> table = {
      {"full-block-id",
       {"refuse-reply-file-hash-differs", "refuse-reply-seqno-differs", "refuse-page-file-hash-differs",
        "config-reply-file-hash-differs"}},
      {"reply-mode", {"refuse-point-answer-with-mode-1", "refuse-page-answer-with-other-mode"}},
      {"header-proof",
       {"refuse-proofs-of-another-block", "refuse-data-of-another-state", "refuse-truncated-state-proof",
        "config-proofs-of-another-block", "config-proof-of-another-state", "config-proof-truncated-state-proof"}},
      {"data-root", {"refuse-data-of-another-state", "config-proof-of-another-state"}},
      {"allow-equal",
       {"hit-zero-key", "hit-ordinary-key", "hit-adjacent-key", "hit-long-common-prefix",
        "hit-long-common-prefix-sibling", "hit-last-row", "hit-zero-key-only-dictionary",
        "point-lookup-with-other-currencies"}},
      {"key-copy",
       {"absent-successor-between", "absent-successor-adjacent-below", "absent-successor-after-adjacent-pair",
        "absent-successor-inside-common-prefix", "absent-successor-is-last-row"}},
      {"branch-first",
       {"absent-no-successor-above-max", "absent-no-successor-all-ones", "absent-no-successor-empty-dictionary",
        "absent-no-successor-empty-dictionary-zero-key", "absent-no-successor-zero-key-only-dictionary",
        "refuse-no-successor-declared-as-row"}},
      {"metadata",
       {"refuse-hit-declared-as-empty", "refuse-hit-declared-complete", "refuse-hit-declared-as-two-rows",
        "refuse-no-successor-declared-as-row"}},
      {"pruned-is-error",
       {"refuse-pruned-target-path", "refuse-successor-leaf-without-path", "config-proof-auxiliary-cell-pruned"}},
      {"stats-flag", {"config-proof-statistics-not-recorded", "point-lookup-on-state-without-statistics"}},
      {"stats-tag",
       {"config-proof-augmented-non-empty", "config-proof-augmented-empty", "config-proof-unknown-tag",
        "point-lookup-on-augmented-statistics"}},
      {"real-complete", {"traversal-zero-key-first-page-length-1", "traversal-zero-key-only-page-length-1"}},
      {"row-budget",
       {"traversal-rows-one-past-budget-page-length-1000", "traversal-rows-one-past-budget-page-length-4",
        "traversal-rows-one-past-budget-page-length-2", "traversal-row-budget-error-names-the-budget",
        "traversal-zero-budget-non-empty-dictionary"}},
      {"page-bound", {"traversal-pages-one-past-bound"}},
  };
  return table;
}

std::string join(const std::set<std::string>& names) {
  std::string res;
  for (const auto& name : names) {
    res += (res.empty() ? "" : ", ") + name;
  }
  return res.empty() ? "(none)" : res;
}

}  // namespace

int main(int argc, char** argv) {
  Suite suite;
  suite.rules = Rules::all();
  std::string control;
  if (argc == 3 && std::string(argv[1]) == "--control") {
    control = argv[2];
    Rule rule;
    if (!ro_verify::parse_rule(control, rule) || expected_red().count(control) == 0) {
      std::printf("RO_USAGE unknown rule %s\n", control.c_str());
      return 2;
    }
    suite.rules = suite.rules.without(rule);
  } else if (argc != 1) {
    std::printf("RO_USAGE %s [--control <rule>]\n", argv[0]);
    return 2;
  }

  run_all(suite);

  if (control.empty()) {
    // Every rule has a control, so none can be added without one.
    for (auto rule : ro_verify::all_rules()) {
      suite.check(std::string("control-registered-") + ro_verify::rule_name(rule),
                  expected_red().count(ro_verify::rule_name(rule)) == 1);
    }
    std::printf("RO_SUMMARY cases=%d failed=%zu : %s\n", suite.total, suite.failed.size(), join(suite.failed).c_str());
    return suite.failed.empty() ? 0 : 1;
  }
  const auto& wanted = expected_red().at(control);
  const bool as_expected = !wanted.empty() && suite.failed == wanted;
  std::printf("RO_CONTROL rule=%s red=%zu expected=%zu %s\n  red: %s\n  expected: %s\n", control.c_str(),
              suite.failed.size(), wanted.size(), as_expected ? "MATCH" : "MISMATCH", join(suite.failed).c_str(),
              join(wanted).c_str());
  return as_expected ? 0 : 1;
}
