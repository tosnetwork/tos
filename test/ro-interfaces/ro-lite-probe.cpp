/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// Read-only probe of a lite server: point lookups of creator statistics, checked against a
// full traversal of the same block.
//
// The stock lite-client command sends mode 1, which skips an exact hit, so the probe
// composes every request itself and prints the mode it put on the wire. It fixes one
// masterchain block first and then:
//   - records the block id each of lookupBlock / getConfigParams / getValidatorStats returns;
//   - reads the statistics header and the ConfigParam 34 members from the configuration
//     answer alone;
//   - walks the whole dictionary twice (1000 rows a page, 1 row a page), ending on the
//     answer's own complete field;
//   - sends mode=3, limit=1 for every member, every row key, the neighbours of every row key
//     and a few fixed keys, and compares each classification with the traversal;
//   - repeats every hit with mode 1 as a counter-example;
//   - records what the three queries return for seqno 0;
//   - times point lookups one at a time and several at once; a timing run with any failed
//     query fails the probe, and a run of zero samples is reported as skipped.
//
// The traversals keep every row, so they run under a row budget (`--max-rows`); a dictionary
// larger than the budget fails the traversal case instead of exhausting memory.
//
// It sends queries only. It never submits anything to the chain.
//
// With `--control <rule>` the named rule of the verifier is switched off; the run must then
// report failures, which shows the comparison is able to fail on a live answer too.
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "auto/tl/lite_api.h"
#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api_json.h"
#include "block/check-proof.h"
#include "lite-client/ext-client.h"
#include "ro-interfaces/creator-stats-proof.h"
#include "ro-interfaces/timing-verdict.h"
#include "td/actor/actor.h"
#include "td/utils/OptionParser.h"
#include "td/utils/Time.h"
#include "td/utils/filesystem.h"
#include "td/utils/format.h"
#include "td/utils/misc.h"
#include "tl-utils/lite-utils.hpp"
#include "tos/lite-tl.hpp"
#include "tos/tos-tl.hpp"
#include "vm/boc.h"
#include "vm/cells/MerkleProof.h"

namespace {

using ro_verify::KeyedRow;
using ro_verify::Outcome;
using ro_verify::Rules;

struct Answer {
  td::Status transport = td::Status::OK();
  bool is_error = false;
  td::int32 error_code = 0;
  std::string error_message;
  td::BufferSlice data;
  double seconds = 0;

  bool ok() const {
    return transport.is_ok() && !is_error;
  }
  std::string describe() const {
    if (transport.is_error()) {
      return PSTRING() << "transport-error(" << transport << ")";
    }
    if (is_error) {
      return PSTRING() << "liteServer.error code=" << error_code << " message=\"" << error_message << "\"";
    }
    return PSTRING() << "answer bytes=" << data.size();
  }
};

// Sends a list of queries with a bound on how many are in flight and times each one from the
// moment it is handed to the client to the moment its answer arrives.
class BatchRunner : public td::actor::Actor {
 public:
  BatchRunner(td::actor::ActorId<liteclient::ExtClient> client, std::vector<td::BufferSlice>* queries,
              std::vector<Answer>* answers, std::size_t inflight, double timeout, std::atomic<bool>* done)
      : client_(client), queries_(queries), answers_(answers), inflight_(inflight), timeout_(timeout), done_(done) {
  }

  void start_up() override {
    pump();
  }

 private:
  void pump() {
    while (active_ < inflight_ && next_ < queries_->size()) {
      const std::size_t index = next_++;
      ++active_;
      const double started = td::Time::now();
      auto wrapped = tos::create_serialize_tl_object<tos::lite_api::liteServer_query>((*queries_)[index].clone());
      td::actor::send_closure(
          client_, &liteclient::ExtClient::send_query, "q", std::move(wrapped), td::Timestamp::in(timeout_),
          [self = actor_id(this), index, started](td::Result<td::BufferSlice> result) {
            td::actor::send_closure(self, &BatchRunner::finished, index, started, std::move(result));
          });
    }
    if (active_ == 0 && next_ == queries_->size()) {
      done_->store(true);
      stop();
    }
  }

  void finished(std::size_t index, double started, td::Result<td::BufferSlice> result) {
    Answer& answer = (*answers_)[index];
    answer.seconds = td::Time::now() - started;
    if (result.is_error()) {
      answer.transport = result.move_as_error();
    } else {
      answer.data = result.move_as_ok();
      auto error = tos::fetch_tl_object<tos::lite_api::liteServer_error>(answer.data.clone(), true);
      if (error.is_ok()) {
        answer.is_error = true;
        answer.error_code = error.ok()->code_;
        answer.error_message = error.ok()->message_;
      }
    }
    --active_;
    pump();
  }

  td::actor::ActorId<liteclient::ExtClient> client_;
  std::vector<td::BufferSlice>* queries_;
  std::vector<Answer>* answers_;
  std::size_t inflight_;
  double timeout_;
  std::atomic<bool>* done_;
  std::size_t next_ = 0;
  std::size_t active_ = 0;
};

class Link {
 public:
  Link(td::actor::Scheduler& scheduler, liteclient::LiteServerConfig server) : scheduler_(scheduler) {
    scheduler_.run_in_context([&] {
      std::vector<liteclient::LiteServerConfig> servers;
      servers.push_back(std::move(server));
      client_ = liteclient::ExtClient::create(std::move(servers), nullptr);
    });
  }

  std::vector<Answer> ask_many(std::vector<td::BufferSlice> queries, std::size_t inflight) {
    std::vector<Answer> answers(queries.size());
    if (queries.empty()) {
      return answers;
    }
    std::atomic<bool> done{false};
    scheduler_.run_in_context([&] {
      td::actor::create_actor<BatchRunner>("batch", client_.get(), &queries, &answers, inflight, 20.0, &done).release();
    });
    while (!done.load()) {
      scheduler_.run(0.001);
    }
    return answers;
  }

  Answer ask(td::BufferSlice query) {
    std::vector<td::BufferSlice> queries;
    queries.push_back(std::move(query));
    auto answers = ask_many(std::move(queries), 1);
    return std::move(answers[0]);
  }

  void close() {
    scheduler_.run_in_context([&] { client_.reset(); });
  }

 private:
  td::actor::Scheduler& scheduler_;
  td::actor::ActorOwn<liteclient::ExtClient> client_;
};

struct Report {
  int total = 0;
  int skipped = 0;
  std::vector<std::string> failed;

  void check(const std::string& name, bool ok, const std::string& detail = "") {
    ++total;
    std::printf("RO_LIVE_CASE %s %s%s%s\n", name.c_str(), ok ? "PASS" : "FAIL", detail.empty() ? "" : " : ",
                detail.c_str());
    if (!ok) {
      failed.push_back(name);
    }
  }
  // A case that did not run. It is neither a passed case nor a failed one, so it is counted
  // apart from both.
  void skip(const std::string& name, const std::string& detail) {
    ++skipped;
    std::printf("RO_LIVE_CASE %s SKIPPED : %s\n", name.c_str(), detail.c_str());
  }
  void note(const std::string& topic, const std::string& text) {
    std::printf("RO_LIVE_NOTE %s : %s\n", topic.c_str(), text.c_str());
  }
};

td::BufferSlice stats_query(const tos::BlockIdExt& block, int mode, int limit, const td::Bits256& start_after) {
  // The serializer writes start_after only when bit 0 of mode is set, as the schema says.
  return tos::serialize_tl_object(tos::create_tl_object<tos::lite_api::liteServer_getValidatorStats>(
                                      mode, tos::create_tl_lite_block_id(block), limit, start_after, 0),
                                  true);
}

td::BufferSlice config_query(const tos::BlockIdExt& block, std::vector<td::int32> params) {
  return tos::serialize_tl_object(tos::create_tl_object<tos::lite_api::liteServer_getConfigParams>(
                                      0, tos::create_tl_lite_block_id(block), std::move(params)),
                                  true);
}

td::BufferSlice lookup_query(tos::BlockSeqno seqno) {
  return tos::serialize_tl_object(
      tos::create_tl_object<tos::lite_api::liteServer_lookupBlock>(
          1, tos::create_tl_object<tos::lite_api::tosNode_blockId>(tos::masterchainId, tos::shardIdAll, seqno), 0, 0),
      true);
}

td::Result<ro_verify::StatsReply> parse_stats(const Answer& answer) {
  if (!answer.ok()) {
    return td::Status::Error(answer.describe());
  }
  TRY_RESULT(f, tos::fetch_tl_object<tos::lite_api::liteServer_validatorStats>(answer.data.clone(), true));
  ro_verify::StatsReply reply;
  reply.mode = f->mode_;
  reply.id = tos::create_block_id(f->id_);
  reply.count = f->count_;
  reply.complete = f->complete_;
  reply.state_proof = f->state_proof_.as_slice().str();
  reply.data_proof = f->data_proof_.as_slice().str();
  return reply;
}

td::Result<ro_verify::ConfigReply> parse_config(const Answer& answer) {
  if (!answer.ok()) {
    return td::Status::Error(answer.describe());
  }
  TRY_RESULT(f, tos::fetch_tl_object<tos::lite_api::liteServer_configInfo>(answer.data.clone(), true));
  ro_verify::ConfigReply reply;
  reply.mode = f->mode_;
  reply.id = tos::create_block_id(f->id_);
  reply.state_proof = f->state_proof_.as_slice().str();
  reply.config_proof = f->config_proof_.as_slice().str();
  return reply;
}

td::Result<tos::BlockIdExt> parse_header_id(const Answer& answer) {
  if (!answer.ok()) {
    return td::Status::Error(answer.describe());
  }
  TRY_RESULT(f, tos::fetch_tl_object<tos::lite_api::liteServer_blockHeader>(answer.data.clone(), true));
  auto id = tos::create_block_id(f->id_);
  // The header proof must be a header of the id it comes with.
  TRY_RESULT(root, vm::std_boc_deserialize(f->header_proof_.as_slice()));
  TRY_RESULT(virt, vm::MerkleProof::virtualize(std::move(root)));
  TRY_STATUS(block::check_block_header_proof(std::move(virt), id));
  return id;
}

bool increment(td::Bits256& key) {
  for (int i = 31; i >= 0; i--) {
    if (++key.data()[i] != 0) {
      return true;
    }
  }
  return false;
}

bool decrement(td::Bits256& key) {
  for (int i = 31; i >= 0; i--) {
    if (key.data()[i]-- != 0) {
      return true;
    }
  }
  return false;
}

struct KeyLess {
  bool operator()(const td::Bits256& a, const td::Bits256& b) const {
    return ro_verify::compare_keys(a, b) < 0;
  }
};

struct Timing {
  std::size_t requested = 0;
  // One entry per answered sample.
  std::vector<double> seconds;
  double wall = 0;
  std::size_t errors = 0;
  std::string first_error;

  ro_timing::Verdict verdict() const {
    return ro_timing::verdict(requested, seconds.size(), errors);
  }

  // The counts every verdict is derived from, then the figures of the answered samples.
  std::string summary() const {
    const std::string counts = PSTRING() << "verdict=" << ro_timing::verdict_name(verdict())
                                         << " requested=" << requested << " ok=" << seconds.size()
                                         << " failed=" << errors;
    if (requested == 0) {
      return counts + " (no sample was requested; nothing was measured)";
    }
    if (seconds.empty()) {
      return counts + " (no sample was answered)" + (first_error.empty() ? "" : " first_error: " + first_error);
    }
    return counts + " " + figures() + (first_error.empty() ? "" : " first_error: " + first_error);
  }

 private:
  std::string figures() const {
    auto sorted = seconds;
    std::sort(sorted.begin(), sorted.end());
    double sum = 0;
    for (double v : sorted) {
      sum += v;
    }
    auto at = [&](double q) {
      return sorted[std::min(sorted.size() - 1, static_cast<std::size_t>(q * static_cast<double>(sorted.size())))];
    };
    return PSTRING() << "wall_ms=" << wall * 1e3 << " mean_ms=" << sum / static_cast<double>(sorted.size()) * 1e3
                     << " p50_ms=" << at(0.5) * 1e3 << " p95_ms=" << at(0.95) * 1e3
                     << " max_ms=" << sorted.back() * 1e3;
  }
};

struct Options {
  std::string global_config;
  std::size_t server_index = 0;
  td::optional<tos::BlockSeqno> seqno;
  Rules rules = Rules::all();
  std::string control;
  std::size_t timing_samples = 400;
  std::size_t inflight = 16;
  std::size_t max_rows = ro_verify::kDefaultMaxTraversalRows;
};

int run(const Options& options) {
  auto r_config_text = td::read_file(options.global_config);
  if (r_config_text.is_error()) {
    std::printf("RO_LIVE_SETUP cannot read the global configuration: %s\n", r_config_text.error().to_string().c_str());
    return 2;
  }
  auto config_text = r_config_text.move_as_ok();
  auto r_json = td::json_decode(config_text.as_slice());
  if (r_json.is_error() || r_json.ok().type() != td::JsonValue::Type::Object) {
    std::printf("RO_LIVE_SETUP the global configuration is not a JSON object\n");
    return 2;
  }
  auto json = r_json.move_as_ok();
  tos::tos_api::liteclient_config_global global;
  auto parsed = tos::tos_api::from_json(global, json.get_object());
  if (parsed.is_error()) {
    std::printf("RO_LIVE_SETUP cannot parse the global configuration: %s\n", parsed.to_string().c_str());
    return 2;
  }
  auto r_servers = liteclient::LiteServerConfig::parse_global_config(global);
  if (r_servers.is_error() || options.server_index >= r_servers.ok().size()) {
    std::printf("RO_LIVE_SETUP no lite server with index %zu in the global configuration\n", options.server_index);
    return 2;
  }
  auto servers = r_servers.move_as_ok();

  td::actor::Scheduler scheduler({2});
  Link link{scheduler, servers[options.server_index]};
  Report report;
  const Rules rules = options.rules;

  // ---- fix the block -------------------------------------------------------------------
  auto info_answer =
      link.ask(tos::serialize_tl_object(tos::create_tl_object<tos::lite_api::liteServer_getMasterchainInfo>(), true));
  if (!info_answer.ok()) {
    std::printf("RO_LIVE_SETUP getMasterchainInfo failed: %s\n", info_answer.describe().c_str());
    return 2;
  }
  auto r_info = tos::fetch_tl_object<tos::lite_api::liteServer_masterchainInfo>(info_answer.data.clone(), true);
  if (r_info.is_error()) {
    std::printf("RO_LIVE_SETUP cannot parse masterchainInfo\n");
    return 2;
  }
  auto info = r_info.move_as_ok();
  const tos::BlockIdExt head = tos::create_block_id(info->last_);
  const tos::ZeroStateIdExt zero_state = tos::create_zero_state_id(info->init_);
  tos::BlockIdExt block = head;
  if (options.seqno) {
    auto r_id = parse_header_id(link.ask(lookup_query(options.seqno.value())));
    if (r_id.is_error()) {
      std::printf("RO_LIVE_SETUP lookupBlock(%u) failed: %s\n", options.seqno.value(),
                  r_id.error().to_string().c_str());
      return 2;
    }
    block = r_id.move_as_ok();
    // The first answer decides which block everything else is read from, so it is checked
    // against the request before it is trusted.
    report.check(
        "fixed-block-matches-the-requested-height",
        block.is_masterchain() && block.shard_full().shard == tos::shardIdAll && block.seqno() == options.seqno.value(),
        block.to_str());
  }
  std::printf("RO_LIVE_BLOCK fixed=%s head_at_start=%u\n", block.to_str().c_str(), head.seqno());

  // ---- the configuration answer --------------------------------------------------------
  auto config_answer = link.ask(config_query(block, {34}));
  auto r_config = parse_config(config_answer);
  if (r_config.is_error()) {
    std::printf("RO_LIVE_SETUP getConfigParams failed: %s\n", r_config.error().to_string().c_str());
    return 2;
  }
  const auto config_reply = r_config.move_as_ok();
  auto r_header = ro_verify::read_stats_header_from_config_reply(block, config_reply, rules);
  report.check("config-proof-gives-the-statistics-header", r_header.is_ok(),
               r_header.is_error() ? r_header.error().to_string()
                                   : PSTRING() << "encoding=" << ro_verify::stats_encoding_name(r_header.ok().encoding)
                                               << " flags=" << r_header.ok().flags << " tag=" << r_header.ok().tag
                                               << " dict_empty=" << r_header.ok().dict_empty
                                               << " gen_utime=" << r_header.ok().gen_utime
                                               << " state_proof_bytes=" << config_reply.state_proof.size()
                                               << " config_proof_bytes=" << config_reply.config_proof.size());
  auto r_members = ro_verify::read_cp34_members(block, config_reply);
  report.check("config-proof-gives-the-members", r_members.is_ok() && !r_members.ok().empty(),
               r_members.is_error() ? r_members.error().to_string() : PSTRING() << "members=" << r_members.ok().size());
  if (r_header.is_error() || r_members.is_error()) {
    return 1;
  }
  const auto members = r_members.move_as_ok();
  for (const auto& member : members) {
    std::printf("RO_LIVE_MEMBER validator_id=%s weight=%llu\n", member.validator_id.to_hex().c_str(),
                static_cast<unsigned long long>(member.weight));
  }
  if (r_header.ok().encoding != ro_verify::StatsEncoding::Ordinary) {
    report.note("statistics", "the fixed block does not carry ordinary statistics; point lookups are skipped");
    link.close();
    std::printf("RO_LIVE_SUMMARY cases=%d failed=%zu skipped=%d\n", report.total, report.failed.size(), report.skipped);
    return report.failed.empty() ? 0 : 1;
  }

  // ---- full traversals, ending on the answer's own complete field ----------------------
  int first_page_count = -1;
  bool first_page_complete = false;
  ro_verify::StatsFetcher fetch = [&](int mode, int limit, const td::Bits256& start_after) {
    auto reply = parse_stats(link.ask(stats_query(block, mode, limit, start_after)));
    if (reply.is_ok() && mode == 0 && limit == 1) {
      first_page_count = reply.ok().count;
      first_page_complete = reply.ok().complete;
    }
    return reply;
  };
  // Both traversals stay in memory until the end of the run, each within the row budget.
  ro_verify::TraversalLimits limits;
  limits.max_rows = options.max_rows;
  std::printf("RO_LIVE_BUDGET each traversal retains at most %zu rows\n", limits.max_rows);
  auto r_full = ro_verify::traverse_all(block, fetch, 1000, rules, limits);
  auto r_single = ro_verify::traverse_all(block, fetch, 1, rules, limits);
  report.check("traversal-1000-per-page", r_full.is_ok(),
               r_full.is_error() ? r_full.error().to_string()
                                 : PSTRING() << "rows=" << r_full.ok().rows.size() << " pages=" << r_full.ok().pages);
  if (r_full.is_error()) {
    return 1;
  }
  const auto& rows = r_full.ok().rows;
  std::string flags;
  if (r_single.is_ok()) {
    for (bool flag : r_single.ok().complete_flags) {
      flags += flag ? 'T' : 'F';
    }
  }
  report.check(
      "traversal-1-per-page-equals-1000-per-page",
      r_single.is_ok() && r_single.ok().rows == rows && r_single.ok().pages == static_cast<int>(rows.size()) + 1,
      r_single.is_error() ? r_single.error().to_string()
                          : PSTRING() << "rows=" << r_single.ok().rows.size() << " pages=" << r_single.ok().pages
                                      << " complete_flags=" << flags);
  const bool zero_key_present = !rows.empty() && rows.front().first.is_zero();
  std::printf("RO_LIVE_ZERO_KEY present=%d rows=%zu first_page_of_one: count=%d complete=%d\n", zero_key_present,
              rows.size(), first_page_count, first_page_complete);
  if (zero_key_present && rows.size() > 1) {
    // The situation a zero-cursor reader gets wrong: first row is the zero key, more follow.
    report.check("zero-key-first-page-is-not-complete", first_page_count == 1 && !first_page_complete);
  } else {
    report.note("zero-key-first-page", "not exercised: the dictionary does not start with the zero key and continue");
  }
  for (const auto& row : rows) {
    std::printf("RO_LIVE_ROW key=%s mc_total=%llu mc_updated=%u shard_total=%llu shard_updated=%u\n",
                row.first.to_hex().c_str(), static_cast<unsigned long long>(row.second.mc_blocks.total),
                row.second.mc_blocks.last_updated, static_cast<unsigned long long>(row.second.shard_blocks.total),
                row.second.shard_blocks.last_updated);
  }

  // ---- point lookups -------------------------------------------------------------------
  std::map<td::Bits256, ro_verify::CreatorRow, KeyLess> by_key;
  for (const auto& row : rows) {
    by_key.emplace(row.first, row.second);
  }
  std::set<td::Bits256, KeyLess> probes;
  for (const auto& member : members) {
    probes.insert(member.validator_id);
  }
  for (const auto& row : rows) {
    probes.insert(row.first);
    td::Bits256 next = row.first;
    if (increment(next)) {
      probes.insert(next);
    }
    td::Bits256 prev = row.first;
    if (decrement(prev)) {
      probes.insert(prev);
    }
  }
  probes.insert(td::Bits256::zero());
  td::Bits256 all_ones;
  all_ones.set_ones();
  probes.insert(all_ones);
  td::Bits256 middle = td::Bits256::zero();
  middle.data()[0] = 0x80;
  probes.insert(middle);

  {
    auto sample = stats_query(block, 3, 1, members.front().validator_id);
    std::printf("RO_LIVE_WIRE point lookup request, first 12 bytes (constructor, mode): %s\n",
                td::hex_encode(sample.as_slice().truncate(12)).c_str());
  }

  std::map<Outcome, int> outcomes;
  std::size_t mismatches = 0;
  std::size_t member_hits = 0;
  std::size_t member_absent = 0;
  std::string first_mismatch;
  std::size_t min_data = SIZE_MAX, max_data = 0, min_state = SIZE_MAX, max_state = 0, total_bytes = 0;
  for (const auto& key : probes) {
    auto answer = link.ask(stats_query(block, 3, 1, key));
    auto r_reply = parse_stats(answer);
    std::string got;
    bool ok = false;
    if (r_reply.is_error()) {
      got = r_reply.error().to_string();
    } else {
      const auto& reply = r_reply.ok();
      min_data = std::min(min_data, reply.data_proof.size());
      max_data = std::max(max_data, reply.data_proof.size());
      min_state = std::min(min_state, reply.state_proof.size());
      max_state = std::max(max_state, reply.state_proof.size());
      total_bytes += reply.data_proof.size() + reply.state_proof.size();
      auto r_lookup = ro_verify::classify_point_lookup(block, reply, key, rules);
      if (r_lookup.is_error()) {
        got = r_lookup.error().to_string();
      } else {
        const auto& lookup = r_lookup.ok();
        outcomes[lookup.outcome]++;
        got = ro_verify::outcome_name(lookup.outcome);
        auto exact = by_key.find(key);
        auto after = by_key.upper_bound(key);
        if (exact != by_key.end()) {
          ok = lookup.outcome == Outcome::Hit && lookup.row == exact->second && reply.mode == 3 && reply.count == 1 &&
               !reply.complete && reply.id == block;
        } else if (after != by_key.end()) {
          ok = lookup.outcome == Outcome::AbsentWithSuccessor && lookup.successor == after->first && reply.count == 1 &&
               !reply.complete && reply.id == block;
        } else {
          ok = lookup.outcome == Outcome::AbsentNoSuccessor && reply.count == 0 && reply.complete && reply.id == block;
        }
      }
    }
    const bool is_member = std::any_of(members.begin(), members.end(),
                                       [&](const ro_verify::ValidatorMember& m) { return m.validator_id == key; });
    if (is_member) {
      (by_key.count(key) ? member_hits : member_absent)++;
      std::printf("RO_LIVE_POINT member=%s sent_mode=3 limit=1 result=%s %s\n", key.to_hex().c_str(), got.c_str(),
                  ok ? "agrees-with-traversal" : "DISAGREES");
    }
    if (!ok) {
      ++mismatches;
      if (first_mismatch.empty()) {
        first_mismatch = PSTRING() << "key " << key.to_hex() << " : " << got;
      }
    }
  }
  report.check("point-lookups-agree-with-traversal", mismatches == 0,
               PSTRING() << "probes=" << probes.size() << " hit=" << outcomes[Outcome::Hit]
                         << " absent_with_successor=" << outcomes[Outcome::AbsentWithSuccessor]
                         << " absent_no_successor=" << outcomes[Outcome::AbsentNoSuccessor] << " member_hits="
                         << member_hits << " member_absent=" << member_absent << " mismatches=" << mismatches
                         << (first_mismatch.empty() ? "" : " first: ") << first_mismatch);
  report.check("all-three-outcomes-exercised", outcomes[Outcome::Hit] > 0 &&
                                                   outcomes[Outcome::AbsentWithSuccessor] > 0 &&
                                                   outcomes[Outcome::AbsentNoSuccessor] > 0);
  std::printf(
      "RO_LIVE_SIZES point lookup: state_proof_bytes=%zu..%zu data_proof_bytes=%zu..%zu total_bytes=%zu "
      "over %zu lookups\n",
      min_state, max_state, min_data, max_data, total_bytes, probes.size());

  // ---- counter-example: the same hit keys with mode 1 ----------------------------------
  {
    std::size_t skipped = 0;
    std::size_t returned_same = 0;
    std::size_t failures = 0;
    for (const auto& row : rows) {
      auto r_reply = parse_stats(link.ask(stats_query(block, 1, 1, row.first)));
      if (r_reply.is_error()) {
        ++failures;
        continue;
      }
      auto r_page = ro_verify::verify_stats_page(block, r_reply.ok(), 1, 1, row.first, rules);
      if (r_page.is_error() || r_reply.ok().mode != 1) {
        ++failures;
      } else if (!r_page.ok().rows.empty() && r_page.ok().rows[0].first == row.first) {
        ++returned_same;
      } else {
        ++skipped;
      }
    }
    report.check("mode-1-skips-every-exact-hit", failures == 0 && returned_same == 0 && skipped == rows.size(),
                 PSTRING() << "hit_keys=" << rows.size() << " skipped=" << skipped << " returned_same=" << returned_same
                           << " failures=" << failures);
  }

  // ---- block ids after the head has moved ----------------------------------------------
  {
    tos::BlockSeqno head_now = head.seqno();
    const double deadline = td::Time::now() + 20;
    while (head_now <= block.seqno() && td::Time::now() < deadline) {
      auto answer = link.ask(
          tos::serialize_tl_object(tos::create_tl_object<tos::lite_api::liteServer_getMasterchainInfo>(), true));
      if (answer.ok()) {
        auto r_now = tos::fetch_tl_object<tos::lite_api::liteServer_masterchainInfo>(answer.data.clone(), true);
        if (r_now.is_ok()) {
          head_now = tos::create_block_id(r_now.ok()->last_).seqno();
        }
      }
    }
    auto r_lookup_id = parse_header_id(link.ask(lookup_query(block.seqno())));
    auto r_config_again = parse_config(link.ask(config_query(block, {34})));
    auto r_stats_again = parse_stats(link.ask(stats_query(block, 3, 1, members.front().validator_id)));
    std::printf("RO_LIVE_IDS head_now=%u fixed=%s\n", head_now, block.to_str().c_str());
    std::printf("RO_LIVE_IDS lookupBlock      -> %s\n",
                r_lookup_id.is_ok() ? r_lookup_id.ok().to_str().c_str() : r_lookup_id.error().to_string().c_str());
    std::printf("RO_LIVE_IDS getConfigParams  -> %s\n", r_config_again.is_ok()
                                                            ? r_config_again.ok().id.to_str().c_str()
                                                            : r_config_again.error().to_string().c_str());
    std::printf("RO_LIVE_IDS getValidatorStats-> %s\n", r_stats_again.is_ok()
                                                            ? r_stats_again.ok().id.to_str().c_str()
                                                            : r_stats_again.error().to_string().c_str());
    report.check("three-queries-return-the-fixed-block-after-the-head-moved",
                 head_now > block.seqno() && r_lookup_id.is_ok() && r_lookup_id.ok() == block &&
                     r_config_again.is_ok() && r_config_again.ok().id == block && r_stats_again.is_ok() &&
                     r_stats_again.ok().id == block,
                 PSTRING() << "head_now=" << head_now);
  }

  // ---- seqno 0 --------------------------------------------------------------------------
  {
    const tos::BlockIdExt zero_block{tos::masterchainId, tos::shardIdAll, 0, zero_state.root_hash,
                                     zero_state.file_hash};
    std::printf("RO_LIVE_SEQNO0 zero state id from getMasterchainInfo: %s\n", zero_block.to_str().c_str());
    auto lookup_answer = link.ask(lookup_query(0));
    auto r_id = parse_header_id(lookup_answer);
    std::printf("RO_LIVE_SEQNO0 lookupBlock(seqno=0)       -> %s%s\n", lookup_answer.describe().c_str(),
                r_id.is_ok() ? (" id=" + r_id.ok().to_str()).c_str() : "");
    auto config0 = link.ask(config_query(zero_block, {34}));
    std::printf("RO_LIVE_SEQNO0 getConfigParams(zero,[34]) -> %s\n", config0.describe().c_str());
    if (config0.ok()) {
      auto r_reply = parse_config(config0);
      if (r_reply.is_ok()) {
        auto r_zero_header = ro_verify::read_stats_header_from_config_reply(zero_block, r_reply.ok());
        std::printf("RO_LIVE_SEQNO0   verification of that answer: %s\n",
                    r_zero_header.is_ok() ? ro_verify::stats_encoding_name(r_zero_header.ok().encoding)
                                          : r_zero_header.error().to_string().c_str());
      }
    }
    auto stats0 = link.ask(stats_query(zero_block, 3, 1, td::Bits256::zero()));
    std::printf("RO_LIVE_SEQNO0 getValidatorStats(zero)    -> %s\n", stats0.describe().c_str());
    if (stats0.ok()) {
      auto r_reply = parse_stats(stats0);
      if (r_reply.is_ok()) {
        auto r_lookup = ro_verify::classify_point_lookup(zero_block, r_reply.ok(), td::Bits256::zero());
        std::printf(
            "RO_LIVE_SEQNO0   verification of that answer: %s\n",
            r_lookup.is_ok() ? ro_verify::outcome_name(r_lookup.ok().outcome) : r_lookup.error().to_string().c_str());
      }
    }
  }

  // ---- round-trip timing on this network ------------------------------------------------
  {
    std::vector<td::Bits256> keys(probes.begin(), probes.end());
    auto measure = [&](std::size_t inflight) {
      std::vector<td::BufferSlice> queries;
      for (std::size_t i = 0; i < options.timing_samples; i++) {
        queries.push_back(stats_query(block, 3, 1, keys[i % keys.size()]));
      }
      Timing timing;
      timing.requested = queries.size();
      const double started = td::Time::now();
      auto answers = link.ask_many(std::move(queries), inflight);
      timing.wall = td::Time::now() - started;
      for (const auto& answer : answers) {
        if (answer.ok()) {
          timing.seconds.push_back(answer.seconds);
        } else {
          ++timing.errors;
          if (timing.first_error.empty()) {
            timing.first_error = answer.describe();
          }
        }
      }
      return timing;
    };
    // Each sample runs from handing the query to the client until its answer arrives. The
    // same block is asked every time, so the server's state for it is warm after the first.
    // A run is a case of its own: figures over the answered samples alone would hide the
    // failed ones, so any failed query fails the run, and a run of no samples is skipped.
    auto run_timing = [&](const std::string& name, std::size_t inflight) {
      const Timing timing = measure(inflight);
      const std::string summary = timing.summary();
      std::printf("RO_LIVE_TIMING point lookup, %zu in flight: %s\n", inflight, summary.c_str());
      switch (timing.verdict()) {
        case ro_timing::Verdict::Passed:
          report.check(name, true, summary);
          break;
        case ro_timing::Verdict::Failed:
          report.check(name, false, summary);
          break;
        case ro_timing::Verdict::Skipped:
          report.skip(name, summary);
          break;
      }
    };
    run_timing("timing-one-in-flight", 1);
    run_timing("timing-several-in-flight", options.inflight);
  }

  link.close();
  std::printf("RO_LIVE_SUMMARY cases=%d failed=%zu skipped=%d%s\n", report.total, report.failed.size(), report.skipped,
              options.control.empty() ? "" : (" control=" + options.control).c_str());
  for (const auto& name : report.failed) {
    std::printf("RO_LIVE_FAILED %s\n", name.c_str());
  }
  return report.failed.empty() ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  SET_VERBOSITY_LEVEL(verbosity_WARNING);
  Options options;
  td::OptionParser p;
  p.set_description("Read-only check of creator-statistics point lookups against a lite server");
  p.add_option('C', "global-config", "global configuration file listing the lite servers",
               [&](td::Slice arg) { options.global_config = arg.str(); });
  p.add_checked_option('i', "server-index", "index of the lite server in the configuration (default 0)",
                       [&](td::Slice arg) -> td::Status {
                         TRY_RESULT_ASSIGN(options.server_index, td::to_integer_safe<std::size_t>(arg));
                         return td::Status::OK();
                       });
  p.add_checked_option('s', "seqno", "masterchain height to fix (default: the server's head)",
                       [&](td::Slice arg) -> td::Status {
                         TRY_RESULT(seqno, td::to_integer_safe<tos::BlockSeqno>(arg));
                         options.seqno = seqno;
                         return td::Status::OK();
                       });
  p.add_checked_option('\0', "max-rows",
                       PSLICE() << "most rows one traversal may retain; a larger dictionary fails the traversal "
                                   "(default "
                                << ro_verify::kDefaultMaxTraversalRows << ")",
                       [&](td::Slice arg) -> td::Status {
                         TRY_RESULT_ASSIGN(options.max_rows, td::to_integer_safe<std::size_t>(arg));
                         if (options.max_rows == 0) {
                           return td::Status::Error("max-rows must be positive");
                         }
                         return td::Status::OK();
                       });
  p.add_checked_option('n', "timing-samples",
                       "point lookups per timing run; 0 skips the timing runs and reports them as skipped "
                       "(default 400)",
                       [&](td::Slice arg) -> td::Status {
                         TRY_RESULT_ASSIGN(options.timing_samples, td::to_integer_safe<std::size_t>(arg));
                         return td::Status::OK();
                       });
  p.add_checked_option('j', "inflight", "queries in flight in the concurrent timing run (default 16)",
                       [&](td::Slice arg) -> td::Status {
                         TRY_RESULT_ASSIGN(options.inflight, td::to_integer_safe<std::size_t>(arg));
                         if (options.inflight == 0) {
                           return td::Status::Error("inflight must be positive");
                         }
                         return td::Status::OK();
                       });
  p.add_checked_option(
      '\0', "control",
      "switch off one of allow-equal, key-copy, branch-first, real-complete; the run is then expected to fail",
      [&](td::Slice arg) -> td::Status {
        ro_verify::Rule rule;
        if (!ro_verify::parse_rule(arg, rule)) {
          return td::Status::Error(PSLICE() << "unknown rule " << arg);
        }
        // A healthy server never sends a wrong block id, contradictory
        // metadata or a substituted proof, so switching those rules off
        // changes nothing here and would show nothing. Only the rules
        // whose absence an honest answer exposes are accepted; the others
        // are exercised by the in-process cases, which construct the bad
        // answers.
        if (rule != ro_verify::Rule::AllowEqual && rule != ro_verify::Rule::KeyCopy &&
            rule != ro_verify::Rule::BranchFirst && rule != ro_verify::Rule::RealComplete) {
          return td::Status::Error(PSLICE() << "rule " << arg
                                            << " cannot be shown against a live server; the live controls are "
                                               "allow-equal, key-copy, branch-first and real-complete");
        }
        options.rules = options.rules.without(rule);
        options.control = arg.str();
        return td::Status::OK();
      });
  auto status = p.run(argc, argv);
  if (status.is_error() || options.global_config.empty()) {
    std::printf(
        "usage: %s -C <global-config.json> [-i index] [-s seqno] [--max-rows rows] [-n timing-samples] "
        "[-j inflight] [--control rule]\n",
        argv[0]);
    return 2;
  }
  return run(options);
}
