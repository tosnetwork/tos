/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
// Capacity trial for a block-production reader: one configuration answer and one statistics
// point lookup per ConfigParam 34 member, against a large historical dictionary.
//
// Everything is synthetic and in-process. The trial measures the size of the answers and the
// cost of verifying them from their serialized bytes. It does not measure a node: the
// answers are built from a state held in memory, so the time to build them says nothing
// about a server that reads its state from disk. Its parameters are printed before anything
// is measured.
//
// The trial is also a check: every classification must agree with what was put into the
// dictionary, or it exits with a failure.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "ro-interfaces/creator-stats-proof.h"
#include "ro-interfaces/synthetic-mc-state.h"
#include "td/utils/OptionParser.h"
#include "td/utils/misc.h"
#include "vm/dict.h"

namespace {

using Clock = std::chrono::steady_clock;

double seconds_since(Clock::time_point start) {
  return std::chrono::duration<double>(Clock::now() - start).count();
}

class Xorshift {
 public:
  explicit Xorshift(td::uint64 seed) : state_(seed ? seed : 1) {
  }
  td::uint64 next() {
    state_ ^= state_ << 13;
    state_ ^= state_ >> 7;
    state_ ^= state_ << 17;
    return state_;
  }
  td::Bits256 key() {
    td::Bits256 res;
    for (int i = 0; i < 32; i++) {
      res.data()[i] = static_cast<unsigned char>(next() >> 24);
    }
    return res;
  }

 private:
  td::uint64 state_;
};

struct Distribution {
  std::vector<double> values;
  void add(double v) {
    values.push_back(v);
  }
  double sum() const {
    double total = 0;
    for (double v : values) {
      total += v;
    }
    return total;
  }
  double at(double q) const {
    auto sorted = values;
    std::sort(sorted.begin(), sorted.end());
    return sorted[std::min(sorted.size() - 1, static_cast<std::size_t>(q * static_cast<double>(sorted.size())))];
  }
  std::string bytes() const {
    auto whole = [&](double q) { return static_cast<td::uint64>(at(q)); };
    return PSTRING() << "min=" << whole(0) << " p50=" << whole(0.5) << " p95=" << whole(0.95) << " max=" << whole(1)
                     << " sum=" << static_cast<td::uint64>(sum());
  }
  std::string micros() const {
    return PSTRING() << "mean_us=" << sum() / static_cast<double>(values.size()) * 1e6 << " p50_us=" << at(0.5) * 1e6
                     << " p95_us=" << at(0.95) * 1e6 << " max_us=" << at(1) * 1e6 << " total_ms=" << sum() * 1e3;
  }
};

struct Params {
  std::size_t members = 1000;
  std::size_t rows = 100000;
  std::size_t hit_percent = 90;
  std::size_t blocks = 4;
  td::uint64 seed = 20261223;
};

struct BlockData {
  ro_synth::ChainPoint point;
  std::map<std::string, ro_verify::CreatorRow> member_rows;
  ro_verify::ConfigReply config;
  std::vector<ro_verify::StatsReply> answers;
};

template <class T>
T must(td::Result<T> res, const char* what) {
  if (res.is_error()) {
    std::printf("RO_CAPACITY_FAILURE %s : %s\n", what, res.error().to_string().c_str());
    std::exit(1);
  }
  return res.move_as_ok();
}

std::string key_of(const td::Bits256& key) {
  return key.as_slice().str();
}

// Verifies one block's whole answer set from bytes. Fails if the proven member list is not
// the one the state was built with, or if any classification disagrees with what the
// dictionary was built from.
td::Status verify_block(const BlockData& block, const std::vector<ro_verify::ValidatorMember>& members,
                        Distribution* per_lookup, double* config_seconds, std::size_t* hits, std::size_t* absent) {
  auto started = Clock::now();
  TRY_RESULT(header, ro_verify::read_stats_header_from_config_reply(block.point.id, block.config));
  TRY_RESULT(proven_members, ro_verify::read_cp34_members(block.point.id, block.config));
  if (config_seconds) {
    *config_seconds = seconds_since(started);
  }
  if (header.encoding != ro_verify::StatsEncoding::Ordinary) {
    return td::Status::Error("the configuration proof does not show ordinary statistics");
  }
  if (proven_members.size() != members.size()) {
    return td::Status::Error(PSLICE() << "the configuration proof shows " << proven_members.size() << " members");
  }
  // The decoder may order members differently from the dictionary index; lookups are matched
  // by identity.
  std::map<std::string, std::size_t> index_of;
  for (std::size_t i = 0; i < members.size(); i++) {
    index_of.emplace(key_of(members[i].validator_id), i);
  }
  std::size_t seen = 0;
  for (const auto& proven : proven_members) {
    auto found = index_of.find(key_of(proven.validator_id));
    if (found == index_of.end() || proven.weight != members[found->second].weight) {
      return td::Status::Error("the configuration proof shows a member that was not put into the set");
    }
    ++seen;
    const auto& answer = block.answers[found->second];
    auto lookup_started = Clock::now();
    auto res = ro_verify::classify_point_lookup(block.point.id, answer, proven.validator_id);
    if (per_lookup) {
      per_lookup->add(seconds_since(lookup_started));
    }
    if (res.is_error()) {
      return res.move_as_error();
    }
    auto expected = block.member_rows.find(found->first);
    if (expected != block.member_rows.end()) {
      if (!(res.ok().outcome == ro_verify::Outcome::Hit && res.ok().row == expected->second)) {
        return td::Status::Error(PSLICE() << "member " << proven.validator_id.to_hex() << " is not the expected hit");
      }
      if (hits) {
        ++*hits;
      }
    } else {
      if (res.ok().outcome == ro_verify::Outcome::Hit) {
        return td::Status::Error(PSLICE() << "member " << proven.validator_id.to_hex() << " has no row but hit");
      }
      if (absent) {
        ++*absent;
      }
    }
  }
  if (seen != members.size()) {
    return td::Status::Error("not every member was looked up");
  }
  return td::Status::OK();
}

int run(const Params& params) {
  const std::size_t hit_members = params.members * params.hit_percent / 100;
  if (params.members == 0 || params.blocks == 0 || params.hit_percent > 100 || params.rows < hit_members + 1) {
    std::printf("RO_CAPACITY_FAILURE the dictionary must hold at least the hit members and the zero key\n");
    return 2;
  }
  std::printf("RO_CAPACITY_FIXED members=%zu (post-quantum descriptors, 1312-byte public keys)\n", params.members);
  std::printf("RO_CAPACITY_FIXED dictionary_rows=%zu (zero key + %zu member rows + uniformly random historical keys)\n",
              params.rows, hit_members);
  std::printf("RO_CAPACITY_FIXED hit_ratio=%zu%% (%zu members have a row, %zu have none)\n", params.hit_percent,
              hit_members, params.members - hit_members);
  std::printf("RO_CAPACITY_FIXED concurrent_blocks=%zu (consecutive states sharing all but 64 updated rows)\n",
              params.blocks);
  std::printf(
      "RO_CAPACITY_FIXED cold = first verification pass over a block's serialized answers in this process; "
      "warm = second pass over the same bytes. The verifier keeps nothing between calls and there is no "
      "product cache, so warm only means allocator and processor caches are primed.\n");
  std::printf(
      "RO_CAPACITY_FIXED verify timing starts with the serialized answer and ends with the classification: "
      "both proofs deserialized, header proof checked against the block id, state hash compared, statistics "
      "header parsed, lookup replayed, row decoded.\n");
  std::printf(
      "RO_CAPACITY_FIXED build timing covers producing a serialized answer from a state held in memory; it "
      "is not a measurement of a node.\n");
  std::printf("RO_CAPACITY_FIXED seed=%llu\n", static_cast<unsigned long long>(params.seed));

  Xorshift rng{params.seed};
  // Equal weights that sum to 2^60, well inside the protocol's cap on total weight.
  const td::uint64 member_weight = (td::uint64{1} << 60) / params.members;
  std::vector<ro_verify::ValidatorMember> members;
  for (std::size_t i = 0; i < params.members; i++) {
    members.push_back(ro_verify::ValidatorMember{rng.key(), member_weight});
  }

  auto started = Clock::now();
  vm::Dictionary dict{256};
  auto put = [&](vm::Dictionary& target, const td::Bits256& key, const ro_verify::CreatorRow& row,
                 vm::Dictionary::SetMode mode) {
    vm::CellBuilder cb;
    if (!(ro_synth::store_creator_row(cb, row) && target.set_builder(key, cb, mode))) {
      std::printf("RO_CAPACITY_FAILURE cannot store a statistics row\n");
      std::exit(1);
    }
  };
  std::map<std::string, ro_verify::CreatorRow> member_rows;
  put(dict, td::Bits256::zero(), ro_synth::sample_row(0), vm::Dictionary::SetMode::Add);
  for (std::size_t i = 0; i < hit_members; i++) {
    auto row = ro_synth::sample_row(i + 1);
    put(dict, members[i].validator_id, row, vm::Dictionary::SetMode::Add);
    member_rows.emplace(key_of(members[i].validator_id), row);
  }
  for (std::size_t i = hit_members + 1; i < params.rows; i++) {
    put(dict, rng.key(), ro_synth::sample_row(i), vm::Dictionary::SetMode::Add);
  }
  std::printf("RO_CAPACITY_SETUP dictionary built in %.1f s\n", seconds_since(started));

  std::vector<BlockData> blocks(params.blocks);
  Distribution build_lookup;
  double build_config = 0;
  for (std::size_t b = 0; b < params.blocks; b++) {
    if (b > 0) {
      // A later block: some creators have produced more.
      for (std::size_t j = 0; j < 64 && j < hit_members; j++) {
        const auto& id = members[(b * 131 + j * 7) % hit_members].validator_id;
        auto& row = member_rows[key_of(id)];
        row.mc_blocks.total += 1;
        row.mc_blocks.last_updated += 1;
        put(dict, id, row, vm::Dictionary::SetMode::Replace);
      }
    }
    ro_synth::StateSpec spec;
    spec.seqno = static_cast<td::uint32>(5000 + b);
    spec.gen_utime = static_cast<td::uint32>(1798000000 + b);
    spec.ordinary_dict_root = dict.get_root_cell();
    spec.cp34 = members;
    spec.key_seed = params.seed;
    auto& block = blocks[b];
    block.point = must(ro_synth::build_chain_point(spec), "state");
    block.member_rows = member_rows;
    auto config_started = Clock::now();
    block.config = must(ro_synth::serve_config_params(block.point, {34}), "configuration answer");
    build_config += seconds_since(config_started);
    for (const auto& member : members) {
      auto lookup_started = Clock::now();
      block.answers.push_back(
          must(ro_synth::serve_validator_stats(block.point, 3, 1, member.validator_id), "statistics answer"));
      build_lookup.add(seconds_since(lookup_started));
    }
  }

  // ---- sizes ------------------------------------------------------------------------------
  const auto& first = blocks[0];
  Distribution data_bytes;
  Distribution header_bytes;
  for (const auto& answer : first.answers) {
    data_bytes.add(static_cast<double>(answer.data_proof.size()));
    header_bytes.add(static_cast<double>(answer.state_proof.size()));
  }
  const std::size_t config_bytes = first.config.state_proof.size() + first.config.config_proof.size();
  const auto lookup_bytes = static_cast<std::size_t>(data_bytes.sum() + header_bytes.sum());
  std::printf("RO_CAPACITY_SIZE configuration answer: state_proof_bytes=%zu config_proof_bytes=%zu\n",
              first.config.state_proof.size(), first.config.config_proof.size());
  std::printf("RO_CAPACITY_SIZE statistics data proof bytes per lookup: %s\n", data_bytes.bytes().c_str());
  std::printf(
      "RO_CAPACITY_SIZE statistics state proof bytes per lookup: %s (the same header proof in every answer; "
      "a real block header is larger than this synthetic one)\n",
      header_bytes.bytes().c_str());
  std::printf("RO_CAPACITY_SIZE cumulative bytes for one block: configuration=%zu + %zu lookups=%zu -> total=%zu\n",
              config_bytes, first.answers.size(), lookup_bytes, config_bytes + lookup_bytes);

  // ---- verification, one block --------------------------------------------------------------
  for (const char* pass : {"cold", "warm"}) {
    Distribution per_lookup;
    double config_seconds = 0;
    std::size_t hits = 0;
    std::size_t absent = 0;
    auto pass_started = Clock::now();
    auto status = verify_block(first, members, &per_lookup, &config_seconds, &hits, &absent);
    const double wall = seconds_since(pass_started);
    if (status.is_error() || hits != hit_members || absent != params.members - hit_members) {
      std::printf("RO_CAPACITY_FAILURE %s pass disagrees with the dictionary contents: %s hits=%zu absent=%zu\n", pass,
                  status.is_error() ? status.to_string().c_str() : "counts differ", hits, absent);
      return 1;
    }
    std::printf("RO_CAPACITY_VERIFY %s: configuration_ms=%.3f lookups: %s hits=%zu absent=%zu whole_block_ms=%.3f\n",
                pass, config_seconds * 1e3, per_lookup.micros().c_str(), hits, absent, wall * 1e3);
  }

  // ---- verification, several blocks at once -----------------------------------------------
  {
    std::vector<int> results(params.blocks, 0);
    std::vector<double> walls(params.blocks, 0);
    auto all_started = Clock::now();
    std::vector<std::thread> threads;
    for (std::size_t b = 0; b < params.blocks; b++) {
      threads.emplace_back([&, b] {
        auto thread_started = Clock::now();
        results[b] = verify_block(blocks[b], members, nullptr, nullptr, nullptr, nullptr).is_ok() ? 1 : 0;
        walls[b] = seconds_since(thread_started);
      });
    }
    for (auto& thread : threads) {
      thread.join();
    }
    const double wall = seconds_since(all_started);
    double slowest = 0;
    for (std::size_t b = 0; b < params.blocks; b++) {
      if (!results[b]) {
        std::printf("RO_CAPACITY_FAILURE concurrent verification of block %zu disagrees with the dictionary\n", b);
        return 1;
      }
      slowest = std::max(slowest, walls[b]);
    }
    std::printf("RO_CAPACITY_CONCURRENT blocks=%zu one thread each: wall_ms=%.3f slowest_block_ms=%.3f\n",
                params.blocks, wall * 1e3, slowest * 1e3);
  }

  // ---- for comparison: reading the same block by full traversal -----------------------------
  {
    std::size_t bytes = 0;
    ro_verify::StatsFetcher fetch = [&](int mode, int limit, const td::Bits256& start_after) {
      auto reply = ro_synth::serve_validator_stats(first.point, mode, limit, start_after);
      if (reply.is_ok()) {
        bytes += reply.ok().state_proof.size() + reply.ok().data_proof.size();
      }
      return reply;
    };
    auto traversal_started = Clock::now();
    // The trial built the dictionary itself, so its size is the budget.
    ro_verify::TraversalLimits limits;
    limits.max_rows = params.rows;
    auto traversal =
        must(ro_verify::traverse_all(first.point.id, fetch, 1000, ro_verify::Rules::all(), limits), "full traversal");
    std::printf(
        "RO_CAPACITY_COMPARE full traversal of the same block: rows=%zu pages=%d bytes=%zu "
        "build_and_verify_ms=%.1f\n",
        traversal.rows.size(), traversal.pages, bytes, seconds_since(traversal_started) * 1e3);
    if (traversal.rows.size() != params.rows) {
      std::printf("RO_CAPACITY_FAILURE the traversal returned %zu rows, the dictionary holds %zu\n",
                  traversal.rows.size(), params.rows);
      return 1;
    }
  }

  std::printf(
      "RO_CAPACITY_BUILD in-memory answer construction (not a node): configuration_ms=%.3f per block, "
      "lookups: %s\n",
      build_config / static_cast<double>(params.blocks) * 1e3, build_lookup.micros().c_str());
  std::printf("RO_CAPACITY_DONE ok\n");
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  Params params;
  td::OptionParser p;
  p.set_description("Synthetic capacity trial for per-member creator-statistics lookups");
  auto number = [&](char short_name, const char* name, const char* help, std::size_t* target) {
    p.add_checked_option(short_name, td::Slice(name), td::Slice(help), [target](td::Slice arg) -> td::Status {
      TRY_RESULT_ASSIGN(*target, td::to_integer_safe<std::size_t>(arg));
      return td::Status::OK();
    });
  };
  number('m', "members", "ConfigParam 34 members (default 1000)", &params.members);
  number('r', "rows", "rows in the statistics dictionary (default 100000)", &params.rows);
  number('p', "hit-percent", "share of members that have a row (default 90)", &params.hit_percent);
  number('b', "blocks", "blocks verified concurrently (default 4)", &params.blocks);
  p.add_checked_option('s', "seed", "seed of the generated keys", [&](td::Slice arg) -> td::Status {
    TRY_RESULT_ASSIGN(params.seed, td::to_integer_safe<td::uint64>(arg));
    return td::Status::OK();
  });
  if (p.run(argc, argv).is_error()) {
    std::printf("usage: %s [--members N] [--rows N] [--hit-percent N] [--blocks N] [--seed N]\n", argv[0]);
    return 2;
  }
  return run(params);
}
