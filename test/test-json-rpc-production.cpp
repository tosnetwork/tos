/*
    This file is part of TOS Blockchain source code.

    TOS Blockchain is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    Copyright 2025-2026 TOS Blockchain Teams
*/
// getBlockProduction, in three layers.
//
//   1. The functions that work on an answer's bytes, fed with states built cell
//      by cell (test/ro-interfaces) and held to an independent verifier and an
//      independent renderer written here.
//   2. The server, driven through its method table with a scripted backend in
//      place of the node: which queries it sends, what it does with answers
//      that are wrong, late or out of order, and what it keeps.
//   3. The stored vectors under test/json-rpc/vectors/block-production, which
//      a second implementation reads: they must be reproducible from the
//      synthetic states and must lead to the stored result on their own.
//
// `--write-vectors <dir>` rewrites the stored vectors instead of running tests.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "auto/tl/lite_api.hpp"
#include "block/block.h"
#include "common/errorcode.h"
#include "ro-interfaces/creator-stats-proof.h"
#include "ro-interfaces/synthetic-mc-state.h"
#include "td/actor/actor.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/base64.h"
#include "td/utils/filesystem.h"
#include "td/utils/misc.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "tl-utils/lite-utils.hpp"
#include "tos/lite-tl.hpp"
#include "vm/boc.h"
#include "vm/cells/CellSlice.h"
#include "vm/cells/MerkleProof.h"

#include "json-rpc-server-internal.h"
#include "json-rpc-server-production.h"
#include "json-rpc-server.h"

namespace {

namespace bp = tos::block_production;
using ro_synth::ChainPoint;
using ro_synth::key_from_hex;
using ro_synth::StateSpec;
using ro_synth::StatsKind;
using ro_verify::KeyedRow;

template <class T>
T must(td::Result<T> result, const char *what) {
  if (result.is_error()) {
    LOG(FATAL) << what << ": " << result.error();
  }
  return result.move_as_ok();
}

// ─── Independent expectations ───────────────────────────────────────────

struct ExpectedCounter {
  td::uint64 total;
  td::uint32 last_updated;
};
struct ExpectedRow {
  td::Bits256 id;
  td::uint64 weight;
  bool has_stats;
  ExpectedCounter mc;
  ExpectedCounter shard;
};

std::string lower_hex(td::Slice bytes) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  for (unsigned char c : bytes) {
    out.push_back(digits[c >> 4]);
    out.push_back(digits[c & 15]);
  }
  return out;
}

std::string decimal(unsigned long long value) {
  char buffer[32];
  std::snprintf(buffer, sizeof(buffer), "%llu", value);
  return buffer;
}

std::string reference_block_json(const tos::BlockIdExt &block) {
  return "{\"@type\":\"tos.blockIdExt\",\"workchain\":-1,\"shard\":\"-9223372036854775808\",\"seqno\":" +
         decimal(block.id.seqno) + ",\"root_hash\":\"" + td::base64_encode(block.root_hash.as_slice()) +
         "\",\"file_hash\":\"" + td::base64_encode(block.file_hash.as_slice()) + "\"}";
}

// The result written without any product code: its own ordering, its own
// number and hex writers.
std::string reference_result(const tos::BlockIdExt &block, td::uint32 utime, std::vector<ExpectedRow> rows) {
  std::sort(rows.begin(), rows.end(), [](const ExpectedRow &a, const ExpectedRow &b) {
    for (int i = 0; i < 32; i++) {
      const unsigned x = a.id.data()[i];
      const unsigned y = b.id.data()[i];
      if (x != y) {
        return x < y;
      }
    }
    return false;
  });
  std::string out =
      "{\"block\":" + reference_block_json(block) + ",\"block_utime\":" + decimal(utime) + ",\"validators\":[";
  for (std::size_t i = 0; i < rows.size(); i++) {
    const auto &row = rows[i];
    out += i == 0 ? "" : ",";
    out += "{\"validator_id\":\"" + lower_hex(row.id.as_slice()) + "\",\"weight\":\"" + decimal(row.weight) +
           "\",\"stats\":";
    if (row.has_stats) {
      out += "{\"mc_blocks\":{\"total\":\"" + decimal(row.mc.total) +
             "\",\"last_updated\":" + decimal(row.mc.last_updated) + "},\"shard_blocks\":{\"total\":\"" +
             decimal(row.shard.total) + "\",\"last_updated\":" + decimal(row.shard.last_updated) + "}}";
    } else {
      out += "null";
    }
    out += "}";
  }
  return out + "]}";
}

const ro_verify::CreatorRow *find_row(const std::vector<KeyedRow> &rows, const td::Bits256 &key) {
  for (const auto &row : rows) {
    if (row.first == key) {
      return &row.second;
    }
  }
  return nullptr;
}

// What the method must answer for a synthetic state, from its specification.
std::string expected_for(const ChainPoint &point, const StateSpec &spec) {
  std::vector<ExpectedRow> rows;
  for (const auto &member : spec.cp34) {
    ExpectedRow row{member.validator_id, member.weight, false, {0, 0}, {0, 0}};
    if (const auto *stats = find_row(spec.rows, member.validator_id)) {
      row.has_stats = true;
      row.mc = {stats->mc_blocks.total, stats->mc_blocks.last_updated};
      row.shard = {stats->shard_blocks.total, stats->shard_blocks.last_updated};
    }
    rows.push_back(row);
  }
  return reference_result(point.id, spec.gen_utime, std::move(rows));
}

// ─── Answers as the product receives them ───────────────────────────────

bp::ConfigAnswer as_answer(const ro_verify::ConfigReply &reply) {
  bp::ConfigAnswer answer;
  answer.mode = reply.mode;
  answer.id = reply.id;
  answer.state_proof = reply.state_proof;
  answer.config_proof = reply.config_proof;
  return answer;
}

bp::StatsAnswer as_answer(const ro_verify::StatsReply &reply) {
  bp::StatsAnswer answer;
  answer.mode = reply.mode;
  answer.id = reply.id;
  answer.count = reply.count;
  answer.complete = reply.complete;
  answer.state_proof = reply.state_proof;
  answer.data_proof = reply.data_proof;
  return answer;
}

ro_verify::ConfigReply config_reply(const ChainPoint &point) {
  return must(ro_synth::serve_config_params(point, {34}), "configuration answer");
}

ro_verify::StatsReply point_reply(const ChainPoint &point, const td::Bits256 &key) {
  return must(ro_synth::serve_validator_stats(point, 3, 1, key), "point lookup answer");
}

bool is_failure(const td::Status &status, bp::Failure failure) {
  return status.is_error() && status.code() == static_cast<int>(failure);
}

void visit_all(const td::Ref<vm::Cell> &cell) {
  vm::CellSlice cs = vm::load_cell_slice(cell);
  for (unsigned i = 0; i < cs.size_refs(); i++) {
    visit_all(cs.prefetch_ref(i));
  }
}

// A proof of `state_root` holding exactly the cells `reader` loads.
std::string proof_of(const td::Ref<vm::Cell> &state_root, const std::function<void(td::Ref<vm::Cell>)> &reader) {
  vm::MerkleProofBuilder builder{state_root};
  reader(builder.root());
  return must(builder.extract_proof_boc(), "extract proof").as_slice().str();
}

struct Keys {
  td::Bits256 zero = td::Bits256::zero();
  // An id with leading zero bytes.
  td::Bits256 low = key_from_hex("0000000000000000000000000000000000000000000000000000000000000a01");
  td::Bits256 a = key_from_hex("10");
  // differs from `a` in the last bit only
  td::Bits256 a_next = key_from_hex("1000000000000000000000000000000000000000000000000000000000000001");
  // two keys sharing their first 248 bits
  td::Bits256 p = key_from_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00");
  td::Bits256 p_next = key_from_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80");
  td::Bits256 high = key_from_hex("80");
  td::Bits256 max = key_from_hex("f0");
  td::Bits256 above_max = key_from_hex("ff");
};

ro_verify::CreatorRow row_of(td::uint64 mc_total, td::uint32 mc_time, td::uint64 shard_total, td::uint32 shard_time) {
  ro_verify::CreatorRow row;
  // The two decaying counters are filled with values no total equals, so a
  // reader that picked the wrong field would be seen.
  row.mc_blocks = ro_verify::Counters{mc_time, mc_total, 0x1111111111111111ULL, 0x2222222222222222ULL};
  row.shard_blocks = ro_verify::Counters{shard_time, shard_total, 0x3333333333333333ULL, 0x4444444444444444ULL};
  return row;
}

std::vector<KeyedRow> main_rows(const Keys &k) {
  return {
      {k.zero, row_of(900000, 1798000001, 1800000, 1798000002)},
      {k.low, row_of(1, 1798000003, 2, 1798000004)},
      {k.a, row_of(1234, 1798000005, 5678, 1798000006)},
      {k.a_next, row_of(77, 1798000007, 78, 1798000008)},
      // Totals no double holds exactly: above 2^53, across the signed 64-bit
      // boundary, and the largest value of the field.
      {k.p, row_of((1ULL << 53) + 1, 1798000009, (1ULL << 63) + 12345, 1798000010)},
      {k.p_next, row_of(0xffffffffffffffffULL, 1798000011, 0x7fffffffffffffffULL, 1798000012)},
      // One side that never produced anything keeps its own update time.
      {k.max, row_of(0, 1798000013, 42, 1798000014)},
  };
}

StateSpec main_spec(const Keys &k) {
  StateSpec spec;
  spec.seqno = 5000;
  spec.gen_utime = 1798005000;
  spec.rows = main_rows(k);
  // `high` and `above_max` have no row; `high` is followed by the row of
  // another member, `above_max` by nothing.
  spec.cp34 = {{k.p_next, 5}, {k.low, 1ULL << 60},     {k.high, 7},  {k.a, 3}, {k.above_max, 9},
               {k.max, 11},   {k.p, (1ULL << 53) + 1}, {k.a_next, 1}};
  return spec;
}

// ─── A scripted backend ─────────────────────────────────────────────────

td::BufferSlice lite_error(int code, td::Slice message) {
  return tos::create_serialize_tl_object<tos::lite_api::liteServer_error>(code, message.str());
}

// Answers the three queries from synthetic states. Everything a scenario
// changes is behind the mutex: the server calls in from scheduler threads.
class Backend {
 public:
  using Answer = td::Promise<td::BufferSlice>;

  void add(const ChainPoint &point) {
    std::lock_guard<std::mutex> guard(mutex_);
    // The block answered for a height is the one added last; every block
    // added stays served under its own complete id.
    blocks_[point.id.seqno()] = point;
    by_id_[point.id] = point;
    head_ = std::max(head_, point.id.seqno());
  }

  // ── script ──
  // lookupBlock for `asked` is answered with the block at `answered`.
  void redirect_lookup(td::uint32 asked, td::uint32 answered) {
    std::lock_guard<std::mutex> guard(mutex_);
    redirects_[asked] = answered;
  }
  void set_head(td::uint32 seqno) {
    std::lock_guard<std::mutex> guard(mutex_);
    head_ = seqno;
  }
  // The head moves to `seqno` when the first statistics query arrives.
  void move_head_on_first_lookup(td::uint32 seqno) {
    std::lock_guard<std::mutex> guard(mutex_);
    head_after_first_stats_ = seqno;
  }
  void hold(bool resolve, bool config, bool stats) {
    std::lock_guard<std::mutex> guard(mutex_);
    hold_resolve_ = resolve;
    hold_config_ = config;
    hold_stats_ = stats;
  }
  // Every query of the kind fails with this error until cleared.
  void fail_config(std::optional<td::Status> error) {
    std::lock_guard<std::mutex> guard(mutex_);
    config_error_ = std::move(error);
  }
  void fail_resolve(std::optional<td::Status> error) {
    std::lock_guard<std::mutex> guard(mutex_);
    resolve_error_ = std::move(error);
  }
  // The n-th statistics query (from 0) fails with this error.
  void fail_stats_at(int index, td::Status error) {
    std::lock_guard<std::mutex> guard(mutex_);
    stats_error_index_ = index;
    stats_error_ = std::move(error);
  }
  void tamper_config(std::function<void(ro_verify::ConfigReply &)> tamper) {
    std::lock_guard<std::mutex> guard(mutex_);
    tamper_config_ = std::move(tamper);
  }
  // Applied to the n-th statistics answer (from 0).
  void tamper_stats_at(int index, std::function<void(ro_verify::StatsReply &)> tamper) {
    std::lock_guard<std::mutex> guard(mutex_);
    tamper_stats_index_ = index;
    tamper_stats_ = std::move(tamper);
  }
  void head_is_zero_state(bool value) {
    std::lock_guard<std::mutex> guard(mutex_);
    zero_head_ = value;
  }
  // Applied to the block id of the answer that fixes the block, for a lookup
  // by height and for the head alike.
  void tamper_resolve(std::function<void(tos::BlockIdExt &)> tamper) {
    std::lock_guard<std::mutex> guard(mutex_);
    tamper_resolve_ = std::move(tamper);
  }
  // As the fail_* calls above, but the query itself succeeds and its answer
  // is the serialized error object -- what a node's own refusal looks like
  // when it arrives.
  struct WireError {
    int code;
    std::string message;
  };
  void wire_error_on_resolve(std::optional<WireError> error) {
    std::lock_guard<std::mutex> guard(mutex_);
    resolve_wire_error_ = std::move(error);
  }
  void wire_error_on_config(std::optional<WireError> error) {
    std::lock_guard<std::mutex> guard(mutex_);
    config_wire_error_ = std::move(error);
  }
  void wire_error_on_stats_at(int index, WireError error) {
    std::lock_guard<std::mutex> guard(mutex_);
    stats_wire_error_index_ = index;
    stats_wire_error_ = std::move(error);
  }
  // A statistics query scripted to fail is answered at once even while
  // statistics answers are held: one fast failure among slow answers.
  void failures_skip_the_hold(bool value) {
    std::lock_guard<std::mutex> guard(mutex_);
    failures_skip_hold_ = value;
  }

  // ── observations ──
  struct Counts {
    int resolve{0};
    int config{0};
    int stats{0};
    std::size_t held{0};
    std::size_t max_stats_in_flight{0};
    // The most answers of any kind held at one moment.
    std::size_t max_held{0};
  };
  Counts counts() {
    std::lock_guard<std::mutex> guard(mutex_);
    Counts counts = counts_;
    counts.held = held_.size();
    return counts;
  }
  std::vector<td::Bits256> stats_keys() {
    std::lock_guard<std::mutex> guard(mutex_);
    return stats_keys_;
  }

  // Held answers, taken out to be delivered by the scenario in the order and
  // at the time it chooses.
  struct Held {
    Answer promise;
    td::Result<td::BufferSlice> answer;
  };
  std::vector<Held> take_held() {
    std::lock_guard<std::mutex> guard(mutex_);
    stats_in_flight_ = 0;
    return std::move(held_);
  }

  void handle(td::BufferSlice query, Answer promise) {
    std::lock_guard<std::mutex> guard(mutex_);
    auto r_query = tos::fetch_tl_object<tos::lite_api::liteServer_query>(std::move(query), true);
    CHECK(r_query.is_ok());
    auto r_function = tos::fetch_tl_object<tos::lite_api::Function>(std::move(r_query.ok()->data_), true);
    CHECK(r_function.is_ok());
    auto function = r_function.move_as_ok();
    bool held = false;
    td::Result<td::BufferSlice> answer = td::Status::Error("unscripted query");
    switch (function->get_id()) {
      case tos::lite_api::liteServer_lookupBlock::ID: {
        counts_.resolve++;
        held = hold_resolve_;
        const auto &lookup = static_cast<const tos::lite_api::liteServer_lookupBlock &>(*function);
        answer = answer_lookup(static_cast<td::uint32>(lookup.id_->seqno_));
        break;
      }
      case tos::lite_api::liteServer_getMasterchainInfo::ID: {
        counts_.resolve++;
        held = hold_resolve_;
        answer = answer_head();
        break;
      }
      case tos::lite_api::liteServer_getConfigParams::ID: {
        counts_.config++;
        held = hold_config_;
        const auto &get = static_cast<const tos::lite_api::liteServer_getConfigParams &>(*function);
        CHECK(get.mode_ == 0);
        CHECK(get.param_list_ == std::vector<td::int32>{34});
        answer = answer_config(tos::create_block_id(get.id_));
        break;
      }
      case tos::lite_api::liteServer_getValidatorStats::ID: {
        const int index = counts_.stats++;
        held = hold_stats_;
        const auto &get = static_cast<const tos::lite_api::liteServer_getValidatorStats &>(*function);
        CHECK(get.mode_ == 3);
        CHECK(get.limit_ == 1);
        stats_keys_.push_back(get.start_after_);
        if (index == 0 && head_after_first_stats_ != 0) {
          head_ = head_after_first_stats_;
        }
        answer = answer_stats(index, tos::create_block_id(get.id_), get.start_after_);
        if (failures_skip_hold_ && (index == stats_error_index_ || index == stats_wire_error_index_)) {
          held = false;
        }
        if (held) {
          stats_in_flight_++;
          counts_.max_stats_in_flight = std::max(counts_.max_stats_in_flight, stats_in_flight_);
        }
        break;
      }
      default:
        LOG(FATAL) << "the server sent a query this method must not send";
    }
    if (held) {
      held_.push_back(Held{std::move(promise), std::move(answer)});
      counts_.max_held = std::max(counts_.max_held, held_.size());
      return;
    }
    promise.set_result(std::move(answer));
  }

 private:
  const ChainPoint *find(const tos::BlockIdExt &id) const {
    auto it = by_id_.find(id);
    return it != by_id_.end() ? &it->second : nullptr;
  }

  tos::BlockIdExt resolved_id(tos::BlockIdExt id) const {
    if (tamper_resolve_) {
      tamper_resolve_(id);
    }
    return id;
  }

  td::Result<td::BufferSlice> answer_lookup(td::uint32 seqno) {
    if (resolve_error_) {
      return resolve_error_->clone();
    }
    if (resolve_wire_error_) {
      return lite_error(resolve_wire_error_->code, resolve_wire_error_->message);
    }
    auto redirect = redirects_.find(seqno);
    auto it = blocks_.find(redirect == redirects_.end() ? seqno : redirect->second);
    if (it == blocks_.end()) {
      return lite_error(tos::ErrorCode::notready, "ltdb: block not found");
    }
    return tos::create_serialize_tl_object<tos::lite_api::liteServer_blockHeader>(
        tos::create_tl_lite_block_id(resolved_id(it->second.id)), 1, td::BufferSlice());
  }

  td::Result<td::BufferSlice> answer_head() {
    if (resolve_error_) {
      return resolve_error_->clone();
    }
    if (resolve_wire_error_) {
      return lite_error(resolve_wire_error_->code, resolve_wire_error_->message);
    }
    tos::BlockIdExt last;
    if (zero_head_) {
      last.id = tos::BlockId{tos::masterchainId, tos::shardIdAll, 0};
      std::memset(last.root_hash.data(), 0x5a, 32);
      std::memset(last.file_hash.data(), 0x5b, 32);
    } else {
      auto it = blocks_.find(head_);
      CHECK(it != blocks_.end());
      last = it->second.id;
    }
    return tos::create_serialize_tl_object<tos::lite_api::liteServer_masterchainInfo>(
        tos::create_tl_lite_block_id(resolved_id(last)), td::Bits256::zero(),
        tos::create_tl_object<tos::lite_api::tosNode_zeroStateIdExt>(tos::masterchainId, td::Bits256::zero(),
                                                                     td::Bits256::zero()));
  }

  td::Result<td::BufferSlice> answer_config(const tos::BlockIdExt &id) {
    if (config_error_) {
      return config_error_->clone();
    }
    if (config_wire_error_) {
      return lite_error(config_wire_error_->code, config_wire_error_->message);
    }
    const auto *point = find(id);
    if (point == nullptr) {
      return lite_error(tos::ErrorCode::notready, "block is not applied");
    }
    auto r_reply = ro_synth::serve_config_params(*point, {34});
    if (r_reply.is_error()) {
      return lite_error(tos::ErrorCode::error, r_reply.error().message());
    }
    auto reply = r_reply.move_as_ok();
    if (tamper_config_) {
      tamper_config_(reply);
    }
    return tos::create_serialize_tl_object<tos::lite_api::liteServer_configInfo>(
        reply.mode, tos::create_tl_lite_block_id(reply.id), td::BufferSlice(reply.state_proof),
        td::BufferSlice(reply.config_proof));
  }

  td::Result<td::BufferSlice> answer_stats(int index, const tos::BlockIdExt &id, const td::Bits256 &key) {
    if (index == stats_error_index_) {
      return stats_error_.clone();
    }
    if (index == stats_wire_error_index_) {
      return lite_error(stats_wire_error_.code, stats_wire_error_.message);
    }
    const auto *point = find(id);
    if (point == nullptr) {
      return lite_error(tos::ErrorCode::notready, "block is not applied");
    }
    auto r_reply = ro_synth::serve_validator_stats(*point, 3, 1, key);
    if (r_reply.is_error()) {
      return lite_error(tos::ErrorCode::error, r_reply.error().message());
    }
    auto reply = r_reply.move_as_ok();
    if (index == tamper_stats_index_ && tamper_stats_) {
      tamper_stats_(reply);
    }
    return tos::create_serialize_tl_object<tos::lite_api::liteServer_validatorStats>(
        reply.mode, tos::create_tl_lite_block_id(reply.id), reply.count, reply.complete,
        td::BufferSlice(reply.state_proof), td::BufferSlice(reply.data_proof));
  }

  std::mutex mutex_;
  std::map<td::uint32, ChainPoint> blocks_;
  std::map<tos::BlockIdExt, ChainPoint> by_id_;
  td::uint32 head_{0};
  td::uint32 head_after_first_stats_{0};
  bool zero_head_{false};
  std::map<td::uint32, td::uint32> redirects_;
  bool hold_resolve_{false};
  bool hold_config_{false};
  bool hold_stats_{false};
  std::optional<td::Status> config_error_;
  std::optional<td::Status> resolve_error_;
  int stats_error_index_{-1};
  td::Status stats_error_;
  std::function<void(tos::BlockIdExt &)> tamper_resolve_;
  std::optional<WireError> resolve_wire_error_;
  std::optional<WireError> config_wire_error_;
  int stats_wire_error_index_{-1};
  WireError stats_wire_error_{0, ""};
  bool failures_skip_hold_{false};
  std::function<void(ro_verify::ConfigReply &)> tamper_config_;
  int tamper_stats_index_{-1};
  std::function<void(ro_verify::StatsReply &)> tamper_stats_;
  Counts counts_;
  std::size_t stats_in_flight_{0};
  std::vector<td::Bits256> stats_keys_;
  std::vector<Held> held_;
};

// One call in flight: its answer body once the server has answered.
struct Call {
  td::BufferSlice params;
  std::mutex mutex;
  std::string body;
  std::atomic<bool> done{false};

  std::string answer() {
    std::lock_guard<std::mutex> guard(mutex);
    return body;
  }
};

// The real server with no listener, called through its method table, with
// `backend` in place of the node. The scheduler is pumped by the test itself.
class Fixture {
 public:
  // `query_timeout`, when positive, replaces the server's per-query timeout.
  explicit Fixture(std::shared_ptr<Backend> backend, bp::Limits limits = {}, bool gateway = true,
                   double query_timeout = 0)
      : backend_(std::move(backend)), scheduler_({2}) {
    tos::JsonRpcServer::Options options;
    options.readonly = true;
    options.block_production_limits = limits;
    if (query_timeout > 0) {
      options.request_timeout = query_timeout;
    }
    if (gateway) {
      options.role = tos::json_rpc::ServerRole::gateway;
    }
    options.lite_query_sender = [backend = backend_](td::BufferSlice query, td::Promise<td::BufferSlice> promise) {
      backend->handle(std::move(query), std::move(promise));
    };
    scheduler_.run_in_context([&] { server_ = tos::JsonRpcServer::create({}, std::move(options)); });
  }
  Fixture(const Fixture &) = delete;
  Fixture &operator=(const Fixture &) = delete;
  ~Fixture() {
    scheduler_.run_in_context([&] {
      server_.reset();
      td::actor::SchedulerContext::get().stop();
    });
    while (scheduler_.run(1)) {
    }
  }

  // Starts `method` with `params` (a JSON object) under request id `id`.
  std::shared_ptr<Call> start(const std::string &params, const std::string &id = "1",
                              const std::string &method = "getBlockProduction") {
    auto call = std::make_shared<Call>();
    call->params = td::BufferSlice(params);
    const auto *entry = tos::JsonRpcServer::find_method(method);
    CHECK(entry != nullptr);
    scheduler_.run_in_context([&] {
      td::actor::send_lambda(server_, [server = &server_.get_actor_unsafe(), entry, call, id] {
        auto parsed = td::json_decode(call->params.as_slice());
        CHECK(parsed.is_ok());
        auto value = parsed.move_as_ok();
        entry->invoke(*server, value.get_object(), id, "",
                      td::PromiseCreator::lambda([call](td::Result<tos::JsonRpcServer::HttpReturn> result) {
                        std::string body = "<no answer>";
                        if (result.is_ok()) {
                          auto answer = result.move_as_ok();
                          body.clear();
                          for (auto chunk = answer.second->get_slice(1u << 20); !chunk.empty();
                               chunk = answer.second->get_slice(1u << 20)) {
                            body.append(chunk.as_slice().str());
                          }
                        }
                        {
                          std::lock_guard<std::mutex> guard(call->mutex);
                          call->body = std::move(body);
                        }
                        call->done = true;
                      }));
      });
    });
    return call;
  }

  // Runs the scheduler until `done` holds; false when it does not within
  // `seconds`.
  bool pump_until(const std::function<bool()> &done, double seconds = 20) {
    auto deadline = td::Timestamp::in(seconds);
    while (!done()) {
      if (deadline.is_in_past()) {
        return false;
      }
      scheduler_.run(0.005);
    }
    return true;
  }
  void pump(double seconds) {
    auto deadline = td::Timestamp::in(seconds);
    while (!deadline.is_in_past()) {
      scheduler_.run(0.005);
    }
  }

  std::string call(const std::string &params, const std::string &id = "1",
                   const std::string &method = "getBlockProduction") {
    auto started = start(params, id, method);
    ASSERT_TRUE(pump_until([&] { return started->done.load(); }));
    return started->answer();
  }

  // Delivers held answers from inside the scheduler, as a backend would.
  void deliver(std::vector<Backend::Held> held) {
    scheduler_.run_in_context([&] {
      for (auto &one : held) {
        one.promise.set_result(std::move(one.answer));
      }
    });
  }

  // Destroys held answers undelivered, as a backend that gave up on them.
  void drop(std::vector<Backend::Held> held) {
    scheduler_.run_in_context([&] { held.clear(); });
  }

  Backend &backend() {
    return *backend_;
  }

 private:
  std::shared_ptr<Backend> backend_;
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<tos::JsonRpcServer> server_;
};

std::string ok_body(const std::string &id, const std::string &result) {
  return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":" + result + "}";
}

bool has_error(const std::string &body, const char *reason, int code, bool retryable) {
  return body.find("\"error\":{\"code\":" + std::to_string(code) + ",") != std::string::npos &&
         body.find(std::string("\"reason\":\"") + reason + "\",\"retryable\":" + (retryable ? "true" : "false")) !=
             std::string::npos &&
         body.find("\"result\"") == std::string::npos;
}

// The capacity of a compact copy of this text -- a string built from the text
// alone, as the result cache builds the one it keeps -- which is what the cache
// charges for it. How far that is above the length is the standard library's
// choice, so every bound and every expected charge below is derived from this
// and none from a length.
std::size_t compact_capacity(const std::string &text) {
  return std::string(text.data(), text.size()).capacity();
}

tos::BlockIdExt cache_block(td::uint32 seqno, unsigned char root, unsigned char file) {
  tos::BlockIdExt id;
  id.id = tos::BlockId{tos::masterchainId, tos::shardIdAll, seqno};
  std::memset(id.root_hash.data(), root, 32);
  std::memset(id.file_hash.data(), file, 32);
  return id;
}

std::string seqno_params(td::uint32 seqno) {
  return "{\"seqno\":" + std::to_string(seqno) + "}";
}

struct Chain {
  Keys keys;
  StateSpec spec;
  ChainPoint point;
  std::string expected;
};

Chain main_chain() {
  Chain chain;
  chain.spec = main_spec(chain.keys);
  chain.point = must(ro_synth::build_chain_point(chain.spec), "main state");
  chain.expected = expected_for(chain.point, chain.spec);
  return chain;
}

// A second block with its own members, rows and time.
Chain other_chain(td::uint32 seqno) {
  Chain chain;
  chain.spec.seqno = seqno;
  chain.spec.gen_utime = 1798000000u + seqno;
  chain.spec.rows = {{chain.keys.zero, row_of(5, 1798000100, 6, 1798000101)},
                     {chain.keys.a, row_of(seqno, 1798000102, seqno + 1, 1798000103)}};
  chain.spec.cp34 = {{chain.keys.a, 2}, {chain.keys.high, 4}};
  chain.point = must(ro_synth::build_chain_point(chain.spec), "second state");
  chain.expected = expected_for(chain.point, chain.spec);
  return chain;
}

// ─── Stored vectors ─────────────────────────────────────────────────────

struct VectorCase {
  std::string name;
  std::string description;
  StateSpec spec;
};

std::vector<VectorCase> vector_cases() {
  const td::Bits256 zero = td::Bits256::zero();
  const td::Bits256 alice = key_from_hex("1f3a8e17f0bda0bfaa38c630520f45bffc588682b400452e39774610cc16faa2");
  const td::Bits256 bob = key_from_hex("83c0ffee00000000000000000000000000000000000000000000000000000b0b");
  const td::Bits256 carol = key_from_hex("e4d1c2b3a4958677685949a3b2c1d0e0f1e2d3c4b5a69788796a5b4c3d2e1f00");
  const td::Bits256 retired = key_from_hex("5a00000000000000000000000000000000000000000000000000000000000dad");
  std::vector<VectorCase> cases;
  {
    VectorCase c;
    c.name = "new-member-without-row";
    c.description =
        "A member that joined the set has no statistics row yet, while the dictionary holds the "
        "all-zero total key and the rows of the other members. Its stats are null; the zero key is "
        "not listed.";
    c.spec.seqno = 410001;
    c.spec.gen_utime = 1798100001;
    c.spec.key_seed = 11;
    c.spec.rows = {{zero, row_of(410001, 1798100001, 820002, 1798100001)},
                   {alice, row_of(136667, 1798099990, 273334, 1798099995)},
                   {carol, row_of(136667, 1798100001, 273334, 1798099998)}};
    c.spec.cp34 = {{carol, 1}, {alice, 1}, {bob, 1}};
    cases.push_back(std::move(c));
  }
  {
    VectorCase c;
    c.name = "former-member-still-counted";
    c.description =
        "A validator of an earlier set still has a row with counts next to the rows of the current "
        "members. It is not in ConfigParam 34 and is not listed; the current members are.";
    c.spec.seqno = 420002;
    c.spec.gen_utime = 1798200002;
    c.spec.key_seed = 12;
    c.spec.rows = {{zero, row_of(420002, 1798200002, 840004, 1798200002)},
                   {alice, row_of(200, 1798200002, 410, 1798200000)},
                   {retired, row_of(139800, 1798150000, 279600, 1798150003)},
                   {bob, row_of(190, 1798199999, 395, 1798200001)}};
    c.spec.cp34 = {{bob, 3}, {alice, 2}};
    cases.push_back(std::move(c));
  }
  for (int after = 0; after < 2; after++) {
    VectorCase c;
    c.name = after ? "shard-count-jump-after" : "shard-count-jump-before";
    c.description = after ? "The block after shard-count-jump-before: one masterchain block was added, and bob's "
                            "shard count rose by five at once because several shard blocks were registered "
                            "together."
                          : "Two consecutive blocks are stored; this is the first. See shard-count-jump-after.";
    c.spec.seqno = 430003 + after;
    c.spec.gen_utime = 1798300003 + after * 3;
    c.spec.key_seed = 13;
    c.spec.rows = {{zero, row_of(430003 + after, c.spec.gen_utime, 860000 + after * 5, c.spec.gen_utime)},
                   {alice, row_of(215001 + after, c.spec.gen_utime, 430000, 1798300000)},
                   {bob, row_of(215002, 1798300003, 430000 + after * 5, after ? c.spec.gen_utime : 1798300001)}};
    c.spec.cp34 = {{alice, 1ULL << 60}, {bob, (1ULL << 60) + 1}};
    cases.push_back(std::move(c));
  }
  return cases;
}

struct VectorFiles {
  std::string json;
  std::string result;
};

std::string b64(td::Slice bytes) {
  return td::base64_encode(bytes);
}

// The stored form of one case: the fixed block, the request, every query with
// both raw proofs of its answer, and (separately) the exact result bytes.
VectorFiles build_vector(const VectorCase &c) {
  const auto point = must(ro_synth::build_chain_point(c.spec), "vector state");
  const auto config = config_reply(point);
  std::vector<td::Bits256> ids;
  for (const auto &member : c.spec.cp34) {
    ids.push_back(member.validator_id);
  }
  std::sort(ids.begin(), ids.end(),
            [](const td::Bits256 &a, const td::Bits256 &b) { return std::memcmp(a.data(), b.data(), 32) < 0; });
  std::string out = "{\n";
  out += "  \"description\": " + td::json_encode<std::string>(td::JsonString(c.description)) + ",\n";
  out += "  \"block\": " + reference_block_json(point.id) + ",\n";
  out += "  \"request\": {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getBlockProduction\",\"params\":{\"seqno\":" +
         decimal(c.spec.seqno) + "}},\n";
  out += "  \"queries\": [\n";
  out += "    {\"query\":\"liteServer.getConfigParams\",\"mode\":0,\"param_list\":[34],\n";
  out += "     \"answer\":{\"mode\":" + decimal(config.mode) + ",\n";
  out += "       \"state_proof\":\"" + b64(config.state_proof) + "\",\n";
  out += "       \"config_proof\":\"" + b64(config.config_proof) + "\"}}";
  for (const auto &id : ids) {
    const auto stats = point_reply(point, id);
    out += ",\n    {\"query\":\"liteServer.getValidatorStats\",\"mode\":3,\"limit\":1,\"start_after\":\"" +
           lower_hex(id.as_slice()) + "\",\n";
    out += "     \"answer\":{\"mode\":" + decimal(stats.mode) + ",\"count\":" + decimal(stats.count) +
           ",\"complete\":" + (stats.complete ? "true" : "false") + ",\n";
    out += "       \"state_proof\":\"" + b64(stats.state_proof) + "\",\n";
    out += "       \"data_proof\":\"" + b64(stats.data_proof) + "\"}}";
  }
  out += "\n  ],\n";
  out += "  \"result_file\": \"" + c.name + ".result.json\"\n}\n";
  return VectorFiles{std::move(out), expected_for(point, c.spec)};
}

#ifndef BLOCK_PRODUCTION_VECTOR_DIR
#error "BLOCK_PRODUCTION_VECTOR_DIR must name the directory of the stored vectors"
#endif

int write_vectors(const std::string &dir) {
  for (const auto &c : vector_cases()) {
    const auto files = build_vector(c);
    auto json = td::write_file(dir + "/" + c.name + ".json", files.json);
    auto result = td::write_file(dir + "/" + c.name + ".result.json", files.result);
    if (json.is_error() || result.is_error()) {
      std::fprintf(stderr, "cannot write vector %s under %s\n", c.name.c_str(), dir.c_str());
      return 1;
    }
    std::printf("wrote %s (%zu + %zu bytes)\n", c.name.c_str(), files.json.size(), files.result.size());
  }
  return 0;
}

const td::JsonValue &member_of(const td::JsonObject &object, td::Slice name) {
  for (const auto &field : object.field_values_) {
    if (field.first == name) {
      return field.second;
    }
  }
  LOG(FATAL) << "stored vector lacks member " << name;
  static const td::JsonValue none;
  return none;
}

std::string decoded(const td::JsonObject &object, td::Slice name) {
  return must(td::base64_decode(member_of(object, name).get_string()), "base64 member");
}

td::Bits256 hash_member(const td::JsonObject &object, td::Slice name) {
  auto bytes = decoded(object, name);
  CHECK(bytes.size() == 32);
  td::Bits256 hash;
  std::memcpy(hash.data(), bytes.data(), 32);
  return hash;
}

}  // namespace

// ═══ 1. The functions that work on an answer's bytes ═════════════════════

TEST(BlockProduction, config_answer_gives_time_encoding_and_members_of_param_34) {
  Keys k;
  auto spec = main_spec(k);
  // A temporary set that differs from the persistent one in every way a
  // reader could notice: other members, other weights, another size.
  spec.cp35 = {{k.a, 1000}, {key_from_hex("c0"), 2000}};
  const auto point = must(ro_synth::build_chain_point(spec), "state");
  const auto reply = config_reply(point);
  {
    // An answer whose proof holds both sets still gives the persistent one.
    const auto both = must(ro_synth::serve_config_params(point, {34, 35}), "configuration answer with both sets");
    auto from_both = must(bp::read_config_answer(point.id, as_answer(both)), "read configuration answer");
    ASSERT_EQ(from_both.members.size(), spec.cp34.size());
    for (std::size_t i = 0; i < spec.cp34.size(); i++) {
      ASSERT_TRUE(from_both.members[i].validator_id == spec.cp34[i].validator_id);
      ASSERT_EQ(from_both.members[i].weight, spec.cp34[i].weight);
    }
  }
  auto view = must(bp::read_config_answer(point.id, as_answer(reply)), "read configuration answer");
  ASSERT_EQ(view.block_utime, spec.gen_utime);
  ASSERT_TRUE(view.encoding == bp::StatsEncoding::ordinary);
  ASSERT_EQ(view.members.size(), spec.cp34.size());
  // Descriptor order, raw weights; the list is ConfigParam 34 and not 35.
  for (std::size_t i = 0; i < spec.cp34.size(); i++) {
    ASSERT_TRUE(view.members[i].validator_id == spec.cp34[i].validator_id);
    ASSERT_EQ(view.members[i].weight, spec.cp34[i].weight);
  }
  // The independent reader agrees on every field both read.
  auto header = must(ro_verify::read_stats_header_from_config_reply(point.id, reply), "verifier header");
  auto members = must(ro_verify::read_cp34_members(point.id, reply), "verifier members");
  ASSERT_EQ(header.gen_utime, view.block_utime);
  ASSERT_TRUE(header.encoding == ro_verify::StatsEncoding::Ordinary);
  ASSERT_EQ(members.size(), view.members.size());
  for (std::size_t i = 0; i < members.size(); i++) {
    ASSERT_TRUE(members[i].validator_id == view.members[i].validator_id);
    ASSERT_EQ(members[i].weight, view.members[i].weight);
  }
}

TEST(BlockProduction, the_five_statistics_headers_are_told_apart) {
  Keys k;
  auto base = main_spec(k);
  auto build = [&](td::uint32 seqno, StatsKind kind, bool with_rows) {
    StateSpec spec = base;
    spec.seqno = seqno;
    spec.gen_utime = 1798000000u + seqno;
    spec.stats = kind;
    if (!with_rows) {
      spec.rows.clear();
    }
    return must(ro_synth::build_chain_point(spec), "state");
  };
  struct Case {
    ChainPoint point;
    bp::StatsEncoding encoding;
    ro_verify::StatsEncoding verifier;
  };
  const std::vector<Case> cases = {
      {build(6001, StatsKind::NotRecorded, false), bp::StatsEncoding::not_recorded,
       ro_verify::StatsEncoding::NotRecorded},
      {build(6002, StatsKind::Ordinary, false), bp::StatsEncoding::ordinary, ro_verify::StatsEncoding::Ordinary},
      {build(6003, StatsKind::Ordinary, true), bp::StatsEncoding::ordinary, ro_verify::StatsEncoding::Ordinary},
      {build(6004, StatsKind::Augmented, false), bp::StatsEncoding::augmented, ro_verify::StatsEncoding::Augmented},
      {build(6005, StatsKind::Augmented, true), bp::StatsEncoding::augmented, ro_verify::StatsEncoding::Augmented},
  };
  for (const auto &c : cases) {
    const auto reply = config_reply(c.point);
    auto view = must(bp::read_config_answer(c.point.id, as_answer(reply)), "read configuration answer");
    ASSERT_TRUE(view.encoding == c.encoding);
    ASSERT_EQ(view.block_utime, 1798000000u + c.point.id.seqno());
    // Members are read only where they are going to be looked up.
    ASSERT_EQ(view.members.size(), c.encoding == bp::StatsEncoding::ordinary ? base.cp34.size() : 0u);
    auto header = must(ro_verify::read_stats_header_from_config_reply(c.point.id, reply), "verifier header");
    ASSERT_TRUE(header.encoding == c.verifier);
    ASSERT_EQ(header.gen_utime, view.block_utime);
  }
  // A legal empty ordinary dictionary: every member is provably without a row.
  const auto &empty = cases[1].point;
  for (const auto &member : base.cp34) {
    const auto reply = point_reply(empty, member.validator_id);
    auto lookup = must(bp::classify_point_lookup(empty.id, as_answer(reply), member.validator_id), "lookup");
    ASSERT_TRUE(lookup.outcome == bp::LookupOutcome::absent_at_end);
  }
  {
    // A constructor tag no schema defines. The node refuses to serve such a
    // state, so the proof is made by hand, holding every cell.
    const auto unknown = build(6006, StatsKind::UnknownTag, true);
    ASSERT_TRUE(ro_synth::serve_config_params(unknown, {34}).is_error());
    ro_verify::ConfigReply reply;
    reply.id = unknown.id;
    reply.state_proof = must(ro_synth::serve_state_root_proof(unknown), "state root proof");
    reply.config_proof = proof_of(unknown.state_root, visit_all);
    auto view = bp::read_config_answer(unknown.id, as_answer(reply));
    ASSERT_TRUE(is_failure(view.error(), bp::Failure::state_invalid));
  }
}

TEST(BlockProduction, a_config_answer_that_cannot_be_trusted_is_an_error_not_a_reading) {
  Keys k;
  const auto spec = main_spec(k);
  const auto point = must(ro_synth::build_chain_point(spec), "state");
  auto other_spec = spec;
  other_spec.seqno = 5001;
  other_spec.gen_utime = 1798005001;
  const auto other = must(ro_synth::build_chain_point(other_spec), "other state");
  const auto good = config_reply(point);
  ASSERT_TRUE(bp::read_config_answer(point.id, as_answer(good)).is_ok());

  auto refused = [&](const ro_verify::ConfigReply &reply, const tos::BlockIdExt &block) {
    auto view = bp::read_config_answer(block, as_answer(reply));
    return view.is_error() ? view.error().code() : 0;
  };
  {
    // Only the file hash differs: no proof can show it, the comparison must.
    auto reply = good;
    reply.id.file_hash.data()[31] ^= 1;
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::block_id_mismatch));
    reply = good;
    reply.id.root_hash.data()[0] ^= 1;
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::block_id_mismatch));
    reply = good;
    reply.id.id.seqno++;
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::block_id_mismatch));
  }
  {
    auto reply = good;
    reply.mode = 0x8000;
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::evidence_invalid));
  }
  {
    // The header proof of another block, and the state of another block
    // under this block's header.
    auto reply = good;
    reply.state_proof = config_reply(other).state_proof;
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::evidence_invalid));
    reply = good;
    reply.config_proof = config_reply(other).config_proof;
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::evidence_invalid));
  }
  for (std::size_t keep :
       {good.config_proof.size() - 1, good.config_proof.size() / 2, std::size_t{40}, std::size_t{0}}) {
    auto reply = good;
    reply.config_proof.resize(keep);
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::evidence_invalid));
  }
  {
    auto reply = good;
    reply.state_proof.resize(reply.state_proof.size() / 2);
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::evidence_invalid));
  }
  {
    // The right root with everything under it pruned, and the right root with
    // only the auxiliary cell of the extension pruned. In both the flag cannot
    // be read, which is not the same as a clear flag.
    auto reply = good;
    reply.config_proof = proof_of(point.state_root, [](td::Ref<vm::Cell> root) { vm::load_cell_slice(root); });
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::evidence_invalid));
    reply.config_proof = proof_of(point.state_root, [](td::Ref<vm::Cell> root) {
      vm::CellSlice state = vm::load_cell_slice(root);
      vm::load_cell_slice(state.prefetch_ref(2));
      vm::load_cell_slice(state.prefetch_ref(3));
    });
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::evidence_invalid));
  }
  {
    // Oversized proofs are refused before any of their bytes are parsed.
    auto reply = good;
    reply.state_proof.assign(bp::kMaxHeaderProofBytes + 1, 'x');
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::resource_limit));
    reply = good;
    reply.config_proof.assign(bp::kMaxConfigProofBytes + 1, 'x');
    ASSERT_EQ(refused(reply, point.id), static_cast<int>(bp::Failure::resource_limit));
  }
}

TEST(BlockProduction, state_layouts_are_read_by_schema) {
  Keys k;
  auto spec = main_spec(k);
  {
    // Other currencies in the global balance add a reference after the
    // auxiliary cell. Legal: the header reads as usual and rows are found.
    spec.seqno = 5100;
    spec.extension = ro_synth::ExtensionLayout::OtherCurrencies;
    const auto point = must(ro_synth::build_chain_point(spec), "state with other currencies");
    auto view = must(bp::read_config_answer(point.id, as_answer(config_reply(point))), "configuration answer");
    ASSERT_TRUE(view.encoding == bp::StatsEncoding::ordinary);
    ASSERT_EQ(view.members.size(), spec.cp34.size());
    auto lookup = must(bp::classify_point_lookup(point.id, as_answer(point_reply(point, k.a)), k.a), "lookup");
    ASSERT_TRUE(lookup.outcome == bp::LookupOutcome::row);
    ASSERT_EQ(lookup.stats.mc_blocks.total, 1234u);
  }
  for (auto layout : {ro_synth::ExtensionLayout::AuxiliaryMissing, ro_synth::ExtensionLayout::TrailingReference}) {
    // Neither is a state: no auxiliary cell, or a reference no field owns.
    spec.seqno++;
    spec.extension = layout;
    const auto point = must(ro_synth::build_chain_point(spec), "malformed state");
    ro_verify::ConfigReply reply;
    reply.id = point.id;
    reply.state_proof = must(ro_synth::serve_state_root_proof(point), "state root proof");
    reply.config_proof = proof_of(point.state_root, visit_all);
    auto view = bp::read_config_answer(point.id, as_answer(reply));
    ASSERT_TRUE(is_failure(view.error(), bp::Failure::state_invalid));
  }
}

TEST(BlockProduction, member_list_bounds_and_malformed_sets) {
  auto members_of = [](std::size_t count) {
    std::vector<ro_verify::ValidatorMember> members;
    for (std::size_t i = 0; i < count; i++) {
      td::Bits256 id = td::Bits256::zero();
      id.data()[0] = static_cast<unsigned char>(0x40 + (i >> 8));
      id.data()[1] = static_cast<unsigned char>(i & 0xff);
      id.data()[31] = 1;
      members.push_back({id, i + 1});
    }
    return members;
  };
  auto read = [](const StateSpec &spec) {
    const auto point = must(ro_synth::build_chain_point(spec), "state");
    return bp::read_config_answer(point.id, as_answer(config_reply(point)));
  };
  StateSpec spec;
  spec.seqno = 7000;
  {
    // The bound is the protocol's ceiling and not a number of this method.
    static_assert(bp::kMaxMembers == tos::pq::launch_limits::max_total_validators);
    // Exactly the bound is served in full.
    spec.cp34 = members_of(bp::kMaxMembers);
    auto view = read(spec);
    ASSERT_TRUE(view.is_ok());
    ASSERT_EQ(view.ok().members.size(), bp::kMaxMembers);
    ASSERT_EQ(view.ok().members.back().weight, bp::kMaxMembers);
  }
  {
    // One more is a resource error, not a shorter list.
    spec.cp34 = members_of(bp::kMaxMembers + 1);
    auto view = read(spec);
    ASSERT_TRUE(is_failure(view.error(), bp::Failure::resource_limit));
  }
  {
    // The bound is applied to the total a set declares, before its members
    // are decoded: three members under a header that declares one more than
    // the bound are a resource error, not the malformed set the decoder would
    // call them. A declared total within the bound that the members do not
    // match is still that malformed set.
    spec.cp34 = members_of(3);
    spec.cp34_declared_total = static_cast<td::uint32>(bp::kMaxMembers + 1);
    ASSERT_TRUE(is_failure(read(spec).error(), bp::Failure::resource_limit));
    spec.cp34_declared_total = 0xffff;
    ASSERT_TRUE(is_failure(read(spec).error(), bp::Failure::resource_limit));
    spec.cp34_declared_total = static_cast<td::uint32>(bp::kMaxMembers);
    ASSERT_TRUE(is_failure(read(spec).error(), bp::Failure::state_invalid));
    spec.cp34_declared_total = 0;
  }
  {
    // A set without ConfigParam 34 is said so, by its own reason.
    spec.cp34.clear();
    spec.cp35 = members_of(2);
    auto view = read(spec);
    ASSERT_TRUE(is_failure(view.error(), bp::Failure::config_param_absent));
    spec.cp35.clear();
  }
  {
    // The same id twice, and the all-zero id, are malformed sets.
    spec.cp34 = members_of(3);
    spec.cp34[2].validator_id = spec.cp34[0].validator_id;
    ASSERT_TRUE(is_failure(read(spec).error(), bp::Failure::state_invalid));
    spec.cp34 = members_of(3);
    spec.cp34[1].validator_id = td::Bits256::zero();
    ASSERT_TRUE(is_failure(read(spec).error(), bp::Failure::state_invalid));
  }
  {
    // A member of zero weight is not a validator set the node accepts, so it
    // is not one this method lists.
    spec.cp34 = members_of(3);
    spec.cp34[1].weight = 0;
    ASSERT_TRUE(is_failure(read(spec).error(), bp::Failure::state_invalid));
  }
}

TEST(BlockProduction, point_lookup_has_three_outcomes_and_agrees_with_the_verifier) {
  Keys k;
  const auto spec = main_spec(k);
  const auto point = must(ro_synth::build_chain_point(spec), "state");
  StateSpec zero_only = spec;
  zero_only.seqno = 5201;
  zero_only.rows = {{k.zero, row_of(10, 1798000001, 20, 1798000002)}};
  const auto zero_point = must(ro_synth::build_chain_point(zero_only), "zero-only state");

  // Product and verifier read the same answer; they must name the same
  // outcome and, for a row, the same four numbers.
  auto both = [&](const ChainPoint &where, const td::Bits256 &key) {
    const auto reply = point_reply(where, key);
    auto product = must(bp::classify_point_lookup(where.id, as_answer(reply), key), "product lookup");
    auto verifier = must(ro_verify::classify_point_lookup(where.id, reply, key), "verifier lookup");
    switch (verifier.outcome) {
      case ro_verify::Outcome::Hit:
        ASSERT_TRUE(product.outcome == bp::LookupOutcome::row);
        ASSERT_EQ(product.stats.mc_blocks.total, verifier.row.mc_blocks.total);
        ASSERT_EQ(product.stats.mc_blocks.last_updated, verifier.row.mc_blocks.last_updated);
        ASSERT_EQ(product.stats.shard_blocks.total, verifier.row.shard_blocks.total);
        ASSERT_EQ(product.stats.shard_blocks.last_updated, verifier.row.shard_blocks.last_updated);
        break;
      case ro_verify::Outcome::AbsentWithSuccessor:
        ASSERT_TRUE(product.outcome == bp::LookupOutcome::absent_with_successor);
        break;
      case ro_verify::Outcome::AbsentNoSuccessor:
        ASSERT_TRUE(product.outcome == bp::LookupOutcome::absent_at_end);
        break;
    }
    return product;
  };

  // Every row is found with its own values, the last row and the zero key
  // included.
  for (const auto &row : spec.rows) {
    auto lookup = both(point, row.first);
    ASSERT_TRUE(lookup.outcome == bp::LookupOutcome::row);
    ASSERT_EQ(lookup.stats.mc_blocks.total, row.second.mc_blocks.total);
    ASSERT_EQ(lookup.stats.mc_blocks.last_updated, row.second.mc_blocks.last_updated);
    ASSERT_EQ(lookup.stats.shard_blocks.total, row.second.shard_blocks.total);
    ASSERT_EQ(lookup.stats.shard_blocks.last_updated, row.second.shard_blocks.last_updated);
  }
  // Absent with a successor: between rows, one bit below a row, one bit above
  // a row inside a 248-bit common prefix, and just below another member's row.
  for (const auto &key :
       {key_from_hex("20"), key_from_hex("0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        key_from_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01"), k.high}) {
    auto lookup = both(point, key);
    ASSERT_TRUE(lookup.outcome == bp::LookupOutcome::absent_with_successor);
    // Nothing of the successor is carried over.
    ASSERT_TRUE(lookup.stats == bp::MemberStats{});
  }
  // Absent with nothing after: above the largest key, and one bit above it.
  for (const auto &key :
       {k.above_max, key_from_hex("f000000000000000000000000000000000000000000000000000000000000001")}) {
    ASSERT_TRUE(both(point, key).outcome == bp::LookupOutcome::absent_at_end);
  }
  // A dictionary holding only the zero key: the zero key is a row, every
  // other key is absent with nothing after it.
  ASSERT_TRUE(both(zero_point, k.zero).outcome == bp::LookupOutcome::row);
  ASSERT_TRUE(both(zero_point, k.a).outcome == bp::LookupOutcome::absent_at_end);
  ASSERT_TRUE(both(zero_point, k.above_max).outcome == bp::LookupOutcome::absent_at_end);
}

TEST(BlockProduction, a_statistics_answer_that_cannot_be_trusted_is_an_error_not_a_missing_row) {
  Keys k;
  const auto spec = main_spec(k);
  const auto point = must(ro_synth::build_chain_point(spec), "state");
  auto other_spec = spec;
  other_spec.seqno = 5001;
  const auto other = must(ro_synth::build_chain_point(other_spec), "other state");

  auto refused = [&](const ro_verify::StatsReply &reply, const td::Bits256 &key) {
    auto lookup = bp::classify_point_lookup(point.id, as_answer(reply), key);
    return lookup.is_error() ? lookup.error().code() : 0;
  };
  const auto hit = point_reply(point, k.a);
  const auto successor = point_reply(point, k.high);
  const auto at_end = point_reply(point, k.above_max);
  ASSERT_EQ(refused(hit, k.a), 0);

  {
    auto reply = hit;
    reply.id.file_hash.data()[0] ^= 0x80;
    ASSERT_EQ(refused(reply, k.a), static_cast<int>(bp::Failure::block_id_mismatch));
  }
  {
    // An answer to the exclusive form of the walk: it skipped the key itself.
    auto reply = must(ro_synth::serve_validator_stats(point, 1, 1, k.a), "mode 1 answer");
    ASSERT_EQ(refused(reply, k.a), static_cast<int>(bp::Failure::evidence_invalid));
    // The same proof relabelled as mode 3 is judged by what it proves: it is
    // refused, or it happens to hold the key's own row and then gives that row
    // and never the next one.
    reply.mode = 3;
    auto relabelled = bp::classify_point_lookup(point.id, as_answer(reply), k.a);
    if (relabelled.is_ok()) {
      ASSERT_TRUE(relabelled.ok().outcome == bp::LookupOutcome::row);
      ASSERT_EQ(relabelled.ok().stats.mc_blocks.total, 1234u);
      ASSERT_EQ(relabelled.ok().stats.shard_blocks.total, 5678u);
    }
  }
  // count and complete must say what the proof shows.
  for (const auto *base : {&hit, &successor}) {
    const auto &key = base == &hit ? k.a : k.high;
    for (auto [count, complete] : {std::pair<int, bool>{0, true}, {1, true}, {0, false}, {2, false}}) {
      auto reply = *base;
      reply.count = count;
      reply.complete = complete;
      ASSERT_EQ(refused(reply, key), static_cast<int>(bp::Failure::evidence_invalid));
    }
  }
  for (auto [count, complete] : {std::pair<int, bool>{1, false}, {0, false}, {1, true}}) {
    auto reply = at_end;
    reply.count = count;
    reply.complete = complete;
    ASSERT_EQ(refused(reply, k.above_max), static_cast<int>(bp::Failure::evidence_invalid));
  }
  {
    // A valid proof for another key: the path to this key is pruned from it.
    ASSERT_EQ(refused(at_end, k.a), static_cast<int>(bp::Failure::evidence_invalid));
    ASSERT_EQ(refused(hit, k.above_max), static_cast<int>(bp::Failure::evidence_invalid));
    // The right root with the whole dictionary pruned.
    auto reply = hit;
    reply.data_proof = proof_of(point.state_root, [](td::Ref<vm::Cell> root) {
      vm::CellSlice state = vm::load_cell_slice(root);
      vm::load_cell_slice(state.prefetch_ref(2));
      vm::CellSlice extra = vm::load_cell_slice(state.prefetch_ref(3));
      vm::load_cell_slice(extra.prefetch_ref(1));
    });
    ASSERT_EQ(refused(reply, k.a), static_cast<int>(bp::Failure::evidence_invalid));
  }
  {
    // Another block's header, another block's state, cut bytes.
    auto reply = hit;
    reply.state_proof = point_reply(other, k.a).state_proof;
    ASSERT_EQ(refused(reply, k.a), static_cast<int>(bp::Failure::evidence_invalid));
    reply = hit;
    reply.data_proof = point_reply(other, k.a).data_proof;
    ASSERT_EQ(refused(reply, k.a), static_cast<int>(bp::Failure::evidence_invalid));
    reply = hit;
    reply.data_proof.resize(reply.data_proof.size() - 3);
    ASSERT_EQ(refused(reply, k.a), static_cast<int>(bp::Failure::evidence_invalid));
    reply = hit;
    reply.data_proof.assign(bp::kMaxStatsDataProofBytes + 1, 'x');
    ASSERT_EQ(refused(reply, k.a), static_cast<int>(bp::Failure::resource_limit));
  }
  {
    // A state without statistics, and one with the augmented encoding, give no
    // dictionary to this reader; neither is "no row".
    for (auto kind : {StatsKind::NotRecorded, StatsKind::Augmented}) {
      StateSpec bad = spec;
      bad.seqno = 5300 + static_cast<td::uint32>(kind);
      bad.stats = kind;
      if (kind == StatsKind::NotRecorded) {
        bad.rows.clear();
      }
      const auto bad_point = must(ro_synth::build_chain_point(bad), "state");
      ro_verify::StatsReply reply;
      reply.mode = 3;
      reply.id = bad_point.id;
      reply.count = 0;
      reply.complete = true;
      reply.state_proof = must(ro_synth::serve_state_root_proof(bad_point), "state root proof");
      // The cells the node's own reader of the dictionary touches.
      reply.data_proof = proof_of(bad_point.state_root,
                                  [](td::Ref<vm::Cell> root) { block::get_block_create_stats_dict(std::move(root)); });
      auto lookup = bp::classify_point_lookup(bad_point.id, as_answer(reply), k.a);
      ASSERT_TRUE(is_failure(lookup.error(), bp::Failure::state_invalid));
    }
  }
}

TEST(BlockProduction, rendering_is_exact) {
  tos::BlockIdExt block;
  block.id = tos::BlockId{tos::masterchainId, tos::shardIdAll, 406628};
  // Hashes whose Base64 uses '+', '/' and padding.
  std::memset(block.root_hash.data(), 0xfb, 32);
  std::memset(block.file_hash.data(), 0xff, 32);
  const std::string block_json =
      "{\"@type\":\"tos.blockIdExt\",\"workchain\":-1,\"shard\":\"-9223372036854775808\",\"seqno\":406628,"
      "\"root_hash\":\"+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s=\","
      "\"file_hash\":\"//////////////////////////////////////////8=\"}";

  // No validators at all is still a well-formed result.
  ASSERT_EQ(bp::render_block_production(block, 0, {}),
            "{\"block\":" + block_json + ",\"block_utime\":0,\"validators\":[]}");

  auto id = [](unsigned char first, unsigned char last) {
    td::Bits256 value = td::Bits256::zero();
    value.data()[0] = first;
    value.data()[31] = last;
    return value;
  };
  // Given out of order; written by unsigned byte order, so 0x80 and 0xff come
  // after 0x7f and not before 0x00.
  std::vector<bp::Row> rows = {
      {id(0xff, 0x01), 18446744073709551615ULL, {}},
      {id(0x80, 0x02), 1, bp::MemberStats{{9007199254740993ULL, 1798022100}, {9223372036854775808ULL, 4294967295u}}},
      {id(0x00, 0x03), 0, bp::MemberStats{{0, 1798022190}, {18446744073709551615ULL, 0}}},
      {id(0x7f, 0x04), 9007199254740993ULL, {}},
      {id(0x00, 0x02), 7, bp::MemberStats{{1234, 1798022100}, {5678, 1798022190}}},
  };
  const std::string expected =
      "{\"block\":" + block_json +
      ",\"block_utime\":4294967295,\"validators\":["
      "{\"validator_id\":\"0000000000000000000000000000000000000000000000000000000000000002\",\"weight\":\"7\","
      "\"stats\":{\"mc_blocks\":{\"total\":\"1234\",\"last_updated\":1798022100},"
      "\"shard_blocks\":{\"total\":\"5678\",\"last_updated\":1798022190}}},"
      "{\"validator_id\":\"0000000000000000000000000000000000000000000000000000000000000003\",\"weight\":\"0\","
      "\"stats\":{\"mc_blocks\":{\"total\":\"0\",\"last_updated\":1798022190},"
      "\"shard_blocks\":{\"total\":\"18446744073709551615\",\"last_updated\":0}}},"
      "{\"validator_id\":\"7f00000000000000000000000000000000000000000000000000000000000004\","
      "\"weight\":\"9007199254740993\",\"stats\":null},"
      "{\"validator_id\":\"8000000000000000000000000000000000000000000000000000000000000002\",\"weight\":\"1\","
      "\"stats\":{\"mc_blocks\":{\"total\":\"9007199254740993\",\"last_updated\":1798022100},"
      "\"shard_blocks\":{\"total\":\"9223372036854775808\",\"last_updated\":4294967295}}},"
      "{\"validator_id\":\"ff00000000000000000000000000000000000000000000000000000000000001\","
      "\"weight\":\"18446744073709551615\",\"stats\":null}]}";
  ASSERT_EQ(bp::render_block_production(block, 4294967295u, rows), expected);
  // The order of the input does not matter.
  std::reverse(rows.begin(), rows.end());
  ASSERT_EQ(bp::render_block_production(block, 4294967295u, rows), expected);

  // The independent renderer of this file writes the same bytes, so it can
  // stand for the expectation in the tests below.
  std::vector<ExpectedRow> reference = {
      {id(0xff, 0x01), 18446744073709551615ULL, false, {0, 0}, {0, 0}},
      {id(0x80, 0x02), 1, true, {9007199254740993ULL, 1798022100}, {9223372036854775808ULL, 4294967295u}},
      {id(0x00, 0x03), 0, true, {0, 1798022190}, {18446744073709551615ULL, 0}},
      {id(0x7f, 0x04), 9007199254740993ULL, false, {0, 0}, {0, 0}},
      {id(0x00, 0x02), 7, true, {1234, 1798022100}, {5678, 1798022190}},
  };
  ASSERT_EQ(reference_result(block, 4294967295u, reference), expected);

  // A thousand members: one entry each, in order, nothing cut.
  std::vector<bp::Row> many;
  for (unsigned i = 0; i < bp::kMaxMembers; i++) {
    td::Bits256 value = td::Bits256::zero();
    value.data()[0] = static_cast<unsigned char>(255 - (i >> 8));
    value.data()[1] = static_cast<unsigned char>(255 - (i & 0xff));
    many.push_back(bp::Row{value, i, {}});
  }
  auto rendered = bp::render_block_production(block, 1, many);
  std::size_t entries = 0;
  std::string previous;
  for (std::size_t at = rendered.find("\"validator_id\":\""); at != std::string::npos;
       at = rendered.find("\"validator_id\":\"", at + 1)) {
    auto hex = rendered.substr(at + 16, 64);
    ASSERT_TRUE(previous < hex);
    previous = hex;
    entries++;
  }
  ASSERT_EQ(entries, bp::kMaxMembers);
}

TEST(BlockProduction, cache_is_keyed_by_the_whole_block_and_bounded_twice) {
  const auto block = cache_block;
  auto text = [](char c, std::size_t size) { return std::string(size, c); };
  {
    // The same height with another root hash, or another file hash, is
    // another block.
    bp::ResultCache cache(8, 3 * compact_capacity(text('a', 10)));
    cache.store(block(10, 1, 1), text('a', 10));
    cache.store(block(10, 2, 1), text('b', 10));
    cache.store(block(10, 1, 2), text('c', 10));
    ASSERT_EQ(cache.entries(), 3u);
    ASSERT_EQ(*cache.find(block(10, 1, 1)), std::string(10, 'a'));
    ASSERT_EQ(*cache.find(block(10, 2, 1)), std::string(10, 'b'));
    ASSERT_EQ(*cache.find(block(10, 1, 2)), std::string(10, 'c'));
    ASSERT_TRUE(cache.find(block(10, 2, 2)) == nullptr);
    ASSERT_TRUE(cache.find(block(11, 1, 1)) == nullptr);
  }
  {
    // By count: the least recently used entry leaves, and a find is a use.
    // The byte bound has room for all three.
    bp::ResultCache cache(2, 3 * compact_capacity(text('a', 10)));
    cache.store(block(1, 1, 1), text('a', 10));
    cache.store(block(2, 1, 1), text('b', 10));
    ASSERT_TRUE(cache.find(block(1, 1, 1)) != nullptr);
    cache.store(block(3, 1, 1), text('c', 10));
    ASSERT_EQ(cache.entries(), 2u);
    ASSERT_TRUE(cache.find(block(2, 1, 1)) == nullptr);
    ASSERT_TRUE(cache.find(block(1, 1, 1)) != nullptr);
    ASSERT_TRUE(cache.find(block(3, 1, 1)) != nullptr);
  }
  {
    // By bytes: entries leave until the new one fits; one larger than the
    // whole bound is not kept and evicts nothing. The bound has room for two
    // of the shorter texts and for a shorter and the longer one, and so never
    // for all three.
    const std::size_t shorter = compact_capacity(text('a', 40));
    const std::size_t longer = compact_capacity(text('c', 60));
    const std::size_t bound = std::max(2 * shorter, shorter + longer);
    bp::ResultCache cache(100, bound);
    cache.store(block(1, 1, 1), text('a', 40));
    cache.store(block(2, 1, 1), text('b', 40));
    ASSERT_EQ(cache.entries(), 2u);
    ASSERT_EQ(cache.bytes(), 2 * shorter);
    cache.store(block(3, 1, 1), text('c', 60));
    ASSERT_EQ(cache.entries(), 2u);
    ASSERT_EQ(cache.bytes(), shorter + longer);
    ASSERT_TRUE(cache.find(block(1, 1, 1)) == nullptr);
    ASSERT_TRUE(cache.find(block(2, 1, 1)) != nullptr);
    ASSERT_TRUE(cache.find(block(3, 1, 1)) != nullptr);
    // A text longer than the bound is kept in more than the bound whatever
    // room its copy is given. It is still handed back to be answered with.
    ASSERT_EQ(*cache.store(block(4, 1, 1), text('d', bound + 1)), std::string(bound + 1, 'd'));
    ASSERT_EQ(cache.entries(), 2u);
    ASSERT_EQ(cache.bytes(), shorter + longer);
    ASSERT_TRUE(cache.find(block(4, 1, 1)) == nullptr);
    ASSERT_TRUE(cache.find(block(2, 1, 1)) != nullptr);
    ASSERT_TRUE(cache.find(block(3, 1, 1)) != nullptr);
  }
  {
    // One that fills the bound by itself takes the place of whatever is kept.
    const std::size_t whole = compact_capacity(text('e', 100));
    bp::ResultCache cache(100, whole);
    cache.store(block(5, 1, 1), text('e', 100));
    ASSERT_EQ(cache.entries(), 1u);
    ASSERT_EQ(cache.bytes(), whole);
    cache.store(block(6, 1, 1), text('g', 100));
    ASSERT_EQ(cache.entries(), 1u);
    ASSERT_EQ(cache.bytes(), whole);
    ASSERT_TRUE(cache.find(block(5, 1, 1)) == nullptr);
    ASSERT_EQ(*cache.find(block(6, 1, 1)), std::string(100, 'g'));
  }
  {
    // Storing a block again replaces its entry and its charge. The bound has
    // room for both texts at once, so only the replacement explains the sums.
    const std::size_t small = compact_capacity(text('f', 30));
    const std::size_t large = compact_capacity(text('e', 100));
    bp::ResultCache cache(100, small + large);
    cache.store(block(5, 1, 1), text('e', 100));
    ASSERT_EQ(cache.entries(), 1u);
    ASSERT_EQ(cache.bytes(), large);
    cache.store(block(5, 1, 1), text('f', 30));
    ASSERT_EQ(cache.entries(), 1u);
    ASSERT_EQ(cache.bytes(), small);
    ASSERT_EQ(*cache.find(block(5, 1, 1)), std::string(30, 'f'));
    cache.store(block(5, 1, 1), text('e', 100));
    ASSERT_EQ(cache.entries(), 1u);
    ASSERT_EQ(cache.bytes(), large);
    ASSERT_EQ(*cache.find(block(5, 1, 1)), std::string(100, 'e'));
  }
  {
    // A cache of no entries keeps nothing.
    bp::ResultCache cache(0, 100);
    ASSERT_EQ(*cache.store(block(1, 1, 1), text('a', 1)), "a");
    ASSERT_EQ(cache.entries(), 0u);
    ASSERT_EQ(cache.bytes(), 0u);
  }
}

TEST(BlockProduction, the_cache_charges_the_memory_it_keeps_and_not_the_length_of_the_text) {
  const auto block = cache_block;
  // `size` characters in a buffer with room for at least `capacity`, as a
  // text has that was written piece by piece.
  auto roomy = [](char c, std::size_t size, std::size_t capacity) {
    std::string text;
    text.reserve(capacity);
    text.assign(size, c);
    return text;
  };
  {
    // The buffer a result arrives in is not what is kept: the bound here is
    // what a compact copy of the text takes, the buffer is several times
    // that, and the text is kept.
    const std::size_t compact = compact_capacity(std::string(100, 'a'));
    bp::ResultCache cache(8, compact);
    auto given = roomy('a', 100, 4 * compact);
    ASSERT_TRUE(given.capacity() > compact);
    auto kept = cache.store(block(1, 1, 1), std::move(given));
    ASSERT_TRUE(kept != nullptr);
    ASSERT_EQ(*kept, std::string(100, 'a'));
    ASSERT_EQ(kept->capacity(), compact);
    ASSERT_TRUE(cache.find(block(1, 1, 1)) == kept);
    ASSERT_EQ(cache.entries(), 1u);
    ASSERT_EQ(cache.bytes(), compact);
  }
  {
    // The charge is the capacity of the kept copy, on the way in and on the
    // way out. A standard library keeps a text this short in more room than
    // its length, which is where a charge by length would differ.
    const std::string tiny(3, 'a');
    const std::size_t capacity = compact_capacity(tiny);
    const std::size_t larger = compact_capacity(std::string(40, 'c'));
    const std::size_t bound = 2 * capacity + larger;
    bp::ResultCache cache(8, bound);
    auto first = cache.store(block(1, 1, 1), roomy('a', 3, 4 * bound));
    ASSERT_EQ(first->capacity(), capacity);
    ASSERT_EQ(cache.bytes(), capacity);
    auto second = cache.store(block(2, 1, 1), roomy('b', 3, 4 * bound));
    ASSERT_EQ(cache.bytes(), 2 * capacity);
    // Replacing an entry returns its whole charge before the new one is added.
    auto third = cache.store(block(1, 1, 1), roomy('c', 40, 4 * bound));
    ASSERT_EQ(third->capacity(), larger);
    ASSERT_EQ(cache.entries(), 2u);
    ASSERT_EQ(cache.bytes(), capacity + larger);
    ASSERT_EQ(cache.bytes(), second->capacity() + third->capacity());

    // A bound one below the capacity keeps nothing, although the text may be
    // well under it: it is the memory that would be over the bound.
    bp::ResultCache narrow(8, capacity - 1);
    ASSERT_EQ(*narrow.store(block(1, 1, 1), tiny), tiny);
    ASSERT_EQ(narrow.entries(), 0u);
    ASSERT_EQ(narrow.bytes(), 0u);
    ASSERT_TRUE(narrow.find(block(1, 1, 1)) == nullptr);
    // At exactly the capacity it is kept, and the next one replaces it.
    bp::ResultCache snug(8, capacity);
    snug.store(block(1, 1, 1), tiny);
    ASSERT_EQ(snug.entries(), 1u);
    ASSERT_EQ(snug.bytes(), capacity);
    snug.store(block(2, 1, 1), tiny);
    ASSERT_EQ(snug.entries(), 1u);
    ASSERT_EQ(snug.bytes(), capacity);
    ASSERT_TRUE(snug.find(block(1, 1, 1)) == nullptr);
  }
  {
    // Texts of many lengths in buffers four times as large: after every step
    // the charge is the capacity of every string still kept, each of those is
    // a compact copy, and the charge is within the bound. A bound of what the
    // largest copy takes has room for any one of them and for no other beside
    // the largest, so entries are certain to leave; the wider bound keeps
    // several at a time.
    std::vector<std::size_t> sizes;
    std::size_t largest = 0;
    for (std::size_t i = 0; i < 200; i++) {
      sizes.push_back(1 + (i * 37) % 400);
      largest = std::max(largest, compact_capacity(std::string(sizes.back(), 'x')));
    }
    for (std::size_t bound : {largest, 4 * largest}) {
      bp::ResultCache cache(64, bound);
      std::vector<tos::BlockIdExt> blocks;
      for (std::size_t i = 0; i < sizes.size(); i++) {
        blocks.push_back(block(static_cast<td::uint32>(1000 + i), 1, 1));
        cache.store(blocks.back(), roomy('x', sizes[i], 4 * sizes[i] + 64));
        std::size_t retained = 0;
        std::size_t entries = 0;
        for (const auto &known : blocks) {
          if (auto kept = cache.find(known)) {
            ASSERT_EQ(kept->capacity(), compact_capacity(*kept));
            retained += kept->capacity();
            entries++;
          }
        }
        ASSERT_EQ(entries, cache.entries());
        ASSERT_TRUE(entries >= 1);
        ASSERT_TRUE(cache.find(blocks.back()) != nullptr);
        ASSERT_EQ(cache.bytes(), retained);
        ASSERT_TRUE(cache.bytes() <= bound);
      }
      if (bound == largest) {
        ASSERT_TRUE(cache.entries() < blocks.size());
      }
    }
  }
}

TEST(BlockProduction, rendered_results_are_kept_within_the_byte_bound) {
  // Sixty-four results as the renderer writes them. A rendered text sits in
  // a buffer that grew while it was written; how far is the standard
  // library's choice, so each buffer is widened here to more than twice what
  // a compact copy of its text takes. The bound has room for compact copies
  // of all sixty-four and for nothing more.
  const std::size_t results = 64;
  std::vector<bp::Row> rows;
  for (unsigned i = 0; i < 100; i++) {
    td::Bits256 value = td::Bits256::zero();
    value.data()[0] = static_cast<unsigned char>(i);
    rows.push_back(bp::Row{value, i + 1, bp::MemberStats{{1000 + i, 1798022100}, {2000 + i, 1798022190}}});
  }
  auto render = [&rows](const tos::BlockIdExt &block) {
    auto rendered = bp::render_block_production(block, 1798022200, rows);
    rendered.reserve(2 * compact_capacity(rendered) + 1);
    return rendered;
  };
  std::vector<tos::BlockIdExt> blocks;
  std::size_t bound = 0;
  std::size_t buffers = 0;
  for (std::size_t i = 0; i < results; i++) {
    blocks.push_back(cache_block(static_cast<td::uint32>(700000 + i), 3, 4));
    auto rendered = render(blocks.back());
    bound += compact_capacity(rendered);
    buffers += rendered.capacity();
  }
  // What this case is about: the buffers together are over the bound.
  ASSERT_TRUE(buffers > bound);

  bp::ResultCache cache(results, bound);
  std::vector<std::shared_ptr<const std::string>> stored;
  for (const auto &block : blocks) {
    auto rendered = render(block);
    const auto text = rendered;
    stored.push_back(cache.store(block, std::move(rendered)));
    ASSERT_EQ(*stored.back(), text);
  }
  // Every result is kept, each as a compact copy, and the charge is what
  // those copies occupy: the whole bound.
  ASSERT_EQ(cache.entries(), results);
  std::size_t retained = 0;
  for (std::size_t i = 0; i < results; i++) {
    auto kept = cache.find(blocks[i]);
    ASSERT_TRUE(kept != nullptr);
    ASSERT_TRUE(kept == stored[i]);
    ASSERT_EQ(kept->capacity(), compact_capacity(*kept));
    retained += kept->capacity();
  }
  ASSERT_EQ(retained, bound);
  ASSERT_EQ(cache.bytes(), bound);
}

TEST(BlockProduction, failures_map_to_their_error_kinds) {
  struct Case {
    bp::Failure failure;
    const char *reason;
    int code;
    bool retryable;
  };
  const std::vector<Case> cases = {
      {bp::Failure::block_id_mismatch, "BLOCK_ID_MISMATCH", -32009, false},
      {bp::Failure::evidence_invalid, "EVIDENCE_INVALID", -32603, false},
      {bp::Failure::state_invalid, "STATE_INVALID", -32603, false},
      {bp::Failure::resource_limit, "RESOURCE_LIMIT", -32603, false},
      {bp::Failure::config_param_absent, "CONFIG_PARAM_ABSENT", -32004, false},
      {bp::Failure::stats_not_recorded, "CREATOR_STATS_NOT_RECORDED", -32004, false},
      {bp::Failure::stats_format_unsupported, "CREATOR_STATS_FORMAT_UNSUPPORTED", -32006, false},
      {bp::Failure::block_unavailable, "BLOCK_UNAVAILABLE", -32004, false},
      {bp::Failure::upstream_unavailable, "UPSTREAM_UNAVAILABLE", -32603, true},
      {bp::Failure::rate_limited, "RATE_LIMITED", -32005, true},
      {bp::Failure::internal, "INTERNAL_ERROR", -32603, false},
  };
  for (const auto &c : cases) {
    const auto &kind = bp::error_kind(bp::refusal(c.failure, "x"));
    ASSERT_EQ(std::string(kind.reason), std::string(c.reason));
    ASSERT_EQ(kind.code, c.code);
    ASSERT_EQ(kind.retryable, c.retryable);
  }
  // A status from anywhere else is an internal error.
  ASSERT_EQ(std::string(bp::error_kind(td::Status::Error(651, "x")).reason), "INTERNAL_ERROR");
  ASSERT_EQ(std::string(bp::error_kind(td::Status::Error("x")).reason), "INTERNAL_ERROR");

  // Errors of the query path keep the contract's distinction: only data the
  // node has collected is gone for good; "not ready" alone is not.
  auto collected = td::Status::Error(tos::ErrorCode::notready, td::Slice(tos::kPackageGarbageCollected));
  auto state_collected =
      td::Status::Error(tos::ErrorCode::error, PSLICE() << "cannot load: " << tos::kStateGarbageCollected);
  auto not_ready = td::Status::Error(tos::ErrorCode::notready, "ltdb: block not found");
  auto timeout = td::Status::Error(tos::ErrorCode::timeout, "Request timeout");
  auto other = td::Status::Error(tos::ErrorCode::error, "cannot extract block create stats from mc state");
  ASSERT_TRUE(is_failure(bp::upstream_failure(collected, "q"), bp::Failure::block_unavailable));
  ASSERT_TRUE(is_failure(bp::upstream_failure(state_collected, "q"), bp::Failure::block_unavailable));
  ASSERT_TRUE(is_failure(bp::upstream_failure(not_ready, "q"), bp::Failure::upstream_unavailable));
  ASSERT_TRUE(is_failure(bp::upstream_failure(timeout, "q"), bp::Failure::upstream_unavailable));
  ASSERT_TRUE(is_failure(bp::upstream_failure(other, "q"), bp::Failure::internal));

  // The lite-server query's own timeout is that code with that whole message.
  // Either one alone is not, and the collection markers still decide first.
  auto lite_timeout = td::Status::Error(bp::kLiteQueryTimeoutCode, td::Slice(bp::kLiteQueryTimeoutMessage));
  ASSERT_EQ(bp::kLiteQueryTimeoutCode, -503);
  ASSERT_EQ(std::string(bp::kLiteQueryTimeoutMessage), "timeout");
  ASSERT_TRUE(is_failure(bp::upstream_failure(lite_timeout, "q"), bp::Failure::upstream_unavailable));
  for (const char *message : {"timeout ", "Timeout", "query timeout", "timeout: cannot load state", ""}) {
    ASSERT_TRUE(
        is_failure(bp::upstream_failure(td::Status::Error(-503, td::Slice(message)), "q"), bp::Failure::internal));
  }
  for (int code : {-400, 503, -504, 652000}) {
    ASSERT_TRUE(is_failure(bp::upstream_failure(td::Status::Error(code, "timeout"), "q"), bp::Failure::internal));
  }
  auto collected_under_that_code = td::Status::Error(-503, td::Slice(tos::kStateGarbageCollected));
  ASSERT_TRUE(is_failure(bp::upstream_failure(collected_under_that_code, "q"), bp::Failure::block_unavailable));
}

TEST(BlockProduction, the_query_budget_counts_slots_until_their_last_copy_goes) {
  auto budget = bp::QueryBudget::create(2);
  auto first = budget->acquire();
  auto second = budget->acquire();
  ASSERT_TRUE(first != nullptr && second != nullptr);
  ASSERT_EQ(budget->outstanding(), 2u);
  ASSERT_TRUE(budget->acquire() == nullptr);
  // A refused request takes nothing.
  ASSERT_EQ(budget->outstanding(), 2u);
  auto copy = first;
  first.reset();
  ASSERT_EQ(budget->outstanding(), 2u);
  copy.reset();
  ASSERT_EQ(budget->outstanding(), 1u);
  ASSERT_TRUE(budget->acquire() != nullptr);
  // That slot was dropped at once.
  ASSERT_EQ(budget->outstanding(), 1u);
  // A slot outlives the last other reference to its budget.
  std::weak_ptr<bp::QueryBudget> watch = budget;
  budget.reset();
  ASSERT_TRUE(!watch.expired());
  ASSERT_EQ(watch.lock()->outstanding(), 1u);
  second.reset();
  ASSERT_TRUE(watch.expired());
  // A budget of zero never grants.
  ASSERT_TRUE(bp::QueryBudget::create(0)->acquire() == nullptr);
}

// ═══ 2. The server ═══════════════════════════════════════════════════════

TEST(BlockProductionServer, answers_a_fixed_block_with_one_lookup_per_member) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  Fixture fixture(backend);
  auto body = fixture.call(seqno_params(5000), "7");
  ASSERT_EQ(body, ok_body("7", chain.expected));
  auto counts = backend->counts();
  ASSERT_EQ(counts.resolve, 1);
  ASSERT_EQ(counts.config, 1);
  // The dictionary has rows of non-members and lacks rows of members; the
  // number of lookups is the number of members all the same.
  ASSERT_EQ(counts.stats, static_cast<int>(chain.spec.cp34.size()));
  // Each member was asked for by its own id, once.
  auto keys = backend->stats_keys();
  std::set<td::Bits256> asked(keys.begin(), keys.end());
  ASSERT_EQ(asked.size(), chain.spec.cp34.size());
  for (const auto &member : chain.spec.cp34) {
    ASSERT_TRUE(asked.count(member.validator_id) == 1);
  }
  ASSERT_TRUE(asked.count(td::Bits256::zero()) == 0);
}

TEST(BlockProductionServer, lookups_follow_the_member_list_not_the_dictionary) {
  Chain chain;
  chain.spec.seqno = 5600;
  chain.spec.gen_utime = 1798005600;
  // Five hundred rows of validators that are not members, three members.
  for (unsigned i = 0; i < 500; i++) {
    td::Bits256 key = td::Bits256::zero();
    key.data()[0] = static_cast<unsigned char>(i >> 8);
    key.data()[1] = static_cast<unsigned char>(i & 0xff);
    key.data()[2] = 0x55;
    chain.spec.rows.push_back({key, row_of(i + 1, 1798000000u + i, i + 2, 1798000001u + i)});
  }
  chain.spec.rows.push_back({chain.keys.a, row_of(11, 1798005001, 12, 1798005002)});
  chain.spec.cp34 = {{chain.keys.a, 1}, {chain.keys.high, 1}, {chain.keys.above_max, 1}};
  chain.point = must(ro_synth::build_chain_point(chain.spec), "state");
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  Fixture fixture(backend);
  ASSERT_EQ(fixture.call(seqno_params(5600)), ok_body("1", expected_for(chain.point, chain.spec)));
  ASSERT_EQ(backend->counts().stats, 3);
}

TEST(BlockProductionServer, the_first_answer_must_be_the_block_that_was_asked_for) {
  const auto chain = main_chain();
  const auto next = other_chain(5001);
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  backend->add(next.point);
  // Asked for 5000, the backend answers with the real block 5001. Everything
  // after that would be consistent with 5001.
  backend->redirect_lookup(5000, 5001);
  Fixture fixture(backend);
  auto body = fixture.call(seqno_params(5000));
  ASSERT_TRUE(has_error(body, "EVIDENCE_INVALID", -32603, false));
  auto counts = backend->counts();
  ASSERT_EQ(counts.resolve, 1);
  ASSERT_EQ(counts.config, 0);
  ASSERT_EQ(counts.stats, 0);
}

TEST(BlockProductionServer, a_later_answer_for_another_block_is_a_mismatch) {
  const auto chain = main_chain();
  auto flip_file_hash = [](tos::BlockIdExt &id) { id.file_hash.data()[17] ^= 0x10; };
  {
    auto backend = std::make_shared<Backend>();
    backend->add(chain.point);
    backend->tamper_config([&](ro_verify::ConfigReply &reply) { flip_file_hash(reply.id); });
    Fixture fixture(backend);
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "BLOCK_ID_MISMATCH", -32009, false));
    ASSERT_EQ(backend->counts().stats, 0);
    // Nothing was kept: an honest backend is asked again from the start.
    backend->tamper_config({});
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
    ASSERT_EQ(backend->counts().config, 2);
  }
  {
    // The same on one statistics answer in the middle of the table.
    auto backend = std::make_shared<Backend>();
    backend->add(chain.point);
    backend->tamper_stats_at(3, [&](ro_verify::StatsReply &reply) { flip_file_hash(reply.id); });
    Fixture fixture(backend);
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "BLOCK_ID_MISMATCH", -32009, false));
    backend->tamper_stats_at(-1, {});
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
    ASSERT_EQ(backend->counts().config, 2);
  }
}

TEST(BlockProductionServer, the_head_is_fixed_once_and_a_moving_head_changes_nothing) {
  const auto chain = main_chain();
  const auto next = other_chain(5001);
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  backend->add(next.point);
  backend->set_head(5000);
  // While the table is being read the head moves on; block 5000 stays
  // readable, and the answer is for block 5000.
  backend->move_head_on_first_lookup(5001);
  Fixture fixture(backend);
  ASSERT_EQ(fixture.call("{}"), ok_body("1", chain.expected));
  ASSERT_EQ(backend->counts().resolve, 1);
  // The next call without a height is fixed to the new head.
  ASSERT_EQ(fixture.call("{}"), ok_body("1", next.expected));
  // The time is that of each block's own state.
  ASSERT_TRUE(chain.expected.find("\"block_utime\":1798005000,") != std::string::npos);
  ASSERT_TRUE(next.expected.find("\"block_utime\":1798005001,") != std::string::npos);
}

TEST(BlockProductionServer, answers_out_of_order_fill_the_same_table) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  backend->hold(false, false, true);
  bp::Limits limits;
  limits.max_lookups_in_flight = 3;
  Fixture fixture(backend, limits);
  auto call = fixture.start(seqno_params(5000));
  std::size_t delivered = 0;
  while (delivered < chain.spec.cp34.size()) {
    ASSERT_TRUE(fixture.pump_until([&] { return backend->counts().held > 0; }));
    // Let the server send everything its bound allows before answering.
    fixture.pump(0.05);
    auto held = backend->take_held();
    delivered += held.size();
    // Newest first.
    std::reverse(held.begin(), held.end());
    fixture.deliver(std::move(held));
  }
  ASSERT_TRUE(fixture.pump_until([&] { return call->done.load(); }));
  ASSERT_EQ(call->answer(), ok_body("1", chain.expected));
  // Never more lookups in flight than the bound.
  ASSERT_EQ(backend->counts().max_stats_in_flight, 3u);
  ASSERT_EQ(backend->counts().stats, static_cast<int>(chain.spec.cp34.size()));
}

TEST(BlockProductionServer, the_deadline_ends_the_call_and_late_answers_change_nothing) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  backend->hold(false, false, true);
  bp::Limits limits;
  limits.call_deadline_seconds = 0.3;
  limits.max_lookups_in_flight = 4;
  Fixture fixture(backend, limits);
  auto call = fixture.start(seqno_params(5000));
  ASSERT_TRUE(fixture.pump_until([&] { return call->done.load(); }));
  ASSERT_TRUE(has_error(call->answer(), "UPSTREAM_UNAVAILABLE", -32603, true));
  // Dispatch stopped at the in-flight bound: nothing was sent after it.
  auto counts = backend->counts();
  ASSERT_EQ(counts.stats, 4);
  ASSERT_EQ(counts.held, 4u);
  // The held answers arrive after the deadline: good ones and one failure.
  auto held = backend->take_held();
  held[1].answer = td::Status::Error(tos::ErrorCode::error, "late failure");
  fixture.deliver(std::move(held));
  fixture.pump(0.1);
  // No further lookup followed them, and nothing was kept: the next call
  // reads the block again from its configuration.
  ASSERT_EQ(backend->counts().stats, 4);
  backend->hold(false, false, false);
  ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
  ASSERT_EQ(backend->counts().config, 2);
  ASSERT_EQ(backend->counts().stats, 4 + static_cast<int>(chain.spec.cp34.size()));
}

// A request whose result reaches it in time and whose deadline passes before
// it takes the result. With `kept`, the result comes from the kept results;
// otherwise from a computation of the request's own.
void result_arrives_then_the_deadline_passes(bool kept) {
  // The request's alarm is an event in its queue like any other, so the
  // result for its block can reach it after the deadline and before the
  // alarm. The seam holds the request at exactly that point -- the result has
  // arrived in time, the request is about to take it -- until the deadline
  // has passed. The alarm cannot run meanwhile: the request is busy.
  const auto chain = main_chain();
  const double deadline_seconds = 0.5;
  struct Seam {
    std::atomic<bool> armed{false};
    std::atomic<int> entered{0};
    // When the request was reached by its result, by the server's clock.
    std::atomic<double> reached_at{0};
  };
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  auto seam = std::make_shared<Seam>();
  bp::Limits limits;
  limits.call_deadline_seconds = deadline_seconds;
  limits.before_completion = [seam, deadline_seconds] {
    seam->entered++;
    if (!seam->armed) {
      return;
    }
    const double reached_at = td::Time::now();
    seam->reached_at = reached_at;
    // The call began before this moment, so its deadline is before
    // `reached_at + deadline_seconds`.
    while (td::Time::now() < reached_at + deadline_seconds + 0.02) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  };
  Fixture fixture(backend, limits);
  if (kept) {
    // The result is already kept: the late request is handed it without a
    // computation of its own.
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
    ASSERT_EQ(seam->entered.load(), 1);
  }
  const int before = seam->entered.load();
  seam->armed = true;
  const double began_at = td::Time::now();
  auto body = fixture.call(seqno_params(5000), "7");
  seam->armed = false;
  ASSERT_EQ(seam->entered.load(), before + 1);
  // The result reached the request inside the deadline, so nothing but the
  // request's own reading of the time can have refused it.
  ASSERT_TRUE(seam->reached_at.load() < began_at + deadline_seconds);
  ASSERT_TRUE(has_error(body, "UPSTREAM_UNAVAILABLE", -32603, true));
  ASSERT_TRUE(body.find("the call's deadline passed") != std::string::npos);
  ASSERT_TRUE(body.find("\"id\":7") != std::string::npos);
  // The result itself was in time and is kept: the next request is answered
  // from it, and the block was computed once in all.
  ASSERT_EQ(fixture.call(seqno_params(5000), "8"), ok_body("8", chain.expected));
  ASSERT_EQ(backend->counts().config, 1);
}

TEST(BlockProductionServer, a_computed_result_that_arrives_after_the_deadline_is_answered_as_the_deadline) {
  result_arrives_then_the_deadline_passes(false);
}

TEST(BlockProductionServer, a_kept_result_that_arrives_after_the_deadline_is_answered_as_the_deadline) {
  result_arrives_then_the_deadline_passes(true);
}

TEST(BlockProductionServer, a_backend_that_never_answers_meets_the_deadline) {
  const auto chain = main_chain();
  bp::Limits limits;
  limits.call_deadline_seconds = 0.2;
  for (int stage = 0; stage < 2; stage++) {
    auto backend = std::make_shared<Backend>();
    backend->add(chain.point);
    backend->hold(stage == 0, stage == 1, false);
    Fixture fixture(backend, limits);
    auto started = td::Timestamp::now();
    auto body = fixture.call(seqno_params(5000));
    ASSERT_TRUE(has_error(body, "UPSTREAM_UNAVAILABLE", -32603, true));
    ASSERT_TRUE(td::Timestamp::now().at() - started.at() < 5.0);
    // Dropping the held promises is what a vanished backend does.
    backend->take_held();
  }
}

TEST(BlockProductionServer, statistics_header_errors_send_no_member_lookup) {
  Keys k;
  struct Case {
    StatsKind kind;
    const char *reason;
    int code;
  };
  for (const auto &c : {Case{StatsKind::NotRecorded, "CREATOR_STATS_NOT_RECORDED", -32004},
                        Case{StatsKind::Augmented, "CREATOR_STATS_FORMAT_UNSUPPORTED", -32006}}) {
    auto spec = main_spec(k);
    spec.stats = c.kind;
    if (c.kind == StatsKind::NotRecorded) {
      spec.rows.clear();
    }
    auto backend = std::make_shared<Backend>();
    backend->add(must(ro_synth::build_chain_point(spec), "state"));
    Fixture fixture(backend);
    auto body = fixture.call(seqno_params(5000));
    ASSERT_TRUE(has_error(body, c.reason, c.code, false));
    ASSERT_EQ(backend->counts().config, 1);
    ASSERT_EQ(backend->counts().stats, 0);
    // The refusal is not kept either.
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), c.reason, c.code, false));
    ASSERT_EQ(backend->counts().config, 2);
  }
}

TEST(BlockProductionServer, an_empty_dictionary_answers_null_for_every_member) {
  Keys k;
  auto spec = main_spec(k);
  spec.rows.clear();
  const auto point = must(ro_synth::build_chain_point(spec), "state");
  auto backend = std::make_shared<Backend>();
  backend->add(point);
  Fixture fixture(backend);
  auto body = fixture.call(seqno_params(5000));
  ASSERT_EQ(body, ok_body("1", expected_for(point, spec)));
  std::size_t nulls = 0;
  for (std::size_t at = body.find("\"stats\":null"); at != std::string::npos;
       at = body.find("\"stats\":null", at + 1)) {
    nulls++;
  }
  ASSERT_EQ(nulls, spec.cp34.size());
  ASSERT_EQ(backend->counts().stats, static_cast<int>(spec.cp34.size()));
}

TEST(BlockProductionServer, identical_requests_share_one_computation_and_then_the_kept_result) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  backend->hold(false, true, false);
  Fixture fixture(backend);
  std::vector<std::shared_ptr<Call>> calls;
  for (const char *id : {"1", "\"two\"", "3"}) {
    calls.push_back(fixture.start(seqno_params(5000), id));
  }
  // All three have fixed their block and wait on the one configuration query.
  ASSERT_TRUE(fixture.pump_until([&] { return backend->counts().resolve == 3 && backend->counts().held == 1; }));
  fixture.pump(0.05);
  ASSERT_EQ(backend->counts().config, 1);
  backend->hold(false, false, false);
  fixture.deliver(backend->take_held());
  ASSERT_TRUE(fixture.pump_until([&] { return calls[0]->done && calls[1]->done && calls[2]->done; }));
  // The same result bytes under each caller's own id.
  ASSERT_EQ(calls[0]->answer(), ok_body("1", chain.expected));
  ASSERT_EQ(calls[1]->answer(), ok_body("\"two\"", chain.expected));
  ASSERT_EQ(calls[2]->answer(), ok_body("3", chain.expected));
  ASSERT_EQ(backend->counts().config, 1);
  ASSERT_EQ(backend->counts().stats, static_cast<int>(chain.spec.cp34.size()));

  // A later request is answered from the kept result: the block is fixed
  // again, nothing else is asked, the bytes are the same.
  ASSERT_EQ(fixture.call(seqno_params(5000), "9"), ok_body("9", chain.expected));
  auto counts = backend->counts();
  ASSERT_EQ(counts.resolve, 4);
  ASSERT_EQ(counts.config, 1);
  ASSERT_EQ(counts.stats, static_cast<int>(chain.spec.cp34.size()));
}

TEST(BlockProductionServer, kept_results_are_evicted_by_count_and_by_bytes) {
  const auto first = main_chain();
  const auto second = other_chain(5001);
  for (int by_bytes = 0; by_bytes < 2; by_bytes++) {
    auto backend = std::make_shared<Backend>();
    backend->add(first.point);
    backend->add(second.point);
    bp::Limits limits;
    if (by_bytes) {
      // Room for either result as it is kept, and so not for both.
      limits.cache_max_bytes = std::max(compact_capacity(first.expected), compact_capacity(second.expected));
    } else {
      limits.cache_max_entries = 1;
    }
    Fixture fixture(backend, limits);
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", first.expected));
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", first.expected));
    ASSERT_EQ(backend->counts().config, 1);
    ASSERT_EQ(fixture.call(seqno_params(5001)), ok_body("1", second.expected));
    ASSERT_EQ(backend->counts().config, 2);
    // The first result made way for the second and is computed again.
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", first.expected));
    ASSERT_EQ(backend->counts().config, 3);
  }
  {
    // With room for both, neither is computed twice.
    auto backend = std::make_shared<Backend>();
    backend->add(first.point);
    backend->add(second.point);
    Fixture fixture(backend);
    for (int round = 0; round < 2; round++) {
      ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", first.expected));
      ASSERT_EQ(fixture.call(seqno_params(5001)), ok_body("1", second.expected));
    }
    ASSERT_EQ(backend->counts().config, 2);
  }
}

TEST(BlockProductionServer, backend_errors_keep_their_meaning_and_are_not_kept) {
  const auto chain = main_chain();
  struct Case {
    td::Status error;
    const char *reason;
    int code;
    bool retryable;
  };
  auto cases = [] {
    std::vector<Case> list;
    // Collected state: gone for good on this node.
    list.push_back({td::Status::Error(tos::ErrorCode::error, td::Slice(tos::kStateGarbageCollected)),
                    "BLOCK_UNAVAILABLE", -32004, false});
    list.push_back({td::Status::Error(tos::ErrorCode::notready, td::Slice(tos::kPackageGarbageCollected)),
                    "BLOCK_UNAVAILABLE", -32004, false});
    // "Not ready" without that evidence, and a timeout, can succeed later.
    list.push_back(
        {td::Status::Error(tos::ErrorCode::notready, "block is not applied"), "UPSTREAM_UNAVAILABLE", -32603, true});
    list.push_back(
        {td::Status::Error(tos::ErrorCode::timeout, "Request timeout"), "UPSTREAM_UNAVAILABLE", -32603, true});
    // Anything else has no more specific kind.
    list.push_back({td::Status::Error(tos::ErrorCode::error, "cannot extract block create stats from mc state"),
                    "INTERNAL_ERROR", -32603, false});
    return list;
  };
  for (int stage = 0; stage < 3; stage++) {
    for (auto &c : cases()) {
      auto backend = std::make_shared<Backend>();
      backend->add(chain.point);
      if (stage == 0) {
        backend->fail_resolve(c.error.clone());
      } else if (stage == 1) {
        backend->fail_config(c.error.clone());
      } else {
        backend->fail_stats_at(5, c.error.clone());
      }
      Fixture fixture(backend);
      auto body = fixture.call(seqno_params(5000));
      LOG_IF(ERROR, !has_error(body, c.reason, c.code, c.retryable)) << "stage " << stage << ": " << body;
      ASSERT_TRUE(has_error(body, c.reason, c.code, c.retryable));
      // The same block succeeds once the backend does; the failure left
      // nothing behind.
      backend->fail_resolve({});
      backend->fail_config({});
      backend->fail_stats_at(-1, td::Status::OK());
      ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
    }
  }
}

TEST(BlockProductionServer, heights_outside_what_is_served) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  Fixture fixture(backend);
  // Above the servable head: the node may get there.
  ASSERT_TRUE(has_error(fixture.call(seqno_params(5001)), "UPSTREAM_UNAVAILABLE", -32603, true));
  ASSERT_TRUE(has_error(fixture.call(seqno_params(2147483647)), "UPSTREAM_UNAVAILABLE", -32603, true));
  ASSERT_EQ(backend->counts().resolve, 2);
  ASSERT_EQ(backend->counts().config, 0);
  // An explicit zero is the zero state: refused without a single query, and
  // never answered with the head.
  auto body = fixture.call(seqno_params(0));
  ASSERT_TRUE(has_error(body, "BLOCK_UNAVAILABLE", -32004, false));
  ASSERT_EQ(backend->counts().resolve, 2);
  // A chain whose head is still the zero state has nothing to answer with.
  backend->head_is_zero_state(true);
  ASSERT_TRUE(has_error(fixture.call("{}"), "BLOCK_UNAVAILABLE", -32004, false));
  ASSERT_EQ(backend->counts().config, 0);
}

TEST(BlockProductionServer, malformed_heights_are_parameter_errors_before_any_query) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  Fixture fixture(backend);
  for (const char *params : {R"({"seqno":"5000"})", R"({"seqno":-1})", R"({"seqno":5000.0})", R"({"seqno":5e3})",
                             R"({"seqno":2147483648})", R"({"seqno":null})", R"({"seqno":true})", R"({"seqno":[5000]})",
                             R"({"seqno":{"n":5000}})", R"({"seqno":05000})", R"({"seqno":""})"}) {
    auto body = fixture.call(params);
    ASSERT_TRUE(has_error(body, "INVALID_ARGUMENT", -32602, false));
    ASSERT_TRUE(body.find("'seqno'") != std::string::npos);
  }
  auto counts = backend->counts();
  ASSERT_EQ(counts.resolve + counts.config + counts.stats, 0);
  // Members the method does not define are ignored, as everywhere.
  ASSERT_EQ(fixture.call(R"({"seqno":5000,"unexpected":1})"), ok_body("1", chain.expected));
}

TEST(BlockProductionServer, concurrency_bounds_refuse_instead_of_queueing) {
  const auto first = main_chain();
  const auto second = other_chain(5001);
  {
    // Waiters on one block.
    auto backend = std::make_shared<Backend>();
    backend->add(first.point);
    backend->hold(false, true, false);
    bp::Limits limits;
    limits.max_waiters_per_block = 2;
    Fixture fixture(backend, limits);
    auto a = fixture.start(seqno_params(5000));
    auto b = fixture.start(seqno_params(5000));
    ASSERT_TRUE(fixture.pump_until([&] { return backend->counts().resolve == 2 && backend->counts().held == 1; }));
    fixture.pump(0.05);
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "RATE_LIMITED", -32005, true));
    backend->hold(false, false, false);
    fixture.deliver(backend->take_held());
    ASSERT_TRUE(fixture.pump_until([&] { return a->done && b->done; }));
    ASSERT_EQ(a->answer(), ok_body("1", first.expected));
    ASSERT_EQ(b->answer(), ok_body("1", first.expected));
  }
  {
    // Blocks computed at once.
    auto backend = std::make_shared<Backend>();
    backend->add(first.point);
    backend->add(second.point);
    backend->hold(false, true, false);
    bp::Limits limits;
    limits.max_computations = 1;
    Fixture fixture(backend, limits);
    auto a = fixture.start(seqno_params(5000));
    ASSERT_TRUE(fixture.pump_until([&] { return backend->counts().held == 1; }));
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5001)), "RATE_LIMITED", -32005, true));
    ASSERT_EQ(backend->counts().config, 1);
    backend->hold(false, false, false);
    fixture.deliver(backend->take_held());
    ASSERT_TRUE(fixture.pump_until([&] { return a->done.load(); }));
    ASSERT_EQ(a->answer(), ok_body("1", first.expected));
    // With the first one finished there is room again.
    ASSERT_EQ(fixture.call(seqno_params(5001)), ok_body("1", second.expected));
  }
  {
    // Requests in the whole process, counted from arrival to answer.
    auto backend = std::make_shared<Backend>();
    backend->add(first.point);
    backend->hold(true, false, false);
    bp::Limits limits;
    limits.max_waiters_per_block = bp::kMaxRequestsInFlight;
    Fixture fixture(backend, limits);
    std::vector<std::shared_ptr<Call>> calls;
    for (unsigned i = 0; i < bp::kMaxRequestsInFlight; i++) {
      calls.push_back(fixture.start(seqno_params(5000)));
    }
    ASSERT_TRUE(fixture.pump_until([&] { return backend->counts().held == bp::kMaxRequestsInFlight; }));
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "RATE_LIMITED", -32005, true));
    ASSERT_EQ(backend->counts().resolve, static_cast<int>(bp::kMaxRequestsInFlight));
    backend->hold(false, false, false);
    fixture.deliver(backend->take_held());
    ASSERT_TRUE(fixture.pump_until([&] {
      for (const auto &call : calls) {
        if (!call->done) {
          return false;
        }
      }
      return true;
    }));
    for (const auto &call : calls) {
      ASSERT_EQ(call->answer(), ok_body("1", first.expected));
    }
    // Every permit was returned with its request.
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", first.expected));
  }
}

TEST(BlockProductionServer, the_byte_budget_ends_the_call_without_a_partial_table) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  const auto config = config_reply(chain.point);
  bp::Limits limits;
  // Room for the configuration answer and about two statistics answers.
  limits.request_byte_budget = config.state_proof.size() + config.config_proof.size() + 3000;
  limits.max_lookups_in_flight = 1;
  Fixture fixture(backend, limits);
  auto body = fixture.call(seqno_params(5000));
  // The block's answers are the same on every attempt, so this is a bound of
  // the method and not something to try again.
  ASSERT_TRUE(has_error(body, "RESOURCE_LIMIT", -32603, false));
  ASSERT_TRUE(body.find("validators") == std::string::npos);
  // Dispatch stopped where the budget ran out.
  const int sent = backend->counts().stats;
  ASSERT_TRUE(sent >= 1 && sent < static_cast<int>(chain.spec.cp34.size()));
  // Nothing was kept, and the second attempt ends the same way.
  ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "RESOURCE_LIMIT", -32603, false));
  ASSERT_EQ(backend->counts().config, 2);
}

TEST(BlockProductionServer, the_first_answer_must_be_a_complete_block_id) {
  const auto chain = main_chain();
  auto refused_twice = [](Fixture &fixture, Backend &backend, const std::string &params) {
    for (int attempt = 1; attempt <= 2; attempt++) {
      auto body = fixture.call(params);
      LOG_IF(ERROR, !has_error(body, "EVIDENCE_INVALID", -32603, false)) << body;
      ASSERT_TRUE(has_error(body, "EVIDENCE_INVALID", -32603, false));
      // Nothing was asked under the id, and the second call was not answered
      // from anything the first one left: it fixed its block again.
      auto counts = backend.counts();
      ASSERT_EQ(counts.resolve, attempt);
      ASSERT_EQ(counts.config, 0);
      ASSERT_EQ(counts.stats, 0);
    }
  };
  {
    // A zero file hash in every answer: no proof involves the file hash, so
    // the backend below is consistent from the first answer to the last.
    auto point = chain.point;
    point.id.file_hash.set_zero();
    auto backend = std::make_shared<Backend>();
    backend->add(point);
    Fixture fixture(backend);
    refused_twice(fixture, *backend, seqno_params(5000));
  }
  {
    // A zero root hash.
    auto backend = std::make_shared<Backend>();
    backend->add(chain.point);
    backend->tamper_resolve([](tos::BlockIdExt &id) { id.root_hash.set_zero(); });
    Fixture fixture(backend);
    refused_twice(fixture, *backend, seqno_params(5000));
    // With an honest first answer the same server reads the block in full.
    backend->tamper_resolve({});
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
    ASSERT_EQ(backend->counts().config, 1);
  }
  {
    // No height asked for, and the head answered at a height no block has.
    auto backend = std::make_shared<Backend>();
    backend->add(chain.point);
    backend->tamper_resolve([](tos::BlockIdExt &id) { id.id.seqno = 0x80000000u; });
    Fixture fixture(backend);
    refused_twice(fixture, *backend, "{}");
  }
  {
    // The head with a zero hash, either one.
    for (bool root : {true, false}) {
      auto backend = std::make_shared<Backend>();
      backend->add(chain.point);
      backend->tamper_resolve([root](tos::BlockIdExt &id) { (root ? id.root_hash : id.file_hash).set_zero(); });
      Fixture fixture(backend);
      refused_twice(fixture, *backend, "{}");
    }
  }
}

// The error a node's own query timeout arrives as: a successful transport
// answer whose bytes are an error object.
TEST(BlockProductionServer, a_lite_server_timeout_on_the_wire_can_succeed_later) {
  const auto chain = main_chain();
  struct Case {
    Backend::WireError error;
    const char *reason;
    bool retryable;
  };
  const std::vector<Case> cases = {
      {{-503, "timeout"}, "UPSTREAM_UNAVAILABLE", true},
      // Neither the code alone nor the word alone is that timeout.
      {{-503, "cannot load the state"}, "INTERNAL_ERROR", false},
      {{-400, "timeout"}, "INTERNAL_ERROR", false},
      {{-503, "timeout while waiting"}, "INTERNAL_ERROR", false},
      // Collected data under that code is still gone for good.
      {{-503, tos::kStateGarbageCollected}, "BLOCK_UNAVAILABLE", false},
  };
  for (int stage = 0; stage < 3; stage++) {
    for (const auto &c : cases) {
      auto backend = std::make_shared<Backend>();
      backend->add(chain.point);
      if (stage == 0) {
        backend->wire_error_on_resolve(c.error);
      } else if (stage == 1) {
        backend->wire_error_on_config(c.error);
      } else {
        backend->wire_error_on_stats_at(5, c.error);
      }
      Fixture fixture(backend);
      auto body = fixture.call(seqno_params(5000));
      const int code = std::string(c.reason) == "BLOCK_UNAVAILABLE" ? -32004 : -32603;
      LOG_IF(ERROR, !has_error(body, c.reason, code, c.retryable))
          << "stage " << stage << ", " << c.error.code << " '" << c.error.message << "': " << body;
      ASSERT_TRUE(has_error(body, c.reason, code, c.retryable));
      auto counts = backend->counts();
      ASSERT_EQ(counts.config, stage >= 1 ? 1 : 0);
      ASSERT_TRUE(stage == 2 ? counts.stats >= 6 : counts.stats == 0);
      // The failure left nothing behind.
      backend->wire_error_on_resolve({});
      backend->wire_error_on_config({});
      backend->wire_error_on_stats_at(-1, {0, ""});
      ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
    }
  }
}

// A call that ends while the backend still holds its queries does not give
// their slots back: later calls find them taken until the backend lets go.
TEST(BlockProductionServer, queries_the_backend_still_holds_count_against_later_calls) {
  const auto chain = main_chain();
  // The calls end by the call's deadline in one round, and by the server's
  // per-query timeout -- which answers the caller while the backend still has
  // the query -- in the other.
  for (bool by_query_timeout : {false, true}) {
    auto backend = std::make_shared<Backend>();
    backend->add(chain.point);
    backend->hold(false, false, true);
    bp::Limits limits;
    limits.max_computations = 1;
    limits.max_lookups_in_flight = 4;
    limits.max_queries_outstanding = 6;
    // Long enough for a loaded host to send a whole window before it passes.
    limits.call_deadline_seconds = by_query_timeout ? 10.0 : 0.4;
    Fixture fixture(backend, limits, true, by_query_timeout ? 0.05 : 0.0);

    // The first call leaves a full window with the backend.
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "UPSTREAM_UNAVAILABLE", -32603, true));
    ASSERT_EQ(backend->counts().held, 4u);
    // The second finds two slots for its lookups, not four.
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "UPSTREAM_UNAVAILABLE", -32603, true));
    ASSERT_EQ(backend->counts().held, 6u);
    ASSERT_EQ(backend->counts().stats, 6);
    // The third and fourth find none and send nothing at all.
    for (int i = 0; i < 2; i++) {
      auto started = td::Timestamp::now();
      ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "RATE_LIMITED", -32005, true));
      ASSERT_TRUE(td::Timestamp::now().at() - started.at() < 5.0);
    }
    auto counts = backend->counts();
    ASSERT_EQ(counts.resolve, 2);
    ASSERT_EQ(counts.config, 2);
    ASSERT_EQ(counts.stats, 6);
    ASSERT_EQ(counts.held, 6u);
    ASSERT_TRUE(counts.max_held <= limits.max_queries_outstanding);

    // The backend lets go -- by answering late in one round, by dropping the
    // callbacks unanswered in the other -- and the whole budget is back: the
    // next call runs a full window and completes.
    backend->hold(false, false, false);
    auto held = backend->take_held();
    if (by_query_timeout) {
      fixture.drop(std::move(held));
    } else {
      fixture.deliver(std::move(held));
    }
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
    ASSERT_EQ(backend->counts().stats, 6 + static_cast<int>(chain.spec.cp34.size()));
  }
}

// One lookup fails at once while the rest of its window stays with the
// backend: the call ends early, and what it left is still counted.
TEST(BlockProductionServer, an_early_failure_leaves_its_slow_queries_counted) {
  const auto chain = main_chain();
  auto backend = std::make_shared<Backend>();
  backend->add(chain.point);
  backend->hold(false, false, true);
  backend->failures_skip_the_hold(true);
  bp::Limits limits;
  limits.max_computations = 1;
  limits.max_lookups_in_flight = 4;
  limits.max_queries_outstanding = 5;
  Fixture fixture(backend, limits);
  // Each call's first lookup fails; the others it sent are held. The window
  // of four shrinks to what the budget has left: 4, then 2, then 1.
  const std::vector<std::size_t> held_after = {3, 4, 4, 4};
  const std::vector<int> sent_after = {4, 6, 7, 8};
  for (std::size_t i = 0; i < held_after.size(); i++) {
    backend->fail_stats_at(backend->counts().stats, td::Status::Error(tos::ErrorCode::notready, "state is not ready"));
    auto started = td::Timestamp::now();
    ASSERT_TRUE(has_error(fixture.call(seqno_params(5000)), "UPSTREAM_UNAVAILABLE", -32603, true));
    // Ended by the failure, long before the deadline of twenty seconds.
    ASSERT_TRUE(td::Timestamp::now().at() - started.at() < 5.0);
    auto counts = backend->counts();
    ASSERT_EQ(counts.held, held_after[i]);
    ASSERT_EQ(counts.stats, sent_after[i]);
    ASSERT_TRUE(counts.max_held <= limits.max_queries_outstanding);
  }
  // Once the slow answers arrive the budget is whole again.
  backend->fail_stats_at(-1, td::Status::OK());
  backend->hold(false, false, false);
  fixture.deliver(backend->take_held());
  ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", chain.expected));
}

TEST(BlockProductionServer, two_blocks_of_one_height_are_kept_and_computed_apart) {
  const auto main = main_chain();
  const auto fork = other_chain(5000);
  ASSERT_EQ(main.point.id.seqno(), fork.point.id.seqno());
  ASSERT_TRUE(main.point.id != fork.point.id);
  ASSERT_TRUE(main.expected != fork.expected);
  {
    // One after the other: the result kept for the first block of the height
    // does not answer for the second.
    auto backend = std::make_shared<Backend>();
    backend->add(main.point);
    Fixture fixture(backend);
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", main.expected));
    backend->add(fork.point);
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", fork.expected));
    ASSERT_EQ(backend->counts().config, 2);
    // And the second block's result is kept under its own id.
    ASSERT_EQ(fixture.call(seqno_params(5000)), ok_body("1", fork.expected));
    ASSERT_EQ(backend->counts().config, 2);
  }
  {
    // Both waiting at the same time: two computations, not one shared.
    auto backend = std::make_shared<Backend>();
    backend->add(main.point);
    backend->hold(false, true, false);
    Fixture fixture(backend);
    auto first = fixture.start(seqno_params(5000), "\"a\"");
    ASSERT_TRUE(fixture.pump_until([&] { return backend->counts().held == 1; }, 5));
    backend->add(fork.point);
    auto second = fixture.start(seqno_params(5000), "\"b\"");
    ASSERT_TRUE(fixture.pump_until([&] { return backend->counts().held == 2; }, 5));
    ASSERT_EQ(backend->counts().config, 2);
    backend->hold(false, false, false);
    fixture.deliver(backend->take_held());
    ASSERT_TRUE(fixture.pump_until([&] { return first->done && second->done; }));
    ASSERT_EQ(first->answer(), ok_body("\"a\"", main.expected));
    ASSERT_EQ(second->answer(), ok_body("\"b\"", fork.expected));
    ASSERT_EQ(backend->counts().stats, static_cast<int>(main.spec.cp34.size() + fork.spec.cp34.size()));
  }
}

TEST(BlockProductionServer, get_version_states_the_method_set_on_both_roles) {
  auto backend = std::make_shared<Backend>();
  for (bool gateway : {false, true}) {
    Fixture fixture(backend, {}, gateway);
    auto body = fixture.call("{}", "1", "getVersion");
    ASSERT_TRUE(body.find(std::string(",\"rpc_api\":2,\"role\":\"") + (gateway ? "gateway" : "node") + "\"}") !=
                std::string::npos);
  }
  auto counts = backend->counts();
  ASSERT_EQ(counts.resolve + counts.config + counts.stats, 0);
}

// ═══ 3. The stored vectors ═══════════════════════════════════════════════

TEST(BlockProductionVectors, stored_files_are_what_the_synthetic_states_generate) {
  const std::string dir = BLOCK_PRODUCTION_VECTOR_DIR;
  const auto cases = vector_cases();
  ASSERT_TRUE(cases.size() >= 3);
  for (const auto &c : cases) {
    const auto files = build_vector(c);
    auto stored_json = td::read_file_str(dir + "/" + c.name + ".json");
    auto stored_result = td::read_file_str(dir + "/" + c.name + ".result.json");
    ASSERT_TRUE(stored_json.is_ok());
    ASSERT_TRUE(stored_result.is_ok());
    ASSERT_TRUE(stored_json.ok() == files.json);
    ASSERT_TRUE(stored_result.ok() == files.result);
  }
}

// Reads a stored vector the way a second implementation would -- the block,
// the answers and nothing else -- and must arrive at the stored result.
TEST(BlockProductionVectors, stored_answers_lead_to_the_stored_result) {
  const std::string dir = BLOCK_PRODUCTION_VECTOR_DIR;
  for (const auto &c : vector_cases()) {
    auto text = must(td::read_file_str(dir + "/" + c.name + ".json"), "stored vector");
    const auto stored_result = must(td::read_file_str(dir + "/" + c.name + ".result.json"), "stored result");
    auto parsed = must(td::json_decode(td::MutableSlice(text)), "vector json");
    const auto &root = parsed.get_object();
    const auto &block_object = member_of(root, "block").get_object();
    tos::BlockIdExt block;
    block.id = tos::BlockId{tos::masterchainId, tos::shardIdAll,
                            td::to_integer<td::uint32>(member_of(block_object, "seqno").get_number())};
    block.root_hash = hash_member(block_object, "root_hash");
    block.file_hash = hash_member(block_object, "file_hash");

    const auto &queries = member_of(root, "queries").get_array();
    ASSERT_TRUE(!queries.empty());
    const auto &config_object = member_of(queries[0].get_object(), "answer").get_object();
    const auto state_proof = decoded(config_object, "state_proof");
    const auto config_proof = decoded(config_object, "config_proof");
    bp::ConfigAnswer config;
    config.mode = td::to_integer<td::int32>(member_of(config_object, "mode").get_number());
    config.id = block;
    config.state_proof = state_proof;
    config.config_proof = config_proof;
    auto view = must(bp::read_config_answer(block, config), "stored configuration answer");
    ASSERT_TRUE(view.encoding == bp::StatsEncoding::ordinary);
    ASSERT_EQ(queries.size(), view.members.size() + 1);

    std::vector<bp::Row> rows;
    for (const auto &member : view.members) {
      // The answer stored for this member's id.
      const td::JsonObject *answer_object = nullptr;
      for (std::size_t i = 1; i < queries.size(); i++) {
        const auto &query = queries[i].get_object();
        if (member_of(query, "start_after").get_string() == td::Slice(lower_hex(member.validator_id.as_slice()))) {
          answer_object = &member_of(query, "answer").get_object();
        }
      }
      ASSERT_TRUE(answer_object != nullptr);
      const auto stats_state_proof = decoded(*answer_object, "state_proof");
      const auto data_proof = decoded(*answer_object, "data_proof");
      bp::StatsAnswer answer;
      answer.mode = td::to_integer<td::int32>(member_of(*answer_object, "mode").get_number());
      answer.id = block;
      answer.count = td::to_integer<td::int32>(member_of(*answer_object, "count").get_number());
      answer.complete = member_of(*answer_object, "complete").get_boolean();
      answer.state_proof = stats_state_proof;
      answer.data_proof = data_proof;
      auto lookup = must(bp::classify_point_lookup(block, answer, member.validator_id), "stored statistics answer");
      bp::Row row{member.validator_id, member.weight, {}};
      if (lookup.outcome == bp::LookupOutcome::row) {
        row.stats = lookup.stats;
      }
      rows.push_back(row);
    }
    ASSERT_TRUE(bp::render_block_production(block, view.block_utime, rows) == stored_result);
  }
}

// The server, given a backend that holds the vectors' states, answers each
// stored request with the stored result.
TEST(BlockProductionVectors, the_server_answers_the_stored_requests_with_the_stored_results) {
  const std::string dir = BLOCK_PRODUCTION_VECTOR_DIR;
  auto backend = std::make_shared<Backend>();
  const auto cases = vector_cases();
  for (const auto &c : cases) {
    backend->add(must(ro_synth::build_chain_point(c.spec), "vector state"));
  }
  Fixture fixture(backend);
  for (const auto &c : cases) {
    const auto stored_result = must(td::read_file_str(dir + "/" + c.name + ".result.json"), "stored result");
    ASSERT_TRUE(fixture.call(seqno_params(c.spec.seqno)) == ok_body("1", stored_result));
  }
  // What the vectors are there to show.
  const auto absent = must(td::read_file_str(dir + "/new-member-without-row.result.json"), "stored result");
  ASSERT_TRUE(absent.find("\"validator_id\":\"83c0ffee00000000000000000000000000000000000000000000000000000b0b\","
                          "\"weight\":\"1\",\"stats\":null}") != std::string::npos);
  ASSERT_TRUE(absent.find(std::string(64, '0')) == std::string::npos);
  const auto former = must(td::read_file_str(dir + "/former-member-still-counted.result.json"), "stored result");
  ASSERT_TRUE(former.find("5a000000") == std::string::npos);
  ASSERT_TRUE(former.find("\"total\":\"139800\"") == std::string::npos);
  const auto before = must(td::read_file_str(dir + "/shard-count-jump-before.result.json"), "stored result");
  const auto after = must(td::read_file_str(dir + "/shard-count-jump-after.result.json"), "stored result");
  ASSERT_TRUE(before.find("\"shard_blocks\":{\"total\":\"430000\",\"last_updated\":1798300001}") != std::string::npos);
  ASSERT_TRUE(after.find("\"shard_blocks\":{\"total\":\"430005\",\"last_updated\":1798300006}") != std::string::npos);
}

int main(int argc, char **argv) {
  auto &runner = td::TestsRunner::get_default();
  runner.set_pretty_output(true);
  for (int i = 1; i < argc; i++) {
    if (!std::strcmp(argv[i], "--write-vectors")) {
      CHECK(i + 1 < argc);
      return write_vectors(argv[i + 1]);
    }
    if (!std::strcmp(argv[i], "--filter")) {
      CHECK(i + 1 < argc);
      runner.add_substr_filter(argv[++i]);
    }
  }
  runner.run_all();
  return runner.any_test_failed() ? 1 : 0;
}
