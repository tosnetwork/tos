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
#include <algorithm>
#include <atomic>
#include <cstring>
#include <set>

#include "auto/tl/lite_api.hpp"
#include "block/block-auto.h"
#include "block/block.h"
#include "block/check-proof.h"
#include "block/mc-config.h"
#include "td/utils/misc.h"
#include "vm/dict.h"
#include "vm/excno.hpp"

#include "json-rpc-server-internal.h"
#include "json-rpc-server-production.h"

namespace tos {

namespace block_production {

namespace {

int compare_ids(const td::Bits256 &a, const td::Bits256 &b) {
  return std::memcmp(a.data(), b.data(), 32);
}

// Runs a reader of verified proof cells. A cell the reader needs but the proof
// pruned surfaces as a virtualization error, and a cell that cannot be parsed
// as a cell error; both are refusals of the answer, never a reading of it.
template <class T, class F>
td::Result<T> read_proof_cells(F &&body) {
  try {
    return body();
  } catch (vm::VmVirtError &err) {
    return refusal(Failure::evidence_invalid,
                   PSLICE() << "a cell the reader needs is pruned from the proof: " << err.get_msg());
  } catch (vm::VmError &err) {
    return refusal(Failure::state_invalid, PSLICE() << "cell error while reading the proof: " << err.get_msg());
  }
}

td::Status check_answer_id(const BlockIdExt &block, const BlockIdExt &answer_id) {
  if (answer_id != block) {
    return refusal(Failure::block_id_mismatch,
                   PSLICE() << "answer refers to block " << answer_id.to_str() << " instead of " << block.to_str());
  }
  return td::Status::OK();
}

// The state `block` commits to, as proven by the two proofs of one answer.
td::Result<td::Ref<vm::Cell>> verified_state_root(const BlockIdExt &block, td::Slice state_proof, td::Slice data) {
  auto r_root = block::check_extract_state_proof(block, state_proof, data);
  if (r_root.is_error()) {
    return refusal(Failure::evidence_invalid,
                   PSLICE() << "proofs do not verify against the fixed block: " << r_root.error().message());
  }
  return r_root.move_as_ok();
}

bool unpack_counter(td::Ref<vm::CellSlice> field, Counter &counter) {
  block::gen::Counters::Record record;
  if (!tlb::csr_unpack(std::move(field), record)) {
    return false;
  }
  counter.total = record.total;
  counter.last_updated = record.last_updated;
  return true;
}

void append_counter(std::string &out, const Counter &counter) {
  out += "{\"total\":\"";
  out += std::to_string(counter.total);
  out += "\",\"last_updated\":";
  out += std::to_string(counter.last_updated);
  out += "}";
}

}  // namespace

td::Status refusal(Failure kind, td::Slice message) {
  return td::Status::Error(static_cast<int>(kind), message);
}

const json_rpc::ErrorKind &error_kind(const td::Status &status) {
  if (status.is_ok()) {
    return json_rpc::kInternalError;
  }
  switch (static_cast<Failure>(status.code())) {
    case Failure::block_id_mismatch:
      return json_rpc::kBlockIdMismatch;
    case Failure::evidence_invalid:
      return json_rpc::kEvidenceInvalid;
    case Failure::state_invalid:
      return json_rpc::kStateInvalid;
    case Failure::resource_limit:
      return json_rpc::kResourceLimit;
    case Failure::config_param_absent:
      return json_rpc::kConfigParamAbsent;
    case Failure::stats_not_recorded:
      return json_rpc::kCreatorStatsNotRecorded;
    case Failure::stats_format_unsupported:
      return json_rpc::kCreatorStatsFormatUnsupported;
    case Failure::block_unavailable:
      return json_rpc::kBlockUnavailable;
    case Failure::upstream_unavailable:
      return json_rpc::kUpstreamUnavailable;
    case Failure::rate_limited:
      return json_rpc::kRateLimited;
    case Failure::internal:
      return json_rpc::kInternalError;
  }
  return json_rpc::kInternalError;
}

td::Status upstream_failure(const td::Status &cause, td::Slice what) {
  // The contract's classifier decides; -32603 is the code of an error with no
  // more specific kind.
  const auto &kind = json_rpc::error_kind_for_upstream(cause, json_rpc::kInternalError.code);
  auto classified = Failure::internal;
  if (td::Slice(kind.reason) == td::Slice(json_rpc::kBlockUnavailable.reason)) {
    classified = Failure::block_unavailable;
  } else if (td::Slice(kind.reason) == td::Slice(json_rpc::kUpstreamUnavailable.reason)) {
    classified = Failure::upstream_unavailable;
  } else if (cause.code() == kLiteQueryTimeoutCode && cause.message() == td::Slice(kLiteQueryTimeoutMessage)) {
    // The lite-server query ran out of its own time. The contract's
    // classifier has spoken first, so collected data stays unavailable.
    classified = Failure::upstream_unavailable;
  }
  return refusal(classified, PSLICE() << what << ": " << cause.message());
}

td::Result<ConfigView> read_config_answer(const BlockIdExt &block, const ConfigAnswer &answer) {
  TRY_STATUS(check_answer_id(block, answer.id));
  // The request carries no mode bits; an answer in any other form (a key-block
  // proof, for one) is not the answer to it.
  if (answer.mode != 0) {
    return refusal(Failure::evidence_invalid,
                   PSLICE() << "configuration answer carries mode " << answer.mode << ", the request sent 0");
  }
  if (answer.state_proof.size() > kMaxHeaderProofBytes || answer.config_proof.size() > kMaxConfigProofBytes) {
    return refusal(Failure::resource_limit, "a proof of the configuration answer exceeds its size bound");
  }
  return read_proof_cells<ConfigView>([&]() -> td::Result<ConfigView> {
    TRY_RESULT(root, verified_state_root(block, answer.state_proof, answer.config_proof));
    block::gen::ShardStateUnsplit::Record state;
    block::gen::ShardIdent::Record shard;
    if (!(tlb::unpack_cell(root, state) && tlb::csr_unpack(state.shard_id, shard))) {
      return refusal(Failure::state_invalid, "the proven state cannot be unpacked");
    }
    if (shard.workchain_id != masterchainId || shard.shard_pfx_bits != 0 || state.seq_no != block.seqno()) {
      return refusal(Failure::state_invalid, "the proven state is not the masterchain state of the fixed block");
    }
    block::gen::McStateExtra::Record extra;
    if (!(state.custom->size_refs() == 1 && tlb::unpack_cell(state.custom->prefetch_ref(), extra))) {
      return refusal(Failure::state_invalid, "the masterchain extension of the proven state cannot be unpacked");
    }

    ConfigView view;
    view.block_utime = state.gen_utime;
    if ((extra.r1.flags & 1) == 0) {
      view.encoding = StatsEncoding::not_recorded;
      return view;
    }
    // Each record accepts exactly its own constructor and requires the field
    // to end where the constructor ends.
    block::gen::BlockCreateStats::Record_block_create_stats ordinary;
    block::gen::BlockCreateStats::Record_block_create_stats_ext augmented;
    if (tlb::csr_unpack(extra.r1.block_create_stats, augmented)) {
      view.encoding = StatsEncoding::augmented;
      return view;
    }
    if (!tlb::csr_unpack(extra.r1.block_create_stats, ordinary)) {
      return refusal(Failure::state_invalid, "the creator statistics of the proven state have an unknown encoding");
    }
    view.encoding = StatsEncoding::ordinary;

    auto r_config = block::Config::extract_from_state(root, 0);
    if (r_config.is_error()) {
      return refusal(Failure::state_invalid, PSLICE()
                                                 << "cannot read the configuration: " << r_config.error().message());
    }
    auto param = r_config.ok()->get_config_param(34);
    if (param.is_null()) {
      return refusal(Failure::config_param_absent, "config param 34 not found");
    }
    // The total a set declares is in its header. A set that declares more
    // than this method serves is refused on that number, before the decoder
    // walks every descriptor of it.
    {
      block::gen::ValidatorSet::Record_validators_ext with_weight;
      block::gen::ValidatorSet::Record_validators plain;
      std::size_t declared = 0;
      if (tlb::unpack_cell(param, with_weight)) {
        declared = static_cast<std::size_t>(with_weight.total);
      } else if (tlb::unpack_cell(param, plain)) {
        declared = static_cast<std::size_t>(plain.total);
      } else {
        return refusal(Failure::state_invalid, "cannot decode config param 34: the set has no known header");
      }
      if (declared > kMaxMembers) {
        return refusal(Failure::resource_limit, PSLICE() << "config param 34 declares " << declared
                                                         << " validators, more than the " << kMaxMembers
                                                         << " this method serves");
      }
    }
    auto r_set = block::Config::unpack_validator_set(std::move(param), false);
    if (r_set.is_error()) {
      return refusal(Failure::state_invalid, PSLICE() << "cannot decode config param 34: " << r_set.error().message());
    }
    const auto &list = r_set.ok()->list;
    if (list.empty()) {
      return refusal(Failure::state_invalid, "config param 34 lists no validators");
    }
    if (list.size() > kMaxMembers) {
      return refusal(Failure::resource_limit, PSLICE() << "config param 34 lists " << list.size()
                                                       << " validators, more than the " << kMaxMembers
                                                       << " this method serves");
    }
    std::set<td::Bits256> seen;
    view.members.reserve(list.size());
    for (const auto &descr : list) {
      const auto &id = descr.validator_id.value;
      // The all-zero key of the statistics is the network-wide total, not a
      // validator; a set that names it cannot be answered for.
      if (id.is_zero()) {
        return refusal(Failure::state_invalid, "config param 34 lists the zero validator id");
      }
      if (!seen.insert(id).second) {
        return refusal(Failure::state_invalid, "config param 34 lists a validator id twice");
      }
      // The weight is reported as stored. It is never zero here: the unpacker
      // above refuses a set with a member of zero weight.
      view.members.push_back(Member{id, descr.weight});
    }
    return view;
  });
}

td::Result<PointLookup> classify_point_lookup(const BlockIdExt &block, const StatsAnswer &answer,
                                              const td::Bits256 &key) {
  TRY_STATUS(check_answer_id(block, answer.id));
  if (answer.mode != kPointLookupMode) {
    return refusal(Failure::evidence_invalid, PSLICE() << "statistics answer carries mode " << answer.mode
                                                       << ", a point lookup sends " << kPointLookupMode);
  }
  if (answer.state_proof.size() > kMaxHeaderProofBytes || answer.data_proof.size() > kMaxStatsDataProofBytes) {
    return refusal(Failure::resource_limit, "a proof of the statistics answer exceeds its size bound");
  }
  return read_proof_cells<PointLookup>([&]() -> td::Result<PointLookup> {
    TRY_RESULT(root, verified_state_root(block, answer.state_proof, answer.data_proof));
    // The node's own reader of the statistics dictionary. It yields nothing
    // for a state without statistics or with another encoding; the caller
    // established neither holds for this block, so nothing here is an error.
    auto dict = block::get_block_create_stats_dict(root);
    if (!dict) {
      return refusal(Failure::state_invalid, "the proven state yields no ordinary creator statistics");
    }
    // The lookup overwrites its key argument with the key it found.
    td::Bits256 found = key;
    auto value = dict->lookup_nearest_key(found, true, true);

    // Branch on what the lookup found before decoding anything: an absent
    // value is not a row of zeros.
    PointLookup lookup;
    if (value.is_null()) {
      if (!(answer.count == 0 && answer.complete)) {
        return refusal(Failure::evidence_invalid,
                       PSLICE() << "the proof shows no row at or after the key, but the answer declares count="
                                << answer.count << " complete=" << answer.complete);
      }
      lookup.outcome = LookupOutcome::absent_at_end;
      return lookup;
    }
    if (!(answer.count == 1 && !answer.complete)) {
      return refusal(Failure::evidence_invalid,
                     PSLICE() << "the proof shows a row at or after the key, but the answer declares count="
                              << answer.count << " complete=" << answer.complete);
    }
    const int order = compare_ids(found, key);
    if (order < 0) {
      return refusal(Failure::state_invalid, "the lookup returned a key below the requested one");
    }
    if (order > 0) {
      lookup.outcome = LookupOutcome::absent_with_successor;
      return lookup;
    }
    block::gen::CreatorStats::Record row;
    if (!(tlb::csr_unpack(std::move(value), row) && unpack_counter(std::move(row.mc_blocks), lookup.stats.mc_blocks) &&
          unpack_counter(std::move(row.shard_blocks), lookup.stats.shard_blocks))) {
      return refusal(Failure::state_invalid, PSLICE() << "invalid statistics row for key " << key.to_hex());
    }
    lookup.outcome = LookupOutcome::row;
    return lookup;
  });
}

std::string render_block_production(const BlockIdExt &block, td::uint32 block_utime, std::vector<Row> rows) {
  std::stable_sort(rows.begin(), rows.end(),
                   [](const Row &a, const Row &b) { return compare_ids(a.validator_id, b.validator_id) < 0; });
  std::string out = "{\"block\":";
  out += format_block_id_json(*create_tl_lite_block_id(block));
  out += ",\"block_utime\":";
  out += std::to_string(block_utime);
  out += ",\"validators\":[";
  bool first = true;
  for (const auto &row : rows) {
    if (!first) {
      out += ",";
    }
    first = false;
    out += "{\"validator_id\":\"";
    out += td::hex_encode(row.validator_id.as_slice());
    out += "\",\"weight\":\"";
    out += std::to_string(row.weight);
    out += "\",\"stats\":";
    if (row.stats) {
      out += "{\"mc_blocks\":";
      append_counter(out, row.stats->mc_blocks);
      out += ",\"shard_blocks\":";
      append_counter(out, row.stats->shard_blocks);
      out += "}";
    } else {
      out += "null";
    }
    out += "}";
  }
  out += "]}";
  return out;
}

ResultCache::ResultCache(std::size_t max_entries, std::size_t max_bytes)
    : max_entries_(max_entries), max_bytes_(max_bytes) {
}

ResultCache::Key ResultCache::key_of(const BlockIdExt &block) {
  return Key{block, kContractVersion};
}

std::size_t ResultCache::charge_of(const std::string &kept) {
  // A kept string is never modified, so this is the same number each time it
  // is read for one entry.
  return kept.capacity();
}

void ResultCache::erase(std::list<Entry>::iterator it) {
  // An entry's charge was added when it was stored, so it is never more than
  // the running total.
  const std::size_t charge = charge_of(*it->result);
  bytes_ = charge > bytes_ ? 0 : bytes_ - charge;
  index_.erase(it->key);
  lru_.erase(it);
}

std::shared_ptr<const std::string> ResultCache::find(const BlockIdExt &block) {
  auto it = index_.find(key_of(block));
  if (it == index_.end()) {
    return nullptr;
  }
  lru_.splice(lru_.begin(), lru_, it->second);
  return it->second->result;
}

std::shared_ptr<const std::string> ResultCache::store(const BlockIdExt &block, std::string result) {
  // Built from the text alone, so its allocation is sized for the text; moving
  // `result` in would keep the whole buffer the text was written into.
  auto kept = std::make_shared<const std::string>(result.data(), result.size());
  const std::size_t charge = charge_of(*kept);
  if (max_entries_ == 0 || charge > max_bytes_) {
    return kept;
  }
  auto key = key_of(block);
  auto existing = index_.find(key);
  if (existing != index_.end()) {
    erase(existing->second);
  }
  // Make room first: every kept entry is charged at most max_bytes_, so the
  // sum below cannot overflow, and the new entry always fits once the others
  // are gone.
  while (!lru_.empty() && (index_.size() >= max_entries_ || bytes_ > max_bytes_ - charge)) {
    erase(std::prev(lru_.end()));
  }
  bytes_ += charge;
  lru_.push_front(Entry{key, kept});
  index_.emplace(std::move(key), lru_.begin());
  return kept;
}

std::shared_ptr<QueryBudget> QueryBudget::create(std::size_t limit) {
  return std::shared_ptr<QueryBudget>(new QueryBudget(limit));
}

QueryBudget::Slot QueryBudget::acquire() {
  auto current = outstanding_.load(std::memory_order_relaxed);
  do {
    // The count only grows from below the limit, so it cannot overflow.
    if (current >= limit_) {
      return nullptr;
    }
  } while (!outstanding_.compare_exchange_weak(current, current + 1, std::memory_order_relaxed));
  // The slot is this budget itself under a deleter that gives the slot back;
  // the budget's own reference lives in the deleter. Every slot was counted
  // above, so the count is positive when one returns.
  return Slot(static_cast<void *>(this),
              [budget = shared_from_this()](void *) { budget->outstanding_.fetch_sub(1, std::memory_order_relaxed); });
}

// One getBlockProduction request in flight, counted over the whole process.
class RequestPermit {
 public:
  // Null when the process is at its bound.
  static std::shared_ptr<RequestPermit> acquire() {
    auto current = active_.load(std::memory_order_relaxed);
    do {
      if (current >= kMaxRequestsInFlight) {
        return nullptr;
      }
    } while (!active_.compare_exchange_weak(current, current + 1, std::memory_order_relaxed));
    return std::shared_ptr<RequestPermit>(new RequestPermit);
  }
  RequestPermit(const RequestPermit &) = delete;
  RequestPermit &operator=(const RequestPermit &) = delete;
  ~RequestPermit() {
    active_.fetch_sub(1, std::memory_order_relaxed);
  }

 private:
  RequestPermit() = default;
  static std::atomic<unsigned> active_;
};
std::atomic<unsigned> RequestPermit::active_{0};

}  // namespace block_production

namespace {

using block_production::Failure;
using block_production::QueryBudget;
using block_production::refusal;
using block_production::RequestPermit;
using SharedResult = std::shared_ptr<const std::string>;

td::BufferSlice wrap_query(td::BufferSlice inner) {
  return serialize_tl_object(create_tl_object<lite_api::liteServer_query>(std::move(inner)), true);
}

td::Status deadline_passed() {
  return refusal(Failure::upstream_unavailable, "getBlockProduction: the call's deadline passed");
}

td::Status queries_exhausted() {
  return refusal(Failure::rate_limited, "Server busy: block-production query capacity exhausted");
}

}  // namespace

// What the server keeps between getBlockProduction requests: finished results
// and the computations under way. Touched only on the server actor.
struct JsonRpcServer::BlockProductionState {
  explicit BlockProductionState(const block_production::Limits &limits)
      : cache(limits.cache_max_entries, limits.cache_max_bytes) {
  }
  struct Computation {
    // Tells this computation's report from one a predecessor for the same
    // block left behind.
    td::uint64 generation{0};
    // The deadline it was started under; a result that comes after it is
    // not kept.
    td::Timestamp deadline;
    // The requests waiting on it; at most Limits::max_waiters_per_block.
    std::vector<td::Promise<SharedResult>> waiters;
  };
  block_production::ResultCache cache;
  // At most Limits::max_computations entries; an entry leaves when its
  // computation reports, which its deadline guarantees.
  std::map<BlockIdExt, Computation> computations;
  td::uint64 last_generation{0};
};

// Computes the result for one fixed block: the configuration answer, then one
// point lookup per member with a bounded number in flight. It reports exactly
// once -- the whole table or a failure -- and stops; an answer that arrives
// after that finds no actor and is dropped, which releases its buffer. The
// queries it leaves behind stay counted in the query budget until the query
// path is done with each of them: stopping returns no slot.
class JsonRpcServer::BlockProductionComputation final : public td::actor::Actor {
 public:
  BlockProductionComputation(td::actor::ActorId<JsonRpcServer> server, BlockIdExt block, td::uint64 generation,
                             block_production::Limits limits, td::Timestamp deadline,
                             std::shared_ptr<QueryBudget> budget)
      : server_(std::move(server))
      , block_(block)
      , generation_(generation)
      , limits_(limits)
      , deadline_(deadline)
      , budget_(std::move(budget)) {
  }

  void start_up() override {
    alarm_timestamp() = deadline_;
    // The alarm is one more event in this actor's queue; the deadline itself
    // is read wherever passing it must stop the work.
    if (deadline_.is_in_past()) {
      report(deadline_passed());
      return;
    }
    auto slot = budget_->acquire();
    if (!slot) {
      report(queries_exhausted());
      return;
    }
    std::vector<td::int32> params{34};
    auto query = serialize_tl_object(
        create_tl_object<lite_api::liteServer_getConfigParams>(0, create_tl_lite_block_id(block_), std::move(params)),
        true);
    td::actor::send_closure(server_, &JsonRpcServer::send_held_liteserver_query, wrap_query(std::move(query)),
                            std::move(slot),
                            td::PromiseCreator::lambda([self = actor_id(this)](td::Result<td::BufferSlice> result) {
                              td::actor::send_closure(self, &BlockProductionComputation::on_config, std::move(result));
                            }));
  }

  void alarm() override {
    report(deadline_passed());
  }

  void on_config(td::Result<td::BufferSlice> result) {
    auto status = accept_config(std::move(result));
    if (status.is_error()) {
      report(std::move(status));
      return;
    }
    dispatch();
  }

  void on_lookup(std::size_t index, td::Result<td::BufferSlice> result) {
    // Only a dispatched lookup reports here, so the counter is positive.
    in_flight_--;
    auto status = accept_lookup(index, std::move(result));
    if (status.is_error()) {
      report(std::move(status));
      return;
    }
    answered_++;
    dispatch();
  }

 private:
  // Counts an answer against the computation's byte budget.
  td::Status charge(std::size_t bytes) {
    if (bytes > limits_.request_byte_budget || bytes_received_ > limits_.request_byte_budget - bytes) {
      // The answers for a fixed block do not shrink on another attempt.
      return refusal(Failure::resource_limit, "getBlockProduction: the answers for this block exceed the byte budget");
    }
    bytes_received_ += bytes;
    return td::Status::OK();
  }

  td::Status accept_config(td::Result<td::BufferSlice> result) {
    if (result.is_error()) {
      return block_production::upstream_failure(result.error(), "getBlockProduction: getConfigParams failed");
    }
    auto data = result.move_as_ok();
    if (data.size() > block_production::kMaxHeaderProofBytes + block_production::kMaxConfigProofBytes +
                          block_production::kAnswerEnvelopeBytes) {
      return refusal(Failure::resource_limit, "getBlockProduction: the configuration answer exceeds its size bound");
    }
    TRY_STATUS(charge(data.size()));
    auto r_info = fetch_tl_object<lite_api::liteServer_configInfo>(std::move(data), true);
    if (r_info.is_error() || !r_info.ok()->id_) {
      return refusal(Failure::evidence_invalid, "getBlockProduction: the configuration answer cannot be parsed");
    }
    auto info = r_info.move_as_ok();
    block_production::ConfigAnswer answer;
    answer.mode = info->mode_;
    answer.id = create_block_id(info->id_);
    answer.state_proof = info->state_proof_.as_slice();
    answer.config_proof = info->config_proof_.as_slice();
    TRY_RESULT(view, block_production::read_config_answer(block_, answer));
    switch (view.encoding) {
      case block_production::StatsEncoding::not_recorded:
        return refusal(Failure::stats_not_recorded,
                       "getBlockProduction: the state of this block records no creator statistics");
      case block_production::StatsEncoding::augmented:
        return refusal(Failure::stats_format_unsupported,
                       "getBlockProduction: the creator statistics of this block use an encoding that is not served");
      case block_production::StatsEncoding::ordinary:
        break;
    }
    block_utime_ = view.block_utime;
    rows_.reserve(view.members.size());
    for (const auto &member : view.members) {
      rows_.push_back(block_production::Row{member.validator_id, member.weight, {}});
    }
    return td::Status::OK();
  }

  td::Status accept_lookup(std::size_t index, td::Result<td::BufferSlice> result) {
    if (index >= rows_.size()) {
      return refusal(Failure::internal, "getBlockProduction: a lookup reported for no member");
    }
    if (result.is_error()) {
      return block_production::upstream_failure(result.error(), "getBlockProduction: getValidatorStats failed");
    }
    auto data = result.move_as_ok();
    if (data.size() > block_production::kMaxHeaderProofBytes + block_production::kMaxStatsDataProofBytes +
                          block_production::kAnswerEnvelopeBytes) {
      return refusal(Failure::resource_limit, "getBlockProduction: a statistics answer exceeds its size bound");
    }
    TRY_STATUS(charge(data.size()));
    auto r_stats = fetch_tl_object<lite_api::liteServer_validatorStats>(std::move(data), true);
    if (r_stats.is_error() || !r_stats.ok()->id_) {
      return refusal(Failure::evidence_invalid, "getBlockProduction: a statistics answer cannot be parsed");
    }
    auto stats = r_stats.move_as_ok();
    block_production::StatsAnswer answer;
    answer.mode = stats->mode_;
    answer.id = create_block_id(stats->id_);
    answer.count = stats->count_;
    answer.complete = stats->complete_;
    answer.state_proof = stats->state_proof_.as_slice();
    answer.data_proof = stats->data_proof_.as_slice();
    TRY_RESULT(lookup, block_production::classify_point_lookup(block_, answer, rows_[index].validator_id));
    switch (lookup.outcome) {
      case block_production::LookupOutcome::row:
        rows_[index].stats = lookup.stats;
        break;
      case block_production::LookupOutcome::absent_with_successor:
      case block_production::LookupOutcome::absent_at_end:
        rows_[index].stats.reset();
        break;
    }
    return td::Status::OK();
  }

  // Sends lookups up to the in-flight bound, or reports once every member has
  // been answered. Nothing is sent and no table is reported past the deadline.
  void dispatch() {
    if (deadline_.is_in_past()) {
      report(deadline_passed());
      return;
    }
    // Both counters stay at or below rows_.size(), which is at most
    // kMaxMembers.
    while (next_ < rows_.size() && in_flight_ < limits_.max_lookups_in_flight) {
      auto slot = budget_->acquire();
      if (!slot) {
        break;
      }
      const std::size_t index = next_++;
      in_flight_++;
      auto query = serialize_tl_object(
          create_tl_object<lite_api::liteServer_getValidatorStats>(
              block_production::kPointLookupMode, create_tl_lite_block_id(block_), 1, rows_[index].validator_id, 0),
          true);
      td::actor::send_closure(
          server_, &JsonRpcServer::send_held_liteserver_query, wrap_query(std::move(query)), std::move(slot),
          td::PromiseCreator::lambda([self = actor_id(this), index](td::Result<td::BufferSlice> result) {
            td::actor::send_closure(self, &BlockProductionComputation::on_lookup, index, std::move(result));
          }));
    }
    if (in_flight_ != 0) {
      // An answer of its own will bring this computation back here, with a
      // narrower window if the budget had no slot for it just now.
      return;
    }
    if (answered_ == rows_.size()) {
      // The table is rendered only when every member has its own answer.
      report(block_production::render_block_production(block_, block_utime_, std::move(rows_)));
      return;
    }
    // Members remain and the budget has no slot. With no lookup of its own
    // out, nothing would bring this computation back before its deadline.
    report(queries_exhausted());
  }

  void report(td::Result<std::string> result) {
    td::actor::send_closure(server_, &JsonRpcServer::block_production_finished, block_, generation_, std::move(result));
    stop();
  }

  td::actor::ActorId<JsonRpcServer> server_;
  BlockIdExt block_;
  td::uint64 generation_;
  block_production::Limits limits_;
  td::Timestamp deadline_;
  std::shared_ptr<QueryBudget> budget_;
  td::uint32 block_utime_{0};
  // One row per member; at most kMaxMembers.
  std::vector<block_production::Row> rows_;
  std::size_t next_{0};
  std::size_t in_flight_{0};
  std::size_t answered_{0};
  std::size_t bytes_received_{0};
};

// One request: fixes the block, then waits for that block's result. It answers
// exactly once and stops; its alarm is the call's absolute deadline.
class JsonRpcServer::BlockProductionRequest final : public td::actor::Actor {
 public:
  BlockProductionRequest(td::actor::ActorId<JsonRpcServer> server, std::optional<td::int32> seqno, std::string id,
                         std::string cors, td::Timestamp deadline, std::function<void()> before_completion,
                         std::shared_ptr<RequestPermit> permit, std::shared_ptr<QueryBudget> budget,
                         td::Promise<HttpReturn> promise)
      : server_(std::move(server))
      , seqno_(seqno)
      , id_(std::move(id))
      , cors_(std::move(cors))
      , deadline_(deadline)
      , before_completion_(std::move(before_completion))
      , permit_(std::move(permit))
      , budget_(std::move(budget))
      , promise_(std::move(promise)) {
  }

  void start_up() override {
    alarm_timestamp() = deadline_;
    if (deadline_.is_in_past()) {
      fail(deadline_passed());
      return;
    }
    auto slot = budget_->acquire();
    if (!slot) {
      fail(queries_exhausted());
      return;
    }
    td::BufferSlice query;
    if (seqno_) {
      query = serialize_tl_object(
          create_tl_object<lite_api::liteServer_lookupBlock>(
              1,
              create_tl_object<lite_api::tosNode_blockId>(masterchainId, static_cast<td::int64>(shardIdAll), *seqno_),
              0, 0),
          true);
    } else {
      query = serialize_tl_object(create_tl_object<lite_api::liteServer_getMasterchainInfo>(), true);
    }
    td::actor::send_closure(server_, &JsonRpcServer::send_held_liteserver_query, wrap_query(std::move(query)),
                            std::move(slot),
                            td::PromiseCreator::lambda([self = actor_id(this)](td::Result<td::BufferSlice> result) {
                              td::actor::send_closure(self, &BlockProductionRequest::resolved, std::move(result));
                            }));
  }

  void alarm() override {
    fail(deadline_passed());
  }

  void resolved(td::Result<td::BufferSlice> result) {
    auto r_block = fixed_block(std::move(result));
    if (r_block.is_error()) {
      fail(r_block.move_as_error());
      return;
    }
    // A block fixed after the deadline starts nothing.
    if (deadline_.is_in_past()) {
      fail(deadline_passed());
      return;
    }
    td::actor::send_closure(server_, &JsonRpcServer::block_production_join, r_block.move_as_ok(), deadline_,
                            td::PromiseCreator::lambda([self = actor_id(this)](td::Result<SharedResult> result) {
                              td::actor::send_closure(self, &BlockProductionRequest::finished, std::move(result));
                            }));
  }

  void finished(td::Result<SharedResult> result) {
    if (before_completion_) {
      before_completion_();
    }
    // The alarm is one more event in this actor's queue, so this can run past
    // the deadline with the alarm still to come: a kept result is handed over
    // with no computation to have checked the time, and a computed one waits
    // in the queue after the server checked it. Past the deadline the call is
    // answered as the alarm answers it, whatever arrived.
    if (deadline_.is_in_past()) {
      fail(deadline_passed());
      return;
    }
    if (result.is_error()) {
      fail(result.move_as_error());
      return;
    }
    auto shared = result.move_as_ok();
    if (!shared) {
      fail(refusal(Failure::internal, "getBlockProduction: no result was produced"));
      return;
    }
    promise_.set_value(make_json_ok(*shared, id_, cors_));
    stop();
  }

 private:
  // The block every later answer is held to. It is taken from the first
  // answer only after that answer is checked against what was asked and is a
  // complete block id. Which block of that height it is, is the backend's
  // word: nothing in the first answer is verified against anything else.
  td::Result<BlockIdExt> fixed_block(td::Result<td::BufferSlice> result) {
    if (result.is_error()) {
      return block_production::upstream_failure(result.error(),
                                                seqno_ ? td::Slice("getBlockProduction: lookupBlock failed")
                                                       : td::Slice("getBlockProduction: getMasterchainInfo failed"));
    }
    auto data = result.move_as_ok();
    if (data.size() > block_production::kMaxResolveAnswerBytes) {
      return refusal(Failure::resource_limit, "getBlockProduction: the block answer exceeds its size bound");
    }
    BlockIdExt block;
    if (seqno_) {
      auto r_header = fetch_tl_object<lite_api::liteServer_blockHeader>(std::move(data), true);
      if (r_header.is_error() || !r_header.ok()->id_) {
        return refusal(Failure::evidence_invalid, "getBlockProduction: the lookupBlock answer cannot be parsed");
      }
      block = create_block_id(r_header.ok()->id_);
    } else {
      auto r_info = fetch_tl_object<lite_api::liteServer_masterchainInfo>(std::move(data), true);
      if (r_info.is_error() || !r_info.ok()->last_) {
        return refusal(Failure::evidence_invalid, "getBlockProduction: the getMasterchainInfo answer cannot be parsed");
      }
      block = create_block_id(r_info.ok()->last_);
    }
    if (block.id.workchain != masterchainId || block.id.shard != shardIdAll) {
      return refusal(Failure::evidence_invalid, "getBlockProduction: the block answer is not a masterchain block");
    }
    if (seqno_ && block.id.seqno != static_cast<BlockSeqno>(*seqno_)) {
      return refusal(Failure::evidence_invalid, PSLICE() << "getBlockProduction: asked for seqno " << *seqno_
                                                         << ", the answer is for seqno " << block.id.seqno);
    }
    if (block.id.seqno == 0) {
      // The zero state has no block whose header could prove it.
      return refusal(Failure::block_unavailable, "getBlockProduction: the zero state is not served by this method");
    }
    // A height out of range or an all-zero hash names no block. Such an id
    // would compare equal to itself in every later answer, so it is refused
    // here, before anything is asked or kept under it.
    if (!block.is_valid_full()) {
      return refusal(Failure::evidence_invalid, "getBlockProduction: the block answer is not a complete block id");
    }
    return block;
  }

  void fail(td::Status status) {
    promise_.set_value(make_json_rpc_error(block_production::error_kind(status), status.message().str(), id_, cors_));
    stop();
  }

  td::actor::ActorId<JsonRpcServer> server_;
  std::optional<td::int32> seqno_;
  std::string id_;
  std::string cors_;
  td::Timestamp deadline_;
  // Limits::before_completion; empty outside tests.
  std::function<void()> before_completion_;
  // Held until this actor is destroyed, that is until the request is answered.
  std::shared_ptr<RequestPermit> permit_;
  std::shared_ptr<QueryBudget> budget_;
  td::Promise<HttpReturn> promise_;
};

void JsonRpcServer::handle_getBlockProduction(td::JsonObject &params, std::string req_id,
                                              td::Promise<HttpReturn> promise) {
  auto r_seqno = json_rpc::parse_optional_seqno_param(params);
  if (r_seqno.is_error()) {
    promise.set_value(make_json_rpc_error(-32602, r_seqno.error().message().str(), req_id));
    return;
  }
  auto seqno = r_seqno.move_as_ok();
  if (seqno && *seqno == 0) {
    // An explicit zero names the zero state. It is refused here, before any
    // query, and never read as "the latest block".
    promise.set_value(make_json_rpc_error(json_rpc::kBlockUnavailable,
                                          "getBlockProduction: the zero state is not served by this method", req_id));
    return;
  }
  auto permit = RequestPermit::acquire();
  if (!permit) {
    promise.set_value(
        make_json_rpc_error(json_rpc::kRateLimited, "Server busy: block-production capacity exhausted", req_id));
    return;
  }
  const auto &limits = opts_.block_production_limits;
  if (!block_production_queries_) {
    block_production_queries_ = QueryBudget::create(limits.max_queries_outstanding);
  }
  td::actor::create_actor<BlockProductionRequest>("block-production-request", actor_id(this), seqno, std::move(req_id),
                                                  opts_.cors_origin, td::Timestamp::in(limits.call_deadline_seconds),
                                                  limits.before_completion, std::move(permit),
                                                  block_production_queries_, std::move(promise))
      .release();
}

void JsonRpcServer::block_production_join(BlockIdExt block, td::Timestamp deadline,
                                          td::Promise<std::shared_ptr<const std::string>> promise) {
  const auto &limits = opts_.block_production_limits;
  if (!block_production_) {
    block_production_ = std::make_shared<BlockProductionState>(limits);
  }
  if (!block_production_queries_) {
    block_production_queries_ = QueryBudget::create(limits.max_queries_outstanding);
  }
  auto &state = *block_production_;
  if (auto cached = state.cache.find(block)) {
    promise.set_value(std::move(cached));
    return;
  }
  auto running = state.computations.find(block);
  if (running != state.computations.end()) {
    // Requests for one block share its computation.
    if (running->second.waiters.size() >= limits.max_waiters_per_block) {
      promise.set_error(refusal(Failure::rate_limited, "Server busy: too many requests wait for this block"));
      return;
    }
    running->second.waiters.push_back(std::move(promise));
    return;
  }
  if (state.computations.size() >= limits.max_computations) {
    promise.set_error(refusal(Failure::rate_limited, "Server busy: block-production capacity exhausted"));
    return;
  }
  auto &computation = state.computations[block];
  computation.generation = ++state.last_generation;
  computation.deadline = deadline;
  computation.waiters.push_back(std::move(promise));
  td::actor::create_actor<BlockProductionComputation>("block-production", actor_id(this), block, computation.generation,
                                                      limits, deadline, block_production_queries_)
      .release();
}

void JsonRpcServer::block_production_finished(BlockIdExt block, td::uint64 generation, td::Result<std::string> result) {
  if (!block_production_) {
    return;
  }
  auto &state = *block_production_;
  auto running = state.computations.find(block);
  if (running == state.computations.end() || running->second.generation != generation) {
    return;
  }
  auto waiters = std::move(running->second.waiters);
  const auto deadline = running->second.deadline;
  state.computations.erase(running);
  if (result.is_ok() && deadline.is_in_past()) {
    // The report was queued behind other work past the deadline. It is
    // answered as the deadline is, and not kept.
    result = deadline_passed();
  }
  if (result.is_error()) {
    // A failure is answered to the requests that waited for it and kept
    // nowhere.
    for (auto &waiter : waiters) {
      waiter.set_error(result.error().clone());
    }
    return;
  }
  // The cache hands back the compact copy it made; the waiters share that one.
  auto shared = state.cache.store(block, result.move_as_ok());
  for (auto &waiter : waiters) {
    waiter.set_value(SharedResult(shared));
  }
}

}  // namespace tos
