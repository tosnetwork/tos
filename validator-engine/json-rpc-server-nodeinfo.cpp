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
#include <atomic>
#include <memory>

#include "auto/tl/lite_api.hpp"
#include "td/utils/base64.h"
#include "td/utils/misc.h"

#include "json-rpc-server-internal.h"
#include "json-rpc-server-nodeinfo.h"

namespace tos {

namespace validator_node_infos {

namespace {

using block_production::Failure;
using block_production::refusal;

void append_tally(std::string &out, const nodeinfo::Tally &tally) {
  out += "\"seats\":";
  out += std::to_string(tally.seats);
  out += ",\"weight\":\"";
  out += std::to_string(tally.weight);
  out += "\"";
}

// A commit id, or null for the all-zero id of a build that does not know its
// commit: an unknown build is never written as a commit.
void append_commit(std::string &out, const nodeinfo::CommitId &commit) {
  bool known = false;
  for (auto byte : commit) {
    known = known || byte != 0;
  }
  if (!known) {
    out += "null";
    return;
  }
  out += "\"";
  out += td::hex_encode(td::Slice(reinterpret_cast<const char *>(commit.data()), commit.size()));
  out += "\"";
}

void append_seat(std::string &out, const nodeinfo::Seat &seat) {
  // A seat without a record is `none`, whatever its state field says.
  const auto state = seat.record.has_value() ? seat.state : nodeinfo::SeatState::none;
  out += "{\"validator_id\":\"";
  out += td::hex_encode(seat.member.pair.validator_id.as_slice());
  out += "\",\"weight\":\"";
  out += std::to_string(seat.member.weight);
  out += "\",\"state\":\"";
  out += nodeinfo::seat_state_name(state).str();
  out += "\",\"record\":";
  if (state == nodeinfo::SeatState::none) {
    out += "null}";
    return;
  }
  const auto &record = seat.record->record;
  out += "{\"client\":";
  out += std::to_string(record.client);
  out += ",\"commit\":";
  append_commit(out, record.commit);
  out += ",\"supported_version\":";
  out += std::to_string(record.supported_version);
  out += ",\"issued_at\":";
  out += std::to_string(record.issued_at);
  out += ",\"received_at\":";
  out += std::to_string(seat.record->received_at);
  out += "}}";
}

// One set: its seats in the set's order, then the summary of exactly those
// seats. The summary is taken from this set alone.
td::Status append_set(std::string &out, const std::vector<nodeinfo::Seat> &seats) {
  if (seats.size() > kMaxMembers) {
    return refusal(Failure::resource_limit, PSLICE() << "getValidatorNodeInfos: a validator set of " << seats.size()
                                                     << " seats exceeds the limit of " << kMaxMembers);
  }
  auto r_summary = nodeinfo::summarize(seats);
  if (r_summary.is_error()) {
    // A figure that does not fit is not capped and no other figure is given.
    return refusal(Failure::resource_limit,
                   PSLICE() << "getValidatorNodeInfos: the summary of a validator set does not fit: "
                            << r_summary.error().message());
  }
  const auto summary = r_summary.move_as_ok();
  out += "{\"validators\":[";
  bool first = true;
  for (const auto &seat : seats) {
    if (!first) {
      out += ",";
    }
    first = false;
    append_seat(out, seat);
  }
  out += "],\"summary\":{\"total\":{";
  append_tally(out, summary.total);
  out += "},\"none\":{";
  append_tally(out, summary.none);
  out += "},\"stale\":{";
  append_tally(out, summary.stale);
  out += "},\"by_supported_version\":[";
  first = true;
  for (const auto &[version, tally] : summary.by_supported_version) {
    if (!first) {
      out += ",";
    }
    first = false;
    out += "{\"supported_version\":";
    out += std::to_string(version);
    out += ",";
    append_tally(out, tally);
    out += "}";
  }
  out += "],\"by_build\":[";
  first = true;
  for (const auto &[build, tally] : summary.by_build) {
    if (!first) {
      out += ",";
    }
    first = false;
    out += "{\"client\":";
    out += std::to_string(build.client);
    out += ",\"commit\":";
    append_commit(out, build.commit);
    out += ",";
    append_tally(out, tally);
    out += "}";
  }
  out += "]}}";
  return td::Status::OK();
}

void append_optional(std::string &out, bool present, td::int64 value) {
  out += present ? std::to_string(value) : std::string("null");
}

}  // namespace

td::Result<nodeinfo::CacheReading> read_answer(td::Slice answer) {
  if (answer.size() > kMaxAnswerBytes) {
    return refusal(Failure::resource_limit, "getValidatorNodeInfos: the answer exceeds its size bound");
  }
  auto r_reading = nodeinfo::parse_reading(answer);
  if (r_reading.is_error()) {
    return refusal(Failure::evidence_invalid, PSLICE() << "getValidatorNodeInfos: " << r_reading.error().message());
  }
  return r_reading.move_as_ok();
}

td::Result<std::string> render_validator_node_infos(const nodeinfo::CacheReading &reading) {
  std::string out = "{\"zero_state_file_hash\":\"";
  out += td::base64_encode(reading.zero_state_file_hash.as_slice());
  out += "\",\"backend_instance\":\"";
  out += td::hex_encode(reading.instance.as_slice());
  out += "\",\"now\":";
  out += std::to_string(reading.now);
  out += ",\"key_block_seqno\":";
  append_optional(out, reading.warm && reading.sets_seqno.has_value(), reading.sets_seqno.value_or(0));
  out += ",\"cache_warm\":";
  out += reading.warm ? "true" : "false";
  out += ",\"cache_warm_since\":";
  append_optional(out, reading.warm && reading.warm_since.has_value(), reading.warm_since.value_or(0));
  out += ",\"incomplete\":";
  out += reading.warm && reading.incomplete() ? "true" : "false";
  out += ",\"left_out\":";
  out += std::to_string(reading.warm ? reading.left_out : 0);
  out += ",\"unlisted\":";
  out += std::to_string(reading.warm ? reading.unlisted : 0);
  // A cold cache has read no set. It lists no seat and summarizes nothing,
  // whatever the reading carries.
  out += ",\"current\":";
  if (reading.warm) {
    TRY_STATUS(append_set(out, reading.current));
  } else {
    out += "null";
  }
  out += ",\"next\":";
  if (reading.warm && reading.next.has_value()) {
    TRY_STATUS(append_set(out, *reading.next));
  } else {
    out += "null";
  }
  out += "}";
  return out;
}

namespace {

// Bounds the requests of this method in flight across the whole process.
// There is no queue behind it: past the cap a request is refused.
class RequestPermit {
 public:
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

td::Status deadline_passed() {
  return refusal(Failure::upstream_unavailable, "getValidatorNodeInfos: the call's deadline passed");
}

}  // namespace

}  // namespace validator_node_infos

// One request: asks the one query and answers with what it says. It answers
// exactly once and stops; its alarm is the call's absolute deadline. The
// query it leaves behind at the deadline stays counted in the query budget
// until the query path is done with it.
class JsonRpcServer::ValidatorNodeInfosRequest final : public td::actor::Actor {
 public:
  ValidatorNodeInfosRequest(td::actor::ActorId<JsonRpcServer> server, std::string id, std::string cors,
                            td::Timestamp deadline, std::function<void()> before_completion,
                            std::shared_ptr<void> permit, std::shared_ptr<block_production::QueryBudget> budget,
                            td::Promise<HttpReturn> promise)
      : server_(std::move(server))
      , id_(std::move(id))
      , cors_(std::move(cors))
      , deadline_(deadline)
      , before_completion_(std::move(before_completion))
      , permit_(std::move(permit))
      , budget_(std::move(budget))
      , promise_(std::move(promise)) {
  }

  void start_up() override {
    using block_production::Failure;
    alarm_timestamp() = deadline_;
    if (deadline_.is_in_past()) {
      fail(validator_node_infos::deadline_passed());
      return;
    }
    auto slot = budget_->acquire();
    if (!slot) {
      fail(block_production::refusal(Failure::rate_limited,
                                     "Server busy: validator-node-info query capacity exhausted"));
      return;
    }
    auto query = serialize_tl_object(create_tl_object<lite_api::liteServer_getNodeBuildRecords>(), true);
    td::actor::send_closure(server_, &JsonRpcServer::send_held_liteserver_query,
                            serialize_tl_object(create_tl_object<lite_api::liteServer_query>(std::move(query)), true),
                            std::move(slot),
                            td::PromiseCreator::lambda([self = actor_id(this)](td::Result<td::BufferSlice> result) {
                              td::actor::send_closure(self, &ValidatorNodeInfosRequest::answered, std::move(result));
                            }));
  }

  void alarm() override {
    fail(validator_node_infos::deadline_passed());
  }

  void answered(td::Result<td::BufferSlice> result) {
    if (before_completion_) {
      before_completion_();
    }
    // The alarm is one more event in this actor's queue, so this can run past
    // the deadline with the alarm still to come. Past the deadline the call
    // is answered as the alarm answers it, whatever arrived.
    if (deadline_.is_in_past()) {
      fail(validator_node_infos::deadline_passed());
      return;
    }
    auto r_result = result_of(std::move(result));
    if (r_result.is_error()) {
      fail(r_result.move_as_error());
      return;
    }
    promise_.set_value(make_json_ok(r_result.move_as_ok(), id_, cors_));
    stop();
  }

 private:
  // The whole result or a refusal; never part of a result. An error of the
  // query path is never read as an empty cache: a node that cannot be
  // reached, one that is not in sync and one that does not know the query
  // each answer the call with an error.
  static td::Result<std::string> result_of(td::Result<td::BufferSlice> result) {
    if (result.is_error()) {
      return block_production::upstream_failure(result.error(),
                                                "getValidatorNodeInfos: getNodeBuildRecords failed (a node that "
                                                "does not know the query fails it too)");
    }
    auto data = result.move_as_ok();
    TRY_RESULT(reading, validator_node_infos::read_answer(data.as_slice()));
    return validator_node_infos::render_validator_node_infos(reading);
  }

  void fail(td::Status status) {
    promise_.set_value(make_json_rpc_error(block_production::error_kind(status), status.message().str(), id_, cors_));
    stop();
  }

  td::actor::ActorId<JsonRpcServer> server_;
  std::string id_;
  std::string cors_;
  td::Timestamp deadline_;
  // Limits::before_completion; empty outside tests.
  std::function<void()> before_completion_;
  // Held until this actor is destroyed, that is until the request is answered.
  std::shared_ptr<void> permit_;
  std::shared_ptr<block_production::QueryBudget> budget_;
  td::Promise<HttpReturn> promise_;
};

void JsonRpcServer::handle_getValidatorNodeInfos(td::JsonObject &params, std::string req_id,
                                                 td::Promise<HttpReturn> promise) {
  // No parameters; like the other parameterless methods, members of `params`
  // are ignored. In particular there is no block parameter: the records are
  // what the node holds now and are never matched to an earlier set.
  auto permit = validator_node_infos::RequestPermit::acquire();
  if (!permit) {
    promise.set_value(
        make_json_rpc_error(json_rpc::kRateLimited, "Server busy: validator-node-info capacity exhausted", req_id));
    return;
  }
  const auto &limits = opts_.validator_node_infos_limits;
  if (!validator_node_infos_queries_) {
    validator_node_infos_queries_ = block_production::QueryBudget::create(limits.max_queries_outstanding);
  }
  td::actor::create_actor<ValidatorNodeInfosRequest>("validator-node-infos-request", actor_id(this), std::move(req_id),
                                                     opts_.cors_origin, td::Timestamp::in(limits.call_deadline_seconds),
                                                     limits.before_completion, std::move(permit),
                                                     validator_node_infos_queries_, std::move(promise))
      .release();
}

}  // namespace tos
