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
// getValidatorNodeInfos, in three layers.
//
//   1. The functions that work on an answer's bytes. Each scenario is stated
//      once, as plain seats and records. The product side feeds it to the
//      real receiver and cache, serializes the reading as the node does and
//      reads it back as the server does. The expected result is written here
//      from the same statement by a renderer that shares no code with the
//      product: its own rule for fresh and stale, its own sums, its own
//      number and hex writers.
//   2. The server, driven through its method table with a scripted backend in
//      place of the node: what it asks, and what it does with answers that
//      are refused, wrong, late or too large.
//   3. The stored vectors under test/json-rpc/vectors/validator-node-infos,
//      which a second implementation reads: they must be reproducible from
//      the scenarios and must lead to the stored result on their own.
//
// `--write-vectors <dir>` rewrites the stored vectors instead of running tests.

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "auto/tl/lite_api.hpp"
#include "common/errorcode.h"
#include "nodeinfo/build-record-lite.h"
#include "nodeinfo/build-record-receiver.h"
#include "nodeinfo/build-record.h"
#include "td/actor/actor.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/base64.h"
#include "td/utils/filesystem.h"
#include "td/utils/misc.h"
#include "td/utils/port/sleep.h"
#include "td/utils/tests.h"
#include "tl-utils/lite-utils.hpp"

#include "json-rpc-server-internal.h"
#include "json-rpc-server-nodeinfo.h"
#include "json-rpc-server.h"

namespace {

namespace ni = tos::nodeinfo;
namespace vni = tos::validator_node_infos;
namespace bp = tos::block_production;

template <class T>
T must(td::Result<T> result, const char *what) {
  if (result.is_error()) {
    LOG(FATAL) << what << ": " << result.error();
  }
  return result.move_as_ok();
}

// ─── Scenarios ──────────────────────────────────────────────────────────

td::Bits256 bits(td::uint8 fill, unsigned n) {
  td::Bits256 value;
  std::memset(value.data(), fill, 32);
  value.data()[30] = static_cast<td::uint8>(n >> 8);
  value.data()[31] = static_cast<td::uint8>(n);
  return value;
}

// A validator's stable identity, and a transport identity, by number.
td::Bits256 validator_id(unsigned n) {
  return bits(0xa1, n);
}
td::Bits256 transport_id(unsigned n) {
  return bits(0xd7, n);
}

const td::Bits256 kNetwork = bits(0x4e, 0x0101);
constexpr td::int64 kNow = 1798400000;
// The monotonic clock's value when the receiver of a scenario begins to
// receive. It has nothing to do with the system clock's `now`.
constexpr double kReceivingSince = 5000.25;
constexpr td::uint32 kKeyBlock = 412345;

const char *const kCommitA = "59ee9e7ae46a555149181bd5edd7b6f3f1cb98c6";
const char *const kCommitB = "8dc96d3150000000000000000000000000000001";
const char *const kCommitRust = "e278d30000000000000000000000000000000002";
const char *const kCommitUnknown = "0000000000000000000000000000000000000000";

struct SeatSpec {
  unsigned validator;
  unsigned transport;
  td::uint64 weight;
};

struct RecordSpec {
  unsigned validator;
  unsigned transport;
  td::int32 issued_at;
  // The receiver's clock when the record arrives; within 60 s of issued_at.
  td::int64 received_at;
  td::int32 client;
  const char *commit;
  td::int32 supported_version;
  // What the cache must say when the record is offered.
  ni::Verdict verdict = ni::Verdict::accept;
};

struct ExpectedError {
  const char *reason;
  int code;
  bool retryable;
};

struct Scenario {
  std::string name;
  std::string description;
  // The validator sets are loaded. Without them nothing else below applies.
  bool sets_loaded = true;
  // The reading is taken 660 seconds after receiving began; if false, 659.
  bool warm = true;
  std::vector<SeatSpec> previous;
  std::vector<SeatSpec> current;
  std::optional<std::vector<SeatSpec>> next;
  std::size_t unlisted = 0;
  std::vector<RecordSpec> records;
  td::int64 now = kNow;
  // Set: the method answers this error and no result.
  std::optional<ExpectedError> error;
};

std::vector<ni::Member> members_of(const std::vector<SeatSpec> &seats) {
  std::vector<ni::Member> members;
  for (const auto &seat : seats) {
    members.push_back(
        ni::Member{ni::MemberPair{validator_id(seat.validator), transport_id(seat.transport)}, seat.weight});
  }
  return members;
}

ni::CommitId commit_of(const char *hex) {
  auto bytes = must(td::hex_decode(td::Slice(hex)), "commit hex");
  CHECK(bytes.size() == ni::kCommitSize);
  ni::CommitId commit;
  std::memcpy(commit.data(), bytes.data(), ni::kCommitSize);
  return commit;
}

// The product side of a scenario: the real receiver and cache are given the
// sets and are offered each record as the dedicated entry delivers one, and
// the reading is taken as the full node takes it.
ni::CacheReading product_reading(const Scenario &scenario) {
  ni::BuildRecordReceiver receiver(kNetwork);
  if (scenario.sets_loaded) {
    ni::MemberSets sets;
    sets.previous = members_of(scenario.previous);
    sets.current = members_of(scenario.current);
    if (scenario.next.has_value()) {
      sets.next = members_of(*scenario.next);
    }
    sets.unlisted = scenario.unlisted;
    receiver.set_members(sets);
    receiver.observe_reception(true, kReceivingSince);
    for (const auto &spec : scenario.records) {
      ni::BuildRecord record;
      record.network = kNetwork;
      record.validator_id = validator_id(spec.validator);
      record.issued_at = spec.issued_at;
      record.client = spec.client;
      record.commit = commit_of(spec.commit);
      record.supported_version = spec.supported_version;
      const auto payload = must(ni::encode_build_record(record), "record");
      auto delivery = ni::Delivery::of_payload(payload);
      CHECK(delivery.has_value());
      delivery->source_key_ed25519 = true;
      delivery->signature_size = ni::kSignatureSize;
      delivery->flags = 0;
      delivery->sender = transport_id(spec.transport);
      const auto verdict = receiver.receive(*delivery, spec.received_at);
      CHECK(verdict.has_value());
      LOG_IF(FATAL, *verdict != spec.verdict)
          << scenario.name << ": record of validator " << spec.validator << " got " << ni::verdict_name(*verdict);
    }
  }
  auto reading = receiver.reading(scenario.now, kReceivingSince + (scenario.warm ? 660 : 659));
  // The receiver of a scenario is given its sets without a key block.
  if (scenario.sets_loaded) {
    reading.sets_seqno = kKeyBlock;
  }
  return reading;
}

// ─── Independent expectations ───────────────────────────────────────────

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

std::string signed_decimal(long long value) {
  char buffer[32];
  std::snprintf(buffer, sizeof(buffer), "%lld", value);
  return buffer;
}

std::string reference_commit(const std::string &hex) {
  return hex == kCommitUnknown ? std::string("null") : "\"" + hex + "\"";
}

struct ReferenceTally {
  unsigned long long seats = 0;
  unsigned long long weight = 0;
  void add(td::uint64 w) {
    seats++;
    weight += w;
  }
  std::string json() const {
    return "\"seats\":" + decimal(seats) + ",\"weight\":\"" + decimal(weight) + "\"";
  }
};

// One set as the result must show it. The record of a seat is the accepted
// record stated for exactly that pair of validator and transport identity.
// It is fresh while the clock is at most 1800 seconds past its issue time.
std::string reference_set(const Scenario &scenario, const std::vector<SeatSpec> &seats) {
  ReferenceTally total;
  ReferenceTally none;
  ReferenceTally stale;
  std::map<long long, ReferenceTally> versions;
  std::map<std::pair<long long, std::string>, ReferenceTally> builds;
  std::string out = "{\"validators\":[";
  for (std::size_t i = 0; i < seats.size(); i++) {
    const auto &seat = seats[i];
    const RecordSpec *held = nullptr;
    for (const auto &record : scenario.records) {
      if (record.verdict == ni::Verdict::accept && record.validator == seat.validator &&
          record.transport == seat.transport) {
        held = &record;
      }
    }
    out += i == 0 ? "" : ",";
    out += "{\"validator_id\":\"" + lower_hex(validator_id(seat.validator).as_slice()) + "\",\"weight\":\"" +
           decimal(seat.weight) + "\",\"state\":\"";
    total.add(seat.weight);
    if (held == nullptr) {
      none.add(seat.weight);
      out += "none\",\"record\":null}";
      continue;
    }
    const bool is_stale = scenario.now - static_cast<long long>(held->issued_at) > 1800;
    if (is_stale) {
      stale.add(seat.weight);
    } else {
      versions[held->supported_version].add(seat.weight);
      builds[{held->client, held->commit}].add(seat.weight);
    }
    out += std::string(is_stale ? "stale" : "fresh") + "\",\"record\":{\"client\":" + signed_decimal(held->client) +
           ",\"commit\":" + reference_commit(held->commit) +
           ",\"supported_version\":" + signed_decimal(held->supported_version) +
           ",\"issued_at\":" + signed_decimal(held->issued_at) +
           ",\"received_at\":" + signed_decimal(held->received_at) + "}}";
  }
  out += "],\"summary\":{\"total\":{" + total.json() + "},\"none\":{" + none.json() + "},\"stale\":{" + stale.json() +
         "},\"by_supported_version\":[";
  bool first = true;
  for (const auto &[version, tally] : versions) {
    out += first ? "" : ",";
    first = false;
    out += "{\"supported_version\":" + signed_decimal(version) + "," + tally.json() + "}";
  }
  out += "],\"by_build\":[";
  first = true;
  // Ordered by client as a signed number, then by the commit's bytes; hex of
  // equal length orders as the bytes do.
  for (const auto &[build, tally] : builds) {
    out += first ? "" : ",";
    first = false;
    out += "{\"client\":" + signed_decimal(build.first) + ",\"commit\":" + reference_commit(build.second) + "," +
           tally.json() + "}";
  }
  out += "]}}";
  return out;
}

std::string reference_result(const Scenario &scenario) {
  std::string out = "{\"zero_state_file_hash\":\"" + td::base64_encode(kNetwork.as_slice()) +
                    "\",\"now\":" + signed_decimal(scenario.now);
  if (!scenario.sets_loaded) {
    return out +
           ",\"key_block_seqno\":null,\"cache_warm\":false,\"incomplete\":false,"
           "\"left_out\":0,\"unlisted\":0,\"current\":null,\"next\":null}";
  }
  // Members left out for lack of room: the distinct pairs past the first 63,
  // taken in the order current, next, previous.
  std::vector<std::pair<unsigned, unsigned>> admitted;
  unsigned long long left_out = 0;
  const auto admit = [&](const std::vector<SeatSpec> &seats) {
    for (const auto &seat : seats) {
      const std::pair<unsigned, unsigned> pair{seat.validator, seat.transport};
      if (std::find(admitted.begin(), admitted.end(), pair) != admitted.end()) {
        continue;
      }
      if (admitted.size() < 63) {
        admitted.push_back(pair);
      } else {
        left_out++;
      }
    }
  };
  admit(scenario.current);
  if (scenario.next.has_value()) {
    admit(*scenario.next);
  }
  admit(scenario.previous);
  out += ",\"key_block_seqno\":" + decimal(kKeyBlock) + ",\"cache_warm\":" + (scenario.warm ? "true" : "false") +
         ",\"incomplete\":" + (left_out != 0 || scenario.unlisted != 0 ? "true" : "false") +
         ",\"left_out\":" + decimal(left_out) + ",\"unlisted\":" + decimal(scenario.unlisted) +
         ",\"current\":" + reference_set(scenario, scenario.current) +
         ",\"next\":" + (scenario.next.has_value() ? reference_set(scenario, *scenario.next) : std::string("null")) +
         "}";
  return out;
}

std::vector<SeatSpec> seats_from(unsigned first, unsigned count, td::uint64 weight = 1) {
  std::vector<SeatSpec> seats;
  for (unsigned i = 0; i < count; i++) {
    seats.push_back(SeatSpec{first + i, first + i, weight});
  }
  return seats;
}

RecordSpec record_at(unsigned validator, td::int32 issued_at, td::int32 client = ni::kClientCpp,
                     const char *commit = kCommitA, td::int32 supported_version = 17) {
  return RecordSpec{validator, validator, issued_at, issued_at + 2, client, commit, supported_version};
}

std::vector<Scenario> scenarios() {
  std::vector<Scenario> list;
  {
    Scenario s;
    s.name = "three-states";
    s.description =
        "One set, the next one not decided. Seat 1 is fresh, seat 2 has a record issued exactly 1800 seconds "
        "before the reading and is still fresh, seat 3 has one issued 1801 seconds before and is stale, seat 4 "
        "has none. Seat 5 reports an unknown build (the all-zero commit, written as null), seat 6 an unregistered "
        "client number, seat 7 a negative one and another protocol version. The stale and the absent seat are "
        "counted under no version and no build. Weights differ, so seats and weight disagree.";
    s.current = {{1, 1, 5}, {2, 2, 1}, {3, 3, 70}, {4, 4, 1}, {5, 5, 2}, {6, 6, 3}, {7, 7, 4}};
    s.records = {record_at(1, kNow - 10),
                 record_at(2, kNow - 1800),
                 record_at(3, kNow - 1801),
                 record_at(5, kNow - 600, ni::kClientCpp, kCommitUnknown, 17),
                 record_at(6, kNow - 600, 7, kCommitB, 17),
                 record_at(7, kNow - 600, -3, kCommitRust, 18)};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "sets-not-loaded";
    s.description =
        "The node has not loaded the validator sets yet. cache_warm is false, key_block_seqno and both sets are "
        "null and nothing is summarized: the answer says nothing about any validator.";
    s.sets_loaded = false;
    s.warm = false;
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "empty-cache";
    s.description =
        "The sets are read and no record has been received. Every seat is none; no version and no build is "
        "listed for either set. This is not a statement that any validator runs an old build.";
    s.current = seats_from(1, 3, 2);
    s.next = seats_from(2, 3, 2);
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "not-yet-warm";
    s.description =
        "The sets are loaded and the node has received for 659 seconds, one short of 660: cache_warm is false. "
        "The seats are listed and summarized all the same. One record has arrived; a seat that is none may only "
        "not have been heard yet. The same cache read one second later is the case warm-at-660.";
    s.current = seats_from(1, 3);
    s.warm = false;
    s.records = {record_at(2, kNow - 90)};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "warm-at-660";
    s.description =
        "The cache of not-yet-warm, read when the node has received for 660 seconds: cache_warm is true and "
        "nothing else differs.";
    s.current = seats_from(1, 3);
    s.records = {record_at(2, kNow - 90)};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "received-at-bounds";
    s.description =
        "A record is stored only if the receiver's clock is within 60 seconds of its issued_at. Seat 1 holds one "
        "received exactly 60 seconds after it was issued, seat 2 one received exactly 60 seconds before. Both are "
        "good answers; one second further on either side is not (the two error-received-at cases).";
    s.current = seats_from(1, 2);
    s.records = {RecordSpec{1, 1, static_cast<td::int32>(kNow - 200), kNow - 140, ni::kClientCpp, kCommitA, 17},
                 RecordSpec{2, 2, static_cast<td::int32>(kNow - 100), kNow - 160, ni::kClientCpp, kCommitA, 17}};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "next-set-shares-a-transport-key";
    s.description =
        "The next set is decided. Validator 1 sits in the current set and validator 9 in the next set on the "
        "same transport key (7); the record is validator 1's and shows on its seat only, while validator 9 is "
        "none. Validator 2 keeps its seat in both sets and its record shows in both. Validator 3 leaves and "
        "validator 8 joins. The two sets are summarized apart; no figure adds them.";
    s.current = {{1, 7, 3}, {2, 2, 4}, {3, 3, 5}};
    s.next = std::vector<SeatSpec>{{9, 7, 6}, {2, 2, 7}, {8, 8, 8}};
    s.records = {RecordSpec{1, 7, static_cast<td::int32>(kNow - 30), kNow - 29, ni::kClientCpp, kCommitA, 17},
                 record_at(2, kNow - 40, ni::kClientRust, kCommitRust, 18), record_at(3, kNow - 50),
                 // The same key speaking for a validator it has no seat with.
                 RecordSpec{3, 7, static_cast<td::int32>(kNow - 20), kNow - 20, ni::kClientCpp, kCommitB, 19,
                            ni::Verdict::unknown_member_pair}};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "next-set-empty";
    s.description =
        "The next set is decided and has no member. It is written as a set with no validators and a summary "
        "of zeros, which is not the null of a set that is not decided.";
    s.current = seats_from(1, 2);
    s.next = std::vector<SeatSpec>{};
    s.records = {record_at(1, kNow - 5)};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "incomplete-unlisted";
    s.description =
        "Two members of the node's sets name no seat (a member without a transport address, or without a stable "
        "identity). They are in no list; incomplete is true and unlisted is 2, so no count here is a share of "
        "the validators.";
    s.current = seats_from(1, 2);
    s.unlisted = 2;
    s.records = {record_at(2, kNow - 100)};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "incomplete-left-out";
    s.description =
        "The current and the next set are each at the limit of 21 seats and the previous set has 22 members, "
        "so one member of the previous set finds no room in the cache. incomplete is true and left_out is 1. "
        "Both listed sets are whole.";
    s.current = seats_from(100, 21);
    s.next = seats_from(200, 21);
    s.previous = seats_from(300, 22);
    s.records = {record_at(100, kNow - 7), record_at(220, kNow - 9, ni::kClientRust, kCommitRust, 18)};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "error-summary-overflow";
    s.description =
        "Two seats whose weights add up to 2^64. The sum does not fit, so the method answers an error and no "
        "part of a result: no capped or wrapped figure.";
    s.current = {{1, 1, 1ULL << 63}, {2, 2, 1ULL << 63}};
    s.error = ExpectedError{"RESOURCE_LIMIT", -32603, false};
    list.push_back(std::move(s));
  }
  {
    Scenario s;
    s.name = "error-set-over-member-limit";
    s.description =
        "The current set lists 22 seats, one more than the limit. The method answers an error; the list is "
        "never cut.";
    s.current = seats_from(1, 22);
    s.error = ExpectedError{"RESOURCE_LIMIT", -32603, false};
    list.push_back(std::move(s));
  }
  return list;
}

const Scenario &scenario_named(const std::vector<Scenario> &list, const char *name) {
  for (const auto &scenario : list) {
    if (scenario.name == name) {
      return scenario;
    }
  }
  LOG(FATAL) << "no scenario " << name;
  return list.front();
}

// What a backend answers, other than a reading, and the error it leads to.
struct BackendErrorCase {
  std::string name;
  std::string description;
  int code;
  std::string message;
  ExpectedError error;
};

std::vector<BackendErrorCase> backend_error_cases() {
  return {
      {"error-backend-without-the-query",
       "The node behind the server does not know the query, as a node of an earlier build does not: it answers "
       "the query with an error. The method answers an error, never an empty success.",
       0,
       "Unknown constructor found 0xeac2eaad",
       {"INTERNAL_ERROR", -32603, false}},
      {"error-backend-not-ready",
       "The node behind the server is not in sync and refuses queries. The method answers a retryable error.",
       tos::ErrorCode::notready,
       "node not synced",
       {"UPSTREAM_UNAVAILABLE", -32603, true}},
  };
}

bool is_failure(const td::Status &status, bp::Failure failure) {
  return status.is_error() && status.code() == static_cast<int>(failure);
}

td::BufferSlice lite_error(int code, td::Slice message) {
  return tos::create_serialize_tl_object<tos::lite_api::liteServer_error>(code, message.str());
}

// ─── The scripted backend ───────────────────────────────────────────────

// Answers the one query. Everything a test changes is behind the mutex: the
// server calls in from scheduler threads.
class Backend {
 public:
  using Answer = td::Promise<td::BufferSlice>;
  struct Held {
    Answer promise;
  };

  void answer_bytes(td::Slice bytes) {
    std::lock_guard<std::mutex> guard(mutex_);
    answer_ = bytes.str();
    failure_ = td::Status::OK();
  }
  void answer_reading(const ni::CacheReading &reading) {
    answer_bytes(ni::serialize_reading(reading).as_slice());
  }
  // The query path itself fails, as on a timeout.
  void fail(td::Status status) {
    std::lock_guard<std::mutex> guard(mutex_);
    failure_ = std::move(status);
  }
  void hold(bool value) {
    std::lock_guard<std::mutex> guard(mutex_);
    hold_ = value;
  }
  std::vector<Held> take_held() {
    std::lock_guard<std::mutex> guard(mutex_);
    return std::move(held_);
  }
  std::size_t held() {
    std::lock_guard<std::mutex> guard(mutex_);
    return held_.size();
  }
  int queries() {
    std::lock_guard<std::mutex> guard(mutex_);
    return queries_;
  }
  int other_queries() {
    std::lock_guard<std::mutex> guard(mutex_);
    return other_;
  }

  void handle(td::BufferSlice query, Answer promise) {
    std::lock_guard<std::mutex> guard(mutex_);
    // Exactly the one query, in the query wrapper, with no block and no
    // parameter: the whole inner object is its constructor.
    auto wrapper = tos::fetch_tl_object<tos::lite_api::liteServer_query>(std::move(query), true);
    if (wrapper.is_error() ||
        tos::fetch_tl_object<tos::lite_api::liteServer_getNodeBuildRecords>(std::move(wrapper.ok_ref()->data_), true)
            .is_error()) {
      other_++;
      promise.set_value(lite_error(0, "unexpected query"));
      return;
    }
    queries_++;
    if (hold_) {
      held_.push_back(Held{std::move(promise)});
      return;
    }
    if (failure_.is_error()) {
      promise.set_error(failure_.clone());
      return;
    }
    promise.set_value(td::BufferSlice(answer_));
  }

 private:
  std::mutex mutex_;
  std::string answer_;
  td::Status failure_ = td::Status::OK();
  bool hold_ = false;
  std::vector<Held> held_;
  int queries_ = 0;
  int other_ = 0;
};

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
  explicit Fixture(std::shared_ptr<Backend> backend, vni::Limits limits = {}, bool gateway = true)
      : backend_(std::move(backend)), scheduler_({2}) {
    tos::JsonRpcServer::Options options;
    options.readonly = true;
    options.validator_node_infos_limits = limits;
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

  std::shared_ptr<Call> start(const std::string &params = "{}", const std::string &id = "1",
                              const std::string &method = "getValidatorNodeInfos") {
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

  std::string call(const std::string &params = "{}", const std::string &id = "1",
                   const std::string &method = "getValidatorNodeInfos") {
    auto started = start(params, id, method);
    ASSERT_TRUE(pump_until([&] { return started->done.load(); }));
    return started->answer();
  }

  // Delivers held answers from inside the scheduler, as a backend would.
  void deliver(std::vector<Backend::Held> held, td::Slice bytes) {
    scheduler_.run_in_context([&] {
      for (auto &one : held) {
        one.promise.set_value(td::BufferSlice(bytes));
      }
    });
  }
  // Destroys held answers undelivered, as a backend that gave up on them.
  void drop(std::vector<Backend::Held> held) {
    scheduler_.run_in_context([&] { held.clear(); });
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

bool has_error(const std::string &body, const ExpectedError &error) {
  return has_error(body, error.reason, error.code, error.retryable);
}

std::size_t count_of(const std::string &text, const std::string &what) {
  std::size_t count = 0;
  for (auto at = text.find(what); at != std::string::npos; at = text.find(what, at + what.size())) {
    count++;
  }
  return count;
}

// ─── Stored vectors ─────────────────────────────────────────────────────

#ifndef VALIDATOR_NODE_INFOS_VECTOR_DIR
#error "VALIDATOR_NODE_INFOS_VECTOR_DIR must name the directory of the stored vectors"
#endif

struct VectorFiles {
  std::string json;
  // Empty for a case that ends in an error.
  std::string result;
};

const char *const kRequest = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getValidatorNodeInfos\",\"params\":{}}";

std::string error_json(const ExpectedError &error) {
  return std::string("{\"reason\":\"") + error.reason + "\",\"code\":" + signed_decimal(error.code) +
         ",\"retryable\":" + (error.retryable ? "true" : "false") + "}";
}

// The seats of one set as the answer's fields, written from the scenario's
// own statement and not from the serialized answer.
std::string fields_of_set(const Scenario &scenario, const std::vector<SeatSpec> &seats) {
  std::string out = "[";
  for (std::size_t i = 0; i < seats.size(); i++) {
    const auto &seat = seats[i];
    const RecordSpec *held = nullptr;
    for (const auto &record : scenario.records) {
      if (record.verdict == ni::Verdict::accept && record.validator == seat.validator &&
          record.transport == seat.transport) {
        held = &record;
      }
    }
    out += i == 0 ? "\n        " : ",\n        ";
    out += "{\"validator_id\":\"" + lower_hex(validator_id(seat.validator).as_slice()) + "\",\"weight\":\"" +
           decimal(seat.weight) + "\",\"record\":";
    if (held == nullptr) {
      out += "null}";
    } else {
      out += "{\"client\":" + signed_decimal(held->client) + ",\"commit\":\"" + held->commit +
             "\",\"supported_version\":" + signed_decimal(held->supported_version) +
             ",\"issued_at\":" + signed_decimal(held->issued_at) +
             ",\"received_at\":" + signed_decimal(held->received_at) + "}}";
    }
  }
  return out + (seats.empty() ? "]" : "\n      ]");
}

// The stored form of one scenario: the request, the one query, its answer as
// raw bytes and as fields, and (separately) the exact result bytes or the
// error.
VectorFiles build_vector(const Scenario &scenario) {
  const auto reading = product_reading(scenario);
  const auto bytes = ni::serialize_reading(reading);
  std::string out = "{\n";
  out += "  \"description\": " + td::json_encode<std::string>(td::JsonString(scenario.description)) + ",\n";
  out += std::string("  \"request\": ") + kRequest + ",\n";
  out += "  \"query\": \"liteServer.getNodeBuildRecords\",\n";
  out += "  \"answer\": {\n";
  out += "    \"bytes\": \"" + td::base64_encode(bytes.as_slice()) + "\",\n";
  out += "    \"fields\": {\n";
  out += "      \"zero_state_file_hash\": \"" + lower_hex(kNetwork.as_slice()) + "\",\n";
  out += "      \"now\": " + signed_decimal(scenario.now) + ",\n";
  out += std::string("      \"cache_warm\": ") + (scenario.sets_loaded && scenario.warm ? "true" : "false") + ",\n";
  out += "      \"sets_seqno\": " + (scenario.sets_loaded ? decimal(kKeyBlock) : std::string("null")) + ",\n";
  out += "      \"left_out\": " + decimal(reading.left_out) + ",\n";
  out += "      \"unlisted\": " + decimal(reading.unlisted) + ",\n";
  out += "      \"current\": " +
         fields_of_set(scenario, scenario.sets_loaded ? scenario.current : std::vector<SeatSpec>{}) + ",\n";
  out += "      \"next\": " +
         (scenario.sets_loaded && scenario.next.has_value() ? fields_of_set(scenario, *scenario.next)
                                                            : std::string("null")) +
         "\n";
  out += "    }\n";
  out += "  },\n";
  VectorFiles files;
  if (scenario.error.has_value()) {
    out += "  \"error\": " + error_json(*scenario.error) + "\n}\n";
  } else {
    out += "  \"result_file\": \"" + scenario.name + ".result.json\"\n}\n";
    files.result = reference_result(scenario);
  }
  files.json = std::move(out);
  return files;
}

std::string build_vector(const BackendErrorCase &c) {
  std::string out = "{\n";
  out += "  \"description\": " + td::json_encode<std::string>(td::JsonString(c.description)) + ",\n";
  out += std::string("  \"request\": ") + kRequest + ",\n";
  out += "  \"query\": \"liteServer.getNodeBuildRecords\",\n";
  out += "  \"answer\": {\n";
  out += "    \"bytes\": \"" + td::base64_encode(lite_error(c.code, c.message).as_slice()) + "\",\n";
  out += "    \"error\": {\"code\": " + signed_decimal(c.code) +
         ", \"message\": " + td::json_encode<std::string>(td::JsonString(c.message)) + "}\n";
  out += "  },\n";
  out += "  \"error\": " + error_json(c.error) + "\n}\n";
  return out;
}

int write_vectors(const std::string &dir) {
  for (const auto &scenario : scenarios()) {
    const auto files = build_vector(scenario);
    auto status = td::write_file(dir + "/" + scenario.name + ".json", files.json);
    if (status.is_ok() && !scenario.error.has_value()) {
      status = td::write_file(dir + "/" + scenario.name + ".result.json", files.result);
    }
    if (status.is_error()) {
      std::fprintf(stderr, "cannot write vector %s under %s\n", scenario.name.c_str(), dir.c_str());
      return 1;
    }
    std::printf("wrote %s (%zu + %zu bytes)\n", scenario.name.c_str(), files.json.size(), files.result.size());
  }
  for (const auto &c : backend_error_cases()) {
    const auto json = build_vector(c);
    if (td::write_file(dir + "/" + c.name + ".json", json).is_error()) {
      std::fprintf(stderr, "cannot write vector %s under %s\n", c.name.c_str(), dir.c_str());
      return 1;
    }
    std::printf("wrote %s (%zu bytes)\n", c.name.c_str(), json.size());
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

td::Bits256 hex_member(const td::JsonObject &object, td::Slice name) {
  auto bytes = must(td::hex_decode(member_of(object, name).get_string()), "hex member");
  CHECK(bytes.size() == 32);
  td::Bits256 value;
  std::memcpy(value.data(), bytes.data(), 32);
  return value;
}

td::int64 number_member(const td::JsonObject &object, td::Slice name) {
  return td::to_integer<td::int64>(member_of(object, name).get_number());
}

// A set read from the stored fields alone.
std::vector<ni::Seat> seats_of_fields(const td::JsonValue &value) {
  std::vector<ni::Seat> seats;
  for (const auto &entry : value.get_array()) {
    const auto &object = entry.get_object();
    ni::Seat seat;
    seat.member.pair.validator_id = hex_member(object, "validator_id");
    seat.member.weight = td::to_integer<td::uint64>(member_of(object, "weight").get_string());
    const auto &record = member_of(object, "record");
    if (record.type() != td::JsonValue::Type::Null) {
      const auto &fields = record.get_object();
      ni::StoredRecord stored;
      stored.record.client = static_cast<td::int32>(number_member(fields, "client"));
      stored.record.commit = commit_of(member_of(fields, "commit").get_string().str().c_str());
      stored.record.supported_version = static_cast<td::int32>(number_member(fields, "supported_version"));
      stored.record.issued_at = static_cast<td::int32>(number_member(fields, "issued_at"));
      stored.received_at = number_member(fields, "received_at");
      seat.record = stored;
    }
    seats.push_back(std::move(seat));
  }
  return seats;
}

ni::CacheReading reading_of_fields(const td::JsonObject &fields) {
  ni::CacheReading reading;
  reading.zero_state_file_hash = hex_member(fields, "zero_state_file_hash");
  reading.now = number_member(fields, "now");
  reading.warm = member_of(fields, "cache_warm").get_boolean();
  if (member_of(fields, "sets_seqno").type() != td::JsonValue::Type::Null) {
    reading.sets_loaded = true;
    reading.sets_seqno = static_cast<td::uint32>(number_member(fields, "sets_seqno"));
  }
  reading.left_out = static_cast<std::size_t>(number_member(fields, "left_out"));
  reading.unlisted = static_cast<std::size_t>(number_member(fields, "unlisted"));
  reading.current = seats_of_fields(member_of(fields, "current"));
  if (member_of(fields, "next").type() != td::JsonValue::Type::Null) {
    reading.next = seats_of_fields(member_of(fields, "next"));
  }
  return reading;
}

// A reading with every field a real one has, for tests that then break one.
ni::CacheReading sample_reading() {
  return product_reading(scenario_named(scenarios(), "next-set-shares-a-transport-key"));
}

tos::tl_object_ptr<tos::lite_api::liteServer_nodeBuildRecords> sample_object() {
  return must(
      tos::fetch_tl_object<tos::lite_api::liteServer_nodeBuildRecords>(ni::serialize_reading(sample_reading()), true),
      "sample answer");
}

std::string serialized(const tos::tl_object_ptr<tos::lite_api::liteServer_nodeBuildRecords> &object) {
  return tos::serialize_tl_object(object, true).as_slice().str();
}

// An answer no node of this protocol sends, and the error it leads to. It
// is made from the answer of a scenario by changing one field of its bytes.
struct MalformedCase {
  std::string name;
  std::string description;
  std::string bytes;
  ExpectedError error;
};

std::vector<MalformedCase> malformed_cases() {
  const auto bounds = [] {
    return must(tos::fetch_tl_object<tos::lite_api::liteServer_nodeBuildRecords>(
                    ni::serialize_reading(product_reading(scenario_named(scenarios(), "received-at-bounds"))), true),
                "bounds answer");
  };
  std::vector<MalformedCase> list;
  {
    auto object = bounds();
    object->current_[0]->record_->received_at_ += 1;
    list.push_back({"error-received-at-61-after",
                    "The answer of received-at-bounds with the receive time of seat 1 one second later: 61 seconds "
                    "after the record was issued. No node stores such a record, so the answer is refused whole.",
                    serialized(object),
                    {"EVIDENCE_INVALID", -32603, false}});
  }
  {
    auto object = bounds();
    object->current_[1]->record_->received_at_ -= 1;
    list.push_back({"error-received-at-61-before",
                    "The answer of received-at-bounds with the receive time of seat 2 one second earlier: 61 seconds "
                    "before the record was issued. The answer is refused whole.",
                    serialized(object),
                    {"EVIDENCE_INVALID", -32603, false}});
  }
  return list;
}

std::string build_vector(const MalformedCase &c) {
  std::string out = "{\n";
  out += "  \"description\": " + td::json_encode<std::string>(td::JsonString(c.description)) + ",\n";
  out += std::string("  \"request\": ") + kRequest + ",\n";
  out += "  \"query\": \"liteServer.getNodeBuildRecords\",\n";
  out += "  \"answer\": {\n";
  out += "    \"bytes\": \"" + td::base64_encode(c.bytes) + "\"\n";
  out += "  },\n";
  out += "  \"error\": " + error_json(c.error) + "\n}\n";
  return out;
}

int write_malformed_vectors(const std::string &dir) {
  for (const auto &c : malformed_cases()) {
    const auto json = build_vector(c);
    if (td::write_file(dir + "/" + c.name + ".json", json).is_error()) {
      std::fprintf(stderr, "cannot write vector %s under %s\n", c.name.c_str(), dir.c_str());
      return 1;
    }
    std::printf("wrote %s (%zu bytes)\n", c.name.c_str(), json.size());
  }
  return 0;
}

}  // namespace

// ═══ 1. The answer's bytes ═══════════════════════════════════════════════

TEST(ValidatorNodeInfos, every_scenario_renders_what_its_statement_says) {
  for (const auto &scenario : scenarios()) {
    const auto reading = product_reading(scenario);
    // As the node writes it and the server reads it.
    const auto bytes = ni::serialize_reading(reading);
    auto r_read = vni::read_answer(bytes.as_slice());
    ASSERT_TRUE(r_read.is_ok());
    auto direct = vni::render_validator_node_infos(reading);
    auto through_the_wire = vni::render_validator_node_infos(r_read.ok());
    if (scenario.error.has_value()) {
      ASSERT_TRUE(is_failure(direct.error(), bp::Failure::resource_limit));
      ASSERT_TRUE(is_failure(through_the_wire.error(), bp::Failure::resource_limit));
      continue;
    }
    const auto expected = reference_result(scenario);
    LOG_IF(ERROR, direct.ok() != expected) << scenario.name << "\n got " << direct.ok() << "\nwant " << expected;
    ASSERT_TRUE(direct.ok() == expected);
    ASSERT_TRUE(through_the_wire.ok() == expected);
    // The result is one JSON object.
    auto text = expected;
    ASSERT_TRUE(td::json_decode(td::MutableSlice(text)).is_ok());
  }
}

TEST(ValidatorNodeInfos, the_three_states_and_what_is_counted) {
  const auto list = scenarios();
  const auto result = reference_result(scenario_named(list, "three-states"));
  ASSERT_TRUE(vni::render_validator_node_infos(product_reading(scenario_named(list, "three-states"))).ok() == result);
  // Seats of weight 5, 1, 70, 1, 2, 3, 4: fresh, fresh at the boundary,
  // stale, none, three more fresh.
  ASSERT_TRUE(result.find("\"summary\":{\"total\":{\"seats\":7,\"weight\":\"86\"},"
                          "\"none\":{\"seats\":1,\"weight\":\"1\"},\"stale\":{\"seats\":1,\"weight\":\"70\"},"
                          "\"by_supported_version\":[{\"supported_version\":17,\"seats\":4,\"weight\":\"11\"},"
                          "{\"supported_version\":18,\"seats\":1,\"weight\":\"4\"}],"
                          "\"by_build\":[{\"client\":-3,\"commit\":\"e278d30000000000000000000000000000000002\","
                          "\"seats\":1,\"weight\":\"4\"},"
                          "{\"client\":1,\"commit\":null,\"seats\":1,\"weight\":\"2\"},"
                          "{\"client\":1,\"commit\":\"59ee9e7ae46a555149181bd5edd7b6f3f1cb98c6\",\"seats\":2,"
                          "\"weight\":\"6\"},"
                          "{\"client\":7,\"commit\":\"8dc96d3150000000000000000000000000000001\",\"seats\":1,"
                          "\"weight\":\"3\"}]}") != std::string::npos);
  // The stale seat keeps its last record and the absent one has none.
  ASSERT_TRUE(result.find("\"weight\":\"70\",\"state\":\"stale\",\"record\":{\"client\":1,") != std::string::npos);
  ASSERT_TRUE(result.find("\"weight\":\"1\",\"state\":\"none\",\"record\":null}") != std::string::npos);
  // The unknown build is null in the seat too, never forty zeros.
  ASSERT_TRUE(result.find("0000000000000000000000000000000000000000") == std::string::npos);
  // No share, threshold or verdict anywhere.
  for (const char *word : {"percent", "ready", "threshold", "share", "upgraded", "ratio", "%"}) {
    ASSERT_TRUE(result.find(word) == std::string::npos);
  }
}

TEST(ValidatorNodeInfos, fresh_at_1800_seconds_and_stale_at_1801) {
  Scenario scenario;
  scenario.name = "boundary";
  scenario.current = {{1, 1, 9}};
  const td::int32 issued_at = 1798000000;
  scenario.records = {record_at(1, issued_at)};
  scenario.now = static_cast<td::int64>(issued_at) + 1800;
  auto at_boundary = vni::render_validator_node_infos(product_reading(scenario)).move_as_ok();
  ASSERT_TRUE(at_boundary == reference_result(scenario));
  ASSERT_TRUE(at_boundary.find("\"state\":\"fresh\"") != std::string::npos);
  ASSERT_TRUE(at_boundary.find("\"by_supported_version\":[{\"supported_version\":17,\"seats\":1,\"weight\":\"9\"}]") !=
              std::string::npos);
  scenario.now = static_cast<td::int64>(issued_at) + 1801;
  auto past_boundary = vni::render_validator_node_infos(product_reading(scenario)).move_as_ok();
  ASSERT_TRUE(past_boundary == reference_result(scenario));
  ASSERT_TRUE(past_boundary.find("\"state\":\"stale\"") != std::string::npos);
  ASSERT_TRUE(past_boundary.find("\"stale\":{\"seats\":1,\"weight\":\"9\"},\"by_supported_version\":[],"
                                 "\"by_build\":[]") != std::string::npos);
  // The age is counted from the issue time whenever the record arrived, and
  // the state is the reader's: the same answer bytes read at a later clock
  // would need a later answer.
  ASSERT_TRUE(past_boundary.find("\"issued_at\":1798000000,\"received_at\":1798000002") != std::string::npos);
}

TEST(ValidatorNodeInfos, one_instant_decides_both_sets) {
  // The same seat in the current and in the next set, read at the second
  // its record turns stale: both sets show it stale.
  Scenario scenario;
  scenario.name = "one-instant";
  scenario.current = {{1, 1, 1}};
  scenario.next = std::vector<SeatSpec>{{1, 1, 1}};
  const td::int32 issued_at = 1798000000;
  scenario.records = {record_at(1, issued_at)};
  scenario.now = static_cast<td::int64>(issued_at) + 1801;
  const auto result = vni::render_validator_node_infos(product_reading(scenario)).move_as_ok();
  ASSERT_TRUE(result == reference_result(scenario));
  ASSERT_EQ(count_of(result, "\"state\":\"stale\""), 2u);
  ASSERT_EQ(count_of(result, "\"state\":\"fresh\""), 0u);
}

TEST(ValidatorNodeInfos, a_record_shows_only_on_the_seat_of_its_own_pair) {
  const auto list = scenarios();
  const auto &scenario = scenario_named(list, "next-set-shares-a-transport-key");
  const auto result = vni::render_validator_node_infos(product_reading(scenario)).move_as_ok();
  ASSERT_TRUE(result == reference_result(scenario));
  // Validator 9 shares validator 1's transport key and shows nothing.
  ASSERT_TRUE(result.find("{\"validator_id\":\"" + lower_hex(validator_id(9).as_slice()) +
                          "\",\"weight\":\"6\",\"state\":\"none\",\"record\":null}") != std::string::npos);
  ASSERT_EQ(count_of(result, "\"issued_at\":" + signed_decimal(kNow - 30)), 1u);
  // Validator 2 sits in both sets and shows its record in both.
  ASSERT_EQ(count_of(result, "\"issued_at\":" + signed_decimal(kNow - 40)), 2u);
  // The refused record of the key speaking for another validator is nowhere.
  ASSERT_EQ(count_of(result, "\"supported_version\":19"), 0u);
  // Each set has its own totals; nothing adds them (3+4+5 and 6+7+8).
  ASSERT_EQ(count_of(result, "\"total\":{\"seats\":3,\"weight\":\"12\"}"), 1u);
  ASSERT_EQ(count_of(result, "\"total\":{\"seats\":3,\"weight\":\"21\"}"), 1u);
  ASSERT_EQ(count_of(result, "\"seats\":6"), 0u);
  ASSERT_EQ(count_of(result, "\"weight\":\"33\""), 0u);
}

TEST(ValidatorNodeInfos, next_set_undecided_decided_and_empty_are_three_things) {
  const auto list = scenarios();
  const auto undecided = reference_result(scenario_named(list, "three-states"));
  const auto decided = reference_result(scenario_named(list, "next-set-shares-a-transport-key"));
  const auto empty = reference_result(scenario_named(list, "next-set-empty"));
  ASSERT_TRUE(td::ends_with(undecided, ",\"next\":null}"));
  ASSERT_TRUE(decided.find(",\"next\":{\"validators\":[{") != std::string::npos);
  ASSERT_TRUE(td::ends_with(empty,
                            ",\"next\":{\"validators\":[],\"summary\":{\"total\":{\"seats\":0,\"weight\":\"0\"},"
                            "\"none\":{\"seats\":0,\"weight\":\"0\"},\"stale\":{\"seats\":0,\"weight\":\"0\"},"
                            "\"by_supported_version\":[],\"by_build\":[]}}}"));
  for (const char *name : {"three-states", "next-set-shares-a-transport-key", "next-set-empty"}) {
    ASSERT_TRUE(vni::render_validator_node_infos(product_reading(scenario_named(list, name))).ok() ==
                reference_result(scenario_named(list, name)));
  }
}

TEST(ValidatorNodeInfos, an_empty_cache_lists_no_version_and_no_build) {
  const auto list = scenarios();
  const auto result =
      vni::render_validator_node_infos(product_reading(scenario_named(list, "empty-cache"))).move_as_ok();
  ASSERT_TRUE(result == reference_result(scenario_named(list, "empty-cache")));
  ASSERT_EQ(count_of(result, "\"by_supported_version\":[],\"by_build\":[]"), 2u);
  ASSERT_EQ(count_of(result, "\"state\":\"none\",\"record\":null"), 6u);
  ASSERT_EQ(count_of(result, "\"supported_version\":"), 0u);
  ASSERT_EQ(count_of(result, "\"client\""), 0u);
  ASSERT_EQ(count_of(result, "\"none\":{\"seats\":3,\"weight\":\"6\"}"), 2u);
}

TEST(ValidatorNodeInfos, without_loaded_sets_no_seat_is_listed_whatever_the_reading_carries) {
  const auto list = scenarios();
  const auto &scenario = scenario_named(list, "sets-not-loaded");
  const auto rendered = vni::render_validator_node_infos(product_reading(scenario)).move_as_ok();
  ASSERT_TRUE(rendered == reference_result(scenario));
  const char *const tail =
      ",\"key_block_seqno\":null,\"cache_warm\":false,\"incomplete\":false,\"left_out\":0,"
      "\"unlisted\":0,\"current\":null,\"next\":null}";
  ASSERT_TRUE(td::ends_with(rendered, td::Slice(tail)));
  // A reading that says its sets are not loaded and carries sets all the
  // same, and claims to be warm, is rendered as one without sets.
  auto contradictory = sample_reading();
  contradictory.sets_loaded = false;
  contradictory.warm = true;
  contradictory.left_out = 3;
  const auto shown = vni::render_validator_node_infos(contradictory).move_as_ok();
  ASSERT_TRUE(td::ends_with(shown, td::Slice(tail)));
  ASSERT_EQ(count_of(shown, "validator_id"), 0u);
  // And the answer of a node that says so is refused before it is rendered.
  ASSERT_TRUE(is_failure(vni::read_answer(ni::serialize_reading(contradictory).as_slice()).error(),
                         bp::Failure::evidence_invalid));
  // The receiver itself lists nothing before its sets are loaded, however
  // long the overlay has been active.
  ni::BuildRecordReceiver receiver(kNetwork);
  receiver.observe_reception(true, 10);
  const auto reading = receiver.reading(kNow, 100000);
  ASSERT_TRUE(!reading.sets_loaded && !reading.warm && reading.current.empty() && !reading.next.has_value());
  ASSERT_TRUE(!reading.sets_seqno.has_value());
}

// The three states of a reading: no sets; sets and less than 660 seconds of
// receiving; warm. The second lists and summarizes its seats like the third.
TEST(ValidatorNodeInfos, seats_are_listed_before_the_cache_is_warm) {
  const auto list = scenarios();
  const auto &before = scenario_named(list, "not-yet-warm");
  const auto &after = scenario_named(list, "warm-at-660");
  const auto not_yet = vni::render_validator_node_infos(product_reading(before)).move_as_ok();
  const auto warm = vni::render_validator_node_infos(product_reading(after)).move_as_ok();
  ASSERT_TRUE(not_yet == reference_result(before));
  ASSERT_TRUE(warm == reference_result(after));
  ASSERT_TRUE(not_yet.find(",\"key_block_seqno\":412345,\"cache_warm\":false,\"incomplete\":false,") !=
              std::string::npos);
  ASSERT_TRUE(warm.find(",\"key_block_seqno\":412345,\"cache_warm\":true,\"incomplete\":false,") != std::string::npos);
  ASSERT_EQ(count_of(not_yet, "\"validator_id\""), 3u);
  ASSERT_TRUE(not_yet.find("\"by_supported_version\":[{\"supported_version\":17,\"seats\":1,\"weight\":\"1\"}]") !=
              std::string::npos);
  // The one second changes the one member and nothing else.
  auto flipped = not_yet;
  const std::string was = "\"cache_warm\":false";
  flipped.replace(flipped.find(was), was.size(), "\"cache_warm\":true");
  ASSERT_TRUE(flipped == warm);
  // The strict reader takes the middle state as it takes the other two.
  const auto bytes = ni::serialize_reading(product_reading(before));
  const auto read = vni::read_answer(bytes.as_slice()).move_as_ok();
  ASSERT_TRUE(read.sets_loaded && !read.warm && read.current.size() == 3);
  ASSERT_TRUE(vni::render_validator_node_infos(read).ok() == not_yet);
}

ni::MemberSets one_seat_sets() {
  ni::MemberSets sets;
  sets.current = members_of({{1, 1, 1}});
  return sets;
}

TEST(ValidatorNodeInfos, warm_after_660_seconds_of_receiving_and_not_at_659) {
  ASSERT_EQ(ni::kWarmAfterSeconds, 660.0);
  ni::BuildRecordReceiver receiver(kNetwork);
  // Nothing is received before both the sets and the overlay are there.
  ASSERT_TRUE(!receiver.received_long_enough(1e9));
  receiver.observe_reception(true, 100);
  ASSERT_TRUE(!receiver.received_long_enough(1e9));
  receiver.set_members(one_seat_sets());
  // Loading the sets alone starts nothing: the owner has to say so.
  ASSERT_TRUE(!receiver.reading(kNow, 1e9).warm);
  receiver.observe_reception(true, 1000);
  ASSERT_TRUE(!receiver.reading(kNow, 1000).warm);
  ASSERT_TRUE(!receiver.reading(kNow, 1659).warm);
  ASSERT_TRUE(!receiver.reading(kNow, 1659.999).warm);
  ASSERT_TRUE(receiver.reading(kNow, 1660).warm);
  ASSERT_TRUE(receiver.reading(kNow, 1e9).warm);
  // Saying again that it receives, and loading the sets again, starts
  // nothing anew.
  receiver.observe_reception(true, 1500);
  receiver.set_members(one_seat_sets());
  receiver.observe_reception(true, 1600);
  ASSERT_TRUE(!receiver.reading(kNow, 1659).warm);
  ASSERT_TRUE(receiver.reading(kNow, 1660).warm);
}

TEST(ValidatorNodeInfos, the_660_seconds_begin_at_the_later_of_sets_and_overlay) {
  {
    // The sets are loaded first and the overlay becomes active 300 seconds
    // later: 660 seconds after the sets the node has received for 360.
    ni::BuildRecordReceiver receiver(kNetwork);
    receiver.set_members(one_seat_sets());
    receiver.observe_reception(false, 1000);
    ASSERT_TRUE(!receiver.reading(kNow, 1660).warm);
    ASSERT_TRUE(!receiver.reading(kNow, 1e9).warm);
    receiver.observe_reception(true, 1300);
    ASSERT_TRUE(!receiver.reading(kNow, 1660).warm);
    ASSERT_TRUE(!receiver.reading(kNow, 1959).warm);
    const auto reading = receiver.reading(kNow, 1960);
    ASSERT_TRUE(reading.warm);
    // The seats were listed all along.
    ASSERT_TRUE(receiver.reading(kNow, 1001).sets_loaded && receiver.reading(kNow, 1001).current.size() == 1);
  }
  {
    // The overlay first, the sets 300 seconds later.
    ni::BuildRecordReceiver receiver(kNetwork);
    receiver.observe_reception(true, 1000);
    receiver.set_members(one_seat_sets());
    receiver.observe_reception(true, 1300);
    ASSERT_TRUE(!receiver.reading(kNow, 1959).warm);
    ASSERT_TRUE(receiver.reading(kNow, 1960).warm);
  }
  {
    // A break in receiving begins the time anew.
    ni::BuildRecordReceiver receiver(kNetwork);
    receiver.set_members(one_seat_sets());
    receiver.observe_reception(true, 1000);
    ASSERT_TRUE(receiver.reading(kNow, 1700).warm);
    receiver.observe_reception(false, 1800);
    ASSERT_TRUE(!receiver.reading(kNow, 1e9).warm);
    receiver.observe_reception(true, 2000);
    ASSERT_TRUE(!receiver.reading(kNow, 2659).warm);
    ASSERT_TRUE(receiver.reading(kNow, 2660).warm);
  }
}

// The system clock decides the state of a seat and nothing about warm; the
// monotonic clock decides warm and nothing else.
TEST(ValidatorNodeInfos, a_step_of_the_system_clock_does_not_change_warm) {
  ni::BuildRecordReceiver receiver(kNetwork);
  receiver.set_members(one_seat_sets());
  receiver.observe_reception(true, 1000);
  const td::int64 day = 86400;
  for (td::int64 wall : {kNow, kNow + day, kNow - day, kNow + 100 * day, td::int64{0}, td::int64{1}}) {
    // A second short of the time, wherever the system clock has gone.
    const auto before = receiver.reading(wall, 1659);
    ASSERT_TRUE(!before.warm);
    ASSERT_EQ(before.now, wall);
    // And at the time, wherever it has gone.
    ASSERT_TRUE(receiver.reading(wall, 1660).warm);
  }
  // Two readings 1 second apart on the monotonic clock, with the system
  // clock set back a day in between: the second is warm.
  ASSERT_TRUE(!receiver.reading(kNow, 1659).warm);
  ASSERT_TRUE(receiver.reading(kNow - day, 1660).warm);
  // And forward a day in between, 600 seconds early: not warm.
  ASSERT_TRUE(!receiver.reading(kNow + day, 1060).warm);
}

// What a reader can and cannot learn by polling. Each answer stands alone:
// two answers of one cache differ in `now` and, across the moment the node
// has received for 660 seconds, in cache_warm; no member names the node or
// its run. The flip is exact on the node's clock, so two polls that straddle
// it date the start of receiving to their distance. That is documented and
// this test holds it in place: the flip falls between the two polls and
// nowhere else.
TEST(ValidatorNodeInfos, two_reads_across_the_flip_differ_in_cache_warm_and_now_only) {
  ni::BuildRecordReceiver receiver(kNetwork);
  receiver.set_members(one_seat_sets());
  receiver.observe_reception(true, 1000);
  const auto render = [&](td::int64 wall, double monotonic) {
    auto reading = receiver.reading(wall, monotonic);
    reading.sets_seqno = kKeyBlock;
    return vni::render_validator_node_infos(must(vni::read_answer(ni::serialize_reading(reading).as_slice()), "own"))
        .move_as_ok();
  };
  const auto first = render(kNow, 1659);
  const auto second = render(kNow + 1, 1660);
  ASSERT_TRUE(first != second);
  auto expected = first;
  const std::string was_now = "\"now\":" + signed_decimal(kNow);
  expected.replace(expected.find(was_now), was_now.size(), "\"now\":" + signed_decimal(kNow + 1));
  const std::string was_warm = "\"cache_warm\":false";
  expected.replace(expected.find(was_warm), was_warm.size(), "\"cache_warm\":true");
  ASSERT_TRUE(expected == second);
  // Two polls on the same side of the flip differ in `now` alone.
  auto later = render(kNow + 2, 1661);
  const std::string second_now = "\"now\":" + signed_decimal(kNow + 1);
  later.replace(later.find("\"now\":" + signed_decimal(kNow + 2)), second_now.size(), second_now);
  ASSERT_TRUE(later == second);
}

TEST(ValidatorNodeInfos, incomplete_states_each_cause) {
  const auto list = scenarios();
  const auto unlisted =
      vni::render_validator_node_infos(product_reading(scenario_named(list, "incomplete-unlisted"))).move_as_ok();
  ASSERT_TRUE(unlisted == reference_result(scenario_named(list, "incomplete-unlisted")));
  ASSERT_TRUE(unlisted.find(",\"incomplete\":true,\"left_out\":0,\"unlisted\":2,") != std::string::npos);
  const auto left_out =
      vni::render_validator_node_infos(product_reading(scenario_named(list, "incomplete-left-out"))).move_as_ok();
  ASSERT_TRUE(left_out == reference_result(scenario_named(list, "incomplete-left-out")));
  ASSERT_TRUE(left_out.find(",\"incomplete\":true,\"left_out\":1,\"unlisted\":0,") != std::string::npos);
  // Both sets of that scenario are exactly at the member limit and whole.
  ASSERT_EQ(vni::kMaxMembers, 21u);
  ASSERT_EQ(count_of(left_out, "\"total\":{\"seats\":21,\"weight\":\"21\"}"), 2u);
  const auto complete =
      vni::render_validator_node_infos(product_reading(scenario_named(list, "three-states"))).move_as_ok();
  ASSERT_TRUE(complete.find(",\"incomplete\":false,\"left_out\":0,\"unlisted\":0,") != std::string::npos);
}

TEST(ValidatorNodeInfos, the_member_limit_is_the_protocol_ceiling_and_never_cuts) {
  ASSERT_EQ(vni::kMaxMembers, static_cast<std::size_t>(tos::pq::launch_limits::max_total_validators));
  ASSERT_EQ(vni::kMaxMembers, bp::kMaxMembers);
  Scenario scenario;
  scenario.name = "limit";
  scenario.current = seats_from(1, static_cast<unsigned>(vni::kMaxMembers));
  ASSERT_TRUE(vni::render_validator_node_infos(product_reading(scenario)).ok() == reference_result(scenario));
  // One more in the current set, and separately one more in the next set.
  scenario.current = seats_from(1, static_cast<unsigned>(vni::kMaxMembers) + 1);
  auto over = vni::render_validator_node_infos(product_reading(scenario));
  ASSERT_TRUE(is_failure(over.error(), bp::Failure::resource_limit));
  scenario.current = seats_from(1, 2);
  scenario.next = seats_from(50, static_cast<unsigned>(vni::kMaxMembers) + 1);
  over = vni::render_validator_node_infos(product_reading(scenario));
  ASSERT_TRUE(is_failure(over.error(), bp::Failure::resource_limit));
}

TEST(ValidatorNodeInfos, a_summary_that_does_not_fit_is_an_error_and_no_figure) {
  Scenario scenario;
  scenario.name = "overflow";
  // The largest sum that fits, then one more.
  scenario.current = {{1, 1, ~0ULL - 1}, {2, 2, 1}};
  auto fits = vni::render_validator_node_infos(product_reading(scenario));
  ASSERT_TRUE(fits.is_ok());
  ASSERT_TRUE(fits.ok().find("\"total\":{\"seats\":2,\"weight\":\"18446744073709551615\"}") != std::string::npos);
  scenario.current = {{1, 1, ~0ULL - 1}, {2, 2, 2}};
  auto overflow = vni::render_validator_node_infos(product_reading(scenario));
  ASSERT_TRUE(is_failure(overflow.error(), bp::Failure::resource_limit));
  // An overflow in the next set alone refuses the whole result as well.
  scenario.current = {{1, 1, 1}};
  scenario.next = std::vector<SeatSpec>{{3, 3, 1ULL << 63}, {4, 4, 1ULL << 63}};
  overflow = vni::render_validator_node_infos(product_reading(scenario));
  ASSERT_TRUE(is_failure(overflow.error(), bp::Failure::resource_limit));
}

TEST(ValidatorNodeInfos, the_answer_round_trips_and_has_a_fixed_largest_size) {
  for (const auto &scenario : scenarios()) {
    const auto bytes = ni::serialize_reading(product_reading(scenario));
    auto reading = must(ni::parse_reading(bytes.as_slice()), "own answer");
    ASSERT_TRUE(ni::serialize_reading(reading).as_slice() == bytes.as_slice());
    // No transport identity travels: only the validator id names a seat.
    for (const auto &seat : reading.current) {
      ASSERT_TRUE(seat.member.pair.adnl_id.is_zero());
    }
  }
  // An answer without sets is the fixed fields less the key block and the
  // count of a next set, and nothing else.
  ni::CacheReading cold;
  ASSERT_EQ(ni::serialize_reading(cold).size(), ni::kReadingHeaderBytes - 4 - 4);
  // The largest answer: every seat of the cache in both sets, each with a
  // record. It is exactly the bound, and it parses.
  ni::CacheReading full;
  full.sets_loaded = true;
  full.warm = true;
  full.now = kNow;
  full.sets_seqno = kKeyBlock;
  for (unsigned i = 0; i < ni::kCacheCapacity; i++) {
    ni::Seat seat;
    seat.member.pair.validator_id = validator_id(i);
    seat.member.weight = 1;
    ni::StoredRecord stored;
    stored.record.issued_at = static_cast<td::int32>(kNow);
    stored.received_at = kNow;
    seat.record = stored;
    seat.state = ni::SeatState::fresh;
    full.current.push_back(seat);
  }
  full.next = full.current;
  const auto largest = ni::serialize_reading(full);
  ASSERT_EQ(largest.size(), ni::kMaxReadingBytes);
  ASSERT_EQ(vni::kMaxAnswerBytes, ni::kMaxReadingBytes);
  ASSERT_TRUE(vni::read_answer(largest.as_slice()).is_ok());
  // One more seat is one more than the cache holds, and longer than the
  // bound: refused for its size before it is parsed.
  full.current.push_back(full.current.back());
  const auto too_large = ni::serialize_reading(full);
  ASSERT_TRUE(too_large.size() > vni::kMaxAnswerBytes);
  ASSERT_TRUE(is_failure(vni::read_answer(too_large.as_slice()).error(), bp::Failure::resource_limit));
}

TEST(ValidatorNodeInfos, an_answer_no_node_sends_is_refused_and_never_read) {
  const auto refused = [](const std::string &bytes) {
    return is_failure(vni::read_answer(bytes).error(), bp::Failure::evidence_invalid);
  };
  const auto good = serialized(sample_object());
  ASSERT_TRUE(vni::read_answer(good).is_ok());
  // Not exactly one object of the answer's type.
  ASSERT_TRUE(refused(""));
  ASSERT_TRUE(refused(good.substr(0, good.size() - 1)));
  ASSERT_TRUE(refused(good + std::string(1, '\0')));
  ASSERT_TRUE(refused(tos::create_serialize_tl_object<tos::lite_api::liteServer_currentTime>(1).as_slice().str()));
  ASSERT_TRUE(refused(lite_error(0, "no").as_slice().str()));
  {
    auto object = sample_object();
    object->mode_ |= 8;
    ASSERT_TRUE(refused(serialized(object)));
  }
  {
    auto object = sample_object();
    object->left_out_ = -1;
    ASSERT_TRUE(refused(serialized(object)));
    object = sample_object();
    object->unlisted_ = -1;
    ASSERT_TRUE(refused(serialized(object)));
  }
  {
    // No sets, and yet it lists seats, states a count, a next set or
    // claims to be warm.
    auto object = sample_object();
    object->mode_ &= ~1;
    ASSERT_TRUE(refused(serialized(object)));
    object->mode_ = 0;
    object->next_.clear();
    object->cache_warm_ = false;
    ASSERT_TRUE(refused(serialized(object)));
    object->current_.clear();
    ASSERT_TRUE(vni::read_answer(serialized(object)).is_ok());
    object->cache_warm_ = true;
    ASSERT_TRUE(refused(serialized(object)));
    object->cache_warm_ = false;
    object->unlisted_ = 1;
    ASSERT_TRUE(refused(serialized(object)));
    object->unlisted_ = 0;
    object->left_out_ = 1;
    ASSERT_TRUE(refused(serialized(object)));
    object->left_out_ = 0;
    object->mode_ = 2;
    ASSERT_TRUE(refused(serialized(object)));
    object->mode_ = 4;
    ASSERT_TRUE(refused(serialized(object)));
  }
  {
    // Sets loaded and not warm is a good answer; a negative key block is not.
    auto object = sample_object();
    object->cache_warm_ = false;
    auto reading = vni::read_answer(serialized(object)).move_as_ok();
    ASSERT_TRUE(reading.sets_loaded && !reading.warm && !reading.current.empty());
    object = sample_object();
    object->sets_seqno_ = -1;
    ASSERT_TRUE(refused(serialized(object)));
  }
  {
    // A receive time no node can have stored: the receiver's clock was
    // within 60 seconds of the issue time when it stored the record.
    const auto with_received_at = [](td::int64 received_at) {
      auto object = sample_object();
      CHECK(object->current_[0]->record_ != nullptr);
      object->current_[0]->record_->received_at_ = received_at;
      return serialized(object);
    };
    const td::int64 issued_at = sample_object()->current_[0]->record_->issued_at_;
    ASSERT_TRUE(vni::read_answer(with_received_at(issued_at)).is_ok());
    ASSERT_TRUE(vni::read_answer(with_received_at(issued_at + 60)).is_ok());
    ASSERT_TRUE(vni::read_answer(with_received_at(issued_at - 60)).is_ok());
    ASSERT_TRUE(refused(with_received_at(issued_at + 61)));
    ASSERT_TRUE(refused(with_received_at(issued_at - 61)));
    for (td::int64 far : {std::numeric_limits<td::int64>::max(), std::numeric_limits<td::int64>::min(), td::int64{0},
                          td::int64{-1}, issued_at + (td::int64{1} << 32), issued_at - (td::int64{1} << 32)}) {
      ASSERT_TRUE(refused(with_received_at(far)));
    }
    // The same in the next set, and with the largest issue time there is.
    auto object = sample_object();
    CHECK(object->next_[1]->record_ != nullptr);
    object->next_[1]->record_->received_at_ += 100;
    ASSERT_TRUE(refused(serialized(object)));
    object = sample_object();
    object->now_ = td::int64{1} << 40;
    object->current_[0]->record_->issued_at_ = std::numeric_limits<td::int32>::max();
    object->current_[0]->record_->received_at_ = td::int64{std::numeric_limits<td::int32>::max()} + 60;
    ASSERT_TRUE(vni::read_answer(serialized(object)).is_ok());
    object->current_[0]->record_->received_at_ += 1;
    ASSERT_TRUE(refused(serialized(object)));
  }
  {
    // A seat: an unknown mode bit, and each field of a record out of the
    // range a record is accepted with.
    auto object = sample_object();
    object->current_[0]->mode_ |= 2;
    ASSERT_TRUE(refused(serialized(object)));
    object = sample_object();
    CHECK(object->current_[0]->record_ != nullptr);
    object->current_[0]->record_->commit_.data()[ni::kCommitSize] = 1;
    ASSERT_TRUE(refused(serialized(object)));
    object = sample_object();
    object->current_[0]->record_->commit_.data()[31] = 1;
    ASSERT_TRUE(refused(serialized(object)));
    object = sample_object();
    object->current_[0]->record_->issued_at_ = 0;
    ASSERT_TRUE(refused(serialized(object)));
    object = sample_object();
    object->current_[0]->record_->supported_version_ = -1;
    ASSERT_TRUE(refused(serialized(object)));
    object = sample_object();
    object->next_[0]->mode_ |= 2;
    ASSERT_TRUE(refused(serialized(object)));
  }
  {
    // More seats in one set than the cache has, in an answer short enough
    // to pass the size bound: seats without records are shorter.
    auto object = sample_object();
    object->current_.clear();
    object->next_.clear();
    for (unsigned i = 0; i <= ni::kCacheCapacity; i++) {
      object->current_.push_back(
          tos::create_tl_object<tos::lite_api::liteServer_nodeBuildSeat>(0, validator_id(i), 1, nullptr));
    }
    const auto bytes = serialized(object);
    ASSERT_TRUE(bytes.size() <= vni::kMaxAnswerBytes);
    ASSERT_TRUE(refused(bytes));
  }
  // A weight above 2^63 is a weight, not a negative number.
  {
    auto object = sample_object();
    object->current_[0]->weight_ = -1;
    auto reading = vni::read_answer(serialized(object)).move_as_ok();
    ASSERT_EQ(reading.current[0].member.weight, ~0ULL);
  }
}

// ═══ 2. The server ═══════════════════════════════════════════════════════

TEST(ValidatorNodeInfosServer, asks_the_one_query_and_answers_what_it_says) {
  for (bool gateway : {false, true}) {
    for (const auto &scenario : scenarios()) {
      auto backend = std::make_shared<Backend>();
      backend->answer_reading(product_reading(scenario));
      Fixture fixture(backend, {}, gateway);
      const auto body = fixture.call("{}", "7");
      if (scenario.error.has_value()) {
        LOG_IF(ERROR, !has_error(body, *scenario.error)) << scenario.name << ": " << body;
        ASSERT_TRUE(has_error(body, *scenario.error));
      } else {
        ASSERT_TRUE(body == ok_body("7", reference_result(scenario)));
      }
      ASSERT_EQ(backend->queries(), 1);
      ASSERT_EQ(backend->other_queries(), 0);
    }
  }
}

TEST(ValidatorNodeInfosServer, members_of_params_are_ignored_and_no_block_is_asked_for) {
  const auto list = scenarios();
  const auto &scenario = scenario_named(list, "three-states");
  auto backend = std::make_shared<Backend>();
  backend->answer_reading(product_reading(scenario));
  Fixture fixture(backend);
  const auto expected = ok_body("1", reference_result(scenario));
  // There is no height to read at: a `seqno` selects nothing, and the answer
  // says which key block the seats are of.
  for (const char *params : {"{}", "{\"seqno\":5}", "{\"seqno\":\"x\",\"validator_id\":1}", "{\"n\":17}"}) {
    ASSERT_TRUE(fixture.call(params) == expected);
  }
  ASSERT_TRUE(expected.find("\"key_block_seqno\":412345,") != std::string::npos);
  ASSERT_EQ(backend->queries(), 4);
  ASSERT_EQ(backend->other_queries(), 0);
}

TEST(ValidatorNodeInfosServer, each_call_reads_the_cache_anew) {
  // Nothing is kept between calls: the next call shows the next reading.
  const auto list = scenarios();
  auto backend = std::make_shared<Backend>();
  Fixture fixture(backend);
  backend->answer_reading(product_reading(scenario_named(list, "sets-not-loaded")));
  ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario_named(list, "sets-not-loaded"))));
  backend->answer_reading(product_reading(scenario_named(list, "not-yet-warm")));
  ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario_named(list, "not-yet-warm"))));
  backend->answer_reading(product_reading(scenario_named(list, "empty-cache")));
  ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario_named(list, "empty-cache"))));
  backend->answer_reading(product_reading(scenario_named(list, "three-states")));
  ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario_named(list, "three-states"))));
  ASSERT_EQ(backend->queries(), 4);
}

TEST(ValidatorNodeInfosServer, a_backend_that_fails_the_query_is_an_error_and_never_an_empty_success) {
  const auto list = scenarios();
  const auto &scenario = scenario_named(list, "three-states");
  struct Case {
    int code;
    std::string message;
    ExpectedError error;
  };
  std::vector<Case> cases;
  for (const auto &c : backend_error_cases()) {
    cases.push_back({c.code, c.message, c.error});
  }
  // A node that cannot be reached in time, in each form that takes.
  cases.push_back({tos::ErrorCode::timeout, "Request timeout", {"UPSTREAM_UNAVAILABLE", -32603, true}});
  cases.push_back({tos::ErrorCode::cancelled, "cancelled", {"UPSTREAM_UNAVAILABLE", -32603, true}});
  cases.push_back({bp::kLiteQueryTimeoutCode, bp::kLiteQueryTimeoutMessage, {"UPSTREAM_UNAVAILABLE", -32603, true}});
  // The node's own bound on these queries.
  cases.push_back({tos::ErrorCode::notready,
                   "node build records: too many queries in flight",
                   {"UPSTREAM_UNAVAILABLE", -32603, true}});
  // The query wrapper's refusal of anything it cannot parse.
  cases.push_back({tos::ErrorCode::protoviolation, "unknown query", {"INTERNAL_ERROR", -32603, false}});
  for (const auto &c : cases) {
    for (bool as_answer : {true, false}) {
      auto backend = std::make_shared<Backend>();
      if (as_answer) {
        // The error as the node's answer to the query.
        backend->answer_bytes(lite_error(c.code, c.message).as_slice());
      } else {
        // The error as the failure of the path to the node.
        backend->fail(td::Status::Error(c.code, c.message));
      }
      Fixture fixture(backend);
      const auto body = fixture.call();
      LOG_IF(ERROR, !has_error(body, c.error)) << c.message << ": " << body;
      ASSERT_TRUE(has_error(body, c.error));
      // No part of a result: not a cache without sets, not an empty set.
      ASSERT_EQ(count_of(body, "cache_warm"), 0u);
      ASSERT_EQ(count_of(body, "validators"), 0u);
      // The failure left nothing behind.
      backend->answer_reading(product_reading(scenario));
      ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario)));
    }
  }
}

TEST(ValidatorNodeInfosServer, a_malformed_or_oversized_answer_is_an_error) {
  auto backend = std::make_shared<Backend>();
  Fixture fixture(backend);
  const auto good = serialized(sample_object());
  backend->answer_bytes(good.substr(0, good.size() - 3));
  ASSERT_TRUE(has_error(fixture.call(), "EVIDENCE_INVALID", -32603, false));
  backend->answer_bytes(tos::create_serialize_tl_object<tos::lite_api::liteServer_currentTime>(1).as_slice());
  ASSERT_TRUE(has_error(fixture.call(), "EVIDENCE_INVALID", -32603, false));
  {
    auto object = sample_object();
    object->mode_ &= ~1;
    backend->answer_bytes(serialized(object));
    ASSERT_TRUE(has_error(fixture.call(), "EVIDENCE_INVALID", -32603, false));
    object = sample_object();
    object->current_[0]->record_->received_at_ += 61;
    backend->answer_bytes(serialized(object));
    ASSERT_TRUE(has_error(fixture.call(), "EVIDENCE_INVALID", -32603, false));
  }
  backend->answer_bytes(std::string(vni::kMaxAnswerBytes + 1, 'x'));
  ASSERT_TRUE(has_error(fixture.call(), "RESOURCE_LIMIT", -32603, false));
  backend->answer_bytes(good);
  ASSERT_TRUE(fixture.call().find("\"result\":{\"zero_state_file_hash\":") != std::string::npos);
}

TEST(ValidatorNodeInfosServer, the_deadline_ends_the_call_and_a_late_answer_changes_nothing) {
  const auto list = scenarios();
  const auto &scenario = scenario_named(list, "three-states");
  auto backend = std::make_shared<Backend>();
  backend->answer_reading(product_reading(scenario));
  backend->hold(true);
  vni::Limits limits;
  limits.call_deadline_seconds = 0.2;
  Fixture fixture(backend, limits);
  auto call = fixture.start();
  ASSERT_TRUE(fixture.pump_until([&] { return call->done.load(); }, 10));
  ASSERT_TRUE(has_error(call->answer(), "UPSTREAM_UNAVAILABLE", -32603, true));
  const auto answered = call->answer();
  // The answer comes after all: the call is over and stays as answered.
  fixture.deliver(backend->take_held(), ni::serialize_reading(product_reading(scenario)).as_slice());
  fixture.pump(0.05);
  ASSERT_TRUE(call->answer() == answered);
  backend->hold(false);
  ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario)));
}

TEST(ValidatorNodeInfosServer, an_answer_that_arrives_as_the_deadline_passes_is_answered_as_the_deadline) {
  const auto list = scenarios();
  auto backend = std::make_shared<Backend>();
  backend->answer_reading(product_reading(scenario_named(list, "three-states")));
  vni::Limits limits;
  limits.call_deadline_seconds = 0.2;
  // The answer is on its way to the request when the deadline passes, with
  // the request's alarm still undelivered.
  limits.before_completion = [] { td::usleep_for(300000); };
  Fixture fixture(backend, limits);
  ASSERT_TRUE(has_error(fixture.call(), "UPSTREAM_UNAVAILABLE", -32603, true));
}

TEST(ValidatorNodeInfosServer, queries_the_backend_still_holds_count_against_later_calls) {
  const auto list = scenarios();
  const auto &scenario = scenario_named(list, "three-states");
  auto backend = std::make_shared<Backend>();
  backend->answer_reading(product_reading(scenario));
  backend->hold(true);
  vni::Limits limits;
  limits.call_deadline_seconds = 0.2;
  limits.max_queries_outstanding = 2;
  Fixture fixture(backend, limits);
  // Two calls end at their deadline and leave their queries with the node.
  auto first = fixture.start();
  auto second = fixture.start();
  ASSERT_TRUE(fixture.pump_until([&] { return first->done.load() && second->done.load(); }, 10));
  ASSERT_TRUE(has_error(first->answer(), "UPSTREAM_UNAVAILABLE", -32603, true));
  ASSERT_EQ(backend->held(), 2u);
  // A third finds no slot and is refused at once, with nothing sent.
  ASSERT_TRUE(has_error(fixture.call(), "RATE_LIMITED", -32005, true));
  ASSERT_EQ(backend->queries(), 2);
  // The node drops one query; one call can go again, and only one.
  auto held = backend->take_held();
  std::vector<Backend::Held> one;
  one.push_back(std::move(held.back()));
  held.pop_back();
  fixture.drop(std::move(one));
  fixture.pump(0.05);
  backend->hold(false);
  ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario)));
  fixture.drop(std::move(held));
}

TEST(ValidatorNodeInfosServer, requests_past_the_cap_are_refused_instead_of_queued) {
  const auto list = scenarios();
  const auto &scenario = scenario_named(list, "three-states");
  auto backend = std::make_shared<Backend>();
  backend->answer_reading(product_reading(scenario));
  backend->hold(true);
  vni::Limits limits;
  // Room for every request's query, so that the request cap is what refuses.
  limits.max_queries_outstanding = vni::kMaxRequestsInFlight + 4;
  Fixture fixture(backend, limits);
  std::vector<std::shared_ptr<Call>> calls;
  for (unsigned i = 0; i < vni::kMaxRequestsInFlight; i++) {
    calls.push_back(fixture.start());
  }
  ASSERT_TRUE(fixture.pump_until([&] { return backend->held() == vni::kMaxRequestsInFlight; }, 10));
  ASSERT_TRUE(has_error(fixture.call(), "RATE_LIMITED", -32005, true));
  ASSERT_EQ(backend->queries(), static_cast<int>(vni::kMaxRequestsInFlight));
  fixture.deliver(backend->take_held(), ni::serialize_reading(product_reading(scenario)).as_slice());
  ASSERT_TRUE(fixture.pump_until(
      [&] { return std::all_of(calls.begin(), calls.end(), [](const auto &call) { return call->done.load(); }); }));
  for (const auto &call : calls) {
    ASSERT_TRUE(call->answer() == ok_body("1", reference_result(scenario)));
  }
  backend->hold(false);
  ASSERT_TRUE(fixture.call() == ok_body("1", reference_result(scenario)));
}

TEST(ValidatorNodeInfosServer, get_version_states_the_method_set_on_both_roles) {
  auto backend = std::make_shared<Backend>();
  for (bool gateway : {false, true}) {
    Fixture fixture(backend, {}, gateway);
    auto body = fixture.call("{}", "1", "getVersion");
    ASSERT_TRUE(body.find(std::string(",\"rpc_api\":2,\"role\":\"") + (gateway ? "gateway" : "node") + "\"}") !=
                std::string::npos);
  }
  ASSERT_EQ(tos::json_rpc::kRpcApiVersion, 2);
  ASSERT_EQ(bp::kContractVersion, tos::json_rpc::kRpcApiVersion);
  ASSERT_EQ(backend->queries() + backend->other_queries(), 0);
}

// ═══ 3. The stored vectors ═══════════════════════════════════════════════

TEST(ValidatorNodeInfosVectors, stored_files_are_what_the_scenarios_generate) {
  const std::string dir = VALIDATOR_NODE_INFOS_VECTOR_DIR;
  const auto list = scenarios();
  ASSERT_TRUE(list.size() >= 12);
  for (const auto &scenario : list) {
    const auto files = build_vector(scenario);
    auto stored_json = td::read_file_str(dir + "/" + scenario.name + ".json");
    ASSERT_TRUE(stored_json.is_ok());
    ASSERT_TRUE(stored_json.ok() == files.json);
    auto stored_result = td::read_file_str(dir + "/" + scenario.name + ".result.json");
    if (scenario.error.has_value()) {
      ASSERT_TRUE(stored_result.is_error());
    } else {
      ASSERT_TRUE(stored_result.is_ok());
      ASSERT_TRUE(stored_result.ok() == files.result);
    }
  }
  for (const auto &c : backend_error_cases()) {
    auto stored_json = td::read_file_str(dir + "/" + c.name + ".json");
    ASSERT_TRUE(stored_json.is_ok());
    ASSERT_TRUE(stored_json.ok() == build_vector(c));
  }
  for (const auto &c : malformed_cases()) {
    auto stored_json = td::read_file_str(dir + "/" + c.name + ".json");
    ASSERT_TRUE(stored_json.is_ok());
    ASSERT_TRUE(stored_json.ok() == build_vector(c));
    // The stored bytes are refused as they stand, with the stored error.
    auto text = stored_json.move_as_ok();
    auto parsed = must(td::json_decode(td::MutableSlice(text)), "vector json");
    const auto bytes =
        must(td::base64_decode(member_of(member_of(parsed.get_object(), "answer").get_object(), "bytes").get_string()),
             "answer bytes");
    auto read = vni::read_answer(bytes);
    ASSERT_TRUE(read.is_error());
    ASSERT_TRUE(td::Slice(bp::error_kind(read.error()).reason) == td::Slice(c.error.reason));
  }
}

// Reads a stored vector the way a second implementation would -- the answer
// and nothing else -- and must arrive at the stored result or error. The
// fields stored beside the bytes must describe those bytes.
TEST(ValidatorNodeInfosVectors, stored_answers_lead_to_the_stored_result) {
  const std::string dir = VALIDATOR_NODE_INFOS_VECTOR_DIR;
  for (const auto &scenario : scenarios()) {
    auto text = must(td::read_file_str(dir + "/" + scenario.name + ".json"), "stored vector");
    auto parsed = must(td::json_decode(td::MutableSlice(text)), "vector json");
    const auto &root = parsed.get_object();
    const auto &answer = member_of(root, "answer").get_object();
    const auto bytes = must(td::base64_decode(member_of(answer, "bytes").get_string()), "answer bytes");
    // The fields, written as an answer, are the bytes.
    const auto from_fields = reading_of_fields(member_of(answer, "fields").get_object());
    ASSERT_TRUE(ni::serialize_reading(from_fields).as_slice() == td::Slice(bytes));
    auto rendered = vni::render_validator_node_infos(must(vni::read_answer(bytes), "stored answer"));
    if (scenario.error.has_value()) {
      const auto &error = member_of(root, "error").get_object();
      ASSERT_TRUE(rendered.is_error());
      const auto &kind = bp::error_kind(rendered.error());
      ASSERT_TRUE(member_of(error, "reason").get_string() == td::Slice(kind.reason));
      ASSERT_EQ(number_member(error, "code"), kind.code);
      ASSERT_TRUE(member_of(error, "retryable").get_boolean() == kind.retryable);
      continue;
    }
    const auto stored_result =
        must(td::read_file_str(dir + "/" + member_of(root, "result_file").get_string().str()), "stored result");
    ASSERT_TRUE(rendered.ok() == stored_result);
  }
}

// The server, given a backend that answers with the stored bytes, answers
// the stored request with the stored result or error.
TEST(ValidatorNodeInfosVectors, the_server_answers_the_stored_requests_with_the_stored_results) {
  const std::string dir = VALIDATOR_NODE_INFOS_VECTOR_DIR;
  std::vector<std::string> names;
  for (const auto &scenario : scenarios()) {
    names.push_back(scenario.name);
  }
  for (const auto &c : backend_error_cases()) {
    names.push_back(c.name);
  }
  for (const auto &c : malformed_cases()) {
    names.push_back(c.name);
  }
  for (const auto &name : names) {
    auto text = must(td::read_file_str(dir + "/" + name + ".json"), "stored vector");
    auto parsed = must(td::json_decode(td::MutableSlice(text)), "vector json");
    const auto &root = parsed.get_object();
    ASSERT_TRUE(td::json_encode<std::string>(member_of(root, "request")) == kRequest);
    ASSERT_TRUE(member_of(root, "query").get_string() == "liteServer.getNodeBuildRecords");
    const auto bytes = must(td::base64_decode(member_of(member_of(root, "answer").get_object(), "bytes").get_string()),
                            "answer bytes");
    auto backend = std::make_shared<Backend>();
    backend->answer_bytes(bytes);
    Fixture fixture(backend);
    const auto body = fixture.call("{}", "1");
    bool is_error_case = false;
    for (const auto &field : root.field_values_) {
      is_error_case = is_error_case || field.first == "error";
    }
    if (is_error_case) {
      const auto &error = member_of(root, "error").get_object();
      const auto reason = member_of(error, "reason").get_string().str();
      ASSERT_TRUE(has_error(body, reason.c_str(), static_cast<int>(number_member(error, "code")),
                            member_of(error, "retryable").get_boolean()));
    } else {
      const auto stored_result =
          must(td::read_file_str(dir + "/" + member_of(root, "result_file").get_string().str()), "stored result");
      ASSERT_TRUE(body == ok_body("1", stored_result));
    }
  }
}

int main(int argc, char **argv) {
  auto &runner = td::TestsRunner::get_default();
  runner.set_pretty_output(true);
  for (int i = 1; i < argc; i++) {
    if (!std::strcmp(argv[i], "--write-vectors")) {
      CHECK(i + 1 < argc);
      const int status = write_vectors(argv[i + 1]);
      return status != 0 ? status : write_malformed_vectors(argv[i + 1]);
    }
    if (!std::strcmp(argv[i], "--filter")) {
      CHECK(i + 1 < argc);
      runner.add_substr_filter(argv[++i]);
    }
  }
  runner.run_all();
  return runner.any_test_failed() ? 1 : 0;
}
