/*
    This file is part of TOS Blockchain Library.

    TOS Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TOS Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TOS Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <optional>
#include <sstream>

#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api.hpp"
#include "common/delay.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/Clocks.h"
#include "tl-utils/common-utils.hpp"
#include "tos/tos-tl.hpp"

#include "full-node-shard-admission.h"
#include "test-internal-answers.h"

namespace tos::validator::fullnode {

namespace {

// Longer than the ten seconds that a node waits for a block or a proof.
constexpr double kLate = 12.0;
// Behind the identity of the first block of an answer, so in its proof or in its data.
constexpr std::size_t kWrongByte = 160;

struct Orders {
  adnl::AdnlNodeIdShort asker = adnl::AdnlNodeIdShort::zero();
  std::string masterchain, shard, mark;
};

td::Result<Orders> read_orders(const std::string &file) {
  TRY_RESULT(text, td::read_file_str(file));
  Orders orders;
  std::istringstream lines{text};
  for (std::string word, value; lines >> word >> value;) {
    if (word == "asker") {
      td::Bits256 id;
      if (id.from_hex(value) != 256) {
        return td::Status::Error("the asker is no identity");
      }
      orders.asker = adnl::AdnlNodeIdShort{id};
    } else if (word == "mark") {
      orders.mark = value;
    } else if (value != "refused" && value != "missing" && value != "wrong" && value != "late") {
      return td::Status::Error("unknown fault " + value);
    } else if (word == "masterchain") {
      orders.masterchain = value;
    } else if (word == "shard") {
      orders.shard = value;
    } else {
      return td::Status::Error("unknown word " + word);
    }
  }
  return orders;
}

struct Subject {
  BlockIdExt block;
  // The query is about the blocks after it.
  bool next;
};

std::optional<Subject> subject_of(tos_api::Function &query) {
  std::optional<Subject> result;
  tos_api::downcast_call(query, [&](auto &q) {
    if constexpr (requires { create_block_id(q.block_); }) {
      result = Subject{create_block_id(q.block_), false};
    } else if constexpr (requires { create_block_id(q.prev_block_); }) {
      result = Subject{create_block_id(q.prev_block_), true};
    }
  });
  return result;
}

td::int32 number_at(const td::BufferSlice &data, std::size_t offset) {
  td::int32 result = 0;
  if (data.size() >= offset + sizeof(result)) {
    std::memcpy(&result, data.data() + offset, sizeof(result));
  }
  return result;
}

const char *outcome_of(const td::Result<adnl::AdnlQueryAnswer> &answer) {
  if (answer.is_error()) {
    return answer.error().message() == "too many requests" ? "refused" : "failed";
  }
  // Only the refusal of a node at its limits has a deadline of its own.
  if (answer.ok().delivery_deadline) {
    return "refused";
  }
  const auto &data = answer.ok().data;
  switch (number_at(data, 0)) {
    case tos_api::tosNode_dataFullEmpty::ID:
    case tos_api::tosNode_notFound::ID:
    case tos_api::tosNode_preparedProofEmpty::ID:
    case tos_api::tosNode_blockDescriptionEmpty::ID:
    case tos_api::tosNode_notFoundState::ID:
      return "empty";
    // It has the thing, or names it. That is no data yet.
    case tos_api::tosNode_prepared::ID:
    case tos_api::tosNode_preparedProof::ID:
    case tos_api::tosNode_preparedProofLink::ID:
    case tos_api::tosNode_preparedState::ID:
    case tos_api::tosNode_blockDescription::ID:
    case tos_api::tosNode_keyBlocks::ID:
      return "announced";
    case tos_api::tosNode_nextBlocksFull::ID:
      return number_at(data, 4) == 0 ? "empty" : "served";
    default:
      return "served";
  }
}

// What the file of orders asks for is read, numbered and written down in one step.
std::mutex mutex;
td::uint64 queries = 0;
std::string last_mark;

void write_line(const std::string &file, const std::string &line) {
  std::ofstream log(file + ".log", std::ios::app);
  log << line << std::endl;
  LOG_IF(ERROR, !log) << "Answers of a test: cannot write to " << file << ".log";
}

struct Record {
  std::string file;
  td::uint64 number;
  std::string ordered;

  // `applied` is what was really done to the answer, or nothing.
  void ends(const char *outcome, std::size_t bytes, const std::string &applied) const {
    std::lock_guard lock{mutex};
    write_line(file, PSTRING() << "{\"end\":" << number << ",\"at\":" << std::to_string(td::Clocks::system())
                               << ",\"applied\":\"" << applied << "\",\"outcome\":\"" << outcome
                               << "\",\"bytes\":" << bytes << "}");
  }
};

}  // namespace

bool touch_answer_for_test(adnl::AdnlNodeIdShort src, const td::BufferSlice &query,
                           td::Promise<adnl::AdnlQueryAnswer> &promise) {
  const char *file = std::getenv("TOS_TEST_INTERNAL_ANSWERS");
  if (file == nullptr) {
    return true;
  }
  auto function = fetch_tl_object<tos_api::Function>(query.clone(), true);
  const bool counts = function.is_ok() && function.ok()->get_id() != tos_api::tosNode_getCapabilities::ID;
  const auto id = counts ? function.ok()->get_id() : 0;
  auto subject = counts ? subject_of(*function.ok()) : std::nullopt;

  std::unique_lock lock{mutex};
  auto r_orders = read_orders(file);
  if (r_orders.is_error()) {
    LOG_IF(ERROR, r_orders.error().code() == 0) << "Answers of a test: " << file << ": " << r_orders.error();
    return true;
  }
  auto orders = r_orders.move_as_ok();
  if (orders.mark != last_mark) {
    last_mark = orders.mark;
    write_line(file, PSTRING() << "{\"mark\":\"" << last_mark << "\",\"at\":" << std::to_string(td::Clocks::system())
                               << ",\"queries\":" << queries << "}");
  }
  if (src != orders.asker || !counts) {
    return true;
  }
  std::string ordered;
  if (subject) {
    ordered = subject->block.is_masterchain() ? orders.masterchain : orders.shard;
  }
  Record record{file, ++queries, ordered};
  write_line(file, PSTRING() << "{\"query\":" << record.number << ",\"at\":" << std::to_string(td::Clocks::system())
                             << ",\"function\":" << id << ",\"block\":\"" << (subject ? subject->block.to_str() : "")
                             << "\",\"next\":" << (subject && subject->next ? "true" : "false") << ",\"ordered\":\""
                             << ordered << "\"}");
  lock.unlock();

  if (ordered == "refused") {
    record.ends("refused", 0, ordered);
    promise.set_error(td::Status::Error(ErrorCode::failure, "refused for a test"));
    return false;
  }
  if (ordered == "missing") {
    if (auto nothing = capacity_refusal_answer(id)) {
      record.ends("empty", nothing->size(), ordered);
      promise.set_value(adnl::AdnlQueryAnswer{std::move(*nothing), td::Timestamp{}});
    } else {
      // What a node says that does not have it.
      record.ends("failed", 0, ordered);
      promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block"));
    }
    return false;
  }
  promise = [record = std::move(record),
             promise = std::move(promise)](td::Result<adnl::AdnlQueryAnswer> answer) mutable {
    std::string applied;
    if (record.ordered == "wrong" && answer.is_ok() && answer.ok().data.size() > kWrongByte) {
      // A copy: the answer may share its bytes with the store of the node.
      td::BufferSlice wrong{answer.ok().data.as_slice()};
      wrong.as_slice()[kWrongByte] ^= 1;
      answer.ok_ref().data = std::move(wrong);
      applied = "wrong";
    }
    const bool late = record.ordered == "late" && answer.is_ok();
    if (late) {
      applied = "late";
    }
    auto send = [record = std::move(record), promise = std::move(promise), applied = std::move(applied),
                 answer = std::move(answer)]() mutable {
      record.ends(outcome_of(answer), answer.is_ok() ? answer.ok().data.size() : 0, applied);
      promise.set_result(std::move(answer));
    };
    if (late) {
      delay_action(std::move(send), td::Timestamp::in(kLate));
    } else {
      send();
    }
  };
  return true;
}

}  // namespace tos::validator::fullnode
