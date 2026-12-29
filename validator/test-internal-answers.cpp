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
  std::string masterchain, shard;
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

// The block a query is about; for the next blocks, the one before them.
std::optional<BlockIdExt> block_of(tos_api::Function &query) {
  std::optional<BlockIdExt> result;
  tos_api::downcast_call(query, [&](auto &q) {
    if constexpr (requires { create_block_id(q.block_); }) {
      result = create_block_id(q.block_);
    } else if constexpr (requires { create_block_id(q.prev_block_); }) {
      result = create_block_id(q.prev_block_);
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
      return "empty";
    case tos_api::tosNode_nextBlocksFull::ID:
      return number_at(data, 4) == 0 ? "empty" : "served";
    default:
      return "served";
  }
}

struct Record {
  std::string file;
  double asked;
  td::int32 function;
  std::string block, fault;

  void write(const char *outcome, std::size_t bytes) const {
    std::ofstream log(file + ".log", std::ios::app);
    log << PSTRING() << "{\"asked\":" << std::to_string(asked) << ",\"done\":" << std::to_string(td::Clocks::system())
        << ",\"function\":" << function << ",\"block\":\"" << block << "\",\"fault\":\"" << fault << "\",\"outcome\":\""
        << outcome << "\",\"bytes\":" << bytes << "}\n";
  }
};

}  // namespace

bool touch_answer_for_test(adnl::AdnlNodeIdShort src, const td::BufferSlice &query,
                           td::Promise<adnl::AdnlQueryAnswer> &promise) {
  const char *file = std::getenv("TOS_TEST_INTERNAL_ANSWERS");
  if (file == nullptr) {
    return true;
  }
  auto orders = read_orders(file);
  if (orders.is_error()) {
    LOG_IF(ERROR, orders.error().code() == 0) << "Answers of a test: " << file << ": " << orders.error();
    return true;
  }
  if (src != orders.ok().asker) {
    return true;
  }
  auto function = fetch_tl_object<tos_api::Function>(query.clone(), true);
  if (function.is_error() || function.ok()->get_id() == tos_api::tosNode_getCapabilities::ID) {
    return true;
  }
  auto id = function.ok()->get_id();
  auto block = block_of(*function.ok());
  Record record{file, td::Clocks::system(), id, block ? block->to_str() : "", ""};
  if (block) {
    record.fault = block->is_masterchain() ? orders.ok().masterchain : orders.ok().shard;
  }
  if (record.fault == "refused") {
    record.write("refused", 0);
    promise.set_error(td::Status::Error(ErrorCode::failure, "refused for a test"));
    return false;
  }
  if (record.fault == "missing") {
    record.write("empty", 0);
    if (auto nothing = capacity_refusal_answer(id)) {
      promise.set_value(adnl::AdnlQueryAnswer{std::move(*nothing), td::Timestamp{}});
    } else {
      promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block"));
    }
    return false;
  }
  promise = [record = std::move(record),
             promise = std::move(promise)](td::Result<adnl::AdnlQueryAnswer> answer) mutable {
    if (record.fault == "wrong" && answer.is_ok() && answer.ok().data.size() > kWrongByte) {
      // A copy: the answer may share its bytes with the store of the node.
      td::BufferSlice wrong{answer.ok().data.as_slice()};
      wrong.as_slice()[kWrongByte] ^= 1;
      answer.ok_ref().data = std::move(wrong);
    }
    const bool late = record.fault == "late";
    auto send = [record = std::move(record), promise = std::move(promise), answer = std::move(answer)]() mutable {
      record.write(outcome_of(answer), answer.is_ok() ? answer.ok().data.size() : 0);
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
