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

// The JSON-RPC wire contract: one success shape, one error shape with a typed
// reason, the envelope rules and the strict block-selector parameters. Every
// negative case below checks the specific refusal (its code and the named
// parameter), not merely that something failed.

#include <limits>
#include <set>
#include <string>
#include <vector>

#include "common/errorcode.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/tests.h"

#include "json-rpc-contract.h"

namespace {

namespace rpc = tos::json_rpc;

// Decodes `text` and runs `f` on the object. The decoded value borrows from
// the buffer, so both stay in this frame.
template <class F>
void with_object(std::string text, F &&f) {
  auto value = td::json_decode(td::MutableSlice(text));
  ASSERT_TRUE(value.is_ok());
  ASSERT_TRUE(value.ok().type() == td::JsonValue::Type::Object);
  f(value.ok_ref().get_object());
}

void expect_param_error(const td::Status &status, const std::string &name) {
  ASSERT_TRUE(status.is_error());
  ASSERT_EQ(status.code(), -32602);
  ASSERT_TRUE(status.message().str().find("'" + name + "'") != std::string::npos);
}

}  // namespace

TEST(JsonRpcContract, error_body_is_one_json_rpc_object_with_typed_data) {
  auto body = rpc::error_body("7", rpc::kConfigParamAbsent, "config param 36 not found");
  ASSERT_EQ(body,
            std::string("{\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":-32004,\"message\":\"config param 36 not "
                        "found\",\"data\":{\"schema_version\":1,\"reason\":\"CONFIG_PARAM_ABSENT\",\"retryable\":"
                        "false}}}"));
  // It parses, and carries no field outside the JSON-RPC 2.0 response object.
  with_object(body, [](td::JsonObject &object) {
    std::set<std::string> fields;
    for (auto &item : object.field_values_) {
      fields.insert(item.first.str());
    }
    ASSERT_TRUE(fields == (std::set<std::string>{"jsonrpc", "id", "error"}));
  });
  // A message is escaped, never spliced.
  auto escaped = rpc::error_body("null", rpc::kInvalidArgument, "bad \"x\"\n");
  with_object(escaped, [](td::JsonObject &) {});
  // An empty id is written as null.
  ASSERT_TRUE(rpc::error_body("", rpc::kInternalError, "x").find("\"id\":null") != std::string::npos);
}

TEST(JsonRpcContract, result_body_has_no_extra_fields_and_is_not_truncated) {
  std::string payload = "\"" + std::string(200 * 1024, 'x') + "\"";
  auto body = rpc::result_body("\"a\"", payload);
  ASSERT_EQ(body, "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":" + payload + "}");
  ASSERT_TRUE(rpc::result_body("", "1") == "{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":1}");
}

TEST(JsonRpcContract, reasons_are_unique_and_codes_are_json_rpc_codes) {
  std::set<std::string> reasons;
  for (const auto &kind : rpc::all_error_kinds()) {
    ASSERT_TRUE(reasons.insert(kind.reason).second);
    // Reserved protocol codes or the implementation-defined server range.
    ASSERT_TRUE((kind.code <= -32600 && kind.code >= -32700) || (kind.code <= -32000 && kind.code >= -32099));
  }
}

TEST(JsonRpcContract, creator_statistics_reasons_share_codes_but_not_names) {
  // Each travels under the code of its group and is told apart by its reason;
  // neither can succeed on a retry against the same block.
  ASSERT_EQ(std::string(rpc::kCreatorStatsNotRecorded.reason), "CREATOR_STATS_NOT_RECORDED");
  ASSERT_EQ(rpc::kCreatorStatsNotRecorded.code, -32004);
  ASSERT_TRUE(!rpc::kCreatorStatsNotRecorded.retryable);
  ASSERT_EQ(std::string(rpc::kCreatorStatsFormatUnsupported.reason), "CREATOR_STATS_FORMAT_UNSUPPORTED");
  ASSERT_EQ(rpc::kCreatorStatsFormatUnsupported.code, -32006);
  ASSERT_TRUE(!rpc::kCreatorStatsFormatUnsupported.retryable);
  std::size_t listed = 0;
  for (const auto &kind : rpc::all_error_kinds()) {
    listed += (std::string(kind.reason) == "CREATOR_STATS_NOT_RECORDED" ||
               std::string(kind.reason) == "CREATOR_STATS_FORMAT_UNSUPPORTED")
                  ? 1
                  : 0;
  }
  ASSERT_EQ(listed, 2u);
  // The code alone still means the group's default reason.
  ASSERT_EQ(std::string(rpc::error_kind_for_code(-32004).reason), "NOT_FOUND");
}

TEST(JsonRpcContract, codes_map_to_their_default_reasons) {
  ASSERT_EQ(std::string(rpc::error_kind_for_code(-32700).reason), "PARSE_ERROR");
  ASSERT_EQ(std::string(rpc::error_kind_for_code(-32600).reason), "INVALID_REQUEST");
  ASSERT_EQ(std::string(rpc::error_kind_for_code(-32601).reason), "METHOD_NOT_FOUND");
  ASSERT_EQ(std::string(rpc::error_kind_for_code(-32602).reason), "INVALID_ARGUMENT");
  ASSERT_EQ(std::string(rpc::error_kind_for_code(-32603).reason), "INTERNAL_ERROR");
  ASSERT_EQ(std::string(rpc::error_kind_for_code(-32005).reason), "RATE_LIMITED");
  ASSERT_TRUE(rpc::error_kind_for_code(-32005).retryable);
  ASSERT_TRUE(!rpc::error_kind_for_code(-32603).retryable);
}

TEST(JsonRpcContract, garbage_collected_history_is_permanent_and_timeouts_are_not) {
  // The exact errors the databases return once a block's state or archive
  // package is gone. Answered as outside the served history, never retryable.
  auto state = td::Status::Error(tos::ErrorCode::error, td::Slice(tos::kStateGarbageCollected));
  auto package = td::Status::Error(tos::ErrorCode::notready, td::Slice(tos::kPackageGarbageCollected));
  // As carried through the query path, with a prefix in front.
  auto prefixed =
      td::Status::Error(tos::ErrorCode::error, PSLICE() << "cannot load state: " << tos::kStateGarbageCollected);
  for (const auto *status : {&state, &package, &prefixed}) {
    ASSERT_TRUE(rpc::is_garbage_collected(*status));
    const auto &kind = rpc::error_kind_for_upstream(*status, -32603);
    ASSERT_EQ(std::string(kind.reason), "BLOCK_UNAVAILABLE");
    ASSERT_TRUE(!kind.retryable);
  }
  auto timeout = td::Status::Error(tos::ErrorCode::timeout, "Request timeout");
  auto syncing = td::Status::Error(tos::ErrorCode::notready, "node not synced");
  for (const auto *status : {&timeout, &syncing}) {
    ASSERT_TRUE(!rpc::is_garbage_collected(*status));
    const auto &kind = rpc::error_kind_for_upstream(*status, -32603);
    ASSERT_EQ(std::string(kind.reason), "UPSTREAM_UNAVAILABLE");
    ASSERT_TRUE(kind.retryable);
  }
  // Anything else keeps the call site's code.
  auto other = td::Status::Error(tos::ErrorCode::error, "cannot find block");
  ASSERT_EQ(std::string(rpc::error_kind_for_upstream(other, -32603).reason), "INTERNAL_ERROR");
}

TEST(JsonRpcContract, envelope_rules) {
  struct Case {
    std::string request;
    int code;  // 0: accepted
  };
  std::vector<Case> cases = {
      {R"({"jsonrpc":"2.0","id":1,"method":"m"})", 0},
      {R"({"jsonrpc":"2.0","id":1,"method":"m","params":{}})", 0},
      {R"({"jsonrpc":"2.0","method":"m"})", 0},
      {R"({"id":1,"method":"m"})", -32600},
      {R"({"jsonrpc":"1.0","id":1,"method":"m"})", -32600},
      {R"({"jsonrpc":2.0,"id":1,"method":"m"})", -32600},
      {R"({"jsonrpc":"2.0","id":1,"method":12})", -32600},
      {R"({"jsonrpc":"2.0","id":1})", -32600},
      {R"({"jsonrpc":"2.0","id":1,"method":"m","params":"x"})", -32600},
      {R"({"jsonrpc":"2.0","id":1,"method":"m","params":null})", -32600},
      {R"({"jsonrpc":"2.0","id":1,"method":"m","params":["a"]})", -32602},
  };
  for (auto &c : cases) {
    with_object(c.request, [&](td::JsonObject &object) {
      auto envelope = rpc::check_envelope(object);
      if (c.code == 0) {
        ASSERT_TRUE(envelope.is_ok());
        ASSERT_EQ(envelope.ok().method, "m");
      } else {
        ASSERT_TRUE(envelope.is_error());
        ASSERT_EQ(envelope.error().code(), c.code);
      }
    });
  }
  with_object(R"({"jsonrpc":"2.0","method":"m"})",
              [](td::JsonObject &object) { ASSERT_TRUE(rpc::check_envelope(object).ok().notification); });
  // A null id is a request, not a notification.
  with_object(R"({"jsonrpc":"2.0","id":null,"method":"m"})",
              [](td::JsonObject &object) { ASSERT_TRUE(!rpc::check_envelope(object).ok().notification); });
}

// One decision per request, shared by the dispatch and batch-deadline paths:
// an invalid envelope is never a notification, even without an id.
TEST(JsonRpcContract, checked_request_validates_before_calling_anything_a_notification) {
  struct Case {
    std::string request;
    bool invalid;
    bool notification;
    std::string id;
  };
  const std::vector<Case> cases = {
      {R"({"jsonrpc":"1.0","method":"x"})", true, false, "null"},
      {R"({"jsonrpc":"1.0","id":7,"method":"x"})", true, false, "7"},
      {R"({"jsonrpc":"2.0","method":12})", true, false, "null"},
      {R"({"jsonrpc":"2.0","id":{},"method":"x"})", true, false, "null"},
      {R"(7)", true, false, "null"},
      {R"({"jsonrpc":"2.0","method":"x"})", false, true, "null"},
      {R"({"jsonrpc":"2.0","method":"x","params":[1]})", false, true, "null"},
      {R"({"jsonrpc":"2.0","id":"a","method":"x"})", false, false, "\"a\""},
      {R"({"jsonrpc":"2.0","id":null,"method":"x"})", false, false, "null"},
  };
  for (auto c : cases) {
    auto value = td::json_decode(td::MutableSlice(c.request));
    ASSERT_TRUE(value.is_ok());
    auto checked = rpc::check_request(value.ok());
    ASSERT_EQ(checked.invalid.is_error(), c.invalid);
    if (c.invalid) {
      ASSERT_EQ(checked.invalid.code(), -32600);
    }
    ASSERT_EQ(checked.notification(), c.notification);
    ASSERT_EQ(checked.id, c.id);
  }
}

TEST(JsonRpcContract, block_selectors_are_parsed_strictly) {
  with_object(R"({"workchain":-1,"shard":"-9223372036854775808","seqno":42})", [](td::JsonObject &object) {
    auto selector = rpc::parse_block_selector(object);
    ASSERT_TRUE(selector.is_ok());
    ASSERT_EQ(selector.ok().workchain, -1);
    ASSERT_EQ(selector.ok().shard, std::numeric_limits<td::int64>::min());
    ASSERT_EQ(selector.ok().seqno, 42);
  });
  struct Case {
    std::string params;
    std::string refused;  // the parameter the refusal names
  };
  std::vector<Case> cases = {
      // Text read as zero, the observed failure.
      {R"({"workchain":-1,"shard":"zz","seqno":1})", "shard"},
      // Unsigned spelling of the same shard: one representation only.
      {R"({"workchain":-1,"shard":"9223372036854775808","seqno":1})", "shard"},
      {R"({"workchain":-1,"shard":"0x8000000000000000","seqno":1})", "shard"},
      {R"({"workchain":-1,"shard":"+1","seqno":1})", "shard"},
      {R"({"workchain":-1,"shard":"0","seqno":1})", "shard"},
      {R"({"workchain":-1,"shard":-1,"seqno":1})", "shard"},
      {R"({"workchain":-1,"seqno":1})", "shard"},
      // Wrapped to 4294967293 before.
      {R"({"workchain":-1,"shard":"-9223372036854775808","seqno":-3})", "seqno"},
      {R"({"workchain":-1,"shard":"-9223372036854775808","seqno":"abc"})", "seqno"},
      {R"({"workchain":-1,"shard":"-9223372036854775808","seqno":"7"})", "seqno"},
      {R"({"workchain":-1,"shard":"-9223372036854775808","seqno":1.5})", "seqno"},
      {R"({"workchain":-1,"shard":"-9223372036854775808","seqno":1e3})", "seqno"},
      {R"({"workchain":-1,"shard":"-9223372036854775808","seqno":4294967296})", "seqno"},
      {R"({"workchain":-1,"shard":"-9223372036854775808","seqno":{}})", "seqno"},
      {R"({"workchain":-1,"shard":"-9223372036854775808"})", "seqno"},
      {R"({"workchain":"-1","shard":"-9223372036854775808","seqno":1})", "workchain"},
      {R"({"workchain":2147483648,"shard":"-9223372036854775808","seqno":1})", "workchain"},
  };
  for (auto &c : cases) {
    with_object(c.params, [&](td::JsonObject &object) {
      auto selector = rpc::parse_block_selector(object);
      expect_param_error(selector.is_error() ? selector.error().clone() : td::Status::OK(), c.refused);
    });
  }
}

TEST(JsonRpcContract, optional_seqno_and_lt) {
  with_object(R"({})", [](td::JsonObject &object) {
    ASSERT_TRUE(rpc::parse_optional_seqno_param(object).is_ok());
    ASSERT_TRUE(!rpc::parse_optional_seqno_param(object).ok().has_value());
    ASSERT_TRUE(!rpc::parse_optional_lt_param(object, "lt").ok().has_value());
  });
  // Zero is a block, not "latest".
  with_object(R"({"seqno":0,"lt":"123"})", [](td::JsonObject &object) {
    ASSERT_EQ(*rpc::parse_optional_seqno_param(object).ok(), 0);
    ASSERT_EQ(*rpc::parse_optional_lt_param(object, "lt").ok(), 123);
  });
  with_object(R"({"seqno":"abc","lt":"-1"})", [](td::JsonObject &object) {
    expect_param_error(rpc::parse_optional_seqno_param(object).error().clone(), "seqno");
    expect_param_error(rpc::parse_optional_lt_param(object, "lt").error().clone(), "lt");
  });
  with_object(R"({"lt":"12x"})", [](td::JsonObject &object) {
    expect_param_error(rpc::parse_optional_lt_param(object, "lt").error().clone(), "lt");
  });
}

namespace {
const std::string kCommit = "0123456789abcdef0123456789abcdef01234567";
const std::string kCommitDate = "2026-01-02 03:04:05 +0800";
}  // namespace

TEST(JsonRpcContract, a_build_commit_is_exactly_forty_lowercase_hex_characters) {
  ASSERT_TRUE(rpc::is_build_commit(kCommit));
  ASSERT_TRUE(rpc::is_build_commit(std::string(40, '0')));
  ASSERT_TRUE(rpc::is_build_commit(std::string(40, 'f')));
  const std::vector<std::string> refused = {
      "",
      "0123456789ABCDEF0123456789ABCDEF01234567",          // uppercase
      "0123456789abcdef0123456789abcdef0123456F",          // one uppercase digit
      kCommit.substr(0, 39),                               // short
      kCommit + "8",                                       // long
      "0123456789abcdef0123456789abcdef0123456g",          // not hex
      "0123456789abcdef0123456789abcdef0123456\n",         // newline in place of a digit
      kCommit + "\n",                                      // trailing newline
      " " + kCommit.substr(1),                             // leading space
      "0123456789abcdef0123\"56789abcdef01234567",         // a quote
      std::string(20, 'a') + '\0' + std::string(19, 'a'),  // an embedded NUL
      kCommit + "-dirty",
      kCommit + kCommit,
      std::string(4096, 'a'),  // overlong
      "unknown",
      "@GIT_HEAD_SHA1@",  // an unsubstituted template
  };
  for (const auto &value : refused) {
    ASSERT_TRUE(!rpc::is_build_commit(value));
  }
  // Every byte outside the lowercase hex alphabet is refused in every position.
  for (int byte = 0; byte < 256; byte++) {
    char c = static_cast<char>(byte);
    bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    for (size_t position : {size_t{0}, size_t{17}, size_t{39}}) {
      auto value = kCommit;
      value[position] = c;
      ASSERT_EQ(rpc::is_build_commit(value), hex);
    }
  }
}

TEST(JsonRpcContract, a_build_commit_date_has_one_fixed_shape) {
  ASSERT_TRUE(rpc::is_build_commit_date(kCommitDate));
  ASSERT_TRUE(rpc::is_build_commit_date("2026-12-21 19:15:40 -0500"));
  ASSERT_TRUE(rpc::is_build_commit_date("1970-01-01 00:00:00 +0000"));
  const std::vector<std::string> refused = {
      "",
      "2026-01-02T03:04:05+08:00",      // strict ISO 8601, same length
      "2026-01-02 03:04:05 0800 ",      // no sign
      "2026-01-02 03:04:05 +080",       // short
      "2026-01-02 03:04:05 +08000",     // long
      "2026-01-02 03:04:05 +0800\n",    // trailing newline
      "2026-01-02 03:04:05 +08:00",     // colon in the zone
      "2026-01-02 03:04:05  0800",      // space for the sign
      "2026/01/02 03:04:05 +0800",      // wrong date separator
      "2026-01-02 03.04.05 +0800",      // wrong time separator
      "2026-01-02_03:04:05 +0800",      // wrong field separator
      "2026-01-02 03:04:05+0800 ",      // shifted
      "2026-01-0x 03:04:05 +0800",      // a letter for a digit
      "2026-01-02 03:04:05 +08\"0",     // a quote
      "Fri Jan 2 03:04:05 2026 +0800",  // another git date format
      "1767294245",                     // a Unix time
      std::string(4096, '1'),           // overlong
      "@GIT_COMMIT_DATE_ISO8601@",      // an unsubstituted template
  };
  for (const auto &value : refused) {
    ASSERT_TRUE(!rpc::is_build_commit_date(value));
  }
  // No position accepts a byte of another class.
  for (size_t position = 0; position < kCommitDate.size(); position++) {
    for (int byte = 0; byte < 256; byte++) {
      char c = static_cast<char>(byte);
      char expected = kCommitDate[position];
      bool digit = c >= '0' && c <= '9';
      bool accepted = (expected >= '0' && expected <= '9') ? digit
                      : expected == '+'                    ? (c == '+' || c == '-')
                                                           : c == expected;
      auto value = kCommitDate;
      value[position] = c;
      ASSERT_EQ(rpc::is_build_commit_date(value), accepted);
    }
  }
}

TEST(JsonRpcContract, version_result_is_one_fixed_object) {
  // The exact bytes: member order, no whitespace, rpc_api a JSON null.
  ASSERT_EQ(rpc::version_result(kCommit, kCommitDate, rpc::ServerRole::node, std::nullopt),
            std::string("{\"client\":\"tos\",\"commit\":\"0123456789abcdef0123456789abcdef01234567\","
                        "\"commit_date\":\"2026-01-02 03:04:05 +0800\",\"rpc_api\":null,\"role\":\"node\"}"));
  ASSERT_EQ(rpc::version_result(kCommit, kCommitDate, rpc::ServerRole::gateway, std::nullopt),
            std::string("{\"client\":\"tos\",\"commit\":\"0123456789abcdef0123456789abcdef01234567\","
                        "\"commit_date\":\"2026-01-02 03:04:05 +0800\",\"rpc_api\":null,\"role\":\"gateway\"}"));
  // A build without the information answers null, each member on its own.
  ASSERT_EQ(rpc::version_result("", "", rpc::ServerRole::node, std::nullopt),
            std::string("{\"client\":\"tos\",\"commit\":null,\"commit_date\":null,\"rpc_api\":null,"
                        "\"role\":\"node\"}"));
  ASSERT_EQ(rpc::version_result(kCommit, "", rpc::ServerRole::node, std::nullopt),
            std::string("{\"client\":\"tos\",\"commit\":\"0123456789abcdef0123456789abcdef01234567\","
                        "\"commit_date\":null,\"rpc_api\":null,\"role\":\"node\"}"));
  ASSERT_EQ(rpc::version_result("", kCommitDate, rpc::ServerRole::gateway, std::nullopt),
            std::string("{\"client\":\"tos\",\"commit\":null,\"commit_date\":\"2026-01-02 03:04:05 +0800\","
                        "\"rpc_api\":null,\"role\":\"gateway\"}"));
  // A server that offers the whole versioned method set states its version
  // as a JSON number; every other member is unchanged.
  ASSERT_EQ(rpc::version_result(kCommit, kCommitDate, rpc::ServerRole::node, rpc::kRpcApiVersion),
            std::string("{\"client\":\"tos\",\"commit\":\"0123456789abcdef0123456789abcdef01234567\","
                        "\"commit_date\":\"2026-01-02 03:04:05 +0800\",\"rpc_api\":2,\"role\":\"node\"}"));
  ASSERT_EQ(rpc::version_result("", "", rpc::ServerRole::gateway, rpc::kRpcApiVersion),
            std::string("{\"client\":\"tos\",\"commit\":null,\"commit_date\":null,\"rpc_api\":2,"
                        "\"role\":\"gateway\"}"));
  // A refused value leaves no trace of itself in the answer.
  auto hostile = rpc::version_result(kCommit + "\",\"host\":\"x", "2026-01-02 03:04:05 +0800\n", rpc::ServerRole::node,
                                     std::nullopt);
  ASSERT_EQ(hostile, rpc::version_result("", "", rpc::ServerRole::node, std::nullopt));

  // It parses, with exactly these members in this order and these types.
  auto text = rpc::version_result(kCommit, kCommitDate, rpc::ServerRole::node, std::nullopt);
  with_object(text, [](td::JsonObject &object) {
    const std::vector<std::string> order = {"client", "commit", "commit_date", "rpc_api", "role"};
    ASSERT_EQ(object.field_count(), order.size());
    size_t index = 0;
    object.foreach ([&](td::Slice name, const td::JsonValue &value) {
      ASSERT_EQ(name.str(), order[index]);
      ASSERT_TRUE(value.type() ==
                  (order[index] == "rpc_api" ? td::JsonValue::Type::Null : td::JsonValue::Type::String));
      index++;
    });
    ASSERT_EQ(index, order.size());
  });
  with_object(rpc::version_result("", "", rpc::ServerRole::node, std::nullopt), [](td::JsonObject &object) {
    object.foreach ([&](td::Slice name, const td::JsonValue &value) {
      if (name == "commit" || name == "commit_date" || name == "rpc_api") {
        ASSERT_TRUE(value.type() == td::JsonValue::Type::Null);
      }
    });
  });
}
