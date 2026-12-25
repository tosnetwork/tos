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
#pragma once

// The wire contract of the JSON-RPC server, kept free of actors and HTTP so
// it can be unit tested: the response bodies, the typed error reasons, the
// request envelope rules and the strict block-selector parameters. doc/openapi.yaml
// documents the same contract; scripts/check-jsonrpc-spec.py keeps the two
// aligned.

#include <optional>
#include <string>
#include <vector>

#include "td/utils/JsonBuilder.h"
#include "td/utils/Slice.h"
#include "td/utils/Status.h"

namespace tos::json_rpc {

// One kind of error answer. `reason` is the stable machine-readable name a
// client branches on; `code` is the JSON-RPC error code it travels under;
// `retryable` says whether repeating the same request can succeed.
struct ErrorKind {
  const char *reason;
  int code;
  bool retryable;
};

// Protocol-level errors.
inline constexpr ErrorKind kParseError{"PARSE_ERROR", -32700, false};
inline constexpr ErrorKind kInvalidRequest{"INVALID_REQUEST", -32600, false};
inline constexpr ErrorKind kMethodNotFound{"METHOD_NOT_FOUND", -32601, false};
inline constexpr ErrorKind kWriteDisabled{"WRITE_DISABLED", -32601, false};
inline constexpr ErrorKind kInvalidArgument{"INVALID_ARGUMENT", -32602, false};
inline constexpr ErrorKind kInternalError{"INTERNAL_ERROR", -32603, false};
inline constexpr ErrorKind kUnauthorized{"UNAUTHORIZED", -32000, false};
inline constexpr ErrorKind kRateLimited{"RATE_LIMITED", -32005, true};

// Data that is permanently absent from this node's answer.
inline constexpr ErrorKind kNotFound{"NOT_FOUND", -32004, false};
inline constexpr ErrorKind kConfigParamAbsent{"CONFIG_PARAM_ABSENT", -32004, false};
inline constexpr ErrorKind kBlockUnavailable{"BLOCK_UNAVAILABLE", -32004, false};
inline constexpr ErrorKind kCreatorStatsNotRecorded{"CREATOR_STATS_NOT_RECORDED", -32004, false};

// The request is well formed but the account or contract does not offer it.
inline constexpr ErrorKind kPermissionSourceUnsupported{"PERMISSION_SOURCE_UNSUPPORTED", -32006, false};
inline constexpr ErrorKind kPermissionSourceDeferred{"PERMISSION_SOURCE_DEFERRED", -32006, false};
inline constexpr ErrorKind kIndexedStateStale{"INDEXED_STATE_STALE", -32006, false};
inline constexpr ErrorKind kLifecycleImmutable{"LIFECYCLE_IMMUTABLE", -32006, false};
inline constexpr ErrorKind kContractKindUnsupported{"CONTRACT_KIND_UNSUPPORTED", -32006, false};
inline constexpr ErrorKind kCreatorStatsFormatUnsupported{"CREATOR_STATS_FORMAT_UNSUPPORTED", -32006, false};

// The node could not answer now; the same request can succeed later.
inline constexpr ErrorKind kUpstreamUnavailable{"UPSTREAM_UNAVAILABLE", -32603, true};

// Verified-view (explorer) failures.
inline constexpr ErrorKind kUnsignedBlock{"UNSIGNED_BLOCK", -32602, false};
inline constexpr ErrorKind kBlockIdMismatch{"BLOCK_ID_MISMATCH", -32009, false};
inline constexpr ErrorKind kEvidenceInvalid{"EVIDENCE_INVALID", -32603, false};
inline constexpr ErrorKind kUnsupportedCarrier{"UNSUPPORTED_CARRIER", -32603, false};
inline constexpr ErrorKind kStateInvalid{"STATE_INVALID", -32603, false};
inline constexpr ErrorKind kResourceLimit{"RESOURCE_LIMIT", -32603, false};
inline constexpr ErrorKind kVerificationBackendFailure{"VERIFICATION_BACKEND_FAILURE", -32603, true};

// Every kind above, in documentation order. The spec check compares this
// list with the reason enum in doc/openapi.yaml.
const std::vector<ErrorKind> &all_error_kinds();

// The kind an error code means when the call site names no reason.
const ErrorKind &error_kind_for_code(int code);

// True when the node's query path failed because the data it needed -- a
// block's state or its archive package -- has been garbage-collected.
bool is_garbage_collected(const td::Status &cause);

// The kind for a failure reported by the node's own query path: data the
// node has garbage-collected is outside its served history
// (BLOCK_UNAVAILABLE), a timeout or a not-ready answer is retryable
// (UPSTREAM_UNAVAILABLE), and anything else falls back to the call site's
// code.
const ErrorKind &error_kind_for_upstream(const td::Status &cause, int fallback_code);

// `{"jsonrpc":"2.0","id":<id>,"result":<result_json>}`. `id` and
// `result_json` are serialized JSON values; an empty id is written as null.
std::string result_body(td::Slice id, td::Slice result_json);

// `{"jsonrpc":"2.0","id":<id>,"error":{"code","message","data":{...}}}`.
// `extra_data`, when given, is further members of error.data, already JSON:
// `"name":value[,...]`.
std::string error_body(td::Slice id, const ErrorKind &kind, td::Slice message, td::Slice extra_data = {});

// Which kind of process serves the API: the server embedded in a node, or a
// standalone service that forwards its reads to a node elsewhere. getVersion
// reports it so that a gateway's build is never read as its node's build.
enum class ServerRole { node, gateway };

// True when `value` is a full commit id as the build records one: exactly 40
// lowercase hexadecimal characters and nothing else.
bool is_build_commit(td::Slice value);

// True when `value` has the fixed shape of a recorded commit date,
// `YYYY-MM-DD HH:MM:SS +ZZZZ` or `-ZZZZ`: 25 characters, digits wherever a
// digit belongs. Only the shape is checked, not the calendar.
bool is_build_commit_date(td::Slice value);

// The version of the versioned method set, which getVersion reports as
// `rpc_api`. 1: getVersion and getBlockProduction. 2: getValidatorNodeInfos
// added; the two earlier methods are unchanged.
inline constexpr int kRpcApiVersion = 2;

// The getVersion result, members in this fixed order:
//   {"client":"tos","commit":...,"commit_date":...,"rpc_api":...,"role":...}
// `commit` and `commit_date` are what the build recorded. Each is written as
// a string only when it passes its check above and as null otherwise, so a
// build without that information (or with anything else in its place) never
// puts unchecked text on the wire. `rpc_api` is the version of the versioned
// method set (getVersion, getBlockProduction and getValidatorNodeInfos) when
// the answering server offers all of it, and null on a server that does not.
std::string version_result(td::Slice commit, td::Slice commit_date, ServerRole role, std::optional<int> rpc_api);

// What the request envelope asks for, once it has been validated.
struct Envelope {
  std::string method;
  // No `id` member at all. A null id is a request, not a notification.
  bool notification{false};
};

// Validates a single request object against the envelope rules:
//   jsonrpc  exactly the string "2.0";
//   method   a string;
//   params   absent or an object -- an array is refused as positional
//            parameters, anything else as an invalid request.
// The error's code is the JSON-RPC code to answer with (-32600 or -32602).
// The id is validated separately (reflected_request_id), before this runs.
td::Result<Envelope> check_envelope(const td::JsonObject &request);

// Everything decided about one request (a single body or one batch element)
// before it may run, so every path that answers requests -- including a batch
// whose deadline has passed -- applies the same rules in the same order:
//   1. not an object, or an id that cannot be echoed: invalid, id null;
//   2. an envelope that check_envelope refuses with -32600: invalid, id echoed;
//   3. otherwise `envelope` holds check_envelope's result, which may still be
//      the -32602 positional-params refusal.
// Only a request that is not invalid and has no id member is a notification.
struct CheckedRequest {
  std::string id{"null"};  // literal to echo in the answer
  bool has_id{false};
  td::Status invalid;  // set: answer -32600 under `id`, even without an id member
  td::Result<Envelope> envelope{td::Status::Error(-32600, "Invalid Request")};
  bool notification() const {
    return invalid.is_ok() && !has_id;
  }
};
CheckedRequest check_request(const td::JsonValue &request);

// Strict block-selector parameters, shared by every method that takes them.
// A present value must be the whole value of the right JSON type and range;
// a wrong one is an error naming the parameter, never a default.
//
//   workchain  JSON integer in the signed 32-bit range
//   seqno      JSON integer in [0, 2^31 - 1]
//   shard      JSON string holding the signed decimal of the 64-bit shard id,
//              written exactly as responses write it (no sign on positive
//              values, no leading zeros, not zero)
//
// The required variants fail when the parameter is missing.
td::Result<td::int32> parse_workchain_param(const td::JsonObject &params, td::Slice name = td::Slice("workchain"));
td::Result<td::int32> parse_seqno_param(const td::JsonObject &params, td::Slice name = td::Slice("seqno"));
td::Result<std::optional<td::int32>> parse_optional_seqno_param(const td::JsonObject &params,
                                                                td::Slice name = td::Slice("seqno"));
td::Result<td::int64> parse_shard_param(const td::JsonObject &params, td::Slice name = td::Slice("shard"));
// workchain + shard + seqno, all required, as the block-addressed methods take them.
struct BlockSelector {
  td::int32 workchain{0};
  td::int64 shard{0};
  td::int32 seqno{0};
};
td::Result<BlockSelector> parse_block_selector(const td::JsonObject &params);
// A logical time: the canonical decimal of a non-negative 64-bit integer, as a
// JSON string (the form responses use) or a JSON integer.
td::Result<std::optional<td::int64>> parse_optional_lt_param(const td::JsonObject &params, td::Slice name);

}  // namespace tos::json_rpc
