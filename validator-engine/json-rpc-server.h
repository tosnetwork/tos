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
#pragma once

#include <cstddef>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <unordered_map>

#include "block/block.h"
#include "http/http-server.h"
#include "metrics/metrics-collectors.h"
#include "td/actor/actor.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/Time.h"
#include "validator/validator.h"

#include "json-rpc-contract.h"
#include "json-rpc-http-policy.h"
#include "json-rpc-listen-policy.h"
#include "json-rpc-rate-gate.h"
#include "json-rpc-server-nodeinfo.h"
#include "json-rpc-server-production.h"

namespace tos {

class JsonRpcResponseCache {
 public:
  JsonRpcResponseCache(std::size_t max_entries, std::size_t max_body_bytes)
      : max_entries_(max_entries), max_body_bytes_(max_body_bytes) {
  }

  // All public methods lock mutex_. The cache is a plain shared object accessed
  // from more than one actor: the JSON-RPC actor (lookup/evict on the request
  // and cleanup paths) and the promise continuation that stores a completed
  // response, which -- with query timeouts enabled -- runs on the
  // QueryTimeoutGuard actor. On a multi-threaded scheduler those actors can run
  // concurrently, so the map/list/counter must be synchronized. The shared_ptr
  // only keeps the object alive; it does not make its operations thread-safe.
  bool empty() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return entries_.empty();
  }

  std::size_t size() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return entries_.size();
  }

  std::size_t body_bytes() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return body_bytes_;
  }

  void clear() {
    std::lock_guard<std::mutex> guard(mutex_);
    entries_.clear();
    lru_.clear();
    body_bytes_ = 0;
  }

  void evict_expired() {
    std::lock_guard<std::mutex> guard(mutex_);
    evict_expired_locked();
  }

  std::optional<std::string> lookup(const std::string& key) {
    std::lock_guard<std::mutex> guard(mutex_);
    evict_expired_locked();
    auto it = entries_.find(key);
    if (it == entries_.end()) {
      return std::nullopt;
    }
    touch(it);
    return it->second.response_json;
  }

  bool store(const std::string& key, std::string response_json, td::Timestamp expires_at) {
    std::lock_guard<std::mutex> guard(mutex_);
    evict_expired_locked();
    if (max_body_bytes_ > 0 && response_json.size() > max_body_bytes_) {
      return false;
    }
    auto existing = entries_.find(key);
    if (existing != entries_.end()) {
      erase(existing);
    }
    lru_.push_front(key);
    body_bytes_ += response_json.size();
    entries_.emplace(key, Entry{std::move(response_json), expires_at, 0, lru_.begin()});
    auto inserted = entries_.find(key);
    inserted->second.size_bytes = inserted->second.response_json.size();
    evict_to_budget();
    return entries_.find(key) != entries_.end();
  }

 private:
  // Caller must hold mutex_.
  void evict_expired_locked() {
    auto it = entries_.begin();
    while (it != entries_.end()) {
      if (it->second.expires_at.is_in_past()) {
        auto erase_it = it++;
        erase(erase_it);
      } else {
        ++it;
      }
    }
  }

  struct Entry {
    std::string response_json;
    td::Timestamp expires_at;
    std::size_t size_bytes{0};
    std::list<std::string>::iterator lru_it;
  };

  void erase(std::unordered_map<std::string, Entry>::iterator it) {
    body_bytes_ -= it->second.size_bytes;
    lru_.erase(it->second.lru_it);
    entries_.erase(it);
  }

  void touch(std::unordered_map<std::string, Entry>::iterator it) {
    lru_.splice(lru_.begin(), lru_, it->second.lru_it);
  }

  void evict_to_budget() {
    while ((max_entries_ > 0 && entries_.size() > max_entries_) ||
           (max_body_bytes_ > 0 && body_bytes_ > max_body_bytes_)) {
      if (lru_.empty()) {
        break;
      }
      auto it = entries_.find(lru_.back());
      if (it == entries_.end()) {
        lru_.pop_back();
        continue;
      }
      erase(it);
    }
  }

  mutable std::mutex mutex_;
  std::size_t max_entries_{0};
  std::size_t max_body_bytes_{0};
  std::unordered_map<std::string, Entry> entries_;
  std::list<std::string> lru_;
  std::size_t body_bytes_{0};
};

// Fields gathered for buildTransactionIntent before the intent is built.
// Declared here because completing that request is a member function: the
// completion runs from a liteserver reply, which may arrive after the
// server is gone, so it is reached through the actor rather than a raw
// pointer.
struct InitialIntentInput {
  std::string address;
  std::string body_b64;
  std::string init_code_b64;
  std::string init_data_b64;
  std::string account_model;
  std::string authorization_version;
  std::string signer;
  std::string submitter;
  std::string fee_payer;
  std::string delegation_ref;
};

class JsonRpcServer final : public td::actor::Actor, public virtual metrics::AsyncCollector {
 public:
  using LiteQuerySender = std::function<void(td::BufferSlice, td::Promise<td::BufferSlice>)>;
  using IndexQuerySender = std::function<void(std::string, std::string, td::Promise<std::string>)>;
  struct Options {
    // Standalone services supply transports instead of a local validator actor.
    LiteQuerySender lite_query_sender;
    IndexQuerySender index_query_sender;
    IndexQuerySender submission_query_sender;
    bool index_only = false;
    std::function<bool()> index_ready;
    std::function<std::string()> index_progress;
    // The /readyz body of an index-only server; index_progress when unset.
    std::function<std::string()> index_readyz_body;
    // Index-only: whether the index may be answered from at all (false while
    // its content is not verified against the node's chain), and whether it
    // is only partly verified, so answers it cannot vouch for are flagged.
    // Unset: the index is fully verified.
    std::function<bool()> index_serving;
    std::function<bool()> index_partial;
    bool readonly = false;           // disable sendBoc/sendBocReturnHash/sendQuery/submitSignedTransaction
    // Access-Control-Allow-Origin value; empty emits no header at all,
    // which is the default. A wildcard lets any page the operator visits
    // read this node's replies, and on the loopback deployment that
    // listen() blesses for write access it lets that page drive the
    // write methods too: a plain-text POST is a simple request, so no
    // preflight stands in the way. Operators who want browser access
    // name the origin they mean.
    std::string cors_origin;
    td::int32 readyz_threshold = 60; // sync lag threshold in seconds for /readyz
    double request_timeout = 30.0;   // per-request timeout in seconds (0 = no timeout)
    std::size_t max_connections = 1024;    // simultaneously open HTTP connections (0 = unlimited)
    double request_header_timeout = 30.0;  // seconds to deliver request headers (0 = no deadline)
    double request_body_timeout = 120.0;   // seconds to deliver a declared request body
    // Seconds to finish writing a response; mandatory, greater than 0. See
    // json-rpc-http-policy.h for why the listener needs one.
    double response_timeout = json_rpc::kDefaultResponseTimeout;
    // Request-body capacity of the listener; null gives it its own
    // json_rpc::kListenerBodyBudgetBytes budget.
    std::shared_ptr<http::BodyBudget> body_budget;
    // Test seam, null in production: when set, each request body is drained
    // (and its reservation taken over) as usual, then handed to this hook,
    // and the request is processed only once the hook's promise is set.
    std::function<void(td::Promise<td::Unit>)> body_drained_hook;
    std::string api_key;             // empty = no auth required
    td::int32 cache_ttl = 0;        // seconds, 0 = disabled
    std::size_t cache_max_entries = 1024;
    std::size_t cache_max_body_bytes = 8 << 20;
    // M-01 hardening: control how the per-IP rate gate attributes a
    // request to a source IP.
    //
    // When `trust_proxy_headers` is false (the default), the gate is
    // keyed strictly off the real TCP peer IP captured by the inbound
    // HTTP connection. Direct clients cannot bypass the gate by
    // forging `X-Forwarded-For` / `X-Real-IP`, and a public RPC
    // listener with no upstream proxy still buckets every direct
    // client correctly. Empty peer IPs (rare; init_peer_address(2)
    // failed) are bucketed into a shared "unknown" slot rather than
    // falling through with no attribution.
    //
    // When `trust_proxy_headers` is true, the gate honours the
    // leftmost `X-Forwarded-For` (or `X-Real-IP` fallback) header ONLY
    // when the real TCP peer is on the loopback interface or appears
    // in `trusted_proxies`. This is the documented deployment for an
    // operator-controlled reverse proxy that terminates TLS and
    // injects the original client IP. Outside that allow-list the
    // headers are ignored — a malicious direct client cannot
    // self-stamp `X-Forwarded-For` to rotate buckets.
    bool trust_proxy_headers = false;
    // Per-source-IP request budget, consulted at dispatch. Sized well
    // above what a single legitimate client sends so that ordinary
    // wallet and explorer traffic never meets it, while a flood from
    // one address still meets a ceiling: without this the only limits
    // are global, so one source can consume the whole node's liteserver
    // capacity and starve its ADNL peers too. A zero window or a zero
    // budget disables the gate entirely.
    double per_ip_rate_window = 10.0;
    td::uint64 per_ip_rate_requests = 600;
    // Upper bound on how many source addresses carry a live budget. The
    // table is keyed by remote input, so it needs its own ceiling; past
    // it the least recently seen entry is reclaimed.
    std::size_t per_ip_rate_max_sources = 4096;
    // Per-source HTTP request budget, spent at header admission: every
    // request that reaches it spends one unit before any of its body is
    // reserved or read, and a source with nothing left is answered 429 from
    // its headers. The per-call budget above is still spent per dispatched
    // call once a body is parsed. Sized like that budget, so a client within
    // it never meets this one first. A zero window or budget disables it.
    double per_ip_ingress_window = 10.0;
    td::uint64 per_ip_ingress_requests = 600;
    // Operator overrides of both budgets above for specific sources, keyed
    // by canonical IP text (see add_source_budget). A listed source gets
    // its own budget in each gate; every other source keeps the defaults,
    // so raising one co-located consumer's room does not raise the ceiling
    // public callers meet. Sources are matched after proxy-header
    // resolution: with --json-rpc-trust-proxy-headers on, a request a
    // loopback proxy forwards for a visitor is that visitor, not loopback;
    // one forwarded without a client header is charged to the proxy itself.
    std::map<std::string, td::uint64> per_ip_source_budgets;
    // Optional explicit allow-list of trusted proxy IPs. Loopback
    // addresses (127.0.0.1, ::1) are always implicit. Each entry is a
    // single IPv4 / IPv6 address in textual form; CIDR ranges are not
    // accepted (operators are expected to know the exact peer address
    // of their reverse proxy).
    std::vector<std::string> trusted_proxies;
    // OPS observability, default off: expose the read-only getNodeConsensusStatus admin
    // method. It reports internal consensus state (applied and consensus masterchain block,
    // last key block, validator-set membership, catchain seqno) that is otherwise only in
    // logs. Membership and the snapshot are computed live in the validator manager, so this
    // struct carries no node identity. Restricting exposure to loopback is an operator
    // DEPLOYMENT responsibility (choose a loopback --json-rpc-address); this flag does not
    // itself enforce a loopback-only listener.
    bool expose_consensus_status = false;
    // What getVersion reports about this process. Each entry point states its
    // own role and hands over the commit id and commit date its build
    // recorded; the server asks no backend for any of it, so a gateway
    // answers for itself and never for the node behind it. The two build
    // values are checked for shape when the answer is written and are
    // reported as null when empty or malformed.
    json_rpc::ServerRole role = json_rpc::ServerRole::node;
    std::string build_commit;
    std::string build_commit_date;
    // Test seam; every entry point leaves the defaults. The bounds
    // getBlockProduction applies on this server.
    block_production::Limits block_production_limits;
    // The same for getValidatorNodeInfos.
    validator_node_infos::Limits validator_node_infos_limits;
  };

  // M-01 hardening: pure helper that maps a real TCP peer IP plus
  // optional X-Forwarded-For / X-Real-IP header values onto the
  // attribution string consumed by the per-IP rate gate.
  //
  // Behaviour:
  //   - If `trust_proxy_headers` is false, the leftmost forwarded /
  //     real-IP header values are ignored; the function returns the
  //     real TCP peer IP, or "unknown" when that is empty.
  //   - If `trust_proxy_headers` is true, the headers are honoured
  //     ONLY when `peer_ip` is loopback (127.0.0.1, ::1, 0:0:0:0:0:0:0:1)
  //     or appears verbatim in `trusted_proxies`. The leftmost token
  //     of `forwarded_for` (CSV) wins; if it is empty, `real_ip` is
  //     used as a fallback. When neither header is present the
  //     function falls back to the peer IP itself.
  //   - The returned string is guaranteed to be non-empty: an empty
  //     peer with no usable header value is returned as "unknown" so
  //     the per-IP gate never falls through to the empty-string
  //     bypass branch.
  static std::string resolve_source_ip(
      const std::string& peer_ip,
      const std::string& forwarded_for,
      const std::string& real_ip,
      bool trust_proxy_headers,
      const std::vector<std::string>& trusted_proxies);

  static td::actor::ActorOwn<JsonRpcServer> create(
      td::actor::ActorId<validator::ValidatorManagerInterface> validator_manager,
      Options options);

  void listen(td::IPAddress addr);
  void collect(metrics::MetricsPromise P) override;
  // Declared before collection: the fixed scalar table plus the two
  // per-method tables, each bounded by `metrics::Labeled::MAX_LABELS` and
  // declaring its own live size.
  std::optional<metrics::CollectionReservation> reservation() const override;
  static constexpr std::size_t kScalarFamilies = 7;  // six counters/gauges plus uptime

  JsonRpcServer(
      td::actor::ActorId<validator::ValidatorManagerInterface> validator_manager,
      Options options);

  using RequestPtr = std::unique_ptr<http::HttpRequest>;
  using ResponsePtr = std::unique_ptr<http::HttpResponse>;
  using PayloadPtr = std::shared_ptr<http::HttpPayload>;
  using HttpReturn = std::pair<ResponsePtr, PayloadPtr>;

  // The method table: every name the dispatcher answers and what each route
  // may do with it. Dispatch, the REST routes, the read-only gate, the
  // response cache and /api-info all read it, and
  // scripts/check-jsonrpc-spec.py compares it with doc/openapi.yaml, so a
  // method exists in exactly one place.
  enum MethodFlag : unsigned {
    kMethodWrite = 1u << 0,      // mutates chain state; refused in read-only mode
    kMethodRestGet = 1u << 1,    // also served as GET /<name>?<params>
    kMethodCacheable = 1u << 2,  // response may be served from the cache
    kMethodAdmin = 1u << 3,      // answered only when the operator enabled it
  };
  struct MethodEntry {
    const char *name;
    unsigned flags;
    void (*invoke)(JsonRpcServer &server, td::JsonObject &params, std::string req_id, const std::string &source_ip,
                   td::Promise<HttpReturn> promise);
  };
  static const std::vector<MethodEntry> &method_table();
  static const MethodEntry *find_method(td::Slice name);
  // Whether this node answers `entry` at all (admin methods are hidden
  // unless enabled).
  bool serves(const MethodEntry &entry) const;
  // /api-info body, derived from the method table.
  std::string api_info_json() const;

 private:
  class HttpCallback : public http::HttpServer::Callback {
   public:
    explicit HttpCallback(td::actor::ActorId<JsonRpcServer> server);
    void receive_request(RequestPtr request, PayloadPtr payload,
                         td::Promise<HttpReturn> promise) override;
    void admit_request(const http::HttpRequest &request, td::Promise<http::HttpServer::Admission> promise) override;

   private:
    td::actor::ActorId<JsonRpcServer> server_;
  };
  friend HttpCallback;

  // What header admission needs from a request, copied out of it.
  struct AdmissionHead {
    std::string method;
    std::string url;
    std::string api_key;
    std::string peer_ip;
    std::string forwarded_for;
    std::string real_ip;
  };
  // Header admission: API key, then the source's request budget. Runs before
  // any of the request body is parsed or reserved.
  void admit_request_head(AdmissionHead head, td::Promise<http::HttpServer::Admission> promise);

  void on_request(RequestPtr request, PayloadPtr payload,
                  td::Promise<HttpReturn> promise);
  // Called by BodyWaiter via actor message — reads payload OUTSIDE HttpPayload mutex.
  // `source_ip` is the attribution string passed by value to the actor
  // scheduler. Empty string means the client address was not available.
  void on_body_ready(PayloadPtr payload, std::string source_ip,
                     td::Promise<HttpReturn> promise);
  // Where a completed request body goes: the JSON-RPC envelope, or a REST
  // POST whose body is the params of `rest_method`.
  enum class BodyRoute { envelope, rest };
  // The single place a completed request body is drained. It takes over the
  // body's reservation (held until the request is answered), drains the
  // body, and processes it by route.
  void on_request_body(PayloadPtr payload, BodyRoute route, std::string rest_method, std::string source_ip,
                       td::Promise<HttpReturn> promise);
  void process_request_body(td::BufferSlice body, BodyRoute route, std::string rest_method, std::string source_ip,
                            td::Promise<HttpReturn> promise);
  void process_body(td::BufferSlice body, std::string req_id,
                    std::string source_ip,
                    td::Promise<HttpReturn> promise);
  // JSON-RPC 2.0 single object dispatch: parses id/method/params from `req`
  // and dispatches.  `req` must be a JSON Object — callers (process_body and
  // the batch handler) enforce this.
  void process_single_object_request(td::JsonValue req,
                                     std::string source_ip,
                                     td::Promise<HttpReturn> promise);
  // JSON-RPC 2.0 batch dispatch: array of element requests becomes an array
  // of element responses (notifications omitted).  See process_batch.
  struct BatchState;
  // `body` is the buffer the elements were parsed from. td::JsonValue
  // holds slices into it rather than owning its strings, so the buffer
  // must outlive every element: the batch driver resumes on a later
  // actor message, long after the caller's frame is gone.
  void process_batch(std::vector<td::JsonValue> elements,
                     td::BufferSlice body,
                     std::string source_ip,
                     td::Promise<HttpReturn> promise);
  void process_batch_step(std::shared_ptr<BatchState> state);
  void finalize_batch(std::shared_ptr<BatchState> state);
  void process_rest_post_body(td::BufferSlice body, std::string method,
                              std::string source_ip,
                              td::Promise<HttpReturn> promise);
  // Called by PostRestWaiter via actor message — reads payload OUTSIDE mutex.
  void on_post_rest_body_ready(PayloadPtr payload, std::string method,
                               std::string source_ip,
                               td::Promise<HttpReturn> promise);
  // Guarded boundary: routes to dispatch_method_impl with the handler guard
  // around it, so nothing a handler throws escapes into the actor.
  void dispatch_method(std::string method, td::JsonObject &params,
                       std::string req_id, std::string source_ip,
                       td::Promise<HttpReturn> promise);
  // The routing body itself. Call it only through dispatch_method: it is
  // allowed to throw, and reaching an actor callback with an exception in
  // flight terminates the process.
  void dispatch_method_impl(const std::string &method, td::JsonObject &params,
                            std::string req_id, std::string source_ip,
                            td::Promise<HttpReturn> promise);
  // Method handlers — existing
  void handle_sendBoc(td::JsonObject &params, std::string req_id,
                      const std::string &source_ip, td::Promise<HttpReturn> promise);
  class ExplorerQuery;
  void handle_explorer(std::string method, td::JsonObject &params, std::string req_id, td::Promise<HttpReturn> promise);
  static HttpReturn make_explorer_error(const td::Status &error, std::string id, const std::string &cors);
  void handle_getProofQuery(td::JsonObject &params, std::string req_id, td::Promise<HttpReturn> promise);
  void handle_getConfigParam(td::JsonObject &params, std::string req_id,
                             td::Promise<HttpReturn> promise);
  void handle_getAddressInformation(td::JsonObject &params, std::string req_id,
                                    td::Promise<HttpReturn> promise);
  void handle_getExtendedAddressInformation(td::JsonObject &params,
                                            std::string req_id,
                                            td::Promise<HttpReturn> promise);
  void handle_runGetMethod(td::JsonObject &params, std::string req_id,
                           td::Promise<HttpReturn> promise);
  void handle_getWalletInformation(td::JsonObject &params, std::string req_id,
                                   td::Promise<HttpReturn> promise);

  // Method handler — the serving process itself; answered without a query.
  void handle_getVersion(td::JsonObject &params, std::string req_id, td::Promise<HttpReturn> promise);

  // Method handler — block-creation counters of one block's validator set
  // (json-rpc-server-production.cpp). A request actor fixes the block and
  // joins that block's computation; both report back through this actor,
  // which alone touches the results kept between requests.
  class BlockProductionRequest;
  class BlockProductionComputation;
  struct BlockProductionState;
  void handle_getBlockProduction(td::JsonObject &params, std::string req_id, td::Promise<HttpReturn> promise);
  // Answers `promise` with the result for `block`: from the finished results,
  // from the computation already under way for it, or from a new one that
  // must report by `deadline`.
  void block_production_join(BlockIdExt block, td::Timestamp deadline,
                             td::Promise<std::shared_ptr<const std::string>> promise);
  // A computation's single report. A success is kept and answered to every
  // waiter; a failure is answered and kept nowhere.
  void block_production_finished(BlockIdExt block, td::uint64 generation, td::Result<std::string> result);
  // getValidatorNodeInfos: the node build records the node holds
  // (json-rpc-server-nodeinfo.cpp). One request actor asks the one query.
  class ValidatorNodeInfosRequest;
  void handle_getValidatorNodeInfos(td::JsonObject &params, std::string req_id, td::Promise<HttpReturn> promise);

  // Method handlers — block/chain read APIs
  void handle_getMasterchainInfo(td::JsonObject &params, std::string req_id,
                                 td::Promise<HttpReturn> promise);
  // Completion for handle_getConsensusBlock, invoked back on this actor:
  // the manager fulfils that promise on its own thread, so the bookkeeping
  // and the reply belong here rather than in the continuation.
  void finish_getConsensusBlock(td::uint32 seqno, td::uint32 last_block_utime, bool have_state,
                                std::string req_id, td::Promise<HttpReturn> promise);
  void handle_getConsensusBlock(td::JsonObject &params, std::string req_id,
                                td::Promise<HttpReturn> promise);
  // Read-only admin status: this node's internal consensus view. Gated by
  // Options::expose_consensus_status (default off). Builds its reply entirely in the
  // manager continuation (no member mutation), so there is no finish_ hop.
  void handle_getNodeConsensusStatus(td::JsonObject &params, std::string req_id,
                                     td::Promise<HttpReturn> promise);
  void handle_lookupBlock(td::JsonObject &params, std::string req_id,
                          td::Promise<HttpReturn> promise);
  void handle_shards(td::JsonObject &params, std::string req_id,
                     td::Promise<HttpReturn> promise);
  void handle_getBlockHeader(td::JsonObject &params, std::string req_id, td::Promise<HttpReturn> promise);
  void handle_getBlockTransactions(td::JsonObject &params, std::string req_id,
                                   td::Promise<HttpReturn> promise);
  void handle_getTransactions(td::JsonObject &params, std::string req_id,
                              td::Promise<HttpReturn> promise);
  void handle_getBlockTransactionsExt(td::JsonObject &params, std::string req_id,
                                      td::Promise<HttpReturn> promise);

  // Method handlers — transaction lookup APIs
  void handle_tryLocateTx(td::JsonObject &params, std::string req_id,
                          td::Promise<HttpReturn> promise);
  void handle_tryLocateResultTx(td::JsonObject &params, std::string req_id,
                                td::Promise<HttpReturn> promise);
  void handle_tryLocateSourceTx(td::JsonObject &params, std::string req_id,
                                td::Promise<HttpReturn> promise);

  // Method handlers — block proof / signature APIs
  void handle_getMasterchainBlockSignatures(td::JsonObject &params, std::string req_id,
                                            td::Promise<HttpReturn> promise);
  void handle_getShardBlockProof(td::JsonObject &params, std::string req_id,
                                 td::Promise<HttpReturn> promise);

  // Method handlers — send family
  void handle_sendBocReturnHash(td::JsonObject &params, std::string req_id,
                                const std::string &source_ip, td::Promise<HttpReturn> promise);
  void handle_sendQuery(td::JsonObject &params, std::string req_id,
                        const std::string &source_ip, td::Promise<HttpReturn> promise);
  void handle_estimateFee(td::JsonObject &params, std::string req_id,
                          td::Promise<HttpReturn> promise);

  // Method handlers — convenience / address APIs
  void handle_getAddressBalance(td::JsonObject &params, std::string req_id,
                                td::Promise<HttpReturn> promise);
  void handle_getAddressState(td::JsonObject &params, std::string req_id,
                              td::Promise<HttpReturn> promise);
  void handle_packAddress(td::JsonObject &params, std::string req_id,
                          td::Promise<HttpReturn> promise);
  void handle_unpackAddress(td::JsonObject &params, std::string req_id,
                            td::Promise<HttpReturn> promise);
  void handle_detectAddress(td::JsonObject &params, std::string req_id,
                            td::Promise<HttpReturn> promise);

  // Method handlers — library & token data APIs
  void handle_getLibraries(td::JsonObject &params, std::string req_id,
                           td::Promise<HttpReturn> promise);
  void handle_getTokenData(td::JsonObject &params, std::string req_id,
                           td::Promise<HttpReturn> promise);

  // wc=0 in-process wallet index (see https://github.com/tosnetwork/doc/blob/main/tos-blockchain/tos-wc0-wallet-index.md)
  void handle_getAccountTokens(td::JsonObject &params, std::string req_id, td::Promise<HttpReturn> promise);
  void handle_getAccountNfts(td::JsonObject &params, std::string req_id,
                             td::Promise<HttpReturn> promise);
  void handle_getAccountEvents(td::JsonObject &params, std::string req_id,
                               td::Promise<HttpReturn> promise);
  void handle_getAccountEvent(td::JsonObject &params, std::string req_id,
                              td::Promise<HttpReturn> promise);

  // Method handlers — account/permission initial surfaces
  void handle_getAccountCapability(td::JsonObject &params, std::string req_id,
                                   td::Promise<HttpReturn> promise);
  void handle_getAccountDelegations(td::JsonObject &params, std::string req_id,
                                    td::Promise<HttpReturn> promise);
  void handle_getAccountSessions(td::JsonObject &params, std::string req_id,
                                 td::Promise<HttpReturn> promise);
  void handle_getAccountAgents(td::JsonObject &params, std::string req_id,
                               td::Promise<HttpReturn> promise);
  void finish_transaction_intent(InitialIntentInput input, std::string req_id,
                                 td::Promise<HttpReturn> promise);
  void handle_buildTransactionIntent(td::JsonObject &params, std::string req_id,
                                     td::Promise<HttpReturn> promise);
  void handle_getSigningPayload(td::JsonObject &params, std::string req_id,
                                td::Promise<HttpReturn> promise);
  void handle_submitSignedTransaction(td::JsonObject &params, std::string req_id,
                                      const std::string &source_ip, td::Promise<HttpReturn> promise);

  // Method handlers — account/permission lifecycle surfaces
  void handle_grantAccountDelegation(td::JsonObject &params, std::string req_id,
                                      td::Promise<HttpReturn> promise);
  void handle_revokeAccountDelegation(td::JsonObject &params, std::string req_id,
                                       td::Promise<HttpReturn> promise);
  void handle_grantAccountSession(td::JsonObject &params, std::string req_id,
                                    td::Promise<HttpReturn> promise);
  void handle_revokeAccountSession(td::JsonObject &params, std::string req_id,
                                     td::Promise<HttpReturn> promise);
  void handle_grantAccountAgent(td::JsonObject &params, std::string req_id,
                                  td::Promise<HttpReturn> promise);
  void handle_revokeAccountAgent(td::JsonObject &params, std::string req_id,
                                   td::Promise<HttpReturn> promise);

  // Delegation reference validation for permission-bearing intents
  void validate_delegation_and_return_intent(
      block::StdAddress addr, std::string addr_str,
      std::string delegation_ref,
      std::string intent_json,
      std::string req_id,
      td::Promise<HttpReturn> promise);

  // Method handlers — new APIs (HTTP API parity)
  void handle_detectHash(td::JsonObject &params, std::string req_id,
                         td::Promise<HttpReturn> promise);
  void handle_getOutMsgQueueSize(td::JsonObject &params, std::string req_id,
                                 td::Promise<HttpReturn> promise);
  void handle_getConfigAll(td::JsonObject &params, std::string req_id,
                           td::Promise<HttpReturn> promise);
  void handle_getTransactionsStd(td::JsonObject &params, std::string req_id,
                                 td::Promise<HttpReturn> promise);
  void handle_runGetMethodStd(td::JsonObject &params, std::string req_id,
                              td::Promise<HttpReturn> promise);
  void handle_sendBocReturnHashNoError(td::JsonObject &params, std::string req_id,
                                       const std::string &source_ip, td::Promise<HttpReturn> promise);

  // Readiness probe (async — queries liteserver for sync state)
  static HttpReturn build_readyz_response(int status_code, std::string status_text, std::string body,
                                         const std::string &cors_origin);
  void cache_readyz_answer(int status_code, std::string status_text, std::string body);
  void handle_readyz(td::Promise<HttpReturn> promise);
  // Completion for handle_readyz: caches the answer and drains every
  // waiter that arrived while the query was in flight.
  void finish_readyz(int status_code, std::string status_text, std::string body);

  // Send a TL-serialized liteserver query to the validator manager
  void send_liteserver_query(td::BufferSlice query,
                             td::Promise<td::BufferSlice> promise);
  // As above, attributing the query to a source so the mempool's
  // per-origin external-message window applies. Read paths do not need
  // this; message submission does. Named apart from the overload above so
  // taking a member pointer for send_closure stays unambiguous.
  void send_attributed_liteserver_query(td::BufferSlice query, adnl::AdnlNodeIdShort source,
                                        td::Promise<td::BufferSlice> promise);
  // As send_liteserver_query, with `held` kept alive for as long as the query
  // path itself holds the query: it is released when the backend completes the
  // query or drops its completion callback, and not when `promise` is answered
  // early by the per-query timeout. A caller that counts its outstanding
  // queries passes the counted slot here.
  void send_held_liteserver_query(td::BufferSlice query, std::shared_ptr<void> held,
                                  td::Promise<td::BufferSlice> promise);
  void dispatch_liteserver_query(td::BufferSlice query, adnl::AdnlNodeIdShort source, std::shared_ptr<void> held,
                                 td::Promise<td::BufferSlice> promise);
  // Stable per-client id derived from the caller's address, used only as
  // the attribution above.
  static adnl::AdnlNodeIdShort submission_source_id(const std::string &source_ip);

  // Utility: build JSON-RPC responses.
  //
  // Every response header set (including Access-Control-Allow-Origin) is
  // built here. Two overload families exist for each helper:
  //
  //  * const member functions WITHOUT a `cors_origin` parameter — they read
  //    `opts_.cors_origin` directly. This is the default for code running
  //    with the server object in scope; no call site can pick a wrong or
  //    stale origin.
  //  * static overloads WITH an explicit `cors_origin` parameter and NO
  //    default — for detached contexts (value-capturing promise callbacks
  //    that may run after leaving the actor's stack frame). The caller must
  //    capture the configured origin by value at lambda-creation time.
  //
  // There is deliberately no defaulted "*" anywhere: a default that
  // silently bypassed the configured origin was a lying control. The only
  // way to emit "*" now is for the operator to configure it.
  HttpReturn make_raw_json_response(const std::string& json_body) const;
  static HttpReturn make_raw_json_response(const std::string& json_body,
                                           const std::string& cors_origin);
  HttpReturn make_json_ok(std::string result_json, std::string id) const;
  static HttpReturn make_json_ok(std::string result_json, std::string id,
                                 const std::string& cors_origin);
  // The one error answer: a JSON-RPC 2.0 error object
  // `{jsonrpc, id, error:{code, message, data:{schema_version, reason, retryable}}}`
  // at HTTP 200, on every route. The reason comes from the explicit kind,
  // from the failure that caused it (`cause`), or from the code.
  HttpReturn make_json_rpc_error(int code, std::string message, std::string id) const;
  HttpReturn make_json_rpc_error(const json_rpc::ErrorKind &kind, std::string message, std::string id) const;
  static HttpReturn make_json_rpc_error(int code, std::string message, std::string id, const std::string &cors_origin,
                                        const td::Status &cause = td::Status::OK());
  static HttpReturn make_json_rpc_error(const json_rpc::ErrorKind &kind, std::string message, std::string id,
                                        const std::string &cors_origin);
  // The same body under a non-200 status, for refusals made before any
  // method runs (unknown REST path, wrong HTTP method or media type).
  static HttpReturn make_http_error(int status_code, std::string status_text, const json_rpc::ErrorKind &kind,
                                    std::string message, const std::string &cors_origin);
  // HTTP 204 No Content with CORS — used for batch-of-only-notifications.
  HttpReturn make_no_content() const;
  static HttpReturn make_no_content(const std::string& cors_origin);
  // HTTP 200 wrapping a literal JSON body (e.g. a JSON array of batch
  // element responses).  Identical to make_raw_json_response but with an
  // explicit name to clarify intent at call sites.
  HttpReturn make_json_array_response(std::string body) const;
  static HttpReturn make_json_array_response(std::string body,
                                             const std::string& cors_origin);
  // Extract the response body bytes from an HttpReturn.  Consumes the
  // payload — caller must not use `ret.second` afterwards.
  static std::string extract_response_body(HttpReturn& ret);
  HttpReturn make_health_ok() const;
  static HttpReturn make_health_ok(const std::string& cors_origin);
  // CORS preflight response. Echoes the configured origin like every other
  // response — a preflight that answered "*" while the actual response
  // carried a restrictive origin would only mislead.
  HttpReturn make_cors_preflight() const;
  static HttpReturn make_cors_preflight(const std::string &cors_origin);
  // Return HTTP 401 with JSON-RPC error body
  HttpReturn make_json_unauthorized() const;
  static HttpReturn make_json_unauthorized(const std::string& cors_origin);

  // API key authentication helper — returns true if request is authorized.
  // When false is returned, a 401 response has already been sent via promise.
  bool check_api_key(const RequestPtr &request,
                     td::Promise<HttpReturn> &promise);

  // Returns true iff `method` mutates chain state via this server, read from
  // the method table, so `opts_.readonly` is enforced from one list.
  static bool is_write_method(const std::string &method);

  // Cache-aware dispatch: checks cache for read-only methods, delegates to
  // dispatch_method() on miss, and stores successful results.
  // `source_ip` flows through to `dispatch_method`. Cache hits return
  // without additional admission checks because cached responses cost
  // essentially nothing.
  void cached_dispatch_method(std::string method, td::JsonObject &params,
                              std::string req_id, std::string source_ip,
                              td::Promise<HttpReturn> promise);

  void alarm() override;

  // Sliding-window request budget per source address. Consulted once per
  // dispatched method, including each element of a batch, so a batch
  // cannot buy a caller extra budget.
  //
  // `source` comes from resolve_source_ip, which returns the real TCP
  // peer unless an operator-configured proxy is speaking. An empty
  // source means there is no remote caller to attribute to (in-process
  // and test callers) and is admitted without consuming budget.
  bool consume_per_ip_token(const std::string &source);

  td::actor::ActorId<validator::ValidatorManagerInterface> validator_manager_;
  td::actor::ActorOwn<http::HttpServer> http_;
  Options opts_;
  // Held by shared owner for the same reason as the counters: the
  // completion that stores a response runs from a liteserver reply, which
  // can arrive after this actor is gone.
  std::shared_ptr<JsonRpcResponseCache> cache_;
  // Declared after opts_: it is constructed from the option values.
  PerIpRateGate per_ip_gate_;
  PerIpRateGate ingress_gate_;
  td::uint32 consensus_block_seqno_{0};
  td::int64 consensus_block_timestamp_{0};
  // Created by the first getBlockProduction request that reaches a block.
  std::shared_ptr<BlockProductionState> block_production_;
  // The queries of getBlockProduction the query path holds. Shared with the
  // method's actors and with every slot that is out, which keep it alive past
  // this server.
  std::shared_ptr<block_production::QueryBudget> block_production_queries_;
  // The queries of getValidatorNodeInfos the query path holds, counted the
  // same way and apart from the other method's.
  std::shared_ptr<block_production::QueryBudget> validator_node_infos_queries_;

  // ── Statistics ───────────────────────────────────────────────────────
  td::Timestamp start_time_;
  // Readiness answer held briefly so any probe rate costs at most one
  // liteserver query per interval. A probe must never be refused: both
  // "ready" and "not ready" are wrong answers to "you asked too often",
  // and a health checker acts on either.
  static constexpr double kReadyzCacheSeconds = 1.0;
  td::Timestamp readyz_cached_until_;
  int readyz_cached_status_{0};
  std::string readyz_cached_status_text_;
  std::string readyz_cached_body_;
  // Concurrent probes on a stale cache share one backend query: the flag
  // marks a query in flight, the waiters all receive its result.
  bool readyz_query_in_flight_{false};
  std::vector<td::Promise<HttpReturn>> readyz_waiters_;

  std::atomic<td::uint64> cache_hits_{0};
  std::atomic<td::uint64> cache_misses_{0};
  // Counters the per-request completion callback touches. A promise can
  // outlive this actor -- an abandoned one is still invoked, carrying
  // "Lost promise" -- so that callback must not reach them through
  // `this`. Holding them separately lets it keep them alive on its own.
  struct RequestCounters {
    std::atomic<td::uint64> total{0};
    std::atomic<td::uint64> errors{0};
    std::atomic<td::uint64> active{0};
  };
  std::shared_ptr<RequestCounters> counters_ = std::make_shared<RequestCounters>();

  // Per-method request count (method name → count)
  metrics::Labeled<std::string, metrics::AtomicCounter<td::uint64>>::Ptr
      method_requests_ = metrics::Labeled<std::string, metrics::AtomicCounter<td::uint64>>::make(
          "method", "jsonrpc_method_requests_total", std::optional<std::string>("JSON-RPC requests by method"));
  metrics::Labeled<std::string, metrics::AtomicCounter<td::uint64>>::Ptr
      method_errors_ = metrics::Labeled<std::string, metrics::AtomicCounter<td::uint64>>::make(
          "method", "jsonrpc_method_errors_total", std::optional<std::string>("JSON-RPC errors by method"));
};

}  // namespace tos
