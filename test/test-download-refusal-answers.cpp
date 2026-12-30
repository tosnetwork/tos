/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// A requester's download actors against a server whose overlay admission
// refuses them for capacity.
//
// The production download actors (DownloadBlockNew, DownloadNextBlocks,
// DownloadProof, DownloadState, and for deadlines also DownloadArchiveSlice
// and GetNextKeyBlocks) send their queries through a stand-in
// transport, over the overlay path and over the external-client path. The
// stand-in hands each query to the production ShardQueryAdmission of a
// server shard, with tight limits and the production refusal-answer budget,
// exactly as FullNodeShardImpl::receive_query does; admitted queries get a
// canned successful answer. The validator manager is the production one with
// its start-up suppressed and the few calls the actors make answered here; it
// counts the download tokens it hands out.
//
// For every answered refusal the requester must fail with `notready` well
// within its own timeout and give its download token back, and a later retry
// in a fresh admission window must succeed. Each query a download sends must
// not outlive the download's own deadline, on either path, and that deadline
// is a property of the transport query separate from the token, which the
// download releases when it gives up.
//
// The next-blocks downloads also run against a peer that never answers the
// batch query, as a peer that does not know a query never answers it, to check
// that the requester's neighbour policy asks for batches while a neighbour's
// version is unknown and falls back to single blocks for that peer.
//
// One persistent-state download runs over two real QUIC nodes instead of the
// stand-in transport, with the production limits: the peer refuses the slice
// past its heavy window three times, and the download must ask for that slice
// again and finish with the bytes it already had. Only the transport decides
// what error a refused query ends with, so a stand-in cannot show this.

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <set>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include "adnl/adnl-ext-client.h"
#include "adnl/adnl-network-manager.h"
#include "adnl/adnl.h"
#include "auto/tl/tos_api.hpp"
#include "keyring/keyring.h"
#include "overlay/overlays.h"
#include "quic/quic-sender.h"
#include "td/actor/actor.h"
#include "td/utils/Time.h"
#include "td/utils/crypto.h"
#include "td/utils/filesystem.h"
#include "td/utils/logging.h"
#include "td/utils/port/path.h"
#include "tl-utils/tl-utils.hpp"
#include "tos/tos-tl.hpp"
#include "validator/downloaders/wait-block-state.hpp"
#include "validator/fabric.h"
#include "validator/full-node-shard-admission.h"
#include "validator/full-node-shard.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/ext-message-pool.hpp"
#include "validator/impl/shard.hpp"
#include "validator/manager.hpp"
#include "validator/net/download-archive-slice.hpp"
#include "validator/net/download-block-new.hpp"
#include "validator/net/download-deadline.h"
#include "validator/net/download-next-blocks.hpp"
#include "validator/net/download-proof.hpp"
#include "validator/net/download-state.hpp"
#include "validator/net/get-next-key-blocks.hpp"

namespace {

using namespace tos;
using namespace tos::validator;
using namespace tos::validator::fullnode;

[[noreturn]] void fail(const std::string &message) {
  std::fprintf(stderr, "DOWNLOAD_REFUSAL_ANSWERS_FAILURE: %s\n", message.c_str());
  std::fflush(stderr);
  std::_Exit(1);
}

void require(bool condition, const std::string &message) {
  if (!condition) {
    fail(message);
  }
}

template <class T>
void require_ok(const td::Result<T> &result, const std::string &what) {
  if (result.is_error()) {
    fail(what + ": " + result.error().to_string());
  }
}

template <class T>
void require_error(const td::Result<T> &result, int code, const std::string &what) {
  if (result.is_ok()) {
    fail(what + ": got a result");
  }
  if (result.error().code() != code) {
    fail(what + ": got " + result.error().to_string());
  }
}

td::Bits256 fill(unsigned char byte) {
  td::Bits256 value;
  for (auto &b : value.as_array()) {
    b = byte;
  }
  return value;
}

adnl::AdnlNodeIdShort node_id(unsigned char byte) {
  return adnl::AdnlNodeIdShort{fill(byte)};
}

// The requester as the server sees it, and the peer it downloads from.
const adnl::AdnlNodeIdShort k_requester = node_id(0x11);
const adnl::AdnlNodeIdShort k_server = node_id(0x22);

td::BufferSlice block_bytes(unsigned char tag) {
  return td::BufferSlice(std::string(64, static_cast<char>(tag)));
}

BlockIdExt block_with_data(int workchain, BlockSeqno seqno, const td::BufferSlice &data) {
  return BlockIdExt{workchain, shardIdAll, seqno, fill(static_cast<unsigned char>(seqno)),
                    td::sha256_bits256(data.as_slice())};
}

td::int32 query_id(const td::BufferSlice &query) {
  require(query.size() >= 4, "query too short");
  return *reinterpret_cast<const td::int32 *>(query.as_slice().data());
}

enum class Path { overlay, ext_client };

const char *path_name(Path path) {
  return path == Path::overlay ? "overlay" : "external client";
}

// One shard of the server: production admission with tight limits and the
// production refusal-answer budget, a still clock the test advances, and the
// successful answers for admitted queries.
class Server {
 public:
  struct Sent {
    td::int32 id;
    td::Timestamp deadline;
    Path path;
  };

  Server()
      // Medium 8: each source may hold 2 a window, enough for a proof's
      // preparation and download in one window.
      : limiter_(make_full_node_rate_limiter(full_node_rate_limits(1.0, 96, 64, 8)))
      , budget_(std::make_shared<RefusalAnswerBudget>(default_refusal_answer_limits(), td::Timestamp::at(clock_)))
      , admission_(limiter_, ShardIdFull{basechainId, shardIdAll}, budget_) {
    admission_.start();
  }

  // Spends the requester's allowance for `query` at the current clock, so
  // the next one of its kind is refused for capacity.
  void exhaust(const td::BufferSlice &query) {
    std::unique_lock lock(mutex_);
    for (int i = 0; i < 1000; i++) {
      auto result = admission_.admit(k_requester, query.clone(), td::Timestamp::at(clock_));
      if (!result.is_admitted()) {
        require(result.outcome() == QueryAdmission::Outcome::refused_for_capacity, "exhaust: not a refusal");
        return;
      }
    }
    fail("exhaust: never refused");
  }

  // Moves into a fresh admission window.
  void next_window() {
    std::unique_lock lock(mutex_);
    clock_ += 1.5;
  }

  void answer(td::int32 query, td::BufferSlice answer) {
    std::unique_lock lock(mutex_);
    answers_[query] = std::move(answer);
  }

  // Admitted queries of this type are held unanswered instead.
  void hold(td::int32 query) {
    std::unique_lock lock(mutex_);
    held_types_.insert(query);
  }

  void archive_bytes(std::string bytes, bool fail_after_first = false, td::int64 expected_id = 0) {
    expected_id_ = expected_id;
    fail_after_first_ = fail_after_first;
    archive_ = std::move(bytes);
  }
  void hold_archive_tail() {
    hold_tail_ = true;
  }
  void answer_archive_info() {
    std::unique_lock lock(mutex_);
    held_.at(0).set_value(create_serialize_tl_object<tos_api::tosNode_archiveInfo>(123));
    held_.erase(held_.begin());
  }
  void serve(td::BufferSlice query, td::Timestamp deadline, Path path, td::Promise<td::BufferSlice> plain) {
    std::unique_lock lock(mutex_);
    sent_.push_back(Sent{query_id(query), deadline, path});
    // These stand-in transports send plain data, as the external client does.
    auto answer = adnl::ignore_answer_metadata(std::move(plain));
    auto function = admission_.admit_or_answer(k_requester, std::move(query), answer, td::Timestamp::at(clock_));
    if (!function) {
      return;
    }
    auto promise = adnl::drop_answer_metadata(std::move(answer));
    if (held_types_.count(function->get_id())) {
      held_.push_back(std::move(promise));
      return;
    }
    if (!archive_.empty() && function->get_id() == tos_api::tosNode_getArchiveSlice::ID) {
      const auto &req = static_cast<const tos_api::tosNode_getArchiveSlice &>(*function);
      if (hold_tail_ && req.offset_ != 0) {
        held_.push_back(std::move(promise));
      } else if (expected_id_ && req.archive_id_ != expected_id_) {
        promise.set_error(td::Status::Error("incorrect provider-local archive ID"));
      } else if (fail_after_first_ && req.offset_ != 0) {
        promise.set_error(td::Status::Error(ErrorCode::timeout, "interrupted archive"));
      } else {
        promise.set_value(td::BufferSlice(archive_.substr(req.offset_, req.max_size_)));
      }
      return;
    }
    auto it = answers_.find(function->get_id());
    if (it == answers_.end()) {
      promise.set_error(td::Status::Error("no canned answer"));
      return;
    }
    promise.set_value(it->second.clone());
  }

  std::vector<Sent> sent() {
    std::unique_lock lock(mutex_);
    return sent_;
  }
  void clear_sent() {
    std::unique_lock lock(mutex_);
    sent_.clear();
  }
  size_t held() {
    std::unique_lock lock(mutex_);
    return held_.size();
  }
  void release_held() {
    std::unique_lock lock(mutex_);
    for (auto &promise : held_) {
      promise.set_error(td::Status::Error(ErrorCode::timeout, "released"));
    }
    held_.clear();
  }
  td::uint64 answered_refusals() const {
    return budget_->answered();
  }

 private:
  std::mutex mutex_;
  double clock_ = 1000.0;
  std::shared_ptr<FullNodeRateLimiter> limiter_;
  std::shared_ptr<RefusalAnswerBudget> budget_;
  ShardQueryAdmission admission_;
  std::map<td::int32, td::BufferSlice> answers_;
  std::set<td::int32> held_types_;
  std::vector<td::Promise<td::BufferSlice>> held_;
  std::vector<Sent> sent_;
  std::string archive_;
  bool hold_tail_ = false;
  bool fail_after_first_ = false;
  td::int64 expected_id_ = 0;
};

class FakeExtClient : public adnl::AdnlExtClient {
 public:
  explicit FakeExtClient(std::shared_ptr<Server> server) : server_(std::move(server)) {
  }
  void check_ready(td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void send_query(std::string name, td::BufferSlice data, td::Timestamp timeout,
                  td::Promise<td::BufferSlice> promise) override {
    // The external client wraps every query in tosNode.query.
    require(query_id(data) == tos_api::tosNode_query::ID, "external query without its wrapper");
    data.confirm_read(4);
    server_->serve(std::move(data), timeout, Path::ext_client, std::move(promise));
  }

 private:
  std::shared_ptr<Server> server_;
};

class FakeOverlays : public overlay::Overlays {
 public:
  explicit FakeOverlays(std::shared_ptr<Server> server, std::shared_ptr<Server> alternate = {},
                        std::shared_ptr<Server> third = {})
      : server_(std::move(server)), alternate_(std::move(alternate)), third_(std::move(third)) {
  }
  void send_query(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort src, overlay::OverlayIdShort overlay_id,
                  std::string name, td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice query,
                  td::uint64) override {
    if (third_ && dst == node_id(0x55)) {
      third_->serve(std::move(query), timeout, Path::overlay, std::move(promise));
      return;
    }
    if (alternate_ && dst == node_id(0x33)) {
      alternate_->serve(std::move(query), timeout, Path::overlay, std::move(promise));
      return;
    }
    require(dst == k_server, "overlay query to an unexpected peer");
    server_->serve(std::move(query), timeout, Path::overlay, std::move(promise));
  }
  void get_overlay_neighbours_count(adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                                    td::Promise<td::uint32> promise) override {
    promise.set_error(td::Status::Error("no neighbour count in this test"));
  }
  void get_overlay_random_peers(adnl::AdnlNodeIdShort local_id, overlay::OverlayIdShort overlay, td::uint32 max_peers,
                                td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) override {
    if (max_peers >= 3 && third_) {
      promise.set_value({k_server, node_id(0x33), node_id(0x55)});
      return;
    }
    if (max_peers >= 2 && alternate_) {
      promise.set_value({k_server, k_server, node_id(0x33)});
      return;
    }
    promise.set_value({k_server});
  }

  void update_dht_node(td::actor::ActorId<dht::Dht>) override {
  }
  void create_public_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::unique_ptr<Callback>,
                             overlay::OverlayPrivacyRules, td::string) override {
  }
  void create_public_overlay_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::unique_ptr<Callback>,
                                overlay::OverlayPrivacyRules, td::string, overlay::OverlayOptions) override {
  }
  void create_semiprivate_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                                  std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, td::string,
                                  overlay::OverlayOptions) override {
  }
  void create_private_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                              std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string) override {
  }
  void create_private_overlay_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                                 std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string,
                                 overlay::OverlayOptions) override {
  }
  void delete_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdShort) override {
  }
  void send_message(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                         td::BufferSlice) override {
  }
  void send_broadcast_fec(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast_fec_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                             td::BufferSlice) override {
  }
  void send_broadcast_fec_with_extra(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                                     td::BufferSlice, td::BufferSlice) override {
  }
  void send_broadcast_plumtree_fec(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                                   td::BufferSlice) override {
  }
  void send_broadcast_plumtree(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32, td::Bits256,
                               td::BufferSlice) override {
  }
  void get_plumtree_stats_records(
      adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
      td::Promise<std::vector<tl_object_ptr<tos_api::overlay_plumtreeStatsRecord>>> promise) override {
    promise.set_value({});
  }
  void set_privacy_rules(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, overlay::OverlayPrivacyRules,
                         td::uint64) override {
  }
  void update_certificate(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash,
                          std::shared_ptr<overlay::Certificate>) override {
  }
  void update_semiprivate_authorized_nodes(adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                                           std::vector<adnl::AdnlNodeIdShort>, std::vector<adnl::AdnlNodeIdShort>,
                                           td::uint64) override {
  }
  void update_root_member_list(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, std::vector<adnl::AdnlNodeIdShort>,
                               overlay::OverlayPrivacyRules, td::uint64) override {
  }
  void get_stats(td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise) override {
    promise.set_error(td::Status::Error("no stats"));
  }
  void forget_peer(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, adnl::AdnlNodeIdShort) override {
  }

 private:
  std::shared_ptr<Server> server_;
  std::shared_ptr<Server> alternate_, third_;
};

// The production manager with its start-up suppressed. It answers the calls
// the download actors make and counts live download tokens.
class Manager : public ValidatorManagerImpl {
 public:
  Manager(BlockIdExt zero_id, std::string root, std::shared_ptr<std::atomic<int>> live_tokens)
      : ValidatorManagerImpl(ValidatorManagerOptions::create(zero_id, zero_id), std::move(root), {}, {}, {}, {})
      , live_tokens_(std::move(live_tokens)) {
  }

  void start_up() override {
  }

  void get_block_handle(BlockIdExt id, bool force, td::Promise<BlockHandle> promise) override {
    auto handle = create_empty_block_handle(id);
    if (verified_key_ == id) {
      handle->set_is_key_block(true);
      handle->flushed_upto(handle->version());
    }
    promise.set_value(std::move(handle));
  }
  void validate_block_proof_rel(BlockIdExt id, BlockIdExt, td::BufferSlice, td::Promise<td::Unit> promise) override {
    verified_key_ = id;
    promise.set_value(td::Unit());
  }
  void get_download_token(size_t download_size, td::uint32 priority, td::Timestamp timeout,
                          td::Promise<std::unique_ptr<ActionToken>> promise) override {
    promise.set_value(std::make_unique<Token>(live_tokens_));
  }
  void validate_block_proof(BlockIdExt, td::BufferSlice, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void validate_block_proof_link(BlockIdExt, td::BufferSlice, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void validate_block_is_next_proof(BlockIdExt, BlockIdExt, td::BufferSlice, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void validate_block(ReceivedBlock block, td::Promise<BlockHandle> promise) override {
    promise.set_value(create_empty_block_handle(block.id));
  }
  void get_key_block_proof(BlockIdExt, td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error(ErrorCode::notready, "not stored"));
  }
  void get_key_block_proof_link(BlockIdExt, td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error(ErrorCode::notready, "not stored"));
  }
  void get_zero_state(BlockIdExt, td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error(ErrorCode::notready, "not stored"));
  }
  void get_persistent_state(BlockIdExt, BlockIdExt, PersistentStateType,
                            td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error(ErrorCode::notready, "not stored"));
  }
  void try_get_static_file(FileHash, td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no such file"));
  }
  // Every peer refuses.
  void send_get_zero_state_request(BlockIdExt, td::uint32, td::Promise<DownloadedPersistentState> promise) override {
    zero_state_requests++;
    promise.set_error(td::Status::Error(ErrorCode::failure, "stream closed"));
  }
  std::atomic<int> zero_state_requests{0};

  void register_stats_provider(
      td::uint64, std::string,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)>) override {
  }
  void unregister_stats_provider(td::uint64) override {
  }

 private:
  class Token : public ActionToken {
   public:
    explicit Token(std::shared_ptr<std::atomic<int>> live) : live_(std::move(live)) {
      live_->fetch_add(1);
    }
    ~Token() override {
      live_->fetch_sub(1);
    }

   private:
    std::shared_ptr<std::atomic<int>> live_;
  };

  std::shared_ptr<std::atomic<int>> live_tokens_;
  std::optional<BlockIdExt> verified_key_;
};

template <class T>
struct Outcome {
  std::mutex mutex;
  std::optional<td::Result<T>> result;
  td::Timestamp at;

  td::Promise<T> promise(std::shared_ptr<Outcome> self) {
    return td::PromiseCreator::lambda([self](td::Result<T> R) {
      std::unique_lock lock(self->mutex);
      self->result = std::move(R);
      self->at = td::Timestamp::now();
    });
  }
  bool done() {
    std::unique_lock lock(mutex);
    return result.has_value();
  }
};

class Harness {
 public:
  Harness() {
    root_ = "/tmp/tos-download-refusal-answers-" + std::to_string(::getpid());
    td::rmrf(root_).ignore();
    require(td::mkdir(root_).is_ok(), "cannot create the work directory");
    scheduler_ = std::make_unique<td::actor::Scheduler>(std::vector<td::actor::Scheduler::NodeInfo>{2});
    live_tokens_ = std::make_shared<std::atomic<int>>(0);
    BlockIdExt zero{masterchainId, shardIdAll, 0, fill(0x01), fill(0x02)};
    scheduler_->run_in_context(
        [&] { manager_ = td::actor::create_actor<Manager>("manager", zero, root_ + "/db", live_tokens_); });
  }

  ~Harness() {
    scheduler_->run_in_context([&] {
      clients_.clear();
      overlays_.clear();
      manager_.reset();
    });
    scheduler_->run(0.2);
    scheduler_->stop();
    td::rmrf(root_).ignore();
  }

  // A transport to `server` on `path`: the overlay to use and the external
  // client to use, one of them empty.
  std::pair<td::actor::ActorId<overlay::Overlays>, td::actor::ActorId<adnl::AdnlExtClient>> transport(
      std::shared_ptr<Server> server, Path path, std::shared_ptr<Server> alternate = {},
      std::shared_ptr<Server> third = {}) {
    std::pair<td::actor::ActorId<overlay::Overlays>, td::actor::ActorId<adnl::AdnlExtClient>> result;
    scheduler_->run_in_context([&] {
      if (path == Path::overlay) {
        overlays_.push_back(td::actor::create_actor<FakeOverlays>("overlays", server, alternate, third));
        result.first = overlays_.back().get();
      } else {
        clients_.push_back(td::actor::create_actor<FakeExtClient>("client", server));
        result.second = clients_.back().get();
      }
    });
    return result;
  }

  template <class F>
  void run(F &&f) {
    scheduler_->run_in_context(std::forward<F>(f));
  }

  template <class F>
  void wait_until(F &&done, const std::string &what, double limit = 20.0) {
    auto deadline = td::Timestamp::in(limit);
    while (!done()) {
      scheduler_->run(0.005);
      if (deadline.is_in_past()) {
        fail(what);
      }
    }
  }

  void settle(double seconds) {
    auto until = td::Timestamp::in(seconds);
    while (!until.is_in_past()) {
      scheduler_->run(0.005);
    }
  }

  td::actor::ActorId<ValidatorManagerInterface> manager() {
    return manager_.get();
  }
  td::actor::ActorId<ValidatorManager> validator_manager() {
    return manager_.get();
  }
  Manager &manager_unsafe() {
    return manager_.get_actor_unsafe();
  }
  // A directory downloads may write their temporary files into.
  const std::string &root() const {
    return root_;
  }
  int live_tokens() const {
    return live_tokens_->load();
  }

 private:
  std::string root_;
  std::unique_ptr<td::actor::Scheduler> scheduler_;
  std::shared_ptr<std::atomic<int>> live_tokens_;
  td::actor::ActorOwn<Manager> manager_;
  std::vector<td::actor::ActorOwn<FakeOverlays>> overlays_;
  std::vector<td::actor::ActorOwn<FakeExtClient>> clients_;
};

const overlay::OverlayIdShort k_overlay{fill(0x33)};
const adnl::AdnlNodeIdShort k_local = node_id(0x44);

// The peer to download from: named for the overlay path, chosen by the
// external client otherwise.
adnl::AdnlNodeIdShort peer_for(Path path) {
  return path == Path::overlay ? k_server : adnl::AdnlNodeIdShort::zero();
}

template <class T>
void require_refusal_is_retryable(Harness &h, const std::shared_ptr<Outcome<T>> &outcome, td::Timestamp started,
                                  double operation_timeout, const std::string &what) {
  h.wait_until([&] { return outcome->done(); }, what + ": no result");
  std::unique_lock lock(outcome->mutex);
  require_error(*outcome->result, ErrorCode::notready, what + ": a refusal must end in notready");
  // Well within the requester's own timeout: the refusal was answered, not
  // waited out.
  require(outcome->at.at() - started.at() < operation_timeout / 4,
          what + ": the refusal took most of the requester's timeout");
}

void download_block_full(Harness &h, Path path) {
  auto server = std::make_shared<Server>();
  auto data = block_bytes(0x5a);
  auto id = block_with_data(basechainId, 7, data);
  auto query = create_serialize_tl_object<tos_api::tosNode_downloadBlockFull>(create_tl_block_id(id));
  server->answer(tos_api::tosNode_downloadBlockFull::ID,
                 create_serialize_tl_object<tos_api::tosNode_dataFull>(create_tl_block_id(id), td::BufferSlice("proof"),
                                                                       data.clone(), false));
  auto [overlays, client] = h.transport(server, path);
  const double timeout = 10.0;
  std::string what = std::string("downloadBlockFull over the ") + path_name(path);

  server->exhaust(query);
  auto refused = std::make_shared<Outcome<ReceivedBlock>>();
  auto started = td::Timestamp::now();
  h.run([&] {
    td::actor::create_actor<DownloadBlockNew>("download", id, k_local, k_overlay, peer_for(path), 1,
                                              td::Timestamp::in(timeout), h.manager(), overlays,
                                              td::actor::ActorId<adnl::Adnl>{}, client, refused->promise(refused))
        .release();
  });
  require_refusal_is_retryable(h, refused, started, timeout, what);
  require(server->answered_refusals() == 1, what + ": the refusal was not answered");
  h.wait_until([&] { return h.live_tokens() == 0; }, what + ": the download token was not given back", 5.0);

  server->next_window();
  auto retried = std::make_shared<Outcome<ReceivedBlock>>();
  h.run([&] {
    td::actor::create_actor<DownloadBlockNew>("download", id, k_local, k_overlay, peer_for(path), 1,
                                              td::Timestamp::in(timeout), h.manager(), overlays,
                                              td::actor::ActorId<adnl::Adnl>{}, client, retried->promise(retried))
        .release();
  });
  h.wait_until([&] { return retried->done(); }, what + ": retry has no result");
  require_ok(*retried->result, what + ": retry failed");
  require(retried->result->ok().data.as_slice() == data.as_slice(), what + ": retry returned other data");
  h.wait_until([&] { return h.live_tokens() == 0; }, what + ": token kept after the retry", 5.0);
  std::printf("  ok: %s\n", what.c_str());
}

void download_next_blocks(Harness &h, Path path, bool allow_many) {
  auto server = std::make_shared<Server>();
  auto prev_data = block_bytes(0x10);
  auto prev = block_with_data(masterchainId, 10, prev_data);
  auto next_data = block_bytes(0x11);
  auto next = block_with_data(masterchainId, 11, next_data);
  auto full = [&] {
    return create_tl_object<tos_api::tosNode_dataFull>(create_tl_block_id(next), td::BufferSlice("proof"),
                                                       next_data.clone(), false);
  };
  td::BufferSlice query;
  td::int32 type;
  if (allow_many) {
    type = tos_api::tosNode_downloadNextBlocksFull::ID;
    query = create_serialize_tl_object<tos_api::tosNode_downloadNextBlocksFull>(create_tl_block_id(prev), 10);
    std::vector<tos_api::object_ptr<tos_api::tosNode_DataFull>> blocks;
    blocks.push_back(full());
    server->answer(type, create_serialize_tl_object<tos_api::tosNode_nextBlocksFull>(std::move(blocks)));
  } else {
    type = tos_api::tosNode_downloadNextBlockFull::ID;
    query = create_serialize_tl_object<tos_api::tosNode_downloadNextBlockFull>(create_tl_block_id(prev));
    server->answer(type, serialize_tl_object(full(), true));
  }
  auto [overlays, client] = h.transport(server, path);
  std::string what =
      std::string(allow_many ? "downloadNextBlocksFull" : "downloadNextBlockFull") + " over the " + path_name(path);

  server->exhaust(query);
  auto refused = std::make_shared<Outcome<BlockHandle>>();
  auto started = td::Timestamp::now();
  h.run([&] {
    td::actor::create_actor<DownloadNextBlocks>("next", k_local, k_overlay, create_empty_block_handle(prev),
                                                peer_for(path), 1, allow_many, h.manager(), overlays, client,
                                                refused->promise(refused))
        .release();
  });
  // This download has no deadline of its own; its query is bounded at 5 s.
  require_refusal_is_retryable(h, refused, started, 5.0, what);
  require(server->answered_refusals() == 1, what + ": the refusal was not answered");

  server->next_window();
  auto retried = std::make_shared<Outcome<BlockHandle>>();
  h.run([&] {
    td::actor::create_actor<DownloadNextBlocks>("next", k_local, k_overlay, create_empty_block_handle(prev),
                                                peer_for(path), 1, allow_many, h.manager(), overlays, client,
                                                retried->promise(retried))
        .release();
  });
  h.wait_until([&] { return retried->done(); }, what + ": retry has no result");
  require_ok(*retried->result, what + ": retry failed");
  require(retried->result->ok()->id() == next, what + ": retry downloaded another block");
  std::printf("  ok: %s\n", what.c_str());
}

// Use the production shard actor and downloader with two fixed neighbours.
// Disable periodic discovery and pings so neither can change their rank.
class ArchiveShard : public FullNodeShardImpl {
 public:
  ArchiveShard(td::actor::ActorId<overlay::Overlays> overlays, td::actor::ActorId<ValidatorManagerInterface> manager)
      : FullNodeShardImpl(ShardIdFull{masterchainId}, {}, k_local, {}, {}, nullptr, nullptr, {}, {}, overlays, manager,
                          {}, {}, false, false) {
  }

  void download_archive(BlockSeqno seqno, ShardIdFull shard, ArchiveDownloadDir dir, td::Timestamp timeout,
                        td::uint32 window, bool speculative, td::Promise<std::string> promise) {
    download_route().download_archive(seqno, shard, std::move(dir), timeout, window, speculative, std::move(promise));
  }

  void start_up() override {
    const auto alternate = node_id(0x33);
    download_route().got_neighbours({k_server, alternate});
    // Only k_server can win the normal weighted draw, even on the second
    // call: a notready answer is a transport success, not a rank penalty.
    for (int i = 0; i < 100; ++i) {
      download_route().update_neighbour_stats(alternate, 0, false);
    }
  }
};

class ColdArchiveShard final : public ArchiveShard {
 public:
  using ArchiveShard::ArchiveShard;
  void start_up() override {
  }
};

// Exercise the archive actor via overlay query dispatch with two deterministic server
// doubles. Let the backup finish the metadata probe first.
void parallel_archive(Harness &h, bool all_missing, bool failed_primary, bool different_layout,
                      bool interrupted = false) {
  auto first = std::make_shared<Server>();
  auto second = std::make_shared<Server>();
  const auto backup_id = failed_primary ? 456 : 123;
  for (const auto &peer : {first, second}) {
    peer->answer(tos_api::tosNode_getArchiveInfo::ID,
                 all_missing
                     ? create_serialize_tl_object<tos_api::tosNode_archiveNotFound>()
                     : create_serialize_tl_object<tos_api::tosNode_archiveInfo>(peer == second ? backup_id : 123));
  }
  std::string bytes(interrupted ? DownloadArchiveSlice::slice_size() : 512 << 10, 'x');
  bytes += "suffix";
  if (!all_missing) {
    first->hold(tos_api::tosNode_getArchiveInfo::ID);
  }
  if (!failed_primary) {
    first->archive_bytes(bytes, interrupted);
  }
  auto other = bytes;
  if (different_layout) {
    // Same ID, length and 4 KiB seam. A join would match neither source.
    other.front() = 'y';
    other.back() = 'z';
  }
  second->archive_bytes(other, false, backup_id);
  auto overlays = h.transport(first, Path::overlay, second).first;
  td::actor::ActorOwn<ColdArchiveShard> shard;
  auto outcome = std::make_shared<Outcome<std::string>>();
  auto start = td::Timestamp::now();
  h.run([&] {
    shard = td::actor::create_actor<ColdArchiveShard>("parallel-archive", overlays, h.manager());
    td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, 100, ShardIdFull{masterchainId}, h.root(),
                            td::Timestamp::in(10), 4u, true, outcome->promise(outcome));
  });
  if (all_missing) {
    require_refusal_is_retryable(h, outcome, start, 10, "both archive peers missing");
    require(first->sent().size() == 1 && second->sent().size() == 1, "did not probe both peers");
  } else {
    h.wait_until([&] { return first->held() == 1 && second->sent().size() == 1; }, "missing metadata probes", 2);
    h.run([&] { first->answer_archive_info(); });
    h.wait_until([&] { return outcome->done(); }, "parallel transfer did not finish");
    std::unique_lock lock(outcome->mutex);
    if (interrupted) {
      // The query for the archive, its first slice, and the second slice with its two retries.
      require(outcome->result->is_error() && first->sent().size() == 5 && second->sent().size() == 1,
              "resumed a partial download from another package");
    } else {
      require(outcome->result->is_ok(), "single-source recovery failed");
      std::ifstream in(outcome->result->ok(), std::ios::binary);
      std::string file((std::istreambuf_iterator<char>(in)), {});
      require(file == (failed_primary ? other : bytes), "incorrect archive after out-of-order transfer");
      require(first->sent().size() == 2 && second->sent().size() == (failed_primary ? 2u : 1u),
              "unexpected archive provider switch");
    }
  }
  h.run([&] { shard.reset(); });
}

void retry_archive_provider(Harness &h, bool unreadable, bool predicted = false) {
  auto first = std::make_shared<Server>();
  auto second = std::make_shared<Server>();
  for (auto &peer : {first, second}) {
    peer->answer(predicted ? tos_api::tosNode_getShardArchiveInfo::ID : tos_api::tosNode_getArchiveInfo::ID,
                 create_serialize_tl_object<tos_api::tosNode_archiveInfo>(123));
  }
  if (unreadable) {
    first->archive_bytes("broken");
  }
  second->archive_bytes("healthy");
  auto overlays = h.transport(first, Path::overlay, second).first;
  td::actor::ActorOwn<ArchiveShard> shard;
  h.run([&] { shard = td::actor::create_actor<ArchiveShard>("retry-source", overlays, h.manager()); });
  for (int i = 0; i < 2; i++) {
    first->next_window();
    second->next_window();
    auto result = std::make_shared<Outcome<std::string>>();
    h.run([&] {
      td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, 100,
                              predicted ? ShardIdFull{basechainId, shardIdAll} : ShardIdFull{masterchainId}, h.root(),
                              td::Timestamp::in(10), 4u, predicted, result->promise(result));
    });
    h.wait_until([&] { return result->done(); }, "archive demand stalled");
    std::unique_lock lock(result->mutex);
    if (!i && !unreadable) {
      require(result->result->is_error() && first->sent().size() == 2, "expected first slice to fail");
      continue;
    }
    require(result->result->is_ok(), "retry kept failing archive provider");
    std::ifstream in(result->result->ok(), std::ios::binary);
    std::string file((std::istreambuf_iterator<char>(in)), {});
    require(file == (i ? "healthy" : "broken"), "retry repeated unreadable archive");
  }
  h.run([&] { shard.reset(); });
}

#if defined(__linux__)
void live_archive_shutdown(Harness &h) {
  namespace fs = std::filesystem;
  auto server = std::make_shared<Server>();
  server->answer(tos_api::tosNode_getArchiveInfo::ID, create_serialize_tl_object<tos_api::tosNode_archiveInfo>(321));
  server->archive_bytes(std::string(DownloadArchiveSlice::slice_size(), 'x'), false, 321);
  server->hold_archive_tail();
  auto overlays = h.transport(server, Path::overlay).first;
  auto owner = std::make_shared<ArchiveSession>();
  require(owner->start(h.root(), true), "session did not start");
  const auto path = owner->path();
  auto result = std::make_shared<Outcome<std::string>>();
  td::actor::ActorOwn<ColdArchiveShard> shard;
  h.run([&] {
    shard = td::actor::create_actor<ColdArchiveShard>("live-archive", overlays, h.manager());
    td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, 200, ShardIdFull{masterchainId},
                            ArchiveDownloadDir{path, owner}, td::Timestamp::in(10), 4u, true, result->promise(result));
  });
  h.wait_until([&] { return server->held() == 1; }, "did not hold second archive read");
  require(!fs::is_empty(path), "first write missing");
  auto file = fs::directory_iterator(path)->path();
  require(fs::file_size(file) == DownloadArchiveSlice::slice_size(), "first write incomplete");
  const auto orphan = fs::path(path) / (file.filename() == "tmpXXXXzz1234" ? "tmpXXXXzz1235" : "tmpXXXXzz1234");
  std::ofstream(orphan) << "orphan";
  require(fs::exists(orphan), "orphan marker missing");
  owner.reset();
  require(fs::exists(file), "manager shutdown swept an active download");
  ArchiveSession contender;
  require(!contender.start(h.root(), true), "manager shutdown released a live directory lock");
  h.run([&] { server->release_held(); });
  h.wait_until([&] { return result->done(); }, "live transfer did not settle");
  require(result->result->is_error(), "held timeout should abort");
  // Check teardown before a new session's startup sweep can hide a leak.
  h.wait_until([&] { return fs::is_empty(path); }, "last writer did not release the workspace");
  h.wait_until([&] { return contender.start(h.root(), true); }, "session not released after abort");
  require(fs::is_empty(path), "leftover after abort");
  h.run([&] { shard.reset(); });
}
#endif

// Try an unused supplier after the backup probe times out and the primary
// fails during either metadata lookup or transfer. Neither reported missing history.
void exhausted_archive_probes(Harness &h, bool base, bool primary_responds = false) {
  auto first = std::make_shared<Server>();
  auto second = std::make_shared<Server>();
  auto third = std::make_shared<Server>();
  const auto query = base ? tos_api::tosNode_getShardArchiveInfo::ID : tos_api::tosNode_getArchiveInfo::ID;
  first->hold(query);
  second->hold(query);
  third->answer(query, create_serialize_tl_object<tos_api::tosNode_archiveInfo>(321));
  third->archive_bytes("available", false, 321);
  auto overlays = h.transport(first, Path::overlay, second, third).first;
  td::actor::ActorOwn<ColdArchiveShard> shard;
  h.run([&] { shard = td::actor::create_actor<ColdArchiveShard>("probe-retry", overlays, h.manager()); });
  auto request = [&](BlockSeqno height, bool speculative) {
    for (auto &peer : {first, second, third}) {
      peer->next_window();
    }
    auto result = std::make_shared<Outcome<std::string>>();
    h.run([&] {
      td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, height,
                              base ? ShardIdFull{basechainId, shardIdAll} : ShardIdFull{masterchainId}, h.root(),
                              td::Timestamp::in(10), 4u, speculative, result->promise(result));
    });
    return result;
  };
  auto initial = request(200, base);
  h.wait_until([&] { return first->held() && second->held(); }, "two probes not dispatched");
  h.run([&] {
    second->release_held();
    if (primary_responds) {
      first->answer_archive_info();
    } else {
      first->release_held();
    }
  });
  h.wait_until([&] { return initial->done(); }, "first archive attempt did not settle");
  require(initial->result->is_error(), "first attempt should fail");
  require(first->sent().size() == (primary_responds ? 2u : 1u), "unexpected primary data attempt");
  auto retry = request(200, false);
  h.wait_until([&] { return first->held() || second->held() || retry->done(); }, "retry stalled");
  require(!first->held() && !second->held(), "retry repeated a timed-out probe before trying third peer");
  require(retry->result->is_ok() && third->sent().size() == 2, "unused archive peer did not deliver");
  // All three have had a turn. Existing providers remain eligible.
  auto next = request(200, false);
  h.wait_until([&] { return first->held() || second->held() || next->done(); }, "no retry after exhaustion");
  require(first->held() == 1 && !second->held(), "exhaustion did not rotate back to first peer");
  h.run([&] { first->release_held(); });
  h.wait_until([&] { return next->done(); }, "final timeout did not settle");
  h.run([&] { shard.reset(); });
}

void promoted_archive_provider(Harness &h, bool late) {
  auto first = std::make_shared<Server>();
  auto second = std::make_shared<Server>();
  auto third = std::make_shared<Server>();
  first->hold(tos_api::tosNode_getShardArchiveInfo::ID);
  for (auto &peer : {second, third}) {
    peer->answer(tos_api::tosNode_getShardArchiveInfo::ID,
                 create_serialize_tl_object<tos_api::tosNode_archiveInfo>(123));
  }
  third->archive_bytes("healthy");
  auto overlays = h.transport(first, Path::overlay, second, third).first;
  td::actor::ActorOwn<ColdArchiveShard> shard;
  h.run([&] { shard = td::actor::create_actor<ColdArchiveShard>("promoted-source", overlays, h.manager()); });
  auto request = [&] {
    for (auto &peer : {first, second, third}) {
      peer->next_window();
    }
    auto result = std::make_shared<Outcome<std::string>>();
    h.run([&] {
      td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, 100, ShardIdFull{basechainId, shardIdAll},
                              h.root(), td::Timestamp::in(10), 4u, false, result->promise(result));
    });
    return result;
  };
  auto old = request();
  h.wait_until([&] { return first->held() == 1 && second->sent().size() == 1; }, "metadata probe missing");
  auto expect = [&](auto result, bool success) {
    h.wait_until([&] { return result->done(); }, "promoted source stalled");
    std::unique_lock lock(result->mutex);
    require(result->result->is_ok() == success, "retry failed to advance past promoted source");
  };
  if (late) {
    expect(request(), false);
    expect(request(), true);
    second->next_window();
  }
  h.run([&] { first->release_held(); });
  expect(old, false);
  require(second->sent().size() == (late ? 4u : 2u), "promoted provider never attempted its slice");
  auto retry = request();
  if (late) {
    h.wait_until([&] { return first->held() || retry->done(); }, "no retry after stale promotion");
    require(first->held() == 1, "late promotion overwrote a newer cursor");
    h.run([&] { first->release_held(); });
    expect(retry, false);
    // If the old promotion had refreshed the second peer, the third would
    // wrongly be oldest now. Verify both positions in the rotation.
    expect(request(), false);
    require(second->sent().size() == 6, "late promotion reordered newer attempts");
  } else {
    expect(retry, true);
    require(third->sent().size() == 2, "third provider was not used");
  }
  h.run([&] { shard.reset(); });
}

void four_split_archives(Harness &h) {
  auto server = std::make_shared<Server>();
  server->hold(tos_api::tosNode_getShardArchiveInfo::ID);
  server->archive_bytes("shard");
  auto overlays = h.transport(server, Path::overlay).first;
  td::actor::ActorOwn<ColdArchiveShard> shard;
  h.run([&] { shard = td::actor::create_actor<ColdArchiveShard>("split-demand", overlays, h.manager()); });
  std::vector<std::shared_ptr<Outcome<std::string>>> results;
  for (unsigned i = 0; i < 4; ++i) {
    server->next_window();
    auto result = results.emplace_back(std::make_shared<Outcome<std::string>>());
    h.run([&] {
      auto prefix = ShardIdFull{basechainId, (2ULL * i + 1) << 61};
      td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, 100, prefix, h.root(),
                              td::Timestamp::in(10), 4u, false, result->promise(result));
    });
    h.wait_until([&] { return server->held() > i || result->done(); }, "missing split probe");
    require(!result->done(), "parallel lease rejected split demand");
  }
  for (auto &result : results) {
    server->next_window();
    h.run([&] { server->answer_archive_info(); });
    h.wait_until([&] { return result->done(); }, "split archive stalled");
    require_ok(*result->result, "split archive not delivered");
  }
  h.run([&] { shard.reset(); });
}

void cold_archive_history(Harness &h) {
  auto first = std::make_shared<Server>();
  auto second = std::make_shared<Server>();
  first->answer(tos_api::tosNode_getArchiveInfo::ID, create_serialize_tl_object<tos_api::tosNode_archiveNotFound>());
  second->answer(tos_api::tosNode_getArchiveInfo::ID, create_serialize_tl_object<tos_api::tosNode_archiveInfo>(123));
  first->answer(tos_api::tosNode_getShardArchiveInfo::ID,
                create_serialize_tl_object<tos_api::tosNode_archiveInfo>(456));
  second->answer(tos_api::tosNode_getShardArchiveInfo::ID,
                 create_serialize_tl_object<tos_api::tosNode_archiveNotFound>());
  first->archive_bytes("base");
  second->archive_bytes("master");
  auto overlays = h.transport(first, Path::overlay, second).first;
  td::actor::ActorOwn<ColdArchiveShard> shard;
  h.run([&] { shard = td::actor::create_actor<ColdArchiveShard>("cold-history", overlays, h.manager()); });
  auto request = [&](BlockSeqno seqno, ShardIdFull prefix) {
    first->next_window();
    second->next_window();
    auto result = std::make_shared<Outcome<std::string>>();
    h.run([&] {
      td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, seqno, prefix, h.root(),
                              td::Timestamp::in(10), 4u, false, result->promise(result));
    });
    h.wait_until([&] { return result->done(); }, "cold archive request stalled");
    std::unique_lock lock(result->mutex);
    require(result->result->is_ok(), "cold archive not delivered");
  };
  for (BlockSeqno seqno : {100, 200}) {
    request(seqno, ShardIdFull{masterchainId});
    request(seqno, ShardIdFull{basechainId, shardIdAll});
  }
  require(first->sent().size() == 5 && second->sent().size() == 5, "cold peer feedback lost between chains");
  h.run([&] { shard.reset(); });
}

void archive_retry_round_trip(Harness &h) {
  auto first = std::make_shared<Server>();
  auto second = std::make_shared<Server>();
  for (const auto &peer : {first, second}) {
    peer->answer(tos_api::tosNode_getArchiveInfo::ID, create_serialize_tl_object<tos_api::tosNode_archiveNotFound>());
  }
  auto overlays = h.transport(first, Path::overlay, second).first;
  td::actor::ActorOwn<ArchiveShard> shard;
  h.run([&] { shard = td::actor::create_actor<ArchiveShard>("archive-shard", overlays, h.manager()); });
  auto request = [&] {
    auto outcome = std::make_shared<Outcome<std::string>>();
    auto start = td::Timestamp::now();
    h.run([&] {
      td::actor::send_closure(shard.get(), &ArchiveShard::download_archive, 100, ShardIdFull{masterchainId}, h.root(),
                              td::Timestamp::in(10), 0u, false, outcome->promise(outcome));
    });
    require_refusal_is_retryable(h, outcome, start, 10, "archive round trip");
  };
  request();
  require(first->sent().size() == 1 && second->sent().empty(), "unexpected initial archive peer");
  request();
  require(first->sent().size() == 1 && second->sent().size() == 1,
          "shard retried the peer reporting a missing archive");
  h.run([&] { shard.reset(); });
}

// The legacy archive importer can return partial progress and repeat the
// masterchain request after a shard is missing. Exercise the actual chooser.
void archive_retry_selection() {
  const auto other = node_id(0x33);
  std::map<adnl::AdnlNodeIdShort, Neighbour> peers;
  auto &short_lived = peers.try_emplace(k_server, k_server).first->second;
  auto &archive = peers.try_emplace(other, other).first->second;
  const auto now = td::Timestamp::now();
  const auto until = td::Timestamp::in(30.0, now);
  const ShardIdFull shard{masterchainId};
  short_lived.archive_miss = Neighbour::ArchiveMiss{shard, 100, until};
  // Give the archive peer low rank, so the normal weighted chooser
  // deterministically selects the peer that just reported the gap.
  archive.unreliability = 100;
  auto pick = [&](BlockSeqno seq, ShardIdFull prefix, td::Timestamp when) {
    DownloadRoute::ArchiveRequest request{prefix, seq, when};
    return DownloadRoute::select_neighbour(peers, 0, 0, &request).adnl_id;
  };
  require(pick(100, shard, now) == other, "archive retry chose the peer reporting a missing package");
  require(pick(101, shard, now) == other, "next legacy slice forgot the recent retention gap");
  require(pick(99, shard, now) == k_server, "earlier ranges are independent");
  require(pick(4196, shard, now) == k_server, "distant archives must be selectable");
  require(pick(100, ShardIdFull{0}, now) == k_server, "unrelated shard suppressed");
  require(pick(100, shard, until) == k_server, "expired gap still suppressed");
  require(DownloadRoute::select_neighbour(peers, 0, 0, nullptr).adnl_id == k_server,
          "archive miss affects live traffic");
  archive.archive_miss = short_lived.archive_miss;
  require(pick(100, shard, now) == k_server, "all-missing fallback lost the normal peer set");
  peers.erase(other);
  require(pick(100, shard, now) == k_server, "single archive source suppressed");
  peers.clear();
  require(pick(100, shard, now).is_zero(), "empty neighbour set lost discovery fallback");
}

void archive_not_found(Harness &h, Path path) {
  auto server = std::make_shared<Server>();
  server->answer(tos_api::tosNode_getArchiveInfo::ID, create_serialize_tl_object<tos_api::tosNode_archiveNotFound>());
  auto [overlays, client] = h.transport(server, path);
  auto outcome = std::make_shared<Outcome<std::string>>();
  auto misses = std::make_shared<std::atomic<int>>(0);
  auto start = td::Timestamp::now();
  h.run([&] {
    td::actor::create_actor<DownloadArchiveSlice>(
        "archive", 100, ShardIdFull{masterchainId}, h.root(), k_local, k_overlay, peer_for(path), td::Timestamp::in(10),
        h.manager(), overlays, td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome),
        [misses] { ++*misses; }, DownloadArchiveSlice::Plan{})
        .release();
  });
  require_refusal_is_retryable(h, outcome, start, 10, "missing archive");
  require(misses->load() == (path == Path::overlay ? 1 : 0), "archive miss did not match the queried overlay peer");
}

// The next-blocks query a neighbour gets, by what this node knows of it. Nothing
// of its version is known until a capabilities reply arrives.
void next_blocks_request_size() {
  auto caps = [](td::int32 major, td::int32 minor) { return tos_api::tosNode_capabilities(major, minor, 0); };
  {
    Neighbour unknown{k_server};
    require(unknown.request_many(), "a neighbour of unknown version is not asked for a batch");
    // A neighbour this node has none of yet: the download picks a random peer,
    // whose reply no entry remembers, so it is asked for one block.
    require(!Neighbour::zero.request_many(), "a download without a chosen neighbour is asked for a batch");
    Neighbour zero_after_batch{adnl::AdnlNodeIdShort::zero()};
    zero_after_batch.note_next_blocks_reply(true, NextBlocksReply::answered);
    require(!zero_after_batch.request_many(), "a neighbour with no peer is asked for a batch after an answer");
  }
  {
    Neighbour old{k_server};
    auto c = caps(3, 1);
    old.got_capabilities(c, 0.1);
    require(!old.request_many(), "a neighbour at 3.1 is asked for a batch");
    auto older = caps(2, 9);
    old.got_capabilities(older, 0.1);
    require(!old.request_many(), "a neighbour at 2.9 is asked for a batch");
  }
  {
    Neighbour current{k_server};
    auto c = caps(3, 2);
    current.got_capabilities(c, 0.1);
    require(current.request_many(), "a neighbour at 3.2 is not asked for a batch");
    // A known version decides, whatever a lost batch query suggested.
    current.note_next_blocks_reply(true, NextBlocksReply::none);
    current.note_next_blocks_reply(false, NextBlocksReply::answered);
    require(current.request_many(), "a neighbour at 3.2 lost the batch over one lost query");
  }
  {
    // A lost batch query, then a lost single query: the path failed, not the
    // query, so the batch is tried again.
    Neighbour lossy{k_server};
    lossy.note_next_blocks_reply(true, NextBlocksReply::none);
    require(!lossy.request_many(), "a lost batch query is not compared with a single one");
    lossy.note_next_blocks_reply(false, NextBlocksReply::none);
    require(lossy.request_many(), "a path that loses both queries stopped the batch");
  }
  {
    // A reply that is not a batch refuses it at once.
    Neighbour odd{k_server};
    odd.note_next_blocks_reply(true, NextBlocksReply::malformed);
    require(!odd.request_many(), "a neighbour that answered the batch query with something else is asked again");
  }
  {
    Neighbour good{k_server};
    good.note_next_blocks_reply(true, NextBlocksReply::answered);
    require(good.request_many(), "an answered batch query stopped the batch");
    const auto lost = td::Timestamp::at(1000.0);
    const auto retry = td::Timestamp::in(Neighbour::kBatchRetrySeconds, lost);
    good.note_next_blocks_reply(true, NextBlocksReply::none, lost);
    require(!good.request_many(lost), "a lost batch did not temporarily fall back to single blocks");
    for (int i = 0; i < 100; ++i) {
      good.note_next_blocks_reply(false, NextBlocksReply::answered, td::Timestamp::in(1.0, lost));
    }
    require(!good.request_many(td::Timestamp::in(-0.001, retry)), "retried a batch before the backoff expired");
    require(good.request_many(retry), "single-block replies suppressed a previously successful batch indefinitely");
    good.note_next_blocks_reply(true, NextBlocksReply::answered, retry);
    require(good.request_many(retry), "a successful retry did not resume batching");
  }
  std::printf("  ok: next-blocks request size\n");
}

// Exercise the shard's choice of query against a master that only answers singles.
void next_blocks_from_external_master(Harness &h) {
  auto server = std::make_shared<Server>();
  auto prev = block_with_data(masterchainId, 60, block_bytes(0x60));
  auto data = block_bytes(0x61);
  auto next = block_with_data(masterchainId, 61, data);
  server->answer(tos_api::tosNode_downloadNextBlockFull::ID,
                 create_serialize_tl_object<tos_api::tosNode_dataFull>(
                     create_tl_block_id(next), td::BufferSlice("proof"), std::move(data), false));
  auto client = h.transport(server, Path::ext_client).second;
  auto overlays = h.transport(server, Path::overlay).first;
  auto downloaded = std::make_shared<Outcome<BlockHandle>>();
  td::actor::ActorOwn<FullNodeShard> shard;
  h.run([&] {
    shard = FullNodeShard::create(ShardIdFull{masterchainId, shardIdAll}, PublicKeyHash::zero(), k_local, fill(0),
                                  FullNodeOptions{}, {}, {}, {}, {}, overlays, h.manager(), client, {}, true, false);
    auto impl = td::actor::actor_dynamic_cast<FullNodeShardImpl>(shard.get());
    td::actor::send_closure(impl, &FullNodeShardImpl::with_route, [=](td::Result<DownloadRoute *> route) {
      route.move_as_ok()->download_next_blocks(create_empty_block_handle(prev), downloaded->promise(downloaded));
    });
  });
  h.wait_until([&] { return downloaded->done(); }, "external master download did not finish");
  auto sent = server->sent();
  require(
      sent.size() == 1 && sent[0].path == Path::ext_client && sent[0].id == tos_api::tosNode_downloadNextBlockFull::ID,
      "the shard did not send a single-block request to the external master");
  require_ok(*downloaded->result, "external master download failed");
  require(downloaded->result->ok()->id() == next, "external master download returned the wrong next block");
  h.run([&] { shard.reset(); });
  std::printf("  ok: next blocks from a single-block external master\n");
}

// A capabilities reply later than the ping's liveness bound still records the
// version, while the ping counts as failed for the neighbour's reliability.
void late_capabilities_reply() {
  require(Neighbour::kPingVersionSeconds > Neighbour::kPingLivenessSeconds,
          "the version is not awaited longer than a live ping");
  {
    Neighbour late{k_server};
    auto c = tos_api::tosNode_capabilities(3, 2, 0);
    late.got_capabilities(c, 3.0);
    require(late.version_known, "a late capabilities reply did not record the version");
    require(late.version() == std::make_pair<td::uint32, td::uint32>(3, 2), "a late reply recorded another version");
    require(late.unreliability == 1.0, "a late capabilities reply did not count as a failed ping");
    require(late.roundtrip == 0.0, "a late capabilities reply changed the roundtrip");
  }
  {
    // A refused batch, then the version: the version decides.
    Neighbour refused{k_server};
    refused.note_next_blocks_reply(true, NextBlocksReply::none);
    refused.note_next_blocks_reply(false, NextBlocksReply::answered);
    require(!refused.request_many(), "a refused batch is asked again");
    auto c = tos_api::tosNode_capabilities(3, 2, 0);
    refused.got_capabilities(c, 4.0);
    require(refused.request_many(), "a late reply at 3.2 did not restore the batch");
  }
  {
    Neighbour prompt{k_server};
    prompt.unreliability = 2.0;
    auto c = tos_api::tosNode_capabilities(3, 2, 0);
    prompt.got_capabilities(c, 0.5);
    require(prompt.version_known, "a prompt capabilities reply did not record the version");
    require(prompt.unreliability == 1.0, "a prompt capabilities reply did not count as a successful ping");
  }
  std::printf("  ok: late capabilities reply\n");
}

// A peer that does not know the batch query: an unknown query is never answered,
// so it answers the single-block query and leaves the batch unanswered. The
// requester's neighbour policy, told how the peer replied to each real download,
// asks for a batch while the version is unknown, compares with one block, and
// then keeps to single blocks; a peer that knows both keeps getting batches.
void next_blocks_from_old_peer(Harness &h, bool knows_batch) {
  auto server = std::make_shared<Server>();
  auto prev_data = block_bytes(0x60);
  auto prev = block_with_data(masterchainId, 60, prev_data);
  auto next_data = block_bytes(0x61);
  auto next = block_with_data(masterchainId, 61, next_data);
  auto full = [&] {
    return create_tl_object<tos_api::tosNode_dataFull>(create_tl_block_id(next), td::BufferSlice("proof"),
                                                       next_data.clone(), false);
  };
  server->answer(tos_api::tosNode_downloadNextBlockFull::ID, serialize_tl_object(full(), true));
  if (knows_batch) {
    std::vector<tos_api::object_ptr<tos_api::tosNode_DataFull>> blocks;
    blocks.push_back(full());
    server->answer(tos_api::tosNode_downloadNextBlocksFull::ID,
                   create_serialize_tl_object<tos_api::tosNode_nextBlocksFull>(std::move(blocks)));
  }
  auto [overlays, client] = h.transport(server, Path::overlay);
  std::string what = knows_batch ? "a peer that knows the batch query" : "a peer that does not know the batch query";

  Neighbour peer{k_server};
  std::vector<bool> asked_many;
  std::vector<NextBlocksReply> replies;
  std::vector<bool> downloaded;
  for (int round = 0; round < 3; round++) {
    // A fresh admission window each round, so capacity never refuses a query.
    server->next_window();
    bool many = peer.request_many();
    auto outcome = std::make_shared<Outcome<BlockHandle>>();
    auto reply = std::make_shared<Outcome<NextBlocksReply>>();
    h.run([&] {
      td::actor::create_actor<DownloadNextBlocks>("next", k_local, k_overlay, create_empty_block_handle(prev), k_server,
                                                  1, many, h.manager(), overlays, client, outcome->promise(outcome),
                                                  reply->promise(reply))
          .release();
    });
    h.wait_until([&] { return outcome->done() && reply->done(); }, what + ": a download has no result");
    require_ok(*reply->result, what + ": the reply was not reported");
    peer.note_next_blocks_reply(many, reply->result->ok());
    asked_many.push_back(many);
    replies.push_back(reply->result->ok());
    downloaded.push_back(outcome->result->is_ok() && outcome->result->ok()->id() == next);
  }
  auto ids = std::vector<td::int32>{};
  for (const auto &s : server->sent()) {
    ids.push_back(s.id);
  }
  require(asked_many[0], what + ": the first query to a neighbour of unknown version is not a batch");
  if (knows_batch) {
    require(asked_many[1] && asked_many[2], what + ": stopped asking for batches");
    require(ids == std::vector<td::int32>(3, tos_api::tosNode_downloadNextBlocksFull::ID),
            what + ": sent other queries than batches");
    for (int i = 0; i < 3; i++) {
      require(replies[i] == NextBlocksReply::answered, what + ": a batch reply was not reported as answered");
      require(downloaded[i], what + ": a batch did not download the next block");
    }
  } else {
    require(replies[0] == NextBlocksReply::none, what + ": an unanswered batch was not reported as unanswered");
    require(!downloaded[0], what + ": an unanswered batch downloaded a block");
    require(!asked_many[1] && !asked_many[2], what + ": kept asking for batches");
    require(ids == std::vector<td::int32>{tos_api::tosNode_downloadNextBlocksFull::ID,
                                          tos_api::tosNode_downloadNextBlockFull::ID,
                                          tos_api::tosNode_downloadNextBlockFull::ID},
            what + ": did not fall back to single blocks");
    require(replies[1] == NextBlocksReply::answered && replies[2] == NextBlocksReply::answered,
            what + ": a single-block reply was not reported as answered");
    require(downloaded[1] && downloaded[2], what + ": the single-block fallback did not download the next block");
    require(peer.next_blocks_batch == NextBlocksBatch::refused, what + ": the refusal was not recorded");
  }
  std::printf("  ok: next blocks from %s\n", what.c_str());
}

void download_proof(Harness &h, Path path, bool key_block) {
  auto server = std::make_shared<Server>();
  auto id = key_block ? block_with_data(masterchainId, 20, block_bytes(0x20))
                      : block_with_data(basechainId, 21, block_bytes(0x21));
  td::BufferSlice query;
  if (key_block) {
    query = create_serialize_tl_object<tos_api::tosNode_prepareKeyBlockProof>(create_tl_block_id(id), false);
    server->answer(tos_api::tosNode_prepareKeyBlockProof::ID,
                   create_serialize_tl_object<tos_api::tosNode_preparedProof>());
    server->answer(tos_api::tosNode_downloadKeyBlockProof::ID, td::BufferSlice("the proof"));
  } else {
    query = create_serialize_tl_object<tos_api::tosNode_prepareBlockProof>(create_tl_block_id(id), false);
    server->answer(tos_api::tosNode_prepareBlockProof::ID,
                   create_serialize_tl_object<tos_api::tosNode_preparedProof>());
    server->answer(tos_api::tosNode_downloadBlockProof::ID, td::BufferSlice("the proof"));
  }
  auto [overlays, client] = h.transport(server, path);
  const double timeout = 10.0;
  std::string what =
      std::string(key_block ? "prepareKeyBlockProof" : "prepareBlockProof") + " over the " + path_name(path);

  server->exhaust(query);
  auto refused = std::make_shared<Outcome<td::BufferSlice>>();
  auto started = td::Timestamp::now();
  auto start = [&](std::shared_ptr<Outcome<td::BufferSlice>> outcome) {
    h.run([&] {
      td::actor::create_actor<DownloadProof>("proof", id, false, key_block, k_local, k_overlay, peer_for(path), 1,
                                             td::Timestamp::in(timeout), h.manager(), overlays,
                                             td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome))
          .release();
    });
  };
  start(refused);
  require_refusal_is_retryable(h, refused, started, timeout, what);
  require(server->answered_refusals() == 1, what + ": the refusal was not answered");
  h.wait_until([&] { return h.live_tokens() == 0; }, what + ": the download token was not given back", 5.0);

  server->next_window();
  auto retried = std::make_shared<Outcome<td::BufferSlice>>();
  start(retried);
  h.wait_until([&] { return retried->done(); }, what + ": retry has no result");
  require_ok(*retried->result, what + ": retry failed");
  require(retried->result->ok().as_slice() == "the proof", what + ": retry returned another proof");
  h.wait_until([&] { return h.live_tokens() == 0; }, what + ": token kept after the retry", 5.0);
  std::printf("  ok: %s\n", what.c_str());
}

void download_state(Harness &h, Path path, bool zero_state) {
  auto server = std::make_shared<Server>();
  auto state = td::BufferSlice(std::string(1000, 's'));
  BlockIdExt id = zero_state ? BlockIdExt{basechainId, shardIdAll, 0, fill(0x30), fill(0x31)}
                             : BlockIdExt{basechainId, shardIdAll, 30, fill(0x32), fill(0x33)};
  BlockIdExt masterchain_id =
      zero_state ? BlockIdExt{} : BlockIdExt{masterchainId, shardIdAll, 40, fill(0x34), fill(0x35)};
  td::BufferSlice query;
  if (zero_state) {
    query = create_serialize_tl_object<tos_api::tosNode_prepareZeroState>(create_tl_block_id(id));
    server->answer(tos_api::tosNode_prepareZeroState::ID, create_serialize_tl_object<tos_api::tosNode_preparedState>());
    server->answer(tos_api::tosNode_downloadZeroState::ID, state.clone());
  } else {
    query = create_serialize_tl_object<tos_api::tosNode_preparePersistentState>(create_tl_block_id(id),
                                                                                create_tl_block_id(masterchain_id));
    server->answer(tos_api::tosNode_preparePersistentState::ID,
                   create_serialize_tl_object<tos_api::tosNode_preparedState>());
    server->answer(
        tos_api::tosNode_getPersistentStateSizeV2::ID,
        create_serialize_tl_object<tos_api::tosNode_persistentStateSize>(static_cast<td::int64>(state.size())));
    server->answer(tos_api::tosNode_downloadPersistentStateSliceV2::ID, state.clone());
  }
  auto [overlays, client] = h.transport(server, path);
  const double timeout = 10.0;
  std::string what =
      std::string(zero_state ? "prepareZeroState" : "preparePersistentState") + " over the " + path_name(path);

  server->exhaust(query);
  auto refused = std::make_shared<Outcome<DownloadedPersistentState>>();
  auto started = td::Timestamp::now();
  td::actor::ActorId<DownloadState> active;
  auto start = [&](std::shared_ptr<Outcome<DownloadedPersistentState>> outcome) {
    h.run([&] {
      active =
          td::actor::create_actor<DownloadState>("state", id, masterchain_id, UnsplitStateType{}, k_local, k_overlay,
                                                 peer_for(path), 1, td::Timestamp::in(timeout), h.manager(), overlays,
                                                 td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome))
              .release();
    });
  };
  start(refused);
  require_refusal_is_retryable(h, refused, started, timeout, what);
  require(server->answered_refusals() == 1, what + ": the refusal was not answered");

  server->next_window();
  auto retried = std::make_shared<Outcome<DownloadedPersistentState>>();
  start(retried);
  h.wait_until([&] { return retried->done(); }, what + ": retry has no result");
  require_ok(*retried->result, what + ": retry failed");
  if (!zero_state) {
    server->next_window();
    server->hold(tos_api::tosNode_downloadPersistentStateSliceV2::ID);
    auto silent = std::make_shared<Outcome<DownloadedPersistentState>>();
    server->clear_sent();
    start(silent);
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
      h.wait_until([&] { return server->held() == 1 || silent->done(); }, "slice attempt missing");
      require(server->held() == 1, "transient timeout discarded the slice");
      h.run([&] { server->release_held(); });
    }
    h.wait_until([&] { return silent->done(); }, "peer reselection blocked after repeated timeouts");
    require_error(*silent->result, ErrorCode::timeout, "slice retry exhaustion lost the transport error");
    require(server->sent().size() == 5, "expected prepare, size and three slice requests");

    server->next_window();
    server->clear_sent();
    auto cancelled = std::make_shared<Outcome<DownloadedPersistentState>>();
    start(cancelled);
    h.wait_until([&] { return server->held() == 1; }, "no pending slice before cancellation");
    h.run([&] { server->release_held(); });
    h.settle(0.1);
    require(!cancelled->done(), "slice timeout ended the download before cancellation");
    h.run([&] {
      td::actor::send_closure(active, &DownloadState::abort_query,
                              td::Status::Error(ErrorCode::cancelled, "cancel during backoff"));
    });
    h.wait_until([&] { return cancelled->done(); }, "cancelled download remained active");
    require_error(*cancelled->result, ErrorCode::cancelled, "cancellation lost during backoff");
    h.settle(1.1);
    require(server->sent().size() == 3, "cancelled download sent another slice request");
  }
  std::printf("  ok: %s\n", what.c_str());
}

// The ids of the queries a server received, in the order it received them.
std::vector<td::int32> sent_ids(const std::vector<Server::Sent> &sent) {
  std::vector<td::int32> ids;
  ids.reserve(sent.size());
  for (const auto &s : sent) {
    ids.push_back(s.id);
  }
  return ids;
}

// A download whose queries before the phase under test are answered and whose
// phase query is held: it must have sent exactly `expected`, in order, with
// the last one still held and each one bounded by the download's own
// deadline; it must give up with a timeout at that deadline and give its
// tokens back.
template <class T>
void require_phase_held(Harness &h, Server &server, const std::shared_ptr<Outcome<T>> &outcome, td::Timestamp deadline,
                        const std::vector<td::int32> &expected, Path path, const std::string &what) {
  const double tolerance = 1e-6;
  h.wait_until([&] { return outcome->done(); }, what + ": the download did not give up");
  auto sent = server.sent();
  require(sent_ids(sent) == expected, what + ": the download did not reach the phase under test (" +
                                          std::to_string(sent.size()) + " queries sent, " +
                                          std::to_string(expected.size()) + " expected)");
  require(server.held() == 1, what + ": the phase query is not the one held");
  for (const auto &s : sent) {
    require(s.path == path, what + ": a query took another path");
    require(s.deadline.at() <= deadline.at() + tolerance, what + ": a query outlives its download");
  }
  {
    std::unique_lock lock(outcome->mutex);
    require_error(*outcome->result, ErrorCode::timeout, what + ": the download did not time out");
  }
  h.wait_until([&] { return h.live_tokens() == 0; }, what + ": the download kept its token", 5.0);
  server.release_held();
}

void refused_listed_key(Harness &h, Path path, bool has_verified_prefix) {
  auto server = std::make_shared<Server>();
  const BlockSeqno start = path == Path::overlay ? 90 : 93;
  auto from = block_with_data(masterchainId, start, block_bytes(0x60));
  auto first_key = block_with_data(masterchainId, start + 1, block_bytes(0x61));
  auto refused_key = block_with_data(masterchainId, start + 2, block_bytes(0x62));
  std::vector<tos_api::object_ptr<tos_api::tosNode_blockIdExt>> listed;
  if (has_verified_prefix) {
    // Preparing and downloading the first proof spends the two medium
    // requests this source gets in the fixture's admission window.
    listed.push_back(create_tl_block_id(first_key));
  } else {
    server->exhaust(
        create_serialize_tl_object<tos_api::tosNode_prepareKeyBlockProof>(create_tl_block_id(refused_key), false));
  }
  listed.push_back(create_tl_block_id(refused_key));
  server->answer(tos_api::tosNode_getNextKeyBlockIds::ID,
                 create_serialize_tl_object<tos_api::tosNode_keyBlocks>(std::move(listed), false, false));
  server->answer(tos_api::tosNode_prepareKeyBlockProof::ID,
                 create_serialize_tl_object<tos_api::tosNode_preparedProof>());
  server->answer(tos_api::tosNode_downloadKeyBlockProof::ID, td::BufferSlice("the first key proof"));

  auto [overlays, client] = h.transport(server, path);
  auto outcome = std::make_shared<Outcome<std::vector<BlockIdExt>>>();
  h.run([&] {
    td::actor::create_actor<GetNextKeyBlocks>("key blocks", from, 8, k_local, k_overlay, peer_for(path), 1,
                                              td::Timestamp::in(2.5), h.manager(), overlays,
                                              td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome))
        .release();
  });
  h.wait_until([&] { return outcome->done(); }, "listed key proof refusal did not finish");
  require(server->answered_refusals() > 0, "the peer did not refuse a key proof for capacity");
  std::vector<td::int32> expected{tos_api::tosNode_getNextKeyBlockIds::ID};
  if (has_verified_prefix) {
    expected.push_back(tos_api::tosNode_prepareKeyBlockProof::ID);
    expected.push_back(tos_api::tosNode_downloadKeyBlockProof::ID);
    require(outcome->result->is_ok() && outcome->result->ok() == std::vector<BlockIdExt>{first_key},
            "listed key proof refusal did not return the verified prefix");
  } else {
    require_error(*outcome->result, ErrorCode::notready, "listed key proof lost the refusal");
  }
  expected.push_back(tos_api::tosNode_prepareKeyBlockProof::ID);
  require(sent_ids(server->sent()) == expected, "refused listed key proof was retried on the same peer");
}

// Each query a download sends is bounded by the download's own deadline, not
// only by the query's: on both paths, for the first query and every later
// phase. The token is given back when the download gives up, while the held
// transport query lives on until its own, capped, deadline.
void query_deadlines(Harness &h, Path path) {
  std::string where = std::string(" over the ") + path_name(path);
  const double tolerance = 1e-6;
  // Shorter than every query's own bound, so a query that is not capped by
  // the download outlives it.
  const double download_timeout = 0.8;

  {
    auto server = std::make_shared<Server>();
    auto id = block_with_data(basechainId, 50, block_bytes(0x50));
    server->hold(tos_api::tosNode_downloadBlockFull::ID);
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<ReceivedBlock>>();
    td::Timestamp deadline;
    h.run([&] {
      deadline = td::Timestamp::in(1.0);
      td::actor::create_actor<DownloadBlockNew>("download", id, k_local, k_overlay, peer_for(path), 1, deadline,
                                                h.manager(), overlays, td::actor::ActorId<adnl::Adnl>{}, client,
                                                outcome->promise(outcome))
          .release();
    });
    h.wait_until([&] { return server->held() == 1; }, "block query was not sent" + where);
    auto sent = server->sent();
    require(sent.size() == 1 && sent[0].path == path, "block query took another path" + where);
    require(sent[0].deadline.at() <= deadline.at() + tolerance,
            "block query outlives its download (15 s bound not capped)" + where);
    // The download gives up at its deadline and gives its token back, while
    // the transport still holds the query.
    h.wait_until([&] { return outcome->done(); }, "block download did not give up" + where);
    require_error(*outcome->result, ErrorCode::timeout, "block download did not time out" + where);
    h.wait_until([&] { return h.live_tokens() == 0; }, "block download kept its token" + where, 5.0);
    require(server->held() == 1, "the held query disappeared" + where);
    server->release_held();
  }

  {
    // Proof: the download after its preparation.
    auto server = std::make_shared<Server>();
    auto id = block_with_data(basechainId, 51, block_bytes(0x51));
    server->answer(tos_api::tosNode_prepareBlockProof::ID,
                   create_serialize_tl_object<tos_api::tosNode_preparedProof>());
    server->hold(tos_api::tosNode_downloadBlockProof::ID);
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<td::BufferSlice>>();
    td::Timestamp deadline;
    h.run([&] {
      deadline = td::Timestamp::in(download_timeout);
      td::actor::create_actor<DownloadProof>("proof", id, false, false, k_local, k_overlay, peer_for(path), 1, deadline,
                                             h.manager(), overlays, td::actor::ActorId<adnl::Adnl>{}, client,
                                             outcome->promise(outcome))
          .release();
    });
    require_phase_held(h, *server, outcome, deadline,
                       {tos_api::tosNode_prepareBlockProof::ID, tos_api::tosNode_downloadBlockProof::ID}, path,
                       "proof download" + where);
  }

  {
    // Zero state: the download after its preparation.
    auto server = std::make_shared<Server>();
    BlockIdExt id{basechainId, shardIdAll, 0, fill(0x52), fill(0x53)};
    server->answer(tos_api::tosNode_prepareZeroState::ID, create_serialize_tl_object<tos_api::tosNode_preparedState>());
    server->hold(tos_api::tosNode_downloadZeroState::ID);
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<DownloadedPersistentState>>();
    td::Timestamp deadline;
    h.run([&] {
      deadline = td::Timestamp::in(download_timeout);
      td::actor::create_actor<DownloadState>("state", id, BlockIdExt{}, UnsplitStateType{}, k_local, k_overlay,
                                             peer_for(path), 1, deadline, h.manager(), overlays,
                                             td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome))
          .release();
    });
    require_phase_held(h, *server, outcome, deadline,
                       {tos_api::tosNode_prepareZeroState::ID, tos_api::tosNode_downloadZeroState::ID}, path,
                       "zero-state download" + where);
  }

  {
    // Archive: the slice after the archive lookup.
    auto server = std::make_shared<Server>();
    server->answer(tos_api::tosNode_getArchiveInfo::ID, create_serialize_tl_object<tos_api::tosNode_archiveInfo>(7));
    server->hold(tos_api::tosNode_getArchiveSlice::ID);
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<std::string>>();
    td::Timestamp deadline;
    h.run([&] {
      deadline = td::Timestamp::in(download_timeout);
      td::actor::create_actor<DownloadArchiveSlice>("archive", 100, ShardIdFull{masterchainId}, h.root(), k_local,
                                                    k_overlay, peer_for(path), deadline, h.manager(), overlays,
                                                    td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome),
                                                    nullptr, DownloadArchiveSlice::Plan{})
          .release();
    });
    require_phase_held(h, *server, outcome, deadline,
                       {tos_api::tosNode_getArchiveInfo::ID, tos_api::tosNode_getArchiveSlice::ID}, path,
                       "archive slice download" + where);
  }

  {
    // Key blocks: the proof download of a listed key block, sent by the proof
    // download the key-block lookup starts with its own deadline.
    auto server = std::make_shared<Server>();
    auto from = block_with_data(masterchainId, 60, block_bytes(0x60));
    auto key_block = block_with_data(masterchainId, 61, block_bytes(0x61));
    std::vector<tos_api::object_ptr<tos_api::tosNode_blockIdExt>> listed;
    listed.push_back(create_tl_block_id(key_block));
    server->answer(tos_api::tosNode_getNextKeyBlockIds::ID,
                   create_serialize_tl_object<tos_api::tosNode_keyBlocks>(std::move(listed), false, false));
    server->answer(tos_api::tosNode_prepareKeyBlockProof::ID,
                   create_serialize_tl_object<tos_api::tosNode_preparedProof>());
    server->hold(tos_api::tosNode_downloadKeyBlockProof::ID);
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<std::vector<BlockIdExt>>>();
    td::Timestamp deadline;
    h.run([&] {
      deadline = td::Timestamp::in(download_timeout);
      td::actor::create_actor<GetNextKeyBlocks>("key blocks", from, 8, k_local, k_overlay, peer_for(path), 1, deadline,
                                                h.manager(), overlays, td::actor::ActorId<adnl::Adnl>{}, client,
                                                outcome->promise(outcome))
          .release();
    });
    require_phase_held(h, *server, outcome, deadline,
                       {tos_api::tosNode_getNextKeyBlockIds::ID, tos_api::tosNode_prepareKeyBlockProof::ID,
                        tos_api::tosNode_downloadKeyBlockProof::ID},
                       path, "key-block proof download" + where);
  }

  BlockIdExt persistent_id{basechainId, shardIdAll, 30, fill(0x56), fill(0x57)};
  BlockIdExt persistent_mc_id{masterchainId, shardIdAll, 40, fill(0x58), fill(0x59)};
  auto start_persistent_state = [&](td::actor::ActorId<overlay::Overlays> overlays,
                                    td::actor::ActorId<adnl::AdnlExtClient> client,
                                    const std::shared_ptr<Outcome<DownloadedPersistentState>> &outcome) {
    td::Timestamp deadline;
    h.run([&] {
      deadline = td::Timestamp::in(download_timeout);
      td::actor::create_actor<DownloadState>("state", persistent_id, persistent_mc_id, UnsplitStateType{}, k_local,
                                             k_overlay, peer_for(path), 1, deadline, h.manager(), overlays,
                                             td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome))
          .release();
    });
    return deadline;
  };

  {
    // Persistent state: the size request after the preparation.
    auto server = std::make_shared<Server>();
    server->answer(tos_api::tosNode_preparePersistentState::ID,
                   create_serialize_tl_object<tos_api::tosNode_preparedState>());
    server->hold(tos_api::tosNode_getPersistentStateSizeV2::ID);
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<DownloadedPersistentState>>();
    auto deadline = start_persistent_state(overlays, client, outcome);
    require_phase_held(h, *server, outcome, deadline,
                       {tos_api::tosNode_preparePersistentState::ID, tos_api::tosNode_getPersistentStateSizeV2::ID},
                       path, "persistent-state size request" + where);
  }

  {
    // Persistent state: the first slice after the size.
    auto server = std::make_shared<Server>();
    server->answer(tos_api::tosNode_preparePersistentState::ID,
                   create_serialize_tl_object<tos_api::tosNode_preparedState>());
    server->answer(tos_api::tosNode_getPersistentStateSizeV2::ID,
                   create_serialize_tl_object<tos_api::tosNode_persistentStateSize>(td::int64{1000}));
    server->hold(tos_api::tosNode_downloadPersistentStateSliceV2::ID);
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<DownloadedPersistentState>>();
    auto deadline = start_persistent_state(overlays, client, outcome);
    require_phase_held(h, *server, outcome, deadline,
                       {tos_api::tosNode_preparePersistentState::ID, tos_api::tosNode_getPersistentStateSizeV2::ID,
                        tos_api::tosNode_downloadPersistentStateSliceV2::ID},
                       path, "persistent-state slice download" + where);
  }

  {
    // A download whose deadline has passed sends nothing at all.
    auto server = std::make_shared<Server>();
    auto id = block_with_data(basechainId, 54, block_bytes(0x54));
    auto [overlays, client] = h.transport(server, path);
    auto outcome = std::make_shared<Outcome<ReceivedBlock>>();
    h.run([&] {
      td::actor::create_actor<DownloadBlockNew>("download", id, k_local, k_overlay, peer_for(path), 1,
                                                td::Timestamp::in(-1.0), h.manager(), overlays,
                                                td::actor::ActorId<adnl::Adnl>{}, client, outcome->promise(outcome))
          .release();
    });
    h.wait_until([&] { return outcome->done(); }, "expired download did not end" + where);
    h.settle(0.1);
    require(server->sent().empty(), "an expired download sent a query" + where);
    require_error(*outcome->result, ErrorCode::timeout, "an expired download did not time out" + where);
  }
  std::printf("  ok: query deadlines%s\n", where.c_str());
}

void deadline_rule() {
  auto now = td::Timestamp::at(500.0);
  // Capped by the download's deadline.
  auto capped = download_query_deadline(td::Timestamp::at(502.0), 15.0, now);
  require(capped.is_ok() && capped.ok().at() == 502.0, "query deadline not capped by the download");
  // The query's own bound when it is the earlier one.
  auto own = download_query_deadline(td::Timestamp::at(600.0), 3.0, now);
  require(own.is_ok() && own.ok().at() == 503.0, "query deadline not its own bound");
  // A download without a deadline keeps the query's bound.
  auto unbounded = download_query_deadline(td::Timestamp::never(), 20.0, now);
  require(unbounded.is_ok() && unbounded.ok().at() == 520.0, "unbounded download changed the query deadline");
  // A download at or past its deadline sends nothing.
  auto at_deadline = download_query_deadline(td::Timestamp::at(500.0), 15.0, now);
  require(at_deadline.is_error() && at_deadline.error().code() == ErrorCode::timeout,
          "a download at its deadline may still send");
  auto expired = download_query_deadline(td::Timestamp::at(499.0), 15.0, now);
  require(expired.is_error() && expired.error().code() == ErrorCode::timeout, "an expired download may still send");
  std::printf("  ok: query deadline rule\n");
}

// A node with a real ADNL and QUIC stack on loopback.
struct QuicNode {
  PrivateKey key;
  adnl::AdnlNodeIdShort id;
  adnl::AdnlAddressList addresses;
  td::actor::ActorOwn<keyring::Keyring> keyring;
  td::actor::ActorOwn<adnl::AdnlNetworkManager> network;
  td::actor::ActorOwn<adnl::Adnl> adnl;
  td::actor::ActorOwn<quic::QuicSender> quic;

  QuicNode(const std::string &db, unsigned char seed, int port) : key(privkeys::Ed25519{fill(seed)}) {
    id = adnl::AdnlNodeIdShort{key.compute_public_key().compute_short_id()};
    require(td::mkpath(db + "/").is_ok(), "cannot create a node directory");
    td::IPAddress address;
    require(address.init_host_port("127.0.0.1", port).is_ok(), "loopback address");
    require(addresses.add_udp_adnl_address(address).is_ok(), "node address");
    addresses.set_version(static_cast<td::int32>(td::Clocks::system()));
    addresses.set_reinit_date(adnl::Adnl::adnl_start_time());

    keyring = keyring::Keyring::create(db);
    network = adnl::AdnlNetworkManager::create(static_cast<td::uint16>(port));
    adnl = adnl::Adnl::create(db, keyring.get());
    td::actor::send_closure(adnl, &adnl::Adnl::register_network_manager, network.get());
    adnl::AdnlCategoryMask categories;
    categories[0] = true;
    td::actor::send_closure(network, &adnl::AdnlNetworkManager::add_self_addr, address, std::move(categories), 0);
    td::actor::send_closure(keyring, &keyring::Keyring::add_key, key, true, td::Promise<td::Unit>([](auto) {}));
    td::actor::send_closure(adnl, &adnl::Adnl::add_id, adnl::AdnlNodeIdFull{key.compute_public_key()}, addresses,
                            td::uint8(0));
    quic = td::actor::create_actor<quic::QuicSender>("quic",
                                                     td::actor::actor_dynamic_cast<adnl::AdnlPeerTable>(adnl.get()),
                                                     keyring.get(), quic::QuicServer::Options{});
    td::actor::send_closure(quic, &quic::QuicSender::add_id, id);
  }

  void add_peer(const QuicNode &peer) {
    td::actor::send_closure(adnl, &adnl::Adnl::add_peer, id, adnl::AdnlNodeIdFull{peer.key.compute_public_key()},
                            peer.addresses);
  }
};

// Marks the test's queries for the serving node's ADNL subscription.
constexpr char k_quic_prefix = 'D';

// Serves one persistent state or archive through the production admission. Its
// clock stands still until a slice is refused, so that slice is the one past the
// window on a host of any speed, and then moves into the next window.
struct SliceServer {
  std::string data;
  ShardQueryAdmission admission{
      make_full_node_rate_limiter(full_node_rate_limits(k_default_ratelimit_window_size, k_default_ratelimit_global,
                                                        k_default_ratelimit_heavy, k_default_ratelimit_medium)),
      ShardIdFull{basechainId, shardIdAll}, std::make_shared<RefusalAnswerBudget>()};
  std::mutex mutex;
  double clock = td::Time::now();
  std::vector<td::int64> served;
  std::vector<td::int64> refused;
};

class SliceServerCallback : public adnl::Adnl::Callback {
 public:
  explicit SliceServerCallback(std::shared_ptr<SliceServer> server) : server_(std::move(server)) {
  }
  void receive_message(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }
  void receive_query(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    std::unique_lock lock(server_->mutex);
    data.confirm_read(1);
    if (data.empty()) {
      promise.set_value(td::BufferSlice("ready"));
      return;
    }
    auto parsed = fetch_tl_object<tos_api::Function>(data.clone(), true);
    require_ok(parsed, "slice server query");
    td::int64 offset = -1;
    if (parsed.ok()->get_id() == tos_api::tosNode_downloadPersistentStateSliceV2::ID) {
      offset = static_cast<const tos_api::tosNode_downloadPersistentStateSliceV2 &>(*parsed.ok()).offset_;
    } else if (parsed.ok()->get_id() == tos_api::tosNode_getArchiveSlice::ID) {
      offset = static_cast<const tos_api::tosNode_getArchiveSlice &>(*parsed.ok()).offset_;
    }
    auto answer = adnl::ignore_answer_metadata(std::move(promise));
    auto function = server_->admission.admit_or_answer(src, std::move(data), answer, td::Timestamp::at(server_->clock));
    if (!function) {
      server_->refused.push_back(offset);
      // The window stays full for more retries than a download allows a silent peer.
      if (server_->refused.size() == 3) {
        server_->clock += 2.0 * k_default_ratelimit_window_size;
      }
      return;
    }
    promise = adnl::drop_answer_metadata(std::move(answer));
    switch (function->get_id()) {
      case tos_api::tosNode_preparePersistentState::ID:
        promise.set_value(create_serialize_tl_object<tos_api::tosNode_preparedState>());
        return;
      case tos_api::tosNode_getPersistentStateSizeV2::ID:
        promise.set_value(create_serialize_tl_object<tos_api::tosNode_persistentStateSize>(
            static_cast<td::int64>(server_->data.size())));
        return;
      case tos_api::tosNode_getArchiveInfo::ID:
        promise.set_value(create_serialize_tl_object<tos_api::tosNode_archiveInfo>(7));
        return;
      case tos_api::tosNode_downloadPersistentStateSliceV2::ID:
        serve(static_cast<const tos_api::tosNode_downloadPersistentStateSliceV2 &>(*function), std::move(promise));
        return;
      case tos_api::tosNode_getArchiveSlice::ID:
        serve(static_cast<const tos_api::tosNode_getArchiveSlice &>(*function), std::move(promise));
        return;
      default:
        fail("unexpected query to the slice server");
    }
  }

 private:
  template <class Slice>
  void serve(const Slice &slice, td::Promise<td::BufferSlice> promise) {
    server_->served.push_back(slice.offset_);
    promise.set_value(td::BufferSlice(
        server_->data.substr(static_cast<size_t>(slice.offset_), static_cast<size_t>(slice.max_size_))));
  }

  std::shared_ptr<SliceServer> server_;
};

// Hands overlay queries to the node's QUIC sender, as the overlay manager does.
class QuicOverlays : public FakeOverlays {
 public:
  explicit QuicOverlays(td::actor::ActorId<quic::QuicSender> quic) : FakeOverlays({}), quic_(std::move(quic)) {
  }
  void send_query(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort src, overlay::OverlayIdShort, std::string name,
                  td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice query,
                  td::uint64 max_answer_size) override {
    td::actor::send_closure(quic_, &quic::QuicSender::send_query_ex, src, dst, std::move(name), std::move(promise),
                            timeout, td::BufferSlice(k_quic_prefix + query.as_slice().str()), max_answer_size);
  }

 private:
  td::actor::ActorId<quic::QuicSender> quic_;
};

// The ports of two nodes. Each ADNL port and its QUIC port, 1000 above, is
// held against other test processes by a bound TCP socket on the same number,
// as the QUIC tests do. A port whose UDP side is in use is skipped.
constexpr int k_quic_port_offset = 1000;

bool udp_port_is_free(td::uint16 port) {
  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  require(fd >= 0, "cannot open a socket to probe a port");
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_ANY);
  address.sin_port = htons(port);
  bool free = ::bind(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0;
  ::close(fd);
  return free;
}

struct ReservedQuicPorts {
  int first = 0;
  std::vector<int> held;

  ReservedQuicPorts() {
    for (int port = 19000; port < 19900 && first == 0; port += 2) {
      for (int p : {port, port + 1, port + k_quic_port_offset, port + 1 + k_quic_port_offset}) {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        require(fd >= 0, "cannot open a socket to reserve a port");
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(static_cast<td::uint16>(p));
        if (::bind(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 ||
            !udp_port_is_free(static_cast<td::uint16>(p))) {
          ::close(fd);
          break;
        }
        held.push_back(fd);
      }
      if (held.size() == 4) {
        first = port;
      } else {
        release();
      }
    }
    require(first != 0, "no free ports for two QUIC nodes");
  }
  ~ReservedQuicPorts() {
    release();
  }
  void release() {
    for (int fd : held) {
      ::close(fd);
    }
    held.clear();
  }
};

void resumed_download_over_quic(Harness &h, bool archive) {
  const std::string what = archive ? "archive" : "state";
  // The heavy window admits 16 slices of 2 MiB from one source.
  constexpr td::int64 k_slice = 1 << 21;
  constexpr td::int64 k_window_slices = 16;
  const td::int64 slices = k_window_slices + (archive ? 1 : 3);
  auto server = std::make_shared<SliceServer>();
  // The end of an archive is known by a slice that is not full.
  server->data.resize(static_cast<size_t>(slices * k_slice - (archive ? k_slice / 2 : 0)));
  for (size_t i = 0; i < server->data.size(); i++) {
    server->data[i] = static_cast<char>((i * 31) ^ (i >> 21) ^ (i >> 9));
  }

  ReservedQuicPorts ports;
  std::unique_ptr<QuicNode> requester, provider;
  td::actor::ActorOwn<QuicOverlays> overlays;
  h.run([&] {
    requester = std::make_unique<QuicNode>(h.root() + "/quic-requester", 0x71, ports.first);
    provider = std::make_unique<QuicNode>(h.root() + "/quic-provider", 0x72, ports.first + 1);
    requester->add_peer(*provider);
    provider->add_peer(*requester);
    server->admission.start();
    td::actor::send_closure(provider->adnl, &adnl::Adnl::subscribe, provider->id, std::string(1, k_quic_prefix),
                            std::make_unique<SliceServerCallback>(server));
    overlays = td::actor::create_actor<QuicOverlays>("quic overlays", requester->quic.get());
  });

  // Nodes register their keys and ports asynchronously. Start once a query
  // has crossed.
  auto deadline = td::Timestamp::in(30.0);
  while (true) {
    auto ready = std::make_shared<Outcome<td::BufferSlice>>();
    h.run([&] {
      td::actor::send_closure(requester->quic, &quic::QuicSender::send_query_ex, requester->id, provider->id, "ready",
                              ready->promise(ready), td::Timestamp::in(5.0),
                              td::BufferSlice(std::string(1, k_quic_prefix)), 1024);
    });
    h.wait_until([&] { return ready->done(); }, "a readiness query did not end");
    if (ready->result->is_ok()) {
      break;
    }
    require(!deadline.is_in_past(), "the QUIC nodes did not connect: " + ready->result->error().to_string());
    h.settle(0.1);
  }

  BlockIdExt id{basechainId, shardIdAll, 30, fill(0x56), fill(0x57)};
  BlockIdExt masterchain_id{masterchainId, shardIdAll, 40, fill(0x58), fill(0x59)};
  auto outcome = std::make_shared<Outcome<DownloadedPersistentState>>();
  auto file = std::make_shared<Outcome<std::string>>();
  h.run([&] {
    if (archive) {
      td::actor::create_actor<DownloadArchiveSlice>(
          "archive", 100, ShardIdFull{masterchainId}, h.root(), requester->id, k_overlay, provider->id,
          td::Timestamp::in(120.0), h.manager(), overlays.get(), td::actor::ActorId<adnl::Adnl>{},
          td::actor::ActorId<adnl::AdnlExtClient>{}, file->promise(file), nullptr, DownloadArchiveSlice::Plan{})
          .release();
      return;
    }
    td::actor::create_actor<DownloadState>("state", id, masterchain_id, UnsplitStateType{}, requester->id, k_overlay,
                                           provider->id, 1, td::Timestamp::in(120.0), h.manager(), overlays.get(),
                                           td::actor::ActorId<adnl::Adnl>{}, td::actor::ActorId<adnl::AdnlExtClient>{},
                                           outcome->promise(outcome))
        .release();
  });
  h.wait_until([&] { return outcome->done() || file->done(); }, what + " download over QUIC did not end", 125.0);
  if (archive) {
    require_ok(*file->result, "archive download over QUIC after a refused slice");
  } else {
    require_ok(*outcome->result, "state download over QUIC after a refused slice");
  }
  {
    std::unique_lock lock(server->mutex);
    require(server->refused == std::vector<td::int64>(3, k_window_slices * k_slice),
            "the slice past the window was not refused exactly three times");
    std::vector<td::int64> once;
    for (td::int64 i = 0; i < slices; i++) {
      once.push_back(i * k_slice);
    }
    require(server->served == once, "the download did not resume at the refused slice");
  }
  if (archive) {
    auto path = file->result->move_as_ok();
    auto bytes = td::read_file_str(path);
    require(bytes.is_ok() && bytes.ok() == server->data, "the resumed archive has different bytes");
    td::unlink(path).ensure();
  } else {
    auto state = outcome->result->move_as_ok();
    require(state.is_memory() && state.memory().data.as_slice() == td::Slice(server->data),
            "the resumed download has different bytes");
  }

  h.run([&] {
    overlays.reset();
    for (auto *node : {requester.get(), provider.get()}) {
      node->quic.reset();
      node->adnl.reset();
      node->network.reset();
      node->keyring.reset();
    }
  });
  h.settle(0.2);
  std::printf("  ok: an interrupted %s download over QUIC resumes at the refused slice\n", what.c_str());
}

// A node without its zero state asks again after a pause when a peer refuses.
void refused_zero_state(Harness &h) {
  BlockIdExt id{masterchainId, shardIdAll, 0, fill(0x61), fill(0x62)};
  auto outcome = std::make_shared<Outcome<td::Ref<ShardState>>>();
  h.run([&] {
    td::actor::create_actor<WaitBlockState>(
        "waitstate", create_empty_block_handle(id), 0, td::Ref<ValidatorManagerOptions>{}, td::Ref<MasterchainState>{},
        h.validator_manager(), td::Timestamp::in(1.0), td::Promise<td::Ref<ShardState>>{}, outcome->promise(outcome))
        .release();
  });
  h.wait_until([&] { return outcome->done(); }, "the wait for a refused zero state did not end");
  require_error(*outcome->result, ErrorCode::timeout, "refused zero state");
  int requests = h.manager_unsafe().zero_state_requests;
  require(requests >= 2 && requests <= 11, "a refused zero state was requested " + std::to_string(requests) + " times");
  std::printf("  ok: a refused zero state is requested again after a pause\n");
}

}  // namespace

int main() {
  SET_VERBOSITY_LEVEL(VERBOSITY_NAME(ERROR));
  deadline_rule();
  archive_retry_selection();
  next_blocks_request_size();
  late_capabilities_reply();
  Harness harness;
  resumed_download_over_quic(harness, false);
  resumed_download_over_quic(harness, true);
  refused_zero_state(harness);
  archive_retry_round_trip(harness);
  exhausted_archive_probes(harness, true, true);
  exhausted_archive_probes(harness, false, true);
#if defined(__linux__)
  live_archive_shutdown(harness);
#endif
  exhausted_archive_probes(harness, true);
  exhausted_archive_probes(harness, false);
  promoted_archive_provider(harness, false);
  promoted_archive_provider(harness, true);
  retry_archive_provider(harness, true, true);
  retry_archive_provider(harness, false);
  retry_archive_provider(harness, true);
  four_split_archives(harness);
  cold_archive_history(harness);
  parallel_archive(harness, false, false, true, true);
  parallel_archive(harness, true, false, false);
  parallel_archive(harness, false, false, false);
  parallel_archive(harness, false, true, true);
  parallel_archive(harness, false, false, true);
  next_blocks_from_external_master(harness);
  next_blocks_from_old_peer(harness, false);
  next_blocks_from_old_peer(harness, true);
  for (auto path : {Path::overlay, Path::ext_client}) {
    archive_not_found(harness, path);
    download_block_full(harness, path);
    download_next_blocks(harness, path, false);
    download_next_blocks(harness, path, true);
    download_proof(harness, path, false);
    download_proof(harness, path, true);
    download_state(harness, path, true);
    download_state(harness, path, false);
    refused_listed_key(harness, path, false);
    refused_listed_key(harness, path, true);
    query_deadlines(harness, path);
  }
  std::printf("DOWNLOAD_REFUSAL_ANSWERS_OK\n");
  return 0;
}
