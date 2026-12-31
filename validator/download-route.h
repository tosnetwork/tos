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

    Copyright 2017-2020 Telegram Systems LLP
    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-ext-client.h"
#include "auto/tl/tos_api.h"
#include "net/archive-parallel.h"
#include "net/download-next-blocks.hpp"
#include "net/download-state.hpp"
#include "overlay/overlays.h"
#include "td/actor/PromiseFuture.h"
#include "validator/interfaces/block-handle.h"

#include "full-node.h"

namespace tos {

namespace validator {

namespace fullnode {

// What this node has seen of a neighbour of unknown version answering the batch
// next-blocks query. A peer that does not know a query leaves it unanswered, the
// same as a lost query. Once a batch has been answered, a timeout backs off
// batch requests temporarily while single-block downloads can still advance.
enum class NextBlocksBatch : td::uint8 {
  assumed,    // not refuted: ask for a batch
  confirmed,  // a batch was answered: retry it after a temporary failure
  suspected,  // the last batch query got no reply: ask for one block to compare
  refused,    // the single-block query was answered after the batch query was not
};

struct Neighbour {
  // A capabilities reply within this many seconds counts as a successful ping for
  // the neighbour's reliability and roundtrip.
  static constexpr double kPingLivenessSeconds = 1.0;
  // A capabilities reply is still awaited this long for the version it carries; a
  // reply later than kPingLivenessSeconds counts as a failed ping all the same.
  static constexpr double kPingVersionSeconds = 5.0;
  static constexpr double kBatchRetrySeconds = 30.0;

  adnl::AdnlNodeIdShort adnl_id;
  td::uint32 version_major = 0;
  td::uint32 version_minor = 0;
  td::uint32 flags = 0;
  // Whether a capabilities reply has set the version above.
  bool version_known = false;
  NextBlocksBatch next_blocks_batch = NextBlocksBatch::assumed;
  td::Timestamp retry_batch_at;
  double roundtrip = 0;
  double roundtrip_relax_at = 0;
  double roundtrip_weight = 0;
  double unreliability = 0;

  // A legacy partial import can ask for the same archive again after a
  // sibling download failed. Keep one short-lived hint per neighbour.
  struct ArchiveMiss {
    ShardIdFull shard;
    BlockSeqno first;
    td::Timestamp until;
    bool covers(ShardIdFull prefix, BlockSeqno seqno, td::Timestamp now) const {
      return prefix == shard && seqno >= first && seqno - first < 4096 && now.at() < until.at();
    }
  };
  std::optional<ArchiveMiss> archive_miss;

  explicit Neighbour(adnl::AdnlNodeIdShort adnl_id) : adnl_id(std::move(adnl_id)) {
  }
  void update_proto_version(tos_api::tosNode_capabilities &q);
  // A capabilities reply that took `t` seconds: the version is recorded whenever it
  // arrives; the reliability counts it as a success only within kPingLivenessSeconds.
  void got_capabilities(tos_api::tosNode_capabilities &q, double t);
  void query_success(double t);
  void query_failed();
  void update_roundtrip(double t);

  // Whether the next-blocks query to this neighbour asks for a batch: by its known
  // version, or by its batch replies and retry deadline while the version is unknown.
  bool request_many(td::Timestamp now = td::Timestamp::now_cached()) const;
  // How the neighbour replied to a next-blocks query, batch or single.
  void note_next_blocks_reply(bool requested_many, NextBlocksReply reply,
                              td::Timestamp now = td::Timestamp::now_cached());

  std::pair<td::uint32, td::uint32> version() const {
    return {version_major, version_minor};
  }

  static Neighbour zero;
};

// The way this node downloads through one overlay: the neighbours it knows
// there and how they have answered, the choice of one for each request, and
// the actors that run the requests. It is a plain member of the actor that owns
// it and is used on that actor's thread alone: every answer comes back as a
// message to the owner, which is not run once the owner is gone. So the route
// must live exactly as long as its owner.
class DownloadRoute {
 public:
  static constexpr td::uint32 download_next_priority() {
    return 1;
  }
  static constexpr td::uint32 max_neighbours() {
    return 16;
  }
  static constexpr double stop_unreliability() {
    return 5.0;
  }
  static constexpr double fail_unreliability() {
    return 10.0;
  }
  // No neighbour is counted worse than this. Without a limit, one that was away for an hour would
  // stay behind a source that has just died for as long as the count takes to come down again. The
  // limit is above fail_unreliability(), so that a dead one is not asked while a good one exists.
  static constexpr double max_unreliability() {
    return 20.0;
  }

  struct ArchiveRequest {
    ShardIdFull shard;
    BlockSeqno seqno;
    td::Timestamp now;
  };
  static const Neighbour &select_neighbour(const std::map<adnl::AdnlNodeIdShort, Neighbour> &peers,
                                           td::uint32 required_version_major, td::uint32 required_version_minor,
                                           const ArchiveRequest *archive);

  DownloadRoute(td::actor::Actor *owner, adnl::AdnlNodeIdShort local_id,
                ArchiveBudget<adnl::AdnlNodeIdShort> archive_budget, td::actor::ActorId<adnl::Adnl> adnl,
                td::actor::ActorId<overlay::Overlays> overlays,
                td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                td::actor::ActorId<adnl::AdnlExtClient> client)
      : owner_(owner)
      , local_id_(local_id)
      , archive_budget_(std::move(archive_budget))
      , adnl_(adnl)
      , overlays_(overlays)
      , validator_manager_(validator_manager)
      , client_(client) {
  }
  DownloadRoute(const DownloadRoute &) = delete;
  DownloadRoute &operator=(const DownloadRoute &) = delete;

  // From here on neighbours are looked up in the overlay and pinged.
  void start(overlay::OverlayIdShort overlay_id);
  // Instead of start(), for an owner that pings the peers itself: the neighbours
  // are only those of which it says that they answered, until it removes them,
  // and nothing is asked of any other peer. The owner downloads only while there
  // is a neighbour. It is told of each one that let a download time out.
  void start_with_neighbours_of_owner(overlay::OverlayIdShort overlay_id,
                                      std::function<void(adnl::AdnlNodeIdShort)> on_timeout) {
    overlay_id_ = overlay_id;
    on_timeout_ = std::move(on_timeout);
  }
  void neighbour_answered(adnl::AdnlNodeIdShort id, double t, tos_api::tosNode_capabilities &capabilities) {
    neighbours_.emplace(id, Neighbour{id}).first->second.got_capabilities(capabilities, t);
  }
  void set_local_id(adnl::AdnlNodeIdShort local_id) {
    local_id_ = local_id;
  }
  // Does what is due and returns when to be called again. The owner calls it
  // from its own alarm.
  td::Timestamp alarm();

  void download_next_blocks(BlockHandle handle, td::Promise<BlockHandle> promise);
  void download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout, td::Promise<ReceivedBlock> promise);
  // Persistent state downloads return DownloadedPersistentState. Small
  // states ride the in-memory branch (BudgetedBufferSlice) and keep the
  // existing fast path; larger states ride the on-disk branch
  // (BudgetedStateFile) where the downloader streams chunks into a
  // tempfile via pwrite. The download budget reservation is RAII-tied
  // to the wrapping handle so it is only released when the last
  // shared_ptr ref drops (i.e., when the downstream consumer is done
  // with either the BufferSlice or the tempfile).
  void download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                           td::Promise<DownloadedPersistentState> promise);
  void download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                 td::uint32 priority, td::Timestamp timeout,
                                 td::Promise<DownloadedPersistentState> promise);

  void download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                            td::Promise<td::BufferSlice> promise);
  void download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                 td::Promise<td::BufferSlice> promise);
  void get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout, td::Promise<std::vector<BlockIdExt>> promise);
  void download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                        td::Timestamp timeout, td::uint32 window, bool speculative, td::Promise<std::string> promise);
  void probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                    td::Promise<startup_catchup::RoundResult> promise);
  void download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                    block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                    td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise);

  const std::map<adnl::AdnlNodeIdShort, Neighbour> &neighbours() const {
    return neighbours_;
  }
  void remove_neighbour(adnl::AdnlNodeIdShort id);
  void got_neighbours(std::vector<adnl::AdnlNodeIdShort> res);
  void update_neighbour_stats(adnl::AdnlNodeIdShort adnl_id, double t, bool success);

 private:
  td::actor::ActorId<td::actor::Actor> owner() const {
    return td::actor::actor_id(owner_);
  }

  void ping_neighbours();
  void reload_neighbours();
  void download_parallel_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                                 td::Timestamp timeout, td::uint32 window, bool speculative,
                                 td::Promise<std::string> promise, std::vector<adnl::AdnlNodeIdShort> discovered);
  void record_archive_probe(bool master, td::uint64 generation, adnl::AdnlNodeIdShort id);
  void note_parallel_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno, bool served);
  void note_missing_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno);
  void got_neighbour_capabilities(adnl::AdnlNodeIdShort adnl_id, double t, td::BufferSlice data);
  void got_next_blocks_reply(adnl::AdnlNodeIdShort adnl_id, bool requested_many, NextBlocksReply reply);
  const Neighbour &choose_neighbour(td::uint32 required_version_major = 0, td::uint32 required_version_minor = 0) const;

  // Names the network and the neighbour a download goes to.
  void log_download(td::Slice what, const std::string &id, adnl::AdnlNodeIdShort from) const;

  template <typename T>
  td::Promise<T> create_neighbour_promise(const Neighbour &x, td::Promise<T> p, bool require_state = false) {
    return td::PromiseCreator::lambda(
        [this, self = owner(), id = x.adnl_id, p = std::move(p), ts = td::Time::now()](td::Result<T> R) mutable {
          const double t = td::Time::now() - ts;
          const bool success =
              R.is_ok() || R.error().code() == ErrorCode::notready || R.error().code() == ErrorCode::cancelled;
          const bool timeout = R.is_error() && R.error().code() == ErrorCode::timeout;
          td::actor::send_lambda_later(self, [this, id, t, success, timeout] {
            update_neighbour_stats(id, t, success);
            if (timeout && on_timeout_) {
              on_timeout_(id);
            }
          });
          p.set_result(std::move(R));
        });
  }

  td::actor::Actor *owner_;
  adnl::AdnlNodeIdShort local_id_;
  overlay::OverlayIdShort overlay_id_;
  // Set when the neighbours are those of the owner.
  std::function<void(adnl::AdnlNodeIdShort)> on_timeout_;
  ArchiveBudget<adnl::AdnlNodeIdShort> archive_budget_;

  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  td::actor::ActorId<adnl::AdnlExtClient> client_;

  std::map<adnl::AdnlNodeIdShort, Neighbour> neighbours_;
  // Only ranks candidates supplied by the live table or the current overlay lookup.
  struct ArchiveHint {
    adnl::AdnlNodeIdShort id;
    Neighbour::ArchiveMiss range;
    bool served;
  };
  std::vector<ArchiveHint> archive_hints_;
  struct ArchiveAttempt {
    td::uint64 generation;
    BlockSeqno height;
    ArchiveRetryOrder<adnl::AdnlNodeIdShort> tried;
  };
  std::optional<ArchiveAttempt> mc_attempt_, base_attempt_;
  td::Timestamp reload_neighbours_at_;
  td::Timestamp ping_neighbours_at_;
  adnl::AdnlNodeIdShort last_pinged_neighbour_ = adnl::AdnlNodeIdShort::zero();
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
