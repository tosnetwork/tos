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

#include <map>
#include <optional>
#include <set>

#include "auto/tl/tos_api.h"
#include "net/archive-parallel.h"
#include "net/download-next-blocks.hpp"
#include "td/actor/PromiseFuture.h"
#include "td/utils/port/Poll.h"

#include "full-node-shard-admission.h"
#include "full-node-shard.h"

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

class FullNodeShardImpl : public FullNodeShard {
 public:
  WorkchainId get_workchain() const override {
    return shard_.workchain;
  }
  ShardId get_shard() const override {
    return shard_.shard;
  }
  ShardIdFull get_shard_full() const override {
    return shard_;
  }

  static constexpr td::uint32 download_next_priority() {
    return 1;
  }
  static constexpr td::uint32 proto_version_major() {
    return 3;
  }
  static constexpr td::uint32 proto_version_minor() {
    return 2;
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

  struct ArchiveRequest {
    ShardIdFull shard;
    BlockSeqno seqno;
    td::Timestamp now;
  };
  static const Neighbour &select_neighbour(const std::map<adnl::AdnlNodeIdShort, Neighbour> &peers,
                                           td::uint32 required_version_major, td::uint32 required_version_minor,
                                           const ArchiveRequest *archive);

  void create_overlay();
  void update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) override;
  void set_active(bool active) override;
  void set_params(bool active, bool enable_plumtree_broadcast) override;

  void set_config(FullNodeConfig config) override {
    opts_.config_ = config;
  }

  void download_next_blocks(BlockHandle handle, td::Promise<BlockHandle> promise);
  td::actor::Task<> get_next_blocks_loop();

  template <class T>
  void process_query(adnl::AdnlNodeIdShort src, T &query, td::Promise<td::BufferSlice> promise) {
    promise.set_error(td::Status::Error(ErrorCode::error, "unknown query"));
  }
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getNextBlockDescription &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareBlockProof &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareKeyBlockProof &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockProof &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockProofLink &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadKeyBlockProof &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadKeyBlockProofLink &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareBlock &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlock &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockFull &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadNextBlockFull &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadNextBlocksFull &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareZeroState &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_preparePersistentState &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getNextKeyBlockIds &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadZeroState &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getCapabilities &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getArchiveInfo &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getShardArchiveInfo &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getArchiveSlice &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getOutMsgQueueProof &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadPersistentStateSliceV2 &query,
                     td::Promise<td::BufferSlice> promise);
  void process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getPersistentStateSizeV2 &query,
                     td::Promise<td::BufferSlice> promise);
  void receive_query(adnl::AdnlNodeIdShort src, td::BufferSlice query, td::Promise<adnl::AdnlQueryAnswer> promise);
  void receive_message(adnl::AdnlNodeIdShort src, td::BufferSlice data);

  void process_broadcast(PublicKeyHash src, tos_api::tosNode_blockFinalityBroadcast &query, std::size_t received_bytes);

  void process_broadcast(PublicKeyHash src, tos_api::tosNode_ihrMessageBroadcast &query);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_externalMessageBroadcast &query);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_outMsgQueueProofBroadcast &query) {
    LOG(ERROR) << "Ignore outMsgQueueProofBroadcast";
  }

  void process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcast &query);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcastCompressed &query);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcastCompressedV2 &query);
  void process_block_candidate_broadcast(PublicKeyHash src, tos_api::tosNode_Broadcast &query);

  void receive_broadcast(PublicKeyHash src, td::BufferSlice query);
  void receive_build_record(nodeinfo::Delivery delivery, nodeinfo::DeliveryBudget::Permit permit);
  // The permits of this shard's overlay callback, for a test to read.
  std::shared_ptr<nodeinfo::DeliveryBudget> build_record_budget() const {
    return build_record_budget_;
  }
  void check_broadcast(PublicKeyHash src, td::BufferSlice query, td::Promise<td::Unit> promise);
  void process_external_message_broadcast(PublicKeyHash src,
                                          tos_api::tosNode_externalMessageBroadcast &message,
                                          td::Promise<td::Unit> promise);
  void get_stats_extra(td::Promise<std::string> promise);
  void remove_neighbour(adnl::AdnlNodeIdShort id);

  void send_ihr_message(td::BufferSlice data) override;
  void send_external_message(td::BufferSlice data) override;
  void send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                            td::BufferSlice data) override;
  void send_block_finality_broadcast(BlockFinalityBroadcast finality) override;

  void download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                      td::Promise<ReceivedBlock> promise) override;
  void download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                           td::Promise<DownloadedPersistentState> promise) override;
  void download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                 td::uint32 priority, td::Timestamp timeout,
                                 td::Promise<DownloadedPersistentState> promise) override;

  void download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                            td::Promise<td::BufferSlice> promise) override;
  void download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                 td::Promise<td::BufferSlice> promise) override;
  void get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout,
                           td::Promise<std::vector<BlockIdExt>> promise) override;
  void download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                        td::Timestamp timeout, td::uint32 window, bool speculative,
                        td::Promise<std::string> promise) override;
  void probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                    td::Promise<startup_catchup::RoundResult> promise) override;
  void download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                    block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                    td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) override;

  void set_handle(BlockHandle handle, td::Promise<td::Unit> promise) override;
  void get_build_record_neighbours(td::Promise<BuildRecordNeighbours> promise) override;
  void send_build_record(td::uint64 overlay_generation, PublicKeyHash send_as, td::BufferSlice record) override;

  void start_up() override;
  void tear_down() override;
  void alarm() override;

  void update_validators(std::vector<PublicKeyHash> public_key_hashes, PublicKeyHash local_hash) override;

  void sign_overlay_certificate(PublicKeyHash signed_key, td::uint32 expiry_at, td::uint32 max_size,
                                td::Promise<td::BufferSlice> promise) override;
  void import_overlay_certificate(PublicKeyHash signed_key, std::shared_ptr<tos::overlay::Certificate> cert,
                                  td::Promise<td::Unit> promise) override;

  void sign_new_certificate(PublicKeyHash sign_by);
  void signed_new_certificate(overlay::Certificate cert, PublicKeyHash local_id);
  PublicKeyHash choose_outbound_source(td::uint32 payload_size, bool is_fec) const;
  bool has_valid_certificate_for_source(const PublicKeyHash &source,
                                        const std::shared_ptr<tos::overlay::Certificate> &cert, td::uint32 payload_size,
                                        bool is_fec) const;
  PublicKeyHash full_node_adnl_source() const;

  void ping_neighbours();
  void reload_neighbours();
  void got_neighbours(std::vector<adnl::AdnlNodeIdShort> res);
  void download_parallel_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                                 td::Timestamp timeout, td::uint32 window, bool speculative,
                                 td::Promise<std::string> promise, std::vector<adnl::AdnlNodeIdShort> discovered);
  void record_archive_probe(bool master, td::uint64 generation, adnl::AdnlNodeIdShort id);
  void note_parallel_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno, bool served);
  void note_missing_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno);
  void update_neighbour_stats(adnl::AdnlNodeIdShort adnl_id, double t, bool success);
  void got_neighbour_capabilities(adnl::AdnlNodeIdShort adnl_id, double t, td::BufferSlice data);
  void got_next_blocks_reply(adnl::AdnlNodeIdShort adnl_id, bool requested_many, NextBlocksReply reply);
  const Neighbour &choose_neighbour(td::uint32 required_version_major = 0, td::uint32 required_version_minor = 0) const;

  template <typename T>
  td::Promise<T> create_neighbour_promise(const Neighbour &x, td::Promise<T> p, bool require_state = false) {
    return td::PromiseCreator::lambda([id = x.adnl_id, SelfId = actor_id(this), p = std::move(p),
                                       ts = td::Time::now()](td::Result<T> R) mutable {
      if (R.is_error() && R.error().code() != ErrorCode::notready && R.error().code() != ErrorCode::cancelled) {
        td::actor::send_closure(SelfId, &FullNodeShardImpl::update_neighbour_stats, id, td::Time::now() - ts, false);
      } else {
        td::actor::send_closure(SelfId, &FullNodeShardImpl::update_neighbour_stats, id, td::Time::now() - ts, true);
      }
      p.set_result(std::move(R));
    });
  }

  FullNodeShardImpl(ShardIdFull shard, PublicKeyHash local_id, adnl::AdnlNodeIdShort adnl_id,
                    FileHash zero_state_file_hash, FullNodeOptions opts, std::shared_ptr<FullNodeRateLimiter> limiter,
                    std::shared_ptr<RefusalAnswerBudget> refusal_answers, td::actor::ActorId<keyring::Keyring> keyring,
                    td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<overlay::Overlays> overlays,
                    td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                    td::actor::ActorId<adnl::AdnlExtClient> client, td::actor::ActorId<FullNode> full_node, bool active,
                    bool enable_plumtree_broadcast, std::shared_ptr<nodeinfo::DeliveryBudget> build_records = nullptr);

 private:
  bool use_new_download() const {
    return false;
  }

  ShardIdFull shard_;
  BlockHandle handle_;
  td::Promise<td::Unit> sync_promise_;

  PublicKeyHash local_id_;
  adnl::AdnlNodeIdShort adnl_id_;
  FileHash zero_state_file_hash_;

  td::actor::ActorId<keyring::Keyring> keyring_;
  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  td::actor::ActorId<adnl::AdnlExtClient> client_;
  td::actor::ActorId<FullNode> full_node_;
  // The permits for node build records on their way from the overlay's
  // callback to the full node, shared with that callback. The full node
  // hands its own to the shards it creates; a shard created without one has
  // its own.
  std::shared_ptr<nodeinfo::DeliveryBudget> build_record_budget_;
  // The masterchain's public overlay as the way node build records arrive:
  // the generation of the overlay this shard created last, zero before the
  // first, the generation the overlay manager was last asked about, and
  // whether the receive rules of the validator keys were set.
  td::uint64 build_record_overlay_generation_ = 0;
  td::uint64 build_record_overlay_asked_ = 0;
  bool build_record_rules_set_ = false;
  void build_record_overlay_created();
  void build_record_overlay_withdrawn();
  void confirm_build_record_overlay();
  void build_record_overlay_answered(td::uint64 generation, bool registered);
  void build_record_neighbours_answered(td::uint64 generation, td::Result<td::uint32> count,
                                        td::Promise<BuildRecordNeighbours> promise);

  overlay::OverlayIdFull overlay_id_full_;
  overlay::OverlayIdShort overlay_id_;
  PublicKeyHash sign_cert_by_ = PublicKeyHash::zero();
  td::Timestamp update_certificate_at_;
  td::Timestamp sync_completed_at_;

  std::shared_ptr<tos::overlay::Certificate> cert_;
  std::shared_ptr<tos::overlay::Certificate> adnl_source_cert_;
  overlay::OverlayPrivacyRules rules_;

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

  bool active_;
  bool enable_plumtree_broadcast_;
  bool is_original_sender_ = false;

  FullNodeOptions opts_;

  std::set<td::Bits256> my_ext_msg_broadcasts_;
  std::set<td::Bits256> processed_ext_msg_broadcasts_;
  td::Timestamp cleanup_processed_ext_msg_at_;

  ShardQueryAdmission admission_;
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
