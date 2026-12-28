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
#include "td/actor/PromiseFuture.h"
#include "td/utils/port/Poll.h"

#include "download-route.h"
#include "full-node-query-handler.h"
#include "full-node-shard-admission.h"
#include "full-node-shard.h"

namespace tos {

namespace validator {

namespace fullnode {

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

  void create_overlay();
  void update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) override;
  void set_active(bool active) override;
  void set_params(bool active, bool enable_plumtree_broadcast) override;

  void set_config(FullNodeConfig config) override {
    opts_.config_ = config;
  }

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

  void send_ihr_message(td::BufferSlice data) override;
  void send_external_message(td::BufferSlice data) override;
  void send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                            td::BufferSlice data) override;
  void send_block_finality_broadcast(BlockFinalityBroadcast finality) override;

  void download_next_blocks(BlockHandle handle, td::Promise<BlockHandle> promise) override;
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

  FullNodeShardImpl(ShardIdFull shard, PublicKeyHash local_id, adnl::AdnlNodeIdShort adnl_id,
                    FileHash zero_state_file_hash, FullNodeOptions opts, std::shared_ptr<FullNodeRateLimiter> limiter,
                    std::shared_ptr<RefusalAnswerBudget> refusal_answers, td::actor::ActorId<keyring::Keyring> keyring,
                    td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<overlay::Overlays> overlays,
                    td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                    td::actor::ActorId<adnl::AdnlExtClient> client, td::actor::ActorId<FullNode> full_node, bool active,
                    bool enable_plumtree_broadcast, std::shared_ptr<nodeinfo::DeliveryBudget> build_records = nullptr,
                    td::uint64 overlay_owner_number = 0);

 protected:
  // For a test that derives from this actor.
  DownloadRoute &download_route() {
    return route_;
  }

 private:
  bool use_new_download() const {
    return false;
  }

  ShardIdFull shard_;

  PublicKeyHash local_id_;
  adnl::AdnlNodeIdShort adnl_id_;
  FileHash zero_state_file_hash_;

  td::actor::ActorId<keyring::Keyring> keyring_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  td::actor::ActorId<adnl::AdnlExtClient> client_;
  td::actor::ActorId<FullNode> full_node_;
  // Higher than that of every shard actor the full node made before.
  td::uint64 overlay_owner_number_;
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

  std::shared_ptr<tos::overlay::Certificate> cert_;
  std::shared_ptr<tos::overlay::Certificate> adnl_source_cert_;
  overlay::OverlayPrivacyRules rules_;

  bool active_;
  bool enable_plumtree_broadcast_;
  bool is_original_sender_ = false;

  FullNodeOptions opts_;

  std::set<td::Bits256> my_ext_msg_broadcasts_;
  std::set<td::Bits256> processed_ext_msg_broadcasts_;
  td::Timestamp cleanup_processed_ext_msg_at_;

  DownloadRoute route_;
  FullNodeQueryHandler query_handler_;
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
