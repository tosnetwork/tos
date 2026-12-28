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
#include <algorithm>
#include <atomic>
#include <type_traits>

#include "adnl/utils.hpp"
#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api_json.h"
#include "nodeinfo/build-record-receiver.h"
#include "nodeinfo/build-record-sender.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/SharedSlice.h"
#include "td/utils/buffer.h"
#include "tl/tl_json.h"
#include "tos/tos-io.hpp"
#include "tos/tos-shard.h"

#include "checksum.h"
#include "full-node-serializer.hpp"
#include "full-node-shard.hpp"
#include "overlays.h"

namespace tos {

namespace validator {

namespace fullnode {

namespace {

constexpr const char *k_called_from_public = "public";
constexpr size_t k_ed25519_signature_size = 64;

}  // namespace

void FullNodeShardImpl::create_overlay() {
  class Callback : public overlay::Overlays::Callback {
   public:
    void receive_message(adnl::AdnlNodeIdShort src, overlay::OverlayIdShort overlay_id, td::BufferSlice data) override {
      td::actor::send_closure(node_, &FullNodeShardImpl::receive_message, src, std::move(data));
    }
    void receive_query(adnl::AdnlNodeIdShort src, overlay::OverlayIdShort overlay_id, td::BufferSlice data,
                       td::Promise<td::BufferSlice> promise) override {
      td::actor::send_closure(node_, &FullNodeShardImpl::receive_query, src, std::move(data),
                              adnl::ignore_answer_metadata(std::move(promise)));
    }
    // The shard's answers to capacity refusals carry a short delivery
    // deadline, so it takes the answer promise that can carry it.
    void receive_query_ex(adnl::AdnlNodeIdShort src, overlay::OverlayIdShort overlay_id, td::BufferSlice data,
                          td::Promise<adnl::AdnlQueryAnswer> promise) override {
      td::actor::send_closure(node_, &FullNodeShardImpl::receive_query, src, std::move(data), std::move(promise));
    }
    void receive_broadcast(PublicKeyHash src, overlay::OverlayIdShort overlay_id, td::BufferSlice data) override {
      td::actor::send_closure(node_, &FullNodeShardImpl::receive_broadcast, src, std::move(data));
    }
    // A node build record is read only here: from a simple broadcast, whose
    // verified key is at hand, of the masterchain's overlay. Everything else,
    // and a record on any other shard, goes on as a broadcast of any kind
    // does, at the cost it always had. What is a record is decided on this
    // thread, before anything is queued, so that a record is queued only
    // with a permit and in a form of fixed size.
    void receive_simple_broadcast(overlay::SimpleBroadcastInfo info, overlay::OverlayIdShort overlay_id,
                                  td::BufferSlice data) override {
      if (!nodeinfo::takes_build_record(masterchain_, data.as_slice())) {
        receive_broadcast(info.source.compute_short_id(), overlay_id, std::move(data));
        return;
      }
      // Nothing is copied or hashed for a record that finds no permit.
      auto permit = nodeinfo::DeliveryBudget::take(build_records_);
      if (!permit) {
        return;
      }
      auto delivery = nodeinfo::Delivery::of_payload(data.as_slice());
      if (!delivery) {
        return;
      }
      delivery->set_source(info.source, info.signature_size, info.flags);
      td::actor::send_closure(node_, &FullNodeShardImpl::receive_build_record, *delivery, std::move(permit));
    }
    void check_broadcast(PublicKeyHash src, overlay::OverlayIdShort overlay_id, td::BufferSlice data,
                         td::Promise<td::Unit> promise) override {
      td::actor::send_closure(node_, &FullNodeShardImpl::check_broadcast, src, std::move(data), std::move(promise));
    }
    void get_stats_extra(td::Promise<std::string> promise) override {
      td::actor::send_closure(node_, &FullNodeShardImpl::get_stats_extra, std::move(promise));
    }
    Callback(td::actor::ActorId<FullNodeShardImpl> node, bool masterchain,
             std::shared_ptr<nodeinfo::DeliveryBudget> build_records)
        : node_(node), masterchain_(masterchain), build_records_(std::move(build_records)) {
    }

   private:
    td::actor::ActorId<FullNodeShardImpl> node_;
    bool masterchain_;
    std::shared_ptr<nodeinfo::DeliveryBudget> build_records_;
  };
  overlay::OverlayOptions opts;
  opts.name_ = "shard" + shard_.to_str();
  opts.owner_number_ = overlay_owner_number_;
  opts.announce_self_ = active_;
  opts.broadcast_speed_multiplier_ = opts_.public_broadcast_speed_multiplier_;
  opts.enable_plumtree_broadcast_ = enable_plumtree_broadcast_;
  opts.is_original_sender_ = is_original_sender_;
  if (opts_.public_rebroadcast_enabled_) {
    opts.is_original_sender_ = true;
    opts.plumtree_fec_options_.original_sender_eager_limit_ = opts_.public_rebroadcast_fanout_;
    opts.plumtree_fec_options_.active_neighbours_ = opts_.public_rebroadcast_fanout_;
    opts.max_peers_ = std::max(opts.max_peers_, opts_.public_rebroadcast_fanout_);
  }

  td::actor::send_closure(overlays_, &overlay::Overlays::create_public_overlay_ex, adnl_id_, overlay_id_full_.clone(),
                          std::make_unique<Callback>(actor_id(this), shard_.is_masterchain(), build_record_budget_),
                          rules_,
                          PSTRING() << "{ \"type\": \"shard\", \"shard_id\": " << get_shard()
                                    << ", \"workchain_id\": " << get_workchain() << " }",
                          opts);

  if (cert_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::update_certificate, adnl_id_, overlay_id_, local_id_, cert_);
  }
  auto adnl_source = full_node_adnl_source();
  if (!adnl_source.is_zero() && adnl_source != local_id_ && adnl_source_cert_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::update_certificate, adnl_id_, overlay_id_, adnl_source,
                            adnl_source_cert_);
  }
  build_record_overlay_created();
}

void FullNodeShardImpl::check_broadcast(PublicKeyHash src, td::BufferSlice broadcast, td::Promise<td::Unit> promise) {
  TRY_RESULT_PROMISE(promise, message,
                     fetch_tl_object<tos_api::tosNode_externalMessageBroadcast>(std::move(broadcast), true));
  if (opts_.config_.ext_messages_broadcast_disabled_) {
    promise.set_error(td::Status::Error("rebroadcasting external messages is disabled"));
    promise = [](td::Result<td::Unit>) {};
  }
  process_external_message_broadcast(src, *message, std::move(promise));
}

void FullNodeShardImpl::process_external_message_broadcast(PublicKeyHash src,
                                                           tos_api::tosNode_externalMessageBroadcast &message,
                                                           td::Promise<td::Unit> promise) {
  if (!active_) {
    return promise.set_error(td::Status::Error("cannot process broadcast: shard is not active"));
  }
  auto hash = td::sha256_bits256(message.message_->data_);
  if (!processed_ext_msg_broadcasts_.insert(hash).second) {
    return promise.set_error(td::Status::Error("duplicate external message broadcast"));
  }
  if (my_ext_msg_broadcasts_.contains(hash)) {
    // Don't process messages that were sent by us
    promise.set_result(td::Unit());
    return;
  }
  if (opts_.public_rebroadcast_enabled_ && !opts_.config_.ext_messages_broadcast_disabled_) {
    auto checked =
        td::PromiseCreator::lambda([promise = std::move(promise), full_node = full_node_, shard = shard_,
                                    data = message.message_->data_.clone()](td::Result<td::Unit> result) mutable {
          if (result.is_ok()) {
            td::actor::send_closure(full_node, &FullNode::relay_external_message_to_fast_sync, shard, std::move(data));
          }
          promise.set_result(std::move(result));
        });
    td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::new_external_message_broadcast,
                            std::move(message.message_->data_), 0, td::optional<PublicKeyHash>{src},
                            std::move(checked));
    return;
  }
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::new_external_message_broadcast,
                          std::move(message.message_->data_), 0, td::optional<PublicKeyHash>{src}, std::move(promise));
}

void FullNodeShardImpl::update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) {
  td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_numbered_overlay, adnl_id_, overlay_id_,
                          overlay_owner_number_);
  adnl_id_ = adnl_id;
  route_.set_local_id(adnl_id);
  adnl_source_cert_.reset();
  create_overlay();
  promise.set_value(td::Unit{});
}

void FullNodeShardImpl::set_active(bool active) {
  set_params(active, enable_plumtree_broadcast_);
}

void FullNodeShardImpl::set_params(bool active, bool enable_plumtree_broadcast) {
  bool changed = false;
  if (!shard_.is_masterchain() && active_ != active) {
    active_ = active;
    changed = true;
  }
  if (enable_plumtree_broadcast_ != enable_plumtree_broadcast) {
    enable_plumtree_broadcast_ = enable_plumtree_broadcast;
    changed = true;
  }
  if (!changed) {
    return;
  }
  td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_numbered_overlay, adnl_id_, overlay_id_,
                          overlay_owner_number_);
  create_overlay();
}

void FullNodeShardImpl::receive_query(adnl::AdnlNodeIdShort src, td::BufferSlice query,
                                      td::Promise<adnl::AdnlQueryAnswer> promise) {
  if (!active_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_message, src, adnl_id_, overlay_id_,
                            create_serialize_tl_object<tos_api::tosNode_forgetPeer>());
    promise.set_error(td::Status::Error("shard is inactive"));
    return;
  }
  query_handler_.receive_query(src, std::move(query), std::move(promise));
}

void FullNodeShardImpl::receive_message(adnl::AdnlNodeIdShort src, td::BufferSlice data) {
  auto B = fetch_tl_object<tos_api::tosNode_forgetPeer>(std::move(data), true);
  if (B.is_error()) {
    return;
  }
  VLOG(FULL_NODE_DEBUG) << "Got tosNode.forgetPeer from " << src;
  route_.remove_neighbour(src);
  td::actor::send_closure(overlays_, &overlay::Overlays::forget_peer, adnl_id_, overlay_id_, src);
}

void FullNodeShardImpl::process_broadcast(PublicKeyHash src, tos_api::tosNode_ihrMessageBroadcast &query) {
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::new_ihr_message,
                          std::move(query.message_->data_));
}

void FullNodeShardImpl::process_broadcast(PublicKeyHash src, tos_api::tosNode_externalMessageBroadcast &query) {
  process_external_message_broadcast(src, query, [](td::Result<td::Unit>) {});
}

void FullNodeShardImpl::process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcast &query) {
  process_block_candidate_broadcast(src, query);
}

void FullNodeShardImpl::process_broadcast(PublicKeyHash src,
                                          tos_api::tosNode_newBlockCandidateBroadcastCompressed &query) {
  process_block_candidate_broadcast(src, query);
}

void FullNodeShardImpl::process_broadcast(PublicKeyHash src,
                                          tos_api::tosNode_newBlockCandidateBroadcastCompressedV2 &query) {
  process_block_candidate_broadcast(src, query);
}

void FullNodeShardImpl::process_block_candidate_broadcast(PublicKeyHash src, tos_api::tosNode_Broadcast &query) {
  BlockIdExt block_id;
  CatchainSeqno cc_seqno;
  td::uint32 validator_set_hash;
  td::BufferSlice data;
  auto S = deserialize_block_candidate_broadcast(query, block_id, cc_seqno, validator_set_hash, data,
                                                 overlay::Overlays::max_fec_broadcast_size(), k_called_from_public);
  if (S.is_error()) {
    VLOG(FULL_NODE_WARNING) << "received bad block candidate from " << src << " : " << S;
    return;
  }
  if (data.size() > FullNode::max_block_size()) {
    VLOG(FULL_NODE_WARNING) << "received block candidate with too big size from " << src;
    return;
  }
  if (td::sha256_bits256(data.as_slice()) != block_id.file_hash) {
    VLOG(FULL_NODE_WARNING) << "received block candidate with incorrect file hash from " << src;
    return;
  }
  VLOG(FULL_NODE_DEBUG) << "Received newBlockCandidate from " << src << ": " << block_id.to_str();
  td::actor::send_closure(full_node_, &FullNode::process_block_candidate_broadcast, block_id, cc_seqno,
                          validator_set_hash, std::move(data), BroadcastSource::public_overlay, false);
}

void FullNodeShardImpl::process_broadcast(PublicKeyHash src, tos_api::tosNode_blockFinalityBroadcast &query,
                                          std::size_t received_bytes) {
  auto finality = deserialize_block_finality_broadcast(query);
  if (finality.is_error()) {
    LOG(DEBUG) << "Dropped blockFinalityBroadcast because of malformed signatures: " << finality.move_as_error();
    return;
  }
  auto parsed_finality = finality.move_as_ok();
  parsed_finality.received_bytes = received_bytes;
  measurement::record_trace_lazy([&] { return block_finality_broadcast_trace_id(parsed_finality); },
                                 measurement::TraceStage::peer_finality_broadcast_received, received_bytes);
  VLOG(FULL_NODE_DEBUG) << "Received blockFinalityBroadcast in public overlay from " << src << ": "
                        << parsed_finality.block_id.to_str();
  td::actor::send_closure(full_node_, &FullNode::process_block_finality_broadcast, std::move(parsed_finality), src,
                          BroadcastSource::public_overlay, false);
}

void FullNodeShardImpl::receive_broadcast(PublicKeyHash src, td::BufferSlice broadcast) {
  if (!active_) {
    return;
  }
  auto received_bytes = broadcast.size();
  auto B = fetch_tl_object<tos_api::tosNode_Broadcast>(std::move(broadcast), true);
  if (B.is_error()) {
    return;
  }

  tos_api::downcast_call(*B.move_as_ok().get(), [src, Self = this, received_bytes](auto &obj) {
    using Broadcast = std::decay_t<decltype(obj)>;
    if constexpr (std::is_same_v<Broadcast, tos_api::tosNode_blockFinalityBroadcast>) {
      Self->process_broadcast(src, obj, received_bytes);
    } else {
      Self->process_broadcast(src, obj);
    }
  });
}

void FullNodeShardImpl::receive_build_record(nodeinfo::Delivery delivery, nodeinfo::DeliveryBudget::Permit permit) {
  if (!active_) {
    return;
  }
  td::actor::send_closure(full_node_, &FullNode::receive_build_record, delivery, std::move(permit));
}

void FullNodeShardImpl::send_ihr_message(td::BufferSlice data) {
  if (!client_.empty()) {
    UNREACHABLE();
    return;
  }
  auto B = create_serialize_tl_object<tos_api::tosNode_ihrMessageBroadcast>(
      create_tl_object<tos_api::tosNode_ihrMessage>(std::move(data)));
  auto source = choose_outbound_source(static_cast<td::uint32>(B.size()),
                                       B.size() > overlay::Overlays::max_simple_broadcast_size());
  if (B.size() <= overlay::Overlays::max_simple_broadcast_size()) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_ex, adnl_id_, overlay_id_, source, 0,
                            std::move(B));
  } else {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_fec_ex, adnl_id_, overlay_id_, source, 0,
                            std::move(B));
  }
}

void FullNodeShardImpl::send_external_message(td::BufferSlice data) {
  if (opts_.config_.ext_messages_broadcast_disabled_) {
    return;
  }
  if (!client_.empty()) {
    td::actor::send_closure(client_, &adnl::AdnlExtClient::send_query, "send_ext_query",
                            create_serialize_tl_object_suffix<tos_api::tosNode_query>(
                                create_serialize_tl_object<tos_api::tosNode_slave_sendExtMessage>(
                                    create_tl_object<tos_api::tosNode_externalMessage>(std::move(data)))),
                            td::Timestamp::in(1.0), [](td::Result<td::BufferSlice> R) {
                              if (R.is_error()) {
                                VLOG(FULL_NODE_WARNING) << "failed to send ext message: " << R.move_as_error();
                              }
                            });
    return;
  }
  td::Bits256 hash = td::sha256_bits256(data);
  if (processed_ext_msg_broadcasts_.count(hash)) {
    return;
  }
  my_ext_msg_broadcasts_.insert(hash);
  auto B = create_serialize_tl_object<tos_api::tosNode_externalMessageBroadcast>(
      create_tl_object<tos_api::tosNode_externalMessage>(std::move(data)));
  auto source = choose_outbound_source(static_cast<td::uint32>(B.size()),
                                       B.size() > overlay::Overlays::max_simple_broadcast_size());
  if (B.size() <= overlay::Overlays::max_simple_broadcast_size()) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_ex, adnl_id_, overlay_id_, source, 0,
                            std::move(B));
  } else {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_fec_ex, adnl_id_, overlay_id_, source,
                            overlay::Overlays::BroadcastFlagFixedNeighbours(), std::move(B));
  }
}

void FullNodeShardImpl::send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                                             td::BufferSlice data) {
  if (!client_.empty()) {
    UNREACHABLE();
    return;
  }
  if (!enable_plumtree_broadcast_) {
    return;
  }
  auto B = serialize_block_candidate_broadcast(block_id, cc_seqno, validator_set_hash, data, true,
                                               k_called_from_public);  // compression enabled
  if (B.is_error()) {
    VLOG(FULL_NODE_WARNING) << "failed to serialize Plumtree block candidate broadcast: " << B.move_as_error();
    return;
  }
  VLOG(FULL_NODE_DEBUG) << "Sending Plumtree newBlockCandidate: " << block_id.to_str();
  auto payload = B.move_as_ok();
  auto source = choose_outbound_source(static_cast<td::uint32>(payload.size()), true);
  td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_plumtree_fec, adnl_id_, overlay_id_, source,
                          overlay::Overlays::BroadcastFlagAnySender(), std::move(payload));
}

void FullNodeShardImpl::send_block_finality_broadcast(BlockFinalityBroadcast finality) {
  if (!client_.empty()) {
    UNREACHABLE();
    return;
  }
  if (!enable_plumtree_broadcast_) {
    return;
  }
  VLOG(FULL_NODE_DEBUG) << "Sending Plumtree blockFinalityBroadcast in public overlay: " << finality.block_id.to_str();
  auto broadcast_id = block_finality_broadcast_transport_id(finality);
  auto payload = serialize_block_finality_broadcast(finality);
  measurement::record_trace_lazy([&] { return block_finality_broadcast_trace_id(finality); },
                                 measurement::TraceStage::finality_broadcast_sent, payload.size());
  auto source = choose_outbound_source(static_cast<td::uint32>(payload.size()), true);
  td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_plumtree, adnl_id_, overlay_id_, source,
                          overlay::Overlays::BroadcastFlagAnySender(), broadcast_id, std::move(payload));
}

void FullNodeShardImpl::download_next_blocks(BlockHandle handle, td::Promise<BlockHandle> promise) {
  route_.download_next_blocks(std::move(handle), std::move(promise));
}

void FullNodeShardImpl::download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                       td::Promise<ReceivedBlock> promise) {
  route_.download_block(id, priority, timeout, std::move(promise));
}

void FullNodeShardImpl::download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                            td::Promise<DownloadedPersistentState> promise) {
  route_.download_zero_state(id, priority, timeout, std::move(promise));
}

void FullNodeShardImpl::download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id,
                                                  PersistentStateType type, td::uint32 priority, td::Timestamp timeout,
                                                  td::Promise<DownloadedPersistentState> promise) {
  route_.download_persistent_state(id, masterchain_block_id, type, priority, timeout, std::move(promise));
}

void FullNodeShardImpl::download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                             td::Promise<td::BufferSlice> promise) {
  route_.download_block_proof(block_id, priority, timeout, std::move(promise));
}

void FullNodeShardImpl::download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                                  td::Promise<td::BufferSlice> promise) {
  route_.download_block_proof_link(block_id, priority, timeout, std::move(promise));
}

void FullNodeShardImpl::get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout,
                                            td::Promise<std::vector<BlockIdExt>> promise) {
  route_.get_next_key_blocks(block_id, timeout, std::move(promise));
}

void FullNodeShardImpl::download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix,
                                         ArchiveDownloadDir tmp_dir, td::Timestamp timeout, td::uint32 window,
                                         bool speculative, td::Promise<std::string> promise) {
  route_.download_archive(masterchain_seqno, shard_prefix, std::move(tmp_dir), timeout, window, speculative,
                          std::move(promise));
}

void FullNodeShardImpl::probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                                     td::Promise<startup_catchup::RoundResult> promise) {
  if (!shard_.is_masterchain()) {
    promise.set_error(td::Status::Error(ErrorCode::error, "successor probes go to the masterchain overlay"));
    return;
  }
  route_.probe_next_masterchain_block(prev, deadline, probe_budget, std::move(promise));
}

void FullNodeShardImpl::download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                                     block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                                     td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) {
  route_.download_out_msg_queue_proof(dst_shard, std::move(blocks), limits, timeout, std::move(promise));
}

void FullNodeShardImpl::alarm() {
  auto route_alarm = route_.alarm();
  if (update_certificate_at_ && update_certificate_at_.is_in_past()) {
    if (!sign_cert_by_.is_zero()) {
      sign_new_certificate(sign_cert_by_);
      update_certificate_at_ = td::Timestamp::in(30.0);
    } else {
      update_certificate_at_ = td::Timestamp::never();
    }
  }
  if (cleanup_processed_ext_msg_at_ && cleanup_processed_ext_msg_at_.is_in_past()) {
    processed_ext_msg_broadcasts_.clear();
    my_ext_msg_broadcasts_.clear();
    cleanup_processed_ext_msg_at_ = td::Timestamp::in(60.0);
  }
  alarm_timestamp().relax(update_certificate_at_);
  alarm_timestamp().relax(route_alarm);
  alarm_timestamp().relax(cleanup_processed_ext_msg_at_);
}

void FullNodeShardImpl::start_up() {
  if (client_.empty()) {
    auto X = create_hash_tl_object<tos_api::tosNode_shardPublicOverlayId>(get_workchain(), get_shard(),
                                                                          zero_state_file_hash_);
    td::BufferSlice b{32};
    b.as_slice().copy_from(as_slice(X));
    overlay_id_full_ = overlay::OverlayIdFull{std::move(b)};
    overlay_id_ = overlay_id_full_.compute_short_id();
    rules_ = overlay::OverlayPrivacyRules{overlay::Overlays::max_fec_broadcast_size()};

    query_handler_.start();
    create_overlay();

    route_.start(overlay_id_);
    cleanup_processed_ext_msg_at_ = td::Timestamp::now();
    alarm_timestamp().relax(td::Timestamp::now());
  }
}

void FullNodeShardImpl::tear_down() {
  query_handler_.stop();
  build_record_overlay_withdrawn();
  td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_numbered_overlay, adnl_id_, overlay_id_,
                          overlay_owner_number_);
  if (!full_node_.empty()) {
    td::actor::send_closure(overlays_, &tos::overlay::Overlays::confirm_previous,
                            [full_node = full_node_, number = overlay_owner_number_](td::Result<td::Unit>) {
                              td::actor::send_closure(full_node, &FullNode::shard_actor_gone, number);
                            });
  }
}

void FullNodeShardImpl::sign_new_certificate(PublicKeyHash sign_by) {
  if (sign_by.is_zero()) {
    return;
  }

  tos::overlay::Certificate cert{
      sign_by, static_cast<td::int32>(td::Clocks::system() + 3600), overlay::Overlays::max_fec_broadcast_size(),
      overlay::CertificateFlags::Trusted | overlay::CertificateFlags::AllowFec, td::BufferSlice{}};
  auto to_sign = cert.to_sign(overlay_id_, local_id_);

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), cert = std::move(cert), local_id = local_id_](
                                          td::Result<std::pair<td::BufferSlice, PublicKey>> R) mutable {
    if (R.is_error()) {
      // ignore
      VLOG(FULL_NODE_WARNING) << "failed to create certificate: failed to sign: " << R.move_as_error();
    } else {
      auto p = R.move_as_ok();
      cert.set_signature(std::move(p.first));
      cert.set_issuer(p.second);
      td::actor::send_closure(SelfId, &FullNodeShardImpl::signed_new_certificate, std::move(cert), local_id);
    }
  });
  td::actor::send_closure(keyring_, &tos::keyring::Keyring::sign_add_get_public_key, sign_by, std::move(to_sign),
                          std::move(P));
}

void FullNodeShardImpl::signed_new_certificate(overlay::Certificate cert, PublicKeyHash local_id) {
  if (local_id != local_id_) {
    return;
  }
  LOG(WARNING) << "updated certificate";
  cert_ = std::make_shared<overlay::Certificate>(std::move(cert));
  td::actor::send_closure(overlays_, &overlay::Overlays::update_certificate, adnl_id_, overlay_id_, local_id_, cert_);
}

PublicKeyHash FullNodeShardImpl::full_node_adnl_source() const {
  return adnl_id_.is_zero() ? PublicKeyHash::zero() : adnl_id_.pubkey_hash();
}

bool FullNodeShardImpl::has_valid_certificate_for_source(const PublicKeyHash &source,
                                                         const std::shared_ptr<tos::overlay::Certificate> &cert,
                                                         td::uint32 payload_size, bool is_fec) const {
  if (!cert) {
    return false;
  }
  return cert->check(source, overlay_id_, static_cast<td::int32>(td::Clocks::system()), payload_size, is_fec) ==
             overlay::BroadcastCheckResult::Allowed &&
         rules_.is_authorized_key(cert->issuer_hash());
}

PublicKeyHash FullNodeShardImpl::choose_outbound_source(td::uint32 payload_size, bool is_fec) const {
  auto adnl_source = full_node_adnl_source();
  if (!adnl_source.is_zero() && adnl_source != local_id_ &&
      has_valid_certificate_for_source(adnl_source, adnl_source_cert_, payload_size, is_fec)) {
    return adnl_source;
  }
  return local_id_;
}

void FullNodeShardImpl::sign_overlay_certificate(PublicKeyHash signed_key, td::uint32 expire_at, td::uint32 max_size,
                                                 td::Promise<td::BufferSlice> promise) {
  auto sign_by = sign_cert_by_;
  if (sign_by.is_zero()) {
    promise.set_error(td::Status::Error("Node has no key with signing authority"));
    return;
  }

  tos::overlay::Certificate cert{sign_by, static_cast<td::int32>(expire_at), max_size,
                                 overlay::CertificateFlags::Trusted | overlay::CertificateFlags::AllowFec,
                                 td::BufferSlice{}};
  auto to_sign = cert.to_sign(overlay_id_, signed_key);

  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), expire_at = expire_at, max_size = max_size,
       promise = std::move(promise)](td::Result<std::pair<td::BufferSlice, PublicKey>> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error_prefix("failed to create certificate: failed to sign: "));
        } else {
          auto p = R.move_as_ok();
          auto c = tos::create_serialize_tl_object<tos::tos_api::overlay_certificate>(
              p.second.tl(), static_cast<td::int32>(expire_at), max_size, std::move(p.first));
          promise.set_value(std::move(c));
        }
      });
  td::actor::send_closure(keyring_, &tos::keyring::Keyring::sign_add_get_public_key, sign_by, std::move(to_sign),
                          std::move(P));
}

void FullNodeShardImpl::import_overlay_certificate(PublicKeyHash signed_key,
                                                   std::shared_ptr<tos::overlay::Certificate> cert,
                                                   td::Promise<td::Unit> promise) {
  if (!cert) {
    promise.set_error(td::Status::Error("empty certificate"));
    return;
  }
  if (cert->signature().size() != k_ed25519_signature_size) {
    promise.set_error(td::Status::Error(PSTRING() << "bad certificate signature size: " << cert->signature().size()));
    return;
  }
  auto check = cert->check(signed_key, overlay_id_, static_cast<td::int32>(td::Clocks::system()),
                           overlay::Overlays::max_fec_broadcast_size(), true,
                           /* skip_check_signature = */ false);
  if (check != overlay::BroadcastCheckResult::Allowed) {
    promise.set_error(td::Status::Error("certificate is not valid for this shard overlay"));
    return;
  }
  if (!rules_.is_authorized_key(cert->issuer_hash())) {
    promise.set_error(td::Status::Error(PSTRING() << "certificate issuer is not authorized for this shard overlay: "
                                                  << cert->issuer_hash()));
    return;
  }
  auto adnl_source = full_node_adnl_source();
  bool usable_for_local_source = signed_key == local_id_;
  bool usable_for_adnl_source = !adnl_source.is_zero() && signed_key == adnl_source;
  LOG(INFO) << "shard overlay cert accepted shard=" << shard_.to_str() << " signed_key=" << signed_key
            << " local_id=" << local_id_ << " adnl_source=" << adnl_source << " issuer=" << cert->issuer_hash()
            << " usable_for_local_source=" << usable_for_local_source
            << " usable_for_adnl_source=" << usable_for_adnl_source;
  if (usable_for_local_source) {
    cert_ = cert;
  }
  if (usable_for_adnl_source) {
    adnl_source_cert_ = cert;
  }
  td::actor::send_closure(overlays_, &tos::overlay::Overlays::update_certificate, adnl_id_, overlay_id_, signed_key,
                          cert);
  promise.set_value(td::Unit());
}

void FullNodeShardImpl::get_build_record_neighbours(td::Promise<BuildRecordNeighbours> promise) {
  if (!active_ || !client_.empty() || build_record_overlay_generation_ == 0) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "the shard has no active overlay"));
    return;
  }
  // One number from this shard's own overlay: how many ordinary neighbours
  // a simple broadcast chooses its targets among, which may be more than it
  // is sent to. No other overlay and no application callback is waited for.
  // The answer comes back through this actor with the generation of the
  // overlay that was asked. The caller's promise travels with the question
  // and with the answer and is held nowhere else, so it completes or is
  // destroyed with them.
  td::actor::send_closure(
      overlays_, &overlay::Overlays::get_overlay_neighbours_count, adnl_id_, overlay_id_,
      td::PromiseCreator::lambda([SelfId = actor_id(this), generation = build_record_overlay_generation_,
                                  promise = std::move(promise)](td::Result<td::uint32> R) mutable {
        td::actor::send_closure(SelfId, &FullNodeShardImpl::build_record_neighbours_answered, generation, std::move(R),
                                std::move(promise));
      }));
}

void FullNodeShardImpl::build_record_neighbours_answered(td::uint64 generation, td::Result<td::uint32> count,
                                                         td::Promise<BuildRecordNeighbours> promise) {
  if (count.is_error()) {
    promise.set_error(count.move_as_error());
    return;
  }
  // The overlay that was asked has been replaced, with another local id or
  // other parameters. What it had says nothing of the one that would send:
  // a new overlay starts without neighbours.
  if (generation != build_record_overlay_generation_ || !active_ || !client_.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "the overlay that was asked has been replaced"));
    return;
  }
  promise.set_value(BuildRecordNeighbours{count.move_as_ok(), generation});
}

namespace {
// One sequence for the whole process: an overlay created later has the
// greater generation, whichever shard actor created it.
std::atomic<td::uint64> build_record_overlay_generations{0};
}  // namespace

void FullNodeShardImpl::build_record_overlay_created() {
  if (!shard_.is_masterchain() || full_node_.empty()) {
    return;
  }
  // Whatever was confirmed of the overlay before this one is void from here
  // on: the full node hears of the new generation before any answer for it.
  build_record_overlay_generation_ = ++build_record_overlay_generations;
  td::actor::send_closure(full_node_, &FullNode::build_record_overlay_changed, build_record_overlay_generation_, false);
  confirm_build_record_overlay();
}

void FullNodeShardImpl::build_record_overlay_withdrawn() {
  if (build_record_overlay_generation_ == 0 || full_node_.empty()) {
    return;
  }
  td::actor::send_closure(full_node_, &FullNode::build_record_overlay_changed, build_record_overlay_generation_, false);
}

void FullNodeShardImpl::confirm_build_record_overlay() {
  // Nothing is asked for a shard that takes no part in the public overlay,
  // nor before the rules with the validator keys have been sent.
  if (build_record_overlay_generation_ == 0 || !active_ || !client_.empty() || !build_record_rules_set_ ||
      full_node_.empty()) {
    return;
  }
  // Once for each overlay: a later change of the rules of an overlay that
  // was asked about asks nothing, unless the question failed.
  if (build_record_overlay_asked_ == build_record_overlay_generation_) {
    return;
  }
  build_record_overlay_asked_ = build_record_overlay_generation_;
  // The question follows, from this actor to the overlay manager, the
  // creation of the overlay and every change of its rules sent so far, and
  // the manager takes this actor's messages in the order they were sent. It
  // answers an error for an overlay it does not run; for one it runs it
  // passes the question to the overlay, behind the rules it passed before,
  // and the overlay answers. So an answer without an error says that this
  // overlay was registered and had those rules when it answered. The number
  // in the answer is not looked at: no neighbour is waited for. The answer
  // comes back through this actor, so that none outlives it, and goes on
  // with the generation it was asked for: the full node refuses one that is
  // no longer the newest.
  td::actor::send_closure(
      overlays_, &overlay::Overlays::get_overlay_neighbours_count, adnl_id_, overlay_id_,
      td::PromiseCreator::lambda(
          [SelfId = actor_id(this), generation = build_record_overlay_generation_](td::Result<td::uint32> R) {
            td::actor::send_closure(SelfId, &FullNodeShardImpl::build_record_overlay_answered, generation, R.is_ok());
          }));
}

void FullNodeShardImpl::build_record_overlay_answered(td::uint64 generation, bool registered) {
  if (!registered) {
    // Nothing is confirmed. The next change of the rules asks again.
    if (build_record_overlay_asked_ == generation) {
      build_record_overlay_asked_ = 0;
    }
    return;
  }
  td::actor::send_closure(full_node_, &FullNode::build_record_overlay_changed, generation, true);
}

void FullNodeShardImpl::send_build_record(td::uint64 overlay_generation, PublicKeyHash send_as,
                                          td::BufferSlice record) {
  // Sent like any other simple broadcast of this shard, with the seat's own
  // transport key as the source. The overlay checks that source, signs, and
  // delivers the broadcast to this node through the same entry a peer's
  // arrives by; nothing here stores the record.
  if (!active_ || !client_.empty() || record.size() > overlay::Overlays::max_simple_broadcast_size()) {
    return;
  }
  // The record was made for the overlay whose neighbours were counted. If
  // that overlay has been replaced since, the record is not sent through the
  // replacement, which may have no neighbour yet. The sender's next round
  // counts the new overlay's neighbours.
  if (overlay_generation == 0 || overlay_generation != build_record_overlay_generation_) {
    LOG(WARNING) << "node build record not sent: the overlay it was made for has been replaced";
    return;
  }
  td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_ex, adnl_id_, overlay_id_, send_as, 0,
                          std::move(record));
}

void FullNodeShardImpl::update_validators(std::vector<PublicKeyHash> public_key_hashes, PublicKeyHash local_hash) {
  if (!client_.empty()) {
    return;
  }
  bool update_cert = false;
  bool recreate_overlay = false;
  bool is_original_sender = !local_hash.is_zero();
  if (is_original_sender_ != is_original_sender) {
    is_original_sender_ = is_original_sender;
    recreate_overlay = enable_plumtree_broadcast_;
  }
  if (!local_hash.is_zero() && local_hash != sign_cert_by_) {
    update_cert = true;
  }
  sign_cert_by_ = local_hash;

  std::map<PublicKeyHash, td::uint32> authorized_keys;
  for (auto &key : public_key_hashes) {
    authorized_keys.emplace(key, overlay::Overlays::max_fec_broadcast_size());
  }

  rules_ = overlay::OverlayPrivacyRules{overlay::Overlays::max_fec_broadcast_size(),
                                        overlay::CertificateFlags::AllowFec, std::move(authorized_keys)};
  if (recreate_overlay) {
    td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_numbered_overlay, adnl_id_, overlay_id_,
                            overlay_owner_number_);
    create_overlay();
  } else {
    td::actor::send_closure(overlays_, &overlay::Overlays::set_privacy_rules, adnl_id_, overlay_id_, rules_);
  }
  build_record_rules_set_ = !public_key_hashes.empty();
  confirm_build_record_overlay();

  if (update_cert) {
    sign_new_certificate(sign_cert_by_);
    update_certificate_at_ = td::Timestamp::in(30.0);
    alarm_timestamp().relax(update_certificate_at_);
  }
}

void FullNodeShardImpl::get_stats_extra(td::Promise<std::string> promise) {
  auto res = create_tl_object<tos_api::engine_validator_shardOverlayStats>();
  res->shard_ = shard_.to_str();
  res->active_ = active_;
  for (const auto &p : route_.neighbours()) {
    const auto &n = p.second;
    auto f = create_tl_object<tos_api::engine_validator_shardOverlayStats_neighbour>();
    f->id_ = n.adnl_id.bits256_value().to_hex();
    f->verison_major_ = n.version_major;
    f->version_minor_ = n.version_minor;
    f->flags_ = n.flags;
    f->roundtrip_ = n.roundtrip;
    f->unreliability_ = n.unreliability;
    res->neighbours_.push_back(std::move(f));
  }
  promise.set_result(td::json_encode<std::string>(td::ToJson(*res), true));
}

FullNodeShardImpl::FullNodeShardImpl(
    ShardIdFull shard, PublicKeyHash local_id, adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash,
    FullNodeOptions opts, std::shared_ptr<FullNodeRateLimiter> limiter,
    std::shared_ptr<RefusalAnswerBudget> refusal_answers, td::actor::ActorId<keyring::Keyring> keyring,
    td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<overlay::Overlays> overlays,
    td::actor::ActorId<ValidatorManagerInterface> validator_manager, td::actor::ActorId<adnl::AdnlExtClient> client,
    td::actor::ActorId<FullNode> full_node, bool active, bool enable_plumtree_broadcast,
    std::shared_ptr<nodeinfo::DeliveryBudget> build_records, td::uint64 overlay_owner_number)
    : shard_(shard)
    , local_id_(local_id)
    , adnl_id_(adnl_id)
    , zero_state_file_hash_(zero_state_file_hash)
    , keyring_(keyring)
    , overlays_(overlays)
    , validator_manager_(validator_manager)
    , client_(client)
    , full_node_(full_node)
    , overlay_owner_number_(overlay_owner_number)
    , build_record_budget_(build_records ? std::move(build_records) : std::make_shared<nodeinfo::DeliveryBudget>())
    , active_(active)
    , enable_plumtree_broadcast_(enable_plumtree_broadcast)
    , opts_(opts)
    , route_(this, adnl_id, opts.archive_budget, adnl, overlays, validator_manager, client)
    , query_handler_(validator_manager, std::move(limiter), shard, std::move(refusal_answers)) {
}

td::actor::ActorOwn<FullNodeShard> FullNodeShard::create(
    ShardIdFull shard, PublicKeyHash local_id, adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash,
    FullNodeOptions opts, std::shared_ptr<FullNodeRateLimiter> limiter,
    std::shared_ptr<RefusalAnswerBudget> refusal_answers, td::actor::ActorId<keyring::Keyring> keyring,
    td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<overlay::Overlays> overlays,
    td::actor::ActorId<ValidatorManagerInterface> validator_manager, td::actor::ActorId<adnl::AdnlExtClient> client,
    td::actor::ActorId<FullNode> full_node, bool active, bool enable_plumtree_broadcast,
    std::shared_ptr<nodeinfo::DeliveryBudget> build_records, td::uint64 overlay_owner_number) {
  return td::actor::create_actor<FullNodeShardImpl>(
      PSTRING() << "tosnode" << shard.to_str(), shard, local_id, adnl_id, zero_state_file_hash, opts,
      std::move(limiter), std::move(refusal_answers), keyring, adnl, overlays, validator_manager, client, full_node,
      active, enable_plumtree_broadcast, std::move(build_records), overlay_owner_number);
}

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
