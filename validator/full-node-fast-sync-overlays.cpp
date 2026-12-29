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
*/

#include <cstdlib>
#include <fstream>
#include <type_traits>

#include "auto/tl/tos_api_json.h"
#include "block/validator-session-members.h"
#include "common/delay.h"
#include "td/actor/coro_utils.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/Random.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/Stat.h"
#include "td/utils/port/path.h"
#include "tl/tl_json.h"
#include "tos/tos-tl.hpp"

#include "checksum.h"
#include "fast-sync-broadcast-policy.h"
#include "full-node-fast-sync-overlays.hpp"
#include "full-node-serializer.hpp"
#include "full-node-shard.hpp"
#include "validator-transport-authority.h"
#ifdef TOS_ARCHIVE_LOAD_CLIENT
#include "test-archive-load.h"
#endif
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
#include "test-internal-answers.h"
#endif

namespace tos::validator::fullnode {

namespace {

constexpr const char *k_called_from_fast_sync = "fast-sync";

// User messages of more than one packet that one peer may have in progress
// here. An honest peer passes on only what it has checked itself, and one
// message is complete within half a second.
constexpr td::uint32 kMaxUncheckedUserMessagesPerPeer = 64;

}  // namespace

void FullNodeFastSyncOverlay::process_broadcast(PublicKeyHash src, tos_api::tosNode_blockFinalityBroadcast &query,
                                                std::size_t received_bytes) {
  process_block_finality_broadcast(src, query, received_bytes);
}

void FullNodeFastSyncOverlay::process_block_finality_broadcast(PublicKeyHash src,
                                                               tos_api::tosNode_blockFinalityBroadcast &query,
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
  VLOG(FULL_NODE_DEBUG) << "Received blockFinalityBroadcast in fast sync overlay from " << src << ": "
                        << parsed_finality.block_id.to_str();
  td::actor::send_closure(full_node_, &FullNode::process_block_finality_broadcast, std::move(parsed_finality), src,
                          BroadcastSource::fast_sync_overlay, true);
}

void FullNodeFastSyncOverlay::process_broadcast(PublicKeyHash src, tos_api::tosNode_outMsgQueueProofBroadcast &query) {
  // Not supported yet
  /*if (src == local_id_.pubkey_hash()) {
    return;  // dropping broadcast from self
  }
  BlockIdExt block_id = create_block_id(query.block_);
  ShardIdFull shard_id = create_shard_id(query.dst_shard_);
  if (query.proof_->get_id() != tos_api::tosNode_outMsgQueueProof::ID) {
    LOG(ERROR) << "got tosNode.outMsgQueueProofBroadcast with proof not tosNode.outMsgQueueProof";
    return;
  }
  auto tl_proof = move_tl_object_as<tos_api::tosNode_outMsgQueueProof>(query.proof_);
  auto R = OutMsgQueueProof::fetch(shard_id, {block_id},
                                   block::ImportedMsgQueueLimits{.max_bytes = td::uint32(query.limits_->max_bytes_),
                                                                 .max_msgs = td::uint32(query.limits_->max_msgs_)},
                                   *tl_proof);
  if (R.is_error()) {
    LOG(ERROR) << "got tosNode.outMsgQueueProofBroadcast with invalid proof: " << R.error();
    return;
  }
  if (R.ok().size() != 1) {
    LOG(ERROR) << "got tosNode.outMsgQueueProofBroadcast with invalid proofs count=" << R.ok().size();
    return;
  }
  auto proof = std::move(R.move_as_ok()[0]);

  LOG(INFO) << "got tosNode.outMsgQueueProofBroadcast to " << shard_id.to_str() << " from " << block_id.to_str()
            << ", msgs=" << proof->msg_count_ << ", size=" << tl_proof->queue_proofs_.size();
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::add_out_msg_queue_proof, shard_id,
                          std::move(proof));*/
}

void FullNodeFastSyncOverlay::process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcast &query) {
  process_block_candidate_broadcast(src, query);
}

void FullNodeFastSyncOverlay::process_broadcast(PublicKeyHash src,
                                                tos_api::tosNode_newBlockCandidateBroadcastCompressed &query) {
  process_block_candidate_broadcast(src, query);
}

void FullNodeFastSyncOverlay::process_broadcast(PublicKeyHash src,
                                                tos_api::tosNode_newBlockCandidateBroadcastCompressedV2 &query) {
  process_block_candidate_broadcast(src, query);
}

void FullNodeFastSyncOverlay::process_block_candidate_broadcast(PublicKeyHash src, tos_api::tosNode_Broadcast &query) {
  BlockIdExt block_id;
  CatchainSeqno cc_seqno;
  td::uint32 validator_set_hash;
  td::BufferSlice data;
  auto S = deserialize_block_candidate_broadcast(query, block_id, cc_seqno, validator_set_hash, data,
                                                 overlay::Overlays::max_fec_broadcast_size(), k_called_from_fast_sync);
  if (S.is_error()) {
    LOG(DEBUG) << "dropped broadcast: " << S;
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
  VLOG(FULL_NODE_DEBUG) << "Received newBlockCandidate in fast sync overlay from " << src << ": " << block_id.to_str();
  td::actor::send_closure(full_node_, &FullNode::process_block_candidate_broadcast, block_id, cc_seqno,
                          validator_set_hash, std::move(data), BroadcastSource::fast_sync_overlay, true);
}

void FullNodeFastSyncOverlay::process_telemetry_broadcast(
    adnl::AdnlNodeIdShort src, const tl_object_ptr<tos_api::validator_telemetry> &telemetry) {
  if (telemetry->adnl_id_ != src.bits256_value()) {
    VLOG(FULL_NODE_WARNING) << "Invalid telemetry broadcast from " << src << ": adnl_id mismatch";
    return;
  }
  auto now = (td::int32)td::Clocks::system();
  if (telemetry->timestamp_ < now - 60) {
    VLOG(FULL_NODE_WARNING) << "Invalid telemetry broadcast from " << src << ": too old ("
                            << now - telemetry->timestamp_ << "s ago)";
    return;
  }
  if (telemetry->timestamp_ > now + 60) {
    VLOG(FULL_NODE_WARNING) << "Invalid telemetry broadcast from " << src << ": too new ("
                            << telemetry->timestamp_ - now << "s in the future)";
    return;
  }
  VLOG(FULL_NODE_DEBUG) << "Got telemetry broadcast from " << src;
  auto s = td::json_encode<std::string>(td::ToJson(*telemetry), false);
  std::erase_if(s, [](char c) { return c == '\n' || c == '\r'; });
  // Bound the append-only telemetry file. It grows with every collected
  // broadcast, so over a node's lifetime it is otherwise unbounded. When it
  // reaches the cap, rotate to a single ".old" sidecar and start fresh; total
  // on-disk size stays within ~2x the cap. Best-effort: a telemetry file must
  // never take the node down, so a rotate failure only warns (once per failure
  // transition) and keeps appending. Mirrors the session-stats file bound.
  auto r_stat = td::stat(telemetry_filename_);
  if (r_stat.is_ok() && r_stat.ok().size_ >= kMaxTelemetryFileBytes) {
    auto rotated = td::rename(telemetry_filename_, telemetry_filename_ + ".old");
    if (rotated.is_error()) {
      if (!telemetry_rotate_failed_) {
        telemetry_rotate_failed_ = true;
        LOG(WARNING) << "cannot rotate validator telemetry file " << telemetry_filename_
                     << ", it will keep growing: " << rotated;
      }
    } else {
      telemetry_rotate_failed_ = false;
    }
  }

  std::ofstream file;
  file.open(telemetry_filename_, std::ios_base::app);
  file << s << "\n";
  file.close();
  // Check the stream state after close(): a small record can stay buffered
  // until close, so a flush error there (e.g. disk full) would be missed by a
  // pre-close check.
  if (file.fail()) {
    VLOG(FULL_NODE_WARNING) << "Failed to write telemetry to file " << telemetry_filename_;
  }
}

void FullNodeFastSyncOverlay::receive_broadcast(PublicKeyHash src, td::BufferSlice broadcast) {
  auto received_bytes = broadcast.size();
  auto B = fetch_tl_object<tos_api::tosNode_Broadcast>(std::move(broadcast), true);
  if (B.is_error()) {
    if (collect_telemetry_ && src != local_id_.pubkey_hash()) {
      auto R = fetch_tl_prefix<tos_api::validator_telemetry>(broadcast, true);
      if (R.is_ok()) {
        process_telemetry_broadcast(adnl::AdnlNodeIdShort{src}, R.ok());
      }
    }
    return;
  }

  tos_api::downcast_call(*B.move_as_ok(), [src, Self = this, received_bytes](auto &obj) {
    using Broadcast = std::decay_t<decltype(obj)>;
    if constexpr (std::is_same_v<Broadcast, tos_api::tosNode_blockFinalityBroadcast>) {
      Self->process_broadcast(src, obj, received_bytes);
    } else {
      Self->process_broadcast(src, obj);
    }
  });
}

void FullNodeFastSyncOverlay::receive_query(adnl::AdnlNodeIdShort src, td::BufferSlice query,
                                            td::Promise<adnl::AdnlQueryAnswer> promise) {
  // The overlay has checked that the source is a member.
  if (shard_.is_masterchain()) {
    td::actor::send_closure(full_node_, &FullNode::internal_member_seen, src.pubkey_hash());
  }
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
  if (!touch_answer_for_test(src, query, promise)) {
    return;
  }
#endif
  query_handler_.receive_query(src, std::move(query), std::move(promise));
}

void FullNodeFastSyncOverlay::message_not_admitted() {
  td::actor::send_closure(full_node_, &FullNode::internal_message_not_admitted);
}

void FullNodeFastSyncOverlay::check_broadcast(PublicKeyHash src, td::BufferSlice broadcast,
                                              td::Promise<td::Unit> promise) {
  if (src == local_id_.pubkey_hash()) {
    // The overlay asks about what this node sends as well. The node sends only
    // user messages that it has checked.
    if (fetch_tl_object<tos_api::tosNode_externalMessageBroadcast>(std::move(broadcast), true).is_ok()) {
      promise.set_value(td::Unit());
    } else {
      promise.set_error(td::Status::Error(ErrorCode::notready, "only validators send this kind of broadcast"));
    }
    return;
  }
  td::actor::send_closure(full_node_, &FullNode::check_fast_sync_broadcast, src, std::move(broadcast),
                          std::move(promise));
}

void FullNodeFastSyncOverlay::process_broadcast(PublicKeyHash src, tos_api::tosNode_externalMessageBroadcast &query) {
  if (src != local_id_.pubkey_hash()) {
    td::actor::send_closure(full_node_, &FullNode::receive_fast_sync_external, src, std::move(query.message_->data_));
  }
}

void FullNodeFastSyncOverlay::precheck_broadcast(PublicKeyHash src, td::Promise<td::Unit> promise) {
  // Two-step broadcasts carry blocks. User messages do not come that way, so
  // for anybody but a validator it ends here.
  if (!is_validator(adnl::AdnlNodeIdShort{src})) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "only validators send this kind of broadcast"));
    return;
  }
  promise.set_value(td::Unit());
}

void FullNodeFastSyncOverlay::send_external_message(td::BufferSlice data) {
  if (!inited_) {
    td::actor::send_closure(full_node_, &FullNode::internal_overlay_not_ready);
    return;
  }
  auto bytes = create_serialize_tl_object<tos_api::tosNode_externalMessageBroadcast>(
      create_tl_object<tos_api::tosNode_externalMessage>(std::move(data)));
  if (bytes.size() <= overlay::Overlays::max_simple_broadcast_size()) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_ex, local_id_, overlay_id_,
                            local_id_.pubkey_hash(), 0, std::move(bytes));
  } else {
    td::actor::send_closure(
        overlays_, &overlay::Overlays::send_broadcast_fec_ex, local_id_, overlay_id_, local_id_.pubkey_hash(),
        overlay::Overlays::BroadcastFlagFixedNeighbours() | overlay::Overlays::BroadcastFlagNoTwostep(),
        std::move(bytes));
  }
}

void FullNodeFastSyncOverlay::send_block_finality_broadcast(BlockFinalityBroadcast finality) {
  if (!inited_ || !enable_plumtree_broadcast_) {
    return;
  }
  VLOG(FULL_NODE_DEBUG) << "Sending Plumtree blockFinalityBroadcast in fast sync overlay: "
                        << finality.block_id.to_str();
  auto broadcast_id = block_finality_broadcast_transport_id(finality);
  auto B = serialize_block_finality_broadcast(finality);
  measurement::record_trace_lazy([&] { return block_finality_broadcast_trace_id(finality); },
                                 measurement::TraceStage::finality_broadcast_sent, B.size());
  td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_plumtree, local_id_, overlay_id_,
                          local_id_.pubkey_hash(), overlay::Overlays::BroadcastFlagAnySender(), broadcast_id,
                          std::move(B));
}

void FullNodeFastSyncOverlay::send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                                   td::uint32 validator_set_hash, td::BufferSlice data) {
  if (!inited_) {
    return;
  }
  auto B = serialize_block_candidate_broadcast(block_id, cc_seqno, validator_set_hash, data, true,
                                               k_called_from_fast_sync);  // compression enabled
  if (B.is_error()) {
    VLOG(FULL_NODE_WARNING) << "failed to serialize block candidate broadcast: " << B.move_as_error();
    return;
  }
  if (enable_plumtree_broadcast_) {
    VLOG(FULL_NODE_DEBUG) << "Sending Plumtree newBlockCandidate in fast sync overlay (with compression): "
                          << block_id.to_str();
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_plumtree_fec, local_id_, overlay_id_,
                            local_id_.pubkey_hash(), overlay::Overlays::BroadcastFlagAnySender(), B.move_as_ok());
  } else {
    VLOG(FULL_NODE_DEBUG) << "Sending newBlockCandidate in fast sync overlay (with compression): " << block_id.to_str();
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_fec_ex, local_id_, overlay_id_,
                            local_id_.pubkey_hash(), overlay::Overlays::BroadcastFlagAnySender(), B.move_as_ok());
  }
}

void FullNodeFastSyncOverlay::send_validator_telemetry(tl_object_ptr<tos_api::validator_telemetry> telemetry) {
  if (collect_telemetry_) {
    process_telemetry_broadcast(local_id_, telemetry);
  }
  auto data = serialize_tl_object(telemetry, true);
  if (data.size() <= overlay::Overlays::max_simple_broadcast_size()) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_ex, local_id_, overlay_id_,
                            local_id_.pubkey_hash(), 0, std::move(data));
  } else {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_fec_ex, local_id_, overlay_id_,
                            local_id_.pubkey_hash(), 0, std::move(data));
  }
}

void FullNodeFastSyncOverlay::collect_validator_telemetry(std::string filename) {
  collect_telemetry_ = true;
  telemetry_filename_ = std::move(filename);
  telemetry_rotate_failed_ = false;
  LOG(FULL_NODE_WARNING) << "Collecting validator telemetry to " << telemetry_filename_ << " (local id: " << local_id_
                         << ")";
}

void FullNodeFastSyncOverlay::send_out_msg_queue_proof_broadcast(td::Ref<OutMsgQueueProofBroadcast> broadcast) {
  // Not supported yet
  /*if (!inited_) {
    return;
  }
  auto B = create_serialize_tl_object<tos_api::tosNode_outMsgQueueProofBroadcast>(
      create_tl_shard_id(broadcast->dst_shard), create_tl_block_id(broadcast->block_id),
      create_tl_object<tos_api::tosNode_importedMsgQueueLimits>(broadcast->max_bytes, broadcast->max_msgs),
      create_tl_object<tos_api::tosNode_outMsgQueueProof>(broadcast->queue_proofs.clone(),
                                                          broadcast->block_state_proofs.clone(),
                                                          std::vector<td::int32>(1, broadcast->msg_count)));
  VLOG(FULL_NODE_DEBUG) << "Sending outMsgQueueProof in fast sync overlay to " << broadcast->dst_shard.to_str()
                        << " from " << broadcast->block_id.to_str() << ", msgs=" << broadcast->msg_count
                        << " bytes=" << broadcast->queue_proofs.size();
  td::actor::send_closure(overlays_, &overlay::Overlays::send_broadcast_fec_ex, local_id_, overlay_id_,
                          local_id_.pubkey_hash(), overlay::Overlays::BroadcastFlagAnySender(), std::move(B));*/
}

void FullNodeFastSyncOverlay::start_up() {
  auto X = create_hash_tl_object<tos_api::tosNode_fastSyncOverlayId>(zero_state_file_hash_, create_tl_shard_id(shard_));
  td::BufferSlice b{32};
  b.as_slice().copy_from(as_slice(X));
  overlay_id_full_ = overlay::OverlayIdFull{std::move(b)};
  overlay_id_ = overlay_id_full_.compute_short_id();

  try_init();
}

void FullNodeFastSyncOverlay::with_route(td::Promise<DownloadRoute *> promise) {
  if (sources_.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no member of the internal network answers"));
    return;
  }
  promise.set_value(&route_);
}

void FullNodeFastSyncOverlay::get_sources(td::Promise<std::vector<InternalSource>> promise) {
  std::vector<InternalSource> sources;
  for (const auto &[id, last_answer] : sources_) {
    sources.push_back({id, last_answer});
  }
  promise.set_value(std::move(sources));
}

void FullNodeFastSyncOverlay::set_local_ids(std::set<adnl::AdnlNodeIdShort> local_ids) {
  local_ids_ = std::move(local_ids);
  remove_former_sources();
}

bool FullNodeFastSyncOverlay::may_be_source(adnl::AdnlNodeIdShort id) const {
#ifdef TOS_INTERNAL_SOURCE_FAULT_INJECTION
  // Test builds only: while the named file exists, only the members whose identities it lists, in
  // hexadecimal, are pinged and asked. Consensus goes on, which a cut in the network would not allow:
  // it uses the same connections.
  if (const char *file = std::getenv("TOS_TEST_INTERNAL_SOURCES"); file != nullptr) {
    auto listed = td::read_file_str(td::CSlice(file));
    if (listed.is_ok() && listed.ok().find(id.bits256_value().to_hex()) == std::string::npos) {
      return false;
    }
  }
#endif
  return is_validator(id) && !local_ids_.contains(id);
}

bool FullNodeFastSyncOverlay::is_validator(adnl::AdnlNodeIdShort id) const {
  return std::binary_search(current_validators_adnl_.begin(), current_validators_adnl_.end(), id);
}

void FullNodeFastSyncOverlay::alarm() {
  if (ping_at_ && ping_at_.is_in_past()) {
    ping_members();
    ping_at_ = td::Timestamp::in(td::Random::fast(1.0, 2.0));
  }
  alarm_timestamp() = ping_at_;
}

void FullNodeFastSyncOverlay::ping_members() {
#ifdef TOS_INTERNAL_SOURCE_FAULT_INJECTION
  remove_former_sources();
#endif
  // The members are in order. Not at random: how long ago each one answered is
  // to say something about it, not about its luck.
  const auto &members = current_validators_adnl_;
  auto next = std::upper_bound(members.begin(), members.end(), last_pinged_);
  size_t pinged = 0;
  for (size_t i = 0; i < members.size() && pinged < kPingMembers; i++, next++) {
    if (next == members.end()) {
      next = members.begin();
    }
    if (may_be_source(*next)) {
      last_pinged_ = *next;
      ping(*next);
      pinged++;
    }
  }
}

void FullNodeFastSyncOverlay::ping(adnl::AdnlNodeIdShort id) {
  auto P = [SelfId = actor_id(this), id, asked_at = td::Timestamp::now()](td::Result<td::BufferSlice> R) {
    td::actor::send_closure(SelfId, &FullNodeFastSyncOverlay::got_pong, id, asked_at, std::move(R));
  };
  td::actor::send_closure(overlays_, &overlay::Overlays::send_query, id, local_id_, overlay_id_, "ping_member",
                          td::PromiseCreator::lambda(std::move(P)), td::Timestamp::in(kPingTimeout),
                          create_serialize_tl_object<tos_api::tosNode_getCapabilities>(),
                          adnl::Adnl::huge_packet_max_size());
}

void FullNodeFastSyncOverlay::got_pong(adnl::AdnlNodeIdShort id, td::Timestamp asked_at,
                                       td::Result<td::BufferSlice> answer) {
  // An answer that says nothing is as good as none. And while it was asked, it
  // may have ceased to be a member, or become a local identity.
  auto capabilities = answer.is_ok() ? fetch_tl_object<tos_api::tosNode_capabilities>(answer.move_as_ok(), true)
                                     : answer.move_as_error();
  if (capabilities.is_error() || !may_be_source(id)) {
    remove_source(id);
    return;
  }
  // The answer may have waited here for long. Two answers may come in any order.
  auto &last_answer = sources_.emplace(id, asked_at).first->second;
  last_answer = std::max(last_answer, asked_at);
  source_count_->store(sources_.size(), std::memory_order_relaxed);
  route_.neighbour_answered(id, td::Timestamp::now().at() - asked_at.at(), *capabilities.ok());
}

void FullNodeFastSyncOverlay::remove_source(adnl::AdnlNodeIdShort id) {
  sources_.erase(id);
  source_count_->store(sources_.size(), std::memory_order_relaxed);
  route_.remove_neighbour(id);
}

void FullNodeFastSyncOverlay::remove_former_sources() {
  std::vector<adnl::AdnlNodeIdShort> former;
  for (const auto &[id, _] : sources_) {
    if (!may_be_source(id)) {
      former.push_back(id);
    }
  }
  for (auto id : former) {
    remove_source(id);
  }
}

void FullNodeFastSyncOverlay::try_init() {
  // Sometimes adnl id is added to validator engine later (or not at all)
  td::actor::send_closure(
      adnl_, &adnl::Adnl::check_id_exists, local_id_, [SelfId = actor_id(this)](td::Result<bool> R) {
        if (R.is_ok() && R.ok()) {
          td::actor::send_closure(SelfId, &FullNodeFastSyncOverlay::init);
        } else {
          delay_action([SelfId]() { td::actor::send_closure(SelfId, &FullNodeFastSyncOverlay::try_init); },
                       td::Timestamp::in(30.0));
        }
      });
}

void FullNodeFastSyncOverlay::init() {
  LOG(INFO) << "Creating fast sync overlay for shard " << shard_.to_str() << ", adnl_id=" << local_id_;
  class Callback : public overlay::Overlays::Callback {
   public:
    void receive_message(adnl::AdnlNodeIdShort src, overlay::OverlayIdShort overlay_id, td::BufferSlice data) override {
    }
    void message_not_admitted(adnl::AdnlNodeIdShort src, overlay::OverlayIdShort overlay_id) override {
      td::actor::send_closure(node_, &FullNodeFastSyncOverlay::message_not_admitted);
    }
    void receive_query_ex(adnl::AdnlNodeIdShort src, overlay::OverlayIdShort overlay_id, td::BufferSlice data,
                          td::Promise<adnl::AdnlQueryAnswer> promise) override {
      td::actor::send_closure(node_, &FullNodeFastSyncOverlay::receive_query, src, std::move(data), std::move(promise));
    }
    void receive_broadcast(PublicKeyHash src, overlay::OverlayIdShort overlay_id, td::BufferSlice data) override {
      td::actor::send_closure(node_, &FullNodeFastSyncOverlay::receive_broadcast, src, std::move(data));
    }
    void check_broadcast(PublicKeyHash src, overlay::OverlayIdShort overlay_id, td::BufferSlice data,
                         td::Promise<td::Unit> promise) override {
      td::actor::send_closure(node_, &FullNodeFastSyncOverlay::check_broadcast, src, std::move(data),
                              std::move(promise));
    }
    void precheck_broadcast(PublicKeyHash src, overlay::OverlayIdShort overlay_id, td::Bits256 broadcast_id,
                            td::BufferSlice extra, bool signature_checked, td::Promise<> promise) override {
      td::actor::send_closure(node_, &FullNodeFastSyncOverlay::precheck_broadcast, src, std::move(promise));
    }
    void get_stats_extra(td::Promise<std::string> promise) override {
      td::actor::send_closure(node_, &FullNodeFastSyncOverlay::get_stats_extra, std::move(promise));
    }
    explicit Callback(td::actor::ActorId<FullNodeFastSyncOverlay> node) : node_(node) {
    }

   private:
    td::actor::ActorId<FullNodeFastSyncOverlay> node_;
  };

  auto rules = fast_sync_privacy_rules(current_validators_adnl_, max_user_message_size_);
  std::string scope = PSTRING() << R"({ "type": "fast-sync", "shard_id": )" << shard_.shard
                                << ", \"workchain_id\": " << shard_.workchain << " }";
  bool is_original_sender = is_validator(local_id_);
  overlay::OverlayOptions options;
  // Older fast-sync callbacks reject node queries. The overlay itself answers ping on the QUIC stream.
  options.probe_node_capabilities_ = false;
  options.name_ = "fast-sync" + shard_.to_str();
  options.owner_number_ = overlay_owner_number_;
  options.max_slaves_in_semiprivate_overlay_ = FullNode::MAX_FAST_SYNC_OVERLAY_CLIENTS;
  options.broadcast_speed_multiplier_ = broadcast_speed_multiplier_;
  options.send_twostep_broadcast_ = send_twostep_broadcasts_;
  options.enable_plumtree_broadcast_ = enable_plumtree_broadcast_;
  options.is_original_sender_ = is_original_sender;
  // Validators are members without a certificate. Their messages carry the blocks and stay as they are.
  options.attach_member_certificate_ = !is_original_sender;
  options.max_unchecked_fec_broadcasts_per_peer_ = kMaxUncheckedUserMessagesPerPeer;
  set_fast_sync_broadcast_policy(options, receive_broadcasts_);
  td::actor::send_closure(overlays_, &overlay::Overlays::create_semiprivate_overlay, local_id_,
                          overlay_id_full_.clone(), current_validators_adnl_, root_public_keys_, member_certificate_,
                          std::make_unique<Callback>(actor_id(this)), rules, std::move(scope), options);
  td::actor::send_closure(overlays_, &overlay::Overlays::update_semiprivate_authorized_nodes, local_id_, overlay_id_,
                          std::vector(relays_.begin(), relays_.end()), std::vector<adnl::AdnlNodeIdShort>{});
  query_handler_.start();
  route_.start_with_neighbours_of_owner(overlay_id_, [this](adnl::AdnlNodeIdShort id) { ping(id); });
  ping_at_ = td::Timestamp::now();
  alarm_timestamp().relax(ping_at_);
#ifdef TOS_ARCHIVE_LOAD_CLIENT
  ArchiveLoad::run(actor_id(this), local_id_, shard_, overlay_id_, overlays_, adnl_, validator_manager_);
#endif

  inited_ = true;
  if (shard_.is_masterchain()) {
    class TelemetryCallback : public ValidatorTelemetry::Callback {
     public:
      explicit TelemetryCallback(td::actor::ActorId<FullNodeFastSyncOverlay> id) : id_(id) {
      }
      void send_telemetry(tl_object_ptr<tos_api::validator_telemetry> telemetry) override {
        td::actor::send_closure(id_, &FullNodeFastSyncOverlay::send_validator_telemetry, std::move(telemetry));
      }

     private:
      td::actor::ActorId<FullNodeFastSyncOverlay> id_;
    };
    telemetry_sender_ = td::actor::create_actor<ValidatorTelemetry>(
        "telemetry", local_id_, std::make_unique<TelemetryCallback>(actor_id(this)));
  }
}

void FullNodeFastSyncOverlay::tear_down() {
  query_handler_.stop();
  if (inited_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::delete_numbered_overlay, local_id_, overlay_id_,
                            overlay_owner_number_);
  }
}

void FullNodeFastSyncOverlay::set_validators(std::vector<PublicKeyHash> root_public_keys,
                                             std::vector<adnl::AdnlNodeIdShort> current_validators_adnl,
                                             td::uint32 max_user_message_size) {
  // Most key blocks leave the sets as they are.
  if (root_public_keys == root_public_keys_ && current_validators_adnl == current_validators_adnl_ &&
      max_user_message_size == max_user_message_size_) {
    return;
  }
  const bool was_validator = is_validator(local_id_);
  root_public_keys_ = std::move(root_public_keys);
  current_validators_adnl_ = std::move(current_validators_adnl);
  max_user_message_size_ = max_user_message_size;
  remove_former_sources();
  if (!inited_) {
    return;
  }
  if (was_validator != is_validator(local_id_)) {
    // A validator sends in another way, which is settled when the overlay is created.
    td::actor::send_closure(overlays_, &overlay::Overlays::delete_numbered_overlay, local_id_, overlay_id_,
                            overlay_owner_number_);
    init();
    return;
  }
  // The overlay stays, with all it knows of the members who stay.
  td::actor::send_closure(overlays_, &overlay::Overlays::update_root_member_list, local_id_, overlay_id_,
                          current_validators_adnl_, root_public_keys_, member_certificate_,
                          fast_sync_privacy_rules(current_validators_adnl_, max_user_message_size_));
}

void FullNodeFastSyncOverlay::update_relays(std::vector<adnl::AdnlNodeIdShort> added,
                                            std::vector<adnl::AdnlNodeIdShort> removed) {
  relays_.insert(added.begin(), added.end());
  for (const auto &id : removed) {
    relays_.erase(id);
  }
  if (inited_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::update_semiprivate_authorized_nodes, local_id_, overlay_id_,
                            std::move(added), std::move(removed));
  }
}

void FullNodeFastSyncOverlay::set_member_certificate(overlay::OverlayMemberCertificate member_certificate) {
  member_certificate_ = std::move(member_certificate);
  if (inited_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::update_member_certificate, local_id_, overlay_id_,
                            member_certificate_);
  }
}

void FullNodeFastSyncOverlay::set_params(bool receive_broadcasts, bool send_twostep_broadcasts,
                                         bool enable_plumtree_broadcast) {
  if (receive_broadcasts == receive_broadcasts_ && send_twostep_broadcasts == send_twostep_broadcasts_ &&
      enable_plumtree_broadcast == enable_plumtree_broadcast_) {
    return;
  }
  receive_broadcasts_ = receive_broadcasts;
  send_twostep_broadcasts_ = send_twostep_broadcasts;
  enable_plumtree_broadcast_ = enable_plumtree_broadcast;
  if (inited_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::delete_numbered_overlay, local_id_, overlay_id_,
                            overlay_owner_number_);
    init();
  }
}

void FullNodeFastSyncOverlay::get_stats_extra(td::Promise<std::string> promise) {
  auto res = create_tl_object<tos_api::engine_validator_fastSyncOverlayStats>();
  res->shard_ = shard_.to_str();
  for (const auto &x : current_validators_adnl_) {
    res->validators_adnl_.push_back(x.bits256_value());
  }
  for (const auto &x : root_public_keys_) {
    res->root_public_keys_.push_back(x.bits256_value());
  }
  if (!member_certificate_.empty()) {
    res->member_certificate_ = member_certificate_.tl();
  }
  res->receive_broadcasts_ = receive_broadcasts_;
  promise.set_result(td::json_encode<std::string>(td::ToJson(*res), true));
}

std::pair<td::actor::ActorId<FullNodeFastSyncOverlay>, adnl::AdnlNodeIdShort> FullNodeFastSyncOverlays::choose_overlay(
    ShardIdFull shard, bool require_validator) {
  for (auto &p : id_to_overlays_) {
    // Membership allows listening. Only current validator IDs can publish here.
    if (require_validator && !p.second.is_validator_) {
      continue;
    }
    auto &overlays = p.second.overlays_;
    ShardIdFull cur_shard = shard;
    while (true) {
      auto it = overlays.find(cur_shard);
      if (it != overlays.end()) {
        return {it->second.get(), p.first};
      }
      if (cur_shard.pfx_len() == 0) {
        break;
      }
      cur_shard = shard_parent(cur_shard);
    }
  }
  return {td::actor::ActorId<FullNodeFastSyncOverlay>{}, adnl::AdnlNodeIdShort::zero()};
}

bool FullNodeFastSyncOverlays::is_validator(PublicKeyHash key) const {
  return std::binary_search(current_validators_adnl_.begin(), current_validators_adnl_.end(),
                            adnl::AdnlNodeIdShort{key});
}

void FullNodeFastSyncOverlays::set_relays(std::set<adnl::AdnlNodeIdShort> relays, BlockSeqno mc_seqno) {
  std::vector<adnl::AdnlNodeIdShort> added, removed;
  std::set_difference(relays.begin(), relays.end(), relays_.begin(), relays_.end(), std::back_inserter(added));
  std::set_difference(relays_.begin(), relays_.end(), relays.begin(), relays.end(), std::back_inserter(removed));
  if (added.empty() && removed.empty()) {
    return;
  }
  LOG(WARNING) << "Relays in the internal network by masterchain block " << mc_seqno << ": added " << added
               << ", removed " << removed;
  relays_ = std::move(relays);
  for (auto &[_, overlays] : id_to_overlays_) {
    for (auto &[shard, overlay] : overlays.overlays_) {
      td::actor::send_closure(overlay, &FullNodeFastSyncOverlay::update_relays, added, removed);
    }
  }
}

td::actor::ActorId<FullNodeFastSyncOverlay> FullNodeFastSyncOverlays::choose_download_overlay(ShardIdFull shard) {
  for (auto &[_, overlays] : id_to_overlays_) {
    ShardIdFull cur_shard = shard;
    while (!overlays.overlays_.contains(cur_shard) && cur_shard.pfx_len() != 0) {
      cur_shard = shard_parent(cur_shard);
    }
    auto count = overlays.source_counts_.find(cur_shard);
    if (count != overlays.source_counts_.end() && count->second->load(std::memory_order_relaxed) > 0) {
      return overlays.overlays_.at(cur_shard).get();
    }
  }
  return {};
}

namespace {

td::actor::Task<std::map<ShardIdFull, std::vector<InternalSource>>> collect_sources(
    std::vector<std::pair<ShardIdFull, td::actor::ActorId<FullNodeFastSyncOverlay>>> overlays) {
  std::map<ShardIdFull, std::vector<InternalSource>> result;
  for (auto &[shard, overlay] : overlays) {
    result[shard] = co_await td::actor::ask(overlay, &FullNodeFastSyncOverlay::get_sources);
  }
  co_return result;
}

}  // namespace

void FullNodeFastSyncOverlays::get_sources(adnl::AdnlNodeIdShort local_id,
                                           td::Promise<std::map<ShardIdFull, std::vector<InternalSource>>> promise) {
  std::vector<std::pair<ShardIdFull, td::actor::ActorId<FullNodeFastSyncOverlay>>> overlays;
  if (auto it = id_to_overlays_.find(local_id); it != id_to_overlays_.end()) {
    for (auto &[shard, overlay] : it->second.overlays_) {
      overlays.emplace_back(shard, overlay.get());
    }
  }
  connect(std::move(promise), collect_sources(std::move(overlays)));
}

void FullNodeFastSyncOverlays::set_local_ids(std::set<adnl::AdnlNodeIdShort> local_ids) {
  if (local_ids == local_ids_) {
    return;
  }
  local_ids_ = std::move(local_ids);
  for (auto &[_, overlays] : id_to_overlays_) {
    for (auto &[shard, overlay] : overlays.overlays_) {
      td::actor::send_closure(overlay, &FullNodeFastSyncOverlay::set_local_ids, local_ids_);
    }
  }
}

td::actor::ActorId<FullNodeFastSyncOverlay> FullNodeFastSyncOverlays::get_masterchain_overlay_for(
    adnl::AdnlNodeIdShort adnl_id) {
  auto it = id_to_overlays_.find(adnl_id);
  if (it == id_to_overlays_.end()) {
    return {};
  }
  auto it2 = it->second.overlays_.find(ShardIdFull{masterchainId});
  if (it2 == it->second.overlays_.end()) {
    return {};
  }
  return it2->second.get();
}

void FullNodeFastSyncOverlays::update_overlays(
    td::Ref<MasterchainState> state, std::set<adnl::AdnlNodeIdShort> my_adnl_ids,
    std::set<ShardIdFull> monitoring_shards, const FileHash &zero_state_file_hash, double broadcast_speed_multiplier,
    const td::actor::ActorId<keyring::Keyring> &keyring, const td::actor::ActorId<adnl::Adnl> &adnl,
    const td::actor::ActorId<overlay::Overlays> &overlays,
    const td::actor::ActorId<ValidatorManagerInterface> &validator_manager,
    const td::actor::ActorId<FullNode> &full_node, const std::shared_ptr<FullNodeRateLimiter> &limiter,
    const std::shared_ptr<RefusalAnswerBudget> &refusal_answers,
    const ArchiveBudget<adnl::AdnlNodeIdShort> &archive_budget) {
  set_local_ids(my_adnl_ids);
  monitoring_shards.insert(ShardIdFull{masterchainId});
  std::set<ShardIdFull> all_shards;
  all_shards.insert(ShardIdFull{masterchainId});
  for (const auto &desc : state->get_shards()) {
    ShardIdFull shard = desc->shard();
    td::uint32 monitor_min_split = state->monitor_min_split_depth(shard.workchain);
    if (shard.pfx_len() > static_cast<int>(monitor_min_split)) {
      shard = shard_prefix(shard, monitor_min_split);
    }
    all_shards.insert(shard);
  }

  // Remove overlays for removed adnl ids and shards
  for (auto it = id_to_overlays_.begin(); it != id_to_overlays_.end();) {
    if (my_adnl_ids.count(it->first)) {
      auto &overlays_info = it->second;
      for (auto it2 = overlays_info.overlays_.begin(); it2 != overlays_info.overlays_.end();) {
        if (all_shards.count(it2->first)) {
          ++it2;
        } else {
          overlays_info.source_counts_.erase(it2->first);
          it2 = overlays_info.overlays_.erase(it2);
        }
      }
      ++it;
    } else {
      it = id_to_overlays_.erase(it);
    }
  }

  // On new keyblock - update validator set
  bool updated_validators = false;
  if (!last_key_block_seqno_ || last_key_block_seqno_.value() != state->last_key_block_id().seqno()) {
    updated_validators = true;
    last_key_block_seqno_ = state->last_key_block_id().seqno();
    std::vector<ValidatorDescr> validators;
    // Previous, current and next validator sets
    for (int i = -1; i <= 1; ++i) {
      auto val_set = state->get_total_validator_set(i);
      if (val_set.is_null()) {
        continue;
      }
      auto set_validators = val_set->export_vector();
      validators.insert(validators.end(), set_validators.begin(), set_validators.end());
    }
    auto authority = fast_sync_validator_transport_authority(validators);
    root_public_keys_ = std::move(authority.roots);
    current_validators_adnl_ = std::move(authority.validator_adnl_ids);
    max_user_message_size_ = state->get_ext_msg_limits().max_size;

    for (auto &[local_id, overlays_info] : id_to_overlays_) {
      overlays_info.is_validator_ =
          std::binary_search(current_validators_adnl_.begin(), current_validators_adnl_.end(), local_id);
      for (auto &[shard, overlay] : overlays_info.overlays_) {
        td::actor::send_closure(overlay, &FullNodeFastSyncOverlay::set_validators, root_public_keys_,
                                current_validators_adnl_, max_user_message_size_);
      }
    }
  }

  // After the validators, who do not wait for it. While the registry cannot be read, there are no relays.
  std::set<adnl::AdnlNodeIdShort> relays;
  for (const auto &relay :
       registry_.read(state->root_cell(), state->get_block_id(), state->get_unix_time(), /* dial_only = */ true)
           .relays) {
    relays.insert(relay.adnl_id);
  }
  set_relays(std::move(relays), state->get_seqno());

  // Cleanup outdated certificates
  double now = td::Clocks::system();
  for (auto &[_, certificates] : member_certificates_) {
    certificates.erase(std::remove_if(certificates.begin(), certificates.end(),
                                      [&](const overlay::OverlayMemberCertificate &certificate) {
                                        return certificate.is_expired(now);
                                      }),
                       certificates.end());
  }

  for (adnl::AdnlNodeIdShort local_id : my_adnl_ids) {
    bool is_new = !id_to_overlays_.count(local_id);
    auto &overlays_info = id_to_overlays_[local_id];
    // Update is_validator and current_certificate
    if (is_new) {
      overlays_info.is_validator_ =
          std::binary_search(current_validators_adnl_.begin(), current_validators_adnl_.end(), local_id);
    }
    bool changed_certificate = false;
    // Check if certificate is outdated or no longer authorized by current root keys
    if (!overlays_info.current_certificate_.empty() && overlays_info.current_certificate_.is_expired(now)) {
      changed_certificate = true;
      overlays_info.current_certificate_ = {};
    }
    if (!overlays_info.current_certificate_.empty() && updated_validators &&
        !std::binary_search(root_public_keys_.begin(), root_public_keys_.end(),
                            overlays_info.current_certificate_.issued_by().compute_short_id())) {
      changed_certificate = true;
      overlays_info.current_certificate_ = {};
    }
    if (overlays_info.current_certificate_.empty()) {
      auto it = member_certificates_.find(local_id);
      if (it != member_certificates_.end()) {
        for (const overlay::OverlayMemberCertificate &certificate : it->second) {
          if (std::binary_search(root_public_keys_.begin(), root_public_keys_.end(),
                                 certificate.issued_by().compute_short_id())) {
            changed_certificate = true;
            overlays_info.current_certificate_ = certificate;
            break;
          }
        }
      }
    }

    // Remove if it is not authorized
    if (!overlays_info.is_validator_ && overlays_info.current_certificate_.empty() && !relays_.contains(local_id)) {
      id_to_overlays_.erase(local_id);
      continue;
    }

    // Update shard overlays
    for (ShardIdFull shard : all_shards) {
      // Enable twostep broadcasts by ConfigParam 30
      auto new_consensus_config = state->get_new_consensus_config(shard.workchain);
      bool send_twostep_broadcasts = (bool)new_consensus_config;
      bool enable_plumtree_broadcast = true;
      bool receive_broadcasts = enable_plumtree_broadcast
                                    ? !overlays_info.is_validator_ && monitoring_shards.contains(shard)
                                    : monitoring_shards.contains(shard);
      auto &overlay = overlays_info.overlays_[shard];
      if (overlay.empty()) {
        auto &source_count = overlays_info.source_counts_[shard];
        source_count = std::make_shared<std::atomic<size_t>>(0);
        overlay = td::actor::create_actor<FullNodeFastSyncOverlay>(
            PSTRING() << "FastSyncOv" << shard.to_str(), local_id, shard, zero_state_file_hash, root_public_keys_,
            current_validators_adnl_, relays_, overlays_info.current_certificate_, receive_broadcasts,
            send_twostep_broadcasts, enable_plumtree_broadcast, broadcast_speed_multiplier, keyring, adnl, overlays,
            validator_manager, full_node, max_user_message_size_, ++last_actor_number_, limiter, refusal_answers,
            local_ids_, archive_budget, source_count);
      } else {
        td::actor::send_closure(overlay, &FullNodeFastSyncOverlay::set_params, receive_broadcasts,
                                send_twostep_broadcasts, enable_plumtree_broadcast);
        if (changed_certificate) {
          td::actor::send_closure(overlay, &FullNodeFastSyncOverlay::set_member_certificate,
                                  overlays_info.current_certificate_);
        }
      }
    }
  }
}

void FullNodeFastSyncOverlays::add_member_certificate(adnl::AdnlNodeIdShort local_id,
                                                      overlay::OverlayMemberCertificate member_certificate) {
  if (member_certificate.empty() || member_certificate.is_expired()) {
    return;
  }
  auto &certificates = member_certificates_[local_id];
  auto issued_by = member_certificate.issued_by().compute_short_id();
  for (auto &certificate : certificates) {
    if (certificate.issued_by().compute_short_id() == issued_by) {
      if (member_certificate.is_newer(certificate)) {
        certificate = std::move(member_certificate);
      }
      return;
    }
  }

  certificates.push_back(std::move(member_certificate));
  // Overlays will be updated in the next update_overlays
}

}  // namespace tos::validator::fullnode
