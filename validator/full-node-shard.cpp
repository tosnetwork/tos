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
#include "block/workchain-execution-dispatch.h"
#include "common/delay.h"
#include "impl/out-msg-queue-proof.hpp"
#include "net/download-archive-slice.hpp"
#include "net/download-block-new.hpp"
#include "net/download-next-blocks.hpp"
#include "net/download-proof.hpp"
#include "net/download-state.hpp"
#include "net/get-next-key-blocks.hpp"
#include "net/startup-probe.hpp"
#include "nodeinfo/build-record-receiver.h"
#include "nodeinfo/build-record-sender.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/Random.h"
#include "td/utils/SharedSlice.h"
#include "td/utils/buffer.h"
#include "td/utils/overloaded.h"
#include "tl/tl_json.h"
#include "tos/tos-io.hpp"
#include "tos/tos-shard.h"
#include "tos/tos-tl.hpp"

#include "checksum.h"
#include "full-node-serializer.hpp"
#include "full-node-shard-queries.hpp"
#include "full-node-shard.hpp"
#include "overlays.h"

namespace tos {

namespace validator {

namespace fullnode {

namespace {

constexpr const char *k_called_from_public = "public";
constexpr size_t k_ed25519_signature_size = 64;

static_assert(k_max_zerostate_bytes == FullNode::max_zerostate_size(),
              "the admission price of a zero state must follow the size the node serves");
static_assert(heavy_request_cost(DownloadArchiveSlice::slice_size()) <= k_max_mandatory_request_cost,
              "an archive slice must not cost more than the largest mandatory request");

}  // namespace

Neighbour Neighbour::zero = Neighbour{adnl::AdnlNodeIdShort::zero()};

void Neighbour::update_proto_version(tos_api::tosNode_capabilities &q) {
  version_major = q.version_major_;
  version_minor = q.version_minor_;
  flags = q.flags_;
  version_known = true;
}

void Neighbour::got_capabilities(tos_api::tosNode_capabilities &q, double t) {
  update_proto_version(q);
  if (t <= kPingLivenessSeconds) {
    query_success(t);
  } else {
    query_failed();
  }
}

bool Neighbour::request_many(td::Timestamp now) const {
  if (adnl_id.is_zero()) {
    // No neighbour was chosen: the download goes to a random overlay peer, and no
    // entry remembers how it answered, so a batch it ignores would be asked of it
    // again on every attempt. Ask for one block.
    return false;
  }
  if (version_known) {
    return version() >= std::make_pair<td::uint32, td::uint32>(3, 2);
  }
  if (next_blocks_batch == NextBlocksBatch::confirmed) {
    return !retry_batch_at || retry_batch_at.is_in_past(now);
  }
  return next_blocks_batch == NextBlocksBatch::assumed;
}

void Neighbour::note_next_blocks_reply(bool requested_many, NextBlocksReply reply, td::Timestamp now) {
  if (requested_many) {
    switch (reply) {
      case NextBlocksReply::answered:
        next_blocks_batch = NextBlocksBatch::confirmed;
        retry_batch_at = {};
        return;
      case NextBlocksReply::malformed:
        // A reply that is not a batch: the neighbour does not serve the batch query.
        next_blocks_batch = NextBlocksBatch::refused;
        return;
      case NextBlocksReply::none:
        if (next_blocks_batch == NextBlocksBatch::confirmed) {
          // Keep downloading single blocks while giving the batch path time to recover.
          retry_batch_at = td::Timestamp::in(kBatchRetrySeconds, now);
        } else if (next_blocks_batch == NextBlocksBatch::assumed) {
          next_blocks_batch = NextBlocksBatch::suspected;
        }
        return;
    }
    return;
  }
  if (next_blocks_batch != NextBlocksBatch::suspected) {
    return;
  }
  switch (reply) {
    case NextBlocksReply::answered:
    case NextBlocksReply::malformed:
      // The neighbour replies, but left the batch query unanswered.
      next_blocks_batch = NextBlocksBatch::refused;
      return;
    case NextBlocksReply::none:
      // Neither query was answered: the path failed, not the query.
      next_blocks_batch = NextBlocksBatch::assumed;
      return;
  }
}

void Neighbour::query_success(double t) {
  unreliability--;
  if (unreliability < 0) {
    unreliability = 0;
  }
  update_roundtrip(t);
}

void Neighbour::query_failed() {
  unreliability++;
}

void Neighbour::update_roundtrip(double t) {
  roundtrip = (t + roundtrip) * 0.5;
}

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

void FullNodeShardImpl::remove_neighbour(adnl::AdnlNodeIdShort id) {
  neighbours_.erase(id);
}

void FullNodeShardImpl::update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) {
  td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_overlay, adnl_id_, overlay_id_);
  adnl_id_ = adnl_id;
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
  td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_overlay, adnl_id_, overlay_id_);
  create_overlay();
}

void FullNodeShardImpl::download_next_blocks(BlockHandle handle, td::Promise<BlockHandle> promise) {
  auto &b = choose_neighbour();
  // An external master has no neighbour entry for capability discovery or fallback.
  bool allow_many = client_.empty() && b.request_many();
  auto reply = [SelfId = actor_id(this), id = b.adnl_id, allow_many](td::Result<NextBlocksReply> R) {
    // Unset when no query was sent: the block was local or no peer was available.
    if (R.is_ok()) {
      td::actor::send_closure(SelfId, &FullNodeShardImpl::got_next_blocks_reply, id, allow_many, R.move_as_ok());
    }
  };
  td::actor::create_actor<DownloadNextBlocks>(
      PSTRING() << "downloadnextblocks" << handle->id().id, adnl_id_, overlay_id_, handle, b.adnl_id,
      download_next_priority(), allow_many, validator_manager_, overlays_, client_,
      create_neighbour_promise<BlockHandle>(b, std::move(promise)), td::Promise<NextBlocksReply>(std::move(reply)))
      .release();
}

td::actor::Task<> FullNodeShardImpl::get_next_blocks_loop() {
  CHECK(shard_.is_masterchain());
  CHECK(handle_);
  td::uint32 attempt = 0;
  while (true) {
    ++attempt;
    auto [task, promise] = td::actor::StartedTask<BlockHandle>::make_bridge();
    download_next_blocks(handle_, std::move(promise));
    auto R = co_await std::move(task).wrap();
    if (R.is_error()) {
      auto S = R.move_as_error();
      if (S.code() != ErrorCode::notready && S.code() != ErrorCode::timeout) {
        VLOG(FULL_NODE_WARNING) << "failed to download next block after " << handle_->id() << ": " << S;
      } else {
        if ((attempt % 128) == 0) {
          VLOG(FULL_NODE_INFO) << "failed to download next block after " << handle_->id() << ": " << S;
        } else {
          VLOG(FULL_NODE_DEBUG) << "failed to download next block after " << handle_->id() << ": " << S;
        }
      }
      co_await td::actor::coro_sleep(td::Timestamp::in(0.1));
      continue;
    }
    attempt = 0;
    handle_ = R.move_as_ok();
    if (sync_promise_) {
      if (handle_->unix_time() > td::Clocks::system() - 300) {
        sync_promise_.set_value(td::Unit());
      } else {
        sync_completed_at_ = td::Timestamp::in(opts_.initial_sync_delay_);
        alarm_timestamp().relax(sync_completed_at_);
      }
    }
  }
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getNextBlockDescription &query,
                                      td::Promise<td::BufferSlice> promise) {
  if (query.prev_block_->workchain_ != masterchainId || static_cast<ShardId>(query.prev_block_->shard_) != shardIdAll) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "next block allowed only for masterchain"));
    return;
  }
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
    if (R.is_error()) {
      auto x = create_serialize_tl_object<tos_api::tosNode_blockDescriptionEmpty>();
      promise.set_value(std::move(x));
    } else {
      auto B = R.move_as_ok();
      if (!B->received() || !B->inited_proof()) {
        auto x = create_serialize_tl_object<tos_api::tosNode_blockDescriptionEmpty>();
        promise.set_value(std::move(x));
      } else {
        auto x = create_serialize_tl_object<tos_api::tosNode_blockDescription>(create_tl_block_id(B->id()));
        promise.set_value(std::move(x));
      }
    }
  });
  BlockIdExt block_id = create_block_id(query.prev_block_);
  VLOG(FULL_NODE_DEBUG) << "Got query getNextBlockDescription " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_next_block, block_id, std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareBlock &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
    if (R.is_error()) {
      auto x = create_serialize_tl_object<tos_api::tosNode_notFound>();
      promise.set_value(std::move(x));
    } else {
      auto B = R.move_as_ok();
      if (!B->received()) {
        auto x = create_serialize_tl_object<tos_api::tosNode_notFound>();
        promise.set_value(std::move(x));
      } else {
        auto x = create_serialize_tl_object<tos_api::tosNode_prepared>();
        promise.set_value(std::move(x));
      }
    }
  });
  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query prepareBlock " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_block_handle, block_id, false,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlock &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([validator_manager = validator_manager_,
                                       promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
    if (R.is_error()) {
      promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block"));
    } else {
      auto B = R.move_as_ok();
      if (!B->received()) {
        promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block"));
      } else {
        td::actor::send_closure(validator_manager, &ValidatorManagerInterface::get_block_data, B, std::move(promise));
      }
    }
  });
  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadBlock " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_block_handle, block_id, false,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockFull &query,
                                      td::Promise<td::BufferSlice> promise) {
  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadBlockFull " << block_id.to_str() << " from " << src;
  td::actor::create_actor<BlockFullSender>("sender", block_id, false, validator_manager_, std::move(promise)).release();
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadNextBlockFull &query,
                                      td::Promise<td::BufferSlice> promise) {
  BlockIdExt block_id = create_block_id(query.prev_block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadNextBlockFull " << block_id.to_str() << " from " << src;
  td::actor::create_actor<BlockFullSender>("sender", block_id, true, validator_manager_, std::move(promise)).release();
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadNextBlocksFull &query,
                                      td::Promise<td::BufferSlice> promise) {
  BlockIdExt block_id = create_block_id(query.prev_block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadNextBlocksFull " << block_id.to_str()
                        << ", max_blocks=" << query.max_blocks_ << " from " << src;
  td::actor::create_actor<NextBlocksFullSender>("sender.nexts", block_id, query.max_blocks_, validator_manager_,
                                                std::move(promise))
      .release();
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareBlockProof &query,
                                      td::Promise<td::BufferSlice> promise) {
  if (query.block_->seqno_ == 0) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "cannot download proof for zero state"));
    return;
  }
  auto P = td::PromiseCreator::lambda([allow_partial = query.allow_partial_, promise = std::move(promise),
                                       validator_manager = validator_manager_](td::Result<BlockHandle> R) mutable {
    if (R.is_error()) {
      auto x = create_serialize_tl_object<tos_api::tosNode_preparedProofEmpty>();
      promise.set_value(std::move(x));
      return;
    } else {
      auto handle = R.move_as_ok();
      if (!handle || (!handle->inited_proof() && (!allow_partial || !handle->inited_proof_link()))) {
        auto x = create_serialize_tl_object<tos_api::tosNode_preparedProofEmpty>();
        promise.set_value(std::move(x));
        return;
      }
      if (handle->inited_proof() && handle->id().is_masterchain()) {
        auto x = create_serialize_tl_object<tos_api::tosNode_preparedProof>();
        promise.set_value(std::move(x));
      } else {
        auto x = create_serialize_tl_object<tos_api::tosNode_preparedProofLink>();
        promise.set_value(std::move(x));
      }
    }
  });

  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query prepareBlockProof " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_block_handle, block_id, false,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareKeyBlockProof &query,
                                      td::Promise<td::BufferSlice> promise) {
  if (query.block_->seqno_ == 0) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "cannot download proof for zero state"));
    return;
  }
  auto P = td::PromiseCreator::lambda(
      [allow_partial = query.allow_partial_, promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
        if (R.is_error()) {
          auto x = create_serialize_tl_object<tos_api::tosNode_preparedProofEmpty>();
          promise.set_value(std::move(x));
        } else if (allow_partial) {
          auto x = create_serialize_tl_object<tos_api::tosNode_preparedProofLink>();
          promise.set_value(std::move(x));
        } else {
          auto x = create_serialize_tl_object<tos_api::tosNode_preparedProof>();
          promise.set_value(std::move(x));
        }
      });

  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query prepareKeyBlockProof " << block_id.to_str() << " " << query.allow_partial_
                        << " from " << src;
  if (query.allow_partial_) {
    td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_key_block_proof_link, block_id,
                            std::move(P));
  } else {
    td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_key_block_proof, block_id,
                            std::move(P));
  }
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockProof &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [promise = std::move(promise), validator_manager = validator_manager_](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block proof"));
          return;
        } else {
          auto handle = R.move_as_ok();
          if (!handle || !handle->inited_proof()) {
            promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block proof"));
            return;
          }

          td::actor::send_closure(validator_manager, &ValidatorManagerInterface::get_block_proof, handle,
                                  std::move(promise));
        }
      });

  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadBlockProof " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_block_handle, block_id, false,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockProofLink &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [promise = std::move(promise), validator_manager = validator_manager_](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block proof"));
          return;
        } else {
          auto handle = R.move_as_ok();
          if (!handle || !handle->inited_proof_link()) {
            promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block proof"));
            return;
          }

          td::actor::send_closure(validator_manager, &ValidatorManagerInterface::get_block_proof_link, handle,
                                  std::move(promise));
        }
      });

  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadBlockProofLink " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_block_handle, block_id, false,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadKeyBlockProof &query,
                                      td::Promise<td::BufferSlice> promise) {
  if (query.block_->seqno_ == 0) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "cannot download proof for zero state"));
    return;
  }
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
    if (R.is_error()) {
      promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block proof"));
    } else {
      promise.set_value(R.move_as_ok());
    }
  });

  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadKeyBlockProof " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_key_block_proof, block_id, std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadKeyBlockProofLink &query,
                                      td::Promise<td::BufferSlice> promise) {
  if (query.block_->seqno_ == 0) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "cannot download proof for zero state"));
    return;
  }
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
    if (R.is_error()) {
      promise.set_error(td::Status::Error(ErrorCode::protoviolation, "unknown block proof"));
    } else {
      promise.set_value(R.move_as_ok());
    }
  });

  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadKeyBlockProofLink " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_key_block_proof_link, block_id,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareZeroState &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P =
      td::PromiseCreator::lambda([SelfId = actor_id(this), promise = std::move(promise)](td::Result<bool> R) mutable {
        if (R.is_error() || !R.move_as_ok()) {
          auto x = create_serialize_tl_object<tos_api::tosNode_notFoundState>();
          promise.set_value(std::move(x));
          return;
        }

        auto x = create_serialize_tl_object<tos_api::tosNode_preparedState>();
        promise.set_value(std::move(x));
      });
  auto block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query prepareZeroState " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::check_zero_state_exists, block_id,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_preparePersistentState &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<td::uint64> R) mutable {
        if (R.is_error()) {
          auto x = create_serialize_tl_object<tos_api::tosNode_notFoundState>();
          promise.set_value(std::move(x));
          return;
        }
        auto x = create_serialize_tl_object<tos_api::tosNode_preparedState>();
        promise.set_value(std::move(x));
      });
  auto block_id = create_block_id(query.block_);
  auto masterchain_block_id = create_block_id(query.masterchain_block_);
  VLOG(FULL_NODE_DEBUG) << "Got query preparePersistentState " << block_id.to_str() << " "
                        << masterchain_block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_persistent_state_size, block_id,
                          masterchain_block_id, UnsplitStateType{}, std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getNextKeyBlockIds &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto cnt = static_cast<td::uint32>(query.max_size_);
  if (cnt > 8) {
    cnt = 8;
  }
  auto P =
      td::PromiseCreator::lambda([promise = std::move(promise), cnt](td::Result<std::vector<BlockIdExt>> R) mutable {
        if (R.is_error()) {
          if (R.error().code() == ErrorCode::notready) {
            LOG(DEBUG) << "getnextkey: " << R.move_as_error();
          } else {
            LOG(WARNING) << "getnextkey: " << R.move_as_error();
          }
          auto x = create_serialize_tl_object<tos_api::tosNode_keyBlocks>(
              std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>>{}, false, true);
          promise.set_value(std::move(x));
          return;
        }
        auto res = R.move_as_ok();
        std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>> v;
        for (auto &b : res) {
          v.emplace_back(create_tl_block_id(b));
        }
        auto x = create_serialize_tl_object<tos_api::tosNode_keyBlocks>(std::move(v), res.size() < cnt, false);
        promise.set_value(std::move(x));
      });
  auto block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query getNextKeyBlockIds " << block_id.to_str() << " " << cnt << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_next_key_blocks, block_id, cnt,
                          std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadZeroState &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error_prefix("failed to get state from db: "));
          return;
        }

        promise.set_value(R.move_as_ok());
      });
  auto block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadZeroState " << block_id.to_str() << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_zero_state, block_id, std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getCapabilities &query,
                                      td::Promise<td::BufferSlice> promise) {
  VLOG(FULL_NODE_DEBUG) << "Got query getCapabilities from " << src;
  promise.set_value(create_serialize_tl_object<tos_api::tosNode_capabilities>(
      proto_version_major(), proto_version_minor(),
      static_cast<td::int32>(
          block::workchain_execution_capability_flags(block::default_workchain_execution_registry()))));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getArchiveInfo &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<td::uint64> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_serialize_tl_object<tos_api::tosNode_archiveNotFound>());
        } else {
          promise.set_value(create_serialize_tl_object<tos_api::tosNode_archiveInfo>(R.move_as_ok()));
        }
      });
  VLOG(FULL_NODE_DEBUG) << "Got query getArchiveInfo " << query.masterchain_seqno_ << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_archive_id, query.masterchain_seqno_,
                          ShardIdFull{masterchainId}, std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getShardArchiveInfo &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<td::uint64> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_serialize_tl_object<tos_api::tosNode_archiveNotFound>());
        } else {
          promise.set_value(create_serialize_tl_object<tos_api::tosNode_archiveInfo>(R.move_as_ok()));
        }
      });
  ShardIdFull shard_prefix = create_shard_id(query.shard_prefix_);
  VLOG(FULL_NODE_DEBUG) << "Got query getShardArchiveInfo " << query.masterchain_seqno_ << " " << shard_prefix.to_str()
                        << " from " << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_archive_id, query.masterchain_seqno_,
                          shard_prefix, std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getArchiveSlice &query,
                                      td::Promise<td::BufferSlice> promise) {
  VLOG(FULL_NODE_DEBUG) << "Got query getArchiveSlice " << query.archive_id_ << " " << query.offset_ << " "
                        << query.max_size_ << " from " << src;
  if (query.max_size_ < 0 || query.max_size_ > (1 << 24)) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "invalid max_size"));
    return;
  }
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_archive_slice, query.archive_id_,
                          query.offset_, query.max_size_, std::move(promise));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getOutMsgQueueProof &query,
                                      td::Promise<td::BufferSlice> promise) {
  promise.set_error(td::Status::Error("not supported yet"));
  /*std::vector<BlockIdExt> blocks;
  for (const auto &x : query.blocks_) {
    BlockIdExt id = create_block_id(x);
    if (!id.is_valid_ext()) {
      promise.set_error(td::Status::Error("invalid block_id"));
      return;
    }
    if (!shard_is_ancestor(shard_, id.shard_full())) {
      promise.set_error(td::Status::Error("query in wrong overlay"));
      return;
    }
    blocks.push_back(create_block_id(x));
  }
  ShardIdFull dst_shard = create_shard_id(query.dst_shard_);
  if (!dst_shard.is_valid_ext()) {
    promise.set_error(td::Status::Error("invalid shard"));
    return;
  }
  block::ImportedMsgQueueLimits limits{(td::uint32)query.limits_->max_bytes_, (td::uint32)query.limits_->max_msgs_};
  FLOG(DEBUG) {
    sb << "Got query getOutMsgQueueProof to shard " << dst_shard.to_str() << " from blocks";
    for (const BlockIdExt &id : blocks) {
      sb << " " << id.id.to_str();
    }
    sb << " from " << src;
  };
  td::actor::send_closure(
      full_node_, &FullNode::get_out_msg_queue_query_token,
      [=, manager = validator_manager_, blocks = std::move(blocks),
       promise = std::move(promise)](td::Result<std::unique_ptr<ActionToken>> R) mutable {
        TRY_RESULT_PROMISE(promise, token, std::move(R));
        auto P =
            td::PromiseCreator::lambda([promise = std::move(promise), token = std::move(token)](
                                           td::Result<tl_object_ptr<tos_api::tosNode_outMsgQueueProof>> R) mutable {
              if (R.is_error()) {
                promise.set_result(create_serialize_tl_object<tos_api::tosNode_outMsgQueueProofEmpty>());
              } else {
                promise.set_result(serialize_tl_object(R.move_as_ok(), true));
              }
            });
        td::actor::create_actor<BuildOutMsgQueueProof>("buildqueueproof", dst_shard, std::move(blocks), limits, manager,
                                                       std::move(P))
            .release();
      });*/
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadPersistentStateSliceV2 &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto [block_id, mc_block_id, state_type] = persistent_state_from_v2_query(query);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadPersistentStateSlice " << block_id.to_str() << " " << mc_block_id.to_str()
                        << " (" << persistent_state_type_to_string(block_id.shard_full(), state_type) << ") "
                        << query.offset_ << " " << query.max_size_ << " from " << src;
  if (query.max_size_ < 0 || query.max_size_ > (1 << 24)) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "invalid max_size"));
    return;
  }
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error_prefix("failed to get state from db: "));
          return;
        }

        promise.set_value(R.move_as_ok());
      });
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_persistent_state_slice, block_id,
                          mc_block_id, state_type, query.offset_, query.max_size_, std::move(P));
}

void FullNodeShardImpl::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getPersistentStateSizeV2 &query,
                                      td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<td::uint64> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_serialize_tl_object<tos_api::tosNode_persistentStateSizeNotFound>());
        } else {
          promise.set_value(create_serialize_tl_object<tos_api::tosNode_persistentStateSize>(R.move_as_ok()));
        }
      });
  auto [block_id, mc_block_id, state_type] = persistent_state_from_v2_query(query);
  VLOG(FULL_NODE_DEBUG) << "Got query getPersistentStateSize " << block_id.to_str() << " " << mc_block_id.to_str()
                        << " (" << persistent_state_type_to_string(block_id.shard_full(), state_type) << ") from "
                        << src;
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_persistent_state_size, block_id,
                          mc_block_id, state_type, std::move(P));
}

void FullNodeShardImpl::receive_query(adnl::AdnlNodeIdShort src, td::BufferSlice query,
                                      td::Promise<adnl::AdnlQueryAnswer> promise) {
  if (!active_) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_message, src, adnl_id_, overlay_id_,
                            create_serialize_tl_object<tos_api::tosNode_forgetPeer>());
    promise.set_error(td::Status::Error("shard is inactive"));
    return;
  }
  // Admission parses the query, charges it to its source and to this shard
  // (malformed queries included, priced before any lookup), and refuses it
  // before anything is dispatched. A refusal for capacity is answered with
  // the query type's empty reply where one exists and the refusal-answer
  // budget allows, so the requester can ask again instead of waiting out its
  // timeout; that answer carries its own short delivery deadline. Admitted
  // queries are answered by the handlers with plain data.
  auto fun_ptr = admission_.admit_or_answer(src, std::move(query), promise);
  if (!fun_ptr) {
    return;
  }
  auto plain = adnl::drop_answer_metadata(std::move(promise));
  tos_api::downcast_call(*fun_ptr.get(), [&](auto &obj) { this->process_query(src, obj, std::move(plain)); });
}

void FullNodeShardImpl::receive_message(adnl::AdnlNodeIdShort src, td::BufferSlice data) {
  auto B = fetch_tl_object<tos_api::tosNode_forgetPeer>(std::move(data), true);
  if (B.is_error()) {
    return;
  }
  VLOG(FULL_NODE_DEBUG) << "Got tosNode.forgetPeer from " << src;
  neighbours_.erase(src);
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

void FullNodeShardImpl::download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                       td::Promise<ReceivedBlock> promise) {
  auto &b = choose_neighbour();
  td::actor::create_actor<DownloadBlockNew>("downloadreq", id, adnl_id_, overlay_id_, b.adnl_id, priority, timeout,
                                            validator_manager_, overlays_, adnl_, client_,
                                            create_neighbour_promise(b, std::move(promise)))
      .release();
}

void FullNodeShardImpl::download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                            td::Promise<DownloadedPersistentState> promise) {
  td::actor::create_actor<DownloadState>(PSTRING() << "downloadstatereq" << id.id.to_str(), id, BlockIdExt{},
                                         UnsplitStateType{}, adnl_id_, overlay_id_, adnl::AdnlNodeIdShort::zero(),
                                         priority, timeout, validator_manager_, overlays_, adnl_, client_,
                                         std::move(promise))
      .release();
}

void FullNodeShardImpl::download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id,
                                                  PersistentStateType type, td::uint32 priority, td::Timestamp timeout,
                                                  td::Promise<DownloadedPersistentState> promise) {
  auto &b = choose_neighbour();
  td::actor::create_actor<DownloadState>(PSTRING() << "downloadstatereq" << id.id.to_str(), id, masterchain_block_id,
                                         type, adnl_id_, overlay_id_, b.adnl_id, priority, timeout, validator_manager_,
                                         overlays_, adnl_, client_, std::move(promise))
      .release();
}

void FullNodeShardImpl::download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                             td::Promise<td::BufferSlice> promise) {
  auto &b = choose_neighbour();
  td::actor::create_actor<DownloadProof>("downloadproofreq", block_id, false, false, adnl_id_, overlay_id_, b.adnl_id,
                                         priority, timeout, validator_manager_, overlays_, adnl_, client_,
                                         create_neighbour_promise(b, std::move(promise)))
      .release();
}

void FullNodeShardImpl::download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                                  td::Promise<td::BufferSlice> promise) {
  auto &b = choose_neighbour();
  td::actor::create_actor<DownloadProof>("downloadproofreq", block_id, true, false, adnl_id_, overlay_id_, b.adnl_id,
                                         priority, timeout, validator_manager_, overlays_, adnl_, client_,
                                         create_neighbour_promise(b, std::move(promise)))
      .release();
}

void FullNodeShardImpl::get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout,
                                            td::Promise<std::vector<BlockIdExt>> promise) {
  auto &b = choose_neighbour();
  td::actor::create_actor<GetNextKeyBlocks>("next", block_id, 16, adnl_id_, overlay_id_, b.adnl_id, 1, timeout,
                                            validator_manager_, overlays_, adnl_, client_,
                                            create_neighbour_promise(b, std::move(promise)))
      .release();
}

void FullNodeShardImpl::download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix,
                                         ArchiveDownloadDir tmp_dir, td::Timestamp timeout, td::uint32 window,
                                         bool speculative, td::Promise<std::string> promise) {
  ArchiveRequest request{shard_prefix, masterchain_seqno, td::Timestamp::now()};
  // Split prefixes fan out concurrently. Keep them on the original demand
  // path so sibling downloads cannot exhaust the speculative plan's leases.
  const bool whole = shard_prefix == ShardIdFull{masterchainId} || shard_prefix == ShardIdFull{basechainId, shardIdAll};
  if (window > 1 && client_.empty() && whole) {
    if (!neighbours_.empty()) {
      download_parallel_archive(masterchain_seqno, shard_prefix, std::move(tmp_dir), timeout, window, speculative,
                                std::move(promise), {});
      return;
    }
    auto on_peers = [self = actor_id(this), masterchain_seqno, shard_prefix, tmp_dir = std::move(tmp_dir), timeout,
                     window, speculative,
                     promise = std::move(promise)](td::Result<std::vector<adnl::AdnlNodeIdShort>> result) mutable {
      if (result.is_error()) {
        promise.set_error(result.move_as_error());
        return;
      }
      td::actor::send_closure(self, &FullNodeShardImpl::download_parallel_archive, masterchain_seqno, shard_prefix,
                              std::move(tmp_dir), timeout, window, speculative, std::move(promise),
                              result.move_as_ok());
    };
    td::actor::send_closure(overlays_, &overlay::Overlays::get_overlay_random_peers, adnl_id_, overlay_id_, 4,
                            td::PromiseCreator::lambda(std::move(on_peers)));
    return;
  }
  const auto &b = select_neighbour(neighbours_, 0, 0, &request);
  auto missing = [self = actor_id(this), id = b.adnl_id, shard_prefix, masterchain_seqno] {
    td::actor::send_closure(self, &FullNodeShardImpl::note_missing_archive, id, shard_prefix, masterchain_seqno);
  };
  td::actor::create_actor<DownloadArchiveSlice>(
      "archive", masterchain_seqno, shard_prefix, std::move(tmp_dir), adnl_id_, overlay_id_, b.adnl_id, timeout,
      validator_manager_, overlays_, adnl_, client_, create_neighbour_promise(b, std::move(promise)),
      std::move(missing), DownloadArchiveSlice::Plan{})
      .release();
}

void FullNodeShardImpl::download_parallel_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix,
                                                  ArchiveDownloadDir tmp_dir, td::Timestamp timeout, td::uint32 window,
                                                  bool speculative, td::Promise<std::string> promise,
                                                  std::vector<adnl::AdnlNodeIdShort> discovered) {
  ArchiveRequest request{shard_prefix, masterchain_seqno, td::Timestamp::now()};
  using Id = adnl::AdnlNodeIdShort;
  struct Candidate {
    Id id;
    bool miss, hit;
    unsigned load;
    double penalty;
  };
  std::vector<Candidate> choices;
  auto add = [&](Id id, double penalty) {
    bool miss = false, hit = false;
    for (const auto &hint : archive_hints_) {
      if (hint.id == id && hint.range.covers(shard_prefix, masterchain_seqno, request.now)) {
        hit = hint.served;
        miss = !hit;
        break;
      }
    }
    choices.push_back({id, miss, hit, opts_.archive_budget.load(id), penalty});
  };
  for (const auto &[id, peer] : neighbours_) {
    add(id, peer.unreliability + peer.roundtrip);
  }
  // Cold startup can have admitted overlay peers before the first
  // periodic full-node neighbour refresh. Do not change the live peer table.
  if (choices.empty()) {
    std::set<Id> seen;
    for (auto id : discovered) {
      if (!id.is_zero() && id != adnl_id_ && seen.insert(id).second) {
        add(id, 0.0);
      }
    }
  }
  // The importer can request the same height again after a failed read or
  // rejection of a delivered file. Prefer untried providers, then rotate
  // least recently tried first. Explicit missing-history hints still win.
  static_assert(ArchiveRetryOrder<Id>::capacity >= max_neighbours());
  auto &attempt = shard_prefix.is_masterchain() ? mc_attempt_ : base_attempt_;
  // Only whole-basechain predictions share a lane with demand. A failed
  // import can reissue that prediction at the same height. Masterchain
  // lookahead spans several heights and must not displace demand history.
  const bool track = !speculative || !shard_prefix.is_masterchain();
  const bool retry = track && attempt && attempt->height == masterchain_seqno;
  std::sort(choices.begin(), choices.end(), [&](const auto &a, const auto &b) {
    if (retry) {
      auto order = [&](const auto &c) { return std::make_tuple(c.miss, attempt->tried.rank(c.id), c.id); };
      return order(a) < order(b);
    }
    auto rank = [](const auto &c) { return std::make_tuple(c.miss, c.load, !c.hit, c.penalty, c.id); };
    return rank(a) < rank(b);
  });
  if (choices.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no archive peers"));
    return;
  }
  DownloadArchiveSlice::Plan plan;
  plan.speculative = speculative;
  // A deep window can keep multiple providers busy with independent files.
  // Avoid making two transfers contend on every link in that case.
  const auto eligible = std::count_if(choices.begin(), choices.end(), [](const Candidate &c) { return !c.miss; });
  const bool distribute = speculative && shard_prefix.is_masterchain() && distribute_archive_files(window, eligible);
  for (const auto &candidate : choices) {
    if (!plan.sources.empty() && (candidate.miss || (!speculative && choices.front().hit))) {
      break;
    }
    if (auto lease = opts_.archive_budget.acquire(candidate.id, speculative || !plan.sources.empty())) {
      plan.sources.push_back({candidate.id, std::move(lease)});
      if (retry || distribute || plan.sources.size() == 2) {
        break;
      }
    }
  }
  if (plan.sources.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "archive peer budget busy"));
    return;
  }
  plan.feedback = [self = actor_id(this), shard_prefix, masterchain_seqno](Id id, bool served) {
    td::actor::send_closure(self, &FullNodeShardImpl::note_parallel_archive, id, shard_prefix, masterchain_seqno,
                            served);
  };
  auto primary = plan.sources.front().id;
  if (track) {
    const td::uint64 generation = attempt ? attempt->generation + 1 : 1;
    if (!retry) {
      attempt.emplace();
      attempt->height = masterchain_seqno;
    }
    attempt->generation = generation;
    attempt->tried.record(primary);
    if (plan.sources.size() > 1) {
      plan.record_probe = [self = actor_id(this), master = shard_prefix.is_masterchain(), generation](Id id) {
        td::actor::send_closure(self, &FullNodeShardImpl::record_archive_probe, master, generation, id);
      };
    }
  }
  td::actor::create_actor<DownloadArchiveSlice>("archive", masterchain_seqno, shard_prefix, std::move(tmp_dir),
                                                adnl_id_, overlay_id_, primary, timeout, validator_manager_, overlays_,
                                                adnl_, client_, std::move(promise), nullptr, std::move(plan))
      .release();
}

void FullNodeShardImpl::probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                                     td::Promise<startup_catchup::RoundResult> promise) {
  if (!shard_.is_masterchain()) {
    promise.set_error(td::Status::Error(ErrorCode::error, "successor probes go to the masterchain overlay"));
    return;
  }
  // Distinct peers of this overlay, one probe actor each.
  class Transport : public StartupDiscoveryRound::Transport {
   public:
    Transport(adnl::AdnlNodeIdShort local_id, overlay::OverlayIdShort overlay_id,
              td::actor::ActorId<ValidatorManagerInterface> manager, td::actor::ActorId<overlay::Overlays> overlays)
        : local_id_(local_id), overlay_id_(overlay_id), manager_(manager), overlays_(overlays) {
    }
    void get_peers(td::uint32 count, td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) override {
      td::actor::send_closure(overlays_, &overlay::Overlays::get_overlay_random_peers, local_id_, overlay_id_, count,
                              std::move(promise));
    }
    void probe(adnl::AdnlNodeIdShort peer, BlockIdExt prev, td::Timestamp deadline,
               td::Promise<startup_catchup::ProbeAnswer> promise) override {
      td::actor::create_actor<ProbeNextMasterchainBlock>("startupprobe", local_id_, overlay_id_, prev, peer, deadline,
                                                         manager_, overlays_, std::move(promise))
          .release();
    }

   private:
    adnl::AdnlNodeIdShort local_id_;
    overlay::OverlayIdShort overlay_id_;
    td::actor::ActorId<ValidatorManagerInterface> manager_;
    td::actor::ActorId<overlay::Overlays> overlays_;
  };
  td::actor::create_actor<StartupDiscoveryRound>(
      "startupdiscovery", prev, deadline, probe_budget,
      std::make_unique<Transport>(adnl_id_, overlay_id_, validator_manager_, overlays_), std::move(promise))
      .release();
}

void FullNodeShardImpl::download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                                     block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                                     td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) {
  // TODO: maybe more complex download (like other requests here)
  auto &b = choose_neighbour(3, 0);  // Required version: 3.0
  if (b.adnl_id == adnl::AdnlNodeIdShort::zero()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no nodes"));
    return;
  }
  std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>> blocks_tl;
  for (const BlockIdExt &id : blocks) {
    blocks_tl.push_back(create_tl_block_id(id));
  }
  td::BufferSlice query = create_serialize_tl_object<tos_api::tosNode_getOutMsgQueueProof>(
      create_tl_shard_id(dst_shard), std::move(blocks_tl),
      create_tl_object<tos_api::tosNode_importedMsgQueueLimits>(limits.max_bytes, limits.max_msgs));

  auto P = td::PromiseCreator::lambda(
      [=, promise = std::move(promise), blocks = std::move(blocks)](td::Result<td::BufferSlice> R) mutable {
        if (R.is_error()) {
          promise.set_result(R.move_as_error());
          return;
        }
        TRY_RESULT_PROMISE(promise, f, fetch_tl_object<tos_api::tosNode_OutMsgQueueProof>(R.move_as_ok(), true));
        tos_api::downcast_call(
            *f, td::overloaded(
                    [&](tos_api::tosNode_outMsgQueueProofEmpty &x) {
                      promise.set_error(td::Status::Error("node doesn't have this block"));
                    },
                    [&](tos_api::tosNode_outMsgQueueProof &x) {
                      delay_action(
                          [=, promise = std::move(promise), blocks = std::move(blocks), x = std::move(x)]() mutable {
                            promise.set_result(OutMsgQueueProof::fetch(dst_shard, blocks, limits, x));
                          },
                          td::Timestamp::now());
                    }));
      });
  td::actor::send_closure(overlays_, &overlay::Overlays::send_query, b.adnl_id, adnl_id_, overlay_id_, "get_msg_queue",
                          std::move(P), timeout, std::move(query), 1 << 22);
}

void FullNodeShardImpl::set_handle(BlockHandle handle, td::Promise<td::Unit> promise) {
  CHECK(!handle_);
  handle_ = std::move(handle);
  sync_promise_ = std::move(promise);
  get_next_blocks_loop().start().detach_ensure("get_next_blocks_loop");

  sync_completed_at_ = td::Timestamp::in(opts_.initial_sync_delay_);
  alarm_timestamp().relax(sync_completed_at_);
}

void FullNodeShardImpl::alarm() {
  if (sync_completed_at_ && sync_completed_at_.is_in_past()) {
    if (sync_promise_) {
      sync_promise_.set_value(td::Unit());
    }
    sync_completed_at_ = td::Timestamp::never();
  }
  if (reload_neighbours_at_ && reload_neighbours_at_.is_in_past()) {
    reload_neighbours();
    reload_neighbours_at_ = td::Timestamp::in(td::Random::fast(10.0, 30.0));
  }
  if (ping_neighbours_at_ && ping_neighbours_at_.is_in_past()) {
    ping_neighbours();
    ping_neighbours_at_ = td::Timestamp::in(td::Random::fast(0.5, 1.0));
  }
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
  alarm_timestamp().relax(sync_completed_at_);
  alarm_timestamp().relax(update_certificate_at_);
  alarm_timestamp().relax(reload_neighbours_at_);
  alarm_timestamp().relax(ping_neighbours_at_);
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

    admission_.start();
    create_overlay();

    reload_neighbours_at_ = td::Timestamp::now();
    ping_neighbours_at_ = td::Timestamp::now();
    cleanup_processed_ext_msg_at_ = td::Timestamp::now();
    alarm_timestamp().relax(td::Timestamp::now());
  }
}

void FullNodeShardImpl::tear_down() {
  admission_.stop();
  build_record_overlay_withdrawn();
  td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_overlay, adnl_id_, overlay_id_);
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
    td::actor::send_closure(overlays_, &tos::overlay::Overlays::delete_overlay, adnl_id_, overlay_id_);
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

void FullNodeShardImpl::reload_neighbours() {
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<std::vector<adnl::AdnlNodeIdShort>> R) {
    if (R.is_error()) {
      return;
    }
    auto vec = R.move_as_ok();
    if (vec.size() == 0) {
      return;
    } else {
      td::actor::send_closure(SelfId, &FullNodeShardImpl::got_neighbours, std::move(vec));
    }
  });
  td::actor::send_closure(overlays_, &overlay::Overlays::get_overlay_random_peers, adnl_id_, overlay_id_,
                          max_neighbours(), std::move(P));
}

void FullNodeShardImpl::got_neighbours(std::vector<adnl::AdnlNodeIdShort> vec) {
  bool ex = false;

  for (auto &el : vec) {
    auto it = neighbours_.find(el);
    if (it != neighbours_.end()) {
      continue;
    }
    if (neighbours_.size() == max_neighbours()) {
      adnl::AdnlNodeIdShort a = adnl::AdnlNodeIdShort::zero();
      adnl::AdnlNodeIdShort b = adnl::AdnlNodeIdShort::zero();
      td::uint32 cnt = 0;
      double u = 0;
      for (auto &n : neighbours_) {
        if (n.second.unreliability > u) {
          u = n.second.unreliability;
          a = n.first;
        }
        if (td::Random::fast(0, cnt++) == 0) {
          b = n.first;
        }
      }

      if (u > stop_unreliability()) {
        neighbours_.erase(a);
      } else {
        neighbours_.erase(b);
        ex = true;
      }
    }
    neighbours_.emplace(el, Neighbour{el});
    if (ex) {
      break;
    }
  }
}

const Neighbour &FullNodeShardImpl::choose_neighbour(td::uint32 required_version_major,
                                                     td::uint32 required_version_minor) const {
  return select_neighbour(neighbours_, required_version_major, required_version_minor, nullptr);
}

void FullNodeShardImpl::record_archive_probe(bool master, td::uint64 generation, adnl::AdnlNodeIdShort id) {
  auto &attempt = master ? mc_attempt_ : base_attempt_;
  if (attempt && attempt->generation == generation) {
    attempt->tried.record(id);
  }
}

void FullNodeShardImpl::note_parallel_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno,
                                              bool served) {
  // A peer may supply masterchain history but lack the requested shard, or vice versa.
  // Keep feedback through cold discovery without admitting or retaining a peer.
  const auto now = td::Timestamp::now();
  auto stale = [&](const ArchiveHint &hint) {
    return hint.range.until.at() <= now.at() || (hint.id == id && hint.range.shard == shard);
  };
  archive_hints_.erase(std::remove_if(archive_hints_.begin(), archive_hints_.end(), stale), archive_hints_.end());
  if (archive_hints_.size() >= 32) {
    archive_hints_.erase(archive_hints_.begin());
  }
  archive_hints_.push_back({id, {shard, seqno, td::Timestamp::in(30.0)}, served});
}

void FullNodeShardImpl::note_missing_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno) {
  if (id.is_zero()) {
    return;
  }
  auto it = neighbours_.find(id);
  if (it != neighbours_.end()) {
    it->second.archive_miss = Neighbour::ArchiveMiss{shard, seqno, td::Timestamp::in(30.0)};
  }
}

const Neighbour &FullNodeShardImpl::select_neighbour(const std::map<adnl::AdnlNodeIdShort, Neighbour> &peers,
                                                     td::uint32 required_version_major,
                                                     td::uint32 required_version_minor, const ArchiveRequest *archive) {
  if (peers.size() == 0) {
    return Neighbour::zero;
  }
  auto supports = [&](const Neighbour &n) {
    return n.version_major > required_version_major ||
           (n.version_major == required_version_major && n.version_minor >= required_version_minor);
  };
  auto missed = [&](const Neighbour &n) {
    return archive && n.archive_miss && n.archive_miss->covers(archive->shard, archive->seqno, archive->now);
  };
  // A miss can also mean a package has not yet been published. Never
  // exclude the last eligible peer or alter selection for other queries.
  const bool prefer_alternatives = archive && std::any_of(peers.begin(), peers.end(), [&](const auto &item) {
                                     return supports(item.second) && !missed(item.second);
                                   });
  auto is_eligible = [&](const Neighbour &n) { return supports(n) && !(prefer_alternatives && missed(n)); };

  double min_unreliability = 1e9;
  for (auto &[_, x] : peers) {
    if (!is_eligible(x)) {
      continue;
    }
    min_unreliability = std::min(min_unreliability, x.unreliability);
  }
  const Neighbour *best = nullptr;
  td::uint32 sum = 0;

  for (auto &[_, x] : peers) {
    if (!is_eligible(x)) {
      continue;
    }
    auto unr = static_cast<td::uint32>(x.unreliability - min_unreliability);

    if (x.version_major < proto_version_major()) {
      unr += 4;
    } else if (x.version_major == proto_version_major() && x.version_minor < proto_version_minor()) {
      unr += 2;
    }

    auto f = static_cast<td::uint32>(fail_unreliability());

    if (unr <= f) {
      auto w = 1 << (f - unr);
      sum += w;
      if (td::Random::fast(0, sum - 1) <= w - 1) {
        best = &x;
      }
    }
  }
  if (best) {
    return *best;
  }
  return Neighbour::zero;
}

void FullNodeShardImpl::update_neighbour_stats(adnl::AdnlNodeIdShort adnl_id, double t, bool success) {
  auto it = neighbours_.find(adnl_id);
  if (it != neighbours_.end()) {
    if (success) {
      it->second.query_success(t);
    } else {
      it->second.query_failed();
    }
  }
}

void FullNodeShardImpl::got_neighbour_capabilities(adnl::AdnlNodeIdShort adnl_id, double t, td::BufferSlice data) {
  auto it = neighbours_.find(adnl_id);
  if (it == neighbours_.end()) {
    return;
  }
  auto F = fetch_tl_object<tos_api::tosNode_capabilities>(std::move(data), true);
  if (F.is_error()) {
    it->second.query_failed();
  } else {
    it->second.got_capabilities(*F.ok(), t);
  }
}

void FullNodeShardImpl::got_next_blocks_reply(adnl::AdnlNodeIdShort adnl_id, bool requested_many,
                                              NextBlocksReply reply) {
  auto it = neighbours_.find(adnl_id);
  if (it == neighbours_.end()) {
    return;
  }
  it->second.note_next_blocks_reply(requested_many, reply);
}

void FullNodeShardImpl::ping_neighbours() {
  if (neighbours_.size() == 0) {
    return;
  }
  td::uint32 max_cnt = 6;
  if (max_cnt > neighbours_.size()) {
    max_cnt = td::narrow_cast<td::uint32>(neighbours_.size());
  }
  auto it = neighbours_.lower_bound(last_pinged_neighbour_);
  while (max_cnt > 0) {
    if (it == neighbours_.end()) {
      it = neighbours_.begin();
    }

    auto P = td::PromiseCreator::lambda(
        [SelfId = actor_id(this), start_time = td::Time::now(), id = it->first](td::Result<td::BufferSlice> R) {
          if (R.is_error()) {
            td::actor::send_closure(SelfId, &FullNodeShardImpl::update_neighbour_stats, id,
                                    td::Time::now() - start_time, false);
          } else {
            td::actor::send_closure(SelfId, &FullNodeShardImpl::got_neighbour_capabilities, id,
                                    td::Time::now() - start_time, R.move_as_ok());
          }
        });
    // The reply is awaited for its version longer than a ping may take to count as
    // live: got_neighbour_capabilities still counts a reply after
    // Neighbour::kPingLivenessSeconds as a failed ping.
    td::BufferSlice q = create_serialize_tl_object<tos_api::tosNode_getCapabilities>();
    td::actor::send_closure(overlays_, &overlay::Overlays::send_query, it->first, adnl_id_, overlay_id_,
                            "get_prepare_block", std::move(P), td::Timestamp::in(Neighbour::kPingVersionSeconds),
                            std::move(q), adnl::Adnl::huge_packet_max_size());

    last_pinged_neighbour_ = it->first;
    it++;
    max_cnt--;
  }
}

void FullNodeShardImpl::get_stats_extra(td::Promise<std::string> promise) {
  auto res = create_tl_object<tos_api::engine_validator_shardOverlayStats>();
  res->shard_ = shard_.to_str();
  res->active_ = active_;
  for (const auto &p : neighbours_) {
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
    std::shared_ptr<nodeinfo::DeliveryBudget> build_records)
    : shard_(shard)
    , local_id_(local_id)
    , adnl_id_(adnl_id)
    , zero_state_file_hash_(zero_state_file_hash)
    , keyring_(keyring)
    , adnl_(adnl)
    , overlays_(overlays)
    , validator_manager_(validator_manager)
    , client_(client)
    , full_node_(full_node)
    , build_record_budget_(build_records ? std::move(build_records) : std::make_shared<nodeinfo::DeliveryBudget>())
    , active_(active)
    , enable_plumtree_broadcast_(enable_plumtree_broadcast)
    , opts_(opts)
    , admission_(std::move(limiter), shard, std::move(refusal_answers)) {
}

td::actor::ActorOwn<FullNodeShard> FullNodeShard::create(
    ShardIdFull shard, PublicKeyHash local_id, adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash,
    FullNodeOptions opts, std::shared_ptr<FullNodeRateLimiter> limiter,
    std::shared_ptr<RefusalAnswerBudget> refusal_answers, td::actor::ActorId<keyring::Keyring> keyring,
    td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<overlay::Overlays> overlays,
    td::actor::ActorId<ValidatorManagerInterface> validator_manager, td::actor::ActorId<adnl::AdnlExtClient> client,
    td::actor::ActorId<FullNode> full_node, bool active, bool enable_plumtree_broadcast,
    std::shared_ptr<nodeinfo::DeliveryBudget> build_records) {
  return td::actor::create_actor<FullNodeShardImpl>(
      PSTRING() << "tosnode" << shard.to_str(), shard, local_id, adnl_id, zero_state_file_hash, opts,
      std::move(limiter), std::move(refusal_answers), keyring, adnl, overlays, validator_manager, client, full_node,
      active, enable_plumtree_broadcast, std::move(build_records));
}

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
