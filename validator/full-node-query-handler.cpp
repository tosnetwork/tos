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
#include "block/workchain-execution-dispatch.h"
#include "net/download-archive-slice.hpp"
#include "tos/tos-io.hpp"
#include "tos/tos-shard.h"
#include "tos/tos-tl.hpp"

#include "full-node-query-handler.h"
#include "full-node-shard-queries.hpp"

namespace tos {

namespace validator {

namespace fullnode {

static_assert(k_max_zerostate_bytes == FullNode::max_zerostate_size(),
              "the admission price of a zero state must follow the size the node serves");
static_assert(heavy_request_cost(DownloadArchiveSlice::slice_size()) <= k_max_mandatory_request_cost,
              "an archive slice must not cost more than the largest mandatory request");

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getNextBlockDescription &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareBlock &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlock &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockFull &query,
                                         td::Promise<td::BufferSlice> promise) {
  BlockIdExt block_id = create_block_id(query.block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadBlockFull " << block_id.to_str() << " from " << src;
  td::actor::create_actor<BlockFullSender>("sender", block_id, false, validator_manager_, std::move(promise)).release();
}

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadNextBlockFull &query,
                                         td::Promise<td::BufferSlice> promise) {
  BlockIdExt block_id = create_block_id(query.prev_block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadNextBlockFull " << block_id.to_str() << " from " << src;
  td::actor::create_actor<BlockFullSender>("sender", block_id, true, validator_manager_, std::move(promise)).release();
}

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadNextBlocksFull &query,
                                         td::Promise<td::BufferSlice> promise) {
  BlockIdExt block_id = create_block_id(query.prev_block_);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadNextBlocksFull " << block_id.to_str()
                        << ", max_blocks=" << query.max_blocks_ << " from " << src;
  td::actor::create_actor<NextBlocksFullSender>("sender.nexts", block_id, query.max_blocks_, validator_manager_,
                                                std::move(promise))
      .release();
}

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareBlockProof &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareKeyBlockProof &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockProof &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadBlockProofLink &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadKeyBlockProof &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadKeyBlockProofLink &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_prepareZeroState &query,
                                         td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<bool> R) mutable {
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_preparePersistentState &query,
                                         td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::uint64> R) mutable {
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getNextKeyBlockIds &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_downloadZeroState &query,
                                         td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getCapabilities &query,
                                         td::Promise<td::BufferSlice> promise) {
  VLOG(FULL_NODE_DEBUG) << "Got query getCapabilities from " << src;
  promise.set_value(create_serialize_tl_object<tos_api::tosNode_capabilities>(
      proto_version_major(), proto_version_minor(),
      static_cast<td::int32>(
          block::workchain_execution_capability_flags(block::default_workchain_execution_registry()))));
}

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getArchiveInfo &query,
                                         td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::uint64> R) mutable {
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getShardArchiveInfo &query,
                                         td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::uint64> R) mutable {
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getArchiveSlice &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getOutMsgQueueProof &query,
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

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src,
                                         tos_api::tosNode_downloadPersistentStateSliceV2 &query,
                                         td::Promise<td::BufferSlice> promise) {
  auto [block_id, mc_block_id, state_type] = persistent_state_from_v2_query(query);
  VLOG(FULL_NODE_DEBUG) << "Got query downloadPersistentStateSlice " << block_id.to_str() << " " << mc_block_id.to_str()
                        << " (" << persistent_state_type_to_string(block_id.shard_full(), state_type) << ") "
                        << query.offset_ << " " << query.max_size_ << " from " << src;
  if (query.max_size_ < 0 || query.max_size_ > (1 << 24)) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "invalid max_size"));
    return;
  }
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error_prefix("failed to get state from db: "));
      return;
    }

    promise.set_value(R.move_as_ok());
  });
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_persistent_state_slice, block_id,
                          mc_block_id, state_type, query.offset_, query.max_size_, std::move(P));
}

void FullNodeQueryHandler::process_query(adnl::AdnlNodeIdShort src, tos_api::tosNode_getPersistentStateSizeV2 &query,
                                         td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::uint64> R) mutable {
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

void FullNodeQueryHandler::receive_query(adnl::AdnlNodeIdShort src, td::BufferSlice query,
                                         td::Promise<adnl::AdnlQueryAnswer> promise) {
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

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
