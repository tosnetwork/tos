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
#include "adnl/utils.hpp"
#include "td/utils/overloaded.h"
#include "tos/tos-io.hpp"
#include "tos/tos-tl.hpp"
#include "validator/full-node.h"

#include "download-next-blocks.hpp"
#include "full-node-serializer.hpp"
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
#include "validator/test-downloads.h"
#endif

namespace tos {

namespace validator {

namespace fullnode {

td::Status validate_next_blocks_full(const std::vector<tl_object_ptr<tos_api::tosNode_DataFull>>& blocks,
                                     td::uint32 max_blocks) {
  if (blocks.size() > max_blocks) {
    return td::Status::Error(ErrorCode::protoviolation, "got too many blocks");
  }
  for (auto& obj : blocks) {
    if (obj->get_id() == tos_api::tosNode_dataFullEmpty::ID) {
      return td::Status::Error(ErrorCode::protoviolation, "got empty block in nextBlocksFull");
    }
  }
  return td::Status::OK();
}

DownloadNextBlocks::DownloadNextBlocks(adnl::AdnlNodeIdShort local_id, overlay::OverlayIdShort overlay_id,
                                       BlockHandle handle, adnl::AdnlNodeIdShort download_from, td::uint32 priority,
                                       bool allow_many, td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                                       td::actor::ActorId<overlay::Overlays> overlays,
                                       td::actor::ActorId<adnl::AdnlExtClient> client, td::Promise<BlockHandle> promise,
                                       td::Promise<NextBlocksReply> reply
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
                                       ,
                                       std::optional<bool> internal_for_test
#endif
                                       )
    : local_id_(local_id)
    , overlay_id_(overlay_id)
    , handle_(handle)
    , start_prev_id_(handle->id())
    , download_from_(download_from)
    , priority_(priority)
    , allow_many_(allow_many)
    , validator_manager_(validator_manager)
    , overlays_(overlays)
    , client_(client)
    , promise_(std::move(promise))
    , reply_(std::move(reply))
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
    , internal_for_test_(internal_for_test)
#endif
{
}

void DownloadNextBlocks::start_up() {
  [](DownloadNextBlocks *self) -> td::actor::Task<> {
    auto R = co_await self->run().start().wrap();
    td::StringBuilder sb;
    if (self->success_local_) {
      sb << "loaded next block after " << self->start_prev_id_.id << " from db";
    } else if (self->success_) {
      sb << "downloaded next blocks after " << self->start_prev_id_.id << " from " << self->download_from_ << " up to "
         << self->handle_->id().id;
    }
    if (R.is_error()) {
      if (self->success_) {
        sb << ", then got error: " << R.error();
      } else {
        sb << "failed to download next blocks after " << self->start_prev_id_.id << " from " << self->download_from_
           << ": " << R.error();
      }
    }
    if (R.is_ok() || R.error().code() == ErrorCode::notready || R.error().code() == ErrorCode::timeout) {
      VLOG(FULL_NODE_DEBUG) << sb.as_cslice();
    } else {
      VLOG(FULL_NODE_WARNING) << sb.as_cslice();
    }
    if (self->success_) {
      self->promise_.set_value(std::move(self->handle_));
    } else {
      R.ensure_error();
      self->promise_.set_error(R.move_as_error());
    }
    self->stop();
    co_return td::Unit{};
  }(this)
                                      .start()
                                      .detach();
}

td::actor::Task<> DownloadNextBlocks::run() {
  CHECK(start_prev_id_.is_masterchain_ext());
  VLOG(FULL_NODE_DEBUG) << "Download next block after " << start_prev_id_ << ", allow_many=" << allow_many_;
  if (handle_->inited_next()) {
    auto next_handle = co_await td::actor::ask(validator_manager_, &ValidatorManagerInterface::get_block_handle,
                                               handle_->one_next(true), true);
    if (next_handle->inited_proof() && next_handle->received()) {
      VLOG(FULL_NODE_DEBUG) << "Next block already stored";
      auto block =
          co_await td::actor::ask(validator_manager_, &ValidatorManagerInterface::get_block_data_from_db, next_handle);
      ReceivedBlock result{.id = block->block_id(), .data = block->data()};
      handle_ =
          co_await td::actor::ask(validator_manager_, &ValidatorManagerInterface::validate_block, std::move(result));
      success_ = success_local_ = true;
      co_return td::Unit{};
    }
  }

  if (download_from_.is_zero() && client_.empty()) {
    auto peers =
        co_await td::actor::ask(overlays_, &overlay::Overlays::get_overlay_random_peers, local_id_, overlay_id_, 1);
    if (peers.empty()) {
      co_return td::Status::Error(ErrorCode::notready, "no nodes");
    }
    download_from_ = peers[0];
  }
  VLOG(FULL_NODE_DEBUG) << "Download from " << download_from_;
  td::BufferSlice query;
  size_t max_size;
  if (allow_many_) {
    query = create_serialize_tl_object<tos_api::tosNode_downloadNextBlocksFull>(create_tl_block_id(start_prev_id_),
                                                                                MAX_BLOCKS);
    max_size = std::max<size_t>(MAX_SIZE_MANY, FullNode::max_proof_size() + FullNode::max_block_size() + 128);
  } else {
    query = create_serialize_tl_object<tos_api::tosNode_downloadNextBlockFull>(create_tl_block_id(start_prev_id_));
    max_size = FullNode::max_proof_size() + FullNode::max_block_size() + 128;
  }
  auto [task, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
  if (client_.empty()) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_query, download_from_, local_id_, overlay_id_,
                            "get_next_blocks", std::move(promise), td::Timestamp::in(5.0), std::move(query), max_size);
  } else {
    td::actor::send_closure(client_, &adnl::AdnlExtClient::send_query, "get_next_blocks",
                            create_serialize_tl_object_suffix<tos_api::tosNode_query>(std::move(query)),
                            td::Timestamp::in(5.0), std::move(promise));
  }

  auto r_response = co_await std::move(task).wrap();
  if (r_response.is_error()) {
    report_reply(NextBlocksReply::none);
    co_return r_response.move_as_error();
  }
  td::BufferSlice response = r_response.move_as_ok();
  std::vector<tl_object_ptr<tos_api::tosNode_DataFull>> response_vec;
  if (allow_many_) {
    auto f = fetch_tl_object<tos_api::tosNode_nextBlocksFull>(std::move(response), true);
    if (f.is_error()) {
      report_reply(NextBlocksReply::malformed);
      co_return f.move_as_error_prefix("malformed nextBlocksFull: ");
    }
    report_reply(NextBlocksReply::answered);
    auto blocks = f.move_as_ok();
    CO_TRY(validate_next_blocks_full(blocks->blocks_, MAX_BLOCKS));
    response_vec = std::move(blocks->blocks_);
  } else {
    auto f = fetch_tl_object<tos_api::tosNode_DataFull>(std::move(response), true);
    if (f.is_error()) {
      report_reply(NextBlocksReply::malformed);
      co_return f.move_as_error_prefix("malformed dataFull: ");
    }
    report_reply(NextBlocksReply::answered);
    auto block = f.move_as_ok();
    if (block->get_id() != tos_api::tosNode_dataFullEmpty::ID) {
      response_vec.push_back(std::move(block));
    }
  }
  if (response_vec.empty()) {
    co_return td::Status::Error(ErrorCode::notready, "node doesn't have next blocks");
  }
  VLOG(FULL_NODE_DEBUG) << "Got response, " << response_vec.size() << " blocks";

  for (auto &obj : response_vec) {
    co_await process_block(std::move(obj));
  }
  VLOG(FULL_NODE_DEBUG) << "Done";
  co_return td::Unit{};
}

void DownloadNextBlocks::report_reply(NextBlocksReply reply) {
  if (reply_) {
    reply_.set_value(std::move(reply));
  }
}

td::actor::Task<> DownloadNextBlocks::process_block(tl_object_ptr<tos_api::tosNode_DataFull> obj) {
  auto requires_state = CO_TRY(need_state_for_decompression(*obj).trace("need state for decompression"));
  td::Ref<vm::Cell> prev_state_root;
  if (requires_state) {
    CHECK(obj->get_id() == tos_api::tosNode_dataFullCompressedV2::ID);
    auto compressed_v2 = static_cast<const tos_api::tosNode_dataFullCompressedV2 *>(obj.get());
    BlockIdExt id = create_block_id(compressed_v2->id_);
    auto prev_blocks =
        CO_TRY(extract_prev_blocks_from_proof(compressed_v2->proof_.as_slice(), id).trace("extract prev blocks"));
    if (prev_blocks != std::vector{handle_->id()}) {
      co_return td::Status::Error("prev block id mismatch");
    }
    auto prev_state = co_await td::actor::ask(validator_manager_, &ValidatorManagerInterface::wait_block_state, handle_,
                                              priority_, td::Timestamp::in(5.0), true)
                          .trace("wait prev state");
    prev_state_root = prev_state->root_cell();
  }

  BlockIdExt id;
  td::BufferSlice proof, block_data;
  bool is_link;
  CO_TRY(deserialize_block_full(*obj, id, proof, block_data, is_link, overlay::Overlays::max_fec_broadcast_size(),
                                prev_state_root)
             .trace("deserialize block"));
  if (is_link) {
    co_return td::Status::Error(ErrorCode::notready, "node doesn't have proof for this block");
  }
  if (td::sha256_bits256(block_data.as_slice()) != id.file_hash) {
    co_return td::Status::Error(ErrorCode::notready, "received data with bad hash");
  }
  co_await td::actor::ask(validator_manager_, &ValidatorManagerInterface::validate_block_is_next_proof, handle_->id(),
                          id, std::move(proof));
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
  if (internal_for_test_) {
    note_downloaded_for_test(id, *internal_for_test_, block_data);
  }
#endif
  ReceivedBlock result{.id = id, .data = std::move(block_data)};
  handle_ = co_await td::actor::ask(validator_manager_, &ValidatorManagerInterface::validate_block, std::move(result));
  success_ = true;
  VLOG(FULL_NODE_DEBUG) << "Downloaded block " << id;
  co_return td::Unit{};
}

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
