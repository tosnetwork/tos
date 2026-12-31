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

#include <memory>

#include "auto/tl/tos_api.h"
#include "td/actor/PromiseFuture.h"

#include "full-node-shard-admission.h"
#include "full-node.h"

namespace tos {

namespace validator {

namespace fullnode {

// Serves the download queries that arrive on one overlay: it admits each query
// for that overlay's shard and answers it from the validator manager. It is a
// plain member of the actor that receives the queries and is used on that
// actor's thread alone; a query under way holds no reference to it.
class FullNodeQueryHandler {
 public:
  static constexpr td::uint32 proto_version_major() {
    return 3;
  }
  static constexpr td::uint32 proto_version_minor() {
    return 3;
  }
  // Whether a node that reports this version answers downloads in the internal
  // overlays. One before 3.3 answers only the question for its version there,
  // and leaves the others without an answer. Raising the version above does not
  // change this.
  static bool serves_internal_overlays(const tos_api::tosNode_capabilities &capabilities) {
    const auto major = capabilities.version_major_;
    const auto minor = capabilities.version_minor_;
    return major > 3 || (major == 3 && minor >= 3);
  }

  FullNodeQueryHandler(td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                       std::shared_ptr<FullNodeRateLimiter> limiter, ShardIdFull shard,
                       std::shared_ptr<RefusalAnswerBudget> refusal_answers)
      : validator_manager_(validator_manager), admission_(std::move(limiter), shard, std::move(refusal_answers)) {
  }

  // Take and give back the shard's part of the limiter's reservation.
  void start() {
    admission_.start();
  }
  void stop() {
    admission_.stop();
  }

  void receive_query(adnl::AdnlNodeIdShort src, td::BufferSlice query, td::Promise<adnl::AdnlQueryAnswer> promise);

 private:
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

  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  ShardQueryAdmission admission_;
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
