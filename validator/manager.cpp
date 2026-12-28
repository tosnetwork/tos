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
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <optional>
#include <sys/statvfs.h>

#include "auto/tl/lite_api.h"
#include "auto/tl/tos_api_json.h"
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "block/validator-session-id.h"
#include "block/validator-session-members.h"
#include "block/workchain-execution-dispatch.h"
#include "common/delay.h"
#include "common/stats.h"
#include "crypto/pq/pq-launch-limits.h"
#include "db/celldb.hpp"
#include "db/fileref.hpp"
#include "downloaders/wait-block-data.hpp"
#include "downloaders/wait-block-state-merge.hpp"
#include "downloaders/wait-block-state.hpp"
#include "impl/applied-ext-message-cleanup.hpp"
#include "impl/config.hpp"
#include "interfaces/validator-full-id.h"
#include "lite-client/lite-ext-query-failure.h"
#include "metrics/chain-anchor-snapshot.h"
#include "metrics/core-health.h"
#include "metrics/node-state-snapshot.h"
#include "td/actor/MultiPromise.h"
#include "td/actor/coro_utils.h"
#include "td/db/RocksDb.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/PathView.h"
#include "td/utils/Random.h"
#include "td/utils/ScopeGuard.h"
#include "td/utils/buffer.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/path.h"
#include "td/utils/port/thread.h"
#include "tl-utils/lite-utils.hpp"
#include "tl/tl_json.h"
#include "tos/lite-tl.hpp"
#include "tos/tos-io.hpp"
#include "tos/tos-tl.hpp"
#include "validator/consensus/db-path.h"
#include "validator/consensus/validator-cleanup-dispatch.h"
#include "validator/consensus/validator-cleanup-store.h"
#include "validator/startup-catchup-driver.h"
#include "validator/stats-merger.h"

#include "auth-policy-admission.h"
#include "checksum.h"
#include "fabric.h"
#include "finality-cache-policy.h"
#include "full-node-serializer.hpp"
#include "full-node.h"
#include "get-next-key-blocks.h"
#include "import-db-slice-local.hpp"
#include "import-db-slice.hpp"
#include "key-block-discovery.h"
#include "manager.h"
#include "manager.hpp"
#include "node-consensus-status.h"
#include "shard.hpp"
#include "state-serializer.hpp"
#include "validate-broadcast.hpp"
#include "validator-group.hpp"

namespace tos {

namespace validator {

namespace {
std::optional<health::ChainAnchorSnapshot::Block> health_block_anchor(const BlockIdExt &id) noexcept {
  health::ChainAnchorSnapshot::Block result;
  const auto file = id.file_hash.as_slice();
  const auto root = id.root_hash.as_slice();
  if (file.size() != 32 || root.size() != 32)
    return std::nullopt;
  bool file_nonzero = false, root_nonzero = false;
  for (std::size_t i = 0; i < 32; ++i) {
    result.file_hash[i] = static_cast<std::uint8_t>(file[i]);
    result.root_hash[i] = static_cast<std::uint8_t>(root[i]);
    file_nonzero |= result.file_hash[i] != 0;
    root_nonzero |= result.root_hash[i] != 0;
  }
  if (!file_nonzero || !root_nonzero)
    return std::nullopt;
  result.seqno = id.seqno();
  return result;
}
std::uint64_t health_block_unix_seconds(const BlockHandle &handle) noexcept {
  if (!handle || !handle->inited_unix_time())
    return 0;
  return static_cast<std::uint64_t>(handle->unix_time());
}
void publish_health_chain_anchors(const BlockIdExt &network_zero, const BlockIdExt &applied,
                                  td::Ref<MasterchainState> served, bool applied_advanced,
                                  std::uint64_t applied_block_unix_seconds, const BlockHandle &key_block) noexcept {
  if (!network_zero.is_masterchain_ext() || !network_zero.is_valid_full() || !applied.is_masterchain_ext() ||
      !applied.is_valid_full())
    return;
  health::ChainAnchorSnapshot snapshot;
  const auto network = network_zero.root_hash.as_slice();
  if (network.size() != 32)
    return;
  for (std::size_t i = 0; i < 32; ++i)
    snapshot.network_hash[i] = static_cast<std::uint8_t>(network[i]);
  auto applied_block = health_block_anchor(applied);
  if (!applied_block)
    return;
  snapshot.applied = *applied_block;
  if (served.not_null() && served->get_block_id().is_masterchain_ext() && served->get_block_id().is_valid_full() &&
      served->get_block_id().seqno() <= applied.seqno()) {
    if (auto served_block = health_block_anchor(served->get_block_id())) {
      snapshot.served = *served_block;
      snapshot.have_served = true;
    }
  }
  snapshot.observed_unix_seconds = static_cast<std::uint64_t>(td::Clocks::system());
  if (key_block && key_block->id().is_masterchain_ext()) {
    snapshot.key_block_seqno = key_block->id().seqno();
    snapshot.key_block_unix_seconds = health_block_unix_seconds(key_block);
  }
  if (applied_advanced) {
    snapshot.applied_advanced_unix_seconds = snapshot.observed_unix_seconds;
  } else if (auto previous = health::chain_anchor_state.read();
             previous && previous->network_hash == snapshot.network_hash &&
             previous->applied.seqno == snapshot.applied.seqno &&
             previous->applied.root_hash == snapshot.applied.root_hash &&
             previous->applied.file_hash == snapshot.applied.file_hash) {
    snapshot.applied_advanced_unix_seconds = previous->applied_advanced_unix_seconds;
  } else {
    // First observation of an already-applied block (startup, or a resume
    // onto a halted chain): the block's own time is the latest moment the
    // chain is known to have advanced, so the stall clock starts there.
    snapshot.applied_advanced_unix_seconds =
        applied_block_unix_seconds != 0 && applied_block_unix_seconds <= snapshot.observed_unix_seconds
            ? applied_block_unix_seconds
            : snapshot.observed_unix_seconds;
  }
  health::chain_anchor_state.publish(snapshot);
}
}  // namespace

void ValidatorManagerImpl::validate_block_is_next_proof(BlockIdExt prev_block_id, BlockIdExt next_block_id,
                                                        td::BufferSlice proof, td::Promise<td::Unit> promise) {
  if (!prev_block_id.is_masterchain() || !next_block_id.is_masterchain()) {
    VLOG(VALIDATOR_NOTICE) << "prev=" << prev_block_id << " next=" << next_block_id;
    promise.set_error(
        td::Status::Error(ErrorCode::protoviolation, "validate_block_is_next_proof() can only work for masterchain"));
    return;
  }
  if (prev_block_id.seqno() + 1 != next_block_id.seqno()) {
    VLOG(VALIDATOR_NOTICE) << "prev=" << prev_block_id << " next=" << next_block_id;
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "validate_block_is_next_proof(): bad seqno"));
    return;
  }
  CHECK(last_masterchain_state_.not_null());
  auto pp = create_proof(next_block_id, std::move(proof));
  if (pp.is_error()) {
    promise.set_error(pp.move_as_error_prefix("failed to create proof: "));
    return;
  }

  if (last_masterchain_seqno_ == prev_block_id.seqno()) {
    CHECK(last_masterchain_block_id_ == prev_block_id);

    auto P = td::PromiseCreator::lambda(
        [promise = std::move(promise), id = prev_block_id](td::Result<BlockHandle> R) mutable {
          if (R.is_error()) {
            promise.set_error(R.move_as_error());
            return;
          }
          auto handle = R.move_as_ok();
          CHECK(!handle->merge_before());
          if (handle->one_prev(true) != id) {
            promise.set_error(td::Status::Error(ErrorCode::protoviolation, "prev block mismatch"));
            return;
          }
          promise.set_value(td::Unit());
        });

    run_check_proof_query(next_block_id, pp.move_as_ok(), actor_id(this), td::Timestamp::in(2.0), std::move(P),
                          last_masterchain_state_, opts_->is_hardfork(next_block_id));
  } else {
    auto P =
        td::PromiseCreator::lambda([promise = std::move(promise), next_block_id](td::Result<BlockHandle> R) mutable {
          R.ensure();
          auto handle = R.move_as_ok();
          CHECK(handle->inited_next_left());
          if (handle->one_next(true) == next_block_id) {
            promise.set_value(td::Unit());
          } else {
            promise.set_error(td::Status::Error("next block id mismatch"));
          }
        });
    get_block_handle(prev_block_id, false, std::move(P));
  }
}

void ValidatorManagerImpl::validate_block_proof(BlockIdExt block_id, td::BufferSlice proof,
                                                td::Promise<td::Unit> promise) {
  auto pp = create_proof(block_id, std::move(proof));
  if (pp.is_error()) {
    promise.set_error(pp.move_as_error_prefix(PSTRING() << "failed to create proof for " << block_id << ": "));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      promise.set_value(td::Unit());
    }
  });
  run_check_proof_query(block_id, pp.move_as_ok(), actor_id(this), td::Timestamp::in(2.0), std::move(P),
                        opts_->is_hardfork(block_id));
}

void ValidatorManagerImpl::validate_block_proof_link(BlockIdExt block_id, td::BufferSlice proof,
                                                     td::Promise<td::Unit> promise) {
  auto pp = create_proof_link(block_id, std::move(proof));
  if (pp.is_error()) {
    promise.set_error(pp.move_as_error_prefix(PSTRING() << "failed to create proof link for " << block_id << ": "));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      promise.set_value(td::Unit());
    }
  });
  run_check_proof_link_query(block_id, pp.move_as_ok(), actor_id(this), td::Timestamp::in(2.0), std::move(P));
}

void ValidatorManagerImpl::validate_block_proof_rel(BlockIdExt block_id, BlockIdExt rel_block_id, td::BufferSlice proof,
                                                    td::Promise<td::Unit> promise) {
  auto pp = create_proof(block_id, std::move(proof));
  if (pp.is_error()) {
    promise.set_error(pp.move_as_error_prefix(PSTRING() << "failed to create proof for " << block_id << ": "));
    return;
  }

  auto Q = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      promise.set_value(td::Unit());
    }
  });

  if (rel_block_id.id.seqno == 0) {
    auto P = td::PromiseCreator::lambda(
        [block_id, SelfId = actor_id(this), proof = pp.move_as_ok(), promise = std::move(Q),
         skip_sig = opts_->is_hardfork(block_id)](td::Result<td::Ref<ShardState>> R) mutable {
          if (R.is_error()) {
            promise.set_error(R.move_as_error());
          } else {
            auto s = td::Ref<MasterchainState>{R.move_as_ok()};

            run_check_proof_query(block_id, std::move(proof), SelfId, td::Timestamp::in(2.0), std::move(promise),
                                  std::move(s), skip_sig);
          }
        });
    get_shard_state_from_db_short(rel_block_id, std::move(P));
  } else {
    auto P =
        td::PromiseCreator::lambda([block_id, SelfId = actor_id(this), proof = pp.move_as_ok(), promise = std::move(Q),
                                    skip_sig = opts_->is_hardfork(block_id)](td::Result<td::Ref<ProofLink>> R) mutable {
          if (R.is_error()) {
            promise.set_error(R.move_as_error());
          } else {
            run_check_proof_query(block_id, std::move(proof), SelfId, td::Timestamp::in(2.0), std::move(promise),
                                  R.move_as_ok(), skip_sig);
          }
        });
    get_block_proof_link_from_db_short(rel_block_id, std::move(P));
  }
}

void ValidatorManagerImpl::validate_block(ReceivedBlock block, td::Promise<BlockHandle> promise) {
  auto blkid = block.id;
  auto pp = create_block(std::move(block));
  if (pp.is_error()) {
    promise.set_error(pp.move_as_error_prefix(PSTRING() << "failed to create block for " << blkid << ": "));
    return;
  }
  CHECK(blkid.is_masterchain());

  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise), id = blkid](td::Result<td::Unit> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &ValidatorManager::get_block_handle, id, true, std::move(promise));
        }
      });
  run_apply_block_query(block.id, pp.move_as_ok(), block.id, actor_id(this), td::Timestamp::in(10.0), std::move(P));
}

void ValidatorManagerImpl::new_block_broadcast(BlockBroadcast broadcast, bool signatures_checked,
                                               BroadcastSource source, td::Promise<td::Unit> promise) {
  if (last_masterchain_state_.is_null() || !last_masterchain_block_handle_) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "node not started"));
    return;
  }
  if (!need_monitor(broadcast.block_id.shard_full())) {
    promise.set_error(td::Status::Error("not monitoring shard"));
    return;
  }
  auto sig_set = broadcast.sig_set;
  promise = [SelfId = actor_id(this), promise = std::move(promise), block_id = broadcast.block_id,
             cc_seqno = broadcast.sig_set->get_catchain_seqno(), is_final = broadcast.sig_set->is_final(),
             sig_set = std::move(sig_set)](td::Result<td::Unit> R) mutable {
    if (R.is_ok() && is_final) {
      td::actor::ask(SelfId, &ValidatorManagerImpl::validated_accepted_block_broadcast, block_id, cc_seqno).detach();
      if (!block_id.is_masterchain()) {
        td::actor::ask(SelfId, &ValidatorManagerImpl::generate_shard_block_description, block_id, std::move(sig_set))
            .detach();
      }
    }
    promise.set_result(std::move(R));
  };
  BlockIdExt block_id = broadcast.block_id;
  td::actor::create_actor<ValidateBroadcast>(PSTRING() << "broadcast" << block_id.id.to_str(), std::move(broadcast),
                                             last_masterchain_block_handle_, last_masterchain_state_,
                                             last_known_key_block_handle_, actor_id(this), td::Timestamp::in(20.0),
                                             std::move(promise), false, signatures_checked)
      .release();
}

void ValidatorManagerImpl::validate_block_broadcast_signatures(BlockBroadcast broadcast,
                                                               td::Promise<td::Unit> promise) {
  if (last_masterchain_state_.is_null() || !last_masterchain_block_handle_) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "node not started"));
    return;
  }
  if (!need_monitor(broadcast.block_id.shard_full())) {
    promise.set_error(td::Status::Error("not monitoring shard"));
    return;
  }
  td::actor::create_actor<ValidateBroadcast>("broadcast-sigcheck", std::move(broadcast), last_masterchain_block_handle_,
                                             last_masterchain_state_, last_known_key_block_handle_, actor_id(this),
                                             td::Timestamp::in(2.0), std::move(promise), true)
      .release();
}

td::actor::Task<> ValidatorManagerImpl::validated_accepted_block_broadcast(BlockIdExt block_id,
                                                                           CatchainSeqno cc_seqno) {
  for (auto &[_, collator_node] : collator_nodes_) {
    if (collator_node.can_collate_shard(block_id.shard_full())) {
      td::actor::send_closure(collator_node.actor, &CollatorNode::new_shard_block_accepted, block_id, cc_seqno);
    }
  }
  co_await process_accepted_nonfinal_block(block_id, cc_seqno);
  co_return td::Unit{};
}

td::actor::Task<> ValidatorManagerImpl::generate_shard_block_description(BlockIdExt block_id,
                                                                         Ref<block::BlockSignatureSet> sig_set) {
  if (!has_local_validator_keys()) {
    co_return td::Unit{};
  }
  if (!shard_client_handle_ || shard_client_handle_->unix_time() <= (UnixTime)td::Clocks::system() - 60) {
    VLOG(VALIDATOR_INFO) << "Failed to generate shard block description for " << block_id.to_str() << " : out of sync";
    co_return td::Unit{};
  }
  auto shard_desc = last_masterchain_state_->get_shard_from_config(block_id.shard_full());
  if (shard_desc.not_null() && shard_desc->top_block_id().seqno() >= block_id.seqno()) {
    VLOG(VALIDATOR_INFO) << "Don't generate shard block description for " << block_id.to_str() << " : too old block";
    co_return td::Unit{};
  }

  using StartResult = BoundedActiveOperations<BlockIdExt>::StartResult;
  switch (active_shard_block_desc_generations_.try_start(block_id)) {
    case StartResult::AlreadyActive:
      VLOG(VALIDATOR_DEBUG) << "Don't generate shard block description for " << block_id.to_str()
                            << " : generation is already active";
      co_return td::Unit{};
    case StartResult::Full:
      VLOG(VALIDATOR_WARNING) << "Don't generate shard block description for " << block_id.to_str()
                              << " : active generation limit reached (" << active_shard_block_desc_generations_.size()
                              << "/" << active_shard_block_desc_generations_.capacity() << ")";
      co_return td::Unit{};
    case StartResult::Started:
      break;
  }
  SCOPE_EXIT {
    active_shard_block_desc_generations_.finish(block_id);
  };

  auto r_desc =
      co_await validator::generate_shard_block_description(block_id, sig_set, td::Timestamp::in(30.0), actor_id(this))
          .wrap();
  if (r_desc.is_error()) {
    VLOG(VALIDATOR_WARNING) << "Failed to generate shard block description for " << block_id.to_str() << " : "
                            << r_desc.error();
    co_return td::Unit{};
  }
  VLOG(VALIDATOR_DEBUG) << "Generated shard block description for " << block_id.to_str();
  new_shard_block_description_broadcast(block_id, sig_set->get_catchain_seqno(), r_desc.move_as_ok());
  co_return td::Unit{};
}

void ValidatorManagerImpl::sync_complete(td::Promise<td::Unit> promise) {
  started_ = true;

  // Session activation is gated like group construction.
  if (!validator_groups_permitted()) {
    LOG(WARNING) << "completed sync; not activating validator sessions while validator groups are not permitted ("
                 << (startup_catchup_.fence_closed() ? "startup catch-up fence" : "held after archive stall") << ")";
    return;
  }
  VLOG(VALIDATOR_WARNING) << "completed sync. Validating " << validator_groups_.size() << " groups";
  for (auto &v : validator_groups_) {
    if (!v.second.actor.empty()) {
      td::actor::send_closure(v.second.actor, &IValidatorGroup::create_session);
    }
  }
  for (auto &v : next_validator_groups_) {
    if (!v.second.actor.empty()) {
      td::actor::send_closure(v.second.actor, &IValidatorGroup::create_session);
    }
  }
}

void ValidatorManagerImpl::get_next_block(BlockIdExt block_id, td::Promise<BlockHandle> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        auto handle = R.move_as_ok();
        if (!handle->inited_next_left()) {
          promise.set_error(td::Status::Error(ErrorCode::notready, "next block not known"));
          return;
        }

        td::actor::send_closure(SelfId, &ValidatorManagerImpl::get_block_handle, handle->one_next(true), true,
                                std::move(promise));
      });

  get_block_handle(block_id, false, std::move(P));
}

void ValidatorManagerImpl::get_next_key_blocks(BlockIdExt block_id, td::uint32 cnt,
                                               td::Promise<std::vector<BlockIdExt>> promise) {
  if (!last_masterchain_block_handle_ || !last_key_block_handle_) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "not inited"));
    return;
  }

  td::actor::create_actor<GetNextKeyBlocks>("nextkeyblocks", block_id, cnt, last_key_block_handle_,
                                            last_masterchain_state_, actor_id(this), td::Timestamp::in(2.0),
                                            std::move(promise))
      .release();
}

void ValidatorManagerImpl::get_block_data(BlockHandle handle, td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Ref<BlockData>> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      auto B = R.move_as_ok();
      promise.set_value(B->data());
    }
  });

  td::actor::send_closure(db_, &Db::get_block_data, std::move(handle), std::move(P));
}

void ValidatorManagerImpl::check_zero_state_exists(BlockIdExt block_id, td::Promise<bool> promise) {
  td::actor::send_closure(db_, &Db::check_zero_state_file_exists, block_id, std::move(promise));
}
void ValidatorManagerImpl::get_zero_state(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) {
  td::actor::send_closure(db_, &Db::get_zero_state_file, block_id, std::move(promise));
}

void ValidatorManagerImpl::get_persistent_state_size(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                                     PersistentStateType type, td::Promise<td::uint64> promise) {
  td::actor::send_closure(db_, &Db::get_persistent_state_file_size, block_id, masterchain_block_id, type,
                          std::move(promise));
}
void ValidatorManagerImpl::get_persistent_state(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                                PersistentStateType type, td::Promise<td::BufferSlice> promise) {
  td::actor::send_closure(db_, &Db::get_persistent_state_file, block_id, masterchain_block_id, type,
                          std::move(promise));
}

void ValidatorManagerImpl::get_persistent_state_slice(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                                      PersistentStateType type, td::int64 offset, td::int64 max_length,
                                                      td::Promise<td::BufferSlice> promise) {
  td::actor::send_closure(db_, &Db::get_persistent_state_file_slice, block_id, masterchain_block_id, type, offset,
                          max_length, std::move(promise));
}

void ValidatorManagerImpl::get_previous_persistent_state_files(
    BlockSeqno cur_mc_seqno, td::Promise<std::vector<std::pair<std::string, ShardIdFull>>> promise) {
  td::actor::send_closure(db_, &Db::get_previous_persistent_state_files, cur_mc_seqno, std::move(promise));
}

void ValidatorManagerImpl::get_block_proof(BlockHandle handle, td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Ref<Proof>> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      auto B = R.move_as_ok();
      promise.set_value(B->data());
    }
  });

  td::actor::send_closure(db_, &Db::get_block_proof, std::move(handle), std::move(P));
}

void ValidatorManagerImpl::get_block_proof_link(BlockHandle handle, td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Ref<ProofLink>> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      auto B = R.move_as_ok();
      promise.set_value(B->data());
    }
  });

  td::actor::send_closure(db_, &Db::get_block_proof_link, std::move(handle), std::move(P));
}

void ValidatorManagerImpl::get_key_block_proof(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Ref<Proof>> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      auto B = R.move_as_ok();
      promise.set_value(B->data());
    }
  });

  td::actor::send_closure(db_, &Db::get_key_block_proof, block_id, std::move(P));
}

void ValidatorManagerImpl::get_key_block_proof_link(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [promise = std::move(promise), block_id, db = db_.get()](td::Result<td::Ref<Proof>> R) mutable {
        if (R.is_error()) {
          auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Ref<ProofLink>> R) mutable {
            if (R.is_error()) {
              promise.set_error(R.move_as_error());
            } else {
              auto B = R.move_as_ok();
              promise.set_value(B->data());
            }
          });

          td::actor::send_closure(db, &Db::get_key_block_proof_link, block_id, std::move(P));
        } else {
          auto B = R.move_as_ok()->export_as_proof_link().move_as_ok();
          promise.set_value(B->data());
        }
      });

  td::actor::send_closure(db_, &Db::get_key_block_proof, block_id, std::move(P));
}

td::actor::Task<> ValidatorManagerImpl::new_external_message_broadcast(td::BufferSlice data, int priority,
                                                                       td::optional<PublicKeyHash> source_peer) {
  if (!started_) {
    ++ext_message_not_ready_;
    co_return td::Status::Error(ErrorCode::notready, "node not synced");
  }
  auto r_check_result =
      co_await td::actor::ask(ext_message_pool_, &ExtMessagePool::check_add_external_message, std::move(data), priority,
                              /* add_to_mempool = */ has_local_validator_keys() || !collator_nodes_.empty(),
                              std::move(source_peer))
          .wrap();
  if (r_check_result.is_error()) {
    VLOG(VALIDATOR_DEBUG) << "Dropping external message broadcast (prio=" << priority
                          << ") : " << r_check_result.error();
    co_return r_check_result.move_as_error();
  }
  auto check_result = r_check_result.move_as_ok();
  auto allow_broadcast = co_await std::move(check_result.wait_allow_broadcast).wrap();
  if (allow_broadcast.is_error()) {
    VLOG(VALIDATOR_DEBUG) << "Dropping external message broadcast (prio=" << priority
                          << ") : " << allow_broadcast.error();
    co_return allow_broadcast.move_as_error();
  }
  VLOG(VALIDATOR_DEBUG) << "Checked external message broadcast to " << check_result.message->wc() << ":"
                        << check_result.message->addr().to_hex() << " (prio=" << priority << ")";
  co_return td::Unit{};
}

td::actor::Task<> ValidatorManagerImpl::new_external_message_query(td::BufferSlice data,
                                                                   td::optional<PublicKeyHash> source_peer) {
  auto [message, wait_allow_broadcast] = co_await td::actor::ask(
      ext_message_pool_, &ExtMessagePool::check_add_external_message, std::move(data),
      opts_->get_ext_message_pool_options()->local_ls_message_priority,
      /* add_to_mempool = */ has_local_validator_keys() || !collator_nodes_.empty(), std::move(source_peer));
  new_external_message_query_cont(std::move(message), std::move(wait_allow_broadcast)).start().detach();
  co_return td::Unit{};
}

td::actor::Task<> ValidatorManagerImpl::new_external_message_query_cont(td::Ref<ExtMessage> message,
                                                                        td::actor::StartedTask<> wait_allow_broadcast) {
  auto result = co_await std::move(wait_allow_broadcast).wrap();
  if (result.is_error()) {
    LOG(DEBUG) << "Cannot send external message to " << message->wc() << ":" << message->addr().to_hex() << " : "
               << result.error();
  } else {
    LOG(DEBUG) << "Sending external message to " << message->wc() << ":" << message->addr().to_hex();
    callback_->send_ext_message(message->shard(), message->serialize());
  }
  co_return td::Unit{};
}

void ValidatorManagerImpl::new_ihr_message(td::BufferSlice data) {
}

void ValidatorManagerImpl::new_shard_block_description_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                                                 td::BufferSlice data) {
  if (!last_masterchain_block_handle_ || !started_) {
    VLOG(VALIDATOR_DEBUG) << "dropping shard block description broadcast: not inited";
    return;
  }
  if (!has_local_validator_keys() && !opts_->need_monitor(block_id.shard_full(), last_masterchain_state_)) {
    return;
  }
  if (cached_checked_shard_block_descriptions_.contains(block_id)) {
    VLOG(VALIDATOR_DEBUG) << "dropping duplicate shard block description broadcast";
    return;
  }
  auto it = shard_blocks_.find(ShardTopBlockDescriptionId{block_id.shard_full(), cc_seqno});
  if (it != shard_blocks_.end() && block_id.id.seqno <= it->second.latest_desc->block_id().id.seqno) {
    VLOG(VALIDATOR_DEBUG) << "dropping duplicate shard block broadcast";
    return;
  }
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::Ref<ShardTopBlockDescription>> R) {
    if (R.is_error()) {
      VLOG(VALIDATOR_NOTICE) << "dropping invalid new shard block description: " << R.move_as_error();
    } else {
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::add_shard_block_description, R.move_as_ok());
    }
  });
  run_validate_shard_block_description(std::move(data), last_masterchain_block_handle_, last_masterchain_state_,
                                       actor_id(this), td::Timestamp::in(2.0), std::move(P));
}

td::actor::Task<> ValidatorManagerImpl::new_block_candidate_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                                                      td::BufferSlice data, BroadcastSource source) {
  if (!last_masterchain_block_handle_) {
    VLOG(VALIDATOR_DEBUG) << "dropping top shard block broadcast: not inited";
    co_return td::Unit{};
  }
  if (!need_monitor(block_id.shard_full())) {
    VLOG(VALIDATOR_DEBUG) << "dropping block candidate broadcast: not monitoring shard";
    co_return td::Unit{};
  }
  add_cached_block_data(block_id, data.clone());

  if (opts_->nonfinal_ls_queries_enabled() && shard_client_handle_ &&
      shard_client_handle_->unix_time() > (UnixTime)td::Clocks::system() - 60) {
    // Applying a candidate ahead of finality keeps its data alive until the
    // state is computed, so only a bounded number run at once.
    using StartResult = BoundedActiveOperations<BlockIdExt>::StartResult;
    auto admission = active_candidate_broadcasts_.try_start(block_id);
    if (admission != StartResult::Started) {
      VLOG(VALIDATOR_DEBUG) << "not applying candidate broadcast " << block_id.to_str() << ": "
                            << (admission == StartResult::AlreadyActive ? "already being applied"
                                                                        : "too many being applied");
    } else {
      SCOPE_EXIT {
        active_candidate_broadcasts_.finish(block_id);
      };
      // Errors are returned from the body, never left to propagate: an error that escapes an
      // await ends this coroutine without resuming it, and the guard above then runs wherever
      // the caller destroys the frame. set_block_data fails from the database callback, so an
      // escaped error would release the admission on the database thread, off this actor.
      auto r_handle =
          co_await td::actor::ask(actor_id(this), &ValidatorManagerImpl::get_block_handle, block_id, true).wrap();
      if (r_handle.is_error()) {
        co_return r_handle.move_as_error();
      }
      auto handle = r_handle.move_as_ok();
      auto r_block = create_block(block_id, std::move(data));
      if (r_block.is_error()) {
        co_return r_block.move_as_error();
      }
      auto stored =
          co_await td::actor::ask(actor_id(this), &ValidatorManagerImpl::set_block_data, handle, r_block.move_as_ok())
              .wrap();
      if (stored.is_error()) {
        co_return stored.move_as_error();
      }
      auto applied = co_await td::actor::ask(actor_id(this), &ValidatorManagerImpl::wait_block_state, handle, 0,
                                             td::Timestamp::in(60.0), true)
                         .wrap();
      if (applied.is_error()) {
        co_return applied.move_as_error();
      }
      VLOG(VALIDATOR_DEBUG) << "Processed candidate broadcast " << block_id.to_str();
      if (is_valid_nonfinal_group(block_id.shard_full(), cc_seqno)) {
        NonfinalGroupInfo &info = nonfinal_info_[{block_id.shard_full(), cc_seqno}];
        if (!info.last_accepted.is_valid() || info.last_accepted.seqno() < block_id.seqno()) {
          if (!info.last_candidate.is_valid() || info.last_candidate.seqno() < block_id.seqno()) {
            info.last_candidate = block_id;
          }
        }
      }
    }
  }
  if (!db_event_publisher_.empty() && is_valid_nonfinal_group(block_id.shard_full(), cc_seqno)) {
    VLOG(VALIDATOR_DEBUG) << "DB Event: blockCandidateReceived " << block_id.to_str();
    td::actor::ask(db_event_publisher_, &DbEventPublisher::publish,
                   create_tl_object<tos_api::db_event_blockCandidateReceived>(create_tl_block_id(block_id)))
        .detach();
  }
  co_return td::Unit{};
}

static td::actor::Task<> check_finality_signatures(BlockIdExt block_id, Ref<block::BlockSignatureSet> sig_set,
                                                   std::vector<Ref<block::ValidatorSet>> validator_sets) {
  co_await td::actor::detach_from_actor();
  CHECK(td::actor::detail::get_current_actor_id().empty());
  auto try_val_set = [&](Ref<block::ValidatorSet> val_set) -> td::Status {
    if (val_set.is_null()) {
      return td::Status::Error("no validator set");
    }
    if (sig_set->is_pq()) {
      return td::Status::Error("post-quantum finality requires the verified block header context");
    } else if (sig_set->is_final()) {
      TRY_STATUS(sig_set->check_signatures(val_set, block_id));
    } else {
      TRY_STATUS(sig_set->check_approve_signatures(val_set, block_id));
    }
    return td::Status::OK();
  };

  td::Status last_error = td::Status::Error("no validator set for claimed catchain seqno");
  for (auto &validator_set : validator_sets) {
    auto status = try_val_set(std::move(validator_set));
    if (status.is_ok()) {
      co_return td::Unit{};
    }
    last_error = std::move(status);
  }
  co_return std::move(last_error);
}

td::actor::Task<> ValidatorManagerImpl::new_block_finality_broadcast(BlockFinalityBroadcast finality,
                                                                     BroadcastSource source,
                                                                     td::optional<PublicKeyHash> source_peer) {
  if (!last_masterchain_block_handle_ || last_masterchain_state_.is_null()) {
    VLOG(VALIDATOR_DEBUG) << "dropping block finality broadcast: not inited";
    co_return td::Unit{};
  }
  if (!need_monitor(finality.block_id.shard_full())) {
    VLOG(VALIDATOR_DEBUG) << "dropping block finality broadcast: not monitoring shard";
    co_return td::Unit{};
  }
  if (finality.sig_set.is_null()) {
    VLOG(VALIDATOR_WARNING) << "dropping block finality broadcast without signatures: " << finality.block_id.to_str();
    co_return td::Unit{};
  }
  if (finality.block_id.is_masterchain() && !finality.sig_set->is_final()) {
    VLOG(VALIDATOR_WARNING) << "dropping masterchain block finality broadcast with non-final signatures: "
                            << finality.block_id.to_str();
    co_return td::Unit{};
  }

  if (!pending_finality_authority_memo_state_ ||
      *pending_finality_authority_memo_state_ != last_masterchain_block_id_) {
    pending_finality_authority_memo_.clear();
    pending_finality_authority_memo_state_ = last_masterchain_block_id_;
  }
  auto state = Ref<MasterchainStateQ>(last_masterchain_state_);
  const auto shard = finality.block_id.shard_full();
  const auto claimed_catchain_seqno = finality.sig_set->get_catchain_seqno();
  const auto claimed_validator_set_hash = finality.sig_set->get_validator_set_hash();
  const auto current_catchain_seqno = state->get_shard_cc_seqno(shard);
  const std::vector<PendingFinalityAuthoritySet> *authority_sets = nullptr;
  if ((source_peer || !finality.sig_set->is_pq()) &&
      pending_finality_coordinate_is_admissible(state->get_shard_from_config(shard, true).not_null(),
                                                current_catchain_seqno, claimed_catchain_seqno)) {
    authority_sets = &pending_finality_authority_memo_.get({shard, claimed_catchain_seqno}, [&] {
      std::vector<PendingFinalityAuthoritySet> sets;
      auto append_matching_set = [&](const Ref<block::ValidatorSet> &set) {
        if (set.is_null() || set->get_catchain_seqno() != claimed_catchain_seqno) {
          return;
        }
        std::vector<PublicKeyHash> roots;
        for (const auto &validator : set->export_vector()) {
          roots.push_back(validator_transport_root(validator));
        }
        sets.push_back({set->get_validator_set_hash(), canonical_validator_transport_roots(std::move(roots)), set});
      };
      append_matching_set(state->get_next_validator_set(shard, claimed_catchain_seqno));
      append_matching_set(state->get_validator_set(shard, claimed_catchain_seqno));
      return sets;
    });
  }

  // A finality-only broadcast does not carry the verified header coordinates needed to
  // derive the trusted PQ session. Keep an arrival-ordered, sender-isolated and byte-bounded set
  // of structurally checked, explicitly unverified PQ candidates until the block arrives.
  // ValidateBroadcast then derives the context from its proof and tries each candidate until one
  // is genuinely valid. Classical evidence can still be checked immediately and is marked
  // verified before cache admission.
  bool signatures_verified = false;
  bool remote_validator_capacity = false;
  std::vector<Ref<block::ValidatorSet>> validator_sets;
  if (authority_sets != nullptr) {
    if (!finality.sig_set->is_pq()) {
      validator_sets.reserve(authority_sets->size());
    }
    for (const auto &set : *authority_sets) {
      if (!finality.sig_set->is_pq()) {
        validator_sets.push_back(set.validator_set);
      }
      if (source_peer && set.validator_set_hash == claimed_validator_set_hash &&
          std::find(set.roots.begin(), set.roots.end(), *source_peer) != set.roots.end()) {
        remote_validator_capacity = true;
      }
    }
  }
  if (!finality.sig_set->is_pq()) {
    auto status =
        co_await check_finality_signatures(finality.block_id, finality.sig_set, std::move(validator_sets)).wrap();
    if (status.is_error()) {
      VLOG(VALIDATOR_WARNING) << "dropping block finality broadcast: " << status.move_as_error();
      co_return td::Unit{};
    }
    signatures_verified = true;
  }

  auto block_id = finality.block_id;
  auto incoming_is_final = finality.sig_set->is_final();
  // Remote evidence is charged by the exact boxed TL payload received from the
  // overlay. This avoids doing an attacker-triggered canonical reserialization
  // before admission and charges the bytes the sender actually made us parse,
  // including the wrapper and block id. A remote path that loses this metadata
  // fails closed instead of silently undercharging. Locally originated evidence
  // has no wire payload, so charge its intrinsic signature bytes; the store's
  // minimum charge still bounds small local entries.
  std::optional<std::size_t> local_signature_bytes;
  if (!source_peer) {
    auto signature_bytes = finality.sig_set->get_signature_data_size();
    if (signature_bytes.is_error()) {
      VLOG(VALIDATOR_WARNING) << "dropping local block finality broadcast with an unmeasurable signature set: "
                              << signature_bytes.move_as_error();
      co_return td::Unit{};
    }
    local_signature_bytes = signature_bytes.move_as_ok();
  }
  auto ingress = prepare_pending_finality_ingress(source_peer ? &*source_peer : nullptr, finality.received_bytes,
                                                  local_signature_bytes);
  if (!ingress.admitted()) {
    VLOG(VALIDATOR_WARNING) << "dropping block finality broadcast with incomplete admission accounting: block="
                            << block_id.to_str()
                            << " rejection=" << pending_finality_ingress_rejection_name(ingress.rejection);
    co_return td::Unit{};
  }
  // Classification was completed before the detached classical check: no
  // reference into the actor-owned LRU is retained across co_await.
  bool validator_capacity = ingress.sender.local || remote_validator_capacity;
  // test-pending-finality-cache measured one uncached 400-validator shard-set
  // computation at 390 us and 524800 copied PQ-key bytes on the development
  // host (20-run average). Checking current plus next can therefore copy
  // 1049600 bytes per miss. A cheap local cc_seqno check admits only current
  // and next, and an exact-shard lookup rejects invented descendants which
  // inherit their containing shard's cc_seqno. The attacker-claimed set hash is
  // compared with the computed hash stored inside an entry and cannot create
  // cache keys. A global eight-entry LRU bounds memory even when arrivals cycle
  // attacker-selected real shard ids; current/next being the only legitimate
  // coordinates per shard keeps the honest-path working set small. The memo is
  // reset above when the trusted masterchain state changes.
  const auto capacity =
      validator_capacity ? PendingFinalityCapacity::ValidatorReserved : PendingFinalityCapacity::Shared;
  auto admission_time = td::Time::now();
  pending_block_finality_.erase_expired(admission_time);
  auto expires_at = admission_time + pending_finality_retention_seconds;
  auto admission = pending_block_finality_.admit(
      block_id, std::move(ingress.sender), PendingBlockFinalityCandidate{finality.sig_set, source},
      ingress.accounted_bytes, capacity, signatures_verified, incoming_is_final, expires_at);
  if (!admission.admitted()) {
    VLOG(VALIDATOR_DEBUG) << "dropping block finality broadcast because its sender-isolated byte-bounded store did "
                             "not admit it: block="
                          << block_id.to_str() << " rejection=" << pending_finality_rejection_name(admission.rejection);
    co_return td::Unit{};
  }
  delay_action(
      [SelfId = actor_id(this), block_id]() {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::expire_pending_block_finality, block_id);
      },
      td::Timestamp::at(expires_at));
  if (signatures_verified && !block_id.is_masterchain() && incoming_is_final && has_local_validator_keys()) {
    generate_shard_block_description(block_id, finality.sig_set).start().detach();
  }
  if (signatures_verified && !block_id.is_masterchain() && incoming_is_final) {
    process_accepted_nonfinal_block(block_id, finality.sig_set->get_catchain_seqno()).start().detach();
  }
  try_process_pending_block_finality(block_id);
  co_return td::Unit{};
}

void ValidatorManagerImpl::add_shard_block_description(td::Ref<ShardTopBlockDescription> desc) {
  for (const BlockIdExt &block_id : desc->get_chain_blocks()) {
    if (cached_checked_shard_block_descriptions_.put(block_id, td::Unit())) {
      if (cached_block_data_.contains(block_id)) {
        wait_block_data_short(block_id, 0, td::Timestamp::in(60.0), [id = block_id](td::Result<td::Ref<BlockData>> R) {
          if (R.is_error()) {
            LOG(WARNING) << "Failed to store block data from cache for new shard block description " << id.to_str()
                         << " : " << R.move_as_error();
          }
        });
      }
    }
  }
  if (!desc->may_be_valid(last_masterchain_block_handle_, last_masterchain_state_)) {
    return;
  }
  for (auto &[_, actor] : shard_block_retainers_) {
    td::actor::send_closure(actor, &ShardBlockRetainer::new_shard_block_description, desc);
  }
  for (auto &[_, collator_node] : collator_nodes_) {
    if (collator_node.can_collate_shard(desc->shard())) {
      td::actor::send_closure(collator_node.actor, &CollatorNode::new_shard_block_accepted, desc->block_id(),
                              desc->catchain_seqno());
    }
  }
  if (!has_local_validator_keys() && !opts_->nonfinal_ls_queries_enabled()) {
    return;
  }
  auto it = shard_blocks_.find(ShardTopBlockDescriptionId{desc->shard(), desc->catchain_seqno()});
  if (it != shard_blocks_.end() && desc->block_id().id.seqno <= it->second.latest_desc->block_id().id.seqno) {
    VLOG(VALIDATOR_DEBUG) << "dropping duplicate shard block broadcast";
    return;
  }
  shard_blocks_[ShardTopBlockDescriptionId{desc->block_id().shard_full(), desc->catchain_seqno()}].latest_desc = desc;
  VLOG(VALIDATOR_DEBUG) << "new shard block descr for " << desc->block_id().to_str();
  if (!shard_client_handle_ || shard_client_handle_->unix_time() <= (UnixTime)td::Clocks::system() - 60) {
    return;
  }
  if (need_monitor(desc->block_id().shard_full())) {
    ShardIdFull shard = desc->shard();
    shard.shard |= 1;
    auto top_block = last_masterchain_state_->get_shard_from_config(shard, false);
    if (top_block.not_null() && desc->block_id().seqno() > top_block->top_block_id().seqno() + 20) {
      VLOG(VALIDATOR_DEBUG) << "new shard block descr for " << desc->block_id().id.to_str()
                            << " is too new: last known shard block is " << top_block->top_block_id().id.to_str();
    } else {
      process_accepted_nonfinal_block(desc->block_id(), desc->catchain_seqno()).start().detach();
    }
  }
  if (validating_masterchain()) {
    td::MultiPromise mp;
    auto ig = mp.init_guard();
    preload_msg_queue_to_masterchain(desc, ig.get_promise());
    wait_verify_shard_blocks({desc->block_id()}, ig.get_promise().wrap([desc](td::Unit) {
      VLOG(VALIDATOR_DEBUG) << "verified top shard block " << desc->block_id().to_str();
      return td::Unit{};
    }));
    ig.add_promise([SelfId = actor_id(this), desc](td::Result<td::Unit> R) mutable {
      if (R.is_error()) {
        VLOG(VALIDATOR_DEBUG) << "shard block description: " << R.move_as_error();
        return;
      }
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::set_shard_block_description_ready, std::move(desc));
    });
  }
}

void ValidatorManagerImpl::preload_msg_queue_to_masterchain(td::Ref<ShardTopBlockDescription> desc,
                                                            td::Promise<td::Unit> promise) {
  if (!validating_masterchain()) {
    promise.set_error(td::Status::Error("not validating masterchain"));
    return;
  }
  auto id = ShardTopBlockDescriptionId{desc->block_id().shard_full(), desc->catchain_seqno()};
  auto it = shard_blocks_.find(id);
  if (it == shard_blocks_.end() ||
      (it->second.ready_desc.not_null() && it->second.ready_desc->block_id().seqno() >= desc->block_id().seqno())) {
    promise.set_error(td::Status::Error("shard block description is outdated"));
    return;
  }
  wait_neighbor_msg_queue_proofs(
      ShardIdFull{masterchainId}, {desc->block_id()}, td::Timestamp::in(10.0),
      [=, SelfId = actor_id(this), retry_at = td::Timestamp::in(1.0),
       promise = std::move(promise)](td::Result<std::map<BlockIdExt, td::Ref<OutMsgQueueProof>>> R) mutable {
        if (R.is_error()) {
          delay_action(
              [=, promise = std::move(promise)]() mutable {
                td::actor::send_closure(SelfId, &ValidatorManagerImpl::preload_msg_queue_to_masterchain, desc,
                                        std::move(promise));
              },
              retry_at);
          return;
        }
        auto res = R.move_as_ok();
        auto &queue = res[desc->block_id()];
        CHECK(queue.not_null());
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::loaded_msg_queue_to_masterchain, desc, std::move(queue),
                                std::move(promise));
      });
}

void ValidatorManagerImpl::loaded_msg_queue_to_masterchain(td::Ref<ShardTopBlockDescription> desc,
                                                           td::Ref<OutMsgQueueProof> res,
                                                           td::Promise<td::Unit> promise) {
  VLOG(VALIDATOR_DEBUG) << "loaded out msg queue to masterchain from " << desc->block_id().to_str();
  cached_msg_queue_to_masterchain_[desc->block_id()] = std::move(res);
  promise.set_value(td::Unit());
}

void ValidatorManagerImpl::set_shard_block_description_ready(td::Ref<ShardTopBlockDescription> desc) {
  if (!desc->may_be_valid(last_masterchain_block_handle_, last_masterchain_state_)) {
    return;
  }
  auto id = ShardTopBlockDescriptionId{desc->block_id().shard_full(), desc->catchain_seqno()};
  auto it = shard_blocks_.find(id);
  if (it == shard_blocks_.end()) {
    return;
  }
  auto &info = it->second;
  if (info.ready_desc.is_null() || info.ready_desc->block_id().seqno() < desc->block_id().seqno()) {
    VLOG(VALIDATOR_DEBUG) << "top shard block description is ready: " << desc->block_id().to_str();
    info.ready_desc = desc;
  }
}

void ValidatorManagerImpl::add_cached_block_data(BlockIdExt block_id, td::BufferSlice data) {
  static_assert(kMaxCandidateDataSize == fullnode::FullNode::max_block_size(),
                "the candidate data caches must admit every block the node accepts");
  auto &cache = block_id.is_masterchain() ? cached_masterchain_block_candidates_ : cached_block_data_;
  auto stored = cache.put(block_id, data);
  data = {};
  if (stored == CandidateDataCache<BlockIdExt>::PutResult::TooLarge) {
    VLOG(VALIDATOR_WARNING) << "not caching block data for " << block_id.to_str() << ": larger than "
                            << kMaxCandidateDataSize << " bytes";
    return;
  }
  if (stored == CandidateDataCache<BlockIdExt>::PutResult::Full) {
    // Allocations still held by asynchronous work fill the cache's budget.
    // Not caching is never a verdict on the block: every reader of these
    // caches falls back to the normal path on a miss (download_block,
    // download_block_proof_link, the candidate DB), and pending finality
    // evidence waits within its own deadline for the data to arrive.
    VLOG(VALIDATOR_DEBUG) << "not caching block data for " << block_id.to_str()
                          << ": cached data still held by pending work fills the budget";
    return;
  }
  if (stored != CandidateDataCache<BlockIdExt>::PutResult::Stored) {
    return;
  }
  if (block_id.is_masterchain()) {
    try_process_pending_block_finality(block_id);
    return;
  }
  const td::BufferSlice *cached = cached_block_data_.get(block_id, false);
  if (cached == nullptr) {
    return;
  }
  td::BufferSlice block_data = cached->clone();
  {
    auto it = wait_block_data_.find(block_id);
    if (it != wait_block_data_.end()) {
      auto r_block = create_block(ReceivedBlock{block_id, block_data.clone()});
      if (r_block.is_ok()) {
        td::actor::send_closure(it->second.actor_, &WaitBlockData::loaded_block_data, r_block.move_as_ok());
      } else {
        LOG(WARNING) << "Failed to parse cached block " << block_id.to_str() << " : " << r_block.move_as_error();
      }
    }
  }
  {
    auto it = wait_state_.find(block_id);
    if (it != wait_state_.end()) {
      // Proof link is not ready at this point, but this will force WaitBlockState to redo send_get_proof_link_request
      td::actor::send_closure(it->second.actor_, &WaitBlockState::after_get_proof_link);
    }
  }

  if (cached_checked_shard_block_descriptions_.contains(block_id)) {
    wait_block_data_short(block_id, 0, td::Timestamp::in(60.0), [id = block_id](td::Result<td::Ref<BlockData>> R) {
      if (R.is_error()) {
        LOG(WARNING) << "Failed to store block data from cache for checked shard block description " << id.to_str()
                     << " : " << R.move_as_error();
      }
    });
  }
  try_process_pending_block_finality(block_id);
}

void ValidatorManagerImpl::try_process_pending_block_finality(BlockIdExt block_id) {
  auto candidate =
      block_id.is_masterchain() ? cached_masterchain_block_candidates_.get(block_id) : cached_block_data_.get(block_id);
  auto pending = pending_block_finality_.get_if_exists(block_id);
  if (candidate == nullptr || pending == nullptr || pending->empty() || pending->processing() ||
      last_masterchain_state_.is_null()) {
    return;
  }

  auto data = candidate->clone();
  auto block = create_block(block_id, data.clone());
  if (block.is_error()) {
    VLOG(VALIDATOR_WARNING) << "failed to parse pending block candidate " << block_id.to_str() << ": "
                            << block.move_as_error();
    if (block_id.is_masterchain()) {
      cached_masterchain_block_candidates_.erase(block_id);
    } else {
      cached_block_data_.erase(block_id);
    }
    return;
  }

  auto finality = pending->begin_processing(td::Time::now());
  if (!finality) {
    return;
  }
  const auto attempt_token = finality.token;
  PendingBlockProofFailureSource proof_failure_source = PendingBlockProofFailureSource::BlockBytes;
  td::Result<td::BufferSlice> proof =
      block_id.is_masterchain()
          ? WaitBlockData::generate_proof(block_id, block.ok()->root_cell(), finality->evidence.sig_set,
                                          last_masterchain_state_, proof_failure_source)
          : WaitBlockData::generate_proof_link(block_id, block.ok()->root_cell());
  if (proof.is_error()) {
    failed_pending_block_proof(block_id, attempt_token, proof_failure_source, proof.move_as_error());
    return;
  }

  auto sig_set = finality->evidence.sig_set;
  auto finality_source = finality->evidence.source;
  auto was_final = finality->is_final;
  BlockBroadcast broadcast{block_id, std::move(sig_set), std::move(data), proof.move_as_ok()};
  const bool signatures_checked = finality->verified || !broadcast.sig_set->is_pq();
  if (!signatures_checked) {
    measurement::record_trace_lazy(
        [&] {
          return fullnode::block_finality_broadcast_trace_id(
              BlockFinalityBroadcast{block_id, finality->evidence.sig_set});
        },
        measurement::TraceStage::peer_finality_verification_started);
    auto broadcast_for_validation = broadcast.clone();
    validate_block_broadcast_signatures(
        std::move(broadcast_for_validation),
        [SelfId = actor_id(this), block_id, broadcast = std::move(broadcast), finality_source, was_final,
         attempt_token](td::Result<td::Unit> result) mutable {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::checked_pending_block_finality, block_id,
                                  std::move(broadcast), finality_source, was_final, attempt_token, std::move(result));
        });
    return;
  }
  // Only promote evidence after the proof-dependent signature check.
  if (callback_) {
    callback_->relay_verified_finality({block_id, broadcast.sig_set}, finality_source);
  }
  new_block_broadcast(
      std::move(broadcast), signatures_checked, finality_source,
      [SelfId = actor_id(this), block_id, was_final, attempt_token](td::Result<td::Unit> result) mutable {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::processed_pending_block_finality, block_id, was_final,
                                attempt_token, std::move(result));
      });
}

void ValidatorManagerImpl::failed_pending_block_proof(BlockIdExt block_id, PendingFinalityAttemptToken attempt_token,
                                                      PendingBlockProofFailureSource source, td::Status error) {
  auto pending = pending_block_finality_.get_if_exists(block_id);
  if (pending == nullptr || !pending->is_processing(attempt_token)) {
    return;
  }
  auto action = pending_block_proof_failure_action(source, error.code());
  if (action != PendingBlockProofFailureAction::DiscardBlockBytes) {
    if (source == PendingBlockProofFailureSource::TrustedContext && error.code() != ErrorCode::notready &&
        error.code() != ErrorCode::timeout) {
      // Context can be temporarily behind a valid block. Retain both inputs
      // within the pending-evidence deadline rather than deleting either.
      error = td::Status::Error(ErrorCode::notready, PSTRING() << "masterchain proof context: " << error);
    }
    failed_pending_block_finality(block_id, attempt_token, std::move(error),
                                  action == PendingBlockProofFailureAction::DiscardEvidence
                                      ? "check finality evidence for block proof"
                                      : "create block proof with current context");
    return;
  }
  // Only an error attributed to the cached candidate bytes retires those
  // bytes while preserving independently received finality evidence.
  pending->cancel_processing(attempt_token);
  VLOG(VALIDATOR_WARNING) << "failed to create pending block proof for " << block_id.to_str() << ": " << error;
  if (block_id.is_masterchain()) {
    cached_masterchain_block_candidates_.erase(block_id);
  } else {
    cached_block_data_.erase(block_id);
  }
}

void ValidatorManagerImpl::schedule_pending_block_finality_retry(BlockIdExt block_id, double retry_at) {
  delay_action(
      [SelfId = actor_id(this), block_id]() {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::try_process_pending_block_finality, block_id);
      },
      td::Timestamp::at(retry_at));
}

void ValidatorManagerImpl::expire_pending_block_finality(BlockIdExt block_id) {
  auto pending = pending_block_finality_.get_if_exists(block_id);
  if (pending == nullptr) {
    return;
  }
  pending->erase_expired(td::Time::now());
  if (pending->empty()) {
    pending_block_finality_.erase(block_id);
  } else {
    try_process_pending_block_finality(block_id);
  }
}

void ValidatorManagerImpl::failed_pending_block_finality(BlockIdExt block_id, PendingFinalityAttemptToken attempt_token,
                                                         td::Status error, td::Slice operation) {
  auto pending = pending_block_finality_.get_if_exists(block_id);
  if (pending == nullptr || !pending->is_processing(attempt_token)) {
    return;
  }
  auto failure = pending->resolve_front_failure(attempt_token, error.code(), td::Time::now());
  if (failure.action == PendingFinalityFailureAction::Retry) {
    VLOG(VALIDATOR_DEBUG) << "transient failure while attempting to " << operation << " for pending block finality "
                          << block_id.to_str() << ": " << error;
    schedule_pending_block_finality_retry(block_id, failure.retry_at);
    return;
  }
  VLOG(VALIDATOR_INFO) << (failure.action == PendingFinalityFailureAction::DiscardExpired
                               ? "retention deadline expired while attempting to "
                               : "permanent failure while attempting to ")
                       << operation << " for pending block finality " << block_id.to_str() << ": " << error;
  if (pending->empty()) {
    pending_block_finality_.erase(block_id);
  } else {
    try_process_pending_block_finality(block_id);
  }
}

void ValidatorManagerImpl::checked_pending_block_finality(BlockIdExt block_id, BlockBroadcast broadcast,
                                                          BroadcastSource source, bool was_final,
                                                          PendingFinalityAttemptToken attempt_token,
                                                          td::Result<td::Unit> result) {
  auto pending = pending_block_finality_.get_if_exists(block_id);
  if (pending == nullptr || !pending->is_processing(attempt_token)) {
    return;
  }
  if (result.is_error()) {
    failed_pending_block_finality(block_id, attempt_token, result.move_as_error(), "verify signatures");
    return;
  }
  if (!pending->mark_front_verified(attempt_token)) {
    return;
  }
  measurement::record_trace_lazy(
      [&] { return fullnode::block_finality_broadcast_trace_id(BlockFinalityBroadcast{block_id, broadcast.sig_set}); },
      measurement::TraceStage::peer_finality_broadcast_verified);
  // Only promote evidence after the proof-dependent signature check.
  if (callback_) {
    callback_->relay_verified_finality({block_id, broadcast.sig_set}, source);
  }
  new_block_broadcast(
      std::move(broadcast), true, source,
      [SelfId = actor_id(this), block_id, was_final, attempt_token](td::Result<td::Unit> apply_result) mutable {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::processed_pending_block_finality, block_id, was_final,
                                attempt_token, std::move(apply_result));
      });
}

void ValidatorManagerImpl::processed_pending_block_finality(BlockIdExt block_id, bool was_final,
                                                            PendingFinalityAttemptToken attempt_token,
                                                            td::Result<td::Unit> result) {
  auto pending = pending_block_finality_.get_if_exists(block_id);
  if (pending == nullptr || !pending->is_processing(attempt_token)) {
    return;
  }
  bool accepted = result.is_ok();
  if (!accepted) {
    failed_pending_block_finality(block_id, attempt_token, result.move_as_error(), "apply verified evidence");
    return;
  }
  if (!pending->complete_front(attempt_token, true)) {
    return;
  }
  if (was_final) {
    if (block_id.is_masterchain()) {
      cached_masterchain_block_candidates_.erase(block_id);
    }
    pending_block_finality_.erase(block_id);
    return;
  }
  if (pending->empty()) {
    pending_block_finality_.erase(block_id);
    return;
  }
  try_process_pending_block_finality(block_id);
}

void ValidatorManagerImpl::add_ext_server_id(adnl::AdnlNodeIdShort id) {
  class Cb : public adnl::Adnl::Callback {
   private:
    td::actor::ActorId<ValidatorManagerImpl> id_;

    void receive_message(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data) override {
    }
    void receive_query(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data,
                       td::Promise<td::BufferSlice> promise) override {
      td::actor::send_closure(id_, &ValidatorManagerImpl::run_ext_query, src, std::move(data), std::move(promise));
    }

   public:
    Cb(td::actor::ActorId<ValidatorManagerImpl> id) : id_(id) {
    }
  };

  td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, id,
                          adnl::Adnl::int_to_bytestring(lite_api::liteServer_query::ID),
                          std::make_unique<Cb>(actor_id(this)));

  if (lite_server_.empty()) {
    pending_ext_ids_.push_back(id);
  } else {
    td::actor::send_closure(lite_server_, &adnl::AdnlExtServer::add_local_id, id);
  }
}

void ValidatorManagerImpl::add_ext_server_port(td::uint16 port) {
  if (lite_server_.empty()) {
    pending_ext_ports_.push_back(port);
  } else {
    td::actor::send_closure(lite_server_, &adnl::AdnlExtServer::add_tcp_port, port);
  }
}

void ValidatorManagerImpl::created_ext_server(td::actor::ActorOwn<adnl::AdnlExtServer> server) {
  lite_server_ = std::move(server);
  // Installed before any port is added, so every Lite query this server refuses is
  // answered with a same-ID liteServer.error from its first connection on.
  td::actor::send_closure(lite_server_, &adnl::AdnlExtServer::set_query_failure_encoder,
                          liteclient::LiteExtQueryFailureEncoder::create());
  for (auto &id : pending_ext_ids_) {
    td::actor::send_closure(lite_server_, &adnl::AdnlExtServer::add_local_id, id);
  }
  for (auto port : pending_ext_ports_) {
    td::actor::send_closure(lite_server_, &adnl::AdnlExtServer::add_tcp_port, port);
  }
  pending_ext_ids_.clear();
  pending_ext_ports_.clear();
}

void ValidatorManagerImpl::run_ext_query(adnl::AdnlNodeIdShort source, td::BufferSlice data,
                                         td::Promise<td::BufferSlice> promise) {
  // This is already inside the liteServer_query contract. An early failure
  // must be an answer, not a failed ADNL promise that leaves the client
  // waiting for its ten-second transport deadline.
  promise = td::PromiseCreator::lambda([reply = std::move(promise)](td::Result<td::BufferSlice> result) mutable {
    if (result.is_error()) {
      auto status = result.move_as_error();
      reply.set_value(create_serialize_tl_object<lite_api::liteServer_error>(status.code(), status.message().c_str()));
    } else {
      reply.set_value(result.move_as_ok());
    }
  });
  if ((!started_ || liteserver_waiting_after_archive_stall_) && !opts_->get_unsynced_liteserver()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "node not synced"));
    return;
  }
  auto F = fetch_tl_object<lite_api::liteServer_query>(data.clone(), true);
  if (F.is_ok()) {
    data = std::move(F.move_as_ok()->data_);
  } else {
    auto G = fetch_tl_prefix<lite_api::liteServer_queryPrefix>(data, true);
    if (G.is_error()) {
      promise.set_error(G.move_as_error());
      return;
    }
  }

  auto E = fetch_tl_prefix<lite_api::liteServer_waitMasterchainSeqno>(data, true);
  td::optional<tl_object_ptr<lite_api::liteServer_waitMasterchainSeqno>> wait;
  if (E.is_ok()) {
    wait = E.move_as_ok();
  }

  td::optional<PublicKeyHash> source_peer;
  if (!source.is_zero()) {
    source_peer = source.pubkey_hash();
  }

  if (!wait) {
    execute_ext_query(std::move(source_peer), std::move(data), std::move(promise));
  } else {
    auto e = std::move(*wait);
    if (static_cast<BlockSeqno>(e->seqno_) <= min_confirmed_masterchain_seqno_) {
      execute_ext_query(std::move(source_peer), std::move(data), std::move(promise));
    } else {
      auto t = e->timeout_ms_ < 10000 ? e->timeout_ms_ * 0.001 : 10.0;
      auto Q = td::PromiseCreator::lambda([data = std::move(data), SelfId = actor_id(this),
                                           source_peer = std::move(source_peer),
                                           promise = std::move(promise)](td::Result<td::Unit> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::execute_ext_query, std::move(source_peer),
                                std::move(data), std::move(promise));
      });
      wait_shard_client_state(e->seqno_, td::Timestamp::in(t), std::move(Q));
    }
  }
}

void ValidatorManagerImpl::execute_ext_query(td::optional<PublicKeyHash> source_peer, td::BufferSlice data,
                                             td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::finish_ext_query, std::move(R), std::move(promise));
      });
  run_liteserver_query(std::move(data), actor_id(this), lite_server_cache_.get(), std::move(source_peer), std::move(P));
}

void ValidatorManagerImpl::finish_ext_query(td::Result<td::BufferSlice> result, td::Promise<td::BufferSlice> promise) {
  td::BufferSlice data;
  if (result.is_error()) {
    auto status = result.move_as_error();
    data = create_serialize_tl_object<lite_api::liteServer_error>(status.code(), status.message().c_str());
  } else {
    data = result.move_as_ok();
  }
  promise.set_value(std::move(data));
}

void ValidatorManagerImpl::wait_block_state(BlockHandle handle, td::uint32 priority, td::Timestamp timeout,
                                            bool wait_store, td::Promise<td::Ref<ShardState>> promise) {
  auto it0 = block_state_cache_.find(handle->id());
  if (it0 != block_state_cache_.end()) {
    it0->second.ttl_ = td::Timestamp::in(30.0);
    promise.set_result(it0->second.state_);
    return;
  }
  auto it = wait_state_.find(handle->id());
  if (it == wait_state_.end()) {
    auto P1 = td::PromiseCreator::lambda([SelfId = actor_id(this), handle](td::Result<td::Ref<ShardState>> R) {
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::finished_wait_state, handle, std::move(R), true);
    });
    auto P2 = td::PromiseCreator::lambda([SelfId = actor_id(this), handle](td::Result<td::Ref<ShardState>> R) {
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::finished_wait_state, handle, std::move(R), false);
    });
    auto id =
        td::actor::create_actor<WaitBlockState>("waitstate", handle, priority, opts_, last_masterchain_state_,
                                                actor_id(this), td::Timestamp::at(timeout.at() + 10.0), std::move(P1),
                                                std::move(P2), get_block_persistent_state_to_download(handle->id()))
            .release();
    wait_state_[handle->id()].actor_ = id;
    it = wait_state_.find(handle->id());
  }

  if (wait_store) {
    it->second.waiting_.emplace_back(timeout, priority, std::move(promise));
  } else if (it->second.preliminary_done_) {
    promise.set_result(it->second.preliminary_result_);
    return;
  } else {
    it->second.waiting_preliminary_.emplace_back(timeout, priority, std::move(promise));
  }
  auto X = it->second.get_timeout();
  td::actor::send_closure(it->second.actor_, &WaitBlockState::update_timeout, X.first, X.second);
}

void ValidatorManagerImpl::wait_block_state_short(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                                  bool wait_store, td::Promise<td::Ref<ShardState>> promise) {
  auto P = td::PromiseCreator::lambda(
      [=, SelfId = actor_id(this), promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::wait_block_state, R.move_as_ok(), priority, timeout,
                                wait_store, std::move(promise));
      });
  get_block_handle(block_id, true, std::move(P));
}

void ValidatorManagerImpl::wait_neighbor_msg_queue_proofs(
    ShardIdFull dst_shard, std::vector<BlockIdExt> blocks, td::Timestamp timeout,
    td::Promise<std::map<BlockIdExt, td::Ref<OutMsgQueueProof>>> promise) {
  if (out_msg_queue_importer_.empty()) {
    out_msg_queue_importer_ = td::actor::create_actor<OutMsgQueueImporter>("outmsgqueueimporter", actor_id(this), opts_,
                                                                           last_masterchain_state_);
  }
  if (dst_shard.is_masterchain()) {
    // We spit queries for masterchain {dst_shard, {block_1, ..., block_n}} into separate queries
    // {dst_shard, {block_1}}, ..., {dst_shard, {block_n}}
    // Also, use cache.
    // This is performed here and not in OutMsgQueueImporter because it's important to use
    // cached_msg_queue_to_masterchain_, which is related to the current list of shard block descriptions
    class Worker : public td::actor::Actor {
     public:
      Worker(size_t pending, td::Promise<std::map<BlockIdExt, td::Ref<OutMsgQueueProof>>> promise)
          : pending_(pending), promise_(std::move(promise)) {
      }

      void start_up() override {
        if (pending_ == 0) {
          promise_.set_result(std::move(result_));
          stop();
        }
      }

      void on_result(td::Ref<OutMsgQueueProof> res) {
        result_[res->block_id_] = res;
        if (--pending_ == 0) {
          promise_.set_result(std::move(result_));
          stop();
        }
      }

      void on_error(td::Status error) {
        promise_.set_error(std::move(error));
        stop();
      }

     private:
      size_t pending_;
      td::Promise<std::map<BlockIdExt, td::Ref<OutMsgQueueProof>>> promise_;
      std::map<BlockIdExt, td::Ref<OutMsgQueueProof>> result_;
    };
    auto worker = td::actor::create_actor<Worker>("queueworker", blocks.size(), std::move(promise)).release();
    for (const BlockIdExt &block : blocks) {
      auto it = cached_msg_queue_to_masterchain_.find(block);
      if (it != cached_msg_queue_to_masterchain_.end()) {
        td::actor::send_closure(worker, &Worker::on_result, it->second);
        continue;
      }
      td::actor::send_closure(out_msg_queue_importer_, &OutMsgQueueImporter::get_neighbor_msg_queue_proofs, dst_shard,
                              std::vector<BlockIdExt>{1, block}, timeout,
                              [=](td::Result<std::map<BlockIdExt, td::Ref<OutMsgQueueProof>>> R) {
                                if (R.is_error()) {
                                  td::actor::send_closure(worker, &Worker::on_error, R.move_as_error());
                                } else {
                                  auto res = R.move_as_ok();
                                  CHECK(res.size() == 1);
                                  td::actor::send_closure(worker, &Worker::on_result, res.begin()->second);
                                }
                              });
    }
    return;
  }
  td::actor::send_closure(out_msg_queue_importer_, &OutMsgQueueImporter::get_neighbor_msg_queue_proofs, dst_shard,
                          std::move(blocks), timeout, std::move(promise));
}

void ValidatorManagerImpl::wait_block_data(BlockHandle handle, td::uint32 priority, td::Timestamp timeout,
                                           td::Promise<td::Ref<BlockData>> promise) {
  auto it = wait_block_data_.find(handle->id());
  if (it == wait_block_data_.end()) {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), handle](td::Result<td::Ref<BlockData>> R) {
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::finished_wait_data, handle, std::move(R));
    });
    auto id = td::actor::create_actor<WaitBlockData>("waitdata", handle, priority, actor_id(this),
                                                     td::Timestamp::at(timeout.at() + 10.0),
                                                     is_shard_collator(handle->id().shard_full()), std::move(P))
                  .release();
    wait_block_data_[handle->id()].actor_ = id;
    it = wait_block_data_.find(handle->id());
  }

  it->second.waiting_.emplace_back(timeout, priority, std::move(promise));
  auto X = it->second.get_timeout();
  td::actor::send_closure(it->second.actor_, &WaitBlockData::update_timeout, X.first, X.second);
}

void ValidatorManagerImpl::wait_block_data_short(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                                 td::Promise<td::Ref<BlockData>> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), priority, timeout, promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::wait_block_data, R.move_as_ok(), priority, timeout,
                                std::move(promise));
      });
  get_block_handle(block_id, true, std::move(P));
}

void ValidatorManagerImpl::wait_block_state_merge(BlockIdExt left_id, BlockIdExt right_id, td::uint32 priority,
                                                  td::Timestamp timeout, td::Promise<td::Ref<ShardState>> promise) {
  td::actor::create_actor<WaitBlockStateMerge>("merge", left_id, right_id, priority, actor_id(this), timeout,
                                               std::move(promise))
      .release();
}

void ValidatorManagerImpl::wait_state_by_prev_blocks(BlockIdExt block_id, std::vector<BlockIdExt> prev_blocks,
                                                     td::Promise<td::Ref<ShardState>> promise) {
  if (prev_blocks.empty() || prev_blocks.size() > 2) {
    promise.set_error(td::Status::Error("invalid prev blocks count for state request"));
    return;
  }

  if (prev_blocks.size() == 1) {
    LOG(DEBUG) << "Requesting state for single prev block " << prev_blocks[0].to_str() << " for " << block_id.to_str();
    wait_block_state_short(prev_blocks[0], 0, td::Timestamp::in(10.0), false, std::move(promise));
    return;
  }

  LOG(DEBUG) << "Requesting merged state for prev blocks " << prev_blocks[0].to_str() << " and "
             << prev_blocks[1].to_str() << " for " << block_id.to_str();
  wait_block_state_merge(prev_blocks[0], prev_blocks[1], 0, td::Timestamp::in(10.0), std::move(promise));
}

void ValidatorManagerImpl::wait_prev_block_state(BlockHandle handle, td::uint32 priority, td::Timestamp timeout,
                                                 td::Promise<td::Ref<ShardState>> promise) {
  CHECK(handle);
  CHECK(!handle->is_zero());
  if (!handle->merge_before()) {
    auto shard = handle->id().shard_full();
    auto prev_shard = handle->one_prev(true).shard_full();
    if (shard == prev_shard) {
      wait_block_state_short(handle->one_prev(true), priority, timeout, false, std::move(promise));
    } else {
      CHECK(shard_parent(shard) == prev_shard);
      bool left = shard_child(prev_shard, true) == shard;
      auto P =
          td::PromiseCreator::lambda([promise = std::move(promise), left](td::Result<td::Ref<ShardState>> R) mutable {
            if (R.is_error()) {
              promise.set_error(R.move_as_error());
            } else {
              auto s = R.move_as_ok();
              auto r = s->split();
              if (r.is_error()) {
                promise.set_error(r.move_as_error());
              } else {
                auto v = r.move_as_ok();
                promise.set_value(left ? std::move(v.first) : std::move(v.second));
              }
            }
          });
      wait_block_state_short(handle->one_prev(true), priority, timeout, false, std::move(P));
    }
  } else {
    wait_block_state_merge(handle->one_prev(true), handle->one_prev(false), priority, timeout, std::move(promise));
  }
}

void ValidatorManagerImpl::wait_block_proof(BlockHandle handle, td::Timestamp timeout,
                                            td::Promise<td::Ref<Proof>> promise) {
  td::actor::send_closure(db_, &Db::get_block_proof, std::move(handle), std::move(promise));
}

void ValidatorManagerImpl::wait_block_proof_short(BlockIdExt block_id, td::Timestamp timeout,
                                                  td::Promise<td::Ref<Proof>> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), timeout, promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::wait_block_proof, R.move_as_ok(), timeout,
                                std::move(promise));
      });
  get_block_handle(block_id, true, std::move(P));
}

void ValidatorManagerImpl::wait_block_proof_link(BlockHandle handle, td::Timestamp timeout,
                                                 td::Promise<td::Ref<ProofLink>> promise) {
  td::actor::send_closure(db_, &Db::get_block_proof_link, std::move(handle), std::move(promise));
}

void ValidatorManagerImpl::wait_block_proof_link_short(BlockIdExt block_id, td::Timestamp timeout,
                                                       td::Promise<td::Ref<ProofLink>> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), timeout, promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::wait_block_proof_link, R.move_as_ok(), timeout,
                                std::move(promise));
      });
  get_block_handle(block_id, true, std::move(P));
}

void ValidatorManagerImpl::wait_block_signatures(BlockHandle handle, td::Timestamp timeout,
                                                 td::Promise<td::Ref<block::BlockSignatureSet>> promise) {
  td::actor::send_closure(db_, &Db::get_block_signatures, handle, std::move(promise));
}

void ValidatorManagerImpl::wait_block_signatures_short(BlockIdExt block_id, td::Timestamp timeout,
                                                       td::Promise<td::Ref<block::BlockSignatureSet>> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), timeout, promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::wait_block_signatures, R.move_as_ok(), timeout,
                                std::move(promise));
      });
  get_block_handle(block_id, true, std::move(P));
}

void ValidatorManagerImpl::wait_block_message_queue(BlockHandle handle, td::uint32 priority, td::Timestamp timeout,
                                                    td::Promise<td::Ref<MessageQueue>> promise) {
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Ref<ShardState>> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      auto state = R.move_as_ok();
      promise.set_result(state->message_queue());
    }
  });

  wait_block_state(handle, priority, timeout, false, std::move(P));
}

void ValidatorManagerImpl::wait_block_message_queue_short(BlockIdExt block_id, td::uint32 priority,
                                                          td::Timestamp timeout,
                                                          td::Promise<td::Ref<MessageQueue>> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), priority, timeout, promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
          return;
        }
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::wait_block_message_queue, R.move_as_ok(), priority,
                                timeout, std::move(promise));
      });
  get_block_handle(block_id, true, std::move(P));
}

void ValidatorManagerImpl::get_external_messages(ShardIdFull shard, std::unique_ptr<ExtMsgCallback> callback) {
  td::actor::send_closure(ext_message_pool_, &ExtMessagePool::install_collator_queue, shard, std::move(callback));
}

void ValidatorManagerImpl::get_ihr_messages(ShardIdFull shard, td::Promise<std::vector<td::Ref<IhrMessage>>> promise) {
}

void ValidatorManagerImpl::get_shard_blocks_for_collator(
    BlockIdExt masterchain_block_id, td::Promise<std::vector<td::Ref<ShardTopBlockDescription>>> promise) {
  std::vector<td::Ref<ShardTopBlockDescription>> v;
  for (auto &b : shard_blocks_) {
    if (b.second.ready_desc.is_null()) {
      continue;
    }
    v.push_back(b.second.ready_desc);
  }
  promise.set_value(std::move(v));
}

void ValidatorManagerImpl::complete_external_messages(std::vector<ExtMessage::Hash> to_delete) {
  td::actor::send_closure(ext_message_pool_, &ExtMessagePool::complete_external_messages, std::move(to_delete));
}

void ValidatorManagerImpl::cleanup_applied_external_messages(BlockHandle handle, td::Ref<BlockData> block) {
  if (applied_ext_message_cleanup_actor_.empty() || !handle) {
    return;
  }
  td::actor::send_closure(applied_ext_message_cleanup_actor_, &AppliedExtMessageCleanupActor::cleanup_applied_block,
                          std::move(handle), std::move(block));
}

void ValidatorManagerImpl::complete_ihr_messages(std::vector<IhrMessage::Hash> to_delay,
                                                 std::vector<IhrMessage::Hash> to_delete) {
}

void ValidatorManagerImpl::get_block_data_from_db(ConstBlockHandle handle, td::Promise<td::Ref<BlockData>> promise) {
  td::actor::send_closure(db_, &Db::get_block_data, std::move(handle), std::move(promise));
}

void ValidatorManagerImpl::get_block_data_from_db_short(BlockIdExt block_id, td::Promise<td::Ref<BlockData>> promise) {
  auto P =
      td::PromiseCreator::lambda([db = db_.get(), promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          auto handle = R.move_as_ok();
          td::actor::send_closure(db, &Db::get_block_data, std::move(handle), std::move(promise));
        }
      });
  get_block_handle(block_id, false, std::move(P));
}

void ValidatorManagerImpl::get_shard_state_from_db(ConstBlockHandle handle, td::Promise<td::Ref<ShardState>> promise) {
  td::actor::send_closure(db_, &Db::get_block_state, handle, std::move(promise));
}

void ValidatorManagerImpl::get_shard_state_from_db_short(BlockIdExt block_id,
                                                         td::Promise<td::Ref<ShardState>> promise) {
  auto P =
      td::PromiseCreator::lambda([db = db_.get(), promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          auto handle = R.move_as_ok();
          td::actor::send_closure(db, &Db::get_block_state, std::move(handle), std::move(promise));
        }
      });
  get_block_handle(block_id, false, std::move(P));
}

void ValidatorManagerImpl::get_block_candidate_from_db(ValidatorId source, BlockIdExt id,
                                                       FileHash collated_data_file_hash,
                                                       td::Promise<BlockCandidate> promise) {
  td::actor::send_closure(db_, &Db::get_block_candidate, source, id, collated_data_file_hash, std::move(promise));
}

void ValidatorManagerImpl::get_candidate_data_by_block_id_from_db(BlockIdExt id, td::Promise<td::BufferSlice> promise) {
  if (auto cached = cached_block_data_.get(id, false)) {
    promise.set_result(cached->clone());
    return;
  }
  td::actor::send_closure(db_, &Db::get_block_candidate_by_block_id, id,
                          promise.wrap([](BlockCandidate &&b) { return std::move(b.data); }));
}

void ValidatorManagerImpl::get_block_proof_from_db(ConstBlockHandle handle, td::Promise<td::Ref<Proof>> promise) {
  td::actor::send_closure(db_, &Db::get_block_proof, std::move(handle), std::move(promise));
}

void ValidatorManagerImpl::get_block_proof_from_db_short(BlockIdExt block_id, td::Promise<td::Ref<Proof>> promise) {
  auto P =
      td::PromiseCreator::lambda([db = db_.get(), promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          auto handle = R.move_as_ok();
          td::actor::send_closure(db, &Db::get_block_proof, std::move(handle), std::move(promise));
        }
      });
  get_block_handle(block_id, false, std::move(P));
}

void ValidatorManagerImpl::get_block_proof_link_from_db(ConstBlockHandle handle,
                                                        td::Promise<td::Ref<ProofLink>> promise) {
  if (handle->inited_proof_link()) {
    td::actor::send_closure(db_, &Db::get_block_proof_link, std::move(handle), std::move(promise));
  } else if (handle->inited_proof()) {
    auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Ref<Proof>> R) mutable {
      if (R.is_error()) {
        promise.set_error(R.move_as_error());
      } else {
        promise.set_result(R.move_as_ok()->export_as_proof_link());
      }
    });
    td::actor::send_closure(db_, &Db::get_block_proof, std::move(handle), std::move(P));
  } else {
    promise.set_error(td::Status::Error(ErrorCode::notready, "not in db"));
  }
}

void ValidatorManagerImpl::get_block_proof_link_from_db_short(BlockIdExt block_id,
                                                              td::Promise<td::Ref<ProofLink>> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          auto handle = R.move_as_ok();
          td::actor::send_closure(SelfId, &ValidatorManager::get_block_proof_link_from_db, std::move(handle),
                                  std::move(promise));
        }
      });
  get_block_handle(block_id, false, std::move(P));
}

void ValidatorManagerImpl::get_block_by_lt_from_db(AccountIdPrefixFull account, LogicalTime lt,
                                                   td::Promise<ConstBlockHandle> promise) {
  td::actor::send_closure(db_, &Db::get_block_by_lt, account, lt, std::move(promise));
}

void ValidatorManagerImpl::get_block_by_unix_time_from_db(AccountIdPrefixFull account, UnixTime ts,
                                                          td::Promise<ConstBlockHandle> promise) {
  td::actor::send_closure(db_, &Db::get_block_by_unix_time, account, ts, std::move(promise));
}

void ValidatorManagerImpl::get_block_by_seqno_from_db(AccountIdPrefixFull account, BlockSeqno seqno,
                                                      td::Promise<ConstBlockHandle> promise) {
  td::actor::send_closure(db_, &Db::get_block_by_seqno, account, seqno, std::move(promise));
}

void ValidatorManagerImpl::finished_wait_state(BlockHandle handle, td::Result<td::Ref<ShardState>> R,
                                               bool preliminary) {
  auto it = wait_state_.find(handle->id());
  if (it == wait_state_.end()) {
    return;
  }
  if (R.is_ok()) {
    auto r = R.move_as_ok();
    for (auto &X : it->second.waiting_preliminary_) {
      X.promise.set_result(r);
    }
    it->second.preliminary_done_ = true;
    it->second.preliminary_result_ = r;
    it->second.waiting_preliminary_.clear();
    if (!preliminary) {
      block_state_cache_[handle->id()] = {r, td::Timestamp::in(30.0)};
      for (auto &X : it->second.waiting_) {
        X.promise.set_result(r);
      }
      wait_state_.erase(it);
    }
  } else if (!preliminary) {
    auto S = R.move_as_error();
    if (S.code() != ErrorCode::timeout) {
      for (auto &X : it->second.waiting_) {
        X.promise.set_error(S.clone());
      }
      for (auto &X : it->second.waiting_preliminary_) {
        X.promise.set_error(S.clone());
      }
    } else if (!it->second.waiting_.empty() || !it->second.waiting_preliminary_.empty()) {
      auto X = it->second.get_timeout();
      auto P1 = td::PromiseCreator::lambda([SelfId = actor_id(this), handle](td::Result<td::Ref<ShardState>> R) {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::finished_wait_state, handle, std::move(R), true);
      });
      auto P2 = td::PromiseCreator::lambda([SelfId = actor_id(this), handle](td::Result<td::Ref<ShardState>> R) {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::finished_wait_state, handle, std::move(R), false);
      });
      auto id = td::actor::create_actor<WaitBlockState>("waitstate", handle, X.second, opts_, last_masterchain_state_,
                                                        actor_id(this), X.first, std::move(P1), std::move(P2),
                                                        get_block_persistent_state_to_download(handle->id()))
                    .release();
      it->second.actor_ = id;
      return;
    }
    wait_state_.erase(it);
  }
}

void ValidatorManagerImpl::finished_wait_data(BlockHandle handle, td::Result<td::Ref<BlockData>> R) {
  auto it = wait_block_data_.find(handle->id());
  if (it != wait_block_data_.end()) {
    if (R.is_error()) {
      auto S = R.move_as_error();
      if (S.code() != ErrorCode::timeout) {
        for (auto &X : it->second.waiting_) {
          X.promise.set_error(S.clone());
        }
      } else {
        auto X = it->second.get_timeout();
        auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), handle](td::Result<td::Ref<BlockData>> R) {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::finished_wait_data, handle, std::move(R));
        });
        auto id = td::actor::create_actor<WaitBlockData>("waitdata", handle, X.second, actor_id(this), X.first,
                                                         is_shard_collator(handle->id().shard_full()), std::move(P))
                      .release();
        it->second.actor_ = id;
        return;
      }
    } else {
      auto r = R.move_as_ok();
      for (auto &X : it->second.waiting_) {
        X.promise.set_result(r);
      }
    }
    wait_block_data_.erase(it);
  }
}

// Phase B audit (Step 6): set_block_state / store_block_state_part /
// set_block_state_from_data{,_bulk} on this manager are pure
// `send_closure` passthroughs to the Db actor. They never call
// `load_cell_slice` / `load_cell` on the incoming `td::Ref<ShardState>`
// or `td::Ref<vm::Cell>` — every dispatch happens on the opaque Ref.
// A hash-only `CellDbExtCell`-backed root therefore traverses these
// boundaries without forcing children to materialize: `get_hash()` /
// `get_depth()` / `get_level_mask()` on the root are O(1) and the
// downstream `Db::store_block_state` only persists the root metadata
// + serialized cell. Eager full-DAG materialization, if any, lives
// further down the stack (e.g. inside `vm::DynamicBagOfCellsDb` or
// the archive store) and is out of scope for this commit.
void ValidatorManagerImpl::set_block_state(BlockHandle handle, td::Ref<ShardState> state, vm::StoreCellHint hint,
                                           td::Promise<td::Ref<ShardState>> promise) {
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), handle,
                                       promise = std::move(promise)](td::Result<td::Ref<ShardState>> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      promise.set_value(R.move_as_ok());
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::written_handle, std::move(handle), [](td::Result<>) {});
    }
  });
  td::actor::send_closure(db_, &Db::store_block_state, handle, state, std::move(hint), std::move(P));
}

void ValidatorManagerImpl::store_block_state_part(BlockId effective_block, td::Ref<vm::Cell> cell,
                                                  td::Promise<td::Ref<vm::DataCell>> promise) {
  td::actor::send_closure(db_, &Db::store_block_state_part, effective_block, cell, std::move(promise));
}

void ValidatorManagerImpl::set_block_state_from_data(BlockHandle handle, td::Ref<BlockData> block,
                                                     td::Promise<td::Ref<ShardState>> promise) {
  td::actor::send_closure(db_, &Db::store_block_state_from_data, handle, block, std::move(promise));
}

void ValidatorManagerImpl::set_block_state_from_data_bulk(std::vector<td::Ref<BlockData>> blocks,
                                                          td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::store_block_state_from_data_bulk, std::move(blocks), std::move(promise));
}

void ValidatorManagerImpl::get_cell_db_reader(td::Promise<std::shared_ptr<vm::CellDbReader>> promise) {
  td::actor::send_closure(db_, &Db::get_cell_db_reader, std::move(promise));
}

void ValidatorManagerImpl::create_celldb_streaming_writer_unsafe_for_tests_only(
    td::Promise<std::unique_ptr<CellDbStreamingWriter>> promise) {
  // Test-only. Production state-sync uses
  // `import_persistent_state_streaming`. Cross-actor direct KV access
  // is unsafe; do not call from a production path (audit P1-5).
  //
  // Phase B persistent-state catch-up. Mirror of get_cell_db_reader:
  // forwards to the Db actor (RootDb), which routes through CellDb
  // to CellDbIn::create_streaming_writer_unsafe_for_tests_only_async.
  // The writer is paired with a CellDbReader snapshot at the call
  // site and drives
  // `parse_ondisk_state_streaming(file, size, opts, reader, writer)`.
  td::actor::send_closure(db_, &Db::create_celldb_streaming_writer_unsafe_for_tests_only, std::move(promise));
}

void ValidatorManagerImpl::import_persistent_state_streaming(PersistentStateImportRequest request,
                                                             td::Promise<PersistentStateImportResult> promise) {
  // tos26 P1-4: forward the actor-local import request through the
  // Db layer. The entire begin_batch / parse / verify-root / commit
  // lifecycle runs inside CellDbIn's serialized actor loop, so the
  // downloader actor never reaches into vm::KeyValue.
  td::actor::send_closure(db_, &Db::import_persistent_state_streaming, std::move(request), std::move(promise));
}

void ValidatorManagerImpl::store_persistent_state_file(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                                       PersistentStateType type, td::BufferSlice state,
                                                       td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::store_persistent_state_file, block_id, masterchain_block_id, type, std::move(state),
                          std::move(promise));
}

void ValidatorManagerImpl::store_persistent_state_file_gen(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                                           PersistentStateType type,
                                                           std::function<td::Status(td::FileFd &)> write_data,
                                                           td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::store_persistent_state_file_gen, block_id, masterchain_block_id, type,
                          std::move(write_data), std::move(promise));
}

void ValidatorManagerImpl::store_zero_state_file(BlockIdExt block_id, td::BufferSlice state,
                                                 td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::store_zero_state_file, block_id, std::move(state), std::move(promise));
}

void ValidatorManagerImpl::store_zero_state_file_gen(BlockIdExt block_id,
                                                     std::function<td::Status(td::FileFd &)> write_data,
                                                     td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::store_zero_state_file_gen, block_id, std::move(write_data), std::move(promise));
}

void ValidatorManagerImpl::set_block_data(BlockHandle handle, td::Ref<BlockData> data, td::Promise<td::Unit> promise) {
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), data, handle,
                                       promise = std::move(promise)](td::Result<td::Unit> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      promise.set_value(td::Unit());
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::written_handle, std::move(handle), [](td::Result<>) {});
    }
  });
  td::actor::send_closure(db_, &Db::store_block_data, handle, std::move(data), std::move(P));
}

void ValidatorManagerImpl::set_block_proof(BlockHandle handle, td::Ref<Proof> proof, td::Promise<td::Unit> promise) {
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), handle,
                                       promise = std::move(promise)](td::Result<td::Unit> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      promise.set_value(td::Unit());
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::written_handle, std::move(handle), [](td::Result<>) {});
    }
  });
  td::actor::send_closure(db_, &Db::store_block_proof, handle, std::move(proof), std::move(P));
}

void ValidatorManagerImpl::set_block_proof_link(BlockHandle handle, td::Ref<ProofLink> proof,
                                                td::Promise<td::Unit> promise) {
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), handle,
                                       promise = std::move(promise)](td::Result<td::Unit> R) mutable {
    if (R.is_error()) {
      promise.set_error(R.move_as_error());
    } else {
      promise.set_value(td::Unit());
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::written_handle, std::move(handle), [](td::Result<>) {});
    }
  });
  td::actor::send_closure(db_, &Db::store_block_proof_link, handle, std::move(proof), std::move(P));
}

/*void ValidatorManagerImpl::set_zero_state(ZeroStateIdExt id, td::Ref<ShardState> state, td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::store_zero_state, id, std::move(state), std::move(promise));
}*/

void ValidatorManagerImpl::set_block_signatures(BlockHandle handle, td::Ref<block::BlockSignatureSet> signatures,
                                                Ref<block::ValidatorSet> vset, td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::store_block_signatures, handle, std::move(signatures), std::move(vset),
                          std::move(promise));
}

void ValidatorManagerImpl::set_next_block(BlockIdExt block_id, BlockIdExt next, td::Promise<td::Unit> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), next, promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          auto handle = R.move_as_ok();
          handle->set_next(next);
          if (handle->need_flush()) {
            handle->flush(SelfId, handle, std::move(promise));
          } else {
            promise.set_value(td::Unit());
          }
        }
      });
  get_block_handle(block_id, true, std::move(P));
}

void ValidatorManagerImpl::set_block_candidate(BlockIdExt id, BlockCandidate candidate, CatchainSeqno cc_seqno,
                                               td::uint32 validator_set_hash, bool cache_only,
                                               td::Promise<td::Unit> promise) {
  add_cached_block_data(id, candidate.data.clone());
  if (cache_only) {
    promise.set_value(td::Unit{});
    return;
  }
  LOG(INFO) << "Got candidate " << id.to_str() << " with " << candidate.out_msg_queue_proof_broadcasts.size()
            << " out msg queue proof broadcasts";
  for (auto broadcast : candidate.out_msg_queue_proof_broadcasts) {
    callback_->send_out_msg_queue_proof_broadcast(broadcast);
  }
  td::actor::send_closure(db_, &Db::store_block_candidate, std::move(candidate), std::move(promise));
}

void ValidatorManagerImpl::send_block_candidate_broadcast(BlockIdExt id, CatchainSeqno cc_seqno,
                                                          td::uint32 validator_set_hash, td::BufferSlice data,
                                                          int mode) {
  callback_->send_block_candidate(id, cc_seqno, validator_set_hash, std::move(data), mode);
}

void ValidatorManagerImpl::write_handle(BlockHandle handle, td::Promise<td::Unit> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), handle, promise = std::move(promise)](td::Result<td::Unit> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::written_handle, std::move(handle), std::move(promise));
        }
      });
  td::actor::send_closure(db_, &Db::store_block_handle, std::move(handle), std::move(P));
}

void ValidatorManagerImpl::written_handle(BlockHandle handle, td::Promise<td::Unit> promise) {
  bool received = handle->received();
  bool inited_state = handle->received_state();
  bool inited_proof = handle->id().is_masterchain() ? handle->inited_proof() : handle->inited_proof_link();

  if (handle->need_flush()) {
    handle->flush(actor_id(this), handle, std::move(promise));
    return;
  }

  if (received && inited_proof) {
    auto it = wait_block_data_.find(handle->id());
    if (it != wait_block_data_.end()) {
      td::actor::send_closure(it->second.actor_, &WaitBlockData::force_read_from_db);
    }
  }
  if (inited_state && inited_proof) {
    auto it = wait_state_.find(handle->id());
    if (it != wait_state_.end()) {
      td::actor::send_closure(it->second.actor_, &WaitBlockState::force_read_from_db);
    }
  } else {
    if (handle->inited_proof_link()) {
      auto it = wait_state_.find(handle->id());
      if (it != wait_state_.end()) {
        td::actor::send_closure(it->second.actor_, &WaitBlockState::after_get_proof_link);
      }
    }
    if (handle->id().is_masterchain() && handle->inited_proof()) {
      auto it = wait_state_.find(handle->id());
      if (it != wait_state_.end()) {
        td::actor::send_closure(it->second.actor_, &WaitBlockState::after_get_proof);
      }
    }
  }

  promise.set_value(td::Unit());
}

namespace {
td::Result<td::Ref<vm::Cell>> auth_policy_config(const MasterchainState &state) {
  TRY_RESULT(holder, state.get_config_holder());
  if (holder.is_null()) {
    return td::Status::Error("AUTH configuration holder is missing");
  }
  return holder->get_auth_policy_config_root();
}

td::Status admit_auth_policy_state(const MasterchainState &candidate, const td::Ref<MasterchainState> &previous) {
  try {
    return validate_auth_policy_admission(
        auth_policy_config(candidate),
        previous.not_null() ? auth_policy_config(*previous) : td::Result<td::Ref<vm::Cell>>{td::Ref<vm::Cell>{}},
        previous.not_null());
  } catch (vm::VmError &error) {
    return error.as_status("cannot admit AUTH policy state: ");
  } catch (vm::VmVirtError &error) {
    return error.as_status("cannot admit AUTH policy proof: ");
  }
}
}  // namespace

void ValidatorManagerImpl::new_block_cont(BlockHandle handle, td::Ref<ShardState> state,
                                          td::Promise<td::Unit> promise) {
  if (state->get_shard().is_masterchain() && handle->id().id.seqno > last_masterchain_seqno_) {
    if (handle->id().id.seqno == last_masterchain_seqno_ + 1) {
      VLOG(VALIDATOR_DEBUG) << "new block " << handle->id().id.to_str() << " is the next masterchain block";
      auto auth_status = admit_auth_policy_state(*td::Ref<MasterchainState>{state}, last_masterchain_state_);
      if (auth_status.is_error()) {
        promise.set_error(std::move(auth_status));
        return;
      }
      last_masterchain_seqno_ = handle->id().id.seqno;
      last_masterchain_state_ = td::Ref<MasterchainState>{state};
      last_masterchain_block_id_ = handle->id();
      last_masterchain_block_handle_ = handle;
      last_masterchain_block_handle_->set_processed();

      new_masterchain_block();
      publish_health_chain_anchors(opts_->zero_block_id(), last_masterchain_block_id_, last_liteserver_state_, true,
                                   health_block_unix_seconds(last_masterchain_block_handle_),
                                   last_known_key_block_handle_);

      promise.set_value(td::Unit());

      while (true) {
        auto it = pending_masterchain_states_.find(last_masterchain_seqno_ + 1);
        if (it != pending_masterchain_states_.end()) {
          CHECK(it == pending_masterchain_states_.begin());
          auto auth_status = admit_auth_policy_state(*std::get<1>(it->second), last_masterchain_state_);
          if (auth_status.is_error()) {
            for (auto &pending : std::get<2>(it->second)) {
              pending.set_error(auth_status.clone());
            }
            pending_masterchain_states_.erase(it);
            break;
          }
          last_masterchain_block_handle_ = std::move(std::get<0>(it->second));
          last_masterchain_state_ = std::move(std::get<1>(it->second));
          last_masterchain_block_id_ = last_masterchain_block_handle_->id();
          last_masterchain_seqno_ = last_masterchain_block_id_.id.seqno;
          CHECK(it->first == last_masterchain_seqno_);
          VLOG(VALIDATOR_DEBUG) << "processing pending masterchain block " << last_masterchain_block_id_.id.to_str();

          auto l_promise = std::move(std::get<2>(it->second));
          last_masterchain_block_handle_->set_processed();

          pending_masterchain_states_.erase(it);

          new_masterchain_block();
          publish_health_chain_anchors(opts_->zero_block_id(), last_masterchain_block_id_, last_liteserver_state_, true,
                                       health_block_unix_seconds(last_masterchain_block_handle_),
                                       last_known_key_block_handle_);

          for (auto &p : l_promise) {
            p.set_value(td::Unit());
          }
        } else {
          break;
        }
      }
    } else {
      VLOG(VALIDATOR_DEBUG) << "new block " << handle->id().id.to_str() << " is too new masterchain block";
      auto it = pending_masterchain_states_.find(handle->id().id.seqno);
      if (it != pending_masterchain_states_.end()) {
        std::get<2>(it->second).emplace_back(std::move(promise));
      } else {
        std::vector<td::Promise<td::Unit>> v;
        v.emplace_back(std::move(promise));
        pending_masterchain_states_.emplace(
            handle->id().id.seqno,
            std::forward_as_tuple(handle, td::Ref<MasterchainState>{std::move(state)}, std::move(v)));
      }
    }
  } else {
    VLOG(VALIDATOR_DEBUG) << "new block " << handle->id().id.to_str() << " is already processed";
    handle->set_processed();
    promise.set_value(td::Unit());
  }
  if (!db_event_publisher_.empty() && !handle->id().is_masterchain()) {
    VLOG(VALIDATOR_DEBUG) << "DB Event: blockApplied " << handle->id().to_str();
    td::actor::ask(db_event_publisher_, &DbEventPublisher::publish,
                   create_tl_object<tos_api::db_event_blockApplied>(create_tl_block_id(handle->id())))
        .detach();
  }
}

void ValidatorManagerImpl::new_block(BlockHandle handle, td::Ref<ShardState> state, td::Promise<td::Unit> promise) {
  VLOG(VALIDATOR_DEBUG) << "new block " << handle->id().id.to_str();
  if (handle->is_applied()) {
    return new_block_cont(std::move(handle), std::move(state), std::move(promise));
  } else {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), handle, state = std::move(state),
                                         promise = std::move(promise)](td::Result<td::Unit> R) mutable {
      if (R.is_error()) {
        promise.set_error(R.move_as_error());
      } else {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::new_block_cont, std::move(handle), std::move(state),
                                std::move(promise));
      }
    });
    td::actor::send_closure(db_, &Db::archive, handle, std::move(P));
  }
}

void ValidatorManagerImpl::get_block_handle(BlockIdExt id, bool force, td::Promise<BlockHandle> promise) {
  if (!id.is_valid()) {
    promise.set_error(td::Status::Error(ErrorCode::protoviolation, "bad block id"));
    return;
  }
  {
    // updates LRU position if found
    auto B = get_handle_from_lru(id);
    if (B) {
      CHECK(B->id() == id);
      promise.set_value(std::move(B));
      return;
    }
  }
  auto handle = handles_.get(id);
  if (handle) {
    CHECK(handle->id() == id);
    promise.set_value(std::move(handle));
    return;
  }

  auto [it2, inserted] = wait_block_handle_.emplace(id, WaitBlockHandle{});
  it2->second.waiting_.emplace_back(std::move(promise));
  if (force) {
    it2->second.force_ = true;
  }
  if (!inserted) {
    return;
  }

  auto P = td::PromiseCreator::lambda([id, SelfId = actor_id(this)](td::Result<BlockHandle> R) mutable {
    td::actor::send_closure(SelfId, &ValidatorManagerImpl::get_block_handle_cont, id, std::move(R));
  });

  td::actor::send_closure(db_, &Db::get_block_handle, id, std::move(P));
}

void ValidatorManagerImpl::get_block_handle_cont(BlockIdExt id, td::Result<BlockHandle> R) {
  auto it = wait_block_handle_.find(id);
  CHECK(it != wait_block_handle_.end());
  if (R.is_error()) {
    if (R.error().code() != ErrorCode::notready) {
      LOG(FATAL) << "db error: failed to get block " << id << ": " << R.error();
    }
    if (it->second.force_) {
      R = create_empty_block_handle(id);
    }
  }
  if (R.is_ok()) {
    CHECK(R.ok()->id() == id);
    // A handle may have been registered while the DB request was in flight.
    // Always publish the canonical live instance instead of relying on a
    // get-then-insert precondition that would turn that case into a crash.
    auto registration = handles_.insert_or_get(id, R.ok());
    R = registration.value;
    add_handle_to_lru(registration.value);
    if (registration.inserted) {
      handles_.sweep_expired(handle_sweep_insert_budget_);
    }
  }
  for (auto &p : it->second.waiting_) {
    p.set_result(R.clone());
  }
  wait_block_handle_.erase(it);
}

void ValidatorManagerImpl::get_top_masterchain_state(td::Promise<td::Ref<MasterchainState>> promise) {
  if (last_masterchain_state_.is_null()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "not started"));
  } else {
    promise.set_result(last_masterchain_state_);
  }
}

td::Ref<MasterchainState> ValidatorManagerImpl::do_get_last_liteserver_state() {
  if (last_masterchain_state_.is_null()) {
    return {};
  }
  if (last_liteserver_state_.is_null()) {
    last_liteserver_state_ = last_masterchain_state_;
    return last_liteserver_state_;
  }
  if (last_liteserver_state_->get_seqno() == last_masterchain_state_->get_seqno()) {
    return last_liteserver_state_;
  }
  // If liteserver seqno (i.e. shard client) lags then use last masterchain state for liteserver
  // Allowed lag depends on the block rate
  double time_per_block = double(last_masterchain_state_->get_unix_time() - last_liteserver_state_->get_unix_time()) /
                          double(last_masterchain_state_->get_seqno() - last_liteserver_state_->get_seqno());
  time_per_block = std::max(time_per_block, 2.0);
  if (td::Clocks::system() - double(last_liteserver_state_->get_unix_time()) > std::min(time_per_block * 8, 180.0)) {
    last_liteserver_state_ = last_masterchain_state_;
  }
  return last_liteserver_state_;
}

void ValidatorManagerImpl::get_top_masterchain_block(td::Promise<BlockIdExt> promise) {
  if (!last_masterchain_block_id_.is_valid()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "not started"));
  } else {
    promise.set_result(last_masterchain_block_id_);
  }
}

void ValidatorManagerImpl::get_top_masterchain_state_block(
    td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) {
  if (last_masterchain_state_.is_null()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "not started"));
  } else {
    promise.set_result(
        std::pair<td::Ref<MasterchainState>, BlockIdExt>{last_masterchain_state_, last_masterchain_block_id_});
  }
}

void ValidatorManagerImpl::get_last_liteserver_state_block(
    td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) {
  auto state = do_get_last_liteserver_state();
  if (state.is_null()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "not started"));
  } else {
    promise.set_result(std::pair<td::Ref<MasterchainState>, BlockIdExt>{state, state->get_block_id()});
  }
}

void ValidatorManagerImpl::get_shard_client_state_block(
    td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) {
  if (shard_client_state_.is_null() || !shard_client_handle_) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "shard client state is not ready"));
  } else {
    promise.set_result(
        std::pair<td::Ref<MasterchainState>, BlockIdExt>{shard_client_state_, shard_client_handle_->id()});
  }
}

void ValidatorManagerImpl::get_node_consensus_status(td::Promise<NodeConsensusStatus> promise) {
  // Everything below is read in this single actor turn, so the applied and served points are
  // one consistent snapshot (served seqno <= applied seqno always holds -> no phantom negative
  // gap), and membership reflects the LIVE local key sets, not a startup copy.
  if (last_masterchain_state_.is_null()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "not started"));
    return;
  }
  auto mc_shard = ShardIdFull{masterchainId};
  NodeConsensusStatus status;
  status.applied_block_id = last_masterchain_block_id_;
  status.unix_time = last_masterchain_state_->get_unix_time();
  status.last_key_block_id = last_masterchain_state_->last_key_block_id();
  status.masterchain_cc_seqno = last_masterchain_state_->get_shard_cc_seqno(mc_shard);

  auto served = do_get_last_liteserver_state();
  if (served.not_null()) {
    status.have_served = true;
    status.served_block_id = served->get_block_id();
  }

  auto val_set = last_masterchain_state_->get_validator_set(mc_shard);
  if (val_set.not_null()) {
    status.have_validator_set = true;
    status.validator_set_catchain_seqno = val_set->get_catchain_seqno();
    status.validator_set_hash = val_set->get_validator_set_hash();
    status.validator_set_total_weight = val_set->get_total_weight();
    status.validator_set_count = static_cast<td::uint32>(val_set->export_vector().size());
    auto membership = node_validator_membership(*val_set, temp_keys_, permanent_keys_, pq_custody_, pq_custody_now());
    status.has_local_validator_keys = membership.first;
    status.is_validator = membership.second;
  } else {
    status.has_local_validator_keys = !temp_keys_.empty() || !permanent_keys_.empty() || !pq_custody_.empty();
  }
  promise.set_result(std::move(status));
}

void ValidatorManagerImpl::send_get_block_request(BlockIdExt id, td::uint32 priority,
                                                  td::Promise<ReceivedBlock> promise) {
  // The cache holds candidate bytes as they were received, before any check.
  // They are served only if they pass the same full block check the waiter
  // applies (file hash, BOC, root hash); anything else is evicted and the
  // block is downloaded. So whatever this answers is either the network's or
  // bytes the waiter accepts, and the waiter never retries the same bad entry.
  auto valid = [&id](const td::BufferSlice &data) {
    auto block = create_block(id, data.clone());
    if (block.is_error()) {
      LOG(WARNING) << "send_get_block_request: evicting cached block data for " << id.to_str() << ": "
                   << block.move_as_error();
      return false;
    }
    return true;
  };
  if (auto cached = cached_block_data_.get_if_valid(id, valid, false)) {
    LOG(DEBUG) << "send_get_block_request: got result from block data cache for " << id.to_str();
    return promise.set_value(ReceivedBlock{id, cached->clone()});
  }
  callback_->download_block(id, priority, td::Timestamp::in(10.0), std::move(promise));
}

void ValidatorManagerImpl::send_get_zero_state_request(BlockIdExt id, td::uint32 priority,
                                                       td::Promise<fullnode::DownloadedPersistentState> promise) {
  callback_->download_zero_state(id, priority, td::Timestamp::in(10.0), std::move(promise));
}

void ValidatorManagerImpl::send_get_persistent_state_request(BlockIdExt id, BlockIdExt masterchain_block_id,
                                                             PersistentStateType type, td::uint32 priority,
                                                             td::Promise<fullnode::DownloadedPersistentState> promise) {
  callback_->download_persistent_state(id, masterchain_block_id, type, priority, td::Timestamp::in(3600 * 3),
                                       std::move(promise));
}

void ValidatorManagerImpl::send_get_block_proof_request(BlockIdExt block_id, td::uint32 priority,
                                                        td::Promise<td::BufferSlice> promise) {
  callback_->download_block_proof(block_id, priority, td::Timestamp::in(10.0), std::move(promise));
}

void ValidatorManagerImpl::send_get_block_proof_link_request(BlockIdExt block_id, td::uint32 priority,
                                                             td::Promise<td::BufferSlice> promise) {
  if (!block_id.is_masterchain()) {
    if (auto cached = cached_block_data_.get(block_id, false)) {
      // Proof link can be created from the cached block data
      LOG(DEBUG) << "send_get_block_proof_link_request: creating proof link from cached block data for "
                 << block_id.to_str();
      TRY_RESULT_PROMISE_PREFIX(promise, block_root, vm::std_boc_deserialize(*cached), "failed to create proof link: ");
      TRY_RESULT_PROMISE_PREFIX(promise, proof_link, WaitBlockData::generate_proof_link(block_id, block_root),
                                "failed to create proof link: ");
      promise.set_result(std::move(proof_link));
      return;
    }
  }
  callback_->download_block_proof_link(block_id, priority, td::Timestamp::in(10.0), std::move(promise));
}

void ValidatorManagerImpl::send_get_next_key_blocks_request(BlockIdExt block_id, td::uint32 priority,
                                                            td::Promise<std::vector<BlockIdExt>> promise) {
  callback_->get_next_key_blocks(block_id, td::Timestamp::in(KeyBlockDiscovery::request_timeout), std::move(promise));
}

void ValidatorManagerImpl::send_ihr_message(td::Ref<IhrMessage> message) {
}

void ValidatorManagerImpl::send_top_shard_block_description(td::Ref<ShardTopBlockDescription> desc) {
  add_shard_block_description(std::move(desc));
}

void ValidatorManagerImpl::send_block_finality_broadcast(BlockFinalityBroadcast finality, int mode) {
  new_block_finality_broadcast(finality.clone(), BroadcastSource::consensus_overlay).start().detach();
  callback_->send_block_finality_broadcast(std::move(finality), mode);
}

void ValidatorManagerImpl::send_get_out_msg_queue_proof_request(
    ShardIdFull dst_shard, std::vector<BlockIdExt> blocks, block::ImportedMsgQueueLimits limits,
    td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) {
  callback_->download_out_msg_queue_proof(dst_shard, std::move(blocks), limits, td::Timestamp::in(5.0),
                                          std::move(promise));
}

void ValidatorManagerImpl::send_download_archive_request(BlockSeqno mc_seqno, ShardIdFull shard_prefix,
                                                         std::string tmp_dir, td::Timestamp timeout,
                                                         td::Promise<std::string> promise) {
  callback_->download_archive(mc_seqno, shard_prefix, std::move(tmp_dir), timeout, 0, false, std::move(promise));
}

// Keep bounded catch-up and ordinary archive requests on their existing path.
void ValidatorManagerImpl::download_import_archive(BlockSeqno mc_seqno, ShardIdFull shard_prefix, std::string tmp_dir,
                                                   td::Timestamp timeout, td::Promise<std::string> promise) {
  callback_->download_archive(mc_seqno, shard_prefix, ArchiveDownloadDir{std::move(tmp_dir), archive_session_}, timeout,
                              opts_->get_archive_prefetch(), false, std::move(promise));
}

void ValidatorManagerImpl::request_import_archive(BlockSeqno mc_seqno, ShardIdFull shard_prefix, std::string tmp_dir,
                                                  td::Timestamp timeout, td::Promise<std::string> promise) {
  if (archive_session_->path().empty()) {
    send_download_archive_request(mc_seqno, shard_prefix, std::move(tmp_dir), timeout, std::move(promise));
    return;
  }
  tmp_dir = archive_session_->path();
  auto width = opts_->get_archive_prefetch();
  const ShardIdFull base{basechainId, shardIdAll};
  if (width > 1 && !prestart_completion_started_) {
    if (shard_prefix.is_masterchain()) {
      if (archive_shard_hint_.next(width) && out_of_sync()) {
        if (auto token = shard_prefetch_.begin(mc_seqno)) {
          callback_->download_archive(mc_seqno, base, ArchiveDownloadDir{tmp_dir, archive_session_},
                                      td::Timestamp::in(15.0), width, true,
                                      [self = actor_id(this), token = *token](td::Result<std::string> result) {
                                        td::actor::send_closure(self,
                                                                &ValidatorManagerImpl::got_prefetched_import_archive,
                                                                true, token, std::move(result));
                                      });
        }
      } else {
        shard_prefetch_.clear();
      }
    } else {
      archive_shard_hint_.observe(shard_prefix == base);
    }
  }
  const bool use_shard = width > 1 && shard_prefix == base && !shard_prefetch_.empty();
  if (!use_shard && (!shard_prefix.is_masterchain() || archive_prefetch_.empty())) {
    download_import_archive(mc_seqno, shard_prefix, std::move(tmp_dir), timeout, std::move(promise));
    return;
  }
  auto fallback = [self = actor_id(this), mc_seqno, shard_prefix, tmp_dir = std::move(tmp_dir)](
                      td::Timestamp deadline, td::Promise<std::string> p) mutable {
    td::actor::send_closure(self, &ValidatorManagerImpl::download_import_archive, mc_seqno, shard_prefix,
                            std::move(tmp_dir), deadline, std::move(p));
  };
  if (use_shard) {
    shard_prefetch_.request(mc_seqno, timeout, std::move(promise), std::move(fallback));
  } else {
    archive_prefetch_.request(mc_seqno, timeout, std::move(promise), std::move(fallback));
  }
}

void ValidatorManagerImpl::prefetch_import_archive(BlockSeqno mc_seqno, std::string tmp_dir) {
  if (archive_session_->path().empty() || !opts_->get_archive_prefetch() || !out_of_sync() ||
      prestart_completion_started_) {
    return;
  }
  auto width = opts_->get_archive_prefetch();
  tmp_dir = archive_session_->path();
  archive_prefetch_.fill(mc_seqno, width > 1 ? width - 1 : width, [&](BlockSeqno seqno, td::uint64 generation) {
    LOG(INFO) << "archive import: prefetching masterchain archive #" << seqno;
    callback_->download_archive(seqno, ShardIdFull{masterchainId}, ArchiveDownloadDir{tmp_dir, archive_session_},
                                td::Timestamp::in(width > 1 ? 30.0 : 3600.0), width, true,
                                [SelfId = actor_id(this), generation](td::Result<std::string> R) {
                                  td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_prefetched_import_archive,
                                                          false, generation, std::move(R));
                                });
  });
}

void ValidatorManagerImpl::got_prefetched_import_archive(bool shard, td::uint64 generation, td::Result<std::string> R) {
  if (R.is_error()) {
    LOG(INFO) << "archive import: prefetch failed: " << R.error();
  }
  if (shard) {
    shard_prefetch_.complete(generation, std::move(R));
  } else {
    archive_prefetch_.complete(generation, std::move(R));
  }
}

void ValidatorManagerImpl::get_block_proof_link_from_import(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                                            td::Promise<td::BufferSlice> promise) {
  auto it = to_import_all_.upper_bound(masterchain_block_id.seqno() + 1);
  while (true) {
    if (it == to_import_all_.begin()) {
      promise.set_error(td::Status::Error("proof not found"));
      return;
    }
    --it;
    bool stop = false;
    for (const std::string &path : it->second) {
      td::BufferSlice result;
      auto r_package = Package::open(path, false, false);
      if (r_package.is_error()) {
        LOG(WARNING) << "Cannot open package " << path << " : " << r_package.move_as_error();
        continue;
      }
      auto package = r_package.move_as_ok();
      package
          .iterate([&](std::string filename, td::BufferSlice data, td::uint64) -> bool {
            auto F = FileReference::create(filename);
            if (F.is_error()) {
              return true;
            }
            auto f = F.move_as_ok();
            BlockIdExt id;
            bool is_proof = false;
            f.ref().visit(td::overloaded(
                [&](const fileref::Block &p) {
                  id = p.block_id;
                  is_proof = false;
                },
                [&](const fileref::Proof &p) {
                  id = p.block_id;
                  is_proof = true;
                },
                [&](const fileref::ProofLink &p) {
                  id = p.block_id;
                  is_proof = true;
                },
                [&](const auto &) {}));
            if (is_proof && id == block_id) {
              result = std::move(data);
              return false;
            }
            if (shard_intersects(id.shard_full(), block_id.shard_full()) && id.seqno() < block_id.seqno()) {
              stop = true;
            }
            return true;
          })
          .ignore();
      if (!result.empty()) {
        promise.set_result(std::move(result));
        return;
      }
    }
    if (block_id.is_masterchain() || stop) {
      promise.set_error(td::Status::Error("proof not found"));
      return;
    }
  }
}

namespace {

class StatsCallback final : public tos::stats::Callback {
 public:
  StatsCallback(td::actor::ActorId<ValidatorManagerImpl> manager) : manager_(manager) {
  }

  std::unique_ptr<stats::Recorder> get_recorder(const stats::Tag &) override {
    return std::make_unique<Recorder>(manager_);
  }

 private:
  class Recorder final : public tos::stats::Recorder {
   public:
    Recorder(td::actor::ActorId<ValidatorManagerImpl> manager) : manager_(manager) {
    }

    void add(const tl_object_ptr<tos_api::Object> &data) override {
      td::actor::send_closure(manager_, &ValidatorManagerImpl::log_stats,
                              td::json_encode<std::string>(td::ToJson(data)));
    }

   private:
    td::actor::ActorId<ValidatorManagerImpl> manager_;
  };

  td::actor::ActorId<ValidatorManagerImpl> manager_;
};

}  // namespace

void ValidatorManagerImpl::start_up() {
  stats::install_callback(std::make_unique<StatsCallback>(actor_id(this)));

  db_ = create_db_actor(actor_id(this), db_root_, opts_);
  actor_stats_ = td::actor::create_actor<td::actor::ActorStats>("actor_stats");
  lite_server_cache_ = create_liteserver_cache_actor(actor_id(this), db_root_);
  token_manager_ = td::actor::create_actor<TokenManager>("tokenmanager");
  storage_stat_cache_ = td::actor::create_actor<StorageStatCache>("storagestatcache");
  ext_message_pool_ = td::actor::create_actor<ExtMessagePool>("extmessages", opts_, actor_id(this));
  applied_ext_message_cleanup_actor_ = td::actor::create_actor<AppliedExtMessageCleanupActor>(
      "extmessagecleanup", ext_message_pool_.get(), actor_id(this));
  td::mkdir(db_root_ + "/tmp/").ensure();
  if (!archive_session_->start(db_root_ + "/tmp", opts_->get_archive_prefetch() != 0)) {
    LOG(WARNING) << "Archive workspace unavailable, skipping cleanup and using demand downloads only";
  }
  td::mkdir(db_root_ + "/catchains/").ensure();

  // Register the tempfile root for the streaming persistent-state
  // downloader. DownloadState reads this string when it switches from
  // heap mode to file mode for very large states. We also sweep any
  // *.partial files left behind by a prior crash so they do not pile up.
  fullnode::set_persistent_state_tempfile_dir(db_root_ + "/tmp");
  auto cleanup_status = fullnode::cleanup_persistent_state_tempfiles(db_root_ + "/tmp/persistent-state");
  if (cleanup_status.is_error()) {
    LOG(WARNING) << "persistent state tempfile cleanup at startup failed: " << cleanup_status;
  }

  auto Q =
      td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::actor::ActorOwn<adnl::AdnlExtServer>> R) {
        R.ensure();
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::created_ext_server, R.move_as_ok());
      });
  td::actor::send_closure(adnl_, &adnl::Adnl::create_ext_server, std::vector<adnl::AdnlNodeIdShort>{},
                          std::vector<td::uint16>{}, std::move(Q));

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<ValidatorManagerInitResult> R) {
    R.ensure();
    td::actor::send_closure(SelfId, &ValidatorManagerImpl::started, R.move_as_ok());
  });

  size_t to_import_files = 0;
  auto to_import_dir = db_root_ + "/import";
  auto S = td::WalkPath::run(to_import_dir, [&](td::CSlice cfname, td::WalkPath::Type t) -> void {
    auto fname = td::Slice(cfname);
    if (t == td::WalkPath::Type::RegularFile) {
      auto d = fname.rfind(TD_DIR_SLASH);
      if (d != td::Slice::npos) {
        fname = fname.substr(d + 1);
      }
      if (fname.size() <= 13) {
        return;
      }
      if (fname.substr(fname.size() - 5) != ".pack") {
        return;
      }
      if (fname.substr(0, 8) != "archive.") {
        return;
      }
      fname = fname.substr(8);

      auto i = fname.find('.');
      if (i == td::Slice::npos) {
        return;
      }
      fname = fname.substr(0, i);
      while (fname.size() > 1 && fname[0] == '0') {
        fname.remove_prefix(1);
      }
      auto v = td::to_integer_safe<BlockSeqno>(fname);
      if (v.is_error()) {
        return;
      }
      auto seqno = v.move_as_ok();
      LOG(DEBUG) << "found archive slice '" << cfname << "' for seqno " << seqno;
      to_import_[seqno].push_back(cfname.str());
      ++to_import_files;
    }
  });
  to_import_all_ = to_import_;
  if (S.is_error()) {
    LOG(INFO) << "failed to load blocks from import dir: " << S;
  }
  if (to_import_files > 0) {
    LOG(INFO) << "found " << to_import_files << " files to import";
  }

  validator_manager_init(opts_, actor_id(this), db_.get(), std::move(P));

  if (!opts_->get_db_event_fifo_path().empty()) {
    db_event_publisher_ = td::actor::create_actor<DbEventPublisher>("db-events", opts_->get_db_event_fifo_path());
  }

  check_waiters_at_ = td::Timestamp::in(1.0);
  alarm_timestamp().relax(check_waiters_at_);
}

void ValidatorManagerImpl::init_last_masterchain_state(td::Ref<MasterchainState> state) {
  if (last_masterchain_state_.not_null()) {
    return;
  }
  auto auth_status = admit_auth_policy_state(*state, {});
  if (auth_status.is_error()) {
    LOG(FATAL) << "refusing initial masterchain AUTH policy: " << auth_status;
  }
  if (opts_->get_test_state_serializer_no_delay() && state->get_global_id() != 3) {
    LOG(FATAL) << "test-state-serializer-no-delay requires on-chain global id 3";
  }
  last_masterchain_state_ = std::move(state);
  update_shard_overlays();
}

void ValidatorManagerImpl::started(ValidatorManagerInitResult R) {
  CHECK(R.handle);
  CHECK(R.state.not_null());
  auto auth_status = admit_auth_policy_state(*R.state, last_masterchain_state_);
  if (auth_status.is_error()) {
    LOG(FATAL) << "refusing restored masterchain AUTH policy: " << auth_status;
  }
  if (opts_->get_test_state_serializer_no_delay() && R.state->get_global_id() != 3) {
    LOG(FATAL) << "test-state-serializer-no-delay requires on-chain global id 3";
  }
  last_masterchain_block_handle_ = std::move(R.handle);
  last_masterchain_block_id_ = last_masterchain_block_handle_->id();
  last_masterchain_seqno_ = last_masterchain_block_id_.id.seqno;
  last_masterchain_state_ = std::move(R.state);

  last_key_block_handle_ = std::move(R.last_key_block_handle_);
  last_known_key_block_handle_ = last_key_block_handle_;

  CHECK(last_masterchain_block_handle_->is_applied());
  publish_health_chain_anchors(opts_->zero_block_id(), last_masterchain_block_id_, last_liteserver_state_, false,
                               health_block_unix_seconds(last_masterchain_block_handle_), last_known_key_block_handle_);
  if (last_known_key_block_handle_->inited_is_key_block()) {
    callback_->new_key_block(last_key_block_handle_);
  }

  gc_masterchain_handle_ = std::move(R.gc_handle);
  gc_masterchain_state_ = std::move(R.gc_state);

  shard_client_ = std::move(R.clients);

  auto Q = td::PromiseCreator::lambda(
      [SelfId = actor_id(this)](td::Result<std::vector<td::Ref<PersistentStateDescription>>> R) {
        if (R.is_error()) {
          LOG(FATAL) << "db error: " << R.move_as_error();
        } else {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_persistent_state_descriptions, R.move_as_ok());
        }
      });
  td::actor::send_closure(db_, &Db::get_persistent_state_descriptions, std::move(Q));
  update_shard_overlays();

  td::actor::send_closure(db_, &Db::get_destroyed_validator_sessions,
                          [SelfId = actor_id(this)](td::Result<std::vector<ValidatorSessionId>> R) {
                            R.ensure();
                            td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_destroyed_validator_sessions,
                                                    R.move_as_ok());
                          });
}

void ValidatorManagerImpl::got_destroyed_validator_sessions(std::vector<ValidatorSessionId> sessions) {
  destroyed_validator_sessions_.insert(sessions.begin(), sessions.end());
  // Load the cleanup queue before sweeping. The queue holds only observer
  // directory names; the sweep deletes exactly those. Validator directories are
  // never swept here (their cleanup is checkpoint-bound in the manager).
  td::actor::send_closure(
      db_, &Db::get_pending_consensus_db_cleanup, [SelfId = actor_id(this)](td::Result<std::vector<std::string>> R) {
        R.ensure();
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_pending_consensus_db_cleanup, R.move_as_ok());
      });
}

void ValidatorManagerImpl::got_pending_consensus_db_cleanup(std::vector<std::string> dirs) {
  for (auto &dir : dirs) {
    // Defensive: the queue is observer-only by construction. Honor only observer
    // directory names (which carry the ".observer." suffix), so a stray or
    // legacy-buggy persisted entry can never authorize deleting a validator
    // directory independently of its tombstone.
    if (dir.find(".observer.") != std::string::npos) {
      pending_consensus_db_cleanup_.insert(std::move(dir));
    }
  }
  sweep_destroyed_consensus_dbs();
  // Validator-group cleanup records are not loaded: the durable store is the backlog
  // and a fixed-period tick scans it a page at a time from the beginning. Nothing is
  // open in a fresh process, so every stored retirement is closed; a group created
  // meanwhile is live and the scan refuses it. The one tick chain starts here, and only
  // if cleanup is enabled; that choice is fixed for the life of the process.
  consensus::start_validator_cleanup_ticks(this, actor_id(this), consensus::ValidatorCleanupManager::kTickSeconds);
  finish_start_up().start().detach_ensure();
}

void ValidatorManagerImpl::sweep_destroyed_consensus_dbs() {
  // A group's database is removed by the live actor that owns it, and the
  // record that the session was destroyed is written before that removal
  // finishes. A crash in between leaves the directory behind, and because
  // the record survives, the group is never recreated -- so nothing will
  // ever own that directory again, and nothing else deletes it.
  //
  // Reclaim those here, once, before any group starts. The authoritative list
  // is pending_consensus_db_cleanup_ (exact directory names), which holds only
  // observer directories. Validator-group directories are NOT swept by fence
  // match: a validator session can be legitimately recreated, so deleting its
  // directory here would destroy live consensus state. Validator-group cleanup is
  // checkpoint-bound and handled by the cleanup tick, not this
  // startup sweep.
  // The walk + decision + reconciliation logic lives in a testable helper; the
  // deleter here does the real removal and confirms it with stat() (rmrf()
  // ignores unlink/rmdir errors, so its own status is not proof of removal --
  // only a "not found" proves the directory is gone).
  auto before = pending_consensus_db_cleanup_;
  auto stats =
      consensus::sweep_orphaned_consensus_dbs(db_root_, pending_consensus_db_cleanup_, [](td::CSlice full) -> bool {
        td::RocksDb::destroy(full.str() + "/db/").ignore();
        td::rmrf(full).ignore();
        auto probe = td::stat(full);
        if (probe.is_ok()) {
          return false;
        }
#if TD_PORT_WINDOWS
        auto code = probe.error().code();
        return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND;
#else
        return probe.error().code() == ENOENT;
#endif
      });

  if (!stats.walk_succeeded) {
    LOG(WARNING) << "consensus cleanup sweep could not fully enumerate " << consensus::consensus_db_root(db_root_)
                 << "; not reconciling the cleanup queue this pass";
  }
  if (pending_consensus_db_cleanup_ != before) {
    td::actor::send_closure(
        db_, &Db::update_pending_consensus_db_cleanup,
        std::vector<std::string>(pending_consensus_db_cleanup_.begin(), pending_consensus_db_cleanup_.end()),
        [](td::Result<td::Unit> R) { R.ensure(); });
  }
  if (stats.reclaimed > 0) {
    LOG(WARNING) << "reclaimed " << stats.reclaimed << " consensus database(s) left behind by a retired group";
  }
  if (stats.failed > 0) {
    LOG(ERROR) << stats.failed << " leftover consensus database(s) could not be removed; will retry on next startup";
  }
}

void ValidatorManagerImpl::consensus_db_cleanup_done(std::string dir_name) {
  // A retired group confirmed its own directory is gone; drop it from the queue
  // during normal uptime so the queue does not grow until the next restart.
  if (pending_consensus_db_cleanup_.erase(dir_name) > 0) {
    td::actor::send_closure(
        db_, &Db::update_pending_consensus_db_cleanup,
        std::vector<std::string>(pending_consensus_db_cleanup_.begin(), pending_consensus_db_cleanup_.end()),
        [](td::Result<td::Unit> R) { R.ensure(); });
  }
}

void ValidatorManagerImpl::consensus_db_closed(ValidatorSessionId session_id, td::uint64 generation,
                                               std::string dir_name) {
  // A retiring validator group reported its bus stopped and DB closed (WITHOUT
  // deleting the directory), tagged with the incarnation it was retired at. The
  // adapter accepts it only if it matches the current pending incarnation -- a
  // stale ack from an older incarnation (after a reopen) is ignored. The session
  // becomes eligible to a later cleanup tick.
  validator_cleanup_manager_.on_close_confirmed(session_id, generation);
  LOG(INFO) << "Validator consensus DB closed for retirement (pending checkpoint-bound cleanup): " << dir_name;
}

bool ValidatorManagerImpl::validator_cleanup_enabled() {
  // On by default: without it every retired session's directory stays on disk forever.
  // An operator can keep them (e.g. for forensics) with
  // --disable-validator-consensus-cleanup, a start-up choice: then no tick runs and
  // nothing is read, durable records keep accumulating, and after a restart with
  // cleanup enabled the scan reclaims them over many ticks, each record only once it
  // passes the eligibility gate.
  return opts_->get_validator_consensus_cleanup_enabled();
}

void ValidatorManagerImpl::validator_cleanup_timer() {
  consensus::on_validator_cleanup_timer(this, actor_id(this), validator_cleanup_manager_, db_.get(),
                                        consensus::ValidatorCleanupManager::kTickSeconds);
}

std::optional<consensus::ValidatorCleanupOracles> ValidatorManagerImpl::validator_cleanup_oracles() {
  if (!gc_masterchain_handle_ || gc_masterchain_state_.is_null()) {
    return std::nullopt;
  }
  auto gc_id = gc_masterchain_handle_->id();
  auto gc_state = gc_masterchain_state_;
  if (!(gc_state->get_block_id() == gc_id)) {
    return std::nullopt;  // the handle and state must describe the SAME durable GC block; else fail closed
  }
  consensus::ValidatorCleanupOracles oracles;
  oracles.gc = gc_id;
  // Both oracles are bound to this one durable GC snapshot.
  oracles.ancestor_or_equal_of_gc = [gc_state](const BlockIdExt &retirement) {
    return gc_state->check_old_mc_block_id(retirement, /*strict=*/true);
  };
  oracles.gc_shard_catchain_seqno = [gc_state](ShardIdFull shard) -> std::optional<CatchainSeqno> {
    auto cc = gc_state->get_shard_cc_seqno(shard);
    if (cc == std::numeric_limits<CatchainSeqno>::max()) {
      return std::nullopt;  // unknown sentinel / unsupported topology -> veto deletion
    }
    return cc;
  };
  oracles.is_live = [this](const ValidatorSessionId &session) {
    return validator_groups_.contains(session) || next_validator_groups_.contains(session);
  };
  return oracles;
}

void ValidatorManagerImpl::validator_cleanup_page_loaded(consensus::ValidatorCleanupPageRequest request,
                                                         td::Result<consensus::ValidatorCleanupPage> R) {
  // Per-record examination trace: proves, per session, that a record was evaluated and
  // what was decided. The first full scan in this process logs every decision at INFO
  // (a start-up audit of the backlog); later scans, which repeat on every GC advance,
  // log them at DEBUG.
  bool audit = validator_cleanup_manager_.in_first_scan();
  auto on_examined = [audit](const ValidatorSessionId &session, bool eligible) {
    if (audit) {
      LOG(INFO) << "VALCLEANUP eval session=" << session.to_hex() << " eligible=" << (eligible ? 1 : 0);
    } else {
      LOG(DEBUG) << "VALCLEANUP eval session=" << session.to_hex() << " eligible=" << (eligible ? 1 : 0);
    }
  };
  // The oracles are re-bound to the GC snapshot current now; a GC move since the page
  // request only makes them more permissive in the safe direction (a later floor).
  consensus::handle_validator_cleanup_page(this, actor_id(this), validator_cleanup_manager_, db_.get(), request,
                                           std::move(R), validator_cleanup_oracles(), on_examined);
}

void ValidatorManagerImpl::validator_cleanup_point_read(
    td::uint64 pass_token, consensus::PendingValidatorConsensusDbCleanup candidate,
    td::Result<std::optional<consensus::PendingValidatorConsensusDbCleanup>> R) {
  consensus::handle_validator_cleanup_point_read(this, actor_id(this), validator_cleanup_manager_,
                                                 validator_cleanup_worker_, db_root_, pass_token, candidate,
                                                 std::move(R), validator_cleanup_oracles());
}

bool ValidatorManagerImpl::validator_cleanup_reserved(const consensus::ReservedValidatorDelete &item) {
  // Distinguishable per-op trace for the validator-group cleanup path (bound to
  // session/generation/attempt/dir + the GC/retirement inputs). One line per reserved
  // delete lets an operator or harness follow the SAME op to fs-confirmed-gone and
  // erase-ack -- distinct from the observer startup sweep's "reclaimed ..." log.
  auto gc_seqno = gc_masterchain_handle_ ? gc_masterchain_handle_->id().seqno() : 0;
  LOG(INFO) << "VALCLEANUP reserve session=" << item.record.session_id.to_hex() << " generation=" << item.generation
            << " attempt=" << item.attempt_id << " dir=" << item.record.dir_name << " gc_seqno=" << gc_seqno
            << " retirement_seqno=" << item.record.retirement_checkpoint.seqno();
  return true;
}

void ValidatorManagerImpl::validator_cleanup_pass_finished(consensus::ValidatorCleanupPassSummary summary,
                                                           td::Status status) {
  if (status.is_error()) {
    LOG(WARNING) << "validator consensus cleanup pass did not run: " << status;
  } else if (summary.reserved > 0 || validator_cleanup_manager_.in_first_scan() ||
             (summary.wrapped && validator_cleanup_manager_.completed_cycles() == 1)) {
    // Observable proof that a pass RAN and examined durable records (so "record X was
    // not reserved" is evidence of refusal, not of the pass never running). A pass runs
    // every tick, so only the first cycle and passes that reserve something are logged.
    auto gc_seqno = gc_masterchain_handle_ ? gc_masterchain_handle_->id().seqno() : 0;
    LOG(INFO) << "VALCLEANUP pass gc_seqno=" << gc_seqno << " examined=" << summary.examined
              << " reserved=" << summary.reserved << " wrapped=" << (summary.wrapped ? 1 : 0)
              << " in_flight=" << validator_cleanup_manager_.in_flight_count();
  }
}

void ValidatorManagerImpl::validator_cleanup_delete_done(ValidatorSessionId session_id, td::uint64 generation,
                                                         td::uint64 attempt_id, bool confirmed_gone) {
  // A delete that could not be confirmed is retried by a later cycle; it is the one
  // outcome an operator should notice, so it is a warning.
  if (confirmed_gone) {
    LOG(INFO) << "VALCLEANUP delete_done session=" << session_id.to_hex() << " generation=" << generation
              << " attempt=" << attempt_id << " confirmed_gone=1";
  } else {
    LOG(WARNING) << "VALCLEANUP delete_done session=" << session_id.to_hex() << " generation=" << generation
                 << " attempt=" << attempt_id << " confirmed_gone=0";
  }
  // TEST-ONLY FAULT INJECTION (default off, --test-consensus-cleanup-crash-before-erase):
  // the worker has just confirmed the consensus directory removed, and the durable
  // record erase below has NOT been dispatched yet. On
  // disk this is exactly {directory gone, durable record present}. Exiting abruptly here
  // reproduces the crash a validator could take at this instant, so a restart can be shown
  // to reconcile that mid-flight state. This is the real dispatch path, not a fixture.
  if (confirmed_gone && opts_->get_test_crash_cleanup_before_erase()) {
    LOG(WARNING) << "VALCLEANUP test_crash_before_erase session=" << session_id.to_hex() << " generation=" << generation
                 << " attempt=" << attempt_id << " (fault injection: exiting before durable erase)";
    // Abrupt exit: skip destructors and the pending durable erase, like a real crash.
    std::_Exit(137);
  }
  // Feed the completed delete attempt to the adapter; on a confirmed delete this
  // dispatches the durable record erase and releases the reservation only on the
  // erase-ack. Nothing here schedules a pass; the next tick does.
  consensus::complete_validator_delete(actor_id(this), validator_cleanup_manager_, db_.get(), session_id, generation,
                                       attempt_id, confirmed_gone);
}

void ValidatorManagerImpl::validator_cleanup_erase_acked(ValidatorSessionId session_id, td::uint64 generation,
                                                         td::uint64 attempt_id) {
  LOG(INFO) << "VALCLEANUP erase_ack session=" << session_id.to_hex() << " generation=" << generation
            << " attempt=" << attempt_id;
  // A record was actually removed: release the reservation.
  consensus::acknowledge_validator_erase(validator_cleanup_manager_, session_id, generation, attempt_id);
}

td::actor::Task<> ValidatorManagerImpl::finish_start_up() {
  // Before anything can build a group: a stale validator enters the catch-up mode,
  // which fences groups until it ends.
  decide_startup_catchup();
  new_masterchain_block();

  serializer_ =
      td::actor::create_actor<AsyncStateSerializer>("serializer", last_key_block_handle_->id(), opts_, actor_id(this));
  td::actor::send_closure(serializer_, &AsyncStateSerializer::update_last_known_key_block, last_key_block_handle_->id(),
                          last_key_block_handle_->unix_time());

  if (last_masterchain_block_handle_->inited_next_left()) {
    auto b = last_masterchain_block_handle_->one_next(true);
    if (opts_->is_hardfork(b) && !out_of_sync()) {
      auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), b](td::Result<td::BufferSlice> R) {
        if (R.is_error()) {
          LOG(INFO) << "NO HARDFORK BLOCK IN STATIC FILES";
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::applied_hardfork);
          return;
        }

        auto dataR = create_block(b, R.move_as_ok());
        dataR.ensure();

        auto P = td::PromiseCreator::lambda([SelfId](td::Result<td::Unit> R) {
          R.ensure();
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::applied_hardfork);
        });
        run_hardfork_accept_block_query(b, dataR.move_as_ok(), SelfId, std::move(P));
      });
      td::actor::send_closure(db_, &Db::try_get_static_file, b.file_hash, std::move(P));
      co_return td::Unit{};
    }
  }

  auto S = co_await start_up_advance_mc().wrap();
  if (S.is_error()) {
    LOG(ERROR) << "Initial advancing of masterchain: " << S.move_as_error();
  }
  if (startup_catchup_.active()) {
    co_await run_startup_catchup_mode();
  }
  begin_prestart_sync();
  co_return td::Unit{};
}

void ValidatorManagerImpl::begin_prestart_sync() {
  if (!out_of_sync()) {
    completed_prestart_sync();
  } else {
    prestart_sync();
  }
}

startup_catchup::SyncReason ValidatorManagerImpl::classify_startup_sync() {
  startup_catchup::SyncInputs in;
  in.masterchain_seqno = last_masterchain_seqno_;
  in.shard_client_seqno = shard_client_handle_->id().seqno();
  in.sync_upto = opts_->sync_upto();
  in.block_unix_time = last_masterchain_block_handle_->unix_time();
  in.now = td::Clocks::system();
  in.known_key_block_seqno = last_known_key_block_handle_->id().seqno();
  // A shard-client lag the ended mode left is closed by the shard client, not by
  // archive import; before the mode ends and outside it, the legacy classification.
  const bool catchup_ended = startup_catchup_.entered() && startup_catchup_.done();
  return startup_catchup::classify_sync_after_catchup(in, catchup_ended, [&] {
    if (!validator_groups_.empty()) {
      return true;
    }
    auto val_set = last_masterchain_state_->get_validator_set(ShardIdFull{masterchainId});
    return !get_validator_id(ShardIdFull{masterchainId}, val_set).is_zero();
  });
}

void ValidatorManagerImpl::decide_startup_catchup() {
  startup_catchup::EntryInputs in;
  in.reason = classify_startup_sync();
  in.age_seconds =
      startup_catchup::block_age_seconds(td::Clocks::system(), last_masterchain_block_handle_->unix_time());
  in.holds_validator_keys = has_local_validator_keys();
  in.groups_empty = validator_groups_.empty() && next_validator_groups_.empty() && observer_groups_.empty();
  in.imports_empty = to_import_.empty();
  in.next_is_hardfork = last_masterchain_block_handle_->inited_next_left() &&
                        opts_->is_hardfork(last_masterchain_block_handle_->one_next(true));
  auto refusal = startup_catchup::evaluate_entry(in);
  if (refusal == startup_catchup::EntryRefusal::GroupsExist) {
    LOG(ERROR) << "startup catch-up refused: groups exist before the startup group update";
  }
  if (startup_catchup_.decide(refusal)) {
    // The startup replay of stored blocks has not run yet: this is where it starts,
    // not the tip discovery and import will start from.
    LOG(WARNING) << "startup catch-up: entering for a stale validator; the startup replay starts at "
                 << last_masterchain_block_id_.to_str() << ", " << static_cast<td::int64>(in.age_seconds)
                 << "s old. Validator and observer groups are fenced until it ends";
  } else {
    LOG(INFO) << "startup catch-up not entered: " << startup_catchup::entry_refusal_name(refusal)
              << " (sync reason: " << startup_catchup::sync_reason_name(in.reason) << ")";
  }
}

td::actor::Task<> ValidatorManagerImpl::run_startup_catchup_mode() {
  if (!startup_catchup_.active()) {
    co_return td::Unit{};
  }
  // Local replay may have made the tip young enough: the threshold is tested again.
  auto age = startup_catchup::block_age_seconds(td::Clocks::system(), last_masterchain_block_handle_->unix_time());
  if (age < startup_catchup::kStaleValidatorAgeSeconds) {
    end_startup_catchup(startup_catchup::ExitReason::NotStale);
    co_return td::Unit{};
  }
  LOG(WARNING) << "startup catch-up: local tip after the startup replay is " << last_masterchain_block_id_.to_str()
               << ", " << static_cast<td::int64>(age) << "s old; shard client at " << shard_client_handle_->id().seqno()
               << ". Discovery and import start from it";
  auto reason = co_await startup_catchup::run_startup_catchup(this).wrap();
  if (reason.is_error()) {
    LOG(ERROR) << "startup catch-up stopped: " << reason.error();
    end_startup_catchup(startup_catchup::ExitReason::NoVerifiedSuccessor);
    co_return td::Unit{};
  }
  end_startup_catchup(reason.ok());
  co_return td::Unit{};
}

void ValidatorManagerImpl::end_startup_catchup(startup_catchup::ExitReason reason) {
  bool fenced = startup_catchup_.fence_closed();
  if (!startup_catchup_.finish(reason)) {
    return;
  }
  if (!fenced) {
    return;
  }
  LOG(WARNING) << "startup catch-up ended: " << startup_catchup::exit_reason_name(reason) << "; masterchain "
               << last_masterchain_block_id_.to_str() << ", shard client " << shard_client_handle_->id().seqno()
               << ". Validator groups are no longer fenced";
  // Build the groups the resulting state selects now: on a stopped network no new
  // masterchain block would arrive to do it, and producing one needs the groups.
  update_shards();
}

bool ValidatorManagerImpl::validator_groups_permitted() const {
  // Integration point: the consensus cleanup checkpoint's readiness condition joins
  // this predicate with AND.
  return !startup_catchup_.fence_closed() && !validator_groups_waiting_after_archive_stall_;
}

bool ValidatorManagerImpl::observer_groups_permitted() const {
  // Observer groups open a consensus database too. They sign nothing, so the hold
  // after an archive stall does not apply to them.
  return !startup_catchup_.fence_closed();
}

double ValidatorManagerImpl::catchup_monotonic_now() {
  return td::Time::now();
}

BlockIdExt ValidatorManagerImpl::catchup_tip() {
  return last_masterchain_block_id_;
}

BlockSeqno ValidatorManagerImpl::catchup_masterchain_seqno() {
  return last_masterchain_seqno_;
}

BlockSeqno ValidatorManagerImpl::catchup_shard_client_seqno() {
  return shard_client_handle_->id().seqno();
}

bool ValidatorManagerImpl::catchup_out_of_sync() {
  return out_of_sync();
}

void ValidatorManagerImpl::catchup_phase(startup_catchup::Phase phase) {
  if (phase == startup_catchup::Phase::Discovering) {
    startup_catchup_.set_discovering();
  } else if (phase == startup_catchup::Phase::Importing) {
    startup_catchup_.set_importing();
  }
}

td::actor::Task<startup_catchup::RoundResult> ValidatorManagerImpl::catchup_probe_round(BlockIdExt prev,
                                                                                        double deadline,
                                                                                        std::uint32_t budget) {
  auto [task, promise] = td::actor::StartedTask<startup_catchup::RoundResult>::make_bridge();
  callback_->probe_next_masterchain_block(prev, td::Timestamp::at(deadline), budget, std::move(promise));
  co_return co_await std::move(task);
}

td::actor::Task<startup_catchup::ImportOutcome> ValidatorManagerImpl::catchup_import_attempt(double attempt_deadline) {
  auto seqno = std::min(last_masterchain_seqno_, shard_client_handle_->id().seqno());
  auto [task, promise] = td::actor::StartedTask<startup_catchup::ImportOutcome>::make_bridge();
  td::actor::create_actor<ArchiveImporter>(PSTRING() << "catchupimport." << seqno, db_root_, last_masterchain_state_,
                                           seqno, opts_, actor_id(this), td::Timestamp::at(attempt_deadline),
                                           std::move(promise))
      .release();
  co_return co_await std::move(task);
}

td::actor::Task<td::Unit> ValidatorManagerImpl::catchup_persist_shard_client(BlockSeqno seqno) {
  if (seqno > last_masterchain_seqno_) {
    co_return td::Status::Error(ErrorCode::error, PSTRING()
                                                      << "shard-client seqno " << seqno
                                                      << " is above the masterchain tip " << last_masterchain_seqno_);
  }
  // The identity comes from the applied, proof-checked masterchain state.
  BlockIdExt block_id;
  if (seqno == last_masterchain_seqno_) {
    block_id = last_masterchain_block_id_;
  } else if (!last_masterchain_state_->get_old_mc_block_id(seqno, block_id)) {
    co_return td::Status::Error(ErrorCode::error, PSTRING() << "masterchain block " << seqno << " is unknown");
  }
  auto [handle_task, handle_promise] = td::actor::StartedTask<BlockHandle>::make_bridge();
  get_block_handle(block_id, true, std::move(handle_promise));
  auto handle = co_await std::move(handle_task);
  auto [state_task, state_promise] = td::actor::StartedTask<td::Ref<ShardState>>::make_bridge();
  td::actor::send_closure(db_, &Db::get_block_state, handle, std::move(state_promise));
  auto state = co_await std::move(state_task);
  auto [update_task, update_promise] = td::actor::StartedTask<td::Unit>::make_bridge();
  td::actor::send_closure(shard_client_, &ShardClient::force_update_shard_client_ex, std::move(handle),
                          td::Ref<MasterchainState>{std::move(state)}, std::move(update_promise));
  co_await std::move(update_task);
  co_return td::Unit{};
}

td::actor::Task<td::Unit> ValidatorManagerImpl::catchup_sleep(double seconds) {
  co_await td::actor::coro_sleep(td::Timestamp::in(seconds));
  co_return td::Unit{};
}

void ValidatorManagerImpl::verify_startup_probe_successor(BlockIdExt prev_block_id, BlockIdExt next_block_id,
                                                          td::BufferSlice proof, td::Timestamp deadline,
                                                          td::Promise<startup_catchup::SuccessorVerdict> promise) {
  // An answer about a block that is no longer the tip proves nothing about the tip,
  // and checking it here would take the path for older blocks.
  if (last_masterchain_block_id_ != prev_block_id) {
    promise.set_value(startup_catchup::SuccessorVerdict::FrontierMoved);
    return;
  }
  if (deadline.at() - td::Time::now() < startup_catchup::kProofCheckSeconds) {
    promise.set_error(td::Status::Error(ErrorCode::timeout, "no time left in the discovery window for a proof check"));
    return;
  }
  validate_block_is_next_proof(prev_block_id, next_block_id, std::move(proof),
                               promise.wrap([](td::Unit) { return startup_catchup::SuccessorVerdict::Verified; }));
}

std::optional<CatchainSeqno> ValidatorManagerImpl::startup_orphan_current_catchain_seqno(ShardIdFull shard) {
  if (last_masterchain_state_.is_null()) {
    return std::nullopt;
  }
  // The cleanup oracle's semantics, on the final startup state.
  auto cc = last_masterchain_state_->get_shard_cc_seqno(shard);
  if (cc == std::numeric_limits<CatchainSeqno>::max()) {
    return std::nullopt;
  }
  return cc;
}

void ValidatorManagerImpl::startup_orphan_read_record(
    ValidatorSessionId session, td::Promise<std::optional<consensus::PendingValidatorConsensusDbCleanup>> promise) {
  td::actor::send_closure(db_, &Db::get_pending_validator_consensus_db_cleanup_record, session, std::move(promise));
}

void ValidatorManagerImpl::startup_orphan_persist(std::vector<ValidatorSessionId> destroyed,
                                                  std::vector<consensus::PendingValidatorConsensusDbCleanup> records,
                                                  td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::persist_validator_retirement, std::move(destroyed), std::move(records),
                          std::move(promise));
}

void ValidatorManagerImpl::startup_orphan_point_read(
    td::uint64 token, consensus::StartupOrphanCandidate candidate,
    td::Result<std::optional<consensus::PendingValidatorConsensusDbCleanup>> record) {
  consensus::handle_startup_orphan_point_read(this, actor_id(this), token, std::move(candidate), std::move(record));
}

void ValidatorManagerImpl::startup_orphan_persisted(td::uint64 token,
                                                    std::vector<std::pair<ValidatorSessionId, td::uint64>> retired,
                                                    td::Result<td::Unit> result) {
  consensus::handle_startup_orphans_persisted(this, token, std::move(retired), std::move(result));
}

void ValidatorManagerImpl::startup_orphan_reconcile_finished(consensus::StartupOrphanSummary summary) {
  startup_reconciled_ = true;
  finish_prestart_completion();
}

td::actor::Task<> ValidatorManagerImpl::start_up_advance_mc() {
  while (last_masterchain_block_handle_->inited_next()) {
    auto next_handle = co_await td::actor::ask(actor_id(this), &ValidatorManager::get_block_handle,
                                               last_masterchain_block_handle_->one_next(true), true);
    if (!next_handle->is_applied()) {
      break;
    }
    auto data = co_await td::actor::ask(actor_id(this), &ValidatorManager::get_block_data, next_handle);
    auto block = CO_TRY(create_block(next_handle->id(), std::move(data)));
    auto [task, promise] = td::actor::StartedTask<>::make_bridge();
    run_apply_block_query(next_handle->id(), block, next_handle->id(), actor_id(this), td::Timestamp::in(10.0),
                          std::move(promise));
    co_await std::move(task);
    VLOG(VALIDATOR_INFO) << "Initial advancing mc to seqno " << next_handle->id().seqno();
  }
  co_return td::Unit{};
}

void ValidatorManagerImpl::applied_hardfork() {
  begin_prestart_sync();
}

bool ValidatorManagerImpl::out_of_sync() {
  // The legacy checks in their legacy order (startup-catchup.h). Inside the startup
  // catch-up mode the stale-validator short-circuit reports out of sync, so import
  // continues until the 80-second rule holds; every other answer is unchanged.
  auto reason = classify_startup_sync();
  if (reason == startup_catchup::SyncReason::StaleNonValidator) {
    LOG(INFO) << "groups=" << validator_groups_.size() << " seqno=" << last_known_key_block_handle_->id().seqno()
              << " our_seqno=" << last_masterchain_seqno_;
  }
  return startup_catchup::out_of_sync_value(reason, startup_catchup_.active());
}

void ValidatorManagerImpl::update_liteserver_readiness_after_archive_stall() {
  if (liteserver_waiting_after_archive_stall_ && classify_startup_sync() == startup_catchup::SyncReason::Fresh) {
    liteserver_waiting_after_archive_stall_ = false;
  }
}

void ValidatorManagerImpl::update_validator_groups_hold_after_archive_stall() {
  if (!validator_groups_waiting_after_archive_stall_) {
    return;
  }
  if (last_known_key_block_handle_ && last_masterchain_seqno_ < last_known_key_block_handle_->id().seqno()) {
    return;
  }
  validator_groups_waiting_after_archive_stall_ = false;
  LOG(WARNING) << "validator groups not held after the archive stall: masterchain "
               << last_masterchain_block_id_.to_str() << " is not behind the last known key block";
}

void ValidatorManagerImpl::prestart_sync() {
  download_next_archive();
}

void ValidatorManagerImpl::download_next_archive() {
  if (!out_of_sync()) {
    finish_prestart_sync();
    return;
  }

  const auto shard_client_seqno = shard_client_handle_->id().seqno();
  if (legacy_archive_loop_.should_stop(last_masterchain_seqno_, shard_client_seqno, td::Time::now())) {
    // The normal path takes over: the full node fetches next masterchain blocks and
    // the shard client follows, so a node that can reach peers keeps advancing.
    LOG(WARNING) << "startup archive import stopped: " << legacy_archive_loop_.stalls() << " consecutive attempts in "
                 << static_cast<td::int64>(legacy_archive_loop_.stalled_for(td::Time::now()))
                 << "s made no progress; masterchain " << last_masterchain_block_id_.to_str() << ", shard client "
                 << shard_client_seqno << ". Continuing on the next-block path";
    liteserver_waiting_after_archive_stall_ = true;
    // Groups built from this state would use an outdated validator set when a newer
    // key block is known; a node that is only stale is not held.
    validator_groups_waiting_after_archive_stall_ = true;
    update_validator_groups_hold_after_archive_stall();
    if (validator_groups_waiting_after_archive_stall_) {
      LOG(WARNING) << "validator groups held until the masterchain reaches the last known key block "
                   << last_known_key_block_handle_->id().to_str();
    }
    finish_prestart_sync();
    return;
  }

  auto seqno = std::min(last_masterchain_seqno_, shard_client_seqno);
  std::vector<std::string> to_import_files;
  auto it = to_import_.upper_bound(seqno + 1);
  if (it != to_import_.begin()) {
    --it;
    to_import_files = std::move(it->second);
    it->second.clear();
  }
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::Unit> R) {
    if (R.is_error()) {
      LOG(INFO) << "failed to download and import archive slice: " << R.error();
      delay_action([SelfId]() { td::actor::send_closure(SelfId, &ValidatorManagerImpl::download_next_archive); },
                   td::Timestamp::in(startup_catchup::kRetryDelaySeconds));
    } else {
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::download_next_archive);
    }
  });
  run_legacy_archive_attempt(seqno, std::move(to_import_files), std::move(P));
}

void ValidatorManagerImpl::run_legacy_archive_attempt(BlockSeqno seqno, std::vector<std::string> to_import_files,
                                                      td::Promise<td::Unit> promise) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<std::pair<BlockSeqno, BlockSeqno>> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::checked_archive_slice, R.ok().first, R.ok().second,
                                  std::move(promise));
        }
      });
  if (to_import_files.empty()) {
    td::actor::create_actor<ArchiveImporter>(PSTRING() << "archiveimport." << seqno, db_root_, last_masterchain_state_,
                                             seqno, opts_, actor_id(this), std::move(to_import_files), std::move(P))
        .release();
  } else {
    td::actor::create_actor<ArchiveImporterLocal>(PSTRING() << "archiveimport." << seqno, db_root_,
                                                  last_masterchain_state_, seqno, opts_, actor_id(this), db_.get(),
                                                  std::move(to_import_files), std::move(P))
        .release();
  }
}

void ValidatorManagerImpl::checked_archive_slice(BlockSeqno new_last_mc_seqno, BlockSeqno new_shard_client_seqno,
                                                 td::Promise<td::Unit> promise) {
  LOG(INFO) << "checked downloaded archive slice: mc_top_seqno=" << new_last_mc_seqno
            << " shard_top_seqno_=" << new_shard_client_seqno;
  CHECK(new_last_mc_seqno <= last_masterchain_seqno_);
  CHECK(new_shard_client_seqno <= last_masterchain_seqno_);

  BlockIdExt shard_client_block_id;
  CHECK(last_masterchain_state_->get_old_mc_block_id(new_shard_client_seqno, shard_client_block_id));

  auto P = td::PromiseCreator::lambda(
      [db = db_.get(), client = shard_client_.get(), promise = std::move(promise)](td::Result<BlockHandle> R) mutable {
        R.ensure();
        auto handle = R.move_as_ok();
        auto P = td::PromiseCreator::lambda([client, handle,
                                             promise = std::move(promise)](td::Result<td::Ref<ShardState>> R) mutable {
          auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::Unit> R) mutable {
            R.ensure();
            promise.set_value(td::Unit());
          });
          td::actor::send_closure(client, &ShardClient::force_update_shard_client_ex, std::move(handle),
                                  td::Ref<MasterchainState>{R.move_as_ok()}, std::move(P));
        });
        td::actor::send_closure(db, &Db::get_block_state, std::move(handle), std::move(P));
      });
  get_block_handle(shard_client_block_id, true, std::move(P));
}

void ValidatorManagerImpl::finish_prestart_sync() {
  to_import_.clear();
  archive_prefetch_.clear();
  shard_prefetch_.clear();
  completed_prestart_sync();
}

void ValidatorManagerImpl::completed_prestart_sync() {
  if (prestart_completion_started_) {
    LOG(ERROR) << "prestart sync completed a second time; ignoring it";
    return;
  }
  prestart_completion_started_ = true;
  // The mode has ended on every path here; this only guards the order.
  end_startup_catchup(startup_catchup::ExitReason::NotEntered);
  // After all startup advancement and with groups reconciled on the final state,
  // before the shard client starts: record the session directories nothing will
  // ever reopen.
  consensus::begin_startup_orphan_reconcile(this, actor_id(this), db_root_);
}

void ValidatorManagerImpl::start_shard_client() {
  td::actor::send_closure(shard_client_, &ShardClient::start);
}

void ValidatorManagerImpl::finish_prestart_completion() {
  prestart_finished_ = true;
  start_shard_client();

  send_peek_key_block_request();

  LOG(WARNING) << "initial read complete: " << last_masterchain_block_handle_->id() << " "
               << last_masterchain_block_id_;
  callback_->initial_read_complete(last_masterchain_block_handle_);
}

void ValidatorManagerImpl::new_masterchain_block() {
  if (last_masterchain_seqno_ > 0 && last_masterchain_block_handle_->is_key_block()) {
    last_key_block_handle_ = last_masterchain_block_handle_;
    if (last_key_block_handle_->id().seqno() > last_known_key_block_handle_->id().seqno()) {
      last_known_key_block_handle_ = last_key_block_handle_;
      callback_->new_key_block(last_key_block_handle_);
    }
    if (!serializer_.empty()) {
      td::actor::send_closure(serializer_, &AsyncStateSerializer::update_last_known_key_block,
                              last_key_block_handle_->id(), last_key_block_handle_->unix_time());
    }
  }

  update_liteserver_readiness_after_archive_stall();
  // Before the group update, so the block that reaches the key block builds the groups.
  update_validator_groups_hold_after_archive_stall();
  update_shard_overlays();
  update_shards();
  update_shard_blocks();

  if (!shard_client_.empty()) {
    td::actor::send_closure(shard_client_, &ShardClient::new_masterchain_block_notification);
  }

  for (const auto &[_, validator_group] : validator_groups_) {
    auto shard_config = last_masterchain_state_->get_shard_from_config(validator_group.shard);
    if (!shard_config.is_null()) {
      td::actor::send_closure(validator_group.actor, &IValidatorGroup::notify_mc_finalized,
                              shard_config->top_block_id());
    }
  }
  for (const auto &[_, observer_group] : observer_groups_) {
    auto shard_config = last_masterchain_state_->get_shard_from_config(observer_group.shard);
    if (!shard_config.is_null()) {
      td::actor::send_closure(observer_group.actor, &IValidatorGroup::notify_mc_finalized,
                              shard_config->top_block_id());
    }
  }

  if (validating_masterchain() || !collator_nodes_.empty()) {
    std::set<ShardIdFull> collating_shards;
    if (validating_masterchain()) {
      collating_shards.emplace(masterchainId);
    }
    for (const auto &collator : collator_nodes_) {
      collating_shards.insert(collator.second.shards.begin(), collator.second.shards.end());
    }
    if (!collating_shards.empty()) {
      if (out_msg_queue_importer_.empty()) {
        out_msg_queue_importer_ = td::actor::create_actor<OutMsgQueueImporter>("outmsgqueueimporter", actor_id(this),
                                                                               opts_, last_masterchain_state_);
      }
      td::actor::send_closure(out_msg_queue_importer_, &OutMsgQueueImporter::new_masterchain_block_notification,
                              last_masterchain_state_, std::move(collating_shards));
    }
  }
  for (auto &c : collator_nodes_) {
    td::actor::send_closure(c.second.actor, &CollatorNode::new_masterchain_block_notification, last_masterchain_state_);
  }
  if (!shard_block_verifier_.empty()) {
    td::actor::send_closure(shard_block_verifier_, &ShardBlockVerifier::update_masterchain_state,
                            last_masterchain_state_);
  }
  for (auto &[_, actor] : shard_block_retainers_) {
    td::actor::send_closure(actor, &ShardBlockRetainer::update_masterchain_state, last_masterchain_state_);
  }
  td::actor::send_closure(ext_message_pool_, &ExtMessagePool::update_last_masterchain_state, last_masterchain_state_);
  update_registry_watcher();
  if (last_masterchain_seqno_ % 1024 == 0) {
    LOG(WARNING) << "applied masterchain block " << last_masterchain_block_id_.to_str();
  } else {
    LOG(DEBUG) << "applied masterchain block " << last_masterchain_block_id_.to_str();
  }
}

void ValidatorManagerImpl::create_registry_watcher() {
  if (registry_watcher_.empty()) {
    RegistryReadOptions options;
    options.allow_private = opts_->get_registry_allow_private();
    registry_states_ = std::make_shared<RegistryWatcher::States>();
    registry_watcher_ =
        td::actor::create_actor<RegistryWatcher>("registrywatcher", std::move(options), registry_states_);
  }
}

void ValidatorManagerImpl::set_registry_local(RegistryLocal local) {
  create_registry_watcher();
  td::actor::send_closure(registry_watcher_, &RegistryWatcher::set_local, std::move(local));
}

void ValidatorManagerImpl::get_registry_report(td::Promise<RegistryReport> promise) {
  create_registry_watcher();
  td::actor::send_closure(registry_watcher_, &RegistryWatcher::get_report, std::move(promise));
}

void ValidatorManagerImpl::update_registry_watcher() {
  create_registry_watcher();
  registry_dial_only_ = registry_catching_up();
  if (registry_states_->put(RegistryWatcher::State{last_masterchain_state_->root_cell(), last_masterchain_block_id_,
                                                   last_masterchain_state_->get_unix_time(), *registry_dial_only_})) {
    td::actor::send_closure(registry_watcher_, &RegistryWatcher::state_changed);
  }
}

void ValidatorManagerImpl::get_registry_snapshot(td::Promise<std::shared_ptr<const RegistrySnapshot>> promise) {
  create_registry_watcher();
  td::actor::send_closure(registry_watcher_, &RegistryWatcher::get_snapshot, std::move(promise));
}

bool ValidatorManagerImpl::registry_catching_up() {
  // Startup sets both before it applies a block. The registry must not be what depends on that order:
  // a manager that has no block of the shard client yet is not in sync.
  if (!shard_client_handle_ || !last_known_key_block_handle_) {
    return true;
  }
  return registry_catch_up_.dial_only(classify_startup_sync(), startup_catchup_.active(), last_masterchain_seqno_,
                                      last_known_key_block_handle_->id().seqno(), td::Timestamp::now());
}

void ValidatorManagerImpl::check_registry_catch_up() {
  if (registry_dial_only_ && registry_catching_up() != *registry_dial_only_) {
    update_registry_watcher();
  }
}

void ValidatorManagerImpl::update_shard_overlays() {
  CHECK(last_masterchain_state_.not_null());
  std::set<ShardIdFull> shards_to_monitor;
  shards_to_monitor.insert(ShardIdFull{masterchainId});
  std::set<WorkchainId> workchains;
  for (const auto &shard : last_masterchain_state_->get_shards()) {
    workchains.insert(shard->shard().workchain);
    if (opts_->need_monitor(shard->shard(), last_masterchain_state_)) {
      shards_to_monitor.insert(shard->shard());
    }
  }
  for (const auto &[wc, desc] : last_masterchain_state_->get_workchain_list()) {
    if (!workchains.count(wc) && desc->active &&
        opts_->need_monitor(ShardIdFull{wc, shardIdAll}, last_masterchain_state_)) {
      shards_to_monitor.insert(ShardIdFull{wc, shardIdAll});
    }
  }
  callback_->on_new_masterchain_block(last_masterchain_state_, std::move(shards_to_monitor));
}

void ValidatorManagerImpl::update_shards() {
  // An admission the ledger decides before this block is recorded is a fence while its
  // history is pending, never an admission, so the order of the two only ever errs towards
  // fencing.
  record_signing_fence_blocks();
  note_signing_started_workchains();
  if ((last_masterchain_state_->rotated_all_shards() || last_masterchain_seqno_ == 0) &&
      opts_->get_last_fork_masterchain_seqno() <= last_masterchain_seqno_) {
    allow_validate_ = true;
  }
  auto config_holder = last_masterchain_state_->get_config_holder();
  auto launch_config = config_holder.is_error()
                           ? config_holder.move_as_error_prefix("failed to extract launch resource configuration: ")
                           : config_holder.ok()->validate_pq_launch_resource_config();
  if (launch_config.is_error()) {
    LOG(ERROR) << "refusing validator and observer groups for an unsafe launch resource configuration: "
               << launch_config;
    allow_validate_ = false;
  }
  check_signing_capacity_at_start();
  auto exp_vec = last_masterchain_state_->get_shards();
  auto config = last_masterchain_state_->get_consensus_config();
  consensus::ValidatorSessionOptions opts{config};
  auto opts_hash = block::validator_session_options_hash(config);
  const auto global_id = last_masterchain_state_->get_global_id();

  std::map<ShardIdFull, std::vector<BlockIdExt>> new_shards;
  std::set<ShardIdFull> future_shards;

  auto cur_time = static_cast<UnixTime>(td::Clocks::system());

  for (auto &v : exp_vec) {
    auto shard = v->shard();
    if (v->before_split()) {
      CHECK(!v->before_merge());
      ShardIdFull l_shard{shard.workchain, shard_child(shard.shard, true)};
      ShardIdFull r_shard{shard.workchain, shard_child(shard.shard, false)};
      new_shards.emplace(l_shard, std::vector<BlockIdExt>{v->top_block_id()});
      new_shards.emplace(r_shard, std::vector<BlockIdExt>{v->top_block_id()});
    } else if (v->before_merge()) {
      ShardIdFull p_shard{shard.workchain, shard_parent(shard.shard)};
      auto it = new_shards.find(p_shard);
      if (it == new_shards.end()) {
        new_shards.emplace(p_shard, std::vector<BlockIdExt>(2));
      }

      bool left = shard_child(p_shard.shard, true) == shard.shard;
      new_shards[p_shard][left ? 0 : 1] = v->top_block_id();
    } else {
      new_shards.emplace(shard, std::vector<BlockIdExt>{v->top_block_id()});
    }
    switch (v->fsm_state()) {
      case McShardHash::FsmState::fsm_none: {
        future_shards.insert(shard);
        break;
      }
      case McShardHash::FsmState::fsm_split: {
        if (v->fsm_utime() < cur_time + 60) {
          ShardIdFull l_shard{shard.workchain, shard_child(shard.shard, true)};
          ShardIdFull r_shard{shard.workchain, shard_child(shard.shard, false)};
          future_shards.insert(l_shard);
          future_shards.insert(r_shard);
        } else {
          future_shards.insert(shard);
        }
        break;
      }
      case McShardHash::FsmState::fsm_merge: {
        if (v->fsm_utime() < cur_time + 60) {
          ShardIdFull p_shard{shard.workchain, shard_parent(shard.shard)};
          future_shards.insert(p_shard);
        } else {
          future_shards.insert(shard);
        }
        break;
      }
      default:
        LOG(FATAL) << "state=" << static_cast<td::uint32>(v->fsm_state());
    }
  }

  new_shards.emplace(ShardIdFull{masterchainId, shardIdAll}, std::vector<BlockIdExt>{last_masterchain_block_id_});
  future_shards.insert(ShardIdFull{masterchainId, shardIdAll});

  VLOG(VALIDATOR_DEBUG) << "total shards=" << new_shards.size() << " config shards=" << exp_vec.size();

  std::map<ValidatorSessionId, ValidatorGroupEntry> new_validator_groups;

  bool force_recover = false;
  {
    auto val_set = last_masterchain_state_->get_validator_set(ShardIdFull{masterchainId});
    auto r = opts_->check_unsafe_catchain_rotate(last_masterchain_seqno_, val_set->get_catchain_seqno());
    force_recover = r > 0;
  }

  BlockSeqno key_seqno = last_key_block_handle_->id().seqno();

  auto get_or_make_next_group = [&](ShardIdFull shard, ValidatorSessionId id, td::Ref<block::ValidatorSet> val_set,
                                    const NewConsensusConfig &simplex_config) {
    CHECK(!validator_groups_.contains(id) && !new_validator_groups.contains(id));
    CHECK(!destroyed_validator_sessions_.contains(id));
    // Construction opens the consensus database: gated like selection.
    if (!validator_groups_permitted()) {
      return next_validator_groups_.end();
    }
    if (auto it = next_validator_groups_.find(id); it != next_validator_groups_.end()) {
      return it;
    }

    // Fence against a checkpoint-bound cleanup delete in flight for this exact
    // session: do not reopen its directory until the delete completes (it will be
    // retried on a later masterchain block). This is a secondary guard -- the
    // eligibility check already refuses to delete a live/recreatable session -- and
    // it cannot fire when cleanup is disabled (nothing is ever in flight then).
    if (validator_cleanup_manager_.is_delete_in_flight(id)) {
      LOG(WARNING) << "deferring validator group creation for " << id << ": a consensus-DB cleanup delete is in flight";
      return next_validator_groups_.end();
    }

    auto G = create_validator_group(id, shard, val_set, key_seqno, simplex_config, opts, started_);
    if (G.empty()) {
      // create_validator_group fails closed (and logs) when the consensus
      // config is missing or unreadable. Do not materialize a group entry for
      // it: an empty actor stored here would abort the process the moment any
      // caller sends it a message. Signal "no group" to the caller instead.
      return next_validator_groups_.end();
    }
    ValidatorGroupEntry entry{
        .actor = std::move(G),
        .shard = shard,
        .started = false,
        .cc_seqno = val_set->get_catchain_seqno(),
    };
    LOG(INFO) << "Created " << entry.name() << ":" << id;
    // A (new or reopened) group for this session is born: advance its incarnation
    // and drop any pending cleanup record -- the directory is now owned by a live
    // group again, so it is no longer a deletion target. Creation was deferred
    // above while a delete for this session was in flight (is_delete_in_flight).
    validator_cleanup_manager_.on_group_created(id);
    auto [it, success] = next_validator_groups_.emplace(id, std::move(entry));
    CHECK(success);
    return it;
  };

  active_validator_groups_master_ = active_validator_groups_shard_ = 0;
  adnl::AdnlNodeIdShort mc_validator_adnl_id = adnl::AdnlNodeIdShort::zero();
  // Validator groups, current and tentative, are selected, built and started only
  // while permitted (not during startup catch-up). Everything else below still runs.
  const bool validate_now = allow_validate_ && validator_groups_permitted();
  if (validate_now) {
    for (auto &desc : new_shards) {
      auto shard = desc.first;
      if (force_recover && !desc.first.is_masterchain()) {
        continue;
      }
      auto prev = desc.second;
      for (auto &p : prev) {
        CHECK(p.is_valid());
      }
      auto val_set = last_masterchain_state_->get_validator_set(shard);
      auto x = val_set->export_vector();

      auto validator_id = get_validator_id(shard, val_set);

      if (!validator_id.is_zero()) {
        auto selected_config = last_masterchain_state_->get_selected_new_consensus_config(shard.workchain);
        if (!selected_config || !selected_config.value().config.protocol_version_supported()) {
          LOG(ERROR) << "refusing to create validator group for " << shard.to_str()
                     << ": consensus config is missing or its protocol version is not supported by this build; "
                        "validation for this shard is disabled until the node is upgraded or the config is fixed";
          continue;
        }
        // A local recovery tag is not part of the chain-derived PQ signing
        // session. The old path hashed it into val_group_id, then handed that
        // ID to Bridge as bus->session_id; trusted validation then logged a
        // carried-session mismatch against the chain-derived ID. Do not
        // create an active group until storage incarnation and
        // consensus identity have been safely split, including old DB votes.
        if (auto rotation_tag =
                opts_->check_unsafe_catchain_rotate(last_masterchain_seqno_, val_set->get_catchain_seqno());
            rotation_tag != 0) {
          LOG(ERROR) << "refusing to create PQ Simplex validator group for " << shard.to_str()
                     << ": --unsafe-catchain-rotate=" << rotation_tag
                     << " cannot alter the canonical PQ ValidatorSessionId";
          continue;
        }
        ++(shard.is_masterchain() ? active_validator_groups_master_ : active_validator_groups_shard_);
        auto val_group_id =
            block::derive_validator_session_identity(block::ValidatorSessionIdentityInput{
                                                         .global_id = global_id,
                                                         .validator_options_hash = opts_hash,
                                                         .simplex_config_cell_hash = selected_config.value().cell_hash,
                                                         .shard = shard,
                                                         .catchain_seqno = val_set->get_catchain_seqno(),
                                                         .validators = val_set->export_vector(),
                                                         .vertical_seqno = opts_->get_maximal_vertical_seqno(),
                                                         .last_key_block_seqno = key_seqno,
                                                         .new_catchain_ids = opts.new_catchain_ids,
                                                     })
                .session_id;
        if (destroyed_validator_sessions_.contains(val_group_id)) {
          continue;
        }

        auto find_or_create_validator_group = [&] {
          if (auto it = validator_groups_.find(val_group_id); it != validator_groups_.end()) {
            auto &entry = new_validator_groups[val_group_id] = std::move(it->second);
            validator_groups_.erase(it);
            return &entry;
          } else {
            auto it2 = get_or_make_next_group(shard, val_group_id, val_set, selected_config.value().config);
            if (it2 == next_validator_groups_.end()) {
              return static_cast<ValidatorGroupEntry *>(nullptr);
            }
            auto &entry = new_validator_groups[val_group_id] = std::move(it2->second);
            next_validator_groups_.erase(it2);
            return &entry;
          }
        };
        auto entry = find_or_create_validator_group();
        if (entry == nullptr) {
          // Consensus config unreadable for this shard (logged in
          // create_validator_group). Do not run a group; stay a full node for
          // this shard rather than crashing or running the wrong protocol.
          --(shard.is_masterchain() ? active_validator_groups_master_ : active_validator_groups_shard_);
          continue;
        }

        if (!entry->started) {
          LOG(INFO) << "Started " << entry->name() << ":" << val_group_id;
          td::actor::send_closure(entry->actor, &IValidatorGroup::start, prev, last_masterchain_block_id_);
          entry->started = true;
        }

        if (shard.is_masterchain()) {
          mc_validator_adnl_id =
              adnl::AdnlNodeIdShort{block::validator_adnl_identity(*val_set->get_validator(validator_id))};
        }
      }
    }
  }
  if (validate_now) {
    for (auto &shard : future_shards) {
      auto val_set = last_masterchain_state_->get_next_validator_set(shard);
      if (val_set.is_null()) {
        continue;
      }

      auto validator_id = get_validator_id(shard, val_set);
      if (!validator_id.is_zero()) {
        auto selected_config = last_masterchain_state_->get_selected_new_consensus_config(shard.workchain);
        if (!selected_config || !selected_config.value().config.protocol_version_supported()) {
          LOG(ERROR) << "refusing to create future validator group for " << shard.to_str()
                     << ": consensus config is missing or its protocol version is not supported by this build";
          continue;
        }
        auto val_group_id =
            block::derive_validator_session_identity(block::ValidatorSessionIdentityInput{
                                                         .global_id = global_id,
                                                         .validator_options_hash = opts_hash,
                                                         .simplex_config_cell_hash = selected_config.value().cell_hash,
                                                         .shard = shard,
                                                         .catchain_seqno = val_set->get_catchain_seqno(),
                                                         .validators = val_set->export_vector(),
                                                         .vertical_seqno = opts_->get_maximal_vertical_seqno(),
                                                         .last_key_block_seqno = key_seqno,
                                                         .new_catchain_ids = opts.new_catchain_ids,
                                                     })
                .session_id;
        if (destroyed_validator_sessions_.contains(val_group_id)) {
          continue;
        }
        get_or_make_next_group(shard, val_group_id, val_set, selected_config.value().config);
        if (shard.is_masterchain() && mc_validator_adnl_id.is_zero()) {
          mc_validator_adnl_id =
              adnl::AdnlNodeIdShort{block::validator_adnl_identity(*val_set->get_validator(validator_id))};
        }
      }
    }
  }

  std::map<ObserverGroupId, ValidatorGroupEntry> new_observer_groups;
  if (allow_validate_ && observer_groups_permitted()) {
    for (const auto &[shard, prev] : new_shards) {
      auto selected_config = last_masterchain_state_->get_selected_new_consensus_config(shard.workchain);
      if (!selected_config || !selected_config.value().config.protocol_version_supported()) {
        // Missing config, or a protocol version newer than this build supports:
        // skip the observer group rather than aborting in the version check.
        continue;
      }
      auto config = selected_config.value().config;
      const auto enable_block_sync = config.enable_block_sync();
      const auto observers_in_private_overlay = config.observers_in_private_overlay();
      auto record_observer_diagnostics = [&](std::optional<std::size_t> candidate_count) {
        auto state = std::make_tuple(enable_block_sync, observers_in_private_overlay, candidate_count);
        auto it = observer_group_diagnostic_states_.find(shard);
        if (it != observer_group_diagnostic_states_.end() && it->second == state) {
          return;
        }
        observer_group_diagnostic_states_.insert_or_assign(shard, state);
        LOG(INFO) << "Observer group policy for " << shard.to_str() << ": enable_block_sync=" << enable_block_sync
                  << ", observers_in_private_overlay=" << observers_in_private_overlay;
        if (candidate_count) {
          LOG(INFO) << "Observer group candidates for " << shard.to_str()
                    << ": get_observer_adnl_ids size=" << *candidate_count;
        }
      };
      if (!enable_block_sync && !observers_in_private_overlay) {
        record_observer_diagnostics(std::nullopt);
        continue;
      }
      auto val_set = last_masterchain_state_->get_validator_set(shard);
      if (val_set.is_null()) {
        continue;
      }
      auto observer_adnl_ids = get_observer_adnl_ids(val_set);
      record_observer_diagnostics(observer_adnl_ids.size());
      // An observer verifies peers with the same post-quantum keys a validator does, so a
      // set it could not verify must not get an observer group either. Decided here, before
      // any actor is created, for the same reason as the validator path.
      if (auto usable = block::validate_simplex_pq_validator_set(*val_set); usable.is_error()) {
        LOG(ERROR) << "refusing to create observer groups for " << shard.to_str() << ": " << usable.move_as_error();
        continue;
      }
      auto session_id =
          block::derive_validator_session_identity(block::ValidatorSessionIdentityInput{
                                                       .global_id = global_id,
                                                       .validator_options_hash = opts_hash,
                                                       .simplex_config_cell_hash = selected_config.value().cell_hash,
                                                       .shard = shard,
                                                       .catchain_seqno = val_set->get_catchain_seqno(),
                                                       .validators = val_set->export_vector(),
                                                       .vertical_seqno = opts_->get_maximal_vertical_seqno(),
                                                       .last_key_block_seqno = key_seqno,
                                                       .new_catchain_ids = opts.new_catchain_ids,
                                                   })
              .session_id;
      for (auto local_adnl_id : observer_adnl_ids) {
        ObserverGroupId observer_id{session_id, local_adnl_id};
        ValidatorGroupEntry entry;
        if (auto it = observer_groups_.find(observer_id); it != observer_groups_.end()) {
          entry = std::move(it->second);
          observer_groups_.erase(it);
        } else {
          entry = ValidatorGroupEntry{
              .actor = create_observer_group(session_id, shard, local_adnl_id, val_set, config),
              .shard = shard,
              .started = false,
              .cc_seqno = val_set->get_catchain_seqno(),
          };
          if (entry.actor.empty()) {
            continue;
          }
          LOG(INFO) << "Created observer group " << shard.to_str() << "." << entry.cc_seqno << " at " << local_adnl_id;
        }
        if (!entry.started) {
          LOG(INFO) << "Started observer group " << shard.to_str() << "." << entry.cc_seqno << " at " << local_adnl_id;
          td::actor::send_closure(entry.actor, &IValidatorGroup::start, prev, last_masterchain_block_id_);
          entry.started = true;
        }
        new_observer_groups.emplace(observer_id, std::move(entry));
      }
    }
  }
  // Observer groups: their consensus DB carries no votes, so a premature delete
  // is only a harmless re-sync -- but their directories are never covered by the
  // destroyed-session set, so without a cleanup queue they leak on crash. Queue
  // their exact directory names (persisted below before they are destroyed) and
  // defer the destroy.
  std::vector<td::actor::ActorId<IValidatorGroup>> observer_actors;
  std::vector<std::string> observer_dirs;
  for (auto &[observer_id, entry] : observer_groups_) {
    LOG(INFO) << "Destroying observer group " << entry.shard.to_str() << "." << entry.cc_seqno << " at "
              << observer_id.second;
    // Suffix must match bridge.cpp's create_bridge_observer exactly.
    observer_dirs.push_back(consensus::consensus_db_dir_name(
        entry.shard, entry.cc_seqno, observer_id.first, PSTRING() << ".observer." << observer_id.second.pubkey_hash()));
    observer_actors.push_back(entry.actor.release());
  }
  observer_groups_ = std::move(new_observer_groups);

  // Validator/tentative groups: retired by CLOSING (stop bus + close DB) without
  // deleting the directory, and recorded as a durable cleanup record. The record
  // is the delete authority; physical deletion happens later only under a
  // checkpoint-bound eligibility check (the cleanup tick), never
  // here -- so a session that could still be recreated can never lose its
  // consensus state at retirement.
  // The destroyed-session fence still guards recreation, as before.
  std::vector<std::pair<td::actor::ActorId<IValidatorGroup>, td::uint64>> to_close;
  std::vector<consensus::PendingValidatorConsensusDbCleanup> retirement_records;
  // Build the durable cleanup record, register the retirement with the cleanup
  // adapter (capturing this incarnation's generation), and return the generation
  // so the closing actor can report it back in consensus_db_closed.
  auto record_retirement = [&](ValidatorSessionId id, ShardIdFull shard, CatchainSeqno cc_seqno) -> td::uint64 {
    auto record = consensus::make_validator_cleanup_record(id, shard, cc_seqno, last_masterchain_block_id_);
    retirement_records.push_back(record);
    return validator_cleanup_manager_.on_group_retired(std::move(record));
  };
  for (auto &[id, group] : validator_groups_) {
    LOG(INFO) << "Retiring active " << group.name() << ":" << id << " (close without delete)";
    auto generation = record_retirement(id, group.shard, group.cc_seqno);
    to_close.emplace_back(group.actor.release(), generation);
    destroyed_validator_sessions_.insert(id);
  }
  validator_groups_ = std::move(new_validator_groups);

  struct CleanupEntry {
    ValidatorSessionId id;
    std::string reason;
  };

  std::vector<CleanupEntry> ids_to_remove;
  for (auto &[id, tentative_group] : next_validator_groups_) {
    for (auto &[active_id, active_group] : validator_groups_) {
      if (active_group.shard.workchain != tentative_group.shard.workchain) {
        continue;
      }

      bool shards_equal = active_group.shard.shard == tentative_group.shard.shard;
      bool shards_related = shard_is_ancestor(active_group.shard.shard, tentative_group.shard.shard) ||
                            shard_is_ancestor(tentative_group.shard.shard, active_group.shard.shard);
      bool equal_condition = active_group.cc_seqno >= tentative_group.cc_seqno && shards_equal;
      bool related_condition = active_group.cc_seqno > tentative_group.cc_seqno && shards_related;

      if (equal_condition || related_condition) {
        ids_to_remove.push_back({
            .id = id,
            .reason = PSTRING() << active_group.name() << ":" << active_id,
        });
        break;
      }
    }
  }

  for (auto [id, reason] : ids_to_remove) {
    auto &tentative = next_validator_groups_[id];
    LOG(INFO) << "Retiring tentative " << tentative.name() << ":" << id << " because of an active " << reason
              << " (close without delete)";
    auto generation = record_retirement(id, tentative.shard, tentative.cc_seqno);
    to_close.emplace_back(tentative.actor.release(), generation);
    destroyed_validator_sessions_.insert(id);
    next_validator_groups_.erase(id);
  }
  auto close_sessions = [to_close = std::move(to_close)]() {
    for (const auto &[actor, generation] : to_close) {
      td::actor::send_closure(actor, &IValidatorGroup::close_for_retirement, generation);
    }
  };

  // Observer cleanup queue: persist the observer directories, then destroy the
  // observer actors, so a crash between the two leaves the directory queued for
  // the startup sweep (fixing the observer-orphan leak). Premature deletion is a
  // harmless re-sync, so this needs no ordering against the destroyed-session
  // set.
  bool observer_queue_changed = false;
  for (const auto &dir : observer_dirs) {
    if (pending_consensus_db_cleanup_.insert(dir).second) {
      observer_queue_changed = true;
    }
  }
  auto destroy_observers = [observer_actors = std::move(observer_actors)]() {
    for (const auto &s : observer_actors) {
      td::actor::send_closure(s, &IValidatorGroup::destroy);
    }
  };
  if (observer_queue_changed) {
    td::actor::send_closure(
        db_, &Db::update_pending_consensus_db_cleanup,
        std::vector<std::string>(pending_consensus_db_cleanup_.begin(), pending_consensus_db_cleanup_.end()),
        [destroy_observers = std::move(destroy_observers)](td::Result<td::Unit> R) mutable {
          R.ensure();
          destroy_observers();
        });
  } else {
    destroy_observers();
  }

  // Retirement persistence (both rotated and non-rotated): atomically persist the
  // destroyed-session fence together with the new cleanup records in one synced
  // batch, and only AFTER that durable write close the retiring actors. So if an
  // actor can begin closing, its cleanup intent is already on disk -- a crash
  // mid-close cannot leave a directory with no record. This writes the same fence
  // key/value the old update_destroyed_validator_sessions did, plus the records.
  td::actor::send_closure(
      db_, &Db::persist_validator_retirement,
      std::vector<ValidatorSessionId>(destroyed_validator_sessions_.begin(), destroyed_validator_sessions_.end()),
      std::move(retirement_records), [close_sessions = std::move(close_sessions)](td::Result<td::Unit> R) mutable {
        R.ensure();
        close_sessions();
      });

  // Init-block rotation is independent of retirement teardown: on an all-shards
  // rotation, advance and persist the init masterchain block, then prune the
  // fence for sessions the rotation made unrecreatable (updated_init_block).
  // Pruning the fence never erases a cleanup record -- the two lifetimes are
  // decoupled; a record is removed only once its directory is confirmed gone.
  if (last_masterchain_state_->rotated_all_shards()) {
    CHECK(last_masterchain_block_handle_->received_state());
    auto P = td::PromiseCreator::lambda(
        [SelfId = actor_id(this), block_id = last_masterchain_block_id_,
         old_destroyed_validator_sessions = destroyed_validator_sessions_](td::Result<td::Unit> R) mutable {
          R.ensure();
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::updated_init_block, block_id,
                                  std::move(old_destroyed_validator_sessions));
        });
    td::actor::send_closure(db_, &Db::update_init_masterchain_block, last_masterchain_block_id_, std::move(P));
  }
  if (!serializer_.empty()) {
    td::actor::send_closure(serializer_, &AsyncStateSerializer::auto_disable_serializer,
                            (has_local_validator_keys() || !collator_nodes_.empty()) &&
                                last_masterchain_state_->get_global_id() == 1);  // TOS mainnet only
  }
  init_shard_block_verifier(mc_validator_adnl_id);
}

void ValidatorManagerImpl::update_shard_blocks() {
  for (auto it = shard_blocks_.begin(); it != shard_blocks_.end();) {
    auto &B = it->second;
    if (!B.latest_desc->may_be_valid(last_masterchain_block_handle_, last_masterchain_state_)) {
      it = shard_blocks_.erase(it);
      continue;
    }
    if (B.ready_desc.not_null() &&
        !B.ready_desc->may_be_valid(last_masterchain_block_handle_, last_masterchain_state_)) {
      B.ready_desc = {};
    }
    ++it;
  }

  for (auto it = cached_msg_queue_to_masterchain_.begin(); it != cached_msg_queue_to_masterchain_.end();) {
    const BlockIdExt &block_id = it->first;
    auto shard = last_masterchain_state_->get_shard_from_config(block_id.shard_full(), false);
    if (shard.is_null() || shard->top_block_id().seqno() >= block_id.seqno()) {
      it = cached_msg_queue_to_masterchain_.erase(it);
      continue;
    }
    ++it;
  }
}

void ValidatorManagerImpl::updated_init_block(BlockIdExt last_rotate_block_id,
                                              std::set<ValidatorSessionId> old_destroyed_validator_sessions) {
  last_rotate_block_id_ = last_rotate_block_id;
  for (const auto &s : old_destroyed_validator_sessions) {
    destroyed_validator_sessions_.erase(s);
  }
  // The same sessions can no longer be recreated, so the decision log forgets them and its
  // floor rises to this block in one durable write.
  if (!signing_ledger_.empty() && !old_destroyed_validator_sessions.empty()) {
    std::vector<td::Bits256> sessions(old_destroyed_validator_sessions.begin(), old_destroyed_validator_sessions.end());
    for (const auto &s : old_destroyed_validator_sessions) {
      signing_admissions_.erase(s);
    }
    td::actor::ask(signing_ledger_.get(), &consensus::signing::SigningLedger::prune, std::move(sessions),
                   last_rotate_block_id)
        .detach();
  }
  if (!old_destroyed_validator_sessions.empty()) {
    td::actor::send_closure(
        db_, &Db::update_destroyed_validator_sessions,
        std::vector<ValidatorSessionId>(destroyed_validator_sessions_.begin(), destroyed_validator_sessions_.end()),
        [](td::Result<> R) { R.ensure(); });
  }
}

td::actor::ActorOwn<IValidatorGroup> ValidatorManagerImpl::create_validator_group(
    ValidatorSessionId session_id, ShardIdFull shard, td::Ref<block::ValidatorSet> validator_set, BlockSeqno key_seqno,
    NewConsensusConfig config, consensus::ValidatorSessionOptions opts, bool init_session) {
  if (!validator_groups_permitted()) {
    // Final defence; the callers are gated too. A group opens its consensus
    // database before its session starts.
    LOG(ERROR) << "refusing to create validator group for " << shard.to_str() << ": validator groups are not permitted";
    return {};
  }
  td::actor::send_closure(ext_message_pool_, &ExtMessagePool::cleanup_external_messages, shard);

  auto validator_id = get_validator_id(shard, validator_set);
  if (validator_id.is_zero()) {
    // The caller found this node a member a moment ago; membership follows custody, and a
    // consensus key that expired in between makes it a member no longer. Refuse the group
    // as for any other key this node cannot sign with.
    LOG(ERROR) << "refusing to create validator group for " << shard.to_str()
               << ": this node no longer holds an unexpired consensus key the set records for it";
    return {};
  }
  auto descr = validator_set->get_validator(validator_id);
  CHECK(descr);
  auto adnl_id = adnl::AdnlNodeIdShort{block::validator_adnl_identity(*descr)};

  const auto committee_ceiling = shard.is_masterchain() ? tos::pq::launch_limits::max_masterchain_committee
                                                        : tos::pq::launch_limits::max_shard_committee;
  const auto committee_size = validator_set->export_vector().size();
  if (committee_size > committee_ceiling) {
    LOG(ERROR) << "refusing to create validator group for " << shard.to_str() << ": committee has " << committee_size
               << " members, above launch ceiling " << committee_ceiling;
    return {};
  }

  if (!config.protocol_version_supported()) {
    // Fail closed. A missing or unrecognized consensus config (absent
    // parameter, unpack failure, reserved flag bits), or one whose protocol
    // version is newer than this build supports, must stop this node from
    // validating the shard rather than silently selecting a different
    // consensus implementation (which would split the network between binary
    // versions) or aborting in the bridge's version check. Refusing keeps the
    // node a safe full node until it is upgraded or the config is fixed.
    LOG(ERROR) << "refusing to create validator group for " << shard.to_str()
               << ": consensus config is missing or its protocol version is not supported by this build; "
                  "validation for this shard is disabled until the node is upgraded or the config is fixed";
    return {};
  }
  // The consensus path is post-quantum only and verifies every peer with the key the set
  // records, so the whole set must be runnable. Decide that here, before a group exists:
  // if the bus discovered it asynchronously in start_up and stopped itself, this manager
  // would be left holding a group it had already marked started, which it would neither
  // run nor ever recreate.
  if (auto usable = block::validate_simplex_pq_validator_set(*validator_set); usable.is_error()) {
    LOG(ERROR) << "refusing to create validator group for " << shard.to_str() << ": " << usable.move_as_error()
               << "; validation for this shard is disabled until the set is post-quantum";
    return {};
  }

  // The consensus signer for this node, resolved once from custody: the exact post-quantum
  // key the set records for us, or nothing. If we do not custody that exact key, we must not
  // start an active group with a key we cannot sign with -- refuse and stay a full node,
  // never fall back to the network keyring.
  const tos::ValidatorId local_vid = validator_id;
  auto pq_signer = pq_custody_.get_matching_store(local_vid, *descr, pq_custody_now());
  if (pq_signer == nullptr) {
    LOG(ERROR) << "refusing to create validator group for " << shard.to_str()
               << ": this node is post-quantum validator " << local_vid.value.to_hex()
               << " but does not custody, unexpired, the exact consensus key the set records for it (key "
               << descr->key_id.value.to_hex()
               << "); validation for this shard is disabled until the key is provisioned";
    return {};
  }

  // A group exists only once its session's admission is decided, before any of its actors
  // can sign. Until then there is no group; the group update runs again when the answer
  // arrives.
  auto signing_admission = signing_admission_for(session_id, local_vid, shard, validator_set->get_catchain_seqno(),
                                                 signing_session_capacity(shard, config));
  if (signing_admission == nullptr) {
    return {};
  }

  auto current_relays = get_twostep_relay_snapshot();
  return construct_group(false, session_id, shard, [&] {
    return IValidatorGroup::create_bridge(
        PSTRING() << "valgroup" << shard.to_str(), shard, local_vid, std::move(pq_signer), session_id, validator_set,
        key_seqno, config, keyring_, adnl_, quic_, overlays_, get_all_validator_adnl_ids(), std::move(current_relays),
        db_root_, actor_id(this), get_collation_manager(adnl_id), init_session,
        opts_->check_unsafe_resync_allowed(validator_set->get_catchain_seqno()), opts_,
        opts_->need_monitor(shard, last_masterchain_state_), std::move(signing_admission));
  });
}

consensus::signing::SessionCapacity ValidatorManagerImpl::signing_session_capacity(
    ShardIdFull shard, const NewConsensusConfig &config) const {
  consensus::signing::SessionCapacity refused;
  if (last_masterchain_state_.is_null()) {
    refused.reason = "the catchain lifetime cannot be read: no masterchain state";
    return refused;
  }
  auto holder = last_masterchain_state_->get_config_holder();
  if (holder.is_error() || holder.ok().is_null()) {
    refused.reason = PSTRING() << "the catchain lifetime cannot be read: "
                               << (holder.is_error() ? holder.error().message().str() : std::string("no config"));
    return refused;
  }
  auto lifetime = holder.ok()->get_catchain_lifetime(shard.is_masterchain());
  if (lifetime.is_error()) {
    refused.reason = PSTRING() << "the catchain lifetime cannot be read: " << lifetime.error().message();
    return refused;
  }
  return consensus::signing::estimate_session_records(lifetime.ok(), config.noncritical_params.target_rate.count(),
                                                      config.slots_per_leader_window);
}

void ValidatorManagerImpl::check_signing_capacity_at_start() {
  if (signing_capacity_checked_ || last_masterchain_state_.is_null()) {
    return;
  }
  signing_capacity_checked_ = true;
  std::vector<ShardIdFull> kinds{ShardIdFull{masterchainId}};
  for (const auto &[workchain, info] : last_masterchain_state_->get_workchain_list()) {
    static_cast<void>(info);
    kinds.push_back(ShardIdFull{workchain});
  }
  for (const auto &kind : kinds) {
    auto selected = last_masterchain_state_->get_selected_new_consensus_config(kind.workchain);
    if (!selected) {
      continue;
    }
    const auto capacity = signing_session_capacity(kind, selected.value().config);
    switch (capacity.verdict) {
      case consensus::signing::CapacityVerdict::Refuse:
        LOG(ERROR) << "signing ledger: the current configuration's sessions of workchain " << kind.workchain
                   << " will be refused at admission and sign nothing: " << capacity.reason;
        break;
      case consensus::signing::CapacityVerdict::Warn:
        LOG(WARNING) << "signing ledger: the current configuration's sessions of workchain " << kind.workchain
                     << " are admitted, but " << capacity.reason;
        break;
      case consensus::signing::CapacityVerdict::Fits:
        LOG(INFO) << "signing ledger: the current configuration's sessions of workchain " << kind.workchain
                  << " are estimated at " << capacity.estimate << " decision records, within the ceiling of "
                  << consensus::signing::kMaxLogRecords;
        break;
    }
  }
}

std::shared_ptr<const consensus::signing::Admission> ValidatorManagerImpl::signing_admission_for(
    ValidatorSessionId session_id, tos::ValidatorId validator, ShardIdFull shard, CatchainSeqno cc,
    const consensus::signing::SessionCapacity &capacity) {
  if (auto it = signing_admissions_.find(session_id); it != signing_admissions_.end()) {
    return it->second;
  }
  if (capacity.verdict == consensus::signing::CapacityVerdict::Refuse) {
    // Refused before anything is recorded: the log would fill before the session ends.
    LOG(ERROR) << "signing ledger: session " << session_id.to_hex() << " of " << shard.to_str() << " catchain " << cc
               << " is refused at admission and signs nothing: " << capacity.reason;
    auto fenced = consensus::signing::Admission::fence(session_id, "refused at admission: " + capacity.reason);
    signing_admissions_[session_id] = fenced;
    return fenced;
  }
  ensure_signing_ledger(validator);
  switch (signing_floor_state_) {
    case SigningFloorState::Unknown:
      signing_floor_state_ = SigningFloorState::Requested;
      fetch_signing_floor().start().detach();
      return nullptr;
    case SigningFloorState::Requested:
    case SigningFloorState::Checking:
      return nullptr;
    case SigningFloorState::Waiting: {
      // A group may be built only from a state at or after the floor, on a chain that
      // contains it: one built from an older state could be a session the floor retired.
      CHECK(signing_floor_.has_value());
      if (signing_floor_->seqno() == 0) {
        // A floor at the zerostate (the genesis ceremony's ledger). The archive keeps no
        // seqno index entry for a zerostate, so it is checked against the zerostate this
        // node was configured with, the global configuration's identity of its chain.
        if (*signing_floor_ == opts_->zero_block_id()) {
          signing_floor_state_ = SigningFloorState::Verified;
        } else {
          LOG(ERROR) << "signing ledger: its history starts at the zerostate " << signing_floor_->to_str()
                     << ", not at this node's zerostate " << opts_->zero_block_id().to_str()
                     << "; no session will sign";
          signing_floor_state_ = SigningFloorState::Refused;
        }
        return signing_admission_for(session_id, validator, shard, cc, capacity);
      }
      if (last_masterchain_seqno_ < signing_floor_->seqno()) {
        return nullptr;
      }
      signing_floor_state_ = SigningFloorState::Checking;
      get_block_by_seqno_from_db(AccountIdPrefixFull{masterchainId, 0}, signing_floor_->seqno(),
                                 [SelfId = actor_id(this)](td::Result<ConstBlockHandle> handle) {
                                   td::actor::send_closure(SelfId, &ValidatorManagerImpl::checked_signing_floor,
                                                           std::move(handle));
                                 });
      return nullptr;
    }
    case SigningFloorState::Refused: {
      auto fenced = consensus::signing::Admission::fence(
          session_id, "this node's chain does not contain the signing ledger's floor");
      signing_admissions_[session_id] = fenced;
      return fenced;
    }
    case SigningFloorState::Verified:
      break;
  }
  if (signing_admissions_pending_.insert(session_id).second) {
    if (capacity.verdict == consensus::signing::CapacityVerdict::Warn) {
      LOG(WARNING) << "signing ledger: session " << session_id.to_hex() << " of " << shard.to_str() << " catchain "
                   << cc << " is admitted, but " << capacity.reason;
    }
    fetch_signing_admission(session_id, validator, shard, cc, signing_identity_history(validator)).start().detach();
  }
  return nullptr;
}

void ValidatorManagerImpl::ensure_signing_ledger(tos::ValidatorId validator_id) {
  if (signing_ledger_.empty()) {
    signing_ledger_ = td::actor::create_actor<consensus::signing::SigningLedger>(
        "SigningLedger", consensus::signing::ledger_dir(db_root_), consensus::signing::default_file_ops(), nullptr,
        nullptr, validator_id.value);
    // A new ledger has been told nothing yet.
    signing_started_noted_.reset();
    note_signing_started_workchains();
  }
}

double ValidatorManagerImpl::signing_custody_clock() const {
  return td::Clocks::system();
}

void ValidatorManagerImpl::signing_custody_changed(tos::ValidatorId validator_id) {
  if (pq_custody_.held_keys(validator_id).empty()) {
    if (signing_identities_.erase(validator_id) != 0) {
      LOG(INFO) << "signing ledger: validator " << validator_id.value.to_hex()
                << " is no longer held; its unknown-history record is dropped";
    }
    return;
  }
  ensure_signing_ledger(validator_id);
  // Added, rebound or re-added: what this process applied before now says nothing about
  // when the identity's earlier signer stopped.
  const auto t0 = consensus::signing::custody_time(signing_custody_clock());
  signing_identities_[validator_id] = SigningIdentity{.t0 = t0, .fence_block = std::nullopt};
  fetch_signing_history_start(validator_id, t0).start().detach();
  LOG(INFO) << "signing ledger: custody of validator " << validator_id.value.to_hex() << " from " << t0
            << "; its fence block, if it needs one, is generated at or after "
            << t0 + consensus::signing::kHistoryMarginSeconds;
}

td::actor::Task<> ValidatorManagerImpl::fetch_signing_history_start(tos::ValidatorId validator_id, td::uint64 custody) {
  auto start = co_await td::actor::ask(signing_ledger_.get(), &consensus::signing::SigningLedger::history_start,
                                       validator_id.value, custody)
                   .wrap();
  auto it = signing_identities_.find(validator_id);
  if (it == signing_identities_.end() || it->second.t0 != custody || it->second.history_ready) {
    co_return td::Unit{};
  }
  if (start.is_error()) {
    LOG(ERROR) << "signing ledger: cannot read the custody lower bound: " << start.error();
    co_return td::Unit{};
  }
  it->second.t0 = start.move_as_ok();
  it->second.history_ready = true;
  // Retain the first block applied during the read, but never offer it until the
  // persisted lower bound is known. If it is too early, the next applied block is
  // tried. Do not rescan a tip that might have been applied before this custody.
  if (it->second.fence_block) {
    if (consensus::signing::fence_block_refusal(*it->second.fence_block, it->second.t0)) {
      it->second.fence_block.reset();
    } else {
      offer_signing_fence_block(validator_id, it->second);
    }
  }
  co_return td::Unit{};
}

consensus::signing::IdentityHistory ValidatorManagerImpl::signing_identity_history(tos::ValidatorId validator_id) {
  auto it = signing_identities_.find(validator_id);
  if (it == signing_identities_.end()) {
    // Custody this manager was not told of: measured from now, which only fences more.
    it = signing_identities_
             .emplace(validator_id, SigningIdentity{.t0 = consensus::signing::custody_time(signing_custody_clock()),
                                                    .fence_block = std::nullopt})
             .first;
    fetch_signing_history_start(validator_id, it->second.t0).start().detach();
  }
  return consensus::signing::IdentityHistory{
      .t0 = it->second.t0, .fence_block = it->second.history_ready ? it->second.fence_block : std::nullopt};
}

std::vector<std::int32_t> ValidatorManagerImpl::signing_started_workchains() const {
  // The workchains the masterchain collator adds to the shard configuration of a block it
  // builds at the last masterchain block's time; a fence block must have a lineage in each.
  std::vector<std::int32_t> started;
  for (const auto &[workchain, info] : last_masterchain_state_->get_workchain_list()) {
    if (info.not_null() && info->active && info->enabled_since <= last_masterchain_block_handle_->unix_time()) {
      started.push_back(workchain);
    }
  }
  return started;
}

void ValidatorManagerImpl::note_signing_started_workchains() {
  if (signing_ledger_.empty() || last_masterchain_state_.is_null() || !last_masterchain_block_handle_) {
    return;
  }
  auto all = signing_started_workchains();
  SigningStartedNote note{consensus::signing::bounded_started_workchains(all), all.size()};
  if (signing_started_noted_ == note) {
    return;
  }
  signing_started_noted_ = std::move(note);
  if (!signing_started_in_flight_) {
    // Set before the sender first runs, so that changes applied in the same turn queue no
    // second sender.
    signing_started_in_flight_ = true;
    send_signing_started_workchains().start().detach();
  }
}

td::actor::Task<> ValidatorManagerImpl::send_signing_started_workchains() {
  // One note in flight; changes meanwhile coalesce into the latest list, sent next.
  while (!signing_ledger_.empty() && signing_started_noted_.has_value()) {
    auto sent = *signing_started_noted_;
    ++signing_started_notes_sent_;
    auto done =
        co_await td::actor::ask(signing_ledger_.get(), &consensus::signing::SigningLedger::note_started_workchains,
                                sent.workchains, sent.total)
            .wrap();
    if (done.is_error()) {
      LOG(ERROR) << "signing ledger: the started workchains could not be noted: " << done.error();
      // Sent again at the next change; until then the ledger keeps the previous list.
      signing_started_noted_.reset();
      break;
    }
    if (signing_started_noted_ == sent) {
      break;
    }
  }
  signing_started_in_flight_ = false;
  co_return td::Unit{};
}

void ValidatorManagerImpl::record_signing_fence_blocks() {
  if (last_masterchain_state_.is_null() || !last_masterchain_block_handle_) {
    return;
  }
  bool any_open = false;
  for (const auto &[_, identity] : signing_identities_) {
    any_open = any_open || !identity.fence_block.has_value();
  }
  if (!any_open) {
    return;
  }
  // The catchain counter of every shard lineage at this block, as the session derivation
  // reads it; a failure to derive one is kept as the sentinel, which no fence accepts.
  consensus::signing::FenceBlock block{
      .block = last_masterchain_block_id_, .gen_utime = last_masterchain_block_handle_->unix_time(), .lineages = {}};
  const ShardIdFull masterchain{masterchainId, shardIdAll};
  block.lineages.push_back(
      {masterchain.workchain, masterchain.shard, last_masterchain_state_->get_shard_cc_seqno(masterchain)});
  for (const auto &shard : last_masterchain_state_->get_shards()) {
    const auto id = shard->shard();
    block.lineages.push_back({id.workchain, id.shard, last_masterchain_state_->get_shard_cc_seqno(id)});
  }
  block.started_workchains = signing_started_workchains();
  for (auto &[validator_id, identity] : signing_identities_) {
    if (identity.fence_block.has_value()) {
      continue;
    }
    if (auto refused = consensus::signing::fence_block_refusal(block, identity.t0)) {
      if (block.gen_utime >= identity.t0 + consensus::signing::kHistoryMarginSeconds) {
        LOG(WARNING) << "signing ledger: block " << block.block.to_str() << " cannot be the fence block of validator "
                     << validator_id.value.to_hex() << ": " << *refused;
      }
      continue;
    }
    identity.fence_block = block;
    if (identity.history_ready) {
      offer_signing_fence_block(validator_id, identity);
    }
  }
}

void ValidatorManagerImpl::offer_signing_fence_block(tos::ValidatorId validator_id, const SigningIdentity &identity) {
  CHECK(identity.history_ready && identity.fence_block.has_value());
  const auto &block = *identity.fence_block;
  LOG(INFO) << "signing ledger: fence block of validator " << validator_id.value.to_hex() << " is "
            << block.block.to_str() << " (custody from " << identity.t0 << ")";
  if (signing_ledger_.empty()) {
    return;
  }
  // Settles a pending ledger of this identity now; one created later is established from
  // the same record at its first admission.
  td::actor::send_closure(signing_ledger_, &consensus::signing::SigningLedger::offer_fence_block, validator_id.value,
                          identity.t0, block, [](td::Result<bool> settled) {
                            if (settled.is_error()) {
                              LOG(ERROR) << "signing ledger: the fence block could not be offered: " << settled.error();
                            }
                          });
}

td::actor::Task<> ValidatorManagerImpl::fetch_signing_floor() {
  auto floor = co_await td::actor::ask(signing_ledger_.get(), &consensus::signing::SigningLedger::floor).wrap();
  if (floor.is_error()) {
    LOG(ERROR) << "signing ledger: the floor could not be read: " << floor.error() << "; no session will sign";
    signing_floor_state_ = SigningFloorState::Refused;
  } else if (!floor.ok().has_value()) {
    signing_floor_state_ = SigningFloorState::Verified;
  } else {
    signing_floor_ = floor.ok();
    signing_floor_state_ = SigningFloorState::Waiting;
  }
  rebuild_groups_after_signing_answer();
  co_return td::Unit{};
}

void ValidatorManagerImpl::checked_signing_floor(td::Result<ConstBlockHandle> handle) {
  CHECK(signing_floor_.has_value());
  if (handle.is_ok() && handle.ok()->id() == *signing_floor_) {
    signing_floor_state_ = SigningFloorState::Verified;
  } else {
    // A different block at the floor's height is another chain, or a state this ledger was
    // never written against; nothing is admitted from it in this process.
    LOG(ERROR) << "signing ledger: this node's masterchain does not contain the floor " << signing_floor_->to_str()
               << (handle.is_ok() ? PSTRING() << " (it has " << handle.ok()->id().to_str() << ")"
                                  : PSTRING() << " (" << handle.error() << ")")
               << "; no session will sign";
    signing_floor_state_ = SigningFloorState::Refused;
  }
  rebuild_groups_after_signing_answer();
}

td::actor::Task<> ValidatorManagerImpl::fetch_signing_admission(ValidatorSessionId session_id,
                                                                tos::ValidatorId validator, ShardIdFull shard,
                                                                CatchainSeqno cc,
                                                                consensus::signing::IdentityHistory history) {
  auto admission =
      co_await td::actor::ask(signing_ledger_.get(), &consensus::signing::SigningLedger::admit, validator.value,
                              session_id, shard, static_cast<td::uint32>(cc), std::move(history))
          .wrap();
  signing_admissions_pending_.erase(session_id);
  if (admission.is_error()) {
    LOG(ERROR) << "signing ledger: no admission for session " << session_id.to_hex() << ": " << admission.error();
    signing_admissions_[session_id] =
        consensus::signing::Admission::fence(session_id, admission.error().message().str());
  } else {
    signing_admissions_[session_id] = admission.move_as_ok();
  }
  // Once per session: what this node may sign in it, and why.
  const auto &decided = signing_admissions_[session_id];
  LOG(WARNING) << "signing ledger: session " << session_id.to_hex() << " of " << shard.to_str() << " catchain " << cc
               << ": " << (decided->fenced ? "fenced (" + decided->reason + ")" : std::string("admitted"));
  if (decided->history_unknown && last_masterchain_seqno_ == 0 && !signing_genesis_hint_logged_) {
    // Behaviour is unchanged: a fresh database cannot prove the key never signed. But at the
    // zerostate a pending node waits for blocks that cannot come without a quorum.
    signing_genesis_hint_logged_ = true;
    LOG(ERROR) << "signing ledger: no signing ledger at genesis: run `tos-pq-consensus-key init-signing-ledger "
                  "--genesis-ceremony DB_ROOT VALIDATOR_ID ZEROSTATE_ROOT_HASH ZEROSTATE_FILE_HASH` on the stopped "
                  "node; a pending node at genesis waits for blocks that cannot come without a quorum";
  }
  rebuild_groups_after_signing_answer();
  co_return td::Unit{};
}

void ValidatorManagerImpl::rebuild_groups_after_signing_answer() {
  // The group update that asked for this answer built no group for want of it; on a stopped
  // network no new block would come to run it again, and producing one may need the group.
  // The group update also runs for every block during the initial sync, so this is safe then
  // too; waiting for the sync to complete could wait for a block only this group can make.
  if (last_masterchain_state_.not_null()) {
    update_shards();
  }
}

td::actor::ActorOwn<IValidatorGroup> ValidatorManagerImpl::construct_group(
    bool, ValidatorSessionId, ShardIdFull, const std::function<td::actor::ActorOwn<IValidatorGroup>()> &make) {
  return make();
}

td::actor::ActorOwn<IValidatorGroup> ValidatorManagerImpl::create_observer_group(
    ValidatorSessionId session_id, ShardIdFull shard, adnl::AdnlNodeIdShort local_adnl_id,
    td::Ref<block::ValidatorSet> validator_set, NewConsensusConfig config) {
  const auto committee_ceiling = shard.is_masterchain() ? tos::pq::launch_limits::max_masterchain_committee
                                                        : tos::pq::launch_limits::max_shard_committee;
  const auto committee_size = validator_set->export_vector().size();
  if (committee_size > committee_ceiling) {
    LOG(ERROR) << "refusing to create observer group for " << shard.to_str() << ": committee has " << committee_size
               << " members, above launch ceiling " << committee_ceiling;
    return {};
  }
  auto current_relays = get_twostep_relay_snapshot();
  return construct_group(true, session_id, shard, [&] {
    return IValidatorGroup::create_bridge_observer(
        PSTRING() << "valgroup" << shard.to_str(), shard, local_adnl_id, session_id, std::move(validator_set),
        std::move(config), keyring_, adnl_, quic_, overlays_, get_all_validator_adnl_ids(), std::move(current_relays),
        db_root_, actor_id(this), opts_, opts_->need_monitor(shard, last_masterchain_state_));
  });
}

std::set<adnl::AdnlNodeIdShort> ValidatorManagerImpl::get_observer_adnl_ids(
    td::Ref<block::ValidatorSet> validator_set) const {
  std::set<adnl::AdnlNodeIdShort> result;
  for (int offset = -1; offset <= 1; ++offset) {
    auto total_set = last_masterchain_state_->get_total_validator_set(offset);
    if (total_set.is_null()) {
      continue;
    }
    for (const auto &descr : total_set->export_vector()) {
      if (validator_set->is_validator(descr.validator_id)) {
        continue;
      }
      if (!local_consensus_descriptor(descr, temp_keys_, permanent_keys_, pq_custody_, pq_custody_now())) {
        continue;
      }
      result.emplace(block::validator_adnl_identity(descr));
    }
  }
  return result;
}

std::optional<std::set<adnl::AdnlNodeIdShort>> ValidatorManagerImpl::get_twostep_relay_snapshot() const {
  const auto state = last_masterchain_state_;
  if (state.is_null()) {
    LOG(WARNING) << "two-step relays: no masterchain state; using legacy relays";
    return std::nullopt;
  }
  const consensus::ValidatorSessionOptions session_opts{state->get_consensus_config()};
  if (!session_opts.new_catchain_ids) {
    LOG(WARNING) << "two-step relays: new_catchain_ids=false; using legacy relays";
    return std::nullopt;
  }
  const auto ids =
      block::current_validator_adnl_ids([state](int offset) { return state->get_total_validator_set(offset); });
  if (ids.empty()) {
    LOG(WARNING) << "two-step relays: current total validator set is missing or empty; using legacy relays";
    return std::nullopt;
  }
  std::set<adnl::AdnlNodeIdShort> result;
  for (const auto &id : ids) {
    result.emplace(id);
  }
  return result;
}

std::vector<adnl::AdnlNodeIdShort> ValidatorManagerImpl::get_all_validator_adnl_ids() const {
  std::vector<adnl::AdnlNodeIdShort> result;
  for (int offset = -1; offset <= 1; ++offset) {
    auto total_set = last_masterchain_state_->get_total_validator_set(offset);
    if (total_set.is_null()) {
      continue;
    }
    for (const auto &descr : total_set->export_vector()) {
      result.emplace_back(block::validator_adnl_identity(descr));
    }
  }
  std::sort(result.begin(), result.end());
  result.erase(std::unique(result.begin(), result.end()), result.end());
  return result;
}

td::actor::ActorId<CollationManager> ValidatorManagerImpl::get_collation_manager(adnl::AdnlNodeIdShort adnl_id) {
  auto &actor = collation_managers_[adnl_id];
  if (actor.empty()) {
    actor = td::actor::create_actor<CollationManager>("collation", adnl_id, opts_, actor_id(this), adnl_, quic_);
  }
  return actor.get();
}

void ValidatorManagerImpl::add_handle_to_lru(BlockHandle handle) {
  auto it = handle_lru_map_.find(handle->id());
  if (it != handle_lru_map_.end()) {
    CHECK(it->second->handle() == handle);
    it->second->remove();
    handle_lru_.put(it->second.get());
  } else {
    auto id = handle->id();
    auto x = std::make_unique<BlockHandleLru>(std::move(handle));
    handle_lru_.put(x.get());
    handle_lru_map_.emplace(id, std::move(x));
    handle_lru_size_++;
    if (handle_lru_size_ > handle_lru_max_size_) {
      auto to_remove = BlockHandleLru::from_list_node(handle_lru_.get());
      CHECK(to_remove);
      CHECK(handle_lru_map_.count(to_remove->handle()->id()) == 1);
      handle_lru_map_.erase(to_remove->handle()->id());
      handle_lru_size_--;
    }
  }
}

BlockHandle ValidatorManagerImpl::get_handle_from_lru(BlockIdExt id) {
  auto it = handle_lru_map_.find(id);
  if (it != handle_lru_map_.end()) {
    it->second->remove();
    handle_lru_.put(it->second.get());
    auto handle = it->second->handle();
    CHECK(handle->id() == id);
    return handle;
  } else {
    return nullptr;
  }
}

// Node-state gauges for the health snapshot: membership (duty counters live in
// the consensus group), the three real waiter queues of this actor as sampled
// by the one-second timer sweep that already walks them, and the storage
// position. Runs only while health instrumentation is on and only from that
// sweep, never per alarm wake-up. The filesystem query never runs on this
// actor: a stalled disk must not stall block processing, so statvfs runs on a
// short-lived thread at most every ten seconds, one in flight at a time, and
// only writes lock-free gauges this actor publishes.
// Three missed ten-second disk samples make the storage position unknown.
constexpr std::uint64_t kStorageSampleTtlMs = 30'000;
void ValidatorManagerImpl::publish_health_node_state(const HealthWaiterSample &block_data,
                                                     const HealthWaiterSample &state,
                                                     const HealthWaiterSample &shard_client) {
  auto &g = health::node_state;
  g.block_data_waiters.depth.store(block_data.depth, std::memory_order_relaxed);
  g.block_data_waiters.oldest_age_ms.store(block_data.oldest_age_ms, std::memory_order_relaxed);
  g.state_waiters.depth.store(state.depth, std::memory_order_relaxed);
  g.state_waiters.oldest_age_ms.store(state.oldest_age_ms, std::memory_order_relaxed);
  g.shard_client_waiters.depth.store(shard_client.depth, std::memory_order_relaxed);
  g.shard_client_waiters.oldest_age_ms.store(shard_client.oldest_age_ms, std::memory_order_relaxed);
  g.validator_member.store(!validator_groups_.empty(), std::memory_order_relaxed);
  g.gc_seqno.store(gc_masterchain_handle_ ? gc_masterchain_handle_->id().id.seqno : 0, std::memory_order_relaxed);
  g.persistent_state_seqno.store(state_serializer_masterchain_seqno_, std::memory_order_relaxed);
  // A disk sample that the worker has not refreshed within its TTL is not a
  // current fact: report storage unknown rather than an old value under a
  // fresh observation clock.
  {
    const auto sampled = g.storage_sampled_steady_ms.load(std::memory_order_acquire);
    const auto now_steady_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
    if (sampled == 0 || now_steady_ms - sampled > kStorageSampleTtlMs) {
      g.storage_valid.store(false, std::memory_order_relaxed);
    }
  }
  if (health_statvfs_at_.is_in_past()) {
    health_statvfs_at_ = td::Timestamp::in(10.0);
    static std::atomic<bool> statvfs_inflight{false};
    bool idle = false;
    if (statvfs_inflight.compare_exchange_strong(idle, true, std::memory_order_acq_rel)) {
      td::thread([root = db_root_] {
        auto &gauges = health::node_state;
        struct statvfs st;
        if (statvfs(root.c_str(), &st) == 0 && st.f_frsize > 0) {
          gauges.db_total_bytes.store(static_cast<std::uint64_t>(st.f_blocks) * st.f_frsize, std::memory_order_relaxed);
          gauges.db_free_bytes.store(static_cast<std::uint64_t>(st.f_bavail) * st.f_frsize, std::memory_order_relaxed);
          gauges.storage_sampled_steady_ms.store(
              static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                             std::chrono::steady_clock::now().time_since_epoch())
                                             .count()),
              std::memory_order_release);
          gauges.storage_valid.store(true, std::memory_order_relaxed);
        } else {
          gauges.storage_valid.store(false, std::memory_order_relaxed);
        }
        statvfs_inflight.store(false, std::memory_order_release);
      }).detach();
    }
  }
  g.observed_unix_seconds.store(static_cast<std::uint64_t>(td::Clocks::system()), std::memory_order_release);
}

void ValidatorManagerImpl::check_masterchain_lag() {
  auto &g = health::node_state;
  // The STATUS line above stays as it is for the tools that parse it; this
  // is the line that says the node is behind, and only when it is.
  const auto report =
      observe_masterchain_lag(masterchain_lag_alert_, health_block_unix_seconds(last_masterchain_block_handle_),
                              health_block_unix_seconds(shard_client_handle_), td::Clocks::system(),
                              td::Timestamp::now().at(), g.masterchain_block_unix_seconds, g.shard_client_unix_seconds);
  if (report.action == MasterchainLagAction::Warn) {
    LOG(WARNING) << masterchain_lag_message(report);
  } else if (report.action == MasterchainLagAction::Clear) {
    LOG(INFO) << masterchain_lag_message(report);
  }
}

void ValidatorManagerImpl::try_advance_gc_masterchain_block() {
  if (gc_masterchain_handle_ && last_masterchain_seqno_ > 0 && !gc_advancing_ &&
      gc_masterchain_handle_->inited_next_left() &&
      gc_masterchain_handle_->id().id.seqno < last_rotate_block_id_.id.seqno &&
      gc_masterchain_handle_->id().id.seqno < last_masterchain_state_->min_ref_masterchain_seqno() &&
      gc_masterchain_handle_->id().id.seqno + 1024 < last_masterchain_seqno_ &&
      gc_masterchain_handle_->id().id.seqno < last_masterchain_state_->last_key_block_id().seqno() &&
      gc_masterchain_handle_->id().id.seqno < min_confirmed_masterchain_seqno_ &&
      gc_masterchain_handle_->id().id.seqno < state_serializer_masterchain_seqno_ &&
      (double)gc_masterchain_state_->get_unix_time() < td::Clocks::system() - state_ttl()) {
    gc_advancing_ = true;
    auto block_id = gc_masterchain_handle_->one_next(true);

    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<BlockHandle> R) {
      R.ensure();
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_next_gc_masterchain_handle, R.move_as_ok());
    });
    get_block_handle(block_id, true, std::move(P));
  }
}

void ValidatorManagerImpl::allow_block_state_gc(BlockIdExt block_id, td::Promise<bool> promise) {
  if (!gc_masterchain_handle_) {
    promise.set_result(false);
    return;
  }
  if (block_id.is_masterchain()) {
    promise.set_result(block_id.id.seqno < gc_masterchain_handle_->id().id.seqno);
    return;
  }
  if (!gc_masterchain_state_->workchain_is_active(block_id.id.workchain)) {
    promise.set_result(false);
    return;
  }
  auto S = gc_masterchain_state_->get_shard_from_config(block_id.shard_full());
  if (S.not_null()) {
    promise.set_result(block_id.id.seqno < S->top_block_id().id.seqno);
    return;
  }
  auto shards = gc_masterchain_state_->get_shards();
  for (const auto &shard : shards) {
    if (shard_intersects(shard->shard(), block_id.shard_full())) {
      promise.set_result(block_id.id.seqno < shard->top_block_id().id.seqno);
      return;
    }
  }
  UNREACHABLE();
}

void ValidatorManagerImpl::got_next_gc_masterchain_handle(BlockHandle handle) {
  CHECK(gc_advancing_);
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), handle](td::Result<td::Ref<ShardState>> R) {
    if (R.is_error()) {
      if (R.error().code() == ErrorCode::timeout) {
        LOG(ERROR) << "Failed to get gc masterchain state, retrying: " << R.move_as_error();
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_next_gc_masterchain_handle, std::move(handle));
      } else {
        LOG(FATAL) << "Failed to get gc masterchain state: " << R.move_as_error();
      }
      return;
    }
    td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_next_gc_masterchain_state, std::move(handle),
                            td::Ref<MasterchainState>{R.move_as_ok()});
  });
  wait_block_state(handle, 0, td::Timestamp::in(60.0), true, std::move(P));
}

void ValidatorManagerImpl::got_next_gc_masterchain_state(BlockHandle handle, td::Ref<MasterchainState> state) {
  auto P = td::PromiseCreator::lambda([handle, state, SelfId = actor_id(this)](td::Result<td::Unit> R) {
    R.ensure();
    td::actor::send_closure(SelfId, &ValidatorManagerImpl::advance_gc, handle, state);
  });
  update_gc_block_handle(std::move(handle), std::move(P));
}

void ValidatorManagerImpl::update_gc_block_handle(BlockHandle handle, td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::update_gc_masterchain_block, handle->id(), std::move(promise));
}

void ValidatorManagerImpl::advance_gc(BlockHandle handle, td::Ref<MasterchainState> state) {
  CHECK(gc_advancing_);
  gc_advancing_ = false;
  gc_masterchain_handle_ = std::move(handle);
  gc_masterchain_state_ = std::move(state);
  // The durable GC floor moved forward: more retired sessions may now be provably
  // obsolete; the next cleanup tick sees the new floor.
  try_advance_gc_masterchain_block();
}

void ValidatorManagerImpl::update_shard_client_block_handle(BlockHandle handle, td::Ref<MasterchainState> state,
                                                            td::Promise<td::Unit> promise) {
  shard_client_handle_ = std::move(handle);
  update_liteserver_readiness_after_archive_stall();
  update_validator_groups_hold_after_archive_stall();
  auto seqno = shard_client_handle_->id().seqno();
  if (state.not_null()) {
    shard_client_state_ = state;
    shard_client_shards_ = state->get_shards();
    if (last_liteserver_state_.is_null() || last_liteserver_state_->get_block_id().seqno() < seqno) {
      last_liteserver_state_ = std::move(state);
    }
    if (last_masterchain_state_.not_null())
      publish_health_chain_anchors(opts_->zero_block_id(), last_masterchain_block_id_, last_liteserver_state_, false,
                                   health_block_unix_seconds(last_masterchain_block_handle_),
                                   last_known_key_block_handle_);
  }
  if (!db_event_publisher_.empty()) {
    VLOG(VALIDATOR_DEBUG) << "DB Event: blockApplied " << shard_client_handle_->id().to_str();
    td::actor::ask(db_event_publisher_, &DbEventPublisher::publish,
                   create_tl_object<tos_api::db_event_blockApplied>(create_tl_block_id(shard_client_handle_->id())))
        .detach();
  }
  for (auto &c : collator_nodes_) {
    td::actor::send_closure(c.second.actor, &CollatorNode::update_shard_client_handle, shard_client_handle_);
  }
  cleanup_nonfinal_groups();
  shard_client_update(seqno);
  promise.set_value(td::Unit());
}

void ValidatorManagerImpl::shard_client_update(BlockSeqno seqno) {
  if (min_confirmed_masterchain_seqno_ < seqno) {
    min_confirmed_masterchain_seqno_ = seqno;
  } else {
    return;
  }
  while (shard_client_waiters_.size() > 0) {
    auto it = shard_client_waiters_.begin();
    if (it->first > min_confirmed_masterchain_seqno_) {
      break;
    }
    for (auto &y : it->second.waiting_) {
      y.promise.set_value(td::Unit());
    }
    shard_client_waiters_.erase(it);
  }
}

void ValidatorManagerImpl::state_serializer_update(BlockSeqno seqno) {
  if (state_serializer_masterchain_seqno_ < seqno) {
    state_serializer_masterchain_seqno_ = seqno;
  }
}

void ValidatorManagerImpl::alarm() {
  try_advance_gc_masterchain_block();
  handles_.sweep_expired(handle_sweep_alarm_budget_);
  alarm_timestamp() = td::Timestamp::in(1.0);
  // Re-observe the chain anchor every tick so a halted chain keeps a fresh,
  // truthful anchor (same block, older applied-advance clock) instead of
  // vanishing from the health snapshot.
  if (last_masterchain_block_handle_ && last_masterchain_block_handle_->is_applied() &&
      last_masterchain_state_.not_null()) {
    publish_health_chain_anchors(opts_->zero_block_id(), last_masterchain_block_id_, last_liteserver_state_, false,
                                 health_block_unix_seconds(last_masterchain_block_handle_),
                                 last_known_key_block_handle_);
  }
  if (shard_client_state_.not_null() && gc_masterchain_handle_) {
    td::actor::send_closure(db_, &Db::run_gc, shard_client_state_, gc_masterchain_handle_->unix_time(),
                            opts_->archive_ttl());
  }
  if (log_status_at_.is_in_past()) {
    if (last_masterchain_block_handle_) {
      LOG(ERROR) << "STATUS: last_masterchain_block_ago="
                 << td::format::as_time(td::Clocks::system() - last_masterchain_block_handle_->unix_time())
                 << " last_known_key_block_ago="
                 << td::format::as_time(td::Clocks::system() - (last_known_key_block_handle_->inited_unix_time()
                                                                    ? last_known_key_block_handle_->unix_time()
                                                                    : 0))
                 << " shard_client_ago="
                 << td::format::as_time(td::Clocks::system() -
                                        (shard_client_handle_ ? shard_client_handle_->unix_time() : 0));
    }
    log_status_at_ = td::Timestamp::in(60.0);
  }
  alarm_timestamp().relax(log_status_at_);
  check_masterchain_lag();
  check_registry_catch_up();
  if (check_waiters_at_.is_in_past()) {
    check_waiters_at_ = td::Timestamp::in(1.0);
    // The health sample is taken inside the timer sweep's own pass over each
    // waiter vector: survivors are counted and their earliest creation time
    // kept while timed-out waiters are expired, so no waiter is visited a
    // second time, and nothing runs per alarm wake-up.
    const bool health_on = health::enabled.load(std::memory_order_relaxed);
    const auto sweep_now = td::Timestamp::now();
    constexpr double kNoWaiter = std::numeric_limits<double>::infinity();
    std::uint64_t block_data_depth = 0, state_depth = 0, shard_client_depth = 0;
    double block_data_oldest = kNoWaiter, state_oldest = kNoWaiter, shard_client_oldest = kNoWaiter;
    for (auto &w : wait_block_data_) {
      w.second.check_timers(health_on ? &block_data_depth : nullptr, &block_data_oldest);
    }
    for (auto &w : wait_state_) {
      w.second.check_timers(health_on ? &state_depth : nullptr, &state_oldest);
    }
    for (auto &w : shard_client_waiters_) {
      w.second.check_timers(health_on ? &shard_client_depth : nullptr, &shard_client_oldest);
    }
    if (health_on) {
      auto sample = [&](std::uint64_t depth, double oldest_created) {
        HealthWaiterSample into;
        into.depth = depth;
        const double age = depth == 0 ? 0 : sweep_now.at() - oldest_created;
        into.oldest_age_ms = age > 0 ? static_cast<std::uint64_t>(age * 1000.0) : 0;
        return into;
      };
      publish_health_node_state(sample(block_data_depth, block_data_oldest), sample(state_depth, state_oldest),
                                sample(shard_client_depth, shard_client_oldest));
    }
    for (auto it = block_state_cache_.begin(); it != block_state_cache_.end();) {
      bool del = it->second.ttl_.is_in_past();
      if (del) {
        auto block_id = it->first;
        if (block_id.is_masterchain()) {
          if (block_id.seqno() == last_masterchain_seqno_) {
            it->second.ttl_ = td::Timestamp::in(30.0);
            del = false;
          }
        } else if (last_masterchain_state_.not_null()) {
          auto shard = last_masterchain_state_->get_shard_from_config(block_id.shard_full());
          if (shard.not_null()) {
            if (block_id.seqno() == shard->top_block_id().seqno()) {
              it->second.ttl_ = td::Timestamp::in(30.0);
              del = false;
            }
          }
        }
      }
      if (del) {
        it = block_state_cache_.erase(it);
      } else {
        ++it;
      }
    }
  }
  alarm_timestamp().relax(check_waiters_at_);
  if (check_shard_clients_.is_in_past()) {
    check_shard_clients_ = td::Timestamp::in(10.0);

    if (!serializer_.empty()) {
      auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<BlockSeqno> R) {
        if (R.is_error()) {
          VLOG(VALIDATOR_WARNING) << "failed to get shard client status: " << R.move_as_error();
        } else {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::state_serializer_update, R.move_as_ok());
        }
      });
      td::actor::send_closure(serializer_, &AsyncStateSerializer::get_masterchain_seqno, std::move(P));
    }
  }
  alarm_timestamp().relax(check_shard_clients_);

  if (log_ls_stats_at_.is_in_past()) {
    if (!ls_stats_.empty()) {
      td::StringBuilder sb;
      sb << "Liteserver stats (1 minute):";
      td::uint32 total = 0;
      for (const auto &p : ls_stats_) {
        sb << " " << lite_query_name_by_id(p.first) << ":" << p.second;
        total += p.second;
      }
      if (total > 0) {
        sb << " TOTAL:" << total;
      }
      LOG(WARNING) << sb.as_cslice();
    }
    ls_stats_.clear();
    log_ls_stats_at_ = td::Timestamp::in(60.0);
  }
  alarm_timestamp().relax(log_ls_stats_at_);
}

void ValidatorManagerImpl::update_shard_client_state(BlockIdExt masterchain_block_id, td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::update_shard_client_state, masterchain_block_id, std::move(promise));
}

void ValidatorManagerImpl::get_shard_client_state(bool from_db, td::Promise<BlockIdExt> promise) {
  if (shard_client_handle_ && !from_db) {
    promise.set_result(shard_client_handle_->id());
  } else {
    td::actor::send_closure(db_, &Db::get_shard_client_state, std::move(promise));
  }
}

void ValidatorManagerImpl::update_async_serializer_state(AsyncSerializerState state, td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::update_async_serializer_state, std::move(state), std::move(promise));
}

void ValidatorManagerImpl::get_async_serializer_state(td::Promise<AsyncSerializerState> promise) {
  td::actor::send_closure(db_, &Db::get_async_serializer_state, std::move(promise));
}

void ValidatorManagerImpl::try_get_static_file(FileHash file_hash, td::Promise<td::BufferSlice> promise) {
  td::actor::send_closure(db_, &Db::try_get_static_file, file_hash, std::move(promise));
}

void ValidatorManagerImpl::get_archive_id(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix,
                                          td::Promise<td::uint64> promise) {
  if (masterchain_seqno > last_masterchain_seqno_) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "masterchain seqno too big"));
    return;
  }
  td::actor::send_closure(db_, &Db::get_archive_id, masterchain_seqno, shard_prefix, std::move(promise));
}

void ValidatorManagerImpl::get_archive_slice(td::uint64 archive_id, td::uint64 offset, td::uint32 limit,
                                             td::Promise<td::BufferSlice> promise) {
  td::actor::send_closure(db_, &Db::get_archive_slice, archive_id, offset, limit, std::move(promise));
}

void ValidatorManagerImpl::del_pq_consensus_key(tos::ValidatorId validator_id, tos::ConsensusKeyId key_id,
                                                td::Promise<td::Unit> promise) {
  // One clock reading for every part of the decision, taken here, where the key is
  // removed: the engine's own checks ran before the hop to this actor, and a deadline may
  // have passed since.
  const auto now = pq_custody_now();
  std::vector<std::vector<tos::ValidatorDescr>> sets;
  if (last_masterchain_state_.is_null()) {
    // Judged as everywhere else: a key retired in this process is expired, whatever its
    // timestamp says after a clock step back, and may be removed without any set.
    if (pq_custody_.held_keys(validator_id).count(key_id) != 0 && !pq_custody_.key_expired(validator_id, key_id, now)) {
      promise.set_error(td::Status::Error(tos::ErrorCode::notready,
                                          "no masterchain state yet; which sets list this key cannot be told"));
      return;
    }
  } else {
    for (int offset = -1; offset <= 1; ++offset) {
      auto set = last_masterchain_state_->get_total_validator_set(offset);
      if (set.not_null()) {
        sets.push_back(set->export_vector());
      }
    }
  }
  if (auto refused = pq_custody_.removal_refusal(validator_id, key_id, now, sets)) {
    promise.set_error(td::Status::Error(tos::ErrorCode::error, *refused));
    return;
  }
  pq_custody_.remove_key(validator_id, key_id);
  signing_custody_changed(validator_id);
  promise.set_value(td::Unit());
}

bool ValidatorManagerImpl::has_local_validator_keys() {
  return temp_keys_.size() > 0 || permanent_keys_.size() > 0 || !pq_custody_.empty();
}

bool ValidatorManagerImpl::validating_masterchain() {
  return !get_validator_id(ShardIdFull(masterchainId),
                           last_masterchain_state_->get_validator_set(ShardIdFull(masterchainId)))
              .is_zero();
}

tos::ValidatorId ValidatorManagerImpl::get_validator_id(ShardIdFull shard, td::Ref<block::ValidatorSet> val_set) {
  // Membership is decided by what this node custodies for a validator identity, not by
  // which Ed25519 keys happen to be installed. A node holding network or operator keys
  // and nothing else is not a consensus validator.
  auto member = local_consensus_member(*val_set, temp_keys_, permanent_keys_, pq_custody_, pq_custody_now());
  if (!member) {
    return {};
  }
  return *member;
}

bool ValidatorManagerImpl::is_shard_collator(ShardIdFull shard) {
  if (shard.is_masterchain()) {
    return validating_masterchain();
  }
  for (auto &[_, collator_node] : collator_nodes_) {
    if (collator_node.can_collate_shard(shard)) {
      return true;
    }
  }
  return has_local_validator_keys() && opts_->get_collators_list()->self_collate;
}

bool ValidatorManagerImpl::Collator::can_collate_shard(ShardIdFull shard) const {
  return std::any_of(shards.begin(), shards.end(),
                     [&](const ShardIdFull &our_shard) { return shard_intersects(shard, our_shard); });
}

void ValidatorManagerImpl::got_next_key_blocks(std::vector<BlockIdExt> r) {
  if (r.size() == 0) {
    delay_action([SelfId = actor_id(
                      this)]() { td::actor::send_closure(SelfId, &ValidatorManagerImpl::send_peek_key_block_request); },
                 td::Timestamp::in(2.0 + td::Random::fast(0, 100) * 0.01));
    return;
  }
  auto block_id = *r.rbegin();
  if (block_id.seqno() <= last_known_key_block_handle_->id().seqno()) {
    delay_action([SelfId = actor_id(
                      this)]() { td::actor::send_closure(SelfId, &ValidatorManagerImpl::send_peek_key_block_request); },
                 td::Timestamp::in(2.0 + td::Random::fast(0, 100) * 0.01));
    return;
  }

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<BlockHandle> R) {
    R.ensure();
    td::actor::send_closure(SelfId, &ValidatorManagerImpl::update_last_known_key_block, R.move_as_ok(), true);
  });
  get_block_handle(block_id, false, std::move(P));
}

void ValidatorManagerImpl::update_last_known_key_block(BlockHandle handle, bool send_request) {
  if (last_known_key_block_handle_ && handle->id().seqno() > last_known_key_block_handle_->id().seqno()) {
    last_known_key_block_handle_ = std::move(handle);
    callback_->new_key_block(last_known_key_block_handle_);
  }
  if (send_request) {
    delay_action([SelfId = actor_id(
                      this)]() { td::actor::send_closure(SelfId, &ValidatorManagerImpl::send_peek_key_block_request); },
                 td::Timestamp::in(0.1 + td::Random::fast(0, 100) * 0.001));
  }
}

void ValidatorManagerImpl::send_peek_key_block_request() {
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<std::vector<BlockIdExt>> R) {
    if (R.is_error()) {
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_next_key_blocks, std::vector<BlockIdExt>{});
    } else {
      td::actor::send_closure(SelfId, &ValidatorManagerImpl::got_next_key_blocks, R.move_as_ok());
    }
  });

  send_get_next_key_blocks_request(last_known_key_block_handle_->id(), 1, std::move(P));
}

void ValidatorManagerImpl::prepare_actor_stats(td::Promise<std::string> promise) {
  send_closure(actor_stats_, &td::actor::ActorStats::prepare_stats, std::move(promise));
}

void ValidatorManagerImpl::collect(metrics::MetricsPromise promise) {
  connect(std::move(promise), collect_pool_metrics());
}

td::actor::Task<metrics::MetricSet> ValidatorManagerImpl::collect_pool_metrics() {
  metrics::MetricSet result;
  if (last_masterchain_block_handle_) {
    result.families.push_back(
        metrics::MetricFamily::make_scalar("masterchain_seqno", "gauge", last_masterchain_block_handle_->id().seqno()));
    result.families.push_back(
        metrics::MetricFamily::make_scalar("masterchain_block_age_seconds", "gauge",
                                           td::Clocks::system() - double(last_masterchain_block_handle_->unix_time())));
  }
  if (shard_client_handle_) {
    result.families.push_back(
        metrics::MetricFamily::make_scalar("shardclient_seqno", "gauge", shard_client_handle_->id().seqno()));
  }
  if (last_masterchain_state_.not_null()) {
    result.families.push_back(metrics::MetricFamily::make_scalar(
        "active_shards", "gauge", static_cast<double>(last_masterchain_state_->get_shards().size())));
  }
  result = std::move(result).join(ext_message_collation_metrics_.collect());
  auto not_ready = metrics::MetricFamily::make_scalar("ext_message_not_ready", "counter",
                                                      static_cast<double>(ext_message_not_ready_));
  not_ready.metrics[0].suffix = "total";
  result.families.push_back(std::move(not_ready));
  for (const auto &[name, master_ok, master_error, shard_ok, shard_error] :
       {std::tuple{"collated_blocks", total_collated_blocks_master_ok_, total_collated_blocks_master_error_,
                   total_collated_blocks_shard_ok_, total_collated_blocks_shard_error_},
        std::tuple{"validated_blocks", total_validated_blocks_master_ok_, total_validated_blocks_master_error_,
                   total_validated_blocks_shard_ok_, total_validated_blocks_shard_error_}}) {
    metrics::MetricFamily family{.name = name, .type = "counter", .help = std::nullopt, .metrics = {}};
    for (const auto &[chain, ok, error] :
         {std::tuple{"master", master_ok, master_error}, std::tuple{"shard", shard_ok, shard_error}}) {
      for (const auto &[label, value] : {std::pair{"ok", ok}, std::pair{"error", error}}) {
        family.metrics.push_back(metrics::Metric{.suffix = "total",
                                                 .label_set = {{{"chain", chain}, {"result", label}}},
                                                 .samples = {{.label_set = {}, .value = static_cast<double>(value)}}});
      }
    }
    result.families.push_back(std::move(family));
  }
  if (!ext_message_pool_.empty()) {
    auto snapshot = co_await td::actor::ask(ext_message_pool_.get(), &ExtMessagePool::get_metrics_snapshot);
    result = std::move(result).join(snapshot.collect());
  }
  if (!registry_watcher_.empty()) {
    // An error only before the first state is read.
    auto report = co_await td::actor::ask(registry_watcher_.get(), &RegistryWatcher::get_report).wrap();
    if (report.is_ok()) {
      result = std::move(result).join(registry_metrics(report.ok(), td::Timestamp::now()));
    }
  }
  co_return result;
}

void ValidatorManagerImpl::prepare_stats(td::Promise<std::vector<std::pair<std::string, std::string>>> promise) {
  auto merger = StatsMerger::create(std::move(promise));

  std::vector<std::pair<std::string, std::string>> vec;
  vec.emplace_back("unixtime", td::to_string(static_cast<UnixTime>(td::Clocks::system())));
  if (last_masterchain_block_handle_) {
    vec.emplace_back("masterchainblock", last_masterchain_block_id_.to_str());
    vec.emplace_back("masterchainblocktime", td::to_string(last_masterchain_block_handle_->unix_time()));
    vec.emplace_back("gcmasterchainblock", gc_masterchain_handle_->id().to_str());
    vec.emplace_back("keymasterchainblock", last_key_block_handle_->id().to_str());
    vec.emplace_back("knownkeymasterchainblock", last_known_key_block_handle_->id().to_str());
    vec.emplace_back("rotatemasterchainblock", last_rotate_block_id_.to_str());
    //vec.emplace_back("shardclientmasterchainseqno", td::to_string(min_confirmed_masterchain_seqno_));
  }

  td::NamedThreadSafeCounter::get_default().for_each(
      [&](auto key, auto value) { vec.emplace_back("counter." + key, PSTRING() << value); });

  if (!shard_client_.empty()) {
    auto P = td::PromiseCreator::lambda([promise = merger.make_promise("")](td::Result<BlockSeqno> R) mutable {
      if (R.is_error()) {
        promise.set_error(R.move_as_error());
        return;
      }
      std::vector<std::pair<std::string, std::string>> vec;
      vec.emplace_back("shardclientmasterchainseqno", td::to_string(R.move_as_ok()));
      promise.set_value(std::move(vec));
    });
    td::actor::send_closure(shard_client_, &ShardClient::get_processed_masterchain_block, std::move(P));
  }

  vec.emplace_back("start_time", td::to_string(started_at_));
  const auto handle_stats = handles_.stats();
  vec.emplace_back("block_handle_registry.entries", td::to_string(handle_stats.entries));
  vec.emplace_back("block_handle_registry.sweep_scanned", td::to_string(handle_stats.sweep_scanned));
  vec.emplace_back("block_handle_registry.sweep_removed", td::to_string(handle_stats.sweep_removed));
  vec.emplace_back("block_handle_registry.lookup_removed", td::to_string(handle_stats.lookup_removed));
  vec.emplace_back("block_handle_registry.sweep_passes", td::to_string(handle_stats.sweep_passes));
  vec.emplace_back("block_handle_registry.lru_entries", td::to_string(handle_lru_size_));
  for (int iter = 0; iter < 2; ++iter) {
    td::StringBuilder sb;
    td::uint32 total = 0;
    for (const auto &p : (iter ? total_ls_queries_error_ : total_ls_queries_ok_)) {
      sb << lite_query_name_by_id(p.first) << ":" << p.second << " ";
      total += p.second;
    }
    sb << "TOTAL:" << total;
    vec.emplace_back(PSTRING() << "total.ls_queries_" << (iter ? "error" : "ok"), sb.as_cslice().str());
  }
  vec.emplace_back("total.collated_blocks.master", PSTRING() << "ok:" << total_collated_blocks_master_ok_
                                                             << " error:" << total_collated_blocks_master_error_);
  vec.emplace_back("total.collated_blocks.shard", PSTRING() << "ok:" << total_collated_blocks_shard_ok_
                                                            << " error:" << total_collated_blocks_shard_error_);
  vec.emplace_back("total.validated_blocks.master", PSTRING() << "ok:" << total_validated_blocks_master_ok_
                                                              << " error:" << total_validated_blocks_master_error_);
  vec.emplace_back("total.validated_blocks.shard", PSTRING() << "ok:" << total_validated_blocks_shard_ok_
                                                             << " error:" << total_validated_blocks_shard_error_);
  if (has_local_validator_keys()) {
    vec.emplace_back("active_validator_groups", PSTRING() << "master:" << active_validator_groups_master_
                                                          << " shard:" << active_validator_groups_shard_);
  }
  vec.emplace_back("active_observer_groups", td::to_string(observer_groups_.size()));

  bool serializer_enabled = opts_->get_state_serializer_enabled();
  if (has_local_validator_keys() && last_masterchain_state_.not_null() &&
      last_masterchain_state_->get_global_id() == 1) {
    serializer_enabled = false;
  }
  vec.emplace_back("stateserializerenabled", serializer_enabled ? "true" : "false");

  merger.make_promise("").set_value(std::move(vec));
  td::actor::send_closure(ext_message_pool_, &ExtMessagePool::prepare_stats, merger.make_promise(""));

  if (!serializer_.empty()) {
    td::actor::send_closure(serializer_, &AsyncStateSerializer::prepare_stats, merger.make_promise(""));
  }

  td::actor::send_closure(db_, &Db::prepare_stats, merger.make_promise("db."));
  for (auto &[_, p] : stats_providers_) {
    p.second(merger.make_promise(p.first));
  }
}

void ValidatorManagerImpl::prepare_perf_timer_stats(td::Promise<std::vector<PerfTimerStats>> promise) {
  promise.set_value(std::vector<PerfTimerStats>(perf_timer_stats));
}

void ValidatorManagerImpl::add_perf_timer_stat(std::string name, double duration) {
  for (auto &s : perf_timer_stats) {
    if (s.name == name) {
      double now = td::Time::now();
      while (!s.stats.empty() && s.stats.front().first < now - 3600.0) {
        s.stats.pop_front();
      }
      s.stats.push_back({td::Time::now(), duration});
      return;
    }
  }
  perf_timer_stats.push_back({name, {{td::Time::now(), duration}}});
}

void ValidatorManagerImpl::truncate(BlockSeqno seqno, ConstBlockHandle handle, td::Promise<td::Unit> promise) {
  td::actor::send_closure(db_, &Db::truncate, seqno, std::move(handle), std::move(promise));
}

void ValidatorManagerImpl::wait_shard_client_state(BlockSeqno seqno, td::Timestamp timeout,
                                                   td::Promise<td::Unit> promise) {
  if (seqno <= min_confirmed_masterchain_seqno_) {
    promise.set_value(td::Unit());
    return;
  }
  if (timeout.is_in_past()) {
    promise.set_error(td::Status::Error(ErrorCode::timeout, "timeout"));
    return;
  }
  if (seqno > min_confirmed_masterchain_seqno_ + 100) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "too big masterchain block seqno"));
    return;
  }

  shard_client_waiters_[seqno].waiting_.emplace_back(timeout, 0, std::move(promise));
}

void ValidatorManagerImpl::log_stats(std::string data) {
  write_session_stats(data);
}

void ValidatorManagerImpl::get_block_handle_for_litequery(BlockIdExt block_id, td::Promise<ConstBlockHandle> promise) {
  get_block_handle(block_id, false,
                   [SelfId = actor_id(this), block_id, promise = std::move(promise),
                    allow_not_applied = opts_->nonfinal_ls_queries_enabled()](td::Result<BlockHandle> R) mutable {
                     if (R.is_ok() && (allow_not_applied || R.ok()->handle_moved_to_archive())) {
                       promise.set_value(R.move_as_ok());
                     } else {
                       td::actor::send_closure(SelfId, &ValidatorManagerImpl::process_block_handle_for_litequery_error,
                                               block_id, std::move(R), std::move(promise));
                     }
                   });
}

void ValidatorManagerImpl::get_block_data_for_litequery(BlockIdExt block_id, td::Promise<td::Ref<BlockData>> promise) {
  get_block_handle_for_litequery(
      block_id, [manager = actor_id(this), promise = std::move(promise)](td::Result<ConstBlockHandle> R) mutable {
        TRY_RESULT_PROMISE(promise, handle, std::move(R));
        td::actor::send_closure_later(manager, &ValidatorManager::get_block_data_from_db, std::move(handle),
                                      std::move(promise));
      });
}

void ValidatorManagerImpl::get_block_state_for_litequery(BlockIdExt block_id,
                                                         td::Promise<td::Ref<ShardState>> promise) {
  get_block_handle_for_litequery(
      block_id, [manager = actor_id(this), promise = std::move(promise)](td::Result<ConstBlockHandle> R) mutable {
        TRY_RESULT_PROMISE(promise, handle, std::move(R));
        td::actor::send_closure_later(manager, &ValidatorManager::get_shard_state_from_db, std::move(handle),
                                      std::move(promise));
      });
}

void ValidatorManagerImpl::get_block_by_lt_for_litequery(AccountIdPrefixFull account, LogicalTime lt,
                                                         td::Promise<ConstBlockHandle> promise) {
  get_block_by_lt_from_db(
      account, lt, [=, SelfId = actor_id(this), promise = std::move(promise)](td::Result<ConstBlockHandle> R) mutable {
        if (R.is_ok() && R.ok()->handle_moved_to_archive()) {
          promise.set_value(R.move_as_ok());
        } else {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::process_lookup_block_for_litequery_error, account, 0,
                                  lt, std::move(R), std::move(promise));
        }
      });
}

void ValidatorManagerImpl::get_block_by_unix_time_for_litequery(AccountIdPrefixFull account, UnixTime ts,
                                                                td::Promise<ConstBlockHandle> promise) {
  get_block_by_unix_time_from_db(
      account, ts, [=, SelfId = actor_id(this), promise = std::move(promise)](td::Result<ConstBlockHandle> R) mutable {
        if (R.is_ok() && R.ok()->handle_moved_to_archive()) {
          promise.set_value(R.move_as_ok());
        } else {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::process_lookup_block_for_litequery_error, account, 1,
                                  ts, std::move(R), std::move(promise));
        }
      });
}

void ValidatorManagerImpl::get_block_by_seqno_for_litequery(AccountIdPrefixFull account, BlockSeqno seqno,
                                                            td::Promise<ConstBlockHandle> promise) {
  get_block_by_seqno_from_db(
      account, seqno,
      [=, SelfId = actor_id(this), promise = std::move(promise)](td::Result<ConstBlockHandle> R) mutable {
        if (R.is_ok() && R.ok()->handle_moved_to_archive()) {
          promise.set_value(R.move_as_ok());
        } else {
          td::actor::send_closure(SelfId, &ValidatorManagerImpl::process_lookup_block_for_litequery_error, account, 2,
                                  seqno, std::move(R), std::move(promise));
        }
      });
}

void ValidatorManagerImpl::process_block_handle_for_litequery_error(BlockIdExt block_id,
                                                                    td::Result<BlockHandle> r_handle,
                                                                    td::Promise<ConstBlockHandle> promise) {
  td::Status err;
  if (r_handle.is_error()) {
    err = r_handle.move_as_error();
  } else {
    auto handle = r_handle.move_as_ok();
    if (handle->handle_moved_to_archive()) {
      promise.set_value(std::move(handle));
      return;
    }
    if (!handle->received() || !handle->received_state()) {
      err = td::Status::Error(ErrorCode::notready, PSTRING() << "block " << block_id.id.to_str() << " is not in db");
    } else {
      err = td::Status::Error(ErrorCode::notready, PSTRING() << "block " << block_id.id.to_str() << " is not applied");
    }
  }
  if (block_id.is_masterchain()) {
    if (block_id.seqno() > last_masterchain_seqno_) {
      err = err.move_as_error_suffix(PSTRING() << " (last known masterchain block: " << last_masterchain_seqno_ << ")");
    }
  } else {
    for (auto &shard : shard_client_shards_) {
      if (shard_intersects(shard->shard(), block_id.shard_full())) {
        if (block_id.seqno() > shard->top_block_id().seqno()) {
          err = err.move_as_error_suffix(
              PSTRING() << " (possibly out of sync: shard_client_seqno="
                        << (shard_client_handle_ ? shard_client_handle_->id().seqno() : 0) << " ls_seqno="
                        << (last_liteserver_state_.not_null() ? last_liteserver_state_->get_seqno() : 0) << ")");
        }
        break;
      }
    }
  }
  promise.set_error(std::move(err));
}

void ValidatorManagerImpl::process_lookup_block_for_litequery_error(AccountIdPrefixFull account, int type,
                                                                    td::uint64 value,
                                                                    td::Result<ConstBlockHandle> r_handle,
                                                                    td::Promise<ConstBlockHandle> promise) {
  td::Status err;
  if (r_handle.is_error()) {
    err = r_handle.move_as_error();
  } else {
    auto handle = r_handle.move_as_ok();
    if (handle->handle_moved_to_archive()) {
      promise.set_value(std::move(handle));
      return;
    }
    if (!handle->received() || !handle->received_state()) {
      err = td::Status::Error(ErrorCode::notready, PSTRING() << "block " << handle->id().to_str() << " is not in db");
    } else {
      err = td::Status::Error(ErrorCode::notready, PSTRING() << "block " << handle->id().to_str() << " is not applied");
    }
  }
  if (last_masterchain_state_.is_null()) {
  } else if (account.is_masterchain()) {
    if (value > (type == 0
                     ? last_masterchain_state_->get_logical_time()
                     : (type == 1 ? last_masterchain_state_->get_unix_time() : last_masterchain_state_->get_seqno()))) {
      err = err.move_as_error_suffix(PSTRING() << " (last known masterchain block: " << last_masterchain_seqno_ << ")");
    }
  } else {
    for (auto &shard : shard_client_shards_) {
      if (shard_intersects(shard->shard(), account.as_leaf_shard())) {
        if (value > (type == 0 ? shard->end_lt()
                               : (type == 1 ? (shard_client_handle_ ? shard_client_handle_->unix_time() : 0)
                                            : shard->top_block_id().seqno()))) {
          err = err.move_as_error_suffix(
              PSTRING() << " (possibly out of sync: shard_client_seqno="
                        << (shard_client_handle_ ? shard_client_handle_->id().seqno() : 0) << " ls_seqno="
                        << (last_liteserver_state_.not_null() ? last_liteserver_state_->get_seqno() : 0) << ")");
        }
        break;
      }
    }
  }
  static std::string names[3] = {"lt", "utime", "seqno"};
  err = err.move_as_error_prefix(PSTRING() << "cannot find block " << account.to_str() << " " << names[type] << "="
                                           << value << ": ");
  promise.set_error(std::move(err));
}

void ValidatorManagerImpl::get_block_candidate_for_litequery(ValidatorId source, BlockIdExt block_id,
                                                             FileHash collated_data_hash,
                                                             td::Promise<BlockCandidate> promise) {
  if (!opts_->nonfinal_ls_queries_enabled()) {
    promise.set_error(td::Status::Error("query is not allowed"));
    return;
  }
  get_block_candidate_from_db(source, block_id, collated_data_hash, std::move(promise));
}

void ValidatorManagerImpl::get_validator_groups_info_for_litequery(
    td::optional<ShardIdFull> shard,
    td::Promise<tl_object_ptr<lite_api::liteServer_nonfinal_validatorGroups>> promise) {
  if (!opts_->nonfinal_ls_queries_enabled()) {
    promise.set_error(td::Status::Error("query is not allowed"));
    return;
  }
  class Actor : public td::actor::Actor {
   public:
    explicit Actor(std::vector<td::actor::ActorId<IValidatorGroup>> groups,
                   td::Promise<tl_object_ptr<lite_api::liteServer_nonfinal_validatorGroups>> promise)
        : groups_(std::move(groups)), promise_(std::move(promise)) {
    }

    void start_up() override {
      pending_ = groups_.size();
      if (pending_ == 0) {
        promise_.set_result(std::move(result_));
        stop();
        return;
      }
      for (auto &x : groups_) {
        td::actor::send_closure(
            x, &IValidatorGroup::get_validator_group_info_for_litequery,
            [SelfId = actor_id(this)](td::Result<tl_object_ptr<lite_api::liteServer_nonfinal_validatorGroupInfo>> R) {
              td::actor::send_closure(SelfId, &Actor::on_result, R.is_ok() ? R.move_as_ok() : nullptr);
            });
      }
    }

    void on_result(tl_object_ptr<lite_api::liteServer_nonfinal_validatorGroupInfo> r) {
      if (r) {
        result_->groups_.push_back(std::move(r));
      }
      --pending_;
      if (pending_ == 0) {
        promise_.set_result(std::move(result_));
        stop();
      }
    }

   private:
    std::vector<td::actor::ActorId<IValidatorGroup>> groups_;
    size_t pending_;
    td::Promise<tl_object_ptr<lite_api::liteServer_nonfinal_validatorGroups>> promise_;
    tl_object_ptr<lite_api::liteServer_nonfinal_validatorGroups> result_ =
        create_tl_object<lite_api::liteServer_nonfinal_validatorGroups>();
  };
  std::vector<td::actor::ActorId<IValidatorGroup>> groups;
  for (auto &x : validator_groups_) {
    if (x.second.actor.empty()) {
      continue;
    }
    if (shard && shard.value() != x.second.shard) {
      continue;
    }
    groups.push_back(x.second.actor.get());
  }
  td::actor::create_actor<Actor>("get-validator-groups-info", std::move(groups), std::move(promise)).release();
}

void ValidatorManagerImpl::get_node_build_records_for_litequery(td::Promise<nodeinfo::CacheReading> promise) {
  if (!callback_) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "node build records: the full node is not attached"));
    return;
  }
  // Each query is one message to the full node's actor. Past the bound a
  // query is refused here and reaches nothing; there is no queue behind it.
  if (node_build_records_queries_ >= MAX_NODE_BUILD_RECORDS_QUERIES) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "node build records: too many queries in flight"));
    return;
  }
  node_build_records_queries_++;
  // The wrapper runs once, with the reading or, if the full node is gone,
  // with the error of a promise that was dropped: the count always returns.
  callback_->get_node_build_records(td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<nodeinfo::CacheReading> result) mutable {
        td::actor::send_closure(SelfId, &ValidatorManagerImpl::node_build_records_query_done);
        promise.set_result(std::move(result));
      }));
}

void ValidatorManagerImpl::node_build_records_query_done() {
  CHECK(node_build_records_queries_ > 0);
  node_build_records_queries_--;
}

void ValidatorManagerImpl::get_pending_shard_blocks_for_litequery(
    td::optional<ShardIdFull> shard,
    td::Promise<tl_object_ptr<lite_api::liteServer_nonfinal_pendingShardBlocks>> promise) {
  if (!opts_->nonfinal_ls_queries_enabled()) {
    promise.set_error(td::Status::Error("query is not allowed"));
    return;
  }
  auto response = create_tl_object<lite_api::liteServer_nonfinal_pendingShardBlocks>();
  for (auto &[p, info] : nonfinal_info_) {
    if (shard && !shard_intersects(shard.value(), p.first)) {
      continue;
    }
    if (info.last_accepted.is_valid()) {
      response->signed_blocks_.push_back(create_tl_lite_block_id(info.last_accepted));
    }
    if (info.last_candidate.is_valid()) {
      response->candidates_.push_back(create_tl_lite_block_id(info.last_candidate));
    }
  }
  promise.set_value(std::move(response));
}

void ValidatorManagerImpl::update_options(td::Ref<ValidatorManagerOptions> opts) {
  if (!shard_client_.empty()) {
    td::actor::send_closure(shard_client_, &ShardClient::update_options, opts);
  }
  if (!serializer_.empty()) {
    td::actor::send_closure(serializer_, &AsyncStateSerializer::update_options, opts);
  }
  if (!out_msg_queue_importer_.empty()) {
    td::actor::send_closure(out_msg_queue_importer_, &OutMsgQueueImporter::update_options, opts);
  }
  if (!queue_size_counter_.empty()) {
    td::actor::send_closure(queue_size_counter_, &QueueSizeCounter::update_options, opts);
  }
  for (auto &group : validator_groups_) {
    td::actor::send_closure(group.second.actor, &IValidatorGroup::update_options, opts,
                            opts->need_monitor(group.second.shard, last_masterchain_state_));
  }
  for (auto &group : next_validator_groups_) {
    td::actor::send_closure(group.second.actor, &IValidatorGroup::update_options, opts,
                            opts->need_monitor(group.second.shard, last_masterchain_state_));
  }
  for (auto &group : observer_groups_) {
    td::actor::send_closure(group.second.actor, &IValidatorGroup::update_options, opts,
                            opts->need_monitor(group.second.shard, last_masterchain_state_));
  }
  for (auto &collator : collator_nodes_) {
    td::actor::send_closure(collator.second.actor, &CollatorNode::update_options, opts);
  }
  for (auto &[_, c] : collation_managers_) {
    td::actor::send_closure(c, &CollationManager::update_options, opts);
  }
  if (!shard_block_verifier_.empty()) {
    td::actor::send_closure(shard_block_verifier_, &ShardBlockVerifier::update_options, opts);
  }
  td::actor::send_closure(ext_message_pool_, &ExtMessagePool::update_options, opts);
  opts_ = std::move(opts);
}

void ValidatorManagerImpl::add_collator(adnl::AdnlNodeIdShort id, ShardIdFull shard) {
  if (shard.is_masterchain() || !shard.is_valid_ext()) {
    LOG(WARNING) << "cannot collate shard " << shard.to_str();
    return;
  }
  auto it = collator_nodes_.find(id);
  if (it == collator_nodes_.end()) {
    it = collator_nodes_.emplace(id, Collator()).first;
    it->second.actor = td::actor::create_actor<CollatorNode>("collatornode", id, opts_, actor_id(this), adnl_, quic_);
    if (last_masterchain_state_.not_null()) {
      td::actor::send_closure(it->second.actor, &CollatorNode::new_masterchain_block_notification,
                              last_masterchain_state_);
    }
    if (shard_client_handle_) {
      td::actor::send_closure(it->second.actor, &CollatorNode::update_shard_client_handle, shard_client_handle_);
    }
  }
  if (!it->second.shards.insert(shard).second) {
    return;
  }
  td::actor::send_closure(it->second.actor, &CollatorNode::add_shard, shard);
}

void ValidatorManagerImpl::del_collator(adnl::AdnlNodeIdShort id, ShardIdFull shard) {
  auto it = collator_nodes_.find(id);
  if (it == collator_nodes_.end()) {
    return;
  }
  if (!it->second.shards.erase(shard)) {
    return;
  }
  if (it->second.shards.empty()) {
    collator_nodes_.erase(it);
  } else {
    td::actor::send_closure(it->second.actor, &CollatorNode::del_shard, shard);
  }
}

void ValidatorManagerImpl::get_collation_manager_stats(
    td::Promise<tl_object_ptr<tos_api::engine_validator_collationManagerStats>> promise) {
  class Cb : public td::actor::Actor {
   public:
    explicit Cb(td::Promise<tl_object_ptr<tos_api::engine_validator_collationManagerStats>> promise)
        : promise_(std::move(promise)) {
    }

    void got_stats(tl_object_ptr<tos_api::engine_validator_collationManagerStats_localId> s) {
      result_.push_back(std::move(s));
      dec_pending();
    }

    void inc_pending() {
      ++pending_;
    }

    void dec_pending() {
      CHECK(pending_ > 0);
      --pending_;
      if (pending_ == 0) {
        promise_.set_result(create_tl_object<tos_api::engine_validator_collationManagerStats>(std::move(result_)));
        stop();
      }
    }

   private:
    td::Promise<tl_object_ptr<tos_api::engine_validator_collationManagerStats>> promise_;
    size_t pending_ = 1;
    std::vector<tl_object_ptr<tos_api::engine_validator_collationManagerStats_localId>> result_;
  };
  auto callback = td::actor::create_actor<Cb>("stats", std::move(promise)).release();

  for (auto &[_, actor] : collation_managers_) {
    td::actor::send_closure(callback, &Cb::inc_pending);
    td::actor::send_closure(
        actor, &CollationManager::get_stats,
        [callback](td::Result<tl_object_ptr<tos_api::engine_validator_collationManagerStats_localId>> R) {
          if (R.is_error()) {
            td::actor::send_closure(callback, &Cb::dec_pending);
          } else {
            td::actor::send_closure(callback, &Cb::got_stats, R.move_as_ok());
          }
        });
  }
  td::actor::send_closure(callback, &Cb::dec_pending);
}

void ValidatorManagerImpl::add_out_msg_queue_proof(ShardIdFull dst_shard, td::Ref<OutMsgQueueProof> proof) {
  if (is_shard_collator(dst_shard)) {
    if (out_msg_queue_importer_.empty()) {
      out_msg_queue_importer_ = td::actor::create_actor<OutMsgQueueImporter>("outmsgqueueimporter", actor_id(this),
                                                                             opts_, last_masterchain_state_);
    }
    td::actor::send_closure(out_msg_queue_importer_, &OutMsgQueueImporter::add_out_msg_queue_proof, dst_shard,
                            std::move(proof));
  } else {
    VLOG(VALIDATOR_DEBUG) << "Dropping unneeded out msg queue proof to shard " << dst_shard.to_str();
  }
}

void ValidatorManagerImpl::add_persistent_state_description(td::Ref<PersistentStateDescription> desc) {
  auto now = (UnixTime)td::Clocks::system();
  if (desc->end_time <= now) {
    return;
  }
  td::actor::send_closure(db_, &Db::add_persistent_state_description, desc, [](td::Result<td::Unit>) {});
  auto it = persistent_state_descriptions_.begin();
  while (it != persistent_state_descriptions_.end()) {
    const auto &prev_desc = it->second;
    if (prev_desc->end_time <= now) {
      for (const auto &[block_id, _] : prev_desc->shard_blocks) {
        persistent_state_blocks_.erase(block_id);
      }
      it = persistent_state_descriptions_.erase(it);
    } else {
      ++it;
    }
  }
  add_persistent_state_description_impl(std::move(desc));
}

void ValidatorManagerImpl::add_persistent_state_description_impl(td::Ref<PersistentStateDescription> desc) {
  if (!persistent_state_descriptions_.emplace(desc->masterchain_id.seqno(), desc).second) {
    return;
  }
  LOG(DEBUG) << "Add persistent state description for mc block " << desc->masterchain_id.to_str()
             << " start_time=" << desc->start_time << " end_time=" << desc->end_time;
  for (const auto &[block_id, _] : desc->shard_blocks) {
    persistent_state_blocks_[block_id] = desc;
    LOG(DEBUG) << "Persistent state description: shard block " << block_id.to_str();
  }
}

void ValidatorManagerImpl::got_persistent_state_descriptions(std::vector<td::Ref<PersistentStateDescription>> descs) {
  for (auto &desc : descs) {
    add_persistent_state_description_impl(std::move(desc));
  }
}

td::Ref<PersistentStateDescription> ValidatorManagerImpl::get_block_persistent_state_to_download(BlockIdExt block_id) {
  if (block_id.is_masterchain()) {
    return {};
  }
  auto it = persistent_state_blocks_.find(block_id);
  if (it == persistent_state_blocks_.end()) {
    return {};
  }
  if (it->second->masterchain_id.seqno() + 16 >= min_confirmed_masterchain_seqno_) {
    // Do not download persistent states during ordinary shard client sync
    return {};
  }
  return it->second;
}

td::actor::ActorOwn<ValidatorManagerInterface> ValidatorManagerFactory::create(
    td::Ref<ValidatorManagerOptions> opts, std::string db_root, td::actor::ActorId<keyring::Keyring> keyring,
    td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<quic::QuicSender> quic,
    td::actor::ActorId<overlay::Overlays> overlays) {
  return td::actor::create_actor<validator::ValidatorManagerImpl>("manager", std::move(opts), db_root, keyring, adnl,
                                                                  quic, overlays);
}

void ValidatorManagerImpl::log_collate_query_stats(CollationStats stats) {
  const auto external = stats.external_messages();
  ext_message_collation_metrics_.add(stats.shard.is_masterchain(), stats.status.is_ok(), external.total,
                                     external.filtered, external.accepted, external.skipped_backpressure);
  if (stats.status.is_ok()) {
    ++(stats.shard.is_masterchain() ? total_collated_blocks_master_ok_ : total_collated_blocks_shard_ok_);
    write_session_stats(stats);
  } else {
    ++(stats.shard.is_masterchain() ? total_collated_blocks_master_error_ : total_collated_blocks_shard_error_);
  }
}

void ValidatorManagerImpl::log_collation_external_stats(ShardIdFull shard, CollationStats::ExternalMessages stats) {
  ext_message_collation_metrics_.add(shard.is_masterchain(), false, stats.total, stats.filtered, stats.accepted,
                                     stats.skipped_backpressure);
}

void ValidatorManagerImpl::log_validate_query_stats(ValidationStats stats) {
  if (stats.valid) {
    ++(stats.block_id.is_masterchain() ? total_validated_blocks_master_ok_ : total_validated_blocks_shard_ok_);
  } else {
    ++(stats.block_id.is_masterchain() ? total_validated_blocks_master_error_ : total_validated_blocks_shard_error_);
  }
  write_session_stats(stats);
}

void ValidatorManagerImpl::log_collator_node_response_stats(CollatorNodeResponseStats stats) {
  write_session_stats(stats);
}

void ValidatorManagerImpl::register_stats_provider(
    td::uint64 idx, std::string prefix,
    std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)> callback) {
  stats_providers_[idx] = {std::move(prefix), std::move(callback)};
}

void ValidatorManagerImpl::unregister_stats_provider(td::uint64 idx) {
  stats_providers_.erase(idx);
}

template <typename T>
void ValidatorManagerImpl::write_session_stats(const T &obj) {
  std::string fname = opts_->get_session_logs_file();
  if (fname.empty()) {
    return;
  }
  std::string s;
  if constexpr (std::same_as<T, std::string>) {
    s = obj;
  } else {
    s = td::json_encode<std::string>(td::ToJson(*obj.tl()), false);
  }
  s.erase(std::remove_if(s.begin(), s.end(), [](char c) { return c == '\n' || c == '\r'; }), s.end());

  // Bound the append-only session-stats file. It grows with every collate,
  // validate, and collator-response record, so over a node's lifetime it is
  // otherwise unbounded (and a peer that drives collator responses adds to
  // it). When it reaches the cap, rotate it to a single ".old" sidecar and
  // start fresh; total on-disk size stays within ~2x the cap.
  auto r_stat = td::stat(fname);
  if (r_stat.is_ok() && r_stat.ok().size_ >= max_session_stats_file_bytes_) {
    auto rotated = td::rename(fname, fname + ".old");
    if (rotated.is_error()) {
      // Never fail the node over a stats file, but never rotate silently
      // either: if the rename keeps failing the file grows past the cap, and
      // silence would be indistinguishable from a working rotation. Warn on
      // the transition only, so a persistently unwritable directory does not
      // add a log line per stats record.
      if (!session_stats_rotate_failed_) {
        session_stats_rotate_failed_ = true;
        LOG(WARNING) << "cannot rotate session stats file " << fname << ", it will keep growing: " << rotated;
      }
    } else {
      session_stats_rotate_failed_ = false;
    }
  }

  std::ofstream file;
  file.open(fname, std::ios_base::app);
  file << s << "\n";
  file.close();
}

void ValidatorManagerImpl::init_shard_block_verifier(adnl::AdnlNodeIdShort local_id) {
  if (local_id != shard_block_verifier_local_id_) {
    shard_block_verifier_local_id_ = local_id;
    if (local_id.is_zero()) {
      shard_block_verifier_ = {};
    } else {
      shard_block_verifier_ = td::actor::create_actor<ShardBlockVerifier>(
          "shardblockverifier", local_id, last_masterchain_state_, opts_, actor_id(this), adnl_, quic_);
    }
  }
}

void ValidatorManagerImpl::wait_verify_shard_blocks(std::vector<BlockIdExt> blocks, td::Promise<td::Unit> promise) {
  if (shard_block_verifier_.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "shard block verifier not inited"));
    return;
  }
  td::actor::send_closure(shard_block_verifier_, &ShardBlockVerifier::wait_shard_blocks, std::move(blocks),
                          std::move(promise));
}

void ValidatorManagerImpl::add_shard_block_retainer(adnl::AdnlNodeIdShort id) {
  shard_block_retainers_[id] = td::actor::create_actor<ShardBlockRetainer>(
      "shardblockretainer", id, last_masterchain_state_, opts_, actor_id(this), adnl_, quic_);
}

void ValidatorManagerImpl::iterate_temp_block_handles(std::function<void(const BlockHandleInterface &)> f) {
  td::actor::send_closure(db_, &Db::iterate_temp_block_handles, std::move(f));
}

bool ValidatorManagerImpl::is_valid_nonfinal_group(ShardIdFull shard, CatchainSeqno cc_seqno) {
  if (shard_client_state_.is_null() || shard.is_masterchain()) {
    return false;
  }
  return shard_client_state_->get_shard_cc_seqno(shard) <= cc_seqno;
}

td::actor::Task<> ValidatorManagerImpl::process_accepted_nonfinal_block(BlockIdExt block_id, CatchainSeqno cc_seqno) {
  if (block_id.is_masterchain() || (!opts_->nonfinal_ls_queries_enabled() && db_event_publisher_.empty())) {
    co_return td::Unit{};
  }

  // Once initialized, the shard-client group only advances. Reject obsolete
  // work before admission; cleanup may already have cancelled an older wait.
  if (!shard_client_state_.is_null() && !is_valid_nonfinal_group(block_id.shard_full(), cc_seqno)) {
    co_return td::Unit{};
  }

  NonfinalProcessingKey key{block_id, cc_seqno};
  using StartResult = BoundedIdempotentOperations<NonfinalProcessingKey>::StartResult;
  switch (nonfinal_processing_.try_start(key)) {
    case StartResult::AlreadyInFlight:
    case StartResult::AlreadyProcessed:
      co_return td::Unit{};
    case StartResult::Full:
      VLOG(VALIDATOR_WARNING) << "Dropping nonfinal block processing for " << block_id.to_str()
                              << " : in-flight limit reached (" << nonfinal_processing_.in_flight_size() << "/"
                              << nonfinal_processing_.in_flight_capacity() << ")";
      co_return td::Unit{};
    case StartResult::Started:
      break;
  }

  bool completed = false;
  SCOPE_EXIT {
    if (!completed) {
      nonfinal_processing_.finish_failure_if_present(key);
    }
  };

  auto r_state = co_await td::actor::ask(actor_id(this), &ValidatorManagerImpl::wait_block_state_short, block_id, 0,
                                         td::Timestamp::in(60.0), true)
                     .wrap();
  if (r_state.is_error()) {
    auto error = r_state.move_as_error();
    if (error.code() == ErrorCode::timeout || error.code() == ErrorCode::notready) {
      VLOG(VALIDATOR_DEBUG) << "Failed to process nonfinal block " << block_id.to_str() << " : " << error;
    } else {
      VLOG(VALIDATOR_NOTICE) << "Failed to process nonfinal block " << block_id.to_str() << " : " << error;
    }
    co_return td::Unit{};
  }
  if (!nonfinal_processing_.is_in_flight(key) || !is_valid_nonfinal_group(block_id.shard_full(), cc_seqno)) {
    co_return td::Unit{};
  }

  if (opts_->nonfinal_ls_queries_enabled()) {
    NonfinalGroupInfo &info = nonfinal_info_[{block_id.shard_full(), cc_seqno}];
    if (!info.last_accepted.is_valid() || info.last_accepted.seqno() < block_id.seqno()) {
      info.last_accepted = block_id;
      if (info.last_candidate.is_valid() && info.last_candidate.seqno() <= block_id.seqno()) {
        info.last_candidate = {};
      }
    }
  }
  if (!db_event_publisher_.empty()) {
    VLOG(VALIDATOR_DEBUG) << "DB Event: blockSigned " << block_id.to_str();
    td::actor::send_closure(db_event_publisher_, &DbEventPublisher::publish,
                            create_tl_object<tos_api::db_event_blockSigned>(create_tl_block_id(block_id)));
  }
  nonfinal_processing_.finish_success(key);
  completed = true;
  co_return td::Unit{};
}

void ValidatorManagerImpl::cleanup_nonfinal_groups() {
  for (auto it = nonfinal_info_.begin(); it != nonfinal_info_.end();) {
    const auto &[shard, cc_seqno] = it->first;
    if (!is_valid_nonfinal_group(shard, cc_seqno)) {
      it = nonfinal_info_.erase(it);
      continue;
    }
    NonfinalGroupInfo &info = it->second;
    auto desc = shard_client_state_->get_shard_from_config(ShardIdFull(shard.workchain, shard.shard | 1), false);
    if (desc.not_null()) {
      BlockSeqno top_seqno = desc->top_block_id().seqno();
      if (info.last_accepted.is_valid() && info.last_accepted.seqno() <= top_seqno) {
        info.last_accepted = {};
      }
      if (info.last_candidate.is_valid() && info.last_candidate.seqno() <= top_seqno) {
        info.last_candidate = {};
      }
    }
    if (info.last_accepted.is_valid() || info.last_candidate.is_valid()) {
      ++it;
    } else {
      it = nonfinal_info_.erase(it);
    }
  }
  auto is_obsolete = [&](const NonfinalProcessingKey &key) {
    return !is_valid_nonfinal_group(key.first.shard_full(), key.second);
  };
  nonfinal_processing_.prune_in_flight(is_obsolete);
  nonfinal_processing_.prune_processed(is_obsolete);
}

}  // namespace validator

}  // namespace tos
