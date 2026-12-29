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
#include "common/delay.h"
#include "crypto/block/mc-config.h"
#include "metrics/node-state-snapshot.h"
#include "tos/tos-io.hpp"
#include "vm/cells/MerkleProof.h"

#include "block-auto.h"
#include "block-parse.h"
#include "fabric.h"
#include "wait-block-data.hpp"
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
#include "validator/test-downloads.h"
#endif

namespace tos {

namespace validator {

namespace {

struct BlockProofRoot {
  td::Ref<vm::Cell> proof;
  UnixTime gen_utime;
  td::uint32 validator_set_hash;
  td::uint32 catchain_seqno;
};

td::Result<BlockProofRoot> generate_block_proof_root_impl(BlockIdExt id, td::Ref<vm::Cell> block_root) {
  if (block_root.is_null()) {
    return td::Status::Error("block root is null");
  }

  RootHash block_root_hash{block_root->get_hash().bits()};
  if (block_root_hash != id.root_hash) {
    return td::Status::Error(PSTRING() << "block root hash mismatch: expected " << id.root_hash.to_hex() << ", found "
                                       << block_root_hash.to_hex());
  }

  auto usage_tree = std::make_shared<vm::CellUsageTree>();
  auto usage_cell = vm::UsageCell::create(block_root, usage_tree->root_ptr());
  block::gen::Block::Record blk;
  block::gen::BlockInfo::Record info;
  block::gen::BlockExtra::Record extra;
  block::gen::ExtBlkRef::Record mcref{};  // _ ExtBlkRef = BlkMasterInfo;
  ShardIdFull shard;
  if (!(tlb::unpack_cell(usage_cell, blk) && tlb::unpack_cell(blk.info, info) && !info.version &&
        block::tlb::t_ShardIdent.unpack(info.shard.write(), shard) &&
        block::gen::BlkPrevInfo{info.after_merge}.validate_ref(info.prev_ref) &&
        tlb::unpack_cell(std::move(blk.extra), extra) && block::gen::t_ValueFlow.force_validate_ref(blk.value_flow) &&
        (!info.not_master || tlb::unpack_cell(info.master_ref, mcref)))) {
    return td::Status::Error("cannot unpack block header");
  }
  if (info.not_master != !shard.is_masterchain()) {
    return td::Status::Error("block has invalid not_master flag in its header");
  }
  BlockId block_id{shard, static_cast<unsigned>(info.seq_no)};
  if (block_id != id.id) {
    return td::Status::Error(PSTRING() << "block header corresponds to another block id: expected " << id.id
                                       << ", found " << block_id);
  }
  if (shard.is_masterchain() && (info.after_merge | info.after_split | info.before_split)) {
    return td::Status::Error(PSTRING() << "masterchain block header of " << id << " announces merge/split");
  }
  if (!shard.is_masterchain() && info.key_block) {
    return td::Status::Error(PSTRING() << "non-masterchain block header of " << id
                                       << " announces this block to be a key block");
  }

  vm::CellSlice upd_cs{vm::NoVm(), blk.state_update};
  if (!(upd_cs.is_special() && upd_cs.prefetch_long(8) == 4 && upd_cs.size_ext() == 0x20228)) {
    return td::Status::Error("invalid Merkle update in block");
  }

  if (info.key_block) {
    block::gen::McBlockExtra::Record mc_extra;
    if (!(extra.custom->have_refs() && tlb::unpack_cell(extra.custom->prefetch_ref(), mc_extra) && mc_extra.key_block &&
          mc_extra.config.not_null())) {
      return td::Status::Error(PSTRING() << "cannot unpack extra header of key masterchain block " << block_id);
    }
    auto cfg = block::Config::unpack_config(std::move(mc_extra.config));
    if (cfg.is_error()) {
      return cfg.move_as_error_prefix(PSTRING() << "cannot extract configuration from extra header of key masterchain "
                                                << "block " << block_id << ": ");
    }
    auto res = cfg.move_as_ok()->visit_validator_params();
    if (res.is_error()) {
      return res.move_as_error_prefix(PSTRING() << "cannot extract validator set configuration from extra header of "
                                                << "key masterchain block " << block_id << ": ");
    }
  }

  TRY_RESULT(proof, vm::MerkleProof::generate(block_root, usage_tree.get()));

  if (shard.is_masterchain() && !info.key_block) {
    block::gen::McBlockExtra::Record mc_extra;
    if (!(extra.custom->have_refs() && tlb::unpack_cell(extra.custom->prefetch_ref(), mc_extra) &&
          !mc_extra.key_block)) {
      return td::Status::Error(PSTRING() << "extra header of non-key masterchain block " << block_id
                                         << " is invalid or contains extra information reserved for key blocks only");
    }
  }

  return BlockProofRoot{std::move(proof), info.gen_utime, info.gen_validator_list_hash_short, info.gen_catchain_seqno};
}

td::Result<td::BufferSlice> serialize_block_proof(BlockIdExt id, td::Ref<vm::Cell> proof, bool has_signatures,
                                                  td::Ref<vm::Cell> signatures_cell = {}) {
  vm::CellBuilder cb;
  td::Ref<vm::Cell> proof_cell;
  if (!(cb.store_long_bool(0xc3, 8)               // block_proof#c3
        && block::tlb::t_BlockIdExt.pack(cb, id)  // proof_for:BlockIdExt
        && cb.store_ref_bool(std::move(proof))    // proof:^Cell
        && cb.store_bool_bool(has_signatures)     // signatures:(Maybe ^BlockSignatures)
        && (!has_signatures || cb.store_ref_bool(std::move(signatures_cell))) && cb.finalize_to(proof_cell))) {
    return td::Status::Error("cannot serialize BlockProof");
  }
  if (!block::gen::t_BlockProof.validate_ref(proof_cell)) {
    return td::Status::Error("created BlockProof failed automated consistency checks");
  }
  return std_boc_serialize(proof_cell, 0);
}

}  // namespace

void WaitBlockData::alarm() {
  abort_query(td::Status::Error(ErrorCode::timeout, "timeout"));
}

void WaitBlockData::abort_query(td::Status reason) {
  if (promise_) {
    if (priority_ > 0 || (reason.code() != ErrorCode::timeout && reason.code() != ErrorCode::notready)) {
      LOG(WARNING) << "aborting wait block data query for " << handle_->id() << " priority=" << priority_ << ": "
                   << reason;
    } else {
      LOG(DEBUG) << "aborting wait block data query for " << handle_->id() << " priority=" << priority_ << ": "
                 << reason;
    }
    promise_.set_error(reason.move_as_error_prefix(PSTRING() << "failed to download " << handle_->id() << ": "));
  }
  stop();
}

void WaitBlockData::finish_query() {
  CHECK(handle_->received());
  if (promise_) {
    promise_.set_result(data_);
  }
  stop();
}

void WaitBlockData::start_up() {
  alarm_timestamp() = timeout_;

  CHECK(handle_);
  if (!handle_->id().is_masterchain()) {
    start();
  } else {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<bool> R) {
      R.ensure();
      auto value = R.move_as_ok();
      td::actor::send_closure(SelfId, &WaitBlockData::set_is_hardfork, value);
    });
    td::actor::send_closure(manager_, &ValidatorManager::check_is_hardfork, handle_->id(), std::move(P));
  }
}

void WaitBlockData::set_is_hardfork(bool value) {
  is_hardfork_ = value;
  start();
}

void WaitBlockData::start() {
  if (reading_from_db_) {
    return;
  }
  if (handle_->received() &&
      (handle_->id().is_masterchain() ? handle_->inited_proof() : handle_->inited_proof_link())) {
    reading_from_db_ = true;

    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::Ref<BlockData>> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &WaitBlockData::abort_query, R.move_as_error_prefix("db get error: "));
      } else {
        td::actor::send_closure(SelfId, &WaitBlockData::got_block_data_from_db, R.move_as_ok());
      }
    });

    td::actor::send_closure(manager_, &ValidatorManager::get_block_data_from_db, handle_, std::move(P));
  } else if (try_read_static_file_.is_in_past() && (is_hardfork_ || !handle_->id().is_masterchain())) {
    try_read_static_file_ = td::Timestamp::in(30.0);

    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::BufferSlice> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &WaitBlockData::start);
      } else {
        td::actor::send_closure(SelfId, &WaitBlockData::got_static_file, R.move_as_ok());
      }
    });

    td::actor::send_closure(manager_, &ValidatorManager::try_get_static_file, handle_->id().file_hash, std::move(P));
  } else if (try_get_candidate_ && !handle_->id().is_masterchain()) {
    try_get_candidate_ = false;
    td::actor::send_closure(manager_, &ValidatorManager::get_candidate_data_by_block_id_from_db, handle_->id(),
                            [SelfId = actor_id(this), id = handle_->id()](td::Result<td::BufferSlice> R) {
                              if (R.is_error()) {
                                td::actor::send_closure(SelfId, &WaitBlockData::start);
                              } else {
                                td::actor::send_closure(SelfId, &WaitBlockData::loaded_data,
                                                        ReceivedBlock{id, R.move_as_ok()},
                                                        BlockDataSource::LocalCandidate);
                              }
                            });
  } else {
    // The manager answers from its candidate cache only with bytes that pass
    // the same full block check as loaded_data() and evicts any that fail, so
    // a parse failure on this path is the network's.
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<ReceivedBlock> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &WaitBlockData::failed_to_get_block_data, R.move_as_error_prefix("net error: "),
                                BlockDataSource::Network);
      } else {
        td::actor::send_closure(SelfId, &WaitBlockData::loaded_data, R.move_as_ok(), BlockDataSource::Network);
      }
    });

    td::actor::send_closure(manager_, &ValidatorManager::send_get_block_request, handle_->id(), priority_,
                            std::move(P));
  }
}

void WaitBlockData::got_block_data_from_db(td::Ref<BlockData> data) {
  data_ = std::move(data);
  finish_query();
}

void WaitBlockData::failed_to_get_block_data(td::Status reason, BlockDataSource source) {
  // "Not ready" is routine while a block propagates, so a single one stays at
  // DEBUG; a block that keeps failing is a stall and is reported at WARNING,
  // rate-limited, whatever the error. A bad local candidate is reported once
  // and is not counted as a network failure; the retry goes to the network.
  const auto report = net_failures_.on_failure(source, reason.code() == ErrorCode::notready, td::Timestamp::now().at(),
                                               health::node_state.block_data_net_failures);
  if (report.stall_warning) {
    LOG(WARNING) << "still cannot get block " << handle_->id() << " data from net after " << report.consecutive
                 << " consecutive failures: " << reason;
  }
  if (report.failure_warning) {
    LOG(WARNING) << "failed to get block " << handle_->id() << " data from " << block_data_source_name(source) << ": "
                 << reason;
  } else {
    LOG(DEBUG) << "failed to get block " << handle_->id() << " data from " << block_data_source_name(source) << ": "
               << reason;
  }

  delay_action([SelfId = actor_id(this)]() mutable { td::actor::send_closure(SelfId, &WaitBlockData::start); },
               td::Timestamp::in(0.1));
}

void WaitBlockData::loaded_data(ReceivedBlock block, BlockDataSource source) {
  auto X = create_block(std::move(block));
  if (X.is_error()) {
    failed_to_get_block_data(
        X.move_as_error_prefix(PSTRING() << "bad block from " << block_data_source_name(source) << ": "), source);
    return;
  }
  net_failures_.on_delivered();
  loaded_block_data(X.move_as_ok());
}

void WaitBlockData::loaded_block_data(td::Ref<BlockData> block) {
  if (data_.not_null()) {
    return;
  }
  data_ = std::move(block);
  if (handle_->received()) {
    finish_query();
    return;
  }
  if (!handle_->id().is_masterchain() && !handle_->inited_proof_link()) {
    // This can happen if we get block from candidates cache.
    // Proof link can be derived from the block (but not for masterchain block).
    auto r_proof_link = generate_proof_link(handle_->id(), data_->root_cell());
    if (r_proof_link.is_error()) {
      abort_query(r_proof_link.move_as_error_prefix("failed to create proof link for block: "));
      return;
    }
    td::actor::send_closure(manager_, &ValidatorManager::validate_block_proof_link, handle_->id(),
                            r_proof_link.move_as_ok(),
                            [id = handle_->id().id, SelfId = actor_id(this)](td::Result<td::Unit> R) {
                              if (R.is_error()) {
                                td::actor::send_closure(SelfId, &WaitBlockData::abort_query,
                                                        R.move_as_error_prefix("validate proof link error: "));
                                return;
                              }
                              LOG(DEBUG) << "Created and validated proof link for " << id.to_str();
                              td::actor::send_closure(SelfId, &WaitBlockData::checked_proof_link);
                            });
    return;
  }
  // After send_get_block_request, inited_proof() == true for masterchain (see DownloadBlockNew)
  checked_proof_link();
}

void WaitBlockData::checked_proof_link() {
  CHECK(handle_->id().is_masterchain() ? handle_->inited_proof() : handle_->inited_proof_link());
  if (!handle_->received()) {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::Unit> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &WaitBlockData::abort_query, R.move_as_error_prefix("db set error: "));
      } else {
        td::actor::send_closure(SelfId, &WaitBlockData::finish_query);
      }
    });

#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
    note_storing_for_test(handle_->id(), data_->data().as_slice());
#endif
    td::actor::send_closure(manager_, &ValidatorManager::set_block_data, handle_, data_, std::move(P));
  } else {
    finish_query();
  }
}

void WaitBlockData::force_read_from_db() {
  if (reading_from_db_) {
    return;
  }
  CHECK(handle_->id().is_masterchain() ? handle_->inited_proof() : handle_->inited_proof_link());
  CHECK(handle_->received());
  reading_from_db_ = true;

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::Ref<BlockData>> R) {
    if (R.is_error()) {
      td::actor::send_closure(SelfId, &WaitBlockData::abort_query, R.move_as_error_prefix("db read error: "));
    } else {
      td::actor::send_closure(SelfId, &WaitBlockData::got_block_data_from_db, R.move_as_ok());
    }
  });

  td::actor::send_closure(manager_, &ValidatorManager::get_block_data_from_db, handle_, std::move(P));
}

void WaitBlockData::got_static_file(td::BufferSlice data) {
  // Round 141 MEDIUM fix: convert the file-hash CHECK into a
  // structured error.  Pre-fix arbitrary bytes placed at
  // static/<expected_file_hash> trip a validator abort here
  // because StaticFilesDb::load_file() returns whatever is on
  // disk without verifying the content matches the requested
  // file hash.  Round 138 closed this same class in BlockQ::
  // init for the regular block path, but the static / hardfork
  // download path arrived through this special branch.  Now we
  // surface the mismatch as an abort_query so the validator
  // logs the corruption and returns a structured error to the
  // wait-block-data caller instead of crashing.
  auto actual_hash = td::sha256_bits256(data.as_slice());
  if (actual_hash != handle_->id().file_hash) {
    abort_query(td::Status::Error(
        PSLICE() << "static file integrity error: bytes for "
                 << handle_->id().to_str()
                 << " produce file hash 0x" << actual_hash.to_hex()
                 << " (expected 0x" << handle_->id().file_hash.to_hex()
                 << ")"));
    return;
  }

  auto R = create_block(handle_->id(), std::move(data));
  if (R.is_error()) {
    LOG(ERROR) << "bad static file block: " << R.move_as_error();
    start();
    return;
  }
  data_ = R.move_as_ok();

  CHECK(is_hardfork_ || !handle_->id().is_masterchain());

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::Unit> R) {
    if (R.is_error()) {
      td::actor::send_closure(SelfId, &WaitBlockData::abort_query, R.move_as_error_prefix("bad static file block: "));
    } else {
      td::actor::send_closure(SelfId, &WaitBlockData::finish_query);
    }
  });
  run_hardfork_accept_block_query(handle_->id(), data_, manager_, std::move(P));
}

td::Result<td::BufferSlice> WaitBlockData::generate_proof(BlockIdExt id, td::Ref<vm::Cell> block_root,
                                                          td::Ref<block::BlockSignatureSet> signatures,
                                                          td::Ref<MasterchainState> state,
                                                          PendingBlockProofFailureSource &failure_source) {
  failure_source = PendingBlockProofFailureSource::BlockBytes;
  if (!id.is_masterchain()) {
    return td::Status::Error("cannot create proof for non-masterchain block");
  }
  if (signatures.is_null()) {
    failure_source = PendingBlockProofFailureSource::FinalityEvidence;
    return td::Status::Error("block signatures are null");
  }
  if (!signatures->is_final()) {
    failure_source = PendingBlockProofFailureSource::FinalityEvidence;
    return td::Status::Error("cannot create masterchain proof with non-final signatures");
  }
  if (state.is_null()) {
    failure_source = PendingBlockProofFailureSource::TrustedContext;
    return td::Status::Error(ErrorCode::notready, "masterchain state is not ready");
  }

  TRY_RESULT(proof_root, generate_block_proof_root_impl(id, std::move(block_root)));
  failure_source = PendingBlockProofFailureSource::TrustedContext;
  TRY_RESULT(config, state->get_config_holder());
  auto vset = config->get_validator_set(id.shard_full(), proof_root.gen_utime, proof_root.catchain_seqno);
  if (vset.is_null()) {
    return td::Status::Error(ErrorCode::notready, "failed to compute validator set for masterchain proof");
  }
  // A set derived from a stale local state must not make us discard an honest
  // certificate. Conversely, once the trusted set agrees with the block
  // header, a differing carrier set identifies the independently received
  // evidence as the bad input.
  const auto identity_verdict =
      pending_block_proof_identity_verdict({proof_root.catchain_seqno, proof_root.validator_set_hash},
                                           {vset->get_catchain_seqno(), vset->get_validator_set_hash()},
                                           {signatures->get_catchain_seqno(), signatures->get_validator_set_hash()});
  if (identity_verdict == PendingBlockProofIdentityVerdict::ContextMismatch) {
    return td::Status::Error(ErrorCode::notready, "validator set context does not match block header");
  }
  failure_source = PendingBlockProofFailureSource::FinalityEvidence;
  if (identity_verdict == PendingBlockProofIdentityVerdict::EvidenceMismatch) {
    return td::Status::Error(ErrorCode::protoviolation, "finality evidence set does not match block header");
  }
  TRY_RESULT(signatures_cell, signatures->serialize(vset));
  failure_source = PendingBlockProofFailureSource::BlockBytes;
  return serialize_block_proof(id, std::move(proof_root.proof), true, std::move(signatures_cell));
}

td::Result<td::BufferSlice> WaitBlockData::generate_proof_link(BlockIdExt id, td::Ref<vm::Cell> block_root) {
  // Creating proof link. Similar to accept-block.cpp
  if (id.is_masterchain()) {
    return td::Status::Error("cannot create proof link for masterchain block");
  }
  TRY_RESULT(proof_root, generate_block_proof_root_impl(id, std::move(block_root)));
  return serialize_block_proof(id, std::move(proof_root.proof), false);
}

td::Result<td::Ref<vm::Cell>> WaitBlockData::generate_block_proof_root(BlockIdExt id,
                                                                       td::Ref<vm::Cell> block_root) {
  TRY_RESULT(proof_root, generate_block_proof_root_impl(id, std::move(block_root)));
  return std::move(proof_root.proof);
}

}  // namespace validator

}  // namespace tos
