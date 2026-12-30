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

#include "adnl/adnl-ext-client.h"
#include "net/download-state.hpp"
#include "validator/interfaces/block-handle.h"

#include "download-route.h"
#include "full-node-shard-admission.h"
#include "full-node.h"

namespace tos {

namespace validator {

namespace fullnode {

// What a shard's overlay answered when asked for its neighbours before a
// node build record is sent: how many, and which overlay answered. A shard
// numbers every overlay it creates; a record goes out only through the
// overlay that was counted.
struct BuildRecordNeighbours {
  td::uint32 count{0};
  td::uint64 overlay_generation{0};
};

class FullNodeShard : public td::actor::Actor {
 public:
  virtual ~FullNodeShard() = default;
  virtual WorkchainId get_workchain() const = 0;
  virtual ShardId get_shard() const = 0;
  virtual ShardIdFull get_shard_full() const = 0;

  virtual void update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) = 0;
  virtual void set_active(bool active) = 0;
  virtual void set_params(bool active, bool enable_plumtree_broadcast) = 0;
  virtual void set_config(FullNodeConfig config) = 0;

  virtual void send_ihr_message(td::BufferSlice data) = 0;
  virtual void send_external_message(td::BufferSlice data) = 0;
  virtual void send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                                    td::BufferSlice data) = 0;
  virtual void send_block_finality_broadcast(BlockFinalityBroadcast finality) = 0;
  // The number of neighbours this shard's overlay has now: the peers a
  // simple broadcast sent now would go to, with the generation of the
  // overlay that was asked. An error while the shard has no overlay to ask,
  // and for an answer of an overlay the shard has replaced since it asked.
  virtual void get_build_record_neighbours(td::Promise<BuildRecordNeighbours> promise) = 0;
  // One node build record as a simple broadcast with flags 0, for the
  // overlay to sign with the transport key `send_as`. Sent only through the
  // overlay of `overlay_generation`, the one whose neighbours were counted:
  // if the shard has replaced that overlay, the record is dropped. Nothing
  // is answered: the overlay gives no receipt.
  virtual void send_build_record(td::uint64 overlay_generation, PublicKeyHash send_as, td::BufferSlice record) = 0;

  virtual void import_overlay_certificate(PublicKeyHash signed_key, std::shared_ptr<tos::overlay::Certificate> cert,
                                          td::Promise<td::Unit> promise) = 0;

  // The way to download through this overlay. It is to be used at once, on this actor's thread.
  virtual void with_route(td::Promise<DownloadRoute *> promise) = 0;
  virtual void probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                            td::Promise<startup_catchup::RoundResult> promise) = 0;

  virtual void update_validators(std::vector<PublicKeyHash> public_key_hashes, PublicKeyHash local_hash) = 0;

  static td::actor::ActorOwn<FullNodeShard> create(
      ShardIdFull shard, PublicKeyHash local_id, adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash,
      FullNodeOptions opts, std::shared_ptr<FullNodeRateLimiter> limiter,
      std::shared_ptr<RefusalAnswerBudget> refusal_answers, td::actor::ActorId<keyring::Keyring> keyring,
      td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<overlay::Overlays> overlays,
      td::actor::ActorId<ValidatorManagerInterface> validator_manager, td::actor::ActorId<adnl::AdnlExtClient> client,
      td::actor::ActorId<FullNode> full_node, bool active, bool enable_plumtree_broadcast,
      std::shared_ptr<nodeinfo::DeliveryBudget> build_records = nullptr, td::uint64 overlay_owner_number = 0);
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
