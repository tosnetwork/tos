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
#pragma once

#include <atomic>
#include <map>
#include <memory>
#include <set>
#include <vector>

#include "download-route.h"
#include "full-node-query-handler.h"
#include "full-node.h"
#include "registry-snapshot.h"
#include "validator-telemetry.hpp"

namespace tos::validator::fullnode {

// A member of an own overlay that answers this node, and when it was sent the
// latest ping that it answered, which is never later than the answer itself. This
// node reached it; whether it reaches this node, or has any data, is not said.
struct InternalSource {
  adnl::AdnlNodeIdShort id;
  td::Timestamp last_answer;
};

class FullNodeFastSyncOverlay : public td::actor::Actor {
 public:
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_blockFinalityBroadcast& query, std::size_t received_bytes);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_outMsgQueueProofBroadcast& query);
  void process_block_finality_broadcast(PublicKeyHash src, tos_api::tosNode_blockFinalityBroadcast& query,
                                        std::size_t received_bytes);

  void process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcast& query);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcastCompressed& query);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_newBlockCandidateBroadcastCompressedV2& query);
  void process_block_candidate_broadcast(PublicKeyHash src, tos_api::tosNode_Broadcast& query);

  void process_telemetry_broadcast(adnl::AdnlNodeIdShort src,
                                   const tl_object_ptr<tos_api::validator_telemetry>& telemetry);

  template <class T>
  void process_broadcast(PublicKeyHash, T&) {
    VLOG(FULL_NODE_WARNING) << "dropping unknown broadcast";
  }
  void receive_broadcast(PublicKeyHash src, td::BufferSlice query);
  void receive_query(adnl::AdnlNodeIdShort src, td::BufferSlice query, td::Promise<adnl::AdnlQueryAnswer> promise);
  // The overlay has dropped a message of somebody whom it does not admit.
  void message_not_admitted();
  // Asked by the overlay about a broadcast of a sender that is no validator,
  // before it delivers it or passes it on.
  void check_broadcast(PublicKeyHash src, td::BufferSlice query, td::Promise<td::Unit> promise);
  // The same for a broadcast of the kind that carries blocks, before any part of it is kept.
  void precheck_broadcast(PublicKeyHash src, td::Promise<td::Unit> promise);

  void send_external_message(td::BufferSlice data);
  void process_broadcast(PublicKeyHash src, tos_api::tosNode_externalMessageBroadcast& query);
  void send_block_finality_broadcast(BlockFinalityBroadcast finality);
  void send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                            td::BufferSlice data);
  void send_out_msg_queue_proof_broadcast(td::Ref<OutMsgQueueProofBroadcast> broadcast);
  void send_validator_telemetry(tl_object_ptr<tos_api::validator_telemetry> telemetry);

  void collect_validator_telemetry(std::string filename);

  // Gives the route to download with, or an error when no member answers.
  void with_route(td::Promise<DownloadRoute*> promise);
  void get_sources(td::Promise<std::vector<InternalSource>> promise);
  // All identities of this node: none of them is a source for another.
  void set_local_ids(std::set<adnl::AdnlNodeIdShort> local_ids);

  void start_up() override;
  void tear_down() override;
  void alarm() override;

  void set_validators(std::vector<PublicKeyHash> root_public_keys,
                      std::vector<adnl::AdnlNodeIdShort> current_validators_adnl, td::uint32 max_user_message_size);
  void update_relays(std::vector<adnl::AdnlNodeIdShort> added, std::vector<adnl::AdnlNodeIdShort> removed);
  void set_member_certificate(overlay::OverlayMemberCertificate member_certificate);
  void set_params(bool receive_broadcasts, bool send_twostep_broadcasts, bool enable_plumtree_broadcast);

  FullNodeFastSyncOverlay(
      adnl::AdnlNodeIdShort local_id, ShardIdFull shard, FileHash zero_state_file_hash,
      std::vector<PublicKeyHash> root_public_keys, std::vector<adnl::AdnlNodeIdShort> current_validators_adnl,
      std::set<adnl::AdnlNodeIdShort> relays, overlay::OverlayMemberCertificate member_certificate,
      bool receive_broadcasts, bool send_twostep_broadcasts, bool enable_plumtree_broadcast,
      double broadcast_speed_multiplier, td::actor::ActorId<keyring::Keyring> keyring,
      td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<overlay::Overlays> overlays,
      td::actor::ActorId<ValidatorManagerInterface> validator_manager, td::actor::ActorId<FullNode> full_node,
      td::uint32 max_user_message_size, td::uint64 overlay_owner_number, std::shared_ptr<FullNodeRateLimiter> limiter,
      std::shared_ptr<RefusalAnswerBudget> refusal_answers, std::set<adnl::AdnlNodeIdShort> local_ids,
      ArchiveBudget<adnl::AdnlNodeIdShort> archive_budget, std::shared_ptr<std::atomic<size_t>> source_count)
      : local_id_(local_id)
      , shard_(shard)
      , root_public_keys_(std::move(root_public_keys))
      , current_validators_adnl_(std::move(current_validators_adnl))
      , relays_(std::move(relays))
      , member_certificate_(std::move(member_certificate))
      , receive_broadcasts_(receive_broadcasts)
      , send_twostep_broadcasts_(send_twostep_broadcasts)
      , enable_plumtree_broadcast_(enable_plumtree_broadcast)
      , broadcast_speed_multiplier_(broadcast_speed_multiplier)
      , zero_state_file_hash_(zero_state_file_hash)
      , keyring_(keyring)
      , adnl_(adnl)
      , overlays_(overlays)
      , validator_manager_(validator_manager)
      , full_node_(full_node)
      , max_user_message_size_(max_user_message_size)
      , overlay_owner_number_(overlay_owner_number)
      , query_handler_(validator_manager, std::move(limiter), shard, std::move(refusal_answers))
      , route_(this, local_id, std::move(archive_budget), adnl, overlays, validator_manager, {})
      , local_ids_(std::move(local_ids))
      , source_count_(std::move(source_count)) {
  }

 private:
  adnl::AdnlNodeIdShort local_id_;
  ShardIdFull shard_;
  std::vector<PublicKeyHash> root_public_keys_;
  // In order.
  std::vector<adnl::AdnlNodeIdShort> current_validators_adnl_;
  // Members as well, by the registry.
  std::set<adnl::AdnlNodeIdShort> relays_;
  overlay::OverlayMemberCertificate member_certificate_;
  bool receive_broadcasts_;
  bool send_twostep_broadcasts_;
  bool enable_plumtree_broadcast_;
  double broadcast_speed_multiplier_;
  FileHash zero_state_file_hash_;

  td::actor::ActorId<keyring::Keyring> keyring_;
  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  td::actor::ActorId<FullNode> full_node_;
  // As the chain's configuration has it.
  td::uint32 max_user_message_size_;
  // Higher than that of every actor `FullNodeFastSyncOverlays` made before.
  td::uint64 overlay_owner_number_;
  FullNodeQueryHandler query_handler_;
  DownloadRoute route_;

  // Members are pinged in turn, a few at a time. Those that answered the last
  // ping are the sources of downloads.
  static constexpr size_t kPingMembers = 5;
  static constexpr double kPingTimeout = 1.0;
  std::set<adnl::AdnlNodeIdShort> local_ids_;
  std::map<adnl::AdnlNodeIdShort, td::Timestamp> sources_;
  // The size of the table above, for the full node to read when it chooses a way.
  std::shared_ptr<std::atomic<size_t>> source_count_;
  td::Timestamp ping_at_;
  adnl::AdnlNodeIdShort last_pinged_ = adnl::AdnlNodeIdShort::zero();

  bool is_validator(adnl::AdnlNodeIdShort id) const;
  bool may_be_source(adnl::AdnlNodeIdShort id) const;
  void ping_members();
  void ping(adnl::AdnlNodeIdShort id);
  void got_pong(adnl::AdnlNodeIdShort id, td::Timestamp asked_at, td::Result<td::BufferSlice> answer);
  void remove_source(adnl::AdnlNodeIdShort id);
  void remove_former_sources();

  bool inited_ = false;
  overlay::OverlayIdFull overlay_id_full_;
  overlay::OverlayIdShort overlay_id_;
  UnixTime created_at_ = (UnixTime)td::Clocks::system();

  void try_init();
  void init();
  void get_stats_extra(td::Promise<std::string> promise);

  td::actor::ActorOwn<ValidatorTelemetry> telemetry_sender_;
  bool collect_telemetry_ = false;
  std::string telemetry_filename_;
  bool telemetry_rotate_failed_ = false;
  // Cap on the append-only validator-telemetry file. It grows with every
  // collected broadcast, so over a node's lifetime it is otherwise unbounded.
  // At the cap the file is rotated to a single ".old" sidecar. In steady state
  // total on-disk size stays within ~2x the cap plus one record of overshoot
  // (the size is checked before the write, not projected). The bound is
  // best-effort, matching the session-stats file: a pre-existing oversized file
  // becomes an oversized ".old" until the next rotation replaces it, and a
  // persistent rename/stat failure lets the active file keep growing (logged
  // once). It is not an unconditional storage ceiling.
  static constexpr td::int64 kMaxTelemetryFileBytes = 256 * (1 << 20);
};

class FullNodeFastSyncOverlays {
  friend struct FastSyncSelectionTest;

 public:
  std::pair<td::actor::ActorId<FullNodeFastSyncOverlay>, adnl::AdnlNodeIdShort> choose_overlay(
      ShardIdFull shard, bool require_validator = true);
  td::actor::ActorId<FullNodeFastSyncOverlay> get_masterchain_overlay_for(adnl::AdnlNodeIdShort adnl_id);
  // Where to download from, for this shard or its nearest parent: an overlay of
  // any local identity in which a member answers.
  td::actor::ActorId<FullNodeFastSyncOverlay> choose_download_overlay(ShardIdFull shard);
  // The sources of one local identity, by the shards of its overlays. A shard
  // of the chain may be served by the overlay of a parent.
  void get_sources(adnl::AdnlNodeIdShort local_id,
                   td::Promise<std::map<ShardIdFull, std::vector<InternalSource>>> promise);
  void set_local_ids(std::set<adnl::AdnlNodeIdShort> local_ids);
  void update_overlays(td::Ref<MasterchainState> state, std::set<adnl::AdnlNodeIdShort> my_adnl_ids,
                       std::set<ShardIdFull> monitoring_shards, const FileHash& zero_state_file_hash,
                       double broadcast_speed_multiplier, const td::actor::ActorId<keyring::Keyring>& keyring,
                       const td::actor::ActorId<adnl::Adnl>& adnl,
                       const td::actor::ActorId<overlay::Overlays>& overlays,
                       const td::actor::ActorId<ValidatorManagerInterface>& validator_manager,
                       const td::actor::ActorId<FullNode>& full_node,
                       const std::shared_ptr<FullNodeRateLimiter>& limiter,
                       const std::shared_ptr<RefusalAnswerBudget>& refusal_answers,
                       const ArchiveBudget<adnl::AdnlNodeIdShort>& archive_budget);
  void add_member_certificate(adnl::AdnlNodeIdShort local_id, overlay::OverlayMemberCertificate member_certificate);
  // Whether the key is the transport key of a validator of the previous, the
  // current or the next set. The overlays let these send without a check.
  bool is_validator(PublicKeyHash key) const;
  // The relays in the validator registry, of the same masterchain state as the validators above.
  const std::set<adnl::AdnlNodeIdShort>& relays() const {
    return relays_;
  }

 private:
  // All overlays there are hear of it, and the later ones start with the list.
  void set_relays(std::set<adnl::AdnlNodeIdShort> relays, BlockSeqno mc_seqno);

  struct Overlays {
    std::map<ShardIdFull, td::actor::ActorOwn<FullNodeFastSyncOverlay>> overlays_;
    // How many sources each of them has.
    std::map<ShardIdFull, std::shared_ptr<std::atomic<size_t>>> source_counts_;
    overlay::OverlayMemberCertificate current_certificate_;
    bool is_validator_{false};
  };

  std::map<adnl::AdnlNodeIdShort, Overlays> id_to_overlays_;  // local_id -> overlays
  std::map<adnl::AdnlNodeIdShort, std::vector<overlay::OverlayMemberCertificate>> member_certificates_;

  td::optional<BlockSeqno> last_key_block_seqno_;
  std::vector<PublicKeyHash> root_public_keys_;
  std::vector<adnl::AdnlNodeIdShort> current_validators_adnl_;
  // Of its own: a snapshot that is read elsewhere may be of another state.
  RegistryReader registry_{RegistryReadOptions{}};
  std::set<adnl::AdnlNodeIdShort> relays_;
  td::uint32 max_user_message_size_ = 0;
  td::uint64 last_actor_number_ = 0;
  std::set<adnl::AdnlNodeIdShort> local_ids_;
};

}  // namespace tos::validator::fullnode
