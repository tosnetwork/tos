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

#include <utility>
#include <vector>

#include "adnl/adnl-ext-client.h"
#include "adnl/adnl.h"
#include "dht/dht.h"
#include "net/archive-parallel.h"
#include "nodeinfo/build-record-receiver.h"
#include "overlay/overlays.h"
#include "td/actor/actor.h"
#include "td/utils/port/IPAddress.h"
#include "tos/tos-types.h"
#include "validator/validator.h"

#include "full-node-shard-admission.h"
#include "isolation-policy.h"
#include "types.h"

namespace tos {

namespace validator {

namespace fullnode {

constexpr int VERBOSITY_NAME(FULL_NODE_WARNING) = verbosity_WARNING;
// Per-message serialization timings: DEBUG. At WARNING they were a fifth of a
// validator's default log.
constexpr int VERBOSITY_NAME(FULL_NODE_BENCHMARK) = verbosity_DEBUG;
constexpr int VERBOSITY_NAME(FULL_NODE_NOTICE) = verbosity_INFO;
constexpr int VERBOSITY_NAME(FULL_NODE_INFO) = verbosity_DEBUG;
constexpr int VERBOSITY_NAME(FULL_NODE_DEBUG) = verbosity_DEBUG;
constexpr int VERBOSITY_NAME(FULL_NODE_EXTRA_DEBUG) = verbosity_DEBUG + 1;

struct FullNodeConfig {
  FullNodeConfig() = default;
  FullNodeConfig(const tl_object_ptr<tos_api::engine_validator_fullNodeConfig>& obj);
  tl_object_ptr<tos_api::engine_validator_fullNodeConfig> tl() const;
  bool operator==(const FullNodeConfig& rhs) const = default;

  bool ext_messages_broadcast_disabled_ = false;
};

// What the full node needs from the engine to decide whether it leaves the public network.
struct IsolationOptions {
  // --validator-isolation is set.
  bool enabled_ = false;
  // Limits the transport to these addresses, as IPAddress::get_ipv4 returns them, or opens it to all if
  // there is no list. The number rises with each call. An error means that it is refused.
  std::function<void(td::uint64 number, std::optional<std::set<td::uint32>> only, td::Promise<td::Unit>)>
      set_transport_;
  // The default of --archive-ttl.
  static constexpr double kUsualArchiveTtl = 86400 * 7;
  // The node keeps archived blocks for longer than that, so others may depend on it.
  bool keeps_long_history_ = true;
  // --not-all-shards is not set.
  bool follows_every_shard_ = false;
  // The records of the paths between one identity of this node and some peers.
  std::function<void(adnl::AdnlNodeIdShort, std::vector<adnl::AdnlNodeIdShort>,
                     td::Promise<std::vector<quic::QuicSender::PathRecord>>)>
      get_path_records_;
};

struct IsolationStatus {
  IsolationPolicy::State state;
  std::vector<IsolationUnmet> unmet;
};

const char* isolation_state_name(IsolationPolicy::State state);

struct FullNodeOptions {
  IsolationOptions isolation_{};
  ArchiveBudget<adnl::AdnlNodeIdShort> archive_budget{};
  FullNodeConfig config_;
  bool public_rebroadcast_enabled_ = false;
  td::uint32 public_rebroadcast_fanout_ = 50;
  // The relays the operator approves of, by the transport key they sign with:
  // user messages from each have places of their own among the checks in
  // progress. At most ExternalMessageDedup::max_approved_relays().
  std::set<PublicKeyHash> approved_relays_{};
  // Adds one relay, named by its full-node ADNL id in hexadecimal. The same
  // relay twice counts once.
  static td::Status add_approved_relay(std::set<PublicKeyHash>& relays, td::Slice id);
  double public_broadcast_speed_multiplier_ = 1.0;
  double private_broadcast_speed_multiplier_ = 1.0;
  double fast_sync_broadcast_speed_multiplier_ = 1.0;
  double initial_sync_delay_ = 60.0;
  double ratelimit_window_size_ = k_default_ratelimit_window_size;
  size_t ratelimit_global_ = k_default_ratelimit_global, ratelimit_heavy_ = k_default_ratelimit_heavy,
         ratelimit_medium_ = k_default_ratelimit_medium;
};

struct CustomOverlayParams {
  std::string name_;
  std::vector<adnl::AdnlNodeIdShort> nodes_;
  std::map<adnl::AdnlNodeIdShort, int> msg_senders_;
  std::set<adnl::AdnlNodeIdShort> block_senders_;
  std::vector<ShardIdFull> sender_shards_;
  // Where members listen for QUIC, for those whose address is configured.
  std::map<adnl::AdnlNodeIdShort, td::IPAddress> quic_endpoints_;
  bool skip_public_msg_send_ = false;

  bool send_shard(const ShardIdFull& shard) const;
  static td::Result<CustomOverlayParams> fetch(const tos_api::engine_validator_customOverlay& f);
};

class FullNode : public td::actor::Actor, public metrics::AsyncCollector {
 public:
  virtual ~FullNode() = default;

  virtual void update_dht_node(td::actor::ActorId<dht::Dht> dht) = 0;

  virtual void add_validator_adnl_id(adnl::AdnlNodeIdShort id) = 0;
  virtual void del_validator_adnl_id(adnl::AdnlNodeIdShort id) = 0;
  // The seats of the current and next validator sets this node holds, each
  // the pair of one descriptor that passed the node's own check of identity,
  // consensus key and transport key. The node reports its build for these
  // seats and for no other. Replaces the list given before.
  virtual void set_local_build_record_seats(std::vector<nodeinfo::MemberPair> seats) = 0;
  virtual void add_collator_adnl_id(adnl::AdnlNodeIdShort id) = 0;
  virtual void del_collator_adnl_id(adnl::AdnlNodeIdShort id) = 0;

  virtual void sign_shard_overlay_certificate(ShardIdFull shard_id, PublicKeyHash signed_key, td::uint32 expiry_at,
                                              td::uint32 max_size, td::Promise<td::BufferSlice> promise) = 0;
  virtual void import_shard_overlay_certificate(ShardIdFull shard_id, PublicKeyHash signed_key,
                                                std::shared_ptr<tos::overlay::Certificate> cert,
                                                td::Promise<td::Unit> promise) = 0;

  virtual void update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) = 0;
  virtual void set_config(FullNodeConfig config) = 0;

  virtual void add_custom_overlay(CustomOverlayParams params, td::Promise<td::Unit> promise) = 0;
  virtual void del_custom_overlay(std::string name, td::Promise<td::Unit> promise) = 0;

  virtual void process_block_finality_broadcast(BlockFinalityBroadcast finality, PublicKeyHash source_peer,
                                                BroadcastSource source, bool send_to_custom) = 0;
  virtual void process_block_candidate_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                                 td::uint32 validator_set_hash, td::BufferSlice data,
                                                 BroadcastSource source, bool send_to_custom) = 0;
  virtual void get_out_msg_queue_query_token(td::Promise<std::unique_ptr<ActionToken>> promise) = 0;

  virtual void relay_external_message_to_fast_sync(ShardIdFull shard, td::BufferSlice data) = 0;
  virtual void receive_fast_sync_external(PublicKeyHash src, td::BufferSlice data) = 0;
  // `member` has shown a valid certificate, or is a validator, and has asked
  // this node something in the internal masterchain overlay.
  virtual void internal_member_seen(PublicKeyHash member) = 0;
  // An internal overlay was given a user message before it was ready, and has not sent it.
  virtual void internal_overlay_not_ready() = 0;
  // An internal overlay has dropped a message whose sender showed no valid certificate and is no validator.
  virtual void internal_message_not_admitted() = 0;
  // The shard actor of this number has stopped, and its public overlay is deleted.
  virtual void shard_actor_gone(td::uint64 number) = 0;
  // A whole broadcast in an internal overlay whose sender is no validator. The
  // answer says whether it may be delivered and passed on.
  virtual void check_fast_sync_broadcast(PublicKeyHash src, td::BufferSlice broadcast, td::Promise<td::Unit> promise) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "broadcasts of the internal overlays are not checked"));
  }
  // The operator allows the node to leave the public network, or forbids it, also after a restart. An
  // error means that the choice is not stored.
  virtual void set_isolation(bool allowed, td::Promise<td::Unit> promise) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "there is no isolation here"));
  }
  virtual void get_isolation_status(td::Promise<IsolationStatus> promise) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "there is no isolation here"));
  }
  virtual void set_validator_telemetry_filename(std::string value) = 0;

  // A simple broadcast of the masterchain's public overlay that has the shape
  // of a node build record, with the facts of its entry. The permit returns
  // when this call ends.
  virtual void receive_build_record(nodeinfo::Delivery delivery, nodeinfo::DeliveryBudget::Permit permit) = 0;
  // What the node holds of node build records now, for a read interface. It
  // is read on the full node's actor and handed over by value.
  virtual void get_node_build_records(td::Promise<nodeinfo::CacheReading> promise) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "node build records are not served"));
  }
  // The masterchain shard's word on the public overlay node build records
  // arrive by. Each overlay the shard creates has a generation, greater than
  // any before it in this process. `confirmed` false: the overlay of this
  // generation is being created, or is withdrawn. `confirmed` true: the
  // overlay manager has answered for it, after its creation and its receive
  // rules.
  virtual void build_record_overlay_changed(td::uint64 generation, bool confirmed) {
  }

  virtual void import_fast_sync_member_certificate(adnl::AdnlNodeIdShort local_id,
                                                   overlay::OverlayMemberCertificate cert) = 0;

  static constexpr td::uint32 max_block_size() {
    return 4 << 20;
  }
  static constexpr td::uint32 max_proof_size() {
    return 4 << 20;
  }
  static constexpr td::uint64 max_zerostate_size() {
    return 16 << 20;
  }
  // Overlay admission limits derived from the options, and a check that they
  // can admit one of every mandatory request from a single source.
  static FullNodeRateLimits rate_limits(const FullNodeOptions& opts);
  static td::Status check_rate_limits(const FullNodeOptions& opts);
  enum { broadcast_mode_public = 1, broadcast_mode_fast_sync = 2, broadcast_mode_custom = 4 };

  static constexpr td::int32 MAX_FAST_SYNC_OVERLAY_CLIENTS = 5;

  static td::actor::ActorOwn<FullNode> create(adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash,
                                              FullNodeOptions opts, td::actor::ActorId<keyring::Keyring> keyring,
                                              td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<dht::Dht> dht,
                                              td::actor::ActorId<overlay::Overlays> overlays,
                                              td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                                              td::actor::ActorId<adnl::AdnlExtClient> client, std::string db_root,
                                              td::Promise<td::Unit> started_promise);
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
