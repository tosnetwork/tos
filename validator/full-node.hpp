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

#include "full-node-shard.h"
#include "full-node.h"
//#include "tos-node-slave.h"
#include <map>
#include <queue>
#include <set>
#include <token-manager.h>

#include "interfaces/proof.h"
#include "interfaces/shard.h"
#include "nodeinfo/build-record-receiver.h"
#include "nodeinfo/build-record-sender.h"
#include "td/utils/LRUCache.h"

#include "external-message-dedup.h"
#include "full-node-custom-overlays.hpp"
#include "full-node-fast-sync-overlays.hpp"
#include "full-node-relay-dedup.h"
#include "rate-limiter.h"
#include "rebroadcaster-metrics.h"
#include "validator-transport-authority.h"

namespace tos {

namespace validator {

namespace fullnode {

// Where a download can go. A side that the node does not have is empty.
struct DownloadSides {
  td::actor::ActorId<FullNodeFastSyncOverlay> own;
  bool own_first = false;
  td::actor::ActorId<FullNodeShard> shard;
};

class FullNodeImpl : public FullNode {
  friend struct FastSyncSelectionTest;

 public:
  void update_dht_node(td::actor::ActorId<dht::Dht> dht) override {
    dht_ = dht;
  }

  void add_validator_adnl_id(adnl::AdnlNodeIdShort id) override;
  void del_validator_adnl_id(adnl::AdnlNodeIdShort id) override;
  void set_local_build_record_seats(std::vector<nodeinfo::MemberPair> seats) override;
  // Looks at the schedule of the node's own build records: asks the
  // masterchain overlay for its neighbours when a record is due. Run by the
  // actor's timer and after every change of what is eligible.
  void build_record_send_tick();
  // The clocks of the node's build records, for a test to replace: seconds
  // that do not go back for the schedule, and Unix time for `issued_at` and
  // for judging what is received.
  struct BuildRecordClock {
    std::function<double()> monotonic;
    std::function<td::int64()> system;
  };
  // To be called before anything is eligible: the schedule starts again at
  // the new clock's present.
  void set_build_record_clock(BuildRecordClock clock) {
    // Before anything was asked: the schedule starts over at the new clock.
    CHECK(build_record_question_.expired());
    build_record_clock_ = std::move(clock);
    build_record_sender_ = nodeinfo::BuildRecordSender(zero_state_file_hash_, build_record_sender_.build(),
                                                       build_record_clock_.monotonic());
    arm_build_record_timer();
  }
  const nodeinfo::BuildRecordReceiver& build_records() const {
    return build_records_;
  }
  void add_collator_adnl_id(adnl::AdnlNodeIdShort id) override;
  void del_collator_adnl_id(adnl::AdnlNodeIdShort id) override;

  void sign_shard_overlay_certificate(ShardIdFull shard_id, PublicKeyHash signed_key, td::uint32 expiry_at,
                                      td::uint32 max_size, td::Promise<td::BufferSlice> promise) override;
  void import_shard_overlay_certificate(ShardIdFull shard_id, PublicKeyHash signed_key,
                                        std::shared_ptr<tos::overlay::Certificate> cert,
                                        td::Promise<td::Unit> promise) override;

  void update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) override;
  void set_config(FullNodeConfig config) override;

  void add_custom_overlay(CustomOverlayParams params, td::Promise<td::Unit> promise) override;
  void del_custom_overlay(std::string name, td::Promise<td::Unit> promise) override;

  void on_new_masterchain_block(td::Ref<MasterchainState> state, std::set<ShardIdFull> shards_to_monitor);

  void sync_completed();

  void initial_read_complete(BlockHandle top_block);
  void send_ihr_message(AccountIdPrefixFull dst, td::BufferSlice data);
  void send_ext_message(AccountIdPrefixFull dst, td::BufferSlice data);
  void send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                            td::BufferSlice data, int mode);
  void send_block_finality_broadcast(BlockFinalityBroadcast finality, int mode);
  void send_out_msg_queue_proof_broadcast(td::Ref<OutMsgQueueProofBroadcast> broadcats);
  void download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout, td::Promise<ReceivedBlock> promise);
  void download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                           td::Promise<DownloadedPersistentState> promise);
  void download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                 td::uint32 priority, td::Timestamp timeout,
                                 td::Promise<DownloadedPersistentState> promise);
  void download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                            td::Promise<td::BufferSlice> promise);
  void download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                 td::Promise<td::BufferSlice> promise);
  void get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout, td::Promise<std::vector<BlockIdExt>> promise);
  void download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                        td::Timestamp timeout, td::uint32 window, bool speculative, td::Promise<std::string> promise);
  void probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                    td::Promise<startup_catchup::RoundResult> promise);
  void download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                    block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                    td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise);

  // The members that answer in the own overlays of a local identity.
  void get_internal_sources(adnl::AdnlNodeIdShort local_id,
                            td::Promise<std::map<ShardIdFull, std::vector<InternalSource>>> promise);

  void got_key_block_config(td::Ref<ConfigHolder> config, BlockSeqno key_block_seqno);
  void new_key_block(BlockHandle handle);

  void process_block_finality_broadcast(BlockFinalityBroadcast finality, PublicKeyHash source_peer,
                                        BroadcastSource source, bool send_to_custom) override;
  void process_block_candidate_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                                         td::BufferSlice data, BroadcastSource source, bool send_to_custom) override;
  void get_out_msg_queue_query_token(td::Promise<std::unique_ptr<ActionToken>> promise) override;

  void relay_external_message_to_fast_sync(ShardIdFull shard, td::BufferSlice data) override;
  void receive_fast_sync_external(PublicKeyHash src, td::BufferSlice data) override;
  void internal_member_seen(PublicKeyHash member) override;
  void internal_overlay_not_ready() override;
  void internal_message_not_admitted() override;
  // Every relay in the registry with the seconds since it was last seen in the
  // internal masterchain overlay, or nothing if it never was. That it was seen
  // means that it runs and that it reaches this node. It does not mean that it forwards anything.
  std::map<PublicKeyHash, std::optional<double>> relay_status() const;

  void shard_actor_gone(td::uint64 number) override;

  // The node starts in the public overlays. After `leave_public_overlays` it is
  // in none of them until `join_public_overlays`. `done` is answered once every
  // overlay is deleted; an error means that the node has not left, has been told
  // to join again, or has been asked to leave once more. A network without a
  // validator registry has no other way to reach the validators, so there the
  // node does not leave. Joining starts at once and has no answer.
  void leave_public_overlays(td::Promise<td::Unit> done);
  void join_public_overlays();

  void check_fast_sync_broadcast(PublicKeyHash src, td::BufferSlice broadcast, td::Promise<td::Unit> promise) override;
  const ExternalMessageStats& external_message_stats() const {
    return external_message_stats_;
  }
  void set_isolation(bool allowed, td::Promise<td::Unit> promise) override;
  void get_isolation_status(td::Promise<IsolationStatus> promise) override;
  // When a member of each of this node's internal overlays last answered.
  void got_internal_sources(std::map<ShardIdFull, std::optional<td::Timestamp>> last_answers);
  void set_validator_telemetry_filename(std::string value) override;

  void receive_build_record(nodeinfo::Delivery delivery, nodeinfo::DeliveryBudget::Permit permit) override;
  // The permits of the node's build records, for a test to read.
  std::shared_ptr<nodeinfo::DeliveryBudget> build_record_budget() const {
    return build_record_budget_;
  }
  void get_node_build_records(td::Promise<nodeinfo::CacheReading> promise) override;
  // Tells the receiver whether the overlay its records arrive on is active.
  void build_record_overlay_changed(td::uint64 generation, bool confirmed) override;
  void observe_build_record_reception();
  void collect(metrics::MetricsPromise promise) override;
  std::optional<metrics::CollectionReservation> reservation() const override {
    return metrics::labelled_metrics_reservation(nodeinfo::kMetricFamilies + nodeinfo::kSendMetricFamilies +
                                                     RebroadcasterMetrics::kFamilies + kExternalMessageMetricFamilies,
                                                 nodeinfo::kMetricResults + nodeinfo::kMetricFamilies +
                                                     nodeinfo::kSendResultCount + nodeinfo::kSendMetricFamilies +
                                                     RebroadcasterMetrics::kMetrics + ExternalMessageStats::kRefusals +
                                                     kExternalMessageMetricFamilies,
                                                 RebroadcasterMetrics::kMaxLabels, 64, 96);
  }

  void start_up() override;
  void alarm() override;

  FullNodeImpl(adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash, FullNodeOptions opts,
               td::actor::ActorId<keyring::Keyring> keyring, td::actor::ActorId<adnl::Adnl> adnl,
               td::actor::ActorId<dht::Dht> dht, td::actor::ActorId<overlay::Overlays> overlays,
               td::actor::ActorId<ValidatorManagerInterface> validator_manager,
               td::actor::ActorId<adnl::AdnlExtClient> client, std::string db_root,
               td::Promise<td::Unit> started_promise);

 private:
  struct ShardInfo {
    td::actor::ActorOwn<FullNodeShard> actor;
    PublicKeyHash local_id = PublicKeyHash::zero();
    bool active = false;
    bool enable_plumtree_broadcast = false;
    td::Timestamp delete_at = td::Timestamp::never();
  };

  void update_shard_actor(ShardIdFull shard, bool active, bool enable_plumtree_broadcast);
  void update_validator_transport_authority();

  adnl::AdnlNodeIdShort adnl_id_;
  FileHash zero_state_file_hash_;
  // Node build records heard on the masterchain's public overlay. Touched by
  // this actor alone.
  nodeinfo::BuildRecordReceiver build_records_;
  // The newest generation of the masterchain's public overlay this node has
  // heard of, and whether that one is confirmed. Word of an older one is
  // refused.
  td::uint64 build_record_overlay_generation_ = 0;
  bool build_record_overlay_confirmed_ = false;
  // One budget for the node, handed to every shard it creates, so that the
  // count of drops belongs to the node and outlives any shard. Only the
  // masterchain shard's callback takes permits.
  std::shared_ptr<nodeinfo::DeliveryBudget> build_record_budget_ = std::make_shared<nodeinfo::DeliveryBudget>();

  td::actor::ActorId<FullNodeShard> get_shard(AccountIdPrefixFull dst);
  td::actor::ActorId<FullNodeShard> get_shard(ShardIdFull shard, bool historical = false);
  std::map<ShardIdFull, ShardInfo> shards_;
  td::uint64 last_shard_actor_number_ = 0;
  // Every shard actor whose overlay may still exist: running or stopping.
  std::set<td::uint64> shard_actors_;
  bool public_overlays_left_ = false;
  td::Promise<td::Unit> leave_done_;
  void finish_leaving();
  bool has_validator_registry_ = false;

  // One rule for every download and every node: first inside while enough
  // validators answer there, and first in public otherwise. If that brings
  // nothing, the other side follows in the same download, so that neither
  // network can hold a node up. An isolated node has no public side.
  // Everything goes to the external master if there is one.
  DownloadSides get_download_sides(ShardIdFull shard, bool historical = false);
  std::set<adnl::AdnlNodeIdShort> local_adnl_ids() const;
  // For every new masterchain block, and when the node's own identities change: a node whose stored blocks end before it
  // knows its identities may need these overlays to get the next block.
  void update_internal_overlays();
  td::Ref<MasterchainState> last_masterchain_state_;
  std::set<ShardIdFull> last_monitoring_shards_;
  int wc_monitor_min_split_ = 0;

  td::actor::ActorId<keyring::Keyring> keyring_;
  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<dht::Dht> dht_;
  td::actor::ActorId<overlay::Overlays> overlays_;
  td::actor::ActorId<ValidatorManagerInterface> validator_manager_;
  td::actor::ActorId<adnl::AdnlExtClient> client_;

  // Catching up with the masterchain, block after block, from the block the
  // node started with. The first sync is complete once a recent block is
  // reached, or when no block has come for the initial delay.
  td::actor::Task<> get_next_blocks_loop();
  BlockHandle handle_;
  td::Promise<td::Unit> sync_promise_;
  td::Timestamp sync_completed_at_;

  std::string db_root_;

  PublicKeyHash sign_cert_by_ = PublicKeyHash::zero();
  std::vector<PublicKeyHash> validator_transport_roots_;
  // The key block whose configuration the roots above, and everything else
  // got_key_block_config derives, were last taken from.
  std::optional<BlockSeqno> applied_key_block_seqno_;
  ValidatorAdnlRefCounts local_validator_adnl_ids_;
  // The node's own build records. The seats are the engine's verified pairs;
  // the sender decides when a record is due for those of them that are
  // eligible now. Sending is on this actor's timer alone and nothing of the
  // node waits for it.
  std::vector<nodeinfo::MemberPair> local_build_record_seats_;
  BuildRecordClock build_record_clock_;
  nodeinfo::BuildRecordSender build_record_sender_;
  void list_build_record_pairs();
  void update_build_record_eligibility();
  // Alive for as long as the promise of the one question to the overlay is:
  // the promise holds the only strong reference, and gives it up when it
  // completes or is destroyed. The next question waits for that, however
  // long ago the answer was given up.
  std::weak_ptr<void> build_record_question_;
  void sync_build_record_question();
  void got_build_record_neighbours(td::uint64 token, td::Result<BuildRecordNeighbours> answer,
                                   std::shared_ptr<void> question);
  void arm_build_record_timer();
  td::Timestamp build_record_wakeup_at_;
  // The one alarm of this actor, for the earliest of its timers.
  void arm_alarm();
  std::map<adnl::AdnlNodeIdShort, int> local_collator_nodes_;

  td::Promise<td::Unit> started_promise_;
  FullNodeOptions opts_;

  FullNodeFastSyncOverlays fast_sync_overlays_;

  static constexpr std::size_t kExternalMessageMetricFamilies = 3;
  // Approved relays only.
  std::map<PublicKeyHash, double> relays_seen_at_;
  ExternalMessageDedup external_messages_;
  ExternalMessageStats external_message_stats_;
  ExternalMessageDedup::Sender external_message_sender(PublicKeyHash src) const;
  void admit_external_message(PublicKeyHash src, td::BufferSlice data, td::Promise<td::Unit> promise);
  void external_message_checked(ExternalMessageDedup::Token token, td::Result<td::Unit> result);
  void send_external_message_to_fast_sync(ShardIdFull shard, td::BufferSlice data);

  struct CustomOverlayInfo {
    CustomOverlayParams params_;
    std::map<adnl::AdnlNodeIdShort, td::actor::ActorOwn<FullNodeCustomOverlay>> actors_;  // our local id -> actor
  };
  std::map<std::string, CustomOverlayInfo> custom_overlays_;
  // Protocol version >= 3 binds the overlay id into two-step broadcast signatures; cached from the
  // latest masterchain state so custom overlays set the same gate as the consensus and fast-sync ones.
  bool custom_overlay_twostep_sign_overlay_id_ = false;
  void relay_verified_finality(BlockFinalityBroadcast finality, BroadcastSource source);
  static RebroadcasterMetrics::Source rebroadcast_source(BroadcastSource source);
  RebroadcasterMetrics rebroadcaster_metrics_;
  CustomOverlayRelay public_relay_{10000};
  CustomOverlayRelay custom_overlays_relay_{10000};

  void update_private_overlays();
  void update_custom_overlay(CustomOverlayInfo& overlay, bool force_recreate = false);

  // The configured addresses of all custom overlays together.
  std::map<adnl::AdnlNodeIdShort, td::IPAddress> configured_quic_endpoints() const;
  // Hands them over for dialling, without those of this node.
  void update_quic_endpoints();
  std::map<adnl::AdnlNodeIdShort, td::IPAddress> quic_endpoints_;  // as handed over last
  td::uint64 quic_endpoints_generation_ = 0;

  // Once a second.
  void isolation_tick();
  td::Timestamp isolation_tick_at_;

  // The addresses of the registered validators and relays are handed over for dialling. A node in the public
  // overlays does so too: one that has left them cannot be found in the DHT.
  void ask_registry();
  void got_registry_report(td::Result<RegistryReport> result);
  void update_registry_endpoints();
  void erase_local_ids(std::map<adnl::AdnlNodeIdShort, td::IPAddress>& endpoints) const;
  bool asking_registry_ = false;
  std::map<adnl::AdnlNodeIdShort, td::IPAddress> registry_endpoints_;  // as handed over last
  td::uint64 registry_endpoints_generation_ = 0;

  // What is known for the decision to leave the public network. A question that is not answered leaves
  // the last answer, which grows old, or none, which fulfils no condition.
  void ask_shard_client();
  void got_shard_client_time(td::Result<UnixTime> result);
  void ask_internal_sources();
  void ask_paths();
  void got_paths(td::Result<std::vector<quic::QuicSender::PathRecord>> result);
  IsolationInputs isolation_inputs() const;
  void update_isolation();
  // `reason` is why the node returns; without one it is the first condition that is not met.
  void carry_out(IsolationPolicy::Action action, std::string reason = {});
  void left_public_overlays(td::uint64 number, td::Result<td::Unit> result);
  void transport_limited(td::uint64 number, td::Result<td::Unit> result);
  std::string isolation_off_file() const {
    return db_root_ + "/validator-isolation-off";
  }
  RegistryReport registry_report_;
  bool asking_shard_client_ = false;
  UnixTime shard_client_time_ = 0;
  bool asking_paths_ = false;
  bool asking_internal_sources_ = false;
  std::vector<quic::QuicSender::PathRecord> paths_;
  std::map<ShardIdFull, UnixTime> shard_times_;
  UnixTime current_set_until_ = 0;
  IsolationPolicy isolation_;
  // What custom_overlays_relay_ decided to forward; nothing here decides.
  void send_block_finality_broadcast_to_custom_overlays(const BlockFinalityBroadcast& finality);
  void send_block_candidate_broadcast_to_custom_overlays(const BlockIdExt& block_id, CatchainSeqno cc_seqno,
                                                         td::uint32 validator_set_hash, const td::BufferSlice& data);

  std::string validator_telemetry_filename_;
  PublicKeyHash validator_telemetry_collector_key_ = PublicKeyHash::zero();

  void update_validator_telemetry_collector();

  td::actor::ActorOwn<TokenManager> out_msg_queue_query_token_manager_ =
      td::actor::create_actor<TokenManager>("tokens", /* max_tokens = */ 1);

  // The public overlays and the validators' own overlays have separate
  // allowances of the same size, so what the public asks for is not missing for
  // a validator that is behind. Only in public, where anyone may ask, the
  // allowance is divided among the sources and shards.
  std::shared_ptr<FullNodeRateLimiter> public_limiter_;
  std::shared_ptr<FullNodeRateLimiter> internal_limiter_;
  // Shared by the actors of both, so the answers to refusals are bounded once
  // for the node. Its counts are exported.
  std::shared_ptr<RefusalAnswerBudget> refusal_answers_ = std::make_shared<RefusalAnswerBudget>(
      default_refusal_answer_limits(), td::Timestamp::now(), &health::node_state.refusal_answers);

  static std::shared_ptr<FullNodeRateLimiter> make_limiter(const FullNodeOptions& opts, bool with_shares);
};

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
