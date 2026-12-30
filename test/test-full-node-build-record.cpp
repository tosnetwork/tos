/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */

// The node build record in the production full node, without a network.
//
// The production FullNodeImpl runs with its production masterchain shard
// actor. The overlay manager is a stand-in that keeps the callback each shard
// registers and lets the test deliver through it, either by calling one of
// its entries directly or by handing a signed frame to a production overlay
// object built over that same callback, so that the overlay's own signature
// check stands between the frame and the node. The validator manager is the
// production one with its start-up suppressed. The validator sets reach the
// node the way a key block's configuration does.
//
// The cache is read the only way step 2 exposes it: through the node's
// metric collector.

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-ext-client.h"
#include "auto/tl/lite_api.hpp"
#include "auto/tl/tos_api.hpp"
#include "block/validator-set.h"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "overlay/overlay.hpp"
#include "overlay/overlays.h"
#include "td/actor/actor.h"
#include "td/utils/Time.h"
#include "td/utils/crypto.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "tl-utils/lite-utils.hpp"
#include "tl-utils/tl-utils.hpp"
#include "validator/fabric.h"
#include "validator/full-node-shard.hpp"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/ext-message-pool.hpp"
#include "validator/impl/shard.hpp"
#include "validator/manager.hpp"
#include "validator/nodeinfo/build-record-lite.h"
#include "validator/nodeinfo/build-record-receiver.h"

namespace {

using namespace tos;
using namespace tos::validator;
using namespace tos::validator::fullnode;
namespace ni = tos::nodeinfo;

td::Bits256 bits(td::uint8 fill, td::uint8 last) {
  td::Bits256 value;
  value.as_slice().fill(static_cast<char>(fill));
  value.as_slice()[31] = static_cast<char>(last);
  return value;
}

const td::Bits256 kZeroStateFileHash = bits(0xa0, 1);
const adnl::AdnlNodeIdShort kLocal{bits(0xb0, 1)};
const adnl::AdnlNodeIdShort kPeer{bits(0xb0, 2)};

// A validator: the key its descriptor carries, from which its stable identity
// derives, and the key its node signs broadcasts with.
struct Validator {
  td::Bits256 consensus_key;
  PrivateKey transport;

  PublicKey public_key() const {
    return transport.compute_public_key();
  }
  td::Bits256 validator_id() const {
    return block::classical_validator_id(Ed25519_PublicKey{consensus_key}).value;
  }
  ValidatorDescr descriptor() const {
    return ValidatorDescr{Ed25519_PublicKey{consensus_key}, 1, public_key().compute_short_id().bits256_value()};
  }
};

Validator make_validator(td::uint8 n, td::uint8 transport = 0) {
  return Validator{bits(0x10, n), PrivateKey{privkeys::Ed25519{bits(static_cast<td::uint8>(0x70 + transport), n)}}};
}

td::int64 now() {
  return static_cast<td::int64>(td::Clocks::system());
}

std::string record(const td::Bits256 &validator_id, td::int64 issued_at) {
  ni::BuildRecord value;
  value.network = kZeroStateFileHash;
  value.validator_id = validator_id;
  value.issued_at = static_cast<td::int32>(issued_at);
  value.client = ni::kClientCpp;
  value.commit.fill(0x5c);
  value.supported_version = 16;
  return ni::encode_build_record(value).move_as_ok();
}

overlay::OverlayIdShort shard_overlay_id(ShardIdFull shard) {
  auto hash =
      create_hash_tl_object<tos_api::tosNode_shardPublicOverlayId>(shard.workchain, shard.shard, kZeroStateFileHash);
  td::BufferSlice name{32};
  name.as_slice().copy_from(as_slice(hash));
  return overlay::OverlayIdFull{std::move(name)}.compute_short_id();
}

// The configuration of a key block, as far as the full node reads it.
class Config final : public ConfigHolder {
 public:
  Config(std::vector<Validator> previous, std::vector<Validator> current, std::optional<std::vector<Validator>> next)
      : previous_(set_of(std::move(previous))), current_(set_of(std::move(current))) {
    if (next.has_value()) {
      next_ = set_of(std::move(*next));
    }
  }
  td::Ref<block::ValidatorSet> get_total_validator_set(int next) const override {
    return next < 0 ? previous_ : next == 0 ? current_ : next_;
  }
  td::Ref<block::ValidatorSet> get_validator_set(ShardIdFull, UnixTime, CatchainSeqno) const override {
    return {};
  }
  std::pair<UnixTime, UnixTime> get_validator_set_start_stop(int) const override {
    return {0, 0};
  }
  td::int32 get_global_id() const override {
    return 0;
  }
  td::Result<td::int32> get_config_global_id() const override {
    return 0;
  }
  ValidatorSessionConfig get_consensus_config() const override {
    return {};
  }
  td::optional<SelectedNewConsensusConfig> get_selected_new_consensus_config(WorkchainId) const override {
    return {};
  }

 private:
  static td::Ref<block::ValidatorSet> set_of(std::vector<Validator> validators) {
    if (validators.empty()) {
      return {};
    }
    std::vector<ValidatorDescr> descriptors;
    for (const auto &v : validators) {
      descriptors.push_back(v.descriptor());
    }
    return td::Ref<block::ValidatorSet>{true, 0, ShardIdFull{}, std::move(descriptors)};
  }
  td::Ref<block::ValidatorSet> previous_, current_, next_;
};

// Passes every call on to the callback a shard registered, so that a
// production overlay object can be built over it.
class Forward final : public overlay::Overlays::Callback {
 public:
  explicit Forward(overlay::Overlays::Callback *to) : to_(to) {
  }
  void receive_message(adnl::AdnlNodeIdShort src, overlay::OverlayIdShort id, td::BufferSlice data) override {
    to_->receive_message(src, id, std::move(data));
  }
  void receive_broadcast(PublicKeyHash src, overlay::OverlayIdShort id, td::BufferSlice data) override {
    to_->receive_broadcast(src, id, std::move(data));
  }
  void receive_broadcast_with_extra(PublicKeyHash src, overlay::OverlayIdShort id, td::BufferSlice data,
                                    td::BufferSlice extra) override {
    to_->receive_broadcast_with_extra(src, id, std::move(data), std::move(extra));
  }
  void receive_simple_broadcast(overlay::SimpleBroadcastInfo info, overlay::OverlayIdShort id,
                                td::BufferSlice data) override {
    to_->receive_simple_broadcast(std::move(info), id, std::move(data));
  }
  void check_broadcast(PublicKeyHash src, overlay::OverlayIdShort id, td::BufferSlice data,
                       td::Promise<td::Unit> promise) override {
    to_->check_broadcast(src, id, std::move(data), std::move(promise));
  }

 private:
  overlay::Overlays::Callback *to_;
};

// The overlay manager's stand-in. It keeps what each shard registers and
// sends nothing anywhere.
class Overlays final : public overlay::Overlays {
 public:
  struct Registered {
    overlay::OverlayIdFull full_id;
    std::unique_ptr<Callback> callback;
    overlay::OverlayPrivacyRules rules;
    std::unique_ptr<overlay::OverlayImpl> overlay;
  };

  bool has(overlay::OverlayIdShort id) const {
    return registered_.contains(id);
  }
  std::size_t authorized_keys(overlay::OverlayIdShort id, const std::vector<PublicKeyHash> &keys) {
    std::size_t count = 0;
    for (const auto &key : keys) {
      count += registered_.at(id).rules.is_authorized_key(key) ? 1 : 0;
    }
    return count;
  }

  // The entries of the callback, called as an overlay calls them.
  void simple(overlay::OverlayIdShort id, PublicKey source, std::size_t signature_size, td::uint32 flags,
              td::BufferSlice data) {
    registered_.at(id).callback->receive_simple_broadcast(
        overlay::SimpleBroadcastInfo{std::move(source), signature_size, flags, static_cast<td::uint32>(now())}, id,
        std::move(data));
  }
  void generic(overlay::OverlayIdShort id, PublicKeyHash source, td::BufferSlice data) {
    registered_.at(id).callback->receive_broadcast(source, id, std::move(data));
  }
  void generic_with_extra(overlay::OverlayIdShort id, PublicKeyHash source, td::BufferSlice data) {
    registered_.at(id).callback->receive_broadcast_with_extra(source, id, std::move(data), td::BufferSlice("extra"));
  }
  // A frame from a peer, through a production overlay over the registered
  // callback and with the registered rules: the overlay checks the date, the
  // source and the signature before anything reaches the callback.
  void frame(overlay::OverlayIdShort id, td::BufferSlice data) {
    auto &entry = registered_.at(id);
    if (!entry.overlay) {
      overlay::OverlayOptions options;
      options.max_neighbours_ = 0;
      options.enable_plumtree_broadcast_ = false;
      entry.overlay = std::make_unique<overlay::OverlayImpl>(
          td::actor::ActorId<keyring::Keyring>{}, td::actor::ActorId<adnl::Adnl>{},
          td::actor::ActorId<adnl::AdnlSenderEx>{}, td::actor::ActorId<overlay::OverlayManager>{},
          td::actor::ActorId<dht::Dht>{}, kLocal, entry.full_id.clone(), overlay::OverlayType::Public,
          std::vector<adnl::AdnlNodeIdShort>{}, std::vector<PublicKeyHash>{}, overlay::OverlayMemberCertificate{},
          std::make_unique<Forward>(entry.callback.get()), entry.rules, "full-node-build-record-test",
          std::move(options));
    }
    entry.overlay->receive_message(kPeer, nullptr, std::move(data));
  }

  void create_public_overlay_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdFull id, std::unique_ptr<Callback> callback,
                                overlay::OverlayPrivacyRules rules, td::string, overlay::OverlayOptions) override {
    ++membership_updates;
    auto short_id = id.compute_short_id();
    registered_[short_id] = Registered{std::move(id), std::move(callback), std::move(rules), nullptr};
    created++;
  }
  void delete_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdShort id) override {
    ++membership_updates;
    if (!keep_callbacks) {
      registered_.erase(id);
    }
  }
  // What the node has asked of the overlay manager: the times it set an
  // overlay's rules, which hold the keys the overlay authorizes, and the
  // times it created or deleted an overlay or changed a certificate or a
  // member list.
  std::size_t rule_updates = 0;
  std::size_t membership_updates = 0;
  // How the registered rules treat a simple broadcast of a record signed
  // with this key.
  overlay::BroadcastCheckResult source_check(overlay::OverlayIdShort id, PublicKeyHash key) {
    return registered_.at(id).rules.check_rules(key, static_cast<td::uint32>(ni::kRecordSize), false, false);
  }
  // Set to go on delivering through the callback of a shard that is gone, as
  // an overlay may for a moment.
  bool keep_callbacks = false;
  void set_privacy_rules(adnl::AdnlNodeIdShort, overlay::OverlayIdShort id, overlay::OverlayPrivacyRules rules,
                         td::uint64) override {
    ++rule_updates;
    auto it = registered_.find(id);
    if (it == registered_.end()) {
      return;
    }
    it->second.rules = rules;
    if (it->second.overlay) {
      it->second.overlay->set_privacy_rules(std::move(rules));
    }
  }
  // Answered as the overlay manager answers: an error for an overlay that
  // is not registered, and a count, here of no neighbour at all, for one
  // that is. While `hold_counts` is set the answers wait in `held_counts`,
  // each with the overlay registration it was asked about.
  void get_overlay_neighbours_count(adnl::AdnlNodeIdShort, overlay::OverlayIdShort id,
                                    td::Promise<td::uint32> promise) override {
    if (!registered_.contains(id)) {
      promise.set_error(td::Status::Error("no such overlay"));
      return;
    }
    counts_asked++;
    if (hold_counts) {
      held_counts.push_back(std::move(promise));
      return;
    }
    promise.set_value(td::uint32{0});
  }
  bool hold_counts = false;
  std::size_t counts_asked = 0;
  std::vector<td::Promise<td::uint32>> held_counts;
  std::size_t created = 0;
  void get_overlay_random_peers(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::uint32,
                                td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) override {
    promise.set_value({});
  }
  void send_query(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, overlay::OverlayIdShort, std::string,
                  td::Promise<td::BufferSlice> promise, td::Timestamp, td::BufferSlice, td::uint64) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }

  void update_dht_node(td::actor::ActorId<dht::Dht>) override {
  }
  void create_public_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::unique_ptr<Callback>,
                             overlay::OverlayPrivacyRules, td::string) override {
    ++membership_updates;
  }
  void create_semiprivate_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                                  std::vector<PublicKeyHash>, overlay::OverlayMemberCertificate,
                                  std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, td::string,
                                  overlay::OverlayOptions) override {
    ++membership_updates;
  }
  void create_private_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                              std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string) override {
    ++membership_updates;
  }
  void create_private_overlay_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                                 std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string,
                                 overlay::OverlayOptions) override {
    ++membership_updates;
  }
  void send_message(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  // The simple broadcasts handed over for sending, each with the local id
  // of the overlay it was handed to.
  void send_broadcast_ex(adnl::AdnlNodeIdShort local, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                         td::BufferSlice data) override {
    sent_simple.emplace_back(local, data.as_slice().str());
  }
  std::vector<std::pair<adnl::AdnlNodeIdShort, std::string>> sent_simple;
  void send_broadcast_fec(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast_fec_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                             td::BufferSlice) override {
  }
  void send_broadcast_fec_with_extra(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                                     td::BufferSlice, td::BufferSlice) override {
  }
  void send_broadcast_plumtree_fec(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                                   td::BufferSlice) override {
  }
  void send_broadcast_plumtree(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32, td::Bits256,
                               td::BufferSlice) override {
  }
  void get_plumtree_stats_records(
      adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
      td::Promise<std::vector<tl_object_ptr<tos_api::overlay_plumtreeStatsRecord>>> promise) override {
    promise.set_value({});
  }
  void update_certificate(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash,
                          std::shared_ptr<overlay::Certificate>) override {
    ++membership_updates;
  }
  void update_member_certificate(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, overlay::OverlayMemberCertificate,
                                 td::uint64) override {
    ++membership_updates;
  }
  void update_semiprivate_authorized_nodes(adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                                           std::vector<adnl::AdnlNodeIdShort>, std::vector<adnl::AdnlNodeIdShort>,
                                           td::uint64) override {
    ++membership_updates;
  }
  void update_root_member_list(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, std::vector<adnl::AdnlNodeIdShort>,
                               std::vector<PublicKeyHash>, overlay::OverlayMemberCertificate,
                               overlay::OverlayPrivacyRules, td::uint64) override {
    ++membership_updates;
  }
  void get_stats(td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise) override {
    promise.set_error(td::Status::Error("no stats"));
  }
  void forget_peer(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, adnl::AdnlNodeIdShort) override {
  }

 private:
  std::map<overlay::OverlayIdShort, Registered> registered_;
};

// The production validator manager with its start-up suppressed. It takes
// the full node's callback and counts the one kind of broadcast the test
// sends to see that other broadcasts still arrive.
class Manager final : public ValidatorManagerImpl {
 public:
  Manager(BlockIdExt zero_id, std::string root)
      : ValidatorManagerImpl(ValidatorManagerOptions::create(zero_id, zero_id), std::move(root), {}, {}, {}, {}) {
  }
  void start_up() override {
  }
  void install_callback(std::unique_ptr<Callback> callback, td::Promise<td::Unit> promise) override {
    callback_ = std::move(callback);
    // The manager's own code reaches the full node through the callback it
    // holds itself. It is handed one that passes on the one request this
    // test makes of it, so that the production manager answers the
    // lite-server query with the production full node's reading.
    ValidatorManagerImpl::install_callback(std::make_unique<ReadingCallback>(callback_.get()), std::move(promise));
  }
  void new_ihr_message(td::BufferSlice data) override {
    ihr_messages.push_back(data.as_slice().str());
  }
  void register_stats_provider(
      td::uint64, std::string,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)>) override {
  }
  void unregister_stats_provider(td::uint64) override {
  }

  // The read of a key block's proof, held until the test completes it, so
  // that two reads can complete in either order.
  void get_block_proof_link_from_db(ConstBlockHandle handle, td::Promise<td::Ref<ProofLink>> promise) override {
    proof_reads[handle->id().seqno()] = std::move(promise);
  }
  // A new key block, as the manager tells the full node of one.
  void notify_key_block(BlockHandle handle) {
    callback_->new_key_block(std::move(handle));
  }
  void complete_proof_read(BlockSeqno seqno, td::Ref<ProofLink> proof) {
    auto it = proof_reads.find(seqno);
    CHECK(it != proof_reads.end());
    it->second.set_value(std::move(proof));
    proof_reads.erase(it);
  }
  // The read of the zero state, which the node asks for when it is told of
  // the key block at height zero. It is held like the reads of the proofs.
  void get_shard_state_from_db(ConstBlockHandle handle, td::Promise<td::Ref<ShardState>> promise) override {
    CHECK(handle->id().seqno() == 0);
    state_reads.push_back(std::move(promise));
  }
  void complete_state_read(td::Ref<ShardState> state) {
    CHECK(!state_reads.empty());
    state_reads.front().set_value(std::move(state));
    state_reads.erase(state_reads.begin());
  }
  void fail_proof_read(BlockSeqno seqno) {
    auto it = proof_reads.find(seqno);
    CHECK(it != proof_reads.end());
    it->second.set_error(td::Status::Error("the read failed"));
    proof_reads.erase(it);
  }

  std::vector<std::string> ihr_messages;
  std::map<BlockSeqno, td::Promise<td::Ref<ProofLink>>> proof_reads;
  std::vector<td::Promise<td::Ref<ShardState>>> state_reads;

 private:
  class ReadingCallback final : public Callback {
   public:
    explicit ReadingCallback(Callback *target) : target_(target) {
    }
    void get_node_build_records(td::Promise<ni::CacheReading> promise) override {
      target_->get_node_build_records(std::move(promise));
    }

   private:
    Callback *target_;
  };
  std::unique_ptr<Callback> callback_;
};

// The proof of a key block, as far as the full node reads it: its
// configuration.
class KeyBlockProof final : public ProofLink {
 public:
  KeyBlockProof(BlockIdExt id, td::Ref<ConfigHolder> config) : id_(id), config_(std::move(config)) {
  }
  KeyBlockProof *make_copy() const override {
    return new KeyBlockProof(id_, config_);
  }
  BlockIdExt block_id() const override {
    return id_;
  }
  td::BufferSlice data() const override {
    return {};
  }
  td::Result<td::Ref<vm::Cell>> get_root_cell() const override {
    return td::Status::Error("not in this test");
  }
  td::Result<BlockSeqno> prev_key_mc_seqno() const override {
    return td::Status::Error("not in this test");
  }
  td::Result<td::Ref<ConfigHolder>> get_key_block_config() const override {
    return config_;
  }
  td::Result<BasicHeaderInfo> get_basic_header_info() const override {
    return td::Status::Error("not in this test");
  }

 private:
  BlockIdExt id_;
  td::Ref<ConfigHolder> config_;
};

// The zero state, as far as the full node reads it: its configuration.
class ZeroState final : public MasterchainStateQ {
 public:
  ZeroState(BlockIdExt id, td::Ref<ConfigHolder> config)
      : MasterchainStateQ(id, td::BufferSlice{}), config_(std::move(config)) {
  }
  td::Result<td::Ref<ConfigHolder>> get_config_holder() const override {
    return config_;
  }

 private:
  td::Ref<ConfigHolder> config_;
};

// A full node that judges nothing: it keeps the permit of every build record
// it is handed until told to let go, to hold the way to the cache full.
class HoldingFullNode final : public FullNode {
 public:
  void receive_build_record(ni::Delivery, ni::DeliveryBudget::Permit permit) override {
    held.push_back(std::move(permit));
  }
  void release() {
    held.clear();
  }
  std::vector<ni::DeliveryBudget::Permit> held;

  void collect(metrics::MetricsPromise promise) override {
    promise.set_value({});
  }
  void update_dht_node(td::actor::ActorId<dht::Dht>) override {
  }
  void add_validator_adnl_id(adnl::AdnlNodeIdShort) override {
  }
  void del_validator_adnl_id(adnl::AdnlNodeIdShort) override {
  }
  void set_local_build_record_seats(std::vector<ni::MemberPair>) override {
  }
  void add_collator_adnl_id(adnl::AdnlNodeIdShort) override {
  }
  void del_collator_adnl_id(adnl::AdnlNodeIdShort) override {
  }
  void sign_shard_overlay_certificate(ShardIdFull, PublicKeyHash, td::uint32, td::uint32,
                                      td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error("not in this test"));
  }
  void import_shard_overlay_certificate(ShardIdFull, PublicKeyHash, std::shared_ptr<overlay::Certificate>,
                                        td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("not in this test"));
  }
  void update_adnl_id(adnl::AdnlNodeIdShort, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void set_config(FullNodeConfig) override {
  }
  void add_custom_overlay(CustomOverlayParams, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("not in this test"));
  }
  void del_custom_overlay(std::string, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("not in this test"));
  }
  void process_block_finality_broadcast(BlockFinalityBroadcast, PublicKeyHash, BroadcastSource, bool) override {
  }
  void process_block_candidate_broadcast(BlockIdExt, CatchainSeqno, td::uint32, td::BufferSlice, BroadcastSource,
                                         bool) override {
  }
  void get_out_msg_queue_query_token(td::Promise<std::unique_ptr<ActionToken>> promise) override {
    promise.set_error(td::Status::Error("not in this test"));
  }
  void relay_external_message_to_fast_sync(ShardIdFull, td::BufferSlice) override {
  }
  void receive_fast_sync_external(PublicKeyHash, td::BufferSlice) override {
  }
  void internal_message_not_admitted() override {
  }
  void internal_member_seen(PublicKeyHash) override {
  }
  void internal_overlay_not_ready() override {
  }
  void shard_actor_gone(td::uint64) override {
  }
  void set_validator_telemetry_filename(std::string) override {
  }
  void import_fast_sync_member_certificate(adnl::AdnlNodeIdShort, overlay::OverlayMemberCertificate) override {
  }
};

// What the node's metric collector reports.
struct Counters {
  std::map<std::string, td::uint64> received;
  std::map<std::string, td::uint64> gauges;

  td::uint64 result(const std::string &name) const {
    return received.at(name);
  }
  td::uint64 judged() const {
    td::uint64 total = 0;
    for (const auto &[name, value] : received) {
      if (name != "dropped_cold" && name != "dropped_queue_full") {
        total += value;
      }
    }
    return total;
  }
  td::uint64 gauge(const std::string &name) const {
    return gauges.at("build_record_cache_" + name);
  }
  bool operator==(const Counters &other) const = default;
};

// A client of an external master, which answers nothing. A full node that is
// given one takes its blocks through it, and its shards take no part in the
// public overlays.
class ExternalMaster final : public adnl::AdnlExtClient {
 public:
  void check_ready(td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void send_query(std::string, td::BufferSlice, td::Timestamp, td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error("no external master in this test"));
  }
};

class Harness {
 public:
  const overlay::OverlayIdShort masterchain = shard_overlay_id(ShardIdFull{masterchainId});
  const overlay::OverlayIdShort basechain = shard_overlay_id(ShardIdFull{basechainId});

  // The monotonic clock of the node's build records once `fake_monotonic`
  // was called: a test moves it by hand, to the second.
  double monotonic = 0;

  explicit Harness(bool external_master = false)
      : directory_(td::mkdtemp(td::get_temporary_dir(), "full-node-build-record").move_as_ok()), scheduler_({0}, true) {
    const BlockIdExt zero{masterchainId, shardIdAll, 0, bits(0x01, 0), kZeroStateFileHash};
    bool started = false;
    scheduler_.run_in_context([&] {
      keyring_ = keyring::Keyring::create(directory_ + "/keyring");
      overlays_ = td::actor::create_actor<Overlays>("overlays");
      manager_ = td::actor::create_actor<Manager>("manager", zero, directory_ + "/db");
      td::actor::ActorId<adnl::AdnlExtClient> client;
      if (external_master) {
        external_master_ = td::actor::create_actor<ExternalMaster>("external master");
        client = external_master_.get();
      }
      node_ = td::actor::create_actor<FullNodeImpl>(
          "full node", kLocal, kZeroStateFileHash, FullNodeOptions{}, keyring_.get(), td::actor::ActorId<adnl::Adnl>{},
          td::actor::ActorId<dht::Dht>{}, overlays_.get(), manager_.get(), client, directory_,
          td::PromiseCreator::lambda([&started](td::Result<td::Unit> result) {
            result.ensure();
            started = true;
          }));
    });
    settle();
    CHECK(started);
    CHECK(overlays().has(masterchain) == !external_master);
    CHECK(!overlays().has(basechain));
  }

  // From here on the node reads `monotonic` for its build records, and the
  // real system clock as before.
  void fake_monotonic(double start) {
    monotonic = start;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          node_, &FullNodeImpl::set_build_record_clock,
          FullNodeImpl::BuildRecordClock{[this] { return monotonic; }, [] { return static_cast<td::int64>(now()); }});
    });
    settle();
  }
  // The node is given another transport address: its shards delete their
  // overlays and create them again.
  void update_adnl_id(adnl::AdnlNodeIdShort id) {
    bool done = false;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::update_adnl_id, id,
                              td::PromiseCreator::lambda([&done](td::Result<td::Unit> result) {
                                result.ensure();
                                done = true;
                              }));
    });
    settle();
    CHECK(done);
  }
  // The shard added last is asked, as the full node asks it before it sends
  // a record, for its overlay's neighbours. Empty until an answer came.
  using Neighbours = std::shared_ptr<std::optional<td::Result<BuildRecordNeighbours>>>;
  Neighbours ask_shard_neighbours() {
    auto answer = std::make_shared<std::optional<td::Result<BuildRecordNeighbours>>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          extra_shards_.back(), &FullNodeShard::get_build_record_neighbours,
          td::PromiseCreator::lambda([answer](td::Result<BuildRecordNeighbours> R) { answer->emplace(std::move(R)); }));
    });
    settle();
    return answer;
  }
  // The shard added last is handed a record made for the overlay of
  // `generation`.
  void shard_send_record(td::uint64 generation, td::Slice payload) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(extra_shards_.back(), &FullNodeShard::send_build_record, generation,
                              PublicKeyHash{bits(0xc0, 1)}, td::BufferSlice(payload));
    });
    settle();
  }
  // The shard added last re-creates its overlay: for another local id, or
  // with another parameter.
  void shard_update_adnl_id(adnl::AdnlNodeIdShort id) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(extra_shards_.back(), &FullNodeShard::update_adnl_id, id,
                              td::PromiseCreator::lambda([](td::Result<td::Unit>) {}));
    });
    settle();
  }
  // The shard added last is given the validators' transport keys and the
  // one of them this node holds, or zero when it holds none: what the full
  // node passes on at every key block.
  void shard_update_validators(const std::vector<Validator> &validators, PublicKeyHash local) {
    std::vector<PublicKeyHash> keys;
    for (const auto &validator : validators) {
      keys.push_back(validator.public_key().compute_short_id());
    }
    scheduler_.run_in_context([&] {
      td::actor::send_closure(extra_shards_.back(), &FullNodeShard::update_validators, std::move(keys), local);
    });
    settle();
  }
  void shard_set_params(bool active, bool enable_plumtree_broadcast) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(extra_shards_.back(), &FullNodeShard::set_params, active, enable_plumtree_broadcast);
    });
    settle();
  }
  // A held question is answered with a number of neighbours, or its promise
  // is destroyed unanswered.
  void answer_held_count_with(std::size_t index, td::uint32 count) {
    scheduler_.run_in_context([&] {
      auto promise = std::move(overlays().held_counts.at(index));
      promise.set_value(td::uint32{count});
    });
    settle();
  }
  void drop_held_counts() {
    scheduler_.run_in_context([&] { overlays().held_counts.clear(); });
    settle();
  }
  // Lets the overlay manager's stand-in answer one question it held: the
  // overlay asked about is registered and has no neighbour.
  void answer_held_count(std::size_t index) {
    scheduler_.run_in_context([&] {
      auto promise = std::move(overlays().held_counts.at(index));
      promise.set_value(td::uint32{0});
    });
    settle();
  }

  void confirm_extra(PublicKeyHash key) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(extra_shards_.back(), &FullNodeShardImpl::update_validators,
                              std::vector<PublicKeyHash>{key}, PublicKeyHash::zero());
    });
    settle();
  }
  void fail_count() {
    scheduler_.run_in_context([&] {
      auto promise = std::move(overlays().held_counts.at(0));
      promise.set_error(td::Status::Error("test"));
    });
    settle();
  }
  ~Harness() {
    scheduler_.run_in_context([&] {
      extra_shards_.clear();
      holding_.reset();
      node_.reset();
      external_master_.reset();
      manager_.reset();
      overlays_.reset();
      keyring_.reset();
    });
    settle();
    scheduler_.stop();
    td::rmrf(directory_).ignore();
  }

  // The configuration of a new key block, as the node receives it once it
  // has read it. Each call is a later key block than the one before.
  void key_block(std::vector<Validator> previous, std::vector<Validator> current,
                 std::optional<std::vector<Validator>> next = std::nullopt) {
    td::Ref<ConfigHolder> config{td::Ref<Config>{true, std::move(previous), std::move(current), std::move(next)}};
    const BlockSeqno seqno = ++last_key_block_;
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(node_, &FullNodeImpl::got_key_block_config, std::move(config), seqno); });
    settle();
  }
  // The manager's notice of a new key block: the node starts to read its
  // proof and the read stays open.
  void notify_key_block(BlockSeqno seqno) {
    auto handle = create_empty_block_handle(key_block_id(seqno));
    handle->set_is_key_block(true);
    // Nothing stores this handle: mark what was set as written.
    handle->flushed_upto(handle->version());
    scheduler_.run_in_context([&] { td::actor::send_closure(manager_, &Manager::notify_key_block, handle); });
    settle();
  }
  // The read of that key block's proof completes with this configuration.
  void complete_key_block_read(BlockSeqno seqno, std::vector<Validator> previous, std::vector<Validator> current) {
    td::Ref<ConfigHolder> config{td::Ref<Config>{true, std::move(previous), std::move(current), std::nullopt}};
    td::Ref<ProofLink> proof{td::Ref<KeyBlockProof>{true, key_block_id(seqno), std::move(config)}};
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(manager_, &Manager::complete_proof_read, seqno, std::move(proof)); });
    settle();
  }
  // The manager's notice of the key block at height zero: the node asks for
  // the zero state and the read stays open.
  void notify_zero_state() {
    auto handle = create_empty_block_handle(key_block_id(0));
    handle->flushed_upto(handle->version());
    scheduler_.run_in_context([&] { td::actor::send_closure(manager_, &Manager::notify_key_block, handle); });
    settle();
  }
  // The read of the zero state completes with this configuration.
  void complete_zero_state_read(std::vector<Validator> current) {
    td::Ref<ConfigHolder> config{td::Ref<Config>{true, std::vector<Validator>{}, std::move(current), std::nullopt}};
    td::Ref<ShardState> state{td::Ref<ZeroState>{true, key_block_id(0), std::move(config)}};
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(manager_, &Manager::complete_state_read, std::move(state)); });
    settle();
  }
  void fail_key_block_read(BlockSeqno seqno) {
    scheduler_.run_in_context([&] { td::actor::send_closure(manager_, &Manager::fail_proof_read, seqno); });
    settle();
  }
  static BlockIdExt key_block_id(BlockSeqno seqno) {
    return BlockIdExt{masterchainId, shardIdAll, seqno, bits(0x02, static_cast<td::uint8>(seqno)), bits(0x03, 0)};
  }
  std::shared_ptr<ni::DeliveryBudget> node_budget() {
    return node_.get_actor_unsafe().build_record_budget();
  }

  // The lite-server query for the node's build records, as a client's bytes,
  // through the production manager and lite-server query actor. `synced`
  // false enters where a client's query enters and meets the check that the
  // node is in sync; true enters just behind that check. The answer is the
  // bytes a client receives.
  std::string lite_query(bool synced = true) {
    auto inner = serialize_tl_object(create_tl_object<lite_api::liteServer_getNodeBuildRecords>(), true);
    auto query = serialize_tl_object(create_tl_object<lite_api::liteServer_query>(inner.clone()), true);
    std::optional<std::string> answer;
    auto promise = td::PromiseCreator::lambda([&answer](td::Result<td::BufferSlice> result) {
      answer = result.is_ok() ? result.ok().as_slice().str()
                              : std::string("<failed: ") + result.error().message().str() + ">";
    });
    scheduler_.run_in_context([&] {
      if (synced) {
        // Behind the check the wrapper is already taken off.
        td::actor::send_closure(manager_, &Manager::execute_ext_query, td::optional<PublicKeyHash>{}, std::move(inner),
                                std::move(promise));
      } else {
        td::actor::send_closure(manager_, &Manager::run_ext_query, adnl::AdnlNodeIdShort::zero(), std::move(query),
                                std::move(promise));
      }
    });
    settle();
    CHECK(answer.has_value());
    return *answer;
  }
  ni::CacheReading reading() {
    return ni::parse_reading(lite_query()).move_as_ok();
  }
  // Puts `count` requests for the reading in the manager's queue before any
  // actor runs, then lets them run: the manager takes them one after another
  // and the full node answers only after that. Returns how many were
  // answered and how many refused.
  std::pair<int, int> readings_at_once(int count) {
    int answered = 0;
    int refused = 0;
    scheduler_.run_in_context([&] {
      for (int i = 0; i < count; i++) {
        td::actor::send_closure(manager_, &Manager::get_node_build_records_for_litequery,
                                td::PromiseCreator::lambda([&answered, &refused](td::Result<ni::CacheReading> result) {
                                  if (result.is_ok()) {
                                    answered++;
                                  } else {
                                    CHECK(result.error().code() == ErrorCode::notready);
                                    refused++;
                                  }
                                }));
      }
    });
    settle();
    return {answered, refused};
  }

  // A simple broadcast as the overlay's dedicated entry delivers it once the
  // signature of an Ed25519 key has been verified.
  void simple(overlay::OverlayIdShort id, const PublicKey &source, td::Slice payload,
              std::size_t signature_size = ni::kSignatureSize, td::uint32 flags = 0) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(overlays_, &Overlays::simple, id, source, signature_size, flags,
                              td::BufferSlice(payload));
    });
    settle();
  }
  void generic(overlay::OverlayIdShort id, const PublicKey &source, td::Slice payload) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(overlays_, &Overlays::generic, id, source.compute_short_id(), td::BufferSlice(payload));
      td::actor::send_closure(overlays_, &Overlays::generic_with_extra, id, source.compute_short_id(),
                              td::BufferSlice(payload));
    });
    settle();
  }
  // The bytes of a simple broadcast frame signed with `signer` in the name
  // of `source`, dated `date`.
  static std::string signed_frame(const PublicKey &source, const PrivateKey &signer, td::Slice payload, td::int64 date,
                                  bool corrupt_signature = false) {
    const td::uint32 flags = 0;
    auto broadcast_id = get_tl_object_sha_bits256(create_tl_object<tos_api::overlay_broadcast_id>(
        source.compute_short_id().tl(), td::sha256_bits256(payload), flags));
    auto to_sign =
        create_serialize_tl_object<tos_api::overlay_broadcast_toSign>(broadcast_id, static_cast<td::uint32>(date));
    auto signature = signer.create_decryptor().move_as_ok()->sign(to_sign.as_slice()).move_as_ok();
    if (corrupt_signature) {
      signature.as_slice()[20] ^= 0x04;
    }
    return create_serialize_tl_object<tos_api::overlay_broadcast>(source.tl(), overlay::Certificate::empty_tl(), flags,
                                                                  td::BufferSlice(payload),
                                                                  static_cast<td::uint32>(date), std::move(signature))
        .as_slice()
        .str();
  }
  // A frame from a peer, through the production overlay.
  void frame(overlay::OverlayIdShort id, td::Slice bytes) {
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(overlays_, &Overlays::frame, id, td::BufferSlice(bytes)); });
    settle();
  }
  // Records delivered through the callback one after another while no actor
  // runs: the callback is called directly, on this thread, and the scheduler
  // is not turned until the caller settles.
  void burst(overlay::OverlayIdShort id, const PublicKey &source, const std::vector<std::string> &payloads) {
    scheduler_.run_in_context([&] {
      for (const auto &payload : payloads) {
        overlays().simple(id, source, ni::kSignatureSize, 0, td::BufferSlice(payload));
      }
    });
  }
  Counters counters() {
    std::optional<metrics::MetricSet> set;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          node_, &FullNodeImpl::collect,
          td::PromiseCreator::lambda([&set](td::Result<metrics::MetricSet> result) { set = result.move_as_ok(); }));
    });
    settle();
    CHECK(set.has_value());
    Counters counters;
    for (const auto &family : set->families) {
      if (family.name == "build_record_received") {
        for (const auto &metric : family.metrics) {
          CHECK(metric.label_set.labels.size() == 1 && metric.label_set.labels[0].key == "result");
          counters.received[metric.label_set.labels[0].val] = static_cast<td::uint64>(metric.samples.at(0).value);
        }
      } else if (family.name.starts_with("build_record_cache_")) {
        // The collector also reports what the node sent; this test reads
        // what it received and kept.
        counters.gauges[family.name] = static_cast<td::uint64>(family.metrics.at(0).samples.at(0).value);
      }
    }
    CHECK(counters.received.size() == ni::kMetricResults);
    CHECK(counters.gauges.size() == ni::kMetricFamilies - 1);
    return counters;
  }

  // A production shard actor of its own beside the node's, reporting to
  // `full_node`, with the budget the node would hand it or, without one,
  // its own. Returns the permits of its overlay callback.
  std::shared_ptr<ni::DeliveryBudget> add_shard(ShardIdFull shard, td::actor::ActorId<FullNode> full_node,
                                                std::shared_ptr<ni::DeliveryBudget> budget = nullptr) {
    scheduler_.run_in_context([&] {
      extra_shards_.push_back(td::actor::create_actor<FullNodeShardImpl>(
          "extra shard", shard, PublicKeyHash{bits(0xc0, 1)}, kLocal, kZeroStateFileHash, FullNodeOptions{}, nullptr,
          nullptr, keyring_.get(), td::actor::ActorId<adnl::Adnl>{}, overlays_.get(), manager_.get(),
          td::actor::ActorId<adnl::AdnlExtClient>{}, full_node, true, false, budget));
    });
    settle();
    return extra_shards_.back().get_actor_unsafe().build_record_budget();
  }
  // Destroys the shards added beside the node's, with whatever is queued
  // for them.
  void drop_shards() {
    scheduler_.run_in_context([&] { extra_shards_.clear(); });
    settle();
  }
  void drop_holding_node() {
    scheduler_.run_in_context([&] { holding_.reset(); });
    settle();
  }
  td::actor::ActorId<FullNode> node() {
    return node_.get();
  }
  td::actor::ActorId<FullNode> holding_node() {
    if (holding_.empty()) {
      scheduler_.run_in_context([&] { holding_ = td::actor::create_actor<HoldingFullNode>("holding full node"); });
    }
    return holding_.get();
  }
  // One scheduler thread: an actor can be read between the scheduler's turns.
  HoldingFullNode &holding() {
    return holding_.get_actor_unsafe();
  }
  void release_held() {
    scheduler_.run_in_context([&] { td::actor::send_closure(holding_, &HoldingFullNode::release); });
    settle();
  }
  Overlays &overlays() {
    return overlays_.get_actor_unsafe();
  }
  Manager &manager() {
    return manager_.get_actor_unsafe();
  }
  void settle() {
    for (int i = 0; i < 64; i++) {
      scheduler_.run(0);
    }
  }

 private:
  std::string directory_;
  BlockSeqno last_key_block_ = 0;
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<Overlays> overlays_;
  td::actor::ActorOwn<Manager> manager_;
  td::actor::ActorOwn<ExternalMaster> external_master_;
  td::actor::ActorOwn<FullNodeImpl> node_;
  td::actor::ActorOwn<HoldingFullNode> holding_;
  std::vector<td::actor::ActorOwn<FullNodeShardImpl>> extra_shards_;
};

}  // namespace

// Before the node has seen a key block's configuration it accepts nothing.
// After it, a record delivered through the dedicated entry of the
// masterchain's overlay lands in the cache.
TEST(FullNodeBuildRecord, ColdThenARecordLands) {
  // The clock is read once: nothing below depends on two readings agreeing.
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);

  auto cold = h.counters();
  ASSERT_EQ(0u, cold.gauge("warm"));
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t));
  auto counters = h.counters();
  ASSERT_EQ(1u, counters.result("dropped_cold"));
  ASSERT_EQ(0u, counters.judged());
  ASSERT_EQ(0u, counters.gauge("records"));

  h.key_block({}, {a, b});
  counters = h.counters();
  ASSERT_EQ(1u, counters.gauge("warm"));
  ASSERT_EQ(2u, counters.gauge("seats"));
  ASSERT_EQ(0u, counters.gauge("incomplete"));
  // The same reading authorized the same two transport keys on the overlay.
  ASSERT_EQ(2u, h.overlays().authorized_keys(h.masterchain,
                                             {a.public_key().compute_short_id(), b.public_key().compute_short_id()}));

  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t));
  counters = h.counters();
  ASSERT_EQ(1u, counters.result("accept"));
  ASSERT_EQ(1u, counters.judged());
  ASSERT_EQ(1u, counters.gauge("records"));
  ASSERT_EQ(1u, counters.result("dropped_cold"));
}

// The facts of the entry decide: a key that is no validator's, a validator's
// key claiming another seat, a key of a type whose verifier accepts anything,
// a signature of another length and nonzero flags are each refused under
// their own name, and none of them stores anything.
TEST(FullNodeBuildRecord, TheEntryFactsAreJudged) {
  // The clock is read once: nothing below depends on two readings agreeing.
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto certified = make_validator(9);
  h.key_block({}, {a, b});
  const auto payload = record(a.validator_id(), t);

  h.simple(h.masterchain, certified.public_key(), payload);
  h.simple(h.masterchain, b.public_key(), payload);
  ASSERT_EQ(2u, h.counters().result("unknown_member_pair"));

  h.simple(h.masterchain, PublicKey{pubkeys::Unenc{td::Slice("a key that verifies anything")}}, payload);
  ASSERT_EQ(1u, h.counters().result("source_key_not_ed25519"));
  h.simple(h.masterchain, a.public_key(), payload, ni::kSignatureSize + 1);
  ASSERT_EQ(1u, h.counters().result("bad_signature_length"));
  h.simple(h.masterchain, a.public_key(), payload, ni::kSignatureSize, 1);
  ASSERT_EQ(1u, h.counters().result("nonzero_flags"));

  auto counters = h.counters();
  ASSERT_EQ(5u, counters.judged());
  ASSERT_EQ(0u, counters.result("accept"));
  ASSERT_EQ(0u, counters.gauge("records"));
}

// Only the dedicated entry feeds the cache. The same record arriving through
// the generic entry, as every broadcast of another kind does, is not read as
// a record and is dropped as an unknown broadcast, as before.
TEST(FullNodeBuildRecord, TheGenericEntryNeverFeedsTheCache) {
  // The clock is read once: nothing below depends on two readings agreeing.
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  const auto before = h.counters();

  h.generic(h.masterchain, a.public_key(), record(a.validator_id(), t));
  ASSERT_TRUE(h.counters() == before);
  ASSERT_TRUE(h.manager().ihr_messages.empty());

  // The entry itself works, so the silence above was the entry's doing.
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t));
  ASSERT_EQ(1u, h.counters().result("accept"));
}

// Only the masterchain's overlay feeds the cache. A record delivered through
// the dedicated entry of another shard's overlay goes on as any broadcast of
// that shard and is dropped there.
TEST(FullNodeBuildRecord, AnotherShardNeverFeedsTheCache) {
  // The clock is read once: nothing below depends on two readings agreeing.
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  h.add_shard(ShardIdFull{basechainId}, h.node());
  ASSERT_TRUE(h.overlays().has(h.basechain));
  const auto before = h.counters();

  h.simple(h.basechain, a.public_key(), record(a.validator_id(), t));
  h.generic(h.basechain, a.public_key(), record(a.validator_id(), t));
  ASSERT_TRUE(h.counters() == before);

  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t));
  ASSERT_EQ(1u, h.counters().result("accept"));
}

// What is not a record goes where it always went, from either entry, and a
// payload that is neither a record nor a known broadcast is dropped without
// a trace.
TEST(FullNodeBuildRecord, OtherBroadcastsGoOnAsBefore) {
  // The clock is read once: nothing below depends on two readings agreeing.
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  const auto before = h.counters();

  const auto known = create_serialize_tl_object<tos_api::tosNode_ihrMessageBroadcast>(
      create_tl_object<tos_api::tosNode_ihrMessage>(td::BufferSlice("an ihr message")));
  h.simple(h.masterchain, a.public_key(), known.as_slice());
  ASSERT_EQ(1u, h.manager().ihr_messages.size());
  ASSERT_EQ("an ihr message", h.manager().ihr_messages[0]);
  h.generic(h.masterchain, a.public_key(), known.as_slice());
  ASSERT_EQ(3u, h.manager().ihr_messages.size());

  // A record's length with another constructor, and a record cut short.
  auto unknown = record(a.validator_id(), t);
  unknown[1] = static_cast<char>(unknown[1] ^ 0x40);
  h.simple(h.masterchain, a.public_key(), unknown);
  h.simple(h.masterchain, a.public_key(), td::Slice(record(a.validator_id(), t)).substr(0, 111));
  ASSERT_EQ(3u, h.manager().ihr_messages.size());
  ASSERT_TRUE(h.counters() == before);
}

// The cache follows the key blocks: a member that left all three sets loses
// its record, and a validator that registers a new transport key is a new
// seat whose old record goes.
TEST(FullNodeBuildRecord, KeyBlocksRefreshTheSeats) {
  // The clock is read once: nothing below depends on two readings agreeing.
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto c = make_validator(3);
  h.key_block({}, {a, b});
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t));
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), t));
  ASSERT_EQ(2u, h.counters().gauge("records"));

  // b leaves the current set and stays in the previous one; the next set is
  // decided and brings c.
  h.key_block({a, b}, {a}, std::vector<Validator>{a, c});
  auto counters = h.counters();
  ASSERT_EQ(2u, counters.gauge("records"));
  ASSERT_EQ(3u, counters.gauge("seats"));
  h.simple(h.masterchain, c.public_key(), record(c.validator_id(), t));
  ASSERT_EQ(3u, h.counters().gauge("records"));

  // b is in none of the three any more.
  h.key_block({a}, {a, c});
  counters = h.counters();
  ASSERT_EQ(2u, counters.gauge("records"));
  ASSERT_EQ(2u, counters.gauge("seats"));
  const auto refused = counters.result("unknown_member_pair");
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), t + 1));
  counters = h.counters();
  ASSERT_EQ(refused + 1, counters.result("unknown_member_pair"));
  ASSERT_EQ(2u, counters.gauge("records"));
  // The overlay's rules followed the same key block.
  ASSERT_EQ(0u, h.overlays().authorized_keys(h.masterchain, {b.public_key().compute_short_id()}));

  // a registers a new transport key: same validator, another seat.
  const auto rebound = make_validator(1, 1);
  ASSERT_TRUE(rebound.validator_id() == a.validator_id());
  ASSERT_TRUE(rebound.public_key() != a.public_key());
  h.key_block({a, c}, {rebound, c});
  ASSERT_EQ(2u, h.counters().gauge("records"));  // a's old seat is the previous set's
  h.key_block({rebound, c}, {rebound, c});
  counters = h.counters();
  ASSERT_EQ(1u, counters.gauge("records"));
  const auto accepted = counters.result("accept");
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t + 2));
  ASSERT_EQ(accepted, h.counters().result("accept"));
  // Not held back by the time of the record that went with the old seat.
  h.simple(h.masterchain, rebound.public_key(), record(a.validator_id(), t - 5));
  counters = h.counters();
  ASSERT_EQ(accepted + 1, counters.result("accept"));
  ASSERT_EQ(2u, counters.gauge("records"));
}

// The read path: a lite-server query, through the production manager and
// lite-server query actor, is answered with the production full node's
// reading of its cache. The answer is the node's own view; no block is named.
TEST(FullNodeBuildRecord, ALiteServerQueryReadsTheCache) {
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto c = make_validator(3);

  // Cold: no key block has been read, and the answer lists no seat.
  auto cold = h.reading();
  ASSERT_TRUE(!cold.sets_loaded && !cold.warm);
  ASSERT_TRUE(cold.current.empty() && !cold.next.has_value());
  ASSERT_TRUE(!cold.sets_seqno.has_value());
  ASSERT_TRUE(cold.zero_state_file_hash == kZeroStateFileHash);

  h.key_block({}, {a, b});
  const td::int64 t = now();
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t));
  auto reading = h.reading();
  const td::int64 after = now();
  // The sets are loaded and the seats are listed; the node has received
  // for a moment only, so it is not warm.
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  ASSERT_TRUE(reading.zero_state_file_hash == kZeroStateFileHash);
  ASSERT_TRUE(reading.now >= t && reading.now <= after);
  ASSERT_EQ(1u, reading.sets_seqno.value());
  ASSERT_TRUE(!reading.incomplete());
  ASSERT_TRUE(!reading.next.has_value());
  // The seats of the current set in the set's order: a with its record, b
  // without one.
  ASSERT_EQ(2u, reading.current.size());
  ASSERT_TRUE(reading.current[0].member.pair.validator_id == a.validator_id());
  ASSERT_EQ(1u, reading.current[0].member.weight);
  ASSERT_TRUE(reading.current[0].state == ni::SeatState::fresh);
  ASSERT_TRUE(reading.current[0].record.has_value());
  ASSERT_EQ(static_cast<td::int32>(t), reading.current[0].record->record.issued_at);
  ASSERT_EQ(ni::kClientCpp, reading.current[0].record->record.client);
  ASSERT_EQ(16, reading.current[0].record->record.supported_version);
  ASSERT_EQ(0x5c, reading.current[0].record->record.commit[0]);
  ASSERT_TRUE(reading.current[0].record->received_at >= t && reading.current[0].record->received_at <= after);
  ASSERT_TRUE(reading.current[1].member.pair.validator_id == b.validator_id());
  ASSERT_TRUE(reading.current[1].state == ni::SeatState::none);
  ASSERT_TRUE(!reading.current[1].record.has_value());

  // A later key block decides the next set. The answer names that key
  // block.
  h.key_block({a, b}, {a, b}, std::vector<Validator>{c, a});
  auto later = h.reading();
  ASSERT_EQ(2u, later.sets_seqno.value());
  ASSERT_TRUE(later.next.has_value());
  ASSERT_EQ(2u, later.next->size());
  ASSERT_TRUE((*later.next)[0].member.pair.validator_id == c.validator_id());
  ASSERT_TRUE(!(*later.next)[0].record.has_value());
  ASSERT_TRUE((*later.next)[1].member.pair.validator_id == a.validator_id());
  ASSERT_TRUE((*later.next)[1].record.has_value());

  // Reading changes nothing: the counters and the cache are as before, and
  // a second reading is the same but for its clock.
  const auto counters = h.counters();
  auto again = h.reading();
  ASSERT_TRUE(h.counters() == counters);
  again.now = later.now;
  ASSERT_TRUE(ni::serialize_reading(again).as_slice() == ni::serialize_reading(later).as_slice());
}

// The node is warm once it has received for 660 seconds: from the later of
// its sets being loaded and its masterchain overlay being confirmed, which
// here follows the first key block at once. The monotonic clock is moved;
// the system clock is not.
TEST(FullNodeBuildRecord, TheNodeIsWarmAfter660SecondsOfReceiving) {
  Harness h;
  const auto a = make_validator(1);
  // Long before the sets are loaded, the overlay is active and nothing is
  // received: this time does not count.
  td::Time::jump_in_future(td::Time::now() + 2000);
  ASSERT_TRUE(!h.reading().sets_loaded && !h.reading().warm);
  h.key_block({}, {a});
  const double loaded_before = td::Time::now();
  ASSERT_TRUE(h.reading().sets_loaded && !h.reading().warm);
  // The harness itself takes some real time, so the two sides of the
  // boundary are taken a little apart: surely short of 660 seconds, and
  // surely at them.
  td::Time::jump_in_future(loaded_before + 650);
  auto reading = h.reading();
  ASSERT_TRUE(td::Time::now() < loaded_before + 659);
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  ASSERT_EQ(1u, reading.current.size());
  // A later key block does not begin the time anew.
  h.key_block({a}, {a});
  td::Time::jump_in_future(td::Time::now() + 15);
  reading = h.reading();
  ASSERT_TRUE(reading.warm);
  ASSERT_EQ(2u, reading.sets_seqno.value());
  // The system clock was never moved: `now` is the real time.
  ASSERT_TRUE(reading.now >= now() - 5 && reading.now <= now());
}

// A node that takes its blocks from an external master creates no public
// overlay for the masterchain and installs no receive rules: no record can
// reach it. It has a shard actor all the same, and that actor is active. It
// loads the sets, lists the seats and never reports warm.
TEST(FullNodeBuildRecord, ANodeWithAnExternalMasterIsNeverWarm) {
  Harness h{true};
  const auto a = make_validator(1);
  h.key_block({}, {a});
  ASSERT_TRUE(!h.overlays().has(h.masterchain));
  ASSERT_EQ(0u, h.overlays().counts_asked);
  auto reading = h.reading();
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  td::Time::jump_in_future(td::Time::now() + 661);
  reading = h.reading();
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  ASSERT_EQ(1u, reading.current.size());
  // Nor after later key blocks, nor ever.
  h.key_block({a}, {a});
  td::Time::jump_in_future(td::Time::now() + 1000000);
  reading = h.reading();
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  ASSERT_EQ(0u, h.overlays().counts_asked);
}

// The 660 seconds begin when the overlay manager has answered for the
// masterchain's overlay, not when the sets were loaded and not when the
// shard set out to create the overlay. Here the answer comes 700 seconds
// after the sets: the node is not warm before it, and is warm 660 seconds
// after it, to the second.
TEST(FullNodeBuildRecord, TheTimeBeginsWhenTheOverlayIsConfirmed) {
  Harness h;
  const auto a = make_validator(1);
  h.fake_monotonic(1000);
  h.overlays().hold_counts = true;
  h.key_block({}, {a});
  // The shard asked once, after it sent the rules with the validator keys.
  ASSERT_EQ(1u, h.overlays().held_counts.size());
  ASSERT_EQ(1u, h.overlays().authorized_keys(h.masterchain, {a.public_key().compute_short_id()}));
  ASSERT_TRUE(h.reading().sets_loaded && !h.reading().warm);
  h.monotonic = 1700;
  ASSERT_TRUE(!h.reading().warm);

  h.answer_held_count(0);
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 1700 + 659;
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 1700 + 659.999;
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 1700 + 660;
  auto reading = h.reading();
  ASSERT_TRUE(reading.sets_loaded && reading.warm);
  ASSERT_EQ(1u, reading.current.size());
}

// A key block that rotates the sets replaces the rules of the overlay and
// does not interrupt it: the overlay is not created again, it is not asked
// about again, and the 660 seconds run on from the first confirmation.
TEST(FullNodeBuildRecord, OrdinaryKeyBlocksDoNotBeginTheTimeAnew) {
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  h.fake_monotonic(5000);
  h.key_block({}, {a});
  ASSERT_EQ(1u, h.overlays().counts_asked);
  ASSERT_EQ(1u, h.overlays().created);
  // Key blocks that rotate the sets and replace the rules of the overlay.
  // The overlay goes on receiving; it is not asked about again.
  h.monotonic = 5300;
  h.key_block({a}, {a, b});
  h.monotonic = 5600;
  h.key_block({a, b}, {b}, std::vector<Validator>{a});
  ASSERT_EQ(1u, h.overlays().authorized_keys(h.masterchain, {b.public_key().compute_short_id()}));
  ASSERT_EQ(1u, h.overlays().counts_asked);
  ASSERT_EQ(1u, h.overlays().created);
  h.monotonic = 5000 + 659;
  ASSERT_TRUE(h.reading().sets_loaded && !h.reading().warm);
  h.monotonic = 5000 + 660;
  ASSERT_TRUE(h.reading().warm);
  h.monotonic = 5000 + 700;
  h.key_block({b}, {a});
  ASSERT_TRUE(h.reading().warm);
  ASSERT_EQ(4u, h.reading().sets_seqno.value());
}

// When the shard deletes its overlay and creates it again, what was
// confirmed of the old one is void at once, and the 660 seconds begin anew
// when the new one is confirmed.
TEST(FullNodeBuildRecord, AnOverlayCreatedAgainBeginsTheTimeAnew) {
  Harness h;
  const auto a = make_validator(1);
  h.fake_monotonic(100);
  h.key_block({}, {a});
  h.monotonic = 100 + 660;
  ASSERT_TRUE(h.reading().warm);

  h.overlays().hold_counts = true;
  h.monotonic = 2000;
  h.update_adnl_id(adnl::AdnlNodeIdShort{bits(0xad, 7)});
  ASSERT_EQ(2u, h.overlays().created);
  ASSERT_TRUE(h.overlays().has(h.masterchain));
  // Not warm from the moment the old overlay was given up, however long
  // the new one stays unconfirmed. The seats stay listed.
  auto reading = h.reading();
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  ASSERT_EQ(1u, reading.current.size());
  h.monotonic = 2900;
  ASSERT_TRUE(!h.reading().warm);

  ASSERT_EQ(1u, h.overlays().held_counts.size());
  h.monotonic = 3000;
  h.answer_held_count(0);
  h.monotonic = 3000 + 659;
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 3000 + 660;
  ASSERT_TRUE(h.reading().warm);
}

// A node that gains its first seat becomes an original sender of the
// overlay's block broadcasts, and its masterchain shard deletes the overlay
// and creates it again for that: the node is not warm from that key block
// on, and warm again 660 seconds later. A key block that leaves the node's
// own role as it was creates no overlay and leaves the time alone. Losing
// the last seat is the same change the other way.
//
// The shard here is one added to the production node, with the broadcast
// parameter a running node's masterchain shard has; it is given the keys as
// the node gives them at a key block.
TEST(FullNodeBuildRecord, GainingTheFirstSeatOrLosingTheLastBeginsTheTimeAnew) {
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto c = make_validator(3);
  const auto own = b.public_key().compute_short_id();
  h.fake_monotonic(100);
  h.key_block({}, {a});
  h.add_shard(ShardIdFull{masterchainId}, h.node());
  h.shard_set_params(true, true);
  const auto created = h.overlays().created;
  // No seat: the node holds none of the validators' keys.
  h.monotonic = 1000;
  h.shard_update_validators({a}, PublicKeyHash::zero());
  ASSERT_EQ(created, h.overlays().created);
  h.monotonic = 1000 + 660;
  ASSERT_TRUE(h.reading().warm);

  // A key block that is none of this node's business.
  h.monotonic = 1700;
  h.shard_update_validators({a, c}, PublicKeyHash::zero());
  ASSERT_EQ(created, h.overlays().created);
  ASSERT_TRUE(h.reading().warm);

  // Elected: one of the keys is the node's own.
  h.monotonic = 2000;
  h.shard_update_validators({a, b}, own);
  ASSERT_EQ(created + 1, h.overlays().created);
  auto reading = h.reading();
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  h.monotonic = 2000 + 659;
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 2000 + 660;
  ASSERT_TRUE(h.reading().warm);

  // Later key blocks in which the node keeps a seat: the overlay stays and
  // so does the time.
  h.monotonic = 4000;
  h.shard_update_validators({a, b}, own);
  h.shard_update_validators({a, b, c}, own);
  ASSERT_EQ(created + 1, h.overlays().created);
  ASSERT_TRUE(h.reading().warm);

  // The key block after which the node holds no key of any set.
  h.monotonic = 6000;
  h.shard_update_validators({a, c}, PublicKeyHash::zero());
  ASSERT_EQ(created + 2, h.overlays().created);
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 6000 + 659;
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 6000 + 660;
  ASSERT_TRUE(h.reading().warm);
}

// An answer for an overlay that has since been deleted and created again
// comes late: it confirms nothing, whenever it comes. Only the answer for
// the overlay that exists now begins the time.
TEST(FullNodeBuildRecord, ALateAnswerForAnOverlayThatIsGoneIsRefused) {
  Harness h;
  const auto a = make_validator(1);
  h.fake_monotonic(100);
  h.overlays().hold_counts = true;
  h.key_block({}, {a});
  ASSERT_EQ(1u, h.overlays().held_counts.size());
  h.update_adnl_id(adnl::AdnlNodeIdShort{bits(0xad, 7)});
  ASSERT_EQ(2u, h.overlays().created);
  ASSERT_EQ(2u, h.overlays().held_counts.size());

  // The answer for the first overlay, after the second was created.
  h.monotonic = 200;
  h.answer_held_count(0);
  h.monotonic = 200 + 660;
  ASSERT_TRUE(h.reading().sets_loaded && !h.reading().warm);
  h.monotonic = 900000;
  ASSERT_TRUE(!h.reading().warm);

  // The answer for the second.
  h.monotonic = 1000000;
  h.answer_held_count(1);
  h.monotonic = 1000000 + 659;
  ASSERT_TRUE(!h.reading().warm);
  h.monotonic = 1000000 + 660;
  ASSERT_TRUE(h.reading().warm);
}

// Another shard actor of the masterchain that reports to the node creates
// the overlay over again: the node's confirmation is of an older overlay
// from then on and is void. The newer overlay is never confirmed, and is
// withdrawn when its shard goes: the node is not warm, and stays so.
TEST(FullNodeBuildRecord, AnOverlayThatIsWithdrawnLeavesTheNodeNotWarm) {
  Harness h;
  const auto a = make_validator(1);
  h.fake_monotonic(100);
  h.key_block({}, {a});
  h.monotonic = 100 + 660;
  ASSERT_TRUE(h.reading().warm);

  h.add_shard(ShardIdFull{masterchainId}, h.node());
  ASSERT_EQ(2u, h.overlays().created);
  ASSERT_TRUE(h.reading().sets_loaded && !h.reading().warm);
  h.drop_shards();
  h.monotonic = 1000000;
  auto reading = h.reading();
  ASSERT_TRUE(reading.sets_loaded && !reading.warm);
  ASSERT_EQ(1u, reading.current.size());
}

// A node that is not in sync refuses the query like any other, with an
// error and never with an empty reading.
TEST(FullNodeBuildRecord, ANodeOutOfSyncRefusesTheReading) {
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  auto answer = fetch_tl_object<lite_api::liteServer_error>(td::BufferSlice(h.lite_query(false)), true);
  ASSERT_TRUE(answer.is_ok());
  ASSERT_EQ(static_cast<td::int32>(ErrorCode::notready), answer.ok()->code_);
  ASSERT_TRUE(ni::parse_reading(h.lite_query(false)).is_error());
  ASSERT_TRUE(ni::parse_reading(h.lite_query(true)).is_ok());
}

// The manager lets a fixed number of these queries be with the full node at
// a time and refuses the rest at once; the count returns when they are
// answered.
TEST(FullNodeBuildRecord, ReadingsWithTheFullNodeAreBounded) {
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  for (int round = 0; round < 3; round++) {
    const auto [answered, refused] = h.readings_at_once(40);
    ASSERT_EQ(16, answered);
    ASSERT_EQ(24, refused);
  }
  const auto [answered, refused] = h.readings_at_once(16);
  ASSERT_EQ(16, answered);
  ASSERT_EQ(0, refused);
}

// From the wire: a frame whose signature does not verify is stopped by the
// overlay and reaches no counter of the node at all, where the same frame
// with its true signature is accepted. A validator's record signed by
// another validator's key in its name fares like any bad signature.
TEST(FullNodeBuildRecord, ABadSignatureNeverReachesTheCache) {
  // The clock is read once: nothing below depends on two readings agreeing.
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  h.key_block({}, {a, b});
  const auto before = h.counters();

  // One payload and one date for every frame of this test.
  const auto payload = record(a.validator_id(), t);
  const auto true_frame = Harness::signed_frame(a.public_key(), a.transport, payload, t);
  h.frame(h.masterchain, Harness::signed_frame(a.public_key(), a.transport, payload, t, true));
  ASSERT_TRUE(h.counters() == before);

  Harness other;
  other.key_block({}, {a, b});
  other.frame(other.masterchain, Harness::signed_frame(a.public_key(), b.transport, payload, t));
  ASSERT_TRUE(other.counters() == before);

  Harness good;
  good.key_block({}, {a, b});
  good.frame(good.masterchain, true_frame);
  const auto counters = good.counters();
  ASSERT_EQ(1u, counters.result("accept"));
  ASSERT_EQ(1u, counters.gauge("records"));
  // The same frame again, byte for byte, is a duplicate for the overlay and
  // is not judged twice.
  good.frame(good.masterchain, true_frame);
  ASSERT_EQ(1u, good.counters().judged());
}

// The records on their way from the overlay to the cache are bounded from
// the first hop. With no actor running, 260 distinct records of one
// authorized key are delivered through the shard's callback: 256 are queued,
// each with a permit, and four are dropped there. Once the actors run, every
// queued record is judged and every permit is back.
TEST(FullNodeBuildRecord, TheWayToTheCacheIsBoundedFromTheCallback) {
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  // The node's own masterchain shard, with the budget the node gave it.
  const auto budget = h.node_budget();
  ASSERT_EQ(0u, budget->in_use());

  std::vector<std::string> payloads;
  for (std::size_t i = 0; i < ni::kMaxPendingDeliveries + 4; i++) {
    // Distinct payloads, as distinct broadcasts are: each a second older.
    payloads.push_back(record(a.validator_id(), t - 1 - static_cast<td::int64>(i % 50)));
    payloads.back()[ni::kCommitOffset] = static_cast<char>(i & 0xff);
    payloads.back()[ni::kCommitOffset + 1] = static_cast<char>(i >> 8);
  }
  h.burst(h.masterchain, a.public_key(), payloads);
  // Nothing has run: the queue holds exactly the permitted records.
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());

  h.settle();
  ASSERT_EQ(0u, budget->in_use());
  auto counters = h.counters();
  ASSERT_EQ(ni::kMaxPendingDeliveries, counters.judged());
  ASSERT_EQ(4u, counters.result("dropped_queue_full"));
  ASSERT_EQ(1u, counters.result("accept"));

  // The permits are all back: the same again, one over the limit.
  payloads.resize(ni::kMaxPendingDeliveries + 1);
  h.burst(h.masterchain, a.public_key(), payloads);
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  h.settle();
  ASSERT_EQ(0u, budget->in_use());
  ASSERT_EQ(5u, h.counters().result("dropped_queue_full"));
  h.simple(h.masterchain, a.public_key(), payloads[0]);
  counters = h.counters();
  ASSERT_EQ(2 * ni::kMaxPendingDeliveries + 1, counters.judged());
  ASSERT_EQ(5u, counters.result("dropped_queue_full"));
  ASSERT_EQ(0u, budget->in_use());

  // What is not a record takes no permit and is not bounded by them.
  h.burst(h.masterchain, a.public_key(), std::vector<std::string>(300, "not a record"));
  ASSERT_EQ(0u, budget->in_use());
  h.settle();
  ASSERT_EQ(5u, h.counters().result("dropped_queue_full"));
}

// A permit returns when its record is destroyed without having been handled:
// held by a full node that lets go, queued for a full node that is gone, or
// queued for a shard that is gone.
// While the full node holds them all, nothing more is queued anywhere.
TEST(FullNodeBuildRecord, PermitsReturnWhenQueuedRecordsAreDestroyed) {
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const std::vector<std::string> payloads(ni::kMaxPendingDeliveries + 44, record(a.validator_id(), t));

  // Held by the full node.
  auto budget = h.add_shard(ShardIdFull{masterchainId}, h.holding_node());
  h.burst(h.masterchain, a.public_key(), payloads);
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  h.settle();
  ASSERT_EQ(ni::kMaxPendingDeliveries, h.holding().held.size());
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  ASSERT_EQ(44u, budget->dropped_total());
  h.burst(h.masterchain, a.public_key(), payloads);
  h.settle();
  ASSERT_EQ(ni::kMaxPendingDeliveries, h.holding().held.size());
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  h.release_held();
  ASSERT_EQ(0u, budget->in_use());
  h.simple(h.masterchain, a.public_key(), payloads[0]);
  ASSERT_EQ(1u, h.holding().held.size());
  ASSERT_EQ(44u + payloads.size(), budget->dropped_total());
  h.release_held();
  ASSERT_EQ(0u, budget->in_use());

  // Queued for a full node that is gone: the shard passes the records on
  // and they are destroyed unhandled.
  h.drop_holding_node();
  h.burst(h.masterchain, a.public_key(), payloads);
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  h.settle();
  ASSERT_EQ(0u, budget->in_use());

  // Queued for a shard that is gone, through its callback, which the
  // overlay still holds: nothing runs them, and every permit is back.
  h.overlays().keep_callbacks = true;
  h.drop_shards();
  for (int round = 0; round < 3; round++) {
    h.burst(h.masterchain, a.public_key(), payloads);
    ASSERT_TRUE(budget->in_use() <= ni::kMaxPendingDeliveries);
    h.settle();
    ASSERT_EQ(0u, budget->in_use());
  }
}

// A drop is exported when it happens, not when a later record gets through.
// The way to the cache is filled at the full node's hop, more records are
// dropped, the way is drained, and the node's metrics are read before any
// other record arrives: they show every drop. The count is the node's, so
// it stays when the shard that counted goes and another takes its place.
TEST(FullNodeBuildRecord, DropsAreExportedWithoutALaterRecord) {
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  const std::vector<std::string> full(ni::kMaxPendingDeliveries, record(a.validator_id(), t));
  const std::vector<std::string> five(5, record(a.validator_id(), t));

  // A masterchain shard with the node's budget whose records stay with a
  // full node that keeps their permits.
  const auto budget = h.add_shard(ShardIdFull{masterchainId}, h.holding_node(), h.node_budget());
  ASSERT_TRUE(budget == h.node_budget());
  h.burst(h.masterchain, a.public_key(), full);
  h.settle();
  ASSERT_EQ(ni::kMaxPendingDeliveries, h.holding().held.size());
  ASSERT_EQ(0u, h.counters().result("dropped_queue_full"));

  // Every record of the first burst has passed the shard. These are dropped.
  h.burst(h.masterchain, a.public_key(), five);
  ASSERT_EQ(5u, h.counters().result("dropped_queue_full"));
  h.release_held();
  ASSERT_EQ(0u, budget->in_use());
  ASSERT_EQ(5u, h.counters().result("dropped_queue_full"));
  ASSERT_EQ(0u, h.counters().judged());

  // The shard goes and another comes: the count goes on from where it was.
  h.drop_shards();
  ASSERT_EQ(5u, h.counters().result("dropped_queue_full"));
  h.add_shard(ShardIdFull{masterchainId}, h.holding_node(), h.node_budget());
  h.burst(h.masterchain, a.public_key(), full);
  h.burst(h.masterchain, a.public_key(), five);
  ASSERT_EQ(10u, h.counters().result("dropped_queue_full"));
  h.release_held();
  ASSERT_EQ(10u, h.counters().result("dropped_queue_full"));
}

// The seats follow the key blocks in their order even when the reads of two
// key blocks complete in the other order. The manager tells the node of key
// block 10 and then of key block 20; the node starts a read for each; the
// read for 20 completes first and the one for 10 afterwards. The seats stay
// those of key block 20, and the record of a member that came with it stays.
TEST(FullNodeBuildRecord, KeyBlockReadsCompletingInReverseKeepTheNewerSeats) {
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto c = make_validator(3);
  h.notify_key_block(10);
  h.notify_key_block(20);
  ASSERT_EQ(2u, h.manager().proof_reads.size());
  ASSERT_EQ(0u, h.counters().gauge("warm"));

  h.complete_key_block_read(20, {}, {a, c});
  ASSERT_EQ(1u, h.counters().gauge("warm"));
  h.simple(h.masterchain, c.public_key(), record(c.validator_id(), t));
  ASSERT_EQ(1u, h.counters().gauge("records"));

  h.complete_key_block_read(10, {}, {a, b});
  auto counters = h.counters();
  ASSERT_EQ(1u, counters.gauge("records"));
  ASSERT_EQ(2u, counters.gauge("seats"));
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), t));
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), t));
  counters = h.counters();
  ASSERT_EQ(1u, counters.result("unknown_member_pair"));
  ASSERT_EQ(2u, counters.result("accept"));
  ASSERT_EQ(2u, counters.gauge("records"));

  // In order, a later key block is applied as ever.
  h.notify_key_block(30);
  h.complete_key_block_read(30, {a, c}, {a, b});
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), t));
  ASSERT_EQ(3u, h.counters().result("accept"));
}

// The keys the overlay authorizes and the seats come from one key block, the
// latest applied, whatever order the reads complete in. Key block 20 brings
// validator c in place of b. Its read completes first; that of key block 10
// completes late and changes nothing: the node asks nothing of the overlay
// manager, a frame from the wire signed by c is still let through by the
// overlay and its record lands in the cache, and b, a member in key block 10
// only, is not authorized.
//
// The frame enters a production overlay object built over the callback and
// the rules the production shard registered, so the overlay's own
// eligibility and signature checks stand before the cache, with the rules
// the node last set.
TEST(FullNodeBuildRecord, ALateOlderKeyBlockChangesNeitherAuthorizationNorSeats) {
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto c = make_validator(3);
  const auto key = [](const Validator &v) { return v.public_key().compute_short_id(); };
  const auto frame_of = [&](const Validator &v, td::int64 issued_at) {
    return Harness::signed_frame(v.public_key(), v.transport, record(v.validator_id(), issued_at), t);
  };
  h.notify_key_block(10);
  h.notify_key_block(20);

  // The first reading to arrive is applied, whatever its key block.
  h.complete_key_block_read(20, {}, {a, c});
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(c)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) != overlay::BroadcastCheckResult::Allowed);
  const auto rule_updates = h.overlays().rule_updates;
  const auto membership_updates = h.overlays().membership_updates;
  ASSERT_TRUE(rule_updates > 0);
  const auto before = h.counters();
  // What the node answers a client: the seats of key block 20.
  const auto answer = h.reading();
  ASSERT_EQ(20u, answer.sets_seqno.value());
  ASSERT_EQ(2u, answer.current.size());
  ASSERT_TRUE(answer.current[1].member.pair.validator_id == c.validator_id());
  const auto same_answer = [&](ni::CacheReading reading) {
    reading.now = answer.now;
    return ni::serialize_reading(reading).as_slice() == ni::serialize_reading(answer).as_slice();
  };

  // The late reading of the older key block.
  h.complete_key_block_read(10, {}, {a, b});
  // The answer is the same, key block and seats, but for its clock.
  ASSERT_TRUE(same_answer(h.reading()));
  ASSERT_EQ(rule_updates, h.overlays().rule_updates);
  ASSERT_EQ(membership_updates, h.overlays().membership_updates);
  ASSERT_TRUE(h.counters() == before);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(c)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) != overlay::BroadcastCheckResult::Allowed);
  ASSERT_EQ(1u, h.overlays().authorized_keys(h.masterchain, {key(b), key(c)}));

  // From the wire, through the overlay's checks, into the cache.
  h.frame(h.masterchain, frame_of(c, t));
  auto counters = h.counters();
  ASSERT_EQ(1u, counters.result("accept"));
  ASSERT_EQ(1u, counters.judged());
  ASSERT_EQ(1u, counters.gauge("records"));
  ASSERT_EQ(2u, counters.gauge("seats"));
  // b's own record, were it let through, has no seat.
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), t));
  ASSERT_EQ(1u, h.counters().result("unknown_member_pair"));

  // A read that fails applies nothing.
  h.notify_key_block(25);
  h.fail_key_block_read(25);
  ASSERT_EQ(rule_updates, h.overlays().rule_updates);
  ASSERT_EQ(2u, h.counters().gauge("seats"));
  ASSERT_EQ(20u, h.reading().sets_seqno.value());

  // A reading of the same key block as the last applied is applied: here it
  // is told apart by a configuration no real key block would give twice.
  h.notify_key_block(20);
  h.complete_key_block_read(20, {}, {a, b, c});
  ASSERT_TRUE(h.overlays().rule_updates > rule_updates);
  ASSERT_EQ(3u, h.counters().gauge("seats"));
  ASSERT_EQ(2u, h.overlays().authorized_keys(h.masterchain, {key(b), key(c)}));
  ASSERT_EQ(20u, h.reading().sets_seqno.value());
  ASSERT_EQ(3u, h.reading().current.size());

  // A later key block is applied as ever, and both views follow it: c is
  // out, b is in, and b's frame from the wire lands.
  h.notify_key_block(30);
  h.complete_key_block_read(30, {}, {a, b});
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(c)) != overlay::BroadcastCheckResult::Allowed);
  counters = h.counters();
  ASSERT_EQ(2u, counters.gauge("seats"));
  ASSERT_EQ(0u, counters.gauge("records"));
  const auto accepted = counters.result("accept");
  h.frame(h.masterchain, frame_of(b, t + 1));
  counters = h.counters();
  ASSERT_EQ(accepted + 1, counters.result("accept"));
  ASSERT_EQ(1u, counters.gauge("records"));
  // And the read of key block 20, should one more complete now, is late.
  h.notify_key_block(20);
  h.complete_key_block_read(20, {}, {a, c});
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_EQ(1u, h.counters().gauge("records"));
  const auto last = h.reading();
  ASSERT_EQ(30u, last.sets_seqno.value());
  ASSERT_EQ(2u, last.current.size());
  ASSERT_TRUE(last.current[1].member.pair.validator_id == b.validator_id());
  ASSERT_TRUE(last.current[1].record.has_value());
}

// At its start the node is told of the key block at height zero and reads
// the zero state, not a proof. When that read is the first to complete, its
// configuration is applied: the overlay authorizes the validators of the
// zero state, they are the seats, and a client is answered with them.
TEST(FullNodeBuildRecord, TheZeroStateCompletingFirstSetsAuthorizationAndSeats) {
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto key = [](const Validator &v) { return v.public_key().compute_short_id(); };
  ASSERT_EQ(0u, h.counters().gauge("seats"));
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(a)) != overlay::BroadcastCheckResult::Allowed);
  const auto rule_updates = h.overlays().rule_updates;

  h.notify_zero_state();
  // The zero state is asked for, and no proof.
  ASSERT_EQ(1u, h.manager().state_reads.size());
  ASSERT_TRUE(h.manager().proof_reads.empty());
  ASSERT_EQ(0u, h.counters().gauge("seats"));
  ASSERT_EQ(rule_updates, h.overlays().rule_updates);

  h.complete_zero_state_read({a, b});
  ASSERT_TRUE(h.manager().state_reads.empty());
  ASSERT_TRUE(h.overlays().rule_updates > rule_updates);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(a)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_EQ(2u, h.overlays().authorized_keys(h.masterchain, {key(a), key(b)}));
  ASSERT_EQ(2u, h.counters().gauge("seats"));
  const auto answer = h.reading();
  ASSERT_EQ(0u, answer.sets_seqno.value());
  ASSERT_EQ(2u, answer.current.size());
  ASSERT_TRUE(answer.current[0].member.pair.validator_id == a.validator_id());
  ASSERT_TRUE(answer.current[1].member.pair.validator_id == b.validator_id());

  // A record of a validator of the zero state lands.
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), t));
  ASSERT_EQ(1u, h.counters().result("accept"));
  ASSERT_EQ(1u, h.counters().gauge("records"));

  // The key block that follows is applied over it as ever.
  h.notify_key_block(10);
  h.complete_key_block_read(10, {a}, {a});
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) != overlay::BroadcastCheckResult::Allowed);
  ASSERT_EQ(10u, h.reading().sets_seqno.value());
  ASSERT_EQ(1u, h.reading().current.size());
}

// The read of the zero state may also be the last to complete: the node is
// told of key block 10 while it is still open, and that key block's proof
// is read and applied first. The zero state then changes nothing: the node
// asks nothing of the overlay manager, the keys the overlay authorizes, the
// seats, the record held and the answer to a client stay those of key
// block 10.
TEST(FullNodeBuildRecord, TheZeroStateCompletingLastChangesNothing) {
  const td::int64 t = now();
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto c = make_validator(3);
  const auto key = [](const Validator &v) { return v.public_key().compute_short_id(); };
  h.notify_zero_state();
  h.notify_key_block(10);
  ASSERT_EQ(1u, h.manager().state_reads.size());
  ASSERT_EQ(1u, h.manager().proof_reads.size());

  h.complete_key_block_read(10, {}, {a, c});
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(c)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) != overlay::BroadcastCheckResult::Allowed);
  h.simple(h.masterchain, c.public_key(), record(c.validator_id(), t));
  const auto rule_updates = h.overlays().rule_updates;
  const auto membership_updates = h.overlays().membership_updates;
  ASSERT_TRUE(rule_updates > 0);
  const auto before = h.counters();
  ASSERT_EQ(2u, before.gauge("seats"));
  ASSERT_EQ(1u, before.gauge("records"));
  const auto answer = h.reading();
  ASSERT_EQ(10u, answer.sets_seqno.value());
  ASSERT_EQ(2u, answer.current.size());
  ASSERT_TRUE(answer.current[1].member.pair.validator_id == c.validator_id());
  ASSERT_TRUE(answer.current[1].record.has_value());
  const auto same_answer = [&](ni::CacheReading reading) {
    reading.now = answer.now;
    return ni::serialize_reading(reading).as_slice() == ni::serialize_reading(answer).as_slice();
  };

  // The zero state, late, with the validators the chain began with.
  h.complete_zero_state_read({a, b});
  ASSERT_TRUE(h.manager().state_reads.empty());
  ASSERT_TRUE(same_answer(h.reading()));
  ASSERT_EQ(rule_updates, h.overlays().rule_updates);
  ASSERT_EQ(membership_updates, h.overlays().membership_updates);
  ASSERT_TRUE(h.counters() == before);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(c)) == overlay::BroadcastCheckResult::Allowed);
  ASSERT_TRUE(h.overlays().source_check(h.masterchain, key(b)) != overlay::BroadcastCheckResult::Allowed);
  ASSERT_EQ(1u, h.overlays().authorized_keys(h.masterchain, {key(b), key(c)}));
  // b, a validator of the zero state only, has no seat.
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), t));
  ASSERT_EQ(1u, h.counters().result("unknown_member_pair"));
  ASSERT_EQ(1u, h.counters().gauge("records"));
}

// A question that fails confirms nothing; the next reading of the sets asks
// again, and the time begins at that answer.
TEST(FullNodeBuildRecord, AFailedQuestionIsAskedAgainAtTheNextKeyBlock) {
  Harness h;
  auto a = make_validator(1);
  h.fake_monotonic(100);
  h.overlays().hold_counts = true;
  h.key_block({}, {a});
  h.fail_count();
  h.monotonic = 1000;
  ASSERT_TRUE(!h.reading().warm);
  h.overlays().hold_counts = false;
  h.key_block({a}, {a});
  ASSERT_EQ(2u, h.overlays().counts_asked);
  h.monotonic = 1660;
  ASSERT_TRUE(h.reading().warm);
}
// An overlay that was confirmed and warm, then withdrawn: the node is not
// warm any more.
TEST(FullNodeBuildRecord, AConfirmedOverlayThatIsWithdrawnTurnsTheNodeNotWarm) {
  Harness h;
  auto a = make_validator(1);
  h.fake_monotonic(100);
  h.key_block({}, {a});
  h.add_shard(ShardIdFull{masterchainId}, h.node());
  h.confirm_extra(a.public_key().compute_short_id());
  h.monotonic = 760;
  ASSERT_TRUE(h.reading().warm);
  h.drop_shards();
  h.monotonic = 2000;
  ASSERT_TRUE(!h.reading().warm);
}
// A node with an external master may still create the overlay when its
// address changes; nothing is asked of it and the node is never warm.
TEST(FullNodeBuildRecord, AnExternalMasterNodeThatChangesItsAddressIsStillNeverWarm) {
  Harness h{true};
  auto a = make_validator(1);
  h.fake_monotonic(100);
  h.key_block({}, {a});
  h.update_adnl_id(adnl::AdnlNodeIdShort{bits(0xad, 7)});
  h.monotonic = 1000;
  ASSERT_TRUE(!h.reading().warm);
  ASSERT_EQ(0u, h.overlays().counts_asked);
  ASSERT_EQ(1u, h.overlays().created);
}

// ─── A record goes out through the overlay that was counted ─────────────
//
// The production shard actor of the masterchain, over the stand-in overlay
// manager, reporting to a full node that only listens.

// The shard answers with the generation of the overlay it asked, and sends a
// record made for that generation. After it re-created its overlay, for a
// changed parameter or another local id, a record made for the overlay that
// is gone is not sent through the new one.
TEST(FullNodeBuildRecord, ARecordIsSentOnlyThroughTheOverlayThatWasCounted) {
  Harness h;
  h.add_shard(ShardIdFull{masterchainId}, h.holding_node());
  const std::string record(ni::kRecordSize, 'r');
  const auto sent = [&h] { return h.overlays().sent_simple.size(); };

  auto first = h.ask_shard_neighbours();
  ASSERT_TRUE(first->has_value() && (*first)->is_ok());
  const auto generation = (*first)->ok().overlay_generation;
  ASSERT_TRUE(generation != 0);
  h.shard_send_record(generation, record);
  ASSERT_EQ(1u, sent());
  ASSERT_TRUE(h.overlays().sent_simple.back().first == kLocal);
  ASSERT_EQ(record, h.overlays().sent_simple.back().second);
  // A record made for no overlay at all.
  h.shard_send_record(0, record);
  ASSERT_EQ(1u, sent());

  // A parameter changes: the overlay is deleted and created again.
  const auto created = h.overlays().created;
  h.shard_set_params(true, true);
  ASSERT_EQ(created + 1, h.overlays().created);
  h.shard_send_record(generation, record);
  ASSERT_EQ(1u, sent());
  auto second = h.ask_shard_neighbours();
  ASSERT_TRUE(second->has_value() && (*second)->is_ok());
  const auto next_generation = (*second)->ok().overlay_generation;
  ASSERT_TRUE(next_generation > generation);
  h.shard_send_record(next_generation, record);
  ASSERT_EQ(2u, sent());

  // The local id changes: again a new overlay.
  const adnl::AdnlNodeIdShort replacement{bits(0xad, 7)};
  h.shard_update_adnl_id(replacement);
  ASSERT_EQ(created + 2, h.overlays().created);
  h.shard_send_record(next_generation, record);
  h.shard_send_record(generation, record);
  ASSERT_EQ(2u, sent());
  auto third = h.ask_shard_neighbours();
  ASSERT_TRUE(third->has_value() && (*third)->is_ok());
  ASSERT_TRUE((*third)->ok().overlay_generation > next_generation);
  h.shard_send_record((*third)->ok().overlay_generation, record);
  ASSERT_EQ(3u, sent());
  ASSERT_TRUE(h.overlays().sent_simple.back().first == replacement);
}

// A count the overlay manager still owes when the shard re-creates its
// overlay is refused when it comes, whichever way the overlay was replaced:
// the asker gets an error and no count. A count that comes while the overlay
// stands is passed on with its number, and a question whose promise is
// destroyed unanswered ends for the asker too.
TEST(FullNodeBuildRecord, ACountOfAReplacedOverlayIsAnErrorForTheAsker) {
  for (const bool by_address : {false, true}) {
    Harness h;
    h.add_shard(ShardIdFull{masterchainId}, h.holding_node());
    h.overlays().hold_counts = true;

    // Answered while the overlay stands.
    auto standing = h.ask_shard_neighbours();
    ASSERT_EQ(1u, h.overlays().held_counts.size());
    ASSERT_TRUE(!standing->has_value());
    h.answer_held_count_with(0, 4);
    ASSERT_TRUE(standing->has_value() && (*standing)->is_ok());
    ASSERT_EQ(4u, (*standing)->ok().count);

    // Held across the replacement.
    auto held = h.ask_shard_neighbours();
    ASSERT_EQ(2u, h.overlays().held_counts.size());
    if (by_address) {
      h.shard_update_adnl_id(adnl::AdnlNodeIdShort{bits(0xad, 7)});
    } else {
      h.shard_set_params(true, true);
    }
    ASSERT_TRUE(!held->has_value());
    h.answer_held_count_with(1, 4);
    ASSERT_TRUE(held->has_value());
    ASSERT_TRUE((*held)->is_error());

    // The replacement is asked and its count is passed on.
    auto fresh = h.ask_shard_neighbours();
    ASSERT_EQ(3u, h.overlays().held_counts.size());
    h.answer_held_count_with(2, 0);
    ASSERT_TRUE(fresh->has_value() && (*fresh)->is_ok());
    ASSERT_EQ(0u, (*fresh)->ok().count);
    ASSERT_TRUE((*fresh)->ok().overlay_generation > (*standing)->ok().overlay_generation);

    // A question whose promise the overlay manager destroys.
    auto dropped = h.ask_shard_neighbours();
    ASSERT_TRUE(!dropped->has_value());
    h.drop_held_counts();
    ASSERT_TRUE(dropped->has_value());
    ASSERT_TRUE((*dropped)->is_error());
  }
}
