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
#include "tl-utils/tl-utils.hpp"
#include "validator/full-node-shard.hpp"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/ext-message-pool.hpp"
#include "validator/manager.hpp"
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
    auto short_id = id.compute_short_id();
    registered_[short_id] = Registered{std::move(id), std::move(callback), std::move(rules), nullptr};
  }
  void delete_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdShort id) override {
    registered_.erase(id);
  }
  void set_privacy_rules(adnl::AdnlNodeIdShort, overlay::OverlayIdShort id,
                         overlay::OverlayPrivacyRules rules) override {
    auto it = registered_.find(id);
    if (it == registered_.end()) {
      return;
    }
    it->second.rules = rules;
    if (it->second.overlay) {
      it->second.overlay->set_privacy_rules(std::move(rules));
    }
  }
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
  }
  void create_semiprivate_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                                  std::vector<PublicKeyHash>, overlay::OverlayMemberCertificate,
                                  std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, td::string,
                                  overlay::OverlayOptions) override {
  }
  void create_private_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                              std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string) override {
  }
  void create_private_overlay_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                                 std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string,
                                 overlay::OverlayOptions) override {
  }
  void send_message(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                         td::BufferSlice) override {
  }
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
  }
  void update_member_certificate(adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                                 overlay::OverlayMemberCertificate) override {
  }
  void update_root_member_list(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, std::vector<adnl::AdnlNodeIdShort>,
                               std::vector<PublicKeyHash>, overlay::OverlayMemberCertificate) override {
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
    promise.set_value(td::Unit());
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

  std::vector<std::string> ihr_messages;

 private:
  std::unique_ptr<Callback> callback_;
};

// A full node that judges nothing: it keeps every build record it is handed
// until told to answer, to hold the line between a shard and the node full.
class HoldingFullNode final : public FullNode {
 public:
  void receive_build_record(PublicKey, std::size_t, td::uint32, td::BufferSlice,
                            td::Promise<td::Unit> handled) override {
    held.push_back(std::move(handled));
  }
  void add_dropped_build_records(td::uint64 count) override {
    dropped += count;
  }
  void release() {
    for (auto &promise : held) {
      promise.set_value(td::Unit());
    }
    held.clear();
  }
  std::vector<td::Promise<td::Unit>> held;
  td::uint64 dropped = 0;

  void collect(metrics::MetricsPromise promise) override {
    promise.set_value({});
  }
  void update_dht_node(td::actor::ActorId<dht::Dht>) override {
  }
  void add_validator_adnl_id(adnl::AdnlNodeIdShort) override {
  }
  void del_validator_adnl_id(adnl::AdnlNodeIdShort) override {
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

class Harness {
 public:
  const overlay::OverlayIdShort masterchain = shard_overlay_id(ShardIdFull{masterchainId});
  const overlay::OverlayIdShort basechain = shard_overlay_id(ShardIdFull{basechainId});

  Harness()
      : directory_(td::mkdtemp(td::get_temporary_dir(), "full-node-build-record").move_as_ok()), scheduler_({0}, true) {
    const BlockIdExt zero{masterchainId, shardIdAll, 0, bits(0x01, 0), kZeroStateFileHash};
    bool started = false;
    scheduler_.run_in_context([&] {
      keyring_ = keyring::Keyring::create(directory_ + "/keyring");
      overlays_ = td::actor::create_actor<Overlays>("overlays");
      manager_ = td::actor::create_actor<Manager>("manager", zero, directory_ + "/db");
      node_ = td::actor::create_actor<FullNodeImpl>(
          "full node", kLocal, kZeroStateFileHash, FullNodeOptions{}, keyring_.get(), td::actor::ActorId<adnl::Adnl>{},
          td::actor::ActorId<dht::Dht>{}, overlays_.get(), manager_.get(), td::actor::ActorId<adnl::AdnlExtClient>{},
          directory_, td::PromiseCreator::lambda([&started](td::Result<td::Unit> result) {
            result.ensure();
            started = true;
          }));
    });
    settle();
    CHECK(started);
    CHECK(overlays().has(masterchain));
    CHECK(!overlays().has(basechain));
  }

  ~Harness() {
    scheduler_.run_in_context([&] {
      extra_shards_.clear();
      holding_.reset();
      node_.reset();
      manager_.reset();
      overlays_.reset();
      keyring_.reset();
    });
    settle();
    scheduler_.stop();
    td::rmrf(directory_).ignore();
  }

  // The configuration of a new key block, as the node receives it.
  void key_block(std::vector<Validator> previous, std::vector<Validator> current,
                 std::optional<std::vector<Validator>> next = std::nullopt) {
    td::Ref<ConfigHolder> config{td::Ref<Config>{true, std::move(previous), std::move(current), std::move(next)}};
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(node_, &FullNodeImpl::got_key_block_config, std::move(config)); });
    settle();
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
  // A simple broadcast frame from a peer, signed with `signer` in the name
  // of `source`.
  void frame(overlay::OverlayIdShort id, const PublicKey &source, const PrivateKey &signer, td::Slice payload,
             bool corrupt_signature = false) {
    const td::uint32 flags = 0;
    const auto date = static_cast<td::uint32>(now());
    auto broadcast_id = get_tl_object_sha_bits256(create_tl_object<tos_api::overlay_broadcast_id>(
        source.compute_short_id().tl(), td::sha256_bits256(payload), flags));
    auto to_sign = create_serialize_tl_object<tos_api::overlay_broadcast_toSign>(broadcast_id, date);
    auto signature = signer.create_decryptor().move_as_ok()->sign(to_sign.as_slice()).move_as_ok();
    if (corrupt_signature) {
      signature.as_slice()[20] ^= 0x04;
    }
    auto data = create_serialize_tl_object<tos_api::overlay_broadcast>(
        source.tl(), overlay::Certificate::empty_tl(), flags, td::BufferSlice(payload), date, std::move(signature));
    scheduler_.run_in_context([&] { td::actor::send_closure(overlays_, &Overlays::frame, id, std::move(data)); });
    settle();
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
      } else {
        counters.gauges[family.name] = static_cast<td::uint64>(family.metrics.at(0).samples.at(0).value);
      }
    }
    CHECK(counters.received.size() == ni::kMetricResults);
    CHECK(counters.gauges.size() == ni::kMetricFamilies - 1);
    return counters;
  }

  // A shard actor of its own beside the node's, reporting to `full_node`.
  void add_shard(ShardIdFull shard, td::actor::ActorId<FullNode> full_node) {
    scheduler_.run_in_context([&] {
      extra_shards_.push_back(FullNodeShard::create(shard, PublicKeyHash{bits(0xc0, 1)}, kLocal, kZeroStateFileHash,
                                                    FullNodeOptions{}, nullptr, nullptr, keyring_.get(),
                                                    td::actor::ActorId<adnl::Adnl>{}, overlays_.get(), manager_.get(),
                                                    td::actor::ActorId<adnl::AdnlExtClient>{}, full_node, true, false));
    });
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
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<Overlays> overlays_;
  td::actor::ActorOwn<Manager> manager_;
  td::actor::ActorOwn<FullNodeImpl> node_;
  td::actor::ActorOwn<HoldingFullNode> holding_;
  std::vector<td::actor::ActorOwn<FullNodeShard>> extra_shards_;
};

}  // namespace

// Before the node has seen a key block's configuration it accepts nothing.
// After it, a record delivered through the dedicated entry of the
// masterchain's overlay lands in the cache.
TEST(FullNodeBuildRecord, ColdThenARecordLands) {
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);

  auto cold = h.counters();
  ASSERT_EQ(0u, cold.gauge("warm"));
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now()));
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

  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now()));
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
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto certified = make_validator(9);
  h.key_block({}, {a, b});
  const auto payload = record(a.validator_id(), now());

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
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  const auto before = h.counters();

  h.generic(h.masterchain, a.public_key(), record(a.validator_id(), now()));
  ASSERT_TRUE(h.counters() == before);
  ASSERT_TRUE(h.manager().ihr_messages.empty());

  // The entry itself works, so the silence above was the entry's doing.
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now()));
  ASSERT_EQ(1u, h.counters().result("accept"));
}

// Only the masterchain's overlay feeds the cache. A record delivered through
// the dedicated entry of another shard's overlay goes on as any broadcast of
// that shard and is dropped there.
TEST(FullNodeBuildRecord, AnotherShardNeverFeedsTheCache) {
  Harness h;
  const auto a = make_validator(1);
  h.key_block({}, {a});
  h.add_shard(ShardIdFull{basechainId}, h.node());
  ASSERT_TRUE(h.overlays().has(h.basechain));
  const auto before = h.counters();

  h.simple(h.basechain, a.public_key(), record(a.validator_id(), now()));
  h.generic(h.basechain, a.public_key(), record(a.validator_id(), now()));
  ASSERT_TRUE(h.counters() == before);

  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now()));
  ASSERT_EQ(1u, h.counters().result("accept"));
}

// What is not a record goes where it always went, from either entry, and a
// payload that is neither a record nor a known broadcast is dropped without
// a trace.
TEST(FullNodeBuildRecord, OtherBroadcastsGoOnAsBefore) {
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
  auto unknown = record(a.validator_id(), now());
  unknown[1] = static_cast<char>(unknown[1] ^ 0x40);
  h.simple(h.masterchain, a.public_key(), unknown);
  h.simple(h.masterchain, a.public_key(), td::Slice(record(a.validator_id(), now())).substr(0, 111));
  ASSERT_EQ(3u, h.manager().ihr_messages.size());
  ASSERT_TRUE(h.counters() == before);
}

// The cache follows the key blocks: a member that left all three sets loses
// its record, and a validator that registers a new transport key is a new
// seat whose old record goes.
TEST(FullNodeBuildRecord, KeyBlocksRefreshTheSeats) {
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  const auto c = make_validator(3);
  h.key_block({}, {a, b});
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now()));
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), now()));
  ASSERT_EQ(2u, h.counters().gauge("records"));

  // b leaves the current set and stays in the previous one; the next set is
  // decided and brings c.
  h.key_block({a, b}, {a}, std::vector<Validator>{a, c});
  auto counters = h.counters();
  ASSERT_EQ(2u, counters.gauge("records"));
  ASSERT_EQ(3u, counters.gauge("seats"));
  h.simple(h.masterchain, c.public_key(), record(c.validator_id(), now()));
  ASSERT_EQ(3u, h.counters().gauge("records"));

  // b is in none of the three any more.
  h.key_block({a}, {a, c});
  counters = h.counters();
  ASSERT_EQ(2u, counters.gauge("records"));
  ASSERT_EQ(2u, counters.gauge("seats"));
  const auto refused = counters.result("unknown_member_pair");
  h.simple(h.masterchain, b.public_key(), record(b.validator_id(), now() + 1));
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
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now() + 2));
  ASSERT_EQ(accepted, h.counters().result("accept"));
  // Not held back by the time of the record that went with the old seat.
  h.simple(h.masterchain, rebound.public_key(), record(a.validator_id(), now() - 5));
  counters = h.counters();
  ASSERT_EQ(accepted + 1, counters.result("accept"));
  ASSERT_EQ(2u, counters.gauge("records"));
}

// From the wire: a frame whose signature does not verify is stopped by the
// overlay and reaches no counter of the node at all, where the same frame
// with its true signature is accepted. A validator's record signed by
// another validator's key in its name fares like any bad signature.
TEST(FullNodeBuildRecord, ABadSignatureNeverReachesTheCache) {
  Harness h;
  const auto a = make_validator(1);
  const auto b = make_validator(2);
  h.key_block({}, {a, b});
  const auto before = h.counters();

  h.frame(h.masterchain, a.public_key(), a.transport, record(a.validator_id(), now()), true);
  ASSERT_TRUE(h.counters() == before);

  Harness other;
  other.key_block({}, {a, b});
  other.frame(other.masterchain, a.public_key(), b.transport, record(a.validator_id(), now()));
  ASSERT_TRUE(other.counters() == before);

  Harness good;
  good.key_block({}, {a, b});
  good.frame(good.masterchain, a.public_key(), a.transport, record(a.validator_id(), now()));
  const auto counters = good.counters();
  ASSERT_EQ(1u, counters.result("accept"));
  ASSERT_EQ(1u, counters.gauge("records"));
  // The same frame again is a duplicate for the overlay and is not judged twice.
  good.frame(good.masterchain, a.public_key(), a.transport, record(a.validator_id(), now()));
  ASSERT_EQ(1u, good.counters().judged());
}

// The records waiting between a shard and the full node are bounded: with
// the line full, one more is dropped, and the drop is reported once the node
// answers again.
TEST(FullNodeBuildRecord, TheLineToTheFullNodeIsBounded) {
  Harness h;
  const auto a = make_validator(1);
  h.add_shard(ShardIdFull{masterchainId}, h.holding_node());
  // The shard beside the node's registered the masterchain overlay anew, so
  // deliveries now reach it and, through it, the holding node.
  for (std::size_t i = 0; i < ni::kMaxPendingDeliveries + 3; i++) {
    h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now()));
  }
  ASSERT_EQ(ni::kMaxPendingDeliveries, h.holding().held.size());
  ASSERT_EQ(0u, h.holding().dropped);

  h.release_held();
  ASSERT_EQ(3u, h.holding().dropped);
  // The line is free again.
  h.simple(h.masterchain, a.public_key(), record(a.validator_id(), now()));
  ASSERT_EQ(1u, h.holding().held.size());
  ASSERT_EQ(3u, h.holding().dropped);
  h.release_held();
}
