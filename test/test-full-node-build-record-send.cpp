/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */

// The node's own build records in the production full node, without a
// network and without waiting.
//
// The production FullNodeImpl runs with its production masterchain shard
// actor. The overlay manager is a stand-in: it keeps the callback the shard
// registers, answers the question for one overlay's neighbour count with the
// number the test chose, never answers a question for the statistics of all
// overlays, and keeps every broadcast the node hands it instead of sending
// it. It delivers nothing by itself, so a record
// reaches the node's cache only when the test delivers it through the
// callback, as an overlay does with a node's own broadcast.
//
// Both clocks of the feature are the test's: the schedule's and the one
// `issued_at` is read from. The node's timer is never waited for; the test
// moves the clock and has the node look at its schedule.
//
// The validator sets reach the node the way a key block's configuration
// does, with post-quantum descriptors, and the node's own seats are derived
// from them by the function the engine calls.

#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-ext-client.h"
#include "auto/tl/tos_api.hpp"
#include "block/block-db.h"
#include "block/signature-set.h"
#include "block/validator-set.h"
#include "common/global-version.h"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "overlay/overlay.hpp"
#include "overlay/overlays.h"
#include "td/actor/actor.h"
#include "td/utils/crypto.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "tl-utils/tl-utils.hpp"
#include "validator/fabric.h"
#include "validator/full-node-shard.hpp"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/ext-message-pool.hpp"
#include "validator/impl/shard.hpp"
#include "validator/manager.hpp"
#include "validator/nodeinfo/build-record-sender.h"
#include "vm/boc.h"

#include "git.h"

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

// A seat as a validator set lists it: a stable identity, the consensus key
// the descriptor carries, and the transport key the node broadcasts with.
struct Seat {
  td::uint8 validator;
  td::uint8 consensus;
  PrivateKey transport;

  ValidatorId validator_id() const {
    return ValidatorId{bits(0x10, validator)};
  }
  ConsensusKeyId key_id() const {
    return ConsensusKeyId{bits(0x20, consensus)};
  }
  PublicKey public_key() const {
    return transport.compute_public_key();
  }
  PublicKeyHash transport_id() const {
    return public_key().compute_short_id();
  }
  ni::MemberPair pair() const {
    return ni::MemberPair{validator_id().value, transport_id().bits256_value()};
  }
  ValidatorDescr descriptor() const {
    return ValidatorDescr{validator_id(),
                          1,
                          key_id(),
                          std::string(1312, static_cast<char>(consensus)),
                          1,
                          transport_id().bits256_value()};
  }
};

PrivateKey transport_key(td::uint8 n) {
  return PrivateKey{privkeys::Ed25519{bits(0x70, n)}};
}
// Validator `v` holding consensus key `v`, on transport key `t`.
Seat seat(td::uint8 v, td::uint8 t) {
  return Seat{v, v, transport_key(t)};
}

td::Ref<block::ValidatorSet> set_of(const std::vector<Seat> &seats) {
  if (seats.empty()) {
    return {};
  }
  std::vector<ValidatorDescr> descriptors;
  for (const auto &s : seats) {
    descriptors.push_back(s.descriptor());
  }
  return td::Ref<block::ValidatorSet>{true, 0, ShardIdFull{}, std::move(descriptors)};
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
  Config(const std::vector<Seat> &previous, const std::vector<Seat> &current, const std::vector<Seat> &next)
      : previous_(set_of(previous)), current_(set_of(current)), next_(set_of(next)) {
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

// A simple broadcast the node handed to the overlay manager.
struct Sent {
  adnl::AdnlNodeIdShort local;
  overlay::OverlayIdShort overlay;
  PublicKeyHash send_as;
  td::uint32 flags;
  std::string payload;
};

// The overlay manager's stand-in. It keeps what each shard registers and
// what the node sends, and sends nothing anywhere.
class Overlays final : public overlay::Overlays {
 public:
  struct Registered {
    overlay::OverlayIdFull full_id;
    std::unique_ptr<Callback> callback;
    overlay::OverlayPrivacyRules rules;
    std::unique_ptr<overlay::OverlayImpl> overlay;
    bool confirmed = false;
    // The local id the overlay was created for.
    adnl::AdnlNodeIdShort local = adnl::AdnlNodeIdShort::zero();
  };
  enum class Count { answer, fail, silent };

  // How the masterchain overlay answers the question for its neighbour
  // count, and with what.
  Count count_mode = Count::answer;
  td::uint32 neighbours = 0;
  std::size_t asked = 0;
  std::size_t confirmations = 0;
  std::vector<Sent> sent;
  // Questions left without an answer while the mode is `silent`: each is the
  // promise the node's question travels in, alive until answered or dropped.
  std::vector<td::Promise<td::uint32>> unanswered;
  // Questions for the statistics of all overlays. They are never answered,
  // as when one overlay's application does not answer: nothing the node
  // does for its records may wait for them.
  std::vector<td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>>> statistics_asked;

  void answer_unanswered(td::uint32 count) {
    for (auto &promise : std::exchange(unanswered, {})) {
      promise.set_value(td::uint32{count});
    }
  }
  void drop_unanswered() {
    unanswered.clear();
  }

  bool has(overlay::OverlayIdShort id) const {
    return registered_.contains(id);
  }
  bool authorized(overlay::OverlayIdShort id, const PublicKeyHash &key) {
    return registered_.at(id).rules.is_authorized_key(key);
  }

  // The dedicated entry of the callback, called as an overlay calls it.
  void simple(overlay::OverlayIdShort id, PublicKey source, td::BufferSlice data) {
    registered_.at(id).callback->receive_simple_broadcast(
        overlay::SimpleBroadcastInfo{std::move(source), ni::kSignatureSize, 0, 0}, id, std::move(data));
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
          std::make_unique<Forward>(entry.callback.get()), entry.rules, "full-node-build-record-send-test",
          std::move(options));
    }
    entry.overlay->receive_message(kPeer, nullptr, std::move(data));
  }

  void create_public_overlay_ex(adnl::AdnlNodeIdShort local, overlay::OverlayIdFull id,
                                std::unique_ptr<Callback> callback, overlay::OverlayPrivacyRules rules, td::string,
                                overlay::OverlayOptions) override {
    auto short_id = id.compute_short_id();
    registered_[short_id] = Registered{std::move(id), std::move(callback), std::move(rules), nullptr, false, local};
    created++;
  }
  std::size_t created = 0;
  void delete_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdShort id) override {
    registered_.erase(id);
  }
  void set_privacy_rules(adnl::AdnlNodeIdShort, overlay::OverlayIdShort id, overlay::OverlayPrivacyRules rules,
                         td::uint64) override {
    auto it = registered_.find(id);
    if (it == registered_.end()) {
      return;
    }
    it->second.rules = rules;
    if (it->second.overlay) {
      it->second.overlay->set_privacy_rules(std::move(rules));
    }
  }
  // Simple broadcasts that are no build record, which a node may send for
  // other reasons, are not kept.
  void send_broadcast_ex(adnl::AdnlNodeIdShort local, overlay::OverlayIdShort id, PublicKeyHash send_as,
                         td::uint32 flags, td::BufferSlice data) override {
    if (ni::has_build_record_shape(data.as_slice())) {
      sent.push_back(Sent{local, id, send_as, flags, data.as_slice().str()});
    }
  }
  void get_stats(td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise) override {
    statistics_asked.push_back(std::move(promise));
  }
  void get_overlay_neighbours_count(adnl::AdnlNodeIdShort local, overlay::OverlayIdShort id,
                                    td::Promise<td::uint32> promise) override {
    // The shard asks once about each overlay it created, right after it sent
    // the overlay its rules with the validator keys, to learn that the
    // overlay is registered: the first question for an overlay that has such
    // rules. That one is not a question of the sender. It is answered at
    // once and counted apart.
    if (auto it = registered_.find(id); it != registered_.end() && local == it->second.local && !it->second.confirmed &&
                                        !it->second.rules.get_authorized_keys().empty()) {
      it->second.confirmed = true;
      confirmations++;
      promise.set_value(td::uint32{0});
      return;
    }
    asked++;
    if (auto it = registered_.find(id); it == registered_.end() || local != it->second.local) {
      promise.set_error(td::Status::Error("no such overlay"));
      return;
    }
    CHECK(id == shard_overlay_id(ShardIdFull{masterchainId}));
    if (count_mode == Count::fail) {
      promise.set_error(td::Status::Error("no count"));
      return;
    }
    if (count_mode == Count::silent) {
      unanswered.push_back(std::move(promise));
      return;
    }
    promise.set_value(td::uint32{neighbours});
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
  void update_member_certificate(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, overlay::OverlayMemberCertificate,
                                 td::uint64) override {
  }
  void update_semiprivate_authorized_nodes(adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                                           std::vector<adnl::AdnlNodeIdShort>, std::vector<adnl::AdnlNodeIdShort>,
                                           td::uint64) override {
  }
  void update_root_member_list(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, std::vector<adnl::AdnlNodeIdShort>,
                               std::vector<PublicKeyHash>, overlay::OverlayMemberCertificate,
                               overlay::OverlayPrivacyRules, td::uint64) override {
  }
  void forget_peer(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, adnl::AdnlNodeIdShort) override {
  }

 private:
  std::map<overlay::OverlayIdShort, Registered> registered_;
};

// The production validator manager with its start-up suppressed.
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
  void register_stats_provider(
      td::uint64, std::string,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)>) override {
  }
  void unregister_stats_provider(td::uint64) override {
  }
  // The node's callback, called as the manager calls it.
  void verified_finality(BlockFinalityBroadcast finality, BroadcastSource source) {
    callback_->relay_verified_finality(finality, source);
  }

 private:
  std::unique_ptr<Callback> callback_;
};

// The two clocks of the feature, in the test's hands.
struct Clock {
  double mono = 5000.0;
  td::int64 wall = 1'800'000'000;
};

class Harness {
 public:
  const overlay::OverlayIdShort masterchain = shard_overlay_id(ShardIdFull{masterchainId});

  explicit Harness(FullNodeOptions options = {})
      : directory_(td::mkdtemp(td::get_temporary_dir(), "full-node-build-record-send").move_as_ok())
      , scheduler_({0}, true) {
    const BlockIdExt zero{masterchainId, shardIdAll, 0, bits(0x01, 0), kZeroStateFileHash};
    bool started = false;
    scheduler_.run_in_context([&] {
      keyring_ = keyring::Keyring::create(directory_ + "/keyring");
      overlays_ = td::actor::create_actor<Overlays>("overlays");
      manager_ = td::actor::create_actor<Manager>("manager", zero, directory_ + "/db");
      node_ = td::actor::create_actor<FullNodeImpl>(
          "full node", kLocal, kZeroStateFileHash, options, keyring_.get(), td::actor::ActorId<adnl::Adnl>{},
          td::actor::ActorId<dht::Dht>{}, overlays_.get(), manager_.get(), td::actor::ActorId<adnl::AdnlExtClient>{},
          directory_, td::PromiseCreator::lambda([&started](td::Result<td::Unit> result) {
            result.ensure();
            started = true;
          }));
      td::actor::send_closure(node_, &FullNodeImpl::set_build_record_clock,
                              FullNodeImpl::BuildRecordClock{[clock = clock_] { return clock->mono; },
                                                             [clock = clock_] { return clock->wall; }});
    });
    settle();
    CHECK(started);
    CHECK(overlays().has(masterchain));
  }

  ~Harness() {
    scheduler_.run_in_context([&] {
      node_.reset();
      manager_.reset();
      overlays_.reset();
      keyring_.reset();
    });
    settle();
    scheduler_.stop();
    td::rmrf(directory_).ignore();
  }

  Clock &clock() {
    return *clock_;
  }
  // Both clocks move on together, and the node looks at its schedule, as
  // its timer would have it do at that moment.
  void advance(double seconds) {
    clock_->mono += seconds;
    clock_->wall += static_cast<td::int64>(seconds);
    tick();
  }
  void tick() {
    scheduler_.run_in_context([&] { td::actor::send_closure(node_, &FullNodeImpl::build_record_send_tick); });
    settle();
  }

  // What this node is: the identity it acts as and the transport keys it has
  // configured. The seats follow from these and from the sets of the last
  // key block, by the function the engine calls, and reach the node as the
  // engine's message does.
  void local_identity(std::optional<ni::LocalIdentity> identity, std::vector<PrivateKey> transport_keys) {
    identity_ = std::move(identity);
    configured_.clear();
    for (const auto &key : transport_keys) {
      configured_.insert(key.compute_short_id());
    }
    push_local_seats();
  }
  // From here on the node's schedule runs on the scheduler's own clock, the
  // one its timer is set by, and `issued_at` follows it. The test then moves
  // that clock with pass() and never has the node look at its schedule: only
  // the node's own timer does.
  void use_the_schedulers_clock() {
    const double start = td::Time::now();
    const td::int64 wall = clock_->wall;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::set_build_record_clock,
                              FullNodeImpl::BuildRecordClock{
                                  [] { return td::Time::now(); },
                                  [start, wall] { return wall + static_cast<td::int64>(td::Time::now() - start); }});
    });
    settle();
  }
  // The scheduler's clock moves on by `seconds` and the scheduler runs what
  // is due. Nothing is sent to the node.
  void pass(double seconds) {
    td::Time::jump_in_future(td::Time::now() + seconds);
    settle();
  }
  // The node is given another transport address: its shards delete their
  // overlays and create them again.
  void update_adnl_id(adnl::AdnlNodeIdShort id) {
    auto done = std::make_shared<bool>(false);
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          node_, &FullNodeImpl::update_adnl_id, id,
          td::PromiseCreator::lambda([done](td::Result<td::Unit> result) { *done = result.is_ok(); }));
    });
    settle();
    CHECK(*done);
  }
  // The transport key of a seat registered with the node, as the engine
  // registers the keys of its validator identity.
  void register_key(const PrivateKey &key) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(keyring_, &keyring::Keyring::add_key, key, true, [](td::Result<td::Unit>) {});
      td::actor::send_closure(node_, &FullNode::add_validator_adnl_id, adnl::AdnlNodeIdShort{key.compute_short_id()});
    });
    settle();
  }
  void unregister_key(const PrivateKey &key) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNode::del_validator_adnl_id, adnl::AdnlNodeIdShort{key.compute_short_id()});
    });
    settle();
  }
  // The masterchain's state at genesis, of a node that follows no other shard.
  void genesis() {
    auto file =
        td::read_file((std::filesystem::path(__FILE__).parent_path() / "pq-native/data/c04-pq-genesis.boc").string());
    auto root = vm::std_boc_deserialize(file.move_as_ok()).move_as_ok();
    const BlockIdExt id{masterchainId, shardIdAll, 0, root->get_hash().bits(), FileHash::zero()};
    td::Ref<MasterchainState> state = MasterchainStateQ::fetch(id, td::BufferSlice{}, root).move_as_ok();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::on_new_masterchain_block, std::move(state),
                              std::set<ShardIdFull>{ShardIdFull{masterchainId}});
    });
    settle();
  }
  // The answer to a request for a certificate that lets `signed_key` publish
  // in the public overlay of a shard.
  td::Result<td::BufferSlice> sign_certificate(ShardIdFull shard, PublicKeyHash signed_key, td::uint32 expire_at,
                                               td::uint32 max_size) {
    std::optional<td::Result<td::BufferSlice>> answer;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          node_, &FullNode::sign_shard_overlay_certificate, shard, signed_key, expire_at, max_size,
          td::PromiseCreator::lambda([&answer](td::Result<td::BufferSlice> result) { answer = std::move(result); }));
    });
    settle();
    CHECK(answer.has_value());
    return std::move(*answer);
  }
  // The seats given to the node directly, whatever the sets say: what a
  // faulty derivation might hand over.
  void force_local_seats(std::vector<ni::MemberPair> seats) {
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(node_, &FullNode::set_local_build_record_seats, std::move(seats)); });
    settle();
  }

  // The configuration of a new key block, as the node receives it once it
  // has read it, and the engine's own reading of the same sets.
  void key_block(const std::vector<Seat> &previous, const std::vector<Seat> &current,
                 const std::vector<Seat> &next = {}) {
    current_ = set_of(current);
    next_ = set_of(next);
    td::Ref<ConfigHolder> config{td::Ref<Config>{true, previous, current, next}};
    const BlockSeqno seqno = ++last_key_block_;
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(node_, &FullNodeImpl::got_key_block_config, std::move(config), seqno); });
    settle();
    push_local_seats();
  }

  // The node alone reads the configuration of key block `seqno`, whichever
  // key block it read last: the completion of one read among several. The
  // engine's own reading is not touched.
  void node_reads_key_block(BlockSeqno seqno, const std::vector<Seat> &previous, const std::vector<Seat> &current) {
    td::Ref<ConfigHolder> config{td::Ref<Config>{true, previous, current, std::vector<Seat>{}}};
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(node_, &FullNodeImpl::got_key_block_config, std::move(config), seqno); });
    settle();
  }

  // A simple broadcast as the overlay's dedicated entry delivers it once the
  // signature of an Ed25519 key has been verified.
  void deliver(const PublicKey &source, td::Slice payload) {
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(overlays_, &Overlays::simple, masterchain, source, td::BufferSlice(payload)); });
    settle();
  }
  // The same payload as a frame signed with `signer`, through a production
  // overlay: its date check, its check of the source and its signature
  // check stand between the frame and the node.
  void deliver_signed(const PrivateKey &signer, td::Slice payload) {
    const auto source = signer.compute_public_key();
    const td::uint32 flags = 0;
    const auto date = static_cast<td::uint32>(td::Clocks::system());
    auto broadcast_id = get_tl_object_sha_bits256(create_tl_object<tos_api::overlay_broadcast_id>(
        source.compute_short_id().tl(), td::sha256_bits256(payload), flags));
    auto to_sign = create_serialize_tl_object<tos_api::overlay_broadcast_toSign>(broadcast_id, date);
    auto signature = signer.create_decryptor().move_as_ok()->sign(to_sign.as_slice()).move_as_ok();
    auto frame = create_serialize_tl_object<tos_api::overlay_broadcast>(
        source.tl(), overlay::Certificate::empty_tl(), flags, td::BufferSlice(payload), date, std::move(signature));
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(overlays_, &Overlays::frame, masterchain, std::move(frame)); });
    settle();
  }

  // What the node's metric collector reports.
  metrics::MetricSet collect() {
    std::optional<metrics::MetricSet> set;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          node_, &FullNodeImpl::collect,
          td::PromiseCreator::lambda([&set](td::Result<metrics::MetricSet> result) { set = result.move_as_ok(); }));
    });
    settle();
    CHECK(set.has_value());
    return std::move(*set);
  }
  // The families of the build records, by their first label.
  std::map<std::string, td::uint64> metrics() {
    std::map<std::string, td::uint64> values;
    for (const auto &family : collect().families) {
      if (family.name.starts_with("rebroadcaster_")) {
        continue;
      }
      for (const auto &metric : family.metrics) {
        auto name = family.name;
        if (!metric.label_set.labels.empty()) {
          name += ":" + metric.label_set.labels[0].val;
        }
        CHECK(values.emplace(name, static_cast<td::uint64>(metric.samples.at(0).value)).second);
      }
    }
    // The last terms are the counters of user messages and of messages not admitted.
    CHECK(values.size() == ni::kMetricResults + ni::kMetricFamilies - 1 + ni::kSendResultCount + 1 +
                               ExternalMessageStats::kRefusals + 2);
    return values;
  }
  td::uint64 sent_count(const std::string &result) {
    return metrics().at("build_record_sent:" + result);
  }
  td::uint64 received_count(const std::string &result) {
    return metrics().at("build_record_received:" + result);
  }
  // The rebroadcaster's families, one entry for each metric, with every label.
  std::map<std::string, double> rebroadcaster_metrics() {
    std::map<std::string, double> values;
    std::size_t families = 0;
    for (const auto &family : collect().families) {
      if (!family.name.starts_with("rebroadcaster_")) {
        continue;
      }
      families++;
      auto name = family.name.substr(std::string("rebroadcaster_").size());
      for (const auto &metric : family.metrics) {
        auto key = name;
        CHECK(metric.label_set.labels.size() <= RebroadcasterMetrics::kMaxLabels);
        for (const auto &label : metric.label_set.labels) {
          key += ":" + label.val;
        }
        CHECK(values.emplace(key, metric.samples.at(0).value).second);
      }
    }
    // What the node reserved for them.
    CHECK(families == RebroadcasterMetrics::kFamilies);
    CHECK(values.size() == RebroadcasterMetrics::kMetrics);
    return values;
  }
  void candidate(const BlockIdExt &id, td::Slice data, BroadcastSource source) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::process_block_candidate_broadcast, id, 1, 1, td::BufferSlice(data),
                              source, false);
    });
    settle();
  }
  // Finality the manager has verified.
  void finality(const BlockIdExt &id, BroadcastSource source) {
    std::vector<block::PQBlockSignature> signatures;
    signatures.push_back({ValidatorId{bits(0x71, 1)}, pq::PQAlgorithmId::mldsa87,
                          td::BufferSlice(std::string(pq::mldsa87_signature_bytes, 's'))});
    auto candidate = create_tl_object<tos_api::consensus_candidateHashDataEmpty>(
        create_tl_block_id(id), create_tl_object<tos_api::consensus_candidateId>(1, id.root_hash));
    auto set = block::BlockSignatureSet::create_simplex_pq_final(std::move(signatures), 7, 1, id.root_hash, 2,
                                                                 std::move(candidate));
    BlockFinalityBroadcast finality{id, set.move_as_ok(), 0};
    scheduler_.run_in_context([&] { manager_.get_actor_unsafe().verified_finality(std::move(finality), source); });
    settle();
  }
  // The record the node's cache holds for a seat, if any. One scheduler
  // thread: the actor can be read between the scheduler's turns.
  std::optional<ni::BuildRecord> cached(const ni::MemberPair &pair) {
    const auto *stored = node_.get_actor_unsafe().build_records().cache().find(pair);
    if (stored == nullptr) {
      return std::nullopt;
    }
    return stored->record;
  }

  Overlays &overlays() {
    return overlays_.get_actor_unsafe();
  }
  // The questions the overlay left open are answered late, or their
  // promises are destroyed unanswered.
  void answer_unanswered(td::uint32 count) {
    scheduler_.run_in_context([&] { td::actor::send_closure(overlays_, &Overlays::answer_unanswered, count); });
    settle();
  }
  void drop_unanswered() {
    scheduler_.run_in_context([&] { td::actor::send_closure(overlays_, &Overlays::drop_unanswered); });
    settle();
  }
  std::vector<Sent> take_sent() {
    return std::exchange(overlays().sent, {});
  }
  void settle() {
    for (int i = 0; i < 64; i++) {
      scheduler_.run(0);
    }
  }

 private:
  void push_local_seats() {
    std::vector<ni::MemberPair> seats;
    if (identity_.has_value()) {
      seats = ni::local_seats(current_, next_, {&*identity_, 1}, configured_);
    }
    force_local_seats(std::move(seats));
  }

  std::string directory_;
  std::shared_ptr<Clock> clock_ = std::make_shared<Clock>();
  BlockSeqno last_key_block_ = 0;
  std::optional<ni::LocalIdentity> identity_;
  std::set<PublicKeyHash> configured_;
  td::Ref<block::ValidatorSet> current_, next_;
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<Overlays> overlays_;
  td::actor::ActorOwn<Manager> manager_;
  td::actor::ActorOwn<FullNodeImpl> node_;
};

ni::LocalIdentity identity_of(const Seat &s) {
  return ni::LocalIdentity{s.validator_id(), {s.key_id()}};
}

ni::BuildRecord decoded(const Sent &sent) {
  const auto result = ni::decode_build_record(sent.payload);
  CHECK(result.verdict == ni::Verdict::accept);
  return result.record;
}

// A node that is validator A among A and B, with A's transport key
// registered and an overlay that has neighbours.
struct ValidatorNode {
  Seat a = seat(1, 1);
  Seat b = seat(2, 2);
  Harness h;

  explicit ValidatorNode(td::uint32 neighbours = 3) {
    h.overlays().neighbours = neighbours;
    h.register_key(a.transport);
    h.local_identity(identity_of(a), {a.transport});
    h.key_block({}, {a, b});
    // The seat's first record is due ten seconds after the key block.
    h.advance(ni::kNewPairDelay);
  }
};

}  // namespace

// The first record waits for the overlay's first neighbour. Then one simple
// broadcast with flags 0 goes to the masterchain's overlay, in the name of
// the seat's transport key, and it states this network, this seat, the
// moment and this build.
TEST(FullNodeBuildRecordSend, AValidatorSendsItsRecordOnceTheOverlayHasANeighbour) {
  ValidatorNode n{0};
  auto &h = n.h;
  // The overlay was asked and has nobody: nothing went out.
  ASSERT_EQ(1u, h.overlays().asked);
  ASSERT_TRUE(h.overlays().sent.empty());
  ASSERT_EQ(1u, h.sent_count("no_neighbour"));
  ASSERT_EQ(0u, h.sent_count("handed_over"));
  ASSERT_EQ(1u, h.metrics().at("build_record_send_eligible_pairs"));

  // Still nobody over the first minute: asked at each recheck, nothing sent.
  for (int i = 0; i < 6; i++) {
    h.advance(5);
    h.advance(5);
  }
  ASSERT_EQ(7u, h.overlays().asked);
  ASSERT_TRUE(h.overlays().sent.empty());
  ASSERT_EQ(7u, h.sent_count("no_neighbour"));

  // A neighbour appears.
  h.overlays().neighbours = 1;
  h.advance(10);
  const auto sent = h.take_sent();
  ASSERT_EQ(1u, sent.size());
  ASSERT_TRUE(sent[0].local == kLocal);
  ASSERT_TRUE(sent[0].overlay == h.masterchain);
  ASSERT_TRUE(sent[0].send_as == n.a.transport_id());
  ASSERT_EQ(0u, sent[0].flags);
  ASSERT_EQ(ni::kRecordSize, sent[0].payload.size());

  ni::BuildRecord expected;
  expected.network = kZeroStateFileHash;
  expected.validator_id = n.a.validator_id().value;
  expected.issued_at = static_cast<td::int32>(h.clock().wall);
  expected.client = ni::kClientCpp;
  // The commit this build recorded, read where getVersion reads it; all zero
  // if the build recorded none.
  expected.commit = ni::local_build(GitMetadata::CommitSHA1(), SUPPORTED_VERSION).commit;
  expected.supported_version = SUPPORTED_VERSION;
  ASSERT_TRUE(decoded(sent[0]) == expected);

  ASSERT_EQ(1u, h.sent_count("handed_over"));
  // Nothing in the metrics repeats the record's `issued_at`.
  for (const auto &[name, value] : h.metrics()) {
    if (name.starts_with("build_record_send") || name.starts_with("build_record_sent")) {
      ASSERT_TRUE(name.find("issued") == std::string::npos);
      ASSERT_TRUE(value != static_cast<td::uint64>(h.clock().wall));
    }
  }
  // The key the record is sent as is one the overlay's rules authorize.
  ASSERT_TRUE(h.overlays().authorized(h.masterchain, n.a.transport_id()));
}

// The node's own record is in its cache only after the overlay delivered it
// through the dedicated entry, and it is judged there like anyone's.
TEST(FullNodeBuildRecordSend, TheOwnRecordEntersTheCacheOnlyThroughTheEntry) {
  ValidatorNode n;
  auto &h = n.h;
  const auto sent = h.take_sent();
  ASSERT_EQ(1u, sent.size());
  // Handed to the overlay, which in this test delivers nothing: the cache
  // holds no record and nothing was judged.
  ASSERT_TRUE(!h.cached(n.a.pair()).has_value());
  ASSERT_EQ(0u, h.metrics().at("build_record_cache_records"));
  ASSERT_EQ(0u, h.received_count("accept"));
  // Time passes and the node looks at its schedule: still nothing.
  h.advance(30);
  ASSERT_TRUE(!h.cached(n.a.pair()).has_value());

  // The overlay delivers the node's own broadcast through the entry.
  h.deliver(n.a.public_key(), sent[0].payload);
  ASSERT_EQ(1u, h.received_count("accept"));
  ASSERT_EQ(1u, h.metrics().at("build_record_cache_records"));
  const auto cached = h.cached(n.a.pair());
  ASSERT_TRUE(cached.has_value());
  ASSERT_TRUE(*cached == decoded(sent[0]));

  // Delivered again it is not newer, like anyone's.
  h.deliver(n.a.public_key(), sent[0].payload);
  ASSERT_EQ(1u, h.received_count("not_newer"));
  // Under another key of the set it names no seat: the same rules judge it.
  h.deliver(n.b.public_key(), sent[0].payload);
  ASSERT_EQ(1u, h.received_count("unknown_member_pair"));

  // The next record of the schedule, signed with the seat's transport key
  // and passed through a production overlay's checks, replaces the first.
  h.advance(30);
  const auto second = h.take_sent();
  ASSERT_EQ(1u, second.size());
  ASSERT_TRUE(decoded(second[0]).issued_at > decoded(sent[0]).issued_at);
  h.deliver_signed(n.a.transport, second[0].payload);
  ASSERT_EQ(2u, h.received_count("accept"));
  ASSERT_TRUE(*h.cached(n.a.pair()) == decoded(second[0]));
  // Signed with another validator's transport key, the overlay delivers it
  // and the rules find no seat for it.
  h.advance(60);
  const auto third = h.take_sent();
  ASSERT_EQ(1u, third.size());
  h.deliver_signed(n.b.transport, third[0].payload);
  ASSERT_EQ(2u, h.received_count("accept"));
  ASSERT_EQ(2u, h.received_count("unknown_member_pair"));
  ASSERT_TRUE(*h.cached(n.a.pair()) == decoded(second[0]));
}

// A validator that starts: nothing goes out with the key block that lists its
// seat, and the overlay is not asked. The first record goes out ten seconds
// later, when the nodes that list it as a neighbour have had the time to
// apply the same key block.
TEST(FullNodeBuildRecordSend, TheFirstRecordAfterStartWaitsTenSeconds) {
  const auto a = seat(1, 1);
  const auto b = seat(2, 2);
  Harness h;
  h.overlays().neighbours = 3;
  h.register_key(a.transport);
  h.local_identity(identity_of(a), {a.transport});
  h.key_block({}, {a, b});
  ASSERT_EQ(1u, h.metrics().at("build_record_send_eligible_pairs"));
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(0u, h.overlays().asked);
  for (int second = 1; second < 10; second++) {
    h.advance(1);
    ASSERT_TRUE(h.take_sent().empty());
    ASSERT_EQ(0u, h.overlays().asked);
  }
  h.advance(1);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(1u, h.overlays().asked);
  // The two repeats count from that record.
  h.advance(59);
  ASSERT_TRUE(h.take_sent().empty());
  h.advance(1);
  ASSERT_EQ(1u, h.take_sent().size());
  h.advance(60);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(3u, h.sent_count("handed_over"));
}

// Three rounds a minute apart, then one every ten minutes, each a single
// question to the overlay and a single record.
TEST(FullNodeBuildRecordSend, ThreeRoundsThenThePeriod) {
  ValidatorNode n;
  auto &h = n.h;
  const double start = h.clock().mono;
  std::vector<double> sent_at;
  std::vector<td::int32> issued_at;
  for (int second = 0; second <= 2000; second++) {
    for (const auto &sent : h.take_sent()) {
      sent_at.push_back(h.clock().mono);
      issued_at.push_back(decoded(sent).issued_at);
    }
    h.advance(1);
  }
  const std::vector<double> expected{start, start + 60, start + 120, start + 720, start + 1320, start + 1920};
  ASSERT_TRUE(sent_at == expected);
  for (std::size_t i = 1; i < issued_at.size(); i++) {
    ASSERT_TRUE(issued_at[i] > issued_at[i - 1]);
  }
  ASSERT_EQ(expected.size(), h.overlays().asked);
  ASSERT_EQ(expected.size(), h.sent_count("handed_over"));
}

// One transport key K on seat A in the current set and on seat B in the next
// one; this node is A. It sends A's record only. After the rotation, with
// (A,K) in the previous set and (B,K) in the current one, it sends nothing.
TEST(FullNodeBuildRecordSend, ASharedTransportKeyNeverReportsAnotherSeat) {
  const auto a = seat(1, 1);
  const auto b_on_k = seat(2, 1);
  const auto c = seat(3, 3);
  Harness h;
  h.overlays().neighbours = 3;
  h.register_key(a.transport);
  h.local_identity(identity_of(a), {a.transport});
  h.key_block({}, {a, c}, {b_on_k, c});
  h.advance(ni::kNewPairDelay);

  auto sent = h.take_sent();
  ASSERT_EQ(1u, sent.size());
  ASSERT_TRUE(decoded(sent[0]).validator_id == a.validator_id().value);
  ASSERT_TRUE(sent[0].send_as == a.transport_id());
  for (int i = 0; i < 2; i++) {
    h.advance(60);
    sent = h.take_sent();
    ASSERT_EQ(1u, sent.size());
    ASSERT_TRUE(decoded(sent[0]).validator_id == a.validator_id().value);
  }

  // The rotation.
  h.key_block({a, c}, {b_on_k, c});
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(0u, h.metrics().at("build_record_send_eligible_pairs"));
  for (int i = 0; i < 200; i++) {
    h.advance(10);
  }
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(3u, h.sent_count("handed_over"));
  ASSERT_TRUE(h.sent_count("no_eligible_pair") >= 3);
}

// Even told that a seat of the previous set, or of no set, is its own, the
// node sends nothing for it: the sets it reads decide as well.
TEST(FullNodeBuildRecordSend, ASeatOfThePreviousSetIsNotReported) {
  const auto a = seat(1, 1);
  const auto b = seat(2, 2);
  const auto c = seat(3, 3);
  Harness h;
  h.overlays().neighbours = 3;
  h.register_key(a.transport);
  h.register_key(c.transport);
  h.key_block({a}, {b});
  // A is in the previous set, C in none.
  h.force_local_seats({a.pair(), c.pair()});
  for (int i = 0; i < 100; i++) {
    h.advance(10);
  }
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(0u, h.overlays().asked);
  ASSERT_EQ(0u, h.sent_count("handed_over"));
  ASSERT_EQ(0u, h.metrics().at("build_record_send_eligible_pairs"));

  // Before the node has read any sets it reports nothing either.
  Harness cold;
  cold.overlays().neighbours = 3;
  cold.register_key(a.transport);
  cold.force_local_seats({a.pair()});
  cold.advance(10);
  ASSERT_TRUE(cold.take_sent().empty());
  // The first key block that lists the seat starts the records.
  cold.key_block({}, {a, b});
  cold.force_local_seats({a.pair()});
  ASSERT_TRUE(cold.take_sent().empty());
  cold.advance(ni::kNewPairDelay);
  ASSERT_EQ(1u, cold.take_sent().size());
}

// A node with seats on two transport keys sends one record per seat, each
// under its own key; a seat whose key the node has not registered is left
// out and counted.
TEST(FullNodeBuildRecordSend, OneRecordPerEligibleSeat) {
  const auto a_now = seat(1, 1);
  const auto a_next = seat(1, 5);
  const auto b = seat(2, 2);
  Harness h;
  h.overlays().neighbours = 3;
  h.register_key(a_now.transport);
  h.local_identity(identity_of(a_now), {a_now.transport, a_next.transport});
  h.key_block({}, {a_now, b}, {a_next, b});
  h.advance(ni::kNewPairDelay);

  // The key of the next set's seat is configured but not registered yet.
  auto sent = h.take_sent();
  ASSERT_EQ(1u, sent.size());
  ASSERT_TRUE(sent[0].send_as == a_now.transport_id());
  ASSERT_EQ(1u, h.sent_count("key_not_registered"));
  ASSERT_EQ(1u, h.metrics().at("build_record_send_eligible_pairs"));

  // Registered: the seat is new, and it alone is sent a moment later.
  h.register_key(a_next.transport);
  ASSERT_TRUE(h.take_sent().empty());
  h.advance(ni::kNewPairDelay);
  sent = h.take_sent();
  ASSERT_EQ(1u, sent.size());
  ASSERT_TRUE(sent[0].send_as == a_next.transport_id());
  ASSERT_TRUE(decoded(sent[0]).validator_id == a_next.validator_id().value);
  ASSERT_EQ(2u, h.metrics().at("build_record_send_eligible_pairs"));

  // The next round sends both, each under its own key, with one `issued_at`.
  h.advance(50);
  sent = h.take_sent();
  ASSERT_EQ(2u, sent.size());
  std::set<PublicKeyHash> keys{sent[0].send_as, sent[1].send_as};
  ASSERT_TRUE(keys == (std::set<PublicKeyHash>{a_now.transport_id(), a_next.transport_id()}));
  ASSERT_EQ(decoded(sent[0]).issued_at, decoded(sent[1]).issued_at);
  ASSERT_EQ(1u, h.sent_count("key_not_registered"));

  // A key that is taken away stops its seat's records at once.
  h.unregister_key(a_now.transport);
  h.advance(60);
  sent = h.take_sent();
  ASSERT_EQ(1u, sent.size());
  ASSERT_TRUE(sent[0].send_as == a_next.transport_id());
}

// A seat that enters the next set is sent once at that key block. When the
// next set becomes the current one, nothing is sent for the move.
TEST(FullNodeBuildRecordSend, ANewSeatIsSentOnceAndTheMoveToTheCurrentSetIsNot) {
  const auto a = seat(1, 1);
  const auto b = seat(2, 2);
  const auto c = seat(3, 3);
  Harness h;
  h.overlays().neighbours = 3;
  h.register_key(a.transport);
  h.local_identity(identity_of(a), {a.transport});
  // Not a validator yet: time passes and nothing is sent or asked.
  h.key_block({}, {b, c});
  for (int i = 0; i < 130; i++) {
    h.advance(10);
  }
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(0u, h.overlays().asked);
  ASSERT_EQ(2u, h.sent_count("no_eligible_pair"));

  // Elected: the key block that lists A in the next set. This is the node's
  // first seat and it has never sent. Its record does not go out with the
  // key block: the other nodes are still applying it. It goes out ten
  // seconds later, and the overlay is not asked before.
  h.key_block({}, {b, c}, {a, b});
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(0u, h.overlays().asked);
  h.advance(ni::kNewPairDelay - 1);
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(0u, h.overlays().asked);
  h.advance(1);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(1u, h.overlays().asked);
  h.advance(60);
  h.advance(60);
  ASSERT_EQ(2u, h.take_sent().size());
  h.advance(30);
  ASSERT_TRUE(h.take_sent().empty());

  // The rotation: the next set is now the current one.
  h.key_block({b, c}, {a, b});
  ASSERT_TRUE(h.take_sent().empty());
  h.advance(30);
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(3u, h.sent_count("handed_over"));
  ASSERT_EQ(3u, h.overlays().asked);
  // Re-elected for the round after: still the same seat, still nothing.
  h.key_block({b, c}, {a, b}, {a, c});
  h.advance(30);
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(3u, h.sent_count("handed_over"));
}

// A node that is no validator never sends and never asks the overlay.
TEST(FullNodeBuildRecordSend, ANonValidatorNeverSends) {
  const auto a = seat(1, 1);
  const auto b = seat(2, 2);
  // No identity at all.
  Harness h;
  h.overlays().neighbours = 3;
  h.key_block({}, {a, b}, {a, b});
  // An identity that no set lists, with transport keys the sets do list.
  Harness other;
  other.overlays().neighbours = 3;
  other.register_key(a.transport);
  other.local_identity(identity_of(seat(9, 1)), {a.transport, b.transport});
  other.key_block({}, {a, b}, {a, b});
  for (Harness *node : {&h, &other}) {
    for (int i = 0; i < 720; i++) {
      node->advance(10);
    }
    ASSERT_TRUE(node->take_sent().empty());
    ASSERT_EQ(0u, node->overlays().asked);
    ASSERT_EQ(0u, node->sent_count("handed_over"));
    ASSERT_EQ(12u, node->sent_count("no_eligible_pair"));
    ASSERT_EQ(0u, node->metrics().at("build_record_send_eligible_pairs"));
  }
}

// An overlay that cannot say how many neighbours it has: nothing is sent,
// each attempt is counted, and the node goes on receiving and answering as
// before. Once the overlay answers, the record goes out.
TEST(FullNodeBuildRecordSend, AnOverlayThatIsNotReadyIsCountedAndHarmless) {
  ValidatorNode n;
  auto &h = n.h;
  ASSERT_EQ(1u, h.take_sent().size());
  h.overlays().count_mode = Overlays::Count::fail;
  h.advance(60);
  for (int i = 0; i < 30; i++) {
    h.advance(10);
  }
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(1u, h.sent_count("handed_over"));
  // Asked at every recheck, and counted each time.
  ASSERT_EQ(31u, h.sent_count("overlay_not_ready"));
  ASSERT_EQ(32u, h.overlays().asked);
  ASSERT_EQ(0u, h.sent_count("no_neighbour"));

  // The rest of the node is as before: another validator's record is
  // received and kept, and the metrics are answered.
  ni::BuildRecord other;
  other.network = kZeroStateFileHash;
  other.validator_id = n.b.validator_id().value;
  other.issued_at = static_cast<td::int32>(h.clock().wall);
  other.client = ni::kClientRust;
  other.supported_version = 16;
  h.deliver(n.b.public_key(), ni::encode_build_record(other).move_as_ok());
  ASSERT_EQ(1u, h.received_count("accept"));
  ASSERT_TRUE(h.cached(n.b.pair()).has_value());

  h.overlays().count_mode = Overlays::Count::answer;
  h.advance(10);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(2u, h.sent_count("handed_over"));
  // The statistics of all overlays were never asked for.
  ASSERT_TRUE(h.overlays().statistics_asked.empty());
}

// An overlay that stays silent for five minutes is asked once. The question
// is given up after ten seconds and counted at every recheck, but the one
// request stays the only one for as long as its promise exists: the node
// adds no work to an overlay that does not get its work done. When the
// answer comes late it is refused, and the next question is asked.
TEST(FullNodeBuildRecordSend, ASilentOverlayHoldsOneRequestHoweverLongItTakes) {
  ValidatorNode n;
  auto &h = n.h;
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(1u, h.overlays().asked);
  h.overlays().count_mode = Overlays::Count::silent;
  h.advance(60);
  ASSERT_EQ(1u, h.overlays().unanswered.size());
  for (int i = 0; i < 30; i++) {
    h.advance(10);
    ASSERT_EQ(1u, h.overlays().unanswered.size());
  }
  ASSERT_EQ(2u, h.overlays().asked);
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(30u, h.sent_count("overlay_not_ready"));
  ASSERT_EQ(1u, h.sent_count("handed_over"));

  // Receiving goes on meanwhile.
  ni::BuildRecord other;
  other.network = kZeroStateFileHash;
  other.validator_id = n.b.validator_id().value;
  other.issued_at = static_cast<td::int32>(h.clock().wall);
  other.client = ni::kClientRust;
  other.supported_version = 16;
  h.deliver(n.b.public_key(), ni::encode_build_record(other).move_as_ok());
  ASSERT_EQ(1u, h.received_count("accept"));

  // The answer comes at last, with neighbours. It is late and sends nothing.
  h.overlays().count_mode = Overlays::Count::answer;
  h.answer_unanswered(3);
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(2u, h.overlays().asked);
  // Its promise is gone, so the next recheck asks again, and sends.
  h.advance(10);
  ASSERT_EQ(3u, h.overlays().asked);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(2u, h.sent_count("handed_over"));
}

// The same when the overlay never answers and the promise is destroyed
// instead, as when the actor that held it goes away: the node asks again.
TEST(FullNodeBuildRecordSend, ADroppedRequestMakesRoomForTheNext) {
  ValidatorNode n;
  auto &h = n.h;
  ASSERT_EQ(1u, h.take_sent().size());
  h.overlays().count_mode = Overlays::Count::silent;
  h.advance(60);
  for (int i = 0; i < 12; i++) {
    h.advance(10);
  }
  ASSERT_EQ(1u, h.overlays().unanswered.size());
  ASSERT_EQ(2u, h.overlays().asked);
  h.drop_unanswered();
  ASSERT_TRUE(h.take_sent().empty());
  // Still silent: one new request, and again only one.
  for (int i = 0; i < 12; i++) {
    h.advance(10);
    ASSERT_EQ(1u, h.overlays().unanswered.size());
  }
  ASSERT_EQ(3u, h.overlays().asked);
  // Dropped again, and the overlay answers from now on.
  h.drop_unanswered();
  h.overlays().count_mode = Overlays::Count::answer;
  h.advance(10);
  ASSERT_EQ(4u, h.overlays().asked);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(2u, h.sent_count("handed_over"));
}

// The node's address changes while the overlay still owes the neighbour
// count: the shard deletes its overlay and creates another, which starts
// without a neighbour. The count of the overlay that is gone comes
// afterwards, with neighbours. It is refused: no record is made for it, none
// is counted as handed over, and nothing goes out through the replacement
// until the replacement itself has a neighbour.
TEST(FullNodeBuildRecordSend, ACountOfAnOverlayThatWasReplacedSendsNothing) {
  ValidatorNode n;
  auto &h = n.h;
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(1u, h.overlays().created);
  h.overlays().count_mode = Overlays::Count::silent;
  h.advance(60);
  ASSERT_EQ(1u, h.overlays().unanswered.size());

  const adnl::AdnlNodeIdShort replacement{bits(0xb0, 9)};
  h.update_adnl_id(replacement);
  ASSERT_EQ(2u, h.overlays().created);
  // The old overlay answers within its ten seconds: three neighbours.
  h.overlays().neighbours = 0;
  h.clock().mono += 2;
  h.answer_unanswered(3);
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(1u, h.sent_count("handed_over"));
  ASSERT_EQ(1u, h.sent_count("overlay_not_ready"));
  ASSERT_EQ(0u, h.sent_count("no_neighbour"));
  // The round is still due. The replacement is asked and has nobody.
  h.overlays().count_mode = Overlays::Count::answer;
  const auto asked = h.overlays().asked;
  h.advance(10);
  ASSERT_EQ(asked + 1, h.overlays().asked);
  ASSERT_TRUE(h.take_sent().empty());
  ASSERT_EQ(1u, h.sent_count("no_neighbour"));
  ASSERT_EQ(1u, h.sent_count("handed_over"));
  // Once it has a neighbour the record goes out, through the replacement.
  h.overlays().neighbours = 1;
  h.advance(10);
  const auto sent = h.take_sent();
  ASSERT_EQ(1u, sent.size());
  ASSERT_TRUE(sent[0].local == replacement);
  ASSERT_TRUE(sent[0].send_as == n.a.transport_id());
  ASSERT_EQ(2u, h.sent_count("handed_over"));
  // The schedule goes on from the round that was sent.
  h.advance(60);
  ASSERT_EQ(1u, h.take_sent().size());
}

// Two records for one seat within one second of the clock: the second is
// issued one second above the first, so the node's own cache, like any
// receiver's, takes it as newer.
TEST(FullNodeBuildRecordSend, TwoRecordsInOneSecondAreBothAccepted) {
  ValidatorNode n;
  auto &h = n.h;
  const auto first = h.take_sent();
  ASSERT_EQ(1u, first.size());
  // The key is taken away and given back while the clock's second stands:
  // the schedule's clock moves on and Unix time does not.
  h.unregister_key(n.a.transport);
  h.register_key(n.a.transport);
  h.clock().mono += ni::kNewPairDelay;
  h.tick();
  const auto second = h.take_sent();
  ASSERT_EQ(1u, second.size());
  ASSERT_EQ(decoded(first[0]).issued_at + 1, decoded(second[0]).issued_at);

  h.deliver(n.a.public_key(), first[0].payload);
  h.deliver(n.a.public_key(), second[0].payload);
  ASSERT_EQ(2u, h.received_count("accept"));
  ASSERT_EQ(0u, h.received_count("not_newer"));
  ASSERT_TRUE(*h.cached(n.a.pair()) == decoded(second[0]));
}

// The configurations of two key blocks may reach the node in the other
// order. One of an older key block than the last applied sends nothing and
// leaves the seats the node reports as they were, whether it would have
// brought a seat of this node back or taken one away.
TEST(FullNodeBuildRecordSend, ALateOlderKeyBlockSendsNothing) {
  ValidatorNode n;
  auto &h = n.h;
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(1u, h.metrics().at("build_record_send_eligible_pairs"));

  // Key block 20: A has left. The engine has not told the node so yet.
  h.node_reads_key_block(20, {n.a, n.b}, {n.b});
  ASSERT_EQ(0u, h.metrics().at("build_record_send_eligible_pairs"));
  ASSERT_TRUE(h.overlays().sent.empty());
  const auto asked = h.overlays().asked;
  const auto sent = h.sent_count("handed_over");

  // The reading of key block 10, in which A still sat, completes late: A's
  // seat does not come back and no record goes out for it, now or at the
  // next look at the schedule.
  h.node_reads_key_block(10, {}, {n.a, n.b});
  ASSERT_EQ(0u, h.metrics().at("build_record_send_eligible_pairs"));
  ASSERT_EQ(asked, h.overlays().asked);
  h.advance(ni::kNewPairDelay);
  ASSERT_TRUE(h.overlays().sent.empty());
  ASSERT_EQ(sent, h.sent_count("handed_over"));

  // Key block 30: A sits again, and its record goes out once, after the
  // wait of a seat that has come.
  h.node_reads_key_block(30, {n.b}, {n.a, n.b});
  ASSERT_EQ(1u, h.metrics().at("build_record_send_eligible_pairs"));
  h.advance(ni::kNewPairDelay);
  ASSERT_EQ(1u, h.take_sent().size());
  // A late reading that lacks A takes nothing away: the seat stays and the
  // overlay is not asked again before the schedule says so.
  const auto asked_again = h.overlays().asked;
  h.node_reads_key_block(20, {n.a, n.b}, {n.b});
  ASSERT_EQ(1u, h.metrics().at("build_record_send_eligible_pairs"));
  ASSERT_EQ(asked_again, h.overlays().asked);
  ASSERT_TRUE(h.overlays().sent.empty());
}

// The node's own timer, with nothing telling the node to look at its
// schedule: the scheduler's clock is moved and the scheduler runs. The retry
// ten seconds after an attempt that found no neighbour, the next retry after
// that, the record once there is a neighbour, and the round a minute later
// each happen because the timer fired and was set again. The first attempt,
// ten seconds after the key block, is the timer's too.
TEST(FullNodeBuildRecordSend, TheNodesTimerDrivesTheSchedule) {
  const auto a = seat(1, 1);
  const auto b = seat(2, 2);
  Harness h;
  h.use_the_schedulers_clock();
  h.overlays().neighbours = 0;
  h.register_key(a.transport);
  h.local_identity(identity_of(a), {a.transport});
  h.key_block({}, {a, b});
  // Nothing is asked with the key block, nor short of the seat's ten
  // seconds.
  ASSERT_EQ(0u, h.overlays().asked);
  h.pass(ni::kNewPairDelay - 2);
  ASSERT_EQ(0u, h.overlays().asked);
  // Then the timer set at the key block fires: asked, nobody there.
  h.pass(3);
  ASSERT_EQ(1u, h.overlays().asked);
  ASSERT_EQ(1u, h.sent_count("no_neighbour"));
  // At the recheck it fires again: it was set anew when it had fired.
  h.pass(ni::kSendRecheck + 1);
  ASSERT_EQ(2u, h.overlays().asked);
  ASSERT_EQ(2u, h.sent_count("no_neighbour"));
  // And again.
  h.pass(ni::kSendRecheck + 1);
  ASSERT_EQ(3u, h.overlays().asked);
  ASSERT_TRUE(h.take_sent().empty());

  // A neighbour appears. Nothing tells the node; its next recheck sends.
  h.overlays().neighbours = 1;
  ASSERT_TRUE(h.take_sent().empty());
  h.pass(ni::kSendRecheck + 1);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(1u, h.sent_count("handed_over"));
  // The second round, a minute on, and not before.
  h.pass(ni::kSendBurstSpacing - 5);
  ASSERT_TRUE(h.take_sent().empty());
  h.pass(6);
  ASSERT_EQ(1u, h.take_sent().size());
  ASSERT_EQ(2u, h.sent_count("handed_over"));

  // The third round's request is not answered while the overlay holds it,
  // so no answer sets the timer: only the look at the schedule that sent the
  // request did. At that look the node gives the request up, and at the
  // looks after it finds the request still held and asks nothing more.
  h.overlays().count_mode = Overlays::Count::silent;
  h.pass(ni::kSendBurstSpacing + 1);
  ASSERT_EQ(6u, h.overlays().asked);
  ASSERT_EQ(1u, h.overlays().unanswered.size());
  ASSERT_EQ(0u, h.sent_count("overlay_not_ready"));
  h.pass(ni::kSendRecheck + 1);
  ASSERT_EQ(1u, h.sent_count("overlay_not_ready"));
  h.pass(ni::kSendRecheck + 1);
  ASSERT_EQ(2u, h.sent_count("overlay_not_ready"));
  ASSERT_EQ(6u, h.overlays().asked);
  ASSERT_EQ(1u, h.overlays().unanswered.size());
  ASSERT_TRUE(h.take_sent().empty());
}

// What a relay's operator reads: how much arrived from which side, how much of
// it went on to the public overlays and when the last one did.
TEST(FullNodeRebroadcaster, CountsWhatArrivesAndWhatIsPassedOn) {
  FullNodeOptions options;
  options.public_rebroadcast_enabled_ = true;
  options.public_rebroadcast_fanout_ = 77;
  Harness h(options);
  const std::string data = "block data";
  const auto block = [&](WorkchainId workchain, BlockSeqno seqno) {
    return BlockIdExt{workchain, shardIdAll, seqno, bits(0x02, 1), block::compute_file_hash(td::Slice(data))};
  };
  auto before = h.rebroadcaster_metrics();
  ASSERT_EQ(1.0, before.at("enabled"));
  ASSERT_EQ(77.0, before.at("configured_fanout"));
  ASSERT_EQ(0.0, before.at("last_broadcast_timestamp_seconds:master:candidate"));

  // The same candidate from both sides arrives twice and is passed on once.
  const double start = td::Clocks::system();
  h.candidate(block(masterchainId, 1), data, BroadcastSource::fast_sync_overlay);
  h.candidate(block(masterchainId, 1), data, BroadcastSource::custom_overlay);
  // One whose data is not the block it names arrives and is not passed on.
  h.candidate(block(basechainId, 1), "other data", BroadcastSource::fast_sync_overlay);
  // One from the public overlay is not for the relay.
  h.candidate(block(masterchainId, 2), data, BroadcastSource::public_overlay);
  h.finality(block(basechainId, 1), BroadcastSource::custom_overlay);
  h.finality(block(basechainId, 1), BroadcastSource::fast_sync_overlay);

  auto after = h.rebroadcaster_metrics();
  ASSERT_EQ(1.0, after.at("arrivals:master:candidate:fast_sync"));
  ASSERT_EQ(1.0, after.at("arrivals:master:candidate:custom"));
  ASSERT_EQ(1.0, after.at("broadcasts:master:candidate:fast_sync"));
  ASSERT_EQ(0.0, after.at("broadcasts:master:candidate:custom"));
  ASSERT_EQ(1.0, after.at("arrivals:shard:candidate:fast_sync"));
  ASSERT_EQ(0.0, after.at("broadcasts:shard:candidate:fast_sync"));
  ASSERT_EQ(1.0, after.at("arrivals:shard:finality:custom"));
  ASSERT_EQ(1.0, after.at("arrivals:shard:finality:fast_sync"));
  ASSERT_EQ(1.0, after.at("broadcasts:shard:finality:custom"));
  ASSERT_EQ(0.0, after.at("broadcasts:shard:finality:fast_sync"));
  ASSERT_TRUE(after.at("last_broadcast_timestamp_seconds:master:candidate") >= start);
  ASSERT_TRUE(after.at("last_broadcast_timestamp_seconds:shard:finality") >= start);
  ASSERT_EQ(0.0, after.at("last_broadcast_timestamp_seconds:shard:candidate"));
  ASSERT_EQ(0.0, after.at("last_broadcast_timestamp_seconds:master:finality"));
}

// A node that is no relay counts nothing and says so.
TEST(FullNodeRebroadcaster, ANodeThatIsNoRelayCountsNothing) {
  Harness h;
  const std::string data = "block data";
  const BlockIdExt id{masterchainId, shardIdAll, 1, bits(0x02, 1), block::compute_file_hash(td::Slice(data))};
  h.candidate(id, data, BroadcastSource::fast_sync_overlay);
  h.finality(id, BroadcastSource::fast_sync_overlay);
  for (const auto &[name, value] : h.rebroadcaster_metrics()) {
    ASSERT_EQ(name == "configured_fanout" ? 50.0 : 0.0, value);
  }
}

// A certificate to publish in a shard's public overlay is signed with the
// transport key of a validator, whether or not this node has joined that
// overlay. Without such a key, or for a shard the chain does not have, there
// is none.
TEST(RelayCertificates, SignedWithoutShardActor) {
  Harness h;
  const auto relay = transport_key(9).compute_public_key().compute_short_id();
  const auto now = static_cast<td::int32>(td::Clocks::system());
  const auto expire_at = static_cast<td::uint32>(now + 3600);
  const td::uint32 max_size = 1 << 20;
  const ShardIdFull masterchain{masterchainId};
  const ShardIdFull not_joined{basechainId};
  h.genesis();
  ASSERT_TRUE(h.sign_certificate(masterchain, relay, expire_at, max_size).is_error());

  const Seat a = seat(1, 1);
  const Seat b = seat(2, 2);
  h.register_key(a.transport);
  h.key_block({}, {a, b});
  ASSERT_TRUE(h.overlays().has(shard_overlay_id(masterchain)));
  ASSERT_TRUE(!h.overlays().has(shard_overlay_id(not_joined)));
  for (const auto &shard : {masterchain, not_joined}) {
    auto parsed = fetch_tl_object<tos_api::overlay_Certificate>(
        h.sign_certificate(shard, relay, expire_at, max_size).move_as_ok(), true);
    auto certificate = overlay::Certificate::create(parsed.move_as_ok()).move_as_ok();
    ASSERT_TRUE(certificate->issuer_hash() == a.transport_id());
    const auto check = [&](PublicKeyHash key, ShardIdFull where, td::uint32 size) {
      return certificate->check(key, shard_overlay_id(where), now, size, /* is_fec = */ true,
                                /* skip_check_signature = */ false) == overlay::BroadcastCheckResult::Allowed;
    };
    ASSERT_TRUE(check(relay, shard, max_size));
    ASSERT_TRUE(!check(relay, shard, max_size + 1));
    ASSERT_TRUE(!check(b.transport_id(), shard, max_size));
    ASSERT_TRUE(!check(relay, shard == masterchain ? not_joined : masterchain, max_size));
  }
  ASSERT_TRUE(h.sign_certificate(ShardIdFull{basechainId + 7}, relay, expire_at, max_size).is_error());

  h.unregister_key(a.transport);
  ASSERT_TRUE(h.sign_certificate(masterchain, relay, expire_at, max_size).is_error());
}
