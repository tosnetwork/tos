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

    Copyright 2025-2026 TOS Blockchain Teams
*/

// Numbered overlays: a create or a delete that comes late changes nothing.
//
// The production overlay manager and production overlays over a simulated
// transport, with no sockets. The manager is called directly, with the numbers
// chosen here, and through the actors that number their overlays: the shard
// actor of a public overlay, the actor of an internal overlay, and the full
// node that numbers both.
//
// Which overlay runs is read from the application callback a broadcast comes
// to. Every create leaves its callback in a list, so a broadcast that arrives
// at the wrong instance, or at none, is seen.
//
// Whom an overlay admits is read from its answer to a ping, and its rules from
// whether it has a broadcast checked by the application.

#include <algorithm>
#include <array>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-test-loopback-implementation.h"
#include "adnl/adnl.h"
#include "block/block-auto.h"
#include "block/signature-set.h"
#include "common/errorlog.h"
#include "dht/dht.h"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "overlay/overlay-manager.h"
#include "overlay/overlays.h"
#include "td/actor/actor.h"
#include "td/utils/Time.h"
#include "td/utils/crypto.h"
#include "td/utils/filesystem.h"
#include "td/utils/misc.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "test/plumtree/scheduler.h"
#include "test/plumtree/transport.h"
#include "test/plumtree/util.h"
#include "tl-utils/tl-utils.hpp"
#include "validator/full-node-fast-sync-overlays.hpp"
#include "validator/full-node-shard.hpp"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/shard.hpp"
#include "validator/manager.hpp"
#include "validator/validator-transport-authority.h"
#include "vm/boc.h"
#include "vm/dict.h"

namespace tos::validator::fullnode {
struct FastSyncSelectionTest {
  static td::uint64 last_number(const FullNodeFastSyncOverlays &overlays) {
    return overlays.last_actor_number_;
  }
  static std::vector<PublicKeyHash> shard_keys(const FullNodeImpl &node) {
    std::vector<PublicKeyHash> keys;
    for (const auto &[_, info] : node.shards_) {
      keys.push_back(info.local_id);
    }
    return keys;
  }
  static td::actor::ActorId<FullNodeShard> public_actor(const FullNodeImpl &node, ShardIdFull shard) {
    return node.shards_.at(shard).actor.get();
  }
  static td::actor::ActorId<FullNodeFastSyncOverlay> internal_actor(const FullNodeImpl &node,
                                                                    adnl::AdnlNodeIdShort local_id, ShardIdFull shard) {
    return node.fast_sync_overlays_.id_to_overlays_.at(local_id).overlays_.at(shard).get();
  }
  static std::size_t shard_actors(const FullNodeImpl &node) {
    return node.shard_actors_.size();
  }
};
}  // namespace tos::validator::fullnode

namespace {

using namespace tos;
using namespace tos::overlay;
using namespace tos::overlay::plumtree_sim;
using namespace tos::validator;
using namespace tos::validator::fullnode;

constexpr std::size_t kLocal = 0;
constexpr std::size_t kPeer = 1;
constexpr std::size_t kNodes = 2;
// An identity that the ADNL layer does not know until the test adds it.
constexpr std::size_t kLate = 2;

td::Bits256 bits(td::uint64 value) {
  td::Bits256 result;
  result.set_zero();
  for (int i = 0; i < 8; i++) {
    result.as_slice()[i] = static_cast<char>(value >> (8 * i));
  }
  return result;
}

const td::Bits256 kZeroStateFileHash = bits(0xa001);

// A public overlay looks its peers up in the DHT; this one knows none.
class EmptyDht final : public dht::Dht {
 public:
  adnl::AdnlNodeIdShort get_id() const override {
    return adnl::AdnlNodeIdShort::zero();
  }
  void set_value(dht::DhtValue, td::Promise<td::Unit> result) override {
    result.set_error(td::Status::Error("no DHT in this test"));
  }
  void get_value(dht::DhtKey, td::Promise<dht::DhtValue> result) override {
    result.set_error(td::Status::Error("no DHT in this test"));
  }
  void get_value_many(dht::DhtKey, std::function<void(dht::DhtValue)>, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void register_reverse_connection(adnl::AdnlNodeIdFull, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("no DHT in this test"));
  }
  void request_reverse_ping(adnl::AdnlNode, adnl::AdnlNodeIdShort, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("no DHT in this test"));
  }
  void dump(td::StringBuilder &) const override {
  }
};

// One numbered create as it reached the manager, with the broadcasts its
// callback was given, and those it was asked to check first.
struct Created {
  using Log = std::shared_ptr<std::vector<std::string>>;
  adnl::AdnlNodeIdShort local_id;
  td::uint64 owner;
  Log received = std::make_shared<std::vector<std::string>>();
  Log checked = std::make_shared<std::vector<std::string>>();
  OverlayIdShort overlay{};
  bool signs_overlay_id = false;
  bool sends_twostep = false;
  std::string name{};
};

class Tap final : public Overlays::Callback {
 public:
  Tap(const Created &created, std::unique_ptr<Callback> inner)
      : received_(created.received), checked_(created.checked), inner_(std::move(inner)) {
  }
  void receive_query(adnl::AdnlNodeIdShort src, OverlayIdShort id, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    inner_->receive_query(src, id, std::move(data), std::move(promise));
  }
  void receive_broadcast(PublicKeyHash src, OverlayIdShort id, td::BufferSlice data) override {
    received_->push_back(data.as_slice().str());
    inner_->receive_broadcast(src, id, std::move(data));
  }
  void check_broadcast(PublicKeyHash, OverlayIdShort, td::BufferSlice data, td::Promise<td::Unit> promise) override {
    checked_->push_back(data.as_slice().str());
    promise.set_value(td::Unit());
  }

 private:
  Created::Log received_, checked_;
  std::unique_ptr<Callback> inner_;
};

// The production manager. It only notes each numbered create first.
class NotingManager final : public OverlayManager {
 public:
  using OverlayManager::OverlayManager;

  void create_public_overlay_ex(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                std::unique_ptr<Callback> callback, OverlayPrivacyRules rules, td::string scope,
                                OverlayOptions opts) override {
    opts.announce_self_ = false;
    auto noted = note(local_id, overlay_id.compute_short_id(), opts, std::move(callback));
    OverlayManager::create_public_overlay_ex(local_id, std::move(overlay_id), std::move(noted), std::move(rules),
                                             std::move(scope), std::move(opts));
  }
  void create_semiprivate_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                  std::vector<adnl::AdnlNodeIdShort> nodes, std::unique_ptr<Callback> callback,
                                  OverlayPrivacyRules rules, td::string scope, OverlayOptions opts) override {
    auto noted = note(local_id, overlay_id.compute_short_id(), opts, std::move(callback));
    OverlayManager::create_semiprivate_overlay(local_id, std::move(overlay_id), std::move(nodes), std::move(noted),
                                               std::move(rules), std::move(scope), std::move(opts));
  }
  void create_private_overlay_ex(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                 std::vector<adnl::AdnlNodeIdShort> nodes, std::unique_ptr<Callback> callback,
                                 OverlayPrivacyRules rules, td::string scope, OverlayOptions opts) override {
    auto noted = note(local_id, overlay_id.compute_short_id(), opts, std::move(callback));
    OverlayManager::create_private_overlay_ex(local_id, std::move(overlay_id), std::move(nodes), std::move(noted),
                                              std::move(rules), std::move(scope), std::move(opts));
  }
  void delete_numbered_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                               td::uint64 owner_number) override {
    ++deletes;
    OverlayManager::delete_numbered_overlay(local_id, overlay_id, owner_number);
  }
  void confirm_previous(td::Promise<td::Unit> done) override {
    if (hold_confirmations) {
      held.push_back(std::move(done));
    } else {
      OverlayManager::confirm_previous(std::move(done));
    }
  }
  bool hold_confirmations = false;
  std::vector<td::Promise<td::Unit>> held;
  std::vector<Created> creates;
  std::size_t deletes = 0;

 private:
  std::unique_ptr<Callback> note(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay, const OverlayOptions &options,
                                 std::unique_ptr<Callback> callback) {
    creates.push_back(Created{.local_id = local_id,
                              .owner = options.owner_number_,
                              .overlay = overlay,
                              .signs_overlay_id = options.twostep_sign_overlay_id_,
                              .sends_twostep = options.send_twostep_broadcast_,
                              .name = options.name_});
    return std::make_unique<Tap>(creates.back(), std::move(callback));
  }
};

// The production validator manager with its start-up suppressed.
class QuietManager final : public ValidatorManagerImpl {
 public:
  QuietManager(BlockIdExt zero_id, std::string root)
      : ValidatorManagerImpl(ValidatorManagerOptions::create(zero_id, zero_id), std::move(root), {}, {}, {}, {}) {
  }
  void start_up() override {
  }
  void install_callback(std::unique_ptr<Callback>, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
};

enum class Kind { Public, Internal };

class Fixture {
 public:
  explicit Fixture(OverlayManagerBufferLimits limits = {})
      : directory_(td::mkdtemp(td::get_temporary_dir(), "overlay-instances").move_as_ok())
      , network_(std::make_shared<SimNetwork>())
      , scheduler_({0}, true) {
    network_->base_time = td::Time::now();
    network_->geo_alpha_ms = 1;
    network_->geo_beta_ms_per_km = 0;
    network_->jitter = 0;
    network_->geo_by_node.resize(kNodes);
    network_->sent_bytes_by_node.resize(kNodes);
    network_->received_bytes_by_node.resize(kNodes);
    network_->tx_free_at_by_node.resize(kNodes);
    network_->rx_free_at_by_node.resize(kNodes);
    for (std::size_t i = 0; i < kNodes; ++i) {
      keys_.push_back(make_key(PSTRING() << "overlay-instances-node-" << i));
      ids_.emplace_back(keys_.back().compute_public_key().compute_short_id());
      network_->node_by_adnl[ids_.back()] = i;
    }
    late_key_ = make_key("overlay-instances-late");
    scheduler_.run_in_context([&] {
      errorlog::ErrorLog::create(directory_);
      keyring_ = keyring::Keyring::create(directory_);
      net_ = td::actor::create_actor<adnl::TestLoopbackNetworkManager>("net");
      adnl_ = adnl::Adnl::create(directory_, keyring_.get());
      sender_ = td::actor::create_actor<SimulatedSender>("sender", network_);
      td::actor::send_closure(adnl_, &adnl::Adnl::register_network_manager, net_.get());
      for (const auto &key : keys_) {
        add_identity(key);
      }
      dht_ = td::actor::create_actor<EmptyDht>("dht");
      manager_ = td::actor::create_actor<NotingManager>("overlays", "", keyring_.get(), adnl_.get(), sender_.get(),
                                                        dht_.get(), limits);
      const BlockIdExt zero{masterchainId, shardIdAll, 0, bits(1), kZeroStateFileHash};
      validator_manager_ = td::actor::create_actor<QuietManager>("validator manager", zero, directory_ + "/db");
    });
    settle();
  }

  ~Fixture() {
    // The overlays may still wait for an answer. They get it before they go.
    // The network never answers a query here, and keeps it longer than the
    // scheduler lives, so it gives up its queries first.
    drain_scheduler(scheduler_);
    while (!network_->events.empty()) {
      scheduler_.run_in_context([&] { auto dropped = std::exchange(network_->events, {}); });
      drain_scheduler(scheduler_);
    }
    scheduler_.run_in_context([&] {
      shards_.clear();
      internal_.clear();
      node_.reset();
      peer_node_.reset();
      manager_.reset();
      validator_manager_.reset();
      dht_.reset();
      sender_.reset();
      adnl_.reset();
      net_.reset();
      keyring_.reset();
    });
    settle();
    scheduler_.stop();
    td::rmrf(directory_).ensure();
  }

  adnl::AdnlNodeIdShort id(std::size_t node) const {
    return node == kLate ? adnl::AdnlNodeIdShort{late_key_.compute_short_id()} : ids_.at(node);
  }
  static OverlayIdFull full_id(td::Slice name) {
    return OverlayIdFull{create_serialize_tl_object<tos_api::pub_overlay>(td::BufferSlice(name))};
  }
  static OverlayIdShort short_id(td::Slice name) {
    return full_id(name).compute_short_id();
  }

  void create(Kind kind, td::Slice name, td::uint64 owner) {
    scheduler_.run_in_context([&] {
      if (kind == Kind::Public) {
        td::actor::send_closure(manager_, &NotingManager::create_public_overlay_ex, id(kLocal), full_id(name),
                                std::make_unique<Overlays::Callback>(), rules(), "test", options(owner));
      } else {
        td::actor::send_closure(manager_, &NotingManager::create_semiprivate_overlay, id(kLocal), full_id(name), ids_,
                                std::make_unique<Overlays::Callback>(), rules(), "test", options(owner));
      }
    });
    settle();
  }
  void remove(td::Slice name, td::uint64 owner) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &NotingManager::delete_numbered_overlay, id(kLocal), short_id(name), owner);
    });
    settle();
  }
  void remove_by_name(td::Slice name) {
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(manager_, &NotingManager::delete_overlay, id(kLocal), short_id(name)); });
    settle();
  }

  bool runs(OverlayIdShort overlay, std::size_t node = kLocal) {
    auto answer = std::make_shared<std::optional<bool>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &NotingManager::get_overlay_neighbours_count, id(node), overlay,
                              td::PromiseCreator::lambda([answer](td::Result<td::uint32> R) { *answer = R.is_ok(); }));
    });
    settle();
    CHECK(answer->has_value());
    return **answer;
  }

  std::size_t deletes() {
    return manager_.get_actor_unsafe().deletes;
  }
  std::vector<Created> &creates() {
    return manager_.get_actor_unsafe().creates;
  }
  // True if the overlay delivers what this node sends and what a peer sends,
  // to the callback of that create and to no other.
  bool only_works(OverlayIdShort overlay, std::size_t create, std::size_t node = kLocal) {
    const auto sent = PSTRING() << "sent " << ++payloads_;
    const auto received = PSTRING() << "received " << payloads_;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &NotingManager::send_broadcast_ex, id(node), overlay, id(node).pubkey_hash(), 0,
                              td::BufferSlice(sent));
      td::actor::send_closure(manager_, &NotingManager::receive_message, id(1 - node), id(node),
                              frame(overlay, keys_[1 - node], received));
    });
    settle();
    for (std::size_t i = 0; i < creates().size(); i++) {
      const auto &log = *creates()[i].received;
      const auto expected = i == create ? 1 : 0;
      if (std::count(log.begin(), log.end(), sent) != expected ||
          std::count(log.begin(), log.end(), received) != expected) {
        return false;
      }
    }
    return true;
  }

  // Whether the overlay takes a question from this sender. Empty while nobody has answered.
  using Admitted = std::shared_ptr<std::optional<bool>>;
  Admitted ask(OverlayIdShort overlay, adnl::AdnlNodeIdShort src, std::size_t node = kLocal) {
    auto answer = std::make_shared<std::optional<bool>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          manager_, &NotingManager::receive_query, src, id(node),
          create_serialize_tl_object_suffix<tos_api::overlay_query>(
              create_serialize_tl_object<tos_api::overlay_ping>().as_slice(), overlay.tl()),
          td::PromiseCreator::lambda([answer](td::Result<td::BufferSlice> R) { *answer = R.is_ok(); }));
    });
    settle();
    return answer;
  }
  bool admits(OverlayIdShort overlay, adnl::AdnlNodeIdShort src, std::size_t node = kLocal) {
    const auto answer = ask(overlay, src, node);
    CHECK(answer->has_value());
    return **answer;
  }
  // The sender signs this broadcast itself.
  void broadcast_from(const PrivateKey &sender, OverlayIdShort overlay, td::Slice payload) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &NotingManager::receive_message,
                              adnl::AdnlNodeIdShort{sender.compute_short_id()}, id(kLocal),
                              frame(overlay, sender, payload));
    });
    settle();
  }
  // True if the peer is a member that may send without a check, as the rules say of a validator.
  bool trusts_peer(OverlayIdShort overlay, std::size_t create) {
    const auto payload = PSTRING() << "of the peer " << ++payloads_;
    broadcast_from(keys_[kPeer], overlay, payload);
    const auto &created = creates().at(create);
    return std::count(created.received->begin(), created.received->end(), payload) == 1 &&
           std::count(created.checked->begin(), created.checked->end(), payload) == 0;
  }

  // Something for the overlay to do, begun but for `steps` turns only: a
  // message, and the alarms that are due after two seconds.
  void leave_work(OverlayIdShort overlay, std::size_t steps) {
    td::Time::jump_in_future(td::Time::now() + 2);
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &NotingManager::receive_message, id(kPeer), id(kLocal),
                              frame(overlay, keys_[kPeer], "unprocessed"));
    });
    pump_scheduler(scheduler_, steps);
  }

  // The shard actor of the masterchain's public overlay, as the full node
  // makes one. Returns the place in `creates` of its overlay.
  std::size_t add_shard(td::uint64 owner) {
    scheduler_.run_in_context([&] {
      shards_.push_back(FullNodeShard::create(
          ShardIdFull{masterchainId}, keys_[kLocal].compute_short_id(), id(kLocal), kZeroStateFileHash,
          FullNodeOptions{}, nullptr, nullptr, keyring_.get(), adnl_.get(), manager_.get(), validator_manager_.get(),
          td::actor::ActorId<adnl::AdnlExtClient>{}, td::actor::ActorId<FullNode>{}, true, false, nullptr, owner));
      td::actor::send_closure(shards_.back(), &FullNodeShard::update_validators, transport_keys(),
                              PublicKeyHash::zero());
    });
    settle();
    return creates().size() - 1;
  }
  // Makes that shard actor delete its overlay and create it again, which it
  // does when a parameter changes.
  void recreate_shard_overlay(std::size_t shard, bool plumtree) {
    const auto before = creates().size();
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(shards_.at(shard), &FullNodeShard::set_params, true, plumtree); });
    settle();
    CHECK(creates().size() == before + 1);
  }
  void set_shard_validators(std::size_t shard, std::vector<PublicKeyHash> keys) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(shards_.at(shard), &FullNodeShard::update_validators, std::move(keys),
                              PublicKeyHash::zero());
    });
    settle();
  }
  void drop_shard(std::size_t shard) {
    scheduler_.run_in_context([&] { shards_.at(shard).reset(); });
    settle();
  }

  // The same for the actor of the masterchain's internal overlay.
  std::size_t add_internal(td::uint64 owner, std::size_t node = kLocal, std::set<adnl::AdnlNodeIdShort> relays = {}) {
    scheduler_.run_in_context([&] {
      internal_.push_back(td::actor::create_actor<FullNodeFastSyncOverlay>(
          "internal", id(node), ShardIdFull{masterchainId}, kZeroStateFileHash, members(), std::move(relays), false,
          false, true, 1.0, keyring_.get(), adnl_.get(), manager_.get(), validator_manager_.get(),
          td::actor::ActorId<FullNode>{}, 65535, owner,
          make_full_node_rate_limiter(full_node_rate_limits(1.0, k_default_ratelimit_global, k_default_ratelimit_heavy,
                                                            k_default_ratelimit_medium)),
          std::make_shared<RefusalAnswerBudget>(), std::set<adnl::AdnlNodeIdShort>{},
          ArchiveBudget<adnl::AdnlNodeIdShort>{}, std::make_shared<std::atomic<size_t>>(0)));
    });
    settle();
    return creates().size() - 1;
  }
  // In order, as the chain gives them.
  std::vector<adnl::AdnlNodeIdShort> members() const {
    auto result = ids_;
    std::sort(result.begin(), result.end());
    return result;
  }
  void set_internal_members(std::size_t index, std::vector<adnl::AdnlNodeIdShort> members,
                            td::uint32 max_user_message_size = 65535) {
    std::sort(members.begin(), members.end());
    scheduler_.run_in_context([&] {
      td::actor::send_closure(internal_.at(index), &FullNodeFastSyncOverlay::set_validators, std::move(members),
                              max_user_message_size);
    });
    settle();
  }
  void update_relays(std::size_t index, std::vector<adnl::AdnlNodeIdShort> added,
                     std::vector<adnl::AdnlNodeIdShort> removed) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(internal_.at(index), &FullNodeFastSyncOverlay::update_relays, std::move(added),
                              std::move(removed));
    });
    settle();
  }
  // The node is no validator for a moment, and each change makes the actor create its overlay again.
  void recreate_internal_overlay(std::size_t index) {
    set_internal_members(index, {id(kPeer)});
    set_internal_members(index, members());
  }
  void drop_internal(std::size_t index) {
    scheduler_.run_in_context([&] { internal_.at(index).reset(); });
    settle();
  }

  // The identity appears, and the actors that wait for it look again.
  void add_late_identity() {
    scheduler_.run_in_context([&] { add_identity(late_key_); });
    settle();
    let_waiting_look();
  }
  void add_late_identity_unseen() {
    scheduler_.run_in_context([&] { add_identity(late_key_); });
    settle();
  }
  void let_waiting_look() {
    td::Time::jump_in_future(td::Time::now() + 31.0);
    settle();
  }

  void start_node(std::size_t node = kLocal) {
    bool started = false;
    scheduler_.run_in_context([&] {
      auto &target = node == kLocal ? node_ : peer_node_;
      auto directory = node == kLocal ? directory_ : directory_ + "/peer";
      td::mkdir(directory).ensure();
      target = td::actor::create_actor<FullNodeImpl>(
          "full node", id(node), kZeroStateFileHash, FullNodeOptions{}, keyring_.get(), adnl_.get(), dht_.get(),
          manager_.get(), validator_manager_.get(), td::actor::ActorId<adnl::AdnlExtClient>{}, directory,
          td::PromiseCreator::lambda([&started](td::Result<td::Unit> result) {
            result.ensure();
            started = true;
          }));
    });
    settle();
    CHECK(started);
  }
  static td::Ref<MasterchainState> genesis(bool registry = false) {
    auto file =
        td::read_file((std::filesystem::path(__FILE__).parent_path() / "pq-native/data/c04-pq-genesis.boc").string());
    auto root = vm::std_boc_deserialize(file.move_as_ok()).move_as_ok();
    if (registry) {
      root = with_registry(std::move(root));
    }
    const BlockIdExt id{masterchainId, shardIdAll, 0, root->get_hash().bits(), FileHash::zero()};
    return MasterchainStateQ::fetch(id, td::BufferSlice{}, root).move_as_ok();
  }

  // Change only the in-memory test state's protocol and transport addresses;
  // the retained genesis fixture is never rewritten.
  td::Ref<MasterchainState> protocol_state(unsigned protocol, bool use_fixture_transports = false) {
    auto root = genesis()->root_cell();
    block::gen::ShardStateUnsplit::Record shard;
    block::gen::McStateExtra::Record extra;
    block::gen::ConfigParams::Record params;
    CHECK(tlb::unpack_cell(root, shard));
    CHECK(tlb::unpack_cell(shard.custom->prefetch_ref(), extra));
    CHECK(tlb::csr_unpack(extra.config, params));
    vm::Dictionary config{params.config, 32};
    auto outer = vm::load_cell_slice(config.lookup_ref(td::BitArray<32>{30}));
    CHECK(outer.fetch_ulong(8) == 0x10);
    vm::CellBuilder changed;
    CHECK(changed.store_long_bool(0x10, 8));
    for (unsigned entry = 0; entry < 2; ++entry) {
      CHECK(outer.fetch_ulong(1) == 1);
      auto value = vm::load_cell_slice(outer.fetch_ref());
      CHECK(value.fetch_ulong(8) == 0x22);
      vm::CellBuilder selected;
      CHECK(selected.store_long_bool(0x22, 8));
      CHECK(selected.store_long_bool(value.fetch_ulong(5), 5));
      CHECK(value.fetch_ulong(2) == 2);
      CHECK(selected.store_long_bool(protocol, 2));
      CHECK(selected.append_cellslice_bool(value));
      CHECK(changed.store_long_bool(1, 1));
      CHECK(changed.store_ref_bool(selected.finalize()));
    }
    CHECK(config.set_ref(td::BitArray<32>{30}, changed.finalize()));
    if (use_fixture_transports) {
      block::gen::ValidatorSet::Record_validators_ext validators;
      CHECK(tlb::unpack_cell(config.lookup_ref(td::BitArray<32>{34}), validators));
      vm::Dictionary list{validators.list, 16};
      for (unsigned i = 0; i < kNodes; ++i) {
        const td::BitArray<16> key{i};
        block::gen::ValidatorDescr::Record_validator_pq validator;
        CHECK(tlb::csr_unpack(list.lookup(key), validator));
        validator.adnl_addr = id(i).bits256_value();
        vm::CellBuilder encoded;
        CHECK(tlb::pack(encoded, validator));
        CHECK(list.set_builder(key, encoded));
      }
      validators.list = std::move(list).extract_root();
      td::Ref<vm::Cell> encoded;
      CHECK(tlb::pack_cell(encoded, validators));
      CHECK(config.set_ref(td::BitArray<32>{34}, encoded));
    }
    params.config = std::move(config).extract_root_cell();
    td::Ref<vm::Cell> cell;
    CHECK(tlb::pack_cell(cell, params));
    extra.config = vm::load_cell_slice_ref(cell);
    CHECK(tlb::pack_cell(cell, extra));
    shard.custom = vm::load_cell_slice_ref(vm::CellBuilder().store_long(1, 1).store_ref(cell).finalize());
    CHECK(tlb::pack_cell(root, shard));
    const BlockIdExt block{masterchainId, shardIdAll, 0, root->get_hash().bits(), FileHash::zero()};
    return MasterchainStateQ::fetch(block, td::BufferSlice{}, root).move_as_ok();
  }

  void custom_state(std::size_t node, unsigned protocol) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node == kLocal ? node_.get() : peer_node_.get(), &FullNodeImpl::on_new_masterchain_block,
                              protocol_state(protocol), std::set<ShardIdFull>{ShardIdFull{masterchainId}});
    });
    settle();
  }

  void add_custom(std::size_t node) {
    bool done = false;
    CustomOverlayParams params;
    params.name_ = "protocol-switch";
    params.nodes_ = members();
    for (const auto &member : members()) {
      params.block_senders_.insert(member);
    }
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node == kLocal ? node_.get() : peer_node_.get(), &FullNodeImpl::add_custom_overlay,
                              std::move(params), td::PromiseCreator::lambda([&](td::Result<td::Unit> result) {
                                result.ensure();
                                done = true;
                              }));
    });
    settle();
    CHECK(done);
  }

  std::size_t registration(std::size_t node, td::Slice name) {
    for (std::size_t i = 0; i < creates().size(); ++i) {
      if (creates()[i].local_id == id(node) && creates()[i].name == name) {
        return i;
      }
    }
    UNREACHABLE();
  }

  bool deliver_twostep(std::size_t from, std::size_t destination, td::Slice payload) {
    const auto overlay = creates().at(destination).overlay;
    ASSERT_TRUE(creates().at(destination).sends_twostep);
    scheduler_.run_in_context([&] {
      td::actor::send_closure(manager_, &NotingManager::send_broadcast_fec_ex, id(from), overlay,
                              id(from).pubkey_hash(), 0, td::BufferSlice(payload));
    });
    unsigned twostep = 0;
    for (unsigned step = 0; step < 256; ++step) {
      pump_scheduler(scheduler_, 8);
      td::Time::jump_in_future(td::Time::now() + 0.005);
      auto events = network_->pop_due_events(network_->now_s());
      scheduler_.run_in_context([&] {
        for (auto &event : events) {
          if (event.kind != SimEventKind::Message) {
            continue;
          }
          td::Slice data = event.data.as_slice();
          auto prefix = fetch_tl_prefix<tos_api::overlay_message>(data, true);
          if (prefix.is_ok()) {
            auto object = fetch_tl_object<tos_api::overlay_Broadcast>(data, true);
            if (object.is_ok() && object.ok()->get_id() == tos_api::overlay_broadcastTwostepSimple::ID) {
              ++twostep;
            }
          }
          if (std::find(ids_.begin(), ids_.end(), event.dst) != ids_.end()) {
            td::actor::send_closure(manager_, &NotingManager::receive_message, event.src, event.dst,
                                    std::move(event.data));
          }
        }
      });
    }
    settle();
    CHECK(twostep > 0);
    const auto &received = *creates().at(destination).received;
    return std::count(received.begin(), received.end(), payload.str()) == 1;
  }
  // The internal overlays of a node with this identity, or none, at genesis.
  void update_internal(FullNodeFastSyncOverlays &overlays, td::Ref<MasterchainState> state,
                       std::set<adnl::AdnlNodeIdShort> local_ids) {
    scheduler_.run_in_context([&] {
      overlays.update_overlays(
          std::move(state), std::move(local_ids), {ShardIdFull{masterchainId}}, kZeroStateFileHash, 1.0, keyring_.get(),
          adnl_.get(), manager_.get(), validator_manager_.get(), td::actor::ActorId<FullNode>{},
          make_full_node_rate_limiter(full_node_rate_limits(1.0, k_default_ratelimit_global, k_default_ratelimit_heavy,
                                                            k_default_ratelimit_medium)),
          std::make_shared<RefusalAnswerBudget>(), ArchiveBudget<adnl::AdnlNodeIdShort>{});
    });
    settle();
  }
  void node_shards(std::set<ShardIdFull> shards, bool registry = false) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::on_new_masterchain_block, genesis(registry), std::move(shards));
    });
    settle();
  }
  // Empty until the node has answered.
  using Answer = std::shared_ptr<std::optional<bool>>;
  Answer leave() {
    auto answer = std::make_shared<std::optional<bool>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::leave_public_overlays,
                              td::PromiseCreator::lambda([answer](td::Result<td::Unit> R) { *answer = R.is_ok(); }));
    });
    settle();
    return answer;
  }
  void join() {
    scheduler_.run_in_context([&] { td::actor::send_closure(node_, &FullNodeImpl::join_public_overlays); });
    settle();
  }
  // The manager keeps its confirmations until the test hands them over.
  void hold_confirmations(bool hold) {
    manager_.get_actor_unsafe().hold_confirmations = hold;
  }
  std::size_t held_confirmations() {
    return manager_.get_actor_unsafe().held.size();
  }
  void confirm(std::size_t from, std::size_t count) {
    scheduler_.run_in_context([&] {
      auto &held = manager_.get_actor_unsafe().held;
      for (std::size_t i = from; i < from + count; i++) {
        held.at(i).set_value(td::Unit());
      }
      held.erase(held.begin() + from, held.begin() + from + count);
    });
    settle();
  }
  // Runs on the node's own actor, as a callback that answers there does.
  void in_node(std::function<void(FullNodeImpl &)> f) {
    scheduler_.run_in_context([&] { td::actor::send_lambda(node_, [this, f] { f(node_.get_actor_unsafe()); }); });
    settle();
  }
  // From here on nobody receives what is sent to the manager.
  void stop_manager() {
    scheduler_.run_in_context([&] { manager_.reset(); });
    settle();
  }
  FullNodeImpl &node() {
    return node_.get_actor_unsafe();
  }
  void add_validator_adnl_id(adnl::AdnlNodeIdShort id) {
    scheduler_.run_in_context([&] { td::actor::send_closure(node_, &FullNodeImpl::add_validator_adnl_id, id); });
    settle();
  }
  // Sends queries from one peer to the masterchain's public overlay actor of the node, or to the
  // internal one of an identity. Returns how many were admitted. They cannot be parsed: each takes
  // one unit, and one that is admitted ends there.
  std::size_t query_node(std::optional<adnl::AdnlNodeIdShort> internal, adnl::AdnlNodeIdShort from, std::size_t count) {
    auto admitted = std::make_shared<std::size_t>(0);
    auto answered = std::make_shared<std::size_t>(0);
    const ShardIdFull shard{masterchainId};
    scheduler_.run_in_context([&] {
      for (std::size_t i = 0; i < count; i++) {
        td::Promise<adnl::AdnlQueryAnswer> promise = [admitted, answered](td::Result<adnl::AdnlQueryAnswer> R) {
          ++*answered;
          *admitted += R.error().message() == td::Slice("cannot parse tosnode query");
        };
        td::BufferSlice query{"no query"};
        if (internal) {
          td::actor::send_closure(FastSyncSelectionTest::internal_actor(node(), *internal, shard),
                                  &FullNodeFastSyncOverlay::receive_query, from, std::move(query), std::move(promise));
        } else {
          td::actor::send_closure(
              td::actor::actor_dynamic_cast<FullNodeShardImpl>(FastSyncSelectionTest::public_actor(node(), shard)),
              &FullNodeShardImpl::receive_query, from, std::move(query), std::move(promise));
        }
      }
    });
    settle();
    CHECK(*answered == count);
    return *admitted;
  }
  // Everything the node does with the public overlays apart from a new block.
  // Returns the error code of the download, or 0 while it has no answer.
  int use_public_overlays() {
    auto download = std::make_shared<int>(0);
    const BlockIdExt block{basechainId, shardIdAll, 1, bits(3), bits(4)};
    std::vector<block::PQBlockSignature> signatures;
    signatures.push_back({ValidatorId{bits(5)}, pq::PQAlgorithmId::mldsa87,
                          td::BufferSlice(std::string(pq::mldsa87_signature_bytes, 's'))});
    auto candidate = create_tl_object<tos_api::consensus_candidateHashDataEmpty>(
        create_tl_block_id(block), create_tl_object<tos_api::consensus_candidateId>(1, block.root_hash));
    auto set = block::BlockSignatureSet::create_simplex_pq_final(std::move(signatures), 7, 1, block.root_hash, 2,
                                                                 std::move(candidate));
    BlockFinalityBroadcast finality{block, set.move_as_ok(), 0};
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::send_ext_message, AccountIdPrefixFull{basechainId, 0},
                              td::BufferSlice("message"));
      td::actor::send_closure(node_, &FullNodeImpl::send_block_candidate, block, 1, 1, td::BufferSlice("data"),
                              FullNode::broadcast_mode_public);
      td::actor::send_closure(node_, &FullNodeImpl::send_block_finality_broadcast, std::move(finality),
                              FullNode::broadcast_mode_public);
      td::actor::send_closure(node_, &FullNodeImpl::download_block, block, 1, td::Timestamp::in(1.0),
                              td::PromiseCreator::lambda([download](td::Result<ReceivedBlock> R) {
                                *download = R.is_error() ? R.error().code() : -1;
                              }));
      td::actor::send_closure(node_, &FullNodeImpl::update_adnl_id, id(kLocal), [](td::Result<td::Unit>) {});
    });
    settle();
    return *download;
  }
  // The node is told to use another identity and to leave before it has done so.
  Answer change_identity_and_leave(std::size_t node) {
    auto answer = std::make_shared<std::optional<bool>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure_later(node_, &FullNodeImpl::update_adnl_id, id(node), [](td::Result<td::Unit>) {});
      td::actor::send_closure_later(
          node_, &FullNodeImpl::leave_public_overlays,
          td::PromiseCreator::lambda([answer](td::Result<td::Unit> R) { *answer = R.is_ok(); }));
    });
    settle();
    return answer;
  }
  void change_node_identity(std::size_t node) {
    bool done = false;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::update_adnl_id, id(node),
                              td::PromiseCreator::lambda([&done](td::Result<td::Unit> result) {
                                result.ensure();
                                done = true;
                              }));
    });
    settle();
    CHECK(done);
  }

  static OverlayIdShort public_overlay_id(WorkchainId workchain = masterchainId) {
    return named_by(create_hash_tl_object<tos_api::tosNode_shardPublicOverlayId>(
        workchain, static_cast<td::int64>(shardIdAll), kZeroStateFileHash));
  }
  static OverlayIdShort internal_overlay_id() {
    return named_by(create_hash_tl_object<tos_api::tosNode_fastSyncOverlayId>(
        kZeroStateFileHash, create_tl_shard_id(ShardIdFull{masterchainId})));
  }

 private:
  // The state with configuration parameter 46 naming a registry.
  static td::Ref<vm::Cell> with_registry(td::Ref<vm::Cell> root) {
    block::gen::ShardStateUnsplit::Record shard;
    block::gen::McStateExtra::Record extra;
    block::gen::ConfigParams::Record params;
    CHECK(tlb::unpack_cell(root, shard));
    CHECK(tlb::unpack_cell(shard.custom->prefetch_ref(), extra));
    CHECK(tlb::csr_unpack(extra.config, params));
    vm::Dictionary config{params.config, 32};
    auto value = vm::CellBuilder().store_long(1, 8).store_bits(bits(46).bits(), 256).finalize();
    CHECK(config.set_ref(td::BitArray<32>{46}, std::move(value)));
    params.config = std::move(config).extract_root_cell();
    td::Ref<vm::Cell> cell;
    CHECK(tlb::pack_cell(cell, params));
    extra.config = vm::load_cell_slice_ref(cell);
    CHECK(tlb::pack_cell(cell, extra));
    shard.custom = vm::load_cell_slice_ref(vm::CellBuilder().store_long(1, 1).store_ref(cell).finalize());
    CHECK(tlb::pack_cell(root, shard));
    return root;
  }
  void add_identity(const PrivateKey &key) {
    td::actor::send_closure(keyring_, &keyring::Keyring::add_key, key, true, [](td::Result<>) {});
    td::actor::send_closure(adnl_, &adnl::Adnl::add_id, adnl::AdnlNodeIdFull{key.compute_public_key()},
                            adnl::TestLoopbackNetworkManager::generate_dummy_addr_list(), td::uint8{0});
  }
  static OverlayIdShort named_by(td::Bits256 hash) {
    return OverlayIdFull{td::BufferSlice(as_slice(hash))}.compute_short_id();
  }
  static OverlayOptions options(td::uint64 owner) {
    OverlayOptions options;
    options.owner_number_ = owner;
    options.announce_self_ = false;
    options.probe_node_capabilities_ = false;
    return options;
  }
  std::vector<PublicKeyHash> transport_keys() const {
    std::vector<PublicKeyHash> result;
    for (const auto &id : ids_) {
      result.push_back(id.pubkey_hash());
    }
    return result;
  }
  OverlayPrivacyRules rules() const {
    std::map<PublicKeyHash, td::uint32> keys;
    for (const auto &key : transport_keys()) {
      keys[key] = Overlays::max_fec_broadcast_size();
    }
    return OverlayPrivacyRules{0, 0, std::move(keys)};
  }
  // A simple broadcast as a peer puts it on the wire.
  static td::BufferSlice frame(OverlayIdShort overlay, const PrivateKey &key, td::Slice payload) {
    const auto source = key.compute_public_key();
    const auto date = static_cast<td::uint32>(td::Clocks::system());
    auto id = get_tl_object_sha_bits256(create_tl_object<tos_api::overlay_broadcast_id>(
        source.compute_short_id().tl(), td::sha256_bits256(payload), 0));
    auto to_sign = create_serialize_tl_object<tos_api::overlay_broadcast_toSign>(id, date);
    auto broadcast = create_serialize_tl_object<tos_api::overlay_broadcast>(
        source.tl(), Certificate::empty_tl(), 0, td::BufferSlice(payload), date,
        key.create_decryptor().move_as_ok()->sign(to_sign.as_slice()).move_as_ok());
    return create_serialize_tl_object_suffix<tos_api::overlay_message>(broadcast.as_slice(), overlay.tl());
  }
  void settle() {
    pump_scheduler(scheduler_, 512);
  }

  std::string directory_;
  std::shared_ptr<SimNetwork> network_;
  td::actor::Scheduler scheduler_;
  std::vector<PrivateKey> keys_;
  PrivateKey late_key_;
  std::vector<adnl::AdnlNodeIdShort> ids_;
  td::uint64 payloads_ = 0;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::TestLoopbackNetworkManager> net_;
  td::actor::ActorOwn<adnl::Adnl> adnl_;
  td::actor::ActorOwn<SimulatedSender> sender_;
  td::actor::ActorOwn<dht::Dht> dht_;
  td::actor::ActorOwn<NotingManager> manager_;
  td::actor::ActorOwn<QuietManager> validator_manager_;
  td::actor::ActorOwn<FullNodeImpl> node_;
  td::actor::ActorOwn<FullNodeImpl> peer_node_;
  std::vector<td::actor::ActorOwn<FullNodeShard>> shards_;
  std::vector<td::actor::ActorOwn<FullNodeFastSyncOverlay>> internal_;
};

}  // namespace

// The fixture can end while an overlay still has work, at any step of it.
TEST(OverlayFixture, EndsWithWorkLeft) {
  for (std::size_t steps = 0; steps < 8; steps++) {
    Fixture f;
    f.create(Kind::Internal, "busy", 1);
    f.leave_work(Fixture::short_id("busy"), steps);
  }
}

// A delete removes the overlay of the number it names and no other.
TEST(OverlayNumber, DeleteChecksNumber) {
  for (auto kind : {Kind::Public, Kind::Internal}) {
    Fixture f;
    const auto overlay = Fixture::short_id("a");
    f.create(kind, "a", 1);
    ASSERT_TRUE(f.only_works(overlay, 0));
    f.create(kind, "a", 2);
    ASSERT_TRUE(f.only_works(overlay, 1));
    f.remove("a", 1);
    f.remove("a", 3);
    f.remove("b", 2);
    ASSERT_TRUE(f.only_works(overlay, 1));
    f.remove("a", 2);
    ASSERT_TRUE(!f.runs(overlay));
    f.remove("a", 2);
  }
}

// A create with a lower number leaves the running overlay in place.
TEST(OverlayNumber, LowerCreateIsIgnored) {
  for (auto kind : {Kind::Public, Kind::Internal}) {
    Fixture f;
    const auto overlay = Fixture::short_id("a");
    f.create(kind, "a", 2);
    f.create(kind, "a", 1);
    f.create(kind, "a", 0);
    ASSERT_TRUE(f.only_works(overlay, 0));
  }
}

// Only a running overlay stands in the way: an owner that had to wait gets its
// overlay, however many later ones have come and gone, of this name or others.
TEST(OverlayNumber, NothingIsRememberedOfDeletedOnes) {
  Fixture f;
  for (td::uint64 owner = 2; owner < 1100; owner++) {
    const auto name = PSTRING() << "passing " << owner % 7;
    f.create(Kind::Public, name, owner);
    f.remove(name, owner);
  }
  f.create(Kind::Public, "passing 3", 1);
  ASSERT_TRUE(f.only_works(Fixture::short_id("passing 3"), f.creates().size() - 1));
}

// Callers that give no number replace and delete by name, as ever.
TEST(OverlayNumber, WithoutNumberAsBefore) {
  Fixture f;
  const auto overlay = Fixture::short_id("a");
  f.create(Kind::Public, "a", 0);
  f.create(Kind::Public, "a", 0);
  ASSERT_TRUE(f.only_works(overlay, 1));
  f.remove_by_name("a");
  ASSERT_TRUE(!f.runs(overlay));
}

// Three owners create and delete, each in its own order, in every order they
// can come in. An overlay is only ever replaced by one of a higher number and
// removed by its own delete, and that of another name is not touched.
TEST(OverlayNumber, EveryOrderOfThreeOwners) {
  std::vector<td::uint64> order{1, 1, 2, 2, 3, 3};
  std::size_t orders = 0;
  Fixture f;
  f.create(Kind::Public, "b", 2);
  do {
    std::map<td::uint64, bool> created;
    td::uint64 running = 0;
    std::size_t place = 0;
    for (const auto owner : order) {
      if (!created[owner]) {
        f.create(Kind::Public, "a", owner);
        created[owner] = true;
        if (owner > running) {
          running = owner;
          place = f.creates().size() - 1;
        }
      } else {
        f.remove("a", owner);
        if (owner == running) {
          running = 0;
        }
      }
      if (running == 0) {
        ASSERT_TRUE(!f.runs(Fixture::short_id("a")));
      } else {
        ASSERT_TRUE(f.only_works(Fixture::short_id("a"), place));
      }
    }
    ASSERT_EQ(0u, running);
    ++orders;
  } while (std::next_permutation(order.begin(), order.end()));
  ASSERT_EQ(90u, orders);
  ASSERT_TRUE(f.only_works(Fixture::short_id("b"), 0));
}

// The actor that is replaced goes last, and the new overlay keeps running.
TEST(PublicOverlaySwitch, LateTearDownKeepsTheNewOverlay) {
  Fixture f;
  const auto overlay = Fixture::public_overlay_id();
  f.add_shard(1);
  const auto second = f.add_shard(2);
  const auto deletes = f.deletes();
  f.drop_shard(0);
  ASSERT_EQ(deletes + 1, f.deletes());
  ASSERT_TRUE(f.only_works(overlay, second));
  f.drop_shard(1);
  ASSERT_TRUE(!f.runs(overlay));
}

TEST(InternalOverlaySwitch, LateTearDownKeepsTheNewOverlay) {
  Fixture f;
  const auto overlay = Fixture::internal_overlay_id();
  f.add_internal(1);
  const auto second = f.add_internal(2);
  const auto deletes = f.deletes();
  f.drop_internal(0);
  ASSERT_EQ(deletes + 1, f.deletes());
  ASSERT_TRUE(f.only_works(overlay, second));
  f.drop_internal(1);
  ASSERT_TRUE(!f.runs(overlay));
}

// A replaced actor still has changes to tell, here the list, the validators and the rules. None of them reaches
// the overlay of its successor.
TEST(InternalOverlaySwitch, LateChangesDoNotReachTheNewOverlay) {
  const adnl::AdnlNodeIdShort removed{bits(11)}, listed{bits(12)}, unknown{bits(13)}, former{bits(14)};
  Fixture f;
  const auto overlay = Fixture::internal_overlay_id();
  f.add_internal(1, kLocal, {removed});
  ASSERT_TRUE(f.admits(overlay, removed) && !f.admits(overlay, listed));
  const auto second = f.add_internal(2, kLocal, {listed});
  const auto unchanged = [&] {
    return !f.admits(overlay, removed) && f.admits(overlay, listed) && !f.admits(overlay, unknown) &&
           !f.admits(overlay, former) && f.admits(overlay, f.id(kPeer)) && f.trusts_peer(overlay, second);
  };
  ASSERT_TRUE(unchanged());
  f.update_relays(0, {removed, unknown}, {});
  ASSERT_TRUE(unchanged());
  f.update_relays(0, {}, {listed});
  ASSERT_TRUE(unchanged());
  f.set_internal_members(0, {f.id(kLocal), former});
  ASSERT_TRUE(unchanged());
  // The owner's own changes do.
  f.update_relays(1, {unknown}, {listed});
  ASSERT_TRUE(f.admits(overlay, unknown) && !f.admits(overlay, listed));
  f.set_internal_members(1, {f.id(kLocal), former});
  ASSERT_TRUE(f.admits(overlay, former) && !f.admits(overlay, f.id(kPeer)));
}

// An actor that has waited for its identity starts with the list it was given, when a later one runs.
TEST(InternalOverlaySwitch, ActorThatWaitedBringsNoOldList) {
  const adnl::AdnlNodeIdShort removed{bits(11)}, listed{bits(12)};
  Fixture f;
  const auto overlay = Fixture::internal_overlay_id();
  f.add_internal(1, kLate, {removed});
  f.add_late_identity_unseen();
  f.add_internal(2, kLate, {listed});
  ASSERT_EQ(1u, f.creates().size());
  f.let_waiting_look();
  ASSERT_EQ(2u, f.creates().size());
  ASSERT_EQ(1u, f.creates()[1].owner);
  ASSERT_TRUE(!f.admits(overlay, removed, kLate) && f.admits(overlay, listed, kLate));
}

// The rules of the public overlay, which come with every new set.
TEST(PublicOverlaySwitch, LateRulesDoNotReachTheNewOverlay) {
  Fixture f;
  const auto overlay = Fixture::public_overlay_id();
  f.add_shard(1);
  const auto second = f.add_shard(2);
  ASSERT_TRUE(f.trusts_peer(overlay, second));
  f.set_shard_validators(0, {f.id(kLocal).pubkey_hash()});
  ASSERT_TRUE(f.trusts_peer(overlay, second));
  f.set_shard_validators(1, {f.id(kLocal).pubkey_hash()});
  ASSERT_TRUE(!f.trusts_peer(overlay, second));
}

// What came before the overlay was created is handed to it at the creation. The list counts by then.
TEST(InternalOverlayStart, AListedRelayIsAdmittedFromTheBuffer) {
  Fixture f{{.max_packets = 16, .max_data_size = 1 << 16}};
  const auto overlay = Fixture::internal_overlay_id();
  const auto relay = make_key("overlay-instances-relay"), stranger = make_key("overlay-instances-stranger");
  const adnl::AdnlNodeIdShort relay_id{relay.compute_short_id()}, stranger_id{stranger.compute_short_id()};
  // Only a node that is in some overlay keeps messages for another one.
  f.create(Kind::Internal, "other", 1);
  f.broadcast_from(relay, overlay, "of the relay");
  f.broadcast_from(stranger, overlay, "of a stranger");
  const auto relay_asks = f.ask(overlay, relay_id), stranger_asks = f.ask(overlay, stranger_id);
  ASSERT_TRUE(!relay_asks->has_value() && !stranger_asks->has_value());
  const auto place = f.add_internal(2, kLocal, {relay_id});
  ASSERT_TRUE(*relay_asks == true);
  ASSERT_TRUE(*stranger_asks == false);
  const std::vector<std::string> of_the_relay{"of the relay"};
  ASSERT_TRUE(*f.creates()[place].checked == of_the_relay);
  ASSERT_TRUE(*f.creates()[place].received == of_the_relay);
}

// An actor deletes and creates its overlay again under the one number it has.
// One that has been replaced does not get it back this way.
TEST(OverlaySwitch, OwnOverlayIsReplaced) {
  Fixture f;
  f.add_shard(1);
  f.recreate_shard_overlay(0, true);
  ASSERT_EQ(2u, f.creates().size());
  ASSERT_TRUE(f.only_works(Fixture::public_overlay_id(), 1));
  const auto second = f.add_shard(2);
  f.recreate_shard_overlay(0, false);
  ASSERT_TRUE(f.only_works(Fixture::public_overlay_id(), second));

  Fixture g;
  g.add_internal(1);
  g.recreate_internal_overlay(0);
  ASSERT_EQ(3u, g.creates().size());
  ASSERT_TRUE(g.only_works(Fixture::internal_overlay_id(), 2));
  const auto last = g.add_internal(2);
  g.recreate_internal_overlay(0);
  ASSERT_TRUE(g.only_works(Fixture::internal_overlay_id(), last));
}

// Other members or another size of the messages leave the internal overlay in place, with what it knows.
TEST(InternalOverlaySwitch, OtherMembersKeepTheOverlay) {
  Fixture f;
  f.add_internal(1);
  f.set_internal_members(0, f.members(), 1000);
  auto more = f.members();
  more.push_back(adnl::AdnlNodeIdShort{bits(7)});
  f.set_internal_members(0, more, 1000);
  f.set_internal_members(0, f.members());
  ASSERT_EQ(1u, f.creates().size());
  ASSERT_EQ(0u, f.deletes());
  ASSERT_TRUE(f.only_works(Fixture::internal_overlay_id(), 0));
}

// The first actor waits for its identity while many others come and go.
TEST(InternalOverlaySwitch, ActorThatWaitedGetsItsOverlay) {
  Fixture f;
  f.add_internal(1, kLate);
  ASSERT_TRUE(f.creates().empty());
  for (td::uint64 owner = 2; owner < 1100; owner++) {
    f.create(Kind::Internal, "other", owner);
    f.remove("other", owner);
  }
  f.add_late_identity();
  ASSERT_TRUE(f.runs(Fixture::internal_overlay_id(), kLate));
}

// The full node numbers its shard actors upwards from 1, and a change of its
// identity and back leaves one overlay, under the identity it has.
TEST(PublicOverlaySwitch, NodeNumbersItsActors) {
  Fixture f;
  f.start_node();
  const auto overlay = Fixture::public_overlay_id();
  ASSERT_EQ(1u, f.creates().size());
  ASSERT_EQ(1u, f.creates()[0].owner);
  f.node_shards({ShardIdFull{masterchainId}, ShardIdFull{basechainId}});
  // The masterchain's actor creates its overlay again, under the number it has.
  td::uint64 last = 1;
  for (const auto &created : f.creates()) {
    ASSERT_TRUE(created.owner == 1 || created.owner == last + 1);
    last = std::max(last, created.owner);
  }
  ASSERT_TRUE(last >= 2);
  f.change_node_identity(kPeer);
  ASSERT_TRUE(!f.runs(overlay) && f.runs(overlay, kPeer));
  f.change_node_identity(kLocal);
  ASSERT_TRUE(f.runs(overlay) && !f.runs(overlay, kPeer));
}

// So do the internal overlays: an actor made for the same name again has a
// higher number than the one before.
TEST(InternalOverlaySwitch, NodeNumbersItsActors) {
  auto state = Fixture::genesis();
  const adnl::AdnlNodeIdShort seat{validator_transport_root(state->get_total_validator_set(0)->export_vector().at(0))};
  Fixture f;
  FullNodeFastSyncOverlays overlays;
  ASSERT_EQ(0u, FastSyncSelectionTest::last_number(overlays));
  f.update_internal(overlays, state, {seat});
  f.update_internal(overlays, state, {seat});
  ASSERT_EQ(1u, FastSyncSelectionTest::last_number(overlays));
  f.update_internal(overlays, state, {});
  f.update_internal(overlays, state, {seat});
  ASSERT_EQ(2u, FastSyncSelectionTest::last_number(overlays));
  f.update_internal(overlays, state, {});
}

TEST(ProtocolSigning, FastSyncRegistrationSurvivesProtocolSwitch) {
  Fixture f;
  FullNodeFastSyncOverlays overlays;
  auto version2 = f.protocol_state(2, true);
  auto version3 = f.protocol_state(3, true);
  ASSERT_EQ(version2->get_new_consensus_config(masterchainId).value().protocol_version, 2u);
  ASSERT_EQ(version3->get_new_consensus_config(masterchainId).value().protocol_version, 3u);
  f.update_internal(overlays, version2, {f.id(kLocal), f.id(kPeer)});
  const auto local = overlays.get_masterchain_overlay_for(f.id(kLocal));
  const auto peer = overlays.get_masterchain_overlay_for(f.id(kPeer));
  ASSERT_TRUE(!local.empty() && !peer.empty());
  ASSERT_EQ(f.creates().size(), 2u);
  const auto name = "fast-sync" + ShardIdFull{masterchainId}.to_str();
  const auto local_registration = f.registration(kLocal, name);
  const auto peer_registration = f.registration(kPeer, name);
  ASSERT_TRUE(f.deliver_twostep(kLocal, peer_registration, "before protocol switch"));
  const auto deleted = f.deletes();
  f.update_internal(overlays, version3, {f.id(kLocal), f.id(kPeer)});
  ASSERT_TRUE(overlays.get_masterchain_overlay_for(f.id(kLocal)) == local);
  ASSERT_TRUE(overlays.get_masterchain_overlay_for(f.id(kPeer)) == peer);
  ASSERT_EQ(f.creates().size(), 2u);
  ASSERT_EQ(f.deletes(), deleted);
  ASSERT_TRUE(f.deliver_twostep(kPeer, local_registration, "after protocol switch"));
  for (const auto &registration : f.creates()) {
    ASSERT_TRUE(!registration.signs_overlay_id);
  }
  f.update_internal(overlays, version3, {});
}

TEST(ProtocolSigning, CustomCreationOrderKeepsLegacySigning) {
  for (const auto early : {kLocal, kPeer}) {
    Fixture f;
    f.start_node(kLocal);
    f.start_node(kPeer);
    const auto late = 1 - early;
    f.add_custom(early);
    f.custom_state(early, 3);
    f.custom_state(late, 3);
    f.add_custom(late);
    const auto first = f.registration(early, "custom.protocol-switch");
    const auto second = f.registration(late, "custom.protocol-switch");
    const bool forward = f.deliver_twostep(early, second, "early to late");
    const bool backward = f.deliver_twostep(late, first, "late to early");
    LOG(INFO) << "custom creation order early=" << early << " forward=" << forward << " backward=" << backward;
    ASSERT_TRUE(forward);
    ASSERT_TRUE(backward);
    ASSERT_TRUE(!f.creates().at(first).signs_overlay_id);
    ASSERT_TRUE(!f.creates().at(second).signs_overlay_id);
  }
}

// The public and the internal overlays have allowances of their own: what the public has spent is
// not missing for a validator that is behind. In the internal overlay one member may use all of it.
TEST(InternalOverlaySwitch, QueriesHaveTheirOwnAllowance) {
  auto validators = Fixture::genesis()->get_total_validator_set(0)->export_vector();
  const adnl::AdnlNodeIdShort seat{validator_transport_root(validators.at(0))};
  const adnl::AdnlNodeIdShort member{validator_transport_root(validators.at(1))};
  Fixture f;
  f.start_node();
  f.add_validator_adnl_id(seat);
  f.node_shards({ShardIdFull{masterchainId}});

  std::size_t admitted = 0;
  for (td::uint64 peer = 1; peer <= 8; peer++) {
    const auto of_peer = f.query_node(std::nullopt, adnl::AdnlNodeIdShort{bits(peer)}, k_default_ratelimit_global);
    ASSERT_TRUE(of_peer <= k_default_ratelimit_global / 4);
    admitted += of_peer;
  }
  ASSERT_TRUE(admitted >= k_default_ratelimit_global);
  ASSERT_EQ(k_default_ratelimit_global, f.query_node(seat, member, k_default_ratelimit_global + 10));
}

const std::set<ShardIdFull> kBothShards{ShardIdFull{masterchainId}, ShardIdFull{basechainId}};

// The answer comes once the manager has confirmed the last deletion, and no
// overlay is left. An actor that creates its overlay again on its way out
// counts too.
TEST(PublicOverlaySwitch, LeaveWaitsForEveryDeletion) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  const auto master = Fixture::public_overlay_id();
  const auto base = Fixture::public_overlay_id(basechainId);
  ASSERT_TRUE(f.runs(master) && f.runs(base));
  f.hold_confirmations(true);
  auto left = f.leave();
  ASSERT_TRUE(!f.runs(master) && !f.runs(base));
  ASSERT_EQ(2u, f.held_confirmations());
  ASSERT_TRUE(!left->has_value());
  f.confirm(0, 1);
  ASSERT_TRUE(!left->has_value());
  f.confirm(0, 1);
  ASSERT_TRUE(left->has_value() && **left);
  // The node is out already: the answer comes at once.
  auto again = f.leave();
  ASSERT_TRUE(again->has_value() && **again);

  f.hold_confirmations(false);
  f.join();
  ASSERT_TRUE(f.runs(master));
  const auto creates = f.creates().size();
  auto moved = f.change_identity_and_leave(kPeer);
  ASSERT_TRUE(moved->has_value() && **moved);
  ASSERT_EQ(creates + 2, f.creates().size());
  for (auto node : {kLocal, kPeer}) {
    ASSERT_TRUE(!f.runs(master, node) && !f.runs(base, node));
  }
}

// Nothing brings an overlay back but a join. It brings back those that are
// active then: what became inactive while the node was away stays away.
TEST(PublicOverlaySwitch, NothingRecreatesAfterLeave) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  auto left = f.leave();
  ASSERT_TRUE(left->has_value() && **left);
  const auto creates = f.creates().size();
  ASSERT_EQ(static_cast<int>(ErrorCode::notready), f.use_public_overlays());
  f.node_shards(kBothShards, true);
  ASSERT_EQ(static_cast<int>(ErrorCode::notready), f.use_public_overlays());
  ASSERT_EQ(creates, f.creates().size());
  f.join();
  ASSERT_TRUE(f.runs(Fixture::public_overlay_id()) && f.runs(Fixture::public_overlay_id(basechainId)));

  f.leave();
  f.node_shards({ShardIdFull{masterchainId}}, true);
  f.join();
  ASSERT_TRUE(f.runs(Fixture::public_overlay_id()));
  ASSERT_TRUE(!f.runs(Fixture::public_overlay_id(basechainId)));
}

TEST(PublicOverlaySwitch, JoinDoesNotWait) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  f.hold_confirmations(true);
  auto left = f.leave();
  ASSERT_TRUE(!left->has_value());
  f.join();
  ASSERT_TRUE(left->has_value() && !**left);
  const auto last = f.creates().size();
  ASSERT_TRUE(f.runs(Fixture::public_overlay_id()) && f.runs(Fixture::public_overlay_id(basechainId)));
  // The late confirmations change nothing, and a second join does not either.
  f.confirm(0, f.held_confirmations());
  f.join();
  ASSERT_TRUE(f.runs(Fixture::public_overlay_id()) && f.runs(Fixture::public_overlay_id(basechainId)));
  ASSERT_EQ(last, f.creates().size());
}

// Leave, join, leave, and the overlays of the first stay are confirmed late:
// neither set of confirmations alone ends the second leave.
TEST(PublicOverlaySwitch, ALateConfirmationHoldsTheNextLeave) {
  for (bool first_stay_first : {true, false}) {
    Fixture f;
    f.start_node();
    f.node_shards(kBothShards, true);
    f.hold_confirmations(true);
    auto first = f.leave();
    f.join();
    auto second = f.leave();
    ASSERT_TRUE(first->has_value() && !**first);
    ASSERT_EQ(4u, f.held_confirmations());
    f.confirm(first_stay_first ? 0 : 2, 2);
    ASSERT_TRUE(!second->has_value());
    f.confirm(0, 1);
    ASSERT_TRUE(!second->has_value());
    f.confirm(0, 1);
    ASSERT_TRUE(second->has_value() && **second);
    ASSERT_TRUE(!f.runs(Fixture::public_overlay_id()));
  }
}

// The one who asked last gets the answer.
TEST(PublicOverlaySwitch, TheNewCallerReplacesTheOld) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  f.hold_confirmations(true);
  auto first = f.leave();
  auto second = f.leave();
  ASSERT_TRUE(first->has_value() && !**first);
  ASSERT_TRUE(!second->has_value());
  f.confirm(0, f.held_confirmations());
  ASSERT_TRUE(second->has_value() && **second);
}

// The replaced caller joins on its error, at once. It asked last, so the node
// is back, and the caller that replaced it gets an error too.
TEST(PublicOverlaySwitch, TheReplacedCallerJoins) {
  std::optional<bool> second;  // An answer can still come while f goes.
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  f.hold_confirmations(true);
  f.in_node([&](FullNodeImpl &node) {
    node.leave_public_overlays(td::PromiseCreator::lambda([&](td::Result<td::Unit> R) {
      if (R.is_error()) {
        node.join_public_overlays();
      }
    }));
  });
  f.in_node([&](FullNodeImpl &node) {
    node.leave_public_overlays(td::PromiseCreator::lambda([&](td::Result<td::Unit> R) { second = R.is_ok(); }));
  });
  ASSERT_TRUE(second.has_value() && !*second);
  ASSERT_TRUE(f.runs(Fixture::public_overlay_id()) && f.runs(Fixture::public_overlay_id(basechainId)));
}

// The caller joins and leaves again as soon as it has its answer. The second
// leave gets one of its own, after its own deletions.
TEST(PublicOverlaySwitch, TheAnsweredCallerLeavesAgain) {
  std::optional<bool> second;  // An answer can still come while f goes.
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  f.hold_confirmations(true);
  f.in_node([&](FullNodeImpl &node) {
    node.leave_public_overlays(td::PromiseCreator::lambda([&](td::Result<td::Unit>) {
      node.join_public_overlays();
      node.leave_public_overlays(td::PromiseCreator::lambda([&](td::Result<td::Unit> R) { second = R.is_ok(); }));
    }));
  });
  f.confirm(0, 2);
  ASSERT_TRUE(!second.has_value());
  ASSERT_EQ(2u, f.held_confirmations());
  f.confirm(0, 2);
  ASSERT_TRUE(second.has_value() && *second);
}

// Shards and the identity change while the deletions are not confirmed. The
// node comes back with what holds then.
TEST(PublicOverlaySwitch, ShardsAndIdentityChangeWhileLeaving) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  const auto master = Fixture::public_overlay_id();
  const auto base = Fixture::public_overlay_id(basechainId);
  f.hold_confirmations(true);
  auto left = f.leave();
  f.node_shards({ShardIdFull{masterchainId}}, true);
  f.change_node_identity(kPeer);
  f.node_shards(kBothShards, true);
  for (auto node : {kLocal, kPeer}) {
    ASSERT_TRUE(!f.runs(master, node) && !f.runs(base, node));
  }
  ASSERT_TRUE(!left->has_value());
  f.confirm(0, 2);
  ASSERT_TRUE(left->has_value() && **left);
  f.join();
  ASSERT_TRUE(f.runs(master, kPeer) && f.runs(base, kPeer) && !f.runs(master) && !f.runs(base));
}

// A change of identity comes between a join and the next leave, while the
// first stay is not confirmed.
TEST(PublicOverlaySwitch, IdentityChangesBeforeTheNextLeave) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  f.hold_confirmations(true);
  auto first = f.leave();
  f.join();
  auto second = f.change_identity_and_leave(kPeer);
  ASSERT_TRUE(first->has_value() && !**first);
  ASSERT_TRUE(!second->has_value());
  for (auto node : {kLocal, kPeer}) {
    ASSERT_TRUE(!f.runs(Fixture::public_overlay_id(), node));
    ASSERT_TRUE(!f.runs(Fixture::public_overlay_id(basechainId), node));
  }
  f.confirm(0, f.held_confirmations());
  ASSERT_TRUE(second->has_value() && **second);
}

// A request to a manager that is gone is dropped. The caller is answered.
TEST(PublicOverlaySwitch, LeaveEndsWithoutTheManager) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  f.stop_manager();
  auto left = f.leave();
  ASSERT_TRUE(left->has_value() && **left);
}

TEST(PublicOverlaySwitch, RepeatedSwitch) {
  Fixture f;
  f.start_node();
  f.node_shards(kBothShards, true);
  const auto keys = FastSyncSelectionTest::shard_keys(f.node());
  for (int i = 0; i < 100; i++) {
    auto left = f.leave();
    ASSERT_TRUE(left->has_value() && **left);
    ASSERT_EQ(0u, FastSyncSelectionTest::shard_actors(f.node()));
    f.join();
    ASSERT_EQ(2u, FastSyncSelectionTest::shard_actors(f.node()));
  }
  ASSERT_TRUE(keys == FastSyncSelectionTest::shard_keys(f.node()));
  ASSERT_TRUE(f.only_works(Fixture::public_overlay_id(), f.creates().size() - 2));
}

TEST(PublicOverlaySwitch, NothingWithoutParameter46) {
  Fixture f;
  f.start_node();
  auto early = f.leave();
  ASSERT_TRUE(early->has_value() && !**early);
  f.node_shards(kBothShards, false);
  const auto creates = f.creates().size();
  auto left = f.leave();
  ASSERT_TRUE(left->has_value() && !**left);
  ASSERT_TRUE(f.runs(Fixture::public_overlay_id()) && f.runs(Fixture::public_overlay_id(basechainId)));
  ASSERT_EQ(creates, f.creates().size());
}
