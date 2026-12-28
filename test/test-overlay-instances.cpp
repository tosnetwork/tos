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

#include <algorithm>
#include <array>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-test-loopback-implementation.h"
#include "adnl/adnl.h"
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

namespace tos::validator::fullnode {
struct FastSyncSelectionTest {
  static td::uint64 last_number(const FullNodeFastSyncOverlays &overlays) {
    return overlays.last_actor_number_;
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
// callback was given.
struct Created {
  adnl::AdnlNodeIdShort local_id;
  td::uint64 owner;
  std::shared_ptr<std::vector<std::string>> received = std::make_shared<std::vector<std::string>>();
};

class Tap final : public Overlays::Callback {
 public:
  Tap(std::shared_ptr<std::vector<std::string>> received, std::unique_ptr<Callback> inner)
      : received_(std::move(received)), inner_(std::move(inner)) {
  }
  void receive_query(adnl::AdnlNodeIdShort src, OverlayIdShort id, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    inner_->receive_query(src, id, std::move(data), std::move(promise));
  }
  void receive_broadcast(PublicKeyHash src, OverlayIdShort id, td::BufferSlice data) override {
    received_->push_back(data.as_slice().str());
    inner_->receive_broadcast(src, id, std::move(data));
  }

 private:
  std::shared_ptr<std::vector<std::string>> received_;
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
    auto noted = note(local_id, opts.owner_number_, std::move(callback));
    OverlayManager::create_public_overlay_ex(local_id, std::move(overlay_id), std::move(noted), std::move(rules),
                                             std::move(scope), std::move(opts));
  }
  void create_semiprivate_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                  std::vector<adnl::AdnlNodeIdShort> nodes, std::vector<PublicKeyHash> root_public_keys,
                                  OverlayMemberCertificate certificate, std::unique_ptr<Callback> callback,
                                  OverlayPrivacyRules rules, td::string scope, OverlayOptions opts) override {
    auto noted = note(local_id, opts.owner_number_, std::move(callback));
    OverlayManager::create_semiprivate_overlay(local_id, std::move(overlay_id), std::move(nodes),
                                               std::move(root_public_keys), std::move(certificate), std::move(noted),
                                               std::move(rules), std::move(scope), std::move(opts));
  }
  void delete_numbered_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                               td::uint64 owner_number) override {
    ++deletes;
    OverlayManager::delete_numbered_overlay(local_id, overlay_id, owner_number);
  }
  std::vector<Created> creates;
  std::size_t deletes = 0;

 private:
  std::unique_ptr<Callback> note(adnl::AdnlNodeIdShort local_id, td::uint64 owner, std::unique_ptr<Callback> callback) {
    creates.push_back(Created{local_id, owner});
    return std::make_unique<Tap>(creates.back().received, std::move(callback));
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
  Fixture()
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
                                                        dht_.get());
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
                                transport_keys(), OverlayMemberCertificate{}, std::make_unique<Overlays::Callback>(),
                                rules(), "test", options(owner));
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
  void drop_shard(std::size_t shard) {
    scheduler_.run_in_context([&] { shards_.at(shard).reset(); });
    settle();
  }

  // The same for the actor of the masterchain's internal overlay.
  std::size_t add_internal(td::uint64 owner, std::size_t node = kLocal) {
    scheduler_.run_in_context([&] {
      internal_.push_back(td::actor::create_actor<FullNodeFastSyncOverlay>(
          "internal", id(node), ShardIdFull{masterchainId}, kZeroStateFileHash, transport_keys(), ids_,
          OverlayMemberCertificate{}, false, false, true, 1.0, keyring_.get(), adnl_.get(), manager_.get(),
          validator_manager_.get(), td::actor::ActorId<FullNode>{}, 65535, owner,
          make_full_node_rate_limiter(full_node_rate_limits(1.0, k_default_ratelimit_global, k_default_ratelimit_heavy,
                                                            k_default_ratelimit_medium)),
          std::make_shared<RefusalAnswerBudget>(), std::set<adnl::AdnlNodeIdShort>{},
          ArchiveBudget<adnl::AdnlNodeIdShort>{}, std::make_shared<std::atomic<size_t>>(0)));
    });
    settle();
    return creates().size() - 1;
  }
  void recreate_internal_overlay(std::size_t index) {
    // The same members and the same size again would leave the overlay as it is.
    max_user_message_size_--;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(internal_.at(index), &FullNodeFastSyncOverlay::set_validators, transport_keys(), ids_,
                              max_user_message_size_);
    });
    settle();
  }
  void drop_internal(std::size_t index) {
    scheduler_.run_in_context([&] { internal_.at(index).reset(); });
    settle();
  }

  // The identity appears, and the actors that wait for it look again.
  void add_late_identity() {
    scheduler_.run_in_context([&] { add_identity(late_key_); });
    settle();
    td::Time::jump_in_future(td::Time::now() + 31.0);
    settle();
  }

  void start_node() {
    bool started = false;
    scheduler_.run_in_context([&] {
      node_ = td::actor::create_actor<FullNodeImpl>(
          "full node", id(kLocal), kZeroStateFileHash, FullNodeOptions{}, keyring_.get(), adnl_.get(), dht_.get(),
          manager_.get(), validator_manager_.get(), td::actor::ActorId<adnl::AdnlExtClient>{}, directory_,
          td::PromiseCreator::lambda([&started](td::Result<td::Unit> result) {
            result.ensure();
            started = true;
          }));
    });
    settle();
    CHECK(started);
  }
  static td::Ref<MasterchainState> genesis() {
    auto file =
        td::read_file((std::filesystem::path(__FILE__).parent_path() / "pq-native/data/c04-pq-genesis.boc").string());
    auto root = vm::std_boc_deserialize(file.move_as_ok()).move_as_ok();
    const BlockIdExt id{masterchainId, shardIdAll, 0, root->get_hash().bits(), FileHash::zero()};
    return MasterchainStateQ::fetch(id, td::BufferSlice{}, root).move_as_ok();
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
  void node_shards(std::set<ShardIdFull> shards) {
    scheduler_.run_in_context(
        [&] { td::actor::send_closure(node_, &FullNodeImpl::on_new_masterchain_block, genesis(), std::move(shards)); });
    settle();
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

  static OverlayIdShort public_overlay_id() {
    return named_by(create_hash_tl_object<tos_api::tosNode_shardPublicOverlayId>(
        masterchainId, static_cast<td::int64>(shardIdAll), kZeroStateFileHash));
  }
  static OverlayIdShort internal_overlay_id() {
    return named_by(create_hash_tl_object<tos_api::tosNode_fastSyncOverlayId>(
        kZeroStateFileHash, create_tl_shard_id(ShardIdFull{masterchainId})));
  }

 private:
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
  std::vector<td::actor::ActorOwn<FullNodeShard>> shards_;
  std::vector<td::actor::ActorOwn<FullNodeFastSyncOverlay>> internal_;
  td::uint32 max_user_message_size_ = 65535;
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
  ASSERT_EQ(2u, g.creates().size());
  ASSERT_TRUE(g.only_works(Fixture::internal_overlay_id(), 1));
  const auto last = g.add_internal(2);
  g.recreate_internal_overlay(0);
  ASSERT_TRUE(g.only_works(Fixture::internal_overlay_id(), last));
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
