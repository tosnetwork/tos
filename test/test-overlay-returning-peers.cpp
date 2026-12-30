// How an overlay treats a member that was away: when it is taken for dead, what is given back then, how soon it is
// found again, and that every member that is alive is offered parts of the broadcasts. The overlay is the production
// one with its periodic work, the transport is a stand-in in which a member answers or does not.

#include <algorithm>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "adnl/adnl.h"
#include "dht/dht.hpp"
#include "keyring/keyring.h"
#include "overlay/overlay-manager.h"
#include "overlay/overlay.hpp"
#include "td/utils/crypto.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "test/plumtree/scheduler.h"
#include "test/plumtree/transport.h"
#include "tl-utils/tl-utils.hpp"

namespace tos::overlay {

namespace {

struct Network {
  std::set<adnl::AdnlNodeIdShort> answering;
  // What a peer says of itself in an exchange of peers.
  std::map<adnl::AdnlNodeIdShort, OverlayNode> describes_itself;
  std::map<adnl::AdnlNodeIdShort, size_t> asked;
  std::map<adnl::AdnlNodeIdShort, size_t> probed;
  std::map<adnl::AdnlNodeIdShort, size_t> offered;
  // Of these, the ones of the tree for small broadcasts.
  std::map<adnl::AdnlNodeIdShort, size_t> offered_small;
  // Small broadcasts that were sent whole and without a question.
  std::map<adnl::AdnlNodeIdShort, size_t> sent;
};

class Transport : public OverlayManager {
 public:
  Transport(std::shared_ptr<Network> network, td::actor::ActorId<adnl::AdnlSenderEx> sender)
      : OverlayManager("", {}, {}, sender, {}), network_(std::move(network)) {
  }
  void start_up() override {
  }
  void send_query(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort, OverlayIdShort, std::string name,
                  td::Promise<td::BufferSlice> promise, td::Timestamp, td::BufferSlice, td::uint64) override {
    network_->asked[dst]++;
    network_->probed[dst] += name == "overlay peer probe";
    if (!network_->answering.contains(dst)) {
      promise.set_error(td::Status::Error(ErrorCode::timeout, "no answer"));
      return;
    }
    if (name == "overlay getRandomPeers") {
      promise.set_value(description(dst));
    } else {
      promise.set_value(create_serialize_tl_object<tos_api::overlay_pong>());
    }
  }
  void send_message(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort, OverlayIdShort, td::BufferSlice data) override {
    if (auto offer = fetch_tl_object<tos_api::overlay_broadcastPlumtreeIHave>(data, true); offer.is_ok()) {
      ++network_->offered[dst];
      network_->offered_small[dst] += offer.ok()->tree_index_ == 0;
    }
    network_->sent[dst] += fetch_tl_object<tos_api::overlay_broadcastPlumtreeSimple>(data, true).is_ok();
  }

  td::BufferSlice description(adnl::AdnlNodeIdShort id) {
    std::vector<tl_object_ptr<tos_api::overlay_node>> nodes;
    if (auto it = network_->describes_itself.find(id); it != network_->describes_itself.end()) {
      nodes.push_back(it->second.tl());
    }
    return create_serialize_tl_object<tos_api::overlay_nodes>(std::move(nodes));
  }

 private:
  std::shared_ptr<Network> network_;
};

// The production DHT in a node that knows no other one. Counts how often it is asked for a value.
class LonelyDht final : public dht::Dht {
 public:
  LonelyDht(adnl::AdnlNodeIdShort id, td::actor::ActorId<keyring::Keyring> keyring, td::actor::ActorId<adnl::Adnl> adnl)
      : id_(id), member_(dht::DhtMember::create(id, "", keyring, adnl, -1, 3, 3, /* client_only = */ true)) {
  }
  size_t lookups = 0;

  adnl::AdnlNodeIdShort get_id() const override {
    return id_;
  }
  void set_value(dht::DhtValue value, td::Promise<td::Unit> promise) override {
    td::actor::send_closure(member_, &dht::Dht::set_value, std::move(value), std::move(promise));
  }
  void get_value(dht::DhtKey key, td::Promise<dht::DhtValue> promise) override {
    td::actor::send_closure(member_, &dht::Dht::get_value, std::move(key), std::move(promise));
  }
  void get_value_many(dht::DhtKey key, std::function<void(dht::DhtValue)> callback,
                      td::Promise<td::Unit> promise) override {
    lookups++;
    td::actor::send_closure(member_, &dht::Dht::get_value_many, std::move(key), std::move(callback),
                            std::move(promise));
  }
  void register_reverse_connection(adnl::AdnlNodeIdFull, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("not used in this test"));
  }
  void request_reverse_ping(adnl::AdnlNode, adnl::AdnlNodeIdShort, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("not used in this test"));
  }
  void dump(td::StringBuilder &) const override {
  }

 private:
  adnl::AdnlNodeIdShort id_;
  td::actor::ActorOwn<dht::DhtMember> member_;
};

}  // namespace

class OverlayImplPeerCleanupTest : public OverlayImpl {
 public:
  using OverlayImpl::OverlayImpl;
  // The periodic work is done when the test says so.
  void start_up() override {
  }
  void alarm() override {
  }
  void periodic_work() {
    // There is no database here, and a DHT only if the test has one.
    if (dht_node_.empty()) {
      next_dht_query_ = td::Timestamp::never();
    }
    update_db_at_ = td::Timestamp::in(60.0);
    OverlayImpl::alarm();
    alarm_timestamp() = td::Timestamp::never();
  }
  void use_dht(td::actor::ActorId<dht::Dht> dht) {
    dht_node_ = dht;
  }
  void admit(OverlayNode node, td::uint32 ipv4 = 1) {
    add_peer(std::move(node), /* verified = */ true, /* checked_signature = */ false, ipv4);
  }
  void hear_of(OverlayNode node) {
    add_peer(std::move(node), /* verified = */ false);
  }
  std::vector<adnl::AdnlNodeIdShort> draw(td::uint32 count) {
    return get_random_alive_peers(count);
  }
  bool is_known(adnl::AdnlNodeIdShort id) {
    return peer_list_.peers_.exists(id);
  }
  bool is_alive(adnl::AdnlNodeIdShort id) {
    auto *peer = peer_list_.peers_.get(id);
    return peer && peer->is_alive();
  }
  size_t peers() {
    return peer_list_.peers_.size();
  }
  size_t living() {
    size_t count = 0;
    iterate_all_peers(
        [&](const adnl::AdnlNodeIdShort &id, OverlayPeer &peer) { count += peer.is_alive() && id != local_id_; });
    return count;
  }
  // How soon the DHT is asked again, if that is to be done often while there is nobody.
  double next_dht_query_in() {
    frequent_dht_lookup_ = true;
    next_dht_store_query_ = td::Timestamp::never();
    finish_dht_query();
    return next_dht_query_.in();
  }
  // As one that has asked for a small broadcast.
  void make_eager(adnl::AdnlNodeIdShort id) {
    broadcasts_plumtree_.add_peer_state_for_test(id);
  }
  bool is_eager(adnl::AdnlNodeIdShort id) {
    return broadcasts_plumtree_.is_eager_peer(id);
  }
  size_t neighbours_listed() {
    return peer_list_.neighbours_.size();
  }
  bool is_listed_as_neighbour(adnl::AdnlNodeIdShort id) {
    auto &list = peer_list_.neighbours_;
    return std::find(list.begin(), list.end(), id) != list.end();
  }
  size_t admitted_at(td::uint32 ipv4) {
    auto it = peer_list_.admitted_per_ipv4_.find(ipv4);
    return it == peer_list_.admitted_per_ipv4_.end() ? 0 : it->second;
  }
};

namespace {
using TestOverlay = OverlayImplPeerCleanupTest;

// A node in an overlay with named members, which receive broadcasts here, and with listed relays.
class Fixture {
 public:
  Fixture(OverlayType type, size_t members, size_t listed)
      : directory_(td::mkdtemp(td::get_temporary_dir(), "overlay-returning-peers").move_as_ok())
      , scheduler_({0}, true) {
    OverlayIdFull full{td::BufferSlice{"returning-peers"}};
    id_ = full.compute_short_id();
    for (size_t i = 0; i < members; i++) {
      this->members.emplace_back(PrivateKey{privkeys::Ed25519::random()}.compute_short_id());
      network->answering.insert(this->members.back());
    }
    OverlayOptions options;
    options.enable_plumtree_broadcast_ = true;
    options.is_original_sender_ = true;
    options.probe_node_capabilities_ = false;
    for (size_t i = 0; i < listed; i++) {
      relays.emplace_back(privkeys::Ed25519::random());
      if (type == OverlayType::Semiprivate) {
        options.authorized_semiprivate_nodes_.insert(relay(i));
      }
    }
    scheduler_.run_in_context([&] {
      keyring_ = keyring::Keyring::create(directory_);
      adnl_ = adnl::Adnl::create(directory_, keyring_.get());
      const PrivateKey key{privkeys::Ed25519::random()};
      own_ = key.compute_short_id();
      auto named = this->members;
      if (type != OverlayType::Public) {
        named.emplace_back(own_);
      }
      td::actor::send_closure(keyring_, &keyring::Keyring::add_key, key, true, [](td::Result<> R) { R.ensure(); });
      td::actor::send_closure(adnl_, &adnl::Adnl::add_id, adnl::AdnlNodeIdFull{key.compute_public_key()},
                              adnl::AdnlAddressList{}, td::uint8{0});
      sender_ = td::actor::create_actor<plumtree_sim::SimulatedSender>("sender",
                                                                       std::make_shared<plumtree_sim::SimNetwork>());
      transport_ = td::actor::create_actor<Transport>("transport", network, sender_.get());
      OverlayPrivacyRules rules{
          Overlays::max_fec_broadcast_size(), CertificateFlags::AllowFec, {{own_, Overlays::max_fec_broadcast_size()}}};
      overlay_ = td::actor::create_actor<TestOverlay>(
          "overlay", keyring_.get(), adnl_.get(), sender_.get(), transport_.get(), td::actor::ActorId<dht::Dht>{},
          adnl::AdnlNodeIdShort{own_}, std::move(full), type, std::move(named), std::make_unique<Overlays::Callback>(),
          std::move(rules), "returning-peers", std::move(options));
    });
    settle();
  }
  ~Fixture() {
    plumtree_sim::drain_scheduler(scheduler_);
    scheduler_.run_in_context([&] {
      overlay_.reset();
      dht_.reset();
      transport_.reset();
      sender_.reset();
      adnl_.reset();
      keyring_.reset();
    });
    settle();
    scheduler_.stop();
    td::rmrf(directory_).ignore();
  }

  adnl::AdnlNodeIdShort own() const {
    return adnl::AdnlNodeIdShort{own_};
  }
  adnl::AdnlNodeIdShort relay(size_t i) const {
    return adnl::AdnlNodeIdShort{relays[i].compute_short_id()};
  }
  OverlayNode node_of(const PrivateKey &key) const {
    OverlayNode node{adnl::AdnlNodeIdFull{key.compute_public_key()}, id_, 0,
                     static_cast<td::int32>(td::Clocks::system()), td::Slice{}};
    node.update_signature(key.create_decryptor().move_as_ok()->sign(node.to_sign().as_slice()).move_as_ok());
    return node;
  }
  void comes_up(size_t i) {
    network->answering.insert(relay(i));
    network->describes_itself.insert_or_assign(relay(i), node_of(relays[i]));
  }
  void settle() {
    plumtree_sim::pump_scheduler(scheduler_, 64);
  }
  template <class F>
  auto look(F function) {
    std::optional<decltype(function(overlay_.get_actor_unsafe()))> result;
    scheduler_.run_in_context(
        [&] { td::actor::send_lambda(overlay_.get(), [&] { result = function(overlay_.get_actor_unsafe()); }); });
    settle();
    return std::move(*result);
  }
  // All of the listed nodes are peers, each at an address of its own.
  void all_are_peers() {
    for (size_t i = 0; i < relays.size(); i++) {
      comes_up(i);
      look([&](TestOverlay &overlay) {
        return overlay.admit(node_of(relays[i]), static_cast<td::uint32>(i + 1)), true;
      });
    }
    ASSERT_EQ(relays.size(), living() - members.size());
  }
  // The first so many peers miss three queries, and nobody else answers meanwhile.
  void fail_all(size_t count) {
    td::Time::jump_in_future(td::Time::now() + 20.0);
    look([&](TestOverlay &overlay) {
      for (int misses = 0; misses < 3; misses++) {
        for (size_t i = 0; i < count; i++) {
          overlay.on_ping_result(relay(i), false);
        }
      }
      return true;
    });
    ASSERT_EQ(0u, living());
  }
  void with_lonely_dht() {
    scheduler_.run_in_context([&] {
      dht_ = td::actor::create_actor<LonelyDht>("dht", own(), keyring_.get(), adnl_.get());
      td::actor::send_closure(overlay_, &TestOverlay::use_dht, dht_.get());
    });
    settle();
  }
  size_t dht_lookups() {
    settle();
    return dht_.get_actor_unsafe().lookups;
  }
  size_t living() {
    return look([](TestOverlay &overlay) { return overlay.living(); });
  }
  size_t peers() {
    return look([](TestOverlay &overlay) { return overlay.peers(); });
  }
  void seconds(size_t count) {
    for (size_t i = 0; i < count; i++) {
      second();
    }
  }
  bool is_alive(adnl::AdnlNodeIdShort id) {
    return look([&](TestOverlay &overlay) { return overlay.is_alive(id); });
  }
  // One second passes.
  void second() {
    td::Time::jump_in_future(td::Time::now() + 1.0);
    scheduler_.run_in_context([&] { td::actor::send_closure(overlay_, &TestOverlay::periodic_work); });
    settle();
  }
  // What the overlay is asked by a member that looks for peers.
  std::set<adnl::AdnlNodeIdShort> asks_us(adnl::AdnlNodeIdShort id) {
    bool answered = false;
    std::set<adnl::AdnlNodeIdShort> told;
    scheduler_.run_in_context([&] {
      auto mine = fetch_tl_object<tos_api::overlay_nodes>(transport_.get_actor_unsafe().description(id), true);
      td::actor::send_closure(overlay_, &TestOverlay::receive_query, id,
                              create_serialize_tl_object<tos_api::overlay_getRandomPeers>(mine.move_as_ok()),
                              td::Promise<adnl::AdnlQueryAnswer>{[&](td::Result<adnl::AdnlQueryAnswer> R) {
                                answered = R.is_ok();
                                auto nodes =
                                    fetch_tl_object<tos_api::overlay_nodes>(R.move_as_ok().data, true).move_as_ok();
                                for (auto &node : nodes->nodes_) {
                                  told.insert(OverlayNode::create(node).move_as_ok().adnl_id_short());
                                }
                              }});
    });
    settle();
    ASSERT_TRUE(answered);
    return told;
  }
  // How many seconds it takes until the condition holds.
  size_t seconds_until(
      size_t at_most, const std::function<bool()> &condition, const std::function<void()> &each_second = [] {}) {
    for (size_t passed = 0; passed < at_most; passed++) {
      if (condition()) {
        return passed;
      }
      second();
      each_second();
    }
    LOG_CHECK(condition()) << "not after " << at_most << " seconds";
    return at_most;
  }
  void broadcast_small(char fill) {
    scheduler_.run_in_context([&] {
      td::BufferSlice data(100);
      data.as_slice().fill(fill);
      const auto id = td::sha256_bits256(data.as_slice());
      td::actor::send_closure(overlay_, &TestOverlay::send_broadcast_plumtree, own_, 0, id, std::move(data));
    });
    settle();
  }
  void broadcast(char fill) {
    scheduler_.run_in_context([&] {
      td::BufferSlice data(20000);
      data.as_slice().fill(fill);
      td::actor::send_closure(overlay_, &TestOverlay::send_broadcast_plumtree_fec, own_, 0, std::move(data));
    });
    settle();
  }

  std::shared_ptr<Network> network = std::make_shared<Network>();
  std::vector<adnl::AdnlNodeIdShort> members;
  std::vector<PrivateKey> relays;

 private:
  std::string directory_;
  td::actor::Scheduler scheduler_;
  OverlayIdShort id_;
  PublicKeyHash own_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::Adnl> adnl_;
  td::actor::ActorOwn<plumtree_sim::SimulatedSender> sender_;
  td::actor::ActorOwn<Transport> transport_;
  td::actor::ActorOwn<LonelyDht> dht_;
  td::actor::ActorOwn<TestOverlay> overlay_;
};

}  // namespace
}  // namespace tos::overlay

using namespace tos;
using namespace tos::overlay;

// A relay is away, misses the queries and is silent for more than fifteen seconds. It comes back, asks this node by
// itself ten times a second, and is a member that is alive again within ten seconds.
TEST(ReturningPeers, ARelayThatAsksUsIsAliveAgain) {
  Fixture f{OverlayType::Semiprivate, 12, 2};
  for (size_t i : {0, 1}) {
    f.comes_up(i);
    f.seconds_until(10, [&] { return f.is_alive(f.relay(i)); }, [&] { f.asks_us(f.relay(i)); });
  }
  f.network->answering.erase(f.relay(0));
  f.seconds_until(300, [&] { return !f.is_alive(f.relay(0)); });
  const bool was_kept = f.look([&](TestOverlay &overlay) { return overlay.is_known(f.relay(0)); });
  ASSERT_TRUE(f.is_alive(f.relay(1)));

  f.comes_up(0);
  const auto took = f.seconds_until(
      10, [&] { return f.is_alive(f.relay(0)); },
      [&] {
        for (int i = 0; i < 10; i++) {
          f.asks_us(f.relay(0));
        }
      });
  LOG(INFO) << "found again after " << took << " s";
  // While it was away, nothing was kept of it.
  ASSERT_TRUE(!was_kept);
}

// A member that is named in the member list, as validators are, stays in it while it is away. It is asked as often as
// the others, so that it is found again although it is the only one that was dead.
TEST(ReturningPeers, ANamedMemberIsFoundAgain) {
  Fixture f{OverlayType::Semiprivate, 12, 0};
  const auto away = f.members[3];
  f.network->answering.erase(away);
  f.seconds_until(300, [&] { return !f.is_alive(away); });
  ASSERT_TRUE(f.look([&](TestOverlay &overlay) { return overlay.is_known(away); }));
  ASSERT_TRUE(!f.look([&](TestOverlay &overlay) { return overlay.is_listed_as_neighbour(away); }));
  // What a dead one costs: its share of one query in a second.
  const auto before = f.network->asked[away];
  for (int i = 0; i < 600; i++) {
    f.second();
  }
  const auto asked = f.network->asked[away] - before;
  LOG_CHECK(asked > 20 && asked < 100) << asked;
  f.network->answering.insert(away);
  const auto took = f.seconds_until(300, [&] { return f.is_alive(away); });
  LOG(INFO) << "found again after " << took << " s";
}

// A relay that is away and of which others still speak all the time is probed, but not without a limit, and never
// becomes a member by that.
TEST(ReturningPeers, OneThatIsAwayIsNotProbedWithoutLimit) {
  Fixture f{OverlayType::Semiprivate, 12, 1};
  const auto node = f.node_of(f.relays[0]);
  const auto peers = f.look([](TestOverlay &overlay) { return overlay.peers(); });
  for (int i = 0; i < 120; i++) {
    f.second();
    for (int j = 0; j < 10; j++) {
      f.look([&](TestOverlay &overlay) { return overlay.hear_of(node.clone()), true; });
    }
  }
  // Sixty probes in a minute, for all peers together, each of three queries.
  const auto probed = f.network->probed[f.relay(0)];
  LOG_CHECK(probed > 0 && probed <= 3 * 3 * 60) << probed;
  ASSERT_EQ(peers, f.look([](TestOverlay &overlay) { return overlay.peers(); }));
}

// A public peer that is dead gives back its place at its address, once.
TEST(ReturningPeers, ADeadPublicPeerGivesItsPlaceBackOnce) {
  Fixture f{OverlayType::Public, 0, 2};
  f.look([&](TestOverlay &overlay) {
    for (auto &key : f.relays) {
      overlay.admit(f.node_of(key));
    }
    return true;
  });
  ASSERT_EQ(2u, f.look([](TestOverlay &overlay) { return overlay.admitted_at(1); }));
  td::Time::jump_in_future(td::Time::now() + 20.0);
  f.look([&](TestOverlay &overlay) {
    for (int i = 0; i < 6; i++) {
      overlay.on_ping_result(f.relay(1), true);
      overlay.on_ping_result(f.relay(0), false);
      ASSERT_EQ(i < 2 ? 2u : 1u, overlay.admitted_at(1));
      ASSERT_EQ(i < 2 ? 2u : 1u, overlay.peers());
      ASSERT_EQ(overlay.peers(), overlay.neighbours_listed());
    }
    overlay.forget_peer(f.relay(0));
    ASSERT_EQ(1u, overlay.admitted_at(1));
    overlay.admit(f.node_of(f.relays[0]));
    ASSERT_EQ(2u, overlay.admitted_at(1));
    return true;
  });
  ASSERT_TRUE(f.is_alive(f.relay(0)));
}

// In a small overlay nobody is left out by chance: as long as there is room, each draw has every living peer. With one
// more than there is room for, all have the same share.
TEST(ReturningPeers, ADrawHasAllOfAFewPeers) {
  constexpr size_t kDraws = 5000;
  for (size_t members : {5, 6}) {
    Fixture f{OverlayType::Semiprivate, members, 0};
    std::map<adnl::AdnlNodeIdShort, size_t> drawn;
    f.look([&](TestOverlay &overlay) {
      for (size_t i = 0; i < kDraws; i++) {
        auto ids = overlay.draw(5);
        LOG_CHECK(ids.size() == 5) << "draw " << i << " has " << ids.size() << " of " << members;
        for (auto id : ids) {
          drawn[id]++;
        }
      }
      return true;
    });
    ASSERT_EQ(members, drawn.size());
    for (auto [id, count] : drawn) {
      const auto share = kDraws * 5 / members;
      LOG_CHECK(count > share - 250 && count < share + 250) << id << " was drawn " << count << " times";
    }
  }
}

// Of the members that are alive and receive, each is offered parts within a few broadcasts, however many there are.
TEST(ReturningPeers, EveryLivingMemberIsOfferedParts) {
  Fixture f{OverlayType::Semiprivate, 40, 0};
  for (char fill : {'a', 'b', 'c', 'd'}) {
    f.broadcast(fill);
  }
  size_t offers = 0;
  for (auto id : f.members) {
    LOG_CHECK(f.network->offered[id] > 0) << id << " was offered nothing";
    offers += f.network->offered[id];
  }
  // Five for each of the 45 parts at most, as before.
  LOG_CHECK(offers > 4 * 45 * 4 && offers <= 4 * 45 * 5) << offers;
}

// This node itself is cut off from everybody for a minute. Nobody answers it then, which says nothing about the others:
// it keeps them, asks on, and has them again without anybody who tells it of them.
TEST(ReturningPeers, ANodeThatWasCutOffFindsItsPeersAgain) {
  for (auto type : {OverlayType::Public, OverlayType::Semiprivate}) {
    for (size_t others : {1, 2, 8}) {
      Fixture f{type, 0, others};
      f.all_are_peers();
      f.seconds(30);
      ASSERT_EQ(others, f.living());
      // It still reaches itself, and is in its own list where the members are named.
      const auto answering = std::exchange(f.network->answering, {f.own()});
      f.seconds(60);
      ASSERT_EQ(0u, f.living());
      f.network->answering = answering;
      // One is asked in a second, drawn by chance, and that may be this node itself.
      const auto first = f.seconds_until(30, [&] { return f.living() > 0; });
      const auto all = f.seconds_until(300, [&] { return f.living() == others; });
      LOG(INFO) << others << " peers, the first after " << first << " s, all after " << all << " s";
      // They are drawn for the broadcasts by chance too.
      f.seconds_until(30, [&] {
        return f.look([&](TestOverlay &overlay) {
          size_t listed = 0;
          for (size_t i = 0; i < others; i++) {
            listed += overlay.is_listed_as_neighbour(f.relay(i));
          }
          return listed == others;
        });
      });
    }
  }
}

// Those that are still away when others answer again are gone as before, but not by the first query that fails: the way
// to them may open a little later.
TEST(ReturningPeers, OneThatStaysAwayLongerThanTheOthersIsDeleted) {
  Fixture f{OverlayType::Public, 0, 4};
  f.all_are_peers();
  f.seconds(30);
  const auto away = f.relay(0);
  const auto answering = std::exchange(f.network->answering, {});
  f.seconds(60);
  f.look([&](TestOverlay &overlay) {
    overlay.on_ping_result(f.relay(1), true);
    overlay.on_ping_result(away, false);
    ASSERT_TRUE(overlay.is_known(away));
    // As long as nobody answers in between, more of them say no more.
    for (int i = 0; i < 10; i++) {
      overlay.on_ping_result(away, false);
    }
    ASSERT_TRUE(overlay.is_known(away));
    return true;
  });
  f.network->answering = answering;
  f.network->answering.erase(away);
  f.seconds_until(300, [&] { return f.peers() == 3 && f.living() == 3; });
  ASSERT_EQ(0u, f.look([](TestOverlay &overlay) { return overlay.admitted_at(1); }));
}

// Peers that never answer again fill neither the list nor an address beyond the limits, and have to go as soon as
// somebody answers.
TEST(ReturningPeers, SilentPeersKeepToTheLimits) {
  constexpr size_t kSilent = 330, kAtOneAddress = 10, kMost = 300;
  Fixture f{OverlayType::Public, 0, kSilent + 1};
  const auto admit = [&](size_t i, td::uint32 ipv4) {
    f.look([&](TestOverlay &overlay) { return overlay.admit(f.node_of(f.relays[i]), ipv4), true; });
  };
  for (size_t i = 0; i < kAtOneAddress; i++) {
    admit(i, 1);
  }
  f.seconds(120);
  ASSERT_EQ(0u, f.living());
  ASSERT_EQ(kAtOneAddress, f.peers());
  admit(kAtOneAddress, 1);
  ASSERT_EQ(kAtOneAddress, f.peers());
  for (size_t i = kAtOneAddress; i < kSilent; i++) {
    admit(i, static_cast<td::uint32>(2 + i / kAtOneAddress));
    ASSERT_TRUE(f.peers() <= kMost);
  }
  ASSERT_EQ(kMost, f.peers());
  for (size_t tries = 0; !f.look([&](TestOverlay &overlay) { return overlay.is_known(f.relay(kSilent)); }); tries++) {
    ASSERT_TRUE(tries < 10);
    f.comes_up(kSilent);
    admit(kSilent, 1000);
  }
  const auto took = f.seconds_until(3000, [&] { return f.peers() == 1; });
  LOG(INFO) << "all silent ones are gone after " << took << " s";
  ASSERT_TRUE(f.is_alive(f.relay(kSilent)));
}

// A list full of peers that get broadcasts unasked, which are not deleted to make room, takes nobody else in.
TEST(ReturningPeers, AFullListOfEagerPeersKeepsToTheLimit) {
  constexpr size_t kMost = 300, kTrials = 20;
  constexpr td::uint32 kNewcomersAddress = 1000;
  Fixture f{OverlayType::Public, 0, kMost + kTrials};
  f.look([&](TestOverlay &overlay) {
    for (size_t i = 0; i < kMost; i++) {
      overlay.admit(f.node_of(f.relays[i]), static_cast<td::uint32>(1 + i / 10));
      overlay.make_eager(f.relay(i));
    }
    return true;
  });
  ASSERT_EQ(kMost, f.peers());
  size_t over = 0, charged = 0, listed = 0;
  for (size_t i = kMost; i < kMost + kTrials; i++) {
    f.look([&](TestOverlay &overlay) {
      overlay.admit(f.node_of(f.relays[i]), kNewcomersAddress);
      over += overlay.peers() > kMost;
      charged += overlay.admitted_at(kNewcomersAddress);
      listed += overlay.is_listed_as_neighbour(f.relay(i));
      overlay.forget_peer(f.relay(i));
      return true;
    });
  }
  LOG_CHECK(over == 0 && charged == 0 && listed == 0)
      << over << " of " << kTrials << " above the limit, " << charged << " charged, " << listed << " listed";
  f.look([&](TestOverlay &overlay) {
    for (size_t i = 0; i < kMost; i++) {
      ASSERT_TRUE(overlay.is_known(f.relay(i)));
    }
    // One place is enough for the next one.
    overlay.forget_peer(f.relay(0));
    overlay.admit(f.node_of(f.relays[kMost]), kNewcomersAddress);
    ASSERT_TRUE(overlay.is_known(f.relay(kMost)));
    ASSERT_EQ(kMost, overlay.peers());
    ASSERT_EQ(1u, overlay.admitted_at(kNewcomersAddress));
    return true;
  });
}

// Dead peers that are kept are no reason to ask the DHT less often.
TEST(ReturningPeers, OnlyLivingPeersMakeTheDhtWait) {
  Fixture f{OverlayType::Public, 0, 2};
  const auto next = [&] { return f.look([](TestOverlay &overlay) { return overlay.next_dht_query_in(); }); };
  ASSERT_TRUE(next() < 11);
  f.all_are_peers();
  ASSERT_TRUE(next() > 50);
  f.network->answering.clear();
  f.seconds(60);
  ASSERT_EQ(2u, f.peers());
  ASSERT_TRUE(next() < 11);
}

// When no node of the DHT has answered for some minutes, there is none left to store this node's description at. The
// overlay goes on asking all the same. It would never find a peer again if it stopped.
TEST(ReturningPeers, ADhtWithoutNodesIsAskedAgain) {
  Fixture f{OverlayType::Public, 0, 0};
  f.with_lonely_dht();
  f.seconds(10);
  ASSERT_EQ(1u, f.dht_lookups());
  f.seconds(310);
  // One in 60 to 100 seconds.
  const auto lookups = f.dht_lookups();
  LOG_CHECK(lookups >= 4 && lookups <= 7) << lookups;
}

// A dead peer that is kept gets no broadcasts: it leaves those that are sent them unasked, and does not use up how often
// one may be sent, so that a living one is offered it, and gets the next ones once it has asked.
TEST(ReturningPeers, DeadPeersAreNotSentBroadcasts) {
  constexpr size_t kDead = 12;
  Fixture f{OverlayType::Public, 0, kDead + 1};
  f.look([&](TestOverlay &overlay) {
    for (size_t i = 0; i < kDead; i++) {
      overlay.admit(f.node_of(f.relays[i]), static_cast<td::uint32>(i + 1));
      overlay.make_eager(f.relay(i));
    }
    return true;
  });
  f.broadcast_small('a');
  size_t before = 0;
  for (size_t i = 0; i < kDead; i++) {
    before += f.network->sent[f.relay(i)];
  }
  ASSERT_TRUE(before > 0);
  f.fail_all(kDead);
  ASSERT_EQ(kDead, f.peers());
  f.network->sent.clear();
  const auto living = f.relay(kDead);
  f.comes_up(kDead);
  f.look([&](TestOverlay &overlay) { return overlay.admit(f.node_of(f.relays[kDead]), 1000), true; });
  f.broadcast_small('b');
  ASSERT_TRUE(f.network->offered_small[living] > 0);
  f.look([&](TestOverlay &overlay) { return overlay.make_eager(living), true; });
  f.broadcast_small('c');
  ASSERT_TRUE(f.network->sent[living] > 0);
  for (size_t i = 0; i < kDead; i++) {
    ASSERT_EQ(0u, f.network->sent[f.relay(i)]);
    ASSERT_TRUE(!f.look([&](TestOverlay &overlay) { return overlay.is_eager(f.relay(i)); }));
  }
}

// One living peer among many dead ones is found by everything that looks for living peers, all the time until the dead
// ones are gone, and one that answers again gets broadcasts at once.
TEST(ReturningPeers, ALivingPeerAmongManyDeadOnesIsFound) {
  constexpr size_t kDead = 299;
  Fixture f{OverlayType::Public, 0, kDead + 1};
  f.look([&](TestOverlay &overlay) {
    for (size_t i = 0; i < kDead; i++) {
      overlay.admit(f.node_of(f.relays[i]), static_cast<td::uint32>(1 + i / 10));
    }
    return true;
  });
  f.fail_all(kDead);
  const auto living = f.relay(kDead);
  f.comes_up(kDead);
  f.look([&](TestOverlay &overlay) { return overlay.admit(f.node_of(f.relays[kDead]), 1000), true; });
  ASSERT_EQ(kDead + 1, f.peers());
  ASSERT_EQ(1u, f.living());
  size_t parts = 0;
  for (char fill = 'a'; fill < 'k'; fill++) {
    f.look([&](TestOverlay &overlay) {
      for (int i = 0; i < 100; i++) {
        ASSERT_TRUE(overlay.draw(5) == std::vector{living});
      }
      return true;
    });
    ASSERT_TRUE(f.asks_us(f.relay(0)).contains(living));
    const auto offered = f.network->offered[living];
    f.broadcast(fill);
    const auto now = f.network->offered[living] - offered;
    // Every part of every broadcast.
    parts = parts ? parts : now;
    ASSERT_EQ(parts, now);
    f.seconds(20);
  }
  LOG_CHECK(parts > 40) << parts;
  ASSERT_TRUE(f.peers() > kDead / 2);

  // One of the dead ones that are still kept answers.
  std::optional<adnl::AdnlNodeIdShort> again;
  for (size_t i = 0; i < kDead && !again; i++) {
    if (f.look([&](TestOverlay &overlay) { return overlay.is_known(f.relay(i)); })) {
      again = f.relay(i);
    }
  }
  ASSERT_TRUE(again.has_value());
  f.look([&](TestOverlay &overlay) {
    ASSERT_TRUE(overlay.is_known(*again) && !overlay.is_alive(*again));
    ASSERT_TRUE(!overlay.is_listed_as_neighbour(*again));
    overlay.on_ping_result(*again, true);
    ASSERT_TRUE(overlay.is_listed_as_neighbour(*again));
    return true;
  });
}
