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
#include <atomic>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include "auto/tl/tos_api.hpp"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "net/scripted-dht.h"
#include "td/utils/port/path.h"
#include "td/utils/port/sleep.h"
#include "td/utils/tests.h"
#include "tl-utils/tl-utils.hpp"
#include "validator-engine/transport-isolation.h"

#include "published-value.h"

namespace {

using tos::TransportIsolation;
using tos::TransportIsolationStatus;
using tos::TransportIsolationSwitch;
using tos::TransportParts;
using Part = TransportParts::Part;

// Remembers what it was asked, in order, and confirms nothing by itself.
class FakeParts final : public TransportParts {
 public:
  void set_quic(td::uint64 generation, tos::quic::QuicIpAllowlist allowlist) override {
    asked.push_back(PSTRING() << "quic " << generation << (allowlist.enabled ? " listed " : " all ")
                              << allowlist.ipv4.size());
  }
  void set_adnl(td::uint64 generation, bool enabled) override {
    asked.push_back(PSTRING() << "adnl " << generation << (enabled ? " on" : " off"));
  }
  void set_dht(td::uint64 generation, bool enabled) override {
    asked.push_back(PSTRING() << "dht " << generation << (enabled ? " on" : " off"));
  }
  void set_search(td::uint64 generation, bool allowed) override {
    asked.push_back(PSTRING() << "search " << generation << (allowed ? " on" : " off"));
  }
  void publish_addresses() override {
    asked.push_back("publish");
  }

  std::vector<std::string> asked;
};

struct SwitchTest {
  FakeParts parts;
  TransportIsolationSwitch isolation{parts};

  // How the request ended.
  std::shared_ptr<std::string> set(td::uint64 generation, bool enabled, std::set<td::uint32> ipv4 = {}) {
    auto done = std::make_shared<std::string>("waiting");
    isolation.set(
        TransportIsolation{.generation = generation, .enabled = enabled, .ipv4 = std::move(ipv4)},
        [done](td::Result<td::Unit> result) { *done = result.is_ok() ? "ok" : result.error().message().str(); });
    return done;
  }
  // As a node with neither QUIC servers nor native ports says it: the parts count as confirmed.
  std::string described() {
    return describe(TransportIsolationStatus{.generation = isolation.generation(),
                                             .enabled = isolation.enabled(),
                                             .quic_servers = {},
                                             .adnl_ports = {},
                                             .dht_enabled = isolation.dht_enabled(),
                                             .dht_confirmed_generation = isolation.confirmed_generation(Part::dht)});
  }
  std::vector<std::string> take_asked() {
    return std::exchange(parts.asked, {});
  }
  // One full turn, so that a test can start from the isolated state.
  void isolate(td::uint64 generation) {
    set(generation, true, {kPeer});
    for (auto part : {Part::quic, Part::dht, Part::adnl}) {
      isolation.confirmed(part, generation);
    }
    take_asked();
  }

  static constexpr td::uint32 kPeer = 0x0a000001;
};

using Asked = std::vector<std::string>;

TEST(TransportIsolationSwitch, StartsOpenAndAsksNothing) {
  SwitchTest test;
  ASSERT_TRUE(!test.isolation.enabled());
  ASSERT_TRUE(test.isolation.dht_enabled());
  ASSERT_TRUE(test.isolation.dht_setting().value());
  ASSERT_EQ(0u, test.isolation.generation());
  ASSERT_TRUE(test.take_asked().empty());
}

TEST(TransportIsolationSwitch, TurnsOnStepByStep) {
  SwitchTest test;
  auto done = test.set(1, true, {SwitchTest::kPeer});
  ASSERT_TRUE(test.take_asked() == (Asked{"search 1 off", "quic 1 listed 1"}));

  test.isolation.confirmed(Part::quic, 1);
  ASSERT_TRUE(test.take_asked() == (Asked{"dht 1 off"}));
  ASSERT_TRUE(test.isolation.dht_enabled());

  test.isolation.confirmed(Part::dht, 1);
  ASSERT_TRUE(!test.isolation.dht_enabled());
  ASSERT_TRUE(test.take_asked() == (Asked{"adnl 1 off"}));
  ASSERT_EQ("waiting", *done);

  test.isolation.confirmed(Part::adnl, 1);
  ASSERT_EQ("ok", *done);
  ASSERT_TRUE(test.take_asked().empty());
}

// A native port taken by another program keeps the node reachable over QUIC all the same.
TEST(TransportIsolationSwitch, TurnsOffWithoutWaitingForTheNativePorts) {
  SwitchTest test;
  test.isolate(1);
  auto done = test.set(2, false);
  ASSERT_TRUE(test.take_asked() == (Asked{"quic 2 all 0", "adnl 2 on"}));
  test.isolation.confirmed(Part::quic, 2);
  ASSERT_EQ("waiting", *done);
  ASSERT_TRUE(test.take_asked().empty());

  test.isolation.confirmed(Part::adnl, 2);
  ASSERT_TRUE(test.take_asked() == (Asked{"dht 2 on"}));
  ASSERT_EQ("waiting", *done);
  ASSERT_TRUE(!test.isolation.dht_enabled());
  test.isolation.confirmed(Part::dht, 2);
  ASSERT_TRUE(test.take_asked() == (Asked{"search 2 on", "publish"}));
  ASSERT_TRUE(test.isolation.dht_enabled());
  ASSERT_EQ("ok", *done);
}

TEST(TransportIsolationSwitch, OffIsCompleteOnlyWithQuic) {
  SwitchTest test;
  test.isolate(1);
  auto done = test.set(2, false);
  test.isolation.confirmed(Part::adnl, 2);
  test.isolation.confirmed(Part::dht, 2);
  ASSERT_EQ("waiting", *done);
  test.isolation.confirmed(Part::quic, 2);
  ASSERT_EQ("ok", *done);
}

// The late confirmations of an abandoned request must not advance the new one.
TEST(TransportIsolationSwitch, TurnsBackHalfway) {
  SwitchTest test;
  auto on = test.set(1, true, {SwitchTest::kPeer});
  test.isolation.confirmed(Part::quic, 1);
  test.take_asked();
  auto off = test.set(2, false);
  ASSERT_EQ(tos::kSupersededGeneration, *on);
  ASSERT_TRUE(test.take_asked() == (Asked{"quic 2 all 0", "adnl 2 on"}));

  for (auto part : {Part::quic, Part::dht, Part::adnl}) {
    test.isolation.confirmed(part, 1);
  }
  ASSERT_TRUE(test.take_asked().empty());
  ASSERT_EQ("waiting", *off);

  for (auto part : {Part::quic, Part::adnl}) {
    test.isolation.confirmed(part, 2);
  }
  // The DHT was never switched off, but nothing is searched or published until it has answered.
  ASSERT_TRUE(test.take_asked() == (Asked{"dht 2 on"}));
  ASSERT_EQ("waiting", *off);
  ASSERT_EQ("open, still outstanding: DHT", test.described());
  test.isolation.confirmed(Part::dht, 2);
  ASSERT_TRUE(test.take_asked() == (Asked{"search 2 on", "publish"}));
  ASSERT_EQ("ok", *off);
  ASSERT_TRUE(test.isolation.dht_enabled());
  ASSERT_EQ("open", test.described());

  // And from off to on.
  test.isolate(3);
  auto half_off = test.set(4, false);
  test.isolation.confirmed(Part::adnl, 4);
  auto on_again = test.set(5, true, {SwitchTest::kPeer});
  test.take_asked();
  ASSERT_EQ(tos::kSupersededGeneration, *half_off);
  test.isolation.confirmed(Part::dht, 4);
  ASSERT_TRUE(test.take_asked().empty());
  test.isolation.confirmed(Part::quic, 5);
  ASSERT_EQ("limited, still outstanding: DHT", test.described());
  for (auto part : {Part::dht, Part::adnl}) {
    test.isolation.confirmed(part, 5);
  }
  ASSERT_EQ("limited", test.described());
  ASSERT_EQ("ok", *on_again);
  ASSERT_TRUE(!test.isolation.dht_enabled());
}

TEST(TransportIsolationSwitch, NumbersDecide) {
  SwitchTest test;
  test.isolate(5);

  auto repeated = test.set(5, true, {SwitchTest::kPeer});
  ASSERT_EQ("ok", *repeated);
  test.take_asked();

  for (auto &other : {test.set(5, true, {SwitchTest::kPeer, 7}), test.set(5, false)}) {
    ASSERT_EQ(tos::kGenerationConflict, *other);
  }
  auto older = test.set(4, false);
  ASSERT_EQ(tos::kStaleGeneration, *older);
  ASSERT_TRUE(test.take_asked().empty());
  ASSERT_TRUE(test.isolation.enabled());

  // Another list is a new request for the state in force, and goes through every step.
  auto replaced = test.set(6, true, {7, 8});
  ASSERT_TRUE(test.take_asked() == (Asked{"search 6 off", "quic 6 listed 2"}));
  for (auto part : {Part::quic, Part::dht, Part::adnl}) {
    test.isolation.confirmed(part, 6);
  }
  ASSERT_EQ("ok", *replaced);
}

// Any message to or from a part may be lost. The owner repeats the request, which reaches the parts
// that have not confirmed it, and only them.
TEST(TransportIsolationSwitch, RepeatingARequestMakesUpForLostMessages) {
  SwitchTest test;
  test.isolate(1);
  auto first = test.set(2, false);
  ASSERT_TRUE(test.take_asked() == (Asked{"quic 2 all 0", "adnl 2 on"}));
  test.isolation.confirmed(Part::adnl, 2);
  test.take_asked();

  auto second = test.set(2, false);
  ASSERT_TRUE(test.take_asked() == (Asked{"quic 2 all 0", "dht 2 on"}));
  test.isolation.confirmed(Part::quic, 2);
  ASSERT_EQ("waiting", *first);
  ASSERT_TRUE(test.take_asked().empty());
  test.isolation.confirmed(Part::dht, 2);
  ASSERT_EQ("ok", *first);
  ASSERT_EQ("ok", *second);
  // A second confirmation, from the repeated request, changes nothing.
  test.take_asked();
  test.isolation.confirmed(Part::dht, 2);
  ASSERT_TRUE(test.take_asked().empty());
}

TEST(TransportIsolationSwitch, InvalidContentDoesNotUseUpTheNumber) {
  SwitchTest test;
  std::set<td::uint32> many;
  for (td::uint32 i = 0; i < TransportIsolationSwitch::MAX_ADDRESSES + 1; i++) {
    many.insert(SwitchTest::kPeer + i);
  }
  auto is_refused = [&](bool enabled, std::set<td::uint32> ipv4) {
    auto done = test.set(1, enabled, std::move(ipv4));
    return *done != "waiting" && test.isolation.generation() == 0 && !test.isolation.enabled() &&
           test.take_asked().empty();
  };
  ASSERT_TRUE(is_refused(true, {0u}));
  ASSERT_TRUE(is_refused(true, {0xffffffffu}));
  ASSERT_TRUE(is_refused(true, {0xe0000000u}));
  ASSERT_TRUE(is_refused(true, {SwitchTest::kPeer, 0xefffffffu}));
  ASSERT_TRUE(is_refused(true, many));
  ASSERT_TRUE(is_refused(false, {SwitchTest::kPeer}));

  many.erase(many.begin());
  ASSERT_EQ("waiting", *test.set(1, true, many));
  ASSERT_EQ(1u, test.isolation.generation());
}

// A DHT node created halfway starts in the state the others have been asked for.
TEST(TransportIsolationSwitch, ANewDhtNodeStartsLikeTheOthers) {
  SwitchTest test;
  test.set(1, true, {SwitchTest::kPeer});
  ASSERT_TRUE(test.isolation.dht_setting().value());
  test.isolation.confirmed(Part::quic, 1);
  ASSERT_TRUE(!test.isolation.dht_setting().value());
  ASSERT_EQ(1u, test.isolation.dht_setting().generation());
  test.set(2, false);
  ASSERT_TRUE(!test.isolation.dht_setting().value());
  test.isolation.confirmed(Part::adnl, 2);
  ASSERT_TRUE(test.isolation.dht_setting().value());
}

// Asks two DHT nodes and deletes one of them while it is still busy with something else.
class DhtNodesOwner final : public td::actor::Actor {
 public:
  explicit DhtNodesOwner(std::shared_ptr<std::atomic<td::uint64>> confirmed) : confirmed_(std::move(confirmed)) {
  }
  void start_up() override {
    parts_.start({}, {}, {}, [confirmed = confirmed_](Part part, td::uint64 generation) {
      CHECK(part == Part::dht);
      *confirmed = generation;
    });
    for (auto *node : {&stays_, &goes_}) {
      *node = td::actor::create_actor<tos::test::ScriptedDht>("dht", std::make_shared<tos::test::ScriptedDht::State>());
      parts_.add_dht_node(node->get());
    }
    auto busy = std::make_shared<std::atomic<bool>>(false);
    td::actor::send_lambda_later(goes_, [busy] {
      *busy = true;
      td::usleep_for(200000);
    });
    while (!*busy) {
      td::usleep_for(100);
    }
    parts_.set_dht(1, false);
    CHECK(*confirmed_ == 0);
    parts_.del_dht_node(goes_.get());
    goes_.reset();
  }

 private:
  std::shared_ptr<std::atomic<td::uint64>> confirmed_;
  td::actor::ActorOwn<tos::dht::Dht> stays_, goes_;
  tos::NodeTransportParts parts_;
};

// The node still answers what it was asked before its deletion. The full node asks for a state only once,
// so a lost answer would leave the switch unfinished for good.
TEST(NodeTransportParts, ADeletedDhtNodeStillAnswers) {
  auto confirmed = std::make_shared<std::atomic<td::uint64>>(0);
  td::actor::Scheduler scheduler{{3}};
  td::actor::ActorOwn<DhtNodesOwner> owner;
  scheduler.run_in_context([&] { owner = td::actor::create_actor<DhtNodesOwner>("owner", confirmed); });
  auto deadline = td::Timestamp::in(3.0);
  while (*confirmed == 0 && !deadline.is_in_past()) {
    scheduler.run(0.01);
  }
  auto generation = confirmed->load();
  scheduler.run_in_context([&] {
    owner.reset();
    td::actor::SchedulerContext::get().stop();
  });
  while (scheduler.run(0.01)) {
  }
  ASSERT_EQ(1u, generation);
}

// The owner of the switch in a running node, with the parts of one.
class NodeOwner final : public td::actor::Actor {
 public:
  NodeOwner(td::actor::ActorId<tos::quic::QuicSender> quic, td::actor::ActorId<tos::adnl::AdnlNetworkManager> ports,
            td::actor::ActorId<tos::adnl::AdnlPeerTable> adnl, td::actor::ActorId<tos::dht::Dht> dht)
      : quic_(quic), ports_(ports), adnl_(adnl), dht_(dht) {
  }
  void start_up() override {
    parts_.add_dht_node(dht_);
    parts_.set_default_dht_node(dht_);
    parts_.start(quic_, ports_, adnl_, [self = actor_id(this)](Part part, td::uint64 generation) {
      td::actor::send_closure(self, &NodeOwner::confirmed, part, generation);
    });
  }
  void confirmed(Part part, td::uint64 generation) {
    switch_.confirmed(part, generation);
  }
  void set(TransportIsolation want, td::Promise<td::Unit> done) {
    switch_.set(std::move(want), std::move(done));
  }
  void get_status(td::Promise<TransportIsolationStatus> promise) {
    parts_.get_status(TransportIsolationStatus{.generation = switch_.generation(),
                                               .enabled = switch_.enabled(),
                                               .quic_servers = {},
                                               .adnl_ports = {},
                                               .dht_enabled = switch_.dht_enabled(),
                                               .dht_confirmed_generation = switch_.confirmed_generation(Part::dht)},
                      std::move(promise));
  }

 private:
  td::actor::ActorId<tos::quic::QuicSender> quic_;
  td::actor::ActorId<tos::adnl::AdnlNetworkManager> ports_;
  td::actor::ActorId<tos::adnl::AdnlPeerTable> adnl_;
  td::actor::ActorId<tos::dht::Dht> dht_;
  tos::NodeTransportParts parts_;
  TransportIsolationSwitch switch_{parts_};
};

struct Identity {
  tos::PrivateKey key{tos::privkeys::Ed25519::random()};
  tos::adnl::AdnlNodeIdFull full{key.compute_public_key()};
  tos::adnl::AdnlNodeIdShort id = full.compute_short_id();
};

td::IPAddress loopback(int port) {
  td::IPAddress address;
  address.init_ipv4_port("127.0.0.1", port).ensure();
  return address;
}

// Holds a UDP port the way another program does: without address reuse, so nobody else can open it.
class OtherProgram {
 public:
  explicit OtherProgram(int port) : fd_(::socket(AF_INET, SOCK_DGRAM, 0)) {
    CHECK(fd_ >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(static_cast<uint16_t>(port));
    CHECK(::bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0);
  }
  ~OtherProgram() {
    ::close(fd_);
  }
  OtherProgram(const OtherProgram &) = delete;
  OtherProgram &operator=(const OtherProgram &) = delete;

 private:
  int fd_;
};

// Two complete nodes with real sockets, which know each other as members of one DHT.
class NodesTest {
 public:
  struct Node {
    Identity identity;
    int port;
    td::actor::ActorOwn<tos::keyring::Keyring> keyring;
    td::actor::ActorOwn<tos::adnl::AdnlNetworkManager> ports;
    td::actor::ActorOwn<tos::adnl::Adnl> adnl;
    td::actor::ActorOwn<tos::dht::Dht> dht;
    td::actor::ActorOwn<tos::quic::QuicSender> quic;
    td::actor::ActorOwn<NodeOwner> owner;
  };

  explicit NodesTest(int first_port) {
    td::rmrf(root_).ignore();
    td::mkdir(root_).ensure();
    a.port = first_port;
    b.port = first_port + 1;
    std::vector<tos::tl_object_ptr<tos::tos_api::dht_node>> members;
    for (auto *node : {&a, &b}) {
      auto member = tos::create_tl_object<tos::tos_api::dht_node>(node->identity.full.pubkey().tl(),
                                                                  address_of(node->port).tl(), -1, td::BufferSlice());
      member->signature_ =
          node->identity.key.create_decryptor().move_as_ok()->sign(serialize_tl_object(member, true)).move_as_ok();
      members.push_back(std::move(member));
    }
    auto config = tos::dht::Dht::create_global_config(
                      tos::create_tl_object<tos::tos_api::dht_config_global>(
                          tos::create_tl_object<tos::tos_api::dht_nodes>(std::move(members)), 6, 3))
                      .move_as_ok();
    scheduler_.run_in_context([&] {
      for (auto *node : {&a, &b}) {
        node->keyring = tos::keyring::Keyring::create("");
        node->ports = tos::adnl::AdnlNetworkManager::create(static_cast<td::uint16>(node->port));
        node->adnl = tos::adnl::Adnl::create("", node->keyring.get());
        td::actor::send_closure(node->adnl, &tos::adnl::Adnl::register_network_manager, node->ports.get());
        tos::adnl::AdnlCategoryMask category;
        category[0] = true;
        td::actor::send_closure(node->ports, &tos::adnl::AdnlNetworkManager::add_self_addr, loopback(node->port),
                                category, 0);
        add_identity(*node, node->identity);
        node->dht =
            tos::dht::Dht::create(node->identity.id, "", config, node->keyring.get(), node->adnl.get()).move_as_ok();
        td::actor::send_closure(node->adnl, &tos::adnl::Adnl::register_dht_node, node->dht.get());
        auto peers = td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(node->adnl.get());
        node->quic = td::actor::create_actor<tos::quic::QuicSender>("quic", peers, node->keyring.get());
        td::actor::send_closure(node->quic, &tos::quic::QuicSender::add_id, node->identity.id);
        node->owner =
            td::actor::create_actor<NodeOwner>("owner", node->quic.get(), node->ports.get(), peers, node->dht.get());
      }
    });
    CHECK(wait_for([&] { return status(a).quic_servers.size() == 1 && status(a).adnl_ports.size() == 1; }));
  }

  ~NodesTest() {
    scheduler_.run_in_context([&] {
      for (auto *node : {&a, &b}) {
        node->owner.reset();
        node->quic.reset();
        node->dht.reset();
        node->adnl.reset();
        node->ports.reset();
        node->keyring.reset();
      }
    });
    run_for(0.2);
    scheduler_.run_in_context([] { td::actor::SchedulerContext::get().stop(); });
    while (scheduler_.run(0.01)) {
    }
    td::rmrf(root_).ignore();
  }

  // Runs in the scheduler.
  void add_identity(Node &node, const Identity &identity) {
    td::actor::send_closure(node.keyring, &tos::keyring::Keyring::add_key, identity.key, true,
                            [](td::Result<td::Unit> result) { result.ensure(); });
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::add_id, identity.full, address_of(node.port), td::uint8(0));
  }
  void add_later(Node &node, const Identity &identity) {
    scheduler_.run_in_context([&] { add_identity(node, identity); });
  }

  static tos::adnl::AdnlAddressList address_of(int port) {
    tos::adnl::AdnlAddressList list;
    list.add_udp_adnl_address(loopback(port)).ensure();
    list.set_version(static_cast<td::int32>(td::Clocks::system()));
    list.set_reinit_date(tos::adnl::Adnl::adnl_start_time());
    return list;
  }

  template <class T, class F>
  td::Result<T> ask(F &&send) {
    auto answer = std::make_shared<PublishedValue<td::Result<T>>>();
    scheduler_.run_in_context([&] { send([answer](td::Result<T> result) { answer->set(std::move(result)); }); });
    CHECK(wait_for([&] { return answer->has_value(); }));
    return std::move(**answer);
  }
  TransportIsolationStatus status(Node &node) {
    return ask<TransportIsolationStatus>([&](td::Promise<TransportIsolationStatus> promise) {
             td::actor::send_closure(node.owner, &NodeOwner::get_status, std::move(promise));
           })
        .move_as_ok();
  }
  // Whether `from` finds the address of `id` in the DHT.
  td::Status find(Node &from, tos::adnl::AdnlNodeIdShort id) {
    return ask<tos::dht::DhtValue>([&](td::Promise<tos::dht::DhtValue> promise) {
             td::actor::send_closure(from.dht, &tos::dht::Dht::get_value,
                                     tos::dht::DhtKey{id.pubkey_hash(), "address", 0}, std::move(promise));
           })
        .move_as_status();
  }

  // The answer of a request, empty until it comes.
  using Done = std::shared_ptr<PublishedValue<bool>>;
  Done set(Node &node, TransportIsolation want) {
    auto done = std::make_shared<PublishedValue<bool>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node.owner, &NodeOwner::set, std::move(want),
                              [done](td::Result<td::Unit> r) { done->set(r.is_ok()); });
    });
    return done;
  }
  bool completes(const Done &done) {
    return wait_for([&] { return done->has_value(); }) && **done;
  }

  template <class F>
  bool wait_for(F &&condition, double seconds = 20.0) {
    auto deadline = td::Timestamp::in(seconds);
    while (!condition()) {
      if (deadline.is_in_past()) {
        return false;
      }
      scheduler_.run(0.01);
    }
    return true;
  }
  void run_for(double seconds) {
    auto deadline = td::Timestamp::in(seconds);
    while (!deadline.is_in_past()) {
      scheduler_.run(0.01);
    }
  }

  Node a, b;

 private:
  std::string root_ = "tmp-dir-test-transport-isolation";
  // One thread: the test reads what callbacks write only while the scheduler does not run.
  td::actor::Scheduler scheduler_{{0}};
};

// A node that nobody switches behaves as it always did: its ports are open, its DHT serves.
TEST(TransportIsolation, NothingChangesWithoutACall) {
  NodesTest test(37000);
  ASSERT_TRUE(test.wait_for([&] { return test.find(test.b, test.a.identity.id).is_ok(); }));
  auto status = test.status(test.a);
  ASSERT_EQ(0u, status.generation);
  ASSERT_TRUE(!status.enabled && status.dht_enabled);
  ASSERT_TRUE(status.adnl_ports[0].state == tos::adnl::AdnlNetworkManager::PortStatus::State::open);
  ASSERT_EQ("open", describe(status));
  ASSERT_EQ(0u, status.quic_servers[0].confirmed_generation);
}

TEST(TransportIsolation, ANodeIsolatesAndReturns) {
  NodesTest test(37100);
  auto &a = test.a;
  auto &b = test.b;
  ASSERT_TRUE(test.wait_for([&] { return test.find(b, a.identity.id).is_ok(); }));

  auto done = test.set(a, {.generation = 1, .enabled = true, .ipv4 = {loopback(1).get_ipv4()}});
  ASSERT_TRUE(test.completes(done));
  auto status = test.status(a);
  ASSERT_EQ(1u, status.quic_servers.at(0).confirmed_generation);
  ASSERT_TRUE(status.adnl_ports.at(0).state == tos::adnl::AdnlNetworkManager::PortStatus::State::closed);
  ASSERT_TRUE(!status.dht_enabled);
  ASSERT_EQ("limited", describe(status));
  ASSERT_EQ("DHT is disabled", test.find(a, b.identity.id).message());

  // The free native port goes to another program, and the node gets an identity nobody has heard of.
  auto other_program = std::make_unique<OtherProgram>(a.port);
  Identity late;
  test.add_later(a, late);
  test.run_for(0.5);
  ASSERT_TRUE(test.find(b, late.id).is_error());

  // Back again: open for QUIC at once, and complete when the port is free.
  done = test.set(a, {.generation = 2, .enabled = false, .ipv4 = {}});
  ASSERT_TRUE(test.wait_for([&] { return test.status(a).quic_servers.at(0).confirmed_generation == 2; }));
  test.run_for(1.5);
  ASSERT_TRUE(!done->has_value());
  status = test.status(a);
  ASSERT_TRUE(status.adnl_ports.at(0).state == tos::adnl::AdnlNetworkManager::PortStatus::State::retrying);
  ASSERT_TRUE(!status.dht_enabled);
  ASSERT_EQ(2u, status.quic_servers.at(0).confirmed_generation);
  ASSERT_EQ(PSTRING() << "open, still outstanding: ADNL port " << a.port << ", DHT", describe(status));
  status.quic_servers.at(0).confirmed_generation = 1;
  ASSERT_EQ(PSTRING() << "open, still outstanding: QUIC port " << status.quic_servers.at(0).port << ", ADNL port "
                      << a.port << ", DHT",
            describe(status));

  other_program = nullptr;
  ASSERT_TRUE(test.completes(done));
  ASSERT_TRUE(test.status(a).dht_enabled);
  // The address is published at once, not with the next regular round minutes later.
  ASSERT_TRUE(test.wait_for([&] { return test.find(b, late.id).is_ok(); }, 10.0));
}

TEST(TransportIsolation, FiftyTurns) {
  NodesTest test(37200);
  for (td::uint64 generation = 1; generation <= 100; generation++) {
    TransportIsolation want{.generation = generation, .enabled = generation % 2 == 1, .ipv4 = {}};
    if (want.enabled) {
      want.ipv4 = {loopback(1).get_ipv4()};
    }
    auto done = test.set(test.a, std::move(want));
    // Every third request is overtaken by the next one before it can finish.
    ASSERT_TRUE(generation % 3 == 1 || test.completes(done));
  }
  auto done = test.set(test.a, {.generation = 101, .enabled = false, .ipv4 = {}});
  ASSERT_TRUE(test.completes(done));
  ASSERT_TRUE(test.wait_for([&] { return test.find(test.b, test.a.identity.id).is_ok(); }));
}

}  // namespace
