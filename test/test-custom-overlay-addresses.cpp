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
// The QUIC addresses in the configuration of custom overlays: which are refused, and which the
// production full node hands to the production peer table for dialling.
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include "adnl/adnl-ext-client.h"
#include "adnl/adnl-peer-table.hpp"
#include "adnl/adnl-sender-ex.h"
#include "auto/tl/tos_api_json.h"
#include "keyring/keyring.h"
#include "net/scripted-dht.h"
#include "overlay/overlays.h"
#include "td/actor/actor.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "validator/fabric.h"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/ext-message-pool.hpp"
#include "validator/manager.hpp"

namespace {
using namespace tos;
using namespace tos::validator;
using namespace tos::validator::fullnode;
using adnl::AdnlNodeIdShort;

td::Bits256 bits(int seed) {
  td::Bits256 id = td::Bits256::zero();
  id.as_slice()[0] = static_cast<char>(seed);
  id.as_slice()[1] = static_cast<char>(seed >> 8);
  return id;
}

PrivateKey key_of(int id) {
  return PrivateKey{privkeys::Ed25519{bits(id)}};
}

AdnlNodeIdShort id_of(int id) {
  return AdnlNodeIdShort{key_of(id).compute_short_id()};
}

constexpr int kLocal = 1;
constexpr int kLocalValidator = 2;

struct Member {
  int id;
  std::string ip;
  int port = 0;
};

td::Result<CustomOverlayParams> fetch(std::string name, const std::vector<Member> &members) {
  auto overlay = create_tl_object<tos_api::engine_validator_customOverlay>();
  overlay->name_ = std::move(name);
  for (const auto &member : members) {
    overlay->nodes_.push_back(create_tl_object<tos_api::engine_validator_customOverlayNode>(
        id_of(member.id).bits256_value(), false, 0, true, member.ip, member.port));
  }
  return CustomOverlayParams::fetch(*overlay);
}

// The full node only registers with it.
class Manager final : public ValidatorManagerImpl {
 public:
  Manager(BlockIdExt zero_id, std::string root)
      : ValidatorManagerImpl(ValidatorManagerOptions::create(zero_id, zero_id), std::move(root), {}, {}, {}, {}) {
  }
  void start_up() override {
  }
  void install_callback(std::unique_ptr<Callback>, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void register_stats_provider(
      td::uint64, std::string,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)>) override {
  }
  void unregister_stats_provider(td::uint64) override {
  }
  void get_registry_report(td::Promise<RegistryReport> promise) override {
    questions++;
    if (!answers) {
      waiting = std::move(promise);
    } else if (registry) {
      RegistryReport report;
      report.snapshot = registry;
      promise.set_value(std::move(report));
    } else {
      promise.set_error(td::Status::Error("no state"));
    }
  }

  std::shared_ptr<const RegistrySnapshot> registry;
  bool answers = true;
  int questions = 0;
  td::Promise<RegistryReport> waiting;
};

// A node that downloads from a master needs no public overlay.
class Master final : public adnl::AdnlExtClient {
 public:
  void check_ready(td::Promise<td::Unit>) override {
  }
  void send_query(std::string, td::BufferSlice, td::Timestamp, td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error("no master in this test"));
  }
};

// Overlays are created here, but nothing is sent through them.
class SilentSender final : public adnl::AdnlSenderEx {
 public:
  void add_id(AdnlNodeIdShort) override {
  }
  void on_mtu_updated(td::optional<AdnlNodeIdShort>, td::optional<AdnlNodeIdShort>) override {
  }
  void send_message(AdnlNodeIdShort, AdnlNodeIdShort, td::BufferSlice) override {
  }
  void send_query(AdnlNodeIdShort, AdnlNodeIdShort, std::string, td::Promise<td::BufferSlice>, td::Timestamp,
                  td::BufferSlice) override {
  }
  void send_query_ex(AdnlNodeIdShort, AdnlNodeIdShort, std::string, td::Promise<td::BufferSlice>, td::Timestamp,
                     td::BufferSlice, td::uint64) override {
  }
  void get_conn_ip_str(AdnlNodeIdShort, AdnlNodeIdShort, td::Promise<td::string>) override {
  }
};

class Node {
 public:
  Node() {
    // An actor that never comes to rest ends the test here.
    alarm(60);
    const BlockIdExt zero{masterchainId, shardIdAll, 0, bits(100), bits(101)};
    scheduler_.run_in_context([&] {
      keyring_ = keyring::Keyring::create(directory_);
      table_ = td::actor::create_actor<adnl::AdnlPeerTableImpl>("table", directory_, keyring_.get());
      sender_ = td::actor::create_actor<SilentSender>("sender");
      dht_ = td::actor::create_actor<test::ScriptedDht>("dht", std::make_shared<test::ScriptedDht::State>());
      overlays_ = overlay::Overlays::create(directory_, keyring_.get(), table_.get(), sender_.get(), dht_.get());
      manager_ = td::actor::create_actor<Manager>("manager", zero, directory_);
      master_ = td::actor::create_actor<Master>("master");
      node_ = td::actor::create_actor<FullNodeImpl>(
          "full node", id_of(kLocal), bits(101), FullNodeOptions{}, keyring_.get(), table_.get(), dht_.get(),
          overlays_.get(), manager_.get(), master_.get(), directory_, [](td::Result<td::Unit>) {});
    });
    settle();
  }
  ~Node() {
    alarm(0);
    scheduler_.run_in_context([&] {
      node_.reset();
      master_.reset();
      manager_.reset();
      overlays_.reset();
      dht_.reset();
      sender_.reset();
      table_.reset();
      keyring_.reset();
      td::actor::SchedulerContext::get().stop();
    });
    while (scheduler_.run(0.01)) {
    }
    td::rmrf(directory_).ignore();
  }

  td::Status add(std::string name, const std::vector<Member> &members) {
    return ask([&](td::Promise<td::Unit> done) {
      td::actor::send_closure(node_, &FullNode::add_custom_overlay, fetch(std::move(name), members).move_as_ok(),
                              std::move(done));
    });
  }
  td::Status del(std::string name) {
    return ask([&](td::Promise<td::Unit> done) {
      td::actor::send_closure(node_, &FullNode::del_custom_overlay, std::move(name), std::move(done));
    });
  }
  void add_validator(int id) {
    scheduler_.run_in_context([&] { td::actor::send_closure(node_, &FullNode::add_validator_adnl_id, id_of(id)); });
    settle();
  }
  void set_full_node_id(int id) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(keyring_, &keyring::Keyring::add_key, key_of(id), true, [](td::Result<td::Unit>) {});
      td::actor::send_closure(table_, &adnl::Adnl::add_id, adnl::AdnlNodeIdFull{key_of(id).compute_public_key()},
                              adnl::AdnlAddressList{}, td::uint8{0});
      td::actor::send_closure(node_, &FullNode::update_adnl_id, id_of(id), [](td::Result<td::Unit>) {});
    });
    settle();
  }

  // What the registry says from now on; nothing can be read without `members`.
  void set_registry(std::optional<std::vector<Member>> members, const std::vector<Member> &relays = {}) {
    std::shared_ptr<RegistrySnapshot> snapshot;
    if (members) {
      snapshot = std::make_shared<RegistrySnapshot>();
      snapshot->status = RegistryTable::Status::ok;
      for (const auto &member : *members) {
        RegistryRow row;
        row.validator_id = ValidatorId{bits(member.id)};
        row.state = RegistryRow::State::ok;
        row.endpoint.emplace();
        row.endpoint->init_ipv4_port(member.ip, member.port).ensure();
        row.seats[static_cast<size_t>(RegistrySet::current)] = RegistrySeat{id_of(member.id)};
        snapshot->rows.push_back(std::move(row));
      }
      for (const auto &member : relays) {
        auto &relay = snapshot->relays.emplace_back();
        relay.adnl_id = id_of(member.id);
        relay.state = RegistryRow::State::ok;
        relay.endpoint.emplace();
        relay.endpoint->init_ipv4_port(member.ip, member.port).ensure();
      }
    }
    scheduler_.run_in_context([&] { manager_.get_actor_unsafe().registry = std::move(snapshot); });
  }
  void set_registry_answers(bool answers) {
    scheduler_.run_in_context([&] {
      auto &manager = manager_.get_actor_unsafe();
      manager.answers = answers;
      manager.waiting = {};
    });
  }
  int registry_questions() {
    int result = 0;
    scheduler_.run_in_context([&] { result = manager_.get_actor_unsafe().questions; });
    return result;
  }
  void pass(double seconds) {
    td::Time::jump_in_future(td::Time::now() + seconds);
    settle();
  }

  // Where the peer table dials a member, empty if it has no configured address.
  std::string address(int id) {
    return address(id, &adnl::QuicEndpoints::custom);
  }
  std::string registered_address(int id) {
    return address(id, &adnl::QuicEndpoints::registry);
  }

 private:
  std::string address(int id, std::optional<adnl::QuicEndpointEntry> adnl::QuicEndpoints::*source) {
    std::optional<adnl::QuicEndpoints> endpoints;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(table_, &adnl::AdnlPeerTable::get_quic_endpoints, id_of(id),
                              [&](td::Result<adnl::QuicEndpoints> result) { endpoints = result.move_as_ok(); });
    });
    settle();
    CHECK(endpoints);
    const auto &entry = (*endpoints).*source;
    if (!entry) {
      return "";
    }
    const auto &address = entry->current.address;
    return PSTRING() << address.get_ip_str() << ":" << address.get_port();
  }
  template <class F>
  td::Status ask(F &&send) {
    std::optional<td::Status> status;
    scheduler_.run_in_context([&] {
      send([&](td::Result<td::Unit> result) { status = result.is_ok() ? td::Status::OK() : result.move_as_error(); });
    });
    settle();
    CHECK(status);
    return std::move(*status);
  }
  void settle() {
    for (int i = 0; i < 64; i++) {
      scheduler_.run(0);
    }
  }

  std::string directory_ = td::mkdtemp(td::get_temporary_dir(), "custom-overlay-addresses").move_as_ok();
  td::actor::Scheduler scheduler_{{0}, true};
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::AdnlPeerTableImpl> table_;
  td::actor::ActorOwn<SilentSender> sender_;
  td::actor::ActorOwn<test::ScriptedDht> dht_;
  td::actor::ActorOwn<overlay::Overlays> overlays_;
  td::actor::ActorOwn<Manager> manager_;
  td::actor::ActorOwn<Master> master_;
  td::actor::ActorOwn<FullNodeImpl> node_;
};

}  // namespace

TEST(CustomOverlayAddresses, OnlyACompleteAddressOfOneHostIsAccepted) {
  for (const auto &[ip, port] : std::vector<std::pair<std::string, int>>{{"192.0.2.1", 0},
                                                                         {"", 1000},
                                                                         {std::string("192.0.2.1\0", 10), 1000},
                                                                         {std::string("192.0.2.1\0x", 11), 1000},
                                                                         {"192.0.2.1", 65536},
                                                                         {"192.0.2.1", -1},
                                                                         {"192.0.2", 1000},
                                                                         {"example.com", 1000},
                                                                         {"::1", 1000},
                                                                         {"0.0.0.0", 1000},
                                                                         {"224.0.0.1", 1000},
                                                                         {"255.255.255.255", 1000}}) {
    LOG(INFO) << ip << " " << port;
    ASSERT_TRUE(fetch("a", {{10, ip, port}}).is_error());
  }
  for (const auto &ip : {"192.0.2.1", "10.0.0.1", "127.0.0.1"}) {
    auto params = fetch("a", {{10, ip, 65535}, {11, "", 0}}).move_as_ok();
    ASSERT_EQ(2u, params.nodes_.size());
    ASSERT_EQ(1u, params.quic_endpoints_.size());
  }
}

TEST(CustomOverlayAddresses, AConfigWithoutTheFieldsIsRead) {
  std::string id = td::base64_encode(id_of(10).as_slice());
  auto text = PSTRING() << R"({"overlays":[{"name":"a","nodes":[{"adnl_id":")" << id << R"(","msg_sender":true,)"
                        << R"("msg_sender_priority":3,"block_sender":true}],"sender_shards":[],)"
                        << R"("skip_public_msg_send":false,"use_quic":true}]})";
  auto json = td::json_decode(text).move_as_ok();
  tos_api::engine_validator_customOverlaysConfig config;
  tos_api::from_json(config, json.get_object()).ensure();
  auto params = CustomOverlayParams::fetch(*config.overlays_.at(0)).move_as_ok();
  ASSERT_EQ(1u, params.nodes_.size());
  ASSERT_EQ(3, params.msg_senders_.at(id_of(10)));
  ASSERT_TRUE(params.quic_endpoints_.empty());
}

TEST(CustomOverlayAddresses, AMemberHasOneAddress) {
  ASSERT_TRUE(fetch("a", {{10, "192.0.2.1", 1000}, {10, "192.0.2.1", 1001}}).is_error());
  fetch("a", {{10, "192.0.2.1", 1000}, {10, "192.0.2.1", 1000}, {10, "", 0}}).ensure();

  Node node;
  node.add("a", {{10, "192.0.2.1", 1000}}).ensure();
  ASSERT_TRUE(node.add("b", {{11, "192.0.2.2", 1000}, {10, "192.0.2.9", 1000}}).is_error());
  ASSERT_EQ("192.0.2.1:1000", node.address(10));
  ASSERT_EQ("", node.address(11));
  // The refused one has left nothing behind, and stating no address is no conflict.
  node.add("b", {{10, "", 0}, {11, "192.0.2.2", 1000}}).ensure();
  ASSERT_EQ("192.0.2.1:1000", node.address(10));
  ASSERT_EQ("192.0.2.2:1000", node.address(11));
}

TEST(CustomOverlayAddresses, ASharedMemberKeepsItsAddress) {
  Node node;
  node.add("a", {{10, "192.0.2.1", 1000}, {11, "192.0.2.2", 1000}}).ensure();
  node.add("b", {{10, "192.0.2.1", 1000}}).ensure();
  node.del("a").ensure();
  ASSERT_EQ("192.0.2.1:1000", node.address(10));
  ASSERT_EQ("", node.address(11));
  node.del("b").ensure();
  ASSERT_EQ("", node.address(10));
  // This is how an address is changed.
  node.add("b", {{10, "192.0.2.3", 1000}}).ensure();
  ASSERT_EQ("192.0.2.3:1000", node.address(10));
}

TEST(CustomOverlayAddresses, TheirNumberIsBounded) {
  Node node;
  const int max = static_cast<int>(adnl::QuicEndpointTable::MAX_CUSTOM_ENTRIES);
  std::vector<Member> members;
  for (int i = 0; i < max; i++) {
    members.push_back({1000 + i, "192.0.2.1", 1000});
  }
  node.add("a", members).ensure();
  ASSERT_TRUE(node.add("b", {{10, "192.0.2.1", 1000}}).is_error());
  ASSERT_EQ("192.0.2.1:1000", node.address(1000 + max - 1));
  // Neither a member counted already nor one without an address adds to it.
  node.add("b", {{1000, "192.0.2.1", 1000}, {10, "", 0}}).ensure();
  node.del("a").ensure();
  node.add("c", {{10, "192.0.2.1", 1000}}).ensure();
  ASSERT_EQ("192.0.2.1:1000", node.address(10));
}

TEST(CustomOverlayAddresses, TheNodeDoesNotDialItself) {
  Node node;
  node.add("a", {{kLocal, "192.0.2.1", 1000}, {kLocalValidator, "192.0.2.1", 1001}, {10, "192.0.2.2", 1000}}).ensure();
  ASSERT_EQ("", node.address(kLocal));
  ASSERT_EQ("192.0.2.1:1001", node.address(kLocalValidator));
  node.add_validator(kLocalValidator);
  ASSERT_EQ("", node.address(kLocalValidator));
  node.set_full_node_id(10);
  ASSERT_EQ("192.0.2.1:1000", node.address(kLocal));
  ASSERT_EQ("", node.address(10));
}

TEST(RegistryAddresses, AreHandedOverForDialling) {
  Node node;
  node.pass(2);
  ASSERT_EQ("", node.registered_address(10));
  node.add_validator(kLocalValidator);
  node.add("a", {{10, "192.0.2.9", 1000}}).ensure();
  node.set_registry(
      std::vector<Member>{{kLocalValidator, "192.0.2.1", 1000}, {10, "192.0.2.2", 1000}, {11, "192.0.2.3", 1000}});
  node.pass(1.1);
  ASSERT_EQ("", node.registered_address(kLocalValidator));
  ASSERT_EQ("192.0.2.2:1000", node.registered_address(10));
  ASSERT_EQ("192.0.2.3:1000", node.registered_address(11));
  // The two sources stay apart.
  ASSERT_EQ("192.0.2.9:1000", node.address(10));

  node.set_registry(std::vector<Member>{{10, "192.0.2.4", 1000}});
  node.pass(1.1);
  ASSERT_EQ("192.0.2.4:1000", node.registered_address(10));
  ASSERT_EQ("", node.registered_address(11));

  // An error says nothing about the addresses.
  node.set_registry(std::nullopt);
  node.pass(1.1);
  ASSERT_EQ("192.0.2.4:1000", node.registered_address(10));
  // Parameter 46 is gone.
  node.set_registry(std::vector<Member>{});
  node.pass(1.1);
  ASSERT_EQ("", node.registered_address(10));
  ASSERT_EQ("192.0.2.9:1000", node.address(10));
}

// The largest table there can be: three validator sets without a common member, and all relays.
TEST(RegistryAddresses, RelaysAreHandedOverToo) {
  Node node;
  std::vector<Member> members, relays;
  for (int i = 0; i < 63; i++) {
    members.push_back({100 + i, "192.0.2.1", 1000 + i});
  }
  for (int i = 0; i < 16; i++) {
    relays.push_back({200 + i, "192.0.2.2", 1000 + i});
  }
  node.set_registry(members, relays);
  node.pass(1.1);
  ASSERT_EQ("192.0.2.1:1062", node.registered_address(162));
  ASSERT_EQ("192.0.2.2:1000", node.registered_address(200));
  ASSERT_EQ("192.0.2.2:1015", node.registered_address(215));
  relays.pop_back();
  node.set_registry(members, relays);
  node.pass(1.1);
  ASSERT_EQ("", node.registered_address(215));
  ASSERT_EQ("192.0.2.2:1014", node.registered_address(214));
}

TEST(RegistryAddresses, QuestionsDoNotPileUp) {
  Node node;
  node.set_registry_answers(false);
  node.pass(1.1);
  int asked = node.registry_questions();
  for (int i = 0; i < 5; i++) {
    node.pass(1.1);
  }
  ASSERT_EQ(asked, node.registry_questions());
  // A question that is dropped is an answer too.
  node.set_registry_answers(true);
  node.set_registry(std::vector<Member>{{10, "192.0.2.2", 1000}});
  node.pass(1.1);
  node.pass(1.1);
  ASSERT_EQ("192.0.2.2:1000", node.registered_address(10));
}
