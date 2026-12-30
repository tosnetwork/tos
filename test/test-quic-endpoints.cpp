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
// The stated QUIC addresses of peers, the order in which a dial tries them, and the DHT search a dial
// that found them all dead may force.
#include <cmath>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "adnl/adnl-peer-table.hpp"
#include "adnl/quic-endpoints.h"
#include "keyring/keyring.h"
#include "net/scripted-dht.h"
#include "quic/quic-dial-plan.h"
#include "td/actor/actor.h"
#include "td/utils/ScopeGuard.h"
#include "td/utils/Time.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"

#include "published-value.h"

namespace {
using namespace tos;
using adnl::AdnlNodeIdShort;
using adnl::QuicEndpointSource;
using adnl::QuicEndpointTable;

AdnlNodeIdShort peer_id(int seed) {
  td::Bits256 id = td::Bits256::zero();
  id.as_slice()[0] = static_cast<char>(seed);
  id.as_slice()[1] = static_cast<char>(seed >> 8);
  return AdnlNodeIdShort{id};
}

td::IPAddress address(int port) {
  td::IPAddress result;
  result.init_ipv4_port("127.0.0.1", port).ensure();
  return result;
}

constexpr auto registry = QuicEndpointSource::registry;
constexpr auto custom = QuicEndpointSource::custom;
constexpr double kPreviousLifetime = 600.0;

TEST(QuicEndpointTable, EachSourceReplacesItsWholeTable) {
  QuicEndpointTable table;
  table.set(registry, 5, {{peer_id(1), address(1)}, {peer_id(2), address(2)}}).ensure();
  table.set(custom, 1, {{peer_id(1), address(11)}}).ensure();
  auto one = table.get(peer_id(1));
  ASSERT_TRUE(one.registry->current.address == address(1));
  ASSERT_TRUE(one.custom->current.address == address(11));
  ASSERT_TRUE(one.search_allowed);
  ASSERT_TRUE(!table.get(peer_id(2)).custom);

  // A newer table without an entry removes it, for its own source only.
  table.set(registry, 6, {{peer_id(2), address(2)}}).ensure();
  ASSERT_TRUE(!table.get(peer_id(1)).registry);
  ASSERT_TRUE(table.get(peer_id(1)).custom.has_value());
  ASSERT_TRUE(table.get(peer_id(2)).registry.has_value());
}

TEST(QuicEndpointTable, RequestsFollowTheirGeneration) {
  QuicEndpointTable table;
  table.set(registry, 5, {{peer_id(1), address(1)}}).ensure();
  auto version = table.get(peer_id(1)).registry->current.version;
  table.set(registry, 5, {{peer_id(1), address(1)}}).ensure();
  ASSERT_EQ(kGenerationConflict, table.set(registry, 5, {{peer_id(1), address(2)}}).message().str());
  ASSERT_EQ(kStaleGeneration, table.set(registry, 4, {{peer_id(1), address(1)}}).message().str());
  ASSERT_EQ(version, table.get(peer_id(1)).registry->current.version);
  ASSERT_TRUE(table.get(peer_id(1)).registry->current.address == address(1));
}

TEST(QuicEndpointTable, BadTablesAreRefusedWhole) {
  auto many = [](size_t count) {
    QuicEndpointTable::Addresses all;
    for (size_t i = 0; i < count; i++) {
      all.emplace(peer_id(static_cast<int>(i)), address(static_cast<int>(i) + 1));
    }
    return all;
  };
  td::IPAddress no_port = address(1);
  no_port.set_port(0);
  td::IPAddress ipv6;
  ipv6.init_ipv6_port("::1", 1).ensure();

  QuicEndpointTable table;
  for (auto [source, limit] : {std::pair{registry, size_t{79}}, std::pair{custom, size_t{1024}}}) {
    table.set(source, 1, many(limit)).ensure();
    table.set(source, 2, many(limit + 1)).ensure_error();
    for (auto bad : {no_port, ipv6, td::IPAddress{}}) {
      table.set(source, 2, {{peer_id(1), address(9)}, {peer_id(2), bad}}).ensure_error();
    }
    // The refused generation is not taken, so the corrected table may use it.
    auto entry = table.get(peer_id(1));
    ASSERT_TRUE((source == registry ? entry.registry : entry.custom)->current.address == address(2));
    table.set(source, 2, {{peer_id(1), address(9)}}).ensure();
  }
}

TEST(QuicEndpointTable, OnlyARealChangeMakesAVersion) {
  QuicEndpointTable table;
  table.set(registry, 1, {{peer_id(1), address(1)}, {peer_id(2), address(2)}}).ensure();
  auto first = table.get(peer_id(1)).registry->current;
  auto other = table.get(peer_id(2)).registry->current;
  table.set(registry, 2, {{peer_id(1), address(1)}, {peer_id(2), address(2)}}).ensure();
  ASSERT_EQ(first.version, table.get(peer_id(1)).registry->current.version);
  ASSERT_TRUE(!table.get(peer_id(1)).previous());

  table.set(registry, 3, {{peer_id(1), address(7)}, {peer_id(2), address(2)}}).ensure();
  auto entry = *table.get(peer_id(1)).registry;
  ASSERT_TRUE(entry.current.version > first.version);
  ASSERT_TRUE(entry.previous->address == address(1));
  ASSERT_EQ(first.version, entry.previous->version);
  ASSERT_EQ(other.version, table.get(peer_id(2)).registry->current.version);

  // Back again: the two addresses change places, and this is a change like any other.
  table.set(registry, 4, {{peer_id(1), address(1)}}).ensure();
  auto back = *table.get(peer_id(1)).registry;
  ASSERT_TRUE(back.current.version > entry.current.version);
  ASSERT_TRUE(back.previous->address == address(7));

  // An entry that left and returns does not take up an old version.
  table.set(registry, 5, {}).ensure();
  table.set(registry, 6, {{peer_id(1), address(1)}}).ensure();
  auto returned = *table.get(peer_id(1)).registry;
  ASSERT_TRUE(returned.current.version > back.current.version);
  ASSERT_TRUE(!returned.previous);
}

// The registry is pushed again with every block. That must not keep an old address alive.
TEST(QuicEndpointTable, PushingTheSameTableDoesNotExtendThePreviousAddress) {
  QuicEndpointTable table;
  td::uint64 generation = 0;
  table.set(registry, ++generation, {{peer_id(1), address(1)}}).ensure();
  table.set(registry, ++generation, {{peer_id(1), address(2)}}).ensure();
  auto changed_at = td::Time::now();
  for (int second = 1; second <= 660; second++) {
    td::Time::jump_in_future(changed_at + second);
    table.set(registry, ++generation, {{peer_id(1), address(2)}}).ensure();
    if (second == 599) {
      ASSERT_TRUE(table.get(peer_id(1)).previous()->address == address(1));
    }
  }
  ASSERT_TRUE(!table.get(peer_id(1)).previous());
  ASSERT_TRUE(table.get(peer_id(1)).registry->current.address == address(2));
}

TEST(QuicEndpointTable, ThePreviousAddressLivesTenMinutes) {
  QuicEndpointTable table;
  table.set(registry, 1, {{peer_id(1), address(1)}}).ensure();
  table.set(registry, 2, {{peer_id(1), address(2)}}).ensure();
  auto changed_at = td::Time::now();
  td::Time::jump_in_future(changed_at + kPreviousLifetime - 1.0);
  ASSERT_TRUE(table.get(peer_id(1)).previous().has_value());
  td::Time::jump_in_future(changed_at + kPreviousLifetime);
  ASSERT_TRUE(!table.get(peer_id(1)).previous().has_value());
}

TEST(QuicEndpointTable, OfTwoPreviousAddressesTheLaterOneCounts) {
  for (bool registry_last : {false, true}) {
    QuicEndpointTable table;
    table.set(registry, 1, {{peer_id(1), address(1)}}).ensure();
    table.set(custom, 1, {{peer_id(1), address(11)}}).ensure();
    auto change = [&](QuicEndpointSource source) {
      table.set(source, 2, {{peer_id(1), address(source == registry ? 2 : 12)}}).ensure();
      td::Time::jump_in_future(td::Time::now() + 1.0);
    };
    change(registry_last ? custom : registry);
    change(registry_last ? registry : custom);
    ASSERT_TRUE(table.get(peer_id(1)).previous()->address == address(registry_last ? 1 : 11));
  }
}

TEST(QuicEndpointTable, AnAddressStandsForTheVersionOfItsEntry) {
  auto elsewhere = [](td::CSlice ip, int port) {
    td::IPAddress result;
    result.init_ipv4_port(ip, port).ensure();
    return result;
  };
  QuicEndpointTable table;
  ASSERT_EQ(0u, table.get(peer_id(1)).version_of(address(1)));
  table.set(custom, 1, {{peer_id(1), elsewhere("127.0.0.7", 70)}}).ensure();
  auto custom_version = table.get(peer_id(1)).custom->current.version;
  ASSERT_EQ(custom_version, table.get(peer_id(1)).version_of(elsewhere("127.0.0.7", 70)));

  // The registry's word counts where it has one.
  table.set(registry, 1, {{peer_id(1), address(1)}}).ensure();
  auto first = table.get(peer_id(1)).registry->current.version;
  ASSERT_EQ(0u, table.get(peer_id(1)).version_of(elsewhere("127.0.0.7", 70)));
  ASSERT_EQ(first, table.get(peer_id(1)).version_of(address(1)));

  // A new port: the two differ as addresses to dial, but not as the source of a peer's own dials.
  table.set(registry, 2, {{peer_id(1), address(2)}}).ensure();
  auto second = table.get(peer_id(1)).registry->current.version;
  ASSERT_EQ(0u, table.get(peer_id(1)).version_of(address(1)));
  ASSERT_EQ(second, table.get(peer_id(1)).version_of(address(2)));
  ASSERT_EQ(second, table.get(peer_id(1)).version_of_source(address(1)));
  ASSERT_EQ(second, table.get(peer_id(1)).version_of_source(address(999)));

  // A new IP address: the old one stands for the old version for ten minutes.
  table.set(registry, 3, {{peer_id(1), elsewhere("127.0.0.8", 3)}}).ensure();
  auto third = table.get(peer_id(1)).registry->current.version;
  ASSERT_EQ(third, table.get(peer_id(1)).version_of_source(elsewhere("127.0.0.8", 999)));
  ASSERT_EQ(second, table.get(peer_id(1)).version_of_source(address(999)));
  ASSERT_EQ(0u, table.get(peer_id(1)).version_of_source(elsewhere("127.0.0.9", 3)));
  ASSERT_EQ(0u, table.get(peer_id(1)).version_of_source(td::IPAddress{}));
  td::Time::jump_in_future(td::Time::now() + kPreviousLifetime);
  ASSERT_EQ(0u, table.get(peer_id(1)).version_of_source(address(999)));
  ASSERT_EQ(third, table.get(peer_id(1)).version_of(elsewhere("127.0.0.8", 3)));
}

std::vector<int> ports(const std::vector<td::IPAddress> &addresses) {
  std::vector<int> result;
  for (const auto &a : addresses) {
    result.push_back(a.get_port());
  }
  return result;
}

TEST(QuicDialPlan, StatedAddressesInOrder) {
  QuicEndpointTable table;
  auto order = [&] { return ports(quic::stated_addresses(table.get(peer_id(1)))); };
  ASSERT_TRUE(order().empty());
  table.set(custom, 1, {{peer_id(1), address(11)}}).ensure();
  table.set(registry, 1, {{peer_id(1), address(1)}}).ensure();
  ASSERT_TRUE((std::vector<int>{1, 11}) == order());

  // One that has just changed goes first, and the one it replaced last.
  table.set(custom, 2, {{peer_id(1), address(12)}}).ensure();
  ASSERT_TRUE((std::vector<int>{12, 1, 11}) == order());
  table.set(registry, 2, {{peer_id(1), address(2)}}).ensure();
  ASSERT_TRUE((std::vector<int>{2, 12, 1}) == order());

  td::Time::jump_in_future(td::Time::now() + kPreviousLifetime + 1.0);
  ASSERT_TRUE((std::vector<int>{2, 12}) == order());
}

// A peer table with a scripted DHT.
class SearchTest {
 public:
  SearchTest() : scheduler_({1}) {
    td::rmrf(db_root_).ignore();
    td::mkdir(db_root_).ensure();
    scheduler_.run_in_context([&] {
      keyring_ = keyring::Keyring::create(db_root_);
      table_ = td::actor::create_actor<adnl::AdnlPeerTableImpl>("table", db_root_, keyring_.get());
      dht_ = td::actor::create_actor<test::ScriptedDht>("dht", dht);
      td::actor::send_closure(table_, &adnl::Adnl::register_dht_node, dht_.get());
    });
  }
  ~SearchTest() {
    scheduler_.run_in_context([&] {
      table_.reset();
      dht_.reset();
      keyring_.reset();
      td::actor::SchedulerContext::get().stop();
    });
    while (scheduler_.run(0.01)) {
    }
    td::rmrf(db_root_).ignore();
  }

  using Answer = std::shared_ptr<PublishedValue<td::Result<adnl::AdnlNode>>>;
  Answer search(AdnlNodeIdShort peer, bool wait = true) {
    auto answer = std::make_shared<PublishedValue<td::Result<adnl::AdnlNode>>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(table_, &adnl::AdnlPeerTable::search_quic_peer, peer,
                              [answer](td::Result<adnl::AdnlNode> result) { answer->set(std::move(result)); });
    });
    if (wait) {
      run();
    }
    return answer;
  }
  td::Status allow_search(td::uint64 generation, bool allowed) {
    PublishedValue<td::Status> status;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          table_, &adnl::AdnlPeerTable::set_quic_search_allowed, generation, allowed,
          [&](td::Result<td::Unit> result) { status.set(result.is_ok() ? td::Status::OK() : result.move_as_error()); });
    });
    run();
    return std::move(*status);
  }
  void release_held() {
    scheduler_.run_in_context([&] { dht->set_hold(false); });
  }
  // The tables a watcher is told, in order. They come on a thread of the scheduler.
  class Seen {
   public:
    void add(adnl::QuicEndpointMap all) {
      std::lock_guard guard(mutex_);
      tables_.push_back(std::move(all));
    }
    size_t size() {
      std::lock_guard guard(mutex_);
      return tables_.size();
    }
    adnl::QuicEndpointMap back() {
      std::lock_guard guard(mutex_);
      return tables_.back();
    }

   private:
    std::mutex mutex_;
    std::vector<adnl::QuicEndpointMap> tables_;
  };
  std::shared_ptr<Seen> watch() {
    auto seen = std::make_shared<Seen>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(table_, &adnl::AdnlPeerTable::watch_quic_endpoints,
                              [seen](adnl::QuicEndpointMap all) { seen->add(std::move(all)); });
    });
    run();
    return seen;
  }
  void set_endpoints(QuicEndpointSource source, td::uint64 generation, QuicEndpointTable::Addresses all) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(table_, &adnl::AdnlPeerTable::set_quic_endpoints, source, generation, std::move(all),
                              [](td::Result<td::Unit> result) { result.ensure(); });
    });
    run();
  }
  // A node of its own, which announces its address in the DHT.
  void add_self() {
    auto key = PrivateKey{privkeys::Ed25519::random()};
    adnl::AdnlAddressList list;
    list.add_udp_adnl_address(address(7)).ensure();
    // Without a version the list counts as empty.
    list.set_version(1);
    scheduler_.run_in_context([&] {
      td::actor::send_closure(keyring_, &keyring::Keyring::add_key, key, true,
                              [](td::Result<td::Unit> R) { R.ensure(); });
      td::actor::send_closure(table_, &adnl::Adnl::add_id, adnl::AdnlNodeIdFull{key.compute_public_key()},
                              std::move(list), static_cast<td::uint8>(0));
    });
  }
  // Until when the DHT keeps each announcement of that address, once there are `count`.
  std::vector<td::uint32> announced(size_t count, double timeout = 10.0) {
    for (auto deadline = td::Timestamp::in(timeout);;) {
      {
        std::lock_guard lock(dht->mutex);
        if (dht->kept_until.size() >= count || deadline.is_in_past()) {
          return dht->kept_until;
        }
      }
      scheduler_.run(0.01);
    }
  }
  // Returns once everything asked for so far has been done. An actor handles its messages in the order
  // they come. So after the first question the table has asked the DHT all it wanted to, after the second
  // the DHT has answered, and after the third the table has passed the answers on.
  void run() {
    wait_for(table_);
    wait_for(dht_);
    wait_for(table_);
  }

  std::shared_ptr<test::ScriptedDht::State> dht = std::make_shared<test::ScriptedDht::State>();

 private:
  template <class T>
  void wait_for(const td::actor::ActorOwn<T> &actor) {
    auto done = std::make_shared<PublishedValue<td::Unit>>();
    scheduler_.run_in_context([&] { td::actor::send_lambda(actor, [done] { done->set(td::Unit()); }); });
    auto deadline = td::Timestamp::in(10.0);
    while (!done->has_value()) {
      ASSERT_TRUE(!deadline.is_in_past());
      scheduler_.run(0.01);
    }
  }

  std::string db_root_ = "tmp-dir-test-quic-endpoints";
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::AdnlPeerTableImpl> table_;
  td::actor::ActorOwn<test::ScriptedDht> dht_;
};

// The variable shortens the life of the address in a test build, and does nothing in any other.
TEST(AddressAnnouncement, LifeAndRenewal) {
#ifdef TOS_SHORT_WAITS
  constexpr double kLife = 120, kRenewal = 30;
#else
  constexpr double kLife = 3600, kRenewal = 60;
#endif
  for (bool set : {false, true}) {
    if (set) {
      ::setenv("TOS_TEST_ISOLATION_WAITS", "settle=600,before_end=600,hold=21600,record=120", 1);
    }
    SCOPE_EXIT {
      ::unsetenv("TOS_TEST_ISOLATION_WAITS");
    };
    double life = set ? kLife : 3600, renewal = set ? kRenewal : 60;
    SearchTest test;
    auto before = td::Clocks::system();
    test.add_self();
    auto first = test.announced(1);
    ASSERT_EQ(1u, first.size());
    ASSERT_TRUE(first[0] >= std::floor(before + life) && first[0] <= td::Clocks::system() + life);
    // It is announced again after one to two times the renewal.
    td::Time::jump_in_future(td::Time::now() + renewal - 5);
    ASSERT_EQ(1u, test.announced(2, 0.5).size());
    td::Time::jump_in_future(td::Time::now() + renewal + 5);
    ASSERT_EQ(2u, test.announced(2).size());
  }
}

// The registry is pushed again with every block, so only a real change is worth telling.
TEST(QuicEndpointTable, WatchersAreToldOfChangesOnly) {
  SearchTest test;
  auto seen = test.watch();
  ASSERT_EQ(1u, seen->size());
  ASSERT_TRUE(seen->back().empty());
  test.set_endpoints(registry, 1, {{peer_id(1), address(1)}});
  test.set_endpoints(custom, 1, {{peer_id(1), address(11)}, {peer_id(2), address(12)}});
  ASSERT_EQ(3u, seen->size());
  ASSERT_EQ(2u, seen->back().size());
  ASSERT_TRUE(seen->back().at(peer_id(1)).registry && seen->back().at(peer_id(1)).custom);

  test.set_endpoints(registry, 2, {{peer_id(1), address(1)}});
  test.set_endpoints(custom, 1, {{peer_id(1), address(11)}, {peer_id(2), address(12)}});
  ASSERT_EQ(3u, seen->size());
  test.set_endpoints(custom, 2, {});
  ASSERT_EQ(4u, seen->size());
  ASSERT_EQ(1u, seen->back().size());
}

adnl::AdnlNode make_node(int port) {
  auto key = PrivateKey{privkeys::Ed25519::random()};
  adnl::AdnlAddressList list;
  list.add_udp_adnl_address(address(port)).ensure();
  list.set_version(1);
  return adnl::AdnlNode{adnl::AdnlNodeIdFull{key.compute_public_key()}, list};
}

TEST(QuicSearch, APeerIsLookedUpOnceInThirtySeconds) {
  SearchTest test;
  auto node = make_node(7);
  auto id = node.compute_short_id();
  test.dht->put(node);
  test.dht->set_hold(true);
  auto first = test.search(id);
  auto second = test.search(id);
  ASSERT_TRUE(!first->has_value() && !second->has_value());
  test.release_held();
  test.run();
  for (const auto &answer : {first, second, test.search(id)}) {
    ASSERT_TRUE(answer->has_value());
    ASSERT_EQ(1u, (*answer)->ok().addr_list().size());
  }
  ASSERT_EQ(1u, test.dht->lookups_of(id));

  td::Time::jump_in_future(td::Time::now() + 28.0);
  test.search(id);
  ASSERT_EQ(1u, test.dht->lookups_of(id));
  td::Time::jump_in_future(td::Time::now() + 2.5);
  test.search(id);
  ASSERT_EQ(2u, test.dht->lookups_of(id));
}

TEST(QuicSearch, SixteenRunAtOnce) {
  SearchTest test;
  test.dht->set_hold(true);
  std::vector<SearchTest::Answer> running;
  for (int i = 1; i <= 16; i++) {
    running.push_back(test.search(peer_id(i)));
    ASSERT_TRUE(!running.back()->has_value());
  }
  auto refused = test.search(peer_id(17));
  ASSERT_TRUE(refused->has_value() && (*refused)->is_error());
  ASSERT_EQ(16u, test.dht->total_lookups());

  // The callers that wait for one search are bounded too.
  std::vector<SearchTest::Answer> waiting;
  for (int i = 0; i < 64; i++) {
    waiting.push_back(test.search(peer_id(1)));
  }
  ASSERT_TRUE(!waiting[62]->has_value());
  ASSERT_TRUE(waiting[63]->has_value() && (*waiting[63])->is_error());

  test.release_held();
  test.run();
  for (const auto &answer : running) {
    ASSERT_TRUE(answer->has_value());
  }
  test.search(peer_id(17));
  ASSERT_EQ(17u, test.dht->total_lookups());
}

// The results kept for 30 seconds are bounded, and all go once their time is over.
TEST(QuicSearch, KeptResultsAreBounded) {
  SearchTest test;
  for (int i = 1; i <= 1024; i++) {
    test.search(peer_id(i), i % 16 == 0);
  }
  ASSERT_EQ(1024u, test.dht->total_lookups());
  auto refused = test.search(peer_id(2000));
  ASSERT_EQ("too many searches", (*refused)->error().message().str());
  td::Time::jump_in_future(td::Time::now() + 31.0);
  test.search(peer_id(2000));
  ASSERT_EQ(1025u, test.dht->total_lookups());
}

TEST(QuicSearch, NothingIsLookedUpWhileSearchIsOff) {
  SearchTest test;
  auto node = make_node(7);
  auto id = node.compute_short_id();
  test.dht->put(node);
  test.dht->set_hold(true);
  auto running = test.search(id);
  test.allow_search(3, false).ensure();
  ASSERT_EQ(kStaleGeneration, test.allow_search(2, true).message().str());
  ASSERT_EQ(kGenerationConflict, test.allow_search(3, true).message().str());
  test.allow_search(3, false).ensure();
  // The answer of a search that began before is not used either.
  test.release_held();
  test.run();
  ASSERT_TRUE(running->has_value() && (*running)->is_error());

  auto refused = test.search(peer_id(2));
  ASSERT_TRUE(refused->has_value() && (*refused)->is_error());
  ASSERT_EQ(1u, test.dht->total_lookups());
  test.allow_search(4, true).ensure();
  test.search(peer_id(2));
  ASSERT_EQ(2u, test.dht->total_lookups());
}

}  // namespace
