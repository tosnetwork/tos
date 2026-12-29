/*
    This file is part of TOS Blockchain source code.

    TOS Blockchain is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.
*/
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <future>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include "adnl/adnl-network-manager.h"
#include "adnl/adnl-proxy-types.h"
#include "auto/tl/tos_api.h"
#include "common/numbered-setting.h"
#include "td/actor/actor.h"
#include "td/utils/Time.h"
#include "td/utils/port/IPAddress.h"
#include "td/utils/tests.h"

#include "published-value.h"

namespace {

using tos::adnl::AdnlNetworkManager;

td::IPAddress loopback(int port) {
  td::IPAddress address;
  address.init_ipv4_port("127.0.0.1", port).ensure();
  return address;
}

// Binds a UDP port without address reuse, so it fails while anyone else holds the port. Port 0 takes
// a free one. Returns -1 if the port is in use.
int bind_exclusive(int port) {
  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(fd >= 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_ANY);
  address.sin_port = htons(static_cast<uint16_t>(port));
  if (::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0) {
    return fd;
  }
  CHECK(errno == EADDRINUSE);
  ::close(fd);
  return -1;
}

int bound_port(int fd) {
  sockaddr_in address{};
  socklen_t len = sizeof(address);
  CHECK(::getsockname(fd, reinterpret_cast<sockaddr *>(&address), &len) == 0);
  return ntohs(address.sin_port);
}

int free_port() {
  int fd = bind_exclusive(0);
  int port = bound_port(fd);
  ::close(fd);
  return port;
}

bool is_port_free(int port) {
  int fd = bind_exclusive(port);
  if (fd < 0) {
    return false;
  }
  ::close(fd);
  return true;
}

tos::adnl::AdnlNodeIdShort test_id(char fill) {
  td::Bits256 bits;
  bits.as_slice().fill(fill);
  return tos::adnl::AdnlNodeIdShort{bits};
}

class CountingCallback final : public AdnlNetworkManager::Callback {
 public:
  explicit CountingCallback(std::shared_ptr<std::atomic<int>> received) : received_(std::move(received)) {
  }
  void receive_packet(td::IPAddress, tos::adnl::AdnlCategoryMask, td::BufferSlice) override {
    ++*received_;
  }

 private:
  std::shared_ptr<std::atomic<int>> received_;
};

class NetworkManagerTest {
 public:
  explicit NetworkManagerTest(size_t threads = 1) : scheduler_({threads}) {
  }

  struct Node {
    int port = 0;
    td::actor::ActorOwn<AdnlNetworkManager> manager;
    std::shared_ptr<std::atomic<int>> received = std::make_shared<std::atomic<int>>(0);
    td::uint64 generation = 0;
  };

  ~NetworkManagerTest() {
    scheduler_.run_in_context([] { td::actor::SchedulerContext::get().stop(); });
    while (scheduler_.run(0.01)) {
    }
  }

  Node create_node() {
    Node node;
    node.port = free_port();
    scheduler_.run_in_context([&] {
      node.manager = AdnlNetworkManager::create(static_cast<td::uint16>(node.port));
      td::actor::send_closure(node.manager, &AdnlNetworkManager::install_callback,
                              std::make_unique<CountingCallback>(node.received));
      td::actor::send_closure(node.manager, &AdnlNetworkManager::set_local_id_category, test_id('s'), td::uint8(0));
    });
    return node;
  }
  void add_self_addr(Node &node) {
    tos::adnl::AdnlCategoryMask mask;
    mask[0] = true;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node.manager, &AdnlNetworkManager::add_self_addr, loopback(node.port), mask, 0);
    });
  }
  // The answer of a request, empty until it comes.
  using Answer = std::shared_ptr<PublishedValue<td::Status>>;
  Answer request(Node &node, td::uint64 generation, bool enabled) {
    auto answer = std::make_shared<PublishedValue<td::Status>>();
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node.manager, &AdnlNetworkManager::set_enabled, generation, enabled,
                              [answer](td::Result<td::Unit> result) {
                                answer->set(result.is_ok() ? td::Status::OK() : result.move_as_error());
                              });
    });
    return answer;
  }
  // Requests the next generation and waits until it has taken effect.
  void set_enabled(Node &node, bool enabled) {
    auto answer = request(node, ++node.generation, enabled);
    LOG_CHECK(wait([&] { return answer->has_value(); })) << "no confirmation";
    (*answer)->ensure();
  }
  std::vector<AdnlNetworkManager::PortStatus> status(Node &node) {
    PublishedValue<std::vector<AdnlNetworkManager::PortStatus>> status;
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          node.manager, &AdnlNetworkManager::get_port_status,
          [&](td::Result<std::vector<AdnlNetworkManager::PortStatus>> result) { status.set(result.move_as_ok()); });
    });
    CHECK(wait([&] { return status.has_value(); }));
    return std::move(*status);
  }
  void send(Node &from, const Node &to) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(from.manager, &AdnlNetworkManager::send_udp_packet, test_id('s'), test_id('d'),
                              loopback(to.port), 0, td::BufferSlice(std::string(64, 'x')));
    });
  }
  void run_for(double seconds) {
    auto until = td::Timestamp::in(seconds);
    while (!until.is_in_past()) {
      scheduler_.run(0.01);
    }
  }
  template <class Predicate>
  bool wait(Predicate &&predicate, double seconds = 5.0) {
    auto until = td::Timestamp::in(seconds);
    while (!predicate()) {
      if (until.is_in_past()) {
        return false;
      }
      scheduler_.run(0.01);
    }
    return true;
  }
  // Sends until a packet arrives, or gives up.
  bool delivers(Node &from, Node &to, double seconds = 5.0) {
    int before = *to.received;
    return wait(
        [&] {
          send(from, to);
          return *to.received > before;
        },
        seconds);
  }
  td::actor::Scheduler &scheduler() {
    return scheduler_;
  }

 private:
  td::actor::Scheduler scheduler_;
};

}  // namespace

TEST(NumberedSetting, DecidesByGenerationAndContent) {
  tos::NumberedSetting<int> setting{7};
  ASSERT_TRUE(!setting.request(0, 7).move_as_ok());
  ASSERT_EQ(tos::kGenerationConflict, setting.request(0, 8).move_as_error().message().str());

  ASSERT_TRUE(setting.request(5, 8).move_as_ok());
  ASSERT_TRUE(!setting.request(5, 8).move_as_ok());
  ASSERT_EQ(tos::kGenerationConflict, setting.request(5, 9).move_as_error().message().str());
  // An older request is refused even if it asks for what is in force.
  ASSERT_EQ(tos::kStaleGeneration, setting.request(4, 8).move_as_error().message().str());
  ASSERT_EQ(5u, setting.generation());
  ASSERT_EQ(8, setting.value());
  // A newer one may ask for the same again.
  ASSERT_TRUE(setting.request(6, 8).move_as_ok());
  ASSERT_EQ(6u, setting.generation());
}

TEST(NumberedSetting, WaitersAreBounded) {
  tos::GenerationWaiters waiters;
  constexpr size_t extra = 5;
  std::vector<std::string> dropped;
  size_t finished = 0;
  for (size_t i = 0; i < tos::GenerationWaiters::MAX_WAITERS + extra; i++) {
    waiters.add([&](td::Result<td::Unit> result) {
      if (result.is_ok()) {
        finished++;
      } else {
        dropped.push_back(result.error().message().str());
      }
    });
  }
  ASSERT_EQ(tos::GenerationWaiters::MAX_WAITERS, waiters.size());
  ASSERT_EQ(extra, dropped.size());
  ASSERT_EQ(tos::kTooManyWaiters, dropped[0]);
  waiters.finish();
  ASSERT_EQ(tos::GenerationWaiters::MAX_WAITERS, finished);
  ASSERT_EQ(0u, waiters.size());

  waiters.add([&](td::Result<td::Unit> result) { dropped.push_back(result.error().message().str()); });
  waiters.cancel();
  ASSERT_EQ(tos::kSupersededGeneration, dropped.back());
}

using PortState = AdnlNetworkManager::PortStatus::State;

// Nothing changes for a node that never uses the switch, and the switch turns traffic off and on.
TEST(AdnlNetworkManager, TurnedOffAndOn) {
  NetworkManagerTest test;
  auto a = test.create_node();
  auto b = test.create_node();
  test.add_self_addr(a);
  test.add_self_addr(b);
  ASSERT_TRUE(test.delivers(a, b));
  ASSERT_TRUE(test.delivers(b, a));
  ASSERT_TRUE(PortState::open == test.status(b)[0].state);

  // The port is free as soon as the request is confirmed.
  test.set_enabled(b, false);
  ASSERT_TRUE(is_port_free(b.port));
  ASSERT_TRUE(PortState::closed == test.status(b)[0].state);
  int received_by_a = *a.received;
  int received_by_b = *b.received;
  for (int i = 0; i < 10; i++) {
    test.send(a, b);
    test.send(b, a);
  }
  test.run_for(0.3);
  ASSERT_EQ(received_by_a, a.received->load());
  ASSERT_EQ(received_by_b, b.received->load());

  test.set_enabled(b, true);
  ASSERT_TRUE(!is_port_free(b.port));
  ASSERT_TRUE(test.delivers(a, b));
  ASSERT_TRUE(test.delivers(b, a));
}

TEST(AdnlNetworkManager, RequestsFollowTheirGeneration) {
  NetworkManagerTest test;
  auto node = test.create_node();
  test.add_self_addr(node);
  auto answered = [&](const NetworkManagerTest::Answer &answer) {
    return test.wait([&] { return answer->has_value(); });
  };
  auto refused = [&](td::uint64 generation, bool enabled) {
    auto answer = test.request(node, generation, enabled);
    CHECK(answered(answer));
    return (*answer)->message().str();
  };
  test.set_enabled(node, true);
  test.set_enabled(node, false);
  ASSERT_EQ(2u, node.generation);
  ASSERT_EQ(tos::kStaleGeneration, refused(1, true));
  ASSERT_EQ(tos::kGenerationConflict, refused(2, true));
  ASSERT_TRUE(is_port_free(node.port));

  // The same request again is confirmed again.
  auto repeated = test.request(node, 2, false);
  ASSERT_TRUE(answered(repeated));
  ASSERT_TRUE((*repeated)->is_ok());

  // A request that still waits is told when a newer one takes over.
  int holder = bind_exclusive(node.port);
  ASSERT_TRUE(holder >= 0);
  auto waiting = test.request(node, 3, true);
  auto also_waiting = test.request(node, 3, true);
  test.run_for(0.2);
  ASSERT_TRUE(!waiting->has_value() && !also_waiting->has_value());
  auto off = test.request(node, 4, false);
  ASSERT_TRUE(answered(off));
  ASSERT_TRUE((*off)->is_ok());
  for (const auto &superseded : {waiting, also_waiting}) {
    ASSERT_EQ(tos::ErrorCode::cancelled, (*superseded)->code());
    ASSERT_EQ(tos::kSupersededGeneration, (*superseded)->message().str());
  }
  ::close(holder);
}

// Many switches at once, the last socket often still closing when the next request comes.
TEST(AdnlNetworkManager, ManySwitchesLoseNoPort) {
  NetworkManagerTest test;
  auto a = test.create_node();
  auto b = test.create_node();
  test.add_self_addr(a);
  test.add_self_addr(b);
  NetworkManagerTest::Answer last;
  for (int i = 0; i < 100; i++) {
    test.request(b, ++b.generation, false);
    if (i % 3 == 0) {
      test.run_for(0.002);
    }
    last = test.request(b, ++b.generation, true);
    if (i % 5 == 0) {
      ASSERT_TRUE(test.wait([&] { return last->has_value(); }));
    }
  }
  ASSERT_TRUE(test.wait([&] { return last->has_value(); }));
  ASSERT_TRUE((*last)->is_ok());
  ASSERT_EQ(1u, test.status(b).size());
  ASSERT_TRUE(test.delivers(a, b));
  ASSERT_TRUE(test.delivers(b, a));
  test.set_enabled(b, false);
  ASSERT_TRUE(is_port_free(b.port));
}

// Packets the closed socket had already read wait in the manager's mailbox behind the request.
TEST(AdnlNetworkManager, PacketsOfAClosedSocketAreDropped) {
  NetworkManagerTest test{3};
  auto a = test.create_node();
  auto b = test.create_node();
  test.add_self_addr(a);
  test.add_self_addr(b);
  ASSERT_TRUE(test.delivers(a, b));
  test.run_for(0.2);
  int received = *b.received;

  std::promise<void> held;
  std::atomic<bool> holding{false};
  test.scheduler().run_in_context([&] {
    td::actor::send_lambda(b.manager, [&] {
      holding = true;
      held.get_future().wait();
    });
  });
  ASSERT_TRUE(test.wait([&] { return holding.load(); }));
  auto off = test.request(b, ++b.generation, false);
  for (int i = 0; i < 20; i++) {
    test.send(a, b);
  }
  test.run_for(0.3);
  held.set_value();
  ASSERT_TRUE(test.wait([&] { return off->has_value(); }));
  ASSERT_EQ(received, b.received->load());
}

TEST(AdnlNetworkManager, AddressAddedWhileOffOpensWhenTurnedOn) {
  NetworkManagerTest test;
  auto a = test.create_node();
  auto b = test.create_node();
  test.add_self_addr(a);
  test.set_enabled(b, false);
  test.add_self_addr(b);
  test.run_for(0.2);
  ASSERT_TRUE(is_port_free(b.port));

  test.set_enabled(b, true);
  ASSERT_TRUE(test.delivers(a, b));
  ASSERT_TRUE(test.delivers(b, a));
}

// Another program holds the port when it should open again. The node lives on, says so, and takes the
// port once it is free.
TEST(AdnlNetworkManager, ATakenPortIsRetried) {
  NetworkManagerTest test;
  auto a = test.create_node();
  auto b = test.create_node();
  test.add_self_addr(a);
  test.add_self_addr(b);
  ASSERT_TRUE(test.delivers(a, b));

  test.set_enabled(b, false);
  int holder = bind_exclusive(b.port);
  ASSERT_TRUE(holder >= 0);
  auto on = test.request(b, ++b.generation, true);
  test.send(b, a);
  test.run_for(1.5);
  ASSERT_TRUE(PortState::retrying == test.status(b)[0].state);
  ASSERT_TRUE(!on->has_value());

  // Turned off while it retries: confirmed at once, and it does not take the port later.
  test.set_enabled(b, false);
  ASSERT_EQ(tos::ErrorCode::cancelled, (*on)->code());
  ASSERT_TRUE(PortState::closed == test.status(b)[0].state);
  ::close(holder);
  test.run_for(1.5);
  ASSERT_TRUE(is_port_free(b.port));

  holder = bind_exclusive(b.port);
  on = test.request(b, ++b.generation, true);
  // Longer than a second, so an attempt that fails is followed by another one.
  test.run_for(1.5);
  ASSERT_TRUE(!on->has_value());
  ::close(holder);
  ASSERT_TRUE(test.wait([&] { return on->has_value(); }, 2.0));
  ASSERT_TRUE((*on)->is_ok());
  ASSERT_TRUE(test.delivers(a, b));
  ASSERT_TRUE(test.delivers(b, a));
}

// A proxy forwards only to a port that has registered with it, so a port that opens again registers at
// once instead of at the next periodic registration.
TEST(AdnlNetworkManager, AnOpenedPortRegistersWithItsProxy) {
  int proxy_fd = bind_exclusive(0);
  auto registrations = [&, count = 0]() mutable {
    char buffer[2048];
    while (::recv(proxy_fd, buffer, sizeof(buffer), MSG_DONTWAIT) > 0) {
      count++;
    }
    return count;
  };
  {
    NetworkManagerTest test;
    auto node = test.create_node();
    td::Bits256 proxy_id;
    proxy_id.as_slice().fill('p');
    auto proxy_config =
        tos::create_tl_object<tos::tos_api::adnl_proxy_fast>(proxy_id, td::BufferSlice(std::string(32, 'k')));
    auto proxy = tos::adnl::AdnlProxy::create(*proxy_config).move_as_ok();
    tos::adnl::AdnlCategoryMask mask;
    mask[0] = true;
    test.scheduler().run_in_context([&] {
      td::actor::send_closure(node.manager, &AdnlNetworkManager::add_proxy_addr, loopback(bound_port(proxy_fd)),
                              static_cast<td::uint16>(node.port), proxy, mask, 0);
    });
    ASSERT_TRUE(test.wait([&] { return registrations() == 1; }));

    test.set_enabled(node, false);
    ASSERT_TRUE(is_port_free(node.port));
    ASSERT_EQ(1, registrations());
    test.set_enabled(node, true);
    ASSERT_TRUE(test.wait([&] { return registrations() == 2; }));
  }
  ::close(proxy_fd);
}
