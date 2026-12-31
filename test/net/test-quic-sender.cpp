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
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <barrier>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <future>
#include <iostream>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <utility>
#include <vector>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include "../published-value.h"
#include "adnl/adnl-network-manager.h"
#include "adnl/adnl-peer-table.h"
#include "adnl/adnl-peer-table.hpp"
#include "adnl/adnl.h"
#include "adnl/utils.hpp"
#include "auto/tl/tos_api.hpp"
#include "common/errorcode.h"
#include "keyring/keyring.h"
#include "keys/keys.hpp"
#include "quic/quic-pimpl.h"
#include "quic/quic-sender.h"
#include "quic/quic-server.h"
#include "td/actor/coro_task.h"
#include "td/actor/coro_utils.h"
#include "td/utils/HashMap.h"
#include "td/utils/OptionParser.h"
#include "td/utils/Random.h"
#include "td/utils/Time.h"
#include "td/utils/Timer.h"
#include "td/utils/crypto.h"
#include "td/utils/format.h"
#include "td/utils/port/IPAddress.h"
#include "td/utils/port/UdpSocketFd.h"
#include "td/utils/port/detail/NativeFd.h"
#include "td/utils/port/path.h"
#include "td/utils/port/signals.h"
#include "td/utils/tests.h"
#include "tl-utils/common-utils.hpp"

#include "scripted-dht.h"

namespace tos::quic {

struct QuicSenderTest : QuicSender {
  using QuicSender::NODE_PORT_OFFSET;

  QuicSenderTest() : QuicSender({}, {}) {
  }

  td::actor::Task<td::Unit> expired_waiter_ownership() {
    auto& sender = *this;
    for (bool started : {false, true}) {
      auto connection = sender.get_or_create_connection({});
      connection->init_started = started;
      // Model a deadline crossing after the query's first check and connection lookup.
      auto result = co_await sender.wait_connection_ready(connection, td::Timestamp::in(-1)).wrap();
      ASSERT_TRUE(result.is_error());
      ASSERT_EQ(ErrorCode::timeout, result.error().code());
      ASSERT_EQ(started ? 1u : 0u, sender.outbound_.size());
      ASSERT_TRUE(sender.waiter_timeouts_.empty());
      ASSERT_TRUE(connection->waiting_ready.empty());
      if (started) {
        ASSERT_TRUE(sender.outbound_.begin()->second == connection);
      }
    }

    sender.outbound_.clear();
    bool expired = false;
    Waiter::Queue waiting;
    auto waiter = waiting.emplace(waiting.end(), waiting, td::make_promise([&](td::Result<td::Unit> result) {
                                    ASSERT_TRUE(result.is_error());
                                    // Callbacks must finish before a new, unstarted connection is published.
                                    ASSERT_TRUE(sender.outbound_.empty());
                                    expired = true;
                                  }));
    waiter->position = waiter;
    sender.waiter_timeouts_.insert(td::Timestamp::in(-1), &*waiter);
    auto connection = sender.get_or_create_connection({});
    ASSERT_TRUE(expired);
    ASSERT_TRUE(waiting.empty());
    auto result = co_await sender.wait_connection_ready(connection, td::Timestamp::in(-1)).wrap();
    ASSERT_TRUE(result.is_error());
    ASSERT_TRUE(sender.outbound_.empty());
    co_return td::Unit{};
  }

  static size_t path_proofs(const QuicSender& sender) {
    return sender.path_proofs_.size();
  }

  static AdnlPath dial_path(int seed) {
    td::Bits256 local = td::Bits256::zero();
    td::Bits256 peer = td::Bits256::zero();
    local.as_slice()[0] = 1;
    peer.as_slice()[0] = static_cast<unsigned char>(seed);
    return {adnl::AdnlNodeIdShort{local}, adnl::AdnlNodeIdShort{peer}};
  }

  // A caller that would start a dial inside the backoff window fails at once
  // with the last dial's error; it starts no connection, leaves no waiter, and
  // removes the placeholder so a later caller can dial afresh.
  td::actor::Task<td::Unit> dial_backoff_fails_fast() {
    auto& sender = *this;
    auto path = dial_path(1);
    sender.dial_backoff_.configure(30.0, 60.0);
    ASSERT_EQ(30.0, sender.dial_backoff_.on_failure(path, td::Status::Error("handshake failed"), td::Time::now()));
    auto connection = sender.get_or_create_connection(path);
    ASSERT_EQ(1u, sender.outbound_.size());
    // The deadline is short so that, were a dial started, the caller would get
    // a timeout instead of the backoff error.
    auto result = co_await sender.wait_connection_ready(connection, td::Timestamp::in(0.5)).wrap();
    ASSERT_TRUE(result.is_error());
    auto message = result.error().message().str();
    ASSERT_TRUE(message.starts_with(kDialBackoffErrorPrefix));
    ASSERT_TRUE(message.find("handshake failed") != std::string::npos);
    ASSERT_TRUE(!connection->init_started);
    ASSERT_TRUE(connection->waiting_ready.empty());
    ASSERT_TRUE(sender.waiter_timeouts_.empty());
    ASSERT_TRUE(sender.outbound_.empty());
    // A path that is not backed off is unaffected.
    ASSERT_TRUE(sender.dial_backoff_.check(dial_path(2), td::Time::now()).is_ok());
    sender.dial_backoff_.on_success(path);
    co_return td::Unit{};
  }

  td::Status close_connection_for_test(AdnlPath path, bool is_outbound, bool is_ready) {
    auto connection = std::make_shared<Connection>();
    connection->path = path;
    connection->is_outbound = is_outbound;
    connection->is_ready = is_ready;
    connection->init_started = true;
    connection->cid = QuicConnectionId::random();
    by_cid_.emplace(connection->cid, connection);
    (is_outbound ? outbound_ : inbound_)[path] = connection;
    on_closed(connection->cid, false);
    if (is_outbound && !is_ready) {
      // Its dial round ends once no address is left.
      on_dial_round_failed(path, connection, td::Status::Error("connection closed"));
    }
    if (by_cid_.contains(connection->cid) || outbound_.contains(path) || inbound_.contains(path)) {
      return td::Status::Error("closed connection still tracked");
    }
    return td::Status::OK();
  }

  // A pending query ends with the timeout code only if the peer went silent.
  td::actor::Task<td::Unit> only_idle_close_is_a_timeout() {
    for (bool idle : {true, false}) {
      auto connection = std::make_shared<Connection>();
      connection->path = dial_path(1);
      connection->is_outbound = true;
      connection->is_ready = true;
      connection->init_started = true;
      connection->cid = QuicConnectionId::random();
      by_cid_.emplace(connection->cid, connection);
      outbound_[connection->path] = connection;
      std::optional<td::Status> error;
      connection->responses.emplace(0, td::make_promise([&](td::Result<td::BufferSlice> result) {
                                      ASSERT_TRUE(result.is_error());
                                      error = result.move_as_error();
                                    }));
      auto cid = connection->cid;
      connection = nullptr;
      on_closed(cid, idle);
      ASSERT_TRUE(error.has_value());
      ASSERT_EQ(idle, error->code() == ErrorCode::timeout);
      ASSERT_EQ(td::Slice("connection closed"), error->message());
    }
    co_return td::Unit{};
  }

  // All addresses of a dial round share one connection object, so a dial that goes silent must leave no idle
  // mark on it. This checks only the mark: the test calls on_closed for the silent dial itself, adds a query to
  // the same object and drops the object. No second address connects, and no sender stops.
  td::actor::Task<td::Unit> a_silent_dial_leaves_no_idle_mark() {
    auto connection = std::make_shared<Connection>();
    connection->path = dial_path(2);
    connection->is_outbound = true;
    connection->init_started = true;
    connection->cid = QuicConnectionId::random();
    by_cid_.emplace(connection->cid, connection);
    outbound_[connection->path] = connection;
    on_closed(connection->cid, true);
    td::Status error;
    connection->responses.emplace(
        0, td::make_promise([&](td::Result<td::BufferSlice> result) { error = result.move_as_error(); }));
    outbound_.erase(connection->path);
    connection = nullptr;
    ASSERT_TRUE(error.is_error());
    ASSERT_TRUE(error.code() != ErrorCode::timeout);
    co_return td::Unit{};
  }

  // Only an outbound connection that closes before it became ready arms the
  // backoff; a ready one closing later, or an inbound one, does not.
  td::actor::Task<td::Unit> dial_backoff_arms_only_on_failed_dials() {
    auto& sender = *this;
    sender.dial_backoff_.configure(1.0, 60.0);
    auto ready_out = dial_path(1);
    auto inbound = dial_path(2);
    auto failed_out = dial_path(3);
    close_connection_for_test(ready_out, true, true).ensure();
    close_connection_for_test(inbound, false, true).ensure();
    ASSERT_EQ(0u, sender.dial_backoff_.size());
    close_connection_for_test(failed_out, true, false).ensure();
    ASSERT_EQ(1u, sender.dial_backoff_.size());
    ASSERT_EQ(1.0, sender.dial_backoff_.delay(failed_out));
    ASSERT_TRUE(sender.dial_backoff_.check(failed_out, td::Time::now()).is_error());
    // A ready connection on a path that is already backed off neither grows
    // nor clears its window when it closes.
    close_connection_for_test(failed_out, true, true).ensure();
    ASSERT_EQ(1.0, sender.dial_backoff_.delay(failed_out));
    close_connection_for_test(failed_out, true, false).ensure();
    ASSERT_EQ(2.0, sender.dial_backoff_.delay(failed_out));
    sender.dial_backoff_.on_success(failed_out);
    co_return td::Unit{};
  }

  // A completed handshake with the peer clears its backoff, whichever side
  // dialed.
  td::actor::Task<td::Unit> dial_backoff_cleared_by_handshake() {
    auto& sender = *this;
    sender.dial_backoff_.configure(30.0, 60.0);
    auto inbound = dial_path(1);
    auto outbound = dial_path(2);
    auto other = dial_path(3);
    for (auto path : {inbound, outbound, other}) {
      sender.dial_backoff_.on_failure(path, td::Status::Error("handshake failed"), td::Time::now());
    }
    ASSERT_EQ(3u, sender.dial_backoff_.size());

    auto cid = QuicConnectionId::random();
    sender.on_connected({}, cid, inbound.first, inbound.second, false);
    ASSERT_TRUE(sender.inbound_.contains(inbound));
    ASSERT_TRUE(sender.dial_backoff_.check(inbound, td::Time::now()).is_ok());
    ASSERT_EQ(2u, sender.dial_backoff_.size());

    auto connection = std::make_shared<Connection>();
    connection->path = outbound;
    connection->is_outbound = true;
    connection->init_started = true;
    connection->cid = QuicConnectionId::random();
    sender.by_cid_.emplace(connection->cid, connection);
    sender.outbound_[outbound] = connection;
    sender.on_connected({}, connection->cid, outbound.first, outbound.second, true);
    ASSERT_TRUE(connection->is_ready);
    ASSERT_TRUE(sender.dial_backoff_.check(outbound, td::Time::now()).is_ok());
    ASSERT_EQ(1u, sender.dial_backoff_.size());
    ASSERT_TRUE(sender.dial_backoff_.check(other, td::Time::now()).is_error());

    sender.on_closed(cid, false);
    sender.on_closed(connection->cid, false);
    sender.dial_backoff_.on_success(other);
    co_return td::Unit{};
  }

  // The answer of a request, empty until it comes.
  using Answer = std::shared_ptr<std::optional<td::Status>>;
  Answer request_allowlist(td::uint64 generation, bool enabled) {
    auto answer = std::make_shared<std::optional<td::Status>>();
    set_ip_allowlist(generation, QuicIpAllowlist{.enabled = enabled}, [answer](td::Result<td::Unit> result) {
      *answer = result.is_ok() ? td::Status::OK() : result.move_as_error();
    });
    return answer;
  }

  // A server that has stopped, so it answers nothing.
  static td::actor::ActorOwn<QuicServer> dead_server() {
    class NoCallback final : public QuicServer::Callback {
      td::Status on_connected(QuicConnectionId, td::SecureString, td::SecureString, bool, const std::string&) override {
        return td::Status::OK();
      }
      td::Status on_stream(QuicConnectionId, QuicStreamID, td::BufferSlice, bool, const td::IPAddress&) override {
        return td::Status::OK();
      }
      void on_closed(QuicConnectionId, bool) override {
      }
      void on_stream_closed(QuicConnectionId, QuicStreamID) override {
      }
      void set_peer_mtu_callback(std::function<td::uint64(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort)>) override {
      }
    };
    auto key = td::Ed25519::generate_private_key().move_as_ok();
    auto server = QuicServer::create(0, std::make_unique<NoCallback>(), 4096,
                                     ServerIdentity{.local_id = adnl::AdnlNodeIdShort::zero(), .key = std::move(key)})
                      .move_as_ok();
    auto id = server.get();
    server.reset();
    return td::actor::ActorOwn<QuicServer>(std::move(id));
  }

  // The servers of this test are dead, so every confirmation is lost unless the test gives it.
  td::actor::Task<td::Unit> allowlist_confirmations() {
    auto error = [](const Answer& answer) {
      CHECK(answer->has_value());
      return (*answer)->is_ok() ? std::string("ok") : (*answer)->message().str();
    };
    servers_by_port_[1] = Server{.actor = dead_server(), .confirmed_allowlist = 0};
    servers_by_port_[2] = Server{.actor = dead_server(), .confirmed_allowlist = 0};

    auto first = request_allowlist(1, true);
    ASSERT_TRUE(!first->has_value());
    on_allowlist_confirmed(1, 1);
    ASSERT_TRUE(!first->has_value());
    on_allowlist_confirmed(2, 1);
    ASSERT_EQ("ok", error(first));
    ASSERT_EQ("ok", error(request_allowlist(1, true)));
    ASSERT_EQ(kGenerationConflict, error(request_allowlist(1, false)));

    // Turned off, then on again before either server has answered. The late answers to the first of
    // the two say nothing about the second.
    auto off = request_allowlist(2, false);
    auto on = request_allowlist(3, true);
    ASSERT_EQ(kSupersededGeneration, error(off));
    ASSERT_EQ(kStaleGeneration, error(request_allowlist(2, false)));
    on_allowlist_confirmed(1, 2);
    on_allowlist_confirmed(2, 2);
    ASSERT_TRUE(!on->has_value());
    ASSERT_EQ(1u, servers_by_port_[1].confirmed_allowlist);
    on_allowlist_confirmed(1, 3);
    on_allowlist_confirmed(2, 3);
    ASSERT_EQ("ok", error(on));

    // A server that is gone is not waited for.
    off = request_allowlist(4, false);
    on_allowlist_confirmed(1, 4);
    ASSERT_TRUE(!off->has_value());
    servers_by_port_.erase(2);
    on_allowlist_confirmed(2, 4);
    ASSERT_EQ("ok", error(request_allowlist(4, false)));
    ASSERT_EQ("ok", error(off));
    servers_by_port_.clear();
    co_return td::Unit{};
  }

  // Runs on the sender's own actor.
  static void forget_confirmations(QuicSender& sender) {
    for (auto& [_, server] : sender.servers_by_port_) {
      server.confirmed_allowlist = 0;
    }
  }
  static double backoff_delay(QuicSender& sender, AdnlPath path) {
    return sender.dial_backoff_.delay(path);
  }
  static std::string outbound_address(QuicSender& sender, AdnlPath path) {
    auto it = sender.outbound_.find(path);
    return it == sender.outbound_.end() || !it->second->is_ready ? "" : PSTRING() << it->second->remote;
  }
  static std::string outbound_cid(QuicSender& sender, AdnlPath path) {
    auto it = sender.outbound_.find(path);
    return it == sender.outbound_.end() ? "" : PSTRING() << it->second->cid;
  }
  static void change_endpoints(QuicSender& sender, adnl::QuicEndpointMap endpoints) {
    sender.on_endpoints_changed(std::move(endpoints));
  }
  // Closes every connection of the path without telling the peer.
  static void close_path(QuicSender& sender, AdnlPath path) {
    for (auto* connections : {&sender.outbound_, &sender.inbound_}) {
      if (auto it = connections->find(path); it != connections->end() && it->second->is_ready) {
        td::actor::send_closure(it->second->server, &QuicServer::on_connection_closed, it->second->cid);
      }
    }
  }
  static void arm_backoff(QuicSender& sender, AdnlPath path) {
    sender.dial_backoff_.on_failure(path, td::Status::Error("handshake failed"), td::Time::now());
  }
};

}  // namespace tos::quic

namespace {

constexpr int kPortBlockSize = 100;
constexpr int kQuicPortOffset = tos::quic::QuicSenderTest::NODE_PORT_OFFSET;
constexpr int kLastAdnlPort = 65535 - kQuicPortOffset;
static_assert(kQuicPortOffset % kPortBlockSize == 0);

// An invalid starting port has an empty range. Validate it before the block arithmetic.
constexpr int port_block_end(int port) {
  if (port < 1 || port > kLastAdnlPort) {
    return port;
  }
  return std::min((port / kPortBlockSize + 1) * kPortBlockSize, kLastAdnlPort + 1);
}

// UDP nodes use SO_REUSEADDR, so probing their ports cannot exclude another
// test process. Reserve each ADNL block and its QUIC block with two bound TCP
// sockets on loopback. Binds without address reuse are exclusive across users
// in the network namespace. The kernel releases them when the descriptors close.
class TestPortAllocator {
 public:
  void set_base(int port) {
    std::lock_guard<std::mutex> guard(mutex_);
    LOG_CHECK(locks_.empty()) << "the base port must be set before any port is handed out";
    next_ = block_end_ = port;
  }

  int next() {
    std::lock_guard<std::mutex> guard(mutex_);
    while (next_ == block_end_) {
      block_end_ = port_block_end(next_);
      LOG_CHECK(next_ < block_end_) << "no test port pair left at port " << next_;
      if (!claim_pair(next_ / kPortBlockSize)) {
        next_ = block_end_;
      }
    }
    return next_++;
  }

 private:
  // Each UDP block maps to one unprivileged TCP port. An unrelated TCP bind
  // there also makes us skip the block. These sockets never listen or connect.
  static td::NativeFd lock_block(int block) {
    constexpr int kFirstLockPort = 20000;
#ifdef SOCK_CLOEXEC
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
#endif
    LOG_CHECK(fd >= 0) << OS_ERROR("socket");
    td::NativeFd lock(fd);
#ifndef SOCK_CLOEXEC
    LOG_CHECK(::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0) << OS_ERROR("fcntl");
#endif
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<uint16_t>(kFirstLockPort + block));
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0) {
      return lock;
    }
    auto error = OS_ERROR("bind port block");
    LOG_CHECK(error.code() == EADDRINUSE) << error;
    return {};
  }

  bool claim_pair(int block) {
    auto adnl = lock_block(block);
    if (!adnl) {
      return false;
    }
    auto quic = lock_block(block + kQuicPortOffset / kPortBlockSize);
    if (!quic) {
      return false;
    }
    locks_.push_back(std::move(adnl));
    locks_.push_back(std::move(quic));
    return true;
  }

  std::mutex mutex_;
  int next_{21000};
  int block_end_{21000};
  std::vector<td::NativeFd> locks_;
};

struct Config {
  TestPortAllocator ports;
  std::string db_root{"tmp-dir-test-quic-sender"};
  int threads{4};
  double timeout{60.0};
  int large_nodes{5};
  int large_queries{1000};
  int large_size{131072};
  // Every server starts with an enabled allowlist that holds the loopback addresses the tests use.
  bool with_allowlist{false};
};

Config g_config;

int next_port() {
  return g_config.ports.next();
}

tos::PrivateKey make_key(int seed) {
  td::Bits256 hash;
  auto seed_str = std::to_string(seed);
  td::sha256(td::Slice(seed_str), hash.as_slice());
  return tos::PrivateKey{tos::privkeys::Ed25519{hash}};
}

tos::adnl::AdnlAddressList make_addr_list(td::Slice ip_str, int port) {
  td::IPAddress ip;
  ip.init_host_port(PSTRING() << ip_str << ":" << port).ensure();
  tos::adnl::AdnlAddressList list;
  list.add_udp_adnl_address(ip).ensure();
  list.set_version(static_cast<td::int32>(td::Clocks::system()));
  list.set_reinit_date(tos::adnl::Adnl::adnl_start_time());
  return list;
}

// A stream budget whose per-source share is the whole budget, for tests of the
// global bound that run every connection from one loopback source.
std::shared_ptr<tos::quic::QuicInboundStreamBudget> global_stream_budget(size_t max_streams, size_t max_bytes) {
  return std::make_shared<tos::quic::QuicInboundStreamBudget>(max_streams, max_bytes, max_streams, max_bytes);
}

// The same for the transport budget.
std::shared_ptr<tos::quic::QuicTransportMemoryBudget> global_transport_budget(size_t limit) {
  return std::make_shared<tos::quic::QuicTransportMemoryBudget>(limit, limit);
}

tos::quic::QuicServer::Options quic_test_options() {
  tos::quic::QuicServer::Options options;
  options.flood_control.reset();
  options.new_connection_rate_limit_capacity = 0;
  if (g_config.with_allowlist) {
    tos::quic::QuicIpAllowlist list{.enabled = true};
    for (td::uint32 i = 0; i < 256; i++) {
      list.ipv4.insert((127u << 24) + i);
    }
    options.ip_allowlist = tos::NumberedSetting<tos::quic::QuicIpAllowlist>(std::move(list));
  }
  return options;
}

// A peer table whose one-way deliveries wait, unconsumed, until the test
// releases them: a consumer deliberately paused with messages in its queue.
struct PausedDeliveries {
  std::mutex mutex;
  std::vector<std::pair<td::BufferSlice, std::shared_ptr<void>>> waiting;
  size_t count() {
    std::lock_guard lock(mutex);
    return waiting.size();
  }
  void release_all() {
    std::vector<std::pair<td::BufferSlice, std::shared_ptr<void>>> taken;
    {
      std::lock_guard lock(mutex);
      taken.swap(waiting);
    }
  }
};

class PausingPeerTable final : public tos::adnl::AdnlPeerTableImpl {
 public:
  PausingPeerTable(std::string db_root, td::actor::ActorId<tos::keyring::Keyring> keyring,
                   std::shared_ptr<PausedDeliveries> paused)
      : AdnlPeerTableImpl(std::move(db_root), keyring), paused_(std::move(paused)) {
  }
  void deliver_holding(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data,
                       std::shared_ptr<void> held) override {
    std::lock_guard lock(paused_->mutex);
    paused_->waiting.emplace_back(std::move(data), std::move(held));
  }

 private:
  std::shared_ptr<PausedDeliveries> paused_;
};

// A query handler that answers nothing until the test releases it: a
// downstream consumer deliberately paused.
struct HeldQueries {
  std::mutex mutex;
  std::vector<std::pair<td::BufferSlice, td::Promise<td::BufferSlice>>> held;
  size_t count() {
    std::lock_guard lock(mutex);
    return held.size();
  }
  void release_all() {
    std::vector<std::pair<td::BufferSlice, td::Promise<td::BufferSlice>>> taken;
    {
      std::lock_guard lock(mutex);
      taken.swap(held);
    }
    for (auto& [data, promise] : taken) {
      promise.set_value(std::move(data));
    }
  }
};

class HoldingCallback : public tos::adnl::Adnl::Callback {
 public:
  explicit HoldingCallback(std::shared_ptr<HeldQueries> held) : held_(std::move(held)) {
  }
  void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }
  void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    std::lock_guard lock(held_->mutex);
    held_->held.emplace_back(std::move(data), std::move(promise));
  }

 private:
  std::shared_ptr<HeldQueries> held_;
};

class EchoCallback : public tos::adnl::Adnl::Callback {
 public:
  std::shared_ptr<std::vector<td::BufferSlice>> received_messages;

  explicit EchoCallback(std::shared_ptr<std::vector<td::BufferSlice>> msgs = nullptr)
      : received_messages(std::move(msgs)) {
  }

  void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data) override {
    LOG(ERROR) << "receive message message";
    if (received_messages) {
      received_messages->push_back(std::move(data));
    }
  }

  void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    promise.set_value(std::move(data));
  }
};

class DelayedResponse : public td::actor::Actor {
 public:
  DelayedResponse(double delay, td::BufferSlice data, td::Promise<td::BufferSlice> promise)
      : delay_(delay), data_(std::move(data)), promise_(std::move(promise)) {
  }

  void start_up() override {
    alarm_timestamp() = td::Timestamp::in(delay_);
  }

  void alarm() override {
    promise_.set_value(std::move(data_));
    stop();
  }

 private:
  double delay_;
  td::BufferSlice data_;
  td::Promise<td::BufferSlice> promise_;
};

class SlowEchoCallback : public tos::adnl::Adnl::Callback {
 public:
  double delay_seconds;

  explicit SlowEchoCallback(double delay) : delay_seconds(delay) {
  }

  void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }

  void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    td::actor::create_actor<DelayedResponse>("delay", delay_seconds, std::move(data), std::move(promise)).release();
  }
};

class LimitedEchoCallback : public tos::adnl::Adnl::Callback {
 public:
  td::uint64 max_query_size;

  explicit LimitedEchoCallback(td::uint64 limit) : max_query_size(limit) {
  }

  void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }

  void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    if (data.size() > max_query_size) {
      promise.set_error(td::Status::Error("query too large"));
      return;
    }
    promise.set_value(std::move(data));
  }
};

class NeverRespondCallback : public tos::adnl::Adnl::Callback {
 public:
  std::vector<td::Promise<td::BufferSlice>> pending_;

  void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }

  void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    pending_.push_back(std::move(promise));
  }
};

class StaticResponseCallback : public tos::adnl::Adnl::Callback {
 public:
  explicit StaticResponseCallback(std::string response) : response_(std::move(response)) {
  }

  void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }

  void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice,
                     td::Promise<td::BufferSlice> promise) override {
    promise.set_value(td::BufferSlice(td::Slice(response_)));
  }

 private:
  std::string response_;
};

struct TestNode {
  tos::adnl::AdnlNodeIdShort id;
  tos::PrivateKey key;
  std::string ip{"127.0.0.1"};
  int port{0};

  td::actor::ActorOwn<tos::keyring::Keyring> keyring;
  td::actor::ActorOwn<tos::adnl::AdnlNetworkManager> network_manager;
  td::actor::ActorOwn<tos::adnl::Adnl> adnl;
  td::actor::ActorOwn<tos::quic::QuicSender> quic_sender;
  std::shared_ptr<std::vector<td::BufferSlice>> received_messages;

  TestNode() = default;
  TestNode(TestNode&&) = default;
  TestNode& operator=(TestNode&&) = default;
};

class TestRunner : public td::actor::Actor {
 public:
  using TestFunc = std::function<td::actor::Task<td::Unit>(TestRunner&)>;

  TestRunner(std::string db_root, double timeout, TestFunc test)
      : db_root_(std::move(db_root)), timeout_(timeout), test_(std::move(test)) {
  }

  void start_up() override {
    alarm_timestamp() = td::Timestamp::in(timeout_);
    [](td::actor::Task<td::Unit> task) -> td::actor::Task<td::Unit> {
      (co_await std::move(task).wrap()).ensure();
      co_await td::actor::Yield{};
      td::actor::SchedulerContext::get().stop();
      co_return td::Unit{};
    }(test_(*this))
                                              .start_immediate()
                                              .detach("test");
  }

  void alarm() override {
    LOG(FATAL) << "Test timeout after " << timeout_ << "s";
  }

  td::actor::Task<TestNode> create_node(std::string name, int port, std::optional<tos::PrivateKey> key = std::nullopt,
                                        std::string ip = "127.0.0.1",
                                        std::optional<tos::quic::QuicServer::Options> options = std::nullopt) {
    TestNode node;
    node.ip = ip;
    node.port = port;
    node.key = key.value_or(make_key(port));
    node.id = tos::adnl::AdnlNodeIdShort{node.key.compute_public_key().compute_short_id()};

    std::string db = db_root_ + "/" + name;
    td::rmrf(db).ignore();
    td::mkdir(db).ensure();

    node.keyring = tos::keyring::Keyring::create(db);
    node.network_manager = tos::adnl::AdnlNetworkManager::create(static_cast<td::uint16>(port));
    node.adnl = tos::adnl::Adnl::create(db, node.keyring.get());

    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::register_network_manager, node.network_manager.get());

    tos::adnl::AdnlCategoryMask cat_mask;
    cat_mask[0] = true;
    td::IPAddress addr;
    addr.init_host_port(PSTRING() << ip << ":" << port).ensure();
    td::actor::send_closure(node.network_manager, &tos::adnl::AdnlNetworkManager::add_self_addr, addr,
                            std::move(cat_mask), 0);

    co_await td::actor::ask(node.keyring, &tos::keyring::Keyring::add_key, node.key, true);

    auto addr_list = make_addr_list(ip, port);
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::add_id,
                            tos::adnl::AdnlNodeIdFull{node.key.compute_public_key()}, addr_list, td::uint8(0));

    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, node.id, "Q", std::make_unique<EchoCallback>());

    node.received_messages = std::make_shared<std::vector<td::BufferSlice>>();
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, node.id, "M",
                            std::make_unique<EchoCallback>(node.received_messages));

    node.quic_sender = td::actor::create_actor<tos::quic::QuicSender>(
        "quic-" + name, td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(node.adnl.get()), node.keyring.get(),
        options ? std::move(*options) : quic_test_options());

    td::actor::send_closure(node.quic_sender, &tos::quic::QuicSender::add_id, node.id);

    co_await td::actor::Yield{};
    co_return std::move(node);
  }

  static void add_peer(TestNode& from, const TestNode& to) {
    auto addr_list = make_addr_list(to.ip, to.port);
    td::actor::send_closure(from.adnl, &tos::adnl::Adnl::add_peer, from.id,
                            tos::adnl::AdnlNodeIdFull{to.key.compute_public_key()}, addr_list);
  }

  void set_slow_echo(TestNode& node, double delay) {
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, node.id, "S",
                            std::make_unique<SlowEchoCallback>(delay));
  }

  void set_never_respond(TestNode& node) {
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, node.id, "X",
                            std::make_unique<NeverRespondCallback>());
  }

  void set_static_response(TestNode& node, std::string prefix, std::string response) {
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, node.id, std::move(prefix),
                            std::make_unique<StaticResponseCallback>(std::move(response)));
  }

  // QuicSender::add_id registers a local id asynchronously, and create_node returns before that
  // finishes. Registration stores the key first and the QUIC server for the id last, so a query
  // sent in between fails at once with one of the two errors below (QuicSender's connection setup);
  // on a slow host that is the first query of a test. Only these setup errors are retried, so every
  // other outcome reaches the test unchanged. wait_local_id_registered covers the same race for the
  // waiter tests by completing one real query before they measure anything.
  static bool local_id_registration_pending(const td::Status& error) {
    auto message = error.message();
    return message == "no local key for source ADNL ID" || message == "no QuicServer for local id";
  }

  template <class Issue>
  static td::actor::Task<td::BufferSlice> retry_while_local_id_pending(Issue issue) {
    auto deadline = td::Timestamp::in(5.0);
    while (true) {
      auto result = co_await issue().wrap();
      if (result.is_ok() || !local_id_registration_pending(result.error()) || deadline.is_in_past()) {
        co_return std::move(result);
      }
      co_await td::actor::coro_sleep(td::Timestamp::in(0.02));
    }
  }

  td::actor::Task<td::BufferSlice> send_never_respond_query(TestNode& from, TestNode& to, td::Slice data,
                                                            double timeout, td::uint64 max_answer_size) {
    co_return co_await retry_while_local_id_pending([&]() -> td::actor::Task<td::BufferSlice> {
      td::BufferSlice query(1 + data.size());
      query.as_slice()[0] = 'X';
      query.as_slice().substr(1).copy_from(data);

      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(from.quic_sender, &tos::quic::QuicSender::send_query_ex, from.id, to.id, std::string("X"),
                              std::move(promise), td::Timestamp::in(timeout), std::move(query), max_answer_size);
      co_return co_await std::move(future);
    });
  }

  td::actor::Task<td::BufferSlice> send_query(TestNode& from, TestNode& to, td::Slice data) {
    co_return co_await retry_while_local_id_pending([&]() -> td::actor::Task<td::BufferSlice> {
      td::BufferSlice query(1 + data.size());
      query.as_slice()[0] = 'Q';
      query.as_slice().substr(1).copy_from(data);

      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(from.quic_sender, &tos::quic::QuicSender::send_query, from.id, to.id, std::string("Q"),
                              std::move(promise), td::Timestamp::in(30.0), std::move(query));
      co_return co_await std::move(future);
    });
  }

  static td::actor::Task<td::BufferSlice> send_query_ex(TestNode& from, TestNode& to, td::Slice data, double timeout,
                                                        td::uint64 max_answer_size) {
    co_return co_await retry_while_local_id_pending([&]() -> td::actor::Task<td::BufferSlice> {
      td::BufferSlice query(1 + data.size());
      query.as_slice()[0] = 'Q';
      query.as_slice().substr(1).copy_from(data);

      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(from.quic_sender, &tos::quic::QuicSender::send_query_ex, from.id, to.id, std::string("Q"),
                              std::move(promise), td::Timestamp::in(timeout), std::move(query), max_answer_size);
      co_return co_await std::move(future);
    });
  }

  td::actor::Task<td::BufferSlice> send_slow_query_ex(TestNode& from, TestNode& to, td::Slice data, double timeout,
                                                      td::uint64 max_answer_size) {
    co_return co_await retry_while_local_id_pending([&]() -> td::actor::Task<td::BufferSlice> {
      td::BufferSlice query(1 + data.size());
      query.as_slice()[0] = 'S';
      query.as_slice().substr(1).copy_from(data);

      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(from.quic_sender, &tos::quic::QuicSender::send_query_ex, from.id, to.id, std::string("S"),
                              std::move(promise), td::Timestamp::in(timeout), std::move(query), max_answer_size);
      co_return co_await std::move(future);
    });
  }

  td::actor::Task<td::BufferSlice> send_prefixed_query_ex(TestNode& from, TestNode& to, td::Slice prefix,
                                                          td::Slice data, double timeout, td::uint64 max_answer_size) {
    co_return co_await retry_while_local_id_pending([&]() -> td::actor::Task<td::BufferSlice> {
      td::BufferSlice query(prefix.size() + data.size());
      query.as_slice().substr(0, prefix.size()).copy_from(prefix);
      query.as_slice().substr(prefix.size()).copy_from(data);

      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(from.quic_sender, &tos::quic::QuicSender::send_query_ex, from.id, to.id, prefix.str(),
                              std::move(promise), td::Timestamp::in(timeout), std::move(query), max_answer_size);
      co_return co_await std::move(future);
    });
  }

  void send_message(TestNode& from, TestNode& to, td::Slice data) {
    td::BufferSlice msg(1 + data.size());
    msg.as_slice()[0] = 'M';
    msg.as_slice().substr(1).copy_from(data);
    td::actor::send_closure(from.quic_sender, &tos::quic::QuicSender::send_message, from.id, to.id, std::move(msg));
  }

  template <class Predicate>
  td::actor::Task<td::Unit> wait_until(Predicate&& predicate, double timeout) {
    auto deadline = td::Timestamp::in(timeout);
    while (!predicate()) {
      ASSERT_TRUE(!deadline.is_in_past());
      co_await td::actor::yield_on_current();
    }
    co_return td::Unit{};
  }

 private:
  std::string db_root_;
  double timeout_;
  TestFunc test_;
};

// `timeout` is by the clock the test may move, so one that skips a long time needs a longer one.
void run_test(TestRunner::TestFunc test, double timeout = g_config.timeout) {
  std::string db_root = g_config.db_root + "-adnl";
  td::rmrf(db_root).ignore();
  td::mkdir(db_root).ensure();

  td::actor::Scheduler scheduler({g_config.threads});
  scheduler.run_in_context(
      [&] { td::actor::create_actor<TestRunner>("test", db_root, timeout, std::move(test)).release(); });
  scheduler.run();

  td::rmrf(db_root).ignore();
}

void assert_timeout(const td::Result<td::BufferSlice>& result) {
  ASSERT_TRUE(result.is_error());
  ASSERT_EQ(tos::ErrorCode::timeout, result.error().code());
}

// Every closure sent to the sender before this call has run once it returns.
td::actor::Task<td::Unit> sender_barrier(TestNode& node) {
  co_await td::actor::ask(node.quic_sender, &tos::quic::QuicSender::collect_stats);
  co_return td::Unit{};
}

td::Ed25519::PrivateKey make_quic_key(int seed) {
  td::Bits256 hash;
  auto seed_str = std::to_string(seed);
  td::sha256(td::Slice(seed_str), hash.as_slice());
  return td::Ed25519::PrivateKey(td::SecureString(hash.as_slice()));
}

td::Ed25519::PrivateKey clone_quic_key(const td::Ed25519::PrivateKey& key) {
  return td::Ed25519::PrivateKey(key.as_octet_string());
}

tos::quic::QuicServer::Options small_stream_limit_options(size_t max_streams_bidi) {
  auto options = quic_test_options();
  options.enable_gso = false;
  options.enable_gro = false;
  options.enable_mmsg = false;
  options.max_streams_bidi = max_streams_bidi;
  return options;
}

struct RawQuicEndpointState {
  void remember_connection(tos::quic::QuicConnectionId cid, td::SecureString local_public_key,
                            td::SecureString peer_public_key, bool is_outbound) {
    std::lock_guard guard(mutex);
    if (is_outbound) {
      outbound_cid = cid;
      outbound_local_public_key = local_public_key.as_slice().str();
    } else {
      inbound_cid = cid;
      inbound_local_public_key = local_public_key.as_slice().str();
      inbound_peer_public_keys.push_back(peer_public_key.as_slice().str());
    }
  }

  std::vector<std::string> get_inbound_peer_public_keys() const {
    std::lock_guard guard(mutex);
    return inbound_peer_public_keys;
  }

  void remember_local_stream(tos::quic::QuicStreamID sid) {
    std::lock_guard guard(mutex);
    locally_opened_streams.insert(sid);
  }

  bool is_local_stream(tos::quic::QuicStreamID sid) const {
    std::lock_guard guard(mutex);
    return locally_opened_streams.contains(sid);
  }

  void remember_closed_stream(tos::quic::QuicStreamID sid) {
    std::lock_guard guard(mutex);
    auto was_local = locally_opened_streams.erase(sid) > 0;
    closed_streams.insert(sid);
    closed_stream_count++;
    if (was_local) {
      local_closed_stream_count++;
    }
  }

  bool has_closed_stream(tos::quic::QuicStreamID sid) const {
    std::lock_guard guard(mutex);
    return closed_streams.contains(sid);
  }

  size_t get_local_closed_stream_count() const {
    std::lock_guard guard(mutex);
    return local_closed_stream_count;
  }

  std::optional<tos::quic::QuicConnectionId> get_outbound_cid() const {
    std::lock_guard guard(mutex);
    return outbound_cid;
  }

  std::optional<tos::quic::QuicConnectionId> get_inbound_cid() const {
    std::lock_guard guard(mutex);
    return inbound_cid;
  }

  std::optional<std::string> get_inbound_local_public_key() const {
    std::lock_guard guard(mutex);
    return inbound_local_public_key;
  }

  mutable std::mutex mutex;
  std::optional<tos::quic::QuicConnectionId> outbound_cid;
  std::optional<tos::quic::QuicConnectionId> inbound_cid;
  std::optional<std::string> outbound_local_public_key;
  std::optional<std::string> inbound_local_public_key;
  // Every accepted inbound connection's peer key, in order.
  std::vector<std::string> inbound_peer_public_keys;
  std::unordered_set<tos::quic::QuicStreamID> locally_opened_streams;
  std::unordered_set<tos::quic::QuicStreamID> closed_streams;
  size_t closed_stream_count = 0;
  size_t local_closed_stream_count = 0;
};

class RawQuicCallback final : public tos::quic::QuicServer::Callback {
 public:
  explicit RawQuicCallback(std::shared_ptr<RawQuicEndpointState> state) : state_(std::move(state)) {
  }

  void set_server(td::actor::ActorId<tos::quic::QuicServer> server) {
    server_ = server;
  }

  td::Status on_connected(tos::quic::QuicConnectionId cid, td::SecureString local_public_key,
                          td::SecureString peer_public_key, bool is_outbound, const std::string&) override {
    state_->remember_connection(cid, std::move(local_public_key), std::move(peer_public_key), is_outbound);
    return td::Status::OK();
  }

  td::Status on_stream(tos::quic::QuicConnectionId cid, tos::quic::QuicStreamID sid, td::BufferSlice, bool is_end,
                       const td::IPAddress&) override {
    if (is_end && !state_->is_local_stream(sid)) {
      td::actor::send_closure(server_, &tos::quic::QuicServer::send_stream_end, cid, sid);
    }
    return td::Status::OK();
  }

  void on_closed(tos::quic::QuicConnectionId, bool) override {
  }

  void on_stream_closed(tos::quic::QuicConnectionId, tos::quic::QuicStreamID sid) override {
    state_->remember_closed_stream(sid);
  }

  void set_peer_mtu_callback(std::function<td::uint64(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort)>) override {
  }

 private:
  td::actor::ActorId<tos::quic::QuicServer> server_;
  std::shared_ptr<RawQuicEndpointState> state_;
};

// A server-side callback that, on receiving an inbound stream (a peer's query),
// sends back a single byte WITHOUT a FIN and then stalls. The peer is left with
// a half-received response on the stream it opened.
class PartialResponderCallback final : public tos::quic::QuicServer::Callback {
 public:
  explicit PartialResponderCallback(std::shared_ptr<RawQuicEndpointState> state) : state_(std::move(state)) {
  }

  void set_server(td::actor::ActorId<tos::quic::QuicServer> server) {
    server_ = server;
  }

  td::Status on_connected(tos::quic::QuicConnectionId cid, td::SecureString local_public_key,
                          td::SecureString peer_public_key, bool is_outbound, const std::string&) override {
    state_->remember_connection(cid, std::move(local_public_key), std::move(peer_public_key), is_outbound);
    return td::Status::OK();
  }

  td::Status on_stream(tos::quic::QuicConnectionId cid, tos::quic::QuicStreamID sid, td::BufferSlice, bool is_end,
                       const td::IPAddress&) override {
    if (is_end && !state_->is_local_stream(sid)) {
      // Send one byte back on the peer's stream and never finish it.
      td::BufferSlice partial(1);
      partial.as_slice()[0] = 'x';
      td::actor::send_closure(server_, &tos::quic::QuicServer::send_stream_data, cid, sid, std::move(partial));
    }
    return td::Status::OK();
  }

  void on_closed(tos::quic::QuicConnectionId, bool) override {
  }
  void on_stream_closed(tos::quic::QuicConnectionId, tos::quic::QuicStreamID sid) override {
    state_->remember_closed_stream(sid);
  }
  void set_peer_mtu_callback(std::function<td::uint64(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort)>) override {
  }

 private:
  td::actor::ActorId<tos::quic::QuicServer> server_;
  std::shared_ptr<RawQuicEndpointState> state_;
};

struct RawQuicEndpoint {
  int port;
  td::Ed25519::PrivateKey key;
  td::actor::ActorOwn<tos::quic::QuicServer> server;
  std::shared_ptr<RawQuicEndpointState> state;
};

class RawQuicTestRunner final : public td::actor::Actor {
 public:
  using TestFunc = std::function<td::actor::Task<td::Unit>(RawQuicTestRunner&)>;

  RawQuicTestRunner(std::string db_root, double timeout, TestFunc test)
      : db_root_(std::move(db_root)), timeout_(timeout), test_(std::move(test)) {
  }

  void start_up() override {
    alarm_timestamp() = td::Timestamp::in(timeout_);
    [this]() -> td::actor::Task<td::Unit> {
      (co_await test_(*this).wrap()).ensure();
      co_await td::actor::Yield{};
      td::actor::SchedulerContext::get().stop();
      co_return td::Unit{};
    }()
                    .start_immediate()
                    .detach("raw quic test");
  }

  void alarm() override {
    LOG(FATAL) << "Test timeout after " << timeout_ << "s";
  }

  // A raw endpoint's port only has to be free: nothing addresses it by number
  // before it exists. The test ports lie inside the operating systems'
  // dynamic port ranges (from 32768 on Linux, from 49152 on macOS), so any
  // one of them can be held at that moment, usually by another process's
  // ephemeral socket. Our SO_REUSEADDR does not help: macOS refuses a
  // wildcard bind of a UDP port another socket holds, and so does Linux when
  // that socket did not set SO_REUSEADDR itself. Such a port is skipped for
  // the next one; any other failure ends the test with its cause.
  template <class Callback>
  RawQuicEndpoint bind_raw_endpoint(tos::quic::QuicServer::Options options, td::Slice bind_host = "127.0.0.1") {
    constexpr int kMaxAttempts = 16;
    for (int attempt = 1;; ++attempt) {
      auto port = next_port();
      auto key = make_quic_key(port);
      auto state = std::make_shared<RawQuicEndpointState>();

      auto callback = std::make_unique<Callback>(state);
      auto* callback_ptr = callback.get();
      auto local_id =
          tos::adnl::AdnlNodeIdFull(tos::PublicKey(tos::pubkeys::Ed25519(key.get_public_key().move_as_ok())))
              .compute_short_id();
      auto identity = tos::quic::ServerIdentity{.local_id = local_id, .key = clone_quic_key(key)};
      auto server_result = tos::quic::QuicServer::create(port, std::move(callback), 4096, std::move(identity), "tos",
                                                         bind_host, options);
      if (server_result.is_error()) {
        auto error = server_result.move_as_error();
        LOG_IF(FATAL, error.code() != EADDRINUSE || attempt == kMaxAttempts)
            << "raw QUIC endpoint on port " << port << " (attempt " << attempt << "): " << error;
        LOG(WARNING) << "raw QUIC endpoint port " << port << " is in use, trying the next one: " << error;
        continue;
      }
      auto server = server_result.move_as_ok();
      callback_ptr->set_server(server.get());
      return RawQuicEndpoint{port, std::move(key), std::move(server), std::move(state)};
    }
  }

  td::actor::Task<RawQuicEndpoint> create_endpoint(tos::quic::QuicServer::Options options) {
    auto endpoint = bind_raw_endpoint<RawQuicCallback>(options);
    co_await td::actor::Yield{};
    co_return endpoint;
  }

  // An endpoint whose datagrams leave from `bind_host`, a loopback address
  // other than 127.0.0.1, so that a server sees it as a distinct IP address
  // (Linux routes all of 127.0.0.0/8 to the loopback interface).
  td::actor::Task<RawQuicEndpoint> create_endpoint_on(tos::quic::QuicServer::Options options, std::string bind_host) {
    auto endpoint = bind_raw_endpoint<RawQuicCallback>(options, bind_host);
    co_await td::actor::Yield{};
    co_return endpoint;
  }

  // Like create_endpoint, but the server replies to every inbound query with a
  // single byte and no FIN (a half-received response), never completing it.
  td::actor::Task<RawQuicEndpoint> create_partial_responder_endpoint() {
    auto endpoint = bind_raw_endpoint<PartialResponderCallback>(quic_test_options());
    co_await td::actor::Yield{};
    co_return endpoint;
  }

  // A sender node binds a pair of UDP ports: its ADNL port and, at
  // QuicSender::NODE_PORT_OFFSET above it, its QUIC port. Either one can be
  // held by another socket, as for a raw endpoint above, but neither bind
  // reports back to the test: a busy ADNL port aborts inside the network
  // manager, and a busy QUIC port only fails the sender's detached local-id
  // registration, so the test times out later. Each port of the pair is
  // therefore bound first the way the node binds it (UdpSocketFd::open: the
  // any address, SO_REUSEADDR) and released again; a pair with a port in use
  // is replaced by a fresh pair, and any other failure ends the test with its
  // cause. Returns the ADNL port of the first pair that was free.
  static int free_sender_port_pair(int port) {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    constexpr int kMaxAttempts = 5;
    for (int attempt = 1;; ++attempt) {
      bool in_use = false;
      for (int candidate : {port, port + kQuicPortOffset}) {
        td::IPAddress address;
        address.init_ipv4_port("0.0.0.0", candidate).ensure();
        auto probe = td::UdpSocketFd::open(address);
        if (probe.is_ok()) {
          probe.ok_ref().close();
          continue;
        }
        auto error = probe.move_as_error();
        LOG_IF(FATAL, error.code() != EADDRINUSE || attempt == kMaxAttempts)
            << "sender node port pair " << port << "/" << port + kQuicPortOffset << ": port " << candidate
            << " (attempt " << attempt << "): " << error;
        LOG(WARNING) << "sender node port " << candidate << " is in use, trying a fresh port pair: " << error;
        in_use = true;
        break;
      }
      if (!in_use) {
        return port;
      }
      port = next_port();
    }
  }

  // Create a full QuicSender-backed node (the production inbound path, including
  // the ServerCallback that owns the inbound-stream timeout). Mirrors the setup
  // in TestRunner::create_node; the node's QUIC server listens on
  // port + QuicSender::NODE_PORT_OFFSET. When `port` or its QUIC port is in
  // use, the node takes a fresh pair instead; node.port is the one it bound.
  td::actor::Task<TestNode> create_sender_node(std::string name, int port, tos::quic::QuicServer::Options options,
                                               std::shared_ptr<PausedDeliveries> paused = nullptr) {
    port = free_sender_port_pair(port);
    TestNode node;
    node.ip = "127.0.0.1";
    node.port = port;
    node.key = make_key(port);
    node.id = tos::adnl::AdnlNodeIdShort{node.key.compute_public_key().compute_short_id()};

    std::string db = db_root_ + "/" + name;
    td::rmrf(db).ignore();
    td::mkdir(db).ensure();

    node.keyring = tos::keyring::Keyring::create(db);
    node.network_manager = tos::adnl::AdnlNetworkManager::create(static_cast<td::uint16>(port));
    if (paused) {
      node.adnl = td::actor::ActorOwn<tos::adnl::Adnl>(
          td::actor::create_actor<PausingPeerTable>("PeerTable", db, node.keyring.get(), paused));
    } else {
      node.adnl = tos::adnl::Adnl::create(db, node.keyring.get());
    }
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::register_network_manager, node.network_manager.get());

    tos::adnl::AdnlCategoryMask cat_mask;
    cat_mask[0] = true;
    td::IPAddress addr;
    addr.init_host_port(PSTRING() << node.ip << ":" << port).ensure();
    td::actor::send_closure(node.network_manager, &tos::adnl::AdnlNetworkManager::add_self_addr, addr,
                            std::move(cat_mask), 0);

    co_await td::actor::ask(node.keyring, &tos::keyring::Keyring::add_key, node.key, true);

    auto addr_list = make_addr_list(node.ip, port);
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::add_id,
                            tos::adnl::AdnlNodeIdFull{node.key.compute_public_key()}, addr_list, td::uint8(0));
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, node.id, "Q", std::make_unique<EchoCallback>());

    node.quic_sender = td::actor::create_actor<tos::quic::QuicSender>(
        "quic-" + name, td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(node.adnl.get()), node.keyring.get(),
        std::move(options));
    td::actor::send_closure(node.quic_sender, &tos::quic::QuicSender::add_id, node.id);

    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    co_return std::move(node);
  }

  // Connect a raw client to an arbitrary host:port (e.g. a QuicSender node's
  // QUIC port). Unlike connect(), this only waits for the client side to record
  // its outbound connection, since the peer is not a RawQuicEndpoint whose
  // inbound state we can observe.
  td::actor::Task<tos::quic::QuicConnectionId> connect_raw_to(RawQuicEndpoint& client, int port) {
    auto outbound_cid_result =
        co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"), port,
                                clone_quic_key(client.key), td::Slice("tos"), td::Slice(""))
            .wrap();
    LOG_CHECK(outbound_cid_result.is_ok()) << "connect failed: " << outbound_cid_result.error();
    auto outbound_cid = outbound_cid_result.move_as_ok();
    co_await wait_until([&] { return client.state->get_outbound_cid().has_value(); }, 5.0);
    ASSERT_EQ(client.state->get_outbound_cid().value(), outbound_cid);
    co_return outbound_cid;
  }

  // Open a stream and send one byte WITHOUT a FIN, leaving it half-received on
  // the peer. Returns the stream id.
  td::actor::Task<tos::quic::QuicStreamID> send_partial_stream(RawQuicEndpoint& endpoint,
                                                               tos::quic::QuicConnectionId cid, char byte) {
    auto sid = co_await open_stream_with_retry(endpoint, cid);
    td::BufferSlice data(1);
    data.as_slice()[0] = byte;
    auto sent =
        co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(data), false)
            .wrap();
    LOG_CHECK(sent.is_ok()) << "send_stream(partial) failed for sid=" << sid << ": " << sent.error();
    co_return sid;
  }

  // Open a stream and send `size` bytes WITHOUT a FIN. Returns the stream id.
  td::actor::Task<tos::quic::QuicStreamID> send_partial_stream_bytes(RawQuicEndpoint& endpoint,
                                                                     tos::quic::QuicConnectionId cid, size_t size) {
    auto sid = co_await open_stream_with_retry(endpoint, cid);
    td::BufferSlice data(size);
    data.as_slice().fill('b');
    auto sent =
        co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(data), false)
            .wrap();
    LOG_CHECK(sent.is_ok()) << "send_stream(partial) failed for sid=" << sid << ": " << sent.error();
    co_return sid;
  }

  // Send a FIN on a stream opened earlier, completing it.
  td::actor::Task<td::Unit> finish_stream(RawQuicEndpoint& endpoint, tos::quic::QuicConnectionId cid,
                                          tos::quic::QuicStreamID sid) {
    auto sent =
        co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::send_stream, cid, sid, td::BufferSlice{}, true)
            .wrap();
    LOG_CHECK(sent.is_ok()) << "send_stream(fin) failed for sid=" << sid << ": " << sent.error();
    co_return td::Unit{};
  }

  td::actor::Task<std::pair<tos::quic::QuicConnectionId, tos::quic::QuicConnectionId>> connect(
      RawQuicEndpoint& client, RawQuicEndpoint& server, td::Slice sni = td::Slice("")) {
    auto outbound_cid_result =
        co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"), server.port,
                                clone_quic_key(client.key), td::Slice("tos"), sni)
            .wrap();
    LOG_CHECK(outbound_cid_result.is_ok()) << "connect failed: " << outbound_cid_result.error();
    auto outbound_cid = outbound_cid_result.move_as_ok();

    co_await wait_until(
        [&] { return client.state->get_outbound_cid().has_value() && server.state->get_inbound_cid().has_value(); },
        5.0);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.05));

    ASSERT_EQ(client.state->get_outbound_cid().value(), outbound_cid);
    co_return std::pair{outbound_cid, server.state->get_inbound_cid().value()};
  }

  td::actor::Task<tos::quic::QuicStreamID> open_stream_with_retry(RawQuicEndpoint& endpoint,
                                                                  tos::quic::QuicConnectionId cid,
                                                                  double timeout = 5.0) {
    auto deadline = td::Timestamp::in(timeout);
    while (true) {
      auto sid_result =
          co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::open_stream, cid, tos::quic::StreamOptions{})
              .wrap();
      if (sid_result.is_ok()) {
        auto sid = sid_result.move_as_ok();
        endpoint.state->remember_local_stream(sid);
        co_return sid;
      }

      auto error = sid_result.error().to_string();
      LOG_CHECK(error.find("-206") != std::string::npos) << "open_stream failed for " << cid << ": " << error;
      LOG_CHECK(!deadline.is_in_past()) << "timed out waiting for stream credit on " << cid;
      co_await td::actor::coro_sleep(td::Timestamp::in(0.001));
    }
  }

  td::actor::Task<tos::quic::QuicStreamID> send_and_fin_stream(RawQuicEndpoint& endpoint,
                                                               tos::quic::QuicConnectionId cid, char byte) {
    auto sid = co_await open_stream_with_retry(endpoint, cid);

    td::BufferSlice data(1);
    data.as_slice()[0] = byte;

    auto sent_sid_result =
        co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(data), false)
            .wrap();
    LOG_CHECK(sent_sid_result.is_ok()) << "send_stream(data) failed for sid=" << sid << ": " << sent_sid_result.error();
    auto sent_sid = sent_sid_result.move_as_ok();
    ASSERT_EQ(sent_sid, sid);

    auto fin_sid_result =
        co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::send_stream, cid, sid, td::BufferSlice{}, true)
            .wrap();
    LOG_CHECK(fin_sid_result.is_ok()) << "send_stream(fin) failed for sid=" << sid << ": " << fin_sid_result.error();
    auto fin_sid = fin_sid_result.move_as_ok();
    ASSERT_EQ(fin_sid, sid);
    co_return sid;
  }

  td::actor::Task<size_t> open_streams_until_blocked(RawQuicEndpoint& endpoint, tos::quic::QuicConnectionId cid,
                                                     size_t max_attempts) {
    size_t opened = 0;
    for (size_t i = 0; i < max_attempts; i++) {
      auto sid_result =
          co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::open_stream, cid, tos::quic::StreamOptions{})
              .wrap();
      if (sid_result.is_error()) {
        break;
      }
      auto sid = sid_result.move_as_ok();
      endpoint.state->remember_local_stream(sid);
      opened++;
    }
    co_return opened;
  }

  td::actor::Task<td::Unit> wait_for_stream_close(const RawQuicEndpoint& endpoint, tos::quic::QuicStreamID sid,
                                                  double timeout = 5.0) {
    co_await wait_until([&] { return endpoint.state->has_closed_stream(sid); }, timeout);
    co_return td::Unit{};
  }

 private:
  template <class Predicate>
  td::actor::Task<td::Unit> wait_until(Predicate&& predicate, double timeout) {
    auto deadline = td::Timestamp::in(timeout);
    while (!predicate()) {
      ASSERT_TRUE(!deadline.is_in_past());
      co_await td::actor::yield_on_current();
    }
    co_return td::Unit{};
  }

  std::string db_root_;
  double timeout_;
  TestFunc test_;
};

void run_raw_quic_test(RawQuicTestRunner::TestFunc test, double timeout = g_config.timeout) {
  std::string db_root = g_config.db_root + "-raw";
  td::rmrf(db_root).ignore();
  td::mkdir(db_root).ensure();

  td::actor::Scheduler scheduler({g_config.threads});
  scheduler.run_in_context([&] {
    td::actor::create_actor<RawQuicTestRunner>("raw quic test", db_root, timeout, std::move(test)).release();
  });
  scheduler.run();

  td::rmrf(db_root).ignore();
}

void jump_time_to(double at, double epsilon = 0.00) {
  td::Time::jump_in_future(at + epsilon);
}

void jump_time_by(double dt) {
  jump_time_to(td::Time::now() + dt);
}

}  // namespace

// The rule by which a node is dialed. The registry status compares it with the registered address.
TEST(QuicSender, DialedAddresses) {
  using namespace tos;
  using quic::QuicSender;
  auto ip = [](int port) {
    td::IPAddress address;
    address.init_ipv4_port("8.8.8.8", port).ensure();
    return address;
  };
  adnl::AdnlAddressList list;
  ASSERT_TRUE(QuicSender::dialed_addresses(list).empty());
  list.add_udp_adnl_address(ip(30001)).ensure();
  ASSERT_TRUE(QuicSender::dialed_addresses(list) == std::vector<td::IPAddress>{ip(31001)});
  list.add_udp_adnl_address(ip(30002)).ensure();
  ASSERT_TRUE((QuicSender::dialed_addresses(list) == std::vector<td::IPAddress>{ip(31001), ip(31002)}));
  // An explicit address replaces the computed ones.
  list.add_quic_addr(ip(5)).ensure();
  ASSERT_TRUE(QuicSender::dialed_addresses(list) == std::vector<td::IPAddress>{ip(5)});
}

TEST(QuicSender, BasicQuery) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("a", next_port());
    auto b = co_await t.create_node("b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    auto resp1 = co_await t.send_query(a, b, "a-to-b");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qa-to-b"));

    auto outbound = co_await td::actor::ask(a.quic_sender, &tos::quic::QuicSender::get_conn_ip_str, a.id, b.id);
    ASSERT_EQ(outbound, PSTRING() << b.ip << ":" << b.port + kQuicPortOffset);
    auto inbound = co_await td::actor::ask(b.quic_sender, &tos::quic::QuicSender::get_conn_ip_str, b.id, a.id);
    ASSERT_EQ(inbound, PSTRING() << a.ip << ":" << a.port + kQuicPortOffset);

    auto resp2 = co_await t.send_query(b, a, "b-to-a");
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qb-to-a"));

    // The pool election order uses 1104-byte QUIC streams for its public FEC parts.
    // Account for the test message tag and the TL constructor and bytes header.
    const std::string part(1104 - 1 - 8, 'p');
    t.send_message(a, b, part);
    co_await t.wait_until([&] { return !b.received_messages->empty(); }, 3.0);
    ASSERT_EQ(b.received_messages->front().as_slice(), td::Slice("M" + part));

    co_return td::Unit{};
  });
}

// The address of a peer that the node knows is available before any connection exists, asking for it starts
// neither a connection nor a search, and a live connection takes precedence over the known address.
TEST(QuicSender, KnownPeerAddress) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("a", next_port());
    auto b = co_await t.create_node("b", next_port());
    auto known = [&]() {
      return td::actor::ask(a.quic_sender, &tos::quic::QuicSender::get_known_peer_ip_str, a.id, b.id).wrap();
    };
    ASSERT_TRUE((co_await known()).is_error());

    // First an address that is not the peer's, so that the source of the answer can be told.
    auto old_addr_list = make_addr_list(b.ip, static_cast<td::uint16>(b.port + 1));
    td::actor::send_closure(a.adnl, &tos::adnl::Adnl::add_peer, a.id,
                            tos::adnl::AdnlNodeIdFull{b.key.compute_public_key()}, old_addr_list);
    co_await td::actor::ask(a.adnl, &tos::adnl::Adnl::get_peer_node, a.id, b.id);
    ASSERT_EQ((co_await known()).move_as_ok(), PSTRING() << b.ip << ":" << b.port + 1 + kQuicPortOffset);
    auto live = co_await td::actor::ask(a.quic_sender, &tos::quic::QuicSender::get_conn_ip_str, a.id, b.id);
    ASSERT_EQ(live, "undefined");

    t.add_peer(b, a);
    co_await t.send_query(b, a, "b-to-a");
    ASSERT_EQ((co_await known()).move_as_ok(), PSTRING() << b.ip << ":" << b.port + kQuicPortOffset);
    co_return td::Unit{};
  });
}

TEST(QuicSender, ManyNodes) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int n = 5;
    std::vector<TestNode> nodes;
    for (int i = 0; i < n; i++) {
      nodes.push_back(co_await t.create_node("n" + std::to_string(i), next_port()));
    }

    for (int i = 0; i < n; i++) {
      for (int j = 0; j < n; j++) {
        if (i != j) {
          t.add_peer(nodes[i], nodes[j]);
        }
      }
    }

    co_await td::actor::coro_sleep(td::Timestamp::in(0.1));

    std::vector<std::pair<td::actor::StartedTask<td::BufferSlice>, std::string>> tasks;
    for (int i = 0; i < n; i++) {
      for (int j = 0; j < n; j++) {
        if (i != j) {
          std::string msg = "Qfrom" + std::to_string(i) + "to" + std::to_string(j);
          auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
          td::actor::send_closure(nodes[i].quic_sender, &tos::quic::QuicSender::send_query, nodes[i].id, nodes[j].id,
                                  std::string("Q"), std::move(promise), td::Timestamp::in(10.0), td::BufferSlice(msg));
          tasks.emplace_back(std::move(future), msg);
        }
      }
    }

    for (auto& [task, expected] : tasks) {
      auto result = co_await std::move(task);
      ASSERT_EQ(result.as_slice(), td::Slice(expected));
    }

    co_return td::Unit{};
  });
}

TEST(QuicSender, RestartSender) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    int a_port = next_port();
    auto a_key = make_key(-2);
    auto a = co_await t.create_node("sa", a_port, a_key);

    auto b = co_await t.create_node("sb", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    auto resp1 = co_await t.send_query(a, b, "before");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qbefore"));

    auto a_id = a.id;
    a.quic_sender.reset();
    a.adnl.reset();
    a.network_manager.reset();
    a.keyring.reset();

    co_await td::actor::coro_sleep(td::Timestamp::in(1.0));

    a = co_await t.create_node("sa2", a_port, a_key);
    ASSERT_EQ(a.id, a_id);

    t.add_peer(a, b);
    t.add_peer(b, a);

    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

    auto resp2 = co_await t.send_query(a, b, "after");
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qafter"));

    co_return td::Unit{};
  });
}

TEST(QuicSender, RestartResponder) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    LOG(ERROR) << "=== RestartResponder: creating nodes ===";
    auto a = co_await t.create_node("ra", next_port());
    int b_port = next_port();
    auto b_key = make_key(-1);

    auto b = co_await t.create_node("rb", b_port, b_key);

    t.add_peer(a, b);
    t.add_peer(b, a);

    LOG(ERROR) << "=== RestartResponder: sending first query ===";
    auto resp1 = co_await t.send_query(a, b, "before");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qbefore"));
    LOG(ERROR) << "=== RestartResponder: first query OK ===";

    auto b_id = b.id;
    LOG(ERROR) << "=== RestartResponder: destroying responder ===";
    b.quic_sender.reset();
    b.adnl.reset();
    b.network_manager.reset();
    b.keyring.reset();

    LOG(ERROR) << "=== RestartResponder: sleeping 3s ===";
    co_await td::actor::coro_sleep(td::Timestamp::in(3.0));

    LOG(ERROR) << "=== RestartResponder: recreating responder ===";
    b = co_await t.create_node("rb2", b_port, b_key);
    ASSERT_EQ(b.id, b_id);

    t.add_peer(a, b);
    t.add_peer(b, a);

    LOG(ERROR) << "=== RestartResponder: sleeping 0.2s ===";
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

    LOG(ERROR) << "=== RestartResponder: sending query (expected to fail) ===";
    auto no_resp2 = co_await t.send_query_ex(a, b, "after", 50.0, 1024).wrap();
    LOG(ERROR) << "=== RestartResponder: query result: " << (no_resp2.is_ok() ? "OK" : no_resp2.error().to_string())
               << " ===";
    // The connection expires as idle long before the query's deadline of 50 s.
    assert_timeout(no_resp2);
    ASSERT_EQ(td::Slice("connection closed"), no_resp2.error().message());
    // should fail because connection is lost

    // check that connection will be restored
    LOG(ERROR) << "=== RestartResponder: sending second query (should succeed) ===";
    auto resp2 = co_await t.send_query(a, b, "after");
    LOG(ERROR) << "=== RestartResponder: second query OK ===";
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qafter"));

    co_return td::Unit{};
  });
}

TEST(QuicSender, RestartResponderRepeatedly) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("rra", next_port());
    int b_port = next_port();
    auto b_key = make_key(-12);
    auto b = co_await t.create_node("rrb0", b_port, b_key);

    auto b_id = b.id;

    t.add_peer(a, b);
    t.add_peer(b, a);

    for (int round = 0; round < 2; round++) {
      auto before_query = "before-" + std::to_string(round);
      auto before_response = "Q" + before_query;
      auto resp1 = co_await t.send_query(a, b, before_query);
      ASSERT_EQ(resp1.as_slice(), td::Slice(before_response));

      b.quic_sender.reset();
      b.adnl.reset();
      b.network_manager.reset();
      b.keyring.reset();

      co_await td::actor::coro_sleep(td::Timestamp::in(3.0));

      b = co_await t.create_node("rrb" + std::to_string(round + 1), b_port, b_key);
      ASSERT_EQ(b.id, b_id);

      t.add_peer(a, b);
      t.add_peer(b, a);

      co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

      auto stale_result = co_await t.send_query_ex(a, b, "stale-" + std::to_string(round), 50.0, 1024).wrap();
      ASSERT_TRUE(stale_result.is_error());

      auto after_query = "after-" + std::to_string(round);
      auto after_response = "Q" + after_query;
      auto resp2 = co_await t.send_query(a, b, after_query);
      ASSERT_EQ(resp2.as_slice(), td::Slice(after_response));
    }

    co_return td::Unit{};
  });
}

TEST(QuicSender, SameKey) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto shared_key = make_key(-3);

    auto client = co_await t.create_node("client", next_port());
    auto server1 = co_await t.create_node("srv1", next_port(), shared_key);
    auto server2 = co_await t.create_node("srv2", next_port(), shared_key);

    t.add_peer(client, server1);
    t.add_peer(server1, client);

    auto resp1 = co_await t.send_query(client, server1, "to-server1");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qto-server1"));

    t.add_peer(client, server2);
    t.add_peer(server2, client);

    auto resp2 = co_await t.send_query(client, server2, "to-server2");
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qto-server2"));

    co_return td::Unit{};
  });
}

TEST(QuicSender, ManyStreams) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int num_nodes = 4;
    constexpr int streams_per_pair = 50;

    std::vector<TestNode> nodes;
    for (int i = 0; i < num_nodes; i++) {
      nodes.push_back(co_await t.create_node("s" + std::to_string(i), next_port()));
    }

    for (int i = 0; i < num_nodes; i++) {
      for (int j = 0; j < num_nodes; j++) {
        if (i != j) {
          t.add_peer(nodes[i], nodes[j]);
        }
      }
    }

    co_await td::actor::coro_sleep(td::Timestamp::in(0.1));

    auto start = td::Timestamp::now();

    std::vector<td::actor::StartedTask<td::BufferSlice>> tasks;
    int total = 0;
    for (int round = 0; round < streams_per_pair; round++) {
      for (int i = 0; i < num_nodes; i++) {
        for (int j = 0; j < num_nodes; j++) {
          if (i != j) {
            td::BufferSlice data{65};
            data.as_slice()[0] = 'Q';
            td::Random::secure_bytes(data.as_slice().substr(1));
            auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
            td::actor::send_closure(nodes[i].quic_sender, &tos::quic::QuicSender::send_query, nodes[i].id, nodes[j].id,
                                    std::string("Q"), std::move(promise), td::Timestamp::in(30.0), std::move(data));
            tasks.push_back(std::move(future));
            total++;
          }
        }
      }
    }

    LOG(INFO) << "Launched " << total << " queries";

    int success = 0, errors = 0;
    for (auto& task : tasks) {
      auto result = co_await std::move(task).wrap();
      if (result.is_ok()) {
        success++;
      } else {
        LOG(ERROR) << result.error();
        errors++;
      }
    }

    auto elapsed = td::Timestamp::now().at() - start.at();
    LOG(INFO) << "Success: " << success << ", Errors: " << errors;
    LOG(INFO) << "Time: " << td::format::as_time(elapsed) << ", QPS: " << (success / elapsed);

    ASSERT_EQ(errors, 0);

    co_return td::Unit{};
  });
}

// Polls `predicate` on the test actor until it holds or `timeout` passes.
template <class Predicate>
td::actor::Task<td::Unit> poll_until(Predicate&& predicate, double timeout, const char* what) {
  auto deadline = td::Timestamp::in(timeout);
  while (!predicate()) {
    LOG_CHECK(!deadline.is_in_past()) << "timed out waiting: " << what;
    co_await td::actor::coro_sleep(td::Timestamp::in(0.02));
  }
  co_return td::Unit{};
}

// A query its handler refuses ends at once for the asker, with an error that is not a timeout, and
// holds no stream afterwards. The connection goes on.
TEST(QuicRefusedQuery, EndsAtOnceForTheAsker) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto budget = global_stream_budget(64, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_budget = budget;
    auto a = co_await t.create_node("refused-a", next_port());
    auto b = co_await t.create_node("refused-b", next_port(), std::nullopt, "127.0.0.1", options);
    t.add_peer(a, b);
    t.add_peer(b, a);
    td::actor::send_closure(b.adnl, &tos::adnl::Adnl::subscribe, b.id, "L", std::make_unique<LimitedEchoCallback>(8));
    ASSERT_EQ((co_await t.send_query(a, b, "ready")).as_slice(), td::Slice("Qready"));

    for (int i = 0; i < 100; i++) {
      auto started = td::Time::now();
      // One query over the handler's limit, and one with a prefix that nobody serves.
      auto refused = co_await t.send_prefixed_query_ex(a, b, i % 2 ? "L" : "?", "a long question", 20.0, 1024).wrap();
      ASSERT_TRUE(refused.is_error());
      // The callers that ask again after a refusal go by this code.
      ASSERT_EQ(tos::ErrorCode::failure, refused.error().code());
      ASSERT_TRUE(td::Time::now() < started + 10.0);
    }
    ASSERT_EQ((co_await t.send_prefixed_query_ex(a, b, "L", "short", 20.0, 1024)).as_slice(), td::Slice("Lshort"));
    co_await poll_until([&] { return budget->streams() == 0; }, 10.0, "the streams of the refused queries");
    co_return td::Unit{};
  });
}

// The same for a stream whose content is no request.
TEST(QuicRefusedQuery, MalformedRequestIsReset) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    auto budget = global_stream_budget(8, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_budget = budget;
    auto receiver = co_await t.create_sender_node("malformed", next_port(), options);
    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    auto sid = co_await t.send_and_fin_stream(client, cid, 'x');
    co_await t.wait_for_stream_close(client, sid);
    co_await poll_until([&] { return budget->streams() == 0; }, 10.0, "the stream of the malformed request");
    co_return td::Unit{};
  });
}

TEST(QuicSender, MoreThan1024SequentialQueries) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr size_t query_count = 1280;

    auto a = co_await t.create_node("seq-a", next_port());
    auto b = co_await t.create_node("seq-b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    for (size_t i = 0; i < query_count; i++) {
      auto query = "seq-" + std::to_string(i);
      auto expected = "Q" + query;
      auto response = co_await t.send_query(a, b, query);
      ASSERT_EQ(response.as_slice(), td::Slice(expected));
    }

    co_return td::Unit{};
  });
}

TEST(QuicStreamLimits, LocalStreamCloseDoesNotExtendPeerCredit) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto options = small_stream_limit_options(1);
    auto client = co_await t.create_endpoint(options);
    auto server = co_await t.create_endpoint(options);
    auto [client_cid, server_cid] = co_await t.connect(client, server);

    for (size_t i = 0; i < 4; i++) {
      auto sid = co_await t.send_and_fin_stream(client, client_cid, static_cast<char>('a' + i));
      co_await t.wait_for_stream_close(client, sid);
      co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
    }

    co_await td::actor::coro_sleep(td::Timestamp::in(0.1));

    auto opened = co_await t.open_streams_until_blocked(server, server_cid, 4);
    ASSERT_EQ(opened, static_cast<size_t>(1));
    co_return td::Unit{};
  });
}

TEST(QuicStreamLimits, MoreThan1024SequentialStreamsWorkWithSmallLimit) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr size_t stream_count = 1280;

    auto options = small_stream_limit_options(1);
    auto client = co_await t.create_endpoint(options);
    auto server = co_await t.create_endpoint(options);
    auto [client_cid, server_cid] = co_await t.connect(client, server);
    static_cast<void>(server_cid);

    for (size_t i = 0; i < stream_count; i++) {
      auto sid = co_await t.send_and_fin_stream(client, client_cid, static_cast<char>('A' + (i % 26)));
      co_await t.wait_for_stream_close(client, sid);
    }

    ASSERT_EQ(client.state->get_local_closed_stream_count(), stream_count);
    co_return td::Unit{};
  });
}

namespace {

std::string pubkey_bytes(const td::Ed25519::PrivateKey& key) {
  return key.get_public_key().move_as_ok().as_octet_string().as_slice().str();
}

tos::adnl::AdnlNodeIdShort short_id_from_key(const td::Ed25519::PrivateKey& key) {
  return tos::adnl::AdnlNodeIdFull(tos::PublicKey(tos::pubkeys::Ed25519(key.get_public_key().move_as_ok())))
      .compute_short_id();
}

}  // namespace

TEST(QuicSniDispatch, ClientSniSelectsAdditionalIdentity) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto client = co_await t.create_endpoint(quic_test_options());
    auto server = co_await t.create_endpoint(quic_test_options());
    auto extra_key = make_quic_key(server.port * 31 + 1);
    auto extra_id = short_id_from_key(extra_key);
    td::actor::send_closure(server.server, &tos::quic::QuicServer::add_identity, extra_id,
                            clone_quic_key(extra_key));
    co_await td::actor::Yield{};
    co_await t.connect(client, server, tos::quic::ServerIdentity::sni(extra_id));
    ASSERT_TRUE(server.state->get_inbound_local_public_key().has_value());
    ASSERT_EQ(*server.state->get_inbound_local_public_key(), pubkey_bytes(extra_key));
    co_return td::Unit{};
  });
}

TEST(QuicSniDispatch, NoSniFallsBackToDefaultIdentity) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto client = co_await t.create_endpoint(quic_test_options());
    auto server = co_await t.create_endpoint(quic_test_options());
    auto extra_key = make_quic_key(server.port * 31 + 2);
    td::actor::send_closure(server.server, &tos::quic::QuicServer::add_identity, short_id_from_key(extra_key),
                            clone_quic_key(extra_key));
    co_await td::actor::Yield{};
    co_await t.connect(client, server);
    ASSERT_TRUE(server.state->get_inbound_local_public_key().has_value());
    ASSERT_EQ(*server.state->get_inbound_local_public_key(), pubkey_bytes(server.key));
    co_return td::Unit{};
  });
}

TEST(QuicSniDispatch, UnknownSniFailsHandshake) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto client = co_await t.create_endpoint(quic_test_options());
    auto server = co_await t.create_endpoint(quic_test_options());
    auto bogus_id = short_id_from_key(make_quic_key(server.port * 31 + 3));
    auto bogus_sni = tos::quic::ServerIdentity::sni(bogus_id);
    auto result = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                          server.port, clone_quic_key(client.key), td::Slice("tos"),
                                          td::Slice(bogus_sni))
                       .wrap();
    LOG_CHECK(result.is_ok()) << "connect failed before handshake: " << result.error();
    static_cast<void>(result.move_as_ok());
    // A barrier: a second connection from the same endpoint, with its own client key and no
    // SNI. Its handshake starts after the refused one, on the same sockets, so once the
    // server has accepted it the refused handshake has been decided; an accepted one would
    // be on the list too.
    auto barrier_key = make_quic_key(server.port * 31 + 4);
    auto barrier = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                           server.port, clone_quic_key(barrier_key), td::Slice("tos"), td::Slice(""))
                       .wrap();
    LOG_CHECK(barrier.is_ok()) << "barrier connect failed before handshake: " << barrier.error();
    static_cast<void>(barrier.move_as_ok());
    const auto barrier_peer = pubkey_bytes(barrier_key);
    const auto deadline = td::Timestamp::in(5.0);
    while (true) {
      auto peers = server.state->get_inbound_peer_public_keys();
      if (std::find(peers.begin(), peers.end(), barrier_peer) != peers.end()) {
        break;
      }
      ASSERT_TRUE(!deadline.is_in_past());
      co_await td::actor::coro_sleep(td::Timestamp::in(0.005));
    }
    auto peers = server.state->get_inbound_peer_public_keys();
    ASSERT_EQ(peers.size(), 1u);
    ASSERT_TRUE(peers[0] == barrier_peer);
    co_return td::Unit{};
  });
}

TEST(QuicSender, RestartSenderNewPort) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    int a_port = next_port();
    auto a_key = make_key(-10);
    auto a = co_await t.create_node("sa", a_port, a_key);

    auto b = co_await t.create_node("sb", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    auto resp1 = co_await t.send_query(a, b, "before");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qbefore"));

    auto a_id = a.id;
    a.quic_sender.reset();
    a.adnl.reset();
    a.network_manager.reset();
    a.keyring.reset();

    co_await td::actor::coro_sleep(td::Timestamp::in(1.0));

    // Restart on DIFFERENT port
    int new_port = next_port();
    a = co_await t.create_node("sa2", new_port, a_key);
    ASSERT_EQ(a.id, a_id);

    t.add_peer(a, b);
    t.add_peer(b, a);  // B learns A's new address

    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

    auto resp2 = co_await t.send_query(a, b, "after");
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qafter"));

    co_return td::Unit{};
  });
}

TEST(QuicSender, RestartResponderNewPort) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("ra", next_port());
    int b_port = next_port();
    auto b_key = make_key(-11);

    auto b = co_await t.create_node("rb", b_port, b_key);

    t.add_peer(a, b);
    t.add_peer(b, a);

    auto resp1 = co_await t.send_query(a, b, "before");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qbefore"));

    auto b_id = b.id;
    b.quic_sender.reset();
    b.adnl.reset();
    b.network_manager.reset();
    b.keyring.reset();

    co_await td::actor::coro_sleep(td::Timestamp::in(3.0));

    // Restart on DIFFERENT port
    int new_port = next_port();
    b = co_await t.create_node("rb2", new_port, b_key);
    ASSERT_EQ(b.id, b_id);

    t.add_peer(a, b);  // A learns B's new address - but QuicSender has cached old connection
    t.add_peer(b, a);

    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

    auto no_resp2 = co_await t.send_query(a, b, "after").wrap();
    ASSERT_TRUE(no_resp2.is_error());
    // Same logic as in RestartResponder

    auto resp2 = co_await t.send_query(a, b, "after");
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qafter"));

    co_return td::Unit{};
  });
}

TEST(QuicSender, WrongPublicKey) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("wa", next_port());
    auto b = co_await t.create_node("wb", next_port());

    // A knows about B with WRONG key (use different key than B actually has)
    auto wrong_key = make_key(-100);
    auto wrong_addr_list = make_addr_list(b.ip, b.port);
    td::actor::send_closure(a.adnl, &tos::adnl::Adnl::add_peer, a.id,
                            tos::adnl::AdnlNodeIdFull{wrong_key.compute_public_key()}, wrong_addr_list);

    t.add_peer(b, a);  // B knows correct A

    // Try to send query - A thinks it's talking to wrong_key but B has different key
    auto wrong_id = tos::adnl::AdnlNodeIdShort{wrong_key.compute_public_key().compute_short_id()};

    td::BufferSlice query(6);
    query.as_slice().copy_from(td::Slice("Qtest"));

    auto [task, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
    td::actor::send_closure(a.quic_sender, &tos::quic::QuicSender::send_query, a.id, wrong_id, std::string("Q"),
                            std::move(promise), td::Timestamp::in(5.0), std::move(query));
    auto result = co_await std::move(task).wrap();

    // Should fail - key mismatch
    LOG(INFO) << "WrongPublicKey result: " << (result.is_ok() ? "OK (unexpected)" : result.error().to_string());
    ASSERT_TRUE(result.is_error());

    co_await td::actor::coro_sleep(td::Timestamp::in(1));

    co_return td::Unit{};
  });
}

TEST(QuicSender, TlsKeyMismatchDoesNotPoisonOutboundPath) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("poison-a", next_port());
    auto b = co_await t.create_node("poison-b", next_port());
    auto c = co_await t.create_node("poison-c", next_port());

    t.set_static_response(b, "P", "victim");
    t.set_static_response(c, "P", "attacker");

    auto wrong_addr_list = make_addr_list(c.ip, c.port);
    td::actor::send_closure(a.adnl, &tos::adnl::Adnl::add_peer, a.id,
                            tos::adnl::AdnlNodeIdFull{b.key.compute_public_key()}, wrong_addr_list);
    t.add_peer(b, a);
    t.add_peer(c, a);

    auto mismatch = co_await t.send_prefixed_query_ex(a, b, "P", "first", 5.0, 1024).wrap();
    ASSERT_TRUE(mismatch.is_error());

    // Allow on_closed to remove the mismatched outbound connection before retrying.
    co_await td::actor::coro_sleep(td::Timestamp::in(1));

    auto mismatch_again = co_await t.send_prefixed_query_ex(a, b, "P", "first", 5.0, 1024).wrap();
    ASSERT_TRUE(mismatch_again.is_error());

    auto correct_addr_list = make_addr_list(b.ip, b.port);
    correct_addr_list.set_version(wrong_addr_list.version() + 1);
    td::actor::send_closure(a.adnl, &tos::adnl::Adnl::add_peer, a.id,
                            tos::adnl::AdnlNodeIdFull{b.key.compute_public_key()}, correct_addr_list);
    co_await td::actor::ask(a.adnl, &tos::adnl::Adnl::get_peer_node, a.id, b.id);

    // The failed dials backed the path off for a few seconds. Once that window
    // has passed, the corrected address connects: the path was not poisoned.
    // Queries failing fast inside the window start no dial, so they do not
    // lengthen it.
    auto deadline = td::Timestamp::in(10.0);
    while (true) {
      auto response = co_await t.send_prefixed_query_ex(a, b, "P", "second", 5.0, 1024).wrap();
      if (response.is_ok()) {
        ASSERT_EQ(response.ok().as_slice(), td::Slice("victim"));
        break;
      }
      ASSERT_TRUE(response.error().message().str().starts_with(tos::quic::kDialBackoffErrorPrefix));
      ASSERT_TRUE(!deadline.is_in_past());
      co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    }

    co_return td::Unit{};
  });
}

TEST(QuicSender, LargeScale) {
  if (g_config.large_nodes == 0) {
    LOG(INFO) << "Skipping LargeScale test (use -N to set node count)";
    return;
  }
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    int num_nodes = g_config.large_nodes;
    int queries_per_dest = g_config.large_queries;
    int query_size = g_config.large_size;

    LOG(INFO) << "Creating " << num_nodes << " nodes...";
    std::vector<TestNode> nodes;
    for (int i = 0; i < num_nodes; i++) {
      nodes.push_back(co_await t.create_node("L" + std::to_string(i), next_port()));
      if ((i + 1) % 100 == 0) {
        LOG(INFO) << "Created " << (i + 1) << " nodes";
      }
      td::actor::send_closure(nodes[i].quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);
    }

    LOG(INFO) << "Setting up peer connections...";
    for (int i = 0; i < num_nodes; i++) {
      for (int j = 0; j < num_nodes; j++) {
        if (i != j) {
          t.add_peer(nodes[i], nodes[j]);
        }
      }
    }

    co_await td::actor::coro_sleep(td::Timestamp::in(0.5));

    auto start = td::Timestamp::now();
    int sender_idx = 0;

    std::vector<td::actor::StartedTask<td::BufferSlice>> tasks;
    td::uint64 total_bytes = 0;

    LOG(INFO) << "Launching queries: " << queries_per_dest << " x " << (num_nodes - 1) << " destinations x "
              << query_size << " bytes";

    for (int dest = 0; dest < num_nodes; dest++) {
      if (dest == sender_idx)
        continue;

      for (int q = 0; q < queries_per_dest; q++) {
        td::BufferSlice data(query_size);
        data.as_slice()[0] = 'Q';
        td::Random::secure_bytes(data.as_slice().substr(1));
        total_bytes += query_size;

        auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
        td::actor::send_closure(nodes[sender_idx].quic_sender, &tos::quic::QuicSender::send_query, nodes[sender_idx].id,
                                nodes[dest].id, std::string("Q"), std::move(promise), td::Timestamp::in(120.0),
                                std::move(data));
        tasks.push_back(std::move(future));
      }
    }

    int total = static_cast<int>(tasks.size());
    LOG(INFO) << "Launched " << total << " queries, " << (total_bytes / 1024 / 1024) << " MB total";

    int success = 0, errors = 0;
    for (auto& task : tasks) {
      auto result = co_await std::move(task).wrap();
      if (result.is_ok()) {
        success++;
      } else {
        LOG(ERROR) << result.error();
        errors++;
      }
      if ((success + errors) % 1000 == 0) {
        LOG(INFO) << "Progress: " << (success + errors) << "/" << total;
      }
    }

    auto elapsed = td::Timestamp::now().at() - start.at();
    double mbps = (static_cast<double>(total_bytes) / 1024.0 / 1024.0) / elapsed;

    LOG(INFO) << "Success: " << success << ", Errors: " << errors;
    LOG(INFO) << "Time: " << td::format::as_time(elapsed);
    LOG(INFO) << "QPS: " << (success / elapsed) << ", Throughput: " << mbps << " MB/s";

    ASSERT_EQ(errors, 0);

    co_return td::Unit{};
  });
}

TEST(QuicSender, EmptyMessage) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("em-a", next_port());
    auto b = co_await t.create_node("em-b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    t.send_message(a, b, "");

    co_await td::actor::coro_sleep(td::Timestamp::in(1.0));
    ASSERT_EQ(1u, b.received_messages->size());

    // If we get here without crashing, the test passes
    co_return td::Unit{};
  });
}

TEST(QuicSender, ResponseSizeLimitIsNotATimeout) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("lim-a", next_port());
    auto b = co_await t.create_node("lim-b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    // First, verify normal query works
    auto resp1 = co_await t.send_query(a, b, "normal");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qnormal"));

    // Send large query with small response size limit
    // Query data is 10000 bytes, response will be same size (echo), but limit is 2000
    std::string large_data(10000, 'X');
    auto result = co_await t.send_query_ex(a, b, large_data, 10.0, 2000).wrap();

    LOG(INFO) << "ResponseSizeLimit result: " << (result.is_ok() ? "OK (unexpected)" : result.error().to_string());
    ASSERT_TRUE(result.is_error());
    // An answer over the limit is over it again on a retry: not a timeout.
    ASSERT_TRUE(result.error().code() != tos::ErrorCode::timeout);

    // Verify connection still works after the failed query
    for (int i = 0; i < 5; i++) {
      auto resp = co_await t.send_query(a, b, "after-" + std::to_string(i));
      ASSERT_EQ(resp.as_slice(), td::Slice("Qafter-" + std::to_string(i)));
    }

    LOG(INFO) << "Connection still works after size limit exceeded";
    co_return td::Unit{};
  });
}

TEST(QuicSender, ResponseSizeLimitDoesNotWaitForTimeout) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("lim-fast-a", next_port());
    auto b = co_await t.create_node("lim-fast-b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    auto resp1 = co_await t.send_query(a, b, "normal");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qnormal"));

    // This regression guards the stream_close -> on_stream_closed path.
    // Without it, the query waits for its timeout instead of failing when the stream is closed.
    std::string large_data(10000, 'X');
    td::BufferSlice query(1 + large_data.size());
    query.as_slice()[0] = 'Q';
    query.as_slice().substr(1).copy_from(large_data);

    auto result = std::make_shared<std::optional<td::Result<td::BufferSlice>>>();
    td::actor::send_closure(
        a.quic_sender, &tos::quic::QuicSender::send_query_ex, a.id, b.id, std::string("Q"),
        td::make_promise([result](td::Result<td::BufferSlice> r) mutable { *result = std::move(r); }),
        td::Timestamp::in(20.0), std::move(query), 2000);

    co_await t.wait_until([result] { return result->has_value(); }, 3.0);

    ASSERT_TRUE(result->has_value());
    LOG(INFO) << "ResponseSizeLimitDoesNotWaitForTimeout result: "
              << (result->value().is_ok() ? "OK (unexpected)" : result->value().error().to_string());
    ASSERT_TRUE(result->value().is_error());
    ASSERT_TRUE(result->value().error().message().str().find("timeout") == std::string::npos);

    auto resp2 = co_await t.send_query(a, b, "after");
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qafter"));
    co_return td::Unit{};
  });
}

TEST(QuicSender, ResponseSizeLimitByOneDoesNotWaitForTimeout) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("lim-plus-one-a", next_port());
    auto b = co_await t.create_node("lim-plus-one-b", next_port());
    td::actor::send_closure(a.quic_sender, &tos::quic::QuicSender::set_default_mtu, 1 << 20);
    td::actor::send_closure(b.quic_sender, &tos::quic::QuicSender::set_default_mtu, 1 << 20);

    t.add_peer(a, b);
    t.add_peer(b, a);

    auto resp1 = co_await t.send_query(a, b, "normal");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qnormal"));

    // Keep the response large enough to exercise the limit-by-one failure on a multi-packet answer.
    std::string data(300 << 10, 'X');
    td::BufferSlice answer_data(1 + data.size());
    answer_data.as_slice()[0] = 'Q';
    answer_data.as_slice().substr(1).copy_from(data);
    auto wire_answer = tos::create_serialize_tl_object<tos::tos_api::quic_answer>(answer_data.clone());
    auto max_answer_size = static_cast<td::uint64>(wire_answer.size() - 1);

    auto result = std::make_shared<std::optional<td::Result<td::BufferSlice>>>();
    td::BufferSlice query(1 + data.size());
    query.as_slice()[0] = 'Q';
    query.as_slice().substr(1).copy_from(data);
    td::actor::send_closure(
        a.quic_sender, &tos::quic::QuicSender::send_query_ex, a.id, b.id, std::string("Q"),
        td::make_promise([result](td::Result<td::BufferSlice> r) mutable { *result = std::move(r); }),
        td::Timestamp::in(20.0), std::move(query), max_answer_size);

    co_await t.wait_until([result] { return result->has_value(); }, 3.0);

    ASSERT_TRUE(result->has_value());
    LOG(INFO) << "ResponseSizeLimitByOneDoesNotWaitForTimeout result: "
              << (result->value().is_ok() ? "OK (unexpected)" : result->value().error().to_string());
    ASSERT_TRUE(result->value().is_error());
    ASSERT_TRUE(result->value().error().message().str().find("timeout") == std::string::npos);

    auto resp2 = co_await t.send_query(a, b, "after");
    ASSERT_EQ(resp2.as_slice(), td::Slice("Qafter"));
    co_return td::Unit{};
  });
}

TEST(QuicSender, LargeQueryWithSmallLimit) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("lg-a", next_port());
    auto b = co_await t.create_node("lg-b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    // First, verify normal query works
    auto resp1 = co_await t.send_query(a, b, "normal");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qnormal"));

    // Send very large query (1MB) with small response limit (100 bytes)
    // This should cause buffering and potentially trigger -219 when stream is shutdown
    std::string huge_data(1 << 20, 'X');  // 1MB
    auto result = co_await t.send_query_ex(a, b, huge_data, 30.0, 2000).wrap();

    LOG(INFO) << "LargeQueryWithSmallLimit result: "
              << (result.is_ok() ? "OK (unexpected)" : result.error().to_string());
    ASSERT_TRUE(result.is_error());

    // Verify connection still works after the failed query
    for (int i = 0; i < 5; i++) {
      auto resp = co_await t.send_query(a, b, "after-" + std::to_string(i));
      ASSERT_EQ(resp.as_slice(), td::Slice("Qafter-" + std::to_string(i)));
    }

    LOG(INFO) << "Connection still works after large query with small limit";
    co_return td::Unit{};
  });
}

TEST(QuicSender, ResponseTimeout) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("to-a", next_port());
    auto b = co_await t.create_node("to-b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    // Set up slow echo on node b (5 second delay)
    t.set_slow_echo(b, 5.0);

    // First, verify normal query works
    auto resp1 = co_await t.send_query(a, b, "normal");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qnormal"));

    // Send query to slow endpoint with short timeout (1 second timeout, 5 second response delay)
    // Use large max_answer_size so we test timeout, not size limit
    auto result = co_await t.send_slow_query_ex(a, b, "slow", 1.0, 1 << 20).wrap();

    LOG(INFO) << "ResponseTimeout result: " << (result.is_ok() ? "OK (unexpected)" : result.error().to_string());
    // Callers choose between a retry and giving up by the code: a snapshot
    // download keeps what it has and asks again only after a timeout.
    assert_timeout(result);

    // Wait for the slow response to complete on server side
    co_await td::actor::coro_sleep(td::Timestamp::in(5.0));

    // Verify connection still works after the timeout
    for (int i = 0; i < 5; i++) {
      auto resp = co_await t.send_query(a, b, "after-" + std::to_string(i));
      ASSERT_EQ(resp.as_slice(), td::Slice("Qafter-" + std::to_string(i)));
    }

    LOG(INFO) << "Connection still works after timeout";
    co_return td::Unit{};
  });
}

TEST(QuicSender, NoResponseTimeout) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("nrt-a", next_port());
    auto b = co_await t.create_node("nrt-b", next_port());

    t.add_peer(a, b);
    t.add_peer(b, a);

    // Set up never-respond callback on node b
    t.set_never_respond(b);

    // First, verify normal query works
    auto resp1 = co_await t.send_query(a, b, "normal");
    ASSERT_EQ(resp1.as_slice(), td::Slice("Qnormal"));

    // Send query to never-respond endpoint with 2 second timeout
    auto start = td::Timestamp::now();
    auto result = co_await t.send_never_respond_query(a, b, "waiting", 2.0, 1 << 20).wrap();
    auto elapsed = td::Timestamp::now().at() - start.at();

    LOG(INFO) << "NoResponseTimeout result: " << (result.is_ok() ? "OK (unexpected)" : result.error().to_string());
    LOG(INFO) << "Elapsed: " << elapsed << "s (expected ~2s)";

    ASSERT_TRUE(result.is_error());
    auto msg = result.error().message().str();
    ASSERT_TRUE(msg.find("timeout") != std::string::npos);
    ASSERT_TRUE(elapsed >= 1.0 && elapsed < 10.0);

    // Verify connection still works after the timeout
    for (int i = 0; i < 3; i++) {
      auto resp = co_await t.send_query(a, b, "after-" + std::to_string(i));
      ASSERT_EQ(resp.as_slice(), td::Slice("Qafter-" + std::to_string(i)));
    }

    LOG(INFO) << "Connection still works after no-response timeout";
    co_return td::Unit{};
  });
}

// Connection ids are looked up once per inbound datagram with a key taken from the wire. The
// polynomial hash TOS used before (h = h * 31 + byte) lets a peer choose any number of ids with the
// same hash: adding 1 to one byte and subtracting 31 from the next leaves it unchanged. The keyed
// hash must spread exactly those ids.
std::vector<tos::quic::QuicConnectionId> polynomial_hash_collisions(size_t pair_count) {
  std::vector<tos::quic::QuicConnectionId> ids;
  for (size_t mask = 0; mask < (size_t{1} << pair_count); mask++) {
    td::uint8 raw[tos::quic::QuicConnectionId::MAX_SIZE];
    std::fill(std::begin(raw), std::end(raw), td::uint8{64});
    for (size_t pair = 0; pair < pair_count; pair++) {
      if (mask & (size_t{1} << pair)) {
        raw[2 * pair] += 1;
        raw[2 * pair + 1] -= 31;
      }
    }
    ids.push_back(tos::quic::QuicConnectionId::from_raw(raw, sizeof(raw)).move_as_ok());
  }
  return ids;
}

size_t polynomial_hash(const tos::quic::QuicConnectionId& cid) {
  size_t h = 0;
  for (auto c : cid.as_slice()) {
    h = h * 31 + static_cast<td::uint8>(c);
  }
  return h;
}

TEST(QuicConnectionIdHash, KeyedHashSpreadsIdsThatCollideUnderThePolynomialHash) {
  auto ids = polynomial_hash_collisions(10);
  ASSERT_EQ(1024u, ids.size());
  std::set<size_t> old_hashes;
  std::set<size_t> keyed_hashes;
  std::set<std::string> distinct_ids;
  for (auto& id : ids) {
    distinct_ids.insert(id.as_slice().str());
    old_hashes.insert(polynomial_hash(id));
    keyed_hashes.insert(td::Hash<tos::quic::QuicConnectionId>()(id));
  }
  ASSERT_EQ(ids.size(), distinct_ids.size());
  // Every crafted id shares one polynomial hash...
  ASSERT_EQ(1u, old_hashes.size());
  // ...and gets its own keyed hash (64-bit values; a collision here is a defect, not bad luck).
  ASSERT_EQ(ids.size(), keyed_hashes.size());

  td::HashMap<tos::quic::QuicConnectionId, size_t> table;
  for (size_t i = 0; i < ids.size(); i++) {
    table.emplace(ids[i], i);
  }
  for (size_t i = 0; i < ids.size(); i++) {
    auto it = table.find(ids[i]);
    ASSERT_TRUE(it != table.end());
    ASSERT_EQ(i, it->second);
  }
}

// Lookup cost per datagram at realistic and maximal connection counts: the ordered map TOS used
// before against the keyed hashed map. Prints the numbers; excluded from regular runs by the
// benchmark filter.
TEST(QuicConnectionIdHash, BenchLookupOrderedVersusHashed) {
  for (size_t count : {size_t{100}, size_t{1000}, size_t{8192}}) {
    std::vector<tos::quic::QuicConnectionId> ids;
    std::map<tos::quic::QuicConnectionId, size_t> ordered;
    td::HashMap<tos::quic::QuicConnectionId, size_t> hashed;
    for (size_t i = 0; i < count; i++) {
      ids.push_back(tos::quic::QuicConnectionId::random());
      ordered.emplace(ids.back(), i);
      hashed.emplace(ids.back(), i);
    }
    const size_t lookups = 2000000;
    size_t sum = 0;
    td::Timer ordered_timer;
    for (size_t i = 0; i < lookups; i++) {
      sum += ordered.find(ids[(i * 7919) % count])->second;
    }
    double ordered_ns = ordered_timer.elapsed() * 1e9 / lookups;
    td::Timer hashed_timer;
    for (size_t i = 0; i < lookups; i++) {
      sum += hashed.find(ids[(i * 7919) % count])->second;
    }
    double hashed_ns = hashed_timer.elapsed() * 1e9 / lookups;
    LOG(ERROR) << "connection-id lookup at " << count << " connections: ordered " << ordered_ns << " ns, hashed "
               << hashed_ns << " ns (checksum " << sum << ")";
  }
}

// A transport failure reaches the caller with its code as the status code and its name in the
// message. Opening one stream past the peer's limit drives the real open-stream path to that failure.
TEST(QuicStreamLimits, BlockedOpenReportsTransportErrorName) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto options = small_stream_limit_options(1);
    auto client = co_await t.create_endpoint(options);
    auto server = co_await t.create_endpoint(options);
    auto [client_cid, server_cid] = co_await t.connect(client, server);
    static_cast<void>(client_cid);

    auto first = co_await td::actor::ask(server.server, &tos::quic::QuicServer::open_stream, server_cid,
                                         tos::quic::StreamOptions{})
                     .wrap();
    ASSERT_TRUE(first.is_ok());
    server.state->remember_local_stream(first.move_as_ok());

    auto blocked = co_await td::actor::ask(server.server, &tos::quic::QuicServer::open_stream, server_cid,
                                           tos::quic::StreamOptions{})
                       .wrap();
    ASSERT_TRUE(blocked.is_error());
    auto error = blocked.move_as_error();
    ASSERT_EQ(error.code(), NGTCP2_ERR_STREAM_ID_BLOCKED);
    auto message = error.message().str();
    LOG_CHECK(message.find(std::to_string(NGTCP2_ERR_STREAM_ID_BLOCKED)) != std::string::npos &&
              message.find("STREAM_ID_BLOCKED") != std::string::npos)
        << "transport error lost its code or name: " << message;
    co_return td::Unit{};
  });
}

TEST(QuicSender, QueryExpiredDeadline) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("qed-a", next_port());
    auto b = co_await t.create_node("qed-b", next_port());

    td::Timer timer;
    auto cold = co_await t.send_query_ex(a, b, "cold", -0.1, 1 << 20).wrap();
    assert_timeout(cold);
    ASSERT_TRUE(timer.elapsed() < 1.0);

    t.add_peer(a, b);
    t.add_peer(b, a);
    auto resp = co_await t.send_query(a, b, "warm");
    ASSERT_EQ(resp.as_slice(), td::Slice("Qwarm"));

    auto warm = co_await t.send_query_ex(a, b, "warm", -0.1, 1 << 20).wrap();
    assert_timeout(warm);
    co_return td::Unit{};
  });
}

TEST(QuicSender, ExpiredWaiterReleasesOnlyUnstartedConnection) {
  run_test([](TestRunner&) -> td::actor::Task<td::Unit> {
    auto sender = td::actor::create_actor<tos::quic::QuicSenderTest>("waiter-ownership");
    co_await td::actor::ask(sender, &tos::quic::QuicSenderTest::expired_waiter_ownership);
    co_return td::Unit{};
  });
}

TEST(QuicDialBackoff, FailedDialsDoubleTheWindowUpToTheMax) {
  tos::quic::DialBackoff<int> backoff(1.0, 8.0);
  double now = 1000.0;
  ASSERT_TRUE(backoff.check(7, now).is_ok());
  std::vector<double> delays;
  for (int i = 0; i < 6; i++) {
    delays.push_back(backoff.on_failure(7, td::Status::Error(652, PSLICE() << "failure " << i), now));
    auto status = backoff.check(7, now);
    ASSERT_TRUE(status.is_error());
    ASSERT_EQ(652, status.code());
    ASSERT_TRUE(status.message().str().starts_with(tos::quic::kDialBackoffErrorPrefix));
    ASSERT_TRUE(status.message().str().find(PSTRING() << "failure " << i) != std::string::npos);
    // The window ends exactly at the armed delay.
    ASSERT_TRUE(backoff.check(7, now + delays.back() - 0.001).is_error());
    ASSERT_TRUE(backoff.check(7, now + delays.back()).is_ok());
    ASSERT_TRUE(backoff.check(8, now).is_ok());
    now += delays.back();
  }
  ASSERT_TRUE((delays == std::vector<double>{1.0, 2.0, 4.0, 8.0, 8.0, 8.0}));
  ASSERT_EQ(1u, backoff.size());
}

TEST(QuicDialBackoff, SuccessClearsOnlyItsKey) {
  tos::quic::DialBackoff<int> backoff(1.0, 60.0);
  backoff.on_failure(1, td::Status::Error("down"), 0.0);
  backoff.on_failure(1, td::Status::Error("down"), 0.0);
  backoff.on_failure(2, td::Status::Error("down"), 0.0);
  backoff.on_success(1);
  backoff.on_success(3);  // never tracked
  ASSERT_TRUE(backoff.check(1, 0.0).is_ok());
  ASSERT_TRUE(backoff.check(2, 0.0).is_error());
  ASSERT_EQ(1u, backoff.size());
  // A failure after a success starts again from the initial delay.
  ASSERT_EQ(1.0, backoff.on_failure(1, td::Status::Error("down"), 0.0));
}

TEST(QuicDialBackoff, ClearForgetsEveryFailure) {
  tos::quic::DialBackoff<int> backoff(1.0, 60.0);
  backoff.on_failure(1, td::Status::Error("a"), 100.0);
  backoff.on_failure(2, td::Status::Error("b"), 100.0);
  backoff.clear();
  ASSERT_EQ(0u, backoff.size());
  ASSERT_TRUE(backoff.check(1, 100.0).is_ok());
  // It starts over with the shortest window.
  ASSERT_EQ(1.0, backoff.on_failure(1, td::Status::Error("a"), 100.0));
}

TEST(QuicDialBackoff, GcKeepsAGrownDelayUntilIdleForTheMax) {
  tos::quic::DialBackoff<int> backoff(1.0, 4.0);
  double now = 0.0;
  for (int i = 0; i < 4; i++) {
    now += backoff.on_failure(1, td::Status::Error("down"), now);
  }
  // Last failure at t=7 armed a 4 s window: dials allowed from t=11, entry
  // collectable from t=15.
  ASSERT_EQ(4.0, backoff.delay(1));
  ASSERT_EQ(11.0, now);
  backoff.on_failure(2, td::Status::Error("down"), 0.0);  // window ends at 1, collectable from 5

  backoff.gc(now);  // past the window, not yet idle for the max
  ASSERT_EQ(1u, backoff.size());
  ASSERT_EQ(4.0, backoff.delay(1));
  // Until then a peer that is still down keeps its grown delay.
  backoff.gc(now + 4.0 - 0.001);
  ASSERT_EQ(4.0, backoff.delay(1));
  backoff.gc(now + 4.0);
  ASSERT_EQ(0u, backoff.size());
  ASSERT_EQ(1.0, backoff.on_failure(1, td::Status::Error("down"), now + 4.0));
}

TEST(QuicDialBackoff, TableIsBoundedAndDisabledByZero) {
  tos::quic::DialBackoff<int> backoff(1.0, 4.0, 3);
  for (int key = 0; key < 10; key++) {
    backoff.on_failure(key, td::Status::Error("down"), 0.0);
    ASSERT_TRUE(backoff.size() <= 3u);
  }
  ASSERT_EQ(3u, backoff.size());
  // A key refused for space is not backed off; a tracked key still is.
  ASSERT_TRUE(backoff.check(9, 0.0).is_ok());
  ASSERT_TRUE(backoff.check(0, 0.0).is_error());
  // Once tracked entries are collectable, a new key takes their place.
  ASSERT_EQ(1.0, backoff.on_failure(9, td::Status::Error("down"), 5.0));
  ASSERT_TRUE(backoff.size() <= 3u);
  ASSERT_TRUE(backoff.check(9, 5.0).is_error());
  // Stored error text is bounded.
  backoff.on_failure(9, td::Status::Error(std::string(10000, 'x')), 5.0);
  ASSERT_TRUE(backoff.check(9, 5.0).message().size() < tos::quic::kDialBackoffMaxErrorLength + 100);

  backoff.configure(0.0, 60.0);
  ASSERT_EQ(0u, backoff.size());
  ASSERT_EQ(0.0, backoff.on_failure(1, td::Status::Error("down"), 0.0));
  ASSERT_TRUE(backoff.check(1, 0.0).is_ok());
}

TEST(QuicDialBackoff, FullTableMissesDoNotRescanLiveEntries) {
  tos::quic::DialBackoff<int> backoff(1.0, 4.0, 3);
  for (int key = 0; key < 3; key++) {
    backoff.on_failure(key, td::Status::Error("down"), 0.0);  // collectable from 5
  }
  // Re-armed: collectable from 6.5, while the remembered earliest time stays 5.
  for (int key = 0; key < 3; key++) {
    ASSERT_EQ(2.0, backoff.on_failure(key, td::Status::Error("down"), 0.5));
  }
  int next_key = 100;
  // Misses before any entry can be collectable scan nothing.
  for (int i = 0; i < 1000; i++) {
    ASSERT_EQ(0.0, backoff.on_failure(next_key++, td::Status::Error("down"), i * 0.0045));
  }
  ASSERT_EQ(0u, backoff.scanned_entries());
  ASSERT_EQ(3u, backoff.size());
  // The first miss at the remembered time scans once, frees nothing, and
  // learns the true earliest time; later misses before it scan nothing.
  ASSERT_EQ(0.0, backoff.on_failure(next_key++, td::Status::Error("down"), 5.0));
  ASSERT_EQ(3u, backoff.scanned_entries());
  for (int i = 0; i < 1000; i++) {
    ASSERT_EQ(0.0, backoff.on_failure(next_key++, td::Status::Error("down"), 5.0 + i * 0.0015));
  }
  ASSERT_EQ(3u, backoff.scanned_entries());
  // Once entries are collectable, a miss reclaims their space.
  ASSERT_EQ(1.0, backoff.on_failure(next_key, td::Status::Error("down"), 6.5));
  ASSERT_EQ(6u, backoff.scanned_entries());
  ASSERT_EQ(1u, backoff.size());
  ASSERT_TRUE(backoff.check(next_key, 6.5).is_error());
}

TEST(QuicDialBackoff, FullTableScansAreRateLimited) {
  // Entries become collectable one after another, and each is re-armed just
  // before its turn, so every miss finds the remembered earliest time stale.
  constexpr int kEntries = 8;
  constexpr double kStep = 0.125;
  tos::quic::DialBackoff<int> backoff(1.0, 1.0, kEntries);
  for (int key = 0; key < kEntries; key++) {
    backoff.on_failure(key, td::Status::Error("down"), key * kStep);  // collectable from 2 + key * kStep
  }
  int next_key = 100;
  constexpr int kSteps = 32;  // 4 s
  for (int step = 0; step < kSteps; step++) {
    double now = 2.0 + step * kStep;
    ASSERT_EQ(1.0, backoff.on_failure(step % kEntries, td::Status::Error("down"), now));
    ASSERT_EQ(0.0, backoff.on_failure(next_key++, td::Status::Error("down"), now));
  }
  // One scan per second at most: 4 s from the first scan allow 4 of them.
  ASSERT_TRUE(backoff.scanned_entries() <= 4u * kEntries);
  ASSERT_TRUE(backoff.scanned_entries() >= 1u * kEntries);
  ASSERT_EQ(static_cast<size_t>(kEntries), backoff.size());
}

TEST(QuicSender, ResponseTimeoutOnlyForAnIdleClose) {
  run_test([](TestRunner&) -> td::actor::Task<td::Unit> {
    auto sender = td::actor::create_actor<tos::quic::QuicSenderTest>("idle-close");
    co_await td::actor::ask(sender, &tos::quic::QuicSenderTest::only_idle_close_is_a_timeout);
    co_return td::Unit{};
  });
}

TEST(QuicSender, ResponseTimeoutNotAfterASilentDial) {
  run_test([](TestRunner&) -> td::actor::Task<td::Unit> {
    auto sender = td::actor::create_actor<tos::quic::QuicSenderTest>("silent-dial");
    co_await td::actor::ask(sender, &tos::quic::QuicSenderTest::a_silent_dial_leaves_no_idle_mark);
    co_return td::Unit{};
  });
}

TEST(QuicSender, DialBackoffFailsFastWithoutStartingAConnection) {
  run_test([](TestRunner&) -> td::actor::Task<td::Unit> {
    auto sender = td::actor::create_actor<tos::quic::QuicSenderTest>("dial-backoff-fast");
    co_await td::actor::ask(sender, &tos::quic::QuicSenderTest::dial_backoff_fails_fast);
    co_return td::Unit{};
  });
}

TEST(QuicSender, DialBackoffArmsOnlyOnFailedDials) {
  run_test([](TestRunner&) -> td::actor::Task<td::Unit> {
    auto sender = td::actor::create_actor<tos::quic::QuicSenderTest>("dial-backoff-arm");
    co_await td::actor::ask(sender, &tos::quic::QuicSenderTest::dial_backoff_arms_only_on_failed_dials);
    co_return td::Unit{};
  });
}

TEST(QuicSender, DialBackoffClearedByHandshake) {
  run_test([](TestRunner&) -> td::actor::Task<td::Unit> {
    auto sender = td::actor::create_actor<tos::quic::QuicSenderTest>("dial-backoff-clear");
    co_await td::actor::ask(sender, &tos::quic::QuicSenderTest::dial_backoff_cleared_by_handshake);
    co_return td::Unit{};
  });
}

td::actor::Task<size_t> dial_backoffs(TestNode& node) {
  auto stats = co_await td::actor::ask(node.quic_sender, &tos::quic::QuicSender::collect_stats);
  co_return stats.dial_backoffs;
}

// `from` knows `to`'s identity at `wrong`'s address, so every dial from `from`
// to `to` reaches a peer with another key and closes before its handshake
// completes.
tos::adnl::AdnlAddressList misdirect(TestNode& from, const TestNode& to, const TestNode& wrong) {
  auto addr_list = make_addr_list(wrong.ip, wrong.port);
  td::actor::send_closure(from.adnl, &tos::adnl::Adnl::add_peer, from.id,
                          tos::adnl::AdnlNodeIdFull{to.key.compute_public_key()}, addr_list);
  return addr_list;
}

td::actor::Task<td::Unit> redirect(TestNode& from, const TestNode& to, const tos::adnl::AdnlAddressList& previous) {
  auto addr_list = make_addr_list(to.ip, to.port);
  addr_list.set_version(previous.version() + 1);
  td::actor::send_closure(from.adnl, &tos::adnl::Adnl::add_peer, from.id,
                          tos::adnl::AdnlNodeIdFull{to.key.compute_public_key()}, addr_list);
  co_await td::actor::ask(from.adnl, &tos::adnl::Adnl::get_peer_node, from.id, to.id);
  co_return td::Unit{};
}

bool backed_off(const td::Status& error) {
  return error.message().str().starts_with(tos::quic::kDialBackoffErrorPrefix);
}

TEST(QuicSender, DialBackoffFailedDialThenInboundHandshake) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto options = quic_test_options();
    options.dial_backoff_initial = 30.0;  // outlasts the test unless cleared
    auto a = co_await t.create_node("dbi-a", next_port(), std::nullopt, "127.0.0.1", options);
    auto b = co_await t.create_node("dbi-b", next_port());
    auto c = co_await t.create_node("dbi-c", next_port());
    auto wrong = misdirect(a, b, c);

    // A real dial that fails during its handshake arms the backoff.
    auto first = co_await t.send_query_ex(a, b, "first", 5.0, 1024).wrap();
    ASSERT_TRUE(first.is_error());
    ASSERT_TRUE(!backed_off(first.error()));
    ASSERT_EQ(1u, co_await dial_backoffs(a));

    // Inside the window a query fails with the backoff error, without a dial.
    auto second = co_await t.send_query_ex(a, b, "second", 5.0, 1024).wrap();
    ASSERT_TRUE(second.is_error());
    ASSERT_TRUE(backed_off(second.error()));
    auto stats = co_await td::actor::ask(a.quic_sender, &tos::quic::QuicSender::collect_stats);
    ASSERT_EQ(0u, stats.summary.server_stats.total_conns);

    // The peer dialing us proves it reachable and clears the backoff.
    t.add_peer(b, a);
    auto inbound = co_await t.send_query(b, a, "inbound");
    ASSERT_EQ(inbound.as_slice(), td::Slice("Qinbound"));
    ASSERT_EQ(0u, co_await dial_backoffs(a));

    co_await redirect(a, b, wrong);
    auto after = co_await t.send_query_ex(a, b, "after", 5.0, 1024);
    ASSERT_EQ(after.as_slice(), td::Slice("Qafter"));
    co_return td::Unit{};
  });
}

TEST(QuicSender, DialBackoffClearedByOutboundHandshake) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto options = quic_test_options();
    options.dial_backoff_initial = 0.3;
    auto a = co_await t.create_node("dbo-a", next_port(), std::nullopt, "127.0.0.1", options);
    auto b = co_await t.create_node("dbo-b", next_port());
    auto c = co_await t.create_node("dbo-c", next_port());
    auto wrong = misdirect(a, b, c);

    auto first = co_await t.send_query_ex(a, b, "first", 5.0, 1024).wrap();
    ASSERT_TRUE(first.is_error());
    ASSERT_EQ(1u, co_await dial_backoffs(a));

    co_await redirect(a, b, wrong);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.5));  // past the window
    auto after = co_await t.send_query_ex(a, b, "after", 5.0, 1024);
    ASSERT_EQ(after.as_slice(), td::Slice("Qafter"));
    // Collection runs once a minute, so only the handshake can have cleared it.
    ASSERT_EQ(0u, co_await dial_backoffs(a));
    co_return td::Unit{};
  });
}

// A port for a node of the waiter tests. TestRunner::create_node binds the port it is given and,
// QuicSender::NODE_PORT_OFFSET above it, the node's QUIC port, and reports neither bind: with the
// QUIC port held by another socket the node never registers its local id, and no query to or from
// it completes. The pair is therefore probed first, as RawQuicTestRunner::create_sender_node does,
// and replaced by a fresh pair when either port is in use.
int next_free_port() {
  return RawQuicTestRunner::free_sender_port_pair(next_port());
}

// The sender registers a local id asynchronously after create_node returns. A query sent before
// that fails at once with "no local key" instead of waiting for the connection, so the waiter tests
// first complete one real query from `node` to a throwaway peer, retrying while the id is unknown.
td::actor::Task<td::Unit> wait_local_id_registered(TestRunner& t, TestNode& node, std::string name) {
  auto ready = co_await t.create_node(name, next_free_port());
  t.add_peer(node, ready);
  t.add_peer(ready, node);
  for (int attempt = 0;; attempt++) {
    auto resp = co_await t.send_query_ex(node, ready, "ready", 5.0, 1 << 20).wrap();
    if (resp.is_ok()) {
      ASSERT_EQ(resp.ok().as_slice(), td::Slice("Qready"));
      co_return td::Unit{};
    }
    LOG_CHECK(attempt < 50) << "no query from port " << node.port << " to port " << ready.port
                            << " completed: " << resp.error();
    co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
  }
}

TEST(QuicSender, ConnectionWaiterDeadlines) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("qwd-a", next_free_port());
    co_await wait_local_id_registered(t, a, "qwd-ready");
    TestNode peer;
    peer.port = next_free_port();
    peer.key = make_key(peer.port);
    peer.id = tos::adnl::AdnlNodeIdShort{peer.key.compute_public_key().compute_short_id()};
    t.add_peer(a, peer);

    auto after_late_deadline = td::Timestamp::in(4.7);
    auto late = t.send_query_ex(a, peer, "late", 4.5, 1 << 20).start_immediate();
    auto middle = t.send_query_ex(a, peer, "middle", 0.8, 1 << 20).start_immediate();
    auto early = co_await t.send_query_ex(a, peer, "early", 0.3, 1 << 20).wrap();
    assert_timeout(early);

    auto middle_result = co_await std::move(middle).wrap();
    assert_timeout(middle_result);

    auto b = co_await t.create_node("qwd-b", peer.port);
    t.add_peer(a, b);
    t.add_peer(b, a);
    auto late_result = co_await std::move(late);
    ASSERT_EQ(late_result.as_slice(), td::Slice("Qlate"));

    co_await td::actor::coro_sleep(after_late_deadline);
    auto after = co_await t.send_query(a, b, "after");
    ASSERT_EQ(after.as_slice(), td::Slice("Qafter"));
    co_return td::Unit{};
  });
}

TEST(QuicSender, ConnectionWaiterHandshakeTimeout) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("qht-a", next_free_port());
    co_await wait_local_id_registered(t, a, "qht-ready");
    TestNode peer;
    peer.port = next_free_port();
    peer.key = make_key(peer.port);
    peer.id = tos::adnl::AdnlNodeIdShort{peer.key.compute_public_key().compute_short_id()};
    t.add_peer(a, peer);

    // A stats lookup is passive. An actual query with a longer deadline
    // must still be released by the handshake timeout.
    auto before = co_await td::actor::ask(a.quic_sender, &tos::quic::QuicSender::get_conn_ip_str, a.id, peer.id);
    ASSERT_EQ(before, "undefined");
    td::Timer timer;
    auto result = co_await t.send_query_ex(a, peer, "handshake", 30.0, 1024).wrap();
    ASSERT_TRUE(result.is_error());
    ASSERT_TRUE(timer.elapsed() >= 4.0);
    ASSERT_TRUE(timer.elapsed() < 10.0);
    co_return td::Unit{};
  });
}

TEST(QuicSender, ConnectionWaiterLimitCountsLiveCallers) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("qwl-a", next_free_port());
    co_await wait_local_id_registered(t, a, "qwl-ready");
    TestNode peer;
    peer.port = next_free_port();
    peer.key = make_key(peer.port);
    peer.id = tos::adnl::AdnlNodeIdShort{peer.key.compute_public_key().compute_short_id()};
    t.add_peer(a, peer);

    auto oldest = t.send_query_ex(a, peer, "oldest", 30.0, 1 << 20).start_immediate();
    std::vector<td::actor::StartedTask<td::BufferSlice>> crowd;
    crowd.reserve(1023);
    for (size_t i = 0; i < 1023; i++) {
      crowd.push_back(t.send_query_ex(a, peer, "crowd", 2.0, 1 << 20).start_immediate());
    }
    co_await sender_barrier(a);
    ASSERT_TRUE(!oldest.await_ready());
    for (auto& task : crowd) {
      ASSERT_TRUE(!task.await_ready());
    }

    auto replacement = t.send_query_ex(a, peer, "replacement", 30.0, 1 << 20).start_immediate();
    auto evicted = co_await std::move(oldest).wrap();
    ASSERT_TRUE(evicted.is_error());
    ASSERT_EQ(evicted.error().message(), td::Slice("dropped waiting for a connection"));

    for (auto& task : crowd) {
      assert_timeout(co_await std::move(task).wrap());
    }
    auto late = t.send_query_ex(a, peer, "late", 30.0, 1 << 20).start_immediate();
    co_await sender_barrier(a);  // Expired slots must have been reclaimed.
    ASSERT_TRUE(!replacement.await_ready());
    ASSERT_TRUE(!late.await_ready());

    auto b = co_await t.create_node("qwl-b", peer.port);
    t.add_peer(a, b);
    t.add_peer(b, a);
    auto replacement_result = co_await std::move(replacement);
    ASSERT_EQ(replacement_result.as_slice(), td::Slice("Qreplacement"));
    auto late_result = co_await std::move(late);
    ASSERT_EQ(late_result.as_slice(), td::Slice("Qlate"));
    co_return td::Unit{};
  });
}

// ============================================================================
// Fairness tests - verify fair bandwidth distribution across connections/streams
// Note: These tests verify round-robin scheduling but can't truly test fairness
// on localhost since the socket never blocks (fairness matters under contention)
// ============================================================================

// Test: Two connections sending large data should get approximately equal bandwidth
TEST(QuicFairness, TwoConnectionsFairBandwidth) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    // Both senders send many large queries simultaneously
    // Target: ~50MB per sender to saturate localhost (~200MB/s)
    constexpr int queries_per_sender = 100;
    constexpr int query_size = 1024 * 512;  // 0.5 MB each = 50 MB total per sender

    // Create a "hub" node that will receive from two senders
    auto hub = co_await t.create_node("hub", next_port());
    td::actor::send_closure(hub.quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);

    // Create two sender nodes
    auto sender1 = co_await t.create_node("s1", next_port());
    auto sender2 = co_await t.create_node("s2", next_port());
    td::actor::send_closure(sender1.quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);
    td::actor::send_closure(sender2.quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);

    // Set up peer connections
    t.add_peer(sender1, hub);
    t.add_peer(sender2, hub);
    t.add_peer(hub, sender1);
    t.add_peer(hub, sender2);

    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

    std::vector<td::actor::StartedTask<td::BufferSlice>> tasks1, tasks2;
    auto start = td::Timestamp::now();

    // Launch queries from sender1
    for (int i = 0; i < queries_per_sender; i++) {
      td::BufferSlice data(query_size);
      data.as_slice()[0] = 'Q';
      td::Random::secure_bytes(data.as_slice().substr(1));
      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(sender1.quic_sender, &tos::quic::QuicSender::send_query, sender1.id, hub.id,
                              std::string("Q"), std::move(promise), td::Timestamp::in(60.0), std::move(data));
      tasks1.push_back(std::move(future));
    }

    // Launch queries from sender2
    for (int i = 0; i < queries_per_sender; i++) {
      td::BufferSlice data(query_size);
      data.as_slice()[0] = 'Q';
      td::Random::secure_bytes(data.as_slice().substr(1));
      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(sender2.quic_sender, &tos::quic::QuicSender::send_query, sender2.id, hub.id,
                              std::string("Q"), std::move(promise), td::Timestamp::in(60.0), std::move(data));
      tasks2.push_back(std::move(future));
    }

    // Track completion times
    std::vector<double> completion1, completion2;

    // Wait for all to complete, tracking when each finishes
    for (size_t i = 0; i < tasks1.size() || i < tasks2.size(); i++) {
      if (i < tasks1.size()) {
        auto r = co_await std::move(tasks1[i]).wrap();
        if (r.is_ok()) {
          completion1.push_back(td::Timestamp::now().at() - start.at());
        }
      }
      if (i < tasks2.size()) {
        auto r = co_await std::move(tasks2[i]).wrap();
        if (r.is_ok()) {
          completion2.push_back(td::Timestamp::now().at() - start.at());
        }
      }
    }

    auto elapsed = td::Timestamp::now().at() - start.at();

    // Calculate average completion time for each sender
    double avg1 = 0, avg2 = 0;
    for (double t : completion1)
      avg1 += t;
    for (double t : completion2)
      avg2 += t;
    avg1 /= static_cast<double>(completion1.size());
    avg2 /= static_cast<double>(completion2.size());

    LOG(INFO) << "Fairness test: sender1 completed " << completion1.size() << " queries, avg time " << avg1 << "s";
    LOG(INFO) << "Fairness test: sender2 completed " << completion2.size() << " queries, avg time " << avg2 << "s";
    LOG(INFO) << "Total elapsed: " << td::format::as_time(elapsed);

    // Fairness assertion: both senders should complete all queries
    ASSERT_EQ(completion1.size(), static_cast<size_t>(queries_per_sender));
    ASSERT_EQ(completion2.size(), static_cast<size_t>(queries_per_sender));

    // Fairness assertion: average completion times should be within 50% of each other
    // (This is a loose bound; with perfect fairness they'd be nearly equal)
    double ratio = avg1 > avg2 ? avg1 / avg2 : avg2 / avg1;
    LOG(INFO) << "Completion time ratio: " << ratio;
    ASSERT_TRUE(ratio < 1.5);  // Unfair: one sender completed much faster than the other

    co_return td::Unit{};
  });
}

// Test: Multiple streams within one connection should interleave fairly
TEST(QuicFairness, MultipleStreamsFairBandwidth) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    // Open multiple streams (queries) simultaneously with large data
    constexpr int num_streams = 20;
    constexpr int query_size = 512 * 1024;  // 512 KB each = 10 MB total

    auto server = co_await t.create_node("srv", next_port());
    auto client = co_await t.create_node("cli", next_port());
    td::actor::send_closure(server.quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);
    td::actor::send_closure(client.quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);

    t.add_peer(client, server);
    t.add_peer(server, client);

    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

    std::vector<td::actor::StartedTask<td::BufferSlice>> tasks;
    auto start = td::Timestamp::now();

    for (int i = 0; i < num_streams; i++) {
      td::BufferSlice data(query_size);
      data.as_slice()[0] = 'Q';
      td::Random::secure_bytes(data.as_slice().substr(1));
      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(client.quic_sender, &tos::quic::QuicSender::send_query, client.id, server.id,
                              std::string("Q"), std::move(promise), td::Timestamp::in(30.0), std::move(data));
      tasks.push_back(std::move(future));
    }

    // Track completion order
    std::vector<int> completion_order;
    for (int i = 0; i < num_streams; i++) {
      auto r = co_await std::move(tasks[i]).wrap();
      if (r.is_ok()) {
        completion_order.push_back(i);
      }
    }

    auto elapsed = td::Timestamp::now().at() - start.at();

    LOG(INFO) << "Multi-stream test: " << completion_order.size() << "/" << num_streams << " completed in "
              << td::format::as_time(elapsed);

    // All streams should complete
    ASSERT_EQ(completion_order.size(), static_cast<size_t>(num_streams));

    // With fair scheduling, streams should complete in roughly the order they were opened
    // (since they're all the same size). Check that early streams don't all finish last.
    int early_in_first_half = 0;
    for (size_t i = 0; i < completion_order.size() / 2; i++) {
      if (completion_order[i] < num_streams / 2) {
        early_in_first_half++;
      }
    }

    LOG(INFO) << "Early streams in first half of completions: " << early_in_first_half;
    // At least some early streams should complete in the first half
    ASSERT_TRUE(early_in_first_half >= num_streams / 4);  // Unfair: early streams starved

    co_return td::Unit{};
  });
}

// Test: Many connections should all make progress (no starvation)
TEST(QuicFairness, ManyConnectionsNoStarvation) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int queries_per_sender = 20;
    constexpr int query_size = 256 * 1024;  // 256 KB each = 5 MB per sender = 50 MB total

    auto hub = co_await t.create_node("hub", next_port());
    td::actor::send_closure(hub.quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);

    constexpr int num_senders = 10;
    std::vector<TestNode> senders;

    for (int i = 0; i < num_senders; i++) {
      senders.push_back(co_await t.create_node("s" + std::to_string(i), next_port()));
      td::actor::send_closure(senders.back().quic_sender, &tos::quic::QuicSender::set_default_mtu, 2 * query_size);
      t.add_peer(senders.back(), hub);
      t.add_peer(hub, senders.back());
    }

    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));

    std::vector<std::vector<td::actor::StartedTask<td::BufferSlice>>> all_tasks(num_senders);
    auto start = td::Timestamp::now();

    // Launch queries from all senders
    for (int s = 0; s < num_senders; s++) {
      for (int q = 0; q < queries_per_sender; q++) {
        td::BufferSlice data(query_size);
        data.as_slice()[0] = 'Q';
        td::Random::secure_bytes(data.as_slice().substr(1));
        auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
        td::actor::send_closure(senders[s].quic_sender, &tos::quic::QuicSender::send_query, senders[s].id, hub.id,
                                std::string("Q"), std::move(promise), td::Timestamp::in(60.0), std::move(data));
        all_tasks[s].push_back(std::move(future));
      }
    }

    // Wait for all and count successes per sender
    std::vector<int> success_counts(num_senders, 0);
    for (int s = 0; s < num_senders; s++) {
      for (auto& task : all_tasks[s]) {
        auto r = co_await std::move(task).wrap();
        if (r.is_ok()) {
          success_counts[s]++;
        }
      }
    }

    auto elapsed = td::Timestamp::now().at() - start.at();

    int total_success = 0;
    int min_success = queries_per_sender;
    int max_success = 0;
    for (int s = 0; s < num_senders; s++) {
      total_success += success_counts[s];
      min_success = std::min(min_success, success_counts[s]);
      max_success = std::max(max_success, success_counts[s]);
      LOG(INFO) << "Sender " << s << ": " << success_counts[s] << "/" << queries_per_sender << " completed";
    }

    LOG(INFO) << "Total: " << total_success << "/" << (num_senders * queries_per_sender) << " in "
              << td::format::as_time(elapsed);
    LOG(INFO) << "Min/Max per sender: " << min_success << "/" << max_success;

    // All senders should complete all queries (no starvation)
    ASSERT_EQ(total_success, num_senders * queries_per_sender);

    // No sender should be significantly behind others
    ASSERT_EQ(min_success, queries_per_sender);  // Some senders starved if this fails

    co_return td::Unit{};
  });
}

TEST(QuicRateLimiter, BurstAndRefillSemantics) {
  tos::adnl::RateLimiter limiter(3, 1.0);

  auto expect_take = [&](bool expected) { ASSERT_EQ(limiter.take(), expected); };

  expect_take(true);
  expect_take(true);
  expect_take(true);
  expect_take(false);

  jump_time_to(limiter.ready_at().at());
  expect_take(true);
  expect_take(false);

  jump_time_by(2.0);
  expect_take(true);
  expect_take(true);
  expect_take(false);

  jump_time_by(10.0);
  expect_take(true);
  expect_take(true);
  expect_take(true);
  expect_take(false);
}

TEST(QuicRateLimiter, CapacityOneDoesNotAllowExtraBurst) {
  tos::adnl::RateLimiter limiter(1, 1.0);

  auto expect_take = [&](bool expected) { ASSERT_EQ(limiter.take(), expected); };

  expect_take(true);
  expect_take(false);

  jump_time_by(1.0);
  expect_take(true);
  expect_take(false);
}

// Peer-initiated streams are admitted against a budget shared by every
// connection before any state is created for them; a stream past it is reset,
// the streams already open are untouched, and every slot comes back when its
// stream goes away.
TEST(QuicInboundBudget, StreamsAreBoundedAcrossConnections) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    auto budget = global_stream_budget(2, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_timeout = 3.0;
    options.inbound_stream_budget = budget;
    auto receiver = co_await t.create_sender_node("budget-streams", next_port(), options);
    auto inbound_streams = [&]() -> td::actor::Task<size_t> {
      auto stats = co_await td::actor::ask(receiver.quic_sender, &tos::quic::QuicSender::collect_stats);
      co_return stats.inbound_streams;
    };

    auto a = co_await t.create_endpoint(quic_test_options());
    auto b = co_await t.create_endpoint(quic_test_options());
    auto cid_a = co_await t.connect_raw_to(a, receiver.port + kQuicPortOffset);
    auto cid_b = co_await t.connect_raw_to(b, receiver.port + kQuicPortOffset);

    co_await t.send_partial_stream(a, cid_a, 'x');
    co_await t.send_partial_stream(b, cid_b, 'y');
    co_await poll_until([&] { return budget->streams() == 2; }, 5.0, "two streams admitted");
    ASSERT_EQ(2u, co_await inbound_streams());

    // Both connections are far below their own stream limits; the process is
    // at its budget. The next stream is reset without state.
    auto refused = co_await t.send_partial_stream(a, cid_a, 'z');
    co_await t.wait_for_stream_close(a, refused);
    ASSERT_EQ(2u, budget->streams());
    ASSERT_TRUE(budget->streams() <= budget->max_streams());
    ASSERT_EQ(2u, co_await inbound_streams());

    // Reaping the abandoned streams gives back every slot and byte.
    jump_time_by(5.0);
    co_await poll_until([&] { return budget->streams() == 0 && budget->bytes() == 0; }, 3.0,
                        "reaped streams returned their reservations");

    // The recovered capacity admits a new stream.
    co_await t.send_partial_stream(b, cid_b, 'w');
    co_await poll_until([&] { return budget->streams() == 1; }, 5.0, "recovered slot admitted a stream");
    co_return td::Unit{};
  });
}

// Bytes an inbound stream buffers are reserved before they are buffered. The
// stream whose chunk does not fit is reset and gives back what it held; a
// completed stream gives back its bytes at once.
TEST(QuicInboundBudget, BufferedBytesAreBoundedAcrossConnections) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    constexpr size_t kChunk = 400;         // under the default peer MTU
    auto budget = global_stream_budget(100, 2 * kChunk + 200);
    auto options = quic_test_options();
    options.inbound_stream_timeout = 3.0;
    options.inbound_stream_budget = budget;
    auto receiver = co_await t.create_sender_node("budget-bytes", next_port(), options);

    auto a = co_await t.create_endpoint(quic_test_options());
    auto b = co_await t.create_endpoint(quic_test_options());
    auto cid_a = co_await t.connect_raw_to(a, receiver.port + kQuicPortOffset);
    auto cid_b = co_await t.connect_raw_to(b, receiver.port + kQuicPortOffset);

    auto first = co_await t.send_partial_stream_bytes(a, cid_a, kChunk);
    co_await t.send_partial_stream_bytes(b, cid_b, kChunk);
    co_await poll_until([&] { return budget->bytes() == 2 * kChunk; }, 5.0, "two chunks buffered");

    auto refused = co_await t.send_partial_stream_bytes(a, cid_a, kChunk);
    co_await t.wait_for_stream_close(a, refused);
    ASSERT_EQ(2 * kChunk, budget->bytes());
    co_await poll_until([&] { return budget->streams() == 2; }, 5.0, "refused stream returned its slot");

    // Completing a stream hands its bytes on and releases them.
    co_await t.finish_stream(a, cid_a, first);
    co_await poll_until([&] { return budget->bytes() == kChunk; }, 5.0, "completed stream released its bytes");
    ASSERT_TRUE(budget->bytes() <= budget->max_bytes());

    jump_time_by(5.0);
    co_await poll_until([&] { return budget->bytes() == 0; }, 3.0, "reaped stream released its bytes");
    co_return td::Unit{};
  });
}

// What one open, idle inbound stream holds on a live server, for the default
// stream budget. Printed; bounded loosely so a large regression fails.
// A client endpoint that, once `armed` is set, drops every datagram it sends
// smaller than `kSmallDatagram`: acknowledgements, and a stream's first byte
// sent on its own, together with every retransmission of it. Larger datagrams
// carrying the rest of the stream still arrive, so the receiver's transport
// holds them out of order with the first byte missing.
constexpr size_t kSmallDatagram = 200;
// Small enough to leave in a single datagram, so that no retransmission of the
// withheld first byte can ride along with it.
constexpr size_t kWithheldTail = 1000;

tos::quic::QuicServer::Options withholding_client_options(std::shared_ptr<std::atomic<bool>> armed) {
  auto options = quic_test_options();
  options.enable_gso = false;
  options.drop_outgoing_datagram = [armed](td::Slice datagram) {
    return armed->load() && datagram.size() < kSmallDatagram;
  };
  return options;
}

// Opens a stream, withholds its first byte, and sends `size` more bytes.
td::actor::Task<tos::quic::QuicStreamID> send_with_first_byte_withheld(RawQuicTestRunner& t, RawQuicEndpoint& client,
                                                                       tos::quic::QuicConnectionId cid,
                                                                       std::atomic<bool>& armed, size_t size) {
  auto sid = co_await t.open_stream_with_retry(client, cid);
  armed = true;
  td::BufferSlice first(1);
  first.as_slice()[0] = 'f';
  auto sent =
      co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(first), false)
          .wrap();
  LOG_CHECK(sent.is_ok()) << sent.error();
  co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
  td::BufferSlice rest(size);
  rest.as_slice().fill('r');
  sent = co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(rest), false)
             .wrap();
  LOG_CHECK(sent.is_ok()) << sent.error();
  co_return sid;
}

// Data the transport holds out of order, below the stream callback, is charged
// to the transport budget even though no byte of it has been delivered.
TEST(QuicTransportBudget, OutOfOrderDataIsCharged) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    auto transport = global_transport_budget(64 << 20);
    auto streams = global_stream_budget(100, 1 << 20);
    auto options = quic_test_options();
    options.transport_budget = transport;
    options.inbound_stream_budget = streams;
    auto receiver = co_await t.create_sender_node("transport-ooo", next_port(), options);

    auto armed = std::make_shared<std::atomic<bool>>(false);
    auto client = co_await t.create_endpoint(withholding_client_options(armed));
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    auto idle = transport->used();
    LOG(WARNING) << "QUIC_TRANSPORT_MEASURE idle_connection_bytes=" << idle << " handshake_peak=" << transport->peak();
    ASSERT_TRUE(idle > 0);

    co_await send_with_first_byte_withheld(t, client, cid, *armed, kWithheldTail);
    co_await poll_until([&] { return transport->used() >= idle + kWithheldTail; }, 5.0,
                        "out-of-order data charged to the transport budget");
    // Nothing reached the stream callback: the first byte is still missing.
    ASSERT_EQ(0u, streams->streams());
    ASSERT_EQ(0u, streams->bytes());
    LOG(WARNING) << "QUIC_TRANSPORT_MEASURE out_of_order_bytes=" << (transport->used() - idle);
    co_return td::Unit{};
  });
}

// The transport budget bounds what out-of-order data can hold: the connection
// whose reassembly does not fit is closed, everything it held is given back,
// and a new connection can use the freed capacity.
TEST(QuicTransportBudget, OutOfOrderDataPastTheBudgetClosesTheConnection) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    auto transport = global_transport_budget(4 << 20);
    auto options = quic_test_options();
    options.transport_budget = transport;
    auto receiver = co_await t.create_sender_node("transport-bound", next_port(), options);

    auto armed = std::make_shared<std::atomic<bool>>(false);
    auto client = co_await t.create_endpoint(withholding_client_options(armed));
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    auto idle = transport->used();
    ASSERT_TRUE(idle > 0);
    // Fill the budget so that the established connection keeps room for its
    // ordinary traffic but not for reassembly, which the transport allocates
    // in 8 KiB chunks.
    auto filler = transport->limit() - idle - 4096;
    ASSERT_TRUE(transport->try_reserve(filler));
    co_await send_with_first_byte_withheld(t, client, cid, *armed, kWithheldTail);
    // The receiver closes the connection and frees all of it.
    co_await poll_until([&] { return transport->used() == filler; }, 5.0, "refused connection gave back its memory");
    ASSERT_TRUE(transport->peak() <= transport->limit());
    ASSERT_TRUE(transport->release(filler));

    // A new connection fits in what was freed.
    auto second = co_await t.create_endpoint(quic_test_options());
    co_await t.connect_raw_to(second, receiver.port + kQuicPortOffset);
    co_await poll_until([&] { return transport->used() > 0; }, 5.0, "new connection admitted after the close");
    co_return td::Unit{};
  });
}

// A completed request's bytes stay charged until its handler has consumed it,
// not only until it leaves the stream: requests a paused handler holds count
// against the budget, and the next one that does not fit is refused.
TEST(QuicInboundBudget, PayloadsStayChargedUntilConsumed) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    constexpr size_t kPayload = 400;
    auto streams = global_stream_budget(100, 1000);
    auto options = quic_test_options();
    options.inbound_stream_budget = streams;
    auto receiver = co_await t.create_sender_node("budget-consumer", next_port(), options);
    auto held = std::make_shared<HeldQueries>();
    td::actor::send_closure(receiver.adnl, &tos::adnl::Adnl::subscribe, receiver.id, "H",
                            std::make_unique<HoldingCallback>(held));

    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    auto query = [&]() -> td::actor::Task<tos::quic::QuicStreamID> {
      std::string body = "H" + std::string(kPayload - 1, 'q');
      auto wire =
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::quic_query>(td::BufferSlice(body)), true);
      auto sid = co_await t.open_stream_with_retry(client, cid);
      auto sent =
          co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(wire), true)
              .wrap();
      LOG_CHECK(sent.is_ok()) << sent.error();
      co_return sid;
    };

    co_await query();
    co_await poll_until([&] { return held->count() == 1; }, 5.0, "first query reached the paused handler");
    auto one = streams->bytes();
    ASSERT_TRUE(one >= kPayload);
    co_await query();
    co_await poll_until([&] { return held->count() == 2; }, 5.0, "second query reached the paused handler");
    ASSERT_EQ(2 * one, streams->bytes());

    // Both payloads are with the handler, still charged; a third does not fit.
    auto refused = co_await query();
    co_await t.wait_for_stream_close(client, refused);
    ASSERT_EQ(2u, held->count());
    ASSERT_EQ(2 * one, streams->bytes());

    // The handler answers: the charges end.
    held->release_all();
    co_await poll_until([&] { return streams->bytes() == 0; }, 5.0, "answered queries released their bytes");
    co_return td::Unit{};
  });
}

// A peer that raised no MTU for the sender accepts a message stream of exactly
// the default allowance, which holds the largest simple overlay broadcast with
// its framing, and resets the next larger representable stream without
// delivering it.
TEST(QuicSender, DefaultMtuCarriesLargestSimpleBroadcast) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    const size_t limit = static_cast<size_t>(tos::adnl::AdnlSenderEx::kDefaultQuicPeerMtu);
    auto wire_of = [](size_t payload, char fill) {
      return tos::serialize_tl_object(
          tos::create_tl_object<tos::tos_api::quic_message>(td::BufferSlice(std::string(payload, fill))), true);
    };
    // The largest payload whose serialized stream fits the allowance, and the
    // smallest one whose stream does not.
    size_t fit = 0;
    while (wire_of(fit + 1, 'f').size() <= limit) {
      fit++;
    }
    ASSERT_EQ(limit, wire_of(fit, 'f').size());
    ASSERT_TRUE(wire_of(fit + 1, 'o').size() > limit);

    // The receiver keeps QuicSender's default MTU; deliveries are captured under
    // a lock instead of being consumed.
    auto deliveries = std::make_shared<PausedDeliveries>();
    auto receiver = co_await t.create_sender_node("default-mtu", next_port(), quic_test_options(), deliveries);
    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    auto send = [&](td::BufferSlice wire) -> td::actor::Task<tos::quic::QuicStreamID> {
      auto sid = co_await t.open_stream_with_retry(client, cid);
      auto sent =
          co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(wire), true)
              .wrap();
      LOG_CHECK(sent.is_ok()) << sent.error();
      co_return sid;
    };

    co_await send(wire_of(fit, 'f'));
    co_await poll_until([&] { return deliveries->count() == 1; }, 5.0, "a stream of exactly the default MTU delivered");

    auto oversized = co_await send(wire_of(fit + 1, 'o'));
    co_await t.wait_for_stream_close(client, oversized);

    // The connection still delivers, and the oversized payload never arrived.
    co_await send(wire_of(16, 'k'));
    co_await poll_until([&] { return deliveries->count() == 2; }, 5.0, "a later small message delivered");
    {
      std::lock_guard lock(deliveries->mutex);
      for (auto& [data, held] : deliveries->waiting) {
        ASSERT_TRUE(data.as_slice().str().find("oooo") == std::string::npos);
      }
    }
    deliveries->release_all();
    co_return td::Unit{};
  });
}

// A one-way message's bytes stay charged until the peer table consumes it: with
// that consumer paused, handed-over messages still count, and the next one that
// does not fit is refused.
TEST(QuicInboundBudget, MessagesStayChargedUntilDelivered) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    constexpr size_t kPayload = 400;
    auto streams = global_stream_budget(100, 1000);
    auto options = quic_test_options();
    options.inbound_stream_budget = streams;
    auto paused = std::make_shared<PausedDeliveries>();
    auto receiver = co_await t.create_sender_node("budget-messages", next_port(), options, paused);

    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    auto message = [&]() -> td::actor::Task<tos::quic::QuicStreamID> {
      auto wire = tos::serialize_tl_object(
          tos::create_tl_object<tos::tos_api::quic_message>(td::BufferSlice(std::string(kPayload, 'm'))), true);
      auto sid = co_await t.open_stream_with_retry(client, cid);
      auto sent =
          co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(wire), true)
              .wrap();
      LOG_CHECK(sent.is_ok()) << sent.error();
      co_return sid;
    };

    co_await message();
    co_await poll_until([&] { return paused->count() == 1; }, 5.0, "first message handed to the peer table");
    auto one = streams->bytes();
    ASSERT_TRUE(one >= kPayload);
    co_await message();
    co_await poll_until([&] { return paused->count() == 2; }, 5.0, "second message handed to the peer table");
    ASSERT_EQ(2 * one, streams->bytes());

    // Both wait in the paused consumer, still charged; a third does not fit.
    auto refused = co_await message();
    co_await t.wait_for_stream_close(client, refused);
    ASSERT_EQ(2u, paused->count());
    ASSERT_EQ(2 * one, streams->bytes());

    // The consumer takes them: the charges end.
    paused->release_all();
    ASSERT_EQ(0u, streams->bytes());
    co_return td::Unit{};
  });
}

// What a sender holds with a one-way message lives until the subscriber has
// the message, through the peer table's and the local id's mailboxes.
class HeldProbeCallback : public tos::adnl::Adnl::Callback {
 public:
  HeldProbeCallback(std::weak_ptr<void> held, std::shared_ptr<std::atomic<int>> seen)
      : held_(std::move(held)), seen_(std::move(seen)) {
  }
  void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice) override {
    seen_->store(held_.expired() ? 1 : 2);
  }
  void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice,
                     td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error("unused"));
  }

 private:
  std::weak_ptr<void> held_;
  std::shared_ptr<std::atomic<int>> seen_;
};

TEST(QuicInboundBudget, HeldResourcesReachTheSubscriber) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto node = co_await t.create_sender_node("deliver-holding", next_port(), quic_test_options());
    auto held = std::make_shared<int>(0);
    auto seen = std::make_shared<std::atomic<int>>(0);
    td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, node.id, "W",
                            std::make_unique<HeldProbeCallback>(std::weak_ptr<void>(held), seen));
    auto table = td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(node.adnl.get());
    std::shared_ptr<void> carried = std::move(held);
    td::actor::send_closure(table, &tos::adnl::AdnlPeerTable::deliver_holding, node.id, node.id,
                            td::BufferSlice("W-message"), std::move(carried));
    co_await poll_until([&] { return seen->load() != 0; }, 5.0, "message reached its subscriber");
    // 2: what the sender held was still alive when the subscriber got the message.
    ASSERT_EQ(2, seen->load());
    co_return td::Unit{};
  });
}

// A transport allocation refused while packets are being produced closes the
// connection at once and frees what it held; a fresh connection is then
// admitted.
TEST(QuicTransportBudget, OutputAllocationFailureClosesTheConnection) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto transport = global_transport_budget(4 << 20);
    auto server_options = quic_test_options();
    server_options.transport_budget = transport;
    auto server = co_await t.create_endpoint(server_options);

    // Once armed, the client sends nothing at all, so the server's only
    // transport work is producing output.
    auto silent = std::make_shared<std::atomic<bool>>(false);
    auto client_options = quic_test_options();
    client_options.drop_outgoing_datagram = [silent](td::Slice) { return silent->load(); };
    auto client = co_await t.create_endpoint(client_options);
    auto [out_cid, in_cid] = co_await t.connect(client, server);
    auto sid = co_await t.send_partial_stream(client, out_cid, 'x');
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    silent->store(true);

    auto idle = transport->used();
    ASSERT_TRUE(idle > 0);
    auto filler = transport->limit() - idle - 2048;
    ASSERT_TRUE(transport->try_reserve(filler));
    td::BufferSlice answer(300000);
    answer.as_slice().fill('a');
    auto sent = co_await td::actor::ask(server.server, &tos::quic::QuicServer::send_stream, in_cid, sid,
                                        std::move(answer), false)
                    .wrap();
    LOG_CHECK(sent.is_ok()) << sent.error();
    // Far sooner than the 15 s idle timeout that would otherwise end it.
    co_await poll_until([&] { return transport->used() == filler; }, 3.0,
                        "connection that could not produce output gave back its memory");
    ASSERT_TRUE(transport->release(filler));

    auto fresh = co_await t.create_endpoint(quic_test_options());
    co_await t.connect(fresh, server);
    ASSERT_TRUE(transport->used() > 0);
    co_return td::Unit{};
  });
}

// Bytes the process heap has in use, where the C library reports it.
static std::optional<size_t> heap_bytes_in_use() {
#if defined(__GLIBC__)
  return mallinfo2().uordblks;
#else
  return std::nullopt;
#endif
}

TEST(QuicInboundBudget, MeasureIdleInboundStreamCost) {
  if (!heap_bytes_in_use()) {
    LOG(WARNING) << "QUIC_INBOUND_STREAM_MEASURE skipped: this C library reports no heap usage";
    return;
  }
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    constexpr size_t kStreams = 256;
    auto budget = global_stream_budget(kStreams, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_budget = budget;
    auto receiver = co_await t.create_sender_node("budget-measure", next_port(), options);
    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    // Warm the connection with one stream so connection state is in the baseline.
    co_await t.send_partial_stream(client, cid, 'w');
    co_await poll_until([&] { return budget->streams() == 1; }, 5.0, "warm-up stream admitted");
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    auto before = heap_bytes_in_use().value_or(0);
    for (size_t i = 1; i < kStreams; i++) {
      co_await t.send_partial_stream(client, cid, 'm');
    }
    co_await poll_until([&] { return budget->streams() == kStreams; }, 10.0, "all streams admitted");
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    auto after = heap_bytes_in_use().value_or(0);
    auto per_stream = after > before ? (after - before) / (kStreams - 1) : 0;
    LOG(WARNING) << "QUIC_INBOUND_STREAM_MEASURE streams=" << (kStreams - 1) << " heap_bytes=" << (after - before)
                 << " per_stream=" << per_stream << " (both endpoints in one process)";
    ASSERT_TRUE(per_stream < (64u << 10));
    co_return td::Unit{};
  });
}

TEST(QuicInboundStreamTimeout, AbandonedInboundStreamIsReaped) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    // NODE_PORT_OFFSET: a QuicSender node listens for QUIC on adnl_port + 1000.
    constexpr int kQuicPortOffset = 1000;

    // The receiver reaps an inbound stream after 3s of inactivity. That window
    // is shorter than the QUIC connection idle timeout (15s). We advance time
    // by 5s — past the stream window but well under the idle timeout — and keep
    // the post-jump polling short, so the connection cannot tear down in the
    // window. The stream's disappearance is therefore attributable only to the
    // inactivity reaper, not to connection teardown.
    auto recv_options = quic_test_options();
    recv_options.inbound_stream_timeout = 3.0;
    auto receiver = co_await t.create_sender_node("timeout-recv", next_port(), recv_options);

    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);

    // Open a stream and send one byte without FIN. The receiver buffers the
    // partial stream and arms its inactivity timeout.
    auto sid = co_await t.send_partial_stream(client, cid, 'x');
    static_cast<void>(sid);

    auto inbound_streams = [&]() -> td::actor::Task<size_t> {
      auto stats = co_await td::actor::ask(receiver.quic_sender, &tos::quic::QuicSender::collect_stats);
      co_return stats.inbound_streams;
    };

    // The half-received stream is buffered on the receiver.
    {
      auto deadline = td::Timestamp::in(5.0);
      while ((co_await inbound_streams()) < 1) {
        ASSERT_TRUE(!deadline.is_in_past());
        co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
      }
    }

    // Jump past the 3s stream window but under the 15s connection idle timeout.
    jump_time_by(5.0);

    // The reaper frees the abandoned stream. The poll window is kept short so
    // total elapsed time stays under the idle timeout (keep-alives, sent in
    // real time, hold the connection up meanwhile); if the stream were only
    // removed by connection teardown it would not drop here.
    {
      auto deadline = td::Timestamp::in(3.0);
      while ((co_await inbound_streams()) != 0) {
        ASSERT_TRUE(!deadline.is_in_past());
        co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
      }
    }
    co_return td::Unit{};
  });
}

TEST(QuicInboundStreamTimeout, TrickleDataCannotRenewTheTotalLifetime) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(8, 1 << 20, 8, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_timeout = 3.0;
    options.inbound_stream_lifetime = 5.0;
    options.inbound_stream_budget = budget;
    auto receiver = co_await t.create_sender_node("absolute-timeout", next_port(), options);
    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + 1000);
    auto sid = co_await t.send_partial_stream(client, cid, 'x');
    co_await poll_until([&] { return budget->bytes() == 1; }, 3.0, "first byte admitted");
    for (int i = 0; i < 2; ++i) {
      jump_time_by(2.0);
      co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid, td::BufferSlice("x"),
                              false);
      co_await poll_until([&] { return budget->bytes() == static_cast<size_t>(i + 2); }, 1.0, "trickle byte admitted");
    }
    ASSERT_TRUE(!client.state->has_closed_stream(sid));
    jump_time_by(1.5);
    co_await poll_until([&] { return client.state->has_closed_stream(sid); }, 0.5,
                        "absolute lifetime expired before the renewed inactivity window");
    co_await poll_until(
        [&] { return budget->streams() == 0 && budget->bytes() == 0 && budget->tracked_sources() == 0; }, 1.0,
        "absolute expiry returned all reservations");
    co_return td::Unit{};
  });
}

TEST(QuicInboundStreamTimeout, AResetWithoutPeerAcknowledgementReleasesTheConnection) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(8, 1 << 20, 8, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_timeout = 3.0;
    options.inbound_stream_budget = budget;
    auto receiver = co_await t.create_sender_node("no-reset-ack", next_port(), options);
    auto drop = std::make_shared<std::atomic<bool>>(false);
    auto client_options = quic_test_options();
    client_options.drop_outgoing_datagram = [drop](td::Slice) { return drop->load(); };
    auto client = co_await t.create_endpoint(client_options);
    auto cid = co_await t.connect_raw_to(client, receiver.port + 1000);
    co_await t.send_partial_stream(client, cid, 'x');
    co_await poll_until([&] { return budget->streams() == 1 && budget->bytes() == 1; }, 3.0, "partial stream admitted");
    drop->store(true);
    jump_time_by(3.5);
    co_await poll_until([&] { return budget->bytes() == 0; }, 0.5, "failed stream dropped its buffer");
    ASSERT_EQ(budget->streams(), 1u);
    // Still below the connection idle timeout: only the reset grace closes it.
    jump_time_by(3.0);
    co_await poll_until([&] { return budget->streams() == 0 && budget->tracked_sources() == 0; }, 0.5,
                        "unacknowledged reset released connection and slot");
    co_return td::Unit{};
  });
}

TEST(QuicInboundStreamTimeout, InputFinCannotDiscardTheLifetimeOfAHeldSlot) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(8, 1 << 20, 8, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_timeout = 3.0;
    options.inbound_stream_lifetime = 5.0;
    options.inbound_stream_budget = budget;
    auto receiver = co_await t.create_sender_node("fin-lifetime", next_port(), options);
    auto held = std::make_shared<HeldQueries>();
    td::actor::send_closure(receiver.adnl, &tos::adnl::Adnl::subscribe, receiver.id, "H",
                            std::make_unique<HoldingCallback>(held));
    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + 1000);
    auto wire = tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::quic_query>(td::BufferSlice("H")), true);
    auto sid = co_await t.open_stream_with_retry(client, cid);
    co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid,
                            td::BufferSlice(wire.as_slice().substr(0, 1)), false);
    co_await poll_until([&] { return budget->bytes() == 1; }, 3.0, "partial stream admitted before FIN");
    co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid,
                            td::BufferSlice(wire.as_slice().substr(1)), true);
    // The input is complete, but the handler has not answered and the
    // transport still holds the slot.
    co_await poll_until([&] { return held->count() == 1; }, 1.0, "the query reached its handler");
    ASSERT_EQ(budget->streams(), 1u);
    jump_time_by(5.5);
    co_await poll_until([&] { return client.state->has_closed_stream(sid) && budget->streams() == 0; }, 0.5,
                        "input FIN did not remove the held slot lifetime");
    co_return td::Unit{};
  });
}

// An answer that never gets acknowledged still leaves with its stream. The
// peer sends a whole query and its input FIN, the node answers, and the
// node's datagrams are then all lost, so the answer is never acknowledged.
// The peer keeps the connection busy on a second stream, so neither the
// inactivity reaper nor the connection idle timeout ends it. The absolute
// inbound-stream lifetime alone must reclaim the answered stream and its
// send state: it fails the stream, and since its reset cannot be
// acknowledged either, ends the connection after the reset grace. This is
// the bound a full-node refusal answer sent over QUIC stays under, in place
// of the shorter one RLDP gives it.
TEST(QuicInboundStreamTimeout, AbsoluteLifetimeReclaimsAnUnacknowledgedAnswer) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(8, 1 << 20, 8, 1 << 20);
    auto silent = std::make_shared<std::atomic<bool>>(false);
    auto options = quic_test_options();
    options.inbound_stream_timeout = 1000.0;
    options.inbound_stream_lifetime = 6.0;
    options.inbound_stream_budget = budget;
    options.drop_outgoing_datagram = [silent](td::Slice) { return silent->load(); };
    auto receiver = co_await t.create_sender_node("unacked-answer", next_port(), options);
    auto held = std::make_shared<HeldQueries>();
    td::actor::send_closure(receiver.adnl, &tos::adnl::Adnl::subscribe, receiver.id, "H",
                            std::make_unique<HoldingCallback>(held));
    auto client = co_await t.create_endpoint(quic_test_options());
    auto cid = co_await t.connect_raw_to(client, receiver.port + kQuicPortOffset);
    auto server_stats = [&]() -> td::actor::Task<tos::quic::QuicConnectionStats> {
      auto stats = co_await td::actor::ask(receiver.quic_sender, &tos::quic::QuicSender::collect_stats);
      co_return stats.summary.server_stats.impl_stats;
    };

    // A whole query with its input FIN.
    // Within the size a stream may carry before its query is parsed.
    std::string body = "H" + std::string(800, 'q');
    auto wire = tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::quic_query>(td::BufferSlice(body)), true);
    auto sid = co_await t.open_stream_with_retry(client, cid);
    auto sent =
        co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, sid, std::move(wire), true)
            .wrap();
    LOG_CHECK(sent.is_ok()) << sent.error();
    co_await poll_until([&] { return held->count() == 1; }, 5.0, "the query reached its handler");
    ASSERT_EQ(budget->streams(), 1u);

    // From here on nothing the node sends arrives: its answer is never
    // acknowledged.
    silent->store(true);
    held->release_all();
    co_await poll_until([&] { return budget->bytes() == 0; }, 5.0, "the answered query released its input");
    {
      auto deadline = td::Timestamp::in(5.0);
      while ((co_await server_stats()).bytes_unacked < 800) {
        ASSERT_TRUE(!deadline.is_in_past());
        co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
      }
    }
    ASSERT_EQ(budget->streams(), 1u);
    auto open_with_answer = (co_await server_stats()).open_sids;

    // The peer keeps the connection busy on a stream opened later, whose own
    // lifetime (after t0 + 10.5) ends well after the answered one's (t0 + 6)
    // and its reset grace, two seconds from the expiry.
    jump_time_by(4.5);
    auto busy = co_await t.send_partial_stream(client, cid, 'b');
    co_await poll_until([&] { return budget->streams() == 2 && budget->bytes() == 1; }, 1.0,
                        "the second stream was admitted");
    jump_time_by(1.0);
    co_await td::actor::ask(client.server, &tos::quic::QuicServer::send_stream, cid, busy, td::BufferSlice("b"), false);
    co_await poll_until([&] { return budget->bytes() == 2; }, 1.0, "the connection kept carrying traffic");
    // At t0 + 5.5 the answered stream is still within its lifetime.
    ASSERT_EQ(budget->streams(), 2u);
    ASSERT_TRUE((co_await server_stats()).bytes_unacked >= 800);

    // Past the answered stream's lifetime, before the busy stream's and well
    // before the connection idle timeout. The reset cannot be acknowledged,
    // so after its grace the lifetime ends the connection: the
    // unacknowledged answer, its slot and its send state all go.
    jump_time_by(1.0);
    co_await poll_until(
        [&] { return budget->streams() == 0 && budget->bytes() == 0 && budget->tracked_sources() == 0; }, 4.0,
        "the absolute lifetime did not reclaim the unacknowledged answer");
    auto after = co_await server_stats();
    LOG(ERROR) << "unacknowledged answer reclaimed: open streams " << open_with_answer << " -> " << after.open_sids
               << ", unacknowledged bytes " << after.bytes_unacked;
    ASSERT_EQ(after.bytes_unacked, 0);
    co_return td::Unit{};
  });
}

TEST(QuicSourceShare, MultipleFullSourcesAllowANewSourceAcrossServers) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(4, 1 << 20, 2, 1 << 20);
    auto options = quic_test_options();
    options.inbound_stream_timeout = 30;
    // Short enough for the final jump to pass it within the runner's test
    // timeout, which is measured on the jumped clock.
    options.inbound_stream_lifetime = 40;
    options.inbound_stream_budget = budget;
    options.source_key_for_test = [](const td::IPAddress& peer) { return std::to_string(peer.get_port()); };
    auto occupied = co_await t.create_sender_node("fairness-occupied", next_port(), options);
    auto other_server = co_await t.create_sender_node("fairness-other", next_port(), options);
    auto a = co_await t.create_endpoint(quic_test_options());
    auto b = co_await t.create_endpoint(quic_test_options());
    auto ca = co_await t.connect_raw_to(a, occupied.port + 1000);
    auto cb = co_await t.connect_raw_to(b, occupied.port + 1000);
    auto oldest_a = co_await t.send_partial_stream(a, ca, 'a');
    co_await t.send_partial_stream(a, ca, 'a');
    auto oldest_b = co_await t.send_partial_stream(b, cb, 'b');
    co_await t.send_partial_stream(b, cb, 'b');
    co_await poll_until([&] { return budget->streams() == 4 && budget->bytes() == 4; }, 3.0, "two sources filled pool");
    auto honest = co_await t.create_endpoint(quic_test_options());
    auto ch = co_await t.connect_raw_to(honest, other_server.port + 1000);
    auto refused = co_await t.send_partial_stream(honest, ch, 'h');
    co_await t.wait_for_stream_close(honest, refused);
    co_await poll_until([&] { return a.state->has_closed_stream(oldest_a) || b.state->has_closed_stream(oldest_b); },
                        2.0, "overrepresented source was displaced on another server");
    co_await poll_until([&] { return budget->streams() == 3 && budget->bytes() == 3; }, 2.0,
                        "victim released slot and byte");
    auto& victim = a.state->has_closed_stream(oldest_a) ? a : b;
    auto victim_cid = a.state->has_closed_stream(oldest_a) ? ca : cb;
    auto refill = co_await t.send_partial_stream(victim, victim_cid, 'r');
    co_await poll_until([&] { return victim.state->has_closed_stream(refill); }, 0.5,
                        "displaced source cannot take the reserved retry slot");
    ASSERT_EQ(budget->streams(), 3u);
    auto admitted = co_await t.send_partial_stream(honest, ch, 'h');
    co_await poll_until([&] { return budget->source_streams(std::to_string(honest.port)) == 1; }, 2.0,
                        "new source retry admitted");
    ASSERT_TRUE(!honest.state->has_closed_stream(admitted));
    ASSERT_EQ(budget->streams(), 4u);
    co_await t.finish_stream(honest, ch, admitted);
    // The admitted input is complete, so its slot now lasts for the stream's
    // lifetime rather than its inactivity window. Wait until the server has
    // read the FIN: a clock jump landing between the server's timer pass and
    // that read would restart the connection's idle timer at the jumped time.
    co_await poll_until([&] { return budget->bytes() == 3; }, 2.0, "admitted input consumed");
    // Past inactivity (30 s), lifetime (40 s) and connection idle (15 s): every
    // remaining stream expires whatever traffic follows the jump.
    jump_time_by(45.0);
    co_await poll_until(
        [&] { return budget->streams() == 0 && budget->bytes() == 0 && budget->tracked_sources() == 0; }, 5.0,
        "remaining streams reclaimed");
    co_return td::Unit{};
  });
}

TEST(QuicSourceShare, ConcurrentReclaimsPreserveTheReturnedRetrySlot) {
  constexpr int kRequesters = 8;
  constexpr int kRounds = 1000;
  std::barrier round_boundary(kRequesters + 1);
  std::shared_ptr<tos::quic::QuicInboundStreamBudget> budget;
  std::atomic<bool> released{false};
  std::atomic<size_t> extra_reclaims{0};
  std::vector<std::thread> requesters;
  for (int i = 0; i < kRequesters; ++i) {
    requesters.emplace_back([&, source = "late-" + std::to_string(i)] {
      for (int round = 0; round < kRounds; ++round) {
        round_boundary.arrive_and_wait();
        while (!released.load()) {
          if (budget->request_reclaim(source)) {
            extra_reclaims.fetch_add(1);
          }
        }
        round_boundary.arrive_and_wait();
      }
    });
  }
  for (int round = 0; round < kRounds; ++round) {
    budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(4, 100, 2, 100);
    std::array<std::optional<tos::quic::QuicInboundStreamReservation>, 4> reservations;
    std::array<tos::quic::QuicInboundStreamBudget::ReclaimToken, 4> tokens;
    const std::array<std::string, 4> sources{"a", "a", "b", "b"};
    for (size_t i = 0; i < sources.size(); ++i) {
      reservations[i] = tos::quic::QuicInboundStreamReservation::acquire_stream(budget, sources[i]);
      ASSERT_TRUE(reservations[i].has_value());
      tokens[i] = budget->track_stream(sources[i]);
    }
    ASSERT_TRUE(budget->request_reclaim("honest"));
    ASSERT_TRUE(tokens[0]->load());
    released.store(false);
    round_boundary.arrive_and_wait();
    // Match StreamState destruction: return its slot before destroying the
    // reclaim token. Concurrent requesters must see either the still-pending
    // reclaim or the returned slot, never displace a second stream and steal
    // the first newcomer's reserved retry.
    reservations[0].reset();
    tokens[0].reset();
    released.store(true);
    round_boundary.arrive_and_wait();
    ASSERT_EQ(extra_reclaims.load(), 0u);
    ASSERT_EQ(budget->reclaim_generation(), 1u);
    auto honest = tos::quic::QuicInboundStreamReservation::acquire_stream(budget, "honest");
    ASSERT_TRUE(honest.has_value());
  }
  for (auto& requester : requesters) {
    requester.join();
  }
  ASSERT_EQ(budget->streams(), 0u);
  ASSERT_EQ(budget->tracked_sources(), 0u);
}

TEST(QuicSourceShare, AbandonedReclaimReservationExpires) {
  auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(4, 100, 2, 100);
  std::array<std::optional<tos::quic::QuicInboundStreamReservation>, 4> reservations;
  std::array<tos::quic::QuicInboundStreamBudget::ReclaimToken, 4> tokens;
  const std::array<std::string, 4> sources{"a", "a", "b", "b"};
  for (size_t i = 0; i < sources.size(); ++i) {
    reservations[i] = tos::quic::QuicInboundStreamReservation::acquire_stream(budget, sources[i]);
    ASSERT_TRUE(reservations[i].has_value());
    tokens[i] = budget->track_stream(sources[i]);
  }
  ASSERT_TRUE(budget->request_reclaim("honest"));
  ASSERT_TRUE(!budget->request_reclaim("later"));
  ASSERT_TRUE(tokens[0]->load());
  reservations[0].reset();
  tokens[0].reset();
  ASSERT_EQ(budget->streams(), 3u);
  ASSERT_TRUE(!tos::quic::QuicInboundStreamReservation::acquire_stream(budget, "a").has_value());
  ASSERT_TRUE(!budget->request_reclaim("later"));
  jump_time_by(2.1);
  reservations[0] = tos::quic::QuicInboundStreamReservation::acquire_stream(budget, "a");
  ASSERT_TRUE(reservations[0].has_value());
  tokens[0] = budget->track_stream("a");
  ASSERT_EQ(budget->streams(), 4u);
  ASSERT_TRUE(budget->request_reclaim("later"));
  for (auto& reservation : reservations) {
    reservation.reset();
  }
  for (auto& token : tokens) {
    token.reset();
  }
  ASSERT_EQ(budget->streams(), 0u);
  ASSERT_EQ(budget->tracked_sources(), 0u);
}

namespace {

// A full four-slot pool: two incomplete reclaimable streams from each of two
// sources, so either source is a reclaim victim for a third one.
struct FullReclaimPool {
  std::shared_ptr<tos::quic::QuicInboundStreamBudget> budget =
      std::make_shared<tos::quic::QuicInboundStreamBudget>(4, 100, 2, 100);
  std::array<std::optional<tos::quic::QuicInboundStreamReservation>, 4> reservations;
  std::array<tos::quic::QuicInboundStreamBudget::ReclaimToken, 4> tokens;

  FullReclaimPool() {
    const std::array<std::string, 4> sources{"a", "a", "b", "b"};
    for (size_t i = 0; i < sources.size(); ++i) {
      reservations[i] = tos::quic::QuicInboundStreamReservation::acquire_stream(budget, sources[i]);
      ASSERT_TRUE(reservations[i].has_value());
      tokens[i] = budget->track_stream(sources[i]);
    }
    ASSERT_EQ(budget->streams(), 4u);
  }

  // Release one stream the way StreamState destruction does: the slot first,
  // then the reclaim token.
  void close_stream(size_t i) {
    reservations[i].reset();
    tokens[i].reset();
  }

  void tear_down() {
    for (size_t i = 0; i < reservations.size(); ++i) {
      close_stream(i);
    }
    ASSERT_EQ(budget->streams(), 0u);
    ASSERT_EQ(budget->tracked_sources(), 0u);
  }
};

}  // namespace

TEST(QuicSourceShare, NaturalReleaseWithdrawsAPendingReclaim) {
  FullReclaimPool pool;
  auto& budget = pool.budget;
  ASSERT_TRUE(budget->request_reclaim("honest"));
  ASSERT_TRUE(pool.tokens[0]->load());
  // An unrelated stream finishes before the victim's server acts on the mark.
  pool.close_stream(3);
  // The returned slot already serves the newcomer; displacing the victim as
  // well would reset a stream for capacity that is no longer missing.
  ASSERT_TRUE(!pool.tokens[0]->load());
  ASSERT_EQ(budget->streams(), 3u);
  ASSERT_EQ(budget->source_streams("a"), 2u);
  // The returned slot stays reserved for the newcomer's retry.
  ASSERT_TRUE(!tos::quic::QuicInboundStreamReservation::acquire_stream(budget, "c").has_value());
  auto recipient = tos::quic::QuicInboundStreamReservation::acquire_stream(budget, "honest");
  ASSERT_TRUE(recipient.has_value());
  ASSERT_EQ(budget->streams(), 4u);
  // The withdrawn reclaim is no longer pending: the next newcomer can ask.
  ASSERT_TRUE(budget->request_reclaim("later"));
  ASSERT_TRUE(pool.tokens[0]->load());
  recipient.reset();
  pool.tear_down();
}

TEST(QuicSourceShare, ReleaseInsideTheReclaimCheckCannotStrandAVictim) {
  FullReclaimPool pool;
  auto& budget = pool.budget;
  std::promise<void> released_promise;
  auto released = released_promise.get_future();
  std::thread releaser;
  budget->set_reclaim_check_hook_for_test([&] {
    // Another thread returns a slot after the saturation check and before
    // the victim is marked. If the release can complete inside this window,
    // it does so before the wait below ends; if it must wait for the reclaim
    // lock, it runs after the mark is published.
    releaser = std::thread([&] {
      pool.reservations[3].reset();
      released_promise.set_value();
      pool.tokens[3].reset();
    });
    released.wait_for(std::chrono::seconds(2));
  });
  ASSERT_TRUE(budget->request_reclaim("honest"));
  budget->set_reclaim_check_hook_for_test(nullptr);
  releaser.join();
  ASSERT_TRUE(!pool.tokens[0]->load());
  ASSERT_EQ(budget->streams(), 3u);
  auto recipient = tos::quic::QuicInboundStreamReservation::acquire_stream(budget, "honest");
  ASSERT_TRUE(recipient.has_value());
  ASSERT_EQ(budget->streams(), 4u);
  recipient.reset();
  pool.tear_down();
}

TEST(QuicSourceShare, ReclaimRacingNaturalReleasesLeavesNoVictim) {
  constexpr int kRequesters = 8;
  constexpr int kRounds = 2000;
  size_t granted_rounds = 0;
  for (int round = 0; round < kRounds; ++round) {
    FullReclaimPool pool;
    auto& budget = pool.budget;
    std::atomic<bool> go{false};
    std::atomic<bool> stop{false};
    std::atomic<size_t> grants{0};
    auto delay = td::Random::fast(0, 200);
    std::vector<std::thread> requesters;
    for (int i = 0; i < kRequesters; ++i) {
      requesters.emplace_back([&, source = "late-" + std::to_string(i)] {
        while (!go.load()) {
          std::this_thread::yield();
        }
        while (!stop.load()) {
          if (budget->request_reclaim(source)) {
            grants.fetch_add(1);
          }
        }
      });
    }
    std::thread releaser([&] {
      while (!go.load()) {
        std::this_thread::yield();
      }
      for (int i = 0; i < delay; ++i) {
        std::this_thread::yield();
      }
      pool.close_stream(3);
    });
    go.store(true);
    releaser.join();
    stop.store(true);
    for (auto& requester : requesters) {
      requester.join();
    }
    // At most one reclaim is pending at a time, and once the slot came back
    // no stream that still holds one may stay marked for displacement.
    ASSERT_TRUE(grants.load() <= 1);
    granted_rounds += grants.load();
    for (size_t i = 0; i < 3; ++i) {
      ASSERT_TRUE(!pool.tokens[i]->load());
    }
    ASSERT_EQ(budget->streams(), 3u);
    pool.tear_down();
  }
  // A run in which every release beat every request exercised nothing.
  LOG(WARNING) << "reclaim granted before the natural release in " << granted_rounds << " of " << kRounds << " rounds";
  ASSERT_TRUE(granted_rounds > 0);
}

TEST(QuicOutboundQueryDeadline, PartialResponseDoesNotExtendDeadline) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET

    // A client whose inbound inactivity window (6s) is longer than the query
    // deadline below (2s). The regression re-armed an outbound query's response
    // stream with this inactivity window on receiving a partial response, which
    // would push the query's effective deadline out to ~6s.
    auto client_options = quic_test_options();
    client_options.inbound_stream_timeout = 6.0;
    auto client = co_await t.create_sender_node("f2-client", next_port(), client_options);

    // A peer that replies to the query with one byte and no FIN, then stalls.
    auto responder = co_await t.create_partial_responder_endpoint();

    // Register the responder as an ADNL peer of the client. The client's
    // QuicSender dials adnl_port + NODE_PORT_OFFSET, so point the adnl address
    // at responder.port - NODE_PORT_OFFSET.
    auto responder_full = tos::adnl::AdnlNodeIdFull(
        tos::PublicKey(tos::pubkeys::Ed25519(responder.key.get_public_key().move_as_ok())));
    auto responder_id = responder_full.compute_short_id();
    auto responder_addr = make_addr_list("127.0.0.1", responder.port - kQuicPortOffset);
    td::actor::send_closure(client.adnl, &tos::adnl::Adnl::add_peer, client.id, responder_full,
                            std::move(responder_addr));

    // Issue a query with a 2s deadline and wait for its result.
    auto start = td::Timestamp::now();
    auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
    td::actor::send_closure(client.quic_sender, &tos::quic::QuicSender::send_query_ex, client.id, responder_id,
                            std::string("Q"), std::move(promise), td::Timestamp::in(2.0),
                            td::BufferSlice("Qdeadline-probe"), static_cast<td::uint64>(1u << 20));
    auto result = co_await std::move(future).wrap();
    auto elapsed = td::Timestamp::now().at() - start.at();

    // The query must have actually reached the responder (guards against a false
    // pass from a failed connection rather than a deadline).
    ASSERT_TRUE(responder.state->get_inbound_cid().has_value());
    // It must fail (no complete response ever arrives) at roughly the 2s
    // deadline: not instantly (a connect failure), and not pushed out to the 6s
    // inactivity window. With the regression, the partial response re-arms the
    // stream and the query fails only near ~6s.
    ASSERT_TRUE(result.is_error());
    ASSERT_TRUE(elapsed > 1.0 && elapsed < 4.0);
    co_return td::Unit{};
  });
}

TEST(QuicConnectionLimit, MaxConnectionsRejectsBeyondCap) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    // The server accepts at most one connection. quic_test_options() disables
    // flood control and the per-IP/global rate limiters, so the connection
    // count ceiling is the only gate left on the inbound accept path.
    auto server_options = quic_test_options();
    server_options.max_connections = 1;
    auto server = co_await t.create_endpoint(server_options);

    // First client connects and occupies the single slot.
    auto client1 = co_await t.create_endpoint(quic_test_options());
    auto [c1_out, c1_in] = co_await t.connect(client1, server);
    static_cast<void>(c1_out);
    ASSERT_TRUE(server.state->get_inbound_cid().has_value());
    ASSERT_EQ(server.state->get_inbound_cid().value(), c1_in);

    // Second client initiates against a full table. The client-side connect
    // only emits the initial packet, so it succeeds locally; the server must
    // refuse the inbound connection in get_or_create_connection, so it never
    // reaches on_connected and the server's recorded inbound connection stays
    // client1's. With the ceiling removed the server would accept client2 and
    // the recorded inbound cid would change, failing the assertion below.
    auto client2 = co_await t.create_endpoint(quic_test_options());
    auto connect_result =
        co_await td::actor::ask(client2.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"), server.port,
                                clone_quic_key(client2.key), td::Slice("tos"), td::Slice(""))
            .wrap();
    ASSERT_TRUE(connect_result.is_ok());

    // Give the server ample time to (not) complete a second handshake.
    co_await td::actor::coro_sleep(td::Timestamp::in(2.0));

    ASSERT_TRUE(server.state->get_inbound_cid().has_value());
    ASSERT_EQ(server.state->get_inbound_cid().value(), c1_in);
    co_return td::Unit{};
  });
}

// New-connection admission through the real inbound path. Test endpoints bind
// 127.0.0.1, so their datagrams all arrive from that address. A real client's
// tokenless Initial is captured once and can then be sent by plain UDP sockets
// bound to any loopback address, standing for a third party that forges that
// source address: with stateless Retry on (the default) it draws a Retry, which
// nobody answers.
int bound_udp_socket(const std::string& ip, int port) {
  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(fd >= 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  CHECK(::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) == 1);
  CHECK(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  return fd;
}

int local_port(int fd) {
  sockaddr_in addr{};
  socklen_t len = sizeof(addr);
  CHECK(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
  return ntohs(addr.sin_port);
}

td::actor::Task<std::string> capture_initial(RawQuicTestRunner& t) {
  int capture = bound_udp_socket("127.0.0.1", 0);
  auto client = co_await t.create_endpoint(quic_test_options());
  auto started =
      co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                              local_port(capture), clone_quic_key(client.key), td::Slice("tos"), td::Slice(""))
          .wrap();
  ASSERT_TRUE(started.is_ok());
  std::string datagram(65536, '\0');
  ssize_t n = -1;
  for (int i = 0; i < 100 && n <= 0; i++) {
    n = ::recv(capture, datagram.data(), datagram.size(), MSG_DONTWAIT);
    if (n <= 0) {
      co_await td::actor::coro_sleep(td::Timestamp::in(0.02));
    }
  }
  ::close(capture);
  ASSERT_TRUE(n > 0);
  datagram.resize(static_cast<size_t>(n));
  co_return datagram;
}

void send_initial_from(const std::string& source_ip, int server_port, const std::string& datagram) {
  int fd = bound_udp_socket(source_ip, 0);
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(static_cast<uint16_t>(server_port));
  CHECK(::inet_pton(AF_INET, "127.0.0.1", &to.sin_addr) == 1);
  auto sent = ::sendto(fd, datagram.data(), datagram.size(), 0, reinterpret_cast<sockaddr*>(&to), sizeof(to));
  CHECK(sent == static_cast<ssize_t>(datagram.size()));
  ::close(fd);
}

tos::quic::QuicServer::Options admission_test_options() {
  auto options = quic_test_options();
  options.flood_control = 100;
  options.stateless_retry = true;
  return options;
}

td::actor::Task<size_t> tracked_sources(RawQuicEndpoint& server) {
  co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
  auto tracked = co_await td::actor::ask(server.server, &tos::quic::QuicServer::tracked_new_connection_sources);
  co_return tracked;
}

// Per-source shares of the inbound budgets. Every test runs a saturating source
// beside an unrelated one against one receiver, with small injected budgets so
// each share is reached with a handful of streams or bytes. QUIC endpoints bind
// the wildcard address, so every one of them sends from 127.0.0.1; the receiver
// is told which client ports stand for the unrelated source, and every other
// peer is keyed as production keys it.
constexpr const char* kSaturatingSource = "v4:127.0.0.1";
constexpr const char* kUnrelatedSource = "v4:192.0.2.2";

struct UnrelatedPorts : std::enable_shared_from_this<UnrelatedPorts> {
  void add(int port) {
    std::lock_guard lock(mutex);
    ports.insert(port);
  }
  // The lookup holds the ports: a server may still read datagrams after the test has let go of them.
  std::function<std::string(const td::IPAddress&)> source_key() {
    return [self = shared_from_this()](const td::IPAddress& peer) {
      std::lock_guard lock(self->mutex);
      return self->ports.count(peer.get_port()) > 0 ? std::string(kUnrelatedSource)
                                                    : tos::adnl::network_source_key(peer);
    };
  }
  std::mutex mutex;
  std::set<int> ports;
};

// One source's trickle streams, over several connections, take at most its
// share of the stream slots; the stream past the share is reset though the
// global budget has room, and the slots left are the unrelated source's. Reaped
// streams give everything back, the ledgers forget both sources, and the
// saturating source is admitted again after it reconnects.
TEST(QuicSourceShare, StreamSlotsOfOneSourceLeaveOthersTheirs) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    // Four slots in all, two for any one source.
    auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(4, 1 << 20, 2, 1 << 20);
    auto unrelated = std::make_shared<UnrelatedPorts>();
    auto options = quic_test_options();
    options.inbound_stream_timeout = 3.0;
    options.inbound_stream_budget = budget;
    options.source_key_for_test = unrelated->source_key();
    auto receiver = co_await t.create_sender_node("share-streams", next_port(), options);
    auto port = receiver.port + kQuicPortOffset;

    auto hog_a = co_await t.create_endpoint(quic_test_options());
    auto hog_b = co_await t.create_endpoint(quic_test_options());
    auto cid_a = co_await t.connect_raw_to(hog_a, port);
    auto cid_b = co_await t.connect_raw_to(hog_b, port);
    co_await t.send_partial_stream(hog_a, cid_a, 'a');
    co_await t.send_partial_stream(hog_b, cid_b, 'b');
    co_await poll_until([&] { return budget->source_streams(kSaturatingSource) == 2; }, 5.0,
                        "saturating source holds its share");

    // The same source's next stream, on either connection, is reset.
    auto refused = co_await t.send_partial_stream(hog_a, cid_a, 'c');
    co_await t.wait_for_stream_close(hog_a, refused);
    ASSERT_EQ(2u, budget->streams());
    ASSERT_EQ(2u, budget->source_streams(kSaturatingSource));

    // The unrelated source opens streams in the slots that are left.
    auto other = co_await t.create_endpoint(quic_test_options());
    unrelated->add(other.port);
    auto cid_o = co_await t.connect_raw_to(other, port);
    auto other_x = co_await t.send_partial_stream(other, cid_o, 'x');
    auto other_y = co_await t.send_partial_stream(other, cid_o, 'y');
    co_await poll_until([&] { return budget->source_streams(kUnrelatedSource) == 2; }, 5.0,
                        "unrelated source admitted beside the saturating one");
    ASSERT_EQ(4u, budget->streams());
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    ASSERT_TRUE(!other.state->has_closed_stream(other_x) && !other.state->has_closed_stream(other_y));

    // Reaping the abandoned streams gives back every slot, and no source is
    // left in either ledger.
    jump_time_by(5.0);
    co_await poll_until(
        [&] { return budget->streams() == 0 && budget->bytes() == 0 && budget->tracked_sources() == 0; }, 3.0,
        "reaped streams returned their reservations and source entries");

    // The saturating source reconnects and is admitted again.
    auto hog_c = co_await t.create_endpoint(quic_test_options());
    auto cid_c = co_await t.connect_raw_to(hog_c, port);
    co_await t.send_partial_stream(hog_c, cid_c, 'r');
    co_await poll_until([&] { return budget->source_streams(kSaturatingSource) == 1; }, 5.0,
                        "reconnected source admitted");
    co_return td::Unit{};
  });
}

// One source's buffered stream bytes are capped at its share: the chunk past it
// resets its stream though the global budget has room, and the unrelated source
// buffers what is left. Completed and reaped streams give back everything.
TEST(QuicSourceShare, BufferedBytesOfOneSourceLeaveOthersTheirs) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    constexpr size_t kChunk = 400;         // under the default peer MTU
    auto budget = std::make_shared<tos::quic::QuicInboundStreamBudget>(100, 2 * kChunk + 200, 100, kChunk + 100);
    auto unrelated = std::make_shared<UnrelatedPorts>();
    auto options = quic_test_options();
    options.inbound_stream_timeout = 3.0;
    options.inbound_stream_budget = budget;
    options.source_key_for_test = unrelated->source_key();
    auto receiver = co_await t.create_sender_node("share-bytes", next_port(), options);
    auto port = receiver.port + kQuicPortOffset;

    auto hog = co_await t.create_endpoint(quic_test_options());
    auto cid_h = co_await t.connect_raw_to(hog, port);
    auto first = co_await t.send_partial_stream_bytes(hog, cid_h, kChunk);
    co_await poll_until([&] { return budget->source_bytes(kSaturatingSource) == kChunk; }, 5.0,
                        "saturating source's chunk buffered");
    auto refused = co_await t.send_partial_stream_bytes(hog, cid_h, kChunk);
    co_await t.wait_for_stream_close(hog, refused);
    ASSERT_EQ(kChunk, budget->bytes());

    auto other = co_await t.create_endpoint(quic_test_options());
    unrelated->add(other.port);
    auto cid_o = co_await t.connect_raw_to(other, port);
    auto kept = co_await t.send_partial_stream_bytes(other, cid_o, kChunk);
    co_await poll_until([&] { return budget->source_bytes(kUnrelatedSource) == kChunk; }, 5.0,
                        "unrelated source buffered beside the saturating one");
    ASSERT_EQ(2 * kChunk, budget->bytes());
    ASSERT_TRUE(!other.state->has_closed_stream(kept));

    // Completing the saturating source's stream hands its bytes on and frees them.
    co_await t.finish_stream(hog, cid_h, first);
    co_await poll_until([&] { return budget->source_bytes(kSaturatingSource) == 0; }, 5.0,
                        "completed stream released its source bytes");
    // The unrelated source's abandoned stream is reaped. (The completed stream
    // keeps its slot until the transport closes it, so only bytes are checked.)
    jump_time_by(5.0);
    co_await poll_until(
        [&] {
          return budget->bytes() == 0 && budget->source_bytes(kSaturatingSource) == 0 &&
                 budget->source_bytes(kUnrelatedSource) == 0;
        },
        3.0, "reaped stream released its bytes");

    // The saturating source reconnects and buffers again.
    auto again = co_await t.create_endpoint(quic_test_options());
    auto cid_r = co_await t.connect_raw_to(again, port);
    co_await t.send_partial_stream_bytes(again, cid_r, kChunk);
    co_await poll_until([&] { return budget->source_bytes(kSaturatingSource) == kChunk; }, 5.0,
                        "reconnected source buffered again");
    co_return td::Unit{};
  });
}

// Transport memory is charged to the connection's source as well as to the
// shared budget. With the saturating source's share all but spent, its
// connection's out-of-order data closes that connection and gives everything
// back, though the shared budget is mostly free; the unrelated source's
// connection holds the same out-of-order data and stays open.
TEST(QuicSourceShare, TransportMemoryOfOneSourceIsCapped) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    constexpr size_t kShare = 1 << 20;
    auto transport = std::make_shared<tos::quic::QuicTransportMemoryBudget>(64 << 20, kShare);
    auto unrelated = std::make_shared<UnrelatedPorts>();
    auto options = quic_test_options();
    options.transport_budget = transport;
    options.source_key_for_test = unrelated->source_key();
    auto receiver = co_await t.create_sender_node("share-transport", next_port(), options);
    auto port = receiver.port + kQuicPortOffset;

    auto hog_armed = std::make_shared<std::atomic<bool>>(false);
    auto hog = co_await t.create_endpoint(withholding_client_options(hog_armed));
    auto cid_h = co_await t.connect_raw_to(hog, port);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    auto idle = transport->source_used(kSaturatingSource);
    ASSERT_TRUE(idle > 0);
    ASSERT_EQ(transport->used(), idle);
    // The rest of the source's share, but for room for ordinary traffic and
    // not for reassembly, is held as if by the source's other connections.
    auto filler = kShare - idle - 4096;
    ASSERT_TRUE(transport->try_reserve(kSaturatingSource, filler));
    co_await send_with_first_byte_withheld(t, hog, cid_h, *hog_armed, kWithheldTail);
    co_await poll_until([&] { return transport->source_used(kSaturatingSource) == filler; }, 5.0,
                        "connection past its source's share closed and gave back its memory");
    ASSERT_TRUE(transport->used() < transport->limit() / 2);

    // The unrelated source holds the same out-of-order data and is kept.
    auto other_armed = std::make_shared<std::atomic<bool>>(false);
    auto other = co_await t.create_endpoint(withholding_client_options(other_armed));
    unrelated->add(other.port);
    auto cid_o = co_await t.connect_raw_to(other, port);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    auto other_idle = transport->source_used(kUnrelatedSource);
    ASSERT_TRUE(other_idle > 0);
    co_await send_with_first_byte_withheld(t, other, cid_o, *other_armed, kWithheldTail);
    co_await poll_until([&] { return transport->source_used(kUnrelatedSource) >= other_idle + kWithheldTail; }, 5.0,
                        "unrelated source's out-of-order data charged to its own share");
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    ASSERT_TRUE(transport->source_used(kUnrelatedSource) >= other_idle + kWithheldTail);
    ASSERT_EQ(transport->used(), filler + transport->source_used(kUnrelatedSource));

    // The saturating source lets go and reconnects: it is admitted again.
    ASSERT_TRUE(transport->release(kSaturatingSource, filler));
    ASSERT_EQ(0u, transport->source_used(kSaturatingSource));
    auto again = co_await t.create_endpoint(quic_test_options());
    co_await t.connect_raw_to(again, port);
    co_await poll_until([&] { return transport->source_used(kSaturatingSource) > 0; }, 5.0,
                        "reconnected source admitted");
    co_return td::Unit{};
  });
}

td::actor::Task<size_t> inbound_connections_from(RawQuicEndpoint& server, std::string source) {
  auto counts =
      co_await td::actor::ask(server.server, &tos::quic::QuicServer::inbound_connections_by_source, std::move(source));
  co_return counts.first;
}

td::actor::Task<td::Unit> wait_inbound_connections(RawQuicEndpoint& server, std::string source, size_t expected,
                                                   const char* what) {
  auto deadline = td::Timestamp::in(10.0);
  while (co_await inbound_connections_from(server, source) != expected) {
    LOG_CHECK(!deadline.is_in_past()) << "timed out waiting: " << what;
    co_await td::actor::coro_sleep(td::Timestamp::in(0.02));
  }
  co_return td::Unit{};
}

// One source holds at most its share of the server's inbound connections,
// whether or not flood control is on; a connection past it is refused while the
// table has room, and an unrelated source still connects. When the source's
// connections go away, it connects again.
TEST(QuicSourceShare, InboundConnectionsOfOneSourceAreCapped) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto unrelated = std::make_shared<UnrelatedPorts>();
    auto server_options = quic_test_options();
    ASSERT_TRUE(!server_options.flood_control.has_value());
    server_options.max_connections_per_source = 2;
    server_options.source_key_for_test = unrelated->source_key();
    auto server = co_await t.create_endpoint(server_options);

    auto hog_a = co_await t.create_endpoint(quic_test_options());
    auto hog_b = co_await t.create_endpoint(quic_test_options());
    auto hog_c = co_await t.create_endpoint(quic_test_options());
    co_await t.connect(hog_a, server);
    co_await t.connect(hog_b, server);
    co_await wait_inbound_connections(server, kSaturatingSource, 2, "saturating source holds its share");

    // The third connection from the same source is never admitted.
    auto started = co_await td::actor::ask(hog_c.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                           server.port, clone_quic_key(hog_c.key), td::Slice("tos"), td::Slice(""))
                       .wrap();
    ASSERT_TRUE(started.is_ok());
    co_await td::actor::coro_sleep(td::Timestamp::in(1.0));
    ASSERT_EQ(2u, co_await inbound_connections_from(server, kSaturatingSource));
    ASSERT_TRUE(!hog_c.state->get_outbound_cid().has_value());

    // An unrelated source connects beside it.
    auto other = co_await t.create_endpoint(quic_test_options());
    unrelated->add(other.port);
    co_await t.connect(other, server);
    co_await wait_inbound_connections(server, kUnrelatedSource, 1, "unrelated source admitted");
    ASSERT_EQ(2u, co_await inbound_connections_from(server, kSaturatingSource));

    // Once every connection has idled out, no source is counted, and the
    // saturating source connects again.
    jump_time_by(30.0);
    co_await wait_inbound_connections(server, kSaturatingSource, 0, "idle connections released their source slots");
    auto counts = co_await td::actor::ask(server.server, &tos::quic::QuicServer::inbound_connections_by_source,
                                          std::string(kSaturatingSource));
    ASSERT_EQ(0u, counts.second);
    auto again = co_await t.create_endpoint(quic_test_options());
    co_await t.connect(again, server);
    co_await wait_inbound_connections(server, kSaturatingSource, 1, "reconnected source admitted");
    co_return td::Unit{};
  });
}

// Defaults: every per-source share is one eighth of the global ceiling it divides.
TEST(QuicSourceShare, DefaultSharesAreOneEighth) {
  auto streams = tos::quic::QuicInboundStreamBudget::process_default();
  ASSERT_EQ(streams->max_streams() / 8, streams->max_streams_per_source());
  ASSERT_EQ(streams->max_bytes() / 8, streams->max_bytes_per_source());
  auto transport = tos::quic::QuicTransportMemoryBudget::process_default();
  ASSERT_EQ(transport->limit() / 8, transport->per_source_limit());

  // Reservations are all or nothing across share and global budget, and a
  // refusal by either leaves both unchanged.
  tos::quic::QuicInboundStreamBudget budget(4, 100, 2, 60);
  ASSERT_TRUE(budget.try_reserve_bytes("a", 60));
  ASSERT_TRUE(!budget.try_reserve_bytes("a", 1));
  ASSERT_TRUE(budget.try_reserve_bytes("b", 40));
  ASSERT_TRUE(!budget.try_reserve_bytes("c", 1));
  ASSERT_EQ(0u, budget.source_bytes("c"));
  ASSERT_EQ(100u, budget.bytes());
  ASSERT_TRUE(budget.release_bytes("a", 60) && budget.release_bytes("b", 40));
  ASSERT_EQ(0u, budget.tracked_sources());
  // What this side asked for is charged globally only.
  ASSERT_TRUE(budget.try_reserve_bytes("", 100));
  ASSERT_EQ(0u, budget.tracked_sources());
  ASSERT_TRUE(budget.release_bytes("", 100));

  tos::quic::QuicTransportMemoryBudget memory(100, 30);
  ASSERT_TRUE(memory.try_reserve("a", 30));
  ASSERT_TRUE(!memory.try_reserve("a", 1));
  ASSERT_TRUE(memory.try_reserve(70));
  ASSERT_TRUE(!memory.try_reserve("b", 1));
  ASSERT_EQ(0u, memory.source_used("b"));
  ASSERT_TRUE(memory.release("a", 30) && memory.release(70));
  ASSERT_EQ(0u, memory.tracked_sources());
}

TEST(QuicTestPorts, ConcurrentAllocatorsNeverShareAPort) {
  constexpr int kPortsEach = 150;
  TestPortAllocator first;
  first.set_base(15000);
  std::set<int> bound;
  for (int i = 0; i < kPortsEach; i++) {
    int port = first.next();
    ASSERT_TRUE(bound.insert(port).second);
    ASSERT_TRUE(bound.insert(port + kQuicPortOffset).second);
  }

  // Start on an actual reservation, even if another job displaced the first
  // allocator. Exercise both ADNL-on-ADNL and ADNL-on-QUIC collisions.
  for (int base : {*bound.begin(), *bound.begin() + kQuicPortOffset}) {
    TestPortAllocator second;
    second.set_base(base);
    for (int i = 0; i < kPortsEach; i++) {
      int port = second.next();
      ASSERT_TRUE(!bound.contains(port) && !bound.contains(port + kQuicPortOffset));
    }
  }
}

TEST(QuicTestPorts, LastBlockEndsAfterLastValidPair) {
  ASSERT_EQ(kLastAdnlPort + 1, port_block_end(kLastAdnlPort / kPortBlockSize * kPortBlockSize));
  ASSERT_EQ(kLastAdnlPort + 1, port_block_end(kLastAdnlPort));
  ASSERT_EQ(kLastAdnlPort + 1, port_block_end(kLastAdnlPort + 1));
}

// Half-open inbound connections: counted from creation until the handshake
// completes, times out or the connection closes; one source's share refuses,
// the total evicts the oldest. Every client endpoint sends from 127.0.0.1, so
// the server is told which source each client port stands for.
struct PortSources : std::enable_shared_from_this<PortSources> {
  void assign(int port, std::string source) {
    std::lock_guard lock(mutex);
    sources[port] = std::move(source);
  }
  // The lookup holds the table alive: a server may still be reading datagrams
  // while it shuts down after the test has let go of it.
  std::function<std::string(const td::IPAddress&)> source_key() {
    return [self = shared_from_this()](const td::IPAddress& peer) {
      std::lock_guard lock(self->mutex);
      auto it = self->sources.find(peer.get_port());
      return it != self->sources.end() ? it->second : tos::adnl::network_source_key(peer);
    };
  }
  std::mutex mutex;
  std::map<int, std::string> sources;
};

// Half-open evictions and refusals the server reports, per source.
struct HalfOpenEvents : std::enable_shared_from_this<HalfOpenEvents> {
  std::function<void(td::Slice, const std::string&)> recorder() {
    return [self = shared_from_this()](td::Slice event, const std::string& source) {
      std::lock_guard lock(self->mutex);
      self->counts[{event.str(), source}]++;
    };
  }
  size_t total(const std::string& event) {
    std::lock_guard lock(mutex);
    size_t sum = 0;
    for (auto& [key, n] : counts) {
      if (key.first == event) {
        sum += n;
      }
    }
    return sum;
  }
  size_t count(const std::string& event, const std::string& source) {
    std::lock_guard lock(mutex);
    auto it = counts.find({event, source});
    return it == counts.end() ? 0 : it->second;
  }
  // Events whose name starts with `prefix`, from every source.
  size_t total_with_prefix(const std::string& prefix) {
    std::lock_guard lock(mutex);
    size_t sum = 0;
    for (auto& [key, n] : counts) {
      if (key.first.starts_with(prefix)) {
        sum += n;
      }
    }
    return sum;
  }
  std::mutex mutex;
  std::map<std::pair<std::string, std::string>, size_t> counts;
};

// Whether a datagram carries anything past Initial packets: a Handshake
// packet (where the client's Finished goes), a 0-RTT or a 1-RTT packet.
// Coalesced packets are walked by their Length fields; bytes that cannot be
// parsed count as carrying more, so the caller errs towards silence.
bool carries_more_than_initial(td::Slice datagram) {
  auto byte_at = [&](size_t pos) { return static_cast<td::uint8>(datagram[pos]); };
  auto read_varint = [&](size_t& pos, td::uint64& value) {
    if (pos >= datagram.size()) {
      return false;
    }
    size_t length = size_t{1} << (byte_at(pos) >> 6);
    if (length > datagram.size() - pos) {
      return false;
    }
    value = byte_at(pos) & 0x3f;
    for (size_t i = 1; i < length; i++) {
      value = (value << 8) | byte_at(pos + i);
    }
    pos += length;
    return true;
  };
  auto skip = [&](size_t& pos, td::uint64 length) {
    if (length > datagram.size() - pos) {
      return false;
    }
    pos += static_cast<size_t>(length);
    return true;
  };
  constexpr td::uint32 kQuicV2 = 0x6b3343cf;
  size_t pos = 0;
  while (pos < datagram.size()) {
    auto flags = byte_at(pos);
    if ((flags & 0x80) == 0) {
      // A short-header (1-RTT) packet, or zero padding after the last packet.
      return (flags & 0x40) != 0;
    }
    if (datagram.size() - pos < 7) {
      return true;
    }
    td::uint32 version = (td::uint32{byte_at(pos + 1)} << 24) | (td::uint32{byte_at(pos + 2)} << 16) |
                         (td::uint32{byte_at(pos + 3)} << 8) | td::uint32{byte_at(pos + 4)};
    auto type = (flags >> 4) & 3;
    if (type != (version == kQuicV2 ? 1 : 0)) {
      return true;
    }
    size_t next = pos + 5;
    td::uint64 length = 0;
    if (!skip(next, byte_at(next) + 1u) || next >= datagram.size() || !skip(next, byte_at(next) + 1u) ||
        !read_varint(next, length) || !skip(next, length) || !read_varint(next, length) || !skip(next, length)) {
      return true;
    }
    pos = next;
  }
  return false;
}

// The token length of a datagram that starts with an Initial packet, or
// nothing if it does not.
std::optional<td::uint64> initial_token_length(td::Slice datagram) {
  if (datagram.size() < 7 || (static_cast<td::uint8>(datagram[0]) & 0x80) == 0) {
    return std::nullopt;
  }
  auto byte_at = [&](size_t pos) { return static_cast<td::uint8>(datagram[pos]); };
  td::uint32 version = (td::uint32{byte_at(1)} << 24) | (td::uint32{byte_at(2)} << 16) | (td::uint32{byte_at(3)} << 8) |
                       td::uint32{byte_at(4)};
  constexpr td::uint32 kQuicV2 = 0x6b3343cf;
  if (((byte_at(0) >> 4) & 3) != (version == kQuicV2 ? 1 : 0)) {
    return std::nullopt;
  }
  size_t pos = 5;
  pos += 1 + byte_at(pos);
  if (pos >= datagram.size()) {
    return std::nullopt;
  }
  pos += 1 + byte_at(pos);
  if (pos >= datagram.size()) {
    return std::nullopt;
  }
  size_t length = size_t{1} << (byte_at(pos) >> 6);
  if (length > datagram.size() - pos) {
    return std::nullopt;
  }
  td::uint64 value = byte_at(pos) & 0x3f;
  for (size_t i = 1; i < length; i++) {
    value = (value << 8) | byte_at(pos + i);
  }
  return value;
}

// Stands between one client and a server on loopback. It forwards datagrams
// both ways, except that it damages the first Initial the client sends with a
// Retry token, so the server's first read of the connection made for it
// fails, and forwards nothing the client sends after that.
class CorruptingRelay {
 public:
  explicit CorruptingRelay(int server_port) : server_port_(server_port), fd_(bound_udp_socket("127.0.0.1", 0)) {
    port_ = local_port(fd_);
    thread_ = std::thread([this] { run(); });
  }
  ~CorruptingRelay() {
    stop_ = true;
    thread_.join();
    ::close(fd_);
  }
  CorruptingRelay(const CorruptingRelay&) = delete;
  CorruptingRelay& operator=(const CorruptingRelay&) = delete;
  int port() const {
    return port_;
  }
  bool corrupted() const {
    return corrupted_.load();
  }

 private:
  void run() {
    std::string buffer(65536, '\0');
    sockaddr_in client{};
    bool have_client = false;
    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(static_cast<uint16_t>(server_port_));
    CHECK(::inet_pton(AF_INET, "127.0.0.1", &server.sin_addr) == 1);
    while (!stop_) {
      pollfd waiting{.fd = fd_, .events = POLLIN, .revents = 0};
      if (::poll(&waiting, 1, 10) <= 0) {
        continue;
      }
      sockaddr_in from{};
      socklen_t from_len = sizeof(from);
      auto n = ::recvfrom(fd_, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &from_len);
      if (n <= 0) {
        continue;
      }
      auto size = static_cast<size_t>(n);
      if (ntohs(from.sin_port) == server_port_) {
        if (have_client) {
          ::sendto(fd_, buffer.data(), size, 0, reinterpret_cast<sockaddr*>(&client), sizeof(client));
        }
        continue;
      }
      client = from;
      have_client = true;
      if (corrupted_) {
        continue;
      }
      auto token = initial_token_length(td::Slice(buffer.data(), size));
      if (token.has_value() && *token > 0) {
        // The last byte belongs to the packet's authentication tag.
        buffer[size - 1] = static_cast<char>(buffer[size - 1] ^ 0x01);
        corrupted_ = true;
      }
      ::sendto(fd_, buffer.data(), size, 0, reinterpret_cast<sockaddr*>(&server), sizeof(server));
    }
  }

  int server_port_;
  int fd_;
  int port_ = 0;
  std::atomic<bool> stop_{false};
  std::atomic<bool> corrupted_{false};
  std::thread thread_;
};

// A client that answers a Retry and then falls silent: every Initial packet
// goes out (the first Initial, however many datagrams its ClientHello takes,
// and the Initial carrying the Retry token), but no datagram carrying a
// Handshake packet, so its Finished never arrives and the server holds a
// half-open connection from a proven address until its handshake deadline.
// GSO is off so that the hook sees one datagram at a time.
tos::quic::QuicServer::Options stalled_client_options() {
  auto options = quic_test_options();
  options.enable_gso = false;
  options.drop_outgoing_datagram = [](td::Slice datagram) { return carries_more_than_initial(datagram); };
  return options;
}

td::actor::Task<tos::quic::QuicServer::AdmissionCounts> admission_counts(RawQuicEndpoint& server, std::string source) {
  auto counts = co_await td::actor::ask(server.server, &tos::quic::QuicServer::admission_counts, std::move(source));
  co_return counts;
}

template <class Predicate>
td::actor::Task<tos::quic::QuicServer::AdmissionCounts> wait_admission_counts(RawQuicEndpoint& server,
                                                                              std::string source, Predicate&& predicate,
                                                                              const char* what) {
  // Shorter than the 5 s handshake deadline, so a wait that fails is not
  // rescued by a stalled handshake timing out.
  auto deadline = td::Timestamp::in(3.0);
  while (true) {
    auto counts = co_await admission_counts(server, source);
    if (predicate(counts)) {
      co_return counts;
    }
    LOG_CHECK(!deadline.is_in_past()) << "timed out waiting: " << what << " (connections=" << counts.connections
                                      << " half_open=" << counts.half_open
                                      << " half_open_from_source=" << counts.half_open_from_source
                                      << " inbound_from_source=" << counts.inbound_from_source
                                      << " evicted=" << counts.half_open_evicted << ")";
    co_await td::actor::coro_sleep(td::Timestamp::in(0.01));
  }
}

// Starts a handshake that will never complete, charged to `source`, and
// returns the client endpoint, which must be kept alive.
td::actor::Task<RawQuicEndpoint> start_stalled_handshake(RawQuicTestRunner& t, RawQuicEndpoint& server,
                                                         PortSources& sources, std::string source) {
  auto client = co_await t.create_endpoint(stalled_client_options());
  sources.assign(client.port, std::move(source));
  auto started = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                         server.port, clone_quic_key(client.key), td::Slice("tos"), td::Slice(""))
                     .wrap();
  LOG_CHECK(started.is_ok()) << "connect failed before handshake: " << started.error();
  co_return client;
}

// Starts a stalled handshake that the server is expected to admit, and waits
// until it is counted half-open.
td::actor::Task<RawQuicEndpoint> hold_half_open(RawQuicTestRunner& t, RawQuicEndpoint& server, PortSources& sources,
                                                std::string source) {
  auto client = co_await start_stalled_handshake(t, server, sources, source);
  co_await wait_admission_counts(
      server, source, [](const auto& c) { return c.half_open_from_source == 1; }, "stalled handshake held half-open");
  co_return client;
}

// Connects a client that completes its handshake, charged to `source`.
td::actor::Task<RawQuicEndpoint> connect_established(RawQuicTestRunner& t, RawQuicEndpoint& server,
                                                     PortSources& sources, std::string source) {
  auto client = co_await t.create_endpoint(quic_test_options());
  sources.assign(client.port, source);
  auto started = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                         server.port, clone_quic_key(client.key), td::Slice("tos"), td::Slice(""))
                     .wrap();
  LOG_CHECK(started.is_ok()) << "connect failed before handshake: " << started.error();
  auto peer = pubkey_bytes(client.key);
  auto deadline = td::Timestamp::in(5.0);
  while (true) {
    auto peers = server.state->get_inbound_peer_public_keys();
    if (std::find(peers.begin(), peers.end(), peer) != peers.end()) {
      break;
    }
    LOG_CHECK(!deadline.is_in_past()) << "handshake from " << source << " did not complete";
    co_await td::actor::coro_sleep(td::Timestamp::in(0.005));
  }
  co_await wait_admission_counts(
      server, source, [](const auto& c) { return c.half_open_from_source == 0 && c.inbound_from_source == 1; },
      "completed handshake left the half-open count");
  co_return client;
}

// A connection is half-open from creation and leaves the count when its
// handshake completes, when the handshake deadline passes, and when it is
// closed for a failed handshake; nothing is left charged to its source.
TEST(QuicHalfOpen, CountLeavesAtCompletionTimeoutAndClose) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto server_options = quic_test_options();
    ASSERT_TRUE(server_options.stateless_retry);
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);

    // Completion.
    auto established = co_await connect_established(t, server, *sources, "v4:10.0.0.1");
    auto counts = co_await admission_counts(server, "v4:10.0.0.1");
    ASSERT_EQ(0u, counts.half_open);
    ASSERT_EQ(1u, counts.connections);

    // Handshake timeout.
    auto stalled = co_await hold_half_open(t, server, *sources, "v4:10.0.0.2");
    counts = co_await admission_counts(server, "v4:10.0.0.2");
    ASSERT_EQ(1u, counts.half_open);
    ASSERT_EQ(1u, counts.inbound_from_source);
    jump_time_by(6.0);
    co_await wait_admission_counts(
        server, "v4:10.0.0.2",
        [](const auto& c) { return c.half_open == 0 && c.half_open_from_source == 0 && c.inbound_from_source == 0; },
        "handshake timeout released the half-open connection");

    // Close: the server refuses the TLS handshake (unknown SNI) and closes the
    // connection it created for it. A second handshake from the same endpoint,
    // started after it, is the barrier: once it has completed, the refused one
    // has been decided.
    auto client = co_await t.create_endpoint(quic_test_options());
    sources->assign(client.port, "v4:10.0.0.3");
    auto bogus_sni = tos::quic::ServerIdentity::sni(short_id_from_key(make_quic_key(server.port * 31 + 3)));
    auto refused =
        co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"), server.port,
                                clone_quic_key(client.key), td::Slice("tos"), td::Slice(bogus_sni))
            .wrap();
    ASSERT_TRUE(refused.is_ok());
    auto barrier_key = make_quic_key(server.port * 31 + 4);
    auto barrier = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                           server.port, clone_quic_key(barrier_key), td::Slice("tos"), td::Slice(""))
                       .wrap();
    ASSERT_TRUE(barrier.is_ok());
    co_await wait_admission_counts(
        server, "v4:10.0.0.3", [](const auto& c) { return c.half_open == 0 && c.inbound_from_source == 1; },
        "refused handshake closed and released its half-open count");
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    counts = co_await admission_counts(server, "v4:10.0.0.3");
    ASSERT_EQ(0u, counts.half_open);
    ASSERT_EQ(0u, counts.half_open_from_source);
    ASSERT_EQ(1u, counts.inbound_from_source);
    ASSERT_EQ(0u, counts.half_open_evicted);
    co_return td::Unit{};
  });
}

// At the half-open total, a new proven handshake closes the oldest half-open
// connection and is admitted; everything the evicted connection held (its
// half-open and per-source counts, its transport memory) is released. An
// Initial whose address is not yet proven by a Retry token evicts nothing.
TEST(QuicHalfOpen, AtTheTotalCapTheOldestIsEvicted) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto initial = co_await capture_initial(t);
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto transport = std::make_shared<tos::quic::QuicTransportMemoryBudget>(64 << 20, 8 << 20);
    auto server_options = quic_test_options();
    server_options.max_half_open_connections = 2;
    server_options.transport_budget = transport;
    server_options.source_key_for_test = sources->source_key();
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);

    auto a = co_await hold_half_open(t, server, *sources, "v4:10.0.1.1");
    auto b = co_await hold_half_open(t, server, *sources, "v4:10.0.1.2");
    ASSERT_TRUE(transport->source_used("v4:10.0.1.1") > 0);
    auto counts = co_await admission_counts(server, "v4:10.0.1.1");
    ASSERT_EQ(2u, counts.half_open);
    ASSERT_EQ(0u, counts.half_open_evicted);

    // Tokenless Initials draw only a Retry: no connection, no eviction.
    auto retries = events->total("retry");
    for (int i = 2; i < 10; i++) {
      send_initial_from(PSTRING() << "127.0.0." << i, server.port, initial);
    }
    co_await poll_until([&] { return events->total("retry") >= retries + 8; }, 5.0,
                        "each tokenless Initial drew a Retry");
    counts = co_await admission_counts(server, "v4:10.0.1.1");
    ASSERT_EQ(2u, counts.half_open);
    ASSERT_EQ(1u, counts.half_open_from_source);
    ASSERT_EQ(0u, counts.half_open_evicted);

    // A proven handshake at the cap evicts the oldest (a), not b.
    auto c = co_await hold_half_open(t, server, *sources, "v4:10.0.1.3");
    counts = co_await wait_admission_counts(
        server, "v4:10.0.1.1", [](const auto& x) { return x.inbound_from_source == 0; }, "oldest evicted");
    ASSERT_EQ(1u, counts.half_open_evicted);
    ASSERT_EQ(2u, counts.half_open);
    ASSERT_EQ(2u, counts.connections);
    ASSERT_EQ(0u, counts.half_open_from_source);
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.1.2")).half_open_from_source);
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.1.3")).half_open_from_source);
    co_await poll_until([&] { return transport->source_used("v4:10.0.1.1") == 0; }, 5.0,
                        "evicted connection released its transport memory");

    // A legitimate peer at the cap evicts the next oldest (b) and completes.
    auto d = co_await connect_established(t, server, *sources, "v4:10.0.1.4");
    counts = co_await admission_counts(server, "v4:10.0.1.2");
    ASSERT_EQ(2u, counts.half_open_evicted);
    ASSERT_EQ(0u, counts.inbound_from_source);
    ASSERT_EQ(1u, counts.half_open);
    ASSERT_EQ(2u, counts.connections);
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.1.3")).half_open_from_source);
    co_return td::Unit{};
  });
}

// One source's half-open share refuses its next handshake rather than evicting:
// even at the half-open total, a source at its share cannot push out others'
// handshakes, while another source is still admitted.
TEST(QuicHalfOpen, PerSourceCapRefusesRatherThanEvicts) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = quic_test_options();
    server_options.max_half_open_connections_per_source = 2;
    server_options.max_half_open_connections = 2;
    server_options.source_key_for_test = sources->source_key();
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);

    std::vector<RawQuicEndpoint> held;
    held.push_back(co_await start_stalled_handshake(t, server, *sources, "v4:10.0.2.1"));
    co_await wait_admission_counts(
        server, "v4:10.0.2.1", [](const auto& c) { return c.half_open_from_source == 1; }, "first half-open");
    held.push_back(co_await start_stalled_handshake(t, server, *sources, "v4:10.0.2.1"));
    co_await wait_admission_counts(
        server, "v4:10.0.2.1", [](const auto& c) { return c.half_open_from_source == 2; }, "second half-open");

    held.push_back(co_await start_stalled_handshake(t, server, *sources, "v4:10.0.2.1"));
    co_await poll_until([&] { return events->count("refused", "v4:10.0.2.1") > 0; }, 5.0,
                        "third handshake refused at the source's share");
    auto counts = co_await admission_counts(server, "v4:10.0.2.1");
    ASSERT_EQ(2u, counts.half_open_from_source);
    ASSERT_EQ(2u, counts.inbound_from_source);
    ASSERT_EQ(2u, counts.half_open);
    ASSERT_EQ(2u, counts.connections);
    ASSERT_EQ(0u, counts.half_open_evicted);

    // Another source at the same total is admitted, by eviction.
    auto other = co_await connect_established(t, server, *sources, "v4:10.0.2.2");
    counts = co_await admission_counts(server, "v4:10.0.2.1");
    ASSERT_EQ(1u, counts.half_open_evicted);
    ASSERT_EQ(1u, counts.half_open_from_source);
    co_return td::Unit{};
  });
}

// Only half-open connections are evicted: a full table that holds one evicts
// it, never the established connection beside it, and a table full of
// established connections refuses the new handshake as before.
TEST(QuicHalfOpen, EstablishedConnectionsAreNeverEvicted) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = quic_test_options();
    server_options.max_connections = 2;
    server_options.max_connections_per_source = 2;
    server_options.max_half_open_connections = 2;
    server_options.source_key_for_test = sources->source_key();
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);

    auto first = co_await connect_established(t, server, *sources, "v4:10.0.3.1");
    auto stalled_a = co_await hold_half_open(t, server, *sources, "v4:10.0.3.2");
    auto counts = co_await admission_counts(server, "v4:10.0.3.1");
    ASSERT_EQ(2u, counts.connections);
    ASSERT_EQ(1u, counts.half_open);

    // The table is full and the half-open total is not reached: the half-open
    // connection is closed for the newcomer, the established one is kept.
    auto stalled_b = co_await hold_half_open(t, server, *sources, "v4:10.0.3.3");
    counts = co_await wait_admission_counts(
        server, "v4:10.0.3.2", [](const auto& c) { return c.inbound_from_source == 0; }, "half-open evicted");
    ASSERT_EQ(1u, counts.half_open_evicted);
    ASSERT_EQ(2u, counts.connections);
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.3.1")).inbound_from_source);

    // A legitimate peer takes the last half-open slot and completes.
    auto second = co_await connect_established(t, server, *sources, "v4:10.0.3.4");
    counts = co_await admission_counts(server, "v4:10.0.3.3");
    ASSERT_EQ(2u, counts.half_open_evicted);
    ASSERT_EQ(0u, counts.half_open);
    ASSERT_EQ(0u, counts.inbound_from_source);
    ASSERT_EQ(2u, counts.connections);

    // Table full of established connections: the next handshake is refused.
    auto stalled_c = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.3.5");
    auto late = co_await t.create_endpoint(quic_test_options());
    sources->assign(late.port, "v4:10.0.3.6");
    auto started = co_await td::actor::ask(late.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                           server.port, clone_quic_key(late.key), td::Slice("tos"), td::Slice(""))
                       .wrap();
    ASSERT_TRUE(started.is_ok());
    co_await poll_until(
        [&] {
          return events->count("table_full", "v4:10.0.3.5") > 0 && events->count("table_full", "v4:10.0.3.6") > 0;
        },
        5.0, "both handshakes refused by the full table");
    counts = co_await admission_counts(server, "v4:10.0.3.5");
    ASSERT_EQ(2u, counts.connections);
    ASSERT_EQ(0u, counts.half_open);
    ASSERT_EQ(0u, counts.inbound_from_source);
    ASSERT_EQ(2u, counts.half_open_evicted);
    ASSERT_EQ(0u, (co_await admission_counts(server, "v4:10.0.3.6")).inbound_from_source);
    ASSERT_TRUE(!late.state->get_outbound_cid().has_value());
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.3.1")).inbound_from_source);
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.3.4")).inbound_from_source);
    co_return td::Unit{};
  });
}

// Many addresses holding handshakes open, more than the table holds, do not
// lock out a legitimate peer: its handshake is admitted and completes.
TEST(QuicHalfOpen, LegitimateHandshakeCompletesAmidManyHalfOpen) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kHeld = 24;
    constexpr size_t kTable = 8;
    auto sources = std::make_shared<PortSources>();
    auto server_options = quic_test_options();
    server_options.max_connections = kTable;
    server_options.max_half_open_connections = kTable;
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);

    std::vector<RawQuicEndpoint> held;
    for (int i = 0; i < kHeld; i++) {
      // Built before the co_await: a PSTRING temporary must not live across a suspension.
      std::string source = "v4:10.0.4." + std::to_string(i + 1);
      held.push_back(co_await hold_half_open(t, server, *sources, source));
    }
    auto counts = co_await admission_counts(server, "v4:10.0.4.1");
    ASSERT_EQ(kTable, counts.half_open);
    ASSERT_EQ(kTable, counts.connections);
    ASSERT_EQ(static_cast<td::uint64>(kHeld - kTable), counts.half_open_evicted);

    auto legit = co_await connect_established(t, server, *sources, "v4:10.0.5.1");
    counts = co_await admission_counts(server, "v4:10.0.5.1");
    ASSERT_EQ(1u, counts.inbound_from_source);
    ASSERT_EQ(kTable - 1, counts.half_open);
    ASSERT_EQ(kTable, counts.connections);
    ASSERT_EQ(static_cast<td::uint64>(kHeld - kTable + 1), counts.half_open_evicted);
    co_return td::Unit{};
  });
}

// After an eviction, the evicted source's new connections are refused for a
// short period, so the slot the eviction freed is not taken straight back. The
// newcomer's source and every other source are admitted meanwhile, and once the
// period has passed the refusal is gone from the table and the source connects.
TEST(QuicHalfOpen, AnEvictedSourceIsRefusedForAWhile) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = quic_test_options();
    ASSERT_EQ(3.0, server_options.half_open_evict_refusal);
    server_options.max_half_open_connections = 2;
    server_options.source_key_for_test = sources->source_key();
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);

    auto a = co_await hold_half_open(t, server, *sources, "v4:10.0.6.1");
    auto b = co_await hold_half_open(t, server, *sources, "v4:10.0.6.2");
    auto c = co_await hold_half_open(t, server, *sources, "v4:10.0.6.3");
    auto counts = co_await wait_admission_counts(
        server, "v4:10.0.6.1", [](const auto& x) { return x.inbound_from_source == 0; }, "oldest evicted");
    ASSERT_EQ(1u, counts.half_open_evicted);
    ASSERT_EQ(1u, counts.refused_sources);
    ASSERT_TRUE(counts.source_refused);
    // The newcomer's source and the bystander's are not refused.
    ASSERT_TRUE(!(co_await admission_counts(server, "v4:10.0.6.3")).source_refused);
    ASSERT_TRUE(!(co_await admission_counts(server, "v4:10.0.6.2")).source_refused);

    // The evicted source's next handshake is refused, and evicts nothing.
    auto again = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.6.1");
    co_await poll_until([&] { return events->count("refused", "v4:10.0.6.1") > 0; }, 5.0,
                        "evicted source's handshake refused");
    counts = co_await admission_counts(server, "v4:10.0.6.1");
    ASSERT_EQ(0u, counts.inbound_from_source);
    ASSERT_EQ(1u, counts.half_open_evicted);
    ASSERT_EQ(2u, counts.half_open);
    // The refused client would keep resending its Initial and be admitted once
    // the period ends; stop it, so that only the connection below is counted.
    again.server.reset();

    // Another source is admitted meanwhile (evicting b in turn), and the
    // newcomer's source still connects.
    auto other = co_await connect_established(t, server, *sources, "v4:10.0.6.4");
    counts = co_await admission_counts(server, "v4:10.0.6.2");
    ASSERT_EQ(2u, counts.half_open_evicted);
    ASSERT_TRUE(counts.source_refused);
    ASSERT_EQ(2u, counts.refused_sources);
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.6.4")).inbound_from_source);
    auto newcomer = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.6.3");
    counts = co_await wait_admission_counts(
        server, "v4:10.0.6.3", [](const auto& x) { return x.half_open_from_source == 2; },
        "the evicting newcomer's source opens another connection");
    ASSERT_EQ(2u, counts.half_open_evicted);

    // Once the period has passed, the entries are cleaned up and the evicted
    // source connects again.
    jump_time_by(3.5);
    co_await wait_admission_counts(
        server, "v4:10.0.6.1", [](const auto& x) { return x.refused_sources == 0 && !x.source_refused; },
        "refusals expired and were removed");
    auto back = co_await connect_established(t, server, *sources, "v4:10.0.6.1");
    ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.6.1")).inbound_from_source);
    co_return td::Unit{};
  });
}

// A refusal period of zero turns the refusal off: the evicted source's next
// handshake is admitted at once.
TEST(QuicHalfOpen, ZeroRefusalPeriodDisablesTheRefusal) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto server_options = quic_test_options();
    server_options.max_half_open_connections = 1;
    server_options.half_open_evict_refusal = 0;
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);

    auto a = co_await hold_half_open(t, server, *sources, "v4:10.0.7.1");
    auto b = co_await hold_half_open(t, server, *sources, "v4:10.0.7.2");
    auto counts = co_await admission_counts(server, "v4:10.0.7.1");
    ASSERT_EQ(1u, counts.half_open_evicted);
    ASSERT_EQ(0u, counts.refused_sources);
    ASSERT_TRUE(!counts.source_refused);
    auto again = co_await hold_half_open(t, server, *sources, "v4:10.0.7.1");
    counts = co_await admission_counts(server, "v4:10.0.7.1");
    ASSERT_EQ(2u, counts.half_open_evicted);
    ASSERT_EQ(0u, counts.refused_sources);
    co_return td::Unit{};
  });
}

// The refusal table holds at most the half-open total. When it is full, the
// newest eviction is recorded and the refusal nearest its end is given up.
TEST(QuicHalfOpen, AFullRefusalTableDropsTheEntryNearestExpiry) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto server_options = quic_test_options();
    // Two half-open connections, so two refusals.
    server_options.max_half_open_connections = 2;
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);
    const std::string a = "v4:10.0.8.1";
    const std::string b = "v4:10.0.8.2";
    const std::string c = "v4:10.0.8.3";

    // Each newcomer evicts the oldest half-open connection: a, then b, then c,
    // with time between the evictions so their refusals end in that order.
    std::vector<RawQuicEndpoint> held;
    held.push_back(co_await hold_half_open(t, server, *sources, a));
    held.push_back(co_await hold_half_open(t, server, *sources, b));
    held.push_back(co_await hold_half_open(t, server, *sources, c));
    held.push_back(co_await hold_half_open(t, server, *sources, "v4:10.0.8.4"));
    auto counts = co_await admission_counts(server, a);
    ASSERT_EQ(2u, counts.half_open_evicted);
    ASSERT_EQ(2u, counts.refused_sources);
    ASSERT_TRUE(counts.source_refused);
    ASSERT_TRUE((co_await admission_counts(server, b)).source_refused);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
    held.push_back(co_await hold_half_open(t, server, *sources, "v4:10.0.8.5"));

    // The table is full when c is evicted: a, whose refusal ends first, gives
    // up its entry; b and c stay refused.
    counts = co_await admission_counts(server, a);
    ASSERT_EQ(3u, counts.half_open_evicted);
    ASSERT_EQ(2u, counts.refused_sources);
    ASSERT_TRUE(!counts.source_refused);
    ASSERT_TRUE((co_await admission_counts(server, b)).source_refused);
    ASSERT_TRUE((co_await admission_counts(server, c)).source_refused);

    // New connections from b and c are refused, and a is admitted within its
    // old period.
    auto refusals = counts.refused_after_eviction;
    held.push_back(co_await start_stalled_handshake(t, server, *sources, b));
    held.push_back(co_await start_stalled_handshake(t, server, *sources, c));
    counts = co_await wait_admission_counts(
        server, b, [&](const auto& x) { return x.refused_after_eviction >= refusals + 2; }, "b and c refused");
    ASSERT_EQ(0u, counts.inbound_from_source);
    ASSERT_EQ(0u, (co_await admission_counts(server, c)).inbound_from_source);
    held.push_back(co_await hold_half_open(t, server, *sources, a));
    co_return td::Unit{};
  });
}

// The refusal after an eviction applies only to new connections: an
// established connection of the evicted source keeps carrying data.
TEST(QuicHalfOpen, EstablishedConnectionsOfAnEvictedSourceStayUsable) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto server_options = quic_test_options();
    server_options.max_half_open_connections = 1;
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);

    auto established = co_await connect_established(t, server, *sources, "v4:10.0.9.1");
    auto stalled = co_await hold_half_open(t, server, *sources, "v4:10.0.9.1");
    auto evictor = co_await hold_half_open(t, server, *sources, "v4:10.0.9.2");
    auto counts = co_await admission_counts(server, "v4:10.0.9.1");
    ASSERT_EQ(1u, counts.half_open_evicted);
    ASSERT_TRUE(counts.source_refused);
    ASSERT_EQ(1u, counts.inbound_from_source);
    ASSERT_EQ(0u, counts.half_open_from_source);

    // A new connection from the source is refused...
    auto refused = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.9.1");
    co_await wait_admission_counts(
        server, "v4:10.0.9.1", [](const auto& x) { return x.refused_after_eviction > 0; },
        "new connection of the evicted source refused");
    // ...while its established connection still carries a round trip.
    auto cid = established.state->get_outbound_cid();
    ASSERT_TRUE(cid.has_value());
    auto sid = co_await t.send_and_fin_stream(established, *cid, 'e');
    co_await t.wait_for_stream_close(established, sid);
    counts = co_await admission_counts(server, "v4:10.0.9.1");
    ASSERT_EQ(1u, counts.inbound_from_source);
    ASSERT_EQ(1u, counts.half_open_evicted);
    co_return td::Unit{};
  });
}

// Attempts refused during the period do not extend it: the source is admitted
// once the period that the eviction started has passed, however recently it
// was last refused.
TEST(QuicHalfOpen, RefusedAttemptsDoNotExtendTheRefusal) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto server_options = quic_test_options();
    server_options.max_half_open_connections = 1;
    server_options.half_open_evict_refusal = 3.0;
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);

    auto a = co_await hold_half_open(t, server, *sources, "v4:10.0.10.1");
    auto b = co_await hold_half_open(t, server, *sources, "v4:10.0.10.2");
    ASSERT_TRUE((co_await admission_counts(server, "v4:10.0.10.1")).source_refused);

    auto first = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.10.1");
    auto counts = co_await wait_admission_counts(
        server, "v4:10.0.10.1", [](const auto& x) { return x.refused_after_eviction > 0; }, "first attempt refused");
    auto refusals = counts.refused_after_eviction;
    jump_time_by(2.0);
    auto second = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.10.1");
    co_await wait_admission_counts(
        server, "v4:10.0.10.1", [&](const auto& x) { return x.refused_after_eviction > refusals; },
        "second attempt, two seconds in, refused");
    // The refused clients would keep resending their Initials and be admitted
    // once the period ends; stop them, so that only the connection below is
    // counted.
    first.server.reset();
    second.server.reset();
    // 3.5 s after the eviction, 1.5 s after the last refusal.
    jump_time_by(1.5);
    auto admitted = co_await hold_half_open(t, server, *sources, "v4:10.0.10.1");
    counts = co_await admission_counts(server, "v4:10.0.10.1");
    ASSERT_EQ(1u, counts.half_open_from_source);
    co_return td::Unit{};
  });
}

// Under a churn of evicted sources the refusal table never holds more than its
// bound, and it empties once their periods pass.
TEST(QuicHalfOpen, RefusalTableStaysBoundedUnderSourceChurn) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kSources = 20;
    constexpr size_t kHalfOpen = 4;
    auto sources = std::make_shared<PortSources>();
    auto server_options = quic_test_options();
    server_options.max_half_open_connections = kHalfOpen;
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);

    std::vector<RawQuicEndpoint> held;
    for (int i = 0; i < kSources; i++) {
      std::string source = "v4:10.0.11." + std::to_string(i + 1);
      held.push_back(co_await hold_half_open(t, server, *sources, source));
      auto counts = co_await admission_counts(server, source);
      ASSERT_TRUE(counts.refused_sources <= kHalfOpen);
    }
    auto counts = co_await admission_counts(server, "v4:10.0.11.1");
    ASSERT_EQ(static_cast<td::uint64>(kSources - kHalfOpen), counts.half_open_evicted);
    ASSERT_EQ(kHalfOpen, counts.refused_sources);
    jump_time_by(3.5);
    co_await wait_admission_counts(
        server, "v4:10.0.11.1", [](const auto& x) { return x.refused_sources == 0; }, "refusal table emptied");
    co_return td::Unit{};
  });
}

// Legitimate peers handshake while half-open connections are still being
// created and evicted, with the evicted sources being refused: every peer
// connects, retrying a handshake that has not completed after a second.
TEST(QuicHalfOpen, LegitimatePeersConnectWhileHalfOpenAreCreated) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kPeers = 4;
    constexpr int kFloodSources = 6;
    constexpr int kFloodBurst = 40;
    // The flood alone fills the table: without eviction the peers would be
    // refused for as long as it lasts.
    constexpr size_t kTable = 10;
    constexpr size_t kHalfOpen = 8;
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = quic_test_options();
    server_options.max_connections = kTable;
    server_options.max_connections_per_source = kTable;
    server_options.max_half_open_connections = kHalfOpen;
    server_options.source_key_for_test = sources->source_key();
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);

    struct Peer {
      RawQuicEndpoint endpoint;
      std::string source;
      std::string key;
      td::Timestamp last_attempt;
      int attempts = 0;
    };
    std::vector<Peer> peers;
    for (int i = 0; i < kPeers; i++) {
      auto endpoint = co_await t.create_endpoint(quic_test_options());
      std::string source = "v4:10.0.12." + std::to_string(i + 1);
      sources->assign(endpoint.port, source);
      auto key = pubkey_bytes(endpoint.key);
      peers.push_back(Peer{std::move(endpoint), std::move(source), std::move(key), td::Timestamp::now(), 0});
    }
    auto connected = [&](const Peer& peer) {
      auto keys = server.state->get_inbound_peer_public_keys();
      return std::find(keys.begin(), keys.end(), peer.key) != keys.end();
    };
    auto attempt = [&](Peer& peer) -> td::actor::Task<td::Unit> {
      auto started =
          co_await td::actor::ask(peer.endpoint.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                  server.port, clone_quic_key(peer.endpoint.key), td::Slice("tos"), td::Slice(""))
              .wrap();
      LOG_CHECK(started.is_ok()) << "connect failed before handshake: " << started.error();
      peer.last_attempt = td::Timestamp::now();
      peer.attempts++;
      co_return td::Unit{};
    };

    std::vector<RawQuicEndpoint> flood;
    int flood_index = 0;
    auto flood_one = [&]() -> td::actor::Task<td::Unit> {
      std::string source = "v4:10.0.13." + std::to_string(flood_index++ % kFloodSources + 1);
      flood.push_back(co_await start_stalled_handshake(t, server, *sources, source));
      co_return td::Unit{};
    };

    // The flood starts first, and the peers start in the middle of it.
    for (int i = 0; i < kFloodBurst; i++) {
      co_await flood_one();
      if (i == kFloodBurst / 4) {
        // The peers start against a full set of half-open connections.
        co_await wait_admission_counts(
            server, peers[0].source, [&](const auto& x) { return x.half_open >= kHalfOpen; },
            "the flood fills the half-open set");
        for (auto& peer : peers) {
          co_await attempt(peer);
        }
      }
    }
    // The flood goes on while the peers retry until all have connected.
    auto deadline = td::Timestamp::in(20.0);
    while (true) {
      bool all = true;
      for (auto& peer : peers) {
        if (connected(peer)) {
          continue;
        }
        all = false;
        if (td::Timestamp::now().at() - peer.last_attempt.at() >= 1.0) {
          co_await attempt(peer);
        }
      }
      if (all) {
        break;
      }
      LOG_CHECK(!deadline.is_in_past()) << "legitimate peers did not all connect";
      co_await flood_one();
      co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
    }
    auto counts = co_await admission_counts(server, peers[0].source);
    for (auto& peer : peers) {
      // A retry may complete beside an earlier attempt, so at least one.
      ASSERT_TRUE((co_await admission_counts(server, peer.source)).inbound_from_source >= 1);
      LOG(INFO) << "peer " << peer.source << " connected after " << peer.attempts << " attempt(s)";
      // The server never refused a peer's connection, though flood sources
      // were being refused after their evictions all along.
      ASSERT_EQ(0u, events->count("refused", peer.source));
    }
    LOG(INFO) << "flood handshakes " << flood.size() << ", evicted " << counts.half_open_evicted
              << ", refused after eviction " << counts.refused_after_eviction;
    // The flood was evicting and its sources were being refused throughout.
    ASSERT_TRUE(counts.half_open_evicted > 0);
    ASSERT_TRUE(counts.refused_after_eviction > 0);
    co_return td::Unit{};
  });
}

// A newcomer makes room only once the transport has accepted its first
// packet. One whose first packet is rejected, at the half-open total, is closed
// alone: the half-open connection it would have displaced stays, and its
// source is not refused.
TEST(QuicHalfOpen, ANewcomerWhoseFirstReadFailsEvictsNothing) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = quic_test_options();
    ASSERT_TRUE(server_options.stateless_retry);
    server_options.max_half_open_connections = 1;
    server_options.source_key_for_test = sources->source_key();
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);

    auto held = co_await hold_half_open(t, server, *sources, "v4:10.0.14.1");
    auto relay = std::make_unique<CorruptingRelay>(server.port);
    sources->assign(relay->port(), "v4:10.0.14.2");
    auto client = co_await t.create_endpoint(quic_test_options());
    auto started = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                           relay->port(), clone_quic_key(client.key), td::Slice("tos"), td::Slice(""))
                       .wrap();
    ASSERT_TRUE(started.is_ok());
    // The server must have created the newcomer's connection, rejected its
    // first packet and closed it, before the absence of an eviction means
    // anything.
    co_await poll_until([&] { return events->count("first_read_failed", "v4:10.0.14.2") > 0; }, 5.0,
                        "the newcomer's first read failed and it was closed");
    ASSERT_TRUE(relay->corrupted());

    auto counts = co_await admission_counts(server, "v4:10.0.14.1");
    ASSERT_EQ(0u, counts.half_open_evicted);
    ASSERT_EQ(1u, counts.half_open_from_source);
    ASSERT_EQ(1u, counts.half_open);
    ASSERT_EQ(1u, counts.connections);
    ASSERT_EQ(0u, counts.refused_sources);
    ASSERT_TRUE(!counts.source_refused);
    ASSERT_EQ(0u, (co_await admission_counts(server, "v4:10.0.14.2")).inbound_from_source);
    co_return td::Unit{};
  });
}

// Without stateless Retry nothing proves a newcomer's address, so it may not
// displace a handshake: at the half-open total, and at a full table that holds
// a half-open connection, its tokenless Initial is refused and nothing is
// evicted.
TEST(QuicHalfOpen, WithoutRetryCapacityRefusesAndEvictsNothing) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto events = std::make_shared<HalfOpenEvents>();
    {
      auto sources = std::make_shared<PortSources>();
      auto server_options = quic_test_options();
      server_options.stateless_retry = false;
      server_options.max_half_open_connections = 1;
      server_options.source_key_for_test = sources->source_key();
      server_options.half_open_event_for_test = events->recorder();
      auto server = co_await t.create_endpoint(server_options);

      auto held = co_await hold_half_open(t, server, *sources, "v4:10.0.15.1");
      auto refused = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.15.2");
      co_await poll_until([&] { return events->count("refused", "v4:10.0.15.2") > 0; }, 5.0,
                          "Initial at the half-open total refused");
      auto counts = co_await admission_counts(server, "v4:10.0.15.1");
      ASSERT_EQ(0u, counts.half_open_evicted);
      ASSERT_EQ(1u, counts.half_open_from_source);
      ASSERT_EQ(1u, counts.half_open);
      ASSERT_EQ(0u, counts.refused_sources);
      ASSERT_EQ(0u, (co_await admission_counts(server, "v4:10.0.15.2")).inbound_from_source);
    }
    {
      auto sources = std::make_shared<PortSources>();
      auto server_options = quic_test_options();
      server_options.stateless_retry = false;
      server_options.max_connections = 2;
      server_options.max_connections_per_source = 2;
      server_options.max_half_open_connections = 2;
      server_options.source_key_for_test = sources->source_key();
      server_options.half_open_event_for_test = events->recorder();
      auto server = co_await t.create_endpoint(server_options);

      auto established = co_await connect_established(t, server, *sources, "v4:10.0.15.3");
      auto held = co_await hold_half_open(t, server, *sources, "v4:10.0.15.4");
      auto refused = co_await start_stalled_handshake(t, server, *sources, "v4:10.0.15.5");
      co_await poll_until([&] { return events->count("table_full", "v4:10.0.15.5") > 0; }, 5.0,
                          "Initial at the full table refused");
      auto counts = co_await admission_counts(server, "v4:10.0.15.4");
      ASSERT_EQ(0u, counts.half_open_evicted);
      ASSERT_EQ(1u, counts.half_open_from_source);
      ASSERT_EQ(2u, counts.connections);
      ASSERT_EQ(0u, (co_await admission_counts(server, "v4:10.0.15.5")).inbound_from_source);
      ASSERT_EQ(1u, (co_await admission_counts(server, "v4:10.0.15.3")).inbound_from_source);
    }
    co_return td::Unit{};
  });
}

// Admission proves a source address before it charges anything to it. An
// Initial without a token draws a stateless Retry and one whose token does not
// verify a stateless close; neither consults nor charges a per-address budget,
// the rate-limiter table or the half-open state. Only an Initial with a valid
// token (or any Initial, with stateless Retry off) goes through the
// per-address checks, so a handshake through Retry is charged once.
//
// Tests that need distinct IP addresses send from other loopback addresses
// (127.0.0.2 to 127.0.0.39), which Linux routes to the loopback interface and
// macOS once they are aliased on lo0; the rate limiter keys on that address, so
// they exercise the production key rather than a test-only source key.

void send_datagram(int fd, int server_port, const std::string& datagram) {
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(static_cast<uint16_t>(server_port));
  CHECK(::inet_pton(AF_INET, "127.0.0.1", &to.sin_addr) == 1);
  auto sent = ::sendto(fd, datagram.data(), datagram.size(), 0, reinterpret_cast<sockaddr*>(&to), sizeof(to));
  CHECK(sent == static_cast<ssize_t>(datagram.size()));
}

// Sends `datagram` from a fresh socket on 127.0.0.1 whose port the server is
// told stands for `source`.
void send_initial_as(PortSources& sources, const std::string& source, int server_port, const std::string& datagram) {
  int fd = bound_udp_socket("127.0.0.1", 0);
  sources.assign(local_port(fd), source);
  send_datagram(fd, server_port, datagram);
  ::close(fd);
}

// Every datagram that reaches `fd` within `seconds`.
td::actor::Task<std::vector<std::string>> receive_for(int fd, double seconds) {
  std::vector<std::string> received;
  std::string buffer(65536, '\0');
  auto until = td::Timestamp::in(seconds);
  while (true) {
    auto n = ::recv(fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
    if (n >= 0) {
      received.emplace_back(buffer.data(), static_cast<size_t>(n));
      continue;
    }
    if (until.is_in_past()) {
      break;
    }
    co_await td::actor::coro_sleep(td::Timestamp::in(0.01));
  }
  co_return received;
}

bool is_retry_packet(td::Slice datagram) {
  if (datagram.size() < 5 || (static_cast<td::uint8>(datagram[0]) & 0x80) == 0) {
    return false;
  }
  auto byte_at = [&](size_t pos) { return static_cast<td::uint8>(datagram[pos]); };
  td::uint32 version = (td::uint32{byte_at(1)} << 24) | (td::uint32{byte_at(2)} << 16) | (td::uint32{byte_at(3)} << 8) |
                       td::uint32{byte_at(4)};
  constexpr td::uint32 kQuicV2 = 0x6b3343cf;
  return ((byte_at(0) >> 4) & 3) == (version == kQuicV2 ? 0 : 3);
}

// Where the token sits in a datagram that starts with an Initial packet
// carrying one: its offset and length.
std::optional<std::pair<size_t, size_t>> initial_token_span(td::Slice datagram) {
  auto length = initial_token_length(datagram);
  if (!length.has_value() || *length == 0) {
    return std::nullopt;
  }
  auto byte_at = [&](size_t pos) { return static_cast<td::uint8>(datagram[pos]); };
  size_t pos = 5;
  pos += 1 + byte_at(pos);
  pos += 1 + byte_at(pos);
  pos += size_t{1} << (byte_at(pos) >> 6);
  if (*length > datagram.size() - pos) {
    return std::nullopt;
  }
  return std::make_pair(pos, static_cast<size_t>(*length));
}

// Stands between one client and a server, on any loopback address. It forwards
// datagrams both ways until the client sends an Initial carrying a Retry
// token; that datagram is kept instead of forwarded, and from then on nothing
// is forwarded either way. The test then sends the kept Initial itself, from
// the relay's own address (the one the server issued the token for) or from
// any other.
class TokenCapturingRelay {
 public:
  TokenCapturingRelay(int server_port, std::string ip)
      : server_port_(server_port), ip_(std::move(ip)), fd_(bound_udp_socket(ip_, 0)) {
    port_ = local_port(fd_);
    thread_ = std::thread([this] { run(); });
  }
  ~TokenCapturingRelay() {
    stop_ = true;
    thread_.join();
    ::close(fd_);
  }
  TokenCapturingRelay(const TokenCapturingRelay&) = delete;
  TokenCapturingRelay& operator=(const TokenCapturingRelay&) = delete;
  int port() const {
    return port_;
  }
  const std::string& ip() const {
    return ip_;
  }
  std::optional<std::string> captured() const {
    std::lock_guard lock(mutex_);
    return captured_;
  }
  void send_to_server(const std::string& datagram) {
    send_datagram(fd_, server_port_, datagram);
  }

 private:
  void run() {
    std::string buffer(65536, '\0');
    sockaddr_in client{};
    bool have_client = false;
    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(static_cast<uint16_t>(server_port_));
    CHECK(::inet_pton(AF_INET, "127.0.0.1", &server.sin_addr) == 1);
    while (!stop_) {
      pollfd waiting{.fd = fd_, .events = POLLIN, .revents = 0};
      if (::poll(&waiting, 1, 10) <= 0) {
        continue;
      }
      sockaddr_in from{};
      socklen_t from_len = sizeof(from);
      auto n = ::recvfrom(fd_, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &from_len);
      if (n <= 0) {
        continue;
      }
      auto size = static_cast<size_t>(n);
      bool done = captured().has_value();
      if (ntohs(from.sin_port) == server_port_) {
        if (have_client && !done) {
          ::sendto(fd_, buffer.data(), size, 0, reinterpret_cast<sockaddr*>(&client), sizeof(client));
        }
        continue;
      }
      if (done) {
        continue;
      }
      client = from;
      have_client = true;
      auto token = initial_token_length(td::Slice(buffer.data(), size));
      if (token.has_value() && *token > 0) {
        std::lock_guard lock(mutex_);
        captured_ = buffer.substr(0, size);
        continue;
      }
      ::sendto(fd_, buffer.data(), size, 0, reinterpret_cast<sockaddr*>(&server), sizeof(server));
    }
  }

  int server_port_;
  std::string ip_;
  int fd_;
  int port_ = 0;
  std::atomic<bool> stop_{false};
  mutable std::mutex mutex_;
  std::optional<std::string> captured_;
  std::thread thread_;
};

// Has a fresh client handshake through `relay` and returns the Initial with
// the Retry token the server issued for the relay's address.
td::actor::Task<std::string> capture_token_initial(RawQuicTestRunner& t, TokenCapturingRelay& relay) {
  auto client = co_await t.create_endpoint(quic_test_options());
  auto started = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice(relay.ip()),
                                         relay.port(), clone_quic_key(client.key), td::Slice("tos"), td::Slice(""))
                     .wrap();
  LOG_CHECK(started.is_ok()) << "connect failed before handshake: " << started.error();
  std::optional<std::string> captured;
  co_await poll_until(
      [&] {
        captured = relay.captured();
        return captured.has_value();
      },
      5.0, "the client answered the Retry with a token");
  co_return *captured;
}

// Starts a handshake from `client` and reports whether the server completes it
// within `timeout`.
td::actor::Task<bool> handshake_completes(RawQuicEndpoint& client, RawQuicEndpoint& server, double timeout,
                                          std::optional<int> through_port = std::nullopt) {
  auto started = co_await td::actor::ask(client.server, &tos::quic::QuicServer::connect, td::Slice("127.0.0.1"),
                                         through_port.value_or(server.port), clone_quic_key(client.key),
                                         td::Slice("tos"), td::Slice(""))
                     .wrap();
  LOG_CHECK(started.is_ok()) << "connect failed before handshake: " << started.error();
  auto peer = pubkey_bytes(client.key);
  auto deadline = td::Timestamp::in(timeout);
  while (true) {
    auto peers = server.state->get_inbound_peer_public_keys();
    if (std::find(peers.begin(), peers.end(), peer) != peers.end()) {
      co_return true;
    }
    if (deadline.is_in_past()) {
      co_return false;
    }
    co_await td::actor::coro_sleep(td::Timestamp::in(0.005));
  }
}

tos::quic::QuicServer::Options retry_first_options(HalfOpenEvents& events, td::uint32 capacity, double period) {
  auto options = admission_test_options();
  options.new_connection_rate_limit_capacity = capacity;
  options.new_connection_rate_limit_period = period;
  options.half_open_event_for_test = events.recorder();
  return options;
}

constexpr const char* kRateLimited = "admission_refused:new connection rate limit exceeded";

// The global limit refuses proven Initials once its tokens are spent, and a
// source it refuses leaves no entry in the per-address table.
TEST(QuicAdmission, SourcesRefusedByTheGlobalLimitAreNotTracked) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kSources = 10;
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = retry_first_options(*events, 1, 3600);
    server_options.global_new_connection_rate_limit_capacity = 2;
    server_options.global_new_connection_rate_limit_period = 3600;
    auto server = co_await t.create_endpoint(server_options);

    // Retry tokens for ten addresses, taken before any token is spent.
    std::vector<std::unique_ptr<TokenCapturingRelay>> relays;
    std::vector<std::string> initials;
    for (int i = 0; i < kSources; i++) {
      relays.push_back(std::make_unique<TokenCapturingRelay>(server.port, "127.0.0." + std::to_string(i + 2)));
      initials.push_back(co_await capture_token_initial(t, *relays.back()));
    }
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(0));

    // The first two proven sources reach admission and take the global tokens.
    relays[0]->send_to_server(initials[0]);
    relays[1]->send_to_server(initials[1]);
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(2));
    // Every later proven source is refused by the global limit and leaves no entry.
    for (int i = 2; i < kSources; i++) {
      relays[i]->send_to_server(initials[i]);
    }
    co_await poll_until(
        [&] {
          return events->total("admission_refused:global new connection rate limit exceeded") >=
                 static_cast<size_t>(kSources - 2);
        },
        5.0, "later sources refused by the global limit");
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(2));
    co_return td::Unit{};
  });
}

// A full per-address table refuses new proven sources until its entries have
// refilled, and then makes room.
TEST(QuicAdmission, AFullSourceTableAdmitsAgainOnceEntriesRefill) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr int kSources = 12;
    auto events = std::make_shared<HalfOpenEvents>();
    // An entry charged once refills after a second: not before the refused
    // sources below are sent, well before the wait for the refill ends.
    auto server_options = retry_first_options(*events, 4, 1.0);
    server_options.max_tracked_new_connection_sources = 2;
    auto server = co_await t.create_endpoint(server_options);

    // Retry tokens for every source, the last of which is used after the
    // refill; tokens stay valid for ten seconds.
    std::vector<std::unique_ptr<TokenCapturingRelay>> relays;
    std::vector<std::string> initials;
    for (int i = 0; i < kSources; i++) {
      relays.push_back(std::make_unique<TokenCapturingRelay>(server.port, "127.0.0." + std::to_string(i + 2)));
      initials.push_back(co_await capture_token_initial(t, *relays.back()));
    }

    relays[0]->send_to_server(initials[0]);
    relays[1]->send_to_server(initials[1]);
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(2));
    // Full, and both entries still draining: more sources are refused.
    for (int i = 2; i < kSources - 1; i++) {
      relays[i]->send_to_server(initials[i]);
    }
    co_await poll_until(
        [&] {
          return events->total("admission_refused:new connection rate limit table full") >=
                 static_cast<size_t>(kSources - 3);
        },
        5.0, "sources refused by the full table");
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(2));
    // Once the entries have refilled (and the scan budget has passed), the
    // table makes room: they are dropped and the new source is the only one.
    co_await td::actor::coro_sleep(td::Timestamp::in(2.0));
    relays[kSources - 1]->send_to_server(initials[kSources - 1]);
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(1));
    co_return td::Unit{};
  });
}

// Tokenless Initials forged with a victim's address, far past its burst, spend
// none of its budget and leave no entry; the victim's own handshake then
// succeeds.
TEST(QuicRetryFirst, ForgedInitialsDoNotSpendTheAddressBudget) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr size_t kForged = 20;
    auto initial = co_await capture_initial(t);
    auto events = std::make_shared<HalfOpenEvents>();
    auto server = co_await t.create_endpoint(retry_first_options(*events, 2, 3600));

    for (size_t i = 0; i < kForged; i++) {
      send_initial_from("127.0.0.2", server.port, initial);
    }
    co_await poll_until([&] { return events->count("retry", "v4:127.0.0.2") >= kForged; }, 5.0,
                        "every forged Initial drew a Retry");
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(0));
    ASSERT_EQ(0u, events->total_with_prefix("admission_refused:"));

    auto victim = co_await t.create_endpoint_on(quic_test_options(), "127.0.0.2");
    ASSERT_TRUE(co_await handshake_completes(victim, server, 5.0));
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(1));
    co_return td::Unit{};
  });
}

// Tokenless Initials from more distinct addresses than the rate-limiter table
// holds leave it empty, and a new peer still connects.
TEST(QuicRetryFirst, ForgedSourcesBeyondTheTableSizeLeaveItEmpty) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr size_t kTable = 4;
    constexpr size_t kForged = 3 * kTable + 1;
    auto initial = co_await capture_initial(t);
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = retry_first_options(*events, 4, 3600);
    server_options.max_tracked_new_connection_sources = kTable;
    auto server = co_await t.create_endpoint(server_options);

    for (size_t i = 0; i < kForged; i++) {
      send_initial_from("127.0.0." + std::to_string(i + 2), server.port, initial);
    }
    co_await poll_until([&] { return events->total("retry") >= kForged; }, 5.0, "every forged Initial drew a Retry");
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(0));

    auto peer = co_await t.create_endpoint_on(quic_test_options(), "127.0.0.30");
    ASSERT_TRUE(co_await handshake_completes(peer, server, 5.0));
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(1));
    ASSERT_EQ(0u, events->total_with_prefix("admission_refused:"));
    co_return td::Unit{};
  });
}

// With an address allowed one new connection, a real handshake through Retry
// succeeds: its tokenless Initial is not charged, only the Initial carrying
// the token. The address's next handshake is refused, so the limit is in force.
TEST(QuicRetryFirst, AHandshakeThroughRetryCostsOneToken) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto events = std::make_shared<HalfOpenEvents>();
    auto server = co_await t.create_endpoint(retry_first_options(*events, 1, 3600));

    auto client = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await handshake_completes(client, server, 5.0));
    ASSERT_TRUE(events->count("retry", "v4:127.0.0.1") >= 1);
    ASSERT_EQ(0u, events->total_with_prefix("admission_refused:"));
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(1));

    auto second = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(!(co_await handshake_completes(second, server, 1.0)));
    ASSERT_TRUE(events->count(kRateLimited, "v4:127.0.0.1") >= 1);
    co_return td::Unit{};
  });
}

// Initials whose Retry token does not verify (tampered, expired, or sent from
// another port or address than the one it was issued for) draw a stateless
// close of at most 1200 bytes, and change nothing: no rate-limiter entry, no
// connection, no half-open eviction or refusal. The untampered Initial, from
// the address its token was issued for, is admitted and evicts.
TEST(QuicRetryFirst, InvalidTokensChargeNothing) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = retry_first_options(*events, 4, 3600);
    server_options.max_half_open_connections = 1;
    server_options.source_key_for_test = sources->source_key();
    auto server = co_await t.create_endpoint(server_options);
    const std::string relay_source = "v4:127.0.0.1";

    // A token that expires before it is used.
    TokenCapturingRelay expiring(server.port, "127.0.0.1");
    auto expired = co_await capture_token_initial(t, expiring);
    co_await td::actor::coro_sleep(td::Timestamp::in(10.5));

    // A half-open connection at the total, which an admitted newcomer would evict.
    auto held = co_await hold_half_open(t, server, *sources, "v4:10.0.30.1");
    TokenCapturingRelay relay(server.port, "127.0.0.1");
    auto valid = co_await capture_token_initial(t, relay);
    auto span = initial_token_span(valid);
    ASSERT_TRUE(span.has_value());
    auto tampered = valid;
    tampered[span->first + span->second / 2] = static_cast<char>(tampered[span->first + span->second / 2] ^ 0x01);
    auto tracked = co_await tracked_sources(server);
    ASSERT_EQ(static_cast<size_t>(1), tracked);
    auto before = co_await admission_counts(server, relay_source);
    ASSERT_EQ(1u, before.half_open);
    ASSERT_EQ(1u, before.connections);

    expiring.send_to_server(expired);
    relay.send_to_server(tampered);
    int other_port = bound_udp_socket("127.0.0.1", 0);
    send_datagram(other_port, server.port, valid);
    int other_address = bound_udp_socket("127.0.0.2", relay.port());
    send_datagram(other_address, server.port, valid);
    co_await poll_until(
        [&] {
          return events->count("invalid_token", relay_source) >= 3 &&
                 events->count("invalid_token", "v4:127.0.0.2") >= 1;
        },
        5.0, "every invalid token drew a stateless close");
    for (int fd : {other_port, other_address}) {
      auto replies = co_await receive_for(fd, 0.5);
      ASSERT_EQ(1u, replies.size());
      ASSERT_TRUE(!replies[0].empty());
      ASSERT_TRUE(replies[0].size() <= 1200u);
      ::close(fd);
    }

    ASSERT_EQ(tracked, co_await tracked_sources(server));
    auto after = co_await admission_counts(server, relay_source);
    ASSERT_EQ(before.connections, after.connections);
    ASSERT_EQ(0u, after.inbound_from_source);
    ASSERT_EQ(1u, after.half_open);
    ASSERT_EQ(0u, after.half_open_evicted);
    ASSERT_EQ(0u, after.refused_sources);
    ASSERT_EQ(0u, after.refused_after_eviction);
    ASSERT_EQ(0u, events->total_with_prefix("admission_refused:"));
    ASSERT_EQ(0u, events->total("evicted"));

    // The control: the same Initial, untampered, from its own address.
    relay.send_to_server(valid);
    co_await wait_admission_counts(
        server, relay_source, [](const auto& c) { return c.half_open_evicted == 1 && c.inbound_from_source == 1; },
        "the valid token was admitted and evicted the held handshake");
    co_return td::Unit{};
  });
}

// Traffic on existing connections is never admitted again: it keeps flowing
// while both the per-address and the global admission budgets are spent.
TEST(QuicRetryFirst, ExistingConnectionsKeepWorkingWhileAdmissionIsExhausted) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto initial = co_await capture_initial(t);
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = retry_first_options(*events, 1, 3600);
    server_options.global_new_connection_rate_limit_capacity = 1;
    server_options.global_new_connection_rate_limit_period = 3600;
    auto server = co_await t.create_sender_node("server", next_port(), server_options);
    auto established = co_await t.create_sender_node("established", next_port(), quic_test_options());
    TestRunner::add_peer(established, server);
    TestRunner::add_peer(server, established);
    auto warm = co_await TestRunner::send_query_ex(established, server, "warm", 5.0, 1024);
    ASSERT_EQ(warm.as_slice(), td::Slice("Qwarm"));

    // Both budgets are spent: a new handshake gets no Retry, and neither do
    // forged Initials.
    auto late = co_await t.create_sender_node("late", next_port(), quic_test_options());
    TestRunner::add_peer(late, server);
    TestRunner::add_peer(server, late);
    auto denied = co_await TestRunner::send_query_ex(late, server, "late", 1.0, 1024).wrap();
    ASSERT_TRUE(denied.is_error());
    late.quic_sender.reset();
    auto withheld = events->total("retry_withheld");
    ASSERT_TRUE(withheld >= 1);
    constexpr int kQuicPortOffset = 1000;  // QuicSender::NODE_PORT_OFFSET
    for (int i = 0; i < 5; i++) {
      send_initial_from("127.0.0.1", server.port + kQuicPortOffset, initial);
    }
    co_await poll_until([&] { return events->total("retry_withheld") >= withheld + 5; }, 5.0,
                        "forged Initials drew no Retry");

    // Only the established connection can return these application-level echoes.
    for (char byte : {'a', 'b', 'c'}) {
      std::string payload(1, byte);
      auto reply = co_await TestRunner::send_query_ex(established, server, payload, 5.0, 1024);
      ASSERT_EQ("Q" + payload, reply.as_slice().str());
    }
    co_return td::Unit{};
  });
}

// The half-open limits apply to proven Initials, each with its own reason,
// while tokenless Initials under the same source only draw Retries: they are
// not refused at the share, cannot evict, cannot arm the refusal after an
// eviction, and are not refused by it. Refused attempts do not extend the
// refusal.
TEST(QuicRetryFirst, HalfOpenLimitsApplyToProvenInitialsOnly) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr size_t kForged = 5;
    auto initial = co_await capture_initial(t);
    auto sources = std::make_shared<PortSources>();
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = quic_test_options();
    ASSERT_TRUE(server_options.stateless_retry);
    server_options.max_half_open_connections = 1;
    server_options.max_half_open_connections_per_source = 1;
    server_options.half_open_evict_refusal = 3.0;
    server_options.source_key_for_test = sources->source_key();
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);
    const std::string a = "v4:10.0.31.1";
    const std::string b = "v4:10.0.31.2";
    const std::string c = "v4:10.0.31.3";
    const std::string share_exceeded = "admission_refused:source half-open connection share exceeded";
    const std::string recently_evicted = "admission_refused:source recently evicted";

    auto held_a = co_await hold_half_open(t, server, *sources, a);

    // A is at its half-open share. Tokenless Initials under A draw Retries;
    // a proven one is refused at the share.
    auto retries = events->count("retry", a);
    for (size_t i = 0; i < kForged; i++) {
      send_initial_as(*sources, a, server.port, initial);
    }
    co_await poll_until([&] { return events->count("retry", a) >= retries + kForged; }, 5.0,
                        "tokenless Initials at the share drew Retries");
    ASSERT_EQ(0u, events->count(share_exceeded, a));
    auto over_share = co_await start_stalled_handshake(t, server, *sources, a);
    co_await poll_until([&] { return events->count(share_exceeded, a) >= 1; }, 5.0,
                        "a proven Initial over the share was refused");
    over_share.server.reset();

    // At the half-open total, tokenless Initials from another source evict
    // nothing and arm no refusal.
    for (size_t i = 0; i < kForged; i++) {
      send_initial_as(*sources, c, server.port, initial);
    }
    co_await poll_until([&] { return events->count("retry", c) >= kForged; }, 5.0,
                        "tokenless Initials at the total drew Retries");
    auto counts = co_await admission_counts(server, c);
    ASSERT_EQ(0u, counts.half_open_evicted);
    ASSERT_EQ(0u, counts.refused_sources);
    ASSERT_TRUE(!counts.source_refused);
    ASSERT_EQ(1u, counts.half_open);

    // A proven newcomer evicts A, and A is refused for a while.
    auto held_b = co_await hold_half_open(t, server, *sources, b);
    counts = co_await wait_admission_counts(
        server, a, [](const auto& x) { return x.half_open_evicted == 1 && x.inbound_from_source == 0; }, "A evicted");
    ASSERT_TRUE(counts.source_refused);
    held_a.server.reset();

    // Tokenless Initials under A during the refusal draw Retries and are not
    // counted as refused.
    retries = events->count("retry", a);
    for (size_t i = 0; i < kForged; i++) {
      send_initial_as(*sources, a, server.port, initial);
    }
    co_await poll_until([&] { return events->count("retry", a) >= retries + kForged; }, 5.0,
                        "tokenless Initials during the refusal drew Retries");
    counts = co_await admission_counts(server, a);
    ASSERT_EQ(0u, counts.refused_after_eviction);
    ASSERT_EQ(0u, events->count(recently_evicted, a));

    // A proven Initial from A is refused, with that reason.
    auto refused = co_await start_stalled_handshake(t, server, *sources, a);
    co_await poll_until([&] { return events->count(recently_evicted, a) >= 1; }, 5.0,
                        "a proven Initial from the evicted source was refused");
    refused.server.reset();
    ASSERT_TRUE((co_await admission_counts(server, a)).refused_after_eviction >= 1);

    // Once the period the eviction started has passed, A is admitted again.
    jump_time_by(3.5);
    auto back = co_await hold_half_open(t, server, *sources, a);
    ASSERT_EQ(1u, (co_await admission_counts(server, a)).half_open_from_source);
    co_return td::Unit{};
  });
}

// An Initial admitted with a valid token whose connection cannot be built
// leaves no connection, no half-open entry and no per-source count behind.
// Its rate charge may stay.
TEST(QuicRetryFirst, AConnectionThatFailsToBuildLeavesNothingBehind) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto events = std::make_shared<HalfOpenEvents>();
    // One byte per source: no inbound connection can allocate its transport.
    auto transport = std::make_shared<tos::quic::QuicTransportMemoryBudget>(64 << 20, 1);
    auto server_options = retry_first_options(*events, 4, 3600);
    server_options.transport_budget = transport;
    auto server = co_await t.create_endpoint(server_options);

    auto client = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(!(co_await handshake_completes(client, server, 1.0)));
    client.server.reset();
    // Proven and admitted: Retry sent, the address charged, nothing refused,
    // and no connection was created to fail its first read.
    ASSERT_TRUE(events->count("retry", "v4:127.0.0.1") >= 1);
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(1));
    ASSERT_EQ(0u, events->total_with_prefix("admission_refused:"));
    ASSERT_EQ(0u, events->total("first_read_failed"));
    auto counts = co_await admission_counts(server, "v4:127.0.0.1");
    ASSERT_EQ(0u, counts.connections);
    ASSERT_EQ(0u, counts.half_open);
    ASSERT_EQ(0u, counts.half_open_from_source);
    ASSERT_EQ(0u, counts.inbound_from_source);
    ASSERT_EQ(0u, transport->used());
    ASSERT_EQ(0u, transport->tracked_sources());
    co_return td::Unit{};
  });
}

// A proven address is still refused over its rate, its flood-control count
// and its source share, each with its own reason.
TEST(QuicRetryFirst, ProvenAddressesAreStillLimited) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    struct Case {
      const char* reason;
      std::function<void(tos::quic::QuicServer::Options&)> configure;
    };
    std::vector<Case> cases;
    cases.push_back(Case{kRateLimited, [](auto& o) {
                           o.new_connection_rate_limit_capacity = 1;
                           o.new_connection_rate_limit_period = 3600;
                         }});
    cases.push_back(Case{"admission_refused:flood control overflow", [](auto& o) { o.flood_control = 1; }});
    cases.push_back(Case{"admission_refused:source connection share exceeded", [](auto& o) {
                           o.flood_control.reset();
                           o.max_connections_per_source = 1;
                         }});
    for (auto& limit : cases) {
      auto events = std::make_shared<HalfOpenEvents>();
      auto server_options = retry_first_options(*events, 0, 0.2);
      limit.configure(server_options);
      auto server = co_await t.create_endpoint(server_options);

      auto first = co_await t.create_endpoint(quic_test_options());
      ASSERT_TRUE(co_await handshake_completes(first, server, 5.0));
      auto second = co_await t.create_endpoint(quic_test_options());
      ASSERT_TRUE(!(co_await handshake_completes(second, server, 1.0)));
      second.server.reset();
      LOG_CHECK(events->count(limit.reason, "v4:127.0.0.1") >= 1) << "expected refusal: " << limit.reason;
      ASSERT_TRUE(events->count("retry", "v4:127.0.0.1") >= 2);
    }
    co_return td::Unit{};
  });
}

// With flood control off, addresses are still proven before admission: forged
// Initials draw only Retries, the rate limiter is not used, and the source
// share still refuses a proven address.
TEST(QuicRetryFirst, WithoutFloodControlAddressesAreStillProven) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto initial = co_await capture_initial(t);
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = quic_test_options();
    ASSERT_TRUE(!server_options.flood_control.has_value());
    ASSERT_TRUE(server_options.stateless_retry);
    server_options.max_connections_per_source = 1;
    server_options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(server_options);

    for (int i = 0; i < 5; i++) {
      send_initial_from("127.0.0.1", server.port, initial);
    }
    co_await poll_until([&] { return events->total("retry") >= 5; }, 5.0, "forged Initials drew Retries");
    auto counts = co_await admission_counts(server, "v4:127.0.0.1");
    ASSERT_EQ(0u, counts.connections);

    auto first = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await handshake_completes(first, server, 5.0));
    auto second = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(!(co_await handshake_completes(second, server, 1.0)));
    ASSERT_TRUE(events->count("admission_refused:source connection share exceeded", "v4:127.0.0.1") >= 1);
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(0));
    co_return td::Unit{};
  });
}

// Without stateless Retry nothing proves an address, so the first Initial of a
// handshake goes through admission and is charged: a forged Initial spends the
// address's budget and opens a half-open connection, and the address's real
// handshake is then refused. This mode keeps the limits but not the proof.
TEST(QuicRetryFirst, WithoutRetryTheFirstInitialIsAdmittedAndCharged) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto initial = co_await capture_initial(t);
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = retry_first_options(*events, 1, 3600);
    server_options.stateless_retry = false;
    auto server = co_await t.create_endpoint(server_options);

    send_initial_from("127.0.0.1", server.port, initial);
    auto counts = co_await wait_admission_counts(
        server, "v4:127.0.0.1", [](const auto& c) { return c.connections == 1; }, "forged Initial admitted");
    ASSERT_EQ(1u, counts.half_open);
    ASSERT_EQ(co_await tracked_sources(server), static_cast<size_t>(1));

    auto client = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(!(co_await handshake_completes(client, server, 1.0)));
    ASSERT_TRUE(events->count(kRateLimited, "v4:127.0.0.1") >= 1);
    ASSERT_EQ(0u, events->total("retry"));
    ASSERT_EQ(0u, events->total("retry_withheld"));
    co_return td::Unit{};
  });
}

// Short or malformed datagrams draw no reply at all. A well-formed tokenless
// Initial, of at least 1200 bytes, draws a single Retry that is smaller.
TEST(QuicRetryFirst, MalformedDatagramsDrawNoReplyAndRetriesAreSmall) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto initial = co_await capture_initial(t);
    ASSERT_TRUE(initial.size() >= 1200u);
    auto events = std::make_shared<HalfOpenEvents>();
    auto server = co_await t.create_endpoint(retry_first_options(*events, 4, 3600));

    int fd = bound_udp_socket("127.0.0.1", 0);
    std::vector<std::string> malformed = {
        initial.substr(0, 1),    initial.substr(0, 64),     initial.substr(0, 1199),
        std::string(1200, '\0'), std::string(1200, '\xc0'),
    };
    auto unknown_version = initial;
    unknown_version[1] = '\x0a';
    unknown_version[2] = '\x1a';
    unknown_version[3] = '\x2a';
    unknown_version[4] = '\x3a';
    malformed.push_back(unknown_version);
    for (auto& datagram : malformed) {
      send_datagram(fd, server.port, datagram);
    }
    auto replies = co_await receive_for(fd, 0.5);
    ASSERT_EQ(0u, replies.size());
    ASSERT_EQ(0u, events->total("retry"));
    ASSERT_EQ(0u, events->total("invalid_token"));

    send_datagram(fd, server.port, initial);
    replies = co_await receive_for(fd, 0.5);
    ASSERT_EQ(1u, replies.size());
    ASSERT_TRUE(is_retry_packet(replies[0]));
    ASSERT_TRUE(replies[0].size() <= 1200u);
    ASSERT_TRUE(replies[0].size() < initial.size());
    ASSERT_EQ(1u, events->total("retry"));
    ::close(fd);
    co_return td::Unit{};
  });
}

// Before a Retry, the global new-connection limit is read without taking from
// it. Tokenless Initials alone never spend it, so a proven handshake still
// finds its token; once proven handshakes have spent it, tokenless Initials
// get no Retry.
TEST(QuicRetryFirst, TheGlobalGateWithholdsRetriesWithoutSpendingTokens) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    constexpr size_t kForged = 20;
    auto initial = co_await capture_initial(t);
    auto events = std::make_shared<HalfOpenEvents>();
    auto server_options = retry_first_options(*events, 0, 0.2);
    server_options.global_new_connection_rate_limit_capacity = 1;
    server_options.global_new_connection_rate_limit_period = 3600;
    auto server = co_await t.create_endpoint(server_options);

    for (size_t i = 0; i < kForged; i++) {
      send_initial_from("127.0.0.1", server.port, initial);
    }
    co_await poll_until([&] { return events->total("retry") >= kForged; }, 5.0, "forged Initials drew Retries");
    ASSERT_EQ(0u, events->total("retry_withheld"));

    auto client = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await handshake_completes(client, server, 5.0));
    ASSERT_EQ(0u, events->total_with_prefix("admission_refused:"));

    auto retries = events->total("retry");
    int fd = bound_udp_socket("127.0.0.1", 0);
    for (int i = 0; i < 5; i++) {
      send_datagram(fd, server.port, initial);
    }
    co_await poll_until([&] { return events->total("retry_withheld") >= 5; }, 5.0, "Retries withheld");
    auto replies = co_await receive_for(fd, 0.3);
    ASSERT_EQ(0u, replies.size());
    ASSERT_EQ(retries, events->total("retry"));
    ::close(fd);
    co_return td::Unit{};
  });
}

using Allowlist = tos::quic::QuicIpAllowlist;

td::uint32 ipv4(const std::string& ip) {
  td::IPAddress address;
  address.init_ipv4_port(ip, 1).ensure();
  return address.get_ipv4();
}

Allowlist allow_only(std::vector<std::string> ips) {
  Allowlist list{.enabled = true};
  for (const auto& ip : ips) {
    list.ipv4.insert(ipv4(ip));
  }
  return list;
}

tos::quic::QuicServer::Options with_allowlist(tos::quic::QuicServer::Options options, Allowlist list) {
  options.ip_allowlist = tos::NumberedSetting<Allowlist>(std::move(list));
  return options;
}

td::actor::Task<td::Unit> set_allowlist(RawQuicEndpoint& endpoint, td::uint64 generation, Allowlist list) {
  co_return co_await td::actor::ask(endpoint.server, &tos::quic::QuicServer::set_ip_allowlist, generation,
                                    std::move(list));
}

td::actor::Task<td::Unit> set_allowlist(TestNode& node, td::uint64 generation, Allowlist list) {
  co_return co_await td::actor::ask(node.quic_sender, &tos::quic::QuicSender::set_ip_allowlist, generation,
                                    std::move(list));
}

// A dual-stack socket reports an IPv4 peer as an IPv4-mapped address: it is the same peer. No other
// IPv6 address is ever listed.
TEST(QuicIpAllowlist, MappedAddressesAreTheirIpv4Address) {
  auto address = [](td::CSlice ip) {
    td::IPAddress result;
    result.init_ipv6_port(ip, 1).ensure();
    return result;
  };
  auto list = allow_only({"127.0.0.2", "0.0.0.1"});
  ASSERT_TRUE(list.allows(address("::ffff:127.0.0.2")));
  ASSERT_TRUE(!list.allows(address("::ffff:127.0.0.3")));
  ASSERT_TRUE(!list.allows(address("::1")));
  ASSERT_TRUE(!list.allows(address("2001:db8::7f00:2")));
  ASSERT_TRUE(!list.allows(td::IPAddress{}));
  ASSERT_TRUE(Allowlist{}.allows(address("2001:db8::7f00:2")));
}

td::actor::Task<size_t> connection_count(RawQuicEndpoint& endpoint) {
  co_return (co_await admission_counts(endpoint, "")).connections;
}

td::actor::Task<td::Result<tos::quic::QuicConnectionId>> dial(RawQuicEndpoint& from, td::Slice ip, int port) {
  co_return co_await td::actor::ask(from.server, &tos::quic::QuicServer::connect, ip, port, clone_quic_key(from.key),
                                    td::Slice("tos"), td::Slice(""))
      .wrap();
}

// Stands between one client and a server and forwards datagrams both ways. After move() the client's
// datagrams reach the server from another address, as they do when a peer's own address changes.
class MovingRelay {
 public:
  MovingRelay(int server_port, const std::string& first_ip, const std::string& second_ip, int port = 0)
      : server_port_(server_port)
      , client_fd_(bound_udp_socket("127.0.0.1", port))
      , server_fds_{bound_udp_socket(first_ip, 0), bound_udp_socket(second_ip, 0)} {
    port_ = local_port(client_fd_);
    thread_ = std::thread([this] { run(); });
  }
  ~MovingRelay() {
    stop_ = true;
    thread_.join();
    for (int fd : {client_fd_, server_fds_[0], server_fds_[1]}) {
      ::close(fd);
    }
  }
  MovingRelay(const MovingRelay&) = delete;
  MovingRelay& operator=(const MovingRelay&) = delete;
  int port() const {
    return port_;
  }
  void move() {
    moved_ = true;
  }
  // The datagrams the server has sent so far.
  size_t from_server() const {
    return from_server_;
  }

 private:
  void run() {
    std::string buffer(65536, '\0');
    sockaddr_in client{};
    socklen_t client_len = 0;
    while (!stop_) {
      std::array<pollfd, 3> waiting{pollfd{client_fd_, POLLIN, 0}, pollfd{server_fds_[0], POLLIN, 0},
                                    pollfd{server_fds_[1], POLLIN, 0}};
      if (::poll(waiting.data(), waiting.size(), 10) <= 0) {
        continue;
      }
      if (waiting[0].revents != 0) {
        client_len = sizeof(client);
        auto n =
            ::recvfrom(client_fd_, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&client), &client_len);
        if (n > 0) {
          send_datagram(server_fds_[moved_ ? 1 : 0], server_port_, buffer.substr(0, static_cast<size_t>(n)));
        }
      }
      for (size_t i : {1, 2}) {
        if (waiting[i].revents == 0) {
          continue;
        }
        auto n = ::recv(waiting[i].fd, buffer.data(), buffer.size(), 0);
        from_server_ += n > 0;
        if (n > 0 && client_len > 0) {
          ::sendto(client_fd_, buffer.data(), static_cast<size_t>(n), 0, reinterpret_cast<sockaddr*>(&client),
                   client_len);
        }
      }
    }
  }

  int server_port_;
  int client_fd_;
  std::array<int, 2> server_fds_;
  int port_ = 0;
  std::atomic<bool> stop_{false};
  std::atomic<bool> moved_{false};
  std::atomic<size_t> from_server_{0};
  std::thread thread_;
};

// Whether `client` can connect to `server` through `relay`, so from the relay's address.
td::actor::Task<bool> connects_from(MovingRelay& relay, RawQuicEndpoint& client, RawQuicEndpoint& server,
                                    double timeout) {
  co_return co_await handshake_completes(client, server, timeout, relay.port());
}

// An address outside the list gets no answer at all, not even the stateless Retry that anyone else
// draws, and cannot be dialled. A listed one works in both directions.
TEST(QuicIpAllowlist, OnlyListedAddressesExist) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto events = std::make_shared<HalfOpenEvents>();
    auto options = with_allowlist(quic_test_options(), allow_only({"127.0.0.2"}));
    options.half_open_event_for_test = events->recorder();
    auto server = co_await t.create_endpoint(options);

    auto stranger = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(!co_await handshake_completes(stranger, server, 1.0));
    ASSERT_EQ(0u, events->total("retry"));
    ASSERT_EQ(0u, co_await connection_count(server));
    ASSERT_TRUE((co_await dial(server, "127.0.0.1", stranger.port)).is_error());
    ASSERT_EQ(0u, co_await connection_count(server));

    MovingRelay from_listed(server.port, "127.0.0.2", "127.0.0.2");
    auto listed = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await connects_from(from_listed, listed, server, 5.0));
    ASSERT_TRUE(events->total("retry") > 0);

    co_await set_allowlist(server, 1, allow_only({"127.0.0.1"}));
    ASSERT_TRUE((co_await dial(server, "127.0.0.1", stranger.port)).is_ok());
    co_await poll_until([&] { return stranger.state->get_inbound_cid().has_value(); }, 5.0, "dial to a listed address");
    co_return td::Unit{};
  });
}

// An empty list allows nobody while it is enabled, and any list allows everybody while it is not.
TEST(QuicIpAllowlist, AnEmptyListAllowsNobody) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto server = co_await t.create_endpoint(quic_test_options());
    auto client = co_await t.create_endpoint(quic_test_options());
    co_await set_allowlist(server, 1, Allowlist{.enabled = false, .ipv4 = {ipv4("127.0.0.9")}});
    ASSERT_TRUE(co_await handshake_completes(client, server, 5.0));

    co_await set_allowlist(server, 2, allow_only({}));
    ASSERT_EQ(0u, co_await connection_count(server));
    ASSERT_TRUE((co_await dial(server, "127.0.0.1", client.port)).is_error());
    auto late = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(!co_await handshake_completes(late, server, 1.0));

    co_await set_allowlist(server, 3, Allowlist{});
    auto after = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await handshake_completes(after, server, 5.0));
    co_return td::Unit{};
  });
}

// Taking an address off the list closes its connections, established or still in the handshake, and
// only those. Once the address is back, its peer can connect again.
TEST(QuicIpAllowlist, RemovingAnAddressClosesItsConnections) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto all = allow_only({"127.0.0.2", "127.0.0.3", "127.0.0.4"});
    auto server = co_await t.create_endpoint(with_allowlist(quic_test_options(), all));
    MovingRelay from_kept(server.port, "127.0.0.2", "127.0.0.2");
    MovingRelay from_removed(server.port, "127.0.0.3", "127.0.0.3");
    MovingRelay from_stalled(server.port, "127.0.0.4", "127.0.0.4");
    auto kept = co_await t.create_endpoint(quic_test_options());
    auto removed = co_await t.create_endpoint(quic_test_options());
    auto stalled = co_await t.create_endpoint(stalled_client_options());
    ASSERT_TRUE(co_await connects_from(from_kept, kept, server, 5.0));
    ASSERT_TRUE(co_await connects_from(from_removed, removed, server, 5.0));
    ASSERT_TRUE((co_await dial(stalled, "127.0.0.1", from_stalled.port())).is_ok());
    co_await wait_admission_counts(
        server, "", [](const auto& c) { return c.connections == 3 && c.half_open == 1; }, "a half-open connection");

    co_await set_allowlist(server, 1, allow_only({"127.0.0.2"}));
    auto counts = co_await admission_counts(server, "");
    ASSERT_EQ(1u, counts.connections);
    ASSERT_EQ(0u, counts.half_open);
    auto sid = co_await t.send_and_fin_stream(kept, *kept.state->get_outbound_cid(), 'k');
    co_await poll_until([&] { return kept.state->has_closed_stream(sid); }, 5.0, "a stream of the peer still listed");

    co_await set_allowlist(server, 2, all);
    MovingRelay from_again(server.port, "127.0.0.3", "127.0.0.3");
    auto again = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await connects_from(from_again, again, server, 5.0));
    co_return td::Unit{};
  });
}

// What a server is about to send, seen through its test hook, which can also stop it.
struct BlockedEgress {
  // Destination and content of each message. A datagram sent again is never the same bytes.
  using Batch = std::vector<std::pair<std::string, std::string>>;
  std::mutex mutex;
  bool blocked = false;
  // The messages a blocked socket still takes.
  size_t takes = 0;
  // The batch it takes them from.
  std::optional<Batch> partly_sent;
  // The batch the server last tried to send while it was blocked.
  std::optional<Batch> batch;

  auto hook() {
    return [this](td::Span<td::UdpSocketFd::OutboundMessage> messages) {
      std::lock_guard guard(mutex);
      if (blocked) {
        batch.emplace();
        for (const auto& message : messages) {
          batch->emplace_back(message.to->get_ip_host(), message.data.str());
        }
        if (takes > 0) {
          partly_sent = std::exchange(batch, std::nullopt);
        }
      }
      return blocked ? std::exchange(takes, 0) : messages.size();
    };
  }
  void set_blocked(bool value, size_t still_takes = 0) {
    std::lock_guard guard(mutex);
    blocked = value;
    takes = still_takes;
    batch.reset();
  }
  std::optional<Batch> take_batch() {
    std::lock_guard guard(mutex);
    return std::exchange(batch, std::nullopt);
  }
};

// A blocked socket leaves a batch waiting. What it holds for an address that is taken off the list
// meanwhile is never sent, and the rest is.
TEST(QuicIpAllowlist, ABlockedBatchLosesTheRemovedAddresses) {
  BlockedEgress egress;
  run_raw_quic_test([&egress](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    const std::vector<std::string> ips{"127.0.0.2", "127.0.0.3", "127.0.0.4"};
    auto options = with_allowlist(quic_test_options(), allow_only({"127.0.0.2", "127.0.0.3", "127.0.0.4"}));
    options.limit_outgoing_batch_for_test = egress.hook();
    auto server = co_await t.create_endpoint(options);
    std::vector<std::unique_ptr<MovingRelay>> relays;
    std::vector<RawQuicEndpoint> clients;
    std::vector<tos::quic::QuicConnectionId> cids;
    for (const auto& ip : ips) {
      relays.push_back(std::make_unique<MovingRelay>(server.port, ip, ip));
      clients.push_back(co_await t.create_endpoint(quic_test_options()));
      ASSERT_TRUE(co_await connects_from(*relays.back(), clients.back(), server, 5.0));
      cids.push_back(*server.state->get_inbound_cid());
    }
    ASSERT_TRUE(cids[0] != cids[1] && cids[1] != cids[2]);

    // Everything queued by one message to the server goes into one batch. Returns that batch.
    auto send_blocked = [&](std::vector<size_t> to) -> td::actor::Task<BlockedEgress::Batch> {
      std::vector<tos::quic::QuicConnectionId> targets;
      for (auto i : to) {
        targets.push_back(cids[i]);
      }
      // The server tries again now and then, and what it tried before does not count.
      egress.take_batch();
      td::actor::send_lambda(server.server, [id = server.server.get(), &egress, targets] {
        egress.set_blocked(true);
        for (const auto& cid : targets) {
          id.get_actor_unsafe().send_stream(cid, tos::quic::StreamOptions{}, td::BufferSlice("waits"), true).ensure();
        }
      });
      std::optional<BlockedEgress::Batch> batch;
      co_await poll_until([&] { return (batch = egress.take_batch()).has_value(); }, 5.0, "a batch");
      co_return std::move(*batch);
    };

    auto waiting = co_await send_blocked({0, 1, 2});
    for (const auto& ip : ips) {
      ASSERT_TRUE(
          std::any_of(waiting.begin(), waiting.end(), [&](const auto& message) { return message.first == ip; }));
    }
    // The relays may still be reading what was sent before.
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    auto to_removed = relays[1]->from_server();
    auto to_kept = relays[2]->from_server();
    co_await set_allowlist(server, 1, allow_only({"127.0.0.2", "127.0.0.4"}));
    // The rest of the batch comes first again, whatever else is queued.
    std::erase_if(waiting, [](const auto& message) { return message.first == "127.0.0.3"; });
    ASSERT_TRUE(co_await send_blocked({2}) == waiting);

    // Nothing is left of the batch.
    co_await set_allowlist(server, 2, allow_only({}));
    egress.set_blocked(false);
    co_await set_allowlist(server, 3, allow_only({"127.0.0.2", "127.0.0.3", "127.0.0.4"}));
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    ASSERT_EQ(to_removed, relays[1]->from_server());
    ASSERT_EQ(to_kept, relays[2]->from_server());

    // And the server can still send.
    auto again = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await connects_from(*relays[2], again, server, 5.0));
    ASSERT_TRUE(relays[2]->from_server() > to_kept);
    co_return td::Unit{};
  });
}

// The socket has taken the first message of a batch when the list changes. The rest loses the messages
// to removed addresses and no others, also when the one already sent went to a removed address.
TEST(QuicIpAllowlist, APartlySentBatchLosesTheRemovedAddresses) {
  BlockedEgress egress;
  run_raw_quic_test([&egress](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    const std::vector<std::string> ips{"127.0.0.2", "127.0.0.3", "127.0.0.4"};
    auto options = with_allowlist(quic_test_options(), allow_only(ips));
    options.limit_outgoing_batch_for_test = egress.hook();
    auto server = co_await t.create_endpoint(options);
    std::vector<std::unique_ptr<MovingRelay>> relays;
    std::vector<RawQuicEndpoint> clients;
    std::vector<tos::quic::QuicConnectionId> cids;
    for (const auto& ip : ips) {
      relays.push_back(std::make_unique<MovingRelay>(server.port, ip, ip));
      clients.push_back(co_await t.create_endpoint(quic_test_options()));
      ASSERT_TRUE(co_await connects_from(*relays.back(), clients.back(), server, 5.0));
      cids.push_back(*server.state->get_inbound_cid());
    }
    td::actor::send_lambda(server.server, [id = server.server.get(), &egress, &cids] {
      egress.set_blocked(true, 1);
      for (const auto& cid : cids) {
        id.get_actor_unsafe().send_stream(cid, tos::quic::StreamOptions{}, td::BufferSlice("waits"), true).ensure();
      }
    });
    std::optional<BlockedEgress::Batch> batch;
    auto next_batch = [&] { return (batch = egress.take_batch()).has_value(); };
    co_await poll_until(next_batch, 5.0, "the batch without its first message");
    auto rest = std::move(*egress.partly_sent);
    auto sent_to = rest.front().first;
    rest.erase(rest.begin());
    ASSERT_TRUE(*batch == rest);

    auto kept = rest.back().first;
    ASSERT_TRUE(kept != sent_to && rest.size() >= 2);
    co_await set_allowlist(server, 1, allow_only({kept}));
    egress.take_batch();
    std::erase_if(rest, [&](const auto& message) { return message.first != kept; });
    co_await poll_until(next_batch, 5.0, "what is left of the batch");
    ASSERT_TRUE(*batch == rest);

    // Nothing is left behind the message already sent, and the server can still send.
    co_await set_allowlist(server, 2, allow_only({}));
    egress.set_blocked(false);
    co_await set_allowlist(server, 3, allow_only(ips));
    auto again = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await connects_from(*relays[0], again, server, 5.0));
    co_return td::Unit{};
  });
}

// What stays in a blocked batch arrives once the socket takes data again.
TEST(QuicIpAllowlist, ABlockedBatchKeepsTheListedAddresses) {
  BlockedEgress egress;
  run_raw_quic_test([&egress](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto options = with_allowlist(quic_test_options(), allow_only({"127.0.0.2", "127.0.0.3"}));
    options.limit_outgoing_batch_for_test = egress.hook();
    auto server = co_await t.create_endpoint(options);
    MovingRelay to_removed(server.port, "127.0.0.2", "127.0.0.2");
    MovingRelay to_kept(server.port, "127.0.0.3", "127.0.0.3");
    auto removed = co_await t.create_endpoint(quic_test_options());
    auto kept = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE(co_await connects_from(to_removed, removed, server, 5.0));
    auto removed_cid = *server.state->get_inbound_cid();
    ASSERT_TRUE(co_await connects_from(to_kept, kept, server, 5.0));
    auto kept_cid = *server.state->get_inbound_cid();
    std::optional<tos::quic::QuicStreamID> sid;
    td::actor::send_lambda(server.server, [&, id = server.server.get()] {
      egress.set_blocked(true);
      auto& actor = id.get_actor_unsafe();
      actor.send_stream(removed_cid, tos::quic::StreamOptions{}, td::BufferSlice("removed"), true).ensure();
      sid = actor.send_stream(kept_cid, tos::quic::StreamOptions{}, td::BufferSlice("kept"), true).move_as_ok();
    });
    co_await poll_until([&] { return egress.take_batch().has_value(); }, 5.0, "a batch");
    co_await set_allowlist(server, 1, allow_only({"127.0.0.3"}));
    egress.set_blocked(false);
    // The client answers the end of a stream it did not open with its own, which completes it.
    co_await poll_until([&] { return server.state->has_closed_stream(*sid); }, 5.0, "the stream that waited");
    co_return td::Unit{};
  });
}

// Remembers the log lines with a given text, while it stands and at whatever level they have. Created
// and destroyed while no server runs.
class LinesWith final : public td::LogInterface {
 public:
  explicit LinesWith(std::string text)
      : text_(std::move(text)), previous_(td::log_interface), verbosity_(GET_VERBOSITY_LEVEL()) {
    td::log_interface = this;
    SET_VERBOSITY_LEVEL(verbosity_DEBUG);
  }
  ~LinesWith() override {
    SET_VERBOSITY_LEVEL(verbosity_);
    td::log_interface = previous_;
  }
  void append(td::CSlice line, int level) override {
    if (line.str().find(text_) != std::string::npos) {
      std::lock_guard guard(mutex_);
      lines_.emplace_back(level, line.str());
    } else if (level <= verbosity_INFO) {
      previous_->append(line, level);
    }
  }
  std::vector<std::pair<int, std::string>> lines() {
    std::lock_guard guard(mutex_);
    return lines_;
  }

 private:
  std::string text_;
  td::LogInterface* previous_;
  int verbosity_;
  std::mutex mutex_;
  std::vector<std::pair<int, std::string>> lines_;
};

// The server looks into some of its batches to log them. Even those say nothing about datagrams from
// outside the list, so nothing has parsed them.
TEST(QuicIpAllowlist, UnlistedDatagramsAreNotParsedForTheLog) {
  LinesWith log("recvmmsg batch=");
  run_raw_quic_test([&log](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto server = co_await t.create_endpoint(with_allowlist(quic_test_options(), allow_only({})));
    int fd = bound_udp_socket("127.0.0.1", 0);
    // A long header, version 1, with two connection ids of eight bytes.
    std::string datagram =
        std::string("\xc0\x00\x00\x00\x01\x08", 6) + std::string(8, 'd') + "\x08" + std::string(8, 's');
    datagram.resize(1200, '\0');
    ASSERT_TRUE(tos::quic::VersionCid::from_datagram(datagram).is_ok());
    // One batch in 16,384 is logged, and a batch holds at most 16 datagrams.
    for (int i = 0; i < 1000000 && log.lines().empty(); i++) {
      send_datagram(fd, server.port, datagram);
      if (i % 100 == 99) {
        co_await td::actor::coro_sleep(td::Timestamp::in(0.0005));
      }
    }
    ::close(fd);
    auto lines = log.lines();
    ASSERT_TRUE(!lines.empty() && lines[0].second.find(" conns=0 ") != std::string::npos);
    co_return td::Unit{};
  });
}

// A connection is judged both by where its peer is now and by where it connected from: one that moved
// from a listed address to another closes when either of them leaves the list.
void check_moved_connection(std::string still_listed) {
  run_raw_quic_test([still_listed](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto server =
        co_await t.create_endpoint(with_allowlist(quic_test_options(), allow_only({"127.0.0.2", "127.0.0.3"})));
    auto relay = std::make_unique<MovingRelay>(server.port, "127.0.0.2", "127.0.0.3");
    auto client = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE((co_await dial(client, "127.0.0.1", relay->port())).is_ok());
    co_await poll_until([&] { return server.state->get_inbound_cid().has_value(); }, 5.0, "handshake by the relay");

    // A stream that completes after the move has been answered to the new address.
    relay->move();
    for (char byte : {'a', 'b', 'c'}) {
      auto sid = co_await t.send_and_fin_stream(client, *client.state->get_outbound_cid(), byte);
      co_await poll_until([&] { return client.state->has_closed_stream(sid); }, 5.0, "a stream after the move");
    }
    ASSERT_EQ(1u, co_await connection_count(server));

    co_await set_allowlist(server, 1, allow_only({still_listed}));
    ASSERT_EQ(0u, co_await connection_count(server));
    co_return td::Unit{};
  });
}

TEST(QuicIpAllowlist, AMovedConnectionIsClosedWithItsNewAddress) {
  check_moved_connection("127.0.0.2");
}

TEST(QuicIpAllowlist, AMovedConnectionIsClosedWithItsFirstAddress) {
  check_moved_connection("127.0.0.3");
}

// A peer that moves to an address outside the list is cut off there, whatever it sends.
TEST(QuicIpAllowlist, AConnectionCannotMoveToAnUnlistedAddress) {
  run_raw_quic_test([](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
    auto server = co_await t.create_endpoint(with_allowlist(quic_test_options(), allow_only({"127.0.0.2"})));
    auto relay = std::make_unique<MovingRelay>(server.port, "127.0.0.2", "127.0.0.3");
    auto client = co_await t.create_endpoint(quic_test_options());
    ASSERT_TRUE((co_await dial(client, "127.0.0.1", relay->port())).is_ok());
    co_await poll_until([&] { return server.state->get_inbound_cid().has_value(); }, 5.0, "handshake by the relay");
    auto sid = co_await t.send_and_fin_stream(client, *client.state->get_outbound_cid(), 'a');
    co_await poll_until([&] { return client.state->has_closed_stream(sid); }, 5.0, "a stream before the move");

    relay->move();
    sid = co_await t.send_and_fin_stream(client, *client.state->get_outbound_cid(), 'b');
    co_await td::actor::coro_sleep(td::Timestamp::in(1.0));
    ASSERT_TRUE(!client.state->has_closed_stream(sid));
    co_return td::Unit{};
  });
}

TEST(QuicIpAllowlist, SenderWaitsForEveryServer) {
  run_test([](TestRunner&) -> td::actor::Task<td::Unit> {
    auto sender = td::actor::create_actor<tos::quic::QuicSenderTest>("quic-allowlist-confirmations");
    co_await td::actor::ask(sender, &tos::quic::QuicSenderTest::allowlist_confirmations);
    co_return td::Unit{};
  });
}

td::actor::Task<bool> connected(TestNode& from, TestNode& to) {
  co_return co_await td::actor::ask(from.quic_sender, &tos::quic::QuicSender::get_conn_ip_str, from.id, to.id) !=
      "undefined";
}

td::actor::Task<td::Unit> wait_disconnected(TestNode& from, TestNode& to) {
  auto deadline = td::Timestamp::in(3.0);
  while (co_await connected(from, to)) {
    ASSERT_TRUE(!deadline.is_in_past());
    co_await td::actor::coro_sleep(td::Timestamp::in(0.01));
  }
  co_return td::Unit{};
}

// Gives `node` a second local id on a port of its own, so its sender creates another QUIC server.
td::actor::Task<TestNode> add_second_id(TestNode& node) {
  TestNode second;
  second.port = next_port();
  second.key = make_key(second.port);
  auto full = tos::adnl::AdnlNodeIdFull{second.key.compute_public_key()};
  second.id = full.compute_short_id();
  co_await td::actor::ask(node.keyring, &tos::keyring::Keyring::add_key, second.key, true);
  td::actor::send_closure(node.adnl, &tos::adnl::Adnl::add_id, full, make_addr_list(second.ip, second.port),
                          td::uint8(0));
  td::actor::send_closure(node.adnl, &tos::adnl::Adnl::subscribe, second.id, "Q", std::make_unique<EchoCallback>());
  td::actor::send_closure(node.quic_sender, &tos::quic::QuicSender::add_id, second.id);
  co_return second;
}

// The sender applies its allowlist to the servers it has and to those it creates later, and new
// server options leave it in force. A node drops the list, or gets an address back, without a restart.
TEST(QuicIpAllowlist, SenderAppliesItToEveryServer) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("list-a", next_port());
    auto b = co_await t.create_node("list-b", next_port());
    t.add_peer(a, b);
    t.add_peer(b, a);
    ASSERT_EQ((co_await t.send_query(a, b, "open")).as_slice(), td::Slice("Qopen"));
    ASSERT_TRUE(co_await connected(b, a));

    // The dialling side: its connection goes, a new dial fails at once, and the address comes back.
    co_await set_allowlist(a, 1, allow_only({}));
    co_await wait_disconnected(a, b);
    td::Timer timer;
    auto refused = co_await t.send_query_ex(a, b, "refused", 10.0, 1024).wrap();
    ASSERT_TRUE(refused.is_error());
    ASSERT_TRUE(td::ends_with(refused.error().message(), tos::quic::kQuicOutsideAllowlist));
    ASSERT_TRUE(timer.elapsed() < 5.0);
    co_await set_allowlist(a, 2, allow_only({"127.0.0.1"}));
    ASSERT_EQ((co_await t.send_query(a, b, "back")).as_slice(), td::Slice("Qback"));

    // The accepting side: its existing connection goes too.
    co_await set_allowlist(b, 1, allow_only({}));
    co_await wait_disconnected(b, a);

    // A server created now, after the options were replaced, has the list as well.
    co_await td::actor::ask(b.quic_sender, &tos::quic::QuicSender::set_quic_options, quic_test_options());
    auto second = co_await add_second_id(b);
    t.add_peer(a, second);
    auto shut_out = co_await t.send_query_ex(a, second, "shut out", 2.0, 1024).wrap();
    ASSERT_TRUE(shut_out.is_error());
    auto status = co_await td::actor::ask(b.quic_sender, &tos::quic::QuicSender::get_allowlist_status);
    ASSERT_EQ(2u, status.size());
    ASSERT_EQ(1u, status[0].confirmed_generation);
    ASSERT_EQ(1u, status[1].confirmed_generation);

    co_await set_allowlist(b, 2, Allowlist{});
    auto resumed = co_await t.send_query_ex(a, second, "resumed", 20.0, 1024);
    ASSERT_EQ(resumed.as_slice(), td::Slice("Qresumed"));
    co_return td::Unit{};
  });
}

// This node ends a connection itself while a query on it is open. That is no silent peer: the query fails at
// once, and not as a timeout.
td::actor::Task<td::Unit> expect_own_close_is_no_timeout(TestRunner& t, std::string name,
                                                         std::function<td::actor::Task<td::Unit>(TestNode&)> close) {
  auto a = co_await t.create_node(name + "-a", next_port());
  auto b = co_await t.create_node(name + "-b", next_port());
  t.add_peer(a, b);
  t.add_peer(b, a);
  t.set_slow_echo(b, 5.0);
  ASSERT_EQ((co_await t.send_query(a, b, "open")).as_slice(), td::Slice("Qopen"));
  auto pending = t.send_slow_query_ex(a, b, "slow", 50.0, 1024).start_immediate();
  co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
  ASSERT_TRUE(!pending.await_ready());
  td::Timer timer;
  co_await close(a);
  auto result = co_await std::move(pending).wrap();
  ASSERT_TRUE(result.is_error());
  ASSERT_TRUE(result.error().code() != tos::ErrorCode::timeout);
  ASSERT_TRUE(timer.elapsed() < 3.0);
  co_return td::Unit{};
}

TEST(QuicIpAllowlist, AnAddressNoLongerListedIsNoResponseTimeout) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    co_await expect_own_close_is_no_timeout(t, "own-close-list", [](TestNode& node) -> td::actor::Task<td::Unit> {
      co_await set_allowlist(node, 1, allow_only({}));
      co_return td::Unit{};
    });
    co_return td::Unit{};
  });
}

TEST(QuicSender, ResponseTimeoutNotForAStoppedSender) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    co_await expect_own_close_is_no_timeout(t, "own-close-stop", [](TestNode& node) -> td::actor::Task<td::Unit> {
      node.quic_sender.reset();
      co_return td::Unit{};
    });
    co_return td::Unit{};
  });
}

// A confirmation that got lost comes with the next request of the same generation: a server confirms
// what it has already done.
TEST(QuicIpAllowlist, ALostConfirmationIsRepeated) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("lost-a", next_port());
    co_await wait_local_id_registered(t, a, "lost-peer");
    co_await set_allowlist(a, 1, allow_only({}));
    td::actor::send_lambda(a.quic_sender,
                           [&] { tos::quic::QuicSenderTest::forget_confirmations(a.quic_sender.get_actor_unsafe()); });
    co_await set_allowlist(a, 1, allow_only({}));
    auto status = co_await td::actor::ask(a.quic_sender, &tos::quic::QuicSender::get_allowlist_status);
    ASSERT_EQ(1u, status.size());
    ASSERT_EQ(1u, status[0].confirmed_generation);
    co_return td::Unit{};
  });
}

// Holds the answer the sender needs before it can create a server for a local id.
class HeldSelfNodeTable final : public tos::adnl::AdnlPeerTableImpl {
 public:
  using AdnlPeerTableImpl::AdnlPeerTableImpl;
  void get_self_node(tos::adnl::AdnlNodeIdShort id, td::Promise<tos::adnl::AdnlNode> promise) override {
    AdnlPeerTableImpl::get_self_node(id, [this, promise = std::move(promise)](auto result) mutable {
      held_.emplace_back(std::move(promise), std::move(result));
    });
  }
  void release() {
    for (auto& [promise, result] : std::exchange(held_, {})) {
      promise.set_result(std::move(result));
    }
  }
  td::Result<size_t> held() {
    return held_.size();
  }

 private:
  std::vector<std::pair<td::Promise<tos::adnl::AdnlNode>, td::Result<tos::adnl::AdnlNode>>> held_;
};

// The list changes between the start of a server's creation and its end. The server must open with the
// list in force at its end, not with the one from its start.
TEST(QuicIpAllowlist, AServerCreatedDuringTheChangeHasTheNewList) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto client = co_await t.create_node("held-client", next_port());
    TestNode node;
    node.port = next_port();
    node.key = make_key(node.port);
    auto full = tos::adnl::AdnlNodeIdFull{node.key.compute_public_key()};
    node.id = full.compute_short_id();
    auto db = g_config.db_root + "-adnl/held";
    td::mkdir(db).ensure();
    node.keyring = tos::keyring::Keyring::create(db);
    co_await td::actor::ask(node.keyring, &tos::keyring::Keyring::add_key, node.key, true);
    auto table = td::actor::create_actor<HeldSelfNodeTable>("held-table", db, node.keyring.get());
    td::actor::send_closure(table, &tos::adnl::Adnl::add_id, full, make_addr_list(node.ip, node.port), td::uint8(0));
    td::actor::send_closure(table, &tos::adnl::Adnl::subscribe, node.id, "Q", std::make_unique<EchoCallback>());
    node.quic_sender = td::actor::create_actor<tos::quic::QuicSender>(
        "quic-held", td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(table.get()), node.keyring.get(),
        quic_test_options());
    td::actor::send_closure(node.quic_sender, &tos::quic::QuicSender::add_id, node.id);
    while (co_await td::actor::ask(table, &HeldSelfNodeTable::held) == 0) {
      co_await td::actor::coro_sleep(td::Timestamp::in(0.01));
    }

    co_await set_allowlist(node, 1, allow_only({}));
    td::actor::send_closure(table, &HeldSelfNodeTable::release);
    std::vector<tos::quic::QuicSender::ServerAllowlistStatus> status;
    auto deadline = td::Timestamp::in(5.0);
    while (status.empty()) {
      ASSERT_TRUE(!deadline.is_in_past());
      co_await td::actor::coro_sleep(td::Timestamp::in(0.01));
      status = co_await td::actor::ask(node.quic_sender, &tos::quic::QuicSender::get_allowlist_status);
    }
    ASSERT_EQ(1u, status[0].confirmed_generation);
    t.add_peer(client, node);
    ASSERT_TRUE((co_await t.send_query_ex(client, node, "early", 2.0, 1024).wrap()).is_error());
    co_await set_allowlist(node, 2, Allowlist{});
    ASSERT_EQ((co_await t.send_query_ex(client, node, "late", 20.0, 1024)).as_slice(), td::Slice("Qlate"));
    co_return td::Unit{};
  });
}

// What the allowlist refuses says nothing about the peer: neither dials it refuses nor one it cuts
// short arm the backoff, and dropping the list ends the backoffs of the time before.
TEST(QuicIpAllowlist, RefusedDialsAreNotBackedOff) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("refused-a", next_port());
    auto b = co_await t.create_node("refused-b", next_port());
    t.add_peer(a, b);
    ASSERT_EQ((co_await t.send_query(a, b, "open")).as_slice(), td::Slice("Qopen"));

    // Nobody answers on this socket, so a dial to it stays in its handshake.
    TestNode silent;
    silent.port = next_port();
    silent.key = make_key(silent.port);
    silent.id = tos::adnl::AdnlNodeIdShort{silent.key.compute_public_key().compute_short_id()};
    int silent_fd = bound_udp_socket("127.0.0.1", silent.port + kQuicPortOffset);
    t.add_peer(a, silent);
    auto cut_short = t.send_query_ex(a, silent, "cut", 30.0, 1024).start_immediate();
    co_await td::actor::coro_sleep(td::Timestamp::in(0.5));

    co_await set_allowlist(a, 1, allow_only({}));
    ASSERT_TRUE((co_await std::move(cut_short).wrap()).is_error());
    for (int i = 0; i < 10; i++) {
      auto refused = co_await t.send_query_ex(a, b, "refused", 10.0, 1024).wrap();
      ASSERT_TRUE(refused.is_error());
      ASSERT_TRUE(td::ends_with(refused.error().message(), tos::quic::kQuicOutsideAllowlist));
    }
    ASSERT_EQ(0u, co_await dial_backoffs(a));

    td::actor::send_lambda(
        a.quic_sender, [&] { tos::quic::QuicSenderTest::arm_backoff(a.quic_sender.get_actor_unsafe(), {a.id, b.id}); });
    ASSERT_EQ(1u, co_await dial_backoffs(a));
    co_await set_allowlist(a, 2, Allowlist{});
    ASSERT_EQ(0u, co_await dial_backoffs(a));
    ASSERT_EQ((co_await t.send_query(a, b, "again")).as_slice(), td::Slice("Qagain"));
    ::close(silent_fd);
    co_return td::Unit{};
  });
}

// Every query and message to a peer outside the list is refused, so none of them is worth a warning.
TEST(QuicIpAllowlist, RefusedDialsAreNoWarnings) {
  LinesWith log(tos::quic::kQuicOutsideAllowlist);
  run_test([&log](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("quiet-a", next_port());
    auto b = co_await t.create_node("quiet-b", next_port());
    t.add_peer(a, b);
    ASSERT_EQ((co_await t.send_query(a, b, "open")).as_slice(), td::Slice("Qopen"));
    co_await set_allowlist(a, 1, allow_only({}));
    ASSERT_TRUE((co_await t.send_query_ex(a, b, "refused", 10.0, 1024).wrap()).is_error());
    td::actor::send_closure(a.quic_sender, &tos::quic::QuicSender::send_message, a.id, b.id, td::BufferSlice("News"));
    // One line for the dial of the query, one for that of the message, and one for the message.
    co_await poll_until([&] { return log.lines().size() >= 3; }, 5.0, "the lines about both");
    for (const auto& [level, _] : log.lines()) {
      // Not with the line itself, which `log` would keep instead of failing the test.
      ASSERT_TRUE(level > verbosity_WARNING);
    }
    co_return td::Unit{};
  });
}

// Remembers the lines that report dropped datagrams.
class DroppedDatagramLog final : public td::LogInterface {
 public:
  DroppedDatagramLog() : previous_(td::log_interface) {
    td::log_interface = this;
  }
  ~DroppedDatagramLog() override {
    td::log_interface = previous_;
  }
  void append(td::CSlice line, int level) override {
    constexpr td::Slice prefix = "dropped ";
    if (auto text = line.str(); text.find("outside the allowlist") != std::string::npos) {
      auto at = text.find(prefix.str());
      CHECK(at != std::string::npos);
      dropped += std::stoull(text.substr(at + prefix.size()));
      lines++;
    }
    previous_->append(line, level);
  }
  std::atomic<size_t> lines{0};
  std::atomic<size_t> dropped{0};

 private:
  td::LogInterface* previous_;
};

// Strangers cannot fill the log: a minute of their datagrams is one line.
TEST(QuicIpAllowlist, DroppedDatagramsAreLoggedOncePerMinute) {
  // Installed while no server runs.
  DroppedDatagramLog log;
  run_raw_quic_test(
      [&log](RawQuicTestRunner& t) -> td::actor::Task<td::Unit> {
        auto server = co_await t.create_endpoint(with_allowlist(quic_test_options(), allow_only({})));
        int fd = bound_udp_socket("127.0.0.1", 0);
        std::string datagram(64, 'x');
        for (int i = 0; i < 100000; i++) {
          send_datagram(fd, server.port, datagram);
          if (i % 100 == 99) {
            // Lets the server empty its socket, so that few datagrams are lost before it sees them.
            co_await td::actor::coro_sleep(td::Timestamp::in(0.0005));
          }
        }
        co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
        ASSERT_EQ(1u, log.lines.load());
        jump_time_by(61.0);
        co_await poll_until([&] { return log.lines.load() == 2; }, 5.0, "the second report");
        LOG(INFO) << "the server dropped " << log.dropped.load() << " datagrams";
        ASSERT_TRUE(log.dropped.load() > 50000);
        ::close(fd);
        co_return td::Unit{};
      },
      200.0);
}

// A UDP socket where nobody answers. It remembers that somebody dialled it.
class DeadEnd {
 public:
  explicit DeadEnd(int port) : port_(port), fd_(bound_udp_socket("127.0.0.1", port)) {
    CHECK(::fcntl(fd_, F_SETFL, O_NONBLOCK) == 0);
  }
  ~DeadEnd() {
    ::close(fd_);
  }
  DeadEnd(const DeadEnd&) = delete;
  DeadEnd& operator=(const DeadEnd&) = delete;

  // The datagrams that came since the last call.
  size_t datagrams() {
    size_t count = 0;
    char buffer[2048];
    while (::recv(fd_, buffer, sizeof(buffer), 0) >= 0) {
      count++;
    }
    return count;
  }
  td::IPAddress address() const {
    td::IPAddress result;
    result.init_ipv4_port("127.0.0.1", port_).ensure();
    return result;
  }
  int port() const {
    return port_;
  }

 private:
  int port_;
  int fd_;
};

td::IPAddress quic_address(const TestNode& node) {
  td::IPAddress result;
  result.init_ipv4_port(node.ip, node.port + kQuicPortOffset).ensure();
  return result;
}

using QuicAddresses = std::map<tos::adnl::AdnlNodeIdShort, td::IPAddress>;
using EndpointSource = tos::adnl::QuicEndpointSource;

td::actor::ActorId<tos::adnl::AdnlPeerTable> peer_table(const TestNode& node) {
  return td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(node.adnl.get());
}

td::actor::Task<td::Unit> set_endpoints(TestNode& node, EndpointSource source, td::uint64 generation,
                                        QuicAddresses all) {
  co_return co_await td::actor::ask(peer_table(node), &tos::adnl::AdnlPeerTable::set_quic_endpoints, source, generation,
                                    std::move(all));
}

td::actor::Task<td::Unit> allow_search(TestNode& node, td::uint64 generation, bool allowed) {
  co_return co_await td::actor::ask(peer_table(node), &tos::adnl::AdnlPeerTable::set_quic_search_allowed, generation,
                                    allowed);
}

// A dial that nobody answers ends after 5 seconds. Waits for its first datagram, then skips the rest.
td::actor::Task<td::Unit> expect_dial_and_skip(DeadEnd& expected, const std::vector<DeadEnd*>& others) {
  co_await poll_until([&] { return expected.datagrams() > 0; }, 10.0, "a dial of the next address");
  for (auto* other : others) {
    if (other != &expected) {
      ASSERT_EQ(0u, other->datagrams());
    }
  }
  jump_time_by(5.1);
  co_return td::Unit{};
}

// Drops the connection between two nodes on both sides, as a restart of the path would.
td::actor::Task<td::Unit> drop_connection(TestNode& from, TestNode& to) {
  for (auto [node, path] : {std::pair{&from, std::pair{from.id, to.id}}, std::pair{&to, std::pair{to.id, from.id}}}) {
    td::actor::send_lambda(node->quic_sender, [node = node, path = path] {
      tos::quic::QuicSenderTest::close_path(node->quic_sender.get_actor_unsafe(), path);
    });
  }
  co_await wait_disconnected(from, to);
  co_await wait_disconnected(to, from);
  co_return td::Unit{};
}

// A node with a scripted DHT.
struct DhtNode {
  TestNode node;
  std::shared_ptr<tos::test::ScriptedDht::State> dht = std::make_shared<tos::test::ScriptedDht::State>();
  td::actor::ActorOwn<tos::test::ScriptedDht> dht_actor;

  void publish(const TestNode& peer, int adnl_port) {
    dht->put({tos::adnl::AdnlNodeIdFull{peer.key.compute_public_key()}, make_addr_list("127.0.0.1", adnl_port)});
  }
};

td::actor::Task<DhtNode> create_dht_node(TestRunner& t, std::string name) {
  DhtNode result;
  result.node = co_await t.create_node(name, next_free_port());
  result.dht_actor = td::actor::create_actor<tos::test::ScriptedDht>("scripted-dht", result.dht);
  td::actor::send_closure(result.node.adnl, &tos::adnl::Adnl::register_dht_node, result.dht_actor.get());
  co_await wait_local_id_registered(t, result.node, name + "-ready");
  co_return std::move(result);
}

// Every known address of the peer is dead, and only the DHT has the new one. The dial tries the known
// ones in order, then looks the peer up again and dials what it finds, all in one round.
TEST(QuicDial, CandidatesInOrderThenTheForcedSearch) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await create_dht_node(t, "order-a");
    auto b = co_await t.create_node("order-b", next_free_port());
    DeadEnd previous(next_free_port()), registry(next_free_port()), custom(next_free_port());
    int cached_adnl_port = next_free_port();
    DeadEnd cached(cached_adnl_port + kQuicPortOffset);
    std::vector<DeadEnd*> all{&previous, &registry, &custom, &cached};
    a.node.received_messages->clear();
    t.add_peer(a.node, [&] {
      TestNode old;
      old.key = b.key;
      old.port = cached_adnl_port;
      return old;
    }());
    a.publish(b, b.port);
    co_await set_endpoints(a.node, EndpointSource::registry, 1, {{b.id, previous.address()}});
    co_await set_endpoints(a.node, EndpointSource::registry, 2, {{b.id, registry.address()}});
    co_await set_endpoints(a.node, EndpointSource::custom, 1, {{b.id, custom.address()}});
    auto lookups = a.dht->lookups_of(b.id);

    auto query = t.send_query_ex(a.node, b, "found", 100.0, 1024).start_immediate();
    for (auto* expected : {&registry, &custom, &previous, &cached}) {
      ASSERT_EQ(lookups, a.dht->lookups_of(b.id));
      co_await expect_dial_and_skip(*expected, all);
    }
    ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Qfound"));
    ASSERT_EQ(lookups + 1, a.dht->lookups_of(b.id));
    co_return td::Unit{};
  });
}

// While searching is off, neither the DHT nor what the node remembers of the peer is used.
TEST(QuicDial, NoSearchWhileItIsOff) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await create_dht_node(t, "nosearch-a");
    auto b = co_await t.create_node("nosearch-b", next_free_port());
    t.add_peer(a.node, b);
    a.publish(b, b.port);
    auto lookups = a.dht->total_lookups();
    co_await allow_search(a.node, 1, false);
    td::Timer timer;
    auto refused = co_await t.send_query_ex(a.node, b, "off", 10.0, 1024).wrap();
    ASSERT_TRUE(refused.is_error());
    ASSERT_TRUE(td::ends_with(refused.error().message(), tos::quic::kNoConfiguredEndpoint));
    ASSERT_TRUE(timer.elapsed() < 3.0);
    ASSERT_EQ(0u, co_await dial_backoffs(a.node));
    ASSERT_TRUE(!co_await connected(b, a.node));
    ASSERT_EQ(lookups, a.dht->total_lookups());

    // A stated address works meanwhile, and a dead one starts no search.
    co_await set_endpoints(a.node, EndpointSource::custom, 1, {{b.id, quic_address(b)}});
    ASSERT_EQ((co_await t.send_query_ex(a.node, b, "stated", 10.0, 1024)).as_slice(), td::Slice("Qstated"));
    co_await drop_connection(a.node, b);
    DeadEnd dead(next_free_port());
    co_await set_endpoints(a.node, EndpointSource::custom, 2, {});
    co_await set_endpoints(a.node, EndpointSource::custom, 3, {{b.id, dead.address()}});
    auto query = t.send_query_ex(a.node, b, "dead", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(dead, {});
    ASSERT_TRUE((co_await std::move(query).wrap()).is_error());
    ASSERT_EQ(lookups, a.dht->total_lookups());

    co_await allow_search(a.node, 2, true);
    jump_time_by(2.0);
    dead.datagrams();
    auto searched = t.send_query_ex(a.node, b, "on", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(dead, {});
    ASSERT_EQ((co_await std::move(searched)).as_slice(), td::Slice("Qon"));

    // An address that the search gave is not dialled either once searching is off again.
    co_await allow_search(a.node, 3, false);
    co_await drop_connection(a.node, b);
    dead.datagrams();
    auto stated_only = t.send_query_ex(a.node, b, "off again", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(dead, {});
    ASSERT_TRUE((co_await std::move(stated_only).wrap()).is_error());
    co_return td::Unit{};
  });
}

// The error is the one that a round without a search ends with: that of the last dial, or, if there was
// none, that nobody states an address.
td::actor::Task<td::Unit> expect_no_search_error(td::actor::StartedTask<td::BufferSlice> query, bool dialled) {
  auto result = co_await std::move(query).wrap();
  ASSERT_TRUE(result.is_error());
  ASSERT_EQ(!dialled, td::ends_with(result.error().message(), tos::quic::kNoConfiguredEndpoint));
  ASSERT_TRUE(result.error().message().str().find("not allowed") == std::string::npos);
  co_return td::Unit{};
}

// Searching is switched off while a stated address is dialled. The round ends with that dial: the DHT is
// not asked, and an address the node remembers is not dialled.
TEST(QuicDial, SearchSwitchedOffDuringTheHandshake) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    for (bool remembered : {false, true}) {
      std::string name = remembered ? "off-dial-remembered" : "off-dial";
      auto a = co_await create_dht_node(t, name + "-a");
      auto b = co_await t.create_node(name + "-b", next_free_port());
      if (remembered) {
        t.add_peer(a.node, b);
      }
      a.publish(b, b.port);
      DeadEnd dead(next_free_port());
      co_await set_endpoints(a.node, EndpointSource::registry, 1, {{b.id, dead.address()}});
      auto lookups = a.dht->total_lookups();
      auto query = t.send_query_ex(a.node, b, "dial", 100.0, 1024).start_immediate();
      co_await poll_until([&] { return dead.datagrams() > 0; }, 10.0, "a dial of the stated address");
      co_await allow_search(a.node, 1, false);
      jump_time_by(5.1);
      co_await expect_no_search_error(std::move(query), true);
      ASSERT_EQ(lookups, a.dht->total_lookups());
      ASSERT_TRUE(!co_await connected(b, a.node));
    }
    co_return td::Unit{};
  });
}

// Searching is switched off while the DHT looks for the peer, whose stated address is dead or missing.
// What the DHT answers is dialled only if a statement names it by then.
TEST(QuicDial, SearchSwitchedOffDuringTheLookup) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    int round = 0;
    for (auto [has_stated, stated_later] : {std::pair{true, false}, {false, false}, {true, true}}) {
      auto name = "off-lookup-" + std::to_string(++round);
      auto a = co_await create_dht_node(t, name + "-a");
      auto b = co_await t.create_node(name + "-b", next_free_port());
      a.publish(b, b.port);
      a.dht->set_hold(true);
      DeadEnd dead(next_free_port());
      if (has_stated) {
        co_await set_endpoints(a.node, EndpointSource::registry, 1, {{b.id, dead.address()}});
      }
      auto lookups = a.dht->lookups_of(b.id);
      auto query = t.send_query_ex(a.node, b, "look", 100.0, 1024).start_immediate();
      if (has_stated) {
        co_await expect_dial_and_skip(dead, {});
      }
      co_await poll_until([&] { return a.dht->lookups_of(b.id) > lookups; }, 10.0, "the lookup");
      if (stated_later) {
        co_await set_endpoints(a.node, EndpointSource::custom, 1, {{b.id, quic_address(b)}});
      }
      co_await allow_search(a.node, 1, false);
      a.dht->set_hold(false);
      if (stated_later) {
        ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Qlook"));
      } else {
        co_await expect_no_search_error(std::move(query), has_stated);
        ASSERT_TRUE(!co_await connected(b, a.node));
      }
    }
    co_return td::Unit{};
  });
}

// The same during the last search of a round, after every known address has failed.
TEST(QuicDial, SearchSwitchedOffDuringTheForcedSearch) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await create_dht_node(t, "off-search-a");
    auto b = co_await t.create_node("off-search-b", next_free_port());
    TestNode old;
    old.key = b.key;
    old.port = next_free_port();
    DeadEnd remembered(old.port + kQuicPortOffset);
    t.add_peer(a.node, old);
    a.publish(b, b.port);
    a.dht->set_hold(true);
    auto lookups = a.dht->lookups_of(b.id);
    auto query = t.send_query_ex(a.node, b, "last", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(remembered, {});
    co_await poll_until([&] { return a.dht->lookups_of(b.id) > lookups; }, 10.0, "the forced search");
    co_await allow_search(a.node, 1, false);
    a.dht->set_hold(false);
    co_await expect_no_search_error(std::move(query), true);
    ASSERT_TRUE(!co_await connected(b, a.node));
    co_return td::Unit{};
  });
}

// A node knows one address of a peer, where nobody answers, and its DHT answers only when the test says so.
struct SilentSearch {
  DhtNode a;
  TestNode b;
  std::unique_ptr<DeadEnd> dead;
};

td::actor::Task<SilentSearch> create_silent_search(TestRunner& t, std::string name, bool stated = false) {
  SilentSearch result;
  result.a = co_await create_dht_node(t, name + "-a");
  result.b.port = next_free_port();
  result.b.key = make_key(result.b.port);
  result.b.id = tos::adnl::AdnlNodeIdShort{result.b.key.compute_public_key().compute_short_id()};
  result.dead = std::make_unique<DeadEnd>(result.b.port + kQuicPortOffset);
  if (stated) {
    co_await set_endpoints(result.a.node, EndpointSource::registry, 1, {{result.b.id, result.dead->address()}});
  } else {
    t.add_peer(result.a.node, result.b);
  }
  result.a.dht->set_hold(true);
  co_return std::move(result);
}

// A peer was away while it was dialled, and the DHT does not answer. Its own connection shows that it is
// back, so what waits for it goes out at once and not with the end of the search. It makes no difference
// whether the dead address is a stated one or one the node remembers.
TEST(QuicDial, APeerThatReturnsDuringTheSearchIsDialledAtOnce) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    for (bool stated : {false, true}) {
      std::string name = stated ? "return-stated" : "return";
      auto net = co_await create_silent_search(t, name, stated);
      auto& a = net.a;
      auto query = t.send_query_ex(a.node, net.b, "waiting", 100.0, 1024).start_immediate();
      co_await expect_dial_and_skip(*net.dead, {});
      co_await poll_until([&] { return a.dht->lookups_of(net.b.id) == 1; }, 10.0, "the search");

      net.dead = nullptr;
      auto b = co_await t.create_node(name + "-b", net.b.port, net.b.key);
      t.add_peer(b, a.node);
      td::Timer timer;
      ASSERT_EQ((co_await t.send_query_ex(b, a.node, "back", 4.0, 1024)).as_slice(), td::Slice("Qback"));
      co_await poll_until([&] { return query.await_ready(); }, 3.0, "the waiting query");
      ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Qwaiting"));
      LOG(INFO) << "answered " << timer.elapsed() << " s after the peer dialled";
      a.dht->set_hold(false);
    }
    co_return td::Unit{};
  });
}

// The peer connects from elsewhere while its known address is still being dialled. That address gets one
// more dial, without a wait for the search, and what the search finds in the end is dialled as well.
TEST(QuicDial, APeerThatConnectsDuringTheHandshakeIsDialledOnceMore) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto net = co_await create_silent_search(t, "during");
    auto& a = net.a;
    auto b = co_await t.create_node("during-b", next_free_port(), net.b.key);
    t.add_peer(b, a.node);
    auto query = t.send_query_ex(a.node, b, "waiting", 100.0, 1024).start_immediate();
    co_await poll_until([&] { return net.dead->datagrams() > 0; }, 10.0, "the first dial");
    ASSERT_EQ((co_await t.send_query_ex(b, a.node, "here", 4.0, 1024)).as_slice(), td::Slice("Qhere"));
    net.dead->datagrams();
    jump_time_by(5.1);
    co_await expect_dial_and_skip(*net.dead, {});
    co_await td::actor::coro_sleep(td::Timestamp::in(0.5));
    ASSERT_EQ(0u, net.dead->datagrams());
    ASSERT_TRUE(!query.await_ready());
    a.publish(b, b.port);
    a.dht->set_hold(false);
    ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Qwaiting"));
    ASSERT_EQ(1u, a.dht->lookups_of(b.id));
    co_return td::Unit{};
  });
}

// Neither the peer nor the DHT answers. The round ends ten seconds after the search began, with the error
// of the dial. What the search finds later is still dialled in the next round.
TEST(QuicDial, ASilentSearchDoesNotHoldTheRound) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto net = co_await create_silent_search(t, "silent");
    auto& a = net.a;
    auto query = t.send_query_ex(a.node, net.b, "lost", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(*net.dead, {});
    co_await poll_until([&] { return a.dht->lookups_of(net.b.id) == 1; }, 10.0, "the search");
    jump_time_by(8.0);
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    ASSERT_TRUE(!query.await_ready());
    jump_time_by(2.0);
    co_await poll_until([&] { return query.await_ready(); }, 5.0, "the end of the round");
    auto lost = co_await std::move(query).wrap();
    ASSERT_TRUE(lost.is_error());
    ASSERT_TRUE(!backed_off(lost.error()));
    ASSERT_EQ(1u, co_await dial_backoffs(a.node));

    auto b = co_await t.create_node("silent-b", next_free_port(), net.b.key);
    a.publish(b, b.port);
    a.dht->set_hold(false);
    jump_time_by(1.1);
    net.dead->datagrams();
    auto next = t.send_query_ex(a.node, b, "found", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(*net.dead, {});
    ASSERT_EQ((co_await std::move(next)).as_slice(), td::Slice("Qfound"));
    ASSERT_EQ(1u, a.dht->lookups_of(b.id));
    co_return td::Unit{};
  });
}

// Searching is switched off while the first of two addresses is dialled again. The second one is only
// remembered, not stated, so it is not dialled any more.
TEST(QuicDial, SearchSwitchedOffWhileDiallingAgain) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto net = co_await create_silent_search(t, "off-again");
    auto& a = net.a;
    auto& remembered = *net.dead;
    DeadEnd stated(next_free_port());
    co_await set_endpoints(a.node, EndpointSource::registry, 1, {{net.b.id, stated.address()}});
    auto query = t.send_query_ex(a.node, net.b, "again", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(stated, {&remembered});
    co_await expect_dial_and_skip(remembered, {});
    co_await poll_until([&] { return a.dht->lookups_of(net.b.id) == 1; }, 10.0, "the search");
    stated.datagrams();
    remembered.datagrams();

    auto b = co_await t.create_node("off-again-b", next_free_port(), net.b.key);
    t.add_peer(b, a.node);
    ASSERT_EQ((co_await t.send_query_ex(b, a.node, "here", 4.0, 1024)).as_slice(), td::Slice("Qhere"));
    co_await poll_until([&] { return stated.datagrams() > 0; }, 10.0, "the second dial of the stated address");
    co_await allow_search(a.node, 1, false);
    jump_time_by(5.1);
    co_await expect_no_search_error(std::move(query), true);
    ASSERT_EQ(0u, remembered.datagrams());
    a.dht->set_hold(false);
    co_return td::Unit{};
  });
}

// The sender stops while a round waits for its search. The round ends with it, and so does the caller's wait.
TEST(QuicDial, ASearchEndsWithTheSender) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto net = co_await create_silent_search(t, "stop");
    auto& a = net.a;
    auto query = t.send_query_ex(a.node, net.b, "stopped", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(*net.dead, {});
    co_await poll_until([&] { return a.dht->lookups_of(net.b.id) == 1; }, 10.0, "the search");
    a.node.quic_sender.reset();
    co_await poll_until([&] { return query.await_ready(); }, 5.0, "the end of the wait");
    ASSERT_TRUE((co_await std::move(query).wrap()).is_error());
    a.dht->set_hold(false);
    co_return td::Unit{};
  });
}

// The DHT does not answer. The address stated now is dialled at once: nothing waits for a search first,
// whichever address worked before.
TEST(QuicDial, AStatedAddressDoesNotWaitForTheSearch) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await create_dht_node(t, "hanging-a");
    auto b = co_await t.create_node("hanging-b", next_free_port());
    MovingRelay relay(b.port + kQuicPortOffset, "127.0.0.1", "127.0.0.1");
    td::IPAddress old;
    old.init_ipv4_port("127.0.0.1", static_cast<td::uint16>(relay.port())).ensure();
    a.dht->set_hold(true);
    co_await set_endpoints(a.node, EndpointSource::registry, 1, {{b.id, old}});
    ASSERT_EQ((co_await t.send_query_ex(a.node, b, "old", 4.0, 1024)).as_slice(), td::Slice("Qold"));
    // Dropped first: a live connection would be replaced in the background.
    co_await drop_connection(a.node, b);
    co_await set_endpoints(a.node, EndpointSource::registry, 2, {});
    co_await set_endpoints(a.node, EndpointSource::registry, 3, {{b.id, quic_address(b)}});
    ASSERT_EQ((co_await t.send_query_ex(a.node, b, "now", 4.0, 1024)).as_slice(), td::Slice("Qnow"));
    a.dht->set_hold(false);
    co_return td::Unit{};
  });
}

// Nobody states an address. What the node knows of the peer changes after a connection to its old
// address, and the next dial goes to the new one only.
TEST(QuicDial, WithoutStatedAddressesTheKnownOneIsDialled) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("known-a", next_free_port());
    auto b = co_await t.create_node("known-b", next_free_port());
    co_await wait_local_id_registered(t, a, "known-ready");
    TestNode old;
    old.key = b.key;
    old.port = next_free_port();
    int old_quic_port = old.port + kQuicPortOffset;
    auto relay = std::make_unique<MovingRelay>(b.port + kQuicPortOffset, "127.0.0.1", "127.0.0.1", old_quic_port);
    t.add_peer(a, old);
    ASSERT_EQ((co_await t.send_query_ex(a, b, "old", 4.0, 1024)).as_slice(), td::Slice("Qold"));
    ASSERT_TRUE(relay->from_server() > 0);

    co_await drop_connection(a, b);
    relay = nullptr;
    DeadEnd dead(old_quic_port);
    // Address lists are told apart by the second they were made in.
    co_await td::actor::coro_sleep(td::Timestamp::in(1.1));
    t.add_peer(a, b);
    ASSERT_EQ((co_await t.send_query_ex(a, b, "new", 4.0, 1024)).as_slice(), td::Slice("Qnew"));
    ASSERT_EQ(0u, dead.datagrams());
    co_return td::Unit{};
  });
}

// A peer without a stated address is refused while searching is off, which is no more worth a warning
// than one outside the list.
TEST(QuicDial, NoStatedAddressIsNoWarning) {
  LinesWith log(tos::quic::kNoConfiguredEndpoint);
  run_test([&log](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("unstated-a", next_free_port());
    auto b = co_await t.create_node("unstated-b", next_free_port());
    co_await wait_local_id_registered(t, a, "unstated-ready");
    co_await allow_search(a, 1, false);
    ASSERT_TRUE((co_await t.send_query_ex(a, b, "refused", 10.0, 1024).wrap()).is_error());
    td::actor::send_closure(a.quic_sender, &tos::quic::QuicSender::send_message, a.id, b.id, td::BufferSlice("News"));
    // One line for the dial of the query, one for that of the message, and one for the message.
    co_await poll_until([&] { return log.lines().size() >= 3; }, 5.0, "the lines about both");
    for (const auto& [level, _] : log.lines()) {
      ASSERT_TRUE(level > verbosity_WARNING);
    }
    co_return td::Unit{};
  });
}

// Each caller gives up before one handshake can time out. The round goes on without them, so a later
// caller joins it further down the list instead of starting it again.
TEST(QuicDial, ImpatientCallersDoNotRestartTheRound) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("impatient-a", next_free_port());
    auto b = co_await t.create_node("impatient-b", next_free_port());
    co_await wait_local_id_registered(t, a, "impatient-ready");
    DeadEnd first(next_free_port()), second(next_free_port());
    t.add_peer(a, b);
    co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, first.address()}});
    co_await set_endpoints(a, EndpointSource::custom, 1, {{b.id, second.address()}});

    int failed = 0;
    while (true) {
      auto query = t.send_query_ex(a, b, "patience", 4.0, 1024).start_immediate();
      co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
      if (query.await_ready()) {
        ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Qpatience"));
        break;
      }
      jump_time_by(4.0);
      ASSERT_TRUE((co_await std::move(query).wrap()).is_error());
      ASSERT_TRUE(++failed <= 4);
    }
    ASSERT_TRUE(first.datagrams() > 0);
    ASSERT_TRUE(second.datagrams() > 0);
    ASSERT_EQ(0u, co_await dial_backoffs(a));
    co_return td::Unit{};
  });
}

// However many addresses fail, the round counts as one failure of the peer.
TEST(QuicDial, ADeadRoundIsOneFailure) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("round-a", next_free_port());
    co_await wait_local_id_registered(t, a, "round-ready");
    TestNode peer;
    peer.port = next_free_port();
    peer.key = make_key(peer.port);
    peer.id = tos::adnl::AdnlNodeIdShort{peer.key.compute_public_key().compute_short_id()};
    DeadEnd first(next_free_port()), second(next_free_port());
    co_await allow_search(a, 1, false);
    co_await set_endpoints(a, EndpointSource::registry, 1, {{peer.id, first.address()}});
    co_await set_endpoints(a, EndpointSource::custom, 1, {{peer.id, second.address()}});
    auto query = t.send_query_ex(a, peer, "dead", 100.0, 1024).start_immediate();
    co_await expect_dial_and_skip(first, {&first, &second});
    ASSERT_EQ(0u, co_await dial_backoffs(a));
    co_await expect_dial_and_skip(second, {&first, &second});
    ASSERT_TRUE((co_await std::move(query).wrap()).is_error());
    ASSERT_EQ(1u, co_await dial_backoffs(a));
    double delay = 0.0;
    td::actor::send_lambda(a.quic_sender, [&] {
      delay = tos::quic::QuicSenderTest::backoff_delay(a.quic_sender.get_actor_unsafe(), {a.id, peer.id});
    });
    co_await sender_barrier(a);
    ASSERT_EQ(quic_test_options().dial_backoff_initial, delay);
    co_return td::Unit{};
  });
}

// The registry states a wrong address for a peer that only the search reaches. The wrong one costs one
// attempt at each new connection, and the peer is reached all the same.
TEST(QuicDial, AWrongStatedAddressCostsOneAttempt) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await create_dht_node(t, "wrong-a");
    auto b = co_await t.create_node("wrong-b", next_free_port());
    a.publish(b, b.port);
    DeadEnd wrong(next_free_port());
    co_await set_endpoints(a.node, EndpointSource::registry, 1, {{b.id, wrong.address()}});
    for (int i = 0; i < 2; i++) {
      auto query = t.send_query_ex(a.node, b, "two", 100.0, 1024).start_immediate();
      co_await expect_dial_and_skip(wrong, {});
      ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Qtwo"));
      co_await drop_connection(a.node, b);
      wrong.datagrams();
    }
    co_return td::Unit{};
  });
}

using PathRecord = tos::quic::QuicSender::PathRecord;

td::actor::Task<PathRecord> path_record(TestNode& node, tos::adnl::AdnlNodeIdShort local,
                                        tos::adnl::AdnlNodeIdShort peer) {
  auto records = co_await td::actor::ask(node.quic_sender, &tos::quic::QuicSender::get_path_records, local,
                                         std::vector<tos::adnl::AdnlNodeIdShort>{peer});
  ASSERT_EQ(1u, records.size());
  ASSERT_TRUE(records[0].local == local && records[0].peer == peer);
  co_return std::move(records[0]);
}

// How many pairs of identities `node` keeps proofs of.
td::actor::Task<size_t> path_proofs(TestNode& node) {
  size_t result = 0;
  td::actor::send_lambda(node.quic_sender,
                         [&] { result = tos::quic::QuicSenderTest::path_proofs(node.quic_sender.get_actor_unsafe()); });
  co_await sender_barrier(node);
  co_return result;
}

td::actor::Task<std::string> outbound_address(TestNode& from, TestNode& to) {
  std::string result;
  td::actor::send_lambda(from.quic_sender, [&] {
    result = tos::quic::QuicSenderTest::outbound_address(from.quic_sender.get_actor_unsafe(), {from.id, to.id});
  });
  co_await sender_barrier(from);
  co_return result;
}

td::actor::Task<std::string> outbound_cid(TestNode& from, TestNode& to) {
  std::string result;
  td::actor::send_lambda(from.quic_sender, [&] {
    result = tos::quic::QuicSenderTest::outbound_cid(from.quic_sender.get_actor_unsafe(), {from.id, to.id});
  });
  co_await sender_barrier(from);
  co_return result;
}

td::actor::Task<td::Unit> wait_outbound_address(TestNode& from, TestNode& to, std::string expected) {
  auto deadline = td::Timestamp::in(10.0);
  while (co_await outbound_address(from, to) != expected) {
    ASSERT_TRUE(!deadline.is_in_past());
    co_await td::actor::coro_sleep(td::Timestamp::in(0.01));
  }
  co_return td::Unit{};
}

std::string address_str(const td::IPAddress& address) {
  return PSTRING() << address;
}

td::IPAddress loopback_address(const std::string& ip, int port) {
  td::IPAddress result;
  result.init_ipv4_port(ip, port).ensure();
  return result;
}

// The connections one of two nodes has with the other.
td::actor::Task<size_t> connections_between(TestNode& node, TestNode& a, TestNode& b) {
  auto stats = co_await td::actor::ask(node.quic_sender, &tos::quic::QuicSender::collect_stats);
  size_t result = 0;
  for (const auto& [path, entry] : stats.per_path) {
    if (path == std::pair{a.id, b.id} || path == std::pair{b.id, a.id}) {
      result += entry.server_stats.total_conns;
    }
  }
  co_return result;
}

// The peer's address changes while a connection to the old one is alive. The new address is dialled
// beside it, takes over once it works, and the old connection closes on both sides. A query the peer has
// not answered there fails, and asking again works.
TEST(QuicReplace, ALiveConnectionMovesToTheNewAddress) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("move-a", next_free_port());
    auto b = co_await t.create_node("move-b", next_free_port());
    t.set_never_respond(b);
    co_await wait_local_id_registered(t, a, "move-ready");
    co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, quic_address(b)}});
    ASSERT_EQ((co_await t.send_query_ex(a, b, "old", 20.0, 1024)).as_slice(), td::Slice("Qold"));
    auto unanswered = t.send_never_respond_query(a, b, "waits", 1000.0, 1024).start_immediate();
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
    ASSERT_TRUE(!unanswered.await_ready());

    // The same peer behind another port.
    MovingRelay relay(b.port + kQuicPortOffset, "127.0.0.1", "127.0.0.1");
    auto new_address = loopback_address("127.0.0.1", relay.port());
    co_await set_endpoints(a, EndpointSource::registry, 2, {{b.id, new_address}});
    co_await wait_outbound_address(a, b, address_str(new_address));
    ASSERT_TRUE((co_await std::move(unanswered).wrap()).is_error());
    for (int i = 0; i < 5; i++) {
      ASSERT_EQ((co_await t.send_query_ex(a, b, "new", 5.0, 1024)).as_slice(), td::Slice("Qnew"));
      co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
    }
    ASSERT_EQ(address_str(new_address), co_await outbound_address(a, b));
    auto record = co_await path_record(a, a.id, b.id);
    ASSERT_EQ(record.current_version, record.out->version);
    ASSERT_TRUE(record.out->remote == new_address);
    // One connection is left on each side.
    ASSERT_EQ(1u, co_await connections_between(a, a, b));
    ASSERT_EQ(1u, co_await connections_between(b, a, b));
    co_return td::Unit{};
  });
}

// The stated address changes back, or the peer leaves the table, after the peer has completed the
// handshake at the new address and before this node's sender has heard of it. The peer has only the new
// connection then, so that one is used, and replaced again if the statement names another address.
TEST(QuicReplace, AStatementThatChangesDuringTheHandshake) {
  for (bool leaves : {false, true}) {
    // The peer's side logs this once it has a new connection.
    LinesWith log("Create inbound ");
    run_test([leaves, &log](TestRunner& t) -> td::actor::Task<td::Unit> {
      auto a = co_await t.create_node("late-a", next_free_port());
      auto b = co_await t.create_node("late-b", next_free_port());
      co_await wait_local_id_registered(t, a, "late-ready");
      t.add_peer(b, a);
      co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, quic_address(b)}});
      ASSERT_EQ((co_await t.send_query_ex(a, b, "old", 20.0, 1024)).as_slice(), td::Slice("Qold"));
      auto old_cid = co_await outbound_cid(a, b);

      auto empty = std::make_unique<DeadEnd>(next_free_port());
      auto new_address = empty->address();
      co_await set_endpoints(a, EndpointSource::registry, 2, {{b.id, new_address}});
      co_await poll_until([&] { return empty->datagrams() > 0; }, 5.0, "the dial of the new address");
      co_await td::actor::coro_sleep(td::Timestamp::in(0.1));

      // The sender does nothing else while this runs, so it hears of the handshake after the change.
      std::unique_ptr<MovingRelay> relay;
      bool completed = false;
      tos::adnl::QuicEndpointMap changed;
      if (!leaves) {
        tos::adnl::QuicEndpointEntry entry;
        entry.current = {.address = quic_address(b), .version = 1000};
        changed[b.id].registry = entry;
      }
      td::actor::send_lambda(a.quic_sender, [&] {
        auto before = log.lines().size();
        empty = nullptr;
        relay =
            std::make_unique<MovingRelay>(b.port + kQuicPortOffset, "127.0.0.1", "127.0.0.1", new_address.get_port());
        td::Timer timer;
        while (log.lines().size() == before && timer.elapsed() < 4.0) {
          std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        completed = log.lines().size() > before;
        tos::quic::QuicSenderTest::change_endpoints(a.quic_sender.get_actor_unsafe(), std::move(changed));
      });
      co_await sender_barrier(a);
      ASSERT_TRUE(completed);
      co_await set_endpoints(a, EndpointSource::registry, 3,
                             leaves ? QuicAddresses{} : QuicAddresses{{b.id, quic_address(b)}});

      auto expected = address_str(leaves ? new_address : quic_address(b));
      auto deadline = td::Timestamp::in(5.0);
      while (co_await outbound_address(a, b) != expected || co_await outbound_cid(a, b) == old_cid) {
        ASSERT_TRUE(!deadline.is_in_past());
        co_await td::actor::coro_sleep(td::Timestamp::in(0.01));
      }
      ASSERT_EQ((co_await t.send_query_ex(a, b, "there", 4.0, 1024)).as_slice(), td::Slice("Qthere"));
      ASSERT_EQ((co_await t.send_query_ex(b, a, "back", 4.0, 1024)).as_slice(), td::Slice("Qback"));

      // It stays there while the statement stands still.
      auto cid = co_await outbound_cid(a, b);
      for (int i = 0; i < 3; i++) {
        jump_time_by(11.0);
        ASSERT_EQ((co_await t.send_query_ex(a, b, "still", 4.0, 1024)).as_slice(), td::Slice("Qstill"));
        ASSERT_EQ(cid, co_await outbound_cid(a, b));
      }
      ASSERT_EQ(1u, co_await connections_between(a, a, b));
      ASSERT_EQ(1u, co_await connections_between(b, a, b));
      if (!leaves) {
        auto record = co_await path_record(a, a.id, b.id);
        ASSERT_EQ(record.current_version, record.out->version);
        ASSERT_TRUE(record.out->remote == quic_address(b));
      }
      co_return td::Unit{};
    });
  }
}

// The old address is dead, so the peer cannot tell this node that the old connection is over. It closes
// here all the same as soon as the new one is up, and does not keep its queries until they time out.
TEST(QuicReplace, TheOldConnectionClosesWithoutThePeer) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("alone-a", next_free_port());
    auto b = co_await t.create_node("alone-b", next_free_port());
    t.set_never_respond(b);
    co_await wait_local_id_registered(t, a, "alone-ready");
    auto relay = std::make_unique<MovingRelay>(b.port + kQuicPortOffset, "127.0.0.1", "127.0.0.1");
    co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, loopback_address("127.0.0.1", relay->port())}});
    ASSERT_EQ((co_await t.send_query_ex(a, b, "old", 20.0, 1024)).as_slice(), td::Slice("Qold"));
    auto unanswered = t.send_never_respond_query(a, b, "waits", 1000.0, 1024).start_immediate();
    co_await td::actor::coro_sleep(td::Timestamp::in(0.2));

    relay = nullptr;
    co_await set_endpoints(a, EndpointSource::registry, 2, {{b.id, quic_address(b)}});
    td::Timer timer;
    ASSERT_TRUE((co_await std::move(unanswered).wrap()).is_error());
    ASSERT_TRUE(timer.elapsed() < 3.0);
    ASSERT_EQ(address_str(quic_address(b)), co_await outbound_address(a, b));
    co_return td::Unit{};
  });
}

// The peer registers its new address five minutes before it moves there. Nothing breaks meanwhile: the
// old connection stays in use, and the new address is tried every 30 seconds. An answer on the old
// connection is no proof of the new address.
TEST(QuicReplace, ANewAddressMayBeStatedBeforeThePeerIsThere) {
  run_test(
      [](TestRunner& t) -> td::actor::Task<td::Unit> {
        auto a = co_await t.create_node("early-a", next_free_port());
        auto b = co_await t.create_node("early-b", next_free_port());
        co_await wait_local_id_registered(t, a, "early-ready");
        co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, quic_address(b)}});
        ASSERT_EQ((co_await t.send_query_ex(a, b, "old", 20.0, 1024)).as_slice(), td::Slice("Qold"));
        auto old_version = (co_await path_record(a, a.id, b.id)).current_version;

        int new_port = next_free_port();
        auto empty = std::make_unique<DeadEnd>(new_port);
        auto new_address = empty->address();
        co_await set_endpoints(a, EndpointSource::registry, 2, {{b.id, new_address}});
        size_t attempts = 0;
        for (int elapsed = 0; elapsed < 300; elapsed += 10) {
          co_await td::actor::coro_sleep(td::Timestamp::in(0.05));
          attempts += empty->datagrams() > 0;
          ASSERT_EQ((co_await t.send_query_ex(a, b, "meanwhile", 5.0, 1024)).as_slice(), td::Slice("Qmeanwhile"));
          ASSERT_EQ(address_str(quic_address(b)), co_await outbound_address(a, b));
          jump_time_by(10.0);
        }
        ASSERT_TRUE(attempts >= 9 && attempts <= 22);  // each dial sends in one or two of the ten-second steps
        auto record = co_await path_record(a, a.id, b.id);
        ASSERT_TRUE(record.current_version > old_version);
        ASSERT_EQ(0u, record.out->version);
        ASSERT_TRUE(record.out->remote == quic_address(b));
        ASSERT_EQ(0u, co_await dial_backoffs(a));

        empty = nullptr;
        MovingRelay relay(b.port + kQuicPortOffset, "127.0.0.1", "127.0.0.1", new_port);
        for (int i = 0; i < 5; i++) {
          jump_time_by(10.0);
          co_await td::actor::coro_sleep(td::Timestamp::in(0.2));
          ASSERT_EQ((co_await t.send_query_ex(a, b, "alive", 5.0, 1024).wrap()).is_ok(), true);
        }
        co_await wait_outbound_address(a, b, address_str(new_address));
        ASSERT_EQ((co_await t.send_query_ex(a, b, "moved", 5.0, 1024)).as_slice(), td::Slice("Qmoved"));
        record = co_await path_record(a, a.id, b.id);
        ASSERT_EQ(record.current_version, record.out->version);
        co_return td::Unit{};
      },
      5000.0);
}

// The old address is dialled for ten minutes after it was replaced, and a connection to it outlives
// that time: only new dials stop.
TEST(QuicReplace, ThePreviousAddressIsDialledForTenMinutes) {
  run_test(
      [](TestRunner& t) -> td::actor::Task<td::Unit> {
        auto a = co_await t.create_node("previous-a", next_free_port());
        auto b = co_await t.create_node("previous-b", next_free_port());
        co_await wait_local_id_registered(t, a, "previous-ready");
        co_await allow_search(a, 1, false);
        co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, quic_address(b)}});
        ASSERT_EQ((co_await t.send_query_ex(a, b, "old", 20.0, 1024)).as_slice(), td::Slice("Qold"));
        DeadEnd dead(next_free_port());
        co_await set_endpoints(a, EndpointSource::registry, 2, {{b.id, dead.address()}});
        auto changed_at = td::Time::now();
        // One second before the ten minutes are over.
        for (int second = 10; second < 599; second += 10) {
          jump_time_to(changed_at + second);
          ASSERT_EQ((co_await t.send_query_ex(a, b, "keep", 5.0, 1024)).as_slice(), td::Slice("Qkeep"));
        }
        jump_time_to(changed_at + 599.0);
        co_await drop_connection(a, b);
        dead.datagrams();
        auto query = t.send_query_ex(a, b, "just", 100.0, 1024).start_immediate();
        co_await expect_dial_and_skip(dead, {});
        ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Qjust"));

        // The ten minutes are over.
        ASSERT_EQ((co_await t.send_query_ex(a, b, "alive", 5.0, 1024)).as_slice(), td::Slice("Qalive"));
        co_await drop_connection(a, b);
        dead.datagrams();
        query = t.send_query_ex(a, b, "late", 100.0, 1024).start_immediate();
        co_await expect_dial_and_skip(dead, {});
        ASSERT_TRUE((co_await std::move(query).wrap()).is_error());
        co_return td::Unit{};
      },
      5000.0);
}

// What the peer asked before its address changed proves nothing about the new address, and what it asks
// afterwards does, if it comes from there.
TEST(QuicPathRecord, AnInboundProofIsAboutTheAddressOfItsTime) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("in-a", next_free_port());
    auto b = co_await t.create_node("in-b", next_free_port());
    t.add_peer(a, b);
    co_await set_endpoints(b, EndpointSource::registry, 1, {{a.id, loopback_address("127.0.0.1", 1111)}});
    auto record = co_await path_record(b, b.id, a.id);
    ASSERT_TRUE(!record.in && !record.out);
    ASSERT_EQ((co_await t.send_query(a, b, "one")).as_slice(), td::Slice("Qone"));
    record = co_await path_record(b, b.id, a.id);
    ASSERT_EQ(record.current_version, record.in->version);
    ASSERT_TRUE(!record.out);

    // Another port.
    co_await set_endpoints(b, EndpointSource::registry, 2, {{a.id, loopback_address("127.0.0.1", 2222)}});
    record = co_await path_record(b, b.id, a.id);
    ASSERT_TRUE(record.in->version < record.current_version);
    ASSERT_EQ((co_await t.send_query(a, b, "two")).as_slice(), td::Slice("Qtwo"));
    record = co_await path_record(b, b.id, a.id);
    ASSERT_EQ(record.current_version, record.in->version);

    // Another IP address, from which nothing has come yet.
    auto before = record.current_version;
    co_await set_endpoints(b, EndpointSource::registry, 3, {{a.id, loopback_address("127.0.0.9", 2222)}});
    ASSERT_EQ((co_await t.send_query(a, b, "three")).as_slice(), td::Slice("Qthree"));
    record = co_await path_record(b, b.id, a.id);
    ASSERT_TRUE(record.current_version > before);
    ASSERT_EQ(before, record.in->version);

    // A peer that leaves the table takes its record along.
    co_await set_endpoints(b, EndpointSource::registry, 4, {});
    auto none = co_await td::actor::ask(b.quic_sender, &tos::quic::QuicSender::get_path_records, b.id,
                                        std::vector<tos::adnl::AdnlNodeIdShort>{a.id});
    ASSERT_TRUE(none.empty());
    co_await set_endpoints(b, EndpointSource::registry, 5, {{a.id, loopback_address("127.0.0.1", 1111)}});
    ASSERT_TRUE(!(co_await path_record(b, b.id, a.id)).in);
    co_return td::Unit{};
  });
}

// The source of a query is where the peer is now, not where it connected from.
TEST(QuicPathRecord, AMovedPeerIsRecordedAtItsNewAddress) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("moved-a", next_free_port());
    auto b = co_await t.create_node("moved-b", next_free_port());
    co_await wait_local_id_registered(t, a, "moved-ready");
    MovingRelay relay(b.port + kQuicPortOffset, "127.0.0.2", "127.0.0.3");
    co_await set_endpoints(a, EndpointSource::custom, 1, {{b.id, loopback_address("127.0.0.1", relay.port())}});
    co_await set_endpoints(b, EndpointSource::registry, 1, {{a.id, loopback_address("127.0.0.3", 3333)}});
    ASSERT_EQ((co_await t.send_query_ex(a, b, "from two", 20.0, 1024)).as_slice(), td::Slice("Qfrom two"));
    auto record = co_await path_record(b, b.id, a.id);
    ASSERT_EQ(0u, record.in->version);
    ASSERT_EQ("127.0.0.2", record.in->remote.get_ip_host());

    // What is still under way arrives first, so that the next query is the first thing from the new address.
    co_await td::actor::coro_sleep(td::Timestamp::in(0.3));
    relay.move();
    ASSERT_EQ((co_await t.send_query_ex(a, b, "from three", 5.0, 1024)).as_slice(), td::Slice("Qfrom three"));
    record = co_await path_record(b, b.id, a.id);
    ASSERT_EQ(record.current_version, record.in->version);
    ASSERT_EQ("127.0.0.3", record.in->remote.get_ip_host());
    co_return td::Unit{};
  });
}

// Two identities of one node share an address, but not their proofs.
TEST(QuicPathRecord, IdentitiesAreNotMixed) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("ids-a", next_free_port());
    auto b = co_await t.create_node("ids-b", next_free_port());
    auto second = co_await add_second_id(b);
    t.add_peer(a, b);
    co_await set_endpoints(b, EndpointSource::registry, 1, {{a.id, quic_address(a)}});
    // The first identity is asked, the second one asks.
    ASSERT_EQ((co_await t.send_query(a, b, "asked")).as_slice(), td::Slice("Qasked"));
    auto deadline = td::Timestamp::in(5.0);
    while (true) {
      auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
      td::actor::send_closure(b.quic_sender, &tos::quic::QuicSender::send_query, second.id, a.id, std::string("Q"),
                              std::move(promise), td::Timestamp::in(20.0), td::BufferSlice("Qasks"));
      auto answer = co_await std::move(future).wrap();
      if (answer.is_ok()) {
        break;
      }
      ASSERT_TRUE(TestRunner::local_id_registration_pending(answer.error()) && !deadline.is_in_past());
      co_await td::actor::coro_sleep(td::Timestamp::in(0.02));
    }
    auto of_first = co_await path_record(b, b.id, a.id);
    ASSERT_TRUE(of_first.in.has_value() && !of_first.out.has_value());
    auto of_second = co_await path_record(b, second.id, a.id);
    ASSERT_TRUE(!of_second.in.has_value() && of_second.out.has_value());
    ASSERT_EQ(of_second.current_version, of_second.out->version);
    co_return td::Unit{};
  });
}

// A node takes new identities again and again, and the peer stays the same. The proofs of the old ones are
// dropped once they are too old to count.
TEST(QuicPathRecord, OldIdentitiesAreForgotten) {
  run_test(
      [](TestRunner& t) -> td::actor::Task<td::Unit> {
        auto a = co_await t.create_node("old-a", next_free_port());
        auto b = co_await t.create_node("old-b", next_free_port());
        co_await set_endpoints(b, EndpointSource::registry, 1, {{a.id, quic_address(a)}});
        // Again while the identity is not registered yet, or its connection has ended in a jump of the clock.
        auto asks = [&](tos::adnl::AdnlNodeIdShort local) -> td::actor::Task<td::Unit> {
          auto deadline = td::Timestamp::in(10.0);
          while (true) {
            auto [future, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
            td::actor::send_closure(b.quic_sender, &tos::quic::QuicSender::send_query, local, a.id, std::string("Q"),
                                    std::move(promise), td::Timestamp::in(5.0), td::BufferSlice("Qasks"));
            if ((co_await std::move(future).wrap()).is_ok()) {
              co_return td::Unit{};
            }
            ASSERT_TRUE(!deadline.is_in_past());
            co_await td::actor::coro_sleep(td::Timestamp::in(0.02));
          }
        };
        for (int i = 0; i < 4; i++) {
          co_await asks((co_await add_second_id(b)).id);
        }
        co_await asks(b.id);
        ASSERT_EQ(5u, co_await path_proofs(b));
        // Only one identity stays in use.
        jump_time_by(40.0);
        co_await asks(b.id);
        ASSERT_EQ(5u, co_await path_proofs(b));
        jump_time_by(40.0);
        auto deadline = td::Timestamp::in(5.0);
        auto kept = co_await path_proofs(b);
        while (kept != 1 && !deadline.is_in_past()) {
          co_await td::actor::coro_sleep(td::Timestamp::in(0.02));
          kept = co_await path_proofs(b);
        }
        ASSERT_EQ(1u, kept);
        ASSERT_TRUE((co_await path_record(b, b.id, a.id)).out.has_value());
        co_return td::Unit{};
      },
      300.0);
}

// At start a node often reaches its peers before it knows the stated addresses. A connection from then
// proves the stated address with its next answer, if that is where it goes.
TEST(QuicPathRecord, AConnectionFromBeforeTheTableProvesItsAddress) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("before-a", next_free_port());
    auto b = co_await t.create_node("before-b", next_free_port());
    auto c = co_await t.create_node("before-c", next_free_port());
    t.add_peer(a, b);
    t.add_peer(a, c);
    for (auto* peer : {&b, &c}) {
      ASSERT_EQ((co_await t.send_query_ex(a, *peer, "early", 20.0, 1024)).as_slice(), td::Slice("Qearly"));
    }
    auto cid_to_b = co_await outbound_cid(a, b);

    // The registry says where b really is, and another place for c.
    DeadEnd elsewhere(next_free_port());
    co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, quic_address(b)}, {c.id, elsewhere.address()}});
    ASSERT_TRUE(!(co_await path_record(a, a.id, b.id)).out);
    ASSERT_TRUE(!(co_await path_record(a, a.id, c.id)).out);
    for (auto* peer : {&b, &c}) {
      ASSERT_EQ((co_await t.send_query_ex(a, *peer, "next", 5.0, 1024)).as_slice(), td::Slice("Qnext"));
    }
    ASSERT_EQ(cid_to_b, co_await outbound_cid(a, b));
    auto of_b = co_await path_record(a, a.id, b.id);
    ASSERT_TRUE(of_b.current_version > 0);
    ASSERT_EQ(of_b.current_version, of_b.out->version);
    ASSERT_TRUE(of_b.out->remote == quic_address(b));
    auto of_c = co_await path_record(a, a.id, c.id);
    ASSERT_TRUE(of_c.current_version > 0);
    ASSERT_EQ(0u, of_c.out->version);
    ASSERT_TRUE(of_c.out->remote == quic_address(c));
    co_return td::Unit{};
  });
}

// The stated address changes and changes back while the first connection lives. That one goes to the
// right place all the time, but proves it only while it is the stated one.
TEST(QuicPathRecord, AnAddressThatReturnsIsProvenByTheFirstConnection) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("returns-a", next_free_port());
    auto b = co_await t.create_node("returns-b", next_free_port());
    co_await wait_local_id_registered(t, a, "returns-ready");
    DeadEnd elsewhere(next_free_port());
    std::string first_cid;
    td::uint64 last_version = 0;
    td::uint64 generation = 0;
    for (bool is_there : {true, false, true}) {
      co_await set_endpoints(a, EndpointSource::registry, ++generation,
                             {{b.id, is_there ? quic_address(b) : elsewhere.address()}});
      if (last_version != 0) {
        // What was proven before is no proof of the new version.
        auto record = co_await path_record(a, a.id, b.id);
        ASSERT_TRUE(record.out->version != record.current_version);
      }
      ASSERT_EQ((co_await t.send_query_ex(a, b, "again", 20.0, 1024)).as_slice(), td::Slice("Qagain"));
      auto record = co_await path_record(a, a.id, b.id);
      ASSERT_TRUE(record.current_version > last_version);
      last_version = record.current_version;
      ASSERT_EQ(is_there ? record.current_version : 0, record.out->version);
      ASSERT_TRUE(record.out->remote == quic_address(b));
      auto cid = co_await outbound_cid(a, b);
      first_cid = first_cid.empty() ? cid : first_cid;
      ASSERT_EQ(first_cid, cid);
    }
    co_return td::Unit{};
  });
}

// The table changes between a question and its answer. The table at the time of the answer counts.
TEST(QuicPathRecord, TheTableAtTheTimeOfTheAnswerCounts) {
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("between-a", next_free_port());
    auto b = co_await t.create_node("between-b", next_free_port());
    auto held = std::make_shared<HeldQueries>();
    td::actor::send_closure(b.adnl, &tos::adnl::Adnl::subscribe, b.id, "S", std::make_unique<HoldingCallback>(held));
    co_await wait_local_id_registered(t, a, "between-ready");
    DeadEnd elsewhere(next_free_port());
    td::uint64 generation = 0;
    co_await set_endpoints(a, EndpointSource::registry, ++generation, {{b.id, quic_address(b)}});
    for (bool is_there : {false, true}) {
      auto query = t.send_slow_query_ex(a, b, "held", 20.0, 1024).start_immediate();
      co_await poll_until([&] { return held->count() == 1; }, 10.0, "the question");
      co_await set_endpoints(a, EndpointSource::registry, ++generation,
                             {{b.id, is_there ? quic_address(b) : elsewhere.address()}});
      auto version = (co_await path_record(a, a.id, b.id)).current_version;
      held->release_all();
      ASSERT_EQ((co_await std::move(query)).as_slice(), td::Slice("Sheld"));
      auto record = co_await path_record(a, a.id, b.id);
      ASSERT_EQ(version, record.current_version);
      ASSERT_EQ(is_there ? version : 0, record.out->version);
      ASSERT_TRUE(record.out->remote == quic_address(b));
    }
    co_return td::Unit{};
  });
}

TEST(QuicPathRecord, AOneWayMessageIsNoProof) {
  class MessageCallback final : public tos::adnl::Adnl::Callback {
   public:
    explicit MessageCallback(std::shared_ptr<PublishedValue<std::string>> message) : message_(std::move(message)) {
    }
    void receive_message(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice data) override {
      message_->set(data.as_slice().str());
    }
    void receive_query(tos::adnl::AdnlNodeIdShort, tos::adnl::AdnlNodeIdShort, td::BufferSlice,
                       td::Promise<td::BufferSlice> promise) override {
      promise.set_error(td::Status::Error("only messages are expected"));
    }

   private:
    std::shared_ptr<PublishedValue<std::string>> message_;
  };
  run_test([](TestRunner& t) -> td::actor::Task<td::Unit> {
    auto a = co_await t.create_node("message-a", next_free_port());
    auto b = co_await t.create_node("message-b", next_free_port());
    co_await wait_local_id_registered(t, a, "message-ready");
    t.add_peer(a, b);
    co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, quic_address(b)}});
    co_await set_endpoints(b, EndpointSource::registry, 1, {{a.id, quic_address(a)}});
    auto message = std::make_shared<PublishedValue<std::string>>();
    td::actor::send_closure(b.adnl, &tos::adnl::Adnl::subscribe, b.id, "N", std::make_unique<MessageCallback>(message));
    // Answered once the subscription is in place.
    co_await td::actor::ask(peer_table(b), &tos::adnl::AdnlPeerTable::set_quic_search_allowed, 1, true);
    td::actor::send_closure(a.quic_sender, &tos::quic::QuicSender::send_message, a.id, b.id, td::BufferSlice("News"));
    co_await poll_until([&] { return message->has_value(); }, 10.0, "the message");
    ASSERT_EQ("News", **message);
    ASSERT_TRUE(!(co_await path_record(a, a.id, b.id)).out);
    ASSERT_TRUE(!(co_await path_record(b, b.id, a.id)).in);
    co_return td::Unit{};
  });
}

// A record is as fresh as the last answer, not as old as the connection.
TEST(QuicPathRecord, ALongConnectionKeepsItsRecordFresh) {
  run_test(
      [](TestRunner& t) -> td::actor::Task<td::Unit> {
        auto a = co_await t.create_node("long-a", next_free_port());
        auto b = co_await t.create_node("long-b", next_free_port());
        co_await wait_local_id_registered(t, a, "long-ready");
        co_await set_endpoints(a, EndpointSource::registry, 1, {{b.id, quic_address(b)}});
        co_await set_endpoints(b, EndpointSource::registry, 1, {{a.id, quic_address(a)}});
        auto started = td::Time::now();
        std::string first_cid;
        while (td::Time::now() < started + 40 * 60) {
          ASSERT_EQ((co_await t.send_query_ex(a, b, "tick", 5.0, 1024)).as_slice(), td::Slice("Qtick"));
          auto cid = co_await outbound_cid(a, b);
          first_cid = first_cid.empty() ? cid : first_cid;
          ASSERT_EQ(first_cid, cid);
          ASSERT_TRUE((co_await path_record(a, a.id, b.id)).out->at.at() > td::Time::now() - 5.0);
          ASSERT_TRUE((co_await path_record(b, b.id, a.id)).in->at.at() > td::Time::now() - 5.0);
          jump_time_by(10.0);
        }
        co_return td::Unit{};
      },
      5000.0);
}

int main(int argc, char* argv[]) {
  SET_VERBOSITY_LEVEL(verbosity_INFO);
  td::set_default_failure_signal_handler().ensure();

  td::OptionParser p;
  bool hold_test_port = false;
  p.add_option('\0', "hold-test-port", "print a reserved port and wait on stdin", [&] { hold_test_port = true; });
  p.add_checked_option('p', "port", "base port (default 21000)", [](td::Slice arg) {
    TRY_RESULT(v, td::to_integer_safe<int>(arg));
    g_config.ports.set_base(v);
    return td::Status::OK();
  });
  p.add_option('d', "db-root", "per-process database root (default tmp-dir-test-quic-sender)",
               [](td::Slice arg) { g_config.db_root = arg.str(); });
  p.add_checked_option('t', "threads", "scheduler threads (default 4)", [](td::Slice arg) {
    TRY_RESULT(v, td::to_integer_safe<int>(arg));
    g_config.threads = v;
    return td::Status::OK();
  });
  p.add_option('T', "timeout", "test timeout in seconds (default 60)",
               [](td::Slice arg) { g_config.timeout = td::to_double(arg); });
  p.add_option('A', "with-allowlist", "start every QUIC server with an allowlist of the addresses the tests use",
               [] { g_config.with_allowlist = true; });
  bool filter_set = false;
  p.add_option('f', "filter", "run only tests matching filter", [&filter_set](td::Slice arg) {
    filter_set = true;
    td::TestsRunner::get_default().add_substr_filter(arg.str());
  });
  p.add_checked_option('N', "nodes", "large scale test: number of nodes (default 5, 0 to skip)", [](td::Slice arg) {
    TRY_RESULT(v, td::to_integer_safe<int>(arg));
    g_config.large_nodes = v;
    return td::Status::OK();
  });
  p.add_checked_option('Q', "queries", "large scale test: queries per destination (default 1000)", [](td::Slice arg) {
    TRY_RESULT(v, td::to_integer_safe<int>(arg));
    g_config.large_queries = v;
    return td::Status::OK();
  });
  p.add_checked_option('S', "size", "large scale test: query size in bytes (default 131072)", [](td::Slice arg) {
    TRY_RESULT(v, td::to_integer_safe<int>(arg));
    g_config.large_size = v;
    return td::Status::OK();
  });
  p.run(argc, argv).ensure();

  if (hold_test_port) {
    std::cout << next_port() << std::endl;
    std::cin.get();
    return 0;
  }

  auto& runner = td::TestsRunner::get_default();
  runner.run_all();
  if (filter_set && runner.executed_test_count() == 0) {
    // A filter that matches no test must fail rather than exit successfully
    // having run nothing — otherwise a stale name in a CTest -f entry would
    // silently gate on zero coverage.
    std::cerr << "error: test filter matched no tests" << std::endl;
    return 1;
  }
  return runner.any_test_failed() ? 1 : 0;
}
