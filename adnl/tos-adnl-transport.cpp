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

    In addition, as a special exception, the copyright holders give permission
    to link the code of portions of this program with the OpenSSL library.
    You must obey the GNU General Public License in all respects for all
    of the code used other than OpenSSL. If you modify file(s) with this
    exception, you may extend this exception to your version of the file(s),
    but you are not obligated to do so. If you do not wish to do so, delete this
    exception statement from your version. If you delete this exception statement
    from all source files in the program, then also delete it here.

    Copyright 2025-2026 TOS Blockchain Teams
*/

// tos-adnl-transport: the native ADNL and RLDP2 transport of an Agent's
// direct path, served to one local owner process over a private Unix stream
// socket. It owns the ADNL key and supplies bounded transport operations
// only: it verifies no delegation, signs nothing, and never answers an
// application query by itself. See TRANSPORT.md next to this file.

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "adnl/adnl-address-list.h"
#include "adnl/adnl-network-manager.h"
#include "adnl/adnl-node.h"
#include "adnl/adnl.h"
#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api.hpp"
#include "common/errorcode.h"
#include "keys/keys.hpp"
#include "rldp2/rldp.h"
#include "td/actor/actor.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/Random.h"
#include "td/utils/base64.h"
#include "td/utils/misc.h"
#include "td/utils/port/IPAddress.h"
#include "td/utils/port/UdpSocketFd.h"
#include "td/utils/port/signals.h"
#include "td/utils/port/sleep.h"
#include "tl-utils/tl-utils.hpp"

#include "git.h"

namespace tos {

namespace adnl_transport {

// ---- frozen API bounds (TRANSPORT.md) ----

constexpr td::uint64 kApiVersion = 1;
constexpr size_t kMaxFrame = 360448;
constexpr size_t kAdnlQueryCap = adnl::Adnl::huge_packet_max_size();  // 8192
constexpr size_t kMaxEnvelope = 262144;
// D(x) is x followed by one zero byte
constexpr char kHelloDomainBytes[] = "tos.service.agent-direct-hello.v1";
constexpr char kDeliverDomainBytes[] = "tos.service.agent-direct-deliver.v1";
const td::Slice kHelloDomain{kHelloDomainBytes, sizeof(kHelloDomainBytes)};        // 34 bytes, NUL included
const td::Slice kDeliverDomain{kDeliverDomainBytes, sizeof(kDeliverDomainBytes)};  // 36 bytes, NUL included
constexpr size_t kMaxSendBody = sizeof(kDeliverDomainBytes) + kMaxEnvelope;
constexpr size_t kMaxRldpAnswer = 256;
// rldp.answer query_id:int256 data:bytes adds at most 4 + 32 + 4 + 3 bytes
constexpr td::uint64 kRldpAnswerWrapper = 64;
// room for the rldp.query wrapper around the largest deliver body
constexpr td::uint64 kRldpMtu = kMaxSendBody + 1024;
constexpr size_t kMaxChannels = 64;
constexpr size_t kMaxOutstanding = 64;
constexpr size_t kMaxIncoming = 16;
constexpr size_t kMaxIncomingPerPeer = 4;
constexpr double kIncomingTtlSeconds = 13.0;
constexpr td::uint64 kMaxShortTimeoutMs = 5000;
constexpr td::uint64 kMaxSendTimeoutMs = 13000;
// frames read but not yet handled; the reader blocks above this
constexpr size_t kMaxQueuedFrames = 8;
// bytes queued to a client that does not read; the connection closes above it
constexpr size_t kMaxQueuedOutputBytes = 32u << 20;
constexpr size_t kMaxPeerPairs = 1024;
constexpr size_t kKeyFileBytes = 36;

enum class AddressPolicy { public_unicast, test };

std::atomic<bool> g_stop{false};

// ---- control connection plumbing (threads outside the actor scheduler) ----

struct Connection {
  int fd{-1};
  td::uint64 gen{0};
  std::mutex mutex;
  std::condition_variable cv;
  std::deque<std::string> out;
  size_t out_bytes{0};
  bool closed{false};

  Connection(int fd_in, td::uint64 gen_in) : fd(fd_in), gen(gen_in) {
  }
  Connection(const Connection &) = delete;
  Connection &operator=(const Connection &) = delete;
  ~Connection() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  void shutdown_now() {
    {
      std::lock_guard<std::mutex> guard(mutex);
      if (closed) {
        return;
      }
      closed = true;
    }
    cv.notify_all();
    ::shutdown(fd, SHUT_RDWR);
  }
  // false when the connection is closed or its output bound would be passed
  bool enqueue(std::string frame) {
    {
      std::lock_guard<std::mutex> guard(mutex);
      if (closed) {
        return false;
      }
      if (out_bytes + frame.size() > kMaxQueuedOutputBytes) {
        return false;
      }
      out_bytes += frame.size();
      out.push_back(std::move(frame));
    }
    cv.notify_all();
    return true;
  }
};

struct InboundItem {
  enum class Kind { connected, frame, disconnected };
  Kind kind;
  td::uint64 gen;
  std::string body;
};

struct Hub {
  std::mutex mutex;
  std::condition_variable space;
  std::shared_ptr<Connection> current;
  std::deque<InboundItem> in;
  size_t queued_frames{0};
  td::uint64 next_gen{1};

  void push(InboundItem item) {
    std::lock_guard<std::mutex> guard(mutex);
    if (item.kind == InboundItem::Kind::frame) {
      queued_frames++;
    }
    in.push_back(std::move(item));
  }
  std::vector<InboundItem> drain() {
    std::vector<InboundItem> items;
    {
      std::lock_guard<std::mutex> guard(mutex);
      while (!in.empty()) {
        items.push_back(std::move(in.front()));
        in.pop_front();
      }
      queued_frames = 0;
    }
    space.notify_all();
    return items;
  }
  // blocks the reader while the actor has not drained earlier frames
  bool wait_for_space(const std::shared_ptr<Connection> &conn) {
    std::unique_lock<std::mutex> lock(mutex);
    while (queued_frames >= kMaxQueuedFrames) {
      if (current != conn || g_stop.load(std::memory_order_acquire)) {
        return false;
      }
      space.wait_for(lock, std::chrono::milliseconds(50));
    }
    return current == conn;
  }
  bool send(td::uint64 gen, std::string frame) {
    std::shared_ptr<Connection> conn;
    {
      std::lock_guard<std::mutex> guard(mutex);
      conn = current;
    }
    if (!conn || conn->gen != gen) {
      return false;
    }
    if (!conn->enqueue(std::move(frame))) {
      conn->shutdown_now();
      return false;
    }
    return true;
  }
  void close(td::uint64 gen) {
    std::shared_ptr<Connection> conn;
    {
      std::lock_guard<std::mutex> guard(mutex);
      conn = current;
    }
    if (conn && conn->gen == gen) {
      conn->shutdown_now();
    }
  }
};

bool read_full(int fd, char *data, size_t size) {
  while (size > 0) {
    auto n = ::read(fd, data, size);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return false;
    }
    data += n;
    size -= static_cast<size_t>(n);
  }
  return true;
}

bool write_full(int fd, const char *data, size_t size) {
  while (size > 0) {
    auto n = ::send(fd, data, size, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return false;
    }
    data += n;
    size -= static_cast<size_t>(n);
  }
  return true;
}

bool write_full_file(int fd, td::Slice data) {
  while (!data.empty()) {
    auto n = ::write(fd, data.data(), data.size());
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return false;
    }
    data.remove_prefix(static_cast<size_t>(n));
  }
  return true;
}

void reader_loop(std::shared_ptr<Hub> hub, std::shared_ptr<Connection> conn) {
  while (true) {
    unsigned char header[4];
    if (!read_full(conn->fd, reinterpret_cast<char *>(header), 4)) {
      break;
    }
    td::uint32 length = (static_cast<td::uint32>(header[0]) << 24) | (static_cast<td::uint32>(header[1]) << 16) |
                        (static_cast<td::uint32>(header[2]) << 8) | static_cast<td::uint32>(header[3]);
    // refused before anything is allocated for the body
    if (length == 0 || length > kMaxFrame) {
      break;
    }
    if (!hub->wait_for_space(conn)) {
      break;
    }
    std::string body(length, '\0');
    if (!read_full(conn->fd, body.data(), length)) {
      break;
    }
    hub->push(InboundItem{InboundItem::Kind::frame, conn->gen, std::move(body)});
  }
  conn->shutdown_now();
  {
    std::lock_guard<std::mutex> guard(hub->mutex);
    if (hub->current == conn) {
      hub->current = nullptr;
    }
    hub->in.push_back(InboundItem{InboundItem::Kind::disconnected, conn->gen, {}});
  }
  hub->space.notify_all();
}

void writer_loop(std::shared_ptr<Connection> conn) {
  while (true) {
    std::string frame;
    {
      std::unique_lock<std::mutex> lock(conn->mutex);
      conn->cv.wait(lock, [&] { return conn->closed || !conn->out.empty(); });
      if (conn->closed) {
        return;
      }
      frame = std::move(conn->out.front());
      conn->out.pop_front();
      conn->out_bytes -= frame.size();
    }
    if (!write_full(conn->fd, frame.data(), frame.size())) {
      conn->shutdown_now();
      return;
    }
  }
}

void acceptor_loop(std::shared_ptr<Hub> hub, int listen_fd) {
  while (!g_stop.load(std::memory_order_acquire)) {
    int fd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EINTR || errno == ECONNABORTED) {
        continue;
      }
      td::usleep_for(100000);
      continue;
    }
    ucred cred{};
    socklen_t cred_len = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0 || cred_len != sizeof(cred) ||
        cred.uid != ::geteuid()) {
      ::close(fd);
      continue;
    }
    std::shared_ptr<Connection> conn;
    {
      std::lock_guard<std::mutex> guard(hub->mutex);
      if (hub->current) {
        // one control connection at a time: a second one is closed at once
        ::close(fd);
        continue;
      }
      conn = std::make_shared<Connection>(fd, hub->next_gen++);
      hub->current = conn;
      hub->in.push_back(InboundItem{InboundItem::Kind::connected, conn->gen, {}});
    }
    std::thread(reader_loop, hub, conn).detach();
    std::thread(writer_loop, conn).detach();
  }
}

// ---- strict decoding helpers ----

bool parse_canonical_u64(td::Slice token, td::uint64 &out) {
  if (token.empty() || token.size() > 20 || (token.size() > 1 && token[0] == '0')) {
    return false;
  }
  td::uint64 value = 0;
  for (auto c : token) {
    if (c < '0' || c > '9') {
      return false;
    }
    auto digit = static_cast<td::uint64>(c - '0');
    if (value > (std::numeric_limits<td::uint64>::max() - digit) / 10) {
      return false;
    }
    value = value * 10 + digit;
  }
  out = value;
  return true;
}

bool decode_lower_hex(td::Slice text, size_t bytes, std::string &out) {
  if (text.size() != bytes * 2) {
    return false;
  }
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    return -1;
  };
  std::string result(bytes, '\0');
  for (size_t i = 0; i < bytes; i++) {
    int hi = nibble(text[2 * i]);
    int lo = nibble(text[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    result[i] = static_cast<char>((hi << 4) | lo);
  }
  out = std::move(result);
  return true;
}

std::string lower_hex(td::Slice data) {
  return td::hex_encode(data);
}

bool decode_canonical_base64(td::Slice text, size_t max_bytes, std::string &out) {
  // reject before decoding anything that cannot fit
  if (text.size() > ((max_bytes + 2) / 3) * 4) {
    return false;
  }
  // the standard decoder is canonical: it refuses a missing or excess pad,
  // non-zero trailing bits and any character outside the standard alphabet
  auto r = td::base64_decode(text);
  if (r.is_error()) {
    return false;
  }
  auto decoded = r.move_as_ok();
  if (decoded.size() > max_bytes) {
    return false;
  }
  out = std::move(decoded);
  return true;
}

bool has_duplicate_keys(const td::JsonValue &value) {
  if (value.type() == td::JsonValue::Type::Object) {
    std::set<std::string> seen;
    for (auto &field : value.get_object().field_values_) {
      if (!seen.insert(field.first.str()).second) {
        return true;
      }
      if (has_duplicate_keys(field.second)) {
        return true;
      }
    }
  } else if (value.type() == td::JsonValue::Type::Array) {
    for (auto &element : value.get_array()) {
      if (has_duplicate_keys(element)) {
        return true;
      }
    }
  }
  return false;
}

const td::JsonValue *find_field(const td::JsonObject &obj, td::Slice name) {
  for (auto &field : obj.field_values_) {
    if (field.first == name) {
      return &field.second;
    }
  }
  return nullptr;
}

// reads the parameters of one request; any failure makes the request invalid
class Params {
 public:
  explicit Params(const td::JsonObject &obj) : obj_(obj) {
  }

  bool hex(td::Slice name, size_t bytes, std::string &out) {
    auto value = take(name);
    return value && value->type() == td::JsonValue::Type::String && decode_lower_hex(value->get_string(), bytes, out);
  }
  bool number(td::Slice name, td::uint64 min_value, td::uint64 max_value, td::uint64 &out) {
    auto value = take(name);
    td::uint64 parsed = 0;
    if (!value || value->type() != td::JsonValue::Type::Number || !parse_canonical_u64(value->get_number(), parsed) ||
        parsed < min_value || parsed > max_value) {
      return false;
    }
    out = parsed;
    return true;
  }
  bool base64(td::Slice name, size_t max_bytes, std::string &out) {
    auto value = take(name);
    return value && value->type() == td::JsonValue::Type::String &&
           decode_canonical_base64(value->get_string(), max_bytes, out);
  }
  // every field present was read
  bool complete() const {
    return used_ == obj_.field_values_.size();
  }

 private:
  const td::JsonValue *take(td::Slice name) {
    auto value = find_field(obj_, name);
    if (value) {
      used_++;
    }
    return value;
  }
  const td::JsonObject &obj_;
  size_t used_{0};
};

// public unicast IPv4, the only addresses a production dial may use
bool is_public_unicast_ipv4(td::uint32 a) {
  struct Range {
    td::uint32 net;
    int prefix;
  };
  static const Range kNonPublic[] = {
      {0x00000000u, 8},   // "this network"
      {0x0A000000u, 8},   // private use
      {0x64400000u, 10},  // shared address space (carrier-grade NAT)
      {0x7F000000u, 8},   // loopback
      {0xA9FE0000u, 16},  // link local
      {0xAC100000u, 12},  // private use
      {0xC0000000u, 24},  // protocol assignments
      {0xC0000200u, 24},  // documentation
      {0xC0586300u, 24},  // deprecated relay anycast
      {0xC0A80000u, 16},  // private use
      {0xC6120000u, 15},  // benchmarking
      {0xC6336400u, 24},  // documentation
      {0xCB007100u, 24},  // documentation
      {0xE0000000u, 4},   // multicast
      {0xF0000000u, 4},   // reserved and limited broadcast
  };
  for (auto &range : kNonPublic) {
    td::uint32 mask = range.prefix == 0 ? 0 : ~td::uint32{0} << (32 - range.prefix);
    if ((a & mask) == range.net) {
      return false;
    }
  }
  return true;
}

// true when the kernel routing table has an IPv4 default route through an
// interface other than loopback; a capability fact, not owner consent
bool host_has_ipv4_default_route() {
  std::ifstream routes("/proc/net/route");
  if (!routes) {
    return false;
  }
  std::string line;
  std::getline(routes, line);  // header
  while (std::getline(routes, line)) {
    std::istringstream fields(line);
    std::string iface;
    std::string destination;
    std::string gateway;
    std::string flags;
    if (!(fields >> iface >> destination >> gateway >> flags)) {
      continue;
    }
    if (iface == "lo" || destination != "00000000") {
      continue;
    }
    auto r_flags = td::hex_to_integer_safe<td::uint32>(flags);
    if (r_flags.is_ok() && (r_flags.ok() & 1u) != 0) {
      return true;
    }
  }
  return false;
}

// ---- the transport core ----

class QueryCallback : public adnl::Adnl::Callback {
 public:
  using Handler = std::function<void(adnl::AdnlNodeIdShort, td::BufferSlice, td::Promise<td::BufferSlice>)>;
  explicit QueryCallback(Handler handler) : handler_(std::move(handler)) {
  }
  void receive_message(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }
  void receive_query(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    handler_(src, std::move(data), std::move(promise));
  }

 private:
  Handler handler_;
};

struct Config {
  std::string socket_path;
  std::string key_file;
  td::uint16 port{0};
  AddressPolicy policy{AddressPolicy::public_unicast};
  bool egress_forced_off{false};
};

class TransportCore : public td::actor::Actor {
 public:
  TransportCore(std::shared_ptr<Hub> hub, PrivateKey key, td::uint16 port, AddressPolicy policy, bool ipv4_egress)
      : hub_(std::move(hub)), key_(std::move(key)), port_(port), policy_(policy), ipv4_egress_(ipv4_egress) {
  }

  void start_up() override {
    local_pub_ = key_.compute_public_key();
    local_full_ = adnl::AdnlNodeIdFull{local_pub_};
    local_id_ = local_full_.compute_short_id();

    keyring_ = keyring::Keyring::create("");
    td::actor::send_closure(keyring_, &keyring::Keyring::add_key, std::move(key_), true, [](td::Result<> R) {
      if (R.is_error()) {
        LOG(ERROR) << "cannot add the ADNL key to the keyring: " << R.move_as_error();
      }
    });
    adnl_ = adnl::Adnl::create("", keyring_.get());
    td::actor::send_closure(adnl_, &adnl::Adnl::set_max_peer_pairs, kMaxPeerPairs);
    network_manager_ = adnl::AdnlNetworkManager::create(port_);
    td::actor::send_closure(adnl_, &adnl::Adnl::register_network_manager, network_manager_.get());
    rldp2_ = rldp2::Rldp::create(adnl_.get());

    td::IPAddress self_addr;
    self_addr.init_ipv4_port("0.0.0.0", port_).ensure();
    adnl::AdnlCategoryMask cat_mask;
    cat_mask[0] = true;
    td::actor::send_closure(network_manager_, &adnl::AdnlNetworkManager::add_self_addr, self_addr, std::move(cat_mask),
                            static_cast<td::uint32>(0));

    // an empty versioned address list: peers answer the observed source
    // address, which is what keeps a NAT mapping usable for the reply path
    auto tladdrlist =
        create_tl_object<tos_api::adnl_addressList>(std::vector<tl_object_ptr<tos_api::adnl_Address>>{},
                                                    adnl::Adnl::adnl_start_time(), adnl::Adnl::adnl_start_time(), 0, 0);
    auto r_addrlist = adnl::AdnlAddressList::create(tladdrlist);
    if (r_addrlist.is_error()) {
      LOG(ERROR) << "cannot build the local address list: " << r_addrlist.error();
      g_stop.store(true, std::memory_order_release);
      return;
    }
    td::actor::send_closure(adnl_, &adnl::Adnl::add_id, local_full_, r_addrlist.move_as_ok(),
                            static_cast<td::uint8>(0));

    td::actor::send_closure(rldp2_, &rldp2::Rldp::set_default_mtu, kRldpMtu);
    td::actor::send_closure(rldp2_, &rldp2::Rldp::add_id, local_id_);

    auto self = actor_id(this);
    td::actor::send_closure(
        adnl_, &adnl::Adnl::subscribe, local_id_, adnl::Adnl::int_to_bytestring(tos_api::adnl_ping::ID),
        std::make_unique<QueryCallback>(
            [self](adnl::AdnlNodeIdShort src, td::BufferSlice data, td::Promise<td::BufferSlice> promise) {
              td::actor::send_closure(self, &TransportCore::incoming_ping, src, std::move(data), std::move(promise));
            }));
    td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, local_id_, kHelloDomain.str(),
                            std::make_unique<QueryCallback>([self](adnl::AdnlNodeIdShort src, td::BufferSlice data,
                                                                   td::Promise<td::BufferSlice> promise) {
                              td::actor::send_closure(self, &TransportCore::incoming_query, src, false, std::move(data),
                                                      std::move(promise));
                            }));
    td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, local_id_, kDeliverDomain.str(),
                            std::make_unique<QueryCallback>([self](adnl::AdnlNodeIdShort src, td::BufferSlice data,
                                                                   td::Promise<td::BufferSlice> promise) {
                              td::actor::send_closure(self, &TransportCore::incoming_query, src, true, std::move(data),
                                                      std::move(promise));
                            }));

    alarm_timestamp() = td::Timestamp::in(0.005);
  }

  void alarm() override {
    for (auto &item : hub_->drain()) {
      handle_item(std::move(item));
    }
    sweep();
    report_drops();
    if (!g_stop.load(std::memory_order_acquire)) {
      alarm_timestamp() = td::Timestamp::in(0.005);
    }
  }

  // ---- incoming queries from the network ----

  // a pong only to a peer the driver chose (section 8.3: a stranger learns
  // nothing from us, not even that the node runs); every other ping gets no
  // answer. The native stack still acknowledges the packet itself, which
  // only shows that something speaks ADNL at this address (TRANSPORT.md)
  void incoming_ping(adnl::AdnlNodeIdShort src, td::BufferSlice data, td::Promise<td::BufferSlice> promise) {
    if (gen_ == 0 || !peer_admitted(src)) {
      dropped_incoming_++;
      promise.set_error(td::Status::Error(ErrorCode::notready, "dropped"));
      return;
    }
    TRY_RESULT_PROMISE(promise, ping, fetch_tl_object<tos_api::adnl_ping>(std::move(data), true));
    promise.set_value(create_serialize_tl_object<tos_api::adnl_pong>(ping->value_));
  }

  void incoming_query(adnl::AdnlNodeIdShort src, bool rldp, td::BufferSlice data,
                      td::Promise<td::BufferSlice> promise) {
    auto limit = rldp ? kMaxSendBody : kAdnlQueryCap;
    if (gen_ == 0 || data.size() > limit) {
      dropped_incoming_++;
      promise.set_error(td::Status::Error(ErrorCode::notready, "dropped"));
      return;
    }
    size_t per_peer = 0;
    for (auto &entry : incoming_) {
      if (entry.second.peer == src) {
        per_peer++;
      }
    }
    if (incoming_.size() >= kMaxIncoming || per_peer >= kMaxIncomingPerPeer) {
      dropped_incoming_++;
      promise.set_error(td::Status::Error(ErrorCode::notready, "dropped"));
      return;
    }
    auto id = next_incoming_id();
    Incoming entry;
    entry.peer = src;
    entry.rldp = rldp;
    entry.promise = std::move(promise);
    entry.deadline = td::Timestamp::in(kIncomingTtlSeconds);
    entry.body = std::move(data);
    incoming_.emplace(id, std::move(entry));
    auto self = actor_id(this);
    auto gen = gen_;
    td::actor::send_closure(adnl_, &adnl::Adnl::get_peer_node, local_id_, src,
                            td::PromiseCreator::lambda([self, gen, id](td::Result<adnl::AdnlNode> R) {
                              td::actor::send_closure(self, &TransportCore::incoming_resolved, gen, id, std::move(R));
                            }));
  }

  void incoming_resolved(td::uint64 gen, td::uint32 id, td::Result<adnl::AdnlNode> R) {
    if (gen != gen_) {
      return;
    }
    auto it = incoming_.find(id);
    if (it == incoming_.end() || it->second.emitted) {
      return;
    }
    auto &entry = it->second;
    if (R.is_error() || R.ok().compute_short_id() != entry.peer) {
      drop_incoming(it);
      return;
    }
    auto peer_full = R.ok().pub_id();
    // one inbound channel per peer, distinct from that peer's dial channels
    std::string handle;
    for (auto &channel : channels_) {
      if (channel.second.inbound && channel.second.peer == entry.peer) {
        handle = channel.first;
        break;
      }
    }
    if (handle.empty()) {
      if (channels_.size() >= kMaxChannels) {
        drop_incoming(it);
        return;
      }
      handle = new_channel(entry.peer, peer_full, true);
    }
    entry.channel = handle;
    entry.emitted = true;
    auto body = std::move(entry.body);
    std::string frame = "{\"version\":1,\"event\":\"incoming\",\"incoming_id\":" + std::to_string(id) +
                        ",\"channel\":\"" + lower_hex(handle) + "\",\"transport\":\"" +
                        (entry.rldp ? "rldp2" : "adnl") + "\",\"local_adnl_key\":\"" + local_key_hex() +
                        "\",\"peer_adnl_key\":\"" + key_hex(peer_full) + "\",\"body\":\"" +
                        td::base64_encode(body.as_slice()) + "\"}";
    send_frame(std::move(frame));
  }

 private:
  struct Channel {
    adnl::AdnlNodeIdShort peer;
    adnl::AdnlNodeIdFull peer_full;
    bool inbound{false};
    // the driver chose this peer: it dialled it, or answered one of its
    // queries on this inbound channel. Only such peers get a pong
    bool admitted{false};
  };

  struct Incoming {
    adnl::AdnlNodeIdShort peer;
    bool rldp{false};
    bool emitted{false};
    std::string channel;
    td::Promise<td::BufferSlice> promise;
    td::Timestamp deadline;
    td::BufferSlice body;
  };

  enum class OpKind { ping, query, send, reset };

  struct PendingOp {
    OpKind kind;
    std::string channel;
    td::uint64 seq{0};
    td::Timestamp deadline;
    size_t max_answer{0};
    td::int64 ping_value{0};
  };

  std::shared_ptr<Hub> hub_;
  PrivateKey key_;
  td::uint16 port_;
  AddressPolicy policy_;
  bool ipv4_egress_;

  PublicKey local_pub_;
  adnl::AdnlNodeIdFull local_full_;
  adnl::AdnlNodeIdShort local_id_;

  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::Adnl> adnl_;
  td::actor::ActorOwn<adnl::AdnlNetworkManager> network_manager_;
  td::actor::ActorOwn<rldp2::Rldp> rldp2_;

  td::uint64 gen_{0};  // the live control connection, 0 when none
  std::map<std::string, Channel> channels_;
  std::map<td::uint32, PendingOp> pending_;
  std::map<td::uint32, Incoming> incoming_;
  td::uint32 last_incoming_id_{0};
  td::uint64 op_seq_{0};

  td::uint64 dropped_incoming_{0};
  td::uint64 reported_dropped_incoming_{0};
  td::Timestamp next_drop_report_;

  static std::string key_hex(const adnl::AdnlNodeIdFull &full) {
    return lower_hex(full.pubkey().ed25519_value().raw().as_slice());
  }
  std::string local_key_hex() const {
    return key_hex(local_full_);
  }

  td::uint32 next_incoming_id() {
    do {
      last_incoming_id_++;
    } while (last_incoming_id_ == 0 || incoming_.count(last_incoming_id_) > 0);
    return last_incoming_id_;
  }

  std::string new_channel(adnl::AdnlNodeIdShort peer, adnl::AdnlNodeIdFull peer_full, bool inbound) {
    std::string handle(16, '\0');
    do {
      td::Random::secure_bytes(td::MutableSlice(handle));
    } while (channels_.count(handle) > 0);
    channels_.emplace(handle, Channel{peer, std::move(peer_full), inbound, !inbound});
    return handle;
  }

  bool peer_admitted(adnl::AdnlNodeIdShort peer) const {
    for (auto &channel : channels_) {
      if (channel.second.admitted && channel.second.peer == peer) {
        return true;
      }
    }
    return false;
  }

  void drop_incoming(std::map<td::uint32, Incoming>::iterator it) {
    // no network answer: the native stack sends nothing for a failed query
    it->second.promise.set_error(td::Status::Error(ErrorCode::notready, "discarded"));
    incoming_.erase(it);
  }

  void report_drops() {
    if (dropped_incoming_ == reported_dropped_incoming_ || (next_drop_report_ && !next_drop_report_.is_in_past())) {
      return;
    }
    LOG(WARNING) << "incoming queries dropped so far: " << dropped_incoming_;
    reported_dropped_incoming_ = dropped_incoming_;
    next_drop_report_ = td::Timestamp::in(60.0);
  }

  // ---- control stream ----

  void send_frame(std::string json) {
    std::string frame(4, '\0');
    auto size = static_cast<td::uint32>(json.size());
    frame[0] = static_cast<char>(size >> 24);
    frame[1] = static_cast<char>(size >> 16);
    frame[2] = static_cast<char>(size >> 8);
    frame[3] = static_cast<char>(size);
    frame += json;
    hub_->send(gen_, std::move(frame));
  }

  void reply_ok(td::uint32 id, const std::string &result) {
    send_frame("{\"version\":1,\"id\":" + std::to_string(id) + ",\"ok\":true,\"result\":" + result + "}");
  }

  void reply_error(td::uint32 id, td::Slice code) {
    send_frame("{\"version\":1,\"id\":" + std::to_string(id) + ",\"ok\":false,\"error\":\"" + code.str() + "\"}");
  }

  void close_stream() {
    hub_->close(gen_);
    end_connection();
  }

  // everything scoped to a connection ends with it; the ADNL identity and
  // the native peer table stay
  void end_connection() {
    for (auto it = incoming_.begin(); it != incoming_.end();) {
      auto next = std::next(it);
      drop_incoming(it);
      it = next;
    }
    pending_.clear();
    channels_.clear();
    gen_ = 0;
  }

  void handle_item(InboundItem item) {
    switch (item.kind) {
      case InboundItem::Kind::connected:
        end_connection();
        gen_ = item.gen;
        return;
      case InboundItem::Kind::disconnected:
        if (item.gen == gen_) {
          end_connection();
        }
        return;
      case InboundItem::Kind::frame:
        if (item.gen == gen_) {
          handle_frame(std::move(item.body));
        }
        return;
    }
  }

  void handle_frame(std::string body) {
    auto r_value = td::json_decode(td::MutableSlice(body));
    if (r_value.is_error()) {
      close_stream();
      return;
    }
    auto value = r_value.move_as_ok();
    if (value.type() != td::JsonValue::Type::Object || has_duplicate_keys(value)) {
      close_stream();
      return;
    }
    auto &obj = value.get_object();
    auto version = find_field(obj, "version");
    auto id_value = find_field(obj, "id");
    auto op_value = find_field(obj, "op");
    auto params_value = find_field(obj, "params");
    td::uint64 version_number = 0;
    td::uint64 id = 0;
    if (obj.field_values_.size() != 4 || !version || !id_value || !op_value || !params_value ||
        version->type() != td::JsonValue::Type::Number || !parse_canonical_u64(version->get_number(), version_number) ||
        version_number != kApiVersion || id_value->type() != td::JsonValue::Type::Number ||
        !parse_canonical_u64(id_value->get_number(), id) || id == 0 || id > 0xffffffffu ||
        op_value->type() != td::JsonValue::Type::String || params_value->type() != td::JsonValue::Type::Object) {
      close_stream();
      return;
    }
    auto request_id = static_cast<td::uint32>(id);
    if (pending_.count(request_id) > 0) {
      // a reply would be ambiguous
      close_stream();
      return;
    }
    auto op = op_value->get_string().str();
    Params params(params_value->get_object());
    if (op == "info") {
      op_info(request_id, params);
    } else if (op == "dial") {
      op_dial(request_id, params);
    } else if (op == "ping") {
      op_ping(request_id, params);
    } else if (op == "query") {
      op_exchange(request_id, params, false);
    } else if (op == "send") {
      op_exchange(request_id, params, true);
    } else if (op == "reset") {
      op_reset(request_id, params);
    } else if (op == "close") {
      op_close(request_id, params);
    } else if (op == "answer") {
      op_answer(request_id, params);
    } else if (op == "discard") {
      op_discard(request_id, params);
    } else {
      reply_error(request_id, "invalid");
    }
  }

  // ---- operations ----

  void op_info(td::uint32 id, Params &params) {
    if (!params.complete()) {
      reply_error(id, "invalid");
      return;
    }
    reply_ok(id, "{\"adnl_key\":\"" + local_key_hex() + "\",\"adnl_id\":\"" + lower_hex(local_id_.as_slice()) +
                     "\",\"port\":" + std::to_string(port_) + ",\"ipv4_egress\":" + (ipv4_egress_ ? "true" : "false") +
                     ",\"address_policy\":\"" + (policy_ == AddressPolicy::test ? "test" : "public") + "\"}");
  }

  void op_dial(td::uint32 id, Params &params) {
    std::string key;
    std::string ipv4;
    td::uint64 port = 0;
    if (!params.hex("peer_adnl_key", 32, key) || !params.hex("ipv4", 4, ipv4) ||
        !params.number("port", 1, 65535, port) || !params.complete()) {
      reply_error(id, "invalid");
      return;
    }
    auto addr = (static_cast<td::uint32>(static_cast<td::uint8>(ipv4[0])) << 24) |
                (static_cast<td::uint32>(static_cast<td::uint8>(ipv4[1])) << 16) |
                (static_cast<td::uint32>(static_cast<td::uint8>(ipv4[2])) << 8) |
                static_cast<td::uint32>(static_cast<td::uint8>(ipv4[3]));
    // the test policy also admits loopback and private ranges, never
    // "this network", multicast, reserved or broadcast
    bool admitted =
        policy_ == AddressPolicy::test ? ((addr >> 24) != 0 && (addr >> 28) < 0xE) : is_public_unicast_ipv4(addr);
    td::Bits256 raw;
    raw.as_slice().copy_from(key);
    auto peer_full = adnl::AdnlNodeIdFull{pubkeys::Ed25519{raw}};
    auto peer_id = peer_full.compute_short_id();
    if (!admitted || peer_id == local_id_) {
      reply_error(id, "invalid");
      return;
    }
    if (channels_.size() >= kMaxChannels) {
      reply_error(id, "capacity");
      return;
    }
    td::IPAddress target;
    auto S = target.init_ipv4_port(td::IPAddress::ipv4_to_str(addr), static_cast<int>(port));
    if (S.is_error() || !target.is_ipv4()) {
      reply_error(id, "invalid");
      return;
    }
    std::vector<tl_object_ptr<tos_api::adnl_Address>> addrs;
    addrs.push_back(create_tl_object<tos_api::adnl_address_udp>(target.get_ipv4(), target.get_port()));
    auto tladdrlist = create_tl_object<tos_api::adnl_addressList>(
        std::move(addrs), static_cast<td::int32>(td::Clocks::system()), 0, 0, 0);
    auto r_addrlist = adnl::AdnlAddressList::create(tladdrlist);
    if (r_addrlist.is_error()) {
      reply_error(id, "invalid");
      return;
    }
    td::actor::send_closure(adnl_, &adnl::Adnl::add_peer, local_id_, peer_full, r_addrlist.move_as_ok());
    auto handle = new_channel(peer_id, peer_full, false);
    reply_ok(id, "{\"channel\":\"" + lower_hex(handle) + "\",\"local_adnl_key\":\"" + local_key_hex() + "\"}");
  }

  // the channel named by the request, or nullptr after an error reply
  Channel *channel_of(td::uint32 id, const std::string &handle) {
    auto it = channels_.find(handle);
    if (it == channels_.end()) {
      reply_error(id, "closed");
      return nullptr;
    }
    return &it->second;
  }

  td::uint64 start_op(td::uint32 id, OpKind kind, const std::string &handle, td::uint64 timeout_ms, size_t max_answer) {
    PendingOp op;
    op.kind = kind;
    op.channel = handle;
    op.seq = ++op_seq_;
    // the native stack reports its own timeout first; the grace only
    // guarantees a reply if it never does
    op.deadline = td::Timestamp::in(static_cast<double>(timeout_ms) / 1000.0 + 1.0);
    op.max_answer = max_answer;
    pending_[id] = op;
    return op.seq;
  }

  td::Promise<td::BufferSlice> op_promise(td::uint32 id, td::uint64 seq) {
    auto self = actor_id(this);
    auto gen = gen_;
    return td::PromiseCreator::lambda([self, gen, id, seq](td::Result<td::BufferSlice> R) {
      td::actor::send_closure(self, &TransportCore::op_done, gen, id, seq, std::move(R));
    });
  }

  void op_ping(td::uint32 id, Params &params) {
    std::string handle;
    td::uint64 timeout_ms = 0;
    if (!params.hex("channel", 16, handle) || !params.number("timeout_ms", 1, kMaxShortTimeoutMs, timeout_ms) ||
        !params.complete()) {
      reply_error(id, "invalid");
      return;
    }
    if (pending_.size() >= kMaxOutstanding) {
      reply_error(id, "capacity");
      return;
    }
    auto channel = channel_of(id, handle);
    if (!channel) {
      return;
    }
    auto seq = start_op(id, OpKind::ping, handle, timeout_ms, 0);
    td::int64 value = static_cast<td::int64>(td::Random::secure_uint64());
    pending_[id].ping_value = value;
    td::actor::send_closure(adnl_, &adnl::Adnl::send_query, local_id_, channel->peer, "transport-ping",
                            op_promise(id, seq), td::Timestamp::in(static_cast<double>(timeout_ms) / 1000.0),
                            create_serialize_tl_object<tos_api::adnl_ping>(value));
  }

  void op_exchange(td::uint32 id, Params &params, bool rldp) {
    std::string handle;
    std::string body;
    td::uint64 timeout_ms = 0;
    td::uint64 max_answer = 0;
    auto body_limit = rldp ? kMaxSendBody : kAdnlQueryCap;
    auto answer_limit = rldp ? kMaxRldpAnswer : kAdnlQueryCap;
    auto timeout_limit = rldp ? kMaxSendTimeoutMs : kMaxShortTimeoutMs;
    if (!params.hex("channel", 16, handle) || !params.base64("body", body_limit, body) ||
        !params.number("timeout_ms", 1, timeout_limit, timeout_ms) ||
        !params.number("max_answer", 1, answer_limit, max_answer) || !params.complete() || body.empty()) {
      reply_error(id, "invalid");
      return;
    }
    if (pending_.size() >= kMaxOutstanding) {
      reply_error(id, "capacity");
      return;
    }
    auto channel = channel_of(id, handle);
    if (!channel) {
      return;
    }
    auto kind = rldp ? OpKind::send : OpKind::query;
    auto seq = start_op(id, kind, handle, timeout_ms, static_cast<size_t>(max_answer));
    auto timeout = td::Timestamp::in(static_cast<double>(timeout_ms) / 1000.0);
    if (rldp) {
      // the native receive limit covers the rldp.answer wrapper as well; the
      // exact bound on the answer itself is checked in op_done
      td::actor::send_closure(rldp2_, &rldp2::Rldp::send_query_ex, local_id_, channel->peer, "transport-send",
                              op_promise(id, seq), timeout, td::BufferSlice{body}, max_answer + kRldpAnswerWrapper);
    } else {
      td::actor::send_closure(adnl_, &adnl::Adnl::send_query, local_id_, channel->peer, "transport-query",
                              op_promise(id, seq), timeout, td::BufferSlice{body});
    }
  }

  void op_reset(td::uint32 id, Params &params) {
    std::string handle;
    td::uint64 timeout_ms = 0;
    if (!params.hex("channel", 16, handle) || !params.number("timeout_ms", 1, kMaxShortTimeoutMs, timeout_ms) ||
        !params.complete()) {
      reply_error(id, "invalid");
      return;
    }
    if (pending_.size() >= kMaxOutstanding) {
      reply_error(id, "capacity");
      return;
    }
    auto channel = channel_of(id, handle);
    if (!channel) {
      return;
    }
    auto seq = start_op(id, OpKind::reset, handle, timeout_ms, 0);
    auto self = actor_id(this);
    auto gen = gen_;
    td::actor::send_closure(adnl_, &adnl::Adnl::reset_peer_channel, local_id_, channel->peer,
                            td::PromiseCreator::lambda([self, gen, id, seq](td::Result<td::Unit> R) {
                              td::Result<td::BufferSlice> converted;
                              if (R.is_error()) {
                                converted = R.move_as_error();
                              } else {
                                converted = td::BufferSlice{};
                              }
                              td::actor::send_closure(self, &TransportCore::op_done, gen, id, seq,
                                                      std::move(converted));
                            }));
  }

  void op_close(td::uint32 id, Params &params) {
    std::string handle;
    if (!params.hex("channel", 16, handle) || !params.complete()) {
      reply_error(id, "invalid");
      return;
    }
    if (channels_.erase(handle) > 0) {
      std::vector<td::uint32> cancelled;
      for (auto &op : pending_) {
        if (op.second.channel == handle) {
          cancelled.push_back(op.first);
        }
      }
      for (auto op_id : cancelled) {
        pending_.erase(op_id);
        reply_error(op_id, "closed");
      }
      for (auto it = incoming_.begin(); it != incoming_.end();) {
        auto next = std::next(it);
        if (it->second.channel == handle) {
          drop_incoming(it);
        }
        it = next;
      }
    }
    reply_ok(id, "{}");
  }

  void op_answer(td::uint32 id, Params &params) {
    td::uint64 incoming_id = 0;
    std::string body;
    if (!params.number("incoming_id", 1, 0xffffffffu, incoming_id) || !params.base64("body", kAdnlQueryCap, body) ||
        !params.complete()) {
      reply_error(id, "invalid");
      return;
    }
    auto it = incoming_.find(static_cast<td::uint32>(incoming_id));
    if (it == incoming_.end() || !it->second.emitted) {
      reply_error(id, "closed");
      return;
    }
    auto limit = it->second.rldp ? kMaxRldpAnswer : kAdnlQueryCap;
    if (body.size() > limit) {
      // the incoming query stays live for a valid answer or a discard
      reply_error(id, "invalid");
      return;
    }
    auto channel = channels_.find(it->second.channel);
    if (channel != channels_.end()) {
      channel->second.admitted = true;
    }
    it->second.promise.set_value(td::BufferSlice{body});
    incoming_.erase(it);
    reply_ok(id, "{}");
  }

  void op_discard(td::uint32 id, Params &params) {
    td::uint64 incoming_id = 0;
    if (!params.number("incoming_id", 1, 0xffffffffu, incoming_id) || !params.complete()) {
      reply_error(id, "invalid");
      return;
    }
    auto it = incoming_.find(static_cast<td::uint32>(incoming_id));
    if (it != incoming_.end() && it->second.emitted) {
      drop_incoming(it);
    }
    reply_ok(id, "{}");
  }

  // ---- completions ----

  static td::Slice error_code(const td::Status &status) {
    return status.code() == ErrorCode::timeout ? td::Slice("timeout") : td::Slice("unavailable");
  }

 public:
  void op_done(td::uint64 gen, td::uint32 id, td::uint64 seq, td::Result<td::BufferSlice> R) {
    if (gen != gen_) {
      return;
    }
    auto it = pending_.find(id);
    if (it == pending_.end() || it->second.seq != seq) {
      return;
    }
    auto op = it->second;
    if (R.is_error()) {
      pending_.erase(it);
      reply_error(id, error_code(R.error()));
      return;
    }
    auto answer = R.move_as_ok();
    std::string body;
    switch (op.kind) {
      case OpKind::ping: {
        auto r_pong = fetch_tl_object<tos_api::adnl_pong>(std::move(answer), true);
        if (r_pong.is_error() || r_pong.ok()->value_ != op.ping_value) {
          pending_.erase(it);
          reply_error(id, "unavailable");
          return;
        }
        break;
      }
      case OpKind::query:
      case OpKind::send:
        if (answer.size() > op.max_answer) {
          pending_.erase(it);
          reply_error(id, "unavailable");
          return;
        }
        body = answer.as_slice().str();
        break;
      case OpKind::reset:
        break;
    }
    auto channel = channels_.find(op.channel);
    if (channel == channels_.end()) {
      pending_.erase(it);
      reply_error(id, "closed");
      return;
    }
    // the identities come from the native peer table, never from the request
    auto self = actor_id(this);
    auto peer = channel->second.peer;
    td::actor::send_closure(adnl_, &adnl::Adnl::get_peer_node, local_id_, peer,
                            td::PromiseCreator::lambda([self, gen, id, seq, peer, body = std::move(body)](
                                                           td::Result<adnl::AdnlNode> node) mutable {
                              td::actor::send_closure(self, &TransportCore::op_identified, gen, id, seq, peer,
                                                      std::move(node), std::move(body));
                            }));
  }

  void op_identified(td::uint64 gen, td::uint32 id, td::uint64 seq, adnl::AdnlNodeIdShort peer,
                     td::Result<adnl::AdnlNode> node, std::string body) {
    if (gen != gen_) {
      return;
    }
    auto it = pending_.find(id);
    if (it == pending_.end() || it->second.seq != seq) {
      return;
    }
    auto kind = it->second.kind;
    pending_.erase(it);
    if (node.is_error() || node.ok().compute_short_id() != peer) {
      reply_error(id, "unavailable");
      return;
    }
    std::string result =
        "{\"local_adnl_key\":\"" + local_key_hex() + "\",\"peer_adnl_key\":\"" + key_hex(node.ok().pub_id()) + "\"";
    if (kind == OpKind::query || kind == OpKind::send) {
      result += ",\"body\":\"" + td::base64_encode(body) + "\"";
    }
    result += "}";
    reply_ok(id, result);
  }

 private:
  void sweep() {
    std::vector<td::uint32> expired;
    for (auto &op : pending_) {
      if (op.second.deadline.is_in_past()) {
        expired.push_back(op.first);
      }
    }
    for (auto id : expired) {
      pending_.erase(id);
      reply_error(id, "timeout");
    }
    for (auto it = incoming_.begin(); it != incoming_.end();) {
      auto next = std::next(it);
      if (it->second.deadline.is_in_past()) {
        drop_incoming(it);
      }
      it = next;
    }
  }
};

// ---- start-up checks ----

// the socket directory must be private, and no directory above it may be
// replaceable by another user: each ancestor is owned by root or this user
// and is not writable by group or others unless it is sticky
td::Status check_private_directory(const std::string &socket_path) {
  std::string path = socket_path;
  if (path.empty() || path[0] != '/') {
    char cwd[4096];
    if (::getcwd(cwd, sizeof(cwd)) == nullptr) {
      return td::Status::Error("cannot resolve the socket path");
    }
    path = std::string(cwd) + "/" + path;
  }
  auto slash = path.rfind('/');
  std::string dir = slash == 0 ? "/" : path.substr(0, slash);
  std::vector<std::string> ancestors;
  size_t start = 1;
  while (start < dir.size()) {
    auto next = dir.find('/', start);
    if (next == std::string::npos) {
      next = dir.size();
    }
    auto component = dir.substr(start, next - start);
    if (component == "." || component == "..") {
      return td::Status::Error("the socket path must not contain . or .. components");
    }
    if (!component.empty()) {
      ancestors.push_back(dir.substr(0, next));
    }
    start = next + 1;
  }
  if (ancestors.empty()) {
    return td::Status::Error("the socket directory must not be the root directory");
  }
  ancestors.pop_back();  // the socket directory itself is checked below
  ancestors.insert(ancestors.begin(), "/");
  for (auto &ancestor : ancestors) {
    struct stat ast{};
    if (::stat(ancestor.c_str(), &ast) != 0 || !S_ISDIR(ast.st_mode) ||
        (ast.st_uid != 0 && ast.st_uid != ::geteuid()) ||
        ((ast.st_mode & (S_IWGRP | S_IWOTH)) != 0 && (ast.st_mode & S_ISVTX) == 0)) {
      return td::Status::Error("a directory above the socket directory can be replaced by another user");
    }
  }
  struct stat st{};
  if (::lstat(dir.c_str(), &st) != 0) {
    return td::Status::Error("the socket directory does not exist");
  }
  if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 077) != 0) {
    return td::Status::Error(
        "the socket directory must be a directory owned by this user with no group or other "
        "permissions");
  }
  return td::Status::OK();
}

td::Result<PrivateKey> load_or_create_key(const std::string &path) {
  int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0 && errno == ENOENT) {
    auto key = PrivateKey{privkeys::Ed25519::random()};
    auto bytes = key.export_as_slice();
    if (bytes.size() != kKeyFileBytes) {
      return td::Status::Error("unexpected key encoding size");
    }
    int out = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) {
      return td::Status::Error(PSLICE() << "cannot create the key file: " << std::strerror(errno));
    }
    bool ok = write_full_file(out, bytes.as_slice()) && ::fsync(out) == 0;
    ::close(out);
    if (!ok) {
      return td::Status::Error("cannot write the key file");
    }
    auto slash = path.rfind('/');
    std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    // the new name must be durable too, or a crash could lose the identity
    int dir_fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
      return td::Status::Error("cannot open the key file directory");
    }
    bool synced = ::fsync(dir_fd) == 0;
    ::close(dir_fd);
    if (!synced) {
      return td::Status::Error("cannot sync the key file directory");
    }
    return std::move(key);
  }
  if (fd < 0) {
    return td::Status::Error(PSLICE() << "cannot open the key file: " << std::strerror(errno));
  }
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 077) != 0) {
    ::close(fd);
    return td::Status::Error(
        "the key file must be a regular file owned by this user with no group or other "
        "permissions");
  }
  if (static_cast<size_t>(st.st_size) != kKeyFileBytes) {
    ::close(fd);
    return td::Status::Error("the key file has the wrong size");
  }
  td::SecureString bytes(kKeyFileBytes);
  bool ok = read_full(fd, bytes.as_mutable_slice().data(), kKeyFileBytes);
  ::close(fd);
  if (!ok) {
    return td::Status::Error("cannot read the key file");
  }
  auto r_key = PrivateKey::import(bytes.as_slice());
  if (r_key.is_error()) {
    return td::Status::Error("the key file does not hold a key");
  }
  auto key = r_key.move_as_ok();
  if (!key.compute_public_key().is_ed25519()) {
    return td::Status::Error("the key file does not hold an Ed25519 key");
  }
  return std::move(key);
}

td::Status check_port_bindable(td::uint16 &port) {
  sockaddr_in any{};
  any.sin_family = AF_INET;
  any.sin_port = htons(port);
  any.sin_addr.s_addr = INADDR_ANY;
  td::IPAddress addr;
  TRY_STATUS(addr.init_sockaddr(reinterpret_cast<sockaddr *>(&any), sizeof(any)));
  TRY_RESULT(fd, td::UdpSocketFd::open(addr));
  TRY_RESULT(local, fd.get_local_address());
  port = static_cast<td::uint16>(local.get_port());
  fd.close();
  return td::Status::OK();
}

// must run before any other thread starts: the umask it narrows for the bind
// is process-wide, so a file another thread created meanwhile would get it
td::Result<int> open_control_socket(const std::string &path) {
  sockaddr_un addr{};
  if (path.empty() || path.size() >= sizeof(addr.sun_path)) {
    return td::Status::Error("the socket path is empty or too long");
  }
  struct stat st{};
  if (::lstat(path.c_str(), &st) == 0) {
    // only a stale socket of this user is replaced
    if (!S_ISSOCK(st.st_mode) || st.st_uid != ::geteuid()) {
      return td::Status::Error("the socket path exists and is not a socket of this user");
    }
    if (::unlink(path.c_str()) != 0) {
      return td::Status::Error("cannot replace the stale socket");
    }
  }
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return td::Status::Error("cannot create the control socket");
  }
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.data(), path.size());
  auto old_mask = ::umask(077);
  int bound = ::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
  ::umask(old_mask);
  if (bound != 0 || ::chmod(path.c_str(), 0600) != 0 || ::listen(fd, 4) != 0) {
    ::close(fd);
    return td::Status::Error("cannot bind the control socket");
  }
  return fd;
}

}  // namespace adnl_transport

}  // namespace tos

namespace {

void on_stop_signal(int) {
  tos::adnl_transport::g_stop.store(true, std::memory_order_release);
}

int usage() {
  std::fprintf(stderr,
               "usage: tos-adnl-transport --socket PATH --key-file PATH --port N [--address-policy public|test] "
               "[--ipv4-egress auto|off] [--verbosity N] [--version]\n");
  return 2;
}

}  // namespace

int main(int argc, char *argv[]) {
  using namespace tos::adnl_transport;
  SET_VERBOSITY_LEVEL(verbosity_WARNING);
  td::set_default_failure_signal_handler().ensure();

  Config config;
  bool have_port = false;
  for (int i = 1; i < argc; i++) {
    auto arg = td::Slice(argv[i]);
    auto next = [&](td::Slice &value) {
      if (i + 1 >= argc) {
        return false;
      }
      value = td::Slice(argv[++i]);
      return true;
    };
    td::Slice value;
    if (arg == "-V" || arg == "--version") {
      std::cout << "tos-adnl-transport build information: [ Commit: " << GitMetadata::CommitSHA1()
                << ", Date: " << GitMetadata::CommitDate() << "]\n";
      return 0;
    } else if (arg == "--socket" && next(value)) {
      config.socket_path = value.str();
    } else if (arg == "--key-file" && next(value)) {
      config.key_file = value.str();
    } else if (arg == "--port" && next(value)) {
      td::uint64 port = 0;
      if (!(value == "0" || parse_canonical_u64(value, port)) || port > 65535) {
        return usage();
      }
      config.port = static_cast<td::uint16>(port);
      have_port = true;
    } else if (arg == "--address-policy" && next(value)) {
      if (value == "public") {
        config.policy = AddressPolicy::public_unicast;
      } else if (value == "test") {
        config.policy = AddressPolicy::test;
      } else {
        return usage();
      }
    } else if (arg == "--ipv4-egress" && next(value)) {
      if (value == "auto") {
        config.egress_forced_off = false;
      } else if (value == "off") {
        config.egress_forced_off = true;
      } else {
        return usage();
      }
    } else if ((arg == "-v" || arg == "--verbosity") && next(value)) {
      auto r_level = td::to_integer_safe<int>(value);
      if (r_level.is_error()) {
        return usage();
      }
      SET_VERBOSITY_LEVEL(VERBOSITY_NAME(FATAL) + r_level.ok());
    } else {
      return usage();
    }
  }
  if (config.socket_path.empty() || config.key_file.empty() || !have_port) {
    return usage();
  }

  auto S = check_private_directory(config.socket_path);
  if (S.is_error()) {
    LOG(ERROR) << "refusing to start: " << S.message();
    return 1;
  }
  auto r_key = load_or_create_key(config.key_file);
  if (r_key.is_error()) {
    LOG(ERROR) << "refusing to start: " << r_key.error().message();
    return 1;
  }
  S = check_port_bindable(config.port);
  if (S.is_error()) {
    LOG(ERROR) << "refusing to start: cannot bind UDP port " << config.port << ": " << S.message();
    return 1;
  }
  bool ipv4_egress = !config.egress_forced_off && host_has_ipv4_default_route();

  struct sigaction stop_action{};
  stop_action.sa_handler = on_stop_signal;
  sigemptyset(&stop_action.sa_mask);
  ::sigaction(SIGTERM, &stop_action, nullptr);
  ::sigaction(SIGINT, &stop_action, nullptr);
  ::signal(SIGPIPE, SIG_IGN);

  // the last refusal, taken before anything runs; a client that connects
  // early waits in the listen backlog
  auto r_listen = open_control_socket(config.socket_path);
  if (r_listen.is_error()) {
    LOG(ERROR) << "refusing to start: " << r_listen.error().message();
    return 1;
  }
  int listen_fd = r_listen.move_as_ok();

  auto hub = std::make_shared<Hub>();
  td::actor::Scheduler scheduler({2});
  td::actor::ActorOwn<TransportCore> core;
  scheduler.run_in_context([&] {
    core = td::actor::create_actor<TransportCore>("transport-core", hub, r_key.move_as_ok(), config.port, config.policy,
                                                  ipv4_egress);
  });
  std::thread(acceptor_loop, hub, listen_fd).detach();

  while (scheduler.run(0.1)) {
    if (g_stop.load(std::memory_order_acquire)) {
      break;
    }
  }
  ::unlink(config.socket_path.c_str());
  std::fflush(stderr);
  // the acceptor and connection threads are blocked in system calls; the
  // process ends without unwinding them
  std::_Exit(0);
}
