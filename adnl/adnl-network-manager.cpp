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

    Copyright 2017-2020 Telegram Systems LLP
    Copyright 2025-2026 TOS Blockchain Teams
*/
#include "auto/tl/tos_api.hpp"
#include "td/utils/overloaded.h"

#include "adnl-network-manager.hpp"
#include "adnl-peer-table.h"

namespace tos {

namespace adnl {

void AdnlNetworkManagerImpl::suppress_packets_until(td::Timestamp until, td::Promise<PacketSuppressionStats> promise) {
  if (!until || until.is_in_past()) {
    promise.set_error(td::Status::Error("packet suppression deadline must be in the future"));
    return;
  }
  if (packet_suppression_promise_) {
    promise.set_error(td::Status::Error("packet suppression is already active"));
    return;
  }
  packet_suppression_until_ = until;
  packet_suppression_stats_ = {};
  packet_suppression_promise_ = std::move(promise);
  alarm_timestamp().relax(until);
}

void AdnlNetworkManagerImpl::finish_packet_suppression() {
  if (!packet_suppression_promise_) {
    return;
  }
  auto promise = std::move(*packet_suppression_promise_);
  packet_suppression_promise_ = {};
  packet_suppression_until_ = {};
  auto stats = packet_suppression_stats_;
  packet_suppression_stats_ = {};
  promise.set_value(std::move(stats));
}

bool AdnlNetworkManagerImpl::suppress_packet(bool inbound) {
  if (!packet_suppression_promise_) {
    return false;
  }
  if (packet_suppression_until_.is_in_past()) {
    finish_packet_suppression();
    return false;
  }
  if (inbound) {
    packet_suppression_stats_.inbound++;
  } else {
    packet_suppression_stats_.outbound++;
  }
  return true;
}

void AdnlNetworkManager::set_enabled(td::uint64, bool, td::Promise<td::Unit> done) {
  done.set_error(td::Status::Error("this network manager cannot turn its traffic off"));
}

void AdnlNetworkManager::get_port_status(td::Promise<std::vector<PortStatus>> promise) {
  promise.set_error(td::Status::Error("this network manager does not report its ports"));
}

td::actor::ActorOwn<AdnlNetworkManager> AdnlNetworkManager::create(td::uint16 port) {
  return td::actor::create_actor<AdnlNetworkManagerImpl>("NetworkManager", port);
}

AdnlNetworkManagerImpl::OutDesc *AdnlNetworkManagerImpl::choose_out_iface(td::uint8 cat, td::uint32 priority) {
  auto it = out_desc_.upper_bound(priority);
  while (true) {
    if (it == out_desc_.begin()) {
      return nullptr;
    }
    it--;

    auto &v = it->second;
    for (auto &x : v) {
      if (x.cat_mask.test(cat)) {
        return &x;
      }
    }
  }
}

size_t AdnlNetworkManagerImpl::add_listening_udp_port(td::uint16 port) {
  auto it = port_2_socket_.find(port);
  if (it != port_2_socket_.end()) {
    return it->second;
  }
  auto idx = udp_sockets_.size();
  udp_sockets_.emplace_back(port);
  port_2_socket_[port] = idx;
  if (enabled_.value()) {
    // A configured port that cannot be opened is a configuration error the operator must see.
    open_socket(idx).ensure();
  }
  return idx;
}

td::Status AdnlNetworkManagerImpl::open_socket(size_t idx) {
  class Callback : public td::UdpServer::Callback {
   public:
    Callback(td::actor::ActorShared<AdnlNetworkManagerImpl> manager, size_t idx, td::uint64 instance)
        : manager_(std::move(manager)), idx_(idx), instance_(instance) {
    }

   private:
    td::actor::ActorShared<AdnlNetworkManagerImpl> manager_;
    size_t idx_;
    td::uint64 instance_;
    void on_udp_message(td::UdpMessage udp_message) override {
      td::actor::send_closure_later(manager_, &AdnlNetworkManagerImpl::receive_udp_message, std::move(udp_message),
                                    idx_, instance_);
    }
    void on_udp_socket_closed() override {
      td::actor::send_closure_later(manager_, &AdnlNetworkManagerImpl::on_udp_socket_closed, idx_);
    }
  };

  auto &socket = udp_sockets_[idx];
  CHECK(socket.server.empty() && !socket.closing);
  auto instance = ++last_instance_;
  TRY_RESULT_ASSIGN(
      socket.server,
      td::UdpServer::create("udp server", socket.port, std::make_unique<Callback>(actor_shared(this), idx, instance)));
  socket.instance = instance;
  return td::Status::OK();
}

void AdnlNetworkManagerImpl::close_socket(size_t idx) {
  auto &socket = udp_sockets_[idx];
  socket.instance = 0;
  socket.closing = true;
  socket.server.reset();
}

void AdnlNetworkManagerImpl::on_udp_socket_closed(size_t idx) {
  udp_sockets_[idx].closing = false;
  update_sockets();
}

void AdnlNetworkManagerImpl::reopen_socket(size_t idx) {
  auto &socket = udp_sockets_[idx];
  if (auto status = open_socket(idx); status.is_error()) {
    socket.failed_attempts++;
    socket.retry_at = td::Timestamp::in(1.0);
    if (!socket.log_failure_at || socket.log_failure_at.is_in_past()) {
      LOG(ERROR) << this << ": cannot open UDP port " << socket.port << " again after " << socket.failed_attempts
                 << " attempt(s), still trying: " << status;
      socket.log_failure_at = td::Timestamp::in(60.0);
    }
    return;
  }
  LOG(INFO) << this << ": UDP port " << socket.port << " is open again";
  socket.failed_attempts = 0;
  socket.retry_at = {};
  socket.log_failure_at = {};
  // A proxy forwards packets only to a port that has registered with it.
  for (auto &[_, descs] : out_desc_) {
    for (auto &desc : descs) {
      if (desc.is_proxy() && desc.socket_idx == idx) {
        proxy_register(desc);
      }
    }
  }
}

void AdnlNetworkManagerImpl::update_sockets() {
  bool done = true;
  for (size_t idx = 0; idx < udp_sockets_.size(); idx++) {
    auto &socket = udp_sockets_[idx];
    if (enabled_.value()) {
      if (socket.server.empty() && !socket.closing && (!socket.retry_at || socket.retry_at.is_in_past())) {
        reopen_socket(idx);
      }
      if (socket.retry_at) {
        alarm_timestamp().relax(socket.retry_at);
      }
      done &= !socket.server.empty();
    } else {
      if (!socket.server.empty()) {
        close_socket(idx);
      }
      socket.failed_attempts = 0;
      socket.retry_at = {};
      socket.log_failure_at = {};
      done &= !socket.closing;
    }
  }
  if (done) {
    enabled_waiters_.finish();
  }
}

void AdnlNetworkManagerImpl::set_enabled(td::uint64 generation, bool enabled, td::Promise<td::Unit> done) {
  TRY_RESULT_PROMISE(done, is_new, enabled_.request(generation, enabled));
  if (is_new) {
    LOG(WARNING) << this << ": native ADNL traffic is turned " << (enabled ? "on" : "off");
    enabled_waiters_.cancel();
  }
  enabled_waiters_.add(std::move(done));
  update_sockets();
}

void AdnlNetworkManagerImpl::get_port_status(td::Promise<std::vector<PortStatus>> promise) {
  std::vector<PortStatus> result;
  for (const auto &socket : udp_sockets_) {
    auto state = PortStatus::State::closed;
    if (!socket.server.empty()) {
      state = PortStatus::State::open;
    } else if (socket.closing) {
      state = PortStatus::State::closing;
    } else if (enabled_.value()) {
      state = PortStatus::State::retrying;
    }
    result.push_back(PortStatus{socket.port, state, socket.failed_attempts});
  }
  promise.set_value(std::move(result));
}

void AdnlNetworkManagerImpl::add_self_addr(td::IPAddress addr, AdnlCategoryMask cat_mask, td::uint32 priority) {
  auto port = td::narrow_cast<td::uint16>(addr.get_port());
  size_t idx = add_listening_udp_port(port);
  add_in_addr(InDesc{port, nullptr, cat_mask}, idx);
  auto d = OutDesc{port, td::IPAddress{}, nullptr, idx};
  for (auto &it : out_desc_[priority]) {
    if (it == d) {
      it.cat_mask |= cat_mask;
      return;
    }
  }

  d.cat_mask = cat_mask;
  out_desc_[priority].push_back(std::move(d));
}

void AdnlNetworkManagerImpl::add_proxy_addr(td::IPAddress addr, td::uint16 local_port, std::shared_ptr<AdnlProxy> proxy,
                                            AdnlCategoryMask cat_mask, td::uint32 priority) {
  size_t idx = add_listening_udp_port(local_port);
  add_in_addr(InDesc{local_port, proxy, cat_mask}, idx);
  auto d = OutDesc{local_port, addr, proxy, idx};
  for (auto &it : out_desc_[priority]) {
    if (it == d) {
      it.cat_mask |= cat_mask;
      return;
    }
  }
  d.cat_mask = cat_mask;
  proxy_register(d);
  out_desc_[priority].push_back(std::move(d));
}

void AdnlNetworkManagerImpl::receive_udp_message(td::UdpMessage message, size_t idx, td::uint64 instance) {
  if (idx < udp_sockets_.size() && udp_sockets_[idx].instance != instance) {
    return;  // read before its socket was closed
  }
  if (!callback_) {
    LOG(ERROR) << this << ": dropping IN message [?->?]: peer table unitialized";
    return;
  }
  if (message.error.is_error()) {
    VLOG(ADNL_WARNING) << this << ": dropping ERROR message: " << message.error;
    return;
  }
  if (message.data.size() < 32) {
    VLOG(ADNL_WARNING) << this << ": received too small proxy packet of size " << message.data.size();
    return;
  }
  if (suppress_packet(true)) {
    return;
  }
  if (message.data.size() >= get_mtu() + 128) {
    VLOG(ADNL_NOTICE) << this << ": received huge packet of size " << message.data.size();
  }
  if (idx >= udp_sockets_.size()) {
    VLOG(ADNL_ERROR) << this << ": dropping message to unknown socket #" << idx;
    return;
  }
  auto &socket = udp_sockets_[idx];
  AdnlCategoryMask cat_mask;
  bool from_proxy = false;
  if (socket.allow_proxy) {
    td::Bits256 x;
    x.as_slice().copy_from(message.data.as_slice().truncate(32));
    auto it = proxy_addrs_.find(x);
    if (it != proxy_addrs_.end()) {
      from_proxy = true;
      CHECK(it->second < in_desc_.size());
      auto &proxy_iface = in_desc_[it->second];
      CHECK(proxy_iface.is_proxy());
      auto R = in_desc_[it->second].proxy->decrypt(std::move(message.data));
      if (R.is_error()) {
        VLOG(ADNL_WARNING) << this << ": failed to decrypt proxy mesage: " << R.move_as_error();
        return;
      }
      auto packet = R.move_as_ok();
      if (packet.flags & 1) {
        message.address.init_host_port(td::IPAddress::ipv4_to_str(packet.ip), packet.port).ensure();
      } else {
        message.address = td::IPAddress{};
      }
      if ((packet.flags & 6) == 6) {
        if (packet.seqno <= 0 || packet.adnl_start_time < 0) {
          VLOG(ADNL_WARNING) << this << ": dropping proxy packet: invalid start_time/seqno";
          return;
        }
        if (proxy_iface.received.packet_is_delivered(packet.adnl_start_time, packet.seqno)) {
          VLOG(ADNL_WARNING) << this << ": dropping duplicate proxy packet";
          return;
        }
      }
      if (packet.flags & 8) {
        if (packet.date < td::Clocks::system() - 60 || packet.date > td::Clocks::system() + 60) {
          VLOG(ADNL_WARNING) << this << ": dropping proxy packet: bad time " << packet.date;
          return;
        }
      }
      if (!(packet.flags & (1 << 16))) {
        VLOG(ADNL_WARNING) << this << ": dropping proxy packet: packet has outbound flag";
        return;
      }
      if (packet.flags & (1 << 17)) {
        auto F = fetch_tl_object<tos_api::adnl_ProxyControlPacket>(std::move(packet.data), true);
        if (F.is_error()) {
          VLOG(ADNL_WARNING) << this << ": dropping proxy packet: bad control packet";
          return;
        }
        tos_api::downcast_call(*F.move_as_ok().get(),
                               td::overloaded(
                                   [&](const tos_api::adnl_proxyControlPacketPing &f) {
                                     auto &v = *proxy_iface.out_desc;
                                     auto data =
                                         create_serialize_tl_object<tos_api::adnl_proxyControlPacketPong>(f.id_);
                                     AdnlProxy::Packet p;
                                     p.flags = 6 | (1 << 17);
                                     p.ip = 0;
                                     p.port = 0;
                                     p.data = std::move(data);
                                     p.adnl_start_time = Adnl::adnl_start_time();
                                     p.seqno = ++v.out_seqno;

                                     auto enc = v.proxy->encrypt(std::move(p));

                                     td::UdpMessage M;
                                     M.address = v.proxy_addr;
                                     M.data = std::move(enc);

                                     td::actor::send_closure(socket.server, &td::UdpServer::send, std::move(M));
                                   },
                                   [&](const tos_api::adnl_proxyControlPacketPong &f) {},
                                   [&](const tos_api::adnl_proxyControlPacketRegister &f) {}));
        return;
      }
      message.data = std::move(packet.data);
      cat_mask = in_desc_[it->second].cat_mask;
    }
  }
  if (!from_proxy) {
    if (socket.in_desc == std::numeric_limits<size_t>::max()) {
      VLOG(ADNL_WARNING) << this << ": received bad packet to proxy-only listenung port";
      return;
    }
    cat_mask = in_desc_[socket.in_desc].cat_mask;
  }
  if (message.data.size() >= get_mtu()) {
    VLOG(ADNL_NOTICE) << this << ": received huge packet of size " << message.data.size();
  }
  received_messages_++;
  if (received_messages_ % 64 == 0) {
    VLOG(ADNL_DEBUG) << this << ": received " << received_messages_ << " udp messages";
  }

  VLOG(ADNL_EXTRA_DEBUG) << this << ": received message of size " << message.data.size();
  callback_->receive_packet(message.address, cat_mask, std::move(message.data));
}

void AdnlNetworkManagerImpl::send_udp_packet(AdnlNodeIdShort src_id, AdnlNodeIdShort dst_id, td::IPAddress dst_addr,
                                             td::uint32 priority, td::BufferSlice data) {
  auto it = adnl_id_2_cat_.find(src_id);
  if (it == adnl_id_2_cat_.end()) {
    VLOG(ADNL_WARNING) << this << ": dropping OUT message [" << src_id << "->" << dst_id << "]: unknown src";
    return;
  }

  auto out = choose_out_iface(it->second, priority);
  if (!out) {
    VLOG(ADNL_WARNING) << this << ": dropping OUT message [" << src_id << "->" << dst_id << "]: no out rules";
    return;
  }

  auto &v = *out;
  auto &socket = udp_sockets_[v.socket_idx];
  if (socket.server.empty()) {
    return;
  }

  if (suppress_packet(false)) {
    return;
  }

  if (!v.is_proxy()) {
    td::UdpMessage M;
    M.address = dst_addr;
    M.data = std::move(data);

    if (M.data.size() > get_mtu()) {
      VLOG(ADNL_ERROR) << this << ": dropping OUT message [" << src_id << "->" << dst_id
                       << "]: too big: size=" << M.data.size() << " mtu=" << get_mtu();
      return;
    }

    td::actor::send_closure(socket.server, &td::UdpServer::send, std::move(M));
  } else {
    AdnlProxy::Packet p;
    p.flags = 7;
    p.ip = dst_addr.get_ipv4();
    p.port = static_cast<td::uint16>(dst_addr.get_port());
    p.data = std::move(data);
    p.adnl_start_time = Adnl::adnl_start_time();
    p.seqno = ++v.out_seqno;

    auto enc = v.proxy->encrypt(std::move(p));

    td::UdpMessage M;
    M.address = v.proxy_addr;
    M.data = std::move(enc);

    td::actor::send_closure(socket.server, &td::UdpServer::send, std::move(M));
  }
}

void AdnlNetworkManagerImpl::proxy_register(OutDesc &desc) {
  auto &socket = udp_sockets_[desc.socket_idx];
  if (socket.server.empty()) {
    return;  // registered as soon as the port opens
  }
  auto data = create_serialize_tl_object<tos_api::adnl_proxyControlPacketRegister>(0, 0);
  AdnlProxy::Packet p;
  p.flags = 6 | (1 << 17);
  p.ip = 0;
  p.port = 0;
  p.data = std::move(data);
  p.adnl_start_time = Adnl::adnl_start_time();
  p.seqno = ++desc.out_seqno;

  auto enc = desc.proxy->encrypt(std::move(p));

  td::UdpMessage M;
  M.address = desc.proxy_addr;
  M.data = std::move(enc);

  td::actor::send_closure(socket.server, &td::UdpServer::send, std::move(M));
}

void AdnlNetworkManagerImpl::alarm() {
  if (packet_suppression_promise_ && packet_suppression_until_.is_in_past()) {
    finish_packet_suppression();
  }
  if (register_proxies_at_.is_in_past()) {
    register_proxies_at_ = td::Timestamp::in(60.0);
    for (auto &vec : out_desc_) {
      for (auto &desc : vec.second) {
        if (desc.is_proxy()) {
          proxy_register(desc);
        }
      }
    }
  }
  alarm_timestamp() = register_proxies_at_;
  if (packet_suppression_promise_) {
    alarm_timestamp().relax(packet_suppression_until_);
  }
  update_sockets();
}

}  // namespace adnl

}  // namespace tos
