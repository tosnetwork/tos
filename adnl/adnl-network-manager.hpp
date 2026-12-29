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
#pragma once

#include <map>

#include "common/numbered-setting.h"
#include "td/actor/PromiseFuture.h"
#include "td/actor/actor.h"
#include "td/net/TcpListener.h"
#include "td/net/UdpServer.h"
#include "td/utils/BufferedUdp.h"

#include "adnl-network-manager.h"
#include "adnl-received-mask.h"

namespace td {
class UdpServer;
}

namespace tos {

namespace adnl {

class AdnlPeerTable;

class AdnlNetworkManagerImpl : public AdnlNetworkManager {
 public:
  struct OutDesc {
    td::uint16 port;
    td::IPAddress proxy_addr;
    std::shared_ptr<AdnlProxy> proxy;
    size_t socket_idx;
    td::int64 out_seqno{0};
    AdnlCategoryMask cat_mask{0};

    bool is_proxy() const {
      return proxy != nullptr;
    }
    bool operator==(const OutDesc &with) const {
      if (port != with.port) {
        return false;
      }
      if (!is_proxy()) {
        return !with.is_proxy();
      }
      if (!with.is_proxy()) {
        return false;
      }
      return proxy_addr == with.proxy_addr && proxy->id() == with.proxy->id();
    }
  };
  struct InDesc {
    td::uint16 port;
    std::shared_ptr<AdnlProxy> proxy;
    AdnlCategoryMask cat_mask;
    AdnlReceivedMaskVersion received{};
    OutDesc *out_desc = nullptr;
    bool is_proxy() const {
      return proxy != nullptr;
    }
    bool operator==(const InDesc &with) const {
      if (port != with.port) {
        return false;
      }
      if (!is_proxy()) {
        return !with.is_proxy();
      }
      if (!with.is_proxy()) {
        return false;
      }
      return proxy->id() == with.proxy->id();
    }
  };
  struct UdpSocketDesc {
    explicit UdpSocketDesc(td::uint16 port) : port(port) {
    }
    td::uint16 port;
    // Empty unless the port is open.
    td::actor::ActorOwn<td::UdpServer> server;
    // Tells the packets of this server from those an earlier one left in the mailbox. Zero while the
    // port is not open.
    td::uint64 instance{0};
    // The last server was told to stop and has not reported yet that its socket is closed.
    bool closing{false};
    td::uint32 failed_attempts{0};
    td::Timestamp retry_at;
    td::Timestamp log_failure_at;
    size_t in_desc{std::numeric_limits<size_t>::max()};
    bool allow_proxy{false};
  };

  OutDesc *choose_out_iface(td::uint8 cat, td::uint32 priority);

  AdnlNetworkManagerImpl(td::uint16 out_udp_port) : out_udp_port_(out_udp_port) {
  }

  void install_callback(std::unique_ptr<Callback> callback) override {
    callback_ = std::move(callback);
  }

  void set_enabled(td::uint64 generation, bool enabled, td::Promise<td::Unit> done) override;
  void get_port_status(td::Promise<std::vector<PortStatus>> promise) override;

  void alarm() override;
  void start_up() override {
    register_proxies_at_ = td::Timestamp::in(60.0);
    alarm_timestamp() = register_proxies_at_;
  }

  void add_in_addr(InDesc desc, size_t socket_idx) {
    for (size_t idx = 0; idx < in_desc_.size(); idx++) {
      if (in_desc_[idx] == desc) {
        in_desc_[idx].cat_mask |= desc.cat_mask;
        return;
      }
    }
    if (desc.is_proxy()) {
      udp_sockets_[socket_idx].allow_proxy = true;
      proxy_addrs_[desc.proxy->id()] = in_desc_.size();
    } else {
      CHECK(udp_sockets_[socket_idx].in_desc == std::numeric_limits<size_t>::max());
      udp_sockets_[socket_idx].in_desc = in_desc_.size();
    }
    in_desc_.push_back(std::move(desc));
  }

  void add_self_addr(td::IPAddress addr, AdnlCategoryMask cat_mask, td::uint32 priority) override;
  void add_proxy_addr(td::IPAddress addr, td::uint16 local_port, std::shared_ptr<AdnlProxy> proxy,
                      AdnlCategoryMask cat_mask, td::uint32 priority) override;
  void send_udp_packet(AdnlNodeIdShort src_id, AdnlNodeIdShort dst_id, td::IPAddress dst_addr, td::uint32 priority,
                       td::BufferSlice data) override;
  void suppress_packets_until(td::Timestamp until, td::Promise<PacketSuppressionStats> promise) override;

  void set_local_id_category(AdnlNodeIdShort id, td::uint8 cat) override {
    if (cat == 255) {
      adnl_id_2_cat_.erase(id);
    } else {
      adnl_id_2_cat_[id] = cat;
    }
  }

  size_t add_listening_udp_port(td::uint16 port);
  void receive_udp_message(td::UdpMessage message, size_t idx, td::uint64 instance);
  void proxy_register(OutDesc &desc);

 private:
  bool suppress_packet(bool inbound);
  void finish_packet_suppression();

  td::Status open_socket(size_t idx);
  void close_socket(size_t idx);
  void on_udp_socket_closed(size_t idx);
  // Opens a port that has been closed or could not be opened. A failure schedules the next attempt.
  void reopen_socket(size_t idx);
  // Moves every port towards the state in force and reports once all are there.
  void update_sockets();

  NumberedSetting<bool> enabled_{true};
  GenerationWaiters enabled_waiters_;
  td::uint64 last_instance_ = 0;
  td::Timestamp register_proxies_at_;

  std::unique_ptr<Callback> callback_;

  std::map<td::uint32, std::vector<OutDesc>> out_desc_;
  std::vector<InDesc> in_desc_;
  std::map<td::Bits256, size_t> proxy_addrs_;

  td::uint64 received_messages_ = 0;
  td::uint64 sent_messages_ = 0;

  td::Timestamp packet_suppression_until_;
  td::optional<td::Promise<PacketSuppressionStats>> packet_suppression_promise_;
  PacketSuppressionStats packet_suppression_stats_;

  std::vector<UdpSocketDesc> udp_sockets_;
  std::map<td::uint16, size_t> port_2_socket_;

  std::map<AdnlNodeIdShort, td::uint8> adnl_id_2_cat_;

  td::uint16 out_udp_port_;
};

}  // namespace adnl

}  // namespace tos

namespace td {

inline td::StringBuilder &operator<<(td::StringBuilder &sb, const tos::adnl::AdnlNetworkManagerImpl &manager) {
  sb << manager.print_id();
  return sb;
}

inline td::StringBuilder &operator<<(td::StringBuilder &sb, const tos::adnl::AdnlNetworkManagerImpl *manager) {
  sb << manager->print_id();
  return sb;
}

}  // namespace td
