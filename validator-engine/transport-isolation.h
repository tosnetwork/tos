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
#pragma once

#include <functional>
#include <map>
#include <set>
#include <vector>

#include "adnl/adnl-network-manager.h"
#include "adnl/adnl-peer-table.h"
#include "common/numbered-setting.h"
#include "dht/dht.h"
#include "quic/quic-sender.h"

namespace tos {

// Whether this node talks to a fixed list of addresses only. While it does, QUIC serves nobody else,
// the native ADNL ports are closed and the DHT is off.
struct TransportIsolation {
  // Chosen by the owner of the switch, see NumberedSetting.
  td::uint64 generation = 0;
  bool enabled = false;
  // As IPAddress::get_ipv4 returns them. Empty while not enabled.
  std::set<td::uint32> ipv4 = {};
};

// What the parts have confirmed, which may lag behind what was asked.
struct TransportIsolationStatus {
  td::uint64 generation = 0;
  // The state asked for.
  bool enabled = false;
  std::vector<quic::QuicSender::ServerAllowlistStatus> quic_servers;
  std::vector<adnl::AdnlNetworkManager::PortStatus> adnl_ports;
  // As the DHT last confirmed it, which may have been for an older request.
  bool dht_enabled = true;
  // The generation it has confirmed last.
  td::uint64 dht_confirmed_generation = 0;
};

// In one line for the operator, naming what is still outstanding.
std::string describe(const TransportIsolationStatus &status);

// The parts the switch is made of. Each takes numbered requests and may take any time to confirm one,
// or never do it.
class TransportParts {
 public:
  enum class Part { quic, adnl, dht };

  virtual ~TransportParts() = default;
  virtual void set_quic(td::uint64 generation, quic::QuicIpAllowlist allowlist) = 0;
  virtual void set_adnl(td::uint64 generation, bool enabled) = 0;
  virtual void set_dht(td::uint64 generation, bool enabled) = 0;
  // Whether peers without a stated address may be looked for in the DHT. Not confirmed.
  virtual void set_search(td::uint64 generation, bool allowed) = 0;
  // Makes the address of every local identity known again, once the DHT is back.
  virtual void publish_addresses() = 0;
};

// Takes the parts through the switch in order. It runs inside the actor that owns it.
//
// On:  QUIC has the list -> the DHT is off -> the ADNL ports are closed -> `done`.
// Off: QUIC is open to all; at the same time the ADNL ports open, then the DHT is on and the addresses
//      are published; after both -> `done`.
//
// Every part ignores a request older than its last one, and a confirmation of an older request is
// ignored here. So a new request may come at any point and simply goes through all of its own steps.
class TransportIsolationSwitch {
 public:
  static constexpr size_t MAX_ADDRESSES = 4096;

  explicit TransportIsolationSwitch(TransportParts &parts) : parts_(parts) {
  }

  // See NumberedSetting for the generation. Repeating the request in force asks every part that has not
  // confirmed it again. There is no timeout: a port in use by another program keeps `done` waiting.
  void set(TransportIsolation want, td::Promise<td::Unit> done);
  void confirmed(TransportParts::Part part, td::uint64 generation);

  td::uint64 generation() const {
    return wanted_.generation();
  }
  bool enabled() const {
    return wanted_.value().enabled;
  }
  // What a DHT node created now has to start with: the last state the other nodes were asked for.
  const NumberedSetting<bool> &dht_setting() const {
    return dht_setting_;
  }
  // As last confirmed by the nodes.
  bool dht_enabled() const {
    return dht_enabled_;
  }
  // The last request a part has confirmed.
  td::uint64 confirmed_generation(TransportParts::Part part) const;

 private:
  struct Progress {
    td::uint64 asked = 0;
    td::uint64 confirmed = 0;
  };

  bool is_confirmed(TransportParts::Part part) const;
  void ask(TransportParts::Part part, bool again);
  void advance(bool again);

  TransportParts &parts_;
  NumberedSetting<quic::QuicIpAllowlist> wanted_;
  NumberedSetting<bool> dht_setting_{true};
  bool dht_enabled_ = true;
  std::map<TransportParts::Part, Progress> progress_;
  GenerationWaiters waiters_;
};

// The parts of a running node.
class NodeTransportParts final : public TransportParts {
 public:
  // Runs in the actor of the part that confirms, so it has to be a message to the owner of the switch.
  using Confirm = std::function<void(Part part, td::uint64 generation)>;

  void start(td::actor::ActorId<quic::QuicSender> quic, td::actor::ActorId<adnl::AdnlNetworkManager> adnl_ports,
             td::actor::ActorId<adnl::AdnlPeerTable> adnl, Confirm confirm);
  void add_dht_node(td::actor::ActorId<dht::Dht> node);
  void del_dht_node(td::actor::ActorId<dht::Dht> node);
  // The node addresses are published through. There may be none.
  void set_default_dht_node(td::actor::ActorId<dht::Dht> node);

  void set_quic(td::uint64 generation, quic::QuicIpAllowlist allowlist) override;
  void set_adnl(td::uint64 generation, bool enabled) override;
  void set_dht(td::uint64 generation, bool enabled) override;
  void set_search(td::uint64 generation, bool allowed) override;
  void publish_addresses() override;

  // Asks the parts for what `status` says about them, and answers with the complete status.
  void get_status(TransportIsolationStatus status, td::Promise<TransportIsolationStatus> promise);

 private:
  td::Promise<td::Unit> confirmation(Part part, td::uint64 generation) const;

  td::actor::ActorId<quic::QuicSender> quic_;
  td::actor::ActorId<adnl::AdnlNetworkManager> adnl_ports_;
  td::actor::ActorId<adnl::AdnlPeerTable> adnl_;
  std::vector<td::actor::ActorId<dht::Dht>> dht_nodes_;
  td::actor::ActorId<dht::Dht> default_dht_node_;
  Confirm confirm_;
};

}  // namespace tos
