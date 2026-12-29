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
#include "td/actor/MultiPromise.h"

#include "transport-isolation.h"

namespace tos {

namespace {

td::Status check_isolation(const TransportIsolation &want) {
  if (!want.enabled && !want.ipv4.empty()) {
    return td::Status::Error(ErrorCode::error, "addresses are given, but isolation is off");
  }
  if (want.ipv4.size() > TransportIsolationSwitch::MAX_ADDRESSES) {
    return td::Status::Error(ErrorCode::error, "too many addresses");
  }
  for (auto ipv4 : want.ipv4) {
    if (!adnl::is_single_host_ipv4(ipv4)) {
      return td::Status::Error(ErrorCode::error, "an address is not one of a single host");
    }
  }
  return td::Status::OK();
}

}  // namespace

std::string describe(const TransportIsolationStatus &status) {
  using Port = adnl::AdnlNetworkManager::PortStatus::State;
  std::string outstanding;
  auto wait_for = [&](std::string part) { outstanding += (outstanding.empty() ? "" : ", ") + part; };
  for (const auto &server : status.quic_servers) {
    if (server.confirmed_generation != status.generation) {
      wait_for(PSTRING() << "QUIC port " << server.port);
    }
  }
  for (const auto &port : status.adnl_ports) {
    if (port.state != (status.enabled ? Port::closed : Port::open)) {
      wait_for(PSTRING() << "ADNL port " << port.port);
    }
  }
  if (status.dht_enabled == status.enabled) {
    wait_for("DHT");
  }
  std::string state = status.enabled ? "limited" : "open";
  return outstanding.empty() ? state : state + ", still outstanding: " + outstanding;
}

void TransportIsolationSwitch::set(TransportIsolation want, td::Promise<td::Unit> quic_done,
                                   td::Promise<td::Unit> all_done) {
  auto is_new = [&]() -> td::Result<bool> {
    TRY_STATUS(check_isolation(want));
    return wanted_.request(want.generation,
                           quic::QuicIpAllowlist{.enabled = want.enabled, .ipv4 = std::move(want.ipv4)});
  }();
  if (is_new.is_error()) {
    quic_done.set_error(is_new.error().clone());
    all_done.set_error(is_new.move_as_error());
    return;
  }
  if (is_new.ok()) {
    LOG(WARNING) << "Transport isolation is turned " << (enabled() ? "on" : "off") << ", generation " << generation()
                 << ", " << wanted_.value().ipv4.size() << " addresses";
    quic_waiters_.cancel();
    all_waiters_.cancel();
  }
  quic_waiters_.add(std::move(quic_done));
  all_waiters_.add(std::move(all_done));
  if (enabled()) {
    parts_.set_search(generation(), false);
  }
  advance(true);
}

void TransportIsolationSwitch::confirmed(TransportParts::Part part, td::uint64 confirmed_generation) {
  if (confirmed_generation != generation() || is_confirmed(part)) {
    return;
  }
  progress_[part].confirmed = confirmed_generation;
  if (part == TransportParts::Part::dht) {
    dht_enabled_ = !enabled();
    if (dht_enabled_) {
      // Not before: a search the DHT refuses would count as an answer.
      parts_.set_search(generation(), true);
      parts_.publish_addresses();
    }
  }
  advance(false);
}

bool TransportIsolationSwitch::is_confirmed(TransportParts::Part part) const {
  auto it = progress_.find(part);
  return (it == progress_.end() ? 0 : it->second.confirmed) == generation();
}

void TransportIsolationSwitch::ask(TransportParts::Part part, bool again) {
  auto &progress = progress_[part];
  if (is_confirmed(part) || (progress.asked == generation() && !again)) {
    return;
  }
  progress.asked = generation();
  switch (part) {
    case TransportParts::Part::quic:
      parts_.set_quic(generation(), wanted_.value());
      break;
    case TransportParts::Part::adnl:
      parts_.set_adnl(generation(), !enabled());
      break;
    case TransportParts::Part::dht:
      dht_setting_.request(generation(), !enabled()).ensure();
      parts_.set_dht(generation(), !enabled());
      break;
  }
}

void TransportIsolationSwitch::advance(bool again) {
  using Part = TransportParts::Part;
  ask(Part::quic, again);
  if (enabled()) {
    if (is_confirmed(Part::quic)) {
      ask(Part::dht, again);
    }
    if (is_confirmed(Part::quic) && is_confirmed(Part::dht)) {
      ask(Part::adnl, again);
    }
  } else {
    ask(Part::adnl, again);
    if (is_confirmed(Part::adnl)) {
      ask(Part::dht, again);
    }
  }
  if (is_confirmed(Part::quic)) {
    quic_waiters_.finish();
  }
  if (is_confirmed(Part::quic) && is_confirmed(Part::adnl) && is_confirmed(Part::dht)) {
    all_waiters_.finish();
  }
}

void NodeTransportParts::start(td::actor::ActorId<quic::QuicSender> quic,
                               td::actor::ActorId<adnl::AdnlNetworkManager> adnl_ports,
                               td::actor::ActorId<adnl::AdnlPeerTable> adnl, Confirm confirm) {
  quic_ = std::move(quic);
  adnl_ports_ = std::move(adnl_ports);
  adnl_ = std::move(adnl);
  confirm_ = std::move(confirm);
}

void NodeTransportParts::add_dht_node(td::actor::ActorId<dht::Dht> node) {
  dht_nodes_.push_back(std::move(node));
}

void NodeTransportParts::del_dht_node(td::actor::ActorId<dht::Dht> node) {
  std::erase(dht_nodes_, node);
}

void NodeTransportParts::set_default_dht_node(td::actor::ActorId<dht::Dht> node) {
  default_dht_node_ = std::move(node);
}

td::Promise<td::Unit> NodeTransportParts::confirmation(Part part, td::uint64 generation) const {
  return [confirm = confirm_, part, generation](td::Result<td::Unit> result) {
    if (result.is_error()) {
      LOG(INFO) << "A transport part did not take generation " << generation << ": " << result.error();
      return;
    }
    confirm(part, generation);
  };
}

void NodeTransportParts::set_quic(td::uint64 generation, quic::QuicIpAllowlist allowlist) {
  td::actor::send_closure(quic_, &quic::QuicSender::set_ip_allowlist, generation, std::move(allowlist),
                          confirmation(Part::quic, generation));
}

void NodeTransportParts::set_adnl(td::uint64 generation, bool enabled) {
  td::actor::send_closure(adnl_ports_, &adnl::AdnlNetworkManager::set_enabled, generation, enabled,
                          confirmation(Part::adnl, generation));
}

void NodeTransportParts::set_dht(td::uint64 generation, bool enabled) {
  // Confirmed by all of them, or at once if there is none.
  td::MultiPromise all;
  auto guard = all.init_guard();
  guard.add_promise(confirmation(Part::dht, generation));
  for (const auto &node : dht_nodes_) {
    td::actor::send_closure(node, &dht::Dht::set_enabled, generation, enabled, guard.get_promise());
  }
}

void NodeTransportParts::set_search(td::uint64 generation, bool allowed) {
  td::actor::send_closure(adnl_, &adnl::AdnlPeerTable::set_quic_search_allowed, generation, allowed,
                          [](td::Result<td::Unit> result) {
                            if (result.is_error()) {
                              LOG(INFO) << "The search switch is ahead: " << result.error();
                            }
                          });
}

void NodeTransportParts::publish_addresses() {
  if (!default_dht_node_.empty()) {
    // Being told its DHT node, every local identity publishes its address there.
    td::actor::send_closure(adnl_, &adnl::Adnl::register_dht_node, default_dht_node_);
  }
}

void NodeTransportParts::get_status(TransportIsolationStatus status, td::Promise<TransportIsolationStatus> promise) {
  td::actor::send_closure(
      quic_, &quic::QuicSender::get_allowlist_status,
      [status = std::move(status), adnl_ports = adnl_ports_,
       promise = std::move(promise)](td::Result<std::vector<quic::QuicSender::ServerAllowlistStatus>> servers) mutable {
        TRY_RESULT_PROMISE_ASSIGN(promise, status.quic_servers, std::move(servers));
        td::actor::send_closure(adnl_ports, &adnl::AdnlNetworkManager::get_port_status,
                                [status = std::move(status), promise = std::move(promise)](
                                    td::Result<std::vector<adnl::AdnlNetworkManager::PortStatus>> ports) mutable {
                                  TRY_RESULT_PROMISE_ASSIGN(promise, status.adnl_ports, std::move(ports));
                                  promise.set_value(std::move(status));
                                });
      });
}

}  // namespace tos
