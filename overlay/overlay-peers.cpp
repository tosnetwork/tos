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
#include <algorithm>
#include <vector>

#include "adnl/adnl-node-id.hpp"
#include "adnl/adnl-node.h"
#include "auto/tl/tos_api.h"
#include "overlay/overlay-node-version.h"
#include "td/actor/coro_utils.h"
#include "td/utils/Status.h"
#include "td/utils/Time.h"
#include "td/utils/port/IPAddress.h"
#include "td/utils/port/signals.h"

#include "overlay.hpp"

namespace tos {

namespace overlay {

static std::optional<td::uint32> peer_ipv4(td::Result<td::string> endpoint) {
  if (endpoint.is_error()) {
    return std::nullopt;
  }
  const auto &host_port = endpoint.ok();
  auto ip = td::IPAddress::get_ipv4_address(host_port.substr(0, host_port.rfind(':')));
  if (ip.is_error()) {
    return std::nullopt;
  }
  return ip.ok().get_ipv4();
}

void OverlayImpl::del_peer(const adnl::AdnlNodeIdShort &id) {
  auto P = peer_list_.peers_.get(id);
  if (P == nullptr) {
    return;
  }
  if (P->is_permanent_member()) {
    VLOG(OVERLAY_DEBUG) << this << ": not deleting peer " << id << ": a permanent member";
    return;
  }

  VLOG(OVERLAY_DEBUG) << this << ": deleting peer " << id;

  if (P->admission_ipv4) {
    auto it = peer_list_.admitted_per_ipv4_.find(*P->admission_ipv4);
    CHECK(it != peer_list_.admitted_per_ipv4_.end() && it->second > 0);
    if (--it->second == 0) {
      peer_list_.admitted_per_ipv4_.erase(it);
    }
  }
  broadcasts_plumtree_.remove_peer(this, id);
  del_from_all_neighbour_lists(P);
  peer_list_.peers_.remove(id);
  peer_list_.bad_peers_.erase(id);
}

void OverlayImpl::del_from_neighbour_list(OverlayPeer *P) {
  CHECK(P);
  if (!P->is_neighbour()) {
    return;
  }
  auto id = P->get_id();
  bool deleted = false;
  auto &neighbours = peer_list_.neighbours_;
  for (auto &n : neighbours) {
    if (n == id) {
      n = neighbours[neighbours.size() - 1];
      neighbours.resize(neighbours.size() - 1);
      deleted = true;
      break;
    }
  }
  CHECK(deleted);
  P->set_neighbour(false);
}

void OverlayImpl::del_from_plumtree_neighbour_list(OverlayPeer *P) {
  CHECK(P);
  if (!P->is_plumtree_neighbour()) {
    return;
  }
  auto id = P->get_id();
  bool deleted = false;
  auto &neighbours = peer_list_.plumtree_neighbours_;
  for (auto &n : neighbours) {
    if (n == id) {
      n = neighbours[neighbours.size() - 1];
      neighbours.resize(neighbours.size() - 1);
      deleted = true;
      break;
    }
  }
  CHECK(deleted);
  P->set_plumtree_neighbour(false);
}

void OverlayImpl::del_from_all_neighbour_lists(OverlayPeer *P) {
  CHECK(P);
  del_from_neighbour_list(P);
  del_from_plumtree_neighbour_list(P);
}

void OverlayImpl::del_from_neighbour_list(const adnl::AdnlNodeIdShort &id) {
  auto P = peer_list_.peers_.get(id);
  CHECK(P != nullptr);
  return del_from_neighbour_list(P);
}

void OverlayImpl::del_some_peers() {
  if (overlay_type_ == OverlayType::FixedMemberList) {
    return;
  }
  const size_t max_iterations = 10;
  size_t iteration_seqno = 0;
  while (peer_list_.peers_.size() > max_peers() && iteration_seqno++ < max_iterations) {
    OverlayPeer *P;
    if (peer_list_.bad_peers_.empty()) {
      P = get_random_peer();
    } else {
      auto it = peer_list_.bad_peers_.upper_bound(peer_list_.next_bad_peer_);
      if (it == peer_list_.bad_peers_.end()) {
        it = peer_list_.bad_peers_.begin();
      }
      P = peer_list_.peers_.get(peer_list_.next_bad_peer_ = *it);
    }
    if (P && !P->is_permanent_member()) {
      auto id = P->get_id();
      del_peer(id);
    }
  }
  update_neighbours(0);
}

void OverlayImpl::add_peer(OverlayNode node, bool verified, bool checked_signature,
                           std::optional<td::uint32> admission_ipv4) {
  if (!OverlayMemberFlags::valid(node.flags())) {
    VLOG(OVERLAY_WARNING) << this << ": dropping invalid public overlay node policy";
    return;
  }
  td::Timestamp now = td::Timestamp::now();
  if (!verified && !receive_peers_rate_limiter_.check(now)) {
    VLOG(OVERLAY_DEBUG) << this << ": dropping new peer: rate limit exceeded";
    return;
  }
  CHECK(overlay_type_ != OverlayType::FixedMemberList);
  if (node.overlay_id() != overlay_id_) {
    VLOG(OVERLAY_WARNING) << this << ": received node with bad overlay";
    return;
  }
  auto t = td::Clocks::system();
  if (!overlay_node_version_is_fresh(node.version(), static_cast<td::int64>(t))) {
    VLOG(OVERLAY_INFO) << this << ": ignoring node outside freshness window " << node.version();
    return;
  }

  auto pub_id = node.adnl_id_full();
  if (pub_id.compute_short_id() == local_id_) {
    VLOG(OVERLAY_DEBUG) << this << ": ignoring self node";
    return;
  }

  if (!verified) {
    receive_peers_rate_limiter_.insert(now);
  }
  if (!checked_signature) {
    auto S = node.check_signature();
    if (S.is_error()) {
      VLOG(OVERLAY_WARNING) << this << ": bad signature: " << S;
      return;
    }
  }

  auto id = node.adnl_id_short();
  // Asked again after the probe: it may have ceased to be a member in the meantime.
  if (!check_src_peer(id)) {
    VLOG(OVERLAY_WARNING) << this << ": ignoring peer " << id << ": not a member";
    return;
  }

  auto V = peer_list_.peers_.get(id);
  if (V) {
    VLOG(OVERLAY_DEBUG) << this << ": updating peer " << id << " up to version " << node.version();
    V->update(std::move(node));
  } else if (verified) {
    OverlayPeer peer(std::move(node));
    if (overlay_type_ == OverlayType::Public) {
      if (!admission_ipv4) {
        return;
      }
      auto &count = peer_list_.admitted_per_ipv4_[*admission_ipv4];
      if (count >= PeerList::max_peers_per_ipv4) {
        VLOG(OVERLAY_DEBUG) << this << ": not adding peer " << id << ": too many peers at its address";
        return;
      }
      ++count;
      peer.admission_ipv4 = admission_ipv4;
    }
    VLOG(OVERLAY_DEBUG) << this << ": adding peer " << id << " of version " << peer.get_version();
    peer_list_.peers_.insert(id, std::move(peer));
    peer_list_.pending_peers_.remove(id);
    del_some_peers();
    auto X = peer_list_.peers_.get(id);
    if (X != nullptr && !X->is_neighbour() && peer_list_.neighbours_.size() < max_neighbours() &&
        !(X->get_node()->flags() & OverlayMemberFlags::DoNotReceiveBroadcasts) && X->get_id() != local_id_) {
      peer_list_.neighbours_.push_back(X->get_id());
      X->set_neighbour(true);
    }
    if (X != nullptr && !X->is_plumtree_neighbour() &&
        peer_list_.plumtree_neighbours_.size() < max_plumtree_neighbours() && X->get_id() != local_id_) {
      peer_list_.plumtree_neighbours_.push_back(X->get_id());
      X->set_plumtree_neighbour(true);
    }

    update_neighbours(0);
  } else if (!processing_pending_peers_.contains(id)) {
    if (auto *pending = peer_list_.pending_peers_.get(id)) {
      pending->update(std::move(node));
      process_pending_peers();
    } else if (overlay_type_ != OverlayType::Public) {
      queue_pending_peer(std::move(node));
    } else {
      processing_pending_peers_.insert(id);
      check_pending_peer_ip(std::move(node)).start().detach_silent();
    }
  }
}

td::actor::Task<> OverlayImpl::check_pending_peer_ip(OverlayNode node) {
  auto id = node.adnl_id_short();
  auto ip = peer_ipv4(co_await td::actor::ask(quic_, &adnl::AdnlSenderEx::get_known_peer_ip_str, local_id_, id).wrap());
  processing_pending_peers_.erase(id);
  if (ip) {
    auto it = peer_list_.admitted_per_ipv4_.find(*ip);
    if (it != peer_list_.admitted_per_ipv4_.end() && it->second >= PeerList::max_peers_per_ipv4) {
      VLOG(OVERLAY_DEBUG) << this << ": not probing peer " << id << ": too many peers at its address";
      co_return td::Unit{};
    }
  }
  if (!peer_list_.peers_.exists(id)) {
    queue_pending_peer(std::move(node));
  }
  co_return td::Unit{};
}

void OverlayImpl::queue_pending_peer(OverlayNode node) {
  auto id = node.adnl_id_short();
  VLOG(OVERLAY_DEBUG) << this << ": adding pending peer " << id << " of version " << node.version();
  peer_list_.pending_peers_.insert(id, std::move(node));
  while (peer_list_.pending_peers_.size() > opts_.max_pending_peers_) {
    auto to_remove = peer_list_.pending_peers_.get_random();
    CHECK(to_remove);
    peer_list_.pending_peers_.remove(to_remove->adnl_id_short());
  }
  process_pending_peers();
}

void OverlayImpl::process_pending_peers() {
  while (peer_list_.pending_peers_.size() > 0 && process_pending_peers_rate_limiter_.check(td::Timestamp::now())) {
    OverlayNode node = std::move(*peer_list_.pending_peers_.get_random());
    peer_list_.pending_peers_.remove(node.adnl_id_short());
    if (!overlay_node_version_is_fresh(node.version(), static_cast<td::int64>(td::Clocks::system()))) {
      VLOG(OVERLAY_INFO) << this << ": dropping pending node " << node.adnl_id_short()
                         << " outside freshness window with version " << node.version();
      continue;
    }
    process_pending_peers_rate_limiter_.insert(td::Timestamp::now());
    processing_pending_peers_.insert(node.adnl_id_short());
    process_pending_peer(std::move(node)).start().detach_silent();
  }
}

bool accept_peer_probe(td::BufferSlice reply, bool node) {
  if (!node) {
    return fetch_tl_object<tos_api::overlay_pong>(std::move(reply), true).is_ok();
  }
  auto caps = fetch_tl_object<tos_api::tosNode_capabilities>(std::move(reply), true);
  if (caps.is_error()) {
    return false;
  }
  // Deployed nodes advertise 3.2. A successful stream exchange is also required.
  auto major = caps.ok()->version_major_;
  auto minor = caps.ok()->version_minor_;
  return minor >= 0 && (major > 3 || (major == 3 && minor >= 2));
}

td::actor::Task<> OverlayImpl::process_pending_peer(OverlayNode node) {
  CHECK(overlay_type_ == OverlayType::Public || overlay_type_ == OverlayType::Semiprivate);
  VLOG(OVERLAY_INFO) << this << ": trying to probe pending peer " << node.adnl_id_short();
  for (size_t attempt = 0; attempt < 3; ++attempt) {
    auto [task, promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
    td::actor::send_closure(manager_, &OverlayManager::send_query, node.adnl_id_short(), local_id_, overlay_id_,
                            "overlay peer probe", std::move(promise), td::Timestamp::in(5.0),
                            opts_.probe_node_capabilities_
                                ? create_serialize_tl_object<tos_api::tosNode_getCapabilities>()
                                : create_serialize_tl_object<tos_api::overlay_ping>(),
                            1024);
    auto result = co_await std::move(task).wrap();
    if (result.is_error()) {
      continue;
    }
    if (!accept_peer_probe(result.move_as_ok(), opts_.probe_node_capabilities_)) {
      VLOG(OVERLAY_INFO) << this << ": invalid or unsupported peer probe reply from " << node.adnl_id_short();
      break;
    }
    std::optional<td::uint32> admission_ipv4;
    if (overlay_type_ == OverlayType::Public) {
      auto endpoint =
          co_await td::actor::ask(quic_, &adnl::AdnlSenderInterface::get_conn_ip_str, local_id_, node.adnl_id_short())
              .wrap();
      admission_ipv4 = peer_ipv4(std::move(endpoint));
      if (!admission_ipv4) {
        VLOG(OVERLAY_INFO) << this << ": no address of the connection to " << node.adnl_id_short();
        break;
      }
    }
    VLOG(OVERLAY_INFO) << this << ": adding pending peer " << node.adnl_id_short();
    processing_pending_peers_.erase(node.adnl_id_short());
    add_peer(std::move(node), /* verified = */ true, /* checked_signature = */ true, admission_ipv4);
    co_return td::Unit{};
  }
  VLOG(OVERLAY_INFO) << this << ": dropping pending node " << node.adnl_id_short() << " - probe failed";
  processing_pending_peers_.erase(node.adnl_id_short());
  co_return td::Unit{};
}

void OverlayImpl::add_peers(std::vector<OverlayNode> peers, bool verified, bool checked_signature) {
  for (auto &node : peers) {
    add_peer(std::move(node), verified, checked_signature);
  }
}

void OverlayImpl::add_peers(const tl_object_ptr<tos_api::overlay_nodes> &nodes, bool verified,
                            bool checked_signature) {
  for (auto &n : nodes->nodes_) {
    if (overlay_type_ == OverlayType::Public && n && n->certificate_ &&
        n->certificate_->get_id() != tos_api::overlay_emptyMemberCertificate::ID) {
      VLOG(OVERLAY_WARNING) << this << ": dropping invalid public overlay node policy";
      continue;
    }
    auto N = OverlayNode::create(n);
    if (N.is_ok()) {
      add_peer(N.move_as_ok(), verified, checked_signature);
    }
  }
}

void OverlayImpl::on_ping_result(adnl::AdnlNodeIdShort peer, bool success, double store_ping_time) {
  if (overlay_type_ == OverlayType::FixedMemberList && (!success || store_ping_time < 0.0)) {
    return;
  }
  if (OverlayPeer *p = peer_list_.peers_.get(peer)) {
    p->on_ping_result(success);
    if (store_ping_time >= 0.0 && success) {
      p->last_ping_at = td::Timestamp::now();
      p->last_ping_time = store_ping_time;
    }
    if (p->is_alive()) {
      peer_list_.bad_peers_.erase(peer);
    } else {
      peer_list_.bad_peers_.insert(peer);
      if (p->is_neighbour() || p->is_plumtree_neighbour()) {
        del_from_all_neighbour_lists(p);
        update_neighbours(0);
      }
    }
  }
}

void OverlayImpl::receive_random_peers(adnl::AdnlNodeIdShort src, td::Result<td::BufferSlice> R, double elapsed) {
  CHECK(overlay_type_ != OverlayType::FixedMemberList);
  on_ping_result(src, R.is_ok(), elapsed);
  if (R.is_error()) {
    VLOG(OVERLAY_NOTICE) << this << ": failed getRandomPeers query: " << R.move_as_error();
    return;
  }
  auto R2 = fetch_tl_object<tos_api::overlay_nodes>(R.move_as_ok(), true);
  if (R2.is_error()) {
    VLOG(OVERLAY_WARNING) << this << ": dropping incorrect answer to overlay.getRandomPeers query from " << src << ": "
                          << R2.move_as_error();
    return;
  }

  add_peers(R2.move_as_ok(), /* verified = */ false);
}

void OverlayImpl::send_random_peers_cont(adnl::AdnlNodeIdShort src, OverlayNode node,
                                         td::Promise<td::BufferSlice> promise) {
  std::vector<tl_object_ptr<tos_api::overlay_node>> vec;
  if (announce_self_ && is_local_member()) {
    vec.emplace_back(node.tl());
  }

  std::vector<adnl::AdnlNodeIdShort> sent_peers;
  td::uint32 max_iterations = nodes_to_send() + 100;
  for (td::uint32 i = 0; i < max_iterations && vec.size() < nodes_to_send(); i++) {
    auto P = get_random_peer(true);
    if (P) {
      if (P->has_full_id() && !P->is_permanent_member()) {
        if (std::find(sent_peers.begin(), sent_peers.end(), P->get_id()) != sent_peers.end()) {
          continue;
        }
        sent_peers.push_back(P->get_id());
        vec.emplace_back(P->get_node()->tl());
      }
    } else {
      break;
    }
  }

  if (promise) {
    auto Q = create_tl_object<tos_api::overlay_nodes>(std::move(vec));
    promise.set_value(serialize_tl_object(Q, true));
  } else {
    auto P = td::PromiseCreator::lambda(
        [SelfId = actor_id(this), src, timer = td::Timer()](td::Result<td::BufferSlice> res) {
          td::actor::send_closure(SelfId, &OverlayImpl::receive_random_peers, src, std::move(res), timer.elapsed());
        });
    auto Q =
        create_tl_object<tos_api::overlay_getRandomPeers>(create_tl_object<tos_api::overlay_nodes>(std::move(vec)));
    td::actor::send_closure(manager_, &OverlayManager::send_query, src, local_id_, overlay_id_,
                            "overlay getRandomPeers", std::move(P),
                            td::Timestamp::in(5.0 + td::Random::fast(0, 50) * 0.1), serialize_tl_object(Q, true),
                            adnl::Adnl::huge_packet_max_size());
  }
}

void OverlayImpl::send_random_peers(adnl::AdnlNodeIdShort src, td::Promise<td::BufferSlice> promise) {
  auto P = td::PromiseCreator::lambda([src, promise = std::move(promise),
                                       SelfId = actor_id(this)](td::Result<OverlayNode> res) mutable {
    if (res.is_error()) {
      promise.set_error(td::Status::Error(ErrorCode::error, "cannot get self node"));
      return;
    }
    td::actor::send_closure(SelfId, &OverlayImpl::send_random_peers_cont, src, res.move_as_ok(), std::move(promise));
  });

  get_self_node(std::move(P));
}

void OverlayImpl::ping_random_peers() {
  auto peers = get_neighbours(5);
  for (const adnl::AdnlNodeIdShort &peer : peers) {
    auto P = td::PromiseCreator::lambda(
        [SelfId = actor_id(this), peer, timer = td::Timer(), oid = print_id()](td::Result<td::BufferSlice> R) {
          if (R.is_error()) {
            VLOG(OVERLAY_INFO) << oid << " ping to " << peer << " failed : " << R.move_as_error();
            return;
          }
          td::actor::send_closure(SelfId, &OverlayImpl::receive_pong, peer, timer.elapsed());
        });
    td::actor::send_closure(manager_, &OverlayManager::send_query, peer, local_id_, overlay_id_, "overlay ping",
                            std::move(P), td::Timestamp::in(5.0), create_serialize_tl_object<tos_api::overlay_ping>(),
                            1024);
  }
}

void OverlayImpl::receive_pong(adnl::AdnlNodeIdShort peer, double elapsed) {
  on_ping_result(peer, true, elapsed);
}

void OverlayImpl::update_neighbours(td::uint32 nodes_to_change, bool allow_delete) {
  if (peer_list_.peers_.size() == 0) {
    return;
  }
  auto update_list = [&](std::vector<adnl::AdnlNodeIdShort> &neighbours, td::uint32 max_neighbours,
                         td::uint32 nodes_to_change, auto is_neighbour, auto set_neighbour, const char *neighbour_name,
                         bool include_non_receivers) {
    td::uint32 iter = 0;
    td::uint32 max_iterations = nodes_to_change == 0 ? 10 : 100;
    while (iter++ < max_iterations && (nodes_to_change > 0 || neighbours.size() < max_neighbours)) {
      auto X = peer_list_.peers_.get_random();
      if (!X) {
        break;
      }
      if (X->get_id() == local_id_) {
        continue;
      }
      if (allow_delete && overlay_type_ != OverlayType::FixedMemberList &&
          X->get_version() <= td::Clocks::system() - Overlays::overlay_peer_ttl()) {
        if (X->is_permanent_member()) {
          del_from_all_neighbour_lists(X);
        } else {
          del_peer(X->get_id());
        }
        continue;
      }
      if (!include_non_receivers && (X->get_node()->flags() & OverlayMemberFlags::DoNotReceiveBroadcasts)) {
        del_from_neighbour_list(X);
        continue;
      }
      if (is_neighbour(X) || !X->is_alive()) {
        continue;
      }
      if (neighbours.size() < max_neighbours) {
        VLOG(OVERLAY_INFO) << this << ": adding new " << neighbour_name << " " << X->get_id();
        neighbours.push_back(X->get_id());
        set_neighbour(X, true);
      } else {
        CHECK(nodes_to_change > 0);
        auto i = td::Random::fast(0, static_cast<td::uint32>(neighbours.size()) - 1);
        auto Y = peer_list_.peers_.get(neighbours[i]);
        CHECK(Y != nullptr);
        CHECK(is_neighbour(Y));
        set_neighbour(Y, false);
        neighbours[i] = X->get_id();
        set_neighbour(X, true);
        --nodes_to_change;
        VLOG(OVERLAY_INFO) << this << ": changing " << neighbour_name << " " << Y->get_id() << " -> " << X->get_id();
      }
    }
  };

  update_list(
      peer_list_.neighbours_, max_neighbours(), nodes_to_change, [](OverlayPeer *peer) { return peer->is_neighbour(); },
      [](OverlayPeer *peer, bool value) { peer->set_neighbour(value); }, "neighbour", false);
  if (max_plumtree_neighbours() > 0) {
    auto plumtree_nodes_to_change = nodes_to_change == 0 ? 0 : std::max<td::uint32>(nodes_to_change, 5);
    // Sample this list from the entire member set: members flagged as not
    // receiving broadcasts still take their share of the slots, which keeps
    // the announce fan-out from concentrating on the receiving members. The
    // flag is honored at send time instead.
    update_list(
        peer_list_.plumtree_neighbours_, max_plumtree_neighbours(), plumtree_nodes_to_change,
        [](OverlayPeer *peer) { return peer->is_plumtree_neighbour(); },
        [](OverlayPeer *peer, bool value) { peer->set_plumtree_neighbour(value); }, "Plumtree neighbour", true);
  }
}

OverlayPeer *OverlayImpl::get_random_peer(bool only_alive) {
  size_t skip_bad = 3;
  OverlayPeer *res = nullptr;
  bool removed_peer = false;
  while (!res && peer_list_.peers_.size() > (only_alive ? peer_list_.bad_peers_.size() : 0)) {
    auto P = peer_list_.peers_.get_random();
    if (!P->is_permanent_member() && P->get_version() + 3600 < td::Clocks::system()) {
      VLOG(OVERLAY_INFO) << this << ": deleting outdated peer " << P->get_id();
      del_peer(P->get_id());
      removed_peer = true;
      continue;
    }
    if (!P->is_alive()) {
      if (only_alive) {
        continue;
      }
      if (skip_bad > 0) {
        --skip_bad;
        continue;
      }
    }
    res = P;
  }
  if (removed_peer) {
    update_neighbours(0, false);
  }
  return res;
}

OverlayPeer *OverlayImpl::get_random_neighbour_peer() {
  auto neighbours = peer_list_.neighbours_.size();
  auto plumtree_neighbours = peer_list_.plumtree_neighbours_.size();
  auto total = neighbours + plumtree_neighbours;
  if (total == 0) {
    return nullptr;
  }

  auto index = static_cast<size_t>(td::Random::fast(0, static_cast<td::uint32>(total - 1)));
  auto &peer =
      index < neighbours ? peer_list_.neighbours_[index] : peer_list_.plumtree_neighbours_[index - neighbours];
  return peer_list_.peers_.get(peer);
}

void OverlayImpl::get_overlay_random_peers(td::uint32 max_peers,
                                           td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) {
  std::vector<adnl::AdnlNodeIdShort> v;
  auto t = td::Clocks::system();
  while (v.size() < max_peers && v.size() < peer_list_.peers_.size() - peer_list_.bad_peers_.size()) {
    auto P = peer_list_.peers_.get_random();
    if (!P->is_permanent_member() && P->get_version() + 3600 < t) {
      VLOG(OVERLAY_INFO) << this << ": deleting outdated peer " << P->get_id();
      del_peer(P->get_id());
    } else if (P->is_alive()) {
      bool dup = false;
      for (auto &n : v) {
        if (n == P->get_id()) {
          dup = true;
          break;
        }
      }
      if (!dup) {
        v.push_back(P->get_id());
      }
    }
  }
  update_neighbours(0);
  promise.set_result(std::move(v));
}

void OverlayImpl::receive_nodes_from_db(tl_object_ptr<tos_api::overlay_nodes> tl_nodes) {
  if (overlay_type_ != OverlayType::FixedMemberList) {
    add_peers(tl_nodes, /* verified = */ false);
  }
}

bool OverlayImpl::is_persistent_node(const adnl::AdnlNodeIdShort &id) {
  auto P = peer_list_.peers_.get(id);
  if (!P) {
    return false;
  }
  return P->is_permanent_member();
}

bool OverlayImpl::is_twostep_intermediate_node(const adnl::AdnlNodeIdShort &id) {
  return is_persistent_node(id) &&
         (opts_.twostep_intermediate_nodes_.empty() || opts_.twostep_intermediate_nodes_.contains(id));
}

size_t OverlayImpl::persistent_node_count() {
  return peer_list_.persistent_node_count_;
}

bool OverlayImpl::check_src_peer(const adnl::AdnlNodeIdShort &src) {
  if (overlay_type_ == OverlayType::Public) {
    return true;
  }
  if (overlay_type_ == OverlayType::FixedMemberList) {
    return peer_list_.peers_.get(src);
  }
  return is_persistent_node(src) || authorized_semiprivate_nodes_.contains(src);
}

void OverlayImpl::iterate_all_peers(std::function<void(const adnl::AdnlNodeIdShort &key, OverlayPeer &peer)> cb) {
  peer_list_.peers_.iterate([&](const adnl::AdnlNodeIdShort &key, OverlayPeer &peer) { cb(key, peer); });
}

bool OverlayImpl::peer_receives_broadcasts(adnl::AdnlNodeIdShort peer_id) {
  auto *peer = peer_list_.peers_.get(peer_id);
  return peer && !(peer->get_node()->flags() & OverlayMemberFlags::DoNotReceiveBroadcasts);
}

bool OverlayImpl::peer_receives_plumtree_broadcasts(adnl::AdnlNodeIdShort peer_id) {
  auto *peer = peer_list_.peers_.get(peer_id);
  if (!peer) {
    return false;
  }
  auto *node = peer->get_node();
  if (overlay_type_ == OverlayType::Public) {
    auto now = td::Clocks::system();
    if (!node->has_full_id() || !overlay_node_version_is_fresh(node->version(), static_cast<td::int64>(now))) {
      return false;
    }
  }
  return OverlayMemberFlags::receives_plumtree(node->flags());
}

void OverlayImpl::update_peer_err_ctr(adnl::AdnlNodeIdShort peer_id, bool is_fec) {
  auto src_peer = peer_list_.peers_.get(peer_id);
  if (src_peer) {
    if (is_fec) {
      src_peer->fec_broadcast_errors++;
    } else {
      src_peer->broadcast_errors++;
    }
  }
}

void OverlayImpl::update_throughput_out_ctr(adnl::AdnlNodeIdShort peer_id, td::uint64 msg_size, bool is_query,
                                            bool is_response) {
  auto out_peer = peer_list_.peers_.get(peer_id);
  if (out_peer) {
    out_peer->traffic_ctr.add_packet(msg_size, false);
    if (is_response) {
      out_peer->traffic_responses_ctr.add_packet(msg_size, false);
    }
    if (is_query) {
      out_peer->last_out_query_at = td::Timestamp::now();
    }
  }
  total_traffic_ctr.add_packet(msg_size, false);
  if (is_response) {
    total_traffic_responses_ctr.add_packet(msg_size, false);
  }
}

void OverlayImpl::update_throughput_in_ctr(adnl::AdnlNodeIdShort peer_id, td::uint64 msg_size, bool is_query,
                                           bool is_response) {
  auto in_peer = peer_list_.peers_.get(peer_id);
  if (in_peer) {
    in_peer->traffic_ctr.add_packet(msg_size, true);
    if (is_response) {
      in_peer->traffic_responses_ctr.add_packet(msg_size, true);
    }
    if (is_query) {
      in_peer->last_in_query_at = td::Timestamp::now();
    }
  }
  total_traffic_ctr.add_packet(msg_size, true);
  if (is_response) {
    total_traffic_responses_ctr.add_packet(msg_size, true);
  }
}

void OverlayImpl::update_peer_ip_str(adnl::AdnlNodeIdShort peer_id, td::string ip_str) {
  auto fpeer = peer_list_.peers_.get(peer_id);
  if (fpeer) {
    fpeer->ip_addr_str = ip_str;
  }
}

bool OverlayImpl::has_good_peers() const {
  return peer_list_.peers_.size() > peer_list_.bad_peers_.size();
}

static std::vector<adnl::AdnlNodeIdShort> choose_neighbours(const std::vector<adnl::AdnlNodeIdShort> &neighbours,
                                                            td::uint32 max_size) {
  if (max_size == 0 || max_size >= neighbours.size()) {
    return neighbours;
  } else {
    std::vector<adnl::AdnlNodeIdShort> vec;
    std::vector<td::uint32> ul;
    for (td::uint32 i = 0; i < max_size; i++) {
      td::uint32 t = td::Random::fast(0, static_cast<td::int32>(neighbours.size()) - 1 - i);
      td::uint32 j;
      for (j = 0; j < i && ul[j] <= t; j++) {
        t++;
      }
      ul.emplace(ul.begin() + j, t);
      vec.push_back(neighbours[t]);
    }
    return vec;
  }
}

std::vector<adnl::AdnlNodeIdShort> OverlayImpl::get_neighbours(td::uint32 max_size) const {
  return choose_neighbours(peer_list_.neighbours_, max_size);
}

std::vector<adnl::AdnlNodeIdShort> OverlayImpl::get_plumtree_neighbours(td::uint32 max_size) const {
  return choose_neighbours(peer_list_.plumtree_neighbours_, max_size);
}

void OverlayImpl::send_message_to_neighbours(td::BufferSlice data) {
  for (auto &n : peer_list_.neighbours_) {
    td::actor::send_closure(manager_, &OverlayManager::send_message, n, local_id_, overlay_id_, data.clone());
  }
}

size_t OverlayImpl::neighbours_cnt() const {
  return peer_list_.neighbours_.size();
}

void OverlayImpl::get_neighbours_count(td::Promise<td::uint32> promise) {
  promise.set_value(
      static_cast<td::uint32>(std::min<size_t>(neighbours_cnt(), std::numeric_limits<td::uint32>::max())));
}

size_t OverlayImpl::plumtree_neighbours_cnt() const {
  return peer_list_.plumtree_neighbours_.size();
}

void OverlayImpl::update_root_member_list(std::vector<adnl::AdnlNodeIdShort> ids, OverlayPrivacyRules rules) {
  protected_peers_guard_ = adnl::Adnl::ProtectedPeersGuard{adnl_, local_id_, ids};
  std::sort(ids.begin(), ids.end());
  std::vector<adnl::AdnlNodeIdShort> to_del;
  peer_list_.peers_.iterate([&](const adnl::AdnlNodeIdShort &key, OverlayPeer &peer) {
    peer.set_permanent(std::binary_search(ids.begin(), ids.end(), key));
    if (!peer.is_permanent_member() && overlay_type_ != OverlayType::Public &&
        !authorized_semiprivate_nodes_.contains(key)) {
      to_del.push_back(key);
    }
  });
  for (const auto &id : to_del) {
    del_peer(id);
  }
  for (const auto &id : ids) {
    if (!peer_list_.peers_.exists(id)) {
      OverlayNode node(id, overlay_id_, opts_.default_permanent_members_flags_);
      OverlayPeer peer(std::move(node));
      peer.set_permanent(true);
      CHECK(peer.is_permanent_member());
      peer_list_.peers_.insert(std::move(id), std::move(peer));
    }
  }
  peer_list_.persistent_node_count_ = ids.size();

  update_neighbours(0);
  set_privacy_rules(std::move(rules));
}

void OverlayImpl::update_semiprivate_authorized_nodes(std::vector<adnl::AdnlNodeIdShort> add,
                                                      std::vector<adnl::AdnlNodeIdShort> remove) {
  CHECK(overlay_type_ == OverlayType::Semiprivate);
  authorized_semiprivate_nodes_.insert(add.begin(), add.end());
  // What was accepted from a removed node is finished; nothing more is accepted from it. A permanent member stays one.
  for (const auto &id : remove) {
    authorized_semiprivate_nodes_.erase(id);
    peer_list_.pending_peers_.remove(id);
    del_peer(id);
  }
  update_neighbours(0);
}

bool OverlayImpl::is_local_member() {
  return overlay_type_ != OverlayType::Semiprivate || check_src_peer(local_id_);
}

}  // namespace overlay

}  // namespace tos
