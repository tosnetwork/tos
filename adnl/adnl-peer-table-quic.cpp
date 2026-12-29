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
// Where AdnlPeerTableImpl tells QUIC to dial a peer: the stated addresses and the forced search.
#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api.hpp"

#include "adnl-peer-table.hpp"

namespace tos {

namespace adnl {

td::Result<AdnlNode> parse_node_from_dht(AdnlNodeIdShort peer, const dht::DhtValue &value) {
  auto pub = AdnlNodeIdFull{value.key().public_key()};
  if (pub.compute_short_id() != peer) {
    return td::Status::Error("peer id mismatch");
  }
  if (!pub.pubkey().is_ed25519()) {
    return td::Status::Error("bad public key");
  }
  TRY_RESULT_PREFIX(addr_list, fetch_tl_object<tos_api::adnl_addressList>(value.value().clone(), true),
                    "bad dht value: ");
  TRY_RESULT_PREFIX(parsed, AdnlAddressList::create(addr_list), "bad dht value: ");
  return AdnlNode{std::move(pub), std::move(parsed)};
}

void AdnlPeerTableImpl::set_quic_endpoints(QuicEndpointSource source, td::uint64 generation,
                                           std::map<AdnlNodeIdShort, td::IPAddress> all, td::Promise<td::Unit> done) {
  auto revision = quic_endpoints_.revision();
  TRY_STATUS_PROMISE(done, quic_endpoints_.set(source, generation, std::move(all)));
  if (quic_endpoints_.revision() != revision) {
    for (const auto &on_change : quic_endpoint_watchers_) {
      on_change(quic_endpoints_.get_all());
    }
  }
  done.set_value(td::Unit());
}

void AdnlPeerTableImpl::set_quic_search_allowed(td::uint64 generation, bool allowed, td::Promise<td::Unit> done) {
  TRY_RESULT_PROMISE(done, is_new, quic_search_allowed_.request(generation, allowed));
  (void)is_new;
  done.set_value(td::Unit());
}

void AdnlPeerTableImpl::get_quic_endpoints(AdnlNodeIdShort peer_id, td::Promise<QuicEndpoints> promise) {
  auto endpoints = quic_endpoints_.get(peer_id);
  endpoints.search_allowed = quic_search_allowed_.value();
  promise.set_value(std::move(endpoints));
}

void AdnlPeerTableImpl::watch_quic_endpoints(std::function<void(QuicEndpointMap)> on_change) {
  on_change(quic_endpoints_.get_all());
  quic_endpoint_watchers_.push_back(std::move(on_change));
}

void AdnlPeerTableImpl::search_quic_peer(AdnlNodeIdShort peer_id, td::Promise<AdnlNode> promise) {
  if (!quic_search_allowed_.value()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "search is not allowed"));
    return;
  }
  if (dht_node_.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no dht node"));
    return;
  }
  std::erase_if(quic_searches_, [](const auto &entry) {
    return entry.second.result.has_value() && entry.second.repeat_at.is_in_past();
  });
  if (auto it = quic_searches_.find(peer_id); it != quic_searches_.end()) {
    auto &search = it->second;
    if (search.result.has_value()) {
      promise.set_result(search.result->clone());
    } else if (search.waiting.size() >= MAX_QUIC_SEARCH_WAITERS) {
      promise.set_error(td::Status::Error(ErrorCode::notready, "too many requests wait for this search"));
    } else {
      search.waiting.push_back(std::move(promise));
    }
    return;
  }
  if (running_quic_searches_ >= MAX_RUNNING_QUIC_SEARCHES || quic_searches_.size() >= MAX_KEPT_QUIC_SEARCHES) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "too many searches"));
    return;
  }
  running_quic_searches_++;
  auto &search = quic_searches_[peer_id];
  search.repeat_at = td::Timestamp::in(QUIC_SEARCH_INTERVAL);
  search.waiting.push_back(std::move(promise));
  td::actor::send_closure(
      dht_node_, &dht::Dht::get_value, dht::DhtKey{peer_id.pubkey_hash(), "address", 0},
      [SelfId = actor_id(this), peer_id](td::Result<dht::DhtValue> value) {
        auto node =
            value.is_ok() ? parse_node_from_dht(peer_id, value.ok()) : td::Result<AdnlNode>(value.move_as_error());
        td::actor::send_closure(SelfId, &AdnlPeerTableImpl::on_quic_search_finished, peer_id, std::move(node));
      });
}

void AdnlPeerTableImpl::on_quic_search_finished(AdnlNodeIdShort peer_id, td::Result<AdnlNode> result) {
  auto it = quic_searches_.find(peer_id);
  CHECK(it != quic_searches_.end() && running_quic_searches_ > 0);
  running_quic_searches_--;
  if (!quic_search_allowed_.value()) {
    result = td::Status::Error(ErrorCode::notready, "search is not allowed");
  }
  auto waiting = std::exchange(it->second.waiting, {});
  it->second.result = result.clone();
  for (auto &promise : waiting) {
    promise.set_result(result.clone());
  }
}

}  // namespace adnl

}  // namespace tos
