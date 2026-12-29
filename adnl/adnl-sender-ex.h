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
*/
#pragma once

#include <set>

#include "adnl.h"

namespace tos::adnl {

class AdnlSenderEx : public AdnlSenderInterface {
 public:
  // QUIC's incoming allowance for a peer whose MTU nothing has raised (the
  // QuicSender default; this class's own default stays Adnl::get_mtu()). It has
  // to hold the largest simple overlay broadcast with its framing, because a
  // simple broadcast reaches every neighbour, not only the peers that raised
  // their MTU for us; a smaller allowance makes neighbours drop it without a
  // reply.
  static constexpr td::uint64 kDefaultQuicPeerMtu = 5120;

  AdnlSenderEx() = default;
  explicit AdnlSenderEx(td::uint64 default_mtu) : default_mtu_(default_mtu) {
  }

  virtual void add_id(AdnlNodeIdShort local_id) = 0;

  // A hint for screening candidates. Transports may fall back to a locally known dial address.
  virtual void get_known_peer_ip_str(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id,
                                     td::Promise<td::string> promise) {
    get_conn_ip_str(local_id, peer_id, std::move(promise));
  }

  // MTU for incoming messages in peer pair (local_id, peer_id) is max of:
  // - default mtu
  // - local id mtu of local_id
  // - max peer mtu of (local_id, peer_id)
  // MTU = 0 means that incoming connections from this peer are not accepted
  // Use PeersMtuGuard instead of calling add_peer_mtu/remove_peer_mtu directly
  // An MTU the transport cannot carry (check_mtu) is refused, logged with the
  // sizes, and not installed.
  void set_default_mtu(td::uint64 mtu);
  void set_local_id_mtu(AdnlNodeIdShort local_id, td::uint64 mtu);
  void add_peer_mtu(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id, td::uint64 mtu);
  void remove_peer_mtu(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id, td::uint64 mtu);

 protected:
  // Called after changing mtu through methods above
  // No local_id or peer_id means all local ids/peer ids
  // Use get_peer_mtu to get mtu value
  // If peer_id is present, local_id is guaranteed to be present
  virtual void on_mtu_updated(td::optional<AdnlNodeIdShort> local_id, td::optional<AdnlNodeIdShort> peer_id) = 0;

  td::uint64 get_peer_mtu(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id);

  // Whether this transport can carry incoming transfers of up to `mtu` bytes.
  // A transport whose receive state is budgeted refuses an allowance it could
  // not hold, rather than accept transfers it would then drop until they
  // expire.
  virtual td::Status check_mtu(td::uint64 mtu) const {
    return td::Status::OK();
  }

  td::uint64 get_peer_mtu_inner(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id);
  std::vector<std::pair<AdnlNodeIdShort, td::uint64>> get_local_id_peers_mtu(AdnlNodeIdShort local_id);
  td::uint64 get_local_id_mtu(AdnlNodeIdShort local_id);

 private:
  td::uint64 default_mtu_ = Adnl::get_mtu();

  // False, after logging why, if `mtu` may not be installed.
  bool admit_mtu(td::uint64 mtu);
  // Refused values already logged, so a refusal repeated for every peer of an
  // overlay is reported once. Bounded: the values come from local
  // configuration, and past the bound refusals are still refused, only not
  // logged again.
  std::set<td::uint64> refused_mtus_logged_;
  static constexpr size_t MAX_REFUSED_MTUS_LOGGED = 64;

  struct LocalIdMtu {
    td::uint64 mtu = 0;
    std::map<AdnlNodeIdShort, std::multiset<td::uint64>> mtu_peers;
  };
  std::map<AdnlNodeIdShort, LocalIdMtu> mtu_local_ids_;
};

class PeersMtuGuard {
 public:
  PeersMtuGuard() = default;
  PeersMtuGuard(td::actor::ActorId<AdnlSenderEx> sender, AdnlNodeIdShort local_id,
                std::vector<AdnlNodeIdShort> peer_ids, td::uint64 mtu)
      : sender_(std::move(sender)), local_id_(local_id), peer_ids_(std::move(peer_ids)), mtu_(mtu) {
    for (const AdnlNodeIdShort peer_id : peer_ids_) {
      td::actor::send_closure(sender_, &AdnlSenderEx::add_peer_mtu, local_id_, peer_id, mtu_);
    }
  }
  PeersMtuGuard(const PeersMtuGuard&) = delete;
  PeersMtuGuard(PeersMtuGuard&& other) noexcept
      : sender_(std::move(other.sender_))
      , local_id_(other.local_id_)
      , peer_ids_(std::move(other.peer_ids_))
      , mtu_(other.mtu_) {
    other.sender_ = {};
  }
  ~PeersMtuGuard() {
    reset();
  }
  PeersMtuGuard& operator=(const PeersMtuGuard& other) = delete;
  PeersMtuGuard& operator=(PeersMtuGuard&& other) noexcept {
    if (this == &other) {
      return *this;
    }
    reset();
    sender_ = std::move(other.sender_);
    local_id_ = other.local_id_;
    peer_ids_ = std::move(other.peer_ids_);
    mtu_ = other.mtu_;
    other.sender_ = {};
    return *this;
  }

 private:
  td::actor::ActorId<AdnlSenderEx> sender_;
  AdnlNodeIdShort local_id_;
  std::vector<AdnlNodeIdShort> peer_ids_;
  td::uint64 mtu_ = 0;

  void reset() {
    if (sender_.empty()) {
      return;
    }
    for (const AdnlNodeIdShort peer_id : peer_ids_) {
      td::actor::send_closure(sender_, &AdnlSenderEx::remove_peer_mtu, local_id_, peer_id, mtu_);
    }
    peer_ids_.clear();
  }
};

}  // namespace tos::adnl
