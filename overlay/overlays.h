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

#include <algorithm>
#include <map>
#include <vector>

#include "adnl/adnl-node-id.hpp"
#include "adnl/adnl-query-answer.h"
#include "adnl/adnl-sender-ex.h"
#include "auto/tl/tos_api.h"
#include "dht/dht.h"
#include "metrics/metrics-collectors.h"
#include "metrics/tl-traffic-bucket.h"
#include "overlay/overlay-member-flags.h"
#include "td/actor/PromiseFuture.h"
#include "td/actor/actor.h"
#include "td/utils/RateLimiterWindow.h"
#include "td/utils/Status.h"
#include "td/utils/buffer.h"
#include "td/utils/common.h"
#include "tos/tos-types.h"

namespace tos {

namespace overlay {

enum class OverlayType { Public, FixedMemberList, CertificatedMembers };

class OverlayIdShort {
 public:
  OverlayIdShort() {
  }
  explicit OverlayIdShort(td::Bits256 id) : id_(id) {
  }
  auto bits256_value() const {
    return id_;
  }
  auto pubkey_hash() const {
    return PublicKeyHash{id_};
  }

  auto tl() const {
    return id_;
  }
  bool operator<(const OverlayIdShort &with) const {
    return id_ < with.id_;
  }
  bool operator==(const OverlayIdShort &with) const {
    return id_ == with.id_;
  }
  bool operator!=(const OverlayIdShort &with) const {
    return id_ != with.id_;
  }

 private:
  td::Bits256 id_;
};

class OverlayIdFull {
 public:
  OverlayIdFull() {
  }
  OverlayIdFull clone() const {
    return OverlayIdFull{name_.clone()};
  }
  explicit OverlayIdFull(td::BufferSlice name) : name_(std::move(name)) {
  }
  auto pubkey() const {
    return PublicKey{pubkeys::Overlay{name_.clone()}};
  }

  OverlayIdShort compute_short_id() const {
    return OverlayIdShort{pubkey().compute_short_id().bits256_value()};
  }

 private:
  td::BufferSlice name_;
};

struct CertificateFlags {
  enum Values : td::uint32 { AllowFec = 1, Trusted = 2 };
};

enum BroadcastCheckResult { Forbidden = 1, NeedCheck = 2, Allowed = 3 };

inline BroadcastCheckResult broadcast_check_result_max(BroadcastCheckResult l, BroadcastCheckResult r) {
  return static_cast<BroadcastCheckResult>(std::max(static_cast<td::int32>(l), static_cast<td::int32>(r)));
}
inline BroadcastCheckResult broadcast_check_result_min(BroadcastCheckResult l, BroadcastCheckResult r) {
  return static_cast<BroadcastCheckResult>(std::min(static_cast<td::int32>(l), static_cast<td::int32>(r)));
}

class OverlayPrivacyRules {
 public:
  OverlayPrivacyRules() {
  }
  OverlayPrivacyRules(td::uint32 size) : max_unath_size_(size) {
  }
  OverlayPrivacyRules(td::uint32 max_size, td::uint32 flags, std::map<PublicKeyHash, td::uint32> authorized_keys)
      : max_unath_size_(max_size), flags_(flags), authorized_keys_(std::move(authorized_keys)) {
  }

  BroadcastCheckResult check_rules(PublicKeyHash hash, td::uint32 size, bool is_fec, bool is_any_sender) {
    auto it = authorized_keys_.find(hash);
    if (it == authorized_keys_.end()) {
      if (is_any_sender) {
        return BroadcastCheckResult::Forbidden;
      }
      if (size > max_unath_size_) {
        return BroadcastCheckResult::Forbidden;
      }
      if (!(flags_ & CertificateFlags::AllowFec) && is_fec) {
        return BroadcastCheckResult::Forbidden;
      }
      return (flags_ & CertificateFlags::Trusted) ? BroadcastCheckResult::Allowed : BroadcastCheckResult::NeedCheck;
    } else {
      return it->second >= size ? BroadcastCheckResult::Allowed : BroadcastCheckResult::Forbidden;
    }
  }

  bool is_authorized_key(PublicKeyHash hash) const {
    return authorized_keys_.contains(hash);
  }

  td::uint32 max_broadcast_size() const {
    td::uint32 size = max_unath_size_;
    for (const auto &[_, x] : authorized_keys_) {
      size = std::max(size, x);
    }
    return size;
  }

  std::vector<PublicKeyHash> get_authorized_keys() const {
    std::vector<PublicKeyHash> keys;
    keys.reserve(authorized_keys_.size());
    for (const auto &[key, _] : authorized_keys_) {
      keys.push_back(key);
    }
    return keys;
  }

 private:
  td::uint32 max_unath_size_{0};
  td::uint32 flags_{0};
  std::map<PublicKeyHash, td::uint32> authorized_keys_;
};

class Certificate {
 public:
  Certificate(PublicKeyHash issued_by, td::int32 expire_at, td::uint32 max_size, td::uint32 flags,
              td::BufferSlice signature);
  Certificate(PublicKey issued_by, td::int32 expire_at, td::uint32 max_size, td::uint32 flags,
              td::BufferSlice signature);
  Certificate() {
  }
  void set_signature(td::BufferSlice signature);
  void set_issuer(PublicKey issuer);
  td::BufferSlice to_sign(OverlayIdShort overlay_id, PublicKeyHash issued_to) const;

  BroadcastCheckResult check(PublicKeyHash node, OverlayIdShort overlay_id, td::int32 unix_time, td::uint32 size,
                             bool is_fec, bool skip_check_signature = false) const;
  tl_object_ptr<tos_api::overlay_Certificate> tl() const;
  const PublicKey &issuer() const;
  const PublicKeyHash issuer_hash() const;
  const td::SharedSlice &signature() const;

  static td::Result<std::shared_ptr<Certificate>> create(const tl_object_ptr<tos_api::overlay_Certificate> &cert);
  static tl_object_ptr<tos_api::overlay_Certificate> empty_tl();

 private:
  td::Variant<PublicKey, PublicKeyHash> issued_by_;
  td::int32 expire_at_;
  td::uint32 max_size_;
  td::uint32 flags_;
  td::SharedSlice signature_;
};

class OverlayMemberCertificate {
 public:
  OverlayMemberCertificate() {
    expire_at_ = std::numeric_limits<td::int32>::max();
  }
  OverlayMemberCertificate(PublicKey signed_by, td::uint32 flags, td::int32 slot, td::int32 expire_at,
                           td::BufferSlice signature)
      : signed_by_(std::move(signed_by))
      , flags_(flags)
      , slot_(slot)
      , expire_at_(expire_at)
      , signature_(std::move(signature)) {
  }
  OverlayMemberCertificate(const OverlayMemberCertificate &other)
      : signed_by_(other.signed_by_)
      , flags_(other.flags_)
      , slot_(other.slot_)
      , expire_at_(other.expire_at_)
      , signature_(other.signature_.clone()) {
  }
  OverlayMemberCertificate(OverlayMemberCertificate &&) = default;
  OverlayMemberCertificate &operator=(OverlayMemberCertificate &&) = default;
  OverlayMemberCertificate &operator=(const OverlayMemberCertificate &other) {
    signed_by_ = other.signed_by_;
    flags_ = other.flags_;
    slot_ = other.slot_;
    expire_at_ = other.expire_at_;
    signature_ = other.signature_.clone();
    return *this;
  }
  explicit OverlayMemberCertificate(const tos_api::overlay_MemberCertificate *cert);
  td::Status check_signature(const adnl::AdnlNodeIdShort &node);

  bool is_expired() const {
    return expire_at_ < td::Clocks::system() - 3;
  }

  bool is_expired(double cur_time) const {
    return expire_at_ < cur_time - 3;
  }

  tl_object_ptr<tos_api::overlay_MemberCertificate> tl() const {
    if (empty()) {
      return create_tl_object<tos_api::overlay_emptyMemberCertificate>();
    }
    return create_tl_object<tos_api::overlay_memberCertificate>(signed_by_.tl(), flags_, slot_, expire_at_,
                                                                signature_.clone_as_buffer_slice());
  }

  const auto &issued_by() const {
    return signed_by_;
  }

  td::Slice signature() const {
    return signature_.as_slice();
  }

  td::BufferSlice to_sign_data(const adnl::AdnlNodeIdShort &node) const {
    return tos::create_serialize_tl_object<tos::tos_api::overlay_memberCertificateId>(node.tl(), flags_, slot_,
                                                                                      expire_at_);
  }

  bool empty() const {
    return signed_by_.empty();
  }

  bool is_newer(const OverlayMemberCertificate &other) const {
    return !empty() && expire_at_ > other.expire_at_;
  }

  auto slot() const {
    return slot_;
  }

  auto expire_at() const {
    return expire_at_;
  }

  void set_signature(td::Slice signature) {
    signature_ = td::SharedSlice(signature);
  }
  void set_signature(td::SharedSlice signature) {
    signature_ = std::move(signature);
  }

  bool operator==(const OverlayMemberCertificate &other) const {
    if (empty() && other.empty()) {
      return true;
    }
    return signed_by_ == other.signed_by_ && flags_ == other.flags_ && slot_ == other.slot_ &&
           expire_at_ == other.expire_at_ && signature_ == other.signature_;
  }

 private:
  PublicKey signed_by_;
  td::uint32 flags_;
  td::int32 slot_;
  td::int32 expire_at_ = std::numeric_limits<td::int32>::max();
  td::SharedSlice signature_;
};

struct OverlayOptions {
  // The number of the actor this overlay is created for. An overlay with a
  // lower number does not take the place of this one, and a deletion or a
  // change of members or rules reaches only the overlay of the number it names.
  td::uint64 owner_number_ = 0;
  // Framing added to the authorized broadcast size by the transport.
  static constexpr td::uint64 peer_mtu_envelope() {
    return 1024;
  }

  td::uint64 peer_mtu_for_broadcast_limit(td::uint32 max_broadcast_size) const {
    return std::max(static_cast<td::uint64>(max_broadcast_size) + peer_mtu_envelope(), min_peer_mtu_);
  }

  // Minimum transport allowance for direct messages between permanent peers.
  td::uint64 min_peer_mtu_ = 0;

  std::string name_ = "";
  bool announce_self_ = true;
  // A message of this node carries its member certificate, as a query always does. Without it a message
  // is lost whenever the receiver has not heard of the certificate yet: after a change of the root keys,
  // after a restart, or when this node is new. The certificate has to fit into `peer_mtu_envelope()`
  // together with the other framing. One signed with Ed25519 takes about 130 bytes. One signed with
  // ML-DSA would take several thousand and would need a larger envelope first.
  bool attach_member_certificate_ = false;
  bool probe_node_capabilities_ = true;  // Fast-sync and storage use overlay.ping.
  bool frequent_dht_lookup_ = false;
  td::uint32 local_overlay_member_flags_ = 0;
  td::int32 max_slaves_in_semiprivate_overlay_ = 5;
  // Members of a semiprivate overlay without a certificate, besides the permanent ones. They are known before
  // the first message, also one that has waited for the overlay. Later changes come with
  // `update_semiprivate_authorized_nodes`.
  std::set<adnl::AdnlNodeIdShort> authorized_semiprivate_nodes_ = {};
  td::uint32 max_peers_ = 300;
  td::uint32 max_neighbours_ = 10;
  td::uint32 nodes_to_send_ = 4;
  td::uint32 propagate_broadcast_to_ = 5;
  td::uint32 default_permanent_members_flags_ = 0;
  double broadcast_speed_multiplier_ = 1.0;
  bool private_ping_peers_ = false;
  td::uint32 max_pending_peers_ = 100;
  // FEC broadcasts of senders that need the application's check, held for one
  // peer: those it began that lack parts or wait for the answer to the check.
  // Zero is no limit. With a limit, a broadcast that fails the check is also
  // dropped at once instead of after its lifetime.
  td::uint32 max_unchecked_fec_broadcasts_per_peer_ = 0;

  // Empty: all permanent peers. Non-empty: restrict to these permanent peers.
  std::set<adnl::AdnlNodeIdShort> twostep_intermediate_nodes_ = {};
  bool send_twostep_broadcast_ = false;
  bool allow_old_broadcasts_ = true;  // non-twostep broadcasts

  struct PlumtreeFecOptions {
    td::uint32 k_ = 30;
    td::uint32 parts_ = 45;
    td::uint32 tree_slots_ = parts_ + 1;
    td::uint32 original_sender_eager_limit_ = 1;
    td::uint32 eager_limit_ = 4;  // 1 incoming, so fanout is practically 3
    td::uint32 active_neighbours_ = 5;
    td::uint32 repair_timeout_ms_ = 200;
    td::uint32 max_repair_targets_ = 5;

    double stats_epoch_duration_ = 3600.0;
  };

  bool enable_plumtree_broadcast_ = false;
  bool is_original_sender_ = false;
  PlumtreeFecOptions plumtree_fec_options_;

  td::RateLimiterWindow::Params auth_broadcast_rate_limit_ = {};
  td::RateLimiterWindow::Params auth_broadcast_size_rate_limit_ = {};
  td::RateLimiterWindow::Params unauth_broadcast_rate_limit_ = {};
  td::RateLimiterWindow::Params unauth_broadcast_size_rate_limit_ = {};
};

using PlumtreeFecOptions = OverlayOptions::PlumtreeFecOptions;

struct OverlayManagerBufferLimits {
  td::uint32 max_packets = 0;
  td::uint64 max_data_size = 0;
};

// What the overlay knows about a simple broadcast at the moment it hands it to
// the application: the broadcast signature was verified with `source`, by the
// verifier that key's type selects, and the source passed the eligibility
// check. The short id of `source` is the sender the other callbacks report.
struct SimpleBroadcastInfo {
  PublicKey source;
  std::size_t signature_size = 0;
  td::uint32 flags = 0;
  td::uint32 date = 0;
};

class Overlays : public td::actor::Actor, public metrics::AsyncCollector {
 public:
  class Callback {
   public:
    virtual void receive_message(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, td::BufferSlice data) {
    }
    virtual void receive_query(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, td::BufferSlice data,
                               td::Promise<td::BufferSlice> promise) {
      // Default to a structured error rather than silently dropping the
      // promise. Concrete overlay implementations that do not support
      // queries should follow the same contract.
      promise.set_error(td::Status::Error("overlay Callback subclass does not handle queries"));
    }
    // A message was dropped before it was read: its sender is not a member of
    // the overlay, or is not known as one.
    virtual void message_not_admitted(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id) {
    }
    // A query whose answer may carry delivery metadata for the transport. A
    // callback that only answers with plain data keeps the default: its
    // answers carry none.
    virtual void receive_query_ex(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, td::BufferSlice data,
                                  td::Promise<adnl::AdnlQueryAnswer> promise) {
      receive_query(src, overlay_id, std::move(data), adnl::drop_answer_metadata(std::move(promise)));
    }
    virtual void receive_broadcast(PublicKeyHash src, OverlayIdShort overlay_id, td::BufferSlice data) {
    }
    virtual void receive_broadcast_with_extra(PublicKeyHash src, OverlayIdShort overlay_id, td::BufferSlice data,
                                              td::BufferSlice extra) {
      receive_broadcast(src, overlay_id, std::move(data));
    }
    // The delivery of a simple broadcast, and of nothing else: one received
    // from a peer or sent by this node, after its signature and its source
    // were checked. A callback that needs none of the facts keeps the
    // default and receives the broadcast like any other.
    virtual void receive_simple_broadcast(SimpleBroadcastInfo info, OverlayIdShort overlay_id, td::BufferSlice data) {
      receive_broadcast_with_extra(info.source.compute_short_id(), overlay_id, std::move(data), {});
    }
    virtual void check_broadcast(PublicKeyHash src, OverlayIdShort overlay_id, td::BufferSlice data,
                                 td::Promise<td::Unit> promise) {
      promise.set_value(td::Unit());
    }
    virtual void precheck_broadcast(PublicKeyHash src, OverlayIdShort overlay_id, td::Bits256 broadcast_id,
                                    td::BufferSlice extra, bool signature_checked, td::Promise<> promise) {
      promise.set_value(td::Unit());
    }
    virtual void get_stats_extra(td::Promise<std::string> promise) {
      promise.set_result("");
    }
    virtual ~Callback() = default;
  };

  static constexpr td::uint32 max_simple_broadcast_size() {
    return 4096;  // holds an external message signed with a post-quantum key (about 2.8 KB) in one broadcast
  }
  static constexpr td::uint32 max_message_size() {
    return adnl::Adnl::get_mtu() - 36;
  }
  static constexpr td::uint32 max_fec_broadcast_size() {
    return 16 << 20;
  }

  static constexpr td::uint32 BroadcastFlagAnySender() {
    return 1;
  }
  static constexpr td::uint32 BroadcastFlagFixedNeighbours() {
    return 2;
  }
  static constexpr td::uint32 BroadcastFlagNoTwostep() {
    return 256;
  }

  static constexpr td::uint32 overlay_peer_ttl() {
    return 600;
  }

  static td::actor::ActorOwn<Overlays> create(std::string db_root, td::actor::ActorId<keyring::Keyring> keyring,
                                              td::actor::ActorId<adnl::Adnl> adnl,
                                              td::actor::ActorId<adnl::AdnlSenderEx> quic,
                                              td::actor::ActorId<dht::Dht> dht,
                                              OverlayManagerBufferLimits buffer_limits = {});

  virtual void update_dht_node(td::actor::ActorId<dht::Dht> dht) = 0;

  virtual void create_public_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                     std::unique_ptr<Callback> callback, OverlayPrivacyRules rules,
                                     td::string scope) = 0;
  virtual void create_public_overlay_ex(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                        std::unique_ptr<Callback> callback, OverlayPrivacyRules rules, td::string scope,
                                        OverlayOptions opts) = 0;
  virtual void create_semiprivate_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                          std::vector<adnl::AdnlNodeIdShort> nodes,
                                          std::vector<PublicKeyHash> root_public_keys,
                                          OverlayMemberCertificate certificate, std::unique_ptr<Callback> callback,
                                          OverlayPrivacyRules rules, td::string scope, OverlayOptions opts) = 0;
  virtual void create_private_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                      std::vector<adnl::AdnlNodeIdShort> nodes, std::unique_ptr<Callback> callback,
                                      OverlayPrivacyRules rules, std::string scope) = 0;
  virtual void create_private_overlay_ex(adnl::AdnlNodeIdShort local_id, OverlayIdFull overlay_id,
                                         std::vector<adnl::AdnlNodeIdShort> nodes, std::unique_ptr<Callback> callback,
                                         OverlayPrivacyRules rules, std::string scope, OverlayOptions opts) = 0;
  virtual void delete_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id) = 0;
  // Deletes the overlay only if it was created with this number.
  virtual void delete_numbered_overlay(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                       td::uint64 owner_number) {
    delete_overlay(local_id, overlay_id);
  }
  // Answers once everything the caller has asked for before is done.
  virtual void confirm_previous(td::Promise<td::Unit> done) {
    done.set_value(td::Unit());
  }

  virtual void send_query(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id,
                          std::string name, td::Promise<td::BufferSlice> promise, td::Timestamp timeout,
                          td::BufferSlice query, td::uint64 max_answer_size) = 0;
  void send_multiple_messages(std::vector<adnl::AdnlNodeIdShort> dst, adnl::AdnlNodeIdShort src,
                              OverlayIdShort overlay_id, td::BufferSlice object) {
    for (auto &n : dst) {
      send_message(n, src, overlay_id, object.clone());
    }
  }

  virtual void send_message(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id,
                            td::BufferSlice object) = 0;

  virtual void send_broadcast(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, td::BufferSlice object) = 0;
  virtual void send_broadcast_ex(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, PublicKeyHash send_as,
                                 td::uint32 flags, td::BufferSlice object) = 0;
  virtual void send_broadcast_fec(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, td::BufferSlice object) = 0;
  virtual void send_broadcast_fec_ex(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, PublicKeyHash send_as,
                                     td::uint32 flags, td::BufferSlice object) = 0;
  virtual void send_broadcast_fec_with_extra(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id,
                                             PublicKeyHash send_as, td::uint32 flags, td::BufferSlice object,
                                             td::BufferSlice extra) = 0;
  virtual void send_broadcast_plumtree_fec(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, PublicKeyHash send_as,
                                           td::uint32 flags, td::BufferSlice object) = 0;
  virtual void send_broadcast_plumtree(adnl::AdnlNodeIdShort src, OverlayIdShort overlay_id, PublicKeyHash send_as,
                                       td::uint32 flags, td::Bits256 broadcast_id, td::BufferSlice object) = 0;
  virtual void get_plumtree_stats_records(
      adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
      td::Promise<std::vector<tl_object_ptr<tos_api::overlay_plumtreeStatsRecord>>> promise) = 0;

  virtual void update_certificate(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id, PublicKeyHash key,
                                  std::shared_ptr<Certificate> cert) = 0;

  // The last argument of these is `OverlayOptions::owner_number_` of the overlay that is meant.
  virtual void set_privacy_rules(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id, OverlayPrivacyRules rules,
                                 td::uint64 owner_number) = 0;
  virtual void update_member_certificate(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                         OverlayMemberCertificate certificate, td::uint64 owner_number) = 0;
  virtual void update_root_member_list(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                       std::vector<adnl::AdnlNodeIdShort> nodes,
                                       std::vector<PublicKeyHash> root_public_keys,
                                       OverlayMemberCertificate certificate, OverlayPrivacyRules rules,
                                       td::uint64 owner_number) = 0;
  // Members of a semiprivate overlay besides the permanent ones. They need no certificate.
  virtual void update_semiprivate_authorized_nodes(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay_id,
                                                   std::vector<adnl::AdnlNodeIdShort> add,
                                                   std::vector<adnl::AdnlNodeIdShort> remove,
                                                   td::uint64 owner_number) = 0;

  virtual void get_overlay_random_peers(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay, td::uint32 max_peers,
                                        td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) = 0;
  virtual void get_stats(td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise) = 0;
  // The number of ordinary neighbours of one overlay: the list a simple
  // broadcast chooses its targets among, not the number it is sent to (with
  // 8 neighbours the answer is 8, and a broadcast with the default options
  // goes to at most 5 of them). Answered by that overlay alone, without its
  // application callback and without any other overlay. An error for a local
  // id or an overlay the manager does not run.
  virtual void get_overlay_neighbours_count(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay,
                                            td::Promise<td::uint32> promise) = 0;

  virtual void forget_peer(adnl::AdnlNodeIdShort local_id, OverlayIdShort overlay, adnl::AdnlNodeIdShort peer_id) = 0;
  void collect(metrics::MetricsPromise promise) override {
    promise.set_value({});
  }
  virtual void absorb_broadcasts(metrics::TlTrafficBucket delta, td::Promise<td::Unit> done) {
    done.set_value(td::Unit());
  }
};

// A simple broadcast goes to neighbours that raised no MTU for us, so the
// transport's default allowance must hold the largest one with its framing.
static_assert(static_cast<td::uint64>(Overlays::max_simple_broadcast_size()) + OverlayOptions::peer_mtu_envelope() <=
                  adnl::AdnlSenderEx::kDefaultQuicPeerMtu,
              "a simple broadcast must fit the default peer MTU");

}  // namespace overlay

}  // namespace tos

namespace td {

inline StringBuilder &operator<<(StringBuilder &stream, const tos::overlay::OverlayIdShort &value) {
  return stream << value.bits256_value();
}

}  // namespace td
