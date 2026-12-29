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

#include "adnl/adnl-db.h"
#include "adnl/adnl-query.h"
#include "auto/tl/tos_api.h"
#include "common/io.hpp"
#include "td/actor/actor.h"
#include "td/utils/BufferedUdp.h"

#include "adnl-packet.h"
#include "adnl.h"
#include "quic-endpoints.h"
#include "utils.hpp"

namespace tos {

namespace dht {
class DhtValue;
}

namespace adnl {

constexpr int VERBOSITY_NAME(ADNL_ERROR) = verbosity_WARNING;
constexpr int VERBOSITY_NAME(ADNL_WARNING) = verbosity_INFO;
constexpr int VERBOSITY_NAME(ADNL_NOTICE) = verbosity_DEBUG;
constexpr int VERBOSITY_NAME(ADNL_INFO) = verbosity_DEBUG;
constexpr int VERBOSITY_NAME(ADNL_DEBUG) = verbosity_DEBUG + 1;
constexpr int VERBOSITY_NAME(ADNL_EXTRA_DEBUG) = verbosity_DEBUG + 10;

class AdnlChannelIdShortImpl {
 public:
  explicit AdnlChannelIdShortImpl(PublicKeyHash value) {
    value_ = value.bits256_value();
  }
  explicit AdnlChannelIdShortImpl(td::Bits256 value) {
    value_ = value;
  }
  AdnlChannelIdShortImpl() {
  }
  td::Bits256 bits256_value() const {
    return value_;
  }
  auto tl() const {
    return value_;
  }

  bool operator<(const AdnlChannelIdShortImpl &with) const {
    return value_ < with.value_;
  }
  bool operator==(const AdnlChannelIdShortImpl &with) const {
    return value_ == with.value_;
  }
  bool operator!=(const AdnlChannelIdShortImpl &with) const {
    return value_ != with.value_;
  }
  td::Slice as_slice() const {
    return td::as_slice(value_);
  }

 private:
  td::Bits256 value_;
};

using AdnlChannelIdShort = AdnlChannelIdShortImpl;

class AdnlLocalId;
class AdnlChannel;

class AdnlPeerTable : public Adnl {
 public:
  static constexpr double republish_addr_list_timeout() {
    return 60.0;
  }

  virtual void answer_query(AdnlNodeIdShort src, AdnlNodeIdShort dst, AdnlQueryId query_id, td::BufferSlice data) = 0;

  virtual void receive_packet(td::IPAddress addr, AdnlCategoryMask cat_mask, td::BufferSlice data) = 0;
  virtual void receive_decrypted_packet(AdnlNodeIdShort dst, AdnlPacket packet, td::uint64 serialized_size) = 0;
  virtual void send_message_in(AdnlNodeIdShort src, AdnlNodeIdShort dst, AdnlMessage message, td::uint32 flags) = 0;

  virtual void register_channel(AdnlChannelIdShort id, AdnlNodeIdShort local_id,
                                td::actor::ActorId<AdnlChannel> channel) = 0;
  virtual void unregister_channel(AdnlChannelIdShort id) = 0;

  virtual td::Result<AdnlNode> get_static_node(AdnlNodeIdShort id) = 0;
  // Read local address state without creating a peer pair or starting discovery.
  virtual void get_cached_peer_node(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id,
                                    td::Promise<AdnlNode> promise) = 0;

  virtual void write_new_addr_list_to_db(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id, AdnlDbItem node,
                                         td::Promise<td::Unit> promise) = 0;
  virtual void get_addr_list_from_db(AdnlNodeIdShort local_id, AdnlNodeIdShort peer_id,
                                     td::Promise<AdnlDbItem> promise) = 0;

  virtual void deliver(AdnlNodeIdShort src, AdnlNodeIdShort dst, td::BufferSlice data) = 0;
  // Like deliver, but `held` is released only once the message has reached its
  // subscriber, so a sender can keep the message's resources charged while it
  // waits in mailboxes on the way. Every table must carry `held` along its own
  // delivery path, including any asynchronous hop; there is no default, since
  // one that drops `held` on entry would release the charge before delivery.
  virtual void deliver_holding(AdnlNodeIdShort src, AdnlNodeIdShort dst, td::BufferSlice data,
                               std::shared_ptr<void> held) = 0;
  virtual void deliver_query(AdnlNodeIdShort src, AdnlNodeIdShort dst, td::BufferSlice data,
                             td::Promise<td::BufferSlice> promise) = 0;
  // Like deliver_query, for a transport that can use the answer's delivery
  // metadata. A table that does not carry it answers with none.
  virtual void deliver_query_ex(AdnlNodeIdShort src, AdnlNodeIdShort dst, td::BufferSlice data,
                                td::Promise<AdnlQueryAnswer> promise) {
    deliver_query(src, dst, std::move(data), drop_answer_metadata(std::move(promise)));
  }
  virtual void decrypt_message(AdnlNodeIdShort dst, td::BufferSlice data, td::Promise<td::BufferSlice> promise) = 0;

  virtual void set_peer_pair_idle(AdnlNodeIdShort l_id, AdnlNodeIdShort p_id, bool value) = 0;

  // The QUIC addresses `source` states for its peers, see QuicEndpointTable. Replaces all of them.
  virtual void set_quic_endpoints(QuicEndpointSource source, td::uint64 generation,
                                  std::map<AdnlNodeIdShort, td::IPAddress> all, td::Promise<td::Unit> done) = 0;
  // While it is not allowed, only stated addresses are dialled, and nothing looks for others. See
  // NumberedSetting for the generation. It is allowed from the start.
  virtual void set_quic_search_allowed(td::uint64 generation, bool allowed, td::Promise<td::Unit> done) = 0;
  virtual void get_quic_endpoints(AdnlNodeIdShort peer_id, td::Promise<QuicEndpoints> promise) = 0;
  // Calls `on_change` with every stated address now and after each change of one. The watcher is kept for
  // the life of the table, so it is for the senders of this node, of which there is a fixed number.
  virtual void watch_quic_endpoints(std::function<void(QuicEndpointMap)> on_change) = 0;
  // Asks the DHT for the peer's address even if one is known. For a caller that has found the known
  // ones dead. A peer is searched for once in 30 seconds; other requests in that time share the result.
  virtual void search_quic_peer(AdnlNodeIdShort peer_id, td::Promise<AdnlNode> promise) = 0;
};

// The address record of `peer` as the DHT returned it.
td::Result<AdnlNode> parse_node_from_dht(AdnlNodeIdShort peer, const dht::DhtValue &value);

}  // namespace adnl

}  // namespace tos

namespace td {

inline td::StringBuilder &operator<<(td::StringBuilder &stream, const tos::adnl::AdnlChannelIdShort &value) {
  return stream << value.bits256_value();
}

}  // namespace td
