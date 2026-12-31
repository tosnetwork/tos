#include <algorithm>
#include <cmath>
#include <utility>

#include "auto/tl/tos_api.hpp"
#include "common/delay.h"
#include "common/errorcode.h"
#include "td/actor/coro_utils.h"
#include "td/utils/Heap.h"
#include "td/utils/as.h"

#include "health-metrics-policy.h"
#include "quic-sender.h"

namespace tos::quic {

static td::uint32 get_magic(const td::BufferSlice &data) {
  return data.size() >= 4 ? td::as<td::uint32>(data.data()) : 0;
}

static td::Status connection_wait_timeout() {
  return td::Status::Error(ErrorCode::timeout, "timeout while waiting for a connection");
}

static td::Result<adnl::AdnlNodeIdShort> parse_peer_id(td::Slice peer_public_key) {
  if (peer_public_key.size() != 32) {
    return td::Status::Error("peer public key must be 32 bytes");
  }
  td::Bits256 key_bits;
  key_bits.as_slice().copy_from(peer_public_key);
  return adnl::AdnlNodeIdFull(PublicKey(pubkeys::Ed25519(key_bits))).compute_short_id();
}

class QuicSender::ServerCallback final : public QuicServer::Callback {
 public:
  ServerCallback(td::actor::ActorId<QuicSender> sender, double inbound_stream_timeout, double inbound_stream_lifetime,
                 std::shared_ptr<QuicInboundStreamBudget> inbound_budget)
      : sender_(sender)
      , inbound_stream_timeout_(inbound_stream_timeout)
      , inbound_stream_lifetime_(inbound_stream_lifetime)
      , inbound_budget_(inbound_budget ? std::move(inbound_budget) : QuicInboundStreamBudget::process_default()) {
    CHECK(std::isfinite(inbound_stream_lifetime_) && inbound_stream_lifetime_ > 0);
  }

  td::Status on_connected(QuicConnectionId cid, td::SecureString local_public_key, td::SecureString peer_public_key,
                          bool is_outbound, const std::string &source) override {
    auto server = td::actor::actor_dynamic_cast<QuicServer>(td::actor::actor_id());
    CHECK(!server.empty());
    TRY_RESULT(peer_id, parse_peer_id(peer_public_key));
    connections_[cid].peer_id = peer_id;
    // Streams the peer opens on this connection, whichever side opened the
    // connection, are charged to its initial-source allowance as well as the
    // global budget, for the connection's life.
    connections_[cid].source = source;
    TRY_RESULT(local_id, parse_peer_id(local_public_key));
    connections_[cid].local_id = local_id;
    td::actor::send_closure(sender_, &QuicSender::on_connected, server, cid, local_id, peer_id, is_outbound);
    return td::Status::OK();
  }

  td::Status on_stream(QuicConnectionId cid, QuicStreamID sid, td::BufferSlice data, bool is_end,
                       const td::IPAddress &from) override {
    TRY_RESULT(r, get_or_admit_stream(cid, sid));
    auto [state_ptr, inserted, local_id, peer_id] = r;
    auto &state = *state_ptr;
    if (inserted) {
      // First data on a stream we did not open: a peer-initiated (inbound)
      // request. Streams we opened for outbound queries are created earlier via
      // set_stream_options (with the caller's absolute deadline), so they are
      // never inserted here and keep that deadline.
      state.mark_inbound();
      state.absolute_deadline = td::Timestamp::in(inbound_stream_lifetime_);
      state.reclaim = inbound_budget_->track_stream(state.source());
      td::uint64 mtu = get_peer_mtu_(local_id, peer_id);
      apply_stream_options(state, StreamOptions{mtu});
    }
    if (state.is_failed()) {
      LOG(INFO) << "got data for closed stream, ignore cid=" << cid << " sid=" << sid;
      return td::Status::Error("stream failed");
    }
    // A stream's bytes are reserved before they are buffered: a peer's request
    // against its stream slot, an answer to our own query against the same
    // byte budget. A stream that cannot reserve them fails, which resets it and
    // gives back what it held.
    if (!state.try_reserve_bytes(data.size())) {
      auto status =
          td::Status::Error(PSLICE() << "inbound stream budget exhausted: " << inbound_budget_->bytes()
                                     << " bytes buffered across " << inbound_budget_->streams() << " streams; source "
                                     << state.source() << " holds " << inbound_budget_->source_bytes(state.source())
                                     << " of its " << inbound_budget_->max_bytes_per_source() << " bytes");
      LOG(INFO) << "close stream cid=" << cid << " sid=" << sid << " peer_id=" << peer_id << " due to " << status;
      fail_stream(state, status.clone());
      return status;
    }
    state.append(std::move(data));
    auto status = state.check_limits();
    if (status.is_ok() && !is_end) {
      // Re-arm the inactivity timeout on every data chunk so a stream that stops
      // delivering data is reaped, while one still making progress is never cut
      // off mid-transfer. Only inbound streams are reaped this way: an outbound
      // query's response stream carries the caller's absolute deadline, and
      // receiving a partial response must never extend it.
      if (state.is_inbound()) {
        rearm_inbound_timeout(state);
      }
      return td::Status::OK();
    }
    // Terminal chunk: the stream either hit its size limit or is complete. Drop
    // any pending timeout first so loop() cannot later fail an already-finished
    // stream that lingers in the table until on_stream_closed.
    if (state.in_heap()) {
      timeout_heap_.erase(&state);
    }
    if (status.is_error()) {
      auto prefix = state.diagnostic_prefix();
      LOG(INFO) << "close stream cid=" << cid << " sid=" << sid << " local_id=" << local_id << " peer_id=" << peer_id
                << " head=" << td::format::as_hex_dump<0>(td::Slice(prefix)) << " due to " << status.error();
      fail_stream(state, status.clone());
      return status;
    }
    auto complete_data = state.extract();
    if (state.is_inbound()) {
      // FIN completes the input, not the bidirectional stream. Pending replies
      // and malformed input still hold a slot until transport closure, and
      // must not use FIN to discard lifetime or reclamation protection.
      auto options = state.options();
      options.timeout = state.absolute_deadline;
      options.timeout_seconds = inbound_stream_lifetime_;
      apply_stream_options(state, options);
    }
    auto memory_token = state.take_memory_token();
    // The payload carries its charge with it, through the sender's mailbox
    // and on until it is consumed.
    auto charge = state.take_byte_charge();
    td::actor::send_closure(sender_, &QuicSender::on_stream_complete, cid, sid, from, std::move(complete_data),
                            std::move(memory_token), std::move(charge));
    return td::Status::OK();
  }

  void on_closed(QuicConnectionId cid, bool idle) override {
    erase_connection(cid);
    td::actor::send_closure(sender_, &QuicSender::on_closed, cid, idle);
  }
  void on_stream_closed(QuicConnectionId cid, QuicStreamID sid) override {
    erase_stream(cid, sid);
    td::actor::send_closure(sender_, &QuicSender::on_stream_closed, cid, sid);
  }

  void set_stream_options(QuicConnectionId cid, QuicStreamID sid, StreamOptions options) override {
    auto R = get_or_create_stream(cid, sid);
    if (R.is_error()) {
      return;
    }
    auto &state = *std::get<0>(R.ok());
    if (std::get<1>(R.ok())) {
      // A stream opened for our own query: its answer's bytes are charged to
      // the same budget, its count is bounded by the queries that opened it.
      // The server calls this only for a stream id its transport has just
      // opened locally, so the stream cannot be one the peer created; a stream
      // the peer creates is admitted in get_or_admit_stream against the
      // connection's source and never reaches this unattributed path.
      state.hold_reservation(QuicInboundStreamReservation::bytes_only(inbound_budget_));
    }
    apply_stream_options(state, options);
  }

  void loop(td::Timestamp now, StreamShutdownList &shutdown) override {
    next_reclaim_check_ = td::Timestamp::in(0.1);
    auto generation = inbound_budget_->reclaim_generation();
    if (generation != reclaim_generation_) {
      reclaim_generation_ = generation;
      for (auto &[cid, connection] : connections_) {
        for (auto &[sid, state] : connection.streams) {
          if (!state.is_failed() && state.reclaim && state.reclaim->load()) {
            fail_stream(state, td::Status::Error("incomplete stream displaced for source fairness"));
            shutdown.entries.push_back({cid, sid});
          }
        }
      }
    }
    while (!timeout_heap_.empty() && td::Timestamp::at(timeout_heap_.top_key()).is_in_past(now)) {
      auto *state = static_cast<StreamState *>(timeout_heap_.pop());
      if (!state->is_failed()) {
        auto cid = state->cid;
        auto sid = state->sid;
        fail_stream(*state, state->timeout_error());
        shutdown.entries.push_back({cid, sid});
      } else {
        shutdown.connections.push_back(state->cid);
      }
    }
  }

  td::Timestamp next_alarm() const override {
    auto next = timeout_heap_.empty() ? td::Timestamp::never() : td::Timestamp::at(timeout_heap_.top_key());
    if (!connections_.empty()) {
      next.relax(next_reclaim_check_);
    }
    return next;
  }

  void set_peer_mtu_callback(std::function<td::uint64(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort)> f) override {
    get_peer_mtu_ = std::move(f);
  }

  MemoryStats memory_stats() const override {
    MemoryStats result;
    for (const auto &[_, connection] : connections_) {
      result.inbound_streams += connection.streams.size();
      for (const auto &[__, stream] : connection.streams) {
        result.inbound_stream_bytes += stream.buffered_bytes();
      }
    }
    return result;
  }

 private:
  struct StreamState : public td::HeapNode {
    QuicConnectionId cid;
    QuicStreamID sid;
    td::Timestamp absolute_deadline;
    QuicInboundStreamBudget::ReclaimToken reclaim;

    StreamState(QuicConnectionId cid, QuicStreamID sid) : cid(cid), sid(sid) {
    }

    void append(td::BufferSlice data) {
      CHECK(!failed_);
      if (!data.empty()) {
        memory_token_.add(data.size());
        builder_.append(std::move(data));
      }
    }

    bool is_failed() const {
      return failed_;
    }

    void mark_failed() {
      failed_ = true;
    }

    td::Status check_limits() const {
      if (failed_) {
        return td::Status::Error("stream already failed");
      }
      if (options_.max_size.has_value() && builder_.size() > options_.max_size) {
        return td::Status::Error(PSLICE() << "stream size limit exceeded: max=" << *options_.max_size
                                          << " received=" << builder_.size() << " query_size=" << options_.query_size
                                          << " query_magic=" << td::format::as_hex(options_.query_magic));
      }
      return td::Status::OK();
    }

    td::Status timeout_error() const {
      return td::Status::Error(ErrorCode::timeout, PSLICE() << "stream timeout exceeded: " << options_.timeout_seconds
                                                            << "s query_size=" << options_.query_size << " query_magic="
                                                            << td::format::as_hex(options_.query_magic)
                                                            << " received=" << builder_.size());
    }

    td::BufferSlice extract() {
      return builder_.extract();
    }

    // Peer-initiated streams hold a slot of the inbound budget for as long as
    // they exist, and a reservation for every byte they buffer.
    void hold_reservation(QuicInboundStreamReservation reservation) {
      reservation_ = std::move(reservation);
    }
    bool try_reserve_bytes(size_t bytes) {
      return reservation_.try_reserve_bytes(bytes);
    }
    QuicInboundByteCharge take_byte_charge() {
      return reservation_.take_bytes();
    }
    // The source this stream's slot and bytes are charged to; empty for the
    // answer to one of our own queries.
    const QuicBudgetSource &source() const {
      return reservation_.source();
    }
    // A failed stream delivers nothing more, so what it buffered is dropped.
    void drop_buffer() {
      builder_ = td::BufferBuilder();
      memory_token_ = td::MemoryTrackerToken{td::MemoryTrackerCategory::QuicInbound, 0};
      reservation_.release_bytes();
    }

    td::MemoryTrackerToken take_memory_token() {
      return std::move(memory_token_);
    }

    size_t buffered_bytes() const {
      return builder_.size();
    }

    // Retain only the outer TL constructor. QuicSender is generic, so a
    // larger raw prefix could expose application payloads in INFO logs.
    std::string diagnostic_prefix() const {
      std::string prefix;
      constexpr std::size_t constructor_size = sizeof(td::int32);
      builder_.for_each([&](td::Slice part) {
        if (prefix.size() < constructor_size) {
          prefix.append(part.data(), std::min(part.size(), constructor_size - prefix.size()));
        }
      });
      return prefix;
    }

    void set_options(StreamOptions options) {
      options_ = options;
    }

    const StreamOptions &options() const {
      return options_;
    }

    // A stream this callback created on first received data (peer-initiated
    // request), as opposed to one opened locally via set_stream_options for an
    // outbound query/message. Only inbound streams carry the inactivity reaper;
    // outbound streams keep the caller-supplied absolute deadline untouched.
    void mark_inbound() {
      is_inbound_ = true;
    }

    bool is_inbound() const {
      return is_inbound_;
    }

   private:
    td::BufferBuilder builder_;
    td::MemoryTrackerToken memory_token_{td::MemoryTrackerCategory::QuicInbound, 0};
    QuicInboundStreamReservation reservation_;
    StreamOptions options_;
    bool failed_{false};
    bool is_inbound_{false};
  };

  td::actor::ActorId<QuicSender> sender_;
  double inbound_stream_timeout_ = 0.0;
  double inbound_stream_lifetime_ = 120.0;
  td::Timestamp next_reclaim_check_ = td::Timestamp::in(0.1);
  std::size_t reclaim_generation_ = 0;
  std::shared_ptr<QuicInboundStreamBudget> inbound_budget_;

  struct Connection {
    adnl::AdnlNodeIdShort local_id;
    adnl::AdnlNodeIdShort peer_id;
    QuicBudgetSource source;
    std::map<QuicStreamID, StreamState> streams;
  };
  // Node-based: StreamState lives in these Connections and the timeout heap holds raw pointers to
  // it, and callers hold a Connection& across stream work, so entries must not move.
  td::NodeHashMap<QuicConnectionId, Connection> connections_;
  td::KHeap<double> timeout_heap_;
  std::function<td::uint64(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort)> get_peer_mtu_;

  td::Result<std::tuple<StreamState *, bool, adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort>> get_or_create_stream(
      QuicConnectionId cid, QuicStreamID sid) {
    auto it = connections_.find(cid);
    if (it == connections_.end()) {
      return td::Status::Error("unknown connection");
    }
    auto it2 = it->second.streams.try_emplace(sid, StreamState{cid, sid});
    return std::make_tuple(&it2.first->second, it2.second, it->second.local_id, it->second.peer_id);
  }

  // Like get_or_create_stream, but a stream the peer opens is admitted against
  // the inbound budget before any state is created for it.
  td::Result<std::tuple<StreamState *, bool, adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort>> get_or_admit_stream(
      QuicConnectionId cid, QuicStreamID sid) {
    auto it = connections_.find(cid);
    if (it == connections_.end()) {
      return td::Status::Error("unknown connection");
    }
    auto existing = it->second.streams.find(sid);
    if (existing != it->second.streams.end()) {
      return std::make_tuple(&existing->second, false, it->second.local_id, it->second.peer_id);
    }
    auto reservation = QuicInboundStreamReservation::acquire_stream(inbound_budget_, it->second.source);
    if (!reservation) {
      inbound_budget_->request_reclaim(it->second.source);
      return td::Status::Error(PSLICE() << "inbound stream budget exhausted: " << inbound_budget_->streams()
                                        << " streams open; source " << it->second.source << " holds "
                                        << inbound_budget_->source_streams(it->second.source) << " of its "
                                        << inbound_budget_->max_streams_per_source() << " streams");
    }
    auto inserted = it->second.streams.try_emplace(sid, StreamState{cid, sid});
    inserted.first->second.hold_reservation(std::move(reservation.value()));
    return std::make_tuple(&inserted.first->second, true, it->second.local_id, it->second.peer_id);
  }

  void erase_stream(QuicConnectionId cid, QuicStreamID sid) {
    auto cid_it = connections_.find(cid);
    if (cid_it == connections_.end()) {
      return;
    }
    auto &by_sid = cid_it->second.streams;
    auto sid_it = by_sid.find(sid);
    if (sid_it == by_sid.end()) {
      return;
    }
    if (sid_it->second.in_heap()) {
      timeout_heap_.erase(&sid_it->second);
    }
    by_sid.erase(sid_it);
  }

  void erase_connection(QuicConnectionId cid) {
    auto it = connections_.find(cid);
    if (it == connections_.end()) {
      return;
    }
    for (auto &[sid, state] : it->second.streams) {
      if (state.in_heap()) {
        timeout_heap_.erase(&state);
      }
    }
    connections_.erase(it);
  }

  void rearm_inbound_timeout(StreamState &state) {
    StreamOptions options = state.options();
    options.timeout = state.absolute_deadline;
    options.timeout_seconds = inbound_stream_lifetime_;
    if (inbound_stream_timeout_ > 0.0) {
      options.timeout.relax(td::Timestamp::in(inbound_stream_timeout_));
    }
    apply_stream_options(state, options);
  }

  void apply_stream_options(StreamState &state, const StreamOptions &options) {
    state.set_options(options);
    if (options.timeout) {
      if (state.in_heap()) {
        timeout_heap_.fix(options.timeout.at(), &state);
      } else {
        timeout_heap_.insert(options.timeout.at(), &state);
      }
    } else if (state.in_heap()) {
      timeout_heap_.erase(&state);
    }
  }

  void fail_stream(StreamState &state, td::Status error) {
    if (state.in_heap()) {
      timeout_heap_.erase(&state);
    }
    state.mark_failed();
    state.drop_buffer();
    if (state.is_inbound()) {
      // RESET_STREAM/STOP_SENDING completion can depend on peer traffic. A
      // peer withholding it cannot keep the slot after its stream failed.
      timeout_heap_.insert(td::Timestamp::in(2.0).at(), &state);
    }
    td::actor::send_closure(sender_, &QuicSender::on_stream_complete, state.cid, state.sid, td::IPAddress{},
                            std::move(error), td::MemoryTrackerToken{}, QuicInboundByteCharge{});
  }
};

std::vector<td::IPAddress> QuicSender::dialed_addresses(const adnl::AdnlAddressList &addr_list) {
  if (!addr_list.quic_addrs().empty()) {
    return addr_list.quic_addrs();
  }
  std::vector<td::IPAddress> result;
  for (const auto &addr : addr_list.adnl_addrs()) {
    auto r_ip = addr->to_ip_address();
    if (r_ip.is_ok() && r_ip.ok().get_port() != 0) {
      td::IPAddress ip = r_ip.move_as_ok();
      ip.set_port((ip.get_port() + NODE_PORT_OFFSET) % 65536);
      result.push_back(ip);
    }
  }
  return result;
}

td::Result<td::IPAddress> QuicSender::get_ip_address(const adnl::AdnlNode &node) {
  auto addresses = dialed_addresses(node.addr_list());
  if (addresses.empty()) {
    LOG(DEBUG) << "No quic addr for " << node.compute_short_id();
    return td::Status::Error("no valid ip address");
  }
  const auto &ip = addresses[0];
  LOG(DEBUG) << "Quic addr of " << node.compute_short_id() << " is " << ip.get_ip_str() << ":" << ip.get_port();
  return ip;
}

QuicSender::QuicSender(td::actor::ActorId<adnl::AdnlPeerTable> adnl, td::actor::ActorId<keyring::Keyring> keyring,
                       QuicServer::Options options)
    : AdnlSenderEx(adnl::AdnlSenderEx::kDefaultQuicPeerMtu)
    , adnl_(std::move(adnl))
    , keyring_(std::move(keyring))
    , server_options_(options)
    , dial_backoff_(options.dial_backoff_initial, options.dial_backoff_max) {
}

void QuicSender::send_message(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data) {
  send_message_coro(src, dst, std::move(data)).start_immediate().detach("quic:send_message");
}

void QuicSender::send_query(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, std::string name,
                            td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice data) {
  connect(std::move(promise), send_query_coro(src, dst, std::move(name), timeout, std::move(data), std::nullopt));
}

void QuicSender::send_query_ex(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, std::string name,
                               td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice data,
                               td::uint64 max_answer_size) {
  connect(std::move(promise), send_query_coro(src, dst, std::move(name), timeout, std::move(data), max_answer_size));
}

void QuicSender::get_conn_ip_str(adnl::AdnlNodeIdShort l_id, adnl::AdnlNodeIdShort p_id,
                                 td::Promise<td::string> promise) {
  auto path = AdnlPath{l_id, p_id};
  std::shared_ptr<Connection> connection;
  if (auto it = outbound_.find(path); it != outbound_.end() && it->second->is_ready) {
    connection = it->second;
  } else if (auto it = inbound_.find(path); it != inbound_.end() && it->second->is_ready) {
    connection = it->second;
  }
  if (!connection) {
    promise.set_value("undefined");
    return;
  }
  td::actor::send_closure(connection->server, &QuicServer::get_conn_ip_str, connection->cid, std::move(promise));
}

void QuicSender::get_known_peer_ip_str(adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id,
                                       td::Promise<td::string> promise) {
  auto on_live_ip = [adnl = adnl_, local_id, peer_id,
                     promise = std::move(promise)](td::Result<td::string> live) mutable {
    if (live.is_ok() && live.ok() != "undefined") {
      promise.set_value(live.move_as_ok());
      return;
    }
    auto on_cached_node = promise.wrap([](adnl::AdnlNode node) -> td::Result<td::string> {
      TRY_RESULT(ip, get_ip_address(node));
      return PSTRING() << ip.get_ip_str() << ":" << ip.get_port();
    });
    td::actor::send_closure(adnl, &adnl::AdnlPeerTable::get_cached_peer_node, local_id, peer_id,
                            std::move(on_cached_node));
  };
  get_conn_ip_str(local_id, peer_id, std::move(on_live_ip));
}

void QuicSender::set_quic_options(QuicServer::Options options) {
  options.ip_allowlist = std::move(server_options_.ip_allowlist);
  server_options_ = std::move(options);
  dial_backoff_.configure(server_options_.dial_backoff_initial, server_options_.dial_backoff_max);
}

void QuicSender::set_ip_allowlist(td::uint64 generation, QuicIpAllowlist allowlist, td::Promise<td::Unit> done) {
  TRY_RESULT_PROMISE(done, is_new, server_options_.ip_allowlist.request(generation, std::move(allowlist)));
  const auto &current = server_options_.ip_allowlist.value();
  if (is_new) {
    allowlist_waiters_.cancel();
    if (!current.enabled) {
      dial_backoff_.clear();
    }
  }
  allowlist_waiters_.add(std::move(done));
  for (auto &[port, server] : servers_by_port_) {
    if (server.confirmed_allowlist == generation) {
      continue;
    }
    td::actor::send_closure(server.actor, &QuicServer::set_ip_allowlist, generation, current,
                            [self = actor_id(this), port = port, generation](td::Result<td::Unit> result) {
                              if (result.is_ok()) {
                                td::actor::send_closure(self, &QuicSender::on_allowlist_confirmed, port, generation);
                              } else {
                                LOG(WARNING) << "QUIC server on port " << port << " did not take allowlist "
                                             << generation << ": " << result.error();
                              }
                            });
  }
  finish_allowlist_if_confirmed();
}

void QuicSender::on_allowlist_confirmed(int port, td::uint64 generation) {
  // A late answer to an earlier request says nothing about the one in force.
  if (auto it = servers_by_port_.find(port);
      it != servers_by_port_.end() && generation == server_options_.ip_allowlist.generation()) {
    it->second.confirmed_allowlist = generation;
    finish_allowlist_if_confirmed();
  }
}

void QuicSender::finish_allowlist_if_confirmed() {
  for (const auto &[_, server] : servers_by_port_) {
    if (server.confirmed_allowlist != server_options_.ip_allowlist.generation()) {
      return;
    }
  }
  allowlist_waiters_.finish();
}

void QuicSender::get_allowlist_status(td::Promise<std::vector<ServerAllowlistStatus>> promise) {
  std::vector<ServerAllowlistStatus> result;
  for (const auto &[port, server] : servers_by_port_) {
    result.push_back({.port = port, .confirmed_generation = server.confirmed_allowlist});
  }
  promise.set_value(std::move(result));
}

void QuicSender::add_id(adnl::AdnlNodeIdShort local_id) {
  add_local_id_coro(local_id).start().detach("add local id");
}

void QuicSender::log_stats(std::string reason) {
  for (auto &it : servers_by_port_) {
    td::actor::send_closure(it.second.actor, &QuicServer::log_stats, reason);
  }
}

std::vector<metrics::MetricFamily> QuicSender::Stats::Entry::dump() const {
  return {
      metrics::MetricFamily::make_scalar("conns", "gauge", server_stats.total_conns),
      metrics::MetricFamily::make_scalar("rx_bytes_total", "counter", server_stats.impl_stats.bytes_rx),
      metrics::MetricFamily::make_scalar("tx_bytes_total", "counter", server_stats.impl_stats.bytes_tx),
      metrics::MetricFamily::make_scalar("lost_bytes_total", "counter", server_stats.impl_stats.bytes_lost),
      metrics::MetricFamily::make_scalar("unacked_bytes", "gauge", server_stats.impl_stats.bytes_unacked),
      metrics::MetricFamily::make_scalar("unsent_bytes", "gauge", server_stats.impl_stats.bytes_unsent),
      metrics::MetricFamily::make_scalar("open_sids", "gauge", server_stats.impl_stats.open_sids),
      metrics::MetricFamily::make_scalar("mean_rtt", "gauge", server_stats.impl_stats.mean_rtt),
  };
}

std::vector<metrics::MetricFamily> QuicSender::Stats::dump() const {
  auto summary_set = metrics::MetricSet{.families = summary.dump()};
  auto whole_per_path_set = metrics::MetricSet{};
  for (const auto &[path, entry] : per_path) {
    auto path_set = metrics::MetricSet{.families = entry.dump()};
    auto src_v = PSTRING() << path.first, dst_v = PSTRING() << path.second;
    auto label_set = metrics::LabelSet{.labels = {{"src", src_v}, {"dst", dst_v}}};
    whole_per_path_set = std::move(whole_per_path_set).join(std::move(path_set).label(label_set));
  }
  return std::move(summary_set).wrap("summary").join(std::move(whole_per_path_set).wrap("per_path")).families;
}

td::actor::Task<QuicSender::Stats> QuicSender::collect_stats() {
  co_return co_await collect_stats_mode(true);
}

td::actor::Task<QuicSender::Stats> QuicSender::collect_stats_mode(bool build_per_path) {
  Stats stats;
  stats.dial_backoffs = dial_backoff_.size();
  for (auto &[_, entry] : servers_by_port_) {
    auto &server = entry.actor;
    auto serv_stats = co_await td::actor::ask(server, &QuicServer::collect_stats_mode, build_per_path);
    stats.summary = stats.summary + Stats::Entry{.server_stats = serv_stats.summary};
    stats.inbound_streams += serv_stats.callback_memory.inbound_streams;
    stats.inbound_stream_bytes += serv_stats.callback_memory.inbound_stream_bytes;
    for (auto &[id, conn_stats] : serv_stats.per_conn) {
      if (!by_cid_.contains(id))
        continue;
      stats.per_path[by_cid_[id]->path] = Stats::Entry{.server_stats = conn_stats};
    }
  }
  co_return stats;
}

std::optional<metrics::CollectionReservation> QuicSender::reservation() const {
  // Summary only: `health_metrics_policy::build_per_path` decides whether
  // per-path families exist at all. Off, the result is exactly the eight
  // summary scalars of Stats::Entry::dump under the "quic_summary_" prefix.
  // On, one entry per live path with no cap of its own: unbudgeted, never a
  // guess.
  if (health_metrics_policy::build_per_path) {
    return std::nullopt;
  }
  // Longest name is "quic_summary_lost_bytes_total" (29 bytes); no helps.
  return metrics::scalar_families_reservation(kSummaryFamilies, 32, 0);
}

// TODO(avevad): remove obsolete Stats and collect metrics directly
void QuicSender::collect(td::Promise<metrics::MetricSet> P) {
  td::actor::send_closure(actor_id(this), &QuicSender::collect_stats_mode, health_metrics_policy::build_per_path,
                          td::make_promise([P = std::move(P)](td::Result<Stats> R) mutable {
                            if (R.is_error()) {
                              P.set_error(R.move_as_error());
                              return;
                            }
                            P.set_value(metrics::MetricSet{.families = R.move_as_ok().dump()}.wrap("quic"));
                          }));
}

void QuicSender::on_mtu_updated(td::optional<adnl::AdnlNodeIdShort> local_id,
                                td::optional<adnl::AdnlNodeIdShort> peer_id) {
  if (!local_id) {
    for (auto &[id, server] : servers_by_id_) {
      td::actor::send_closure(server, &QuicServer::set_default_mtu, id, get_local_id_mtu(id));
    }
    return;
  }
  auto it = servers_by_id_.find(local_id.value());
  if (it == servers_by_id_.end()) {
    return;
  }
  if (!peer_id) {
    td::actor::send_closure(it->second, &QuicServer::set_default_mtu, local_id.value(), get_local_id_mtu(local_id.value()));
    return;
  }
  td::actor::send_closure(it->second, &QuicServer::set_peer_mtu, local_id.value(), peer_id.value(),
                          get_peer_mtu_inner(local_id.value(), peer_id.value()));
}

QuicSender::Connection::~Connection() {
  // A peer that goes silent ends a long query here, before the query's own
  // deadline, and the caller sees the same timeout. A close with a cause of its
  // own is not a timeout: asking the same peer again may only repeat it.
  for (auto &[_, P] : responses) {
    P.set_error(idle_expired ? td::Status::Error(ErrorCode::timeout, "connection closed")
                             : td::Status::Error("connection closed"));
  }
}

void QuicSender::start_up() {
  AdnlSenderInterface::start_up();
  if (!adnl_.empty()) {
    td::actor::send_closure(adnl_, &adnl::AdnlPeerTable::watch_quic_endpoints,
                            [self = actor_id(this)](adnl::QuicEndpointMap endpoints) {
                              td::actor::send_closure(self, &QuicSender::on_endpoints_changed, std::move(endpoints));
                            });
  }
  next_memory_diagnostics_ = td::Timestamp::now();
  next_gc_ = td::Timestamp::in(kGcPeriod);
  update_alarm();
}

void QuicSender::tear_down() {
  // A dial attempt waits for a promise in its connection, which it holds itself. Without an answer the
  // two would keep each other, and the server they refer to, forever.
  for (auto &[_, connection] : std::exchange(by_cid_, {})) {
    if (connection->dial_attempt) {
      connection->dial_attempt.set_error(td::Status::Error(ErrorCode::cancelled, "the sender has stopped"));
    }
  }
  // The same for a round that waits for its search.
  for (auto &[_, connection] : std::exchange(outbound_, {})) {
    if (connection->search && connection->search->wake) {
      connection->search->wake.set_error(td::Status::Error(ErrorCode::cancelled, "the sender has stopped"));
    }
  }
}

void QuicSender::alarm() {
  std::vector<td::Promise<td::Unit>> expired;
  auto now = td::Timestamp::now();
  while (!waiter_timeouts_.empty() && waiter_timeouts_.top_key().is_in_past(now)) {
    expired.push_back(take_waiter(*static_cast<Waiter *>(waiter_timeouts_.pop())));
  }
  bool log_memory = next_memory_diagnostics_.is_in_past(now);
  if (log_memory) {
    next_memory_diagnostics_ = td::Timestamp::in(60.0);
  }
  if (next_gc_.is_in_past(now)) {
    dial_backoff_.gc(now.at());
    forget_old_proofs(now);
    next_gc_ = td::Timestamp::in(kGcPeriod);
  }
  if (next_replacement_at_ && next_replacement_at_.is_in_past(now)) {
    update_replacements();
  }
  update_alarm();
  for (auto &promise : expired) {
    promise.set_error(connection_wait_timeout());
  }
  if (log_memory && td::memory_tracker_enabled()) {
    log_memory_diagnostics().start_immediate().detach("quic:memory-diagnostics");
  }
}

void QuicSender::update_alarm() {
  auto next = next_memory_diagnostics_;
  next.relax(next_gc_);
  next.relax(next_replacement_at_);
  if (!waiter_timeouts_.empty() && waiter_timeouts_.top_key() < next) {
    next = waiter_timeouts_.top_key();
  }
  alarm_timestamp() = next;
}

td::actor::Task<> QuicSender::log_memory_diagnostics() {
  auto stats = co_await collect_stats();
  size_t responses = 0;
  size_t waiting_ready = 0;
  for (const auto &[_, connection] : by_cid_) {
    responses += connection->responses.size();
    waiting_ready += connection->waiting_ready.size();
  }
  const auto &impl = stats.summary.server_stats.impl_stats;
  LOG(WARNING) << "MEMORY_DIAGNOSTICS quic"
               << " outbound_connections=" << outbound_.size() << " inbound_connections=" << inbound_.size()
               << " connection_ids=" << by_cid_.size() << " pending_responses=" << responses
               << " waiting_ready=" << waiting_ready << " dial_backoffs=" << stats.dial_backoffs
               << " open_sids=" << impl.open_sids << " unsent_bytes=" << impl.bytes_unsent
               << " unacked_bytes=" << impl.bytes_unacked << " inbound_streams=" << stats.inbound_streams
               << " inbound_stream_bytes=" << stats.inbound_stream_bytes;
  co_return td::Unit{};
}

td::actor::Task<td::Unit> QuicSender::send_message_coro(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst,
                                                        td::BufferSlice data) {
  auto size = data.size();
  td::MemoryTrackerToken memory_token(td::MemoryTrackerCategory::QuicOutbound, size);
  auto magic = get_magic(data);
  auto R = co_await send_message_coro_inner(src, dst, std::move(data)).wrap();
  if (R.is_error()) {
    // Idle expiry races with queued broadcasts are normal for a datagram
    // transport, as is dropping the oldest waiter of a connection that is still
    // handshaking.  Keep these at DEBUG so a burst cannot fill journald; real
    // protocol/serialization failures remain visible at WARNING.
    auto message = R.error().message().str();
    // A message to a peer whose dials are backed off fails at once, once per
    // message; the failed dial itself was logged when it armed the backoff.
    if (message == "connection closed" || message == "Connection not found" ||
        message == "dropped waiting for a connection" || R.error().code() == kQuicDialRefused ||
        message.starts_with(kDialBackoffErrorPrefix)) {
      LOG(DEBUG) << "Failed to send message: " << src << " -> " << dst << " size=" << size
                 << " magic=" << td::format::as_hex(magic) << " " << R.error();
    } else {
      LOG(WARNING) << "Failed to send message: " << src << " -> " << dst << " size=" << size
                   << " magic=" << td::format::as_hex(magic) << " " << R.error();
    }
  }
  co_return td::Unit{};
}

td::actor::Task<td::Unit> QuicSender::send_message_coro_inner(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst,
                                                              td::BufferSlice data) {
  // A connection can be closed between wait_connection_ready() and the
  // actor message that queues the stream.  This is expected during QUIC idle
  // expiry, but retrying on a fresh connection prevents a burst of consensus
  // messages from all failing against the stale CID.
  for (int attempt = 0; attempt != 2; ++attempt) {
    auto path = AdnlPath{src, dst};
    auto conn = co_await wait_connection_ready(get_or_create_connection(path));
    td::BufferSlice wire_data = create_serialize_tl_object<tos_api::quic_message>(data.clone());
    auto result = co_await td::actor::ask(conn->server, &QuicServer::send_stream, conn->cid,
                                          StreamOptions{get_peer_mtu(src, dst)}, std::move(wire_data), true)
                             .wrap();
    if (result.is_ok()) {
      co_return td::Unit{};
    }

    // Remove only the entry that points at the failed connection.  A newer
    // connection may already have replaced it while the ask was in flight.
    if (attempt == 0) {
      auto it = outbound_.find(path);
      if (it != outbound_.end() && it->second == conn) {
        outbound_.erase(it);
      }
      continue;
    }
    co_return result.move_as_error();
  }
  co_return td::Status::Error("message send retry exhausted");
}

td::actor::Task<td::BufferSlice> QuicSender::send_query_coro(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst,
                                                             std::string name, td::Timestamp timeout,
                                                             td::BufferSlice data, std::optional<td::uint64> limit) {
  if (timeout && timeout.is_in_past()) {
    co_return connection_wait_timeout();
  }
  td::MemoryTrackerToken memory_token(td::MemoryTrackerCategory::QuicOutbound, data.size());
  // Connection setup counts against the caller's deadline.
  auto conn = co_await wait_connection_ready(get_or_create_connection({src, dst}), timeout);
  auto query_size = data.size();
  auto query_magic = get_magic(data);
  td::BufferSlice wire_data = create_serialize_tl_object<tos_api::quic_query>(std::move(data));
  auto cid = conn->cid;
  auto server = conn->server;
  // create stream explicitly to avoid race with response
  auto timeout_seconds = timeout ? timeout.at() - td::Time::now() : 0.0;
  auto stream_id = co_await td::actor::ask(server, &QuicServer::open_stream, cid,
                                           StreamOptions{.max_size = limit,
                                                         .timeout = timeout,
                                                         .timeout_seconds = timeout_seconds,
                                                         .query_size = query_size,
                                                         .query_magic = query_magic});
  auto [future, answer_promise] = td::actor::StartedTask<td::BufferSlice>::make_bridge();
  CHECK(conn->responses.emplace(stream_id, std::move(answer_promise)).second);
  conn = nullptr;  // don't keep connection, it may disconnect during our wait
  co_await td::actor::ask(server, &QuicServer::send_stream, cid, stream_id, std::move(wire_data), true);
  memory_token.reset();
  co_return co_await std::move(future);
}

td::actor::Task<> QuicSender::add_local_id_coro(adnl::AdnlNodeIdShort local_id) {
  adnl::AdnlNode node = co_await td::actor::ask(adnl_, &adnl::Adnl::get_self_node, local_id);
  auto port = (co_await get_ip_address(node)).get_port();
  auto priv_key = co_await td::actor::ask(keyring_, &keyring::Keyring::export_private_key, local_id.pubkey_hash());
  auto ed25519_key = co_await priv_key.export_as_ed25519();
  local_keys_.emplace(local_id, td::Ed25519::PrivateKey(ed25519_key.as_octet_string()));

  if (servers_by_id_.contains(local_id)) {
    LOG(DEBUG) << "Local id has already been added: " << local_id;
    co_return td::Unit{};  // already added
  }

  auto server_it = servers_by_port_.find(port);
  td::actor::ActorId<QuicServer> server;
  if (server_it != servers_by_port_.end()) {
    server = server_it->second.actor.get();
    td::actor::send_closure(server, &QuicServer::set_default_mtu, local_id, get_local_id_mtu(local_id));
    for (const auto &[peer_id, mtu] : get_local_id_peers_mtu(local_id)) {
      td::actor::send_closure(server, &QuicServer::set_peer_mtu, local_id, peer_id, mtu);
    }
    td::actor::send_closure(server, &QuicServer::add_identity, local_id,
                            td::Ed25519::PrivateKey(local_keys_.at(local_id).as_octet_string()));
  } else {
    auto identity = ServerIdentity{.local_id = local_id,
                                   .key = td::Ed25519::PrivateKey(local_keys_.at(local_id).as_octet_string())};
    auto owned =
        co_await QuicServer::create(port,
                                    std::make_unique<ServerCallback>(
                                        actor_id(this), server_options_.inbound_stream_timeout,
                                        server_options_.inbound_stream_lifetime, server_options_.inbound_stream_budget),
                                    get_local_id_mtu(local_id), std::move(identity), "tos", "0.0.0.0", server_options_);
    server = owned.get();
    // It starts with the options read when it was created, just above, so with the allowlist in force.
    servers_by_port_[port] =
        Server{.actor = std::move(owned), .confirmed_allowlist = server_options_.ip_allowlist.generation()};
    finish_allowlist_if_confirmed();
    for (const auto &[peer_id, mtu] : get_local_id_peers_mtu(local_id)) {
      td::actor::send_closure(server, &QuicServer::set_peer_mtu, local_id, peer_id, mtu);
    }
  }
  servers_by_id_[local_id] = server;

  co_return td::Unit{};
}

std::shared_ptr<QuicSender::Connection> QuicSender::get_or_create_connection(AdnlPath path) {
  if (!waiter_timeouts_.empty() && waiter_timeouts_.top_key().is_in_past()) {
    alarm();
  }
  auto iter = outbound_.find(path);
  if (iter == outbound_.end()) {
    auto connection = std::make_shared<Connection>();
    connection->is_outbound = true;
    connection->path = path;
    CHECK(outbound_.emplace(path, connection).second);
    return connection;
  }
  return iter->second;
}

td::actor::Task<std::shared_ptr<QuicSender::Connection>> QuicSender::wait_connection_ready(
    std::shared_ptr<Connection> connection, td::Timestamp timeout) {
  if (timeout && timeout.is_in_past()) {
    if (!connection->init_started) {
      CHECK(outbound_.erase(connection->path) == 1);
    }
    co_return connection_wait_timeout();
  }
  if (connection->is_ready) {
    co_return connection;
  }
  if (!connection->init_started) {
    // No dial is in flight for this path, so this caller would start one. While
    // the path is backed off it fails at once instead, and the placeholder is
    // removed so a caller after the window creates a fresh connection. An
    // unstarted connection has no waiters: the first waiter starts it.
    if (auto status = dial_backoff_.check(connection->path, td::Time::now()); status.is_error()) {
      if (auto it = outbound_.find(connection->path); it != outbound_.end() && it->second == connection) {
        outbound_.erase(it);
      }
      co_return std::move(status);
    }
  }
  auto [future, promise] = td::actor::StartedTask<td::Unit>::make_bridge();
  auto &waiting = connection->waiting_ready;
  CHECK(waiting.size() <= Connection::MAX_WAITERS);
  td::Promise<td::Unit> dropped;
  if (waiting.size() == Connection::MAX_WAITERS) {
    dropped = take_waiter(waiting.front());
  }
  auto waiter = waiting.emplace(waiting.end(), waiting, std::move(promise));
  waiter->position = waiter;
  if (timeout) {
    waiter_timeouts_.insert(timeout, &*waiter);
  }
  update_alarm();

  if (!connection->init_started) {
    connection->init_started = true;
    init_connection(connection->path, connection).start().detach("init connection");
  }
  if (dropped) {
    // Promise callbacks run inline; defer so retries cannot recurse through evictions.
    td::actor::send_lambda_later(actor_id(this), [promise = std::move(dropped)]() mutable {
      promise.set_error(td::Status::Error("dropped waiting for a connection"));
    });
  }
  auto result = co_await std::move(future).wrap();
  if (timeout && timeout.is_in_past()) {
    co_return connection_wait_timeout();
  }
  co_await std::move(result);
  co_return connection;
}

td::Promise<td::Unit> QuicSender::take_waiter(Waiter &waiter) {
  if (waiter.in_heap()) {
    waiter_timeouts_.erase(&waiter);
  }
  CHECK(&*waiter.position == &waiter);
  auto promise = std::move(waiter.promise);
  waiter.queue.erase(waiter.position);
  return promise;
}

td::actor::Task<td::Unit> QuicSender::init_connection(AdnlPath path, std::shared_ptr<Connection> connection) {
  auto result = co_await dial_round(path, connection).wrap();
  if (result.is_error()) {
    on_dial_round_failed(path, connection, result.move_as_error());
  }
  co_return td::Unit{};
}

void QuicSender::on_dial_round_failed(AdnlPath path, const std::shared_ptr<Connection> &connection, td::Status status) {
  if (auto it = outbound_.find(path); it != outbound_.end() && it->second == connection) {
    outbound_.erase(it);
  }
  // Only a dial that closed on its own is held against the peer (handshake timeout, peer close or
  // identity mismatch). A dial starts at most once per window, so this logs at most once per path and
  // window. One the allowlist may have cut short, since it changed after the dial started, does not count.
  if (connection->peer_failed_under == server_options_.ip_allowlist.generation()) {
    auto delay = dial_backoff_.on_failure(path, status, td::Time::now());
    if (delay > 0.0) {
      LOG(INFO) << "Outbound dial " << path << " failed: " << status << "; next dial in " << delay << "s";
    }
  } else if (status.code() == kQuicDialRefused) {
    // Every message to such a peer ends here for as long as its addresses stay out of reach.
    LOG(DEBUG) << "Failed to init connection: " << path << " " << status;
  } else {
    LOG(WARNING) << "Failed to init connection: " << path << " " << status;
  }
  finish_connection_init(connection, std::move(status));
}

td::actor::Task<td::Unit> QuicSender::dial_round(AdnlPath path, std::shared_ptr<Connection> conn) {
  if (!local_keys_.contains(path.first)) {
    co_return td::Status::Error("no local key for source ADNL ID");
  }
  if (!servers_by_id_.contains(path.first)) {
    co_return td::Status::Error("no QuicServer for local id");
  }

  auto known = co_await ask(adnl_, &adnl::AdnlPeerTable::get_quic_endpoints, path.second);
  std::vector<td::IPAddress> tried;
  auto last_error = td::Status::Error(kQuicDialRefused, kNoConfiguredEndpoint);
  auto try_address = [&](td::IPAddress address) -> td::actor::Task<bool> {
    if (std::find(tried.begin(), tried.end(), address) != tried.end()) {
      co_return false;
    }
    tried.push_back(address);
    auto result = co_await dial_address(path, conn, address).wrap();
    if (result.is_ok()) {
      update_replacements(conn.get());
      co_return true;
    }
    LOG(DEBUG) << "Dial of " << path << " at " << address << " failed: " << result.error();
    last_error = result.move_as_error();
    co_return false;
  };

  // A search may take long, so the stated addresses do not wait for one.
  for (const auto &address : stated_addresses(known)) {
    if (co_await try_address(address)) {
      co_return td::Unit{};
    }
  }
  // Searching may have been switched off while those were dialled.
  known = co_await ask(adnl_, &adnl::AdnlPeerTable::get_quic_endpoints, path.second);
  if (!known.search_allowed) {
    co_return std::move(last_error);
  }
  // What this node knows of the peer otherwise. A peer with no address at all is looked up in the DHT. One
  // with a dead address is looked up below, where the round can do more than wait.
  auto node = tried.empty()
                  ? co_await ask(adnl_, &adnl::Adnl::get_peer_node, path.first, path.second).wrap()
                  : co_await ask(adnl_, &adnl::AdnlPeerTable::get_cached_peer_node, path.first, path.second).wrap();
  auto address = node.is_ok() ? get_ip_address(node.ok()) : td::Result<td::IPAddress>(node.move_as_error());
  // The lookup takes time as well. If searching is off now, its result counts only if it is stated.
  known = co_await ask(adnl_, &adnl::AdnlPeerTable::get_quic_endpoints, path.second);
  if (!known.search_allowed) {
    auto stated = stated_addresses(known);
    if (address.is_error() || std::find(stated.begin(), stated.end(), address.ok()) == stated.end()) {
      co_return std::move(last_error);
    }
  }
  if (address.is_ok()) {
    if (co_await try_address(address.ok())) {
      co_return td::Unit{};
    }
  }
  if (tried.empty()) {
    co_return address.move_as_error();
  }

  // Every address known here is dead, so the peer may have moved. Its new address is dialled within this
  // round, before the failure counts. The peer table refuses the search, and what it finds, while
  // searching is off.
  auto search = std::make_shared<Search>();
  conn->search = search;
  auto answer_search = [self = actor_id(this), search](td::Result<adnl::AdnlNode> answer) {
    td::actor::send_closure(self, &QuicSender::end_search, search, std::move(answer));
  };
  td::actor::send_closure(adnl_, &adnl::AdnlPeerTable::search_quic_peer, path.second, answer_search);
  delay_action([answer_search] { answer_search(td::Status::Error(ErrorCode::timeout, "the search takes too long")); },
               td::Timestamp::in(kMaxSearchWait));
  bool dialled_again = false;
  while (true) {
    known = co_await ask(adnl_, &adnl::AdnlPeerTable::get_quic_endpoints, path.second);
    bool ended = search->answer.has_value();
    std::vector<td::IPAddress> next;
    if (!known.search_allowed) {
      next = stated_addresses(known);
    } else if (ended && search->answer->is_ok()) {
      if (auto found = get_ip_address(search->answer->ok()); found.is_ok()) {
        next.push_back(found.move_as_ok());
      }
    }
    std::erase_if(next, [&](const auto &a) { return std::find(tried.begin(), tried.end(), a) != tried.end(); });
    if (next.empty() && conn->peer_connected && !dialled_again) {
      // The peer was away during its dial and is back, most likely where it was. The messages that wait
      // for this round do not have to wait for the DHT as well.
      dialled_again = true;
      auto before = std::exchange(tried, {});
      next = known.search_allowed ? std::move(before) : stated_addresses(known);
    }
    for (const auto &candidate : next) {
      // Searching may be switched off during each of these dials. What is read here decides about the next
      // one: without searching, only a stated address is dialled.
      known = co_await ask(adnl_, &adnl::AdnlPeerTable::get_quic_endpoints, path.second);
      auto stated = stated_addresses(known);
      if (!known.search_allowed && std::find(stated.begin(), stated.end(), candidate) == stated.end()) {
        continue;
      }
      if (co_await try_address(candidate)) {
        co_return td::Unit{};
      }
    }
    if (!next.empty()) {
      continue;
    }
    if (ended) {
      co_return std::move(last_error);
    }
    auto [woken, wake] = td::actor::StartedTask<td::Unit>::make_bridge();
    search->wake = std::move(wake);
    co_await std::move(woken);
  }
}

void QuicSender::end_search(std::shared_ptr<Search> search, td::Result<adnl::AdnlNode> answer) {
  if (search->answer) {
    return;
  }
  search->answer = std::move(answer);
  if (search->wake) {
    search->wake.set_value(td::Unit());
  }
}

td::actor::Task<td::Unit> QuicSender::dial_address(AdnlPath path, std::shared_ptr<Connection> conn,
                                                   td::IPAddress address) {
  auto client_key = td::Ed25519::PrivateKey(local_keys_.at(path.first).as_octet_string());
  auto server = servers_by_id_.at(path.first);
  auto host = address.get_ip_host();
  auto sni = ServerIdentity::sni(path.second);
  conn->allowlist_generation = server_options_.ip_allowlist.generation();
  auto connection_id = co_await ask(server, &QuicServer::connect, host, address.get_port(), std::move(client_key),
                                    td::Slice("tos"), td::Slice(sni))
                           .trace("connect");
  auto [finished, promise] = td::actor::StartedTask<td::Unit>::make_bridge();
  conn->dial_attempt = std::move(promise);
  conn->cid = connection_id;
  conn->server = server;
  conn->remote = address;
  CHECK(by_cid_.emplace(connection_id, conn).second);
  // The server ends every handshake within 5 seconds, one way or the other.
  co_return co_await std::move(finished);
}

void QuicSender::on_endpoints_changed(adnl::QuicEndpointMap endpoints) {
  endpoints_ = std::move(endpoints);
  std::erase_if(path_proofs_, [&](const auto &entry) { return !endpoints_.contains(entry.first.second); });
  update_replacements();
}

const adnl::QuicEndpointEntry *QuicSender::authoritative_endpoint(const adnl::AdnlNodeIdShort &peer) const {
  auto it = endpoints_.find(peer);
  return it == endpoints_.end() ? nullptr : it->second.authoritative();
}

void QuicSender::update_replacements(const Connection *just_dialled) {
  auto target_of = [&](const AdnlPath &path) -> const adnl::QuicEndpoint * {
    auto it = outbound_.find(path);
    auto *entry = authoritative_endpoint(path.second);
    if (it == outbound_.end() || !it->second->is_ready || entry == nullptr ||
        it->second->remote == entry->current.address) {
      return nullptr;
    }
    return &entry->current;
  };
  std::erase_if(replacements_,
                [&](const auto &entry) { return !entry.second.dialling && target_of(entry.first) == nullptr; });
  next_replacement_at_ = {};
  if (endpoints_.empty()) {
    return;
  }
  for (const auto &[path, connection] : outbound_) {
    auto *target = target_of(path);
    if (target == nullptr) {
      continue;
    }
    auto [it, inserted] = replacements_.try_emplace(path);
    auto &replacement = it->second;
    if (connection.get() == just_dialled) {
      replacement.next_dial_at = td::Timestamp::in(kReplacementRetryPeriod);
    } else if (inserted || replacement.version != target->version) {
      replacement.next_dial_at = td::Timestamp::now();
    }
    replacement.version = target->version;
    if (replacement.dialling) {
      continue;
    }
    // Several local identities may wait for one peer, so there can be more of them than addresses.
    if (replacement.next_dial_at.is_in_past() && running_replacements_ < endpoints_.size()) {
      running_replacements_++;
      replacement.next_dial_at = td::Timestamp::in(kReplacementRetryPeriod);
      replacement.dialling = std::make_shared<Connection>();
      replacement.dialling->init_started = true;
      replacement.dialling->is_outbound = true;
      replacement.dialling->path = path;
      replace_connection(path, replacement.dialling, target->address).start().detach("replace connection");
      continue;
    }
    // One that is due but found no free slot is looked at again when a running one ends.
    if (!replacement.next_dial_at.is_in_past()) {
      next_replacement_at_.relax(replacement.next_dial_at);
    }
  }
  update_alarm();
}

td::actor::Task<td::Unit> QuicSender::replace_connection(AdnlPath path, std::shared_ptr<Connection> fresh,
                                                         td::IPAddress address) {
  auto result = co_await dial_address(path, fresh, address).wrap();
  running_replacements_--;
  if (auto it = replacements_.find(path); it != replacements_.end() && it->second.dialling == fresh) {
    it->second.dialling = nullptr;
  }
  if (result.is_error()) {
    LOG(INFO) << "Background dial of " << path << " at " << address << " failed: " << result.error();
  } else if (by_cid_.contains(fresh->cid)) {
    auto it = outbound_.find(path);
    if (it != outbound_.end() && !it->second->is_ready) {
      // The old connection has gone meanwhile, and callers already wait for a dial of their own.
      td::actor::send_closure(fresh->server, &QuicServer::close_connection, fresh->cid);
    } else {
      // A peer keeps one connection from this node, the last whose handshake completes, and drops the
      // older one without notice. So this one is used even if the statement has changed since. It is
      // then replaced like any other.
      std::shared_ptr<Connection> old;
      if (it != outbound_.end()) {
        old = std::move(it->second);
      }
      outbound_[path] = fresh;
      if (old) {
        LOG(INFO) << "Connection " << path << " moved from " << old->remote << " to " << address;
        // What still waits on the old connection fails, and its caller asks again.
        td::actor::send_closure(old->server, &QuicServer::close_connection, old->cid);
      }
    }
  }
  update_replacements();
  co_return td::Unit{};
}

void QuicSender::forget_old_proofs(td::Timestamp now) {
  auto is_old = [&](const std::optional<PathProof> &proof) {
    return !proof || now.at() - proof->at.at() >= PathProof::kLifetime;
  };
  std::erase_if(path_proofs_, [&](const auto &entry) { return is_old(entry.second.out) && is_old(entry.second.in); });
}

void QuicSender::record_answer(const Connection &connection) {
  // The table may have come, or changed, since the dial. What the answer proves is the address the
  // connection goes to, so it counts for the present version only if that is the address stated now.
  if (auto it = endpoints_.find(connection.path.second); it != endpoints_.end()) {
    path_proofs_[connection.path].out = PathProof{
        .version = it->second.version_of(connection.remote), .remote = connection.remote, .at = td::Timestamp::now()};
  }
}

void QuicSender::record_query(const AdnlPath &path, const td::IPAddress &from) {
  if (auto it = endpoints_.find(path.second); it != endpoints_.end()) {
    path_proofs_[path].in =
        PathProof{.version = it->second.version_of_source(from), .remote = from, .at = td::Timestamp::now()};
  }
}

void QuicSender::get_path_records(adnl::AdnlNodeIdShort local, std::vector<adnl::AdnlNodeIdShort> peers,
                                  td::Promise<std::vector<PathRecord>> promise) {
  std::vector<PathRecord> result;
  for (const auto &peer : peers) {
    auto *entry = authoritative_endpoint(peer);
    if (entry == nullptr) {
      continue;
    }
    PathRecord record{.local = local, .peer = peer, .current_version = entry->current.version, .out = {}, .in = {}};
    if (auto it = path_proofs_.find({local, peer}); it != path_proofs_.end()) {
      record.out = it->second.out;
      record.in = it->second.in;
    }
    result.push_back(std::move(record));
  }
  promise.set_value(std::move(result));
}

void QuicSender::finish_connection_init(const std::shared_ptr<Connection> &connection, td::Result<td::Unit> result) {
  auto waiters = std::exchange(connection->waiting_ready, {});
  for (auto &waiter : waiters) {
    if (waiter.in_heap()) {
      waiter_timeouts_.erase(&waiter);
    }
  }
  update_alarm();
  for (auto &waiter : waiters) {
    waiter.promise.set_result(result.clone());
  }
}

td::Result<td::Unit> QuicSender::on_connected_inner(td::actor::ActorId<QuicServer> server, QuicConnectionId cid,
                                                    adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id,
                                                    bool is_outbound, std::shared_ptr<Connection> &connection) {
  if (auto it = by_cid_.find(cid); it != by_cid_.end()) {
    connection = it->second;
  }

  if (get_peer_mtu(local_id, peer_id) == 0) {
    return td::Status::Error(PSLICE() << "MTU 0 path [" << local_id << ';' << peer_id << ']');
  }

  auto path = AdnlPath{local_id, peer_id};
  if (connection) {
    if (connection->path != path) {
      return td::Status::Error(PSLICE() << "Key mismatch got:" << path << " expected " << connection->path);
    }
    CHECK(connection->is_outbound);
    CHECK(is_outbound);
    return td::Unit{};
  }

  if (is_outbound) {
    return td::Status::Error("Unknown outbound connection");
  }

  // Close existing inbound connection for same path if any
  LOG(ERROR) << "Create inbound " << path;
  if (auto old_it = inbound_.find(path); old_it != inbound_.end()) {
    auto old_conn = old_it->second;
    td::actor::send_closure(old_conn->server, &QuicServer::on_connection_closed, old_conn->cid);
    inbound_.erase(old_it);
  }
  connection = std::make_shared<Connection>();
  connection->server = server;
  connection->path = path;
  connection->cid = cid;
  connection->is_ready = true;
  connection->is_outbound = false;
  CHECK(by_cid_.emplace(cid, connection).second);
  inbound_[path] = connection;
  return td::Unit{};
}

void QuicSender::on_connected(td::actor::ActorId<QuicServer> server, QuicConnectionId cid,
                              adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id, bool is_outbound) {
  std::shared_ptr<Connection> connection;
  auto result = on_connected_inner(server, cid, local_id, peer_id, is_outbound, connection);

  if (result.is_error()) {
    // the connection will be empty if an error happened during inbound connection initialization
    if (connection) {
      LOG(WARNING) << "Failed to init connection: " << connection->path << " " << result.error();
      connection->init_error = result.move_as_error();
    }
    td::actor::send_closure(server, &QuicServer::on_connection_closed, cid);
    return;
  }

  CHECK(connection);
  connection->is_ready = true;
  // A completed handshake in either direction proves the peer reachable.
  dial_backoff_.on_success(connection->path);
  finish_connection_init(connection, td::Unit{});
  if (!is_outbound) {
    if (auto it = outbound_.find(connection->path); it != outbound_.end() && !it->second->is_ready) {
      it->second->peer_connected = true;
      if (it->second->search && it->second->search->wake) {
        it->second->search->wake.set_value(td::Unit());
      }
    }
  }
  if (connection->dial_attempt) {
    connection->dial_attempt.set_value(td::Unit());
  }
}

void QuicSender::on_stream_complete(QuicConnectionId cid, QuicStreamID stream_id, td::IPAddress from,
                                    td::Result<td::BufferSlice> r_data, td::MemoryTrackerToken memory_token,
                                    QuicInboundByteCharge charge) {
  (void)memory_token;
  auto it = by_cid_.find(cid);
  if (it == by_cid_.end()) {
    LOG(ERROR) << "Unknown CID:" << cid << " SID:" << stream_id;
    return;
  }
  auto connection = it->second;

  // Deliver only on a connection whose peer identity is confirmed: is_ready is set in on_connected
  // once the peer key matched the expected peer; a not-yet-ready or init_error connection is being
  // torn down, and delivering its streams would attribute traffic to an unauthenticated peer.
  if (!connection->is_ready || connection->init_error) {
    LOG(ERROR) << "drop stream from unauthenticated connection CID:" << cid << " SID:" << stream_id;
    return;
  }

  if (r_data.is_error()) {
    auto resp_it = connection->responses.find(stream_id);
    if (resp_it != connection->responses.end()) {
      resp_it->second.set_error(r_data.move_as_error());
      connection->responses.erase(resp_it);
    }
    return;
  }

  auto data = r_data.move_as_ok();
  if (data.empty() && connection->is_outbound) {
    return;  // currently message will trigger empty response
  }

  // Requests are accepted only on inbound connections, answers only on outbound ones: an outbound
  // connection carries our own queries, so a request arriving on it (or an answer on an inbound one)
  // is misdirected.
  if (!connection->is_outbound) {
    auto req_R = fetch_tl_object<tos_api::quic_Request>(data.clone(), true);
    if (req_R.is_ok()) {
      auto request = req_R.move_as_ok();
      if (request->get_id() == tos_api::quic_query::ID) {
        record_query(connection->path, from);
      }
      tos_api::downcast_call(*request, [&](auto &query) { on_request(connection, stream_id, query, charge); });
      return;
    }
  } else {
    auto answer_R = fetch_tl_object<tos_api::quic_answer>(data.clone(), true);
    if (answer_R.is_ok()) {
      on_answer(*connection, stream_id, *answer_R.move_as_ok());
      return;
    }
  }

  LOG(ERROR) << "malformed message from CID:" << cid << " SID:" << stream_id << " size:" << data.size()
             << " tl_id:" << td::format::as_hex(get_magic(data))
             << " head:" << td::format::as_hex_dump<4>(data.as_slice().truncate(32));
  if (!connection->is_outbound) {
    td::actor::send_closure(connection->server, &QuicServer::shutdown_stream, cid, stream_id);
  }
}

void QuicSender::on_stream_closed(QuicConnectionId cid, QuicStreamID stream_id) {
  auto it = by_cid_.find(cid);
  if (it == by_cid_.end()) {
    return;
  }
  auto connection = it->second;
  auto resp_it = connection->responses.find(stream_id);
  if (resp_it == connection->responses.end()) {
    return;
  }
  // The peer refused the query or could not answer it. Unlike a timeout this is no sign of a silent peer.
  resp_it->second.set_error(td::Status::Error(ErrorCode::failure, "stream closed"));
  connection->responses.erase(resp_it);
}

void QuicSender::on_closed(QuicConnectionId cid, bool idle) {
  auto it = by_cid_.find(cid);
  if (it == by_cid_.end()) {
    return;
  }
  auto connection = it->second;
  auto path = connection->path;

  by_cid_.erase(it);
  if (connection->is_outbound && !connection->is_ready) {
    // One address of a running dial round. The round goes on, and so do the callers that wait for it.
    connection->peer_failed_under = connection->allowlist_generation;
    auto status = std::exchange(connection->init_error, std::nullopt).value_or(td::Status::Error("connection closed"));
    if (connection->dial_attempt) {
      connection->dial_attempt.set_error(std::move(status));
    }
    return;
  }
  // Not for one address of a dial round: the connection may yet be made to another one.
  connection->idle_expired = idle;

  // Only erase from outbound_/inbound_ if cid matches (avoid race with newer connection)
  if (auto out_it = outbound_.find(path); out_it != outbound_.end() && out_it->second->cid == cid) {
    outbound_.erase(out_it);
  }
  if (auto in_it = inbound_.find(path); in_it != inbound_.end() && in_it->second->cid == cid) {
    inbound_.erase(in_it);
  }
  finish_connection_init(connection,
                         std::move(connection->init_error).value_or(td::Status::Error("connection closed")));
}

void QuicSender::on_request(std::shared_ptr<Connection> connection, QuicStreamID stream_id, tos_api::quic_query &query,
                            QuicInboundByteCharge &charge) {
  on_inbound_query(connection, stream_id, std::move(query.data_), std::move(charge)).start_immediate().detach();
}

void QuicSender::on_request(std::shared_ptr<Connection> connection, QuicStreamID stream_id,
                            tos_api::quic_message &message, QuicInboundByteCharge &charge) {
  // The charge travels with the message through the peer table's and the
  // local id's mailboxes and ends once a subscriber has it, so messages a
  // stalled consumer has not taken stay charged.
  auto held = std::make_shared<QuicInboundByteCharge>(std::move(charge));
  td::actor::send_closure(adnl_, &adnl::AdnlPeerTable::deliver_holding, connection->path.second, connection->path.first,
                          std::move(message.data_), std::shared_ptr<void>(std::move(held)));
  // TODO: use unidirectional stream, so there will be no need to process result
  td::actor::send_closure(connection->server, &QuicServer::send_stream, connection->cid, stream_id, td::BufferSlice{},
                          true);
}

td::actor::Task<> QuicSender::on_inbound_query(std::shared_ptr<Connection> connection, QuicStreamID stream_id,
                                               td::BufferSlice query, QuicInboundByteCharge charge) {
  // The query's bytes stay charged until its handler has answered, so queries
  // a slow or stalled handler holds count against the budget.
  //
  // An answer's delivery deadline is not used here. A remote peer can send a
  // full-node shard query over QUIC (no in-tree requester does, but that does
  // not remove the exposure), and the shard's answer to a capacity refusal
  // then stays under QUIC's stream budgets and the absolute inbound-stream
  // lifetime (inbound_stream_lifetime, 120 s by default, re-armed after the
  // input FIN), not under the shorter deadline RLDP gives it. The RLDP bound
  // on live refusal answers does not cover answers sent here.
  auto answer = co_await td::actor::ask(adnl_, &adnl::AdnlPeerTable::deliver_query, connection->path.second,
                                        connection->path.first, std::move(query))
                    .wrap();
  charge.reset();
  // The answer finishes the stream, or the reset here when the query was refused or failed, so that
  // the peer learns it at once instead of waiting for its own deadline.
  if (answer.is_error()) {
    LOG(DEBUG) << "inbound query cid=" << connection->cid << " sid=" << stream_id << ": " << answer.error();
    td::actor::send_closure(connection->server, &QuicServer::shutdown_stream, connection->cid, stream_id);
    co_return td::Unit{};
  }
  td::BufferSlice wire_data = create_serialize_tl_object<tos_api::quic_answer>(answer.move_as_ok());
  td::actor::send_closure(connection->server, &QuicServer::send_stream, connection->cid, stream_id,
                          std::move(wire_data), true);
  co_return td::Unit{};
}

void QuicSender::on_answer(Connection &connection, QuicStreamID stream_id, tos_api::quic_answer &answer) {
  auto it = connection.responses.find(stream_id);
  if (it == connection.responses.end()) {
    LOG(ERROR) << "Answer from unknown stream_id";
    return;
  }
  record_answer(connection);
  it->second.set_result(std::move(answer.data_));
  connection.responses.erase(it);
}

}  // namespace tos::quic
