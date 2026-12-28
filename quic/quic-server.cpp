#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <utility>

#include "td/actor/actor.h"
#include "td/utils/Timer.h"

#include "quic-pimpl.h"
#include "quic-server.h"

namespace tos::quic {

namespace {

constexpr ngtcp2_duration RETRY_TOKEN_TIMEOUT = 10 * NGTCP2_SECONDS;

// Status code of an expected half-open admission refusal. These are counted
// and reported in the interval summary, so the ingress path logs each such
// packet at DEBUG only.
constexpr int kHalfOpenPolicyRefusal = 100001;

ngtcp2_tstamp retry_token_now() {
  return static_cast<ngtcp2_tstamp>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch())
          .count());
}

}  // namespace

td::Result<td::actor::ActorOwn<QuicServer>> QuicServer::create(int port, std::unique_ptr<Callback> callback,
                                                               td::uint64 default_mtu, ServerIdentity identity,
                                                               td::Slice alpn, td::Slice bind_host) {
  return create(port, std::move(callback), default_mtu, std::move(identity), alpn, bind_host, Options{});
}

td::Result<td::actor::ActorOwn<QuicServer>> QuicServer::create(int port, std::unique_ptr<Callback> callback,
                                                               td::uint64 default_mtu, ServerIdentity identity,
                                                               td::Slice alpn, td::Slice bind_host, Options options) {
  CHECK(callback);
  td::IPAddress local_addr;
  TRY_STATUS(local_addr.init_host_port(bind_host.str(), port));

  TRY_RESULT(fd, td::UdpSocketFd::open(local_addr));

  auto name = PSTRING() << "QUIC:" << local_addr;
  return td::actor::create_actor<QuicServer>(td::actor::ActorOptions().with_name(name).with_poll(true), std::move(fd),
                                             default_mtu, std::move(identity), td::BufferSlice(alpn),
                                             std::move(callback), options);
}

QuicServer::QuicServer(td::UdpSocketFd fd, td::uint64 default_mtu, ServerIdentity identity, td::BufferSlice alpn,
                       std::unique_ptr<Callback> callback, Options options)
    : fd_(std::move(fd))
    , alpn_(std::move(alpn))
    , identities_(td::make_ref<ServerIdentities>())
    , options_(options)
    , conn_rate_limiters_(options.new_connection_rate_limit_capacity, options.new_connection_rate_limit_period,
                          options.max_tracked_new_connection_sources)
    , global_conn_rate_limiter_(options.global_new_connection_rate_limit_capacity,
                                options.global_new_connection_rate_limit_period)
    , gso_enabled_(options.enable_gso && td::UdpSocketFd::is_gso_supported())
    , callback_(std::move(callback)) {
  auto local_id = identity.local_id;
  CHECK(identities_.write().add_identity(std::move(identity)));
  set_default_mtu(local_id, default_mtu);
  td::Random::secure_bytes(td::MutableSlice(retry_secret_.data(), retry_secret_.size()));
  callback_->set_peer_mtu_callback([this](adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id) {
    auto it = peers_mtu_.find({local_id, peer_id});
    if (it != peers_mtu_.end()) {
      return it->second;
    }
    if (auto default_it = default_mtu_by_local_id_.find(local_id); default_it != default_mtu_by_local_id_.end()) {
      return default_it->second;
    }
    return static_cast<td::uint64>(0);
  });
  auto rcv_buffer = fd_.maximize_rcv_buffer();
  auto snd_buffer = fd_.maximize_snd_buffer();
  LOG(INFO) << "UDP buffers: rcv=" << (rcv_buffer.is_ok() ? rcv_buffer.move_as_ok() : 0)
            << " snd=" << (snd_buffer.is_ok() ? snd_buffer.move_as_ok() : 0);

  if (options.enable_gro) {
    auto gro_status = fd_.enable_gro();
    if (gro_status.is_ok()) {
      gro_enabled_ = true;
    } else {
      LOG(DEBUG) << "UDP_GRO not enabled: " << gro_status;
    }
  }
  if (!options.enable_mmsg) {
    fd_.disable_mmsg();
  } else {
    fd_.enable_mmsg();
  }
  LOG(INFO) << "UDP allowed: GRO=" << (gro_enabled_ ? "on" : "off") << " GSO=" << (gso_enabled_ ? "on" : "off")
            << " MMSG=" << (fd_.is_mmsg_enabled() ? "on" : "off") << " CC=" << options_.cc_algo
            << " Retry=" << (options_.stateless_retry ? "on" : "off");

  const size_t ingress_buf_size = gro_enabled_ ? kMaxDatagram : DEFAULT_MTU * kMaxBurst;
  ingress_buffers_.resize(kIngressBatch * ingress_buf_size);
}

void QuicServer::start_up() {
  LOG(INFO) << "starting up";
  self_id_ = actor_id(this);
  td::actor::SchedulerContext::get().get_poll().subscribe(fd_.get_poll_info().extract_pollable_fd(this),
                                                          td::PollFlags::ReadWrite());
  LOG(INFO) << "startup completed";
}

void QuicServer::tear_down() {
  td::actor::SchedulerContext::get().get_poll().unsubscribe(fd_.get_poll_info().get_pollable_fd_ref());
  LOG(INFO) << "tear down";
}

void QuicServer::hangup() {
  stop();
}

void QuicServer::hangup_shared() {
  LOG(ERROR) << "unexpected hangup_shared signal";
}

void QuicServer::on_connection_updated(ConnectionState &state) {
  if (SendQueueNode &node = state; node.empty()) {
    active_connections_.put_back(&node);
    active_connections_count_++;
  }

  double key = state.impl().get_expiry_timestamp().at();
  if (state.in_heap()) {
    timeout_heap_.fix(key, &state);
  } else {
    timeout_heap_.insert(key, &state);
  }

  yield();
}

void QuicServer::bind_cid(const QuicConnectionId &primary_cid, const QuicConnectionId &cid) {
  auto connection = find_connection(primary_cid);
  LOG_CHECK(connection) << "Can't bind CID for unknown primary cid " << primary_cid;
  LOG_CHECK(!cid_to_primary_cid_.contains(cid)) << "CID collision while binding " << cid << " to " << primary_cid;

  auto [_, routed_inserted] = connection->routed_cids.insert(cid);
  LOG_CHECK(routed_inserted) << "Duplicate routed CID " << cid << " for primary " << primary_cid;

  auto [__, mapping_inserted] = cid_to_primary_cid_.emplace(cid, primary_cid);
  LOG_CHECK(mapping_inserted) << "Failed to insert CID mapping " << cid << " -> " << primary_cid;
}

void QuicServer::unbind_cid(const QuicConnectionId &primary_cid, const QuicConnectionId &cid) {
  auto connection = find_connection(primary_cid);
  LOG_CHECK(connection) << "Can't unbind CID for unknown primary cid " << primary_cid;

  auto it = cid_to_primary_cid_.find(cid);
  LOG_CHECK(it != cid_to_primary_cid_.end()) << "Missing CID mapping for " << cid;
  LOG_CHECK(it->second == primary_cid) << "CID " << cid << " is mapped to " << it->second << ", not " << primary_cid;

  auto erased = connection->routed_cids.erase(cid);
  LOG_CHECK(erased == 1) << "Missing routed CID " << cid << " for primary " << primary_cid;
  cid_to_primary_cid_.erase(it);
}

void QuicServer::unbind_all_cids(ConnectionState &state) {
  if (state.bootstrap_routed_cid.has_value()) {
    auto bootstrap_it = bootstrap_routes_.find(
        BootstrapRouteKey{.remote_address = state.remote_address, .routed_cid = *state.bootstrap_routed_cid});
    LOG_CHECK(bootstrap_it != bootstrap_routes_.end())
        << "Missing bootstrap route " << *state.bootstrap_routed_cid << " from " << state.remote_address;
    LOG_CHECK(bootstrap_it->second == state.cid)
        << "Bootstrap route " << *state.bootstrap_routed_cid << " from " << state.remote_address << " is mapped to "
        << bootstrap_it->second << ", not " << state.cid;
    bootstrap_routes_.erase(bootstrap_it);
  }
  for (const auto &cid : state.routed_cids) {
    auto it = cid_to_primary_cid_.find(cid);
    LOG_CHECK(it != cid_to_primary_cid_.end()) << "Missing CID mapping for " << cid;
    LOG_CHECK(it->second == state.cid) << "CID " << cid << " is mapped to " << it->second << ", not " << state.cid;
    cid_to_primary_cid_.erase(it);
  }
  state.routed_cids.clear();
}

td::Result<std::shared_ptr<QuicServer::ConnectionState>> QuicServer::install_connection(
    std::unique_ptr<QuicConnectionPImpl> p_impl, const td::IPAddress &remote_address, std::string source,
    bool is_outbound, std::optional<QuicConnectionId> bootstrap_routed_cid) {
  TRY_RESULT(initial_cid_state, p_impl->take_initial_cid_state());

  auto state = std::make_shared<ConnectionState>(ConnectionState{
      .impl_ = std::move(p_impl),
      .remote_address = remote_address,
      .current_address = remote_address,
      .source = std::move(source),
      .cid = initial_cid_state.primary_scid,
      .bootstrap_routed_cid = {},
      .routed_cids = {},
      .is_outbound = is_outbound,
      .half_open_pos = std::nullopt,
  });
  LOG(INFO) << "creating " << *state;

  auto [_, inserted] = connections_.emplace(state->cid, state);
  LOG_CHECK(inserted) << "Duplicate primary CID " << state->cid;

  if (bootstrap_routed_cid.has_value()) {
    auto [__, bootstrap_inserted] = bootstrap_routes_.emplace(
        BootstrapRouteKey{.remote_address = remote_address, .routed_cid = *bootstrap_routed_cid}, state->cid);
    LOG_CHECK(bootstrap_inserted) << "Duplicate bootstrap route " << *bootstrap_routed_cid << " from "
                                  << remote_address;
    state->bootstrap_routed_cid = bootstrap_routed_cid;
  }

  std::set<QuicConnectionId> startup_cids;
  startup_cids.insert(state->cid);
  for (const auto &local_cid : initial_cid_state.scids) {
    startup_cids.insert(local_cid);
  }

  for (const auto &cid : startup_cids) {
    bind_cid(state->cid, cid);
  }

  return state;
}

std::string QuicServer::source_of(const td::IPAddress &peer) const {
  if (options_.source_key_for_test) {
    return options_.source_key_for_test(peer);
  }
  return adnl::network_source_key(peer);
}

size_t QuicServer::max_connections_per_source() const {
  return options_.max_connections_per_source.value_or(adnl::default_source_share(options_.max_connections));
}

size_t QuicServer::max_half_open_connections() const {
  return std::max<size_t>(options_.max_half_open_connections.value_or(options_.max_connections / 2), 1);
}

td::Result<QuicServer::AdmissionCounts> QuicServer::admission_counts(std::string source) {
  AdmissionCounts counts;
  counts.connections = connections_.size();
  counts.half_open = half_open_order_.size();
  if (auto it = half_open_per_source_.find(source); it != half_open_per_source_.end()) {
    counts.half_open_from_source = it->second;
  }
  if (auto it = inbound_per_source_.find(source); it != inbound_per_source_.end()) {
    counts.inbound_from_source = it->second;
  }
  counts.half_open_evicted = half_open_evicted_total_;
  counts.refused_sources = refused_source_until_.size();
  counts.refused_after_eviction = refused_after_eviction_total_;
  if (auto it = refused_source_until_.find(source); it != refused_source_until_.end()) {
    counts.source_refused = it->second > td::Timestamp::now().at();
  }
  return counts;
}

size_t QuicServer::max_refused_sources() const {
  // Every entry comes from an eviction, and evictions happen only at the
  // half-open total, so the total is a natural size for the table.
  return max_half_open_connections();
}

void QuicServer::refuse_evicted_source(const std::string &source) {
  if (!(options_.half_open_evict_refusal > 0)) {
    return;
  }
  double until = td::Timestamp::in(options_.half_open_evict_refusal).at();
  if (auto it = refused_source_until_.find(source); it != refused_source_until_.end()) {
    refused_source_expiry_.erase({it->second, source});
    it->second = until;
    refused_source_expiry_.emplace(until, source);
    return;
  }
  if (refused_source_until_.size() >= max_refused_sources() && !refused_source_expiry_.empty()) {
    // Full: the newest eviction is the one whose slot is about to be fought
    // over, so it is recorded, and the refusal with the least time left is
    // given up for it.
    auto nearest = refused_source_expiry_.begin();
    refused_source_until_.erase(nearest->second);
    refused_source_expiry_.erase(nearest);
  }
  refused_source_until_.emplace(source, until);
  refused_source_expiry_.emplace(until, source);
}

bool QuicServer::is_evicted_source_refused(const std::string &source) {
  auto it = refused_source_until_.find(source);
  if (it == refused_source_until_.end()) {
    return false;
  }
  if (it->second > td::Timestamp::now().at()) {
    return true;
  }
  refused_source_expiry_.erase({it->second, source});
  refused_source_until_.erase(it);
  return false;
}

void QuicServer::expire_evicted_sources() {
  double now = td::Timestamp::now().at();
  while (!refused_source_expiry_.empty() && refused_source_expiry_.begin()->first <= now) {
    auto first = refused_source_expiry_.begin();
    refused_source_until_.erase(first->second);
    refused_source_expiry_.erase(first);
  }
}

void QuicServer::enter_half_open(ConnectionState &state) {
  CHECK(!state.is_outbound);
  CHECK(!state.half_open_pos.has_value());
  state.half_open_pos = half_open_order_.insert(half_open_order_.end(), state.cid);
  half_open_per_source_[state.source]++;
}

void QuicServer::leave_half_open(ConnectionState &state) {
  if (!state.half_open_pos.has_value()) {
    return;
  }
  half_open_order_.erase(*state.half_open_pos);
  state.half_open_pos.reset();
  auto it = half_open_per_source_.find(state.source);
  LOG_CHECK(it != half_open_per_source_.end() && it->second > 0) << "Missing half-open count for source of " << state;
  if (--it->second == 0) {
    half_open_per_source_.erase(it);
  }
}

void QuicServer::on_inbound_handshake_completed(const QuicConnectionId &cid) {
  auto state = find_connection(cid);
  if (!state) {
    return;
  }
  leave_half_open(*state);
}

void QuicServer::evict_half_open_over_limits(const QuicConnectionId &admitted) {
  // Each admission adds one connection to limits that held before it (the
  // half-open total is kept at its cap by this function, and a table already
  // past max_connections refuses in ensure_flood_allowed), so closing one
  // connection is always enough. Closing more would cost other peers their
  // handshakes for nothing.
  bool over_half_open = half_open_order_.size() > max_half_open_connections();
  bool over_table = connections_.size() > options_.max_connections;
  if (!over_half_open && !over_table) {
    return;
  }
  if (!options_.stateless_retry) {
    // Admission refuses at both ceilings without Retry, so this is not reached.
    LOG(ERROR) << "half-open limits exceeded without stateless Retry by " << admitted;
    return;
  }
  if (half_open_order_.empty() || half_open_order_.front() == admitted) {
    // Admission only lets a limit be exceeded while an older half-open
    // connection exists, so this is not reached.
    LOG(ERROR) << "no older half-open connection to evict for " << admitted;
    return;
  }
  auto oldest = half_open_order_.front();
  auto state = find_connection(oldest);
  LOG_CHECK(state) << "Half-open connection " << oldest << " is not in the connection table";
  LOG(DEBUG) << "evicting oldest half-open " << *state << " to admit " << admitted;
  auto evicted_source = state->source;
  std::array<char, NGTCP2_MAX_UDP_PAYLOAD_SIZE> buffer;
  UdpMessageBuffer message;
  message.storage = td::MutableSlice(buffer.data(), buffer.size());
  // Tell the peer, so a legitimate one retries at once instead of waiting out
  // its own handshake timer.
  state->impl().close_with_error(message, NGTCP2_ERR_HANDSHAKE_TIMEOUT);
  send_connection_close(*state, message);
  // The ordinary close path: releases the routes, the timer, the per-source
  // and flood counts, the half-open entry and the transport state.
  on_connection_closed(oldest);
  // Keep the evicted source from taking the freed slot straight back.
  refuse_evicted_source(evicted_source);
  half_open_evicted_total_++;
  half_open_evicted_unlogged_++;
  notify_half_open_event_for_test("evicted", evicted_source);
  log_half_open_summary();
}

void QuicServer::notify_half_open_event_for_test(td::Slice event, const std::string &source) {
  if (options_.half_open_event_for_test) {
    options_.half_open_event_for_test(event, source);
  }
}

td::Status QuicServer::refuse_half_open(td::uint64 &unlogged, const std::string &source, td::Slice reason) {
  unlogged++;
  notify_half_open_event_for_test("refused", source);
  log_half_open_summary();
  return td::Status::Error(kHalfOpenPolicyRefusal, reason);
}

void QuicServer::log_half_open_summary() {
  constexpr double kSummaryInterval = 10.0;
  if (half_open_evicted_unlogged_ == 0 && refused_half_open_share_unlogged_ == 0 &&
      refused_recently_evicted_unlogged_ == 0 && refused_half_open_full_unlogged_ == 0) {
    return;
  }
  if (!half_open_eviction_log_at_.is_in_past()) {
    return;
  }
  LOG(INFO) << "half-open admission: evicted " << half_open_evicted_unlogged_
            << " oldest half-open connection(s) to admit new handshakes; refused " << refused_recently_evicted_unlogged_
            << " packet(s) from recently evicted sources, " << refused_half_open_share_unlogged_
            << " over a source's half-open share, " << refused_half_open_full_unlogged_
            << " at the half-open limit (half-open " << half_open_order_.size() << "/" << max_half_open_connections()
            << ", connections " << connections_.size() << "/" << options_.max_connections << ", evicted since start "
            << half_open_evicted_total_ << ", sources refused after eviction " << refused_source_until_.size() << ")";
  half_open_evicted_unlogged_ = 0;
  refused_half_open_share_unlogged_ = 0;
  refused_recently_evicted_unlogged_ = 0;
  refused_half_open_full_unlogged_ = 0;
  half_open_eviction_log_at_ = td::Timestamp::in(kSummaryInterval);
}

td::Status QuicServer::ensure_flood_allowed(const std::string &flood_addr, const std::string &source) {
  // One source's half-open connections. Over this share the new connection is
  // refused, never admitted by eviction: one source must not be able to push
  // out the handshakes of others.
  if (auto it = half_open_per_source_.find(source);
      options_.max_half_open_connections_per_source == 0 ||
      (it != half_open_per_source_.end() && it->second >= options_.max_half_open_connections_per_source)) {
    return refuse_half_open(refused_half_open_share_unlogged_, source, "source half-open connection share exceeded");
  }
  // A source whose half-open connection was just evicted waits out a short
  // refusal before it may open another.
  if (is_evicted_source_refused(source)) {
    refused_after_eviction_total_++;
    return refuse_half_open(refused_recently_evicted_unlogged_, source, "source recently evicted");
  }
  // Eviction lets a newcomer displace an older handshake, so it needs the
  // newcomer's address proven by a Retry token. Without stateless Retry
  // nothing proves it, and both ceilings refuse instead.
  bool may_evict = options_.stateless_retry;
  if (!may_evict && half_open_order_.size() >= max_half_open_connections()) {
    return refuse_half_open(refused_half_open_full_unlogged_, source, "half-open connection limit exceeded");
  }
  // Global connection count ceiling. The rate limiters below bound how fast new
  // connections arrive, not the live total, so a distributed source can still
  // accumulate connections without bound. Refuse a new inbound connection once
  // the table is full; this is checked unconditionally, before the optional
  // per-IP flood control, because it guards a distinct (aggregate) resource.
  // While the table holds a half-open inbound connection, a full table admits
  // the newcomer instead: the oldest half-open connection is closed for it once
  // the connection is created (evict_half_open_over_limits). Established and
  // outbound connections are never closed for room, so a table they fill
  // refuses. With stateless Retry on, the half-open total never refuses; it
  // only evicts. A table already past its ceiling (outbound dials are not
  // limited by it) refuses too, since one eviction would not bring it back.
  if (connections_.size() > options_.max_connections ||
      (connections_.size() == options_.max_connections && (half_open_order_.empty() || !may_evict))) {
    notify_half_open_event_for_test("table_full", source);
    return td::Status::Error("global connection count limit exceeded");
  }
  // One source's share of the connection table, also unconditional: it is
  // what keeps one source from holding the table the global ceiling guards.
  if (auto it = inbound_per_source_.find(source);
      it != inbound_per_source_.end() && it->second >= max_connections_per_source()) {
    return td::Status::Error("source connection share exceeded");
  }
  if (!options_.flood_control.has_value()) {
    return td::Status::OK();
  }
  if (auto it = flood_map_.find(flood_addr); it != flood_map_.end() && it->second >= *options_.flood_control) {
    return td::Status::Error("flood control overflow");
  }
  return conn_rate_limiters_.take_new_connection(flood_addr, global_conn_rate_limiter_);
}

void QuicServer::flood_on_inbound_connection_created(const std::string &flood_addr, const std::string &source) {
  inbound_per_source_[source]++;
  if (!options_.flood_control.has_value()) {
    return;
  }
  flood_map_[flood_addr]++;
}

void QuicServer::flood_on_inbound_connection_closed(const std::string &flood_addr, const std::string &source) {
  if (auto it = inbound_per_source_.find(source); it != inbound_per_source_.end() && --it->second == 0) {
    inbound_per_source_.erase(it);
  }
  if (!options_.flood_control.has_value()) {
    return;
  }
  auto it = flood_map_.find(flood_addr);
  if (it == flood_map_.end()) {
    return;
  }
  if (--it->second == 0) {
    flood_map_.erase(it);
  }
}

QuicConnectionOptions QuicServer::build_connection_options(std::string source) const {
  QuicConnectionOptions conn_options;
  conn_options.cc_algo = options_.cc_algo;
  conn_options.transport_budget = options_.transport_budget;
  conn_options.transport_source = std::move(source);
  if (options_.max_streams_bidi.has_value()) {
    conn_options.max_streams_bidi = *options_.max_streams_bidi;
  }
  return conn_options;
}

void QuicServer::on_local_cid_issued(const QuicConnectionId &primary_cid, const QuicConnectionId &cid) {
  bind_cid(primary_cid, cid);
}

void QuicServer::on_local_cid_retired(const QuicConnectionId &primary_cid, const QuicConnectionId &cid) {
  unbind_cid(primary_cid, cid);
}

td::Result<std::optional<ServerInitialInfo>> QuicServer::prepare_server_initial_info(
    const VersionCid &initial_packet, const td::IPAddress &remote_address) {
  ServerInitialInfo initial_info{
      .packet = initial_packet,
      .original_dcid = initial_packet.dcid,
      .retry_scid = std::nullopt,
  };

  if (!options_.stateless_retry) {
    return std::optional<ServerInitialInfo>(std::move(initial_info));
  }

  if (initial_packet.token.empty()) {
    TRY_STATUS(send_retry(initial_packet, remote_address));
    return std::optional<ServerInitialInfo>{};
  }

  auto original_dcid = verify_retry_token(initial_packet, remote_address);
  if (original_dcid.is_error()) {
    LOG(DEBUG) << "invalid Retry token from " << remote_address << ": " << original_dcid.error();
    TRY_STATUS(send_invalid_token_connection_close(initial_packet, remote_address));
    return std::optional<ServerInitialInfo>{};
  }

  initial_info.original_dcid = original_dcid.move_as_ok();
  initial_info.retry_scid = initial_packet.dcid;
  return std::optional<ServerInitialInfo>(std::move(initial_info));
}

td::Result<QuicConnectionId> QuicServer::verify_retry_token(const VersionCid &packet,
                                                            const td::IPAddress &remote_address) const {
  CHECK(!packet.token.empty());

  auto packet_dcid = QuicConnectionIdAccess::to_ngtcp2(packet.dcid);
  ngtcp2_cid original_dcid{};
  int rv = ngtcp2_crypto_verify_retry_token2(
      &original_dcid, reinterpret_cast<const uint8_t *>(packet.token.data()), packet.token.size(), retry_secret_.data(),
      retry_secret_.size(), packet.version, reinterpret_cast<const ngtcp2_sockaddr *>(remote_address.get_sockaddr()),
      static_cast<ngtcp2_socklen>(remote_address.get_sockaddr_len()), &packet_dcid, RETRY_TOKEN_TIMEOUT,
      retry_token_now());
  switch (rv) {
    case 0:
      return QuicConnectionIdAccess::from_ngtcp2(original_dcid);
    case NGTCP2_CRYPTO_ERR_VERIFY_TOKEN:
      return td::Status::Error("retry token verification failed");
    case NGTCP2_CRYPTO_ERR_UNREADABLE_TOKEN:
      return td::Status::Error("retry token is unreadable");
    default:
      return td::Status::Error(PSTRING() << "retry token validation failed: " << rv);
  }
}

td::Status QuicServer::send_stateless_datagram(td::Slice packet_kind, const td::IPAddress &remote_address,
                                               td::Slice data) {
  td::UdpSocketFd::OutboundMessage message{.to = &remote_address, .data = data, .gso_size = 0};
  bool is_sent = false;
  auto status = fd_.send_message(message, is_sent);
  egress_stats_.syscalls++;
  if (is_sent) {
    egress_stats_.packets++;
    egress_stats_.bytes += data.size();
  }
  if (status.is_error()) {
    return status;
  }
  if (!is_sent) {
    LOG(DEBUG) << "dropping stateless " << packet_kind << " to " << remote_address << ": send_message blocked";
    return td::Status::OK();
  }
  return td::Status::OK();
}

td::Status QuicServer::send_retry(const VersionCid &packet, const td::IPAddress &remote_address) {
  auto client_scid = QuicConnectionIdAccess::to_ngtcp2(packet.scid);
  auto original_dcid = QuicConnectionIdAccess::to_ngtcp2(packet.dcid);
  auto retry_scid = QuicConnectionIdAccess::to_ngtcp2(QuicConnectionId::random());

  std::array<uint8_t, NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2> token;
  auto tokenlen = ngtcp2_crypto_generate_retry_token2(
      token.data(), retry_secret_.data(), retry_secret_.size(), packet.version,
      reinterpret_cast<const ngtcp2_sockaddr *>(remote_address.get_sockaddr()),
      static_cast<ngtcp2_socklen>(remote_address.get_sockaddr_len()), &retry_scid, &original_dcid, retry_token_now());
  if (tokenlen < 0) {
    return td::Status::Error("failed to generate retry token");
  }

  std::array<uint8_t, NGTCP2_MAX_UDP_PAYLOAD_SIZE> datagram;
  auto datagram_size = ngtcp2_crypto_write_retry(datagram.data(), datagram.size(), packet.version, &client_scid,
                                                 &retry_scid, &original_dcid, token.data(), tokenlen);
  if (datagram_size < 0) {
    return td::Status::Error("failed to write retry packet");
  }

  LOG(DEBUG) << "sending Retry to " << remote_address << " for original dcid=" << packet.dcid;
  return send_stateless_datagram(
      "Retry", remote_address,
      td::Slice(reinterpret_cast<const char *>(datagram.data()), static_cast<size_t>(datagram_size)));
}

td::Status QuicServer::send_invalid_token_connection_close(const VersionCid &packet,
                                                           const td::IPAddress &remote_address) {
  auto client_scid = QuicConnectionIdAccess::to_ngtcp2(packet.scid);
  auto original_dcid = QuicConnectionIdAccess::to_ngtcp2(packet.dcid);

  std::array<uint8_t, NGTCP2_MAX_UDP_PAYLOAD_SIZE> datagram;
  auto datagram_size = ngtcp2_crypto_write_connection_close(
      datagram.data(), datagram.size(), packet.version, &client_scid, &original_dcid, NGTCP2_INVALID_TOKEN, nullptr, 0);
  if (datagram_size < 0) {
    return td::Status::Error("failed to write stateless connection close");
  }

  LOG(DEBUG) << "sending invalid-token connection close to " << remote_address;
  return send_stateless_datagram(
      "invalid-token connection close", remote_address,
      td::Slice(reinterpret_cast<const char *>(datagram.data()), static_cast<size_t>(datagram_size)));
}

void QuicServer::send_connection_close(ConnectionState &state, const UdpMessageBuffer &msg) {
  if (msg.storage.empty()) {
    return;
  }
  auto status = send_stateless_datagram("connection close", state.remote_address, msg.storage);
  if (status.is_error()) {
    LOG(WARNING) << "failed to send connection close for " << state << ": " << status;
  }
}

std::shared_ptr<QuicServer::ConnectionState> QuicServer::find_connection(const QuicConnectionId &cid) {
  if (auto it = connections_.find(cid); it != connections_.end()) {
    return it->second;
  }
  return nullptr;
}

bool QuicServer::handle_expiry(ConnectionState &state) {
  if (!state.impl().is_expired()) {
    on_connection_updated(state);
    return false;
  }
  auto R = state.impl().handle_expiry();
  if (R.is_error()) {
    LOG(INFO) << "expiry error: " << R.error();
    return true;
  }

  // TODO: close more explicitly?
  switch (R.ok()) {
    case QuicConnectionPImpl::ExpiryAction::None:
      LOG(DEBUG) << "expiry None for " << state.remote_address;
      return false;
    case QuicConnectionPImpl::ExpiryAction::ScheduleWrite:
      LOG(DEBUG) << "expiry ScheduleWrite for " << state.remote_address;
      on_connection_updated(state);
      return false;
    case QuicConnectionPImpl::ExpiryAction::IdleClose:
      LOG(INFO) << "expiry IdleClose for " << state.remote_address;
      return true;
    case QuicConnectionPImpl::ExpiryAction::HandshakeTimeout:
      LOG(INFO) << "expiry HandshakeTimeout for " << state.remote_address;
      return true;
    case QuicConnectionPImpl::ExpiryAction::Close:
      LOG(INFO) << "expiry Close for " << state.remote_address;
      on_connection_updated(state);  // should we?..
      return true;
  }
  return true;
}

void QuicServer::shutdown_stream(QuicConnectionId cid, QuicStreamID sid) {
  auto state = find_connection(cid);
  if (!state) {
    return;
  }
  state->impl().shutdown_stream(sid);
  on_connection_updated(*state);
}

void QuicServer::close_connection(QuicConnectionId cid) {
  auto state = find_connection(cid);
  if (!state) {
    return;
  }
  std::array<char, NGTCP2_MAX_UDP_PAYLOAD_SIZE> buffer;
  UdpMessageBuffer message;
  message.storage = td::MutableSlice(buffer.data(), buffer.size());
  state->impl().close_with_error(message, NGTCP2_ERR_STREAM_LIMIT);
  send_connection_close(*state, message);
  // Local reclamation never waits for a peer to acknowledge a reset or close.
  on_connection_closed(cid);
}

void QuicServer::collect_stats(td::Promise<Stats> P) {
  collect_stats_mode(true, std::move(P));
}

void QuicServer::collect_stats_mode(bool build_per_connection, td::Promise<Stats> P) {
  Stats stats;
  for (auto &[id, conn] : connections_) {
    Stats::Entry entry{.total_conns = 1, .impl_stats = conn->impl_->get_stats()};
    stats.summary = stats.summary + entry;
    if (build_per_connection) {
      stats.per_conn[id] = entry;
    }
  }
  stats.callback_memory = callback_->memory_stats();
  return P.set_value(std::move(stats));
}

void QuicServer::on_connection_closed(QuicConnectionId cid) {
  auto it = connections_.find(cid);
  if (it == connections_.end()) {
    LOG(WARNING) << "Can't find connection for closing " << cid;
    return;
  }
  auto state = it->second;
  LOG(INFO) << "Close connection: " << *state;
  unbind_all_cids(*state);
  if (state->in_heap()) {
    timeout_heap_.erase(state.get());
  }
  leave_half_open(*state);
  if (SendQueueNode &node = *state; !node.empty()) {
    node.remove();
    active_connections_count_--;
  }
  if (!state->is_outbound) {
    flood_on_inbound_connection_closed(state->remote_address.get_ip_host(), state->source);
  }
  connections_.erase(it);
  callback_->on_closed(cid);
}

void QuicServer::get_conn_ip_str(QuicConnectionId cid, td::Promise<td::string> promise) {
  auto connection = find_connection(cid);
  if (!connection) {
    promise.set_value("undefined");
    return;
  }
  const auto &address = connection->remote_address;
  promise.set_value(PSTRING() << address.get_ip_str().str() << ":" << address.get_port());
}

namespace {

// The IPv4 address behind `address`, also when a dual-stack socket reports it as an IPv4-mapped one.
std::optional<td::uint32> ipv4_of(const td::IPAddress &address) {
  if (address.is_ipv4()) {
    return address.get_ipv4();
  }
  if (!address.is_ipv6()) {
    return std::nullopt;
  }
  static constexpr std::array<unsigned char, 12> kMappedPrefix{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  auto raw = address.get_ipv6();
  if (raw.size() != 16 || std::memcmp(raw.data(), kMappedPrefix.data(), kMappedPrefix.size()) != 0) {
    return std::nullopt;
  }
  td::uint32 result = 0;
  for (size_t i = kMappedPrefix.size(); i < raw.size(); i++) {
    result = (result << 8) | static_cast<unsigned char>(raw[i]);
  }
  return result;
}

}  // namespace

bool QuicIpAllowlist::allows(const td::IPAddress &address) const {
  if (!enabled) {
    return true;
  }
  auto ip = ipv4_of(address);
  return ip.has_value() && ipv4.contains(*ip);
}

void QuicServer::set_ip_allowlist(td::uint64 generation, QuicIpAllowlist allowlist, td::Promise<td::Unit> done) {
  TRY_RESULT_PROMISE(done, is_new, options_.ip_allowlist.request(generation, std::move(allowlist)));
  if (is_new) {
    const auto &current = options_.ip_allowlist.value();
    for (const auto &[cid, state] : connections_) {
      // The peer may have moved since it connected, and what is sent goes to where it is now.
      auto now_at = state->impl().get_current_remote_address();
      if (!current.allows(state->remote_address) || now_at.is_error() || !current.allows(now_at.ok())) {
        to_erase_connections_.push_back(cid);
      }
    }
    erase_pending_connections();
    drop_unlisted_egress();
    update_alarm();
  }
  done.set_value(td::Unit());
}

void QuicServer::drop_unlisted_egress() {
  size_t kept = pending_batch_sent_;
  for (size_t i = pending_batch_sent_; i < pending_batch_count_; i++) {
    if (!options_.ip_allowlist.value().allows(*egress_messages_[i].to)) {
      egress_batch_owners_[i].reset();
      continue;
    }
    if (kept != i) {
      // A message refers to its address and data, which stay where they are until the batch is over.
      egress_messages_[kept] = egress_messages_[i];
      egress_batch_owners_[kept] = std::move(egress_batch_owners_[i]);
    }
    kept++;
  }
  pending_batch_count_ = kept;
}

void QuicServer::log_unlisted_summary() {
  constexpr double kSummaryInterval = 60.0;
  if (unlisted_dropped_unlogged_ == 0 || !unlisted_log_at_.is_in_past()) {
    return;
  }
  LOG(INFO) << "dropped " << unlisted_dropped_unlogged_ << " inbound datagram(s) from outside the allowlist";
  unlisted_dropped_unlogged_ = 0;
  unlisted_log_at_ = td::Timestamp::in(kSummaryInterval);
}

void QuicServer::alarm() {
  loop();
}
void QuicServer::handle_timeouts() {
  double now = td::Timestamp::now().at();
  while (!timeout_heap_.empty() && timeout_heap_.top_key() <= now) {
    auto *state = static_cast<ConnectionState *>(timeout_heap_.pop());
    if (handle_expiry(*state)) {
      to_erase_connections_.push_back(state->cid);
    }
  }
  // A queued datagram must not revive a connection that just timed out.
  erase_pending_connections();
  StreamShutdownList shutdown;
  callback_->loop(td::Timestamp::now(), shutdown);
  for (auto &e : shutdown.entries) {
    shutdown_stream(e.cid, e.sid);
  }
  for (auto &cid : shutdown.connections) {
    close_connection(cid);
  }

  {
    td::PerfWarningTimer w("cleanup_conn_rate_limiters", 0.1);
    conn_rate_limiters_.cleanup();
  }
  log_half_open_summary();
  log_unlisted_summary();
  expire_evicted_sources();
}

void QuicServer::erase_pending_connections() {
  // Take the list first: closing runs callbacks that may queue further erasures.
  for (auto cid : std::exchange(to_erase_connections_, {})) {
    on_connection_closed(cid);
  }
}

void QuicServer::log_stats(std::string reason) {
  LOG(INFO) << "quic stats (" << reason << "): udp ingress{syscalls=" << ingress_stats_.syscalls
            << " packets=" << ingress_stats_.packets << " bytes=" << ingress_stats_.bytes
            << "} egress{syscalls=" << egress_stats_.syscalls << " packets=" << egress_stats_.packets
            << " bytes=" << egress_stats_.bytes << "}";
  if (connections_.empty()) {
    return;
  }
  for (auto &[cid, state] : connections_) {
    log_conn_stats(*state, reason.c_str());
  }
}

void QuicServer::set_default_mtu(adnl::AdnlNodeIdShort local_id, td::uint64 mtu) {
  if (mtu == 0) {
    default_mtu_by_local_id_.erase(local_id);
  } else {
    default_mtu_by_local_id_[local_id] = mtu;
  }
}

void QuicServer::set_peer_mtu(adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id, td::uint64 mtu) {
  if (mtu == 0) {
    peers_mtu_.erase({local_id, peer_id});
  } else {
    peers_mtu_[{local_id, peer_id}] = mtu;
  }
}

void QuicServer::add_identity(adnl::AdnlNodeIdShort local_id, td::Ed25519::PrivateKey key) {
  if (!identities_.write().add_identity(ServerIdentity{.local_id = local_id, .key = std::move(key)})) {
    return;
  }
  LOG(INFO) << "QuicServer: registered identity " << local_id << " (now hosting " << identities_->by_sni.size()
            << " identities)";
}

void QuicServer::log_conn_stats(ConnectionState &state, const char *reason) {
  constexpr double kNsToMs = 1e-6;
  auto info = state.impl().get_conn_info();
  double loss_pct =
      info.pkt_sent ? (100.0 * static_cast<double>(info.pkt_lost) / static_cast<double>(info.pkt_sent)) : 0.0;
  LOG(INFO) << "quic stats (" << reason << ") for " << state.remote_address << " cid=" << state.cid
            << " rtt_ms{smoothed=" << static_cast<double>(info.smoothed_rtt) * kNsToMs
            << " min=" << static_cast<double>(info.min_rtt) * kNsToMs
            << " latest=" << static_cast<double>(info.latest_rtt) * kNsToMs
            << " var=" << static_cast<double>(info.rttvar) * kNsToMs << "}"
            << " cwnd=" << info.cwnd << " inflight=" << info.bytes_in_flight << " sent=" << info.pkt_sent << "/"
            << info.bytes_sent << " recv=" << info.pkt_recv << "/" << info.bytes_recv << " lost=" << info.pkt_lost
            << "/" << info.bytes_lost << " loss=" << loss_pct << "%";
}

void QuicServer::loop() {
  td::sync_with_poll(fd_);
  handle_timeouts();
  drain_ingress();
  flush_egress();
  erase_pending_connections();
  update_alarm();
}

void QuicServer::notify() {
  td::actor::send_signals(self_id_, td::actor::ActorSignals::wakeup());
}

class QuicServer::PImplCallback final : public QuicConnectionPImpl::Callback {
 public:
  PImplCallback(QuicServer &server, bool is_outbound, std::string source)
      : server_(server), callback_(*server.callback_), is_outbound_(is_outbound), source_(std::move(source)) {
  }

  void set_connection_id(QuicConnectionId cid) override {
    cid_ = cid;
  }
  void on_local_cid_issued(QuicConnectionId cid) override {
    server_.on_local_cid_issued(cid_, cid);
  }
  void on_local_cid_retired(QuicConnectionId cid) override {
    server_.on_local_cid_retired(cid_, cid);
  }

  void on_handshake_completed(HandshakeCompletedEvent event) override {
    if (!is_outbound_) {
      // Established from here on, whatever on_connected decides below.
      server_.on_inbound_handshake_completed(cid_);
    }
    auto status = callback_.on_connected(cid_, std::move(event.local_public_key), std::move(event.peer_public_key),
                                         is_outbound_, source_);
    if (status.is_error()) {
      LOG(WARNING) << "on_connected failed for " << cid_ << ": " << status;
      server_.to_erase_connections_.push_back(cid_);
      return;
    }
    if (auto state = server_.find_connection(cid_)) {
      callback_.on_remote_address(cid_, state->current_address);
    }
  }

  td::Status on_stream_data(StreamDataEvent event) override {
    return callback_.on_stream(cid_, event.sid, std::move(event.data), event.fin);
  }
  void on_stream_closed(QuicStreamID sid) override {
    return callback_.on_stream_closed(cid_, sid);
  }

 private:
  QuicServer &server_;
  QuicServer::Callback &callback_;
  QuicConnectionId cid_;
  bool is_outbound_;
  std::string source_;
};

td::Result<std::shared_ptr<QuicServer::ConnectionState>> QuicServer::get_or_create_connection(
    const UdpMessageBuffer &msg_in, bool &created) {
  created = false;
  TRY_RESULT(vc, VersionCid::from_datagram(td::Slice(msg_in.storage)));

  if (auto it = cid_to_primary_cid_.find(vc.dcid); it != cid_to_primary_cid_.end()) {
    auto connection = find_connection(it->second);
    LOG_CHECK(connection) << "Found stale CID mapping " << vc.dcid << " -> " << it->second;
    return connection;
  }

  auto bootstrap_key = BootstrapRouteKey{.remote_address = msg_in.address, .routed_cid = vc.dcid};
  if (auto it = bootstrap_routes_.find(bootstrap_key); it != bootstrap_routes_.end()) {
    auto connection = find_connection(it->second);
    LOG_CHECK(connection) << "Found stale bootstrap route " << vc.dcid << " from " << msg_in.address << " -> "
                          << it->second;
    return connection;
  }

  TRY_RESULT(initial_packet, VersionCid::from_initial_datagram(td::Slice(msg_in.storage)));

  auto flood_addr = msg_in.address.get_ip_host();
  auto source = source_of(msg_in.address);

  // Admission runs in two stages, because a UDP source address can be forged.
  //
  // First the address is proven. An Initial without a token draws only a
  // stateless Retry, and one whose token does not verify only a stateless
  // close. Neither consults nor charges any per-address budget or table: a
  // third party sending under someone else's address would otherwise spend
  // that address's admission budget, or fill the rate-limiter table, without
  // ever receiving a reply. The one check before a Retry reads the global
  // admission limiter without taking from it, so that while proven handshakes
  // are using up the global budget no Retry is sent either; tokenless traffic
  // never spends global tokens itself, so it cannot drain what proven
  // handshakes need.
  //
  // Then, with the address proven by a valid token, the per-address checks
  // run as before, and a handshake through Retry is charged once.
  //
  // With stateless Retry off nothing proves an address, so the first Initial
  // goes straight to the per-address checks and is charged there. That mode
  // keeps the limits but gives no protection against forged sources.
  if (options_.stateless_retry && initial_packet.token.empty() && !global_conn_rate_limiter_.can_take()) {
    LOG(DEBUG) << "not sending Retry to " << msg_in.address << ": global new connection rate limit reached";
    notify_half_open_event_for_test("retry_withheld", source);
    return std::shared_ptr<ConnectionState>{};
  }
  TRY_RESULT(initial_info, prepare_server_initial_info(initial_packet, msg_in.address));
  if (!initial_info.has_value()) {
    notify_half_open_event_for_test(initial_packet.token.empty() ? td::Slice("retry") : td::Slice("invalid_token"),
                                    source);
    return std::shared_ptr<ConnectionState>{};
  }
  if (auto admitted = ensure_flood_allowed(flood_addr, source); admitted.is_error()) {
    if (options_.half_open_event_for_test) {
      notify_half_open_event_for_test(PSLICE() << "admission_refused:" << admitted.message(), source);
    }
    return admitted;
  }

  // Create new connection to handle unknown inbound message
  TRY_RESULT(local_address, fd_.get_local_address());

  auto conn_options = build_connection_options(source);
  auto pimpl_callback = std::make_unique<PImplCallback>(*this, false, source);
  TRY_RESULT(p_impl, QuicConnectionPImpl::create_server(local_address, msg_in.address, identities_, alpn_.as_slice(),
                                                        *initial_info, std::move(pimpl_callback), conn_options));
  TRY_RESULT(state, install_connection(std::move(p_impl), msg_in.address, source, false, initial_packet.dcid));

  flood_on_inbound_connection_created(flood_addr, state->source);
  enter_half_open(*state);
  // Room is made for it, if needed, once its first packet has been processed
  // (drain_ingress).
  created = true;

  return state;
}

td::Result<QuicConnectionId> QuicServer::connect(td::Slice host, int port, td::Ed25519::PrivateKey client_key,
                                                 td::Slice alpn, td::Slice sni) {
  td::IPAddress remote_address;
  TRY_STATUS(remote_address.init_host_port(host.str(), port));
  if (!options_.ip_allowlist.value().allows(remote_address)) {
    return td::Status::Error(kQuicDialRefused, kQuicOutsideAllowlist);
  }
  TRY_RESULT(local_address, fd_.get_local_address());  // TODO: we may avoid system call here

  // Do not check flood here, because connect is initiated by us

  auto source = source_of(remote_address);
  auto conn_options = build_connection_options(source);
  auto pimpl_callback = std::make_unique<PImplCallback>(*this, true, source);
  TRY_RESULT(p_impl, QuicConnectionPImpl::create_client(local_address, remote_address, std::move(client_key), alpn, sni,
                                                        std::move(pimpl_callback), conn_options));
  TRY_RESULT(state, install_connection(std::move(p_impl), remote_address, source, true, std::nullopt));

  on_connection_updated(*state);
  return QuicConnectionId(state->cid);
}

void QuicServer::report_moved_peer(ConnectionState &state) {
  auto now_at = state.impl().get_current_remote_address();
  if (now_at.is_error() || now_at.ok() == state.current_address) {
    return;
  }
  state.current_address = now_at.move_as_ok();
  if (state.impl().is_handshake_completed()) {
    callback_->on_remote_address(state.cid, state.current_address);
  }
}

void QuicServer::drain_ingress() {
  td::PerfWarningTimer w("drain_ingress", 0.1);
  const size_t buf_size = gro_enabled_ ? kMaxDatagram : DEFAULT_MTU * kMaxBurst;

  std::vector<td::BufferSlice> ingress_data_buffers;  // for Windows receive_messages
  td::int64 bytes_budget = 10 << 20;                  // 10MB
  while (bytes_budget > 0) {
    for (size_t i = 0; i < kIngressBatch; i++) {
      ingress_errors_[i] = td::Status::OK();
      ingress_messages_[i].from = &ingress_msg_[i].address;
      ingress_messages_[i].data =
          td::MutableSlice(ingress_buffers_.data(), ingress_buffers_.size()).substr(i * buf_size, buf_size);
      ingress_messages_[i].error = &ingress_errors_[i];
    }

    size_t cnt = 0;
    auto status =
        fd_.receive_messages(td::MutableSpan<td::UdpSocketFd::InboundMessage>(ingress_messages_.data(), kIngressBatch),
                             cnt, ingress_data_buffers);
    if (cnt == 0) {
      if (status.is_error()) {
        LOG(ERROR) << "failed to drain incoming traffic: " << status;
      }
      break;
    }
    ingress_stats_.syscalls++;

    // Nothing below looks into a datagram from outside the allowlist.
    std::array<bool, kIngressBatch> is_listed{};
    for (size_t i = 0; i < cnt; i++) {
      if (ingress_errors_[i].is_error()) {
        continue;
      }
      is_listed[i] = options_.ip_allowlist.value().allows(ingress_msg_[i].address);
      if (!is_listed[i]) {
        unlisted_dropped_unlogged_++;
        log_unlisted_summary();
      }
    }

    // Debug: log recvmmsg batch details periodically
    static std::atomic<size_t> ingress_log_counter = 0;
    if ((ingress_log_counter.fetch_add(1, std::memory_order_relaxed) & 0x3FFF) == 0) {
      std::map<QuicConnectionId, size_t> conn_to_idx;
      std::vector<size_t> packet_conn_idx(cnt);
      for (size_t i = 0; i < cnt; i++) {
        if (is_listed[i]) {
          auto vc = VersionCid::from_datagram(ingress_messages_[i].data);
          if (vc.is_ok()) {
            auto [it, inserted] = conn_to_idx.try_emplace(vc.ok().dcid, conn_to_idx.size());
            packet_conn_idx[i] = it->second;
          }
        }
      }
      td::StringBuilder sb;
      sb << "recvmmsg batch=" << cnt << " conns=" << conn_to_idx.size() << " [";
      for (size_t i = 0; i < cnt; i++) {
        if (i > 0) {
          sb << ", ";
        }
        sb << ingress_messages_[i].data.size();
        if (ingress_messages_[i].gso_size > 0) {
          sb << "(gro=" << ingress_messages_[i].gso_size << ")";
        }
        sb << "/c" << packet_conn_idx[i];
      }
      sb << "]";
      LOG(DEBUG) << sb.as_cslice();
    }

    for (size_t i = 0; i < cnt; i++) {
      bytes_budget -= std::max<size_t>(ingress_messages_[i].data.size(), 256);
      if (ingress_errors_[i].is_error()) {
        LOG(DEBUG) << "dropping inbound packet from " << ingress_msg_[i].address << ": " << ingress_errors_[i];
        continue;
      }
      if (!is_listed[i]) {
        continue;
      }
      ingress_msg_[i].storage = ingress_messages_[i].data;
      ingress_stats_.bytes += ingress_msg_[i].storage.size();
      const size_t segment_size = ingress_messages_[i].gso_size;

      auto handle_packet = [&](UdpMessageBuffer &packet) {
        ingress_stats_.packets++;
        bool created = false;
        auto R = get_or_create_connection(packet, created);
        if (R.is_error()) {
          if (R.error().code() == kHalfOpenPolicyRefusal) {
            LOG(DEBUG) << "dropping inbound packet from " << packet.address << ": " << R.error();
          } else {
            LOG(WARNING) << "dropping inbound packet from " << packet.address << ": " << R.error();
          }
          return;
        }
        auto state = R.move_as_ok();
        if (!state) {
          return;
        }
        std::array<char, NGTCP2_MAX_UDP_PAYLOAD_SIZE> close_buffer;
        UdpMessageBuffer close_msg;
        close_msg.storage = td::MutableSlice(close_buffer.data(), close_buffer.size());
        auto handle_status = state->impl().handle_ingress(packet, close_msg);
        if (handle_status.is_error()) {
          if (ngtcp2_err_is_fatal(handle_status.code())) {
            LOG(WARNING) << "failed to handle ingress from " << *state << ": " << handle_status;
          } else if (state->is_outbound && !state->impl().is_handshake_completed()) {
            // A dial of ours that fails during its handshake arms the sender's
            // dial backoff, so this happens at most once per peer and backoff
            // window and its reason is affordable at INFO. Closes after the
            // handshake, and inbound closes, whose rate peers control, stay at
            // DEBUG.
            LOG(INFO) << "closing connection after ingress from " << *state << ": " << handle_status;
          } else {
            LOG(DEBUG) << "closing connection after ingress from " << *state << ": " << handle_status;
          }
          if (created) {
            notify_half_open_event_for_test("first_read_failed", state->source);
          }
          send_connection_close(*state, close_msg);
          on_connection_closed(state->cid);
          return;
        }
        report_moved_peer(*state);
        on_connection_updated(*state);
        if (created) {
          // Only a newcomer whose first packet the transport accepted may
          // close an older half-open connection to make room.
          evict_half_open_over_limits(state->cid);
        }
      };

      if (segment_size > 0 && ingress_msg_[i].storage.size() > segment_size) {
        size_t offset = 0;
        while (offset < ingress_msg_[i].storage.size()) {
          const size_t len = td::min(segment_size, ingress_msg_[i].storage.size() - offset);
          UdpMessageBuffer segment = ingress_msg_[i];
          segment.storage = ingress_msg_[i].storage.substr(offset, len);
          handle_packet(segment);
          offset += len;
        }
      } else {
        handle_packet(ingress_msg_[i]);
      }
    }

    if (status.is_error()) {
      LOG(ERROR) << "failed to drain incoming traffic: " << status;
      break;
    }
  }
  if (bytes_budget <= 0) {
    yield();
  }
}

bool QuicServer::flush_pending() {
  if (pending_batch_count_ == 0) {
    return true;
  }

  auto pending = td::Span<td::UdpSocketFd::OutboundMessage>(egress_messages_.data() + pending_batch_sent_,
                                                            pending_batch_count_ - pending_batch_sent_);
  if (options_.limit_outgoing_batch_for_test) {
    auto limit = options_.limit_outgoing_batch_for_test(pending);
    if (limit == 0 && !pending.empty()) {
      return false;
    }
    pending.truncate(limit);
  }
  size_t sent_count = 0;
  auto status = fd_.send_messages(pending, sent_count);

  egress_stats_.syscalls++;
  for (size_t i = pending_batch_sent_; i < pending_batch_sent_ + sent_count; i++) {
    egress_stats_.bytes += egress_messages_[i].data.size();
    size_t gso_size = egress_messages_[i].gso_size;
    if (gso_size > 0 && egress_messages_[i].data.size() > gso_size) {
      egress_stats_.packets += (egress_messages_[i].data.size() + gso_size - 1) / gso_size;
    } else {
      egress_stats_.packets++;
    }
  }

  pending_batch_sent_ += sent_count;

  if (pending_batch_sent_ < pending_batch_count_) {
    if (status.is_error()) {
      LOG(WARNING) << "send_messages failed: " << status;
    }
    return false;  // blocked, will retry on wakeup
  }

  // All sent - re-queue connections for more data. The batch no longer needs
  // its connections; holding them would keep a closed connection, and all
  // the transport memory charged to it, alive until the slot is reused.
  for (size_t i = 0; i < pending_batch_count_; i++) {
    egress_batch_owners_[i].reset();
  }
  pending_batch_count_ = 0;
  pending_batch_sent_ = 0;
  return true;
}

bool QuicServer::produce_next_egress(size_t batch_index) {
  const size_t max_packets = gso_enabled_ ? kMaxBurst : 1;
  const size_t max_buf = DEFAULT_MTU * max_packets;

  while (!active_connections_.empty()) {
    auto *node = static_cast<SendQueueNode *>(active_connections_.begin());
    node->remove();
    active_connections_count_--;
    // A closed connection leaves the queue when it closes, so every entry is
    // a live connection.
    auto cid = static_cast<ConnectionState *>(node)->cid;
    auto conn = find_connection(cid);
    LOG_CHECK(conn) << "Send queue holds closed connection " << cid;

    auto &batch = egress_batches_[batch_index];
    batch.storage = td::MutableSlice(egress_buffers_[batch_index].data(), max_buf);

    auto status = conn->impl().produce_egress(batch, gso_enabled_, max_packets);
    if (status.is_error()) {
      LOG(WARNING) << "produce_egress failed for " << conn->remote_address << ": " << status;
      if (ngtcp2_err_is_fatal(status.code())) {
        // The transport cannot go on (for one, an allocation the transport
        // memory budget refused). Tear the connection down now, which frees
        // what it holds, instead of leaving it to its idle timeout.
        on_connection_closed(cid);
      }
      continue;
    }
    if (batch.storage.empty()) {
      continue;  // no data, connection stays out of queue
    }
    on_connection_updated(*conn);
    if (options_.drop_outgoing_datagram && options_.drop_outgoing_datagram(batch.storage)) {
      continue;
    }

    egress_batch_owners_[batch_index] = conn;
    return true;
  }
  return false;
}

void QuicServer::flush_egress() {
  td::PerfWarningTimer w("flush_egress_all", 0.1);

  // First flush any pending from previous call
  if (!flush_pending()) {
    return;  // still blocked
  }

  auto active_count = active_connections_count_;
  auto total_count = connections_.size();

  td::int64 bytes_budget = 10 << 20;
  while (!active_connections_.empty() && bytes_budget > 0) {
    size_t batch_count = 0;
    while (batch_count < kEgressBatch && produce_next_egress(batch_count)) {
      batch_count++;
    }
    if (batch_count == 0) {
      break;
    }

    // Prepare messages
    for (size_t i = 0; i < batch_count; i++) {
      egress_messages_[i].to = &egress_batches_[i].address;
      egress_messages_[i].data = egress_batches_[i].storage;
      egress_messages_[i].gso_size = gso_enabled_ ? egress_batches_[i].gso_size : 0;
      bytes_budget -= std::max<size_t>(egress_messages_[i].data.size(), 256);
    }

    // Debug: log sendmmsg batch details (every 64 batches)
    static std::atomic<size_t> batch_log_counter = 0;
    if ((batch_log_counter.fetch_add(1, std::memory_order_relaxed) & 0x3FFF) == 0) {
      std::map<QuicConnectionId, size_t> conn_to_idx;
      std::vector<size_t> packet_conn_idx(batch_count);
      for (size_t i = 0; i < batch_count; i++) {
        auto [it, inserted] = conn_to_idx.try_emplace(egress_batch_owners_[i]->cid, conn_to_idx.size());
        packet_conn_idx[i] = it->second;
      }
      td::StringBuilder sb;
      sb << "sendmmsg batch=" << batch_count << " conns=" << conn_to_idx.size() << " [";
      for (size_t i = 0; i < batch_count; i++) {
        if (i > 0) {
          sb << ", ";
        }
        sb << egress_batches_[i].storage.size();
        if (egress_batches_[i].gso_size > 0) {
          sb << "(gso=" << egress_batches_[i].gso_size << ")";
        }
        sb << "/c" << packet_conn_idx[i] << "/s" << egress_batch_owners_[i]->impl().get_last_packet_streams();
      }
      sb << "] active/total=" << active_count << "/" << total_count;
      LOG(DEBUG) << sb.as_cslice();
    }

    // Set pending and try to flush
    pending_batch_count_ = batch_count;
    pending_batch_sent_ = 0;
    if (!flush_pending()) {
      return;  // blocked, will continue on next wakeup
    }
  }
  if (bytes_budget <= 0) {
    yield();
  }
}

void QuicServer::update_alarm() {
  td::Timestamp alarm_ts = td::Timestamp::never();
  if (!timeout_heap_.empty()) {
    alarm_ts = td::Timestamp::at(timeout_heap_.top_key());
  }
  alarm_ts.relax(callback_->next_alarm());
  alarm_ts.relax(conn_rate_limiters_.next_cleanup_at());
  if (half_open_evicted_unlogged_ > 0 || refused_half_open_share_unlogged_ > 0 ||
      refused_recently_evicted_unlogged_ > 0 || refused_half_open_full_unlogged_ > 0) {
    alarm_ts.relax(half_open_eviction_log_at_);
  }
  if (unlisted_dropped_unlogged_ > 0) {
    alarm_ts.relax(unlisted_log_at_);
  }
  if (!refused_source_expiry_.empty()) {
    alarm_ts.relax(td::Timestamp::at(refused_source_expiry_.begin()->first));
  }
  alarm_timestamp() = alarm_ts;
}

void QuicServer::send_stream_data(QuicConnectionId cid, QuicStreamID sid, td::BufferSlice data) {
  send_stream(cid, sid, std::move(data), false);
}

void QuicServer::send_stream_end(QuicConnectionId cid, QuicStreamID sid) {
  send_stream(cid, sid, {}, true);
}

td::Result<QuicStreamID> QuicServer::open_stream(QuicConnectionId cid, StreamOptions options) {
  return send_stream(cid, options, {}, false);
}

td::Result<QuicStreamID> QuicServer::send_stream(QuicConnectionId cid, std::variant<QuicStreamID, StreamOptions> stream,
                                                 td::BufferSlice data, bool is_end) {
  auto state = find_connection(cid);
  if (!state) {
    return td::Status::Error("Connection not found");
  }

  QuicStreamID sid;
  if (auto *existing = std::get_if<QuicStreamID>(&stream)) {
    sid = *existing;
  } else {
    TRY_RESULT_ASSIGN(sid, state->impl().open_stream());
    auto &options = std::get<StreamOptions>(stream);
    callback_->set_stream_options(cid, sid, options);
    if (options.max_size.has_value()) {
      state->impl().set_stream_receive_credit_from_max_size(sid, *options.max_size);
    }
  }

  TRY_STATUS(state->impl().buffer_stream(sid, std::move(data), is_end));
  on_connection_updated(*state);
  return sid;
}

}  // namespace tos::quic
