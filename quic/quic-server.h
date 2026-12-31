#pragma once

#include <array>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <variant>

#include "adnl/adnl-node-id.hpp"
#include "adnl/utils.hpp"
#include "common/numbered-setting.h"
#include "td/actor/ActorOwn.h"
#include "td/actor/core/Actor.h"
#include "td/utils/HashMap.h"
#include "td/utils/Heap.h"
#include "td/utils/List.h"
#include "td/utils/buffer.h"
#include "td/utils/port/IPAddress.h"
#include "td/utils/port/UdpSocketFd.h"

#include "Ed25519.h"
#include "quic-common.h"
#include "quic-connection-rate-limiters.h"
#include "quic-dial-backoff.h"
#include "quic-inbound-budget.h"

namespace tos::quic {
struct QuicConnectionOptions;
struct ServerIdentities;
struct ServerInitialInfo;
struct VersionCid;

struct QuicConnectionPImpl;

struct StreamOptions {
  std::optional<td::uint64> max_size;
  td::Timestamp timeout = td::Timestamp::never();
  double timeout_seconds = 0.0;
  td::uint64 query_size = 0;
  td::uint32 query_magic = 0;
};

struct StreamShutdownList {
  struct Entry {
    QuicConnectionId cid;
    QuicStreamID sid;
  };
  td::vector<Entry> entries;
  td::vector<QuicConnectionId> connections;
};

// Code of the error a dial fails with when this node does not dial that peer now. The message alone
// does not tell, since each step the error passes through may add to it.
inline constexpr int kQuicDialRefused = 100002;
// Message of that error for an address outside the allowlist.
inline constexpr char kQuicOutsideAllowlist[] = "destination is outside the allowlist";

// The addresses a server talks to: the listed IPv4 addresses while enabled, every address otherwise.
struct QuicIpAllowlist {
  bool enabled = false;
  // As IPAddress::get_ipv4 returns them.
  std::set<td::uint32> ipv4 = {};

  bool allows(const td::IPAddress &address) const;
  bool operator==(const QuicIpAllowlist &) const = default;
};

class QuicServer : public td::actor::Actor, public td::ObserverBase {
 public:
  struct Options {
    bool enable_gso = true;
    bool enable_gro = true;
    bool enable_mmsg = true;
    CongestionControlAlgo cc_algo = CongestionControlAlgo::Bbr;
    std::optional<size_t> flood_control = DEFAULT_FLOOD_CONTROL;
    std::optional<size_t> max_streams_bidi = std::nullopt;
    td::uint32 new_connection_rate_limit_capacity = 10;
    double new_connection_rate_limit_period = 0.2;
    td::uint32 global_new_connection_rate_limit_capacity = 100000;
    double global_new_connection_rate_limit_period = 0.00001;
    // Source addresses the per-address limiter tracks at once.
    size_t max_tracked_new_connection_sources = kQuicMaxTrackedAddresses;
    // Hard ceiling on the number of live connections held in the connection
    // table. The per-IP flood control and the per-IP/global rate limiters bound
    // how fast new connections arrive, but none of them bound the live total: a
    // distributed source (many IPs, each under the per-IP limits) can accumulate
    // connections without bound. This ceiling bounds the worst-case aggregate
    // inbound-stream memory, which is roughly
    //   max_connections * max_streams_bidi * per-stream buffer cap,
    // since every connection can hold up to max_streams_bidi concurrent inbound
    // streams and each inbound stream is capped to about one peer MTU. The
    // default is generous enough to never reject a legitimate peer under normal
    // operation while still turning an otherwise unbounded growth path into a
    // finite one; lower it per deployment to trade reachable-peer headroom for a
    // tighter memory bound.
    size_t max_connections = 1 << 13;
    // Ceiling on the live inbound connections one source (IPv4 address or IPv6
    // /64) may hold, checked whether or not flood control is enabled. Unset
    // means one eighth of max_connections, so one ordinary source cannot fill
    // the connection table that every other source needs. A connection counts
    // against the source it was established from (its initial-source
    // allowance) until it closes, whatever address it later moves to. Nodes
    // colocated on one address and users behind one NAT share one allowance;
    // load-test a deployment before relying on the default. Any override must
    // stay within max_connections. This isolates sources; it is not a
    // Sybil-resistant availability guarantee, since eight sources together
    // still fill the table.
    std::optional<size_t> max_connections_per_source = std::nullopt;
    // Inbound connections whose handshake has not completed yet (half-open),
    // counted from creation until the handshake completes, times out or the
    // connection closes, and checked before the ceilings above. One source
    // (keyed as for max_connections_per_source) holding this many half-open
    // connections has its next one refused, so it cannot push out other
    // sources' handshakes. Zero refuses every inbound connection.
    size_t max_half_open_connections_per_source = 128;
    // Half-open inbound connections in total. Unset means half of
    // max_connections, and the value is never taken below one. A new inbound
    // handshake that finds this many half-open connections, or a full
    // connection table that still holds a half-open one, closes the oldest
    // half-open connection and is admitted in its place, rather than being
    // refused: the oldest has used most of its handshake deadline, the new one
    // has all of its own. Established connections and outbound connections are
    // never closed to make room, so a table full of established connections
    // still refuses. Evictions happen only once the new peer has proven its
    // address with a Retry token and the transport has accepted its first
    // packet. With stateless_retry off nothing proves the address, so this
    // total and a full table refuse the new connection instead of evicting.
    std::optional<size_t> max_half_open_connections = std::nullopt;
    // Seconds for which a source whose half-open connection was evicted has
    // its new inbound connections refused, so the slot the eviction freed is
    // not taken straight back by the same source. Only an eviction starts it;
    // existing connections of the source and outbound dials are untouched.
    // Zero disables it.
    double half_open_evict_refusal = 3.0;
    // Inactivity window for an inbound QUIC stream, consumed by the sender's
    // inbound stream callback (not by QuicServer itself). Inbound streams
    // otherwise carry no timeout, so a peer can open a stream, send partial
    // data, and pin its (MTU-bounded) buffer for the life of the connection by
    // keeping the connection alive with keep-alives and never sending FIN. The
    // callback re-arms this window on every stream data chunk, so a stream still
    // making progress is never cut off; only one that falls silent this long is
    // reaped. It is deliberately longer than the connection idle timeout: a
    // connection with no traffic at all dies on its own idle timer, so this
    // guard matters precisely for streams abandoned on a kept-alive connection.
    double inbound_stream_timeout = 60.0;
    // Maximum total lifetime of a peer stream until closure, independent of
    // progress or input FIN. Enabled even when inactivity expiry is disabled.
    double inbound_stream_lifetime = 120.0;
    // Per-peer backoff of failed outbound dials, consumed by the sender (not
    // by QuicServer itself). An outbound connection that closes before its
    // handshake completes arms a window of dial_backoff_initial seconds for
    // that (local id, peer id) path, doubling on each further failure up to
    // dial_backoff_max; new dials to the path fail fast inside the window. A
    // completed handshake with the peer, in either direction, clears it. A
    // non-positive dial_backoff_initial disables the backoff.
    double dial_backoff_initial = kDialBackoffInitialDelay;
    double dial_backoff_max = kDialBackoffMaxDelay;
    // Answer an Initial without a token with a stateless Retry, and admit only
    // Initials whose Retry token proves their source address. The per-address
    // admission checks and the new-connection rate limiters run only on proven
    // addresses, so forged sources cannot spend another address's budget. With
    // this off, the first Initial of every handshake is admitted, and charged,
    // under an address nothing has proven.
    bool stateless_retry = true;
    // Peer-initiated streams and their buffered bytes, shared by every server
    // given the same budget, consumed by the sender's inbound stream callback.
    // Each source's share of it is set when the budget is constructed (one
    // eighth by default). Unset means the process-wide default; there is no
    // unlimited setting.
    std::shared_ptr<QuicInboundStreamBudget> inbound_stream_budget = nullptr;
    // Heap every connection's transport may allocate, shared by every server
    // given the same budget, each connection's allocations also charged to its
    // initial source's share (one eighth by default). Unset means the process-wide
    // default; there is no unlimited setting.
    std::shared_ptr<QuicTransportMemoryBudget> transport_budget = nullptr;
    // The allowlist a new server starts with, see set_ip_allowlist.
    NumberedSetting<QuicIpAllowlist> ip_allowlist = {};
    // Test hook: a datagram for which this returns true is not sent. Unset in
    // production.
    std::function<bool(td::Slice datagram)> drop_outgoing_datagram = nullptr;
    // Test hook: told what is about to be sent, returns how many messages the
    // socket takes. After fewer than all it counts as blocked. Unset in
    // production.
    std::function<size_t(td::Span<td::UdpSocketFd::OutboundMessage> batch)> limit_outgoing_batch_for_test = nullptr;
    // Test hook: the source a peer address is charged under. Endpoints in one
    // process all send from the same loopback address, so a test names which
    // of them stand for other sources. Unset in production, where a peer's
    // source is its network_source_key (IPv4 address or IPv6 /64).
    std::function<std::string(const td::IPAddress &peer)> source_key_for_test = nullptr;
    // Test hook: told, with the source concerned, of each half-open eviction
    // ("evicted"), half-open admission refusal ("refused"), refusal by the
    // connection table ceiling ("table_full"), Retry sent for a tokenless
    // Initial ("retry"), Retry withheld while the global new-connection limit
    // is reached ("retry_withheld"), stateless close sent for an Initial whose
    // Retry token does not verify ("invalid_token"), and newly created
    // connection closed because the transport rejected its first packet
    // ("first_read_failed"). Every refusal of an Initial by the admission
    // checks is also reported as "admission_refused:" followed by its reason.
    // Unset in production.
    std::function<void(td::Slice event, const std::string &source)> half_open_event_for_test = nullptr;
  };
  class Callback {
   public:
    struct MemoryStats {
      size_t inbound_streams = 0;
      size_t inbound_stream_bytes = 0;
    };

    // `source` is the connection's initial-source allowance: the key its peer
    // is charged under in the per-source shares of the inbound budgets for the
    // connection's life (see network_source_key and QuicBudgetSource).
    virtual td::Status on_connected(QuicConnectionId cid, td::SecureString local_public_key,
                                    td::SecureString peer_public_key, bool is_outbound, const std::string &source) = 0;
    // `from` is where the datagram that brought the data came from.
    virtual td::Status on_stream(QuicConnectionId cid, QuicStreamID sid, td::BufferSlice data, bool is_end,
                                 const td::IPAddress &from) = 0;
    // `idle` is true when the connection expired because the peer went silent,
    // and false for every close with a cause of its own (a protocol failure, a
    // close by either side, a handshake that did not complete).
    virtual void on_closed(QuicConnectionId cid, bool idle) = 0;
    virtual void on_stream_closed(QuicConnectionId cid, QuicStreamID sid) = 0;
    virtual void set_stream_options(QuicConnectionId cid, QuicStreamID sid, StreamOptions options) {
    }
    virtual void loop(td::Timestamp now, StreamShutdownList &streams_to_shutdown) {
    }
    virtual td::Timestamp next_alarm() const {
      return td::Timestamp::never();
    }
    virtual void set_peer_mtu_callback(std::function<td::uint64(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort)> f) = 0;
    virtual MemoryStats memory_stats() const {
      return {};
    }
    virtual ~Callback() = default;
  };

  void send_stream_data(QuicConnectionId cid, QuicStreamID sid, td::BufferSlice data);
  // Source addresses the new-connection limiter currently tracks.
  td::Result<size_t> tracked_new_connection_sources() {
    return conn_rate_limiters_.tracked();
  }
  // Live inbound connections held by `source` (a network_source_key), and the
  // number of sources holding any.
  td::Result<std::pair<size_t, size_t>> inbound_connections_by_source(std::string source) {
    auto it = inbound_per_source_.find(source);
    return std::make_pair(it == inbound_per_source_.end() ? size_t{0} : it->second, inbound_per_source_.size());
  }
  // Connection table and half-open counts, as seen by admission.
  struct AdmissionCounts {
    // Every live connection, inbound and outbound, established or not.
    size_t connections = 0;
    // Inbound connections whose handshake has not completed.
    size_t half_open = 0;
    // Of those, the ones charged to the queried source.
    size_t half_open_from_source = 0;
    // Live inbound connections charged to the queried source.
    size_t inbound_from_source = 0;
    // Half-open connections closed to admit a newer handshake, since start.
    td::uint64 half_open_evicted = 0;
    // Sources currently refused after an eviction, and whether the queried
    // source is one of them.
    size_t refused_sources = 0;
    bool source_refused = false;
    // Inbound connections refused because their source was recently
    // evicted, since start.
    td::uint64 refused_after_eviction = 0;
  };
  td::Result<AdmissionCounts> admission_counts(std::string source);
  void send_stream_end(QuicConnectionId cid, QuicStreamID sid);
  td::Result<QuicStreamID> open_stream(QuicConnectionId cid, StreamOptions options = {});

  td::Result<QuicStreamID> send_stream(QuicConnectionId cid, std::variant<QuicStreamID, StreamOptions> stream,
                                       td::BufferSlice data, bool is_end);

  td::Result<QuicConnectionId> connect(td::Slice host, int port, td::Ed25519::PrivateKey client_key, td::Slice alpn,
                                       td::Slice sni);

  void shutdown_stream(QuicConnectionId cid, QuicStreamID sid);
  void close_connection(QuicConnectionId cid);
  void on_connection_closed(QuicConnectionId cid);
  void get_conn_ip_str(QuicConnectionId cid, td::Promise<td::string> promise);
  void log_stats(std::string reason = "stats");

  void set_default_mtu(adnl::AdnlNodeIdShort local_id, td::uint64 mtu);
  void set_peer_mtu(adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id, td::uint64 mtu);
  void add_identity(adnl::AdnlNodeIdShort local_id, td::Ed25519::PrivateKey key);

  // Replaces the allowlist, see NumberedSetting for the generation. For an address outside an enabled
  // list this server does not exist: a datagram from there is dropped before anything parses it,
  // answers it or counts it against an admission limit, a dial to it fails at once, and a connection
  // with it is closed without a word to the peer. An enabled empty list allows nobody. `done` is
  // answered once that is so.
  void set_ip_allowlist(td::uint64 generation, QuicIpAllowlist allowlist, td::Promise<td::Unit> done);

  constexpr static size_t DEFAULT_FLOOD_CONTROL = 1000;

  QuicServer(td::UdpSocketFd fd, td::uint64 default_mtu, ServerIdentity identity, td::BufferSlice alpn,
             std::unique_ptr<Callback> callback, Options options);

  static td::Result<td::actor::ActorOwn<QuicServer>> create(int port, std::unique_ptr<Callback> callback,
                                                            td::uint64 default_mtu, ServerIdentity identity,
                                                            td::Slice alpn = "tos", td::Slice bind_host = "0.0.0.0");
  static td::Result<td::actor::ActorOwn<QuicServer>> create(int port, std::unique_ptr<Callback> callback,
                                                            td::uint64 default_mtu, ServerIdentity identity,
                                                            td::Slice alpn, td::Slice bind_host, Options options);

  struct Stats {
    struct Entry {
      size_t total_conns = 1;
      QuicConnectionStats impl_stats = {};

      Entry operator+(const Entry &other) const {
        Entry res = {.total_conns = total_conns + other.total_conns, .impl_stats = impl_stats + other.impl_stats};
        auto tc = total_conns + other.total_conns;
        if (tc > 0) {
          res.impl_stats.mean_rtt = (static_cast<double>(total_conns) * impl_stats.mean_rtt +
                                     static_cast<double>(other.total_conns) * other.impl_stats.mean_rtt) /
                                    static_cast<double>(tc);
        }
        return res;
      }

      Entry operator-(const Entry &other) const {
        Entry res = {.total_conns = total_conns - other.total_conns, .impl_stats = impl_stats - other.impl_stats};
        res.impl_stats.mean_rtt = impl_stats.mean_rtt;
        return res;
      }

    };

    Entry summary = {.total_conns = 0};
    td::HashMap<QuicConnectionId, Entry> per_conn = {};
    Callback::MemoryStats callback_memory;
  };

  void collect_stats(td::Promise<Stats> P);
  void collect_stats_mode(bool build_per_connection, td::Promise<Stats> P);

 protected:
  void start_up() override;
  void tear_down() override;
  void hangup() override;
  void hangup_shared() override;
  void alarm() override;
  void handle_timeouts();
  void erase_pending_connections();
  void loop() override;

  void notify() override;

 private:
  friend QuicConnectionPImpl;
  class PImplCallback;

  constexpr static size_t DEFAULT_MTU = 1350;
  constexpr static size_t kMaxBurst = 16;
  constexpr static size_t kIngressBatch = 16;
  constexpr static size_t kEgressBatch = 16;
  constexpr static size_t kMaxDatagram = 64 * 1024;

  // A connection's place in the send queue, active_connections_.
  struct SendQueueNode : td::ListNode {};
  struct ConnectionState : td::HeapNode, SendQueueNode {
    QuicConnectionPImpl &impl() {
      CHECK(impl_);
      return *impl_;
    }
    std::unique_ptr<QuicConnectionPImpl> impl_;
    td::IPAddress remote_address;
    // The connection's initial-source allowance: the source key of the
    // address it was established from, which its inbound slot and transport
    // memory are counted under. Never recomputed from remote_address, so a
    // connection that moves keeps its charges on this source until it closes.
    std::string source;
    QuicConnectionId cid;
    std::optional<QuicConnectionId> bootstrap_routed_cid;
    std::set<QuicConnectionId> routed_cids;
    bool is_outbound;
    bool idle_expired = false;
    // Set while the connection is an inbound one whose handshake has not
    // completed: its place in half_open_order_.
    std::optional<std::list<QuicConnectionId>::iterator> half_open_pos;
    friend td::StringBuilder &operator<<(td::StringBuilder &sb, const ConnectionState &state) {
      sb << "Connection{" << (state.is_outbound ? "to" : "from") << " " << state.remote_address;
      sb << " cid=" << state.cid;
      sb << "}";
      return sb;
    }
  };
  struct BootstrapRouteKey {
    td::IPAddress remote_address;
    QuicConnectionId routed_cid;
    friend bool operator<(const BootstrapRouteKey &a, const BootstrapRouteKey &b) {
      return std::tie(a.remote_address, a.routed_cid) < std::tie(b.remote_address, b.routed_cid);
    }
  };
  void on_connection_updated(ConnectionState &state);
  void bind_cid(const QuicConnectionId &primary_cid, const QuicConnectionId &cid);
  void unbind_cid(const QuicConnectionId &primary_cid, const QuicConnectionId &cid);
  void unbind_all_cids(ConnectionState &state);
  td::Result<std::shared_ptr<ConnectionState>> install_connection(std::unique_ptr<QuicConnectionPImpl> p_impl,
                                                                  const td::IPAddress &remote_address,
                                                                  std::string source, bool is_outbound,
                                                                  std::optional<QuicConnectionId> bootstrap_routed_cid);
  // Reports datagrams dropped by the allowlist, at most once per interval.
  void log_unlisted_summary();
  // The source a peer address is charged under in every per-source share.
  std::string source_of(const td::IPAddress &peer) const;
  void on_local_cid_issued(const QuicConnectionId &primary_cid, const QuicConnectionId &cid);
  void on_local_cid_retired(const QuicConnectionId &primary_cid, const QuicConnectionId &cid);
  td::Result<std::optional<ServerInitialInfo>> prepare_server_initial_info(const VersionCid &initial_packet,
                                                                           const td::IPAddress &remote_address);
  td::Result<QuicConnectionId> verify_retry_token(const VersionCid &packet, const td::IPAddress &remote_address) const;
  td::Status send_stateless_datagram(td::Slice packet_kind, const td::IPAddress &remote_address, td::Slice data);
  void send_connection_close(ConnectionState &state, const UdpMessageBuffer &msg);
  td::Status send_retry(const VersionCid &packet, const td::IPAddress &remote_address);
  td::Status send_invalid_token_connection_close(const VersionCid &packet, const td::IPAddress &remote_address);

  void update_alarm();
  void drain_ingress();
  void flush_egress();
  bool flush_pending();
  bool produce_next_egress(size_t batch_index);

  std::shared_ptr<ConnectionState> find_connection(const QuicConnectionId &cid);
  // `created` tells whether the connection was created for this datagram.
  td::Result<std::shared_ptr<ConnectionState>> get_or_create_connection(const UdpMessageBuffer &msg_in, bool &created);
  td::Status ensure_flood_allowed(const std::string &flood_addr, const std::string &source);
  void flood_on_inbound_connection_created(const std::string &flood_addr, const std::string &source);
  void flood_on_inbound_connection_closed(const std::string &flood_addr, const std::string &source);
  size_t max_connections_per_source() const;
  size_t max_half_open_connections() const;
  void enter_half_open(ConnectionState &state);
  // Idempotent: a connection leaves the half-open set once, whichever of
  // handshake completion or close comes first.
  void leave_half_open(ConnectionState &state);
  void on_inbound_handshake_completed(const QuicConnectionId &cid);
  // Closes half-open connections, oldest first, until the half-open total and
  // the connection table are back within their limits. `admitted` is the
  // connection just created, which is never chosen.
  void evict_half_open_over_limits(const QuicConnectionId &admitted);
  // Reports evictions and half-open admission refusals not yet logged, at
  // most once per interval.
  void log_half_open_summary();
  // Counts a half-open admission refusal for the interval summary and returns
  // it as an error the ingress path logs per packet at DEBUG only.
  td::Status refuse_half_open(td::uint64 &unlogged, const std::string &source, td::Slice reason);
  void notify_half_open_event_for_test(td::Slice event, const std::string &source);
  // Starts the post-eviction refusal of `source`.
  void refuse_evicted_source(const std::string &source);
  // Whether `source` is refused after an eviction; drops its entry if expired.
  bool is_evicted_source_refused(const std::string &source);
  // Drops refusal entries whose period has passed.
  void expire_evicted_sources();
  // Entries the refusal table may hold.
  size_t max_refused_sources() const;
  QuicConnectionOptions build_connection_options(std::string source) const;
  bool handle_expiry(ConnectionState &state);
  void log_conn_stats(ConnectionState &state, const char *reason);

  td::UdpSocketFd fd_;
  td::BufferSlice alpn_;
  td::Ref<ServerIdentities> identities_;
  std::array<td::uint8, 32> retry_secret_{};
  Options options_;
  QuicConnectionRateLimiters conn_rate_limiters_;
  adnl::RateLimiter global_conn_rate_limiter_;
  bool gso_enabled_{true};
  bool gro_enabled_{false};
  std::unordered_map<std::string, size_t> flood_map_;
  // Live inbound connections per source key; an entry exists only while its
  // source holds a connection, so the map is bounded by max_connections.
  std::unordered_map<std::string, size_t> inbound_per_source_;
  // Half-open inbound connections, oldest first, and their count per source.
  // Every entry is a live connection in connections_, so both are bounded by
  // max_connections; entries leave at handshake completion and on every close.
  std::list<QuicConnectionId> half_open_order_;
  std::unordered_map<std::string, size_t> half_open_per_source_;
  td::uint64 half_open_evicted_total_ = 0;
  // Evictions not yet reported, and when the next report is due. Evictions
  // are logged as one line per interval, so a flood cannot flood the log.
  td::uint64 half_open_evicted_unlogged_ = 0;
  td::uint64 refused_half_open_share_unlogged_ = 0;
  td::uint64 refused_recently_evicted_unlogged_ = 0;
  td::uint64 refused_half_open_full_unlogged_ = 0;
  td::Timestamp half_open_eviction_log_at_;
  // Sources refused after an eviction, with the time each refusal ends, and
  // the same entries ordered by that time for expiry. Bounded by
  // max_refused_sources(); when full, the entry nearest its end is dropped to
  // record the new one.
  std::unordered_map<std::string, double> refused_source_until_;
  std::set<std::pair<double, std::string>> refused_source_expiry_;
  td::uint64 refused_after_eviction_total_ = 0;

  // Datagrams dropped by the allowlist and not reported yet, and when the next report is due.
  td::uint64 unlisted_dropped_unlogged_ = 0;
  td::Timestamp unlisted_log_at_;

  std::unique_ptr<Callback> callback_;
  td::actor::ActorId<QuicServer> self_id_;

  // Hashed, not ordered: both are looked up once per inbound datagram, and an ordered lookup costs a
  // 20-byte memcmp per tree level -- 40 ns against 19 at a thousand connections, 68 against 23 at
  // ten thousand, and it keeps growing while the hashed one does not. Hashing is also what makes the
  // keyed hash necessary: an ordered map has no buckets to flood.
  td::HashMap<QuicConnectionId, QuicConnectionId> cid_to_primary_cid_;
  std::map<BootstrapRouteKey, QuicConnectionId> bootstrap_routes_;
  td::HashMap<QuicConnectionId, std::shared_ptr<ConnectionState>> connections_;
  // Connections with something to send, in turn. Intrusive, so a connection
  // leaves it when it closes and the queue never outgrows the table.
  td::ListNode active_connections_;
  size_t active_connections_count_ = 0;
  std::vector<QuicConnectionId> to_erase_connections_;
  td::KHeap<double> timeout_heap_;

  // Pre-allocated ingress buffers
  std::vector<char> ingress_buffers_;
  std::array<UdpMessageBuffer, kIngressBatch> ingress_msg_;
  std::array<td::UdpSocketFd::InboundMessage, kIngressBatch> ingress_messages_;
  std::array<td::Status, kIngressBatch> ingress_errors_;

  // Pre-allocated egress buffers
  std::array<std::array<char, DEFAULT_MTU * kMaxBurst>, kEgressBatch> egress_buffers_;
  std::array<UdpMessageBuffer, kEgressBatch> egress_batches_;
  std::array<std::shared_ptr<ConnectionState>, kEgressBatch> egress_batch_owners_;
  std::array<td::UdpSocketFd::OutboundMessage, kEgressBatch> egress_messages_;

  // Removes what a blocked socket has not taken yet and the allowlist forbids now.
  void drop_unlisted_egress();

  // Pending batch state (for handling blocked sends)
  size_t pending_batch_count_ = 0;
  size_t pending_batch_sent_ = 0;

  // UDP-level stats
  struct UdpStats {
    td::uint64 syscalls = 0;
    td::uint64 packets = 0;
    td::uint64 bytes = 0;
  };
  UdpStats ingress_stats_;
  UdpStats egress_stats_;

  std::map<adnl::AdnlNodeIdShort, td::uint64> default_mtu_by_local_id_;
  std::map<std::pair<adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort>, td::uint64> peers_mtu_;
};

}  // namespace tos::quic
