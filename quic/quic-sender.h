#pragma once

#include <list>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-peer-table.h"
#include "adnl/adnl-sender-ex.h"
#include "common/numbered-setting.h"
#include "keyring/keyring.h"
#include "metrics/metrics-collectors.h"
#include "td/actor/coro_task.h"
#include "td/utils/HashMap.h"
#include "td/utils/Heap.h"
#include "td/utils/Timer.h"
#include "td/utils/memory-tracker.h"

#include "quic-dial-plan.h"
#include "quic-server.h"

namespace tos::quic {

class QuicSender : public adnl::AdnlSenderEx, public virtual metrics::AsyncCollector {
 public:
  using AdnlPath = std::pair<adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort>;

  explicit QuicSender(td::actor::ActorId<adnl::AdnlPeerTable> adnl, td::actor::ActorId<keyring::Keyring> keyring,
                      QuicServer::Options options = {});
  ~QuicSender() override = default;

  void send_message(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, td::BufferSlice data) override;
  void send_query(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, std::string name,
                  td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice data) override;
  void send_query_ex(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst, std::string name,
                     td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice data,
                     td::uint64 max_answer_size) override;
  void get_conn_ip_str(adnl::AdnlNodeIdShort l_id, adnl::AdnlNodeIdShort p_id,
                       td::Promise<td::string> promise) override;
  void get_known_peer_ip_str(adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id,
                             td::Promise<td::string> promise) override;

  // Options of the servers created from now on. The allowlist in force is kept.
  void set_quic_options(QuicServer::Options options);
  // Applies the allowlist to every QUIC server, existing or created later, see
  // QuicServer::set_ip_allowlist. `done` is answered once every server has confirmed it; repeating the
  // request asks those that have not again. Dials the allowlist refuses, or cuts short, are not failures
  // of the peer and arm no backoff; one that is not enabled also ends every backoff.
  void set_ip_allowlist(td::uint64 generation, QuicIpAllowlist allowlist, td::Promise<td::Unit> done);
  struct ServerAllowlistStatus {
    int port;
    // The last allowlist generation this server has confirmed.
    td::uint64 confirmed_generation;
  };
  // The last proof that a pair of identities can reach each other in one direction.
  struct PathProof {
    // At this age it is of no use to anybody. A pair of which no younger one is left is forgotten.
    static constexpr double kLifetime = 60.0;

    // Which address of the peer it is about, see version_of and version_of_source of
    // adnl::QuicEndpoints. 0: not one its entry states.
    td::uint64 version;
    // The address of the peer that was actually used.
    td::IPAddress remote;
    td::Timestamp at;
  };
  struct PathRecord {
    adnl::AdnlNodeIdShort local;
    adnl::AdnlNodeIdShort peer;
    // The version of the peer's address now. A proof of a lower or other version is out of date.
    td::uint64 current_version;
    // We asked, the peer answered, on a connection we dialled. The version is the one the dialled
    // address had when the answer came.
    std::optional<PathProof> out;
    // The peer asked, on a connection it dialled. A one-way message proves nothing, since it is not
    // answered.
    std::optional<PathProof> in;
  };
  // The records of those `peers` that have a stated address. Reading them causes no traffic.
  void get_path_records(adnl::AdnlNodeIdShort local, std::vector<adnl::AdnlNodeIdShort> peers,
                        td::Promise<std::vector<PathRecord>> promise);
  void get_allowlist_status(td::Promise<std::vector<ServerAllowlistStatus>> promise);
  void add_id(adnl::AdnlNodeIdShort local_id) override;
  // The addresses at which this sender dials a node with `addr_list`, the preferred one first: its
  // QUIC addresses, or else its plain ones with a fixed port offset.
  static std::vector<td::IPAddress> dialed_addresses(const adnl::AdnlAddressList& addr_list);
  void log_stats(std::string reason = "stats");

  struct Stats {
    struct Entry {
      QuicServer::Stats::Entry server_stats = {};

      Entry operator+(const Entry& other) const {
        return {.server_stats = server_stats + other.server_stats};
      }

      [[nodiscard]] std::vector<metrics::MetricFamily> dump() const;
    };

    Entry summary = {.server_stats = {.total_conns = 0}};
    std::map<AdnlPath, Entry> per_path;
    size_t inbound_streams = 0;
    size_t inbound_stream_bytes = 0;
    // Paths whose outbound dials are being backed off after a failure.
    size_t dial_backoffs = 0;

    [[nodiscard]] std::vector<metrics::MetricFamily> dump() const;
  };

  td::actor::Task<Stats> collect_stats();
  td::actor::Task<Stats> collect_stats_mode(bool build_per_path);
  void collect(td::Promise<metrics::MetricSet> P) override;
  // What one collection builds, declared before it is built (bounded health
  // path). Nullopt when the per-path policy is on: that family count follows
  // the live path table, which has no cap of its own.
  std::optional<metrics::CollectionReservation> reservation() const override;
  static constexpr std::size_t kSummaryFamilies = 8;  // Stats::Entry::dump

 protected:
  void on_mtu_updated(td::optional<adnl::AdnlNodeIdShort> local_id,
                      td::optional<adnl::AdnlNodeIdShort> peer_id) override;

 private:
  friend struct QuicSenderTest;

  struct Waiter : td::HeapNode {
    using Queue = std::list<Waiter>;

    Waiter(Queue& queue, td::Promise<td::Unit> promise) : queue(queue), promise(std::move(promise)) {
    }

    Queue& queue;
    Queue::iterator position;
    td::Promise<td::Unit> promise;
  };

  // A dial round waits for this once every known address is dead.
  struct Search {
    std::optional<td::Result<adnl::AdnlNode>> answer{};
    // Set while the round has nothing else to do: ends its wait.
    td::Promise<td::Unit> wake{};
  };

  struct Connection {
    bool init_started = false;
    bool is_ready = false;
    bool is_outbound = false;
    // The connection ended because the peer went silent.
    bool idle_expired = false;
    adnl::AdnlNodeIdShort local_id;
    QuicConnectionId cid{};
    AdnlPath path{};
    // The allowlist in force when the running dial attempt started.
    td::uint64 allowlist_generation = 0;
    // The address dialled, if this side opened the connection.
    td::IPAddress remote{};
    // Answered when the running dial attempt has completed its handshake or closed.
    td::Promise<td::Unit> dial_attempt{};
    // The allowlist in force when an attempt last failed for a reason that counts against the peer.
    std::optional<td::uint64> peer_failed_under{};
    // The peer has completed a handshake of its own since the running dial round started.
    bool peer_connected = false;
    std::shared_ptr<Search> search{};
    td::actor::ActorId<QuicServer> server;
    // Live callers only; overflow evicts the oldest.
    static constexpr size_t MAX_WAITERS = 1024;
    Waiter::Queue waiting_ready;
    std::optional<td::Status> init_error{};
    std::unordered_map<QuicStreamID, td::Promise<td::BufferSlice>> responses{};

    ~Connection();
  };

  class ServerCallback;

  static constexpr int NODE_PORT_OFFSET = 1000;

  td::actor::ActorId<adnl::AdnlPeerTable> adnl_;
  td::actor::ActorId<keyring::Keyring> keyring_;
  QuicServer::Options server_options_;

  std::map<AdnlPath, std::shared_ptr<Connection>> outbound_;
  std::map<AdnlPath, std::shared_ptr<Connection>> inbound_;
  td::HashMap<QuicConnectionId, std::shared_ptr<Connection>> by_cid_;
  // Destroy raw heap pointers before their owning connections.
  td::KHeap<td::Timestamp> waiter_timeouts_;
  td::Timestamp next_memory_diagnostics_;

  struct Server {
    td::actor::ActorOwn<QuicServer> actor;
    td::uint64 confirmed_allowlist;
  };
  std::map<int, Server> servers_by_port_;
  GenerationWaiters allowlist_waiters_;
  std::map<adnl::AdnlNodeIdShort, td::actor::ActorId<QuicServer>> servers_by_id_;
  std::map<adnl::AdnlNodeIdShort, td::Ed25519::PrivateKey> local_keys_;

  // Paths whose last outbound dial closed before its handshake completed.
  // Bounded by kDialBackoffMaxEntries; entries are erased by a completed
  // handshake with the peer or by the periodic collection below.
  DialBackoff<AdnlPath> dial_backoff_;
  // Collects old dial backoffs and old path proofs.
  static constexpr double kGcPeriod = 60.0;
  td::Timestamp next_gc_;

  // The stated addresses of peers, as the peer table last told them.
  adnl::QuicEndpointMap endpoints_;
  struct PathProofs {
    std::optional<PathProof> out;
    std::optional<PathProof> in;
  };
  // Only for peers in endpoints_, and only while one of the two is young: nobody says when a local
  // identity is out of service.
  std::map<AdnlPath, PathProofs> path_proofs_;

  // A live outbound connection that does not go to the peer's current address stays in use until a
  // second one, dialled in the background, has proven that address. It is never closed before: the peer
  // may register its address long before it moves there.
  struct Replacement {
    td::uint64 version;
    // Set while the new address is dialled. This connection is in by_cid_, not in outbound_.
    std::shared_ptr<Connection> dialling;
    td::Timestamp next_dial_at;
  };
  static constexpr double kReplacementRetryPeriod = 30.0;
  std::map<AdnlPath, Replacement> replacements_;
  size_t running_replacements_ = 0;
  td::Timestamp next_replacement_at_;

  void start_up() override;
  void tear_down() override;
  void alarm() override;
  td::actor::Task<> log_memory_diagnostics();

  td::actor::Task<td::Unit> send_message_coro(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst,
                                              td::BufferSlice data);
  td::actor::Task<td::Unit> send_message_coro_inner(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst,
                                                    td::BufferSlice data);
  td::actor::Task<td::BufferSlice> send_query_coro(adnl::AdnlNodeIdShort src, adnl::AdnlNodeIdShort dst,
                                                   std::string name, td::Timestamp timeout, td::BufferSlice data,
                                                   std::optional<td::uint64> limit);
  td::actor::Task<> add_local_id_coro(adnl::AdnlNodeIdShort local_id);

  void on_allowlist_confirmed(int port, td::uint64 generation);
  void finish_allowlist_if_confirmed();

  std::shared_ptr<Connection> get_or_create_connection(AdnlPath path);
  td::actor::Task<std::shared_ptr<Connection>> wait_connection_ready(std::shared_ptr<Connection> connection,
                                                                     td::Timestamp timeout = {});
  td::Promise<td::Unit> take_waiter(Waiter& waiter);
  void update_alarm();
  // Dials the peer's addresses one after the other until one completes its handshake. One such round is
  // independent of the callers that wait for it: they may come and go, and it counts as one failure.
  td::actor::Task<td::Unit> init_connection(AdnlPath path, std::shared_ptr<Connection> connection);
  void on_dial_round_failed(AdnlPath path, const std::shared_ptr<Connection>& connection, td::Status status);
  td::actor::Task<td::Unit> dial_round(AdnlPath path, std::shared_ptr<Connection> conn);
  // How long a round waits for the DHT, as long as a lookup of a peer without any address may take. After
  // it, a round only finishes the dials it still has. The search itself goes on in the peer table, where
  // the next round joins it or, until 30 seconds after its start, finds its result.
  static constexpr double kMaxSearchWait = 10.0;
  void end_search(std::shared_ptr<Search> search, td::Result<adnl::AdnlNode> answer);
  td::actor::Task<td::Unit> dial_address(AdnlPath path, std::shared_ptr<Connection> conn, td::IPAddress address);
  void on_endpoints_changed(adnl::QuicEndpointMap endpoints);
  const adnl::QuicEndpointEntry* authoritative_endpoint(const adnl::AdnlNodeIdShort& peer) const;
  // Starts the background dials that are due. `just_dialled` has a new connection to some other address
  // than the current one, which has usually just failed then: it is dialled later, not now.
  void update_replacements(const Connection* just_dialled = nullptr);
  td::actor::Task<td::Unit> replace_connection(AdnlPath path, std::shared_ptr<Connection> fresh, td::IPAddress address);
  void forget_old_proofs(td::Timestamp now);
  void record_answer(const Connection& connection);
  void record_query(const AdnlPath& path, const td::IPAddress& from);
  void finish_connection_init(const std::shared_ptr<Connection>& connection, td::Result<td::Unit> result);

  td::Result<td::Unit> on_connected_inner(td::actor::ActorId<QuicServer> server, QuicConnectionId cid,
                                          adnl::AdnlNodeIdShort local_id, adnl::AdnlNodeIdShort peer_id,
                                          bool is_outbound, std::shared_ptr<Connection>& connection);

  void on_connected(td::actor::ActorId<QuicServer> server, QuicConnectionId cid, adnl::AdnlNodeIdShort local_id,
                    adnl::AdnlNodeIdShort peer_id, bool is_outbound);
  // `charge` holds the payload's bytes against the inbound stream budget until
  // the payload has been consumed: an inbound query's until its handler
  // answers, a message's until a subscriber has it, an answer's until it
  // reaches its caller.
  void on_stream_complete(QuicConnectionId cid, QuicStreamID stream_id, td::IPAddress from,
                          td::Result<td::BufferSlice> data, td::MemoryTrackerToken memory_token,
                          QuicInboundByteCharge charge);
  void on_stream_closed(QuicConnectionId cid, QuicStreamID stream_id);
  void on_closed(QuicConnectionId cid, bool idle);

  void on_request(std::shared_ptr<Connection> connection, QuicStreamID stream_id, tos_api::quic_query& query,
                  QuicInboundByteCharge& charge);
  void on_request(std::shared_ptr<Connection> connection, QuicStreamID stream_id, tos_api::quic_message& message,
                  QuicInboundByteCharge& charge);
  td::actor::Task<> on_inbound_query(std::shared_ptr<Connection> connection, QuicStreamID stream_id,
                                     td::BufferSlice query, QuicInboundByteCharge charge);
  void on_answer(Connection& connection, QuicStreamID stream_id, tos_api::quic_answer& answer);

  static td::Result<td::IPAddress> get_ip_address(const adnl::AdnlNode& node);
};

}  // namespace tos::quic
