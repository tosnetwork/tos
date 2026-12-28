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
#include <list>
#include <map>
#include <optional>
#include <queue>
#include <set>
#include <tuple>

#include "collator-node/collator-node.hpp"
#include "common/refcnt.hpp"
#include "consensus/session-compat.h"
#include "consensus/signing-ledger.h"
#include "consensus/startup-orphan-reconcile.h"
#include "consensus/validator-cleanup-manager.h"
#include "consensus/validator-cleanup-worker.h"
#include "consensus/validator-cleanup.h"
#include "db/db-event-publisher.hpp"
#include "impl/ext-message-pool.hpp"
#include "interfaces/db.h"
#include "interfaces/validator-manager.h"
#include "metrics/ext-message-collation-metrics.h"
#include "quic/quic-sender.h"
#include "td/actor/ActorStats.h"
#include "td/actor/PromiseFuture.h"
#include "td/actor/coro_task.h"
#include "td/utils/LRUCache.h"
#include "td/utils/SharedSlice.h"
#include "td/utils/buffer.h"
#include "td/utils/port/Poll.h"
#include "td/utils/port/StdStreams.h"
#include "td/utils/port/path.h"

#include "archive-prefetch.h"
#include "archive-session.h"
#include "candidate-data-cache.h"
#include "finality-cache-policy.h"
#include "manager-init.h"
#include "manager-resource-policy.h"
#include "node-consensus-status.h"
#include "pending-finality-ingress.h"
#include "queue-size-counter.hpp"
#include "registry-watcher.hpp"
#include "shard-block-retainer.hpp"
#include "shard-block-verifier.hpp"
#include "shard-client.hpp"
#include "state-serializer.hpp"
#include "storage-stat-cache.hpp"
#include "sync-stall-alerts.h"
#include "token-manager.h"
#include "validator-group.hpp"
#include "weak-ptr-registry.hpp"

namespace tos {

namespace validator {

class WaitBlockState;
class WaitZeroState;
class WaitShardState;
class WaitBlockData;
class AppliedExtMessageCleanupActor;
class PendingFinalityManagerActorProbe;
class N5ManagerDbFixture;

struct PendingBlockFinalityCandidate {
  td::Ref<block::BlockSignatureSet> sig_set;
  BroadcastSource source;
};

class BlockHandleLru : public td::ListNode {
 public:
  BlockHandle handle() const {
    return handle_;
  }
  BlockHandleLru(BlockHandle h) : handle_(std::move(h)) {
  }
  static inline BlockHandleLru *from_list_node(ListNode *node) {
    return static_cast<BlockHandleLru *>(node);
  }

 private:
  BlockHandle handle_;
};

class ValidatorManagerImpl : public ValidatorManager {
 public:
  void collect(metrics::MetricsPromise promise) override;
  std::optional<metrics::CollectionReservation> reservation() const override {
    return metrics::labelled_metrics_reservation(20, 192, 3, 64, 192);
  }

 private:
  td::actor::Task<metrics::MetricSet> collect_pool_metrics();
  metrics::ExtMessageCollationSnapshot ext_message_collation_metrics_;
  td::uint64 ext_message_not_ready_ = 0;

 public:
  void log_collation_external_stats(ShardIdFull shard, CollationStats::ExternalMessages stats) override;

 private:
  friend class PendingFinalityManagerActorProbe;
  friend class N5ManagerDbFixture;
  friend class TwostepManagerProbe;
  friend class ExtMessageManagerTestHarness;
  friend class ExtMessagePriorityTestHarness;
  friend class StartupCatchupManagerProbe;
  friend class CandidateBroadcastGuardProbe;
  friend class ShardClientStateManagerProbe;

 private:
  // WAITERS
  //
  //  list of promises waiting for same object
  template <typename ResType>
  struct Waiter {
    td::Timestamp timeout;
    td::uint32 priority;
    td::Promise<ResType> promise;
    // When the wait was registered; the health gauges report the oldest one.
    td::Timestamp created = td::Timestamp::now();

    Waiter() {
    }
    Waiter(td::Timestamp timeout, td::uint32 priority, td::Promise<ResType> promise)
        : timeout(timeout), priority(priority), promise(std::move(promise)) {
    }
  };
  template <typename ActorT, typename ResType>
  struct WaitList {
    std::vector<Waiter<ResType>> waiting_;
    td::actor::ActorId<ActorT> actor_;

    WaitList() = default;

    std::pair<td::Timestamp, td::uint32> get_timeout() const {
      return get_timeout_impl(waiting_);
    }
    // One pass: expire timed-out waiters and, when asked, count the survivors
    // and find the earliest creation time among them for the health sample.
    void check_timers(std::uint64_t *depth = nullptr, double *oldest_created = nullptr) {
      check_timers_impl(waiting_, depth, oldest_created);
    }

   protected:
    static std::pair<td::Timestamp, td::uint32> get_timeout_impl(const std::vector<Waiter<ResType>> &waiting) {
      td::Timestamp t = td::Timestamp::now();
      td::uint32 prio = 0;
      for (auto &v : waiting) {
        if (v.timeout.at() > t.at()) {
          t = v.timeout;
        }
        if (v.priority > prio) {
          prio = v.priority;
        }
      }
      return {td::Timestamp::at(t.at() + 10.0), prio};
    }
    static void check_timers_impl(std::vector<Waiter<ResType>> &waiting, std::uint64_t *depth = nullptr,
                                  double *oldest_created = nullptr) {
      td::uint32 j = 0;
      auto f = waiting.begin();
      auto t = waiting.end();
      while (f < t) {
        if (f->timeout.is_in_past()) {
          f->promise.set_error(td::Status::Error(ErrorCode::timeout, "timeout"));
          t--;
          std::swap(*f, *t);
        } else {
          if (depth != nullptr) {
            ++*depth;
            *oldest_created = std::min(*oldest_created, f->created.at());
          }
          f++;
          j++;
        }
      }
      waiting.resize(j);
    }
  };
  template <typename ActorT, typename ResType>
  struct WaitListPreliminary : WaitList<ActorT, ResType> {
    std::vector<Waiter<ResType>> waiting_preliminary_;
    bool preliminary_done_ = false;
    ResType preliminary_result_;

    std::pair<td::Timestamp, td::uint32> get_timeout() const {
      auto t1 = WaitList<ActorT, ResType>::get_timeout_impl(this->waiting_);
      auto t2 = WaitList<ActorT, ResType>::get_timeout_impl(waiting_preliminary_);
      return {std::max(t1.first, t2.first), std::max(t1.second, t2.second)};
    }
    void check_timers(std::uint64_t *depth = nullptr, double *oldest_created = nullptr) {
      WaitList<ActorT, ResType>::check_timers_impl(this->waiting_, depth, oldest_created);
      WaitList<ActorT, ResType>::check_timers_impl(waiting_preliminary_, depth, oldest_created);
    }
  };
  std::map<BlockIdExt, WaitListPreliminary<WaitBlockState, td::Ref<ShardState>>> wait_state_;
  std::map<BlockIdExt, WaitList<WaitBlockData, td::Ref<BlockData>>> wait_block_data_;

  struct CachedBlockState {
    td::Ref<ShardState> state_;
    td::Timestamp ttl_;
  };
  std::map<BlockIdExt, CachedBlockState> block_state_cache_;

  struct WaitBlockHandle {
    std::vector<td::Promise<BlockHandle>> waiting_;
    bool force_ = false;
  };
  std::map<BlockIdExt, WaitBlockHandle> wait_block_handle_;

  td::actor::ActorOwn<OutMsgQueueImporter> out_msg_queue_importer_;

 private:
  // HANDLES CACHE
  WeakPtrRegistry<BlockIdExt, BlockHandleInterface> handles_;

  static constexpr std::size_t handle_sweep_insert_budget_ = 8;
  static constexpr std::size_t handle_sweep_alarm_budget_ = 256;

  static constexpr td::uint32 handle_lru_max_size_ = 16;
  td::uint32 handle_lru_size_ = 0;

  std::map<BlockIdExt, std::unique_ptr<BlockHandleLru>> handle_lru_map_;
  td::ListNode handle_lru_;

  void add_handle_to_lru(BlockHandle handle);
  BlockHandle get_handle_from_lru(BlockIdExt id);

 private:
  struct ShardTopBlockDescriptionId {
    ShardIdFull id;
    CatchainSeqno cc_seqno;

    bool operator<(const ShardTopBlockDescriptionId &with) const {
      return id < with.id || (id == with.id && cc_seqno < with.cc_seqno);
    }
  };
  // DATA FOR COLLATOR
  // Shard block will not be used until it is confirmed by trusted nodes (see ShardBlockVerifier) and
  // msg queue to masterchain is ready (to avoid too long masterchain collation)
  // latest_desc - latest known block
  // ready_desc - block ready to be used (may be null)
  struct ShardTopBlock {
    td::Ref<ShardTopBlockDescription> latest_desc;
    td::Ref<ShardTopBlockDescription> ready_desc;
  };
  std::map<ShardTopBlockDescriptionId, ShardTopBlock> shard_blocks_;
  std::map<BlockIdExt, td::Ref<OutMsgQueueProof>> cached_msg_queue_to_masterchain_;
  static constexpr std::size_t MAX_ACTIVE_SHARD_BLOCK_DESC_GENERATIONS = 64;
  BoundedActiveOperations<BlockIdExt> active_shard_block_desc_generations_{MAX_ACTIVE_SHARD_BLOCK_DESC_GENERATIONS};

  // The largest block data any ingress accepts, FullNode::max_block_size();
  // manager.cpp asserts the two agree.
  static constexpr std::size_t kMaxCandidateDataSize = std::size_t{4} << 20;
  // Block data received before the block is validated. Both caches are bounded
  // by entry count and by the bytes of their allocations still alive,
  // including clones held by pending finality verification and block
  // processing after eviction: with 128 entries of up to kMaxCandidateDataSize
  // each, a count bound alone would let them hold 1 GiB.
  static constexpr CandidateDataCacheLimits kCandidateDataCacheLimits{
      .max_entries = 128, .max_bytes = std::size_t{64} << 20, .max_entry_size = kMaxCandidateDataSize};
  CandidateDataCache<BlockIdExt> cached_block_data_{kCandidateDataCacheLimits};
  CandidateDataCache<BlockIdExt> cached_masterchain_block_candidates_{kCandidateDataCacheLimits};
  // Candidate broadcasts being applied ahead of finality. Each holds its block
  // data until done, so at most this many, of max_block_size each, are pending.
  static constexpr std::size_t MAX_ACTIVE_CANDIDATE_BROADCASTS = 16;
  BoundedActiveOperations<BlockIdExt> active_candidate_broadcasts_{MAX_ACTIVE_CANDIDATE_BROADCASTS};
  td::LRUCache<BlockIdExt, td::Unit> cached_checked_shard_block_descriptions_{/* max_size = */ 1024};
  PendingFinalityStore<BlockIdExt, PendingBlockFinalitySender, PendingBlockFinalityCandidate> pending_block_finality_;
  td::optional<BlockIdExt> pending_finality_authority_memo_state_;
  PendingFinalityAuthorityMemo pending_finality_authority_memo_;

  td::actor::ActorOwn<ExtMessagePool> ext_message_pool_;
  td::actor::ActorOwn<AppliedExtMessageCleanupActor> applied_ext_message_cleanup_actor_;

 private:
  // VALIDATOR GROUPS
  td::actor::ActorOwn<IValidatorGroup> create_validator_group(ValidatorSessionId session_id, ShardIdFull shard,
                                                              td::Ref<block::ValidatorSet> validator_set,
                                                              BlockSeqno key_seqno, NewConsensusConfig config,
                                                              consensus::ValidatorSessionOptions opts,
                                                              bool create_catchain);
  td::actor::ActorOwn<IValidatorGroup> create_observer_group(ValidatorSessionId session_id, ShardIdFull shard,
                                                             adnl::AdnlNodeIdShort local_adnl_id,
                                                             td::Ref<block::ValidatorSet> validator_set,
                                                             NewConsensusConfig config);
  std::set<adnl::AdnlNodeIdShort> get_observer_adnl_ids(td::Ref<block::ValidatorSet> validator_set) const;
  std::vector<adnl::AdnlNodeIdShort> get_all_validator_adnl_ids() const;
  // std::nullopt: use the legacy relay policy (all permanent peers).
  std::optional<std::set<adnl::AdnlNodeIdShort>> get_twostep_relay_snapshot() const;
  td::actor::ActorId<CollationManager> get_collation_manager(adnl::AdnlNodeIdShort adnl_id);

  struct ValidatorGroupEntry {
    std::string name() const {
      return PSTRING() << "validator group " << shard.to_str() << "." << cc_seqno;
    }

    td::actor::ActorOwn<IValidatorGroup> actor;
    ShardIdFull shard;
    bool started = false;
    td::uint32 cc_seqno = 0;
  };
  std::map<ValidatorSessionId, ValidatorGroupEntry> validator_groups_;
  std::map<ValidatorSessionId, ValidatorGroupEntry> next_validator_groups_;
  using ObserverGroupId = std::pair<ValidatorSessionId, adnl::AdnlNodeIdShort>;
  std::map<ObserverGroupId, ValidatorGroupEntry> observer_groups_;
  std::map<ShardIdFull, std::tuple<bool, bool, std::optional<std::size_t>>> observer_group_diagnostic_states_;
  std::map<adnl::AdnlNodeIdShort, td::actor::ActorOwn<CollationManager>> collation_managers_;
  std::set<ValidatorSessionId> destroyed_validator_sessions_;

  // The own-decision log (consensus/signing-ledger.h), kept by every node that holds a
  // consensus key; created when custody is first installed, so an observer has none. A
  // validator group is built only once its session has an admission, decided by the ledger
  // before the group exists; the admission is requested on first need and the group update
  // runs again when it arrives. Admissions are kept for the life of the process, so a group
  // recreated for the same session gets the same log.
  td::actor::ActorOwn<consensus::signing::SigningLedger> signing_ledger_;
  void ensure_signing_ledger(tos::ValidatorId validator_id);
  std::map<ValidatorSessionId, std::shared_ptr<const consensus::signing::Admission>> signing_admissions_;
  std::set<ValidatorSessionId> signing_admissions_pending_;
  // The ledger's floor, and whether this node's chain is known to contain it. No session is
  // admitted from a state below the floor or on a chain without it.
  enum class SigningFloorState { Unknown, Requested, Waiting, Checking, Verified, Refused };
  SigningFloorState signing_floor_state_ = SigningFloorState::Unknown;
  std::optional<BlockIdExt> signing_floor_;
  // The admission for `session_id`, or null when it is not decided yet; requesting it then
  // and rebuilding groups when it arrives.
  // `capacity` is the session's normal-progress estimate against the log ceiling: a session
  // it refuses is fenced, one it warns about is admitted with a WARNING.
  std::shared_ptr<const consensus::signing::Admission> signing_admission_for(
      ValidatorSessionId session_id, tos::ValidatorId validator, ShardIdFull shard, CatchainSeqno cc,
      const consensus::signing::SessionCapacity &capacity);
  // The normal-progress estimate of a session of `shard` under `config`, with the catchain
  // lifetime of the current masterchain state; refused when the lifetime cannot be read.
  consensus::signing::SessionCapacity signing_session_capacity(ShardIdFull shard,
                                                               const NewConsensusConfig &config) const;
  // Logs, once per process, the estimate of the current configuration for the masterchain
  // and every workchain: an ERROR for one its sessions would be refused at, a WARNING above
  // half the ceiling. Diagnostic only; admission enforces the refusal.
  void check_signing_capacity_at_start();
  bool signing_capacity_checked_ = false;
  // The workchains that the configuration of the last masterchain block has started: active
  // and enabled at or before its generation time.
  std::vector<std::int32_t> signing_started_workchains() const;
  // Tells the ledger the started workchains when they differ from what it was last told, so
  // that it reports a gap in an established fence at startup, before any session of the
  // workchain is offered. At most one note is in flight; changes meanwhile coalesce into
  // the latest, which is sent when the ledger answers.
  void note_signing_started_workchains();
  td::actor::Task<> send_signing_started_workchains();
  struct SigningStartedNote {
    // At most kMaxStartedWorkchains entries, allocated for no more.
    std::vector<std::int32_t> workchains;
    std::size_t total = 0;
    bool operator==(const SigningStartedNote &) const = default;
  };
  std::optional<SigningStartedNote> signing_started_noted_;
  // Set from the first scheduling of the sender until it returns.
  bool signing_started_in_flight_ = false;
  // Notes sent to the ledger since start, for diagnostics and tests.
  std::size_t signing_started_notes_sent_ = 0;
  td::actor::Task<> fetch_signing_floor();
  td::actor::Task<> fetch_signing_admission(ValidatorSessionId session_id, tos::ValidatorId validator,
                                            ShardIdFull shard, CatchainSeqno cc,
                                            consensus::signing::IdentityHistory history);
  // Per validator identity this process holds a consensus key for: the later of custody,
  // ledger startup and persisted pending t0, and the fence block M it has
  // applied since, recorded whether or not a ledger exists yet. In memory only: a restart
  // takes custody again, so it needs a new M anyway. One entry per held identity, each with
  // at most kMaxFenceEntries lineages.
  struct SigningIdentity {
    td::uint64 t0 = 0;
    // While history_ready is false this is only the first provisional block. It is
    // hidden from admissions and revalidated against the persisted lower bound.
    std::optional<consensus::signing::FenceBlock> fence_block;
    bool history_ready = false;
  };
  std::map<tos::ValidatorId, SigningIdentity> signing_identities_;
  // Custody of `validator_id` changed: a key added or removed. The identity's record is reset
  // (t0 reconciled with the ledger, M discarded) while any key is held for it, and dropped
  // when none is. The engine binds one validator identity for the life of the process.
  void signing_custody_changed(tos::ValidatorId validator_id);
  td::actor::Task<> fetch_signing_history_start(tos::ValidatorId validator_id, td::uint64 custody);
  consensus::signing::IdentityHistory signing_identity_history(tos::ValidatorId validator_id);
  // Records, for every identity without one, the newly applied masterchain block as its fence
  // block when it qualifies, and offers it to the ledger once.
  void record_signing_fence_blocks();
  void offer_signing_fence_block(tos::ValidatorId validator_id, const SigningIdentity &identity);
  // The wall clock custody times are read from; tests replace it.
  virtual double signing_custody_clock() const;
  // A node whose first admission at the zerostate finds its history unknown logs the
  // genesis-ceremony hint once.
  bool signing_genesis_hint_logged_ = false;
  void checked_signing_floor(td::Result<ConstBlockHandle> handle);
  void rebuild_groups_after_signing_answer();

  // Exact directory names of retired consensus groups whose per-group RocksDB
  // still needs deleting. Separate from destroyed_validator_sessions_ because
  // the two have different lifetimes (see doc/consensus-db-cleanup-queue.md):
  // an id here stays until its directory is confirmed gone, so a crash during
  // deletion cannot leave an unrecognized orphan. Stores directory names, not
  // session ids, because one session can own several directories (a validator
  // plus multiple observers).
  std::set<std::string> pending_consensus_db_cleanup_;

  // Validator-group consensus-DB cleanup driver. The durable store is the backlog;
  // the driver holds only open retirements, in-flight deletes and its scan cursor
  // (see validator-cleanup-manager.h). Fed by the group lifecycle events below and
  // driven by a fixed-period tick (validator_cleanup_timer), which deletes only when the
  // runtime option (on by default) is set and the four-condition safety gate proves
  // a retired session obsolete against the durable GC snapshot. With cleanup
  // disabled nothing is scanned or deleted; records keep accumulating on disk.
  consensus::ValidatorCleanupManager validator_cleanup_manager_;

  // Dedicated actor that runs the blocking validator-DB filesystem delete off the
  // manager actor thread (created lazily on the first cleanup dispatch).
  td::actor::ActorOwn<consensus::ValidatorConsensusCleanupWorker> validator_cleanup_worker_;

 private:
  // MASTERCHAIN LAST BLOCK
  BlockSeqno last_masterchain_seqno_ = 0;
  BlockSeqno last_init_masterchain_seqno_ = 0;
  td::Ref<MasterchainState> last_masterchain_state_;

  // Reads the validator registry from the applied states. Nothing in this actor depends on it.
  td::actor::ActorOwn<RegistryWatcher> registry_watcher_;
  std::shared_ptr<RegistryWatcher::States> registry_states_;
  RegistryCatchUp registry_catch_up_;
  // Empty until the watcher has been given a state.
  std::optional<bool> registry_dial_only_;
  // Gives the watcher the last masterchain state. A state it had no time for is dropped.
  void update_registry_watcher();
  void get_registry_snapshot(td::Promise<std::shared_ptr<const RegistrySnapshot>> promise) override;
  void get_registry_report(td::Promise<RegistryReport> promise) override;
  void set_registry_local(RegistryLocal local) override;
  void create_registry_watcher();
  // Tells the watcher when the node has caught up, or fallen behind, without a new block.
  void check_registry_catch_up();
  bool registry_catching_up();
  BlockIdExt last_masterchain_block_id_;
  BlockHandle last_masterchain_block_handle_;

  BlockHandle last_key_block_handle_;
  BlockHandle last_known_key_block_handle_;
  BlockHandle shard_client_handle_;
  td::Ref<MasterchainState> shard_client_state_;
  std::vector<td::Ref<McShardHash>> shard_client_shards_;
  td::Ref<MasterchainState> last_liteserver_state_;

  td::Ref<MasterchainState> do_get_last_liteserver_state();

  BlockHandle gc_masterchain_handle_;
  td::Ref<MasterchainState> gc_masterchain_state_;
  bool gc_advancing_ = false;

  BlockIdExt last_rotate_block_id_;

  std::map<BlockSeqno, std::tuple<BlockHandle, td::Ref<MasterchainState>, std::vector<td::Promise<td::Unit>>>>
      pending_masterchain_states_;

  std::vector<PerfTimerStats> perf_timer_stats;

  void new_masterchain_block();
  void update_shard_overlays();
  void update_shards();
  void update_shard_blocks();
  void updated_init_block(BlockIdExt last_rotate_block_id,
                          std::set<ValidatorSessionId> old_destroyed_validator_sessions);
  void got_next_gc_masterchain_handle(BlockHandle handle);
  void got_next_gc_masterchain_state(BlockHandle handle, td::Ref<MasterchainState> state);
  void advance_gc(BlockHandle handle, td::Ref<MasterchainState> state);
  void try_advance_gc_masterchain_block();
  struct HealthWaiterSample {
    std::uint64_t depth = 0;
    std::uint64_t oldest_age_ms = 0;
  };
  void publish_health_node_state(const HealthWaiterSample &block_data, const HealthWaiterSample &state,
                                 const HealthWaiterSample &shard_client);
  // Warns while the last masterchain block or the applied state (shard
  // client) is older than the lag threshold, and publishes both block times
  // for the metrics exporter.
  void check_masterchain_lag();
  MasterchainLagAlertState masterchain_lag_alert_;
  void update_gc_block_handle(BlockHandle handle, td::Promise<td::Unit> promise) override;
  void update_shard_client_block_handle(BlockHandle handle, td::Ref<MasterchainState> state,
                                        td::Promise<td::Unit> promise) override;

  bool out_of_sync();
  void applied_hardfork();
  // After startup advancement: completes prestart when in sync, else starts the
  // legacy archive loop.
  void begin_prestart_sync();
  void prestart_sync();
  // One step of the legacy archive loop: completes prestart once in sync or once
  // the loop made no progress for its bound (startup_catchup::LegacyArchiveLoop),
  // else makes one import attempt and comes back.
  void download_next_archive();
  void checked_archive_slice(BlockSeqno new_last_mc_seqno, BlockSeqno new_shard_client_seqno,
                             td::Promise<td::Unit> promise);
  void finish_prestart_sync();
  void got_prefetched_import_archive(bool shard, td::uint64 generation, td::Result<std::string> R);
  startup_catchup::LegacyArchiveLoop legacy_archive_loop_;
  std::shared_ptr<ArchiveSession> archive_session_ = std::make_shared<ArchiveSession>();
  ArchiveShardHint archive_shard_hint_;
  ArchivePrefetchSlot shard_prefetch_{[](const std::string &path) { td::unlink(path).ignore(); }, true};
  ArchivePrefetchWindow archive_prefetch_{[](const std::string &path) { td::unlink(path).ignore(); }};
  // After a stalled archive import, next-block sync starts immediately. The
  // initial-sync timer alone cannot open LiteServer queries on the stale tip.
  bool liteserver_waiting_after_archive_stall_ = false;
  void update_liteserver_readiness_after_archive_stall();
  // After a stalled archive import, validator groups are not built or activated
  // while the masterchain is behind a key block this node already knows of: the
  // validator set read from the older state may no longer be current. Cleared
  // once, when the masterchain reaches that key block.
  bool validator_groups_waiting_after_archive_stall_ = false;
  void update_validator_groups_hold_after_archive_stall();
  void completed_prestart_sync();

  // Startup archive catch-up of a stale validator (startup-catchup.h). The decision
  // is taken once, before the first group could be built; the mode ends in
  // end_startup_catchup, which opens the group fence and builds the groups the
  // resulting state selects.
  startup_catchup::SyncReason classify_startup_sync();
  void decide_startup_catchup();
  td::actor::Task<> run_startup_catchup_mode();
  void end_startup_catchup(startup_catchup::ExitReason reason);
  // Validator groups may be selected, built and activated. Further readiness
  // conditions join this predicate with AND.
  bool validator_groups_permitted() const;
  bool observer_groups_permitted() const;
  // Prestart completion: the startup inventory of orphaned session directories runs
  // once, after all startup advancement, and the shard client starts only after it.
  void finish_prestart_completion();

  startup_catchup::Mode startup_catchup_;
  consensus::StartupOrphanReconcile startup_orphan_reconcile_;
  bool prestart_completion_started_ = false;
  bool startup_reconciled_ = false;
  bool prestart_finished_ = false;

 protected:
  // The shard client is started here once prestart completed.
  virtual void start_shard_client();
  // One attempt of the legacy archive loop from masterchain `seqno`: import one slice
  // from the network, or from `to_import_files` when the operator supplied them, and
  // persist the shard client it reached. `promise` is set when the attempt is over.
  virtual void run_legacy_archive_attempt(BlockSeqno seqno, std::vector<std::string> to_import_files,
                                          td::Promise<td::Unit> promise);
  // The one point where a validator or observer group actor is constructed.
  virtual td::actor::ActorOwn<IValidatorGroup> construct_group(
      bool observer, ValidatorSessionId session, ShardIdFull shard,
      const std::function<td::actor::ActorOwn<IValidatorGroup>()> &make);

 public:
  // The owner surface of the catch-up mode loop (startup-catchup-driver.h).
  double catchup_monotonic_now();
  BlockIdExt catchup_tip();
  BlockSeqno catchup_masterchain_seqno();
  BlockSeqno catchup_shard_client_seqno();
  bool catchup_out_of_sync();
  void catchup_phase(startup_catchup::Phase phase);
  td::actor::Task<startup_catchup::RoundResult> catchup_probe_round(BlockIdExt prev, double deadline,
                                                                    std::uint32_t budget);
  td::actor::Task<startup_catchup::ImportOutcome> catchup_import_attempt(double attempt_deadline);
  td::actor::Task<td::Unit> catchup_persist_shard_client(BlockSeqno seqno);
  td::actor::Task<td::Unit> catchup_sleep(double seconds);

  // The owner surface of the startup orphan inventory (consensus/startup-orphan-reconcile.h).
  consensus::StartupOrphanReconcile &startup_orphan_reconcile() {
    return startup_orphan_reconcile_;
  }
  bool startup_orphan_session_live(const ValidatorSessionId &session) {
    return validator_groups_.contains(session) || next_validator_groups_.contains(session);
  }
  std::set<ValidatorSessionId> &startup_orphan_destroyed_sessions() {
    return destroyed_validator_sessions_;
  }
  consensus::ValidatorCleanupManager &startup_orphan_cleanup_manager() {
    return validator_cleanup_manager_;
  }
  std::optional<CatchainSeqno> startup_orphan_current_catchain_seqno(ShardIdFull shard);
  BlockIdExt startup_orphan_retirement_checkpoint() {
    return last_masterchain_block_id_;
  }
  void startup_orphan_read_record(ValidatorSessionId session,
                                  td::Promise<std::optional<consensus::PendingValidatorConsensusDbCleanup>> promise);
  void startup_orphan_persist(std::vector<ValidatorSessionId> destroyed,
                              std::vector<consensus::PendingValidatorConsensusDbCleanup> records,
                              td::Promise<td::Unit> promise);
  void startup_orphan_point_read(td::uint64 token, consensus::StartupOrphanCandidate candidate,
                                 td::Result<std::optional<consensus::PendingValidatorConsensusDbCleanup>> record);
  void startup_orphan_persisted(td::uint64 token, std::vector<std::pair<ValidatorSessionId, td::uint64>> retired,
                                td::Result<td::Unit> result);
  void startup_orphan_reconcile_finished(consensus::StartupOrphanSummary summary);

  void verify_startup_probe_successor(BlockIdExt prev_block_id, BlockIdExt next_block_id, td::BufferSlice proof,
                                      td::Timestamp deadline,
                                      td::Promise<startup_catchup::SuccessorVerdict> promise) override;

 public:
  void install_callback(std::unique_ptr<Callback> new_callback, td::Promise<td::Unit> promise) override {
    callback_ = std::move(new_callback);
    promise.set_value(td::Unit());
  }

  void add_permanent_key(PublicKeyHash key, td::Promise<td::Unit> promise) override {
    permanent_keys_.insert(key);
    promise.set_value(td::Unit());
  }
  void add_temp_key(PublicKeyHash key, td::Promise<td::Unit> promise) override {
    temp_keys_.insert(key);
    promise.set_value(td::Unit());
  }
  void del_permanent_key(PublicKeyHash key, td::Promise<td::Unit> promise) override {
    permanent_keys_.erase(key);
    promise.set_value(td::Unit());
  }
  void del_temp_key(PublicKeyHash key, td::Promise<td::Unit> promise) override {
    temp_keys_.erase(key);
    promise.set_value(td::Unit());
  }
  // Declaring that this node holds the consensus key for a validator identity. This is
  // what makes it that validator; the Ed25519 setters above cannot. The key identity is
  // recorded so membership lapses on its own once the set records a different one,
  // rather than a node continuing to act for a validator that has rotated away from it.
  void add_pq_consensus_key(tos::ValidatorId validator_id, std::shared_ptr<const tos::pq::ValidatorPQKeyStore> store,
                            td::uint32 valid_from, td::uint32 expire_at, td::Promise<td::Unit> promise) override {
    auto status = pq_custody_.install(validator_id, std::move(store), valid_from, expire_at);
    if (status.is_error()) {
      promise.set_error(std::move(status));
      return;
    }
    signing_custody_changed(validator_id);
    promise.set_value(td::Unit());
  }
  // Refuses an unexpired key that a previous, current or next validator set lists for this
  // validator, judged here, at the moment of removal, against this manager's own state:
  // a group for such a set signs with it.
  void del_pq_consensus_key(tos::ValidatorId validator_id, tos::ConsensusKeyId key_id,
                            td::Promise<td::Unit> promise) override;

  void validate_block_is_next_proof(BlockIdExt prev_block_id, BlockIdExt next_block_id, td::BufferSlice proof,
                                    td::Promise<td::Unit> promise) override;
  void validate_block_proof(BlockIdExt block_id, td::BufferSlice proof, td::Promise<td::Unit> promise) override;
  void validate_block_proof_link(BlockIdExt block_id, td::BufferSlice proof, td::Promise<td::Unit> promise) override;
  void validate_block_proof_rel(BlockIdExt block_id, BlockIdExt rel_block_id, td::BufferSlice proof,
                                td::Promise<td::Unit> promise) override;
  void validate_block(ReceivedBlock block, td::Promise<BlockHandle> promise) override;
  void new_block_broadcast(BlockBroadcast broadcast, bool signatures_checked, BroadcastSource source,
                           td::Promise<td::Unit> promise) override;
  td::actor::Task<> new_block_finality_broadcast(BlockFinalityBroadcast finality, BroadcastSource source,
                                                 td::optional<PublicKeyHash> source_peer = {}) override;
  void validate_block_broadcast_signatures(BlockBroadcast broadcast, td::Promise<td::Unit> promise) override;
  td::actor::Task<> validated_accepted_block_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno);
  td::actor::Task<> generate_shard_block_description(BlockIdExt block_id, Ref<block::BlockSignatureSet> sig_set);

  //void create_validate_block(BlockId block, td::BufferSlice data, td::Promise<Block> promise) = 0;
  void sync_complete(td::Promise<td::Unit> promise) override;

  void get_next_block(BlockIdExt block_id, td::Promise<BlockHandle> promise) override;
  void get_next_key_blocks(BlockIdExt block_id, td::uint32 cnt, td::Promise<std::vector<BlockIdExt>> promise) override;
  void get_block_data(BlockHandle handle, td::Promise<td::BufferSlice> promise) override;
  void check_zero_state_exists(BlockIdExt block_id, td::Promise<bool> promise) override;
  void get_zero_state(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) override;
  void get_persistent_state_size(BlockIdExt block_id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                 td::Promise<td::uint64> promise) override;
  void get_persistent_state(BlockIdExt block_id, BlockIdExt masterchain_block_id, PersistentStateType type,
                            td::Promise<td::BufferSlice> promise) override;
  void get_persistent_state_slice(BlockIdExt block_id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                  td::int64 offset, td::int64 max_length,
                                  td::Promise<td::BufferSlice> promise) override;
  void get_previous_persistent_state_files(
      BlockSeqno cur_mc_seqno, td::Promise<std::vector<std::pair<std::string, ShardIdFull>>> promise) override;
  void get_block_proof(BlockHandle handle, td::Promise<td::BufferSlice> promise) override;
  void get_block_proof_link(BlockHandle block_id, td::Promise<td::BufferSlice> promise) override;
  void get_key_block_proof(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) override;
  void get_key_block_proof_link(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) override;
  //void get_block_description(BlockIdExt block_id, td::Promise<BlockDescription> promise) override;

  td::actor::Task<> new_external_message_broadcast(td::BufferSlice data, int priority,
                                                   td::optional<PublicKeyHash> source_peer = {}) override;
  td::actor::Task<> new_external_message_query(td::BufferSlice data,
                                               td::optional<PublicKeyHash> source_peer = {}) override;
  td::actor::Task<> new_external_message_query_cont(td::Ref<ExtMessage> message,
                                                    td::actor::StartedTask<> wait_allow_broadcast);

  void new_ihr_message(td::BufferSlice data) override;
  void new_shard_block_description_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                             td::BufferSlice data) override;
  td::actor::Task<> new_block_candidate_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno, td::BufferSlice data,
                                                  BroadcastSource source) override;

  void add_ext_server_id(adnl::AdnlNodeIdShort id) override;
  void add_ext_server_port(td::uint16 port) override;
  void run_ext_query(adnl::AdnlNodeIdShort source, td::BufferSlice data, td::Promise<td::BufferSlice> promise) override;
  void execute_ext_query(td::optional<PublicKeyHash> source_peer, td::BufferSlice data,
                         td::Promise<td::BufferSlice> promise);
  void finish_ext_query(td::Result<td::BufferSlice> result, td::Promise<td::BufferSlice> promise);

  void get_block_handle(BlockIdExt id, bool force, td::Promise<BlockHandle> promise) override;
  void get_block_handle_cont(BlockIdExt id, td::Result<BlockHandle> R);

  void set_block_state(BlockHandle handle, td::Ref<ShardState> state, vm::StoreCellHint hint,
                       td::Promise<td::Ref<ShardState>> promise) override;
  void store_block_state_part(BlockId effective_block, td::Ref<vm::Cell> cell,
                              td::Promise<td::Ref<vm::DataCell>> promise) override;
  void set_block_state_from_data(BlockHandle handle, td::Ref<BlockData> block,
                                 td::Promise<td::Ref<ShardState>> promise) override;
  void set_block_state_from_data_bulk(std::vector<td::Ref<BlockData>> blocks, td::Promise<td::Unit> promise) override;
  void get_cell_db_reader(td::Promise<std::shared_ptr<vm::CellDbReader>> promise) override;
  // Test-only. Production state-sync uses
  // `import_persistent_state_streaming`. Cross-actor direct KV access
  // is unsafe; do not call from a production path (audit P1-5).
  void create_celldb_streaming_writer_unsafe_for_tests_only(
      td::Promise<std::unique_ptr<CellDbStreamingWriter>> promise) override;
  void import_persistent_state_streaming(PersistentStateImportRequest request,
                                         td::Promise<PersistentStateImportResult> promise) override;
  void store_persistent_state_file(BlockIdExt block_id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                   td::BufferSlice state, td::Promise<td::Unit> promise) override;
  void store_persistent_state_file_gen(BlockIdExt block_id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                       std::function<td::Status(td::FileFd &)> write_data,
                                       td::Promise<td::Unit> promise) override;
  void store_zero_state_file(BlockIdExt block_id, td::BufferSlice state, td::Promise<td::Unit> promise) override;
  void store_zero_state_file_gen(BlockIdExt block_id, std::function<td::Status(td::FileFd &)> write_data,
                                 td::Promise<td::Unit> promise) override;
  void wait_block_state(BlockHandle handle, td::uint32 priority, td::Timestamp timeout, bool wait_store,
                        td::Promise<td::Ref<ShardState>> promise) override;
  void wait_block_state_short(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout, bool wait_store,
                              td::Promise<td::Ref<ShardState>> promise) override;
  void wait_neighbor_msg_queue_proofs(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks, td::Timestamp timeout,
                                      td::Promise<std::map<BlockIdExt, td::Ref<OutMsgQueueProof>>> promise) override;

  void set_block_data(BlockHandle handle, td::Ref<BlockData> data, td::Promise<td::Unit> promise) override;
  void wait_block_data(BlockHandle handle, td::uint32 priority, td::Timestamp,
                       td::Promise<td::Ref<BlockData>> promise) override;
  void wait_block_data_short(BlockIdExt block_id, td::uint32 priority, td::Timestamp,
                             td::Promise<td::Ref<BlockData>> promise) override;

  void set_block_proof(BlockHandle handle, td::Ref<Proof> proof, td::Promise<td::Unit> promise) override;
  void wait_block_proof(BlockHandle handle, td::Timestamp timeout, td::Promise<td::Ref<Proof>> promise) override;
  void wait_block_proof_short(BlockIdExt id, td::Timestamp timeout, td::Promise<td::Ref<Proof>> promise) override;

  void set_block_proof_link(BlockHandle handle, td::Ref<ProofLink> proof, td::Promise<td::Unit> promise) override;
  void wait_block_proof_link(BlockHandle handle, td::Timestamp timeout,
                             td::Promise<td::Ref<ProofLink>> promise) override;
  void wait_block_proof_link_short(BlockIdExt id, td::Timestamp timeout,
                                   td::Promise<td::Ref<ProofLink>> promise) override;

  void set_block_signatures(BlockHandle handle, td::Ref<block::BlockSignatureSet> signatures,
                            Ref<block::ValidatorSet> vset, td::Promise<td::Unit> promise) override;
  void wait_block_signatures(BlockHandle handle, td::Timestamp timeout,
                             td::Promise<td::Ref<block::BlockSignatureSet>> promise) override;
  void wait_block_signatures_short(BlockIdExt id, td::Timestamp timeout,
                                   td::Promise<td::Ref<block::BlockSignatureSet>> promise) override;

  void set_block_candidate(BlockIdExt id, BlockCandidate candidate, CatchainSeqno cc_seqno,
                           td::uint32 validator_set_hash, bool cache_only, td::Promise<td::Unit> promise) override;
  void send_block_candidate_broadcast(BlockIdExt id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                                      td::BufferSlice data, int mode) override;

  void wait_block_state_merge(BlockIdExt left_id, BlockIdExt right_id, td::uint32 priority, td::Timestamp timeout,
                              td::Promise<td::Ref<ShardState>> promise) override;
  void wait_state_by_prev_blocks(BlockIdExt block_id, std::vector<BlockIdExt> prev_blocks,
                                 td::Promise<td::Ref<ShardState>> promise) override;
  void wait_prev_block_state(BlockHandle handle, td::uint32 priority, td::Timestamp timeout,
                             td::Promise<td::Ref<ShardState>> promise) override;

  void wait_block_message_queue(BlockHandle handle, td::uint32 priority, td::Timestamp timeout,
                                td::Promise<td::Ref<MessageQueue>> promise) override;
  void wait_block_message_queue_short(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                      td::Promise<td::Ref<MessageQueue>> promise) override;
  void get_external_messages(ShardIdFull shard, std::unique_ptr<ExtMsgCallback> callback) override;
  void get_ihr_messages(ShardIdFull shard, td::Promise<std::vector<td::Ref<IhrMessage>>> promise) override;
  void get_shard_blocks_for_collator(BlockIdExt masterchain_block_id,
                                     td::Promise<std::vector<td::Ref<ShardTopBlockDescription>>> promise) override;
  void complete_external_messages(std::vector<ExtMessage::Hash> to_delete) override;
  void cleanup_applied_external_messages(BlockHandle handle, td::Ref<BlockData> block) override;
  void complete_ihr_messages(std::vector<IhrMessage::Hash> to_delay, std::vector<IhrMessage::Hash> to_delete) override;

  void set_next_block(BlockIdExt prev, BlockIdExt next, td::Promise<td::Unit> promise) override;

  void get_block_data_from_db(ConstBlockHandle handle, td::Promise<td::Ref<BlockData>> promise) override;
  void get_block_data_from_db_short(BlockIdExt block_id, td::Promise<td::Ref<BlockData>> promise) override;
  void get_shard_state_from_db(ConstBlockHandle handle, td::Promise<td::Ref<ShardState>> promise) override;
  void get_shard_state_from_db_short(BlockIdExt block_id, td::Promise<td::Ref<ShardState>> promise) override;
  void get_block_candidate_from_db(ValidatorId source, BlockIdExt id, FileHash collated_data_file_hash,
                                   td::Promise<BlockCandidate> promise) override;
  void get_candidate_data_by_block_id_from_db(BlockIdExt id, td::Promise<td::BufferSlice> promise) override;
  void get_block_proof_from_db(ConstBlockHandle handle, td::Promise<td::Ref<Proof>> promise) override;
  void get_block_proof_from_db_short(BlockIdExt id, td::Promise<td::Ref<Proof>> promise) override;
  void get_block_proof_link_from_db(ConstBlockHandle handle, td::Promise<td::Ref<ProofLink>> promise) override;
  void get_block_proof_link_from_db_short(BlockIdExt id, td::Promise<td::Ref<ProofLink>> promise) override;

  void get_block_by_lt_from_db(AccountIdPrefixFull account, LogicalTime lt,
                               td::Promise<ConstBlockHandle> promise) override;
  void get_block_by_unix_time_from_db(AccountIdPrefixFull account, UnixTime ts,
                                      td::Promise<ConstBlockHandle> promise) override;
  void get_block_by_seqno_from_db(AccountIdPrefixFull account, BlockSeqno seqno,
                                  td::Promise<ConstBlockHandle> promise) override;

  // get block handle declared in parent class
  void write_handle(BlockHandle handle, td::Promise<td::Unit> promise) override;
  void written_handle(BlockHandle handle, td::Promise<td::Unit> promise);

  void new_block(BlockHandle handle, td::Ref<ShardState> state, td::Promise<td::Unit> promise) override;
  void new_block_cont(BlockHandle handle, td::Ref<ShardState> state, td::Promise<td::Unit> promise);
  void get_top_masterchain_state(td::Promise<td::Ref<MasterchainState>> promise) override;
  void get_top_masterchain_block(td::Promise<BlockIdExt> promise) override;
  void get_top_masterchain_state_block(td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) override;
  void get_last_liteserver_state_block(td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) override;
  void get_shard_client_state_block(td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) override;
  void get_node_consensus_status(td::Promise<NodeConsensusStatus> promise) override;

  void send_get_block_request(BlockIdExt id, td::uint32 priority, td::Promise<ReceivedBlock> promise) override;
  void send_get_zero_state_request(BlockIdExt id, td::uint32 priority,
                                   td::Promise<fullnode::DownloadedPersistentState> promise) override;
  void send_get_persistent_state_request(BlockIdExt id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                         td::uint32 priority,
                                         td::Promise<fullnode::DownloadedPersistentState> promise) override;
  void send_get_block_proof_request(BlockIdExt block_id, td::uint32 priority,
                                    td::Promise<td::BufferSlice> promise) override;
  void send_get_block_proof_link_request(BlockIdExt block_id, td::uint32 priority,
                                         td::Promise<td::BufferSlice> promise) override;
  void send_get_next_key_blocks_request(BlockIdExt block_id, td::uint32 priority,
                                        td::Promise<std::vector<BlockIdExt>> promise) override;
  void send_ihr_message(td::Ref<IhrMessage> message) override;
  void send_top_shard_block_description(td::Ref<ShardTopBlockDescription> desc) override;
  void send_block_finality_broadcast(BlockFinalityBroadcast finality, int mode) override;
  void send_get_out_msg_queue_proof_request(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                            block::ImportedMsgQueueLimits limits,
                                            td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) override;
  void send_download_archive_request(BlockSeqno mc_seqno, ShardIdFull shard_prefix, std::string tmp_dir,
                                     td::Timestamp timeout, td::Promise<std::string> promise) override;
  void download_import_archive(BlockSeqno mc_seqno, ShardIdFull shard_prefix, std::string tmp_dir,
                               td::Timestamp timeout, td::Promise<std::string> promise);
  void request_import_archive(BlockSeqno mc_seqno, ShardIdFull shard_prefix, std::string tmp_dir, td::Timestamp timeout,
                              td::Promise<std::string> promise) override;
  void prefetch_import_archive(BlockSeqno mc_seqno, std::string tmp_dir) override;

  void get_block_proof_link_from_import(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                        td::Promise<td::BufferSlice> promise) override;

  void update_shard_client_state(BlockIdExt masterchain_block_id, td::Promise<td::Unit> promise) override;
  void get_shard_client_state(bool from_db, td::Promise<BlockIdExt> promise) override;

  void update_async_serializer_state(AsyncSerializerState state, td::Promise<td::Unit> promise) override;
  void get_async_serializer_state(td::Promise<AsyncSerializerState> promise) override;

  void try_get_static_file(FileHash file_hash, td::Promise<td::BufferSlice> promise) override;

  void get_download_token(size_t download_size, td::uint32 priority, td::Timestamp timeout,
                          td::Promise<std::unique_ptr<ActionToken>> promise) override {
    td::actor::send_closure(token_manager_, &TokenManager::get_token, download_size, priority, timeout,
                            std::move(promise));
  }

  void get_archive_id(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, td::Promise<td::uint64> promise) override;
  void get_archive_slice(td::uint64 archive_id, td::uint64 offset, td::uint32 limit,
                         td::Promise<td::BufferSlice> promise) override;

  void check_is_hardfork(BlockIdExt block_id, td::Promise<bool> promise) override {
    CHECK(block_id.is_masterchain());
    promise.set_result(opts_->is_hardfork(block_id));
  }
  void get_vertical_seqno(BlockSeqno seqno, td::Promise<td::uint32> promise) override {
    promise.set_result(opts_->get_vertical_seqno(seqno));
  }

  void add_shard_block_description(td::Ref<ShardTopBlockDescription> desc);
  void add_cached_block_data(BlockIdExt block_id, td::BufferSlice data);
  void try_process_pending_block_finality(BlockIdExt block_id);
  void failed_pending_block_proof(BlockIdExt block_id, PendingFinalityAttemptToken attempt_token,
                                  PendingBlockProofFailureSource source, td::Status error);
  void failed_pending_block_finality(BlockIdExt block_id, PendingFinalityAttemptToken attempt_token, td::Status error,
                                     td::Slice operation);
  void schedule_pending_block_finality_retry(BlockIdExt block_id, double retry_at);
  void expire_pending_block_finality(BlockIdExt block_id);
  void checked_pending_block_finality(BlockIdExt block_id, BlockBroadcast broadcast, BroadcastSource source,
                                      bool was_final, PendingFinalityAttemptToken attempt_token,
                                      td::Result<td::Unit> result);
  void processed_pending_block_finality(BlockIdExt block_id, bool was_final, PendingFinalityAttemptToken attempt_token,
                                        td::Result<td::Unit> result);
  void preload_msg_queue_to_masterchain(td::Ref<ShardTopBlockDescription> desc, td::Promise<td::Unit> promise);
  void loaded_msg_queue_to_masterchain(td::Ref<ShardTopBlockDescription> desc, td::Ref<OutMsgQueueProof> res,
                                       td::Promise<td::Unit> promise);
  void set_shard_block_description_ready(td::Ref<ShardTopBlockDescription> desc);

  void finished_wait_state(BlockHandle handle, td::Result<td::Ref<ShardState>> R, bool preliminary);
  void finished_wait_data(BlockHandle handle, td::Result<td::Ref<BlockData>> R);

  void start_up() override;
  void init_last_masterchain_state(td::Ref<MasterchainState> state) override;
  void started(ValidatorManagerInitResult result);
  void got_destroyed_validator_sessions(std::vector<ValidatorSessionId> sessions);
  void got_pending_consensus_db_cleanup(std::vector<std::string> dirs);
  // Steps of one validator cleanup pass (see validator-cleanup-dispatch.h): the page
  // read, each candidate's point read, a reservation, and the end of the pass.
  void validator_cleanup_page_loaded(consensus::ValidatorCleanupPageRequest request,
                                     td::Result<consensus::ValidatorCleanupPage> R);
  void validator_cleanup_point_read(td::uint64 pass_token, consensus::PendingValidatorConsensusDbCleanup candidate,
                                    td::Result<std::optional<consensus::PendingValidatorConsensusDbCleanup>> R);
  // The cleanup tick timer fired (see validator-cleanup-dispatch.h).
  void validator_cleanup_timer();
  bool validator_cleanup_enabled();
  bool validator_cleanup_reserved(const consensus::ReservedValidatorDelete &reserved);
  void validator_cleanup_pass_finished(consensus::ValidatorCleanupPassSummary summary, td::Status status);
  // The deletion-gate inputs bound to the current durable GC snapshot, or nothing when
  // there is no consistent snapshot yet.
  std::optional<consensus::ValidatorCleanupOracles> validator_cleanup_oracles();
  // Called by a validator group once it has confirmed its own consensus
  // directory is deleted, so the cleanup queue is pruned during normal uptime
  // (not only at the next startup sweep).
  void consensus_db_cleanup_done(std::string dir_name) override;
  void consensus_db_closed(ValidatorSessionId session_id, td::uint64 generation, std::string dir_name) override;
  // Reclaims the observer per-group databases still queued for cleanup; see the
  // definition. Validator directories are never reclaimed here.
  void sweep_destroyed_consensus_dbs();
  // The async delete worker reported a completed delete ATTEMPT (session,
  // generation, attempt_id) with its confirmed-gone result: feed it to the adapter.
  void validator_cleanup_delete_done(ValidatorSessionId session_id, td::uint64 generation, td::uint64 attempt_id,
                                     bool confirmed_gone);
  // The durable erase for a completed validator-DB cleanup (session, generation,
  // attempt_id) committed: release the adapter reservation and drop the record.
  void validator_cleanup_erase_acked(ValidatorSessionId session_id, td::uint64 generation, td::uint64 attempt_id);
  td::actor::Task<> finish_start_up();
  td::actor::Task<> start_up_advance_mc();

  // Whether this node holds any validator keys at all, which decides operational
  // behaviour such as mempool admission, monitoring and non-final queries.
  //
  // This is NOT consensus membership and must never be used as it. Holding an Ed25519
  // network or operator key says nothing about whether this node is a validator in a
  // given set; get_validator_id() and local_consensus_member() answer that, from custody.
  bool has_local_validator_keys();
  bool validating_masterchain();
  tos::ValidatorId get_validator_id(ShardIdFull shard, td::Ref<block::ValidatorSet> val_set);
  bool is_shard_collator(ShardIdFull shard);

  ValidatorManagerImpl(td::Ref<ValidatorManagerOptions> opts, std::string db_root,
                       td::actor::ActorId<keyring::Keyring> keyring, td::actor::ActorId<adnl::Adnl> adnl,
                       td::actor::ActorId<quic::QuicSender> quic, td::actor::ActorId<overlay::Overlays> overlays)
      : opts_(std::move(opts)), db_root_(db_root), keyring_(keyring), adnl_(adnl), quic_(quic), overlays_(overlays) {
  }

 public:
  void allow_block_state_gc(BlockIdExt block_id, td::Promise<bool> promise) override;
  void archive(BlockHandle handle, td::Promise<td::Unit> promise) override {
    td::actor::send_closure(db_, &Db::archive, std::move(handle), std::move(promise));
  }

  void send_peek_key_block_request();
  void got_next_key_blocks(std::vector<BlockIdExt> vec);
  void update_last_known_key_block(BlockHandle handle, bool send_request) override;

  void prepare_stats(td::Promise<std::vector<std::pair<std::string, std::string>>> promise) override;

  void prepare_actor_stats(td::Promise<std::string> promise) override;

  void prepare_perf_timer_stats(td::Promise<std::vector<PerfTimerStats>> promise) override;
  void add_perf_timer_stat(std::string name, double duration) override;

  void truncate(BlockSeqno seqno, ConstBlockHandle handle, td::Promise<td::Unit> promise) override;

  void wait_shard_client_state(BlockSeqno seqno, td::Timestamp timeout, td::Promise<td::Unit> promise) override;

  void log_stats(std::string);

  void update_options(td::Ref<ValidatorManagerOptions> opts) override;

  void add_persistent_state_description(td::Ref<PersistentStateDescription> desc) override;

  void add_collator(adnl::AdnlNodeIdShort id, ShardIdFull shard) override;
  void del_collator(adnl::AdnlNodeIdShort id, ShardIdFull shard) override;
  void add_out_msg_queue_proof(ShardIdFull dst_shard, td::Ref<OutMsgQueueProof> proof) override;

  void get_collation_manager_stats(
      td::Promise<tl_object_ptr<tos_api::engine_validator_collationManagerStats>> promise) override;

  void get_out_msg_queue_size(BlockIdExt block_id, td::Promise<td::uint64> promise) override {
    if (queue_size_counter_.empty()) {
      if (last_masterchain_state_.is_null()) {
        promise.set_error(td::Status::Error(ErrorCode::notready, "not ready"));
        return;
      }
      queue_size_counter_ =
          td::actor::create_actor<QueueSizeCounter>("queuesizecounter", last_masterchain_state_, opts_, actor_id(this));
    }
    if (!opts_->need_monitor(block_id.shard_full(), last_masterchain_state_)) {
      return promise.set_error(
          td::Status::Error(PSTRING() << "not monitoring shard " << block_id.shard_full().to_str()));
    }
    td::actor::send_closure(queue_size_counter_, &QueueSizeCounter::get_queue_size, block_id, std::move(promise));
  }

  void get_block_handle_for_litequery(BlockIdExt block_id, td::Promise<ConstBlockHandle> promise) override;
  void get_block_data_for_litequery(BlockIdExt block_id, td::Promise<td::Ref<BlockData>> promise) override;
  void get_block_state_for_litequery(BlockIdExt block_id, td::Promise<td::Ref<ShardState>> promise) override;
  void get_block_by_lt_for_litequery(AccountIdPrefixFull account, LogicalTime lt,
                                     td::Promise<ConstBlockHandle> promise) override;
  void get_block_by_unix_time_for_litequery(AccountIdPrefixFull account, UnixTime ts,
                                            td::Promise<ConstBlockHandle> promise) override;
  void get_block_by_seqno_for_litequery(AccountIdPrefixFull account, BlockSeqno seqno,
                                        td::Promise<ConstBlockHandle> promise) override;
  void process_block_handle_for_litequery_error(BlockIdExt block_id, td::Result<BlockHandle> r_handle,
                                                td::Promise<ConstBlockHandle> promise);
  void process_lookup_block_for_litequery_error(AccountIdPrefixFull account, int type, td::uint64 value,
                                                td::Result<ConstBlockHandle> r_handle,
                                                td::Promise<ConstBlockHandle> promise);
  void get_block_candidate_for_litequery(ValidatorId source, BlockIdExt block_id, FileHash collated_data_hash,
                                         td::Promise<BlockCandidate> promise) override;
  void get_validator_groups_info_for_litequery(
      td::optional<ShardIdFull> shard,
      td::Promise<tl_object_ptr<lite_api::liteServer_nonfinal_validatorGroups>> promise) override;
  void get_pending_shard_blocks_for_litequery(
      td::optional<ShardIdFull> shard,
      td::Promise<tl_object_ptr<lite_api::liteServer_nonfinal_pendingShardBlocks>> promise) override;
  void get_node_build_records_for_litequery(td::Promise<nodeinfo::CacheReading> promise) override;
  void node_build_records_query_done();

  void add_lite_query_stats(int lite_query_id, bool success) override {
    ++ls_stats_[lite_query_id];
    ++(success ? total_ls_queries_ok_ : total_ls_queries_error_)[lite_query_id];
  }

  void get_storage_stat_cache(td::Promise<std::function<td::Ref<vm::Cell>(const td::Bits256 &)>> promise) override {
    td::actor::send_closure(storage_stat_cache_, &StorageStatCache::get_cache, std::move(promise));
  }
  void update_storage_stat_cache(std::vector<std::pair<td::Ref<vm::Cell>, td::uint32>> data) override {
    td::actor::send_closure(storage_stat_cache_, &StorageStatCache::update, std::move(data));
  }

 private:
  td::Timestamp check_waiters_at_;
  td::Timestamp health_statvfs_at_;
  td::Timestamp check_shard_clients_;
  td::Timestamp log_status_at_;
  void alarm() override;

 private:
  td::actor::ActorOwn<TokenManager> token_manager_;

 private:
  std::set<PublicKeyHash> permanent_keys_;
  std::set<PublicKeyHash> temp_keys_;
  // Which post-quantum consensus keys this node actually holds, by the validator
  // identity each belongs to. Consensus membership is decided from this; the Ed25519
  // sets above are for network and operator duties and cannot confer it.
  PqConsensusCustody pq_custody_;
  // The local time custody decisions are made at: a consensus key whose expiry has
  // passed answers for nothing from then on.
  static td::uint32 pq_custody_now() {
    return static_cast<td::uint32>(td::Clocks::system());
  }

 private:
  td::Ref<ValidatorManagerOptions> opts_;

 private:
  td::actor::ActorOwn<adnl::AdnlExtServer> lite_server_;
  td::actor::ActorOwn<LiteServerCache> lite_server_cache_;
  std::vector<td::uint16> pending_ext_ports_;
  std::vector<adnl::AdnlNodeIdShort> pending_ext_ids_;

  void created_ext_server(td::actor::ActorOwn<adnl::AdnlExtServer> lite_server);

 private:
  td::actor::ActorOwn<ShardClient> shard_client_;
  BlockSeqno min_confirmed_masterchain_seqno_{0};
  BlockSeqno state_serializer_masterchain_seqno_{0};

  void shard_client_update(BlockSeqno seqno);
  void state_serializer_update(BlockSeqno seqno);

  std::string db_root_;
  td::actor::ActorId<keyring::Keyring> keyring_;
  td::actor::ActorId<adnl::Adnl> adnl_;
  td::actor::ActorId<quic::QuicSender> quic_;
  td::actor::ActorId<overlay::Overlays> overlays_;

  td::actor::ActorOwn<AsyncStateSerializer> serializer_;

  std::map<BlockSeqno, std::vector<std::string>> to_import_;
  std::map<BlockSeqno, std::vector<std::string>> to_import_all_;

 private:
  std::unique_ptr<Callback> callback_;
  td::actor::ActorOwn<Db> db_;
  td::actor::ActorOwn<td::actor::ActorStats> actor_stats_;

  bool started_ = false;
  bool allow_validate_ = false;

 private:
  double state_ttl() const {
    return opts_->state_ttl();
  }

  void got_persistent_state_descriptions(std::vector<td::Ref<PersistentStateDescription>> descs);
  void add_persistent_state_description_impl(td::Ref<PersistentStateDescription> desc);
  td::Ref<PersistentStateDescription> get_block_persistent_state_to_download(BlockIdExt block_id);

 private:
  bool need_monitor(ShardIdFull shard) const {
    return opts_->need_monitor(shard, last_masterchain_state_);
  }

  std::map<BlockSeqno, WaitList<td::actor::Actor, td::Unit>> shard_client_waiters_;
  td::actor::ActorOwn<QueueSizeCounter> queue_size_counter_;

  td::Timestamp log_ls_stats_at_;
  std::map<int, td::uint32> ls_stats_;  // lite_api ID -> count, 0 for unknown

  UnixTime started_at_ = (UnixTime)td::Clocks::system();
  std::map<int, td::uint64> total_ls_queries_ok_, total_ls_queries_error_;  // lite_api ID -> count, 0 for unknown
  td::uint64 total_collated_blocks_master_ok_{0}, total_collated_blocks_master_error_{0};
  td::uint64 total_validated_blocks_master_ok_{0}, total_validated_blocks_master_error_{0};
  td::uint64 total_collated_blocks_shard_ok_{0}, total_collated_blocks_shard_error_{0};
  td::uint64 total_validated_blocks_shard_ok_{0}, total_validated_blocks_shard_error_{0};

  size_t active_validator_groups_master_{0}, active_validator_groups_shard_{0};

  void log_collate_query_stats(CollationStats stats) override;
  void log_validate_query_stats(ValidationStats stats) override;
  void log_collator_node_response_stats(CollatorNodeResponseStats stats) override;

  void register_stats_provider(
      td::uint64 idx, std::string prefix,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)> callback) override;
  void unregister_stats_provider(td::uint64 idx) override;

  void wait_verify_shard_blocks(std::vector<BlockIdExt> blocks, td::Promise<td::Unit> promise) override;

  void add_shard_block_retainer(adnl::AdnlNodeIdShort id) override;

  void iterate_temp_block_handles(std::function<void(const BlockHandleInterface &)> f) override;

  struct Collator {
    td::actor::ActorOwn<CollatorNode> actor;
    std::set<ShardIdFull> shards;

    bool can_collate_shard(ShardIdFull shard) const;
  };
  std::map<adnl::AdnlNodeIdShort, Collator> collator_nodes_;

  std::map<BlockSeqno, td::Ref<PersistentStateDescription>> persistent_state_descriptions_;
  std::map<BlockIdExt, td::Ref<PersistentStateDescription>> persistent_state_blocks_;

  std::map<td::uint64,
           std::pair<std::string, std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)>>>
      stats_providers_;

  // Cap on the append-only session-stats file. When it is reached the file is
  // rotated to a single ".old" sidecar, bounding total on-disk size to ~2x
  // this value for the life of the process across all stats writers.
  static constexpr td::int64 max_session_stats_file_bytes_ = 256 * (1 << 20);
  // Set while rotation is failing, so the warning is emitted once per episode
  // rather than once per record.
  bool session_stats_rotate_failed_ = false;

  td::actor::ActorOwn<StorageStatCache> storage_stat_cache_;

  template <typename T>
  void write_session_stats(const T &obj);

  td::actor::ActorOwn<ShardBlockVerifier> shard_block_verifier_;
  adnl::AdnlNodeIdShort shard_block_verifier_local_id_ = adnl::AdnlNodeIdShort::zero();
  std::map<adnl::AdnlNodeIdShort, td::actor::ActorOwn<ShardBlockRetainer>> shard_block_retainers_;

  void init_shard_block_verifier(adnl::AdnlNodeIdShort local_id);

  td::actor::ActorOwn<DbEventPublisher> db_event_publisher_;

  struct NonfinalGroupInfo {
    BlockIdExt last_accepted, last_candidate;
  };
  std::map<std::pair<ShardIdFull, CatchainSeqno>, NonfinalGroupInfo> nonfinal_info_;

  // Queries for the node build records that are with the full node now.
  static constexpr std::size_t MAX_NODE_BUILD_RECORDS_QUERIES = 16;
  std::size_t node_build_records_queries_ = 0;

  using NonfinalProcessingKey = std::pair<BlockIdExt, CatchainSeqno>;
  static constexpr std::size_t MAX_NONFINAL_PROCESSING_IN_FLIGHT = 256;
  static constexpr std::size_t MAX_RECENT_PROCESSED_NONFINAL_BLOCKS = 4096;
  BoundedIdempotentOperations<NonfinalProcessingKey> nonfinal_processing_{MAX_NONFINAL_PROCESSING_IN_FLIGHT,
                                                                          MAX_RECENT_PROCESSED_NONFINAL_BLOCKS};

  bool is_valid_nonfinal_group(ShardIdFull shard, CatchainSeqno cc_seqno);
  td::actor::Task<> process_accepted_nonfinal_block(BlockIdExt block_id, CatchainSeqno cc_seqno);
  void cleanup_nonfinal_groups();
};

}  // namespace validator

}  // namespace tos
