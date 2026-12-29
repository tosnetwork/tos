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

#include <deque>
#include <functional>
#include <memory>
#include <vector>

#include "adnl/adnl.h"
#include "crypto/pq/consensus-pq-signer.h"
#include "dht/dht.h"
#include "interfaces/block-handle.h"
#include "interfaces/block.h"
#include "interfaces/external-message.h"
#include "interfaces/out-msg-queue-proof.h"
#include "interfaces/persistent-state.h"
#include "interfaces/proof.h"
#include "interfaces/shard.h"
#include "metrics/metrics-collectors.h"
#include "nodeinfo/build-record.h"
#include "overlay/overlays.h"
#include "td/actor/actor.h"
#include "td/actor/coro_task.h"
#include "td/actor/coro_utils.h"
#include "tos/tos-types.h"

#include "admission-work-profile.h"
#include "registry-status.h"
#include "startup-catchup.h"
#include "state-download-buffer.h"
#include "types.h"

namespace tos {

namespace validator {

class ArchiveSession;

// Keep the private workspace locked through peer discovery and the last
// writer's destruction. Ordinary downloads use an unowned directory.
struct ArchiveDownloadDir {
  ArchiveDownloadDir(std::string location, std::shared_ptr<const ArchiveSession> owner = {})
      : path(std::move(location)), session(std::move(owner)) {
  }
  std::string path;
  std::shared_ptr<const ArchiveSession> session;
};

class ActionToken {
 public:
  virtual ~ActionToken() = default;
};

struct PerfTimerStats {
  std::string name;
  std::deque<std::pair<double, double>> stats;  // <Time::now(), duration>
};

struct CollatorOptions : public td::CntObject {
  bool deferring_enabled = true;

  // Defer messages from account after Xth message in block (excluding first messages from transactions)
  td::uint32 defer_messages_after = 10;
  // Defer all messages if out msg queue size is greater than X (excluding first messages from transactions)
  td::uint64 defer_out_queue_size_limit = 2048;

  // See Collator::process_dispatch_queue
  td::uint32 dispatch_phase_2_max_total = 150;
  td::uint32 dispatch_phase_3_max_total = 150;
  td::uint32 dispatch_phase_2_max_per_initiator = 20;
  td::optional<td::uint32> dispatch_phase_3_max_per_initiator;  // Default - depends on out msg queue size

  // Don't defer messages from these accounts
  std::set<std::pair<WorkchainId, StdSmcAddress>> whitelist;
  // Prioritize these accounts on each phase of process_dispatch_queue
  std::set<std::pair<WorkchainId, StdSmcAddress>> prioritylist;

  // Always enable full_collated_data
  bool force_full_collated_data = false;
  // Ignore collated data size limits from block limits and catchain config
  bool ignore_collated_data_limits = false;
};

struct CollatorsList : public td::CntObject {
  enum SelectMode { mode_random, mode_ordered, mode_round_robin };
  struct Shard {
    ShardIdFull shard_id;
    SelectMode select_mode = mode_random;
    std::vector<adnl::AdnlNodeIdShort> collators;
    bool self_collate = false;
  };
  std::vector<Shard> shards;
  bool self_collate = false;

  td::Status unpack(const tos_api::engine_validator_collatorsList& obj);
  static CollatorsList default_list();
};

struct ShardBlockVerifierConfig : public td::CntObject {
  struct Shard {
    ShardIdFull shard_id;
    std::vector<adnl::AdnlNodeIdShort> trusted_nodes;
    td::uint32 required_confirms;
  };
  std::vector<Shard> shards;

  td::Status unpack(const tos_api::engine_validator_shardBlockVerifierConfig& obj);
};

struct NoncriticalParamsOverride {
  ShardIdFull shard;
  td::uint32 from_seqno = 0;
  td::uint32 to_seqno = 0;

  struct Params {
#define DEFINE_UINT32_FIELD(_, name, value) std::optional<td::uint32> name;
#define DEFINE_DOUBLE_FIELD(_, name, value) std::optional<double> name;
#define DEFINE_DURATION_FIELD(_, name, value) std::optional<std::chrono::milliseconds> name;
    ENUMERATE_NONCRITICAL_PARAMS(DEFINE_UINT32_FIELD, DEFINE_DOUBLE_FIELD, DEFINE_DURATION_FIELD)
#undef DEFINE_UINT32_FIELD
#undef DEFINE_DOUBLE_FIELD
#undef DEFINE_DURATION_FIELD
  };

  Params params;

  NewConsensusConfig::NoncriticalParams apply(const NewConsensusConfig::NoncriticalParams& base) const {
    auto result = base;
#define APPLY_FIELD(_, name, value) \
  if (params.name.has_value()) {    \
    result.name = *params.name;     \
  }
    ENUMERATE_NONCRITICAL_PARAMS(APPLY_FIELD, APPLY_FIELD, APPLY_FIELD)
#undef APPLY_FIELD
    return result;
  }
};

struct ExtMessagePoolOptions : public td::CntObject {
  size_t max_mempool_messages = 999999;
  // Total checkers = num_regular_checkers + num_priority_checkers
  size_t num_regular_checkers = 24, num_priority_checkers = 0;
  // Absolute bound on queued admission requests; the effective bound is adaptive
  // (max_admission_waiters() targets MAX_ADMISSION_QUEUE_DELAY of estimated wait).
  size_t max_admission_waiters = 50000;
  size_t max_ext_msg_per_addr = 10 * 3;
  double max_ext_msg_per_addr_time_window = 10.0;

  int local_ls_message_priority = 0;

  static td::Result<td::Ref<ExtMessagePoolOptions>> unpack(const tos_api::engine_validator_extMessagePoolConfig& f);
};

struct ValidatorManagerOptions : public td::CntObject {
 public:
  // Archive slices each keep a RocksDB instance and one or more package files
  // open.  An unlimited default makes both descriptors and RocksDB memory grow
  // with chain height on long-running validators.  The default has to hold
  // several full slices (about 400 files each with one workchain shard);
  // below that, reads of older slices reopen them again and again.
  static constexpr size_t default_max_open_archive_files() {
    return 4096;
  }
  // A shard archive download that fails during a network archive import is
  // retried for that shard prefix only, up to this many times, before the
  // import returns to the manager (which restarts it from the coherent frontier).
  static constexpr td::uint32 default_archive_shard_retries() {
    return 3;
  }
  // Upper bound for the retry budget; keeps a misconfiguration from turning the
  // bounded retry into an unbounded loop.
  static constexpr td::uint32 max_archive_shard_retries() {
    return 16;
  }

  virtual BlockIdExt zero_block_id() const = 0;
  virtual BlockIdExt init_block_id() const = 0;
  virtual bool need_monitor(ShardIdFull shard, const td::Ref<MasterchainState>& state) const = 0;
  virtual bool allow_blockchain_init() const = 0;
  virtual double sync_blocks_before() const = 0;
  virtual double block_ttl() const = 0;
  virtual double state_ttl() const = 0;
  virtual td::optional<ExtMessageWorkProfile> get_ext_message_work_profile() const = 0;
  virtual double archive_ttl() const = 0;
  virtual double key_proof_ttl() const = 0;
  virtual bool initial_sync_disabled() const = 0;
  virtual bool is_hardfork(BlockIdExt block_id) const = 0;
  virtual td::uint32 get_vertical_seqno(BlockSeqno seqno) const = 0;
  virtual td::uint32 get_maximal_vertical_seqno() const = 0;
  virtual td::uint32 get_last_fork_masterchain_seqno() const = 0;
  virtual std::vector<BlockIdExt> get_hardforks() const = 0;
  virtual td::uint32 key_block_utime_step() const {
    return 86400;
  }
  virtual bool check_unsafe_resync_allowed(CatchainSeqno seqno) const = 0;
  virtual td::uint32 check_unsafe_catchain_rotate(BlockSeqno seqno, CatchainSeqno cc_seqno) const = 0;
  virtual bool need_db_truncate() const = 0;
  virtual BlockSeqno get_truncate_seqno() const = 0;
  virtual BlockSeqno sync_upto() const = 0;
  virtual std::string get_session_logs_file() const = 0;
  virtual td::uint32 get_celldb_compress_depth() const = 0;
  virtual bool get_celldb_in_memory() const = 0;
  virtual bool get_celldb_v2() const = 0;
  virtual size_t get_max_open_archive_files() const = 0;
  virtual td::uint32 get_archive_shard_retries() const = 0;
  virtual td::uint32 get_archive_prefetch() const = 0;
  // Whether a private or otherwise reserved address in the validator registry counts as registered.
  virtual bool get_registry_allow_private() const = 0;
  virtual double get_archive_preload_period() const = 0;
  virtual bool get_disable_rocksdb_stats() const = 0;
  // Deletion of retired validator consensus-DB directories. Default TRUE: every
  // validator-set session leaves a RocksDB directory under <db>/consensus/, and without
  // this a validator's disk grows without bound. A directory is deleted only when its
  // durable cleanup record passes the four-condition gate against the durable GC
  // snapshot (retirement checkpoint is an ancestor of the GC block, the session is
  // obsolete on-chain, not live or recreatable, and its actor has closed the DB).
  // validator-engine --disable-validator-consensus-cleanup turns it off; records keep
  // accumulating and are reclaimed once it is enabled again.
  virtual bool get_validator_consensus_cleanup_enabled() const = 0;
  // TEST-ONLY FAULT INJECTION (crash boundary), default false. When armed, the
  // manager exits abruptly after the worker has confirmed the consensus directory removed
  // but before the durable cleanup record is erased -- reproducing, through the real
  // dispatch path, the {directory gone, record present} state a crash leaves at that
  // instant. A normal build/deploy never sets this; it exists only so a restart can be
  // shown to reconcile that mid-flight state.
  virtual bool get_test_crash_cleanup_before_erase() const = 0;
  virtual bool nonfinal_ls_queries_enabled() const = 0;
  virtual double get_secondary_catch_up_interval() const = 0;
  virtual void set_secondary_catch_up_interval(double value) = 0;
  virtual td::optional<std::string> get_secondary_working_dir() const = 0;
  virtual void set_secondary_working_dir(td::optional<std::string> value) = 0;
  virtual td::optional<td::uint64> get_celldb_cache_size() const = 0;
  virtual bool get_celldb_direct_io() const = 0;
  virtual bool get_celldb_preload_all() const = 0;
  virtual bool get_celldb_disable_bloom_filter() const = 0;
  virtual bool get_unsynced_liteserver() const = 0;
  virtual td::optional<double> get_catchain_max_block_delay() const = 0;
  virtual td::optional<double> get_catchain_max_block_delay_slow() const = 0;
  virtual bool get_state_serializer_enabled() const = 0;
  // Test-only scheduling override. The manager refuses it unless the loaded chain's
  // global id is 3; production keeps the normal randomized serialization delay.
  virtual bool get_test_state_serializer_no_delay() const = 0;
  virtual td::Ref<CollatorOptions> get_collator_options() const = 0;
  virtual bool get_parallel_validation() const = 0;
  virtual double get_catchain_broadcast_speed_multiplier() const = 0;
  virtual bool get_permanent_celldb() const = 0;
  virtual td::Ref<CollatorsList> get_collators_list() const = 0;
  virtual bool check_collator_node_whitelist(adnl::AdnlNodeIdShort id) const = 0;
  virtual td::Ref<ShardBlockVerifierConfig> get_shard_block_verifier_config() const = 0;
  virtual std::string get_db_event_fifo_path() const = 0;
  virtual NewConsensusConfig::NoncriticalParams get_noncritical_params(
      ShardIdFull shard, td::uint32 cc_seqno, const NewConsensusConfig::NoncriticalParams& config) const = 0;
  virtual td::Ref<ExtMessagePoolOptions> get_ext_message_pool_options() const = 0;

  virtual void set_zero_block_id(BlockIdExt block_id) = 0;
  virtual void set_init_block_id(BlockIdExt block_id) = 0;
  virtual void set_shard_check_function(std::function<bool(ShardIdFull, BlockSeqno)> check_shard) = 0;
  virtual void set_allow_blockchain_init(bool value) = 0;
  virtual void set_sync_blocks_before(double value) = 0;
  virtual void set_block_ttl(double value) = 0;
  virtual void set_state_ttl(double value) = 0;
  virtual td::Status set_ext_message_work_profile(ExtMessageWorkProfile profile) = 0;
  virtual void set_archive_ttl(double value) = 0;
  virtual void set_key_proof_ttl(double value) = 0;
  virtual void set_initial_sync_disabled(bool value) = 0;
  virtual void set_hardforks(std::vector<BlockIdExt> hardforks) = 0;
  virtual void add_unsafe_resync_catchain(CatchainSeqno seqno) = 0;
  virtual void add_unsafe_catchain_rotate(BlockSeqno seqno, CatchainSeqno cc_seqno, td::uint32 value) = 0;
  virtual void truncate_db(BlockSeqno seqno) = 0;
  virtual void set_sync_upto(BlockSeqno seqno) = 0;
  virtual void set_session_logs_file(std::string f) = 0;
  virtual void set_celldb_compress_depth(td::uint32 value) = 0;
  virtual void set_max_open_archive_files(size_t value) = 0;
  virtual void set_archive_shard_retries(td::uint32 value) = 0;
  virtual void set_archive_prefetch(td::uint32 value) = 0;
  virtual void set_registry_allow_private(bool value) = 0;
  virtual void set_archive_preload_period(double value) = 0;
  virtual void set_disable_rocksdb_stats(bool value) = 0;
  virtual void set_validator_consensus_cleanup_enabled(bool value) = 0;
  virtual void set_test_crash_cleanup_before_erase(bool value) = 0;
  virtual void set_nonfinal_ls_queries_enabled(bool value) = 0;
  virtual void set_celldb_cache_size(td::uint64 value) = 0;
  virtual td::optional<td::uint64> get_celldb_cache_min_size() const = 0;
  virtual void set_celldb_cache_min_size(td::uint64 value) = 0;
  virtual td::uint64 get_celldb_cell_cache_max_size() const = 0;
  virtual void set_celldb_cell_cache_max_size(td::uint64 value) = 0;
  virtual void set_celldb_direct_io(bool value) = 0;
  virtual void set_celldb_preload_all(bool value) = 0;
  virtual void set_celldb_in_memory(bool value) = 0;
  virtual void set_celldb_v2(bool value) = 0;
  virtual void set_celldb_disable_bloom_filter(bool value) = 0;
  virtual void set_unsynced_liteserver(bool value) = 0;
  virtual void set_catchain_max_block_delay(double value) = 0;
  virtual void set_catchain_max_block_delay_slow(double value) = 0;
  virtual void set_state_serializer_enabled(bool value) = 0;
  virtual void set_test_state_serializer_no_delay(bool value) = 0;
  virtual void set_collator_options(td::Ref<CollatorOptions> value) = 0;
  virtual void set_catchain_broadcast_speed_multiplier(double value) = 0;
  virtual void set_permanent_celldb(bool value) = 0;
  virtual void set_collators_list(td::Ref<CollatorsList> list) = 0;
  virtual void set_collator_node_whitelisted_validator(adnl::AdnlNodeIdShort id, bool add) = 0;
  virtual void set_collator_node_whitelist_enabled(bool enabled) = 0;
  virtual void set_shard_block_verifier_config(td::Ref<ShardBlockVerifierConfig> config) = 0;
  virtual void set_parallel_validation(bool value) = 0;
  virtual void set_db_event_fifo_path(std::string value) = 0;
  virtual void set_noncritical_params_overrides(std::vector<NoncriticalParamsOverride> value) = 0;
  virtual void set_ext_message_pool_options(td::Ref<ExtMessagePoolOptions> value) = 0;

  static td::Ref<ValidatorManagerOptions> create(BlockIdExt zero_block_id, BlockIdExt init_block_id,
                                                 bool allow_blockchain_init = false, double sync_blocks_before = 3600,
                                                 double block_ttl = 86400, double state_ttl = 86400,
                                                 double archive_ttl = 86400 * 7, double key_proof_ttl = 86400 * 3650,
                                                 bool initial_sync_disabled = false);
};

// A self-consistent snapshot of a node's masterchain consensus view, assembled in one
// actor turn by ValidatorManagerInterface::get_node_consensus_status so that the applied and
// served points cannot be read at different instants (which could otherwise show a negative
// applied-minus-served gap that never existed). Membership is computed from the node's
// CURRENT local validator keys, not a startup copy. is_validator is meaningful only when
// has_local_validator_keys is true; it reports configured-identity set membership and does
// NOT prove the node is actively signing / participating in consensus.
struct NodeConsensusStatus {
  BlockIdExt applied_block_id;
  UnixTime unix_time{0};
  bool have_served{false};
  BlockIdExt served_block_id;
  BlockIdExt last_key_block_id;
  CatchainSeqno masterchain_cc_seqno{0};
  bool have_validator_set{false};
  CatchainSeqno validator_set_catchain_seqno{0};
  td::uint32 validator_set_hash{0};
  td::uint64 validator_set_total_weight{0};
  td::uint32 validator_set_count{0};
  bool has_local_validator_keys{false};
  bool is_validator{false};
};

class ValidatorManagerInterface : public td::actor::Actor, public metrics::AsyncCollector {
 public:
  void collect(metrics::MetricsPromise promise) override {
    promise.set_error(td::Status::Error("validator metrics unavailable"));
  }

  // The validator registry as the newest masterchain state that was read shows it.
  virtual void get_registry_snapshot(td::Promise<std::shared_ptr<const RegistrySnapshot>> promise) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "this node does not read the validator registry"));
  }
  // The same with what it says about this node.
  virtual void get_registry_report(td::Promise<RegistryReport> promise) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "this node does not read the validator registry"));
  }
  // What the node knows about itself, to compare with the registry.
  virtual void set_registry_local(RegistryLocal local) {
  }

  class Callback {
   public:
    virtual ~Callback() = default;

    virtual void initial_read_complete(BlockHandle top_masterchain_blocks) {
    }
    virtual void on_new_masterchain_block(td::Ref<tos::validator::MasterchainState> state,
                                          std::set<ShardIdFull> shards_to_monitor) {
    }

    virtual void send_ihr_message(AccountIdPrefixFull dst, td::BufferSlice data) {
    }
    virtual void send_ext_message(AccountIdPrefixFull dst, td::BufferSlice data) {
    }
    virtual void send_shard_block_info(BlockIdExt block_id, CatchainSeqno cc_seqno, td::BufferSlice data) {
    }
    virtual void send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                                      td::BufferSlice data, int mode) {
    }
    virtual void relay_verified_finality(const BlockFinalityBroadcast& finality, BroadcastSource source) {
    }
    virtual void send_block_finality_broadcast(BlockFinalityBroadcast finality, int mode) {
    }
    virtual void send_out_msg_queue_proof_broadcast(td::Ref<OutMsgQueueProofBroadcast> broadcats) {
    }
    virtual void download_block(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                td::Promise<ReceivedBlock> promise) {
    }
    virtual void download_zero_state(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                     td::Promise<fullnode::DownloadedPersistentState> promise) {
    }
    virtual void download_persistent_state(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                           PersistentStateType type, td::uint32 priority, td::Timestamp timeout,
                                           td::Promise<fullnode::DownloadedPersistentState> promise) {
    }
    virtual void download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                      td::Promise<td::BufferSlice> promise) {
    }
    virtual void download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                           td::Promise<td::BufferSlice> promise) {
    }
    virtual void get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout,
                                     td::Promise<std::vector<BlockIdExt>> promise) {
    }
    virtual void download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                                  td::Timestamp timeout, td::uint32 window, bool speculative,
                                  td::Promise<std::string> promise) {
    }
    // One startup catch-up discovery round: probe distinct masterchain peers for a
    // verified successor of the exact block `prev`, within `deadline` and at most
    // `probe_budget` probes.
    virtual void probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                              td::Promise<startup_catchup::RoundResult> promise) {
      promise.set_error(td::Status::Error(ErrorCode::notready, "successor probing is not supported"));
    }
    virtual void download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                              block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                              td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) {
    }
    virtual void new_key_block(BlockHandle handle) {
    }
    // The full node's reading of the node build records it holds, at its
    // clock. The node's own view, for a read interface; nothing acts on it.
    virtual void get_node_build_records(td::Promise<nodeinfo::CacheReading> promise) {
      promise.set_error(td::Status::Error(ErrorCode::notready, "node build records are not served"));
    }
  };

  virtual ~ValidatorManagerInterface() = default;
  virtual void install_callback(std::unique_ptr<Callback> new_callback, td::Promise<td::Unit> promise) = 0;
  virtual void add_permanent_key(PublicKeyHash key, td::Promise<td::Unit> promise) = 0;
  virtual void add_temp_key(PublicKeyHash key, td::Promise<td::Unit> promise) = 0;
  // Post-quantum consensus custody: which validator identity this node holds consensus
  // keys for, and which keys. Consensus membership follows this, not the Ed25519 keys
  // above, which serve network and operator duties only. Several keys may be held for
  // one validator during a rotation, each with its validity window (valid_from: the
  // first election date it may sign a stake for; expire_at: when it stops being used,
  // 0 for never); a group signs with the one its validator set records.
  virtual void add_pq_consensus_key(tos::ValidatorId validator_id,
                                    std::shared_ptr<const tos::pq::ValidatorPQKeyStore> store, td::uint32 valid_from,
                                    td::uint32 expire_at, td::Promise<td::Unit> promise) = 0;
  // Stops custodying one key. Refuses (and changes nothing) when it is not held.
  virtual void del_pq_consensus_key(tos::ValidatorId validator_id, tos::ConsensusKeyId key_id,
                                    td::Promise<td::Unit> promise) = 0;
  virtual void del_permanent_key(PublicKeyHash key, td::Promise<td::Unit> promise) = 0;
  virtual void del_temp_key(PublicKeyHash key, td::Promise<td::Unit> promise) = 0;

  virtual void validate_block_is_next_proof(BlockIdExt prev_block_id, BlockIdExt next_block_id, td::BufferSlice proof,
                                            td::Promise<td::Unit> promise) = 0;
  // Startup catch-up discovery: verify that `proof` proves `next_block_id` is the
  // successor of the exact block `prev_block_id`, which must still be the local
  // masterchain tip (otherwise the verdict is FrontierMoved and nothing is checked).
  // The verified proof may be stored; the block is neither stored nor applied. The
  // check is not started with less than its own time left before `deadline`.
  virtual void verify_startup_probe_successor(BlockIdExt prev_block_id, BlockIdExt next_block_id, td::BufferSlice proof,
                                              td::Timestamp deadline,
                                              td::Promise<startup_catchup::SuccessorVerdict> promise) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "startup successor verification is not supported"));
  }
  virtual void validate_block_proof(BlockIdExt block_id, td::BufferSlice proof, td::Promise<td::Unit> promise) = 0;
  virtual void validate_block_proof_link(BlockIdExt block_id, td::BufferSlice proof, td::Promise<td::Unit> promise) = 0;
  virtual void validate_block_proof_rel(BlockIdExt block_id, BlockIdExt rel_block_id, td::BufferSlice proof,
                                        td::Promise<td::Unit> promise) = 0;
  virtual void validate_block(ReceivedBlock block, td::Promise<BlockHandle> promise) = 0;
  virtual void new_block_broadcast(BlockBroadcast broadcast, bool signatures_checked, BroadcastSource source,
                                   td::Promise<td::Unit> promise) = 0;
  virtual void validate_block_broadcast_signatures(BlockBroadcast broadcast, td::Promise<td::Unit> promise) = 0;

  //virtual void create_validate_block(BlockId block, td::BufferSlice data, td::Promise<Block> promise) = 0;
  virtual void sync_complete(td::Promise<td::Unit> promise) = 0;

  virtual void get_top_masterchain_state(td::Promise<td::Ref<MasterchainState>> promise) = 0;
  virtual void get_top_masterchain_block(td::Promise<BlockIdExt> promise) = 0;
  virtual void get_top_masterchain_state_block(
      td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) = 0;
  virtual void get_last_liteserver_state_block(
      td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) = 0;
  virtual void get_shard_client_state_block(td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) = 0;
  // Single-turn consistent snapshot of this node's masterchain consensus view (read-only,
  // for the getNodeConsensusStatus admin RPC). Assembling applied + served + key block +
  // validator-set + live-key membership in one message handling avoids the cross-read
  // inconsistencies of composing several separate queries.
  virtual void get_node_consensus_status(td::Promise<NodeConsensusStatus> promise) = 0;

  virtual void get_block_data(BlockHandle handle, td::Promise<td::BufferSlice> promise) = 0;
  virtual void check_zero_state_exists(BlockIdExt block_id, td::Promise<bool> promise) = 0;
  virtual void get_zero_state(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_persistent_state_size(BlockIdExt block_id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                         td::Promise<td::uint64> promise) = 0;
  virtual void get_persistent_state(BlockIdExt block_id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                    td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_persistent_state_slice(BlockIdExt block_id, BlockIdExt masterchain_block_id,
                                          PersistentStateType type, td::int64 offset, td::int64 max_length,
                                          td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_previous_persistent_state_files(
      BlockSeqno cur_mc_seqno, td::Promise<std::vector<std::pair<std::string, ShardIdFull>>> promise) = 0;
  virtual void get_block_proof(BlockHandle handle, td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_block_proof_link(BlockHandle handle, td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_block_handle(BlockIdExt block_id, bool force, td::Promise<BlockHandle> promise) = 0;
  virtual void get_key_block_proof(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_key_block_proof_link(BlockIdExt block_id, td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_next_key_blocks(BlockIdExt block_id, td::uint32 cnt,
                                   td::Promise<std::vector<BlockIdExt>> promise) = 0;
  virtual void get_next_block(BlockIdExt block_id, td::Promise<BlockHandle> promise) = 0;
  virtual void write_handle(BlockHandle handle, td::Promise<td::Unit> promise) = 0;

  // `source_peer` (when set) is the ADNL pubkey hash of the upstream
  // peer that broadcast this message. Locally-originated submissions
  // pass an empty optional.
  virtual td::actor::Task<> new_external_message_broadcast(td::BufferSlice data, int priority,
                                                           td::optional<PublicKeyHash> source_peer = {}) = 0;
  virtual td::actor::Task<> new_external_message_query(td::BufferSlice data,
                                                       td::optional<PublicKeyHash> source_peer = {}) {
    co_return td::Status::Error("not implemented");
  }
  virtual void new_ihr_message(td::BufferSlice data) = 0;
  virtual void new_shard_block_description_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                                     td::BufferSlice data) = 0;
  virtual td::actor::Task<> new_block_candidate_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                                          td::BufferSlice data, BroadcastSource source) {
    co_return td::Unit{};
  }
  virtual td::actor::Task<> new_block_finality_broadcast(BlockFinalityBroadcast finality, BroadcastSource source,
                                                         td::optional<PublicKeyHash> source_peer = {}) {
    co_return td::Unit{};
  }

  virtual void add_ext_server_id(adnl::AdnlNodeIdShort id) = 0;
  virtual void add_ext_server_port(td::uint16 port) = 0;

  virtual void get_download_token(size_t download_size, td::uint32 priority, td::Timestamp timeout,
                                  td::Promise<std::unique_ptr<ActionToken>> promise) = 0;

  virtual void get_block_data_from_db(ConstBlockHandle handle, td::Promise<td::Ref<BlockData>> promise) = 0;
  virtual void get_block_data_from_db_short(BlockIdExt block_id, td::Promise<td::Ref<BlockData>> promise) = 0;
  virtual void get_block_candidate_from_db(ValidatorId source, BlockIdExt id, FileHash collated_data_file_hash,
                                           td::Promise<BlockCandidate> promise) = 0;
  virtual void get_candidate_data_by_block_id_from_db(BlockIdExt id, td::Promise<td::BufferSlice> promise) = 0;
  virtual void get_shard_state_from_db(ConstBlockHandle handle, td::Promise<td::Ref<ShardState>> promise) = 0;
  virtual void get_shard_state_from_db_short(BlockIdExt block_id, td::Promise<td::Ref<ShardState>> promise) = 0;
  virtual void get_block_proof_from_db(ConstBlockHandle handle, td::Promise<td::Ref<Proof>> promise) = 0;
  virtual void get_block_proof_from_db_short(BlockIdExt id, td::Promise<td::Ref<Proof>> promise) = 0;
  virtual void get_block_proof_link_from_db(ConstBlockHandle handle, td::Promise<td::Ref<ProofLink>> promise) = 0;
  virtual void get_block_proof_link_from_db_short(BlockIdExt id, td::Promise<td::Ref<ProofLink>> promise) = 0;

  virtual void get_block_by_lt_from_db(AccountIdPrefixFull account, LogicalTime lt,
                                       td::Promise<ConstBlockHandle> promise) = 0;
  virtual void get_block_by_unix_time_from_db(AccountIdPrefixFull account, UnixTime ts,
                                              td::Promise<ConstBlockHandle> promise) = 0;
  virtual void get_block_by_seqno_from_db(AccountIdPrefixFull account, BlockSeqno seqno,
                                          td::Promise<ConstBlockHandle> promise) = 0;

  virtual void wait_block_state(BlockHandle handle, td::uint32 priority, td::Timestamp timeout, bool wait_store,
                                td::Promise<td::Ref<ShardState>> promise) = 0;
  virtual void wait_block_state_short(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout, bool wait_store,
                                      td::Promise<td::Ref<ShardState>> promise) = 0;
  virtual void wait_block_state_merge(BlockIdExt left_id, BlockIdExt right_id, td::uint32 priority,
                                      td::Timestamp timeout, td::Promise<td::Ref<ShardState>> promise) = 0;
  virtual void wait_state_by_prev_blocks(BlockIdExt block_id, std::vector<BlockIdExt> prev_blocks,
                                         td::Promise<td::Ref<ShardState>> promise) = 0;

  virtual void wait_neighbor_msg_queue_proofs(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                              td::Timestamp timeout,
                                              td::Promise<std::map<BlockIdExt, td::Ref<OutMsgQueueProof>>> promise) = 0;

  virtual void get_archive_id(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix,
                              td::Promise<td::uint64> promise) = 0;
  virtual void get_archive_slice(td::uint64 archive_id, td::uint64 offset, td::uint32 limit,
                                 td::Promise<td::BufferSlice> promise) = 0;

  virtual void run_ext_query(adnl::AdnlNodeIdShort source, td::BufferSlice data,
                             td::Promise<td::BufferSlice> promise) = 0;
  virtual void prepare_stats(td::Promise<std::vector<std::pair<std::string, std::string>>> promise) = 0;
  virtual void prepare_actor_stats(td::Promise<std::string> promise) = 0;

  virtual void prepare_perf_timer_stats(td::Promise<std::vector<PerfTimerStats>> promise) = 0;
  virtual void add_perf_timer_stat(std::string name, double duration) = 0;
  virtual void get_out_msg_queue_size(BlockIdExt block_id, td::Promise<td::uint64> promise) = 0;

  virtual void update_options(td::Ref<ValidatorManagerOptions> opts) = 0;

  virtual void register_stats_provider(
      td::uint64 idx, std::string prefix,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)> callback) {
  }
  virtual void unregister_stats_provider(td::uint64 idx) {
  }

  virtual void add_collator(adnl::AdnlNodeIdShort id, ShardIdFull shard) = 0;
  virtual void del_collator(adnl::AdnlNodeIdShort id, ShardIdFull shard) = 0;

  virtual void add_out_msg_queue_proof(ShardIdFull dst_shard, td::Ref<OutMsgQueueProof> proof) {
    LOG(ERROR) << "Unimplemented add_out_msg_queu_proof - ignore broadcast";
  }

  virtual void get_collation_manager_stats(
      td::Promise<tl_object_ptr<tos_api::engine_validator_collationManagerStats>> promise) = 0;

  virtual void add_shard_block_retainer(adnl::AdnlNodeIdShort id) {
    LOG(ERROR) << "Unimplemented add_shard_block_retainer";
  }
};

}  // namespace validator

}  // namespace tos
