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

#include "validator/validator.h"

namespace tos {

namespace validator {

struct ValidatorManagerOptionsImpl : public ValidatorManagerOptions {
 public:
  BlockIdExt zero_block_id() const override {
    return zero_block_id_;
  }
  BlockIdExt init_block_id() const override {
    return init_block_id_;
  }
  bool need_monitor(ShardIdFull shard, const td::Ref<MasterchainState>& state) const override {
    td::uint32 min_split = state->monitor_min_split_depth(shard.workchain);
    return check_shard_((td::uint32)shard.pfx_len() <= min_split ? shard : shard_prefix(shard, min_split),
                        state->get_seqno());
  }
  bool allow_blockchain_init() const override {
    return allow_blockchain_init_;
  }
  double sync_blocks_before() const override {
    return sync_blocks_before_;
  }
  double block_ttl() const override {
    return block_ttl_;
  }
  double state_ttl() const override {
    return state_ttl_;
  }
  td::optional<ExtMessageWorkProfile> get_ext_message_work_profile() const override {
    return ext_message_work_profile_;
  }
  td::Status set_ext_message_work_profile(ExtMessageWorkProfile profile) override {
    TRY_STATUS(profile.validate());
    ext_message_work_profile_ = std::move(profile);
    return td::Status::OK();
  }
  double archive_ttl() const override {
    return archive_ttl_;
  }
  double key_proof_ttl() const override {
    return key_proof_ttl_;
  }
  bool initial_sync_disabled() const override {
    return initial_sync_disabled_;
  }
  bool is_hardfork(BlockIdExt block_id) const override {
    if (!block_id.is_valid()) {
      return false;
    }
    for (size_t i = 0; i < hardforks_.size(); i++) {
      if (block_id == hardforks_[i]) {
        return (i == hardforks_.size() - 1) || block_id.seqno() < hardforks_[i + 1].seqno();
      }
    }
    return false;
  }
  td::uint32 get_vertical_seqno(BlockSeqno seqno) const override {
    size_t best = 0;
    for (size_t i = 0; i < hardforks_.size(); i++) {
      if (seqno >= hardforks_[i].seqno()) {
        best = i + 1;
      }
    }
    return static_cast<td::uint32>(best);
  }
  td::uint32 get_maximal_vertical_seqno() const override {
    return td::narrow_cast<td::uint32>(hardforks_.size());
  }
  td::uint32 get_last_fork_masterchain_seqno() const override {
    return hardforks_.size() ? hardforks_.rbegin()->seqno() : 0;
  }
  std::vector<BlockIdExt> get_hardforks() const override {
    return hardforks_;
  }
  bool check_unsafe_resync_allowed(CatchainSeqno seqno) const override {
    return unsafe_catchains_.count(seqno) > 0;
  }
  td::uint32 check_unsafe_catchain_rotate(BlockSeqno seqno, CatchainSeqno cc_seqno) const override {
    auto it = unsafe_catchain_rotates_.find(cc_seqno);
    if (it == unsafe_catchain_rotates_.end()) {
      return 0;
    } else {
      return it->second.first <= seqno ? it->second.second : 0;
    }
  }
  bool need_db_truncate() const override {
    return truncate_ > 0;
  }
  BlockSeqno get_truncate_seqno() const override {
    return truncate_;
  }
  BlockSeqno sync_upto() const override {
    return sync_upto_;
  }
  std::string get_session_logs_file() const override {
    return session_logs_file_;
  }
  td::uint32 get_celldb_compress_depth() const override {
    return celldb_compress_depth_;
  }
  size_t get_max_open_archive_files() const override {
    return max_open_archive_files_;
  }
  td::uint32 get_archive_shard_retries() const override {
    return archive_shard_retries_;
  }
  td::uint32 get_archive_prefetch() const override {
    return archive_prefetch_;
  }
  bool get_registry_allow_private() const override {
    return registry_allow_private_;
  }
  double get_archive_preload_period() const override {
    return archive_preload_period_;
  }
  bool get_disable_rocksdb_stats() const override {
    return disable_rocksdb_stats_;
  }
  bool get_validator_consensus_cleanup_enabled() const override {
    return validator_consensus_cleanup_enabled_;
  }
  bool get_test_crash_cleanup_before_erase() const override {
    return test_crash_cleanup_before_erase_;
  }
  bool nonfinal_ls_queries_enabled() const override {
    return nonfinal_ls_queries_enabled_;
  }
  td::optional<std::string> get_secondary_working_dir() const override {
    return secondary_working_dir_;
  }
  double get_secondary_catch_up_interval() const override {
    return secondary_catch_up_interval_;
  }
  td::optional<td::uint64> get_celldb_cache_size() const override {
    return celldb_cache_size_;
  }
  td::optional<td::uint64> get_celldb_cache_min_size() const override {
    return celldb_cache_min_size_;
  }
  bool get_celldb_direct_io() const override {
    return celldb_direct_io_;
  }
  bool get_celldb_preload_all() const override {
    return celldb_preload_all_;
  }
  bool get_celldb_in_memory() const override {
    return celldb_in_memory_;
  }
  bool get_celldb_v2() const override {
    return celldb_v2_;
  }
  bool get_celldb_disable_bloom_filter() const override {
    return celldb_disable_bloom_filter_;
  }
  bool get_unsynced_liteserver() const override {
    return unsynced_liteserver_;
  }
  td::optional<double> get_catchain_max_block_delay() const override {
    return catchain_max_block_delay_;
  }
  td::optional<double> get_catchain_max_block_delay_slow() const override {
    return catchain_max_block_delay_slow_;
  }
  bool get_state_serializer_enabled() const override {
    return state_serializer_enabled_;
  }
  bool get_test_state_serializer_no_delay() const override {
    return test_state_serializer_no_delay_;
  }
  td::Ref<CollatorOptions> get_collator_options() const override {
    return collator_options_;
  }
  double get_catchain_broadcast_speed_multiplier() const override {
    return catchain_broadcast_speed_multipliers_;
  }
  bool get_permanent_celldb() const override {
    return permanent_celldb_;
  }
  td::Ref<CollatorsList> get_collators_list() const override {
    return collators_list_;
  }
  bool check_collator_node_whitelist(adnl::AdnlNodeIdShort id) const override {
    return !collator_node_whitelist_enabled_ || collator_node_whitelist_.contains(id);
  }
  td::Ref<ShardBlockVerifierConfig> get_shard_block_verifier_config() const override {
    return shard_block_verifier_config_;
  }
  bool get_parallel_validation() const override {
    return parallel_validation;
  }
  std::string get_db_event_fifo_path() const override {
    return db_event_fifo_path_;
  }
  NewConsensusConfig::NoncriticalParams get_noncritical_params(
      ShardIdFull shard, td::uint32 cc_seqno, const NewConsensusConfig::NoncriticalParams& config) const override {
    for (auto& o : noncritical_params_overrides_) {
      if (cc_seqno >= o.from_seqno && cc_seqno <= o.to_seqno && shard_is_ancestor(o.shard, shard)) {
        return o.apply(config);
      }
    }
    return config;
  }
  td::Ref<ExtMessagePoolOptions> get_ext_message_pool_options() const override {
    return ext_message_pool_options_;
  }

  void set_zero_block_id(BlockIdExt block_id) override {
    zero_block_id_ = block_id;
  }
  void set_init_block_id(BlockIdExt block_id) override {
    init_block_id_ = block_id;
  }
  void set_shard_check_function(std::function<bool(ShardIdFull, BlockSeqno)> check_shard) override {
    check_shard_ = std::move(check_shard);
  }
  void set_allow_blockchain_init(bool value) override {
    allow_blockchain_init_ = value;
  }
  void set_sync_blocks_before(double value) override {
    sync_blocks_before_ = value;
  }
  void set_block_ttl(double value) override {
    block_ttl_ = value;
  }
  void set_state_ttl(double value) override {
    state_ttl_ = value;
  }
  void set_archive_ttl(double value) override {
    archive_ttl_ = value;
  }
  void set_key_proof_ttl(double value) override {
    key_proof_ttl_ = value;
  }
  void set_initial_sync_disabled(bool value) override {
    initial_sync_disabled_ = value;
  }
  void set_hardforks(std::vector<BlockIdExt> vec) override {
    hardforks_ = std::move(vec);
  }
  void add_unsafe_resync_catchain(CatchainSeqno seqno) override {
    unsafe_catchains_.insert(seqno);
  }
  void add_unsafe_catchain_rotate(BlockSeqno seqno, CatchainSeqno cc_seqno, td::uint32 value) override {
    VLOG(INFO) << "Add unsafe catchain rotation: Master block seqno " << seqno << " Catchain seqno " << cc_seqno
               << " New value " << value;
    unsafe_catchain_rotates_[cc_seqno] = std::make_pair(seqno, value);
  }
  void truncate_db(BlockSeqno seqno) override {
    truncate_ = seqno;
  }
  void set_sync_upto(BlockSeqno seqno) override {
    sync_upto_ = seqno;
  }
  void set_session_logs_file(std::string f) override {
    session_logs_file_ = std::move(f);
  }
  void set_celldb_compress_depth(td::uint32 value) override {
    celldb_compress_depth_ = value;
  }
  void set_max_open_archive_files(size_t value) override {
    max_open_archive_files_ = value;
  }
  void set_archive_shard_retries(td::uint32 value) override {
    archive_shard_retries_ = std::min(value, ValidatorManagerOptions::max_archive_shard_retries());
  }
  void set_archive_prefetch(td::uint32 value) override {
    archive_prefetch_ = value;
  }
  void set_registry_allow_private(bool value) override {
    registry_allow_private_ = value;
  }
  void set_archive_preload_period(double value) override {
    archive_preload_period_ = value;
  }
  void set_disable_rocksdb_stats(bool value) override {
    disable_rocksdb_stats_ = value;
  }
  void set_validator_consensus_cleanup_enabled(bool value) override {
    validator_consensus_cleanup_enabled_ = value;
  }
  void set_test_crash_cleanup_before_erase(bool value) override {
    test_crash_cleanup_before_erase_ = value;
  }
  void set_nonfinal_ls_queries_enabled(bool value) override {
    nonfinal_ls_queries_enabled_ = value;
  }
  void set_secondary_working_dir(td::optional<std::string> value) override {
    secondary_working_dir_ = std::move(value);
  }
  void set_secondary_catch_up_interval(double value) override {
    secondary_catch_up_interval_ = value;
  }
  void set_celldb_cache_size(td::uint64 value) override {
    celldb_cache_size_ = value;
  }
  void set_celldb_cache_min_size(td::uint64 value) override {
    celldb_cache_min_size_ = value;
  }
  td::uint64 get_celldb_cell_cache_max_size() const override {
    return celldb_cell_cache_max_size_;
  }
  void set_celldb_cell_cache_max_size(td::uint64 value) override {
    celldb_cell_cache_max_size_ = value;
  }
  void set_celldb_direct_io(bool value) override {
    celldb_direct_io_ = value;
  }
  void set_celldb_preload_all(bool value) override {
    celldb_preload_all_ = value;
  }
  void set_celldb_in_memory(bool value) override {
    celldb_in_memory_ = value;
  }
  void set_celldb_v2(bool value) override {
    celldb_v2_ = value;
  }
  void set_celldb_disable_bloom_filter(bool value) override {
    celldb_disable_bloom_filter_ = value;
  }
  void set_unsynced_liteserver(bool value) override {
    unsynced_liteserver_ = value;
  }
  void set_catchain_max_block_delay(double value) override {
    catchain_max_block_delay_ = value;
  }
  void set_catchain_max_block_delay_slow(double value) override {
    catchain_max_block_delay_slow_ = value;
  }
  void set_state_serializer_enabled(bool value) override {
    state_serializer_enabled_ = value;
  }
  void set_test_state_serializer_no_delay(bool value) override {
    test_state_serializer_no_delay_ = value;
  }
  void set_collator_options(td::Ref<CollatorOptions> value) override {
    collator_options_ = std::move(value);
  }
  void set_catchain_broadcast_speed_multiplier(double value) override {
    catchain_broadcast_speed_multipliers_ = value;
  }
  void set_permanent_celldb(bool value) override {
    permanent_celldb_ = value;
  }
  void set_collators_list(td::Ref<CollatorsList> list) override {
    collators_list_ = std::move(list);
  }
  void set_collator_node_whitelisted_validator(adnl::AdnlNodeIdShort id, bool add) override {
    if (add) {
      collator_node_whitelist_.insert(id);
    } else {
      collator_node_whitelist_.erase(id);
    }
  }
  void set_collator_node_whitelist_enabled(bool enabled) override {
    collator_node_whitelist_enabled_ = enabled;
  }
  void set_shard_block_verifier_config(td::Ref<ShardBlockVerifierConfig> config) override {
    shard_block_verifier_config_ = std::move(config);
  }

  void set_parallel_validation(bool value) override {
    parallel_validation = value;
  }
  void set_db_event_fifo_path(std::string value) override {
    db_event_fifo_path_ = std::move(value);
  }
  void set_noncritical_params_overrides(std::vector<NoncriticalParamsOverride> value) override {
    noncritical_params_overrides_ = std::move(value);
  }
  void set_ext_message_pool_options(td::Ref<ExtMessagePoolOptions> value) override {
    ext_message_pool_options_ = std::move(value);
  }

  ValidatorManagerOptionsImpl* make_copy() const override {
    return new ValidatorManagerOptionsImpl(*this);
  }

  ValidatorManagerOptionsImpl(BlockIdExt zero_block_id, BlockIdExt init_block_id, bool allow_blockchain_init,
                              double sync_blocks_before, double block_ttl, double state_ttl, double archive_ttl,
                              double key_proof_ttl, bool initial_sync_disabled)
      : zero_block_id_(zero_block_id)
      , init_block_id_(init_block_id)
      , allow_blockchain_init_(allow_blockchain_init)
      , sync_blocks_before_(sync_blocks_before)
      , block_ttl_(block_ttl)
      , state_ttl_(state_ttl)
      , archive_ttl_(archive_ttl)
      , key_proof_ttl_(key_proof_ttl)
      , initial_sync_disabled_(initial_sync_disabled) {
  }

 private:
  BlockIdExt zero_block_id_;
  BlockIdExt init_block_id_;
  std::function<bool(ShardIdFull, BlockSeqno)> check_shard_ = [](ShardIdFull, BlockSeqno) { return true; };
  bool allow_blockchain_init_;
  double sync_blocks_before_;
  double block_ttl_;
  double state_ttl_;
  td::optional<ExtMessageWorkProfile> ext_message_work_profile_;
  double archive_ttl_;
  double key_proof_ttl_;
  bool initial_sync_disabled_;
  std::vector<BlockIdExt> hardforks_;
  std::set<CatchainSeqno> unsafe_catchains_;
  std::map<CatchainSeqno, std::pair<BlockSeqno, td::uint32>> unsafe_catchain_rotates_;
  BlockSeqno truncate_{0};
  BlockSeqno sync_upto_{0};
  std::string session_logs_file_;
  td::uint32 celldb_compress_depth_{0};
  size_t max_open_archive_files_ = ValidatorManagerOptions::default_max_open_archive_files();
  td::uint32 archive_shard_retries_ = ValidatorManagerOptions::default_archive_shard_retries();
  td::uint32 archive_prefetch_ = 0;
  bool registry_allow_private_ = false;
  double archive_preload_period_ = 0.0;
  bool disable_rocksdb_stats_;
  // On by default; see ValidatorManagerOptions::get_validator_consensus_cleanup_enabled.
  bool validator_consensus_cleanup_enabled_ = true;
  bool test_crash_cleanup_before_erase_ = false;
  bool nonfinal_ls_queries_enabled_ = false;
  td::optional<std::string> secondary_working_dir_;
  double secondary_catch_up_interval_ = 1.0;
  td::optional<td::uint64> celldb_cache_size_;
  td::optional<td::uint64> celldb_cache_min_size_;
  td::uint64 celldb_cell_cache_max_size_{1000000};
  bool celldb_direct_io_ = false;
  bool celldb_preload_all_ = false;
  bool celldb_in_memory_ = false;
  bool celldb_v2_ = false;
  bool celldb_disable_bloom_filter_ = false;
  bool unsynced_liteserver_ = false;
  td::optional<double> catchain_max_block_delay_, catchain_max_block_delay_slow_;
  bool state_serializer_enabled_ = true;
  bool test_state_serializer_no_delay_ = false;
  td::Ref<CollatorOptions> collator_options_{true};
  double catchain_broadcast_speed_multipliers_;
  bool permanent_celldb_ = false;
  td::Ref<CollatorsList> collators_list_{true, CollatorsList::default_list()};
  std::set<adnl::AdnlNodeIdShort> collator_node_whitelist_;
  bool collator_node_whitelist_enabled_ = false;
  td::Ref<ShardBlockVerifierConfig> shard_block_verifier_config_{true};
  bool parallel_validation = false;
  std::string db_event_fifo_path_;
  std::vector<NoncriticalParamsOverride> noncritical_params_overrides_;
  td::Ref<ExtMessagePoolOptions> ext_message_pool_options_{true};
};

}  // namespace validator

}  // namespace tos
