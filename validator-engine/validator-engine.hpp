/*
    This file is part of TOS Blockchain source code.

    TOS Blockchain is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.

    In addition, as a special exception, the copyright holders give permission
    to link the code of portions of this program with the OpenSSL library.
    You must obey the GNU General Public License in all respects for all
    of the code used other than OpenSSL. If you modify file(s) with this
    exception, you may extend this exception to your version of the file(s),
    but you are not obligated to do so. If you do not wish to do so, delete this
    exception statement from your version. If you delete this exception statement
    from all source files in the program, then also delete it here.

    Copyright 2017-2020 Telegram Systems LLP
    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <set>

#include "adnl/adnl-ext-client.h"
#include "adnl/adnl-node-id.hpp"
#include "adnl/adnl.h"
#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api.hpp"
#include "auto/tl/tos_api_json.h"
#include "crypto/pq/consensus-pq-signer.h"
#include "dht/dht.h"
#include "metrics/prometheus-exporter.h"
#include "quic/quic-sender.h"
#include "td/actor/MultiPromise.h"
#include "td/actor/PromiseFuture.h"
#include "td/utils/port/FileFd.h"
#include "tos/tos-types.h"
#include "validator/full-node-master.h"
#include "validator/full-node-slave-key.h"
#include "validator/full-node.h"
#include "validator/manager.h"
#include "validator/node-consensus-status.h"
#include "validator/validator-transport-authority.h"
#include "validator/validator.h"

#include "control-getter-service.h"
#include "json-rpc-server.h"
#include "overlays.h"
#include "transport-isolation.h"

enum ValidatorEnginePermissions : td::uint32 { vep_default = 1, vep_modify = 2, vep_unsafe = 4 };

using AdnlCategory = td::uint8;

struct Config {
  struct Addr {
    td::IPAddress addr;

    bool operator<(const Addr &with) const {
      return addr < with.addr;
    }
  };
  struct AddrCats {
    td::IPAddress in_addr;
    std::shared_ptr<tos::adnl::AdnlProxy> proxy;
    std::set<AdnlCategory> cats;
    std::set<AdnlCategory> priority_cats;
  };
  struct Validator {
    std::map<tos::PublicKeyHash, tos::UnixTime> temp_keys;
    std::map<tos::PublicKeyHash, tos::UnixTime> adnl_ids;
    tos::UnixTime election_date;
    tos::UnixTime expire_at;
  };
  struct Control {
    tos::PublicKeyHash key;
    std::map<tos::PublicKeyHash, td::uint32> clients;
  };
  struct FullNodeSlave {
    tos::PublicKey key;
    td::IPAddress addr;
  };
  // The post-quantum consensus keys a validator host holds, and the identity it holds them
  // for. The controller root that authorises the stake and its own replacement stays on
  // an operator machine and has no representation here at all.
  //
  // Usually one key. During a consensus key rotation, two (or a few): the key the running
  // validator set lists and the key the controller has been rebound to, each with the
  // window crypto/pq/consensus-key-schedule.h describes.
  struct PqConsensusKey {
    std::string consensus_key_file;
    td::uint32 valid_from = 0;  // first election date it may sign a stake for
    td::uint32 expire_at = 0;   // unix time it stops being used; 0: never
  };
  struct PqConsensus {
    tos::ValidatorId validator_id;
    std::vector<PqConsensusKey> keys;
  };
  struct FastSyncOverlayClient {
    FastSyncOverlayClient() = default;
    FastSyncOverlayClient(tos::adnl::AdnlNodeIdShort id, td::int32 slot) : id(id), slot(slot) {
    }
    tos::adnl::AdnlNodeIdShort id;
    td::int32 slot;
  };

  std::map<tos::PublicKeyHash, td::uint32> keys_refcnt;
  td::uint16 out_port;
  std::map<Addr, AddrCats> addrs;
  std::map<Addr, AddrCats> quic_addrs;
  std::map<tos::PublicKeyHash, AdnlCategory> adnl_ids;
  std::set<tos::PublicKeyHash> dht_ids;
  std::map<tos::PublicKeyHash, Validator> validators;
  std::map<tos::adnl::AdnlNodeIdShort, std::vector<tos::ShardIdFull>> collators;
  bool collator_node_whiltelist_enabled = false;
  std::set<tos::adnl::AdnlNodeIdShort> collator_node_whitelist;
  tos::PublicKeyHash full_node = tos::PublicKeyHash::zero();
  std::vector<FullNodeSlave> full_node_slaves;
  std::map<td::int32, tos::PublicKeyHash> full_node_masters;
  std::map<td::int32, tos::PublicKeyHash> liteservers;
  tos::validator::fullnode::FullNodeConfig full_node_config;
  std::map<td::int32, Control> controls;
  std::set<tos::PublicKeyHash> gc;
  std::vector<tos::ShardIdFull> shards_to_monitor;
  std::vector<FastSyncOverlayClient> fast_sync_overlay_clients;
  std::optional<PqConsensus> pq_consensus;
  tos::tl_object_ptr<tos::tos_api::engine_validator_extMessagePoolConfig> ext_message_pool_config;

  bool state_serializer_enabled = true;
  std::vector<std::pair<tos::adnl::AdnlNodeIdShort, tos::overlay::OverlayMemberCertificate>>
      fast_sync_member_certificates;

  void decref(tos::PublicKeyHash key);
  void incref(tos::PublicKeyHash key) {
    keys_refcnt[key]++;
  }

  td::Result<bool> config_add_network_addr(td::IPAddress in_addr, td::IPAddress out_addr,
                                           std::shared_ptr<tos::adnl::AdnlProxy> proxy, std::vector<AdnlCategory> cats,
                                           std::vector<AdnlCategory> prio_cats);
  td::Result<bool> config_add_quic_addr(td::IPAddress ip, std::vector<AdnlCategory> cats,
                                        std::vector<AdnlCategory> prio_cats);
  td::Result<bool> config_add_adnl_addr(tos::PublicKeyHash addr, AdnlCategory cat);
  td::Result<bool> config_add_dht_node(tos::PublicKeyHash id);
  td::Result<bool> config_add_validator_permanent_key(tos::PublicKeyHash id, tos::UnixTime election_date,
                                                      tos::UnixTime expire_at);
  td::Result<bool> config_add_validator_temp_key(tos::PublicKeyHash perm_key, tos::PublicKeyHash id,
                                                 tos::UnixTime expire_at);
  td::Result<bool> config_add_validator_adnl_id(tos::PublicKeyHash perm_key, tos::PublicKeyHash adnl_id,
                                                tos::UnixTime expire_at);
  td::Result<bool> config_add_collator(tos::adnl::AdnlNodeIdShort addr, tos::ShardIdFull shard);
  td::Result<bool> config_del_collator(tos::adnl::AdnlNodeIdShort addr, tos::ShardIdFull shard);
  td::Result<bool> config_add_full_node_adnl_id(tos::PublicKeyHash id);
  td::Result<bool> config_add_full_node_slave(td::IPAddress addr, tos::PublicKey id);
  td::Result<bool> config_add_full_node_master(td::int32 port, tos::PublicKeyHash id);
  td::Result<bool> config_add_lite_server(tos::PublicKeyHash key, td::int32 port);
  td::Result<bool> config_add_control_interface(tos::PublicKeyHash key, td::int32 port);
  td::Result<bool> config_add_control_process(tos::PublicKeyHash key, td::int32 port, tos::PublicKeyHash id,
                                              td::uint32 permissions);
  td::Result<bool> config_add_shard(tos::ShardIdFull shard);
  td::Result<bool> config_del_shard(tos::ShardIdFull shard);
  td::Result<bool> config_add_gc(tos::PublicKeyHash key);
  td::Result<bool> config_del_network_addr(td::IPAddress addr, std::vector<AdnlCategory> cats,
                                           std::vector<AdnlCategory> prio_cats);
  td::Result<bool> config_del_quic_addr(td::IPAddress ip, std::vector<AdnlCategory> cats,
                                        std::vector<AdnlCategory> prio_cats);
  td::Result<bool> config_del_adnl_addr(tos::PublicKeyHash addr);
  td::Result<bool> config_del_dht_node(tos::PublicKeyHash id);
  td::Result<bool> config_del_validator_permanent_key(tos::PublicKeyHash id);
  td::Result<bool> config_del_validator_temp_key(tos::PublicKeyHash perm_id, tos::PublicKeyHash id);
  td::Result<bool> config_del_validator_adnl_id(tos::PublicKeyHash perm_id, tos::PublicKeyHash adnl_id);
  td::Result<bool> config_del_full_node_adnl_id();
  td::Result<bool> config_del_lite_server(td::int32 port);
  td::Result<bool> config_del_control_interface(td::int32 port);
  td::Result<bool> config_del_control_process(td::int32 port, tos::PublicKeyHash id);
  td::Result<bool> config_del_gc(tos::PublicKeyHash key);

  tos::tl_object_ptr<tos::tos_api::engine_validator_config> tl() const;

  Config();
  Config(tos::tos_api::engine_validator_config config);
};

class ValidatorEngine : public td::actor::Actor {
 private:
  td::actor::ActorOwn<tos::keyring::Keyring> keyring_;
  td::actor::ActorOwn<tos::adnl::AdnlNetworkManager> adnl_network_manager_;
  td::actor::ActorOwn<tos::adnl::Adnl> adnl_;
  td::actor::ActorOwn<tos::quic::QuicSender> quic_;
  std::map<tos::PublicKeyHash, td::actor::ActorOwn<tos::dht::Dht>> dht_nodes_;
  tos::PublicKeyHash default_dht_node_ = tos::PublicKeyHash::zero();
  tos::NodeTransportParts transport_parts_;
  tos::TransportIsolationSwitch transport_isolation_{transport_parts_};
  void transport_part_confirmed(tos::TransportParts::Part part, td::uint64 generation);
  td::actor::ActorOwn<tos::overlay::Overlays> overlay_manager_;
  td::actor::ActorOwn<tos::validator::ValidatorManagerInterface> validator_manager_;
  td::actor::ActorOwn<tos::control_getter::Service> control_getters_;
  td::actor::ActorOwn<tos::adnl::AdnlExtClient> full_node_client_;
  // The full-node ADNL key a slave signs in to its masters with; loaded and
  // checked at startup, before anything else starts.
  tos::PrivateKey full_node_slave_key_;
  td::actor::ActorOwn<tos::validator::fullnode::FullNode> full_node_;
  tos::adnl::AdnlNodeIdShort full_node_id_ = tos::adnl::AdnlNodeIdShort::zero();
  tos::validator::ValidatorAdnlRefCounts local_validator_adnl_ids_;
  std::set<tos::adnl::AdnlNodeIdShort> local_pq_validator_adnl_ids_;
  // The verified (validator id, transport key) pairs of the current and next
  // sets, as last given to the full node.
  std::vector<tos::nodeinfo::MemberPair> local_build_record_seats_;
  std::map<td::uint16, td::actor::ActorOwn<tos::validator::fullnode::FullNodeMaster>> full_node_masters_;
  std::set<tos::adnl::AdnlNodeIdShort> full_node_master_trusted_;
  std::shared_ptr<tos::validator::fullnode::FullNodeMasterLimiter> full_node_master_limiter_;
  td::actor::ActorOwn<tos::adnl::AdnlExtServer> control_ext_server_;
  td::actor::ActorOwn<tos::PrometheusExporter> exporter_;
  td::actor::ActorOwn<tos::JsonRpcServer> json_rpc_server_;
  td::optional<td::IPAddress> json_rpc_addr_;
  // A validator serves JSON-RPC to its own operator tool without the wallet index:
  // the index belongs to RPC nodes, and tosctl calls none of its methods.
  tos::JsonRpcServer::Options json_rpc_opts_;
  std::string local_config_ = "";
  std::string global_config_ = "tos-global.config";
  std::string config_file_;
  // Held from before the configuration is read until the process exits; see run().
  td::FileFd config_lock_;
  std::string temp_config_file() const {
    return config_file_ + ".tmp";
  }

  std::string fift_dir_ = "";

  std::string db_root_ = "/var/tos-work/db/";

  std::vector<td::IPAddress> addrs_;
  std::vector<td::IPAddress> proxy_addrs_;

  tos::adnl::AdnlNodesList adnl_static_nodes_;
  std::shared_ptr<tos::dht::DhtGlobalConfig> dht_config_;
  td::Ref<tos::validator::ValidatorManagerOptions> validator_options_;
  Config config_;
  // Empty if the file could not be read; then it is never written.
  tos::tl_object_ptr<tos::tos_api::engine_validator_customOverlaysConfig> custom_overlays_config_;
  tos::tl_object_ptr<tos::tos_api::engine_validator_collatorsList> collators_list_;
  tos::tl_object_ptr<tos::tos_api::engine_validator_shardBlockVerifierConfig> shard_block_verifier_config_;
  tos::tl_object_ptr<tos::tos_api::consensus_noncriticalParamsOverrideList> noncritical_params_overrides_;

  std::set<tos::PublicKeyHash> running_gc_;

  std::map<tos::PublicKeyHash, tos::PublicKey> keys_;

  td::Ref<tos::validator::MasterchainState> state_;
  td::Ref<block::ValidatorSet> validator_set_, validator_set_prev_, validator_set_next_;
  // The hot consensus keys this host custodies, kept so the node can sign its own votes
  // and stakes without asking anything else for a secret. The same custody rules the
  // validator manager applies to groups decide which key signs what here.
  tos::validator::PqConsensusCustody pq_custody_;
  static td::uint32 pq_custody_now() {
    return static_cast<td::uint32>(td::Clocks::system());
  }
  // The identity each loaded key file derived. A key that had expired before the node
  // started is not loaded, and has no entry.
  std::map<std::string, tos::ConsensusKeyId> pq_key_ids_by_file_;
  // Set from the moment a consensus key change has passed its checks until its
  // configuration is durable; a second change is refused meanwhile.
  bool pq_key_mutation_in_flight_ = false;
  td::Status write_config_durably();
  tos::tl_object_ptr<tos::tos_api::engine_validator_pqConsensusKeyInfo> pq_consensus_key_info(
      const Config::PqConsensusKey &key, td::uint32 now) const;
  void finish_add_pq_consensus_key(Config::PqConsensusKey key, tos::ConsensusKeyId key_id,
                                   td::Result<td::Unit> installed, td::Promise<td::BufferSlice> promise);
  void finish_del_pq_consensus_key(tos::ConsensusKeyId key_id, td::Result<td::Unit> removed,
                                   td::Promise<td::BufferSlice> promise);
  td::Timestamp issue_fast_sync_overlay_certificates_at_ = td::Timestamp::now();
  td::Timestamp issue_shard_overlay_certificates_at_ = td::Timestamp::now();
  bool fast_sync_member_certificates_write_scheduled_ = false;
  td::Timestamp fast_sync_member_certificates_write_at_ = td::Timestamp::never();
  std::set<tos::adnl::AdnlNodeIdShort> auto_sign_adnls_;
  bool accept_shard_overlay_certificates_from_any_validator_ = false;
  std::set<tos::adnl::AdnlNodeIdShort> accept_shard_overlay_certificates_from_;
  // Transport identities of the previous, current and next validator sets: the only senders whose
  // pushed overlay certificates are parsed. Bounded by three validator sets; rebuilt from scratch
  // whenever the last key block changes, so validators that left all three sets are dropped.
  std::set<tos::adnl::AdnlNodeIdShort> all_validator_adnl_ids_;
  // How many local roles (the full-node id and each collator shard entry) listen for pushed
  // fast-sync certificates on an ADNL id. One entry per such id; it is erased, and the ADNL
  // subscription removed, when its count drops to zero.
  std::map<tos::adnl::AdnlNodeIdShort, size_t> registered_fast_sync_certificate_callback_;

  td::Promise<tos::PublicKey> get_key_promise(td::MultiPromise::InitGuard &ig);
  void got_key(tos::PublicKey key);
  void deleted_key(tos::PublicKeyHash key);
  void got_state(td::Ref<tos::validator::MasterchainState> state);

  void write_config(td::Promise<td::Unit> promise);
  void schedule_fast_sync_member_certificates_write();
  void finish_fast_sync_member_certificate_import(td::Promise<td::Unit> promise, bool defer_write);

  std::map<td::uint32, tos::adnl::AdnlAddressList> addr_lists_;
  std::map<td::uint32, tos::adnl::AdnlAddressList> prio_addr_lists_;

  struct CI_key {
    tos::PublicKeyHash id;
    td::uint16 port;
    tos::PublicKeyHash pub;
    bool operator<(const CI_key &with) const {
      return id < with.id || (id == with.id && port < with.port) ||
             (id == with.id && port == with.port && pub < with.pub);
    }
  };
  std::map<CI_key, td::uint32> control_permissions_;

  double state_ttl_ = 0;
  // Deletion of retired validator consensus-DB directories; on unless
  // --disable-validator-consensus-cleanup is given.
  bool validator_consensus_cleanup_ = true;
  bool test_crash_cleanup_before_erase_ = false;
  td::optional<tos::validator::ExtMessageWorkProfile> ext_message_work_profile_;
  double block_ttl_ = 0;
  double sync_ttl_ = 0;
  double archive_ttl_ = 0;
  double key_proof_ttl_ = 0;
  td::uint32 celldb_compress_depth_ = 0;
  size_t max_open_archive_files_ =
      tos::validator::ValidatorManagerOptions::default_max_open_archive_files();
  td::uint32 archive_shard_retries_ = tos::validator::ValidatorManagerOptions::default_archive_shard_retries();
  td::uint32 archive_prefetch_ = 0;
  bool registry_allow_private_ = false;
  // What the manager was last told about this node, to compare with the validator registry.
  tos::validator::RegistryLocal registry_local_;
  void update_registry_local();
  double archive_preload_period_ = 0.0;
  bool disable_rocksdb_stats_ = false;
  bool nonfinal_ls_queries_enabled_ = false;
  td::optional<td::uint64> celldb_cache_size_ = 1LL << 30;
  td::optional<td::uint64> celldb_cache_min_size_;
  td::uint64 celldb_cell_cache_max_size_{1000000};
  bool celldb_direct_io_ = false;
  bool celldb_preload_all_ = false;
  bool celldb_in_memory_ = false;
  bool celldb_disable_bloom_filter_ = false;
  bool unsynced_liteserver_ = false;
  td::optional<double> catchain_max_block_delay_, catchain_max_block_delay_slow_;
  bool read_config_ = false;
  bool started_keyring_ = false;
  bool started_ = false;
  bool dht_server_ = false;
  tos::BlockSeqno truncate_seqno_{0};
  std::string session_logs_file_;
  std::string validator_telemetry_filename_;
  bool not_all_shards_ = false;
  std::vector<tos::ShardIdFull> add_shard_cmds_;
  bool state_serializer_disabled_flag_ = false;
  bool test_state_serializer_no_delay_ = false;
  double broadcast_speed_multiplier_catchain_ = 3.33;
  bool permanent_celldb_ = false;
  bool skip_key_sync_ = false;
  td::optional<tos::BlockSeqno> sync_shards_upto_;
  tos::adnl::AdnlNodeIdShort shard_block_retainer_adnl_id_ = tos::adnl::AdnlNodeIdShort::zero();
  bool shard_block_retainer_adnl_id_fullnode_ = false;
  bool parallel_validation_ = false;
  std::string db_event_fifo_path_;
  tos::validator::fullnode::FullNodeOptions full_node_options_ = {.config_ = {},
                                                                  .public_broadcast_speed_multiplier_ = 3.33,
                                                                  .private_broadcast_speed_multiplier_ = 3.33,
                                                                  .fast_sync_broadcast_speed_multiplier_ = 3.33,
                                                                  .initial_sync_delay_ = 60.0};

  std::set<tos::CatchainSeqno> unsafe_catchains_;
  std::map<tos::BlockSeqno, std::pair<tos::CatchainSeqno, td::uint32>> unsafe_catchain_rotations_;
  tos::quic::QuicServer::Options quic_options_ = {};

 public:
  static constexpr td::uint8 max_cat() {
    return 250;
  }

  void add_unsafe_catchain(tos::CatchainSeqno seq) {
    unsafe_catchains_.insert(seq);
  }
  void add_unsafe_catchain_rotation(tos::BlockSeqno b_seqno, tos::CatchainSeqno cc_seqno, td::uint32 value) {
    unsafe_catchain_rotations_.insert({b_seqno, {cc_seqno, value}});
  }
  void set_local_config(std::string str);
  void set_global_config(std::string str);
  void set_fift_dir(std::string str) {
    fift_dir_ = str;
  }
  void set_db_root(std::string db_root);
  void set_dht_server(bool value) {
    dht_server_ = value;
  }
  void set_state_ttl(double t) {
    state_ttl_ = t;
  }
  void set_validator_consensus_cleanup(bool v) {
    validator_consensus_cleanup_ = v;
  }
  void set_test_crash_cleanup_before_erase(bool v) {
    test_crash_cleanup_before_erase_ = v;
  }
  void set_ext_message_work_profile(tos::validator::ExtMessageWorkProfile profile) {
    ext_message_work_profile_ = std::move(profile);
  }
  void set_block_ttl(double t) {
    block_ttl_ = t;
  }
  void set_sync_ttl(double t) {
    sync_ttl_ = t;
  }
  void set_archive_ttl(double t) {
    archive_ttl_ = t;
  }
  void set_key_proof_ttl(double t) {
    key_proof_ttl_ = t;
  }
  void set_truncate_seqno(tos::BlockSeqno seqno) {
    truncate_seqno_ = seqno;
  }
  void set_session_logs_file(std::string f) {
    session_logs_file_ = std::move(f);
  }
  void add_ip(td::IPAddress addr) {
    addrs_.push_back(addr);
  }
  void add_key_to_set(tos::PublicKey key) {
    keys_[key.compute_short_id()] = key;
  }
  void schedule_shutdown(double at);
  void set_celldb_compress_depth(td::uint32 value) {
    celldb_compress_depth_ = value;
  }
  void set_max_open_archive_files(size_t value) {
    max_open_archive_files_ = value;
  }
  void set_archive_shard_retries(td::uint32 value) {
    archive_shard_retries_ = value;
  }
  void set_archive_prefetch(td::uint32 value) {
    archive_prefetch_ = value;
  }
  void set_validator_isolation(bool value) {
    full_node_options_.isolation_.enabled_ = value;
  }
  void set_registry_allow_private(bool value) {
    registry_allow_private_ = value;
  }
  void set_archive_preload_period(double value) {
    archive_preload_period_ = value;
  }
  void set_disable_rocksdb_stats(bool value) {
    disable_rocksdb_stats_ = value;
  }
  void set_nonfinal_ls_queries_enabled() {
    nonfinal_ls_queries_enabled_ = true;
  }
  void set_celldb_cache_size(td::uint64 value) {
    celldb_cache_size_ = value;
  }
  void set_celldb_cache_min_size(td::uint64 value) {
    celldb_cache_min_size_ = value;
  }
  void set_celldb_cell_cache_max_size(td::uint64 value) {
    celldb_cell_cache_max_size_ = value;
  }
  void set_celldb_direct_io(bool value) {
    celldb_direct_io_ = value;
  }
  void set_celldb_preload_all(bool value) {
    celldb_preload_all_ = value;
  }
  void set_celldb_in_memory(bool value) {
    celldb_in_memory_ = value;
  }
  void set_celldb_disable_bloom_filter(bool value) {
    celldb_disable_bloom_filter_ = value;
  }
  void set_unsynced_liteserver(bool value) {
    unsynced_liteserver_ = value;
  }
  void set_catchain_max_block_delay(double value) {
    catchain_max_block_delay_ = value;
  }
  void set_catchain_max_block_delay_slow(double value) {
    catchain_max_block_delay_slow_ = value;
  }
  void set_validator_telemetry_filename(std::string value) {
    validator_telemetry_filename_ = std::move(value);
  }
  void set_not_all_shards() {
    not_all_shards_ = true;
  }
  void add_shard_cmd(tos::ShardIdFull shard) {
    add_shard_cmds_.push_back(shard);
  }
  void set_state_serializer_disabled_flag() {
    state_serializer_disabled_flag_ = true;
  }
  void set_test_state_serializer_no_delay() {
    test_state_serializer_no_delay_ = true;
  }
  void set_broadcast_speed_multiplier_catchain(double value) {
    broadcast_speed_multiplier_catchain_ = value;
  }
  void set_broadcast_speed_multiplier_public(double value) {
    full_node_options_.public_broadcast_speed_multiplier_ = value;
  }
  void set_broadcast_speed_multiplier_private(double value) {
    full_node_options_.private_broadcast_speed_multiplier_ = value;
  }
  void set_broadcast_speed_multiplier_fast_sync(double value) {
    full_node_options_.fast_sync_broadcast_speed_multiplier_ = value;
  }
  void set_permanent_celldb(bool value) {
    permanent_celldb_ = value;
  }
  void set_skip_key_sync(bool value) {
    skip_key_sync_ = value;
  }
  void set_sync_shards_upto(tos::BlockSeqno seqno) {
    sync_shards_upto_ = seqno;
  }
  void set_shard_block_retainer_adnl_id(tos::adnl::AdnlNodeIdShort id) {
    shard_block_retainer_adnl_id_ = id;
  }
  void set_shard_block_retainer_adnl_id_fullnode() {
    shard_block_retainer_adnl_id_fullnode_ = true;
  }
  void set_parallel_validation(bool value) {
    parallel_validation_ = value;
  }
  void set_db_event_fifo_path(std::string value) {
    db_event_fifo_path_ = std::move(value);
  }
  void set_initial_sync_delay(double value) {
    full_node_options_.initial_sync_delay_ = value;
  }
  void set_ratelimit_window_size(double seconds) {
    full_node_options_.ratelimit_window_size_ = seconds;
  }
  void set_ratelimit_global(size_t count) {
    full_node_options_.ratelimit_global_ = count;
  }
  void set_ratelimit_heavy(size_t count) {
    full_node_options_.ratelimit_heavy_ = count;
  }
  void set_ratelimit_medium(size_t count) {
    full_node_options_.ratelimit_medium_ = count;
  }
  // Startup configuration only: the masters' shared limiter is built from this
  // set when they start, and nothing updates it while the engine runs.
  void set_full_node_master_trusted(std::set<tos::adnl::AdnlNodeIdShort> ids) {
    full_node_master_trusted_ = std::move(ids);
  }
  void add_auto_sign_adnl(tos::adnl::AdnlNodeIdShort id) {
    LOG(INFO) << "configured auto-sign shard overlay certificates for adnl=" << id;
    auto_sign_adnls_.insert(id);
  }
  void accept_shard_overlay_certificates_from_any_validator() {
    LOG(INFO) << "configured accepting shard overlay certificates from any validator";
    accept_shard_overlay_certificates_from_any_validator_ = true;
  }
  void accept_shard_overlay_certificates_from(tos::adnl::AdnlNodeIdShort id) {
    LOG(INFO) << "configured accepting shard overlay certificates from adnl=" << id;
    accept_shard_overlay_certificates_from_.insert(id);
  }
  void enable_public_rebroadcast() {
    full_node_options_.public_rebroadcast_enabled_ = true;
  }
  void set_approved_relays(std::set<tos::PublicKeyHash> relays) {
    full_node_options_.approved_relays_ = std::move(relays);
  }
  void set_public_rebroadcast_fanout(td::uint32 fanout) {
    full_node_options_.public_rebroadcast_fanout_ = fanout;
  }
  void set_quic_options(tos::quic::QuicServer::Options options) {
    quic_options_ = std::move(options);
  }
  // Limits the node to a list of addresses, or opens it again; see TransportIsolationSwitch::set.
  // A node starts open, and nothing but a call of this changes that.
  void set_transport_isolation(tos::TransportIsolation want, td::Promise<td::Unit> done);
  void get_transport_isolation(td::Promise<tos::TransportIsolationStatus> promise);

  void start_up() override;
  ValidatorEngine() = default;

  // load config
  td::Status load_global_config();
  void load_empty_local_config(td::Promise<td::Unit> promise);
  void load_local_config(td::Promise<td::Unit> promise);
  void load_config(td::Promise<td::Unit> promise);
  void set_shard_check_function();
  void load_collators_list();
  void load_shard_block_verifier_config();
  void load_noncritical_params_overrides();

  void start();
  void check_full_node_master_and_slave_config();
  void loaded_full_node_slave_key(tos::PrivateKey key);
  void start_after_config_checks();

  void start_adnl();
  void add_addr(const Config::Addr &addr, const Config::AddrCats &cats);
  void add_quic_addr(const Config::Addr &addr, const Config::AddrCats &cats);
  void add_adnl(tos::PublicKeyHash id, AdnlCategory cat);
  void started_adnl();

  void start_dht();
  void add_dht(tos::PublicKeyHash id);
  void started_dht();

  void start_quic();
  void started_quic();

  void start_overlays();
  void started_overlays();

  void start_validator();
  // The part of validator startup that may only run once post-quantum custody, if any is
  // configured, has been accepted.
  void finish_start_validator();
  void started_validator();
  // Lets the wallet-index worker run once its block fetcher is installed;
  // it first re-indexes the blocks earlier runs left unfinished.

  void start_full_node();
  void started_full_node();

  void add_lite_server(tos::PublicKeyHash id, td::uint16 port);
  void start_lite_server();
  void started_lite_server();
  void start_collator();
  void started_collator();

  void add_control_interface(tos::PublicKeyHash id, td::uint16 port);
  void add_control_process(tos::PublicKeyHash id, td::uint16 port, tos::PublicKeyHash pub, td::int32 permissions);
  void start_control_interface();
  void started_control_interface(td::actor::ActorOwn<tos::adnl::AdnlExtServer> control_ext_server);

  void start_full_node_masters();
  void started_full_node_masters();

  void started();

  void alarm() override;
  void run();

  void export_metrics(td::IPAddress address);
  void set_health_node_id(std::string value);
  void set_health_native_v2();
  void set_health_native_v3();
  void set_health_diagnostic(std::string path, int peer_pid, std::uint32_t sampling);
  void serve_json_rpc(td::IPAddress address);
  void set_json_rpc_readonly(bool readonly);
  void set_json_rpc_expose_consensus_status(bool expose);
  void set_json_rpc_cors_origin(std::string origin);
  void set_json_rpc_readyz_threshold(td::int32 threshold);
  void set_json_rpc_request_timeout(double seconds);
  void set_json_rpc_response_timeout(double seconds);
  void set_json_rpc_api_key(std::string key);
  void set_json_rpc_cache_ttl(td::int32 seconds);
  // M-01 hardening: opt-in honour of X-Forwarded-For / X-Real-IP
  // headers (only when the real TCP peer is loopback or explicitly
  // trusted via `add_json_rpc_trusted_proxy`). Default off — direct
  // public listeners attribute strictly off the real peer IP.
  void set_json_rpc_trust_proxy_headers(bool trust);
  void add_json_rpc_trusted_proxy(std::string ip);
  // Per-source JSON-RPC request budget, already validated and canonicalised
  // by tos::add_source_budget during option parsing.
  void set_json_rpc_source_budgets(std::map<std::string, td::uint64> budgets);

  // What this node is in the current validator set, if it is anything.
  //
  // A validator is ours only when the set's descriptor names the identity we were
  // configured for and records the identity of the key we actually hold. The key is
  // never taken from the configuration -- it is derived from the seed -- so a node
  // cannot claim a membership it has no key for.
  //
  // This replaced a lookup that asked each descriptor for an Ed25519 key. A
  // post-quantum descriptor has none and refuses rather than inventing one, so that
  // lookup stopped the node the moment post-quantum descriptors became authoritative.
  struct LocalValidator {
    tos::ValidatorId validator_id;
    tos::ConsensusKeyId key_id;
    std::size_t idx;
    std::shared_ptr<const tos::pq::ValidatorPQKeyStore> signer;
    // What every authority signature this node produces is bound to: the network, and
    // the exact stored validator set that will count the vote. Both are read here, from
    // the state the lookup already holds, so a caller cannot supply a set the node is
    // not a member of.
    td::int32 global_id;
    td::Bits256 validator_set_id;
  };
  void get_current_validator(td::Promise<LocalValidator> promise);

  // This node's post-quantum identity as it is configured and custodied, and nothing
  // about any validator set.
  //
  // A stake is how a validator gets into a set, so the lookup that signs one cannot
  // require being in a set already: a fresh controller with a bound key and a
  // provisioned seed has never been elected, and the current-set lookup above would
  // refuse it with "not a validator" -- a circle nothing could enter. The votes keep
  // that lookup, because a vote is authority a member exercises; a stake is a request
  // to become one.
  struct LocalIdentity {
    tos::ValidatorId validator_id;
    tos::ConsensusKeyId key_id;
    std::shared_ptr<const tos::pq::ValidatorPQKeyStore> signer;
    td::int32 global_id;
  };
  // The key is the one the key schedule assigns to the election at `election_date`, or
  // `requested` when given (still subject to its window).
  void get_local_pq_identity(td::uint32 election_date, std::optional<tos::ConsensusKeyId> requested,
                             td::Promise<LocalIdentity> promise);

  void try_add_adnl_node(tos::PublicKeyHash pub, AdnlCategory cat, td::Promise<td::Unit> promise);
  void try_add_dht_node(tos::PublicKeyHash pub, td::Promise<td::Unit> promise);
  void try_add_validator_permanent_key(tos::PublicKeyHash key_hash, td::uint32 election_date, td::uint32 ttl,
                                       td::Promise<td::Unit> promise);
  void try_add_validator_temp_key(tos::PublicKeyHash perm_key, tos::PublicKeyHash temp_key, td::uint32 ttl,
                                  td::Promise<td::Unit> promise);
  void try_add_validator_adnl_addr(tos::PublicKeyHash perm_key, tos::PublicKeyHash adnl_id, td::uint32 ttl,
                                   td::Promise<td::Unit> promise);
  void try_add_full_node_adnl_addr(tos::PublicKeyHash id, td::Promise<td::Unit> promise);
  void try_add_liteserver(tos::PublicKeyHash id, td::int32 port, td::Promise<td::Unit> promise);
  void try_add_control_interface(tos::PublicKeyHash id, td::int32 port, td::Promise<td::Unit> promise);
  void try_add_control_process(tos::PublicKeyHash id, td::int32 port, tos::PublicKeyHash pub, td::int32 permissions,
                               td::Promise<td::Unit> promise);
  void try_del_adnl_node(tos::PublicKeyHash pub, td::Promise<td::Unit> promise);
  void try_del_dht_node(tos::PublicKeyHash pub, td::Promise<td::Unit> promise);
  void try_del_validator_permanent_key(tos::PublicKeyHash pub, td::Promise<td::Unit> promise);
  void try_del_validator_temp_key(tos::PublicKeyHash perm, tos::PublicKeyHash temp_key, td::Promise<td::Unit> promise);
  void try_del_validator_adnl_addr(tos::PublicKeyHash perm, tos::PublicKeyHash adnl_id, td::Promise<td::Unit> promise);

  void reload_adnl_addrs();
  void try_add_listening_port(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                              std::vector<AdnlCategory> prio_cats, td::Promise<td::Unit> promise);
  void try_del_listening_port(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                              std::vector<AdnlCategory> prio_cats, td::Promise<td::Unit> promise);
  void try_add_proxy(td::uint32 in_ip, td::int32 in_port, td::uint32 out_ip, td::int32 out_port,
                     std::shared_ptr<tos::adnl::AdnlProxy> proxy, std::vector<AdnlCategory> cats,
                     std::vector<AdnlCategory> prio_cats, td::Promise<td::Unit> promise);
  void try_del_proxy(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats, std::vector<AdnlCategory> prio_cats,
                     td::Promise<td::Unit> promise);
  void try_add_quic_addr(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                         std::vector<AdnlCategory> prio_cats, td::Promise<td::Unit> promise);
  void try_del_quic_addr(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                         std::vector<AdnlCategory> prio_cats, td::Promise<td::Unit> promise);

  void register_fast_sync_certificate_callback(tos::adnl::AdnlNodeIdShort adnl_id);
  void unregister_fast_sync_certificate_callback(tos::adnl::AdnlNodeIdShort adnl_id);
  void received_fast_sync_certificate(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                                      td::BufferSlice data);
  void register_shard_overlay_certificate_callback();
  void received_shard_overlay_certificate(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                                          td::BufferSlice data);
  void try_import_fast_sync_member_certificate(tos::adnl::AdnlNodeIdShort id,
                                               tos::overlay::OverlayMemberCertificate certificate,
                                               td::Promise<td::Unit> promise, bool defer_write);
  void try_import_shard_overlay_certificate(tos::adnl::AdnlNodeIdShort src, tos::ShardIdFull shard,
                                            tos::PublicKeyHash signed_key, td::int32 expire_at,
                                            std::shared_ptr<tos::overlay::Certificate> certificate,
                                            td::Promise<td::Unit> promise);

  void issue_fast_sync_overlay_certificates();
  void issue_fast_sync_overlay_certificate(tos::PublicKeyHash issue_by, tos::adnl::AdnlNodeIdShort issue_to,
                                           td::uint32 flags, td::int32 slot, td::int32 expire_at,
                                           td::Promise<tos::overlay::OverlayMemberCertificate> promise);
  void issue_shard_overlay_certificates();
  void issue_shard_overlay_certificates_to(std::set<tos::adnl::AdnlNodeIdShort> targets);
  std::vector<tos::ShardIdFull> get_shards_for_overlay_certificates();
  tos::PublicKeyHash find_local_validator_for_cert_issuing();
  void update_local_pq_validator_adnl_ids();
  void add_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort id);
  void del_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort id);
  bool is_validator_transport_root(tos::PublicKeyHash id, const td::Ref<block::ValidatorSet> &set) const;

  std::string custom_overlays_config_file() const {
    return db_root_ + "/custom-overlays.json";
  }
  std::string collator_options_file() const {
    return db_root_ + "/collator-options.json";
  }
  std::string collators_list_file() const {
    return db_root_ + "/collators-list.json";
  }
  std::string shard_block_verifier_config_file() const {
    return db_root_ + "/shard-block-verifier-config.json";
  }
  std::string noncritical_params_overrides_file() const {
    return db_root_ + "/noncritical-params-overrides.json";
  }

  void load_custom_overlays_config();
  td::Status write_custom_overlays_config();
  void add_custom_overlay_to_config(tos::tl_object_ptr<tos::tos_api::engine_validator_customOverlay> overlay,
                                    td::Promise<td::Unit> promise);
  void del_custom_overlay_from_config(std::string name, td::Promise<td::Unit> promise);
  void load_collator_options();

  void check_key(tos::PublicKeyHash id, td::Promise<td::Unit> promise);

  static td::BufferSlice create_control_query_error(td::Status error);

  void run_control_query(tos::tos_api::engine_validator_getTime &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_importPrivateKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_exportPrivateKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_exportPublicKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_generateKeyPair &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addAdnlId &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addDhtId &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addValidatorPermanentKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addValidatorTempKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addValidatorAdnlAddress &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_changeFullNodeAdnlAddress &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addLiteserver &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addControlInterface &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delAdnlId &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delDhtId &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delValidatorPermanentKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delValidatorTempKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delValidatorAdnlAddress &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addListeningPort &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delListeningPort &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addProxy &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delProxy &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addQuicAddr &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delQuicAddr &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getConfig &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_sign &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_exportAllPrivateKeys &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setVerbosity &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getStats &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_createPqStakeAuthorization &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_createPqStakeAuthorizationWithKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getPqConsensusKeys &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addPqConsensusKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delPqConsensusKey &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getAddressStatus &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getIsolationStatus &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setIsolation &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_checkDhtServers &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_createProposalVote &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_createComplaintVote &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_importCertificate &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_signShardOverlayCertificate &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_importShardOverlayCertificate &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getOverlaysStats &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getActorTextStats &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addShard &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delShard &query, td::BufferSlice data, tos::PublicKeyHash src,
                         td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addCollator &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delCollator &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getPerfTimerStats &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getShardOutQueueSize &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setExtMessagesBroadcastDisabled &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addCustomOverlay &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delCustomOverlay &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_showCustomOverlays &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setStateSerializerEnabled &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setCollatorOptionsJson &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_collatorNodeSetWhitelistedValidator &query,
                         td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                         td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_collatorNodeSetWhitelistEnabled &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_showCollatorNodeWhitelist &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setCollatorsList &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_clearCollatorsList &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_showCollatorsList &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getCollationManagerStats &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_signOverlayMemberCertificate &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_importFastSyncMemberCertificate &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getCollatorOptionsJson &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getAdnlStats &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_addFastSyncClient &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_delFastSyncClient &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setShardBlockVerifierConfig &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_showShardBlockVerifierConfig &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setConsensusNoncriticalParamsOverrides &query,
                         td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                         td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getConsensusNoncriticalParamsOverrides &query,
                         td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                         td::Promise<td::BufferSlice> promise);

  void start_control_getters();
  void run_control_query(tos::tos_api::engine_validator_getElectorState &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getConfigProposals &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_getConfigProposal &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);
  void run_control_query(tos::tos_api::engine_validator_setExtMessagePoolOptions &query, td::BufferSlice data,
                         tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise);

  template <class T>
  void run_control_query(T &query, td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                         td::Promise<td::BufferSlice> promise) {
    promise.set_value(
        create_control_query_error(td::Status::Error(tos::ErrorCode::protoviolation, "query not supported")));
  }
  void process_control_query(td::uint16 port, tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                             td::BufferSlice data, td::Promise<td::BufferSlice> promise);
};
