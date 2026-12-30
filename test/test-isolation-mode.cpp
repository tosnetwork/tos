/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
// What the production full node knows when it decides whether to leave the public network. The other
// parts of the node are stand-ins; the decision itself has a test of its own.
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "adnl/adnl-peer-table.hpp"
#include "adnl/adnl-sender-ex.h"
#include "keyring/keyring.h"
#include "net/scripted-dht.h"
#include "overlay/overlay-manager.h"
#include "td/actor/actor.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/Stat.h"
#include "td/utils/port/path.h"
#include "td/utils/tests.h"
#include "test/registry-chain.h"
#include "validator/fabric.h"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/ext-message-pool.hpp"
#include "validator/impl/shard.hpp"
#include "validator/manager.hpp"

namespace {
using namespace tos;
using namespace tos::validator;
using namespace tos::validator::fullnode;
using adnl::AdnlNodeIdShort;

constexpr int kMembers = 4;
constexpr int kRelay = 50;
constexpr auto kCurrent = static_cast<std::size_t>(RegistrySet::current);
constexpr auto kNext = static_cast<std::size_t>(RegistrySet::next);
const ShardIdFull kMasterchain{masterchainId};
const ShardIdFull kBasechain{basechainId, shardIdAll};

td::Bits256 bits(int seed) {
  td::Bits256 id = td::Bits256::zero();
  id.as_slice()[0] = static_cast<char>(seed);
  id.as_slice()[1] = static_cast<char>(seed >> 8);
  return id;
}

AdnlNodeIdShort id_of(int member) {
  return AdnlNodeIdShort{bits(1 + member)};
}

td::IPAddress address(int n) {
  td::IPAddress result;
  result.init_ipv4_port(PSTRING() << "192.0.2." << n, 1000).ensure();
  return result;
}

// The end of the current validator set.
class Config final : public ConfigHolder {
 public:
  explicit Config(UnixTime until) : until_(until) {
  }
  std::pair<UnixTime, UnixTime> get_validator_set_start_stop(int next) const override {
    CHECK(next == 0);
    return {0, until_};
  }
  td::Ref<block::ValidatorSet> get_total_validator_set(int) const override {
    return {};
  }
  td::Ref<block::ValidatorSet> get_validator_set(ShardIdFull, UnixTime, CatchainSeqno) const override {
    return {};
  }
  td::int32 get_global_id() const override {
    return 0;
  }
  td::Result<td::int32> get_config_global_id() const override {
    return 0;
  }
  ValidatorSessionConfig get_consensus_config() const override {
    return {};
  }
  td::optional<SelectedNewConsensusConfig> get_selected_new_consensus_config(WorkchainId) const override {
    return {};
  }
  td::Result<td::Ref<vm::Cell>> get_auth_policy_config_root() const override {
    return td::Status::Error("none");
  }
  td::Status validate_pq_launch_resource_config() const override {
    return td::Status::OK();
  }
  td::Result<td::uint32> get_catchain_lifetime(bool) const override {
    return td::Status::Error("none");
  }

 private:
  UnixTime until_;
};

// A masterchain state with one shard. The full node takes the members of its internal overlays from it, the
// relays by way of the registry in `root`; everything else about them is in the registry's snapshot.
class State final : public MasterchainStateQ {
 public:
  State(UnixTime time, UnixTime shard_time, UnixTime set_until, std::vector<AdnlNodeIdShort> members, bool parameter46,
        td::Ref<vm::Cell> root, BlockSeqno key_block)
      : MasterchainStateQ(BlockIdExt{masterchainId, shardIdAll, 1, bits(1), bits(1)}, std::move(root))
      , time_(time)
      , set_until_(set_until)
      , members_(std::move(members))
      , parameter46_(parameter46)
      , key_block_(key_block) {
    shard_ = td::make_ref<block::McShardHash>(BlockId{basechainId, shardIdAll, 1}, 0, 0, shard_time, bits(2), bits(2),
                                              block::CurrencyCollection{td::zero_refint()},
                                              block::CurrencyCollection{td::zero_refint()}, 0, 0, 0);
  }
  UnixTime get_unix_time() const override {
    return time_;
  }
  std::vector<td::Ref<McShardHash>> get_shards() const override {
    return {shard_};
  }
  td::Result<td::Ref<ConfigHolder>> get_config_holder() const override {
    return td::Ref<ConfigHolder>{td::make_ref<Config>(set_until_)};
  }
  td::Result<td::optional<StdSmcAddress>> get_validator_registry_address() const override {
    return parameter46_ ? td::optional<StdSmcAddress>{bits(46)} : td::optional<StdSmcAddress>{};
  }
  td::Ref<block::ValidatorSet> get_total_validator_set(int next) const override {
    if (next != 0 || members_.empty()) {
      return {};
    }
    std::vector<ValidatorDescr> nodes;
    for (const auto &id : members_) {
      nodes.emplace_back(Ed25519_PublicKey{id.bits256_value()}, 1, id.bits256_value());
    }
    return td::Ref<block::ValidatorSet>{true, 0, ShardIdFull{}, std::move(nodes)};
  }
  td::optional<NewConsensusConfig> get_new_consensus_config(WorkchainId) const override {
    return {};
  }
  block::WorkchainSet get_workchain_list() const override {
    return {};
  }
  td::uint32 monitor_min_split_depth(WorkchainId) const override {
    return 0;
  }
  BlockIdExt last_key_block_id() const override {
    return BlockIdExt{masterchainId, shardIdAll, key_block_, bits(1), bits(1)};
  }
  block::SizeLimitsConfig::ExtMsgLimits get_ext_msg_limits() const override {
    return {};
  }

 private:
  UnixTime time_, set_until_;
  std::vector<AdnlNodeIdShort> members_;
  bool parameter46_;
  BlockSeqno key_block_;
  td::Ref<block::McShardHash> shard_;
};

class Manager final : public ValidatorManagerImpl {
 public:
  Manager(BlockIdExt zero_id, std::string root)
      : ValidatorManagerImpl(ValidatorManagerOptions::create(zero_id, zero_id), std::move(root), {}, {}, {}, {}) {
  }
  void start_up() override {
  }
  void install_callback(std::unique_ptr<Callback>, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void register_stats_provider(
      td::uint64, std::string,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)>) override {
  }
  void unregister_stats_provider(td::uint64) override {
  }
  void get_registry_report(td::Promise<RegistryReport> promise) override {
    if (silent) {
      asked = std::move(promise);
    } else if (report.snapshot) {
      promise.set_value(RegistryReport{report});
    } else {
      promise.set_error(td::Status::Error("no state"));
    }
  }
  void get_shard_client_state_block(td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>> promise) override {
    if (shard_client.not_null()) {
      promise.set_value(std::make_pair(shard_client, shard_client->get_block_id()));
    } else {
      waiting.push_back(std::move(promise));
    }
  }

  void get_block_handle(BlockIdExt id, bool, td::Promise<BlockHandle> promise) override {
    promise.set_value(create_empty_block_handle(id));
  }
  void get_download_token(size_t, td::uint32, td::Timestamp,
                          td::Promise<std::unique_ptr<ActionToken>> promise) override {
    promise.set_value(std::make_unique<ActionToken>());
  }

  RegistryReport report;
  // The full node looks at its conditions when it gets an answer.
  bool silent = false;
  td::Promise<RegistryReport> asked;
  td::Ref<MasterchainState> shard_client;
  std::vector<td::Promise<std::pair<td::Ref<MasterchainState>, BlockIdExt>>> waiting;
};

// Overlays are created here, but nothing is sent through them.
class SilentSender final : public adnl::AdnlSenderEx {
 public:
  void add_id(AdnlNodeIdShort) override {
  }
  void on_mtu_updated(td::optional<AdnlNodeIdShort>, td::optional<AdnlNodeIdShort>) override {
  }
  void send_message(AdnlNodeIdShort, AdnlNodeIdShort, td::BufferSlice) override {
  }
  void send_query(AdnlNodeIdShort, AdnlNodeIdShort, std::string, td::Promise<td::BufferSlice>, td::Timestamp,
                  td::BufferSlice) override {
  }
  void send_query_ex(AdnlNodeIdShort, AdnlNodeIdShort, std::string, td::Promise<td::BufferSlice>, td::Timestamp,
                     td::BufferSlice, td::uint64) override {
  }
  void get_conn_ip_str(AdnlNodeIdShort, AdnlNodeIdShort, td::Promise<td::string>) override {
  }
};

// The public overlays and the internal ones are only counted. The other overlays are real.
class CountingOverlays final : public overlay::OverlayManager {
 public:
  using OverlayManager::OverlayManager;

  void create_public_overlay_ex(AdnlNodeIdShort, overlay::OverlayIdFull id, std::unique_ptr<Callback>,
                                overlay::OverlayPrivacyRules, std::string, overlay::OverlayOptions options) override {
    joined[id.compute_short_id()] = options.owner_number_;
  }
  void delete_numbered_overlay(AdnlNodeIdShort local_id, overlay::OverlayIdShort id, td::uint64 number) override {
    if (auto it = joined.find(id); it != joined.end() && it->second == number) {
      joined.erase(it);
    }
  }
  // Somebody in the public overlay is asked, and does not answer yet. The members refuse every download,
  // whether they answer pings or not.
  void get_overlay_random_peers(AdnlNodeIdShort, overlay::OverlayIdShort, td::uint32,
                                td::Promise<std::vector<AdnlNodeIdShort>> promise) override {
    promise.set_value({id_of(200)});
  }
  void send_query(AdnlNodeIdShort to, AdnlNodeIdShort, overlay::OverlayIdShort id, std::string name,
                  td::Promise<td::BufferSlice> promise, td::Timestamp, td::BufferSlice, td::uint64) override {
    if (name == "get_block_full" && internal.contains(id)) {
      refused_by_members++;
      promise.set_error(td::Status::Error("refused"));
    } else if (name == "get_block_full") {
      downloads.push_back(std::move(promise));
    } else if (name == "ping_member" && answering[internal.at(id)].contains(to)) {
      promise.set_value(create_serialize_tl_object<tos_api::tosNode_capabilities>(3, version_minor, 0));
    } else {
      promise.set_error(td::Status::Error("not here"));
    }
  }
  // Says that the overlays left before are gone, unless the test keeps it waiting.
  void confirm_previous(td::Promise<td::Unit> done) override {
    if (hold) {
      held.push_back(std::move(done));
    } else {
      done.set_value(td::Unit());
    }
  }

  void create_semiprivate_overlay(AdnlNodeIdShort, overlay::OverlayIdFull id, std::vector<AdnlNodeIdShort> members,
                                  std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string scope,
                                  overlay::OverlayOptions options) override {
    const auto shard = scope.find("\"workchain_id\": -1 ") != std::string::npos ? kMasterchain : kBasechain;
    internal[id.compute_short_id()] = shard;
    changes[shard].push_back(PSTRING() << "created with " << members.size() << " and "
                                       << options.authorized_semiprivate_nodes_.size());
    relays[shard] = std::move(options.authorized_semiprivate_nodes_);
  }
  void update_root_member_list(AdnlNodeIdShort, overlay::OverlayIdShort id, std::vector<AdnlNodeIdShort> members,
                               overlay::OverlayPrivacyRules, td::uint64) override {
    changes[internal.at(id)].push_back(PSTRING() << "now " << members.size());
  }
  void update_semiprivate_authorized_nodes(AdnlNodeIdShort, overlay::OverlayIdShort id,
                                           std::vector<AdnlNodeIdShort> add, std::vector<AdnlNodeIdShort> remove,
                                           td::uint64) override {
    const auto shard = internal.at(id);
    changes[shard].push_back(PSTRING() << "relays +" << add.size() << " -" << remove.size());
    relays[shard].insert(add.begin(), add.end());
    for (const auto &relay : remove) {
      relays[shard].erase(relay);
    }
  }

  bool hold = false;
  std::vector<td::Promise<td::Unit>> held;
  std::map<overlay::OverlayIdShort, td::uint64> joined;
  std::vector<td::Promise<td::BufferSlice>> downloads;
  std::size_t refused_by_members = 0;
  std::map<overlay::OverlayIdShort, ShardIdFull> internal;
  // What happened to each internal overlay, and the relays it admits.
  std::map<ShardIdFull, std::vector<std::string>> changes;
  std::map<ShardIdFull, std::set<AdnlNodeIdShort>> relays;
  // The members that answer pings, by the shard of the overlay.
  std::map<ShardIdFull, std::set<AdnlNodeIdShort>> answering;
  // The minor protocol version that they report.
  td::int32 version_minor = 3;
};

class Net {
 public:
  // The parts of the network; a test spoils one of them.
  RegistrySnapshot table;
  RegistryReport::Reason reason = RegistryReport::Reason::none;
  FullNodeOptions options;
  bool chain = true, shard_client = true, shard = true, sources = true, relay = true, paths = true;
  // Where the relay is, if not at its registered address.
  std::optional<td::IPAddress> relay_at;
  UnixTime set_until;
  // The relays in the masterchain states, if they are not those of the snapshot.
  std::optional<std::set<AdnlNodeIdShort>> listed;
  // The registry in the states cannot be read.
  bool incomplete = false;
  // The members of the set, if they are not all of the snapshot; a node looks after a key block only.
  std::optional<std::vector<AdnlNodeIdShort>> members;
  BlockSeqno key_block = 1;
  // The members that answer in the internal overlays. The node is in none unless this is set at the start.
  std::map<ShardIdFull, std::set<AdnlNodeIdShort>> answering;
  // The minor protocol version that they report.
  td::int32 version_minor = 3;

  Net() {
    // An actor that never comes to rest ends the test here.
    alarm(120);
    table.status = RegistryTable::Status::ok;
    table.dial_only = false;
    for (int i = 0; i < kMembers; i++) {
      RegistryRow row;
      row.validator_id = ValidatorId{bits(100 + i)};
      row.state = RegistryRow::State::ok;
      row.endpoint = address(1 + i);
      row.seats[kCurrent] = RegistrySeat{id_of(i)};
      table.rows.push_back(row);
    }
    table.totals[kCurrent].members = kMembers;
    table.relays.push_back({id_of(kRelay), RegistryRow::State::ok, address(kRelay)});
    set_until = time() + 1000000;
    options.isolation_.keeps_long_history_ = false;
    options.isolation_.follows_every_shard_ = true;
    options.isolation_.get_path_records_ = [this](AdnlNodeIdShort local, std::vector<AdnlNodeIdShort> peers,
                                                  td::Promise<std::vector<quic::QuicSender::PathRecord>> promise) {
      std::vector<quic::QuicSender::PathRecord> records;
      for (const auto &row : table.rows) {
        auto peer = row.seats[kCurrent] ? row.seats[kCurrent]->adnl_id : AdnlNodeIdShort::zero();
        if (paths && row.endpoint && std::ranges::find(peers, peer) != peers.end()) {
          quic::QuicSender::PathProof proof{1, *row.endpoint, td::Timestamp::now()};
          records.push_back({local, peer, 1, proof, proof});
        }
      }
      for (const auto &row : table.relays) {
        if (std::ranges::find(peers, row.adnl_id) != peers.end()) {
          quic::QuicSender::PathProof proof{relay_at ? 0u : 1u, relay_at.value_or(*row.endpoint), td::Timestamp::now()};
          records.push_back({local, row.adnl_id, 1, {}, proof});
        }
      }
      promise.set_value(std::move(records));
    };
  }
  void enable() {
    options.isolation_.enabled_ = true;
    options.isolation_.set_transport_ = [this](td::uint64 number, std::optional<std::set<td::uint32>> only,
                                               td::Promise<td::Unit> promise) {
      if (only) {
        // As QUIC does, which closes every connection to an address that is not listed.
        td::actor::send_lambda(overlays_.get(), [this] {
          for (auto &download : std::exchange(overlays_.get_actor_unsafe().downloads, {})) {
            download.set_error(td::Status::Error(ErrorCode::cancelled, "connection closed"));
          }
        });
      }
      transport.push_back({number, std::move(only)});
      if (hold_transport) {
        held_transport.push_back(std::move(promise));
      } else if (refused) {
        promise.set_error(td::Status::Error("refused"));
      } else {
        promise.set_value(td::Unit());
      }
    };
  }
  struct Transport {
    td::uint64 number;
    std::optional<std::set<td::uint32>> only;
  };
  std::vector<Transport> transport;
  bool refused = false;
  // The transport takes its time, and the test answers in its place.
  bool hold_transport = false;
  std::vector<td::Promise<td::Unit>> held_transport;
  void answer_transport(std::size_t call, td::Result<td::Unit> answer) {
    scheduler_->run_in_context([&] { held_transport.at(call).set_result(std::move(answer)); });
    settle();
  }

  ~Net() {
    alarm(0);
    stop();
    td::rmrf(directory_).ignore();
  }

  void start() {
    const BlockIdExt zero{masterchainId, shardIdAll, 0, bits(100), bits(101)};
    scheduler_ = std::make_unique<td::actor::Scheduler>(std::vector<td::actor::Scheduler::NodeInfo>{{0}}, true);
    scheduler_->run_in_context([&] {
      keyring_ = keyring::Keyring::create(directory_);
      table_ = td::actor::create_actor<adnl::AdnlPeerTableImpl>("table", directory_, keyring_.get());
      sender_ = td::actor::create_actor<SilentSender>("sender");
      dht_ = td::actor::create_actor<test::ScriptedDht>("dht", std::make_shared<test::ScriptedDht::State>());
      overlays_ = td::actor::create_actor<CountingOverlays>("overlays", directory_, keyring_.get(), table_.get(),
                                                            sender_.get(), dht_.get());
      manager_ = td::actor::create_actor<Manager>("manager", zero, directory_);
      // The identity of the node in the public overlays.
      PrivateKey key{privkeys::Ed25519{bits(1000)}};
      adnl::AdnlNodeIdFull full{key.compute_public_key()};
      td::actor::send_closure(keyring_, &keyring::Keyring::add_key, key, true, [](td::Result<td::Unit>) {});
      td::actor::send_closure(table_, &adnl::Adnl::add_id, full, adnl::AdnlAddressList{}, td::uint8{0});
      if (!answering.empty()) {
        // As a member it is known by an identity it has the key of.
        PrivateKey own_key{privkeys::Ed25519{bits(1001)}};
        adnl::AdnlNodeIdFull own{own_key.compute_public_key()};
        td::actor::send_closure(keyring_, &keyring::Keyring::add_key, own_key, true, [](td::Result<td::Unit>) {});
        td::actor::send_closure(table_, &adnl::Adnl::add_id, own, adnl::AdnlAddressList{}, td::uint8{0});
        table.rows[0].seats[kCurrent]->adnl_id = own.compute_short_id();
      }
      node_ = td::actor::create_actor<FullNodeImpl>("full node", full.compute_short_id(), bits(101), options,
                                                    keyring_.get(), table_.get(), dht_.get(), overlays_.get(),
                                                    manager_.get(), td::actor::ActorId<adnl::AdnlExtClient>{},
                                                    directory_, [](td::Result<td::Unit>) {});
      if (!answering.empty()) {
        td::actor::send_closure(node_, &FullNodeImpl::add_validator_adnl_id, table.rows[0].seats[kCurrent]->adnl_id);
      }
    });
    settle();
  }
  void stop() {
    if (!scheduler_) {
      return;
    }
    scheduler_->run_in_context([&] {
      node_.reset();
      manager_.reset();
      overlays_.reset();
      dht_.reset();
      sender_.reset();
      table_.reset();
      keyring_.reset();
      td::actor::SchedulerContext::get().stop();
    });
    while (scheduler_->run(0.01)) {
    }
    scheduler_.reset();
  }

  // Everything that is not stopped goes on for a second.
  void second() {
    td::Time::jump_in_future(td::Time::now() + 1.0);
    if (chain) {
      table.mc_time = time();
    }
    if (shard) {
      shard_time_ = time();
    }
    std::vector<AdnlNodeIdShort> in_set;
    for (const auto &row : table.rows) {
      if (!answering.empty() && row.seats[kCurrent]) {
        in_set.push_back(row.seats[kCurrent]->adnl_id);
      }
    }
    in_set = members.value_or(std::move(in_set));
    scheduler_->run_in_context([&] {
      overlays_.get_actor_unsafe().answering = answering;
      overlays_.get_actor_unsafe().version_minor = version_minor;
      auto &manager = manager_.get_actor_unsafe();
      manager.report.snapshot = std::make_shared<RegistrySnapshot>(table);
      manager.report.validator_id = table.rows[0].validator_id;
      manager.report.row = table.rows[0];
      manager.report.reason = reason;
      if (std::exchange(manager.silent, false) && manager.asked) {
        manager.get_registry_report(std::move(manager.asked));
      }
      if (shard_client) {
        manager.shard_client = make_state(time(), time(), in_set);
        for (auto &promise : std::exchange(manager.waiting, {})) {
          manager.get_shard_client_state_block(std::move(promise));
        }
      } else {
        manager.shard_client = {};
      }
      auto state = make_state(table.mc_time, shard_time_, in_set);
      td::actor::send_closure(node_, &FullNodeImpl::on_new_masterchain_block, std::move(state),
                              std::set<ShardIdFull>{kMasterchain, kBasechain});
      // A limited transport takes nothing from an address that is not listed.
      bool shut_out = relay_at && !transport.empty() && transport.back().only &&
                      !transport.back().only->contains(relay_at->get_ipv4());
      if (relay && !shut_out) {
        td::actor::send_closure(node_, &FullNodeImpl::internal_member_seen, id_of(kRelay).pubkey_hash());
      }
      if (sources) {
        td::actor::send_closure(node_, &FullNodeImpl::got_internal_sources,
                                std::map<ShardIdFull, std::optional<td::Timestamp>>{
                                    {kMasterchain, td::Timestamp::now()}, {kBasechain, td::Timestamp::now()}});
      }
    });
    settle();
  }
  void run(int seconds) {
    for (int i = 0; i < seconds; i++) {
      second();
    }
  }

  IsolationStatus status() {
    std::optional<IsolationStatus> result;
    scheduler_->run_in_context([&] {
      td::actor::send_closure(node_, &FullNode::get_isolation_status,
                              [&](td::Result<IsolationStatus> R) { result = R.move_as_ok(); });
    });
    settle();
    CHECK(result);
    return std::move(*result);
  }
  void hold_confirmations(bool hold) {
    scheduler_->run_in_context([&] {
      auto &overlays = overlays_.get_actor_unsafe();
      overlays.hold = hold;
      for (auto &promise : std::exchange(overlays.held, {})) {
        promise.set_value(td::Unit());
      }
    });
    settle();
  }
  // Empty until the download ends.
  std::shared_ptr<std::optional<td::Status>> download(ShardIdFull shard = kBasechain) {
    auto result = std::make_shared<std::optional<td::Status>>();
    scheduler_->run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::download_block,
                              BlockIdExt{shard.workchain, shard.shard, 5, bits(5), bits(5)}, 0, td::Timestamp::in(10.0),
                              [result](td::Result<ReceivedBlock> R) {
                                CHECK(!*result);
                                *result = R.is_ok() ? td::Status::OK() : R.move_as_error();
                              });
    });
    settle();
    return result;
  }
  // Somebody else leaves in the place of the node, whose own attempt fails with that.
  void replace_leaving() {
    scheduler_->run_in_context(
        [&] { td::actor::send_closure(node_, &FullNodeImpl::leave_public_overlays, [](td::Result<td::Unit>) {}); });
    settle();
  }
  // The newest block of the shard is an old one. The node knows, but has not looked at its conditions since.
  void stop_shard() {
    shard = false;
    // The node compares it with the clock of the system, which no jump of the test moves.
    shard_time_ = static_cast<UnixTime>(td::Clocks::system()) - 100;
    scheduler_->run_in_context([&] {
      manager_.get_actor_unsafe().silent = true;
      auto state = make_state(table.mc_time, shard_time_, {});
      td::actor::send_closure(node_, &FullNodeImpl::on_new_masterchain_block, std::move(state),
                              std::set<ShardIdFull>{kMasterchain, kBasechain});
    });
    settle();
  }
  // The members stay, but nobody has a row.
  void remove_registry() {
    table.status = RegistryTable::Status::unset;
    reason = RegistryReport::Reason::table;
    for (auto &row : table.rows) {
      row.state = RegistryRow::State::missing;
      row.endpoint = {};
    }
  }
  std::string state() {
    return isolation_state_name(status().state);
  }
  // How many public overlays the node is in.
  std::size_t overlays() {
    std::size_t result = 0;
    scheduler_->run_in_context([&] { result = overlays_.get_actor_unsafe().joined.size(); });
    return result;
  }
  // Downloads that members have refused, and those that wait in the public overlays.
  std::pair<std::size_t, std::size_t> downloads() {
    std::pair<std::size_t, std::size_t> result;
    scheduler_->run_in_context([&] {
      const auto &overlays = overlays_.get_actor_unsafe();
      result = {overlays.refused_by_members, overlays.downloads.size()};
    });
    return result;
  }
  // The names of the conditions that are not met.
  std::string unmet() {
    std::string result;
    for (const auto &unmet : status().unmet) {
      LOG(INFO) << isolation_condition_name(unmet.condition) << ": " << unmet.detail;
      result += (result.empty() ? "" : " ") + std::string(isolation_condition_name(unmet.condition));
    }
    return result;
  }
  td::Status set_isolation(bool allowed) {
    std::optional<td::Status> result;
    scheduler_->run_in_context([&] {
      td::actor::send_closure(node_, &FullNode::set_isolation, allowed, [&](td::Result<td::Unit> R) {
        result = R.is_ok() ? td::Status::OK() : R.move_as_error();
      });
    });
    settle();
    CHECK(result);
    return std::move(*result);
  }
  // What happened to the internal overlay of the shard since the last time, and whom it admits.
  std::vector<std::string> changes(ShardIdFull shard) {
    std::vector<std::string> result;
    scheduler_->run_in_context([&] { result = std::exchange(overlays_.get_actor_unsafe().changes[shard], {}); });
    return result;
  }
  std::set<AdnlNodeIdShort> relays(ShardIdFull shard) {
    std::set<AdnlNodeIdShort> result;
    scheduler_->run_in_context([&] { result = overlays_.get_actor_unsafe().relays[shard]; });
    return result;
  }
  AdnlNodeIdShort own_id() const {
    return table.rows[0].seats[kCurrent]->adnl_id;
  }
  void in_scheduler(const std::function<void()> &run) {
    scheduler_->run_in_context(run);
    settle();
  }
  std::string off_file() const {
    return directory_ + "/validator-isolation-off";
  }

 private:
  td::Ref<MasterchainState> make_state(UnixTime now, UnixTime shard_time, std::vector<AdnlNodeIdShort> in_set) {
    std::set<AdnlNodeIdShort> names;
    for (const auto &relay : table.relays) {
      names.insert(relay.adnl_id);
    }
    names = listed.value_or(std::move(names));
    // Most seconds have the same list, and the same cell then.
    if (state_root_.is_null() || in_state_ != std::tuple(names, parameter46(), incomplete)) {
      auto chain = registry_test::Chain::with({{1, 1, 1}}, {});
      auto data = registry_test::registry_data({}, 0, registry_test::relays_named(names));
      // The reader looks again only when the account is another one.
      chain.registry().balance += incomplete ? 1 : 0;
      chain.registry().data = incomplete ? vm::CellBuilder::create_pruned_branch(data, 1)->virtualize(0) : data;
      if (!parameter46()) {
        chain.params.erase(46);
      }
      state_root_ = chain.root();
      in_state_ = {names, parameter46(), incomplete};
    }
    return td::make_ref<State>(now, shard_time, set_until, std::move(in_set), parameter46(), state_root_, key_block);
  }
  bool parameter46() const {
    return table.status != RegistryTable::Status::unset;
  }
  static UnixTime time() {
    return static_cast<UnixTime>(td::Clocks::system() + td::Time::now() - kStart);
  }
  void settle() {
    for (int i = 0; i < 64; i++) {
      scheduler_->run(0);
    }
  }

  inline static const double kStart = td::Time::now();
  std::string directory_ = td::mkdtemp(td::get_temporary_dir(), "isolation-mode").move_as_ok();
  UnixTime shard_time_ = 0;
  td::Ref<vm::Cell> state_root_;
  std::tuple<std::set<AdnlNodeIdShort>, bool, bool> in_state_;
  std::unique_ptr<td::actor::Scheduler> scheduler_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::AdnlPeerTableImpl> table_;
  td::actor::ActorOwn<SilentSender> sender_;
  td::actor::ActorOwn<test::ScriptedDht> dht_;
  td::actor::ActorOwn<CountingOverlays> overlays_;
  td::actor::ActorOwn<Manager> manager_;
  td::actor::ActorOwn<FullNodeImpl> node_;
};

}  // namespace

// Without a single answer nothing counts as met.
TEST(IsolationMode, NothingIsKnownAtTheStart) {
  Net net;
  net.start();
  ASSERT_EQ("option registry in-step relay internal-sources waiting", net.unmet());
}

TEST(IsolationMode, EveryInputArrives) {
  struct Case {
    std::string unmet;
    std::function<void(Net &)> spoil;
  };
  const std::vector<Case> cases = {
      {"option waiting", [](Net &) {}},
      {"option no-public-duty waiting", [](Net &net) { net.options.public_rebroadcast_enabled_ = true; }},
      {"option no-public-duty waiting", [](Net &net) { net.options.isolation_.keeps_long_history_ = true; }},
      {"option every-shard waiting", [](Net &net) { net.options.isolation_.follows_every_shard_ = false; }},
      {"option registry waiting", [](Net &net) { net.table.dial_only = true; }},
      {"option registered waiting", [](Net &net) { net.reason = RegistryReport::Reason::mismatch; }},
      {"option member waiting",
       [](Net &net) {
         net.table.totals[kNext].members = 1;
         net.set_until -= 1000000 - 300;
       }},
      {"option in-step waiting", [](Net &net) { net.shard_client = false; }},
      {"option in-step waiting", [](Net &net) { net.shard = false; }},
      {"option relay waiting", [](Net &net) { net.relay = false; }},
      {"option internal-sources waiting", [](Net &net) { net.sources = false; }},
      {"option reachable waiting", [](Net &net) { net.paths = false; }},
      {"option relay waiting", [](Net &net) { net.relay_at = address(77); }},
      {"option relay reachable waiting", [](Net &net) { net.options.isolation_.get_path_records_ = {}; }},
  };
  for (const auto &[unmet, spoil] : cases) {
    Net net;
    spoil(net);
    net.start();
    net.run(3);
    ASSERT_EQ(unmet, net.unmet());
  }
}

// The internal overlays themselves say who answers in them.
TEST(IsolationMode, TheInternalOverlaysAreAsked) {
  Net net;
  net.sources = false;
  net.answering = {{kMasterchain, {id_of(1), id_of(2)}}, {kBasechain, {id_of(1), id_of(2)}}};
  net.start();
  net.run(5);
  ASSERT_EQ("option waiting", net.unmet());
  // One in each is enough.
  net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(2)}}};
  net.run(100);
  ASSERT_EQ("option waiting", net.unmet());
  // Each overlay counts for itself, and its last answer for sixty seconds.
  net.answering[kBasechain].clear();
  net.run(50);
  ASSERT_EQ("option waiting", net.unmet());
  net.run(15);
  auto unmet = net.status().unmet;
  ASSERT_EQ(3u, unmet.size());
  ASSERT_TRUE(unmet[1].condition == IsolationCondition::internal_sources);
  ASSERT_EQ(kBasechain.to_str(), unmet[1].detail);
}

// Members of the release before the internal downloads answer the pings and nothing else. A node that left the public
// network with only these would have nobody to download from.
TEST(IsolationMode, MembersThatOnlyAnswerPingsAreNoSource) {
  Net net;
  net.sources = false;
  net.answering = {{kMasterchain, {id_of(1), id_of(2)}}, {kBasechain, {id_of(1), id_of(2)}}};
  net.version_minor = 2;
  net.start();
  net.run(5);
  ASSERT_EQ("option internal-sources waiting", net.unmet());
  net.version_minor = 3;
  net.run(5);
  ASSERT_EQ("option waiting", net.unmet());
}

// What stops later leaves its last answer, which grows old.
TEST(IsolationMode, AnAnswerThatStopsComingGrowsOld) {
  for (auto [part, unmet] : {std::pair{&Net::chain, "option in-step waiting"},
                             {&Net::shard_client, "option in-step waiting"},
                             {&Net::shard, "option in-step waiting"},
                             {&Net::relay, "option relay waiting"},
                             {&Net::sources, "option internal-sources waiting"}}) {
    Net net;
    net.start();
    net.run(3);
    net.*part = false;
    net.run(55);
    ASSERT_EQ("option waiting", net.unmet());
    net.run(10);
    ASSERT_EQ(unmet, net.unmet());
  }
}

TEST(IsolationMode, OffIsKeptOverARestart) {
  Net net;
  net.start();
  net.run(3);
  net.set_isolation(false).ensure();
  net.set_isolation(false).ensure();
  ASSERT_EQ("option not-off waiting", net.unmet());
  net.stop();
  // What is in the file does not matter.
  td::write_file(net.off_file(), "auto").ensure();
  net.start();
  net.run(3);
  ASSERT_EQ("option not-off waiting", net.unmet());

  net.set_isolation(true).ensure();
  net.set_isolation(true).ensure();
  ASSERT_EQ("option waiting", net.unmet());
  ASSERT_TRUE(td::stat(net.off_file()).is_error());
  net.stop();
  net.start();
  net.run(3);
  ASSERT_EQ("option waiting", net.unmet());
}

// A directory in the place of the file, which nobody can write or unlink, not even root.
TEST(IsolationMode, OffWorksWhenItCannotBeStored) {
  Net net;
  net.start();
  net.run(3);
  td::mkdir(net.off_file()).ensure();
  ASSERT_TRUE(net.set_isolation(false).is_error());
  ASSERT_EQ("option not-off waiting", net.unmet());
  // It stays off when it cannot be removed, and what is there counts, whatever it is.
  ASSERT_TRUE(net.set_isolation(true).is_error());
  ASSERT_EQ("option not-off waiting", net.unmet());
  net.stop();
  net.start();
  net.run(3);
  ASSERT_EQ("option not-off waiting", net.unmet());

  td::rmdir(net.off_file()).ensure();
  net.set_isolation(false).ensure();
  net.set_isolation(true).ensure();
  ASSERT_EQ("option waiting", net.unmet());
}

namespace {

std::set<td::uint32> members_and_relay() {
  std::set<td::uint32> result{address(kRelay).get_ipv4()};
  for (int i = 0; i < kMembers; i++) {
    result.insert(address(1 + i).get_ipv4());
  }
  return result;
}

}  // namespace

TEST(IsolationMode, WithoutTheOptionNothingHappens) {
  Net net;
  net.enable();
  net.options.isolation_.enabled_ = false;
  net.start();
  net.run(3);
  auto overlays = net.overlays();
  net.run(700);
  ASSERT_EQ("option waiting", net.unmet());
  ASSERT_EQ("public", net.state());
  ASSERT_TRUE(net.transport.empty());
  ASSERT_EQ(overlays, net.overlays());
}

TEST(IsolationMode, LeavesThePublicNetworkAndReturns) {
  Net net;
  net.enable();
  net.start();
  net.run(3);
  // The masterchain and the one shard.
  auto overlays = net.overlays();
  ASSERT_EQ(2u, overlays);
  net.run(590);
  ASSERT_EQ("public", net.state());
  ASSERT_TRUE(net.transport.empty());

  net.run(15);
  ASSERT_EQ("isolated", net.state());
  ASSERT_EQ("", net.unmet());
  ASSERT_EQ(1u, net.transport.size());
  ASSERT_TRUE(net.transport[0].only == members_and_relay());
  ASSERT_EQ(0u, net.overlays());

  // The registry names another address for a member.
  net.table.rows[2].endpoint = address(77);
  net.run(3);
  ASSERT_EQ(2u, net.transport.size());
  ASSERT_TRUE(net.transport[1].only->contains(address(77).get_ipv4()));
  ASSERT_EQ("isolated", net.state());

  net.relay = false;
  net.run(65);
  ASSERT_EQ("public", net.state());
  ASSERT_EQ("relay waiting", net.unmet());
  ASSERT_EQ(3u, net.transport.size());
  ASSERT_TRUE(!net.transport[2].only);
  ASSERT_TRUE(net.transport[0].number < net.transport[1].number);
  ASSERT_TRUE(net.transport[1].number < net.transport[2].number);
  ASSERT_EQ(overlays, net.overlays());

  // This was no lag, so ten minutes are enough.
  net.relay = true;
  net.run(610);
  ASSERT_EQ("isolated", net.state());
}

// The answers from before it left do not keep a node inside: the overlays are asked again all the time.
TEST(IsolationMode, AskedAgainInside) {
  Net net;
  net.enable();
  net.sources = false;
  net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
  net.start();
  net.run(610);
  ASSERT_EQ("isolated", net.state());
  net.run(600);
  ASSERT_EQ("isolated", net.state());

  net.answering[kBasechain].clear();
  net.run(50);
  ASSERT_EQ("isolated", net.state());
  net.run(15);
  ASSERT_EQ("public", net.state());
  ASSERT_EQ("internal-sources waiting", net.unmet());
}

// A member that answers pings need not give any data. What is missing then stops the chain or the shard
// client, and that brings the node back to where it can be had.
TEST(IsolationMode, ReturnsWhenMembersOnlyAnswerPings) {
  for (auto [part, shard] : {std::pair{&Net::chain, kMasterchain}, {&Net::shard_client, kBasechain}}) {
    Net net;
    net.enable();
    net.sources = false;
    net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
    net.start();
    net.run(610);
    ASSERT_EQ("isolated", net.state());

    net.*part = false;
    for (std::size_t i = 1; i <= 55; i++) {
      auto refused = net.download(shard);
      ASSERT_TRUE(refused->has_value() && refused->value().is_error());
      ASSERT_TRUE(net.downloads() == std::make_pair(i, std::size_t{0}));
      net.second();
    }
    ASSERT_EQ("isolated", net.state());
    net.run(10);
    ASSERT_EQ("public", net.state());
    // The pings are still answered.
    ASSERT_EQ("in-step waiting", net.unmet());

    // The next attempt asks the public network, and no member.
    auto next = net.download(shard);
    ASSERT_TRUE(!*next);
    ASSERT_TRUE(net.downloads() == std::make_pair(std::size_t{55}, std::size_t{1}));
  }
}

// The operator need not wait for that.
TEST(IsolationMode, OffOpensWhileMembersRefuse) {
  Net net;
  net.enable();
  net.sources = false;
  net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
  net.start();
  net.run(610);
  ASSERT_EQ("isolated", net.state());
  ASSERT_TRUE(net.download()->has_value());
  net.set_isolation(false).ensure();
  ASSERT_EQ("public", net.state());
  ASSERT_TRUE(!*net.download());
  ASSERT_TRUE(net.downloads() == std::make_pair(std::size_t{1}, std::size_t{1}));
}

TEST(IsolationMode, OffOpensAtOnce) {
  Net net;
  net.enable();
  net.start();
  net.run(3);
  auto overlays = net.overlays();
  net.run(605);
  ASSERT_EQ("isolated", net.state());

  // Nothing has to answer, and no second has to pass.
  net.set_isolation(false).ensure();
  ASSERT_EQ("public", net.state());
  ASSERT_EQ(2u, net.transport.size());
  ASSERT_TRUE(!net.transport.back().only);
  ASSERT_EQ(overlays, net.overlays());
  // It may be repeated to open everything again.
  net.set_isolation(false).ensure();
  ASSERT_EQ(3u, net.transport.size());
  ASSERT_TRUE(!net.transport.back().only && net.transport.back().number > net.transport[1].number);

  net.run(700);
  ASSERT_EQ("public", net.state());
  net.set_isolation(true).ensure();
  net.run(605);
  ASSERT_EQ("isolated", net.state());

  // A failure to store it does not keep the node in.
  td::mkdir(net.off_file()).ensure();
  ASSERT_TRUE(net.set_isolation(false).is_error());
  ASSERT_EQ("public", net.state());
  ASSERT_TRUE(!net.transport.back().only);
}

// The attempt to leave is given up before the overlays are gone. What is said about it afterwards, that
// it was replaced and that they are gone, does not touch the next attempt.
TEST(IsolationMode, GivesUpLeaving) {
  Net net;
  net.enable();
  net.start();
  net.run(3);
  auto overlays = net.overlays();
  net.hold_confirmations(true);
  net.run(605);
  ASSERT_EQ("leaving", net.state());
  ASSERT_EQ(0u, net.overlays());
  ASSERT_TRUE(net.transport.empty());

  net.set_isolation(false).ensure();
  ASSERT_EQ("public", net.state());
  ASSERT_EQ(overlays, net.overlays());
  ASSERT_EQ(1u, net.transport.size());
  ASSERT_TRUE(!net.transport[0].only);

  net.set_isolation(true).ensure();
  net.run(605);
  ASSERT_EQ("leaving", net.state());
  net.hold_confirmations(false);
  ASSERT_EQ("isolated", net.state());
  ASSERT_EQ(0u, net.overlays());
  ASSERT_EQ(2u, net.transport.size());
  ASSERT_TRUE(net.transport[1].only == members_and_relay());
}

namespace {

class CapturingLog final : public td::LogInterface {
 public:
  CapturingLog() : previous_(td::log_interface) {
    td::log_interface = this;
  }
  ~CapturingLog() override {
    td::log_interface = previous_;
  }
  void append(td::CSlice message, int level) override {
    previous_->append(message, level);
    text += message.str();
  }
  std::string text;

 private:
  td::LogInterface *previous_;
};

}  // namespace

// The log names the condition that has failed, and the failure to leave only if nothing else is wrong.
TEST(IsolationMode, TheLogNamesTheReasonNotToLeave) {
  for (bool shard_stops : {false, true}) {
    Net net;
    net.enable();
    net.start();
    net.run(3);
    net.hold_confirmations(true);
    net.run(605);
    ASSERT_EQ("leaving", net.state());
    if (shard_stops) {
      net.stop_shard();
    }
    CapturingLog log;
    net.replace_leaving();
    ASSERT_EQ("public", net.state());
    ASSERT_EQ(shard_stops, log.text.find("back to the public network, in-step: ") != std::string::npos);
    ASSERT_EQ(!shard_stops, log.text.find("back to the public network, cannot leave it: ") != std::string::npos);
  }
}

// Turned off while the transport has not said yet whether it is limited. Whatever it says afterwards, and
// in whatever order, does not touch the next isolation.
TEST(IsolationMode, OffWhileTheTransportHasNotAnswered) {
  for (bool limited : {true, false}) {
    for (std::size_t first : {0, 1}) {
      Net net;
      net.enable();
      net.hold_transport = true;
      net.start();
      net.run(3);
      auto overlays = net.overlays();
      net.run(605);
      ASSERT_EQ("isolated", net.state());
      ASSERT_EQ(1u, net.transport.size());
      ASSERT_EQ(0u, net.overlays());

      // The node is public at once, and does not wait for the transport.
      net.set_isolation(false).ensure();
      ASSERT_EQ("public", net.state());
      ASSERT_EQ(overlays, net.overlays());
      ASSERT_EQ(2u, net.transport.size());
      ASSERT_TRUE(!net.transport[1].only && net.transport[1].number > net.transport[0].number);

      net.set_isolation(true).ensure();
      net.run(605);
      ASSERT_EQ("isolated", net.state());
      ASSERT_EQ(3u, net.transport.size());
      auto answer = [&](std::size_t call) {
        net.answer_transport(call, limited ? td::Result<td::Unit>{td::Unit()} : td::Status::Error("cancelled"));
      };
      answer(first);
      answer(1 - first);
      net.run(3);
      ASSERT_EQ("isolated", net.state());
      ASSERT_EQ(0u, net.overlays());
      ASSERT_EQ(3u, net.transport.size());

      // Only the answer to the latest call counts.
      answer(2);
      ASSERT_EQ(limited ? "isolated" : "public", net.state());
      ASSERT_EQ(limited ? 0u : overlays, net.overlays());
      ASSERT_EQ(limited ? 3u : 4u, net.transport.size());
    }
  }
}

// The network gives its registry up while the node is isolated.
TEST(IsolationMode, ReturnsWhenParameter46IsRemoved) {
  Net net;
  net.enable();
  net.start();
  net.run(3);
  auto overlays = net.overlays();
  net.run(605);
  ASSERT_EQ("isolated", net.state());

  auto table = net.table;
  net.remove_registry();
  net.run(2);
  ASSERT_EQ("public", net.state());
  // The relays are gone with the registry.
  ASSERT_EQ("registry relay waiting", net.unmet());
  ASSERT_EQ(overlays, net.overlays());
  ASSERT_EQ(2u, net.transport.size());
  ASSERT_TRUE(!net.transport[1].only);
  net.run(1300);
  ASSERT_EQ("public", net.state());
  ASSERT_EQ(overlays, net.overlays());
  ASSERT_EQ(2u, net.transport.size());

  // There is one again.
  net.table = table;
  net.reason = RegistryReport::Reason::none;
  net.run(610);
  ASSERT_EQ("isolated", net.state());
  ASSERT_EQ(0u, net.overlays());
  ASSERT_TRUE(net.transport.back().only == members_and_relay());
}

// Who asks for the status changes nothing, even if the node has a reason to return.
TEST(IsolationMode, TheStatusDoesNotAct) {
  Net net;
  net.enable();
  net.start();
  net.run(608);
  ASSERT_EQ("isolated", net.state());
  net.stop_shard();
  ASSERT_EQ("isolated", net.state());
  ASSERT_EQ("", net.unmet());
  ASSERT_EQ(1u, net.transport.size());
  ASSERT_EQ(0u, net.overlays());
  net.second();
  ASSERT_EQ("public", net.state());
  ASSERT_EQ("in-step waiting", net.unmet());
  ASSERT_EQ(2u, net.transport.size());
}

// The validators remove the last relay from the registry, and later add it again.
TEST(IsolationMode, WithoutARelayInTheRegistryItReturns) {
  Net net;
  net.enable();
  net.start();
  net.run(3);
  auto overlays = net.overlays();
  net.run(605);
  ASSERT_EQ("isolated", net.state());
  auto relays = std::exchange(net.table.relays, {});
  net.run(2);
  ASSERT_EQ("public", net.state());
  ASSERT_EQ("relay waiting", net.unmet());
  ASSERT_EQ(overlays, net.overlays());
  ASSERT_TRUE(!net.transport.back().only);
  net.table.relays = relays;
  net.run(610);
  ASSERT_EQ("isolated", net.state());
  ASSERT_TRUE(net.transport.back().only == members_and_relay());
}

// The only relay is not where the registry says. The node stays in the public network until that is right, and
// does not go in and out.
TEST(IsolationMode, ARelayAtAnotherAddressKeepsItPublic) {
  Net net;
  net.enable();
  net.relay_at = address(77);
  net.start();
  std::vector<std::string> states;
  for (int i = 0; i < 2100; i++) {
    net.second();
    if (states.empty() || states.back() != net.state()) {
      states.push_back(net.state());
      LOG(INFO) << "after " << i << " s: " << states.back();
    }
  }
  ASSERT_EQ(1u, states.size());
  ASSERT_EQ("public", states[0]);
  ASSERT_TRUE(net.transport.empty());
  ASSERT_EQ("relay waiting", net.unmet());

  net.table.relays[0].endpoint = address(77);
  net.relay_at.reset();
  net.run(610);
  ASSERT_EQ("isolated", net.state());
  net.run(300);
  ASSERT_EQ("isolated", net.state());
}

// The snapshot and the state that decides who is admitted may be of two different blocks. For a new relay, a
// removed one and a new address, each first in the one and then in the other: whoever is not in both does not
// count, and the overlays follow the state alone.
TEST(IsolationMode, TheSnapshotIsOfAnotherBlock) {
  const std::set<AdnlNodeIdShort> none, one{id_of(kRelay)};
  const auto relay_missing = [](Net &net) {
    auto unmet = net.status().unmet;
    return unmet[1].condition == IsolationCondition::relay ? unmet[1].detail : "not missing";
  };
  const auto name = id_of(kRelay).bits256_value().to_hex();
  for (bool late : {true, false}) {
    // A new relay. It keeps asking before it is admitted.
    Net net;
    net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
    const auto relays = std::exchange(net.table.relays, {});
    net.start();
    net.run(3);
    ASSERT_EQ("none in the registry", relay_missing(net));
    net.table.relays = late ? decltype(relays){} : relays;
    net.listed = late ? one : none;
    net.run(3);
    ASSERT_TRUE(net.relays(kMasterchain) == (late ? one : none));
    ASSERT_TRUE(net.relays(kBasechain) == (late ? one : none));
    ASSERT_EQ(late ? name + " without a registered address" : "none in the registry", relay_missing(net));
    net.table.relays = relays;
    net.listed = one;
    net.run(3);
    ASSERT_TRUE(net.relays(kMasterchain) == one);
    ASSERT_EQ("option waiting", net.unmet());
  }
  for (bool late : {true, false}) {
    // One that is removed, while the node is isolated.
    Net net;
    net.enable();
    net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
    net.start();
    net.run(610);
    ASSERT_EQ("isolated", net.state());
    net.listed = late ? none : one;
    if (!late) {
      net.table.relays.clear();
    }
    net.run(2);
    ASSERT_TRUE(net.relays(kMasterchain) == (late ? none : one));
    ASSERT_EQ("public", net.state());
    ASSERT_EQ("relay waiting", net.unmet());
  }
  // Another address: the transport goes by the snapshot, and nothing changes for the overlays.
  Net net;
  net.enable();
  net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
  net.listed = one;
  net.start();
  net.run(610);
  ASSERT_EQ("isolated", net.state());
  net.changes(kMasterchain);
  net.table.relays[0].endpoint = address(78);
  net.run(3);
  ASSERT_EQ("isolated", net.state());
  ASSERT_TRUE(net.transport.back().only->contains(address(78).get_ipv4()));
  ASSERT_TRUE(!net.transport.back().only->contains(address(kRelay).get_ipv4()));
  ASSERT_TRUE(net.changes(kMasterchain).empty());
}

// What a relay showed before its removal is forgotten, also if it is added again a moment later.
TEST(IsolationMode, ARelayThatIsAddedAgainHasToShowItself) {
  Net net;
  net.enable();
  net.start();
  net.run(3);
  ASSERT_EQ("waiting", net.unmet());
  net.relay = false;
  net.run(2);
  ASSERT_EQ("waiting", net.unmet());
  const auto relays = std::exchange(net.table.relays, {});
  net.run(2);
  ASSERT_EQ("relay waiting", net.unmet());
  net.table.relays = relays;
  net.run(2);
  ASSERT_EQ("relay waiting", net.unmet());
  net.relay = true;
  net.run(2);
  ASSERT_EQ("waiting", net.unmet());
}

// The internal overlays are created once, with the list, and other
// members come and go in place. Only when the node itself stops being a validator, or becomes one, are they
// created again.
TEST(InternalOverlays, MembersChangeInPlace) {
  using Changes = std::vector<std::string>;
  Net net;
  net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
  net.start();
  net.run(5);
  const auto expect = [&](const Changes &changes) {
    net.run(2);
    const auto masterchain = net.changes(kMasterchain), basechain = net.changes(kBasechain);
    ASSERT_TRUE(masterchain == changes);
    ASSERT_TRUE(basechain == changes);
  };
  expect({"created with 4 and 1"});
  // A key block that changes nothing.
  net.key_block++;
  expect({});
  const std::vector<AdnlNodeIdShort> others{id_of(1), id_of(2), id_of(3), id_of(4)};
  auto with_own = others;
  with_own.push_back(net.own_id());
  net.members = with_own;
  net.key_block++;
  expect({"now 5"});
  net.listed = {id_of(kRelay + 1), id_of(kRelay + 2)};
  expect({"relays +2 -1"});
  // Listed itself, the node stays when it is no validator any more, but has to send in another way.
  net.listed->insert(net.own_id());
  expect({"relays +1 -0"});
  // It is created for the new set, and again at once for what the node now asks the others to send.
  net.members = others;
  net.key_block++;
  expect({"created with 4 and 3", "created with 4 and 3"});
  net.members = with_own;
  net.key_block++;
  expect({"created with 5 and 3", "created with 5 and 3"});
}

// The registry cannot be read: there are no relays until it can, and the new validators do not wait for that.
TEST(InternalOverlays, ValidatorsDoNotWaitForTheRegistry) {
  using Changes = std::vector<std::string>;
  Net net;
  net.answering = {{kMasterchain, {id_of(1)}}, {kBasechain, {id_of(1)}}};
  net.start();
  net.run(3);
  ASSERT_EQ(1u, net.relays(kMasterchain).size());
  net.changes(kMasterchain);
  net.incomplete = true;
  net.members = std::vector{net.own_id(), id_of(1), id_of(2), id_of(3), id_of(4)};
  net.key_block++;
  net.run(2);
  ASSERT_TRUE(net.changes(kMasterchain) == (Changes{"now 5", "relays +0 -1"}));
  net.incomplete = false;
  net.run(2);
  ASSERT_TRUE(net.changes(kMasterchain) == Changes{"relays +1 -0"});
}

TEST(IsolationMode, ARefusedTransportOpensAgain) {
  Net net;
  net.enable();
  net.refused = true;
  net.start();
  net.run(3);
  auto overlays = net.overlays();
  net.run(605);
  ASSERT_EQ("public", net.state());
  ASSERT_TRUE(net.transport.size() >= 2);
  ASSERT_TRUE(net.transport[0].only && !net.transport[1].only);
  ASSERT_EQ(overlays, net.overlays());
}

// The shard actor is gone, and the download it started ends with its connection and not with its timeout.
TEST(IsolationMode, ARunningDownloadFailsAtTheSwitch) {
  Net net;
  net.enable();
  net.start();
  net.run(3);
  std::vector<std::shared_ptr<std::optional<td::Status>>> running;
  while (net.state() == "public") {
    // Every second one starts, and none is older than that when the node leaves.
    running.push_back(net.download());
    ASSERT_TRUE(!*running.back());
    ASSERT_TRUE(running.size() < 700);
    net.second();
  }
  ASSERT_EQ("isolated", net.state());
  ASSERT_TRUE(running.back()->has_value());
  ASSERT_EQ("connection closed", running.back()->value().message());
  // Nobody public is asked any more.
  auto next = net.download();
  ASSERT_TRUE(next->has_value());
  ASSERT_EQ(ErrorCode::notready, next->value().code());
}

// The transport never says that it is limited. The node goes back all the same, with a new number, when a
// condition fails and when it is told to; it does not wait for the answer.
TEST(IsolationMode, ASilentTransportDoesNotKeepTheNode) {
  std::vector<td::Promise<td::Unit>> unanswered;  // The node uses it until net is gone.
  Net net;
  net.enable();
  net.options.isolation_.set_transport_ = [&](td::uint64 number, std::optional<std::set<td::uint32>> only,
                                              td::Promise<td::Unit> promise) {
    net.transport.push_back({number, std::move(only)});
    unanswered.push_back(std::move(promise));
  };
  net.start();
  net.run(3);
  auto overlays = net.overlays();
  net.run(605);
  ASSERT_EQ("isolated", net.state());
  ASSERT_EQ(1u, net.transport.size());

  net.relay = false;
  net.run(700);
  ASSERT_EQ("public", net.state());
  ASSERT_EQ(2u, net.transport.size());
  ASSERT_TRUE(!net.transport[1].only && net.transport[1].number > net.transport[0].number);
  ASSERT_EQ(overlays, net.overlays());

  net.relay = true;
  for (int i = 0; i < 4000 && net.state() == "public"; i++) {
    net.second();
  }
  ASSERT_EQ("isolated", net.state());
  net.set_isolation(false).ensure();
  ASSERT_EQ("public", net.state());
  ASSERT_EQ(4u, net.transport.size());
  ASSERT_TRUE(!net.transport[3].only && net.transport[3].number > net.transport[2].number);
  ASSERT_EQ(overlays, net.overlays());

  // The answers that come in the end belong to old numbers.
  net.in_scheduler([&] {
    for (auto &promise : std::exchange(unanswered, {})) {
      promise.set_error(td::Status::Error("late"));
    }
  });
  ASSERT_EQ("public", net.state());
  ASSERT_EQ(4u, net.transport.size());
}
