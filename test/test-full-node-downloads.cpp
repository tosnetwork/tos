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

    Copyright 2025-2026 TOS Blockchain Teams
*/
// How the production shard actor and the production actor of the validators' own
// overlay serve download queries: what each query asks of the validator
// manager, what it is answered, and what admission refuses. The overlay manager
// and the validator manager are stand-ins that record what they are asked.
//
// And how the production full node catches up with the masterchain: it takes
// one block after another through its masterchain shard, and tells the manager
// once that the first sync is complete.
//
// And which way a download takes: through the public overlay of its shard, or, if
// there is none, through the validators' own one, among the members that answer.
// A relay takes both for small things, the own one first.

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "adnl/adnl-ext-client.h"
#include "adnl/adnl-network-manager.h"
#include "adnl/adnl-peer-table.h"
#include "adnl/adnl.h"
#include "auto/tl/tos_api.hpp"
#include "block/workchain-execution-dispatch.h"
#include "common/checksum.h"
#include "keyring/keyring.h"
#include "overlay/overlays.h"
#include "quic/quic-sender.h"
#include "td/actor/actor.h"
#include "td/utils/JsonBuilder.h"
#include "td/utils/Time.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/path.h"
#include "td/utils/port/sleep.h"
#include "td/utils/tests.h"
#include "tl-utils/tl-utils.hpp"
#include "tos/tos-tl.hpp"
#include "validator/fabric.h"
#include "validator/full-node-fast-sync-overlays.hpp"
#include "validator/full-node-shard.hpp"
#include "validator/full-node.hpp"
#include "validator/impl/applied-ext-message-cleanup.hpp"
#include "validator/impl/ext-message-pool.hpp"
#include "validator/impl/shard.hpp"
#include "validator/manager.hpp"

namespace {

using namespace tos;
using namespace tos::validator;
using namespace tos::validator::fullnode;

td::Bits256 bits(td::uint8 fill) {
  td::Bits256 value;
  value.as_slice().fill(static_cast<char>(fill));
  return value;
}

const adnl::AdnlNodeIdShort kLocal{bits(0xb1)};
const adnl::AdnlNodeIdShort kPeer{bits(0xb2)};
const adnl::AdnlNodeIdShort kOtherPeer{bits(0xb3)};

BlockIdExt masterchain_block(BlockSeqno seqno) {
  return BlockIdExt{masterchainId, shardIdAll, seqno, bits(static_cast<td::uint8>(seqno)), bits(0x5a)};
}
const BlockIdExt kBlock = masterchain_block(7);
const BlockIdExt kZeroState = masterchain_block(0);
const BlockIdExt kShardBlock{basechainId, shardIdAll, 9, bits(0x21), bits(0x22)};

// The overlay manager's stand-in: it keeps the messages sent and drops the rest.
class Overlays final : public overlay::Overlays {
 public:
  std::vector<std::string> messages;

  void send_message(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                    td::BufferSlice data) override {
    CHECK(dst == kPeer);
    messages.push_back(data.as_slice().str());
  }
  // The peers the overlay knows, and the queries sent to them by name.
  std::vector<adnl::AdnlNodeIdShort> peers;
  struct Query {
    adnl::AdnlNodeIdShort to;
    adnl::AdnlNodeIdShort from;
    td::int32 type;
    overlay::OverlayIdShort overlay{};
    // Whether that is an own overlay of the validators.
    bool internal = false;
    // The seconds the peer has to answer.
    double time = 0;
    std::string data{};
  };
  std::map<std::string, std::vector<Query>> queries;
  // Everything but pings, in the order it was sent.
  std::vector<Query> downloads;
  // What a peer answers to such a query.
  std::function<td::Result<td::BufferSlice>(const Query &)> answer_download = [](const Query &) {
    return td::Status::Error("no network in this test");
  };
  // Takes the downloads instead of `answer_download`.
  std::function<void(td::Promise<td::BufferSlice>, td::Timestamp, td::BufferSlice)> transport;
  // Not answered until the test does it.
  bool hold_downloads = false;
  bool hold_internal = false;
  std::vector<std::function<void()>> held;
  // The pings of this local identity reach nobody.
  std::optional<adnl::AdnlNodeIdShort> cut_off;
  // The pings of this peer are answered when the test says so.
  std::optional<adnl::AdnlNodeIdShort> hold_pongs_of;
  std::map<overlay::OverlayIdShort, std::vector<std::function<void(bool)>>> held_pongs;
  // The peers that say what they support, and what each of them says.
  std::map<adnl::AdnlNodeIdShort, std::string> capabilities;
  std::map<overlay::OverlayIdShort, std::unique_ptr<Callback>> callbacks;
  // How often one peer was asked for, as a download without a neighbour does.
  size_t single_lookups = 0;

  void get_overlay_random_peers(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::uint32 count,
                                td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) override {
    single_lookups += count == 1;
    promise.set_value(std::vector<adnl::AdnlNodeIdShort>(peers));
  }
  void send_query(adnl::AdnlNodeIdShort dst, adnl::AdnlNodeIdShort src, overlay::OverlayIdShort id, std::string name,
                  td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice data,
                  td::uint64) override {
    Query query{dst,
                src,
                td::as<td::int32>(data.data()),
                id,
                own_callbacks.contains({src, id}),
                timeout.at() - td::Timestamp::now().at(),
                data.as_slice().str()};
    queries[name].push_back(query);
    if (name == "get_prepare_block" || name == "ping_member") {
      auto answer = cut_off == src ? capabilities.end() : capabilities.find(dst);
      if (hold_pongs_of == dst && answer != capabilities.end()) {
        held_pongs[id].push_back([promise = std::make_shared<td::Promise<td::BufferSlice>>(std::move(promise)),
                                  pong = answer->second](bool answered) {
          promise->set_result(answered ? td::Result<td::BufferSlice>(td::BufferSlice(pong))
                                       : td::Status::Error(ErrorCode::timeout, "no answer to a ping"));
        });
      } else if (answer != capabilities.end()) {
        promise.set_value(td::BufferSlice(answer->second));
      } else {
        promise.set_error(td::Status::Error(ErrorCode::timeout, "no answer to a ping"));
      }
      return;
    }
    downloads.push_back(query);
    if (transport) {
      transport(std::move(promise), timeout, std::move(data));
      return;
    }
    auto answer = [this, query, promise = std::make_shared<td::Promise<td::BufferSlice>>(std::move(promise))] {
      promise->set_result(answer_download(query));
    };
    if (hold_downloads || (hold_internal && query.internal)) {
      held.push_back(answer);
    } else {
      answer();
    }
  }
  void update_dht_node(td::actor::ActorId<dht::Dht>) override {
  }
  void create_public_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::unique_ptr<Callback>,
                             overlay::OverlayPrivacyRules, td::string) override {
  }
  void create_public_overlay_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdFull id, std::unique_ptr<Callback> callback,
                                overlay::OverlayPrivacyRules, td::string, overlay::OverlayOptions) override {
    callbacks[id.compute_short_id()] = std::move(callback);
  }
  // The validators' own overlays: each local identity has one of every shard.
  // Counts how often each was made.
  using OwnOverlay = std::pair<adnl::AdnlNodeIdShort, overlay::OverlayIdShort>;
  std::map<OwnOverlay, std::unique_ptr<Callback>> own_callbacks;
  std::map<OwnOverlay, size_t> own_created, own_updated;
  void create_semiprivate_overlay(adnl::AdnlNodeIdShort local, overlay::OverlayIdFull id,
                                  std::vector<adnl::AdnlNodeIdShort>, std::unique_ptr<Callback> callback,
                                  overlay::OverlayPrivacyRules, td::string, overlay::OverlayOptions) override {
    OwnOverlay key{local, id.compute_short_id()};
    own_callbacks[key] = std::move(callback);
    own_created[key]++;
  }
  void create_private_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                              std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string) override {
  }
  void create_private_overlay_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdFull, std::vector<adnl::AdnlNodeIdShort>,
                                 std::unique_ptr<Callback>, overlay::OverlayPrivacyRules, std::string,
                                 overlay::OverlayOptions) override {
  }
  void delete_overlay(adnl::AdnlNodeIdShort, overlay::OverlayIdShort) override {
  }
  void send_broadcast(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                         td::BufferSlice) override {
  }
  void send_broadcast_fec(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, td::BufferSlice) override {
  }
  void send_broadcast_fec_ex(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                             td::BufferSlice) override {
  }
  void send_broadcast_fec_with_extra(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                                     td::BufferSlice, td::BufferSlice) override {
  }
  void send_broadcast_plumtree_fec(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32,
                                   td::BufferSlice) override {
  }
  void send_broadcast_plumtree(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash, td::uint32, td::Bits256,
                               td::BufferSlice) override {
  }
  void get_plumtree_stats_records(
      adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
      td::Promise<std::vector<tl_object_ptr<tos_api::overlay_plumtreeStatsRecord>>> promise) override {
    promise.set_value({});
  }
  void set_privacy_rules(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, overlay::OverlayPrivacyRules,
                         td::uint64) override {
  }
  void update_certificate(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, PublicKeyHash,
                          std::shared_ptr<overlay::Certificate>) override {
  }
  void update_semiprivate_authorized_nodes(adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                                           std::vector<adnl::AdnlNodeIdShort>, std::vector<adnl::AdnlNodeIdShort>,
                                           td::uint64) override {
  }
  void update_root_member_list(adnl::AdnlNodeIdShort local, overlay::OverlayIdShort id,
                               std::vector<adnl::AdnlNodeIdShort>, overlay::OverlayPrivacyRules, td::uint64) override {
    own_updated[{local, id}]++;
  }
  void get_stats(td::Promise<tl_object_ptr<tos_api::engine_validator_overlaysStats>> promise) override {
    promise.set_error(td::Status::Error("no stats"));
  }
  void get_overlay_neighbours_count(adnl::AdnlNodeIdShort, overlay::OverlayIdShort,
                                    td::Promise<td::uint32> promise) override {
    promise.set_value(td::uint32{0});
  }
  void forget_peer(adnl::AdnlNodeIdShort, overlay::OverlayIdShort, adnl::AdnlNodeIdShort) override {
  }
};

// The network layer's stand-in, for which every local identity is there.
class Adnl final : public adnl::Adnl {
 public:
  void check_id_exists(adnl::AdnlNodeIdShort, td::Promise<bool> promise) override {
    promise.set_value(true);
  }
  void send_message(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::BufferSlice) override {
  }
  void send_message_ex(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::BufferSlice, td::uint32) override {
  }
  void send_query(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, std::string, td::Promise<td::BufferSlice> promise,
                  td::Timestamp, td::BufferSlice) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void send_query_ex(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, std::string, td::Promise<td::BufferSlice> promise,
                     td::Timestamp, td::BufferSlice, td::uint64) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void get_conn_ip_str(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::Promise<td::string> promise) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void add_peer(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdFull, adnl::AdnlAddressList) override {
  }
  void add_static_nodes_from_config(adnl::AdnlNodesList) override {
  }
  void add_id_ex(adnl::AdnlNodeIdFull, adnl::AdnlAddressList, td::uint8, td::uint32) override {
  }
  void del_id(adnl::AdnlNodeIdShort, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void subscribe(adnl::AdnlNodeIdShort, std::string, std::unique_ptr<Callback>) override {
  }
  void unsubscribe(adnl::AdnlNodeIdShort, std::string) override {
  }
  void register_dht_node(td::actor::ActorId<dht::Dht>) override {
  }
  void register_network_manager(td::actor::ActorId<adnl::AdnlNetworkManager>) override {
  }
  void get_addr_list(adnl::AdnlNodeIdShort, td::Promise<adnl::AdnlAddressList> promise) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void get_self_node(adnl::AdnlNodeIdShort, td::Promise<adnl::AdnlNode> promise) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void get_peer_node(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::Promise<adnl::AdnlNode> promise) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void create_ext_server(std::vector<adnl::AdnlNodeIdShort>, std::vector<td::uint16>,
                         td::Promise<td::actor::ActorOwn<adnl::AdnlExtServer>> promise) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void create_tunnel(
      adnl::AdnlNodeIdShort, td::uint32,
      td::Promise<std::pair<td::actor::ActorOwn<adnl::AdnlTunnel>, adnl::AdnlAddress>> promise) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }
  void get_stats(bool, td::Promise<tl_object_ptr<tos_api::adnl_stats>> promise) override {
    promise.set_error(td::Status::Error("no network in this test"));
  }

 protected:
  void add_protected_peers(adnl::AdnlNodeIdShort, std::vector<adnl::AdnlNodeIdShort>) override {
  }
  void remove_protected_peers(adnl::AdnlNodeIdShort, std::vector<adnl::AdnlNodeIdShort>) override {
  }
};

// The other shards of the masterchain. The basechain is split this often.
struct Shards {
  int split = 0;
  bool second_workchain = false;
};
const BlockIdExt kSecondWorkchainBlock{1, shardIdAll, 9, bits(0x23), bits(0x24)};

// The shards of the basechain after it was split this often.
std::vector<ShardIdFull> basechain_shards(int split) {
  std::vector<ShardIdFull> shards{ShardIdFull{basechainId}};
  for (int i = 0; i < split; i++) {
    for (auto shard : std::exchange(shards, {})) {
      shards.push_back(shard_child(shard, true));
      shards.push_back(shard_child(shard, false));
    }
  }
  return shards;
}

// A masterchain state, as far as the node reads it to know its overlays: the
// shards, the validators by their transport keys, and that there is a registry,
// without which a node does not leave the public overlays.
class OverlayState final : public MasterchainStateQ {
 public:
  OverlayState(BlockSeqno key_block, std::vector<adnl::AdnlNodeIdShort> validators, td::uint32 max_user_message_size,
               Shards shards)
      : MasterchainStateQ(masterchain_block(key_block), td::BufferSlice{})
      , key_block_(key_block)
      , validators_(std::move(validators))
      , max_user_message_size_(max_user_message_size)
      , shards_(shards) {
  }
  td::Result<td::optional<StdSmcAddress>> get_validator_registry_address() const override {
    return td::optional<StdSmcAddress>{bits(0x55)};
  }
  block::SizeLimitsConfig::ExtMsgLimits get_ext_msg_limits() const override {
    return {.max_size = max_user_message_size_};
  }
  std::vector<td::Ref<McShardHash>> get_shards() const override {
    std::vector<td::Ref<McShardHash>> result;
    auto add = [&](BlockIdExt id) { result.push_back(td::make_ref<block::McShardHash>(id, 0, 0)); };
    for (auto shard : basechain_shards(shards_.split)) {
      add(BlockIdExt{basechainId, shard.shard, 9, bits(0x21), bits(0x22)});
    }
    if (shards_.second_workchain) {
      add(kSecondWorkchainBlock);
    }
    return result;
  }
  td::uint32 monitor_min_split_depth(WorkchainId workchain) const override {
    return workchain == basechainId ? shards_.split : 0;
  }
  td::optional<NewConsensusConfig> get_new_consensus_config(WorkchainId) const override {
    return {};
  }
  BlockIdExt last_key_block_id() const override {
    return masterchain_block(key_block_);
  }
  td::Ref<block::ValidatorSet> get_total_validator_set(int next) const override {
    if (next != 0) {
      return {};
    }
    std::vector<ValidatorDescr> nodes;
    for (auto &id : validators_) {
      nodes.emplace_back(Ed25519_PublicKey{id.bits256_value()}, 1, id.bits256_value());
    }
    return td::Ref<block::ValidatorSet>{true, 0, ShardIdFull{}, std::move(nodes)};
  }

 private:
  BlockSeqno key_block_;
  std::vector<adnl::AdnlNodeIdShort> validators_;
  td::uint32 max_user_message_size_;
  Shards shards_;
};

// A stored block, as far as a download reads it.
class StoredBlock final : public BlockData {
 public:
  explicit StoredBlock(BlockIdExt id) : id_(id) {
  }
  StoredBlock *make_copy() const override {
    return new StoredBlock(id_);
  }
  td::BufferSlice data() const override {
    return td::BufferSlice("data");
  }
  FileHash file_hash() const override {
    return id_.file_hash;
  }
  BlockIdExt block_id() const override {
    return id_;
  }
  td::Ref<vm::Cell> root_cell() const override {
    return {};
  }

 private:
  BlockIdExt id_;
};

// How the validator manager's stand-in answers the reads of a query.
enum class Answers {
  found,    // with data, and with a handle that has everything
  missing,  // with an error
  held,     // not until the test says so
};

// The production validator manager with its start-up suppressed. It records
// every read a query handler asks of it, with the arguments.
class Manager final : public ValidatorManagerImpl {
 public:
  Manager(BlockIdExt zero_id, std::string root)
      : ValidatorManagerImpl(ValidatorManagerOptions::create(zero_id, zero_id), std::move(root), {}, {}, {}, {}) {
  }
  void start_up() override {
  }

  Answers answers = Answers::missing;
  std::vector<std::string> calls;
  std::vector<std::function<void()>> held;

  void get_next_block(BlockIdExt id, td::Promise<BlockHandle> promise) override {
    answer("get_next_block " + id.to_str(), std::move(promise), [id] { return full_handle(id); });
  }
  void get_block_handle(BlockIdExt id, bool force, td::Promise<BlockHandle> promise) override {
    if (auto it = stored.find(id); it != stored.end()) {
      promise.set_value(BlockHandle{it->second});
      return;
    }
    if (force && answers == Answers::missing) {
      // For a download the manager makes a handle of what it does not have.
      promise.set_value(create_empty_block_handle(id));
      return;
    }
    answer("get_block_handle " + id.to_str() + (force ? " force" : ""), std::move(promise),
           [id] { return full_handle(id); });
  }
  void get_block_data(BlockHandle handle, td::Promise<td::BufferSlice> promise) override {
    data("get_block_data " + handle->id().to_str(), std::move(promise));
  }
  void get_block_proof(BlockHandle handle, td::Promise<td::BufferSlice> promise) override {
    data("get_block_proof " + handle->id().to_str(), std::move(promise));
  }
  void get_block_proof_link(BlockHandle handle, td::Promise<td::BufferSlice> promise) override {
    data("get_block_proof_link " + handle->id().to_str(), std::move(promise));
  }
  void get_key_block_proof(BlockIdExt id, td::Promise<td::BufferSlice> promise) override {
    data("get_key_block_proof " + id.to_str(), std::move(promise));
  }
  void get_key_block_proof_link(BlockIdExt id, td::Promise<td::BufferSlice> promise) override {
    data("get_key_block_proof_link " + id.to_str(), std::move(promise));
  }
  void check_zero_state_exists(BlockIdExt id, td::Promise<bool> promise) override {
    answer("check_zero_state_exists " + id.to_str(), std::move(promise), [] { return true; });
  }
  void get_zero_state(BlockIdExt id, td::Promise<td::BufferSlice> promise) override {
    data("get_zero_state " + id.to_str(), std::move(promise));
  }
  void get_persistent_state_size(BlockIdExt id, BlockIdExt mc_id, PersistentStateType type,
                                 td::Promise<td::uint64> promise) override {
    answer("get_persistent_state_size " + id.to_str() + " " + mc_id.to_str() + " " +
               persistent_state_type_to_string(id.shard_full(), type),
           std::move(promise), [] { return td::uint64{77}; });
  }
  void get_persistent_state_slice(BlockIdExt id, BlockIdExt mc_id, PersistentStateType type, td::int64 offset,
                                  td::int64 max_length, td::Promise<td::BufferSlice> promise) override {
    data("get_persistent_state_slice " + id.to_str() + " " + mc_id.to_str() + " " +
             persistent_state_type_to_string(id.shard_full(), type) + " " + std::to_string(offset) + " " +
             std::to_string(max_length),
         std::move(promise));
  }
  void get_next_key_blocks(BlockIdExt id, td::uint32 count, td::Promise<std::vector<BlockIdExt>> promise) override {
    answer("get_next_key_blocks " + id.to_str() + " " + std::to_string(count), std::move(promise),
           [] { return std::vector<BlockIdExt>{masterchain_block(8)}; });
  }
  void get_archive_id(BlockSeqno seqno, ShardIdFull prefix, td::Promise<td::uint64> promise) override {
    answer("get_archive_id " + std::to_string(seqno) + " " + prefix.to_str(), std::move(promise),
           [] { return td::uint64{99}; });
  }
  void get_archive_slice(td::uint64 id, td::uint64 offset, td::uint32 limit,
                         td::Promise<td::BufferSlice> promise) override {
    data("get_archive_slice " + std::to_string(id) + " " + std::to_string(offset) + " " + std::to_string(limit),
         std::move(promise));
  }

  void get_download_token(size_t, td::uint32, td::Timestamp,
                          td::Promise<std::unique_ptr<ActionToken>> promise) override {
    promise.set_value(std::make_unique<ActionToken>());
  }
  void get_persistent_state(BlockIdExt, BlockIdExt, PersistentStateType,
                            td::Promise<td::BufferSlice> promise) override {
    promise.set_error(td::Status::Error(ErrorCode::notready, "not here"));
  }
  void validate_block_is_next_proof(BlockIdExt, BlockIdExt, td::BufferSlice, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void validate_block_proof(BlockIdExt, td::BufferSlice, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void validate_block_proof_rel(BlockIdExt, BlockIdExt, td::BufferSlice, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }

  // Blocks a download finds in the database, and the order they were taken in.
  std::map<BlockIdExt, BlockHandle> stored;
  std::vector<BlockSeqno> taken;
  void get_block_data_from_db(ConstBlockHandle handle, td::Promise<td::Ref<BlockData>> promise) override {
    promise.set_value(td::Ref<BlockData>{td::Ref<StoredBlock>{true, handle->id()}});
  }
  void validate_block(ReceivedBlock block, td::Promise<BlockHandle> promise) override {
    taken.push_back(block.id.seqno());
    promise.set_value(BlockHandle{stored.at(block.id)});
  }

  std::unique_ptr<Callback> callback;
  size_t sync_completions = 0;
  void install_callback(std::unique_ptr<Callback> value, td::Promise<td::Unit> promise) override {
    callback = std::move(value);
    promise.set_value(td::Unit());
  }
  void sync_complete(td::Promise<td::Unit> promise) override {
    sync_completions++;
    promise.set_value(td::Unit());
  }
  void register_stats_provider(
      td::uint64, std::string,
      std::function<void(td::Promise<std::vector<std::pair<std::string, std::string>>>)>) override {
  }
  void unregister_stats_provider(td::uint64) override {
  }

  void release() {
    for (auto &answer : std::exchange(held, {})) {
      answer();
    }
  }

 private:
  static BlockHandle full_handle(BlockIdExt id) {
    auto handle = create_empty_block_handle(id);
    handle->set_received();
    handle->set_proof();
    handle->set_proof_link();
    // Nothing stores this handle: mark what was set as written.
    handle->flushed_upto(handle->version());
    return handle;
  }
  void data(std::string call, td::Promise<td::BufferSlice> promise) {
    answer(std::move(call), std::move(promise), [] { return td::BufferSlice("data"); });
  }
  template <class T, class F>
  void answer(std::string call, td::Promise<T> promise, F value) {
    calls.push_back(std::move(call));
    if (answers == Answers::missing) {
      promise.set_error(td::Status::Error(ErrorCode::notready, "not here"));
    } else if (answers == Answers::found) {
      promise.set_value(value());
    } else {
      auto shared = std::make_shared<td::Promise<T>>(std::move(promise));
      held.push_back([shared, value] { shared->set_value(value()); });
    }
  }
};

using Limiter = std::shared_ptr<FullNodeRateLimiter>;

Limiter make_limiter(size_t scale) {
  // A window that does not pass during a test. The production allowances are
  // those of scale 1.
  return make_full_node_rate_limiter(full_node_rate_limits(3600.0, k_default_ratelimit_global * scale,
                                                           k_default_ratelimit_heavy * scale,
                                                           k_default_ratelimit_medium * scale));
}

// The overlay on which the queries arrive: the public one of a shard, or the
// validators' own of the same shard.
enum class Route { open, own };

// One production actor that serves queries, between the two stand-ins.
class Harness {
 public:
  explicit Harness(Limiter limiter, bool active = true, Route route = Route::open)
      : directory_(td::mkdtemp(td::get_temporary_dir(), "full-node-downloads").move_as_ok()), scheduler_({0}, true) {
    scheduler_.run_in_context([&] {
      overlays_ = td::actor::create_actor<Overlays>("overlays");
      manager_ = td::actor::create_actor<Manager>("manager", kZeroState, directory_ + "/db");
      if (route == Route::own) {
        adnl_ = td::actor::create_actor<Adnl>("adnl");
        own_ = td::actor::create_actor<FullNodeFastSyncOverlay>(
            "own overlay", kLocal, ShardIdFull{basechainId}, bits(0x5a),
            std::vector<adnl::AdnlNodeIdShort>{kLocal, kPeer, kOtherPeer}, std::set<adnl::AdnlNodeIdShort>{}, false,
            false, /*send_twostep_sign_overlay_id=*/false, true, 1.0, td::actor::ActorId<keyring::Keyring>{},
            adnl_.get(), overlays_.get(), manager_.get(), td::actor::ActorId<FullNode>{}, 65535, 1, limiter,
            std::make_shared<RefusalAnswerBudget>(), std::set<adnl::AdnlNodeIdShort>{kLocal},
            ArchiveBudget<adnl::AdnlNodeIdShort>{}, std::make_shared<std::atomic<size_t>>(0));
        return;
      }
      shard_ = td::actor::create_actor<FullNodeShardImpl>(
          "shard", ShardIdFull{basechainId}, PublicKeyHash{bits(0xc0)}, kLocal, bits(0x5a), FullNodeOptions{}, limiter,
          std::make_shared<RefusalAnswerBudget>(), td::actor::ActorId<keyring::Keyring>{},
          td::actor::ActorId<adnl::Adnl>{}, overlays_.get(), manager_.get(), td::actor::ActorId<adnl::AdnlExtClient>{},
          td::actor::ActorId<FullNode>{}, active, false);
    });
    settle();
  }
  ~Harness() {
    scheduler_.run_in_context([&] {
      shard_.reset();
      own_.reset();
      manager_.reset();
      overlays_.reset();
      adnl_.reset();
    });
    settle();
    scheduler_.stop();
    td::rmrf(directory_).ignore();
  }

  using Answer = std::shared_ptr<std::optional<std::string>>;

  // Sends the bytes of one query. The answer stays empty until one came.
  Answer send(td::BufferSlice query, adnl::AdnlNodeIdShort from = kPeer) {
    auto answer = std::make_shared<std::optional<std::string>>();
    auto promise = td::PromiseCreator::lambda([answer](td::Result<adnl::AdnlQueryAnswer> R) {
      CHECK(!answer->has_value());
      *answer = R.is_ok() ? R.ok().data.as_slice().str() : "error: " + R.error().message().str();
    });
    scheduler_.run_in_context([&] {
      if (!own_.empty()) {
        // By the way a query takes from the overlay.
        auto &[id, callback] = *overlays().own_callbacks.begin();
        callback->receive_query_ex(from, id.second, std::move(query), std::move(promise));
        return;
      }
      td::actor::send_closure(shard_, &FullNodeShardImpl::receive_query, from, std::move(query), std::move(promise));
    });
    settle();
    return answer;
  }
  template <class T, class... Args>
  std::string ask(Args &&...args) {
    auto answer = send(create_serialize_tl_object<T>(std::forward<Args>(args)...));
    CHECK(answer->has_value());
    return **answer;
  }
  // What the validator manager was asked since the last look.
  std::vector<std::string> calls() {
    return std::exchange(manager().calls, {});
  }
  void drop_shard() {
    scheduler_.run_in_context([&] {
      shard_.reset();
      own_.reset();
    });
    settle();
  }
  void release() {
    scheduler_.run_in_context([&] {
      manager().release();
      for (auto &answer : std::exchange(overlays().held, {})) {
        answer();
      }
    });
    settle();
  }
  // Downloads a block with the route of the overlay the harness was made with,
  // which may be gone by now.
  Answer download(td::actor::ActorId<FullNodeFastSyncOverlay> overlay, BlockIdExt id) {
    auto answer = std::make_shared<std::optional<std::string>>();
    td::Promise<ReceivedBlock> promise = [answer](td::Result<ReceivedBlock> R) {
      *answer = R.is_ok() ? "block" : "error: " + R.error().message().str();
    };
    scheduler_.run_in_context([&] {
      td::actor::send_closure(
          overlay, &FullNodeFastSyncOverlay::with_route,
          td::PromiseCreator::lambda([id, promise = std::move(promise)](td::Result<DownloadRoute *> R) mutable {
            TRY_RESULT_PROMISE(promise, route, std::move(R));
            route->download_block(id, 1, td::Timestamp::in(10.0), std::move(promise));
          }));
    });
    settle();
    return answer;
  }
  td::actor::ActorId<FullNodeFastSyncOverlay> own_overlay() {
    return own_.get();
  }
  void settle_for(double seconds) {
    auto end = td::Timestamp::in(seconds);
    while (!end.is_in_past(td::Timestamp::now())) {
      scheduler_.run(0.01);
    }
  }
  Manager &manager() {
    return manager_.get_actor_unsafe();
  }
  Overlays &overlays() {
    return overlays_.get_actor_unsafe();
  }
  void settle() {
    for (int i = 0; i < 64; i++) {
      scheduler_.run(0);
    }
  }

 private:
  std::string directory_;
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<Overlays> overlays_;
  td::actor::ActorOwn<Manager> manager_;
  td::actor::ActorOwn<FullNodeShardImpl> shard_;
  td::actor::ActorOwn<Adnl> adnl_;
  td::actor::ActorOwn<FullNodeFastSyncOverlay> own_;
};

}  // namespace

namespace {

// The external master of a node that downloads everything from it. It has nothing.
class ExternalMaster final : public adnl::AdnlExtClient {
 public:
  size_t asked = 0;
  void check_ready(td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void send_query(std::string, td::BufferSlice, td::Timestamp, td::Promise<td::BufferSlice> promise) override {
    asked++;
    promise.set_error(td::Status::Error(ErrorCode::notready, "not here"));
  }
};

// The production full node with its production masterchain shard. A worker
// thread runs the actors, so the test looks at the stand-ins only on their own.
// A node with real sockets on loopback, which answers no query but an empty one.
class QuicNode {
 public:
  QuicNode(const std::string &directory, td::uint8 seed, td::uint16 port) : key_(privkeys::Ed25519{bits(seed)}) {
    td::mkdir(directory).ensure();
    td::IPAddress address;
    address.init_ipv4_port("127.0.0.1", port).ensure();
    addresses_.add_udp_adnl_address(address).ensure();
    addresses_.set_version(static_cast<td::int32>(td::Clocks::system()));
    addresses_.set_reinit_date(adnl::Adnl::adnl_start_time());
    keyring_ = keyring::Keyring::create(directory);
    ports_ = adnl::AdnlNetworkManager::create(port);
    adnl_ = adnl::Adnl::create(directory, keyring_.get());
    td::actor::send_closure(adnl_, &adnl::Adnl::register_network_manager, ports_.get());
    adnl::AdnlCategoryMask category;
    category[0] = true;
    td::actor::send_closure(ports_, &adnl::AdnlNetworkManager::add_self_addr, address, category, 0);
    td::actor::send_closure(keyring_, &keyring::Keyring::add_key, key_, true,
                            [](td::Result<td::Unit> R) { R.ensure(); });
    td::actor::send_closure(adnl_, &adnl::Adnl::add_id, full_id(), addresses_, td::uint8{0});
    quic_ = td::actor::create_actor<quic::QuicSender>(
        "quic", td::actor::actor_dynamic_cast<adnl::AdnlPeerTable>(adnl_.get()), keyring_.get());
    td::actor::send_closure(quic_, &quic::QuicSender::add_id, full_id().compute_short_id());

    class Silent final : public adnl::Adnl::Callback {
     public:
      void receive_message(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::BufferSlice) override {
      }
      void receive_query(adnl::AdnlNodeIdShort, adnl::AdnlNodeIdShort, td::BufferSlice data,
                         td::Promise<td::BufferSlice> promise) override {
        if (data.size() == 1) {
          promise.set_value(td::BufferSlice("ready"));
        } else {
          unanswered_.push_back(std::move(promise));
        }
      }

     private:
      std::vector<td::Promise<td::BufferSlice>> unanswered_;
    };
    td::actor::send_closure(adnl_, &adnl::Adnl::subscribe, full_id().compute_short_id(), "Q",
                            std::make_unique<Silent>());
  }
  void add_peer(const QuicNode &peer) {
    td::actor::send_closure(adnl_, &adnl::Adnl::add_peer, full_id().compute_short_id(), peer.full_id(),
                            peer.addresses_);
  }
  void ask(const QuicNode &peer, td::Slice data, td::Timestamp timeout, td::Promise<td::BufferSlice> promise) {
    td::actor::send_closure(quic_, &quic::QuicSender::send_query_ex, full_id().compute_short_id(),
                            peer.full_id().compute_short_id(), "test", std::move(promise), timeout,
                            td::BufferSlice("Q" + data.str()), td::uint64{1 << 20});
  }

 private:
  adnl::AdnlNodeIdFull full_id() const {
    return adnl::AdnlNodeIdFull{key_.compute_public_key()};
  }

  PrivateKey key_;
  adnl::AdnlAddressList addresses_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<adnl::AdnlNetworkManager> ports_;
  td::actor::ActorOwn<adnl::Adnl> adnl_;
  td::actor::ActorOwn<quic::QuicSender> quic_;
};

class NodeHarness {
  // Runs the function on the actor and returns what it says.
  template <class A, class F>
  auto on(td::actor::ActorOwn<A> &actor, F function) {
    std::optional<decltype(function(actor.get_actor_unsafe()))> result;
    std::atomic<bool> done{false};
    scheduler_.run_in_context([&] {
      td::actor::send_lambda(actor.get(), [&] {
        result = function(actor.get_actor_unsafe());
        done = true;
      });
    });
    while (!done) {
      scheduler_.run(0.001);
    }
    return std::move(*result);
  }

  NodeHarness(double initial_sync_delay, std::vector<adnl::AdnlNodeIdShort> peers,
              std::map<adnl::AdnlNodeIdShort, std::string> capabilities, bool with_external_master)
      : directory_(td::mkdtemp(td::get_temporary_dir(), "full-node-catch-up").move_as_ok()), scheduler_({1}) {
    FullNodeOptions options;
    options.initial_sync_delay_ = initial_sync_delay;
    // A window that does not pass during a test.
    options.ratelimit_window_size_ = 3600.0;
    scheduler_.run_in_context([&] {
      keyring_ = keyring::Keyring::create(directory_ + "/keyring");
      overlays_ = td::actor::create_actor<Overlays>("overlays");
      // The node looks for peers once at the start, and then not for many seconds.
      overlays_.get_actor_unsafe().peers = std::move(peers);
      overlays_.get_actor_unsafe().capabilities = std::move(capabilities);
      manager_ = td::actor::create_actor<Manager>("manager", kZeroState, directory_ + "/db");
      adnl_ = td::actor::create_actor<Adnl>("adnl");
      if (with_external_master) {
        external_master_ = td::actor::create_actor<ExternalMaster>("external master");
      }
      node_ = td::actor::create_actor<FullNodeImpl>("full node", kLocal, bits(0x5a), options, keyring_.get(),
                                                    adnl_.get(), td::actor::ActorId<dht::Dht>{}, overlays_.get(),
                                                    manager_.get(), external_master_.get(), directory_,
                                                    [](td::Result<td::Unit> R) { R.ensure(); });
    });
    run_until([&] { return on(manager_, [](Manager &manager) { return manager.callback != nullptr; }); });
  }

 public:
  // Catching up never ends, and a node that goes away before that is a fatal error. So a node is stopped at the end of
  // its test, and not destroyed.
  static NodeHarness &create(double initial_sync_delay, std::vector<adnl::AdnlNodeIdShort> peers = {},
                             std::map<adnl::AdnlNodeIdShort, std::string> capabilities = {},
                             bool with_external_master = false) {
    return *new NodeHarness(initial_sync_delay, std::move(peers), std::move(capabilities), with_external_master);
  }
  // Holds the only thread of the node for good. Otherwise the node goes on beside the tests that follow, and while the
  // process ends. Stopping the scheduler would drop what the catching up waits for, which is a fatal error too.
  void finish() {
    auto held = std::make_shared<std::atomic<bool>>(false);
    scheduler_.run_in_context([&] {
      td::actor::send_lambda_later(node_.get(), [held] {
        held->store(true);
        while (true) {
          td::usleep_for(1000000);
        }
      });
    });
    run_until([&] { return held->load(); });
    td::rmrf(directory_).ignore();
  }

  // Puts block `seqno`, made `age` seconds ago, into the database.
  void store(BlockSeqno seqno, td::int32 age) {
    on(manager_, [&](Manager &manager) {
      auto handle = create_empty_block_handle(masterchain_block(seqno));
      handle->set_received();
      handle->set_proof();
      handle->set_split(false);
      handle->set_unix_time(static_cast<UnixTime>(td::Clocks::system()) - age);
      handle->flushed_upto(handle->version());
      manager.stored[handle->id()] = handle;
      auto prev = manager.stored.find(masterchain_block(seqno - 1));
      if (prev != manager.stored.end()) {
        prev->second->set_next(handle->id());
        prev->second->flushed_upto(prev->second->version());
      }
      return true;
    });
  }
  void start_from(BlockSeqno seqno) {
    on(manager_, [&](Manager &manager) {
      manager.callback->initial_read_complete(manager.stored.at(masterchain_block(seqno)));
      return true;
    });
  }
  void set_peers(std::vector<adnl::AdnlNodeIdShort> peers) {
    on(overlays_, [&](Overlays &overlays) {
      overlays.peers = std::move(peers);
      return true;
    });
  }
  std::vector<BlockSeqno> taken() {
    return on(manager_, [](Manager &manager) { return manager.taken; });
  }
  size_t sync_completions() {
    return on(manager_, [](Manager &manager) { return manager.sync_completions; });
  }
  size_t single_lookups() {
    return on(overlays_, [](Overlays &overlays) { return overlays.single_lookups; });
  }
  std::vector<Overlays::Query> queries(const std::string &name) {
    return on(overlays_, [&](Overlays &overlays) { return overlays.queries[name]; });
  }
  // The node has one more validator identity.
  void add_validator_identity(adnl::AdnlNodeIdShort id) {
    scheduler_.run_in_context([&] { td::actor::send_closure(node_, &FullNodeImpl::add_validator_adnl_id, id); });
    run_for(0.05);
  }
  void remove_validator_identity(adnl::AdnlNodeIdShort id) {
    scheduler_.run_in_context([&] { td::actor::send_closure(node_, &FullNodeImpl::del_validator_adnl_id, id); });
    run_for(0.05);
  }
  // The node goes by another identity of its own.
  void change_identity(adnl::AdnlNodeIdShort id) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::update_adnl_id, id, [](td::Result<td::Unit> R) { R.ensure(); });
    });
    run_for(0.05);
  }
  // The masterchain goes on, with these validators and shards. The node follows
  // the masterchain and the basechain.
  void new_state(BlockSeqno key_block, std::vector<adnl::AdnlNodeIdShort> validators,
                 td::uint32 max_user_message_size = 65535, Shards shards = {}) {
    on(manager_, [&](Manager &manager) {
      std::set<ShardIdFull> followed{ShardIdFull{masterchainId}};
      for (auto shard : basechain_shards(shards.split)) {
        followed.insert(shard);
      }
      manager.callback->on_new_masterchain_block(
          td::Ref<MasterchainState>{
              td::Ref<OverlayState>{true, key_block, std::move(validators), max_user_message_size, shards}},
          std::move(followed));
      return true;
    });
    run_for(0.05);
  }
  std::map<Overlays::OwnOverlay, size_t> own_overlays_created() {
    return on(overlays_, [](Overlays &overlays) { return overlays.own_created; });
  }
  std::map<Overlays::OwnOverlay, size_t> own_overlays_updated() {
    return on(overlays_, [](Overlays &overlays) { return overlays.own_updated; });
  }
  void leave_public_overlays() {
    std::atomic<bool> left{false};
    on(node_, [&](FullNodeImpl &node) {
      node.leave_public_overlays([&](td::Result<td::Unit> R) {
        R.ensure();
        left = true;
      });
      return true;
    });
    run_until([&] { return left.load(); });
  }
  size_t external_master_asked() {
    return on(external_master_, [](ExternalMaster &master) { return master.asked; });
  }
  // The members that answer pings and say what they support.
  void set_answering(std::vector<adnl::AdnlNodeIdShort> ids) {
    const auto capabilities = create_serialize_tl_object<tos_api::tosNode_capabilities>(3, 3, 0);
    on(overlays_, [&](Overlays &overlays) {
      overlays.capabilities.clear();
      for (auto id : ids) {
        overlays.capabilities[id] = capabilities.as_slice().str();
      }
      return true;
    });
  }
  // This member answers its pings with these bytes.
  void set_pong(adnl::AdnlNodeIdShort id, std::string pong) {
    on(overlays_, [&](Overlays &overlays) { return overlays.capabilities[id] = std::move(pong), true; });
  }
  void cut_off(adnl::AdnlNodeIdShort local) {
    on(overlays_, [&](Overlays &overlays) { return overlays.cut_off = local, true; });
  }
  void hold_pongs_of(adnl::AdnlNodeIdShort id) {
    on(overlays_, [&](Overlays &overlays) { return overlays.hold_pongs_of = id, true; });
  }
  // In each own overlay the first or the last of the held pings is answered, or ends without an answer.
  void release_pong(bool first, bool answered = true) {
    on(overlays_, [&](Overlays &overlays) {
      CHECK(!overlays.held_pongs.empty());
      for (auto &[_, pongs] : overlays.held_pongs) {
        auto it = first ? pongs.begin() : std::prev(pongs.end());
        (*it)(answered);
        pongs.erase(it);
      }
      return true;
    });
    run_for(0.05);
  }
  // The members take the downloads and say nothing until the test lets them.
  void hold_internal_downloads() {
    on(overlays_, [](Overlays &overlays) { return overlays.hold_internal = true; });
  }
  size_t release_internal_downloads() {
    const auto released = on(overlays_, [](Overlays &overlays) {
      overlays.hold_internal = false;
      auto held = std::exchange(overlays.held, {});
      for (auto &answer : held) {
        answer();
      }
      return held.size();
    });
    run_for(0.1);
    return released;
  }
  void set_answer(std::function<td::Result<td::BufferSlice>(const Overlays::Query &)> answer) {
    on(overlays_, [&](Overlays &overlays) { return overlays.answer_download = std::move(answer), true; });
  }
  // From now on every download goes over QUIC to a peer that takes the query and says nothing.
  void ask_a_silent_peer_over_quic(td::uint16 port) {
    scheduler_.run_in_context([&] {
      quic_ = std::make_unique<QuicNode>(directory_ + "/quic", td::uint8{0x71}, port);
      silent_ = std::make_unique<QuicNode>(directory_ + "/silent", td::uint8{0x72}, static_cast<td::uint16>(port + 1));
      quic_->add_peer(*silent_);
      silent_->add_peer(*quic_);
    });
    // Keys and ports are registered in the background, so the first queries can fail. All tries together have
    // one deadline.
    const auto deadline = td::Timestamp::in(15.0);
    td::Status last = td::Status::Error("no query was sent");
    while (last.is_error() && !deadline.is_in_past()) {
      std::atomic<bool> done{false};
      scheduler_.run_in_context([&] {
        auto timeout = td::Timestamp::in(2.0);
        timeout.relax(deadline);
        quic_->ask(*silent_, "", timeout, [&](td::Result<td::BufferSlice> R) {
          last = R.is_ok() ? td::Status::OK() : R.move_as_error();
          done = true;
        });
      });
      run_until([&] { return done.load(); });
      run_for(0.05);
    }
    LOG_CHECK(last.is_ok()) << "the QUIC connection to the silent peer is not ready: " << last;
    on(overlays_, [&](Overlays &overlays) {
      overlays.transport = [this](td::Promise<td::BufferSlice> promise, td::Timestamp timeout, td::BufferSlice data) {
        quic_->ask(*silent_, data.as_slice(), timeout, std::move(promise));
      };
      return true;
    });
  }
  // The sources of an identity in the own overlay of a shard, with the time of
  // the last answer.
  std::map<adnl::AdnlNodeIdShort, double> last_answers(adnl::AdnlNodeIdShort local,
                                                       ShardIdFull shard = ShardIdFull{masterchainId}) {
    std::atomic<bool> done{false};
    std::map<adnl::AdnlNodeIdShort, double> answers;
    on(node_, [&](FullNodeImpl &node) {
      node.get_internal_sources(local, [&](td::Result<std::map<ShardIdFull, std::vector<InternalSource>>> R) {
        auto by_shard = R.move_as_ok();
        for (auto &source : by_shard[shard]) {
          answers[source.id] = source.last_answer.at();
        }
        done = true;
      });
      return true;
    });
    run_until([&] { return done.load(); });
    return answers;
  }
  std::vector<adnl::AdnlNodeIdShort> sources(adnl::AdnlNodeIdShort local) {
    std::vector<adnl::AdnlNodeIdShort> ids;
    for (auto [id, last_answer] : last_answers(local)) {
      CHECK(last_answer > td::Timestamp::now().at() - 60.0);
      ids.push_back(id);
    }
    return ids;
  }
  std::vector<Overlays::Query> downloads() {
    return on(overlays_, [](Overlays &overlays) { return overlays.downloads; });
  }
  std::vector<Overlays::Query> pings() {
    return queries("ping_member");
  }
  using Request = std::function<void(FullNodeImpl &, std::function<void(td::Status)>)>;
  // Runs one download to its end and says what it asked in turn, and its result.
  std::pair<std::vector<Overlays::Query>, td::Status> download_all(const Request &request) {
    auto before = downloads().size();
    std::atomic<bool> done{false};
    td::Status result;
    on(node_, [&](FullNodeImpl &node) {
      request(node, [&](td::Status status) {
        result = std::move(status);
        done = true;
      });
      return true;
    });
    run_until([&] { return done.load(); });
    auto all = downloads();
    all.erase(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(before));
    for (auto &query : all) {
      CHECK(!query.to.is_zero());
    }
    return {std::move(all), std::move(result)};
  }
  // The same for one that goes one way: what it asked first.
  std::pair<std::optional<Overlays::Query>, td::Status> download(const Request &request) {
    auto [all, result] = download_all(request);
    if (all.empty()) {
      return {std::nullopt, std::move(result)};
    }
    for (auto &query : all) {
      CHECK(query.internal == all[0].internal);
    }
    return {all[0], std::move(result)};
  }
  // A block the manager can take when a peer sends it.
  void know(BlockIdExt id, bool is_key_block = false) {
    on(manager_, [&](Manager &manager) {
      auto handle = create_empty_block_handle(id);
      handle->set_received();
      handle->set_proof();
      handle->set_split(false);
      handle->set_unix_time(1);
      handle->set_is_key_block(is_key_block);
      handle->flushed_upto(handle->version());
      return manager.stored[id] = handle, true;
    });
  }
  void serve_everything() {
    on(manager_, [](Manager &manager) { return manager.answers = Answers::found, true; });
  }
  // Sends the query, each time from another peer, once on every overlay the
  // node is in. Says on how many overlays, and how often it was served.
  std::pair<size_t, size_t> ask_everywhere(td::uint8 &peer, const std::string &query) {
    std::atomic<size_t> served{0}, answered{0};
    auto asked = on(overlays_, [&](Overlays &overlays) {
      auto ask = [&](overlay::Overlays::Callback &callback, overlay::OverlayIdShort id) {
        callback.receive_query_ex(adnl::AdnlNodeIdShort{bits(++peer)}, id, td::BufferSlice(query),
                                  td::PromiseCreator::lambda([&](td::Result<adnl::AdnlQueryAnswer> R) {
                                    served += R.is_ok();
                                    answered++;
                                  }));
      };
      for (auto &[key, callback] : overlays.own_callbacks) {
        ask(*callback, key.second);
      }
      for (auto &[id, callback] : overlays.callbacks) {
        ask(*callback, id);
      }
      return overlays.own_callbacks.size() + overlays.callbacks.size();
    });
    run_until([&] { return answered == asked; });
    return {asked, served};
  }
  // The node goes on under another address.
  void change_local(adnl::AdnlNodeIdShort id) {
    scheduler_.run_in_context([&] {
      td::actor::send_closure(node_, &FullNodeImpl::update_adnl_id, id, [](td::Result<td::Unit> R) { R.ensure(); });
    });
    run_for(0.05);
  }
  // A message from a peer in the masterchain overlay.
  void send_message(adnl::AdnlNodeIdShort from, td::BufferSlice message) {
    on(overlays_, [&](Overlays &overlays) {
      CHECK(overlays.callbacks.size() == 1);
      overlays.callbacks.begin()->second->receive_message(from, overlays.callbacks.begin()->first, std::move(message));
      return true;
    });
  }
  struct NeighbourStats {
    td::int32 version_major;
    td::int32 version_minor;
    double unreliability;
  };
  // What the masterchain shard says of its neighbours.
  std::map<adnl::AdnlNodeIdShort, NeighbourStats> neighbours() {
    std::string json;
    std::atomic<bool> done{false};
    on(overlays_, [&](Overlays &overlays) {
      CHECK(overlays.callbacks.size() == 1);
      overlays.callbacks.begin()->second->get_stats_extra([&](td::Result<std::string> R) {
        json = R.move_as_ok();
        done = true;
      });
      return true;
    });
    run_until([&] { return done.load(); });
    auto value = td::json_decode(json).move_as_ok();
    std::map<adnl::AdnlNodeIdShort, NeighbourStats> result;
    auto list = value.get_object().extract_required_field("neighbours", td::JsonValue::Type::Array);
    CHECK(list.is_ok());
    for (auto &entry : list.ok_ref().get_array()) {
      auto &fields = entry.get_object();
      td::Bits256 id;
      CHECK(id.from_hex(fields.get_required_string_field("id").move_as_ok()) == 256);
      result[adnl::AdnlNodeIdShort{id}] = {
          fields.get_required_int_field("verison_major").move_as_ok(),
          fields.get_required_int_field("version_minor").move_as_ok(),
          fields.get_required_double_field("unreliability").move_as_ok(),
      };
    }
    return result;
  }
  void run_for(double seconds) {
    auto end = td::Timestamp::in(seconds);
    do {
      scheduler_.run(0.005);
    } while (!end.is_in_past(td::Timestamp::now()));
  }
  // Runs until the condition holds, and says after how many seconds it did.
  double run_until(const std::function<bool()> &condition) {
    auto start = td::Timestamp::now();
    while (!condition()) {
      CHECK(td::Timestamp::now().at() < start.at() + 20.0);
      scheduler_.run(0.005);
    }
    return td::Timestamp::now().at() - start.at();
  }

 private:
  std::string directory_;
  td::actor::Scheduler scheduler_;
  td::actor::ActorOwn<keyring::Keyring> keyring_;
  td::actor::ActorOwn<Overlays> overlays_;
  td::actor::ActorOwn<Manager> manager_;
  td::actor::ActorOwn<Adnl> adnl_;
  td::actor::ActorOwn<ExternalMaster> external_master_;
  td::actor::ActorOwn<FullNodeImpl> node_;
  std::unique_ptr<QuicNode> quic_, silent_;
};

template <class T, class... Args>
std::string bytes(Args &&...args) {
  return create_serialize_tl_object<T>(std::forward<Args>(args)...).as_slice().str();
}

using Calls = std::vector<std::string>;

void expect(Harness &h, const std::string &answer, const std::string &expected, const Calls &calls) {
  ASSERT_EQ(td::buffer_to_hex(expected), td::buffer_to_hex(answer));
  auto asked = h.calls();
  ASSERT_EQ(calls.size(), asked.size());
  for (size_t i = 0; i < calls.size(); i++) {
    ASSERT_EQ(calls[i], asked[i]);
  }
}

auto state_id(ShardId effective_shard = 0) {
  return create_tl_object<tos_api::tosNode_persistentStateIdV2>(
      create_tl_block_id(kShardBlock), create_tl_block_id(kBlock), static_cast<td::int64>(effective_shard));
}

constexpr int kSlice = 1 << 21;
constexpr int kLargestSlice = 1 << 24;

}  // namespace

// Every query the node serves, when the node has what is asked for.
void everyQueryIsServed(Route route) {
  Harness h{make_limiter(100), true, route};
  h.manager().answers = Answers::found;
  const auto id = [](const BlockIdExt &block) { return create_tl_block_id(block); };
  const std::string block = kBlock.to_str(), zero = kZeroState.to_str(), shard_block = kShardBlock.to_str();

  expect(h, h.ask<tos_api::tosNode_getNextBlockDescription>(id(kBlock)),
         bytes<tos_api::tosNode_blockDescription>(id(kBlock)), {"get_next_block " + block});
  expect(h, h.ask<tos_api::tosNode_prepareBlock>(id(kBlock)), bytes<tos_api::tosNode_prepared>(),
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_downloadBlock>(id(kBlock)), "data",
         {"get_block_handle " + block, "get_block_data " + block});
  expect(h, h.ask<tos_api::tosNode_prepareBlockProof>(id(kBlock), false), bytes<tos_api::tosNode_preparedProof>(),
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_prepareBlockProof>(id(kShardBlock), true),
         bytes<tos_api::tosNode_preparedProofLink>(), {"get_block_handle " + shard_block});
  expect(h, h.ask<tos_api::tosNode_prepareKeyBlockProof>(id(kBlock), false), bytes<tos_api::tosNode_preparedProof>(),
         {"get_key_block_proof " + block});
  expect(h, h.ask<tos_api::tosNode_prepareKeyBlockProof>(id(kBlock), true), bytes<tos_api::tosNode_preparedProofLink>(),
         {"get_key_block_proof_link " + block});
  expect(h, h.ask<tos_api::tosNode_downloadBlockProof>(id(kBlock)), "data",
         {"get_block_handle " + block, "get_block_proof " + block});
  expect(h, h.ask<tos_api::tosNode_downloadBlockProofLink>(id(kBlock)), "data",
         {"get_block_handle " + block, "get_block_proof_link " + block});
  expect(h, h.ask<tos_api::tosNode_downloadKeyBlockProof>(id(kBlock)), "data", {"get_key_block_proof " + block});
  expect(h, h.ask<tos_api::tosNode_downloadKeyBlockProofLink>(id(kBlock)), "data",
         {"get_key_block_proof_link " + block});
  expect(h, h.ask<tos_api::tosNode_prepareZeroState>(id(kZeroState)), bytes<tos_api::tosNode_preparedState>(),
         {"check_zero_state_exists " + zero});
  expect(h, h.ask<tos_api::tosNode_downloadZeroState>(id(kZeroState)), "data", {"get_zero_state " + zero});
  expect(h, h.ask<tos_api::tosNode_preparePersistentState>(id(kShardBlock), id(kBlock)),
         bytes<tos_api::tosNode_preparedState>(),
         {"get_persistent_state_size " + shard_block + " " + block + " unsplit"});
  expect(h, h.ask<tos_api::tosNode_getPersistentStateSizeV2>(state_id()),
         bytes<tos_api::tosNode_persistentStateSize>(77),
         {"get_persistent_state_size " + shard_block + " " + block + " unsplit"});
  expect(h, h.ask<tos_api::tosNode_downloadPersistentStateSliceV2>(state_id(), 5, kLargestSlice), "data",
         {"get_persistent_state_slice " + shard_block + " " + block + " unsplit 5 16777216"});
  // The node gives at most eight key blocks, and says when there are fewer.
  for (auto [asked, given, incomplete] : {std::tuple{1, 1, false}, std::tuple{100, 8, true}}) {
    std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>> next;
    next.push_back(id(masterchain_block(8)));
    expect(h, h.ask<tos_api::tosNode_getNextKeyBlockIds>(id(kBlock), asked),
           bytes<tos_api::tosNode_keyBlocks>(std::move(next), incomplete, false),
           {"get_next_key_blocks " + block + " " + std::to_string(given)});
  }
  expect(h, h.ask<tos_api::tosNode_getArchiveInfo>(31), bytes<tos_api::tosNode_archiveInfo>(99),
         {"get_archive_id 31 " + ShardIdFull{masterchainId}.to_str()});
  expect(h, h.ask<tos_api::tosNode_getShardArchiveInfo>(31, create_tl_shard_id(ShardIdFull{basechainId})),
         bytes<tos_api::tosNode_archiveInfo>(99), {"get_archive_id 31 " + ShardIdFull{basechainId}.to_str()});
  expect(h, h.ask<tos_api::tosNode_getArchiveSlice>(3, 4, kLargestSlice), "data", {"get_archive_slice 3 4 16777216"});
  expect(h, h.ask<tos_api::tosNode_getCapabilities>(),
         bytes<tos_api::tosNode_capabilities>(3, 3,
                                              static_cast<td::int32>(block::workchain_execution_capability_flags(
                                                  block::default_workchain_execution_registry()))),
         {});
}
TEST(FullNodeDownloads, EveryQueryIsServed) {
  everyQueryIsServed(Route::open);
}
TEST(InternalAnswers, EveryQueryIsServed) {
  everyQueryIsServed(Route::own);
}

// The same queries when the node has nothing: some have an empty reply of
// their own, the others are answered with an error.
void everyQueryIsAnsweredWhenNothingIsStored(Route route) {
  Harness h{make_limiter(100), true, route};
  const auto id = [](const BlockIdExt &block) { return create_tl_block_id(block); };
  const std::string block = kBlock.to_str(), zero = kZeroState.to_str(), shard_block = kShardBlock.to_str();

  expect(h, h.ask<tos_api::tosNode_getNextBlockDescription>(id(kBlock)),
         bytes<tos_api::tosNode_blockDescriptionEmpty>(), {"get_next_block " + block});
  expect(h, h.ask<tos_api::tosNode_prepareBlock>(id(kBlock)), bytes<tos_api::tosNode_notFound>(),
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_downloadBlock>(id(kBlock)), "error: unknown block", {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_downloadBlockFull>(id(kBlock)), bytes<tos_api::tosNode_dataFullEmpty>(),
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_downloadNextBlockFull>(id(kBlock)), bytes<tos_api::tosNode_dataFullEmpty>(),
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_downloadNextBlocksFull>(id(kBlock), 10),
         bytes<tos_api::tosNode_nextBlocksFull>(std::vector<tl_object_ptr<tos_api::tosNode_DataFull>>{}),
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_prepareBlockProof>(id(kBlock), false), bytes<tos_api::tosNode_preparedProofEmpty>(),
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_prepareKeyBlockProof>(id(kBlock), false),
         bytes<tos_api::tosNode_preparedProofEmpty>(), {"get_key_block_proof " + block});
  expect(h, h.ask<tos_api::tosNode_downloadBlockProof>(id(kBlock)), "error: unknown block proof",
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_downloadBlockProofLink>(id(kBlock)), "error: unknown block proof",
         {"get_block_handle " + block});
  expect(h, h.ask<tos_api::tosNode_downloadKeyBlockProof>(id(kBlock)), "error: unknown block proof",
         {"get_key_block_proof " + block});
  expect(h, h.ask<tos_api::tosNode_downloadKeyBlockProofLink>(id(kBlock)), "error: unknown block proof",
         {"get_key_block_proof_link " + block});
  expect(h, h.ask<tos_api::tosNode_prepareZeroState>(id(kZeroState)), bytes<tos_api::tosNode_notFoundState>(),
         {"check_zero_state_exists " + zero});
  expect(h, h.ask<tos_api::tosNode_downloadZeroState>(id(kZeroState)), "error: failed to get state from db: not here",
         {"get_zero_state " + zero});
  expect(h, h.ask<tos_api::tosNode_preparePersistentState>(id(kShardBlock), id(kBlock)),
         bytes<tos_api::tosNode_notFoundState>(),
         {"get_persistent_state_size " + shard_block + " " + block + " unsplit"});
  expect(h, h.ask<tos_api::tosNode_getPersistentStateSizeV2>(state_id()),
         bytes<tos_api::tosNode_persistentStateSizeNotFound>(),
         {"get_persistent_state_size " + shard_block + " " + block + " unsplit"});
  expect(h, h.ask<tos_api::tosNode_downloadPersistentStateSliceV2>(state_id(), 0, kSlice),
         "error: failed to get state from db: not here",
         {"get_persistent_state_slice " + shard_block + " " + block + " unsplit 0 2097152"});
  expect(h, h.ask<tos_api::tosNode_getNextKeyBlockIds>(id(kBlock), 8),
         bytes<tos_api::tosNode_keyBlocks>(std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>>{}, false, true),
         {"get_next_key_blocks " + block + " 8"});
  expect(h, h.ask<tos_api::tosNode_getArchiveInfo>(31), bytes<tos_api::tosNode_archiveNotFound>(),
         {"get_archive_id 31 " + ShardIdFull{masterchainId}.to_str()});
  expect(h, h.ask<tos_api::tosNode_getShardArchiveInfo>(31, create_tl_shard_id(ShardIdFull{basechainId})),
         bytes<tos_api::tosNode_archiveNotFound>(), {"get_archive_id 31 " + ShardIdFull{basechainId}.to_str()});
  expect(h, h.ask<tos_api::tosNode_getArchiveSlice>(3, 4, 5), "error: not here", {"get_archive_slice 3 4 5"});
}
TEST(FullNodeDownloads, EveryQueryIsAnsweredWhenNothingIsStored) {
  everyQueryIsAnsweredWhenNothingIsStored(Route::open);
}
TEST(InternalAnswers, EveryQueryIsAnsweredWhenNothingIsStored) {
  everyQueryIsAnsweredWhenNothingIsStored(Route::own);
}

// Queries refused before anything is read.
TEST(FullNodeDownloads, BadQueriesReadNothing) {
  Harness h{make_limiter(100)};
  h.manager().answers = Answers::found;
  const auto id = [](const BlockIdExt &block) { return create_tl_block_id(block); };
  const std::string no_proof = "error: cannot download proof for zero state";

  expect(h, h.ask<tos_api::tosNode_getNextBlockDescription>(id(kShardBlock)),
         "error: next block allowed only for masterchain", {});
  expect(h, h.ask<tos_api::tosNode_prepareBlockProof>(id(kZeroState), true), no_proof, {});
  expect(h, h.ask<tos_api::tosNode_prepareKeyBlockProof>(id(kZeroState), true), no_proof, {});
  expect(h, h.ask<tos_api::tosNode_downloadKeyBlockProof>(id(kZeroState)), no_proof, {});
  expect(h, h.ask<tos_api::tosNode_downloadKeyBlockProofLink>(id(kZeroState)), no_proof, {});
  for (int size : {-1, kLargestSlice + 1}) {
    expect(h, h.ask<tos_api::tosNode_getArchiveSlice>(3, 4, size), "error: invalid max_size", {});
    expect(h, h.ask<tos_api::tosNode_downloadPersistentStateSliceV2>(state_id(), 0, size), "error: invalid max_size",
           {});
  }
  expect(h,
         h.ask<tos_api::tosNode_getOutMsgQueueProof>(create_tl_shard_id(ShardIdFull{basechainId}),
                                                     std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>>{},
                                                     create_tl_object<tos_api::tosNode_importedMsgQueueLimits>(1, 1)),
         "error: not supported yet", {});
  expect(h, h.ask<tos_api::tosNode_prepareBlocks>(std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>>{}),
         "error: unknown query", {});
  expect(h, **h.send(td::BufferSlice("not a query")), "error: cannot parse tosnode query", {});
}

// Each source has a quarter of every allowance. What is past it reads nothing.
TEST(FullNodeDownloads, ASourcePastItsShareIsRefused) {
  Harness h{make_limiter(1)};
  h.manager().answers = Answers::found;
  const auto id = [](const BlockIdExt &block) { return create_tl_block_id(block); };
  const std::string refused = "error: too many requests";

  // A medium query, which has no empty reply.
  for (size_t i = 0; i < k_default_ratelimit_medium / 4; i++) {
    ASSERT_EQ("data", h.ask<tos_api::tosNode_downloadBlock>(id(kBlock)));
  }
  h.calls();
  expect(h, h.ask<tos_api::tosNode_downloadBlock>(id(kBlock)), refused, {});
  // A small one, which is answered with its empty reply.
  for (size_t i = 0; i < k_small_request_limit / 4; i++) {
    ASSERT_EQ(bytes<tos_api::tosNode_prepared>(), h.ask<tos_api::tosNode_prepareBlock>(id(kBlock)));
  }
  h.calls();
  expect(h, h.ask<tos_api::tosNode_prepareBlock>(id(kBlock)), bytes<tos_api::tosNode_notFound>(), {});
  // Capabilities are not limited.
  ASSERT_TRUE(!h.ask<tos_api::tosNode_getCapabilities>().starts_with("error"));

  // Another source still has its own share: here of the heavy allowance, of
  // which a slice of the largest size takes eight units.
  auto slice = [&] {
    auto answer = h.send(create_serialize_tl_object<tos_api::tosNode_getArchiveSlice>(3, 4, kLargestSlice), kOtherPeer);
    return **answer;
  };
  for (size_t i = 0; i < k_default_ratelimit_heavy / 4 / 8; i++) {
    ASSERT_EQ("data", slice());
  }
  h.calls();
  expect(h, slice(), refused, {});
}

// The members of an own overlay ping one another with this query all the time. It
// takes nothing from what the node gives to downloads, however often it comes,
// and is answered when that is spent.
TEST(InternalAnswers, PingsAreNotCharged) {
  auto limiter = make_limiter(1);
  Harness h{limiter, true, Route::own};
  h.manager().answers = Answers::found;
  auto ping = [&] { return !h.ask<tos_api::tosNode_getCapabilities>().starts_with("error"); };
  for (size_t i = 0; i < 2 * k_default_ratelimit_global; i++) {
    ASSERT_TRUE(ping());
  }
  ASSERT_EQ(0u, limiter->tracked_sources());
  for (size_t i = 0; i < k_default_ratelimit_medium / 4; i++) {
    ASSERT_EQ("data", h.ask<tos_api::tosNode_downloadBlock>(create_tl_block_id(kBlock)));
  }
  ASSERT_EQ("error: too many requests", h.ask<tos_api::tosNode_downloadBlock>(create_tl_block_id(kBlock)));
  ASSERT_TRUE(ping());
}

// A malformed query is charged to its source like any other.
TEST(FullNodeDownloads, MalformedQueriesAreCharged) {
  auto limiter = make_limiter(1);
  Harness h{limiter};
  for (size_t i = 0; i < k_default_ratelimit_global / 4; i++) {
    ASSERT_EQ("error: cannot parse tosnode query", **h.send(td::BufferSlice("not a query")));
  }
  ASSERT_EQ("error: too many requests", **h.send(td::BufferSlice("not a query")));
  ASSERT_EQ(1u, limiter->tracked_sources());
}

// A shard that is not active refuses before admission and tells the peer.
TEST(FullNodeDownloads, AnInactiveShardServesNothing) {
  auto limiter = make_limiter(1);
  Harness h{limiter, false};
  expect(h, h.ask<tos_api::tosNode_prepareBlock>(create_tl_block_id(kBlock)), "error: shard is inactive", {});
  ASSERT_EQ(0u, limiter->tracked_sources());
  ASSERT_EQ(1u, h.overlays().messages.size());
  ASSERT_EQ(bytes<tos_api::tosNode_forgetPeer>(), h.overlays().messages[0]);
}

// The shard holds its part of the reservation from its start to its end, and
// a read under way is answered although the shard is gone.
void aShardThatEndsLeavesTheLimiterAndItsAnswers(Route route) {
  auto limiter = make_limiter(1);
  Harness h{limiter, true, route};
  ASSERT_EQ(1u, limiter->tracked_shards());
  h.manager().answers = Answers::held;
  auto capabilities = h.send(create_serialize_tl_object<tos_api::tosNode_getCapabilities>());
  ASSERT_TRUE(capabilities->has_value());
  h.drop_shard();
  ASSERT_EQ(0u, limiter->tracked_shards());

  Harness other{make_limiter(1), true, route};
  other.manager().answers = Answers::held;
  auto size = other.send(create_serialize_tl_object<tos_api::tosNode_getArchiveInfo>(31));
  auto key_proof =
      other.send(create_serialize_tl_object<tos_api::tosNode_downloadKeyBlockProof>(create_tl_block_id(kBlock)));
  ASSERT_TRUE(!size->has_value() && !key_proof->has_value());
  other.drop_shard();
  other.release();
  ASSERT_TRUE(size->has_value() && key_proof->has_value());
  ASSERT_EQ(td::buffer_to_hex(bytes<tos_api::tosNode_archiveInfo>(99)), td::buffer_to_hex(**size));
  ASSERT_EQ("data", **key_proof);
}
TEST(FullNodeDownloads, AShardThatEndsLeavesTheLimiterAndItsAnswers) {
  aShardThatEndsLeavesTheLimiterAndItsAnswers(Route::open);
}
TEST(InternalAnswers, AShardThatEndsLeavesTheLimiterAndItsAnswers) {
  aShardThatEndsLeavesTheLimiterAndItsAnswers(Route::own);
}

// The public overlays spend one allowance, and the validators' own of every
// shard and of every local identity another one.
TEST(InternalAnswers, PublicAndOwnOverlaysHaveOneLimitEach) {
  auto &h = NodeHarness::create(3600.0);
  h.add_validator_identity(kPeer);
  h.new_state(1, {kLocal, kPeer, kOtherPeer});
  h.serve_everything();
  // The largest slice takes eight units of the heavy allowance.
  auto query = bytes<tos_api::tosNode_getArchiveSlice>(3, 4, kLargestSlice);
  td::uint8 peer = 0;
  size_t served = 0;
  // Each kind is asked for more than its allowance: 16 and 32 slices, for 8.
  for (int i = 0; i < 8; i++) {
    auto [overlays, now] = h.ask_everywhere(peer, query);
    ASSERT_EQ(2u + 2u * 2u, overlays);
    served += now;
  }
  ASSERT_EQ(2 * (k_default_ratelimit_heavy / 8), served);
  h.finish();
}

// They also spend one budget for the empty answers that tell a peer that it was
// refused.
TEST(InternalAnswers, AllOverlaysShareTheRefusalAnswersOfTheNode) {
  auto &h = NodeHarness::create(3600.0);
  h.add_validator_identity(kPeer);
  h.new_state(1, {kLocal, kPeer, kOtherPeer});
  h.serve_everything();
  td::uint8 peer = 0;
  // A raw block has no empty answer: this spends the medium allowance only.
  auto block = bytes<tos_api::tosNode_downloadBlock>(create_tl_block_id(kBlock));
  while (h.ask_everywhere(peer, block).second != 0) {
  }
  const auto limits = default_refusal_answer_limits();
  auto full_block = bytes<tos_api::tosNode_downloadBlockFull>(create_tl_block_id(kBlock));
  auto start = td::Timestamp::now();
  size_t asked = 0, answered = 0;
  for (int i = 0; i < 60; i++) {
    auto [overlays, now] = h.ask_everywhere(peer, full_block);
    asked += overlays;
    answered += now;
  }
  const double most = limits.global_burst + limits.global_rate * (td::Timestamp::now().at() - start.at());
  ASSERT_EQ(60u * 6u, asked);
  ASSERT_TRUE(static_cast<double>(answered) >= limits.global_burst);
  ASSERT_TRUE(static_cast<double>(answered) <= most + 1);
  h.finish();
}

// A key block that leaves the validators and the size of user messages as they
// are leaves their overlays alone. One that changes them updates the overlays that are there.
TEST(InternalAnswers, OnlyChangedMembersUpdateTheOverlay) {
  auto &h = NodeHarness::create(3600.0);
  auto updated = [&](size_t times) {
    auto created = h.own_overlays_created();
    ASSERT_EQ(2u, created.size());
    auto updates = h.own_overlays_updated();
    for (auto &[id, count] : created) {
      ASSERT_EQ(1u, count);
      ASSERT_EQ(times, updates[id]);
    }
  };
  h.new_state(1, {kLocal, kPeer});
  updated(0);
  h.new_state(2, {kLocal, kPeer});
  updated(0);
  h.new_state(3, {kLocal, kPeer, kOtherPeer});
  updated(1);
  h.new_state(4, {kLocal, kPeer, kOtherPeer}, 1000);
  updated(2);
  h.new_state(5, {kLocal, kPeer, kOtherPeer}, 1000);
  updated(2);
  h.finish();
}

// The node takes the blocks one after another, says that it is in sync as soon
// as it reaches a recent one, and goes on asking for the next.
TEST(FullNodeCatchUp, ARecentBlockCompletesTheSync) {
  auto &h = NodeHarness::create(3600.0);
  h.store(1, 100000);
  h.store(2, 90000);
  h.store(3, 80000);
  h.start_from(1);
  h.run_until([&] { return h.single_lookups() >= 2; });
  ASSERT_EQ((std::vector<BlockSeqno>{2, 3}), h.taken());
  ASSERT_EQ(0u, h.sync_completions());

  h.store(4, 10);
  h.store(5, 5);
  h.run_until([&] { return h.taken().size() == 4; });
  h.run_for(0.3);
  ASSERT_EQ((std::vector<BlockSeqno>{2, 3, 4, 5}), h.taken());
  ASSERT_EQ(1u, h.sync_completions());
  h.finish();
}

// Without a next block the node tries again every tenth of a second, and is
// in sync after the initial delay.
TEST(FullNodeCatchUp, NoNextBlockCompletesTheSyncAfterTheDelay) {
  auto &h = NodeHarness::create(0.8);
  h.store(1, 100000);
  h.start_from(1);
  auto passed = h.run_until([&] { return h.sync_completions() != 0; });
  ASSERT_TRUE(passed > 0.75);
  auto lookups = h.single_lookups();
  ASSERT_TRUE(lookups >= 3 && lookups <= 10);
  h.run_for(1.0);
  ASSERT_EQ(1u, h.sync_completions());
  ASSERT_TRUE(h.single_lookups() > lookups);
  h.finish();
}

// An old block puts the end of the initial delay off.
TEST(FullNodeCatchUp, AnOldBlockRestartsTheDelay) {
  auto &h = NodeHarness::create(1.0);
  h.store(1, 100000);
  h.start_from(1);
  h.run_for(0.6);
  h.store(2, 90000);
  h.run_until([&] { return h.taken().size() == 1; });
  auto passed = h.run_until([&] { return h.sync_completions() != 0; });
  ASSERT_TRUE(passed > 0.9);
  h.finish();
}

// Downloads go to a known neighbour. Neighbours are pinged from the start.
TEST(FullNodeCatchUp, DownloadsAskTheNeighbours) {
  auto &h = NodeHarness::create(0.1, {kPeer, kOtherPeer});
  h.run_until([&] { return !h.queries("get_prepare_block").empty(); });
  auto lookups = h.single_lookups();
  h.store(1, 100000);
  h.start_from(1);
  h.run_until([&] { return h.queries("get_next_blocks").size() >= 3; });
  ASSERT_EQ(lookups, h.single_lookups());
  h.run_until([&] { return h.sync_completions() != 0; });
  h.finish();
}

// What the node keeps of a neighbour comes from the neighbour's own answers:
// its version from a ping, how it does from every request, and whether to ask
// it for several blocks at once from what became of the last request.
TEST(FullNodeCatchUp, NeighboursAreKnownByTheirAnswers) {
  auto &h = NodeHarness::create(0.1, {kPeer, kOtherPeer}, {{kPeer, bytes<tos_api::tosNode_capabilities>(3, 1, 0)}});
  h.run_until([&] { return h.queries("get_prepare_block").size() >= 4; });
  h.run_for(0.05);
  auto neighbours = h.neighbours();
  ASSERT_EQ(2u, neighbours.size());
  ASSERT_EQ(3, neighbours[kPeer].version_major);
  ASSERT_EQ(1, neighbours[kPeer].version_minor);
  ASSERT_EQ(0.0, neighbours[kPeer].unreliability);
  ASSERT_EQ(0, neighbours[kOtherPeer].version_major);
  ASSERT_TRUE(neighbours[kOtherPeer].unreliability >= 2.0);

  // One that says that it is not in the overlay is no longer a neighbour.
  h.set_peers({kOtherPeer});
  h.send_message(kPeer, create_serialize_tl_object<tos_api::tosNode_forgetPeer>());
  h.run_for(0.05);
  neighbours = h.neighbours();
  ASSERT_EQ(1u, neighbours.size());
  ASSERT_TRUE(neighbours.count(kOtherPeer) == 1);

  // Its version is not known: it is asked for several blocks, then for one.
  h.store(1, 100000);
  h.start_from(1);
  h.run_until([&] { return h.queries("get_next_blocks").size() >= 2; });
  auto queries = h.queries("get_next_blocks");
  ASSERT_EQ(tos_api::tosNode_downloadNextBlocksFull::ID, queries[0].type);
  ASSERT_EQ(tos_api::tosNode_downloadNextBlockFull::ID, queries[1].type);
  ASSERT_TRUE(queries[1].from == kLocal);
  h.run_until([&] { return h.sync_completions() != 0; });

  // Under another address of its own, the node asks from there.
  const adnl::AdnlNodeIdShort local{bits(0xb2)};
  h.change_local(local);
  auto asked = h.queries("get_next_blocks").size();
  h.run_until([&] { return h.queries("get_next_blocks").size() > asked; });
  ASSERT_TRUE(h.queries("get_next_blocks").back().from == local);
  auto before = neighbours[kOtherPeer].unreliability;
  ASSERT_TRUE(h.neighbours()[kOtherPeer].unreliability > before);
  h.finish();
}

namespace {

const adnl::AdnlNodeIdShort kPublicPeer{bits(0xd0)};
adnl::AdnlNodeIdShort member(td::uint8 number) {
  return adnl::AdnlNodeIdShort{bits(static_cast<td::uint8>(0x10 + number))};
}
constexpr double kFullTime = 50.0;

template <class T>
td::Promise<T> report(std::function<void(td::Status)> done) {
  return [done = std::move(done)](td::Result<T> R) { done(R.is_ok() ? td::Status::OK() : R.move_as_error()); };
}

using Request = NodeHarness::Request;
Request block_request(BlockIdExt id) {
  return [id](FullNodeImpl &node, auto done) {
    node.download_block(id, 1, td::Timestamp::in(kFullTime), report<ReceivedBlock>(done));
  };
}
Request proof_request(BlockIdExt id) {
  return [id](FullNodeImpl &node, auto done) {
    node.download_block_proof(id, 1, td::Timestamp::in(kFullTime), report<td::BufferSlice>(done));
  };
}
Request proof_link_request(BlockIdExt id) {
  return [id](FullNodeImpl &node, auto done) {
    node.download_block_proof_link(id, 1, td::Timestamp::in(kFullTime), report<td::BufferSlice>(done));
  };
}
Request archive_request(ShardIdFull shard, td::uint32 window, bool speculative) {
  return [=](FullNodeImpl &node, auto done) {
    node.download_archive(31, shard, ArchiveDownloadDir{"unused"}, td::Timestamp::in(kFullTime), window, speculative,
                          report<std::string>(done));
  };
}
Request state_request(BlockIdExt id, PersistentStateType type) {
  return [=](FullNodeImpl &node, auto done) {
    node.download_persistent_state(id, kBlock, type, 1, td::Timestamp::in(kFullTime),
                                   report<DownloadedPersistentState>(done));
  };
}
// The small kinds but one: the next blocks are asked for by the node itself.
std::vector<Request> small_requests() {
  return {block_request(kBlock), proof_request(kBlock), proof_link_request(kBlock), [](FullNodeImpl &node, auto done) {
            node.get_next_key_blocks(kBlock, td::Timestamp::in(kFullTime), report<std::vector<BlockIdExt>>(done));
          }};
}
std::vector<Request> bulk_requests() {
  std::vector<Request> result;
  // One provider at a time, on demand from several, and ahead of demand.
  for (auto [window, speculative] : {std::pair{1u, false}, std::pair{3u, false}, std::pair{3u, true}}) {
    result.push_back(archive_request(ShardIdFull{masterchainId}, window, speculative));
  }
  result.push_back([](FullNodeImpl &node, auto done) {
    node.download_zero_state(kZeroState, 1, td::Timestamp::in(kFullTime), report<DownloadedPersistentState>(done));
  });
  for (PersistentStateType type :
       {PersistentStateType{UnsplitStateType{}}, PersistentStateType{SplitAccountStateType{shardIdAll}},
        PersistentStateType{SplitPersistentStateType{}}}) {
    result.push_back(state_request(kShardBlock, type));
  }
  return result;
}

// A node that is one of six validators, in the public overlay with one peer.
NodeHarness &validator_node(std::vector<adnl::AdnlNodeIdShort> answering, Shards shards = {},
                            bool with_external_master = false) {
  auto &h = NodeHarness::create(3600.0, {kPublicPeer}, {}, with_external_master);
  h.set_answering(std::move(answering));
  h.new_state(1, {kLocal, member(1), member(2), member(3), member(4), member(5)}, 65535, shards);
  return h;
}
const std::vector<adnl::AdnlNodeIdShort> kAllMembers{member(1), member(2), member(3), member(4), member(5)};

void expect_internal(NodeHarness &h, const Request &request, bool internal) {
  auto [query, status] = h.download(request);
  ASSERT_TRUE(query.has_value());
  ASSERT_EQ(internal, query->internal);
  ASSERT_TRUE(internal != (query->to == kPublicPeer));
}

// The choice of a source by how it has answered. About one ping a second is counted.

adnl::AdnlNodeIdShort source_id(td::uint8 number) {
  return adnl::AdnlNodeIdShort{bits(number)};
}

Neighbour source(td::uint8 number, int failed, int answered = 0) {
  Neighbour source{source_id(number)};
  source.version_major = 3;
  source.version_minor = 2;
  for (int i = 0; i < failed; i++) {
    source.query_failed();
  }
  for (int i = 0; i < answered; i++) {
    source.query_success(0.1);
  }
  return source;
}

// How often each source is chosen in a thousand downloads.
std::map<adnl::AdnlNodeIdShort, int> choices(const std::vector<Neighbour> &sources) {
  std::map<adnl::AdnlNodeIdShort, Neighbour> known;
  for (auto &source : sources) {
    known.emplace(source.adnl_id, source);
  }
  std::map<adnl::AdnlNodeIdShort, int> chosen;
  for (int i = 0; i < 1000; i++) {
    chosen[DownloadRoute::select_neighbour(known, 3, 0, nullptr).adnl_id]++;
  }
  return chosen;
}

constexpr int kHour = 3600;

}  // namespace

TEST(DownloadSources, OneThatWasAwayIsAskedAgainSoon) {
  // Two sources died a minute ago. Another one was away for an hour and has answered ten pings.
  auto chosen = choices({source(1, 60), source(2, 60), source(3, kHour, 10)});
  LOG_CHECK(chosen[source_id(3)] > 900) << chosen[source_id(3)];
  // Beside a source that always answered it is as good again after twenty.
  chosen = choices({source(1, 0), source(3, kHour, 20)});
  LOG_CHECK(chosen[source_id(3)] > 300) << chosen[source_id(3)];
}

TEST(DownloadSources, ADeadOneIsNotAskedWhileAGoodOneExists) {
  auto chosen = choices({source(1, 0), source(2, kHour), source(3, 60), source(4, kHour)});
  LOG_CHECK(chosen[source_id(1)] == 1000) << chosen[source_id(1)];
}

TEST(DownloadSources, SomebodyIsAskedWhenAllAreDead) {
  auto chosen = choices({source(1, kHour), source(2, kHour), source(3, 60)});
  LOG_CHECK(chosen.count(adnl::AdnlNodeIdShort::zero()) == 0) << "nobody was asked";
  for (auto number : {td::uint8{1}, td::uint8{2}, td::uint8{3}}) {
    LOG_CHECK(chosen[source_id(number)] > 200) << int(number) << " " << chosen[source_id(number)];
  }
}

TEST(DownloadSources, DeadOnesMakeRoomOneAfterTheOther) {
  DownloadRoute route{nullptr, kLocal, {}, {}, {}, {}, {}};
  const auto count = static_cast<td::uint8>(DownloadRoute::max_neighbours());
  auto fails = [&](adnl::AdnlNodeIdShort id) {
    for (int i = 0; i < 60; i++) {
      route.update_neighbour_stats(id, 1.0, false);
    }
  };
  std::vector<adnl::AdnlNodeIdShort> dead;
  for (td::uint8 i = 0; i < count; i++) {
    dead.push_back(source_id(static_cast<td::uint8>(2 * i + 2)));
  }
  route.got_neighbours(dead);
  for (auto id : dead) {
    fails(id);
  }
  auto missing = [&] {
    std::vector<adnl::AdnlNodeIdShort> missing;
    for (auto id : dead) {
      if (!route.neighbours().count(id)) {
        missing.push_back(id);
      }
    }
    return missing;
  };
  // One that has lost its place and is named again does not lose it again at once, though it
  // fails like the others: another one goes.
  route.got_neighbours({source_id(1)});
  auto first = missing();
  CHECK(first.size() == 1);
  route.got_neighbours({first[0]});
  auto second = missing();
  CHECK(second.size() == 1);
  CHECK(second[0] != first[0]);
  fails(first[0]);
  // New ones take the place of every dead one, and never that of each other.
  for (td::uint8 i = 1; i < count; i++) {
    route.got_neighbours({source_id(static_cast<td::uint8>(2 * i + 1))});
    CHECK(route.neighbours().size() == count);
    for (td::uint8 j = 0; j <= i; j++) {
      LOG_CHECK(route.neighbours().count(source_id(static_cast<td::uint8>(2 * j + 1))))
          << "the new source " << int(j) << " was dropped for the new source " << int(i);
    }
  }
}

// The identities of this node are no sources for one another, however many it
// has: they are neither pinged nor asked. One that becomes its own is dropped.
TEST(InternalDownloads, NeverSelectsLocalIdentity) {
  auto &h = NodeHarness::create(3600.0, {kPublicPeer});
  const std::set<adnl::AdnlNodeIdShort> own{kLocal, member(1), member(2)};
  h.add_validator_identity(member(1));
  h.add_validator_identity(member(2));
  h.set_answering({kLocal, member(1), member(2), member(3), member(4)});
  h.new_state(1, {kLocal, member(1), member(2), member(3), member(4)});
  h.run_for(2.5);
  h.leave_public_overlays();
  for (BlockSeqno seqno = 10; seqno < 30; seqno++) {
    auto [query, status] = h.download(block_request(masterchain_block(seqno)));
    ASSERT_TRUE(query.has_value() && query->internal && !own.contains(query->to));
  }
  for (auto id : own) {
    ASSERT_EQ((std::vector{member(3), member(4)}), h.sources(id));
  }
  for (auto &ping : h.pings()) {
    ASSERT_TRUE(!own.contains(ping.to));
  }
  h.add_validator_identity(member(3));
  ASSERT_EQ((std::vector{member(4)}), h.sources(kLocal));
  h.finish();
}

// A node learns which identities it validates with from the masterchain state, so after a restart it can know them only
// when it has the last stored block. It may need the internal network to get the next one: it must not wait for a block
// to enter or to leave that network.
TEST(InternalDownloads, AnIdentityNeedsNoFurtherBlock) {
  auto asks_as = [](NodeHarness &h, std::optional<adnl::AdnlNodeIdShort> identity) {
    auto [query, status] = h.download(block_request(kBlock));
    ASSERT_EQ(identity.has_value(), query.has_value());
    if (query) {
      ASSERT_TRUE(query->internal && query->from == *identity);
    }
  };
  auto node = []() -> NodeHarness & {
    auto &h = NodeHarness::create(3600.0, {kPublicPeer});
    h.set_answering({member(2), member(3)});
    h.new_state(1, {member(1), member(2), member(3)});
    h.leave_public_overlays();
    return h;
  };
  {
    auto &h = node();
    asks_as(h, std::nullopt);
    h.add_validator_identity(member(1));
    asks_as(h, member(1));
    h.remove_validator_identity(member(1));
    asks_as(h, std::nullopt);
    h.finish();
  }
  {
    auto &h = node();
    h.change_identity(member(1));
    asks_as(h, member(1));
    h.change_identity(kLocal);
    asks_as(h, std::nullopt);
    h.finish();
  }
}

// An identity that nobody answers is passed over: another one of the node asks.
TEST(InternalDownloads, AnIdentityWithoutAnswersIsPassedOver) {
  for (auto cut_off : {member(1), kLocal}) {
    auto &h = NodeHarness::create(3600.0, {kPublicPeer});
    h.add_validator_identity(member(1));
    h.cut_off(cut_off);
    h.set_answering({member(2), member(3)});
    h.new_state(1, {kLocal, member(1), member(2), member(3)});
    h.leave_public_overlays();
    ASSERT_TRUE(h.sources(cut_off).empty());
    auto [query, status] = h.download(block_request(kBlock));
    ASSERT_TRUE(query.has_value() && query->internal && query->from == (cut_off == kLocal ? member(1) : kLocal));
    h.finish();
  }
}

// A member is a source while it answers pings. The members are pinged in turn,
// five at a time, and one that let a download time out at once.
TEST(InternalDownloads, PingDecidesWhoIsAlive) {
  auto &h = validator_node({member(1), member(2), member(3)});
  ASSERT_EQ((std::vector{member(1), member(2), member(3)}), h.sources(kLocal));
  h.set_answering({member(2), member(3), member(4)});
  h.run_for(2.2);
  ASSERT_EQ((std::vector{member(2), member(3), member(4)}), h.sources(kLocal));
  // The shard has an overlay of its own, which pings for itself.
  auto pinged = [&] {
    std::map<std::pair<overlay::OverlayIdShort, adnl::AdnlNodeIdShort>, int> count;
    for (auto &ping : h.pings()) {
      count[{ping.overlay, ping.to}]++;
    }
    return count;
  };
  ASSERT_EQ(2u * 5u, pinged().size());

  h.set_answering({member(3), member(4)});
  h.set_answer([](const Overlays::Query &query) -> td::Result<td::BufferSlice> {
    return query.to == member(2) ? td::Status::Error(ErrorCode::timeout, "no answer")
                                 : td::Status::Error(ErrorCode::notready, "no block");
  });
  h.leave_public_overlays();
  overlay::OverlayIdShort overlay;
  for (BlockSeqno seqno = 10;; seqno++) {
    auto [query, status] = h.download(block_request(masterchain_block(seqno)));
    overlay = query->overlay;
    if (query->to == member(2)) {
      break;
    }
    ASSERT_TRUE(h.sources(kLocal).size() == 3);
  }
  h.run_for(0.05);
  ASSERT_EQ((std::vector{member(3), member(4)}), h.sources(kLocal));
  auto count = pinged();
  // One more than the member next to it.
  ASSERT_EQ(count.at({overlay, member(3)}) + 1, count.at({overlay, member(2)}));

  // One that is no longer a member leaves at once.
  h.new_state(2, {kLocal, member(1), member(2), member(3), member(5)});
  ASSERT_EQ((std::vector{member(3)}), h.sources(kLocal));
  ASSERT_TRUE(h.sources(member(3)).empty());
  h.finish();
}

// The same with the error that QUIC itself gives a query without an answer.
TEST(InternalDownloads, NoAnswerOverQuicIsPingedAtOnce) {
  auto &h = validator_node(kAllMembers);
  h.leave_public_overlays();
  h.ask_a_silent_peer_over_quic(37400);
  auto [query, status] = h.download(block_request(kBlock));
  ASSERT_TRUE(query.has_value() && query->internal);
  LOG(INFO) << "the download ended with " << status;
  h.run_for(0.05);
  std::map<adnl::AdnlNodeIdShort, int> pinged;
  for (auto &ping : h.pings()) {
    if (ping.overlay == query->overlay) {
      pinged[ping.to]++;
    }
  }
  ASSERT_EQ(5u, pinged.size());
  // Every member is pinged in turn, and this one once more.
  auto asked = h.downloads().size();
  for (auto id : kAllMembers) {
    if (id != query->to) {
      ASSERT_EQ(pinged.at(id) + static_cast<int>(asked), pinged.at(query->to));
    }
  }
  h.finish();
}

// A member that answers a ping with nonsense is no source, neither at first nor
// when it was one before.
TEST(InternalDownloads, NonsenseIsNoAnswer) {
  auto &h = validator_node({member(1)});
  h.leave_public_overlays();
  const auto good = bytes<tos_api::tosNode_capabilities>(3, 3, 0);
  for (const auto &nonsense : {std::string{}, bytes<tos_api::tosNode_dataFullEmpty>(), good.substr(0, good.size() - 4),
                               good + std::string(4, 'x')}) {
    h.set_pong(member(1), good);
    h.set_pong(member(2), nonsense);
    h.run_for(2.2);
    ASSERT_EQ((std::vector{member(1)}), h.sources(kLocal));
    expect_internal(h, block_request(kBlock), true);
    h.set_pong(member(1), nonsense);
    h.run_for(2.2);
    ASSERT_TRUE(h.sources(kLocal).empty());
    auto [query, status] = h.download(block_request(kBlock));
    ASSERT_TRUE(!query.has_value() && status.code() == ErrorCode::notready);
  }
  h.finish();
}

// An answer is as old as the ping, however late the node gets to it, and one
// that comes after a newer one changes nothing.
TEST(InternalDownloads, ALateAnswerIsOld) {
  auto &h = validator_node({member(2)});
  h.hold_pongs_of(member(1));
  h.set_answering({member(1), member(2)});
  const double from = td::Timestamp::now().at();
  h.run_for(2.2);
  const double until = td::Timestamp::now().at();
  td::Time::jump_in_future(until + 65.0);
  h.run_for(2.2);
  h.release_pong(true);
  auto answers = h.last_answers(kLocal);
  ASSERT_EQ(2u, answers.size());
  ASSERT_TRUE(from <= answers.at(member(1)) && answers.at(member(1)) <= until);
  ASSERT_TRUE(answers.at(member(2)) >= until + 65.0);
  h.release_pong(false);
  const auto newer = h.last_answers(kLocal).at(member(1));
  ASSERT_TRUE(newer >= until + 65.0);
  h.release_pong(true);
  ASSERT_TRUE(h.last_answers(kLocal).at(member(1)) >= newer);
  h.finish();
}

// Two pings of a member may end in any order. The one that was sent last decides, whether it was answered or not.
TEST(InternalDownloads, AnOlderPingChangesNothing) {
  for (bool older_first : {true, false}) {
    for (bool older_answered : {true, false}) {
      for (bool newer_answered : {true, false}) {
        auto &h = validator_node({});
        h.leave_public_overlays();
        h.hold_pongs_of(member(1));
        h.set_answering({member(1)});
        // Members are pinged every one to two seconds.
        h.run_for(4.2);
        h.release_pong(older_first, older_first ? older_answered : newer_answered);
        h.release_pong(!older_first, older_first ? newer_answered : older_answered);
        ASSERT_EQ(newer_answered ? 1u : 0u, h.sources(kLocal).size());
        auto [query, status] = h.download(block_request(kBlock));
        ASSERT_EQ(newer_answered, query.has_value());
        ASSERT_TRUE(!query || query->to == member(1));
        h.finish();
      }
    }
  }
}

// However many members there are, each gets its turn to give an archive that the others do not have.
TEST(InternalDownloads, EveryMemberIsAskedForAnArchive) {
  constexpr td::uint8 kMembers = 20;
  std::vector<adnl::AdnlNodeIdShort> members;
  for (td::uint8 i = 1; i <= kMembers; i++) {
    members.push_back(member(i));
  }
  for (auto shard : {ShardIdFull{masterchainId}, ShardIdFull{basechainId}}) {
    auto &h = NodeHarness::create(3600.0, {kPublicPeer});
    h.set_answering(members);
    auto validators = members;
    validators.push_back(kLocal);
    h.new_state(1, validators);
    h.leave_public_overlays();
    h.run_until([&] { return h.last_answers(kLocal, shard).size() == kMembers; });
    auto asked = std::make_shared<std::set<adnl::AdnlNodeIdShort>>();
    h.set_answer([asked](const Overlays::Query &query) -> td::Result<td::BufferSlice> {
      const bool info =
          query.type == tos_api::tosNode_getArchiveInfo::ID || query.type == tos_api::tosNode_getShardArchiveInfo::ID;
      // The node also looks for the next blocks by itself.
      if (!info && query.type != tos_api::tosNode_getArchiveSlice::ID) {
        return td::Status::Error(ErrorCode::notready, "no block");
      }
      asked->insert(query.to);
      // The last one is the only one that has it.
      if (asked->size() < kMembers) {
        return td::Status::Error(ErrorCode::notready, "no archive");
      }
      return info ? create_serialize_tl_object<tos_api::tosNode_archiveInfo>(1) : td::BufferSlice{"all of it"};
    });
    const auto directory = td::mkdtemp(td::get_temporary_dir(), "archive").move_as_ok();
    td::Status status = td::Status::Error("not asked");
    for (int i = 0; i < kMembers && status.is_error(); i++) {
      status = h.download_all([&](FullNodeImpl &node, auto done) {
                  node.download_archive(31, shard, ArchiveDownloadDir{directory}, td::Timestamp::in(kFullTime), 3,
                                        false, report<std::string>(done));
                }).second;
    }
    LOG_CHECK(status.is_ok()) << status << " after " << asked->size() << " members";
    td::rmrf(directory).ignore();
    h.finish();
  }
}

// Every kind of download, and which side it asks first: the own overlay while more than half of the six validators
// answer in it, and the public one otherwise. The other side follows in the same download, also if only one member
// answers. If none does, only the public side is asked, and an isolated node asks only inside.
TEST(InternalDownloads, BothSidesAreAskedInOrder) {
  auto requests = small_requests();
  for (auto &request : bulk_requests()) {
    requests.push_back(request);
  }
  // Which sides were asked, in turn. One side can ask several peers.
  const auto sides = [](const std::vector<Overlays::Query> &asked) {
    std::vector<bool> internal;
    for (auto &query : asked) {
      CHECK(query.internal || query.to == kPublicPeer);
      if (internal.empty() || internal.back() != query.internal) {
        internal.push_back(query.internal);
      }
    }
    return internal;
  };
  const auto next_blocks = [&](NodeHarness &h) {
    const auto before = static_cast<std::ptrdiff_t>(h.downloads().size());
    h.run_until([&] { return h.downloads().size() >= static_cast<size_t>(before) + 6; });
    auto all = h.downloads();
    return std::vector<Overlays::Query>(all.begin() + before, all.end());
  };
  for (size_t alive = 0; alive <= kAllMembers.size(); alive++) {
    const auto end = kAllMembers.begin() + static_cast<std::ptrdiff_t>(alive);
    auto &h = validator_node({kAllMembers.begin(), end});
    ASSERT_EQ(alive, h.sources(kLocal).size());
    const auto expected = alive == 0  ? std::vector<bool>{false}
                          : alive > 3 ? std::vector<bool>{true, false}
                                      : std::vector<bool>{false, true};
    for (int i = 0; i < 2; i++) {
      for (auto &request : requests) {
        auto [asked, status] = h.download_all(request);
        ASSERT_TRUE(status.is_error());
        ASSERT_TRUE(expected == sides(asked));
        ASSERT_EQ(asked.front().type, asked.back().type);
      }
    }
    // The next blocks, for which the node asks again and again.
    h.store(1, 100000);
    h.start_from(1);
    auto asked = next_blocks(h);
    if (alive == 0) {
      ASSERT_TRUE(expected == sides(asked));
    } else {
      for (size_t i = 1; i < asked.size(); i++) {
        ASSERT_TRUE(asked[i].internal != asked[i - 1].internal);
      }
      h.leave_public_overlays();
      h.run_for(0.3);
      ASSERT_TRUE(std::vector<bool>{true} == sides(next_blocks(h)));
    }
    h.finish();
  }
}

// The same for shards of the past: of what the basechain is split into now, of
// what that was split from, and of what was split further. For some downloads
// the node takes any public overlay over the shard.
TEST(InternalDownloads, PastShardsHaveBothSides) {
  constexpr int kSplit = 2;
  auto &h = validator_node({}, {.split = kSplit});
  auto requests = [](int split) {
    std::vector<Request> result;
    for (auto shard : basechain_shards(split)) {
      const BlockIdExt id{basechainId, shard.shard, 9, bits(0x21), bits(0x22)};
      result.insert(result.end(), {block_request(id), proof_request(id), proof_link_request(id),
                                   state_request(id, UnsplitStateType{}), archive_request(shard, 1, false),
                                   archive_request(shard, 3, true)});
    }
    return result;
  };
  for (int split : {0, 1, kSplit, kSplit + 1}) {
    // Often enough for each of the three public overlays to be taken.
    for (int i = 0; i < 24 >> split; i++) {
      for (auto &request : requests(split)) {
        expect_internal(h, request, false);
      }
    }
  }
  std::set<overlay::OverlayIdShort> asked;
  for (auto &query : h.downloads()) {
    asked.insert(query.overlay);
  }
  // One of the whole basechain, two halves, four quarters.
  ASSERT_EQ(7u, asked.size());
  // With members that answer, these are asked first, where an own overlay covers the shard. None covers one from
  // before the splits.
  h.set_answering(kAllMembers);
  h.run_for(2.2);
  for (int split : {0, 1, kSplit, kSplit + 1}) {
    for (auto &request : requests(split)) {
      auto asked_in_turn = h.download_all(request).first;
      ASSERT_EQ(split >= kSplit, asked_in_turn.front().internal);
      ASSERT_TRUE(!asked_in_turn.back().internal);
    }
  }
  h.leave_public_overlays();
  for (int split : {kSplit, kSplit + 1}) {
    for (auto &request : requests(split)) {
      expect_internal(h, request, true);
    }
  }
  h.finish();
}

// With an external master every download goes to it, and fails when the node has
// left the public overlays. No member is asked in either case.
TEST(InternalDownloads, ExternalMasterIsAskedForEverything) {
  auto &h = validator_node(kAllMembers, {}, true);
  ASSERT_EQ(kAllMembers, h.sources(kLocal));
  auto requests = small_requests();
  for (auto &request : bulk_requests()) {
    requests.push_back(request);
  }
  for (int i = 0; i < 2; i++) {
    for (auto &request : requests) {
      const auto asked = h.external_master_asked();
      auto [query, status] = h.download(request);
      ASSERT_TRUE(!query.has_value() && status.is_error());
      ASSERT_TRUE(h.external_master_asked() > asked);
    }
  }
  h.store(1, 100000);
  h.start_from(1);
  const auto asked = h.external_master_asked();
  h.run_until([&] { return h.external_master_asked() >= asked + 3; });
  h.leave_public_overlays();
  h.run_for(0.3);
  const auto asked_before_leaving = h.external_master_asked();
  for (auto &request : requests) {
    auto [query, status] = h.download(request);
    ASSERT_TRUE(!query.has_value() && status.code() == ErrorCode::notready);
  }
  ASSERT_EQ(asked_before_leaving, h.external_master_asked());
  ASSERT_TRUE(h.downloads().empty());
  h.finish();
}

// A shard without a public overlay is asked for inside, also by a node that is in
// the public overlays of other shards. There both are asked.
TEST(InternalDownloads, OnlyTheShardWithoutPublicGoesInside) {
  auto &h = validator_node(kAllMembers, {.second_workchain = true});
  const std::vector<Request> without_public{block_request(kSecondWorkchainBlock), proof_request(kSecondWorkchainBlock),
                                            proof_link_request(kSecondWorkchainBlock),
                                            state_request(kSecondWorkchainBlock, UnsplitStateType{}),
                                            archive_request(kSecondWorkchainBlock.shard_full(), 1, false)};
  for (int i = 0; i < 2; i++) {
    for (auto &request : without_public) {
      expect_internal(h, request, true);
    }
    for (auto &id : {kBlock, kShardBlock}) {
      auto asked = h.download_all(block_request(id)).first;
      ASSERT_TRUE(asked.size() == 2 && asked[0].internal && !asked[1].internal);
    }
  }
  h.set_answering({});
  h.run_for(2.2);
  for (auto &request : without_public) {
    auto [query, status] = h.download(request);
    ASSERT_TRUE(!query.has_value() && status.code() == ErrorCode::notready);
  }
  h.finish();
}

// Without a public overlay every download goes to the own one, first time and
// again, with the whole time, as long as one member answers.
TEST(InternalDownloads, NoPublicRoute) {
  auto &h = validator_node({member(1)});
  std::vector<double> public_time;
  auto requests = small_requests();
  for (auto &request : bulk_requests()) {
    requests.push_back(request);
  }
  for (auto &request : requests) {
    auto asked = h.download_all(request).first;
    ASSERT_TRUE(asked.size() >= 2 && !asked.front().internal && asked.back().internal);
    public_time.push_back(asked.back().time);
  }
  h.leave_public_overlays();
  for (int i = 0; i < 3; i++) {
    for (size_t j = 0; j < requests.size(); j++) {
      auto [query, status] = h.download(requests[j]);
      ASSERT_TRUE(query.has_value() && query->internal && query->to == member(1));
      ASSERT_TRUE(std::abs(query->time - public_time[j]) < 0.5);
    }
  }
  // And with none, every download fails without asking anybody.
  h.set_answering({});
  h.run_for(2.2);
  for (auto &request : requests) {
    auto [query, status] = h.download(request);
    ASSERT_TRUE(!query.has_value() && status.code() == ErrorCode::notready);
  }
  // The next blocks, for which the node asks by itself.
  h.set_answering({member(1)});
  h.run_for(2.2);
  const auto before = h.downloads().size();
  h.store(1, 100000);
  h.start_from(1);
  h.run_until([&] { return h.downloads().size() >= before + 3; });
  auto all = h.downloads();
  for (size_t i = before; i < all.size(); i++) {
    ASSERT_TRUE(all[i].internal && all[i].to == member(1));
  }
  h.finish();
}

// The proof of the messages that a shard has sent is asked for by the same rule. A public peer whose version is not
// known is not asked for it.
TEST(InternalDownloads, MessageQueueProofsHaveBothSides) {
  auto &h = validator_node(kAllMembers);
  const Request request = [](FullNodeImpl &node, auto done) {
    node.download_out_msg_queue_proof(ShardIdFull{basechainId, shardIdAll}, {kShardBlock},
                                      block::ImportedMsgQueueLimits{}, td::Timestamp::in(5.0),
                                      report<std::vector<td::Ref<OutMsgQueueProof>>>(done));
  };
  for (bool isolated : {false, true}) {
    if (isolated) {
      h.leave_public_overlays();
    }
    auto [query, status] = h.download(request);
    ASSERT_TRUE(query.has_value() && query->internal && query->type == tos_api::tosNode_getOutMsgQueueProof::ID);
    ASSERT_TRUE(isolated ? query->time > 4.0 : query->time < 2.6);
  }
  h.finish();
}

namespace {
// A block as a peer sends it, which the node can take.
struct SentBlock {
  explicit SentBlock(BlockSeqno seqno) : data(PSTRING() << "block " << seqno) {
    id = BlockIdExt{masterchainId, shardIdAll, seqno, bits(static_cast<td::uint8>(seqno)), td::sha256_bits256(data)};
  }
  tl_object_ptr<tos_api::tosNode_DataFull> full() const {
    return create_tl_object<tos_api::tosNode_dataFull>(create_tl_block_id(id), td::BufferSlice{"proof"},
                                                       td::BufferSlice{data}, false);
  }
  std::string data;
  BlockIdExt id;
};
}  // namespace

// Enough members for them to be asked first, and too few.
const std::vector<std::vector<adnl::AdnlNodeIdShort>> kEitherOrder{kAllMembers, {member(1)}};

// A node has missed a block. Of its two networks one is dead, that is, takes every query and says nothing, and the
// other one has the block. The node takes it from there, whichever it is.
TEST(InternalDownloads, ANodeIsHeldUpByNeitherNetwork) {
  for (int i = 0; i < 4; i++) {
    const auto &members = kEitherOrder[static_cast<size_t>(i / 2)];
    const bool inside_is_dead = i % 2 == 1;
    const bool inside_first = members.size() > 3;
    auto &h = validator_node(members);
    const SentBlock missed{2};
    h.set_answer([missed, inside_is_dead](const Overlays::Query &query) -> td::Result<td::BufferSlice> {
      if (query.internal == inside_is_dead) {
        return td::Status::Error(ErrorCode::timeout, "no answer");
      }
      if (query.type == tos_api::tosNode_downloadBlockFull::ID) {
        return serialize_tl_object(missed.full(), true);
      }
      return td::Status::Error(ErrorCode::notready, "not asked for in this test");
    });
    auto [asked, status] = h.download_all(block_request(missed.id));
    LOG_CHECK(status.is_ok()) << status;
    ASSERT_EQ(inside_is_dead == inside_first ? 2u : 1u, asked.size());
    h.finish();
  }
}

// The members take the query and say nothing. When their part of the time is over the public side is asked, and its
// answer completes the download. What a member says after that changes nothing.
TEST(InternalDownloads, ASmallDownloadDoesNotWaitForASilentMember) {
  auto &h = validator_node(kAllMembers);
  const SentBlock missed{2};
  h.set_answer([missed](const Overlays::Query &) { return serialize_tl_object(missed.full(), true); });
  h.hold_internal_downloads();
  std::atomic<size_t> completed{0};
  const auto start = td::Timestamp::now();
  auto [asked, status] = h.download_all([&](FullNodeImpl &node, auto done) {
    node.download_block(missed.id, 1, td::Timestamp::in(2.0), report<ReceivedBlock>([&, done](td::Status status) {
                          if (++completed == 1) {
                            done(std::move(status));
                          }
                        }));
  });
  const double took = td::Timestamp::now().at() - start.at();
  LOG_CHECK(status.is_ok()) << status;
  LOG_CHECK(took > 0.9 && took < 1.9) << took;
  ASSERT_EQ(2u, asked.size());
  ASSERT_TRUE(asked[0].internal && !asked[1].internal);
  ASSERT_EQ(1u, h.release_internal_downloads());
  ASSERT_EQ(1u, completed.load());
  h.finish();
}

// A member of the release before the internal downloads answers a ping, and leaves every other question there without
// an answer. It is no source: not one download waits for it, and it says nothing about who could serve this node.
TEST(InternalDownloads, AMemberThatOnlyAnswersPingsIsNotAsked) {
  const auto before = bytes<tos_api::tosNode_capabilities>(3, 2, 0);
  const SentBlock missed{2};
  auto &h = validator_node({});
  h.set_answer([missed](const Overlays::Query &query) -> td::Result<td::BufferSlice> {
    if (query.type == tos_api::tosNode_downloadBlockFull::ID) {
      return serialize_tl_object(missed.full(), true);
    }
    return td::Status::Error(ErrorCode::notready, "not asked for in this test");
  });
  h.hold_internal_downloads();
  auto from_public = [&] {
    const auto start = td::Timestamp::now();
    auto [asked, status] = h.download_all([&](FullNodeImpl &node, auto done) {
      node.download_block(missed.id, 1, td::Timestamp::in(2.0), report<ReceivedBlock>(done));
    });
    LOG_CHECK(status.is_ok()) << status;
    ASSERT_TRUE(td::Timestamp::now().at() - start.at() < 0.5);
    ASSERT_EQ(1u, asked.size());
    ASSERT_TRUE(!asked[0].internal);
  };
  for (auto id : kAllMembers) {
    h.set_pong(id, before);
  }
  h.run_for(2.2);
  from_public();
  ASSERT_TRUE(h.sources(kLocal).empty());
  for (const auto &request : bulk_requests()) {
    expect_internal(h, request, false);
  }

  // The others are upgraded one after the other. Each one is a source with its next answer.
  h.set_pong(member(2), bytes<tos_api::tosNode_capabilities>(3, 3, 0));
  h.set_pong(member(4), bytes<tos_api::tosNode_capabilities>(4, 0, 0));
  h.run_for(2.2);
  ASSERT_EQ((std::vector{member(2), member(4)}), h.sources(kLocal));
  from_public();
  // And one that goes back is none any more.
  h.set_pong(member(4), before);
  h.run_for(2.2);
  ASSERT_EQ((std::vector{member(2)}), h.sources(kLocal));
  h.finish();
}

// The first side has no newer key block, which it says with an empty list. That is no reason not to ask the second
// one, and if that has none or does not answer, the empty list is the result.
TEST(InternalDownloads, KeyBlocksThatTheFirstSideHasNotComeFromTheSecond) {
  const auto next = masterchain_block(8);
  enum class Second { has_one, has_none, is_dead };
  for (auto &members : kEitherOrder) {
    const bool inside_first = members.size() > 3;
    for (auto side : {Second::has_one, Second::has_none, Second::is_dead}) {
      auto &h = validator_node(members);
      h.know(next, /* is_key_block = */ true);
      h.set_answer([&, side](const Overlays::Query &query) -> td::Result<td::BufferSlice> {
        if (query.type == tos_api::tosNode_getNextKeyBlockIds::ID) {
          std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>> ids;
          const bool second = query.internal != inside_first;
          if (second && side == Second::is_dead) {
            return td::Status::Error(ErrorCode::timeout, "no answer");
          }
          if (second && side == Second::has_one) {
            ids.push_back(create_tl_block_id(next));
          }
          return create_serialize_tl_object<tos_api::tosNode_keyBlocks>(std::move(ids), true, false);
        }
        if (query.type == tos_api::tosNode_prepareKeyBlockProof::ID) {
          return create_serialize_tl_object<tos_api::tosNode_preparedProof>();
        }
        return td::BufferSlice{"proof"};
      });
      std::vector<BlockIdExt> found;
      auto [asked, status] = h.download_all([&](FullNodeImpl &node, auto done) {
        node.get_next_key_blocks(kBlock, td::Timestamp::in(10.0), [&, done](td::Result<std::vector<BlockIdExt>> R) {
          if (R.is_ok()) {
            found = R.move_as_ok();
            done(td::Status::OK());
          } else {
            done(R.move_as_error());
          }
        });
      });
      LOG_CHECK(status.is_ok()) << status;
      ASSERT_TRUE(asked.size() >= 2);
      ASSERT_TRUE(asked[0].internal == inside_first && asked[1].internal != inside_first);
      // The second side has what is left of all of the time, at most a second for this kind.
      ASSERT_TRUE(asked[1].time > 0.9);
      ASSERT_EQ(side == Second::has_one ? 1u : 0u, found.size());
      if (side == Second::has_one) {
        ASSERT_EQ(next, found[0]);
      }
      h.finish();
    }
  }
}

// The same for the loop that follows the masterchain, with a public side that is as far behind as the node.
TEST(InternalDownloads, ANodeFollowsTheChainInsideWhenThePublicSideStands) {
  auto &h = validator_node(kAllMembers);
  const SentBlock missed{2};
  h.store(1, 100000);
  h.know(missed.id);
  h.set_answer([missed](const Overlays::Query &query) -> td::Result<td::BufferSlice> {
    if (!query.internal) {
      return td::Status::Error(ErrorCode::notready, "as far behind");
    }
    std::vector<tl_object_ptr<tos_api::tosNode_DataFull>> blocks;
    blocks.push_back(missed.full());
    return create_serialize_tl_object<tos_api::tosNode_nextBlocksFull>(std::move(blocks));
  });
  h.start_from(1);
  h.run_until([&] { return !h.taken().empty(); });
  ASSERT_EQ(2u, h.taken().front());
  h.finish();
}

// Half of the time of a small download is for the members, and what is left of all of it for the public peers.
TEST(InternalDownloads, ASmallDownloadLeavesTimeForTheSecondSide) {
  auto &h = validator_node(kAllMembers);
  auto [asked, status] = h.download_all([](FullNodeImpl &node, auto done) {
    node.download_block(kBlock, 1, td::Timestamp::in(10.0), report<ReceivedBlock>(done));
  });
  ASSERT_EQ(2u, asked.size());
  ASSERT_TRUE(asked[0].time > 4.0 && asked[0].time <= 5.0);
  ASSERT_TRUE(asked[1].time > 9.0 && asked[1].time <= 10.0);
  h.finish();
}

// An archive is not cut off while the first side delivers: that one has all of the time. When it stops, or has
// nothing, the second one is asked in the same download and starts from the beginning.
TEST(InternalDownloads, AnArchiveGoesOnAtTheSecondSide) {
  constexpr size_t kPart = 1 << 21;
  for (auto &members : kEitherOrder) {
    const bool inside_first = members.size() > 3;
    for (bool has_a_part : {false, true}) {
      auto &h = validator_node(members);
      h.set_answer([=](const Overlays::Query &query) -> td::Result<td::BufferSlice> {
        const bool first = query.internal == inside_first;
        if (query.type == tos_api::tosNode_getArchiveInfo::ID) {
          if (first && !has_a_part) {
            return create_serialize_tl_object<tos_api::tosNode_archiveNotFound>();
          }
          return create_serialize_tl_object<tos_api::tosNode_archiveInfo>(first ? 1 : 2);
        }
        TRY_RESULT(slice, fetch_tl_object<tos_api::tosNode_getArchiveSlice>(td::BufferSlice(query.data), true));
        CHECK(slice->archive_id_ == (first ? 1 : 2));
        if (!first) {
          CHECK(slice->offset_ == 0);
          return td::BufferSlice{"all of it"};
        }
        if (slice->offset_ != 0) {
          return td::Status::Error(ErrorCode::timeout, "no answer");
        }
        CHECK(static_cast<size_t>(slice->max_size_) == kPart);
        return td::BufferSlice{std::string(kPart, 'x')};
      });
      const auto directory = td::mkdtemp(td::get_temporary_dir(), "archive").move_as_ok();
      std::string path;
      auto [asked, status] = h.download_all([&](FullNodeImpl &node, auto done) {
        node.download_archive(31, ShardIdFull{masterchainId}, ArchiveDownloadDir{directory}, td::Timestamp::in(4.0), 1,
                              false, [&, done](td::Result<std::string> R) {
                                if (R.is_ok()) {
                                  path = R.move_as_ok();
                                  done(td::Status::OK());
                                } else {
                                  done(R.move_as_error());
                                }
                              });
      });
      LOG_CHECK(status.is_ok()) << status;
      // The second part is asked for twice more before the first side is given up.
      ASSERT_EQ(has_a_part ? 7u : 3u, asked.size());
      ASSERT_TRUE(asked.front().internal == inside_first && asked.back().internal != inside_first);
      // Half of the time would be two seconds, and a first question to a source has three.
      ASSERT_TRUE(asked[0].time > 2.5);
      ASSERT_EQ("all of it", td::read_file(path).move_as_ok().as_slice().str());
      // Nothing is left of what the first side has sent.
      size_t files = 0;
      td::WalkPath::run(directory, [&](td::CSlice, td::WalkPath::Type type) {
        files += type == td::WalkPath::Type::RegularFile;
      }).ensure();
      ASSERT_EQ(1u, files);
      td::rmrf(directory).ignore();
      h.finish();
    }
  }
}

// A download handed to an overlay that is gone fails. One that is under way
// when the overlay goes is still answered.
TEST(InternalDownloads, DeletedOverlayFailsTheRequest) {
  Harness h{make_limiter(1), true, Route::own};
  auto overlay = h.own_overlay();
  ASSERT_TRUE(h.download(overlay, kBlock)->value().starts_with("error: no member"));
  h.overlays().capabilities[kPeer] = bytes<tos_api::tosNode_capabilities>(3, 3, 0);
  h.settle_for(2.2);
  h.overlays().hold_downloads = true;
  auto under_way = h.download(overlay, kBlock);
  ASSERT_TRUE(!under_way->has_value());
  ASSERT_EQ(1u, h.overlays().held.size());
  h.drop_shard();
  auto late = h.download(overlay, kBlock);
  ASSERT_TRUE(late->has_value() && (*late)->starts_with("error"));
  ASSERT_EQ(1u, h.overlays().held.size());
  h.release();
  ASSERT_EQ("error: no network in this test", under_way->value());
}
