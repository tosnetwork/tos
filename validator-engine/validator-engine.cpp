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
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

#include "adnl/adnl-node-id.hpp"
#include "auto/tl/lite_api.h"
#include "auto/tl/tos_api.h"
#include "block/workchain-execution-dispatch.h"
#include "common/errorlog.h"
#include "crypto/fift/utils.h"
#include "crypto/vm/vm.h"
#include "dht/dht.hpp"
#include "keys/keys.hpp"
#include "memprof/memprof.h"
#include "metrics/core-health.h"
#include "td/actor/MultiPromise.h"
#include "td/actor/PromiseFuture.h"
#include "td/actor/actor.h"
#include "td/utils/AsyncStderrLog.h"
#include "td/utils/OptionParser.h"
#include "td/utils/Random.h"
#include "td/utils/Status.h"
#include "td/utils/StorageHealth.h"
#include "td/utils/ThreadSafeCounter.h"
#include "td/utils/Time.h"
#include "td/utils/TsFileLog.h"
#include "td/utils/buffer.h"
#include "td/utils/filesystem.h"
#include "td/utils/memory-tracker.h"
#include "td/utils/misc.h"
#include "td/utils/overloaded.h"
#include "td/utils/port/Stat.h"
#include "td/utils/port/path.h"
#include "td/utils/port/rlimit.h"
#include "td/utils/port/signals.h"
#include "td/utils/port/user.h"
#include "tl-utils/tl-utils.hpp"
#include "tl/TlObject.h"
#include "tl/tl_json.h"
#include "tos/tos-io.hpp"
#include "tos/tos-tl.hpp"
#include "tos/tos-types.h"
#include "validator/certificate-sender-gate.h"
#include "validator/impl/config.hpp"
#include "validator/measurement/measurement-contract.h"
#include "validator/nodeinfo/build-record-sender.h"
#include "validator/state-download-buffer.h"
#include "validator/wc0-block-hook.h"

#include "errorcode.h"
#include "overlay-manager.h"
#include "overlays.h"
#include "validator-engine.hpp"

#if TD_DARWIN || TD_LINUX
#include <fcntl.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <set>

#include "block/pq-vote.h"
#include "block/precompiled-smc/PrecompiledSmartContract.h"
#include "common/delay.h"
#include "interfaces/validator-manager.h"
#include "pq/consensus-config-json.h"
#include "pq/consensus-key-file.h"
#include "pq/consensus-key-lock.h"
#include "pq/consensus-key-schedule.h"
#include "pq/consensus-node-config.h"
#include "pq/pq-elector.h"
#include "pq/pq-stake-authorization.h"
#include "tl-utils/lite-utils.hpp"

#include "block-auto.h"
#include "block-parse.h"
#include "git.h"

#if TOS_USE_JEMALLOC
#include TOS_JEMALLOC_HEADER
#endif

static constexpr size_t k_ed25519_signature_size = 64;

static td::Result<tos::adnl::AdnlNodeIdShort> parse_adnl_id_hex(td::Slice value) {
  TRY_RESULT_PREFIX(decoded_id, td::hex_decode(value), "bad ADNL hex: ");
  if (decoded_id.size() != 32) {
    return td::Status::Error("bad ADNL id size: expected 32 bytes");
  }
  tos::adnl::AdnlNodeIdShort id{td::Slice(decoded_id)};
  if (id.is_zero()) {
    return td::Status::Error("zero ADNL id");
  }
  return id;
}

static void add_required_execution_workchain(block::LocalWorkchainRoleSet& roles, tos::ShardIdFull shard) {
  if (shard.is_valid_ext() && !shard.is_masterchain()) {
    roles.required_workchains.insert(shard.workchain);
  }
}

static block::LocalWorkchainRoleSet build_local_workchain_execution_roles(
    const Config& config,
    bool not_all_shards,
    const td::optional<tos::BlockSeqno>& sync_shards_upto,
    tos::BlockSeqno mc_seqno) {
  block::LocalWorkchainRoleSet roles;
  if (sync_shards_upto && mc_seqno > sync_shards_upto.value()) {
    return roles;
  }
  if (!not_all_shards) {
    roles.require_all_active = true;
    return roles;
  }
  for (const auto& [_, shards] : config.collators) {
    for (auto shard : shards) {
      add_required_execution_workchain(roles, shard);
    }
  }
  for (auto shard : config.shards_to_monitor) {
    add_required_execution_workchain(roles, shard);
  }
  return roles;
}

static td::Status validate_local_workchain_execution_for_state(
    const td::Ref<tos::validator::MasterchainState>& state,
    const Config& local_config,
    bool not_all_shards,
    const td::optional<tos::BlockSeqno>& sync_shards_upto) {
  if (state.is_null()) {
    return td::Status::Error("masterchain state is not ready");
  }
  TRY_RESULT(holder, state->get_config_holder());
  auto* holder_q = dynamic_cast<const tos::validator::ConfigHolderQ*>(holder.get());
  if (holder_q == nullptr || holder_q->get_config() == nullptr) {
    return td::Status::Error("masterchain config holder does not expose block::Config");
  }
  const block::Config& config = *holder_q->get_config();
  auto roles = build_local_workchain_execution_roles(
      local_config, not_all_shards, sync_shards_upto, state->get_block_id().seqno());
  if (!roles.require_all_active && roles.required_workchains.empty()) {
    return td::Status::OK();
  }
  return block::default_workchain_execution_registry().validate_required_workchains(
      config.get_workchain_list(), config, roles);
}

Config::Config() {
  out_port = 3278;
  full_node = tos::PublicKeyHash::zero();
}

Config::Config(tos::tos_api::engine_validator_config config) {
  full_node = tos::PublicKeyHash::zero();
  out_port = static_cast<td::uint16>(config.out_port_);
  if (!out_port) {
    out_port = 3278;
  }
  for (auto &addr : config.addrs_) {
    td::IPAddress ip;
    std::vector<AdnlCategory> categories;
    std::vector<AdnlCategory> priority_categories;
    tos::tos_api::downcast_call(
        *addr,
        td::overloaded(
            [&](const tos::tos_api::engine_addr &obj) {
              ip.init_ipv4_port(td::IPAddress::ipv4_to_str(obj.ip_), static_cast<td::uint16>(obj.port_)).ensure();
              for (auto cat : obj.categories_) {
                categories.push_back(td::narrow_cast<td::uint8>(cat));
              }
              for (auto cat : obj.priority_categories_) {
                priority_categories.push_back(td::narrow_cast<td::uint8>(cat));
              }
              config_add_network_addr(ip, ip, nullptr, categories, priority_categories).ensure();
            },
            [&](const tos::tos_api::engine_addrProxy &obj) {
              td::IPAddress out_ip;
              std::shared_ptr<tos::adnl::AdnlProxy> proxy = nullptr;
              ip.init_ipv4_port(td::IPAddress::ipv4_to_str(obj.in_ip_), static_cast<td::uint16>(obj.in_port_)).ensure();
              out_ip.init_ipv4_port(td::IPAddress::ipv4_to_str(obj.out_ip_), static_cast<td::uint16>(obj.out_port_))
                  .ensure();
              if (obj.proxy_type_) {
                auto R = tos::adnl::AdnlProxy::create(*obj.proxy_type_.get());
                R.ensure();
                proxy = R.move_as_ok();
                for (auto cat : obj.categories_) {
                  categories.push_back(td::narrow_cast<td::uint8>(cat));
                }
                for (auto cat : obj.priority_categories_) {
                  priority_categories.push_back(td::narrow_cast<td::uint8>(cat));
                }
              }
              config_add_network_addr(ip, out_ip, std::move(proxy), categories, priority_categories).ensure();
            },
            [&](const tos::tos_api::engine_quicAddr &obj) {
              ip.init_ipv4_port(td::IPAddress::ipv4_to_str(obj.ip_), static_cast<td::uint16>(obj.port_)).ensure();
              for (auto cat : obj.categories_) {
                categories.push_back(td::narrow_cast<td::uint8>(cat));
              }
              for (auto cat : obj.priority_categories_) {
                priority_categories.push_back(td::narrow_cast<td::uint8>(cat));
              }
              config_add_quic_addr(ip, categories, priority_categories).ensure();
            }));
  }
  for (auto &adnl : config.adnl_) {
    config_add_adnl_addr(tos::PublicKeyHash{adnl->id_}, td::narrow_cast<td::uint8>(adnl->category_)).ensure();
  }
  for (auto &dht : config.dht_) {
    config_add_dht_node(tos::PublicKeyHash{dht->id_}).ensure();
  }
  for (auto &val : config.validators_) {
    auto key = tos::PublicKeyHash{val->id_};
    config_add_validator_permanent_key(key, val->election_date_, val->expire_at_).ensure();
    for (auto &temp : val->temp_keys_) {
      config_add_validator_temp_key(key, tos::PublicKeyHash{temp->key_}, temp->expire_at_).ensure();
    }
    for (auto &adnl : val->adnl_addrs_) {
      config_add_validator_adnl_id(key, tos::PublicKeyHash{adnl->id_}, adnl->expire_at_).ensure();
    }
  }
  for (auto &col : config.collators_) {
    auto id = tos::adnl::AdnlNodeIdShort{col->adnl_id_};
    tos::ShardIdFull shard = tos::create_shard_id(col->shard_);
    config_add_collator(id, shard).ensure();
  }
  config_add_full_node_adnl_id(tos::PublicKeyHash{config.fullnode_}).ensure();

  for (auto &s : config.fullnodeslaves_) {
    td::IPAddress ip;
    ip.init_ipv4_port(td::IPAddress::ipv4_to_str(s->ip_), static_cast<td::uint16>(s->port_)).ensure();
    config_add_full_node_slave(ip, tos::PublicKey{s->adnl_}).ensure();
  }

  for (auto &s : config.fullnodemasters_) {
    config_add_full_node_master(s->port_, tos::PublicKeyHash{s->adnl_}).ensure();
  }

  if (config.fullnodeconfig_) {
    full_node_config = tos::validator::fullnode::FullNodeConfig(config.fullnodeconfig_);
  }
  if (config.extraconfig_) {
    state_serializer_enabled = config.extraconfig_->state_serializer_enabled_;
    for (auto &f : config.extraconfig_->fast_sync_member_certificates_) {
      tos::adnl::AdnlNodeIdShort adnl_id{f->adnl_id_};
      tos::overlay::OverlayMemberCertificate certificate{f->certificate_.get()};
      if (!certificate.empty() && !certificate.is_expired()) {
        fast_sync_member_certificates.emplace_back(adnl_id, std::move(certificate));
      }
    }
    if (config.extraconfig_->collator_node_whitelist_) {
      collator_node_whiltelist_enabled = config.extraconfig_->collator_node_whitelist_->enabled_;
      for (const auto &id : config.extraconfig_->collator_node_whitelist_->adnl_ids_) {
        collator_node_whitelist.emplace(id);
      }
    }
    for (auto &client : config.extraconfig_->fast_sync_overlay_clients_) {
      auto key = tos::adnl::AdnlNodeIdShort{client->adnl_id_};
      fast_sync_overlay_clients.emplace_back(std::move(key), client->slot_);
    }
    if (config.extraconfig_->pq_consensus_) {
      // Read as written; whether the keys form a usable schedule is decided when they are
      // loaded (start_validator), where a refusal stops the node with its reason.
      const auto &pq = *config.extraconfig_->pq_consensus_;
      PqConsensus parsed{tos::ValidatorId{pq.validator_id_}, {}};
      if (!pq.consensus_key_file_.empty()) {
        parsed.keys.push_back(PqConsensusKey{pq.consensus_key_file_, 0, 0});
      }
      for (const auto &key : pq.keys_) {
        if (!key) {
          continue;
        }
        parsed.keys.push_back(PqConsensusKey{key->consensus_key_file_, static_cast<td::uint32>(key->valid_from_),
                                             static_cast<td::uint32>(key->expire_at_)});
      }
      pq_consensus = std::move(parsed);
    }
    ext_message_pool_config = std::move(config.extraconfig_->ext_message_pool_config_);
  } else {
    state_serializer_enabled = true;
  }

  for (auto &serv : config.liteservers_) {
    config_add_lite_server(tos::PublicKeyHash{serv->id_}, serv->port_).ensure();
  }

  for (auto &serv : config.control_) {
    auto key = tos::PublicKeyHash{serv->id_};
    config_add_control_interface(key, serv->port_).ensure();

    for (auto &proc : serv->allowed_) {
      config_add_control_process(key, serv->port_, tos::PublicKeyHash{proc->id_}, proc->permissions_).ensure();
    }
  }

  for (auto &shard : config.shards_to_monitor_) {
    config_add_shard(tos::create_shard_id(shard)).ensure();
  }

  if (config.gc_) {
    for (auto &gc : config.gc_->ids_) {
      config_add_gc(tos::PublicKeyHash{gc}).ensure();
    }
  }
}

tos::tl_object_ptr<tos::tos_api::engine_validator_config> Config::tl() const {
  std::vector<tos::tl_object_ptr<tos::tos_api::engine_Addr>> addrs_vec;
  for (auto &x : addrs) {
    if (x.second.proxy) {
      addrs_vec.push_back(tos::create_tl_object<tos::tos_api::engine_addrProxy>(
          static_cast<td::int32>(x.second.in_addr.get_ipv4()), x.second.in_addr.get_port(),
          static_cast<td::int32>(x.first.addr.get_ipv4()), x.first.addr.get_port(), x.second.proxy->tl(),
          std::vector<td::int32>(x.second.cats.begin(), x.second.cats.end()),
          std::vector<td::int32>(x.second.priority_cats.begin(), x.second.priority_cats.end())));
    } else {
      addrs_vec.push_back(tos::create_tl_object<tos::tos_api::engine_addr>(
          static_cast<td::int32>(x.first.addr.get_ipv4()), x.first.addr.get_port(),
          std::vector<td::int32>(x.second.cats.begin(), x.second.cats.end()),
          std::vector<td::int32>(x.second.priority_cats.begin(), x.second.priority_cats.end())));
    }
  }
  for (auto &x : quic_addrs) {
    addrs_vec.push_back(tos::create_tl_object<tos::tos_api::engine_quicAddr>(
        static_cast<td::int32>(x.first.addr.get_ipv4()), x.first.addr.get_port(),
        std::vector<td::int32>(x.second.cats.begin(), x.second.cats.end()),
        std::vector<td::int32>(x.second.priority_cats.begin(), x.second.priority_cats.end())));
  }
  std::vector<tos::tl_object_ptr<tos::tos_api::engine_adnl>> adnl_vec;
  for (auto &x : adnl_ids) {
    adnl_vec.push_back(tos::create_tl_object<tos::tos_api::engine_adnl>(x.first.tl(), x.second));
  }
  std::vector<tos::tl_object_ptr<tos::tos_api::engine_dht>> dht_vec;
  for (auto &x : dht_ids) {
    dht_vec.push_back(tos::create_tl_object<tos::tos_api::engine_dht>(x.tl()));
  }

  std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator>> val_vec;
  for (auto &val : validators) {
    std::vector<tos::tl_object_ptr<tos::tos_api::engine_validatorTempKey>> temp_vec;
    for (auto &t : val.second.temp_keys) {
      temp_vec.push_back(tos::create_tl_object<tos::tos_api::engine_validatorTempKey>(t.first.tl(), t.second));
    }
    std::vector<tos::tl_object_ptr<tos::tos_api::engine_validatorAdnlAddress>> adnl_val_vec;
    for (auto &t : val.second.adnl_ids) {
      adnl_val_vec.push_back(tos::create_tl_object<tos::tos_api::engine_validatorAdnlAddress>(t.first.tl(), t.second));
    }
    val_vec.push_back(tos::create_tl_object<tos::tos_api::engine_validator>(
        val.first.tl(), std::move(temp_vec), std::move(adnl_val_vec), val.second.election_date, val.second.expire_at));
  }
  std::vector<tos::tl_object_ptr<tos::tos_api::engine_collator>> col_vec;
  for (auto &[col, shards] : collators) {
    for (auto &shard : shards) {
      col_vec.push_back(
          tos::create_tl_object<tos::tos_api::engine_collator>(col.bits256_value(), tos::create_tl_shard_id(shard)));
    }
  }

  std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_fullNodeSlave>> full_node_slaves_vec;
  for (auto &x : full_node_slaves) {
    full_node_slaves_vec.push_back(tos::create_tl_object<tos::tos_api::engine_validator_fullNodeSlave>(
        x.addr.get_ipv4(), x.addr.get_port(), x.key.tl()));
  }
  std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_fullNodeMaster>> full_node_masters_vec;
  for (auto &x : full_node_masters) {
    full_node_masters_vec.push_back(
        tos::create_tl_object<tos::tos_api::engine_validator_fullNodeMaster>(x.first, x.second.tl()));
  }

  tos::tl_object_ptr<tos::tos_api::engine_validator_fullNodeConfig> full_node_config_obj = {};
  if (full_node_config != tos::validator::fullnode::FullNodeConfig()) {
    full_node_config_obj = full_node_config.tl();
  }

  tos::tl_object_ptr<tos::tos_api::engine_validator_collatorNodeWhitelist> collator_node_whitelist_obj = {};
  if (collator_node_whiltelist_enabled || !collator_node_whitelist.empty()) {
    collator_node_whitelist_obj = tos::create_tl_object<tos::tos_api::engine_validator_collatorNodeWhitelist>();
    collator_node_whitelist_obj->enabled_ = collator_node_whiltelist_enabled;
    for (const auto &id : collator_node_whitelist) {
      collator_node_whitelist_obj->adnl_ids_.push_back(id.bits256_value());
    }
  }

  tos::tl_object_ptr<tos::tos_api::engine_validator_extraConfig> extra_config_obj = {};
  if (!state_serializer_enabled || !fast_sync_member_certificates.empty() || collator_node_whitelist_obj ||
      !fast_sync_overlay_clients.empty() || pq_consensus || ext_message_pool_config) {
    // Non-default values
    extra_config_obj = tos::create_tl_object<tos::tos_api::engine_validator_extraConfig>();
    extra_config_obj->state_serializer_enabled_ = state_serializer_enabled;
    for (const auto &[adnl_id, certificate] : fast_sync_member_certificates) {
      extra_config_obj->fast_sync_member_certificates_.push_back(
          tos::create_tl_object<tos::tos_api::engine_validator_fastSyncMemberCertificate>(adnl_id.bits256_value(),
                                                                                          certificate.tl()));
    }
    extra_config_obj->collator_node_whitelist_ = std::move(collator_node_whitelist_obj);
    for (const auto &client : fast_sync_overlay_clients) {
      extra_config_obj->fast_sync_overlay_clients_.push_back(
          tos::create_tl_object<tos::tos_api::engine_validator_fastSyncOverlayClient>(client.id.bits256_value(),
                                                                                      client.slot));
    }
    if (pq_consensus) {
      // One key valid for every election and never expiring is written as the single
      // `consensus_key_file`, exactly as a node that never rotates has always had it.
      // Anything else is written in `keys` alone with the single file empty, so a reader
      // that predates `keys` finds no key file and refuses to start rather than taking
      // one of several keys for the whole configuration (see consensus-config-json.h).
      std::string primary_file;
      std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_pqConsensusKey>> keys;
      const auto &held = pq_consensus->keys;
      if (held.size() == 1 && held.front().valid_from == 0 && held.front().expire_at == 0) {
        primary_file = held.front().consensus_key_file;
      } else {
        for (const auto &key : held) {
          keys.push_back(tos::create_tl_object<tos::tos_api::engine_validator_pqConsensusKey>(
              key.consensus_key_file, static_cast<td::int32>(key.valid_from), static_cast<td::int32>(key.expire_at)));
        }
      }
      extra_config_obj->pq_consensus_ = tos::create_tl_object<tos::tos_api::engine_validator_pqConsensus>(
          pq_consensus->validator_id.value, std::move(primary_file), std::move(keys));
    }
    if (ext_message_pool_config) {
      extra_config_obj->ext_message_pool_config_ =
          tos::create_tl_object<tos::tos_api::engine_validator_extMessagePoolConfig>(
              ext_message_pool_config->max_mempool_messages_, ext_message_pool_config->num_regular_checkers_,
              ext_message_pool_config->num_priority_checkers_, ext_message_pool_config->max_admission_waiters_,
              ext_message_pool_config->max_ext_msg_per_addr_,
              ext_message_pool_config->max_ext_msg_per_addr_time_window_,
              ext_message_pool_config->local_ls_message_priority_);
    }
  }

  std::vector<tos::tl_object_ptr<tos::tos_api::engine_liteServer>> liteserver_vec;
  for (auto &x : liteservers) {
    liteserver_vec.push_back(tos::create_tl_object<tos::tos_api::engine_liteServer>(x.second.tl(), x.first));
  }

  std::vector<tos::tl_object_ptr<tos::tos_api::engine_controlInterface>> control_vec;
  for (auto &x : controls) {
    std::vector<tos::tl_object_ptr<tos::tos_api::engine_controlProcess>> control_proc_vec;
    for (auto &y : x.second.clients) {
      control_proc_vec.push_back(tos::create_tl_object<tos::tos_api::engine_controlProcess>(y.first.tl(), y.second));
    }
    control_vec.push_back(tos::create_tl_object<tos::tos_api::engine_controlInterface>(x.second.key.tl(), x.first,
                                                                                       std::move(control_proc_vec)));
  }

  std::vector<tos::tl_object_ptr<tos::tos_api::tosNode_shardId>> shards_vec;
  for (auto &shard : shards_to_monitor) {
    shards_vec.push_back(tos::create_tl_shard_id(shard));
  }

  auto gc_vec = tos::create_tl_object<tos::tos_api::engine_gc>(std::vector<td::Bits256>{});
  for (auto &id : gc) {
    gc_vec->ids_.push_back(id.tl());
  }

  return tos::create_tl_object<tos::tos_api::engine_validator_config>(
      out_port, std::move(addrs_vec), std::move(adnl_vec), std::move(dht_vec), std::move(val_vec), std::move(col_vec),
      full_node.tl(), std::move(full_node_slaves_vec), std::move(full_node_masters_vec),
      std::move(full_node_config_obj), std::move(extra_config_obj), std::move(liteserver_vec), std::move(control_vec),
      std::move(shards_vec), std::move(gc_vec));
}

td::Result<bool> Config::config_add_network_addr(td::IPAddress in_ip, td::IPAddress out_ip,
                                                 std::shared_ptr<tos::adnl::AdnlProxy> proxy,
                                                 std::vector<AdnlCategory> cats, std::vector<AdnlCategory> prio_cats) {
  Addr addr{out_ip};

  auto it = addrs.find(addr);
  if (it != addrs.end()) {
    bool mod = false;
    if (!(it->second.in_addr == in_ip)) {
      it->second.in_addr = in_ip;
      mod = true;
    }
    if (it->second.proxy != proxy) {
      it->second.proxy = std::move(proxy);
      mod = true;
    }
    for (auto &c : cats) {
      if (it->second.cats.insert(c).second) {
        mod = true;
      }
    }
    for (auto &c : prio_cats) {
      if (it->second.priority_cats.insert(c).second) {
        mod = true;
      }
    }
    return mod;
  } else {
    it = addrs.emplace(std::move(addr), AddrCats{}).first;
    it->second.in_addr = in_ip;
    it->second.proxy = std::move(proxy);
    for (auto &c : cats) {
      it->second.cats.insert(c);
    }
    for (auto &c : prio_cats) {
      it->second.priority_cats.insert(c);
    }
    return true;
  }
}

td::Result<bool> Config::config_add_quic_addr(td::IPAddress ip, std::vector<AdnlCategory> cats,
                                              std::vector<AdnlCategory> prio_cats) {
  Addr addr{ip};
  auto it = quic_addrs.find(addr);
  if (it != quic_addrs.end()) {
    bool mod = false;
    for (auto &c : cats) {
      if (it->second.cats.insert(c).second) {
        mod = true;
      }
    }
    for (auto &c : prio_cats) {
      if (it->second.priority_cats.insert(c).second) {
        mod = true;
      }
    }
    return mod;
  } else {
    it = quic_addrs.emplace(std::move(addr), AddrCats{}).first;
    it->second.in_addr = ip;
    for (auto &c : cats) {
      it->second.cats.insert(c);
    }
    for (auto &c : prio_cats) {
      it->second.priority_cats.insert(c);
    }
    return true;
  }
}

td::Result<bool> Config::config_add_adnl_addr(tos::PublicKeyHash addr, AdnlCategory cat) {
  auto it = adnl_ids.find(addr);
  if (it != adnl_ids.end()) {
    if (it->second != cat) {
      it->second = cat;
      return true;
    } else {
      return false;
    }
  } else {
    incref(addr);
    adnl_ids.emplace(addr, cat);
    return true;
  }
}

td::Result<bool> Config::config_add_dht_node(tos::PublicKeyHash id) {
  if (dht_ids.count(id) > 0) {
    return false;
  }
  if (adnl_ids.count(id) == 0) {
    return td::Status::Error(tos::ErrorCode::notready, "to-be-added dht node not in adnl nodes list");
  }
  incref(id);
  dht_ids.insert(id);
  return true;
}

td::Result<bool> Config::config_add_validator_permanent_key(tos::PublicKeyHash id, tos::UnixTime election_date,
                                                            tos::UnixTime expire_at) {
  for (auto &x : validators) {
    if (x.second.election_date == election_date && x.first != id) {
      return td::Status::Error(tos::ErrorCode::protoviolation, "duplicate election date");
    }
  }
  auto it = validators.find(id);
  if (it != validators.end()) {
    if (it->second.election_date != election_date) {
      return td::Status::Error(tos::ErrorCode::protoviolation, "election date changed");
    }
    if (it->second.expire_at != expire_at) {
      it->second.expire_at = expire_at;
      return true;
    } else {
      return false;
    }
  } else {
    incref(id);
    validators[id] = Validator{{}, {}, election_date, expire_at};
    return true;
  }
}

td::Result<bool> Config::config_add_validator_temp_key(tos::PublicKeyHash perm_key, tos::PublicKeyHash id,
                                                       tos::UnixTime expire_at) {
  if (validators.count(perm_key) == 0) {
    return td::Status::Error(tos::ErrorCode::notready, "unknown permanent validator key");
  }
  auto &v = validators[perm_key];

  auto it = v.temp_keys.find(id);
  if (it != v.temp_keys.end()) {
    if (it->second != expire_at) {
      it->second = expire_at;
      return true;
    } else {
      return false;
    }
  } else {
    incref(id);
    v.temp_keys.emplace(id, expire_at);
    return true;
  }
}

td::Result<bool> Config::config_add_validator_adnl_id(tos::PublicKeyHash perm_key, tos::PublicKeyHash adnl_id,
                                                      tos::UnixTime expire_at) {
  if (adnl_ids.count(adnl_id) == 0) {
    return td::Status::Error(tos::ErrorCode::notready, "to-be-added validator adnl address not in adnl nodes list");
  }
  if (validators.count(perm_key) == 0) {
    return td::Status::Error(tos::ErrorCode::notready, "unknown permanent validator key");
  }
  auto &v = validators[perm_key];

  auto it = v.adnl_ids.find(adnl_id);
  if (it != v.adnl_ids.end()) {
    if (it->second != expire_at) {
      it->second = expire_at;
      return true;
    } else {
      return false;
    }
  } else {
    incref(adnl_id);
    v.adnl_ids.emplace(adnl_id, expire_at);
    return true;
  }
}

td::Result<bool> Config::config_add_collator(tos::adnl::AdnlNodeIdShort addr, tos::ShardIdFull shard) {
  if (!shard.is_valid_ext()) {
    return td::Status::Error(PSTRING() << "invalid shard: " << shard.to_str());
  }
  auto &shards = collators[addr];
  if (std::find(shards.begin(), shards.end(), shard) != shards.end()) {
    return false;
  }
  shards.push_back(shard);
  return true;
}

td::Result<bool> Config::config_del_collator(tos::adnl::AdnlNodeIdShort addr, tos::ShardIdFull shard) {
  if (!shard.is_valid_ext()) {
    return td::Status::Error(PSTRING() << "invalid shard: " << shard.to_str());
  }
  // Use find() rather than operator[] here: unlike config_add_collator, this
  // is a delete path, so an addr with no existing entry should be a no-op,
  // not insert a permanent empty vector into `collators` for every distinct
  // (typo'd or already-removed) address ever passed in.
  auto it_addr = collators.find(addr);
  if (it_addr == collators.end()) {
    return false;
  }
  auto &shards = it_addr->second;
  auto it = std::find(shards.begin(), shards.end(), shard);
  if (it == shards.end()) {
    return false;
  }
  shards.erase(it);
  if (shards.empty()) {
    collators.erase(it_addr);
  }
  return true;
}

td::Result<bool> Config::config_add_full_node_adnl_id(tos::PublicKeyHash id) {
  if (full_node == id) {
    return false;
  }
  if (adnl_ids.count(id) == 0) {
    return td::Status::Error(tos::ErrorCode::notready, "to-be-added full node adnl address not in adnl nodes list");
  }
  if (!full_node.is_zero()) {
    decref(full_node);
  }
  if (!id.is_zero()) {
    incref(id);
  }
  full_node = id;
  return true;
}

td::Result<bool> Config::config_add_full_node_slave(td::IPAddress addr, tos::PublicKey id) {
  for (auto &s : full_node_slaves) {
    if (s.addr == addr) {
      if (s.key == id) {
        return true;
      } else {
        return td::Status::Error(tos::ErrorCode::error, "duplicate slave ip");
      }
    }
  }
  full_node_slaves.push_back(FullNodeSlave{id, addr});
  return true;
}

td::Result<bool> Config::config_add_full_node_master(td::int32 port, tos::PublicKeyHash id) {
  if (adnl_ids.count(id) == 0) {
    return td::Status::Error(tos::ErrorCode::notready,
                             "to-be-added full node master adnl address not in adnl nodes list");
  }
  auto it = full_node_masters.find(port);
  if (it != full_node_masters.end()) {
    if (it->second == id) {
      return false;
    } else {
      return td::Status::Error("duplicate master port");
    }
  }
  if (liteservers.count(port) > 0 || controls.count(port) > 0) {
    return td::Status::Error("duplicate master port");
  }
  incref(id);
  full_node_masters.emplace(port, id);
  return true;
}

td::Result<bool> Config::config_add_lite_server(tos::PublicKeyHash key, td::int32 port) {
  if (controls.count(port) > 0) {
    return td::Status::Error(tos::ErrorCode::error, "duplicate port");
  }
  auto it = liteservers.find(port);
  if (it != liteservers.end()) {
    if (it->second == key) {
      return false;
    } else {
      return td::Status::Error(tos::ErrorCode::error, "duplicate port");
    }
  } else {
    incref(key);
    liteservers.emplace(port, key);
    return true;
  }
}

td::Result<bool> Config::config_add_control_interface(tos::PublicKeyHash key, td::int32 port) {
  if (liteservers.count(port) > 0) {
    return td::Status::Error(tos::ErrorCode::error, "duplicate port");
  }
  auto it = controls.find(port);
  if (it != controls.end()) {
    if (it->second.key == key) {
      return false;
    } else {
      return td::Status::Error(tos::ErrorCode::error, "duplicate port");
    }
  } else {
    incref(key);
    controls.emplace(port, Control{key, {}});
    return true;
  }
}

td::Result<bool> Config::config_add_control_process(tos::PublicKeyHash key, td::int32 port, tos::PublicKeyHash id,
                                                    td::uint32 permissions) {
  if (controls.count(port) == 0) {
    return td::Status::Error(tos::ErrorCode::error, "unknown control interface");
  }
  auto &v = controls[port];
  if (v.key != key) {
    return td::Status::Error(tos::ErrorCode::error, "unknown control interface");
  }

  auto it = v.clients.find(id);
  if (it != v.clients.end()) {
    if (!permissions) {
      v.clients.erase(id);
      return true;
    }
    if (it->second != permissions) {
      it->second = permissions;
      return true;
    } else {
      return false;
    }
  } else {
    if (!permissions) {
      return false;
    }
    v.clients.emplace(id, permissions);
    return true;
  }
}

td::Result<bool> Config::config_add_shard(tos::ShardIdFull shard) {
  if (shard.is_masterchain()) {
    return td::Status::Error("masterchain is monitored by default");
  }
  if (!shard.is_valid_ext()) {
    return td::Status::Error(PSTRING() << "invalid shard " << shard.to_str());
  }
  if (std::find(shards_to_monitor.begin(), shards_to_monitor.end(), shard) != shards_to_monitor.end()) {
    return false;
  }
  shards_to_monitor.push_back(shard);
  return true;
}

td::Result<bool> Config::config_del_shard(tos::ShardIdFull shard) {
  if (!shard.is_valid_ext()) {
    return td::Status::Error(PSTRING() << "invalid shard " << shard.to_str());
  }
  auto it = std::find(shards_to_monitor.begin(), shards_to_monitor.end(), shard);
  if (it == shards_to_monitor.end()) {
    return false;
  }
  shards_to_monitor.erase(it);
  return true;
}

td::Result<bool> Config::config_add_gc(tos::PublicKeyHash key) {
  return gc.insert(key).second;
}

void Config::decref(tos::PublicKeyHash key) {
  auto v = keys_refcnt[key]--;
  CHECK(v > 0);
  if (v == 1) {
    config_add_gc(key).ensure();
  }
}

td::Result<bool> Config::config_del_network_addr(td::IPAddress a, std::vector<AdnlCategory> cats,
                                                 std::vector<AdnlCategory> prio_cats) {
  Addr addr{a};

  auto it = addrs.find(addr);
  if (it != addrs.end()) {
    bool mod = false;
    for (auto &c : cats) {
      if (it->second.cats.erase(c)) {
        mod = true;
      }
    }
    for (auto &c : prio_cats) {
      if (it->second.priority_cats.erase(c)) {
        mod = true;
      }
    }
    if (it->second.cats.size() == 0 && it->second.priority_cats.size() == 0) {
      addrs.erase(it);
    }
    return mod;
  } else {
    return false;
  }
}

td::Result<bool> Config::config_del_quic_addr(td::IPAddress ip, std::vector<AdnlCategory> cats,
                                              std::vector<AdnlCategory> prio_cats) {
  Addr addr{ip};

  auto it = quic_addrs.find(addr);
  if (it != quic_addrs.end()) {
    bool mod = false;
    for (auto &c : cats) {
      if (it->second.cats.erase(c)) {
        mod = true;
      }
    }
    for (auto &c : prio_cats) {
      if (it->second.priority_cats.erase(c)) {
        mod = true;
      }
    }
    if (it->second.cats.size() == 0 && it->second.priority_cats.size() == 0) {
      quic_addrs.erase(it);
    }
    return mod;
  } else {
    return false;
  }
}

td::Result<bool> Config::config_del_adnl_addr(tos::PublicKeyHash addr) {
  if (adnl_ids.count(addr) == 0) {
    return false;
  }

  if (dht_ids.count(addr)) {
    return td::Status::Error(tos::ErrorCode::error, "adnl addr still in use");
  }
  if (full_node == addr) {
    return td::Status::Error(tos::ErrorCode::error, "adnl addr still in use");
  }

  for (auto &x : validators) {
    if (x.second.adnl_ids.count(addr)) {
      return td::Status::Error(tos::ErrorCode::error, "adnl addr still in use");
    }
  }

  decref(addr);
  adnl_ids.erase(addr);
  return true;
}

td::Result<bool> Config::config_del_dht_node(tos::PublicKeyHash id) {
  if (dht_ids.count(id) == 0) {
    return false;
  }
  decref(id);
  dht_ids.erase(id);
  return true;
}

td::Result<bool> Config::config_del_validator_permanent_key(tos::PublicKeyHash id) {
  if (validators.count(id) == 0) {
    return false;
  }
  auto &v = validators[id];
  for (auto &temp_key : v.temp_keys) {
    decref(temp_key.first);
  }
  for (auto &adnl_id : v.adnl_ids) {
    decref(adnl_id.first);
  }
  decref(id);
  validators.erase(id);
  return true;
}

td::Result<bool> Config::config_del_validator_temp_key(tos::PublicKeyHash perm_key, tos::PublicKeyHash id) {
  if (validators.count(perm_key) == 0) {
    return td::Status::Error(tos::ErrorCode::notready, "unknown permanent validator key");
  }
  auto &v = validators[perm_key];

  auto it = v.temp_keys.find(id);
  if (it != v.temp_keys.end()) {
    decref(id);
    v.temp_keys.erase(id);
    return true;
  } else {
    return false;
  }
}

td::Result<bool> Config::config_del_validator_adnl_id(tos::PublicKeyHash perm_key, tos::PublicKeyHash adnl_id) {
  if (validators.count(perm_key) == 0) {
    return td::Status::Error(tos::ErrorCode::notready, "unknown permanent validator key");
  }
  auto &v = validators[perm_key];

  auto it = v.adnl_ids.find(adnl_id);
  if (it != v.adnl_ids.end()) {
    decref(adnl_id);
    v.adnl_ids.erase(adnl_id);
    return true;
  } else {
    return false;
  }
}

td::Result<bool> Config::config_del_full_node_adnl_id() {
  return config_add_full_node_adnl_id(tos::PublicKeyHash::zero());
}

td::Result<bool> Config::config_del_lite_server(td::int32 port) {
  auto it = liteservers.find(port);
  if (it != liteservers.end()) {
    decref(it->second);
    liteservers.erase(it);
    return true;
  } else {
    return false;
  }
}

td::Result<bool> Config::config_del_control_interface(td::int32 port) {
  auto it = controls.find(port);
  if (it != controls.end()) {
    decref(it->second.key);
    controls.erase(it);
    return true;
  } else {
    return false;
  }
}

td::Result<bool> Config::config_del_control_process(td::int32 port, tos::PublicKeyHash id) {
  auto it = controls.find(port);
  if (it != controls.end()) {
    return it->second.clients.erase(id);
  } else {
    return false;
  }
}

td::Result<bool> Config::config_del_gc(tos::PublicKeyHash key) {
  return gc.erase(key);
}

namespace {
// Installed before the scheduler starts and destroyed after its threads join.
std::optional<td::AsyncStderrLog> validator_stderr;

[[noreturn]] void exit_validator(int code) {
  if (validator_stderr) {
    validator_stderr->flush();
  }
  std::_Exit(code);
}

// A 32-byte identity in the form the operator tools print it.
std::string pq_identity_hex(const td::Bits256 &value) {
  return tos::pq::identity_hex(std::string_view(reinterpret_cast<const char *>(value.data()), 32));
}
}  // namespace

// The permission a validator gives for one election.
//
// It replaced a creator that generated Ed25519 keys, registered them as this node's
// validator keys, and ran a Fift script to build a stake transaction. The elector has one
// stake operation and does not accept that one, so what it produced could not be placed;
// and the stake itself is not this node's to make. The account that stakes is a
// controller, authorised by a root key that by ruling never reaches a validator host.
//
// What a node can do is say, with its consensus key, that this validator agrees to
// stand in this election with this money behind it. That is what this returns: a
// signature, over the bytes the elector will rebuild, together with the exact
// algorithm and public key held by the signer. It signs one tuple rather than
// bytes it is handed, so the key cannot be asked to sign anything else.
//
// A node rotating its consensus key holds more than one. The key that signs is the one
// the key schedule assigns to this election (the key the controller is bound to for it,
// when the operator configured the rotation as documented), always; a request that names
// a key only asserts which key that is, and is refused if the schedule disagrees. Never
// simply whichever key was loaded first.
class PqStakeAuthorizationCreator : public td::actor::Actor {
 public:
  PqStakeAuthorizationCreator(td::uint32 election_date, td::uint32 max_factor, td::Bits256 adnl_addr,
                              td::Bits256 src_addr, std::optional<tos::ConsensusKeyId> requested_key,
                              td::actor::ActorId<ValidatorEngine> engine, td::Promise<td::BufferSlice> promise)
      : election_date_(election_date)
      , max_factor_(max_factor)
      , adnl_addr_(adnl_addr)
      , src_addr_(src_addr)
      , requested_key_(std::move(requested_key))
      , engine_(engine)
      , promise_(std::move(promise)) {
  }

  void start_up() override {
    // The local identity and not the current-set lookup: a stake is how a node enters a
    // set, so the first one is always signed by a node that is not in one yet.
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<ValidatorEngine::LocalIdentity> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &PqStakeAuthorizationCreator::abort_query,
                                R.move_as_error_prefix("this node cannot authorise a stake: "));
      } else {
        td::actor::send_closure(SelfId, &PqStakeAuthorizationCreator::got_identity, R.move_as_ok());
      }
    });
    td::actor::send_closure(engine_, &ValidatorEngine::get_local_pq_identity, election_date_, requested_key_,
                            std::move(P));
  }

  void got_identity(ValidatorEngine::LocalIdentity self) {
    if (adnl_addr_.is_zero()) {
      abort_query(td::Status::Error("a validator is reachable at an address it states"));
      return;
    }
    if (src_addr_.is_zero()) {
      abort_query(td::Status::Error("a stake is sent from an account, and zero is not one"));
      return;
    }
    // The elector names a member by the account that sends its stake, so a stake sent
    // from any other account would elect a validator this node does not answer for.
    if (src_addr_ != self.validator_id.value) {
      abort_query(td::Status::Error("a stake is sent from this node's validator_id account"));
      return;
    }
    if (max_factor_ < 0x10000) {
      abort_query(td::Status::Error("a weight factor is at least one, which is 0x10000"));
      return;
    }

    // The one routine that assembles and signs a stake, shared with the operator tool so
    // the two cannot diverge. It derives the key identity from the signer, under the
    // election domain the elector shares with complaint votes and with nothing a wallet
    // ever signs. A stake consults no validator set: this is a node's first entry into one.
    auto authorization = tos::pq::sign_stake_authorization(*self.signer, self.global_id, election_date_, max_factor_,
                                                           src_addr_, adnl_addr_);
    if (!authorization.has_value()) {
      abort_query(td::Status::Error("the post-quantum consensus key could not sign this stake"));
      return;
    }

    const auto &held_key = self.signer->consensus_key();
    promise_.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_pqStakeAuthorization>(
        self.validator_id.value, authorization->key_id, static_cast<td::int32>(held_key.algorithm_id),
        td::BufferSlice(held_key.public_key), td::BufferSlice(authorization->signature.signature)));
    stop();
  }

  void abort_query(td::Status error) {
    promise_.set_value(ValidatorEngine::create_control_query_error(std::move(error)));
    stop();
  }

 private:
  td::uint32 election_date_;
  td::uint32 max_factor_;
  td::Bits256 adnl_addr_;
  td::Bits256 src_addr_;
  std::optional<tos::ConsensusKeyId> requested_key_;
  td::actor::ActorId<ValidatorEngine> engine_;
  td::Promise<td::BufferSlice> promise_;
};

// The two votes a validator casts as a member of the current set: on a configuration
// proposal, and on a complaint against a validator of a past election. Both are signed
// with this node's post-quantum consensus key, under their own frozen context, over a
// preimage that names the exact validator set counting the vote.
//
// Neither the signed bytes nor the message body is built by a script any more. A script
// is a second place the wire is written, and the signature it could produce -- Ed25519,
// over a preimage that names no validator set -- is one no contract in this tree accepts.
class ValidatorProposalVoteCreator : public td::actor::Actor {
 public:
  ValidatorProposalVoteCreator(td::BufferSlice proposal, td::actor::ActorId<ValidatorEngine> engine,
                               td::Promise<td::BufferSlice> promise)
      : proposal_(std::move(proposal)), engine_(engine), promise_(std::move(promise)) {
  }

  void start_up() override {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<ValidatorEngine::LocalValidator> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &ValidatorProposalVoteCreator::abort_query,
                                R.move_as_error_prefix("this node cannot vote: "));
      } else {
        td::actor::send_closure(SelfId, &ValidatorProposalVoteCreator::got_validator, R.move_as_ok());
      }
    });
    td::actor::send_closure(engine_, &ValidatorEngine::get_current_validator, std::move(P));
  }

  void got_validator(ValidatorEngine::LocalValidator self) {
    auto subjectR = block::pq::parse_vote_subject(proposal_.as_slice());
    if (subjectR.is_error()) {
      abort_query(subjectR.move_as_error());
      return;
    }
    auto proposal_hash = subjectR.move_as_ok();
    if (self.idx > std::numeric_limits<td::uint16>::max()) {
      abort_query(td::Status::Error("this node's index in the validator set does not fit in 16 bits"));
      return;
    }
    auto idx = static_cast<td::uint16>(self.idx);

    auto preimage = tos::pq::config_vote_preimage(self.global_id, self.validator_set_id, self.validator_id.value, idx,
                                                  proposal_hash);
    auto signature = self.signer->sign_config_vote(preimage);
    if (!signature.has_value()) {
      abort_query(td::Status::Error("the post-quantum consensus key could not sign this vote"));
      return;
    }
    auto bodyR = block::pq::config_vote_body(
        block::pq::vote_query_id(static_cast<td::uint32>(td::Clocks::system()), proposal_hash), idx, proposal_hash,
        td::Slice{signature->signature}, signature->algorithm_id);
    if (bodyR.is_error()) {
      abort_query(bodyR.move_as_error());
      return;
    }
    auto serialized = vm::std_boc_serialize(bodyR.move_as_ok(), 2);
    if (serialized.is_error()) {
      abort_query(serialized.move_as_error());
      return;
    }

    validator_id_ = self.validator_id;
    result_ = serialized.move_as_ok();
    finish_query();
  }

  void abort_query(td::Status error) {
    promise_.set_value(ValidatorEngine::create_control_query_error(std::move(error)));
    stop();
  }
  void finish_query() {
    // The identity field carries the stable validator identity. There is no permanent
    // key left to name: a post-quantum validator is its validator_id, and the key it
    // signs with is the one the set records for that identity.
    promise_.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_proposalVote>(
        validator_id_.value, std::move(result_)));
    stop();
  }

 private:
  td::BufferSlice proposal_;

  tos::ValidatorId validator_id_;
  td::BufferSlice result_;
  td::actor::ActorId<ValidatorEngine> engine_;

  td::Promise<td::BufferSlice> promise_;
};

class ValidatorPunishVoteCreator : public td::actor::Actor {
 public:
  ValidatorPunishVoteCreator(td::uint32 election_id, td::BufferSlice proposal,
                             td::actor::ActorId<ValidatorEngine> engine, td::Promise<td::BufferSlice> promise)
      : election_id_(election_id), proposal_(std::move(proposal)), engine_(engine), promise_(std::move(promise)) {
  }

  void start_up() override {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<ValidatorEngine::LocalValidator> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &ValidatorPunishVoteCreator::abort_query,
                                R.move_as_error_prefix("this node cannot vote: "));
      } else {
        td::actor::send_closure(SelfId, &ValidatorPunishVoteCreator::got_validator, R.move_as_ok());
      }
    });
    td::actor::send_closure(engine_, &ValidatorEngine::get_current_validator, std::move(P));
  }

  void got_validator(ValidatorEngine::LocalValidator self) {
    auto subjectR = block::pq::parse_vote_subject(proposal_.as_slice());
    if (subjectR.is_error()) {
      abort_query(subjectR.move_as_error());
      return;
    }
    auto complaint_hash = subjectR.move_as_ok();
    if (self.idx > std::numeric_limits<td::uint16>::max()) {
      abort_query(td::Status::Error("this node's index in the validator set does not fit in 16 bits"));
      return;
    }
    auto idx = static_cast<td::uint16>(self.idx);

    auto preimage = tos::pq::complaint_vote_preimage(self.global_id, self.validator_set_id, self.validator_id.value,
                                                     idx, election_id_, complaint_hash);
    auto signature = self.signer->sign_election(preimage);
    if (!signature.has_value()) {
      abort_query(td::Status::Error("the post-quantum consensus key could not sign this vote"));
      return;
    }
    auto bodyR = block::pq::complaint_vote_body(
        block::pq::vote_query_id(static_cast<td::uint32>(td::Clocks::system()), complaint_hash), idx, election_id_,
        complaint_hash, td::Slice{signature->signature}, signature->algorithm_id);
    if (bodyR.is_error()) {
      abort_query(bodyR.move_as_error());
      return;
    }
    auto serialized = vm::std_boc_serialize(bodyR.move_as_ok(), 2);
    if (serialized.is_error()) {
      abort_query(serialized.move_as_error());
      return;
    }

    validator_id_ = self.validator_id;
    result_ = serialized.move_as_ok();
    finish_query();
  }

  void abort_query(td::Status error) {
    promise_.set_value(ValidatorEngine::create_control_query_error(std::move(error)));
    stop();
  }
  void finish_query() {
    promise_.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_proposalVote>(
        validator_id_.value, std::move(result_)));
    stop();
  }

 private:
  td::uint32 election_id_;
  td::BufferSlice proposal_;

  tos::ValidatorId validator_id_;
  td::BufferSlice result_;
  td::actor::ActorId<ValidatorEngine> engine_;

  td::Promise<td::BufferSlice> promise_;
};

class CheckDhtServerStatusQuery : public td::actor::Actor {
 public:
  void start_up() override {
    auto &n = dht_config_->nodes();

    result_.resize(n.size(), false);

    pending_ = n.size();
    if (pending_ == 0) {
      // With zero DHT nodes configured, the loop below never runs, so
      // got_result() (the only caller of finish_query()) would never fire
      // and this query -- and its promise -- would hang forever.
      finish_query();
      return;
    }
    for (td::uint32 i = 0; i < n.size(); i++) {
      auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), idx = i](td::Result<td::BufferSlice> R) {
        td::actor::send_closure(SelfId, &CheckDhtServerStatusQuery::got_result, idx, R.is_ok());
      });

      auto &E = n.list().at(i);

      td::actor::send_closure(adnl_, &tos::adnl::Adnl::add_peer, local_id_, E.adnl_id(), E.addr_list());
      td::actor::send_closure(adnl_, &tos::adnl::Adnl::send_query, local_id_, E.adnl_id().compute_short_id(), "ping",
                              std::move(P), td::Timestamp::in(1.0),
                              tos::create_serialize_tl_object<tos::tos_api::dht_getSignedAddressList>());
    }
  }

  void got_result(td::uint32 idx, bool result) {
    result_[idx] = result;
    CHECK(pending_ > 0);
    if (!--pending_) {
      finish_query();
    }
  }

  void finish_query() {
    std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_dhtServerStatus>> vec;
    auto &n = dht_config_->nodes();
    for (td::uint32 i = 0; i < n.size(); i++) {
      auto &E = n.list().at(i);
      vec.push_back(tos::create_tl_object<tos::tos_api::engine_validator_dhtServerStatus>(
          E.adnl_id().compute_short_id().bits256_value(), result_[i] ? 1 : 0));
    }
    promise_.set_value(
        tos::create_serialize_tl_object<tos::tos_api::engine_validator_dhtServersStatus>(std::move(vec)));
    stop();
  }

  CheckDhtServerStatusQuery(std::shared_ptr<tos::dht::DhtGlobalConfig> dht_config, tos::adnl::AdnlNodeIdShort local_id,
                            td::actor::ActorId<tos::adnl::Adnl> adnl, td::Promise<td::BufferSlice> promise)
      : dht_config_(std::move(dht_config)), local_id_(local_id), adnl_(adnl), promise_(std::move(promise)) {
  }

 private:
  std::shared_ptr<tos::dht::DhtGlobalConfig> dht_config_;

  std::vector<bool> result_;
  td::uint32 pending_;

  tos::adnl::AdnlNodeIdShort local_id_;
  td::actor::ActorId<tos::adnl::Adnl> adnl_;
  td::Promise<td::BufferSlice> promise_;
};

namespace {}  // namespace

#if TOS_USE_JEMALLOC
class JemallocStatsWriter : public td::actor::Actor {
 public:
  void start_up() override {
    alarm();
  }

  void alarm() override {
    alarm_timestamp() = td::Timestamp::in(60.0);
    auto r_stats = get_stats();
    if (r_stats.is_error()) {
      LOG(WARNING) << "Jemalloc stats error : " << r_stats.move_as_error();
    } else {
      auto s = r_stats.move_as_ok();
      LOG(WARNING) << "JEMALLOC_STATS : [ timestamp=" << (tos::UnixTime)td::Clocks::system()
                   << " allocated=" << s.allocated << " active=" << s.active << " metadata=" << s.metadata
                   << " resident=" << s.resident << " ]";
      if (td::memory_tracker_enabled()) {
        auto buffer_stats = td::BufferAllocator::get_memory_stats();
        buffer_peak_bytes_ = std::max(buffer_peak_bytes_, buffer_stats.live_bytes);
        LOG(WARNING) << "MEMORY_DIAGNOSTICS buffer live_bytes=" << buffer_stats.live_bytes
                     << " sampled_peak_bytes=" << buffer_peak_bytes_
                     << " live_raw_buffers=" << buffer_stats.live_raw_buffers
                     << " live_small_slabs=" << buffer_stats.live_small_slabs
                     << " live_small_slab_bytes=" << buffer_stats.live_small_slab_bytes;
        auto &tracker = td::memory_tracker_stats();
        for (size_t i = 0; i < static_cast<size_t>(td::MemoryTrackerCategory::Count); ++i) {
          auto category = static_cast<td::MemoryTrackerCategory>(i);
          auto &entry = tracker[i];
          LOG(WARNING) << "MEMORY_DIAGNOSTICS tracker category=" << td::memory_tracker_category_name(category)
                       << " current_bytes=" << entry.current_bytes.load(std::memory_order_relaxed)
                       << " peak_bytes=" << entry.peak_bytes.load(std::memory_order_relaxed)
                       << " alloc_count=" << entry.alloc_count.load(std::memory_order_relaxed)
                       << " free_count=" << entry.free_count.load(std::memory_order_relaxed);
        }
      }
    }
  }

 private:
  size_t buffer_peak_bytes_{0};

  struct JemallocStats {
    size_t allocated, active, metadata, resident;
  };

  static td::Result<JemallocStats> get_stats() {
    size_t sz = sizeof(size_t);
    static size_t epoch = 1;
    if (mallctl("epoch", &epoch, &sz, &epoch, sz)) {
      return td::Status::Error("Failed to refrash stats");
    }
    JemallocStats stats;
    if (mallctl("stats.allocated", &stats.allocated, &sz, nullptr, 0)) {
      return td::Status::Error("Cannot get stats.allocated");
    }
    if (mallctl("stats.active", &stats.active, &sz, nullptr, 0)) {
      return td::Status::Error("Cannot get stats.active");
    }
    if (mallctl("stats.metadata", &stats.metadata, &sz, nullptr, 0)) {
      return td::Status::Error("Cannot get stats.metadata");
    }
    if (mallctl("stats.resident", &stats.resident, &sz, nullptr, 0)) {
      return td::Status::Error("Cannot get stats.resident");
    }
    return stats;
  }
};
#endif

void ValidatorEngine::set_local_config(std::string str) {
  local_config_ = str;
}
void ValidatorEngine::set_global_config(std::string str) {
  global_config_ = str;
}
void ValidatorEngine::set_db_root(std::string db_root) {
  db_root_ = db_root;
}
void ValidatorEngine::schedule_shutdown(double at) {
  td::Timestamp ts = td::Timestamp::at_unix(at);
  if (ts.is_in_past()) {
    LOG(DEBUG) << "Scheduled shutdown is in past (" << at << ")";
  } else {
    LOG(INFO) << "Schedule shutdown for " << at << " (in " << ts.in() << "s)";
    tos::delay_action(
        []() {
          LOG(WARNING) << "Shutting down as scheduled";
          exit_validator(0);
        },
        ts);
  }
}
void ValidatorEngine::start_up() {
  alarm_timestamp() = td::Timestamp::in(1.0 + td::Random::fast(0, 100) * 0.01);
#if TOS_USE_JEMALLOC
  td::actor::create_actor<JemallocStatsWriter>("mem-stat").release();
#endif
  exporter_ = tos::PrometheusExporter::create();
}

void ValidatorEngine::alarm() {
  alarm_timestamp() = td::Timestamp::in(1.0 + td::Random::fast(0, 100) * 0.01);

  if (started_) {
    if (!validator_manager_.empty()) {
      auto P = td::PromiseCreator::lambda(
          [SelfId = actor_id(this)](td::Result<td::Ref<tos::validator::MasterchainState>> R) {
            if (R.is_ok()) {
              td::actor::send_closure(SelfId, &ValidatorEngine::got_state, R.move_as_ok());
            }
          });
      td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::get_top_masterchain_state,
                              std::move(P));
      update_registry_local();
    }
    if (state_.not_null()) {
      bool need_write = false;

      auto configR = state_->get_config_holder();
      configR.ensure();
      auto config = configR.move_as_ok();
      auto cur_t = config->get_validator_set_start_stop(0);
      CHECK(cur_t.first > 0);

      std::set<tos::PublicKeyHash> to_del;
      for (auto &val : config_.validators) {
        bool is_validator = false;
        if (validator_set_next_.not_null() &&
            validator_set_next_->is_validator(tos::ValidatorId{val.first.bits256_value()})) {
          is_validator = true;
        }
        if (validator_set_.not_null() && validator_set_->is_validator(tos::ValidatorId{val.first.bits256_value()})) {
          is_validator = true;
        }
        if (!is_validator && val.second.election_date < cur_t.first && cur_t.first + 600 < state_->get_unix_time()) {
          to_del.insert(val.first);
          continue;
        }
      }
      for (auto &x : to_del) {
        std::vector<tos::adnl::AdnlNodeIdShort> validator_adnl_ids;
        if (auto it = config_.validators.find(x); it != config_.validators.end()) {
          for (const auto &[id, _] : it->second.adnl_ids) {
            validator_adnl_ids.emplace_back(id);
          }
        }
        config_.config_del_validator_permanent_key(x);
        for (auto id : validator_adnl_ids) {
          del_local_validator_adnl_id(id);
        }
        if (!validator_manager_.empty()) {
          td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::del_permanent_key, x,
                                  [](td::Result<>) {});
        }
        need_write = true;
      }

      std::vector<std::pair<tos::PublicKeyHash, tos::PublicKeyHash>> expired_validator_adnl_ids;
      for (const auto &[permanent_id, validator] : config_.validators) {
        for (const auto &[adnl_id, expire_at] : validator.adnl_ids) {
          if (expire_at <= state_->get_unix_time()) {
            expired_validator_adnl_ids.emplace_back(permanent_id, adnl_id);
          }
        }
      }
      for (const auto &[permanent_id, adnl_id] : expired_validator_adnl_ids) {
        if (config_.config_del_validator_adnl_id(permanent_id, adnl_id).move_as_ok()) {
          del_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort{adnl_id});
          need_write = true;
        }
      }

      {
        std::set<tos::adnl::AdnlNodeIdShort> fs_to_del;
        for (auto &x : config_.fast_sync_member_certificates) {
          if (x.second.is_expired()) {
            fs_to_del.insert(x.first);
            continue;
          }
          auto issued_by = x.second.issued_by().compute_short_id();
          if (is_validator_transport_root(issued_by, validator_set_)) {
            continue;
          }
          if (is_validator_transport_root(issued_by, validator_set_prev_)) {
            continue;
          }
          if (is_validator_transport_root(issued_by, validator_set_next_)) {
            continue;
          }
          fs_to_del.insert(x.first);
        }
        if (!fs_to_del.empty()) {
          need_write = true;
          std::erase_if(config_.fast_sync_member_certificates,
                        [&](const std::pair<tos::adnl::AdnlNodeIdShort, tos::overlay::OverlayMemberCertificate> &e) {
                          return fs_to_del.contains(e.first);
                        });
        }
      }

      if (fast_sync_member_certificates_write_scheduled_ &&
          fast_sync_member_certificates_write_at_.is_in_past()) {
        need_write = true;
      }

      if (need_write) {
        fast_sync_member_certificates_write_scheduled_ = false;
        fast_sync_member_certificates_write_at_ = td::Timestamp::never();
        write_config([](td::Result<>) {});
      }

      if (issue_fast_sync_overlay_certificates_at_.is_in_past()) {
        issue_fast_sync_overlay_certificates_at_ = td::Timestamp::in(60.0);
        issue_fast_sync_overlay_certificates();
      }
      if (issue_shard_overlay_certificates_at_.is_in_past()) {
        issue_shard_overlay_certificates_at_ = td::Timestamp::in(60.0);
        issue_shard_overlay_certificates();
      }
    }
    for (auto &x : config_.gc) {
      if (running_gc_.count(x) == 0) {
        running_gc_.insert(x);
        keys_.erase(x);

        auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), x](td::Result<> R) {
          R.ensure();
          td::actor::send_closure(SelfId, &ValidatorEngine::deleted_key, x);
        });
        td::actor::send_closure(keyring_, &tos::keyring::Keyring::del_key, x, std::move(P));
      }
    }
  }
}

void ValidatorEngine::deleted_key(tos::PublicKeyHash x) {
  CHECK(running_gc_.count(x) == 1);
  running_gc_.erase(x);
  auto R = config_.config_del_gc(x);
  R.ensure();
  if (R.move_as_ok()) {
    write_config([](td::Result<>) {});
  }
}

void ValidatorEngine::got_state(td::Ref<tos::validator::MasterchainState> state) {
  if (state.is_null()) {
    LOG(FATAL) << "validator-engine received null masterchain state";
  }
  if (state_.not_null() && state_->get_block_id() == state->get_block_id()) {
    return;
  }
  auto status = validate_local_workchain_execution_for_state(
      state, config_, not_all_shards_, sync_shards_upto_);
  if (status.is_error()) {
    LOG(FATAL) << "validator-engine cannot execute a locally required "
                  "configured workchain for masterchain state "
               << state->get_block_id().to_str() << ": "
               << status.move_as_error();
  }
  bool config_updated = state_.is_null() || state_->last_key_block_id() != state->last_key_block_id();
  state_ = std::move(state);
  validator_set_ = state_->get_total_validator_set(0);
  validator_set_next_ = state_->get_total_validator_set(1);
  validator_set_prev_ = state_->get_total_validator_set(-1);
  if (config_updated) {
    all_validator_adnl_ids_.clear();
    for (const auto &val_set : {validator_set_, validator_set_next_, validator_set_prev_}) {
      if (val_set.not_null()) {
        tos::validator::add_validator_transport_senders(all_validator_adnl_ids_, val_set->export_vector());
      }
    }
  }
  update_local_pq_validator_adnl_ids();
}

td::Status ValidatorEngine::load_global_config() {
  TRY_RESULT_PREFIX(conf_data, td::read_file(global_config_), "failed to read: ");
  TRY_RESULT_PREFIX(conf_json, td::json_decode(conf_data.as_slice()), "failed to parse json: ");

  tos::tos_api::config_global conf;
  TRY_STATUS_PREFIX(tos::tos_api::from_json(conf, conf_json.get_object()), "json does not fit TL scheme: ");

  if (conf.adnl_) {
    if (conf.adnl_->static_nodes_) {
      TRY_RESULT_PREFIX_ASSIGN(adnl_static_nodes_, tos::adnl::AdnlNodesList::create(conf.adnl_->static_nodes_),
                               "bad static adnl nodes: ");
    }
  }
  if (!conf.dht_) {
    return td::Status::Error(tos::ErrorCode::error, "does not contain [dht] section");
  }

  TRY_RESULT_PREFIX(dht, tos::dht::Dht::create_global_config(std::move(conf.dht_)), "bad [dht] section: ");
  dht_config_ = std::move(dht);

  if (!conf.validator_) {
    return td::Status::Error(tos::ErrorCode::error, "does not contain [validator] section");
  }

  if (!conf.validator_->zero_state_) {
    return td::Status::Error(tos::ErrorCode::error, "[validator] section does not contain [zero_state]");
  }

  auto zero_state = tos::create_block_id(conf.validator_->zero_state_);
  if (zero_state.id.workchain != tos::masterchainId || zero_state.id.shard != tos::shardIdAll ||
      zero_state.id.seqno != 0) {
    return td::Status::Error(tos::ErrorCode::error, "[validator] section contains invalid [zero_state]");
  }
  if (zero_state.root_hash.is_zero() || zero_state.file_hash.is_zero()) {
    return td::Status::Error(tos::ErrorCode::error, "[validator] section contains incomplete [zero_state]");
  }

  tos::BlockIdExt init_block;
  if (!conf.validator_->init_block_) {
    LOG(INFO) << "no init block in config. using zero state";
    init_block = zero_state;
  } else {
    init_block = tos::create_block_id(conf.validator_->init_block_);
    LOG(INFO) << "found init block " << init_block;
    if (init_block.id.workchain != tos::masterchainId || init_block.id.shard != tos::shardIdAll) {
      return td::Status::Error(tos::ErrorCode::error, "[validator] section contains invalid [init_block]");
    }
    if (init_block.root_hash.is_zero() || init_block.file_hash.is_zero()) {
      return td::Status::Error(tos::ErrorCode::error, "[validator] section contains incomplete [init_block]");
    }
  }

  td::actor::send_closure(exporter_, &tos::PrometheusExporter::set_health_network,
                          tos::health::network_identity(zero_state.root_hash.as_slice()));
  validator_options_ = tos::validator::ValidatorManagerOptions::create(zero_state, init_block);
  validator_options_.write().set_test_state_serializer_no_delay(test_state_serializer_no_delay_);
  if (state_ttl_ != 0) {
    validator_options_.write().set_state_ttl(state_ttl_);
  }
  validator_options_.write().set_validator_consensus_cleanup_enabled(validator_consensus_cleanup_);
  if (validator_consensus_cleanup_) {
    LOG(INFO) << "validator consensus cleanup: enabled";
  } else {
    LOG(WARNING) << "validator consensus cleanup: disabled; retired validator consensus databases are kept and "
                    "the database grows without bound";
  }
  if (test_crash_cleanup_before_erase_) {
    validator_options_.write().set_test_crash_cleanup_before_erase(true);
  }
  if (ext_message_work_profile_) {
    TRY_STATUS(validator_options_.write().set_ext_message_work_profile(ext_message_work_profile_.value()));
  }
  if (block_ttl_ != 0) {
    validator_options_.write().set_block_ttl(block_ttl_);
  }
  if (sync_ttl_ != 0) {
    validator_options_.write().set_sync_blocks_before(sync_ttl_);
  }
  if (archive_ttl_ != 0) {
    validator_options_.write().set_archive_ttl(archive_ttl_);
  }
  if (key_proof_ttl_ != 0) {
    validator_options_.write().set_key_proof_ttl(key_proof_ttl_);
  }
  for (auto seq : unsafe_catchains_) {
    validator_options_.write().add_unsafe_resync_catchain(seq);
  }
  for (auto rot : unsafe_catchain_rotations_) {
    validator_options_.write().add_unsafe_catchain_rotate(rot.first, rot.second.first, rot.second.second);
  }
  if (truncate_seqno_ > 0) {
    validator_options_.write().truncate_db(truncate_seqno_);
  }
  if (!session_logs_file_.empty()) {
    validator_options_.write().set_session_logs_file(session_logs_file_);
  }
  if (celldb_in_memory_) {
    celldb_compress_depth_ = 0;
  }
  validator_options_.write().set_celldb_compress_depth(celldb_compress_depth_);
  validator_options_.write().set_celldb_in_memory(celldb_in_memory_);
  validator_options_.write().set_celldb_v2(!celldb_in_memory_ && !permanent_celldb_);
  validator_options_.write().set_celldb_disable_bloom_filter(celldb_disable_bloom_filter_);
  validator_options_.write().set_unsynced_liteserver(unsynced_liteserver_);
  validator_options_.write().set_max_open_archive_files(max_open_archive_files_);
  validator_options_.write().set_archive_shard_retries(archive_shard_retries_);
  validator_options_.write().set_archive_prefetch(archive_prefetch_);
  validator_options_.write().set_registry_allow_private(registry_allow_private_);
  validator_options_.write().set_archive_preload_period(archive_preload_period_);
  validator_options_.write().set_disable_rocksdb_stats(disable_rocksdb_stats_);
  validator_options_.write().set_nonfinal_ls_queries_enabled(nonfinal_ls_queries_enabled_);
  if (celldb_cache_size_) {
    validator_options_.write().set_celldb_cache_size(celldb_cache_size_.value());
  }
  if (celldb_cache_min_size_) {
    validator_options_.write().set_celldb_cache_min_size(celldb_cache_min_size_.value());
  }
  validator_options_.write().set_celldb_cell_cache_max_size(celldb_cell_cache_max_size_);
  if (!celldb_cache_size_ || celldb_cache_size_.value() < (30ULL << 30)) {
    celldb_direct_io_ = false;
  }
  validator_options_.write().set_celldb_direct_io(celldb_direct_io_);
  validator_options_.write().set_celldb_preload_all(celldb_preload_all_);
  if (catchain_max_block_delay_) {
    validator_options_.write().set_catchain_max_block_delay(catchain_max_block_delay_.value());
  }
  if (catchain_max_block_delay_slow_) {
    validator_options_.write().set_catchain_max_block_delay_slow(catchain_max_block_delay_slow_.value());
  }
  validator_options_.write().set_permanent_celldb(permanent_celldb_);
  validator_options_.write().set_initial_sync_disabled(skip_key_sync_);

  std::vector<tos::BlockIdExt> h;
  for (auto &x : conf.validator_->hardforks_) {
    auto b = tos::create_block_id(x);
    if (!b.is_masterchain()) {
      return td::Status::Error(tos::ErrorCode::error,
                               "[validator/hardforks] section contains not masterchain block id");
    }
    if (!b.is_valid_full()) {
      return td::Status::Error(tos::ErrorCode::error, "[validator/hardforks] section contains invalid block_id");
    }
    for (auto &y : h) {
      if (y.is_valid() && y.seqno() >= b.seqno()) {
        y.invalidate();
      }
    }
    h.push_back(b);
  }
  validator_options_.write().set_hardforks(std::move(h));
  validator_options_.write().set_catchain_broadcast_speed_multiplier(broadcast_speed_multiplier_catchain_);
  validator_options_.write().set_parallel_validation(parallel_validation_);
  validator_options_.write().set_db_event_fifo_path(db_event_fifo_path_);

  for (auto &id : config_.collator_node_whitelist) {
    validator_options_.write().set_collator_node_whitelisted_validator(id, true);
  }
  validator_options_.write().set_collator_node_whitelist_enabled(config_.collator_node_whiltelist_enabled);

  return td::Status::OK();
}

void ValidatorEngine::set_shard_check_function() {
  if (!not_all_shards_) {
    validator_options_.write().set_shard_check_function(
        [sync_shards_upto = sync_shards_upto_](tos::ShardIdFull shard, tos::BlockSeqno mc_seqno) -> bool {
          return shard.is_masterchain() || !sync_shards_upto || mc_seqno <= sync_shards_upto.value();
        });
  } else {
    std::vector<tos::ShardIdFull> shards = {tos::ShardIdFull(tos::masterchainId)};
    for (const auto &[_, collator_shards] : config_.collators) {
      for (const auto &shard : collator_shards) {
        shards.push_back(shard);
      }
    }
    for (const auto &s : config_.shards_to_monitor) {
      shards.push_back(s);
    }
    std::sort(shards.begin(), shards.end());
    shards.erase(std::unique(shards.begin(), shards.end()), shards.end());
    validator_options_.write().set_shard_check_function(
        [shards = std::move(shards), sync_shards_upto = sync_shards_upto_](tos::ShardIdFull shard,
                                                                           tos::BlockSeqno mc_seqno) -> bool {
          if (!shard.is_masterchain() && sync_shards_upto && mc_seqno > sync_shards_upto.value()) {
            return false;
          }
          for (auto s : shards) {
            if (shard_intersects(shard, s)) {
              return true;
            }
          }
          return false;
        });
  }
}

void ValidatorEngine::load_collators_list() {
  collators_list_ = {};
  auto data_R = td::read_file(collators_list_file());
  if (data_R.is_error()) {
    return;
  }
  auto data = data_R.move_as_ok();
  auto json_R = td::json_decode(data.as_slice());
  if (json_R.is_error()) {
    LOG(ERROR) << "Failed to parse collators list: " << json_R.move_as_error();
    return;
  }
  auto json = json_R.move_as_ok();
  collators_list_ = tos::create_tl_object<tos::tos_api::engine_validator_collatorsList>();
  auto S = tos::tos_api::from_json(*collators_list_, json.get_object());
  if (S.is_error()) {
    LOG(ERROR) << "Failed to parse collators list: " << S;
    collators_list_ = {};
    return;
  }
  td::Ref<tos::validator::CollatorsList> list{true};
  S = list.write().unpack(*collators_list_);
  if (S.is_ok()) {
    validator_options_.write().set_collators_list(std::move(list));
  } else {
    LOG(ERROR) << "Invalid collators list: " << S.move_as_error();
    collators_list_ = {};
  }
}

void ValidatorEngine::load_shard_block_verifier_config() {
  shard_block_verifier_config_ = {};
  auto data_R = td::read_file(shard_block_verifier_config_file());
  if (data_R.is_error()) {
    return;
  }
  auto data = data_R.move_as_ok();
  auto json_R = td::json_decode(data.as_slice());
  if (json_R.is_error()) {
    LOG(ERROR) << "Failed to parse shard block verifier config: " << json_R.move_as_error();
    return;
  }
  auto json = json_R.move_as_ok();
  shard_block_verifier_config_ = tos::create_tl_object<tos::tos_api::engine_validator_shardBlockVerifierConfig>();
  auto S = tos::tos_api::from_json(*shard_block_verifier_config_, json.get_object());
  if (S.is_error()) {
    LOG(ERROR) << "Failed to parse shard block verifier config: " << S;
    shard_block_verifier_config_ = {};
    return;
  }
  td::Ref<tos::validator::ShardBlockVerifierConfig> config{true};
  S = config.write().unpack(*shard_block_verifier_config_);
  if (S.is_ok()) {
    validator_options_.write().set_shard_block_verifier_config(std::move(config));
  } else {
    LOG(ERROR) << "Invalid shard block verifier config: " << S.move_as_error();
    shard_block_verifier_config_ = {};
  }
}

static tos::validator::NoncriticalParamsOverride convert_override(
    const tos::tos_api::consensus_noncriticalParamsOverride &tl) {
  tos::validator::NoncriticalParamsOverride result;
  result.shard = tos::ShardIdFull{tl.workchain_, static_cast<tos::ShardId>(tl.shard_)};
  result.from_seqno = tl.from_seqno_;
  result.to_seqno = tl.to_seqno_;
  auto &p = *tl.override_;
  auto flags = p.flags_;
#define CONVERT_UINT32(idx, name, default_value) \
  if (flags & (1 << idx)) {                      \
    result.params.name = p.name##_;              \
  }
#define CONVERT_DOUBLE(idx, name, default_value) \
  if (flags & (1 << idx)) {                      \
    result.params.name = p.name##_;              \
  }
#define CONVERT_DURATION(idx, name, default_value)                \
  if (flags & (1 << idx)) {                                       \
    result.params.name = std::chrono::milliseconds{p.name##_ms_}; \
  }
  ENUMERATE_NONCRITICAL_PARAMS(CONVERT_UINT32, CONVERT_DOUBLE, CONVERT_DURATION)
#undef CONVERT_UINT32
#undef CONVERT_DOUBLE
#undef CONVERT_DURATION
  return result;
}

static std::vector<tos::validator::NoncriticalParamsOverride> convert_overrides(
    const tos::tos_api::consensus_noncriticalParamsOverrideList &tl) {
  std::vector<tos::validator::NoncriticalParamsOverride> result;
  result.reserve(tl.overrides_.size());
  for (auto &o : tl.overrides_) {
    result.push_back(convert_override(*o));
  }
  return result;
}

void ValidatorEngine::load_noncritical_params_overrides() {
  noncritical_params_overrides_ = {};
  auto data_R = td::read_file(noncritical_params_overrides_file());
  if (data_R.is_error()) {
    return;
  }
  auto data = data_R.move_as_ok();
  auto json_R = td::json_decode(data.as_slice());
  if (json_R.is_error()) {
    LOG(ERROR) << "Failed to parse noncritical params overrides: " << json_R.move_as_error();
    return;
  }
  auto json = json_R.move_as_ok();
  noncritical_params_overrides_ = tos::create_tl_object<tos::tos_api::consensus_noncriticalParamsOverrideList>();
  auto S = tos::tos_api::from_json(*noncritical_params_overrides_, json.get_object());
  if (S.is_error()) {
    LOG(ERROR) << "Failed to parse noncritical params overrides: " << S;
    noncritical_params_overrides_ = {};
    return;
  }
  validator_options_.write().set_noncritical_params_overrides(convert_overrides(*noncritical_params_overrides_));
}

void ValidatorEngine::load_empty_local_config(td::Promise<> promise) {
  auto ret_promise =
      td::PromiseCreator::lambda([SelfId = actor_id(this), promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &ValidatorEngine::write_config, std::move(promise));
        }
      });

  td::MultiPromise mp;
  auto ig = mp.init_guard();
  ig.add_promise(std::move(ret_promise));

  for (auto &addr : addrs_) {
    config_
        .config_add_network_addr(addr, addr, nullptr, std::vector<AdnlCategory>{0, 1, 2, 3},
                                 std::vector<AdnlCategory>{})
        .ensure();
  }

  {
    auto pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};
    keys_.emplace(pk.compute_short_id(), pk.compute_public_key());
    auto id = pk.compute_short_id();
    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(pk), false, ig.get_promise());
    config_.config_add_adnl_addr(id, 0).ensure();
    config_.config_add_dht_node(id).ensure();
  }

  {
    auto adnl_pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};
    keys_.emplace(adnl_pk.compute_short_id(), adnl_pk.compute_public_key());
    auto adnl_short_id = adnl_pk.compute_short_id();
    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(adnl_pk), false, ig.get_promise());
    config_.config_add_adnl_addr(adnl_short_id, 1).ensure();
    config_.config_add_full_node_adnl_id(adnl_short_id).ensure();
  }
}

void ValidatorEngine::load_local_config(td::Promise<> promise) {
  for (tos::ShardIdFull shard : add_shard_cmds_) {
    auto R = config_.config_add_shard(shard);
    if (R.is_error()) {
      LOG(WARNING) << "Cannot add shard " << shard.to_str() << " : " << R.move_as_error();
    } else if (R.ok()) {
      LOG(WARNING) << "Adding shard to monitor " << shard.to_str();
    }
  }
  if (local_config_.size() == 0) {
    load_empty_local_config(std::move(promise));
    return;
  }
  auto conf_data_R = td::read_file(local_config_);
  if (conf_data_R.is_error()) {
    promise.set_error(conf_data_R.move_as_error_prefix("failed to read: "));
    return;
  }
  auto conf_data = conf_data_R.move_as_ok();
  auto conf_json_R = td::json_decode(conf_data.as_slice());
  if (conf_json_R.is_error()) {
    promise.set_error(conf_json_R.move_as_error_prefix("failed to parse json: "));
    return;
  }
  auto conf_json = conf_json_R.move_as_ok();

  tos::tos_api::config_local conf;
  auto S = tos::tos_api::from_json(conf, conf_json.get_object());
  if (S.is_error()) {
    promise.set_error(S.move_as_error_prefix("json does not fit TL scheme"));
    return;
  }

  auto ret_promise =
      td::PromiseCreator::lambda([SelfId = actor_id(this), promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &ValidatorEngine::write_config, std::move(promise));
        }
      });

  td::MultiPromise mp;
  auto ig = mp.init_guard();
  ig.add_promise(std::move(ret_promise));

  for (auto &addr : addrs_) {
    config_
        .config_add_network_addr(addr, addr, nullptr, std::vector<AdnlCategory>{0, 1, 2, 3},
                                 std::vector<AdnlCategory>{})
        .ensure();
  }

  for (auto &local_id : conf.local_ids_) {
    tos::PrivateKey pk{local_id->id_};
    keys_.emplace(pk.compute_short_id(), pk.compute_public_key());
    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(pk), false, ig.get_promise());
  }

  td::uint32 max_time = 2000000000;

  if (conf.dht_.size() > 0) {
    for (auto &d : conf.dht_) {
      tos::tos_api::downcast_call(*d.get(), td::overloaded(
                                                [&](tos::tos_api::dht_config_local &obj) {
                                                  auto node_id = tos::adnl::AdnlNodeIdShort{obj.id_->id_};
                                                  auto it = keys_.find(node_id.pubkey_hash());
                                                  if (it == keys_.end()) {
                                                    ig.get_promise().set_error(td::Status::Error(
                                                        tos::ErrorCode::error, "cannot find private key for dht"));
                                                    return;
                                                  }

                                                  config_.config_add_adnl_addr(node_id.pubkey_hash(), 0).ensure();
                                                  config_.config_add_dht_node(node_id.pubkey_hash()).ensure();
                                                },
                                                [&](tos::tos_api::dht_config_random_local &obj) {
                                                  for (td::int32 i = 0; i < obj.cnt_; i++) {
                                                    auto pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};
                                                    keys_.emplace(pk.compute_short_id(), pk.compute_public_key());
                                                    auto id = pk.compute_short_id();
                                                    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key,
                                                                            std::move(pk), false, ig.get_promise());
                                                    config_.config_add_adnl_addr(id, 0).ensure();
                                                    config_.config_add_dht_node(id).ensure();
                                                  }
                                                }));
    }
  } else {
    auto pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};
    keys_.emplace(pk.compute_short_id(), pk.compute_public_key());
    auto id = pk.compute_short_id();
    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(pk), false, ig.get_promise());
    config_.config_add_adnl_addr(id, 0).ensure();
    config_.config_add_dht_node(id).ensure();
  }

  if (conf.validators_.size() > 0) {
    for (auto &val : conf.validators_) {
      tos::tos_api::downcast_call(
          *val.get(), td::overloaded(
                          [&](tos::tos_api::validator_config_local &obj) {
                            auto id = tos::PublicKeyHash{obj.id_->id_};
                            auto it = keys_.find(id);
                            if (it == keys_.end()) {
                              ig.get_promise().set_error(
                                  td::Status::Error(tos::ErrorCode::error, "cannot find private key for dht"));
                              return;
                            }

                            config_.config_add_adnl_addr(id, 2).ensure();
                            config_.config_add_validator_permanent_key(id, 0, max_time).ensure();
                            config_.config_add_validator_temp_key(id, id, max_time).ensure();
                            config_.config_add_validator_adnl_id(id, id, max_time).ensure();
                          },
                          [&](tos::tos_api::validator_config_random_local &obj) {
                            auto pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};
                            keys_.emplace(pk.compute_short_id(), pk.compute_public_key());
                            auto id = pk.compute_short_id();
                            td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(pk), false,
                                                    ig.get_promise());

                            config_.config_add_adnl_addr(id, 2).ensure();
                            config_.config_add_validator_permanent_key(id, 0, max_time).ensure();
                            config_.config_add_validator_temp_key(id, id, max_time).ensure();
                            config_.config_add_validator_adnl_id(id, id, max_time).ensure();
                          }));
    }
  } else {
    // DO NOTHING
  }

  {
    auto adnl_pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};
    keys_.emplace(adnl_pk.compute_short_id(), adnl_pk.compute_public_key());
    auto adnl_short_id = adnl_pk.compute_short_id();
    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(adnl_pk), false, ig.get_promise());
    config_.config_add_adnl_addr(adnl_short_id, 1).ensure();
    config_.config_add_full_node_adnl_id(adnl_short_id).ensure();
  }

  for (auto &ls : conf.liteservers_) {
    tos::tos_api::downcast_call(*ls.get(), td::overloaded(
                                               [&](tos::tos_api::liteserver_config_local &cfg) {
                                                 tos::PrivateKey pk{cfg.id_};
                                                 keys_.emplace(pk.compute_short_id(), pk.compute_public_key());
                                                 auto short_id = pk.compute_short_id();
                                                 td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key,
                                                                         std::move(pk), false, ig.get_promise());
                                                 config_.config_add_lite_server(short_id, cfg.port_).ensure();
                                               },
                                               [&](tos::tos_api::liteserver_config_random_local &cfg) {
                                                 auto pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};
                                                 auto short_id = pk.compute_short_id();
                                                 td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key,
                                                                         std::move(pk), false, ig.get_promise());
                                                 config_.config_add_lite_server(short_id, cfg.port_).ensure();
                                               }));
  }

  for (auto &ci : conf.control_) {
    tos::PrivateKey pk{ci->priv_};
    keys_.emplace(pk.compute_short_id(), pk.compute_public_key());
    auto short_id = pk.compute_short_id();
    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(pk), false, ig.get_promise());

    config_.config_add_control_interface(short_id, ci->port_).ensure();
    config_.config_add_control_process(short_id, ci->port_, tos::PublicKeyHash{ci->pub_}, 0x7fffffff).ensure();
  }
}

void ValidatorEngine::load_config(td::Promise<> promise) {
  if (!config_file_.size()) {
    config_file_ = db_root_ + "/config.json";
  }
  auto conf_data_R = td::read_file(config_file_);
  if (conf_data_R.is_error()) {
    conf_data_R = td::read_file(temp_config_file());
    if (conf_data_R.is_ok()) {
      td::rename(temp_config_file(), config_file_).ensure();
    }
  }
  if (conf_data_R.is_error()) {
    auto P = td::PromiseCreator::lambda(
        [name = local_config_, new_name = config_file_, promise = std::move(promise)](td::Result<> R) {
          if (R.is_error()) {
            LOG(ERROR) << "failed to parse local config '" << name << "': " << R.move_as_error();
            exit_validator(2);
          } else {
            LOG(ERROR) << "created config file '" << new_name << "'";
            LOG(ERROR) << "check it manually before continue";
            exit_validator(0);
          }
        });

    load_local_config(std::move(P));
    return;
  }

  auto conf_data = conf_data_R.move_as_ok();
  auto conf_json_R = td::json_decode(conf_data.as_slice());
  if (conf_json_R.is_error()) {
    promise.set_error(conf_json_R.move_as_error_prefix("failed to parse json: "));
    return;
  }
  auto conf_json = conf_json_R.move_as_ok();

  // The consensus keys are checked as written, before the permissive decoder can default
  // a misspelt or missing window field and the rewrite below makes that permanent.
  if (auto refused = tos::pq::check_consensus_key_json(conf_json)) {
    promise.set_error(td::Status::Error(PSLICE() << "post-quantum consensus configuration refused: " << *refused));
    return;
  }

  tos::tos_api::engine_validator_config conf;
  auto S = tos::tos_api::from_json(conf, conf_json.get_object());
  if (S.is_error()) {
    promise.set_error(S.move_as_error_prefix("json does not fit TL scheme"));
    return;
  }

  config_ = Config{std::move(conf)};

  td::MultiPromise mp;
  auto ig = mp.init_guard();
  ig.add_promise(std::move(promise));

  for (auto &key : config_.keys_refcnt) {
    td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key_short, key.first, get_key_promise(ig));
  }

  for (tos::ShardIdFull shard : add_shard_cmds_) {
    auto R = config_.config_add_shard(shard);
    if (R.is_error()) {
      LOG(WARNING) << "Cannot add shard " << shard.to_str() << " : " << R.move_as_error();
    } else if (R.ok()) {
      LOG(WARNING) << "Adding shard to monitor " << shard.to_str();
    }
  }

  write_config(ig.get_promise());
}

void ValidatorEngine::write_config(td::Promise<> promise) {
  auto s = td::json_encode<std::string>(td::ToJson(*config_.tl().get()), true);

  td::WriteFileOptions options;
  options.need_sync = true;
  options.need_lock = true;
  auto S = td::write_file(temp_config_file(), s, options);
  if (S.is_error()) {
    td::unlink(temp_config_file()).ignore();
    promise.set_error(std::move(S));
    return;
  }
  TRY_STATUS_PROMISE(promise, td::rename(temp_config_file(), config_file_));
  promise.set_value({});
}

td::Status ValidatorEngine::write_config_durably() {
  // As write_config, and then the directory entry the rename created is flushed too: a
  // consensus key change is reported as made only once it would survive a crash. A failed
  // directory flush leaves the new configuration in place but is reported, like the
  // operator tool's exit status 3.
  auto s = td::json_encode<std::string>(td::ToJson(*config_.tl().get()), true);
  td::WriteFileOptions options;
  options.need_sync = true;
  options.need_lock = true;
  auto S = td::write_file(temp_config_file(), s, options);
  if (S.is_error()) {
    td::unlink(temp_config_file()).ignore();
    return S.move_as_error_prefix("the configuration could not be written: ");
  }
  auto R = td::rename(temp_config_file(), config_file_);
  if (R.is_error()) {
    return R.move_as_error_prefix("the configuration could not be replaced: ");
  }
  const int dir = ::open(db_root_.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
  const bool flushed = dir >= 0 && ::fsync(dir) == 0;
  const int flush_errno = errno;
  if (dir >= 0) {
    ::close(dir);
  }
  if (!flushed) {
    return td::Status::PosixError(flush_errno,
                                  "the configuration is in place but not confirmed durable (the "
                                  "directory flush failed); run sync before relying on it");
  }
  return td::Status::OK();
}

void ValidatorEngine::schedule_fast_sync_member_certificates_write() {
  if (!fast_sync_member_certificates_write_scheduled_) {
    fast_sync_member_certificates_write_scheduled_ = true;
    fast_sync_member_certificates_write_at_ = td::Timestamp::in(60.0);
  }
}

void ValidatorEngine::finish_fast_sync_member_certificate_import(td::Promise<> promise, bool defer_write) {
  if (defer_write) {
    schedule_fast_sync_member_certificates_write();
    promise.set_value({});
    return;
  }
  write_config(std::move(promise));
}

td::Promise<tos::PublicKey> ValidatorEngine::get_key_promise(td::MultiPromise::InitGuard &ig) {
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = ig.get_promise()](td::Result<tos::PublicKey> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &ValidatorEngine::got_key, R.move_as_ok());
          promise.set_value({});
        }
      });
  return std::move(P);
}

void ValidatorEngine::got_key(tos::PublicKey key) {
  keys_[key.compute_short_id()] = key;
}

void ValidatorEngine::start() {
  check_full_node_master_and_slave_config();
}

// The full-node master service is allowlist-only, and a slave must sign in to
// its masters with its full-node key. Both are checked before the node starts
// anything, so a configuration that could never be served fails at once
// rather than after the node has started syncing.
void ValidatorEngine::check_full_node_master_and_slave_config() {
  if (!config_.full_node_masters.empty()) {
    auto S = tos::validator::fullnode::FullNodeMasterLimiter::check_trusted(full_node_master_trusted_);
    if (S.is_error()) {
      LOG(ERROR) << "refusing to start the full-node master: " << S;
      exit_validator(2);
    }
  }
  if (config_.full_node_slaves.empty()) {
    start_after_config_checks();
    return;
  }
  // A slave is in no public overlay, so it has nowhere to forward to, and the first block would stop it.
  if (full_node_options_.public_rebroadcast_enabled_) {
    LOG(ERROR) << "refusing to start the full-node slave: it cannot forward to the public overlays; "
                  "remove --public-rebroadcast or the full-node slaves of the configuration";
    exit_validator(2);
  }
  auto full_node_id = tos::adnl::AdnlNodeIdShort{config_.full_node};
  auto S = tos::validator::fullnode::check_full_node_slave_id(full_node_id);
  if (S.is_error()) {
    LOG(ERROR) << "refusing to start the full-node slave: " << S;
    exit_validator(2);
  }
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), full_node_id](td::Result<tos::PrivateKey> R) {
    auto key = tos::validator::fullnode::full_node_slave_sign_in_key(full_node_id, std::move(R));
    if (key.is_error()) {
      LOG(ERROR) << "refusing to start the full-node slave: " << key.move_as_error();
      exit_validator(2);
    }
    td::actor::send_closure(SelfId, &ValidatorEngine::loaded_full_node_slave_key, key.move_as_ok());
  });
  td::actor::send_closure(keyring_, &tos::keyring::Keyring::export_private_key, full_node_id.pubkey_hash(),
                          std::move(P));
}

void ValidatorEngine::loaded_full_node_slave_key(tos::PrivateKey key) {
  full_node_slave_key_ = std::move(key);
  start_after_config_checks();
}

void ValidatorEngine::start_after_config_checks() {
  set_shard_check_function();
  load_collators_list();
  load_shard_block_verifier_config();
  load_noncritical_params_overrides();
  if (config_.ext_message_pool_config) {
    validator_options_.write().set_ext_message_pool_options(
        tos::validator::ExtMessagePoolOptions::unpack(*config_.ext_message_pool_config).ensure().move_as_ok());
  }
  if (!config_.full_node_slaves.empty() && archive_prefetch_ > 1) {
    LOG(WARNING) << "parallel archive prefetch needs an overlay, using single-file prefetch on the external client";
    validator_options_.write().set_archive_prefetch(1);
  }
  read_config_ = true;
  td::actor::send_closure(exporter_.get(), &tos::PrometheusExporter::register_collector<tos::PrometheusExporter>,
                          "exporter", exporter_.get());
  start_adnl();
}

void ValidatorEngine::start_adnl() {
  adnl_network_manager_ = tos::adnl::AdnlNetworkManager::create(config_.out_port);
  adnl_ = tos::adnl::Adnl::create(db_root_, keyring_.get());
  td::actor::send_closure(adnl_, &tos::adnl::Adnl::register_network_manager, adnl_network_manager_.get());
  reload_adnl_addrs();
  td::actor::send_closure(adnl_, &tos::adnl::Adnl::add_static_nodes_from_config, std::move(adnl_static_nodes_));
  started_adnl();
}

void ValidatorEngine::add_addr(const Config::Addr &addr, const Config::AddrCats &cats) {
  tos::adnl::AdnlCategoryMask cat_mask;
  for (auto cat : cats.cats) {
    cat_mask[cat] = true;
  }
  for (auto cat : cats.priority_cats) {
    cat_mask[cat] = true;
  }
  if (!cats.proxy) {
    td::actor::send_closure(adnl_network_manager_, &tos::adnl::AdnlNetworkManager::add_self_addr, addr.addr,
                            std::move(cat_mask), cats.cats.size() ? 0 : 1);
  } else {
    td::actor::send_closure(adnl_network_manager_, &tos::adnl::AdnlNetworkManager::add_proxy_addr, cats.in_addr,
                            static_cast<td::uint16>(addr.addr.get_port()), cats.proxy, std::move(cat_mask),
                            cats.cats.size() ? 0 : 1);
  }

  td::uint32 ts = static_cast<td::uint32>(td::Clocks::system());

  for (auto cat : cats.cats) {
    addr_lists_[cat].add_udp_adnl_address(cats.in_addr).ensure();
    addr_lists_[cat].set_version(ts);
    addr_lists_[cat].set_reinit_date(tos::adnl::Adnl::adnl_start_time());
  }
  for (auto cat : cats.priority_cats) {
    prio_addr_lists_[cat].add_udp_adnl_address(cats.in_addr).ensure();
    prio_addr_lists_[cat].set_version(ts);
    prio_addr_lists_[cat].set_reinit_date(tos::adnl::Adnl::adnl_start_time());
  }
}

void ValidatorEngine::add_quic_addr(const Config::Addr &addr, const Config::AddrCats &cats) {
  td::uint32 ts = static_cast<td::uint32>(td::Clocks::system());
  for (auto cat : cats.cats) {
    addr_lists_[cat].add_quic_addr(cats.in_addr).ensure();
    addr_lists_[cat].set_version(ts);
    addr_lists_[cat].set_reinit_date(tos::adnl::Adnl::adnl_start_time());
  }
  for (auto cat : cats.priority_cats) {
    prio_addr_lists_[cat].add_quic_addr(cats.in_addr).ensure();
    prio_addr_lists_[cat].set_version(ts);
    prio_addr_lists_[cat].set_reinit_date(tos::adnl::Adnl::adnl_start_time());
  }
}

void ValidatorEngine::add_adnl(tos::PublicKeyHash id, AdnlCategory cat) {
  CHECK(keys_.count(id) > 0);
  td::actor::send_closure(adnl_, &tos::adnl::Adnl::add_id, tos::adnl::AdnlNodeIdFull{keys_[id]}, addr_lists_[cat], cat);
}

void ValidatorEngine::started_adnl() {
  start_dht();
}

void ValidatorEngine::add_dht(tos::PublicKeyHash id) {
  if (dht_server_) {
    dht_nodes_[id] = tos::dht::Dht::create(tos::adnl::AdnlNodeIdShort{id}, db_root_, dht_config_, keyring_.get(),
                                           adnl_.get(), transport_isolation_.dht_setting())
                         .ensure()
                         .move_as_ok();
  } else {
    dht_nodes_[id] = tos::dht::Dht::create_client(tos::adnl::AdnlNodeIdShort{id}, db_root_, dht_config_, keyring_.get(),
                                                  adnl_.get(), transport_isolation_.dht_setting())
                         .ensure()
                         .move_as_ok();
  }
  transport_parts_.add_dht_node(dht_nodes_[id].get());

  if (default_dht_node_.is_zero()) {
    default_dht_node_ = id;
  }
}

void ValidatorEngine::start_dht() {
  for (auto &dht : config_.dht_ids) {
    add_dht(dht);
  }

  if (default_dht_node_.is_zero()) {
    LOG(ERROR) << "trying to work without DHT";
  } else {
    td::actor::send_closure(adnl_, &tos::adnl::Adnl::register_dht_node, dht_nodes_[default_dht_node_].get());
    transport_parts_.set_default_dht_node(dht_nodes_[default_dht_node_].get());
  }

  started_dht();
}

void ValidatorEngine::started_dht() {
  start_quic();
}

void ValidatorEngine::start_quic() {
  auto peer_table = td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(adnl_.get());
  CHECK(!peer_table.empty());
  CHECK(!keyring_.empty());
  quic_ = td::actor::create_actor<tos::quic::QuicSender>("QuicSender", peer_table, keyring_.get());
  td::actor::send_closure(quic_.get(), &tos::quic::QuicSender::set_quic_options, quic_options_);
  td::actor::send_closure(exporter_.get(), &tos::PrometheusExporter::register_collector<tos::quic::QuicSender>, "quic",
                          quic_.get());
  transport_parts_.start(quic_.get(), adnl_network_manager_.get(), peer_table,
                         [SelfId = actor_id(this)](tos::TransportParts::Part part, td::uint64 generation) {
                           td::actor::send_closure(SelfId, &ValidatorEngine::transport_part_confirmed, part,
                                                   generation);
                         });
  started_quic();
}

void ValidatorEngine::set_transport_isolation(tos::TransportIsolation want, td::Promise<td::Unit> done) {
  transport_isolation_.set(std::move(want), std::move(done));
}

void ValidatorEngine::get_transport_isolation(td::Promise<tos::TransportIsolationStatus> promise) {
  transport_parts_.get_status(tos::TransportIsolationStatus{.generation = transport_isolation_.generation(),
                                                            .enabled = transport_isolation_.enabled(),
                                                            .quic_servers = {},
                                                            .adnl_ports = {},
                                                            .dht_enabled = transport_isolation_.dht_enabled()},
                              std::move(promise));
}

void ValidatorEngine::transport_part_confirmed(tos::TransportParts::Part part, td::uint64 generation) {
  transport_isolation_.confirmed(part, generation);
}

void ValidatorEngine::started_quic() {
  start_overlays();
}

void ValidatorEngine::start_overlays() {
  if (!default_dht_node_.is_zero()) {
    tos::overlay::OverlayManagerBufferLimits buffer_limits{
        .max_packets = 1024,
        .max_data_size = 2 << 20,
    };
    overlay_manager_ = tos::overlay::Overlays::create(db_root_, keyring_.get(), adnl_.get(), quic_.get(),
                                                      dht_nodes_[default_dht_node_].get(), buffer_limits);
    td::actor::send_closure(exporter_.get(), &tos::PrometheusExporter::register_collector<tos::overlay::Overlays>,
                            "overlay", overlay_manager_.get());
  }
  started_overlays();
}

void ValidatorEngine::started_overlays() {
  start_validator();
}

void ValidatorEngine::start_validator() {
  validator_options_.write().set_allow_blockchain_init(config_.validators.size() > 0);
  validator_options_.write().set_state_serializer_enabled(config_.state_serializer_enabled &&
                                                          !state_serializer_disabled_flag_);
  load_collator_options();

  validator_manager_ = tos::validator::ValidatorManagerFactory::create(
      validator_options_, db_root_, keyring_.get(), adnl_.get(), quic_.get(), overlay_manager_.get());

  td::actor::send_closure(exporter_.get(),
                          &tos::PrometheusExporter::register_collector<tos::validator::ValidatorManagerInterface>,
                          "validator", validator_manager_.get());

  if (json_rpc_addr_) {
    // The embedded server reports this engine's own build, the values --version prints.
    json_rpc_opts_.role = tos::json_rpc::ServerRole::node;
    json_rpc_opts_.build_commit = GitMetadata::CommitSHA1();
    json_rpc_opts_.build_commit_date = GitMetadata::CommitDate();
    json_rpc_server_ = tos::JsonRpcServer::create(validator_manager_.get(), json_rpc_opts_);
    td::actor::send_closure(json_rpc_server_, &tos::JsonRpcServer::listen, json_rpc_addr_.value());
    // Register JSON-RPC server as a Prometheus metrics collector
    td::actor::send_closure(exporter_.get(), &tos::PrometheusExporter::register_collector<tos::JsonRpcServer>,
                            "json_rpc", json_rpc_server_.get());
  }

  // The post-quantum secrets this host holds. A key that cannot be loaded, a schedule of
  // keys that is ambiguous, or a binding that does not name a validator, is this
  // machine's own misconfiguration: the node must not come up quietly as an observer while
  // its operator believes it is validating. What the chain later says about this identity
  // is a different matter and is not decided here.
  //
  // A node configured with one key loads exactly that key, as it always has. A node in
  // the middle of a rotation loads every key that has not expired, and each is used only
  // where the custody rules say: by a group whose set lists it, or for a stake in an
  // election its window covers.
  if (config_.pq_consensus) {
    if (config_.pq_consensus->validator_id.is_zero()) {
      LOG(FATAL) << "post-quantum consensus custody names no validator: validator_id is zero";
    }
    const auto now = pq_custody_now();
    std::vector<tos::pq::ConfiguredConsensusKey> configured;
    for (const auto &key : config_.pq_consensus->keys) {
      configured.push_back(tos::pq::ConfiguredConsensusKey{key.consensus_key_file, key.valid_from, key.expire_at});
    }
    auto plan = tos::pq::plan_consensus_key_load(configured, now);
    if (std::holds_alternative<std::string>(plan)) {
      LOG(FATAL) << "post-quantum consensus custody refused: " << std::get<std::string>(plan);
    }
    const auto &load = std::get<std::vector<std::size_t>>(plan);
    for (std::size_t i = 0; i < configured.size(); i++) {
      if (std::find(load.begin(), load.end(), i) == load.end()) {
        LOG(WARNING) << "post-quantum consensus key " << configured[i].key_file << " expired at "
                     << configured[i].expire_at << " and is not loaded; remove it from the configuration";
      }
    }

    struct Loaded {
      std::shared_ptr<const tos::pq::ValidatorPQKeyStore> store;
      td::uint32 valid_from;
      td::uint32 expire_at;
    };
    std::vector<Loaded> loaded_keys;
    std::vector<tos::pq::ConsensusKeyWindow> schedule;
    for (const auto index : load) {
      const auto &key = configured[index];
      // Held under the key file's exclusive lock for as long as any signer built from it
      // exists, so a second engine on another database root cannot sign with the same
      // file. The window's end is the store's own signing deadline: from then on it signs
      // nothing, wherever it is held.
      auto loaded = tos::pq::load_locked_consensus_key(key.key_file, key.expire_at);
      if (std::holds_alternative<std::string>(loaded)) {
        LOG(FATAL) << "post-quantum consensus key " << key.key_file << ": " << std::get<std::string>(loaded);
      }
      auto store = std::get<std::shared_ptr<const tos::pq::ValidatorPQKeyStore>>(std::move(loaded));
      schedule.push_back(tos::pq::ConsensusKeyWindow{store->consensus_key().key_id, key.valid_from, key.expire_at});
      // The identity of the key is what the key derives, never what the configuration
      // says: a node cannot claim to hold a key it does not. Logged in the form
      // `tos-pq-consensus-key show` and `bind-node` print, through the same formatter, so
      // an operator compares the two as strings; one line per key held.
      LOG(WARNING) << "post-quantum consensus custody: validator_id "
                   << pq_identity_hex(config_.pq_consensus->validator_id.value) << " key_id "
                   << pq_identity_hex(tos::validator::PqConsensusCustody::key_id_of(*store).value) << " valid_from "
                   << key.valid_from << " expire_at " << key.expire_at;
      pq_key_ids_by_file_[key.key_file] = tos::validator::PqConsensusCustody::key_id_of(*store);
      loaded_keys.push_back(Loaded{std::move(store), key.valid_from, key.expire_at});
    }
    // Only now are the identities known, and the same key under two names is refused.
    if (auto refused = tos::pq::check_consensus_key_schedule(schedule)) {
      LOG(FATAL) << "post-quantum consensus custody refused: " << *refused;
    }
    for (const auto &key : loaded_keys) {
      auto status = pq_custody_.install(config_.pq_consensus->validator_id, key.store, key.valid_from, key.expire_at);
      if (status.is_error()) {
        LOG(FATAL) << "post-quantum consensus custody refused: " << status;
      }
    }
    // An expired key is not loaded, but its window stays in the schedule: a stake for an
    // election it was scheduled for is refused, never signed with an older key.
    for (std::size_t i = 0; i < configured.size(); i++) {
      if (std::find(load.begin(), load.end(), i) == load.end()) {
        auto status = pq_custody_.record_unloaded(config_.pq_consensus->validator_id, configured[i].valid_from,
                                                  configured[i].expire_at);
        if (status.is_error()) {
          LOG(FATAL) << "post-quantum consensus custody refused: " << status;
        }
      }
    }

    // Registration crosses an actor boundary, so nothing else may start until every key
    // has been answered for. Were the rest of startup to run here, a refused custody would
    // kill the process only after the node had already begun serving as an observer.
    td::MultiPromise mp;
    auto ig = mp.init_guard();
    ig.add_promise([SelfId = actor_id(this)](td::Result<td::Unit> result) {
      if (result.is_error()) {
        LOG(FATAL) << "post-quantum consensus custody was refused: " << result.move_as_error();
      }
      td::actor::send_closure(SelfId, &ValidatorEngine::finish_start_validator);
    });
    for (auto &key : loaded_keys) {
      td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_pq_consensus_key,
                              config_.pq_consensus->validator_id, std::move(key.store), key.valid_from, key.expire_at,
                              ig.get_promise());
    }
    return;
  }

  finish_start_validator();
}

void ValidatorEngine::finish_start_validator() {
  local_validator_adnl_ids_.clear();
  local_pq_validator_adnl_ids_.clear();
  for (auto &v : config_.validators) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_permanent_key, v.first,
                            [](td::Result<>) {});

    for (auto &t : v.second.temp_keys) {
      td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_temp_key, t.first,
                              [](td::Result<>) {});
    }
    for (const auto &[id, expire_at] : v.second.adnl_ids) {
      if (expire_at > td::Clocks::system() && config_.adnl_ids.contains(id)) {
        add_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort{id});
      }
    }
  }

  if (shard_block_retainer_adnl_id_fullnode_) {
    shard_block_retainer_adnl_id_ = tos::adnl::AdnlNodeIdShort{config_.full_node};
  }
  if (!shard_block_retainer_adnl_id_.is_zero()) {
    if (config_.adnl_ids.contains(shard_block_retainer_adnl_id_.pubkey_hash())) {
      td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_shard_block_retainer,
                              shard_block_retainer_adnl_id_);
    } else {
      LOG(ERROR) << "Cannot start shard block retainer: no adnl id " << shard_block_retainer_adnl_id_;
    }
  }

  update_local_pq_validator_adnl_ids();
  started_validator();
}

void ValidatorEngine::started_validator() {
  start_full_node();
}

void ValidatorEngine::start_full_node() {
  if (config_.full_node.is_zero() && config_.full_node_slaves.empty()) {
    started_full_node();
    return;
  }
  full_node_id_ = tos::adnl::AdnlNodeIdShort{config_.full_node};
  if (config_.full_node_slaves.size() > 0) {
    // A slave signs in to its masters with the full node's ADNL key, loaded
    // and checked at startup, so a master recognises it as one stable
    // authenticated identity (see --full-node-master-trusted). Masters refuse
    // anything else, so there is no anonymous fallback.
    if (full_node_slave_key_.empty()) {
      LOG(ERROR) << "refusing to start the full-node slave: its sign-in key was not loaded";
      exit_validator(2);
    }
    std::vector<std::pair<tos::adnl::AdnlNodeIdFull, td::IPAddress>> vec;
    for (auto &x : config_.full_node_slaves) {
      vec.emplace_back(tos::adnl::AdnlNodeIdFull{x.key}, x.addr);
    }
    class Cb : public tos::adnl::AdnlExtClient::Callback {
     public:
      void on_ready() override {
      }
      void on_stop_ready() override {
      }
    };
    full_node_client_ =
        tos::adnl::AdnlExtMultiClient::create(std::move(vec), full_node_slave_key_, std::make_unique<Cb>());
  }
  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<> R) {
    R.ensure();
    td::actor::send_closure(SelfId, &ValidatorEngine::started_full_node);
  });
  tos::validator::fullnode::FullNodeOptions full_node_options = full_node_options_;
  full_node_options.config_ = config_.full_node_config;
  full_node_options.isolation_.keeps_long_history_ =
      validator_options_->archive_ttl() > tos::validator::fullnode::IsolationOptions::kUsualArchiveTtl;
  full_node_options.isolation_.follows_every_shard_ = !not_all_shards_;
  full_node_options.isolation_.get_path_records_ = [quic = quic_.get()](auto local, auto peers, auto promise) {
    td::actor::send_closure(quic, &tos::quic::QuicSender::get_path_records, local, std::move(peers),
                            std::move(promise));
  };
  full_node_options.isolation_.set_transport_ = [SelfId = actor_id(this)](auto number, auto only, auto promise) {
    td::actor::send_closure(SelfId, &ValidatorEngine::set_transport_isolation,
                            tos::TransportIsolation{.generation = number,
                                                    .enabled = only.has_value(),
                                                    .ipv4 = std::move(only).value_or(std::set<td::uint32>{})},
                            std::move(promise));
  };
  full_node_ = tos::validator::fullnode::FullNode::create(
      full_node_id_, validator_options_->zero_block_id().file_hash, full_node_options, keyring_.get(), adnl_.get(),
      default_dht_node_.is_zero() ? td::actor::ActorId<tos::dht::Dht>{} : dht_nodes_[default_dht_node_].get(),
      overlay_manager_.get(), validator_manager_.get(), full_node_client_.get(), db_root_, std::move(P));
  td::actor::send_closure(exporter_.get(),
                          &tos::PrometheusExporter::register_collector<tos::validator::fullnode::FullNode>, "full_node",
                          full_node_.get());
  for (const auto &[id, references] : local_validator_adnl_ids_) {
    for (std::size_t i = 0; i < references; ++i) {
      td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::add_validator_adnl_id, id);
    }
  }
  td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::set_local_build_record_seats,
                          local_build_record_seats_);
  for (auto &[c, shards] : config_.collators) {
    for (auto &_ : shards) {
      td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::add_collator_adnl_id, c);
      register_fast_sync_certificate_callback(c);
    }
  }
  for (auto &x : config_.fast_sync_member_certificates) {
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::import_fast_sync_member_certificate,
                            x.first, x.second);
  }
  if (!validator_telemetry_filename_.empty()) {
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::set_validator_telemetry_filename,
                            validator_telemetry_filename_);
  }
  load_custom_overlays_config();
  register_fast_sync_certificate_callback(full_node_id_);
  register_shard_overlay_certificate_callback();
}

void ValidatorEngine::started_full_node() {
  start_lite_server();
}

void ValidatorEngine::add_lite_server(tos::PublicKeyHash id, td::uint16 port) {
  td::actor::send_closure(adnl_, &tos::adnl::Adnl::add_id, tos::adnl::AdnlNodeIdFull{keys_[id]},
                          tos::adnl::AdnlAddressList{}, static_cast<td::uint8>(255));
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_ext_server_id,
                          tos::adnl::AdnlNodeIdShort{id});
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_ext_server_port, port);
}

void ValidatorEngine::start_lite_server() {
  for (auto &s : config_.liteservers) {
    add_lite_server(s.second, static_cast<td::uint16>(s.first));
  }

  started_lite_server();
}

void ValidatorEngine::started_lite_server() {
  start_collator();
}

void ValidatorEngine::start_collator() {
  for (auto &[id, shards] : config_.collators) {
    for (auto &shard : shards) {
      td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_collator, id, shard);
    }
  }

  started_collator();
}

void ValidatorEngine::started_collator() {
  start_control_interface();
}

void ValidatorEngine::add_control_interface(tos::PublicKeyHash id, td::uint16 port) {
  class Callback : public tos::adnl::Adnl::Callback {
   public:
    void receive_message(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                         td::BufferSlice data) override {
    }
    void receive_query(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst, td::BufferSlice data,
                       td::Promise<td::BufferSlice> promise) override {
      td::actor::send_closure(id_, &ValidatorEngine::process_control_query, port_, src, dst, std::move(data),
                              std::move(promise));
    }

    Callback(td::actor::ActorId<ValidatorEngine> id, td::uint16 port) : id_(id), port_(port) {
    }

   private:
    td::actor::ActorId<ValidatorEngine> id_;
    td::uint16 port_;
  };

  td::actor::send_closure(adnl_, &tos::adnl::Adnl::add_id, tos::adnl::AdnlNodeIdFull{keys_[id]},
                          tos::adnl::AdnlAddressList{}, static_cast<td::uint8>(255));
  td::actor::send_closure(adnl_, &tos::adnl::Adnl::subscribe, tos::adnl::AdnlNodeIdShort{id}, std::string(""),
                          std::make_unique<Callback>(actor_id(this), port));
  td::actor::send_closure(control_ext_server_, &tos::adnl::AdnlExtServer::add_local_id, tos::adnl::AdnlNodeIdShort{id});
  td::actor::send_closure(control_ext_server_, &tos::adnl::AdnlExtServer::add_tcp_port, port);
}

void ValidatorEngine::add_control_process(tos::PublicKeyHash id, td::uint16 port, tos::PublicKeyHash pub,
                                          td::int32 permissions) {
  control_permissions_[CI_key{id, port, pub}] |= permissions;
}

void ValidatorEngine::start_control_interface() {
  std::vector<tos::adnl::AdnlNodeIdShort> c_ids;

  std::vector<td::uint16> ports;
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this)](td::Result<td::actor::ActorOwn<tos::adnl::AdnlExtServer>> R) {
        R.ensure();
        td::actor::send_closure(SelfId, &ValidatorEngine::started_control_interface, R.move_as_ok());
      });
  // Not a Lite service: no query failure encoder is installed, so a query this server
  // refuses or cannot answer closes its connection instead of being answered.
  td::actor::send_closure(adnl_, &tos::adnl::Adnl::create_ext_server, std::move(c_ids), std::move(ports), std::move(P));
}

void ValidatorEngine::started_control_interface(td::actor::ActorOwn<tos::adnl::AdnlExtServer> control_ext_server) {
  control_ext_server_ = std::move(control_ext_server);
  start_control_getters();
  for (auto &s : config_.controls) {
    add_control_interface(s.second.key, static_cast<td::uint16>(s.first));

    for (auto &p : s.second.clients) {
      add_control_process(s.second.key, static_cast<td::uint16>(s.first), p.first, p.second);
    }
  }
  start_full_node_masters();
}

void ValidatorEngine::start_full_node_masters() {
  if (!config_.full_node_masters.empty() && !full_node_master_limiter_) {
    auto clock = []() -> td::uint64 {
      return static_cast<td::uint64>(
          std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
              .count());
    };
    // An empty trusted set was already refused at startup; create() refuses
    // it again so no path can start an open master.
    auto R = tos::validator::fullnode::FullNodeMasterLimiter::create(full_node_master_trusted_, clock);
    if (R.is_error()) {
      LOG(ERROR) << "refusing to start the full-node master: " << R.move_as_error();
      exit_validator(2);
    }
    full_node_master_limiter_ = std::shared_ptr<tos::validator::fullnode::FullNodeMasterLimiter>(R.move_as_ok());
    LOG(INFO) << "full-node master serves " << full_node_master_trusted_.size()
              << " trusted slave id(s) only, each with an equal share of its request budget";
  }
  for (auto &x : config_.full_node_masters) {
    full_node_masters_.emplace(static_cast<td::uint16>(x.first),
                               tos::validator::fullnode::FullNodeMaster::create(
                                   tos::adnl::AdnlNodeIdShort{x.second}, static_cast<td::uint16>(x.first),
                                   validator_options_->zero_block_id().file_hash, keyring_.get(), adnl_.get(),
                                   validator_manager_.get(), full_node_master_limiter_));
  }
  started_full_node_masters();
}

void ValidatorEngine::started_full_node_masters() {
  started();
}

void ValidatorEngine::started() {
  started_ = true;
}

void ValidatorEngine::try_add_adnl_node(tos::PublicKeyHash key, AdnlCategory cat, td::Promise<> promise) {
  if (cat > max_cat()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::protoviolation, "bad category value"));
    return;
  }

  auto R = config_.config_add_adnl_addr(key, cat);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  add_adnl(key, cat);

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_dht_node(tos::PublicKeyHash key_hash, td::Promise<> promise) {
  auto R = config_.config_add_dht_node(key_hash);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  add_dht(key_hash);

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_validator_permanent_key(tos::PublicKeyHash key_hash, td::uint32 election_date,
                                                      td::uint32 ttl, td::Promise<> promise) {
  auto R = config_.config_add_validator_permanent_key(key_hash, election_date, ttl);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  td::MultiPromise mp;
  auto ig = mp.init_guard();
  ig.add_promise(std::move(promise));

  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_permanent_key, key_hash,
                            ig.get_promise());
  }
  write_config(ig.get_promise());
}

void ValidatorEngine::try_add_validator_temp_key(tos::PublicKeyHash perm_key, tos::PublicKeyHash temp_key,
                                                 td::uint32 ttl, td::Promise<> promise) {
  auto R = config_.config_add_validator_temp_key(perm_key, temp_key, ttl);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  td::MultiPromise mp;
  auto ig = mp.init_guard();
  ig.add_promise(std::move(promise));

  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_temp_key, temp_key,
                            ig.get_promise());
  }
  write_config(ig.get_promise());
}

void ValidatorEngine::try_add_validator_adnl_addr(tos::PublicKeyHash perm_key, tos::PublicKeyHash adnl_id,
                                                  td::uint32 ttl, td::Promise<> promise) {
  const auto now = td::Clocks::system();
  bool was_active = false;
  if (auto validator = config_.validators.find(perm_key); validator != config_.validators.end()) {
    if (auto adnl = validator->second.adnl_ids.find(adnl_id); adnl != validator->second.adnl_ids.end()) {
      was_active = adnl->second > now && config_.adnl_ids.contains(adnl_id);
    }
  }
  auto R = config_.config_add_validator_adnl_id(perm_key, adnl_id, ttl);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  const bool is_active = ttl > now && config_.adnl_ids.contains(adnl_id);
  if (!was_active && is_active) {
    add_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort{adnl_id});
  } else if (was_active && !is_active) {
    del_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort{adnl_id});
  }

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_full_node_adnl_addr(tos::PublicKeyHash id, td::Promise<> promise) {
  auto R = config_.config_add_full_node_adnl_id(id);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  if (!full_node_.empty() && id != full_node_id_.pubkey_hash()) {
    unregister_fast_sync_certificate_callback(full_node_id_);
    td::actor::send_closure(
        adnl_.get(), &tos::adnl::Adnl::unsubscribe, full_node_id_,
        tos::adnl::Adnl::int_to_bytestring(tos::tos_api::engine_validator_importShardOverlayCertificate::ID));
    full_node_id_ = tos::adnl::AdnlNodeIdShort{id};
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::update_adnl_id, full_node_id_,
                            [](td::Result<>) {});
    register_fast_sync_certificate_callback(full_node_id_);
    register_shard_overlay_certificate_callback();
  }

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_liteserver(tos::PublicKeyHash id, td::int32 port, td::Promise<> promise) {
  auto R = config_.config_add_lite_server(id, port);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  add_lite_server(id, static_cast<td::uint16>(port));

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_control_interface(tos::PublicKeyHash id, td::int32 port, td::Promise<> promise) {
  auto R = config_.config_add_control_interface(id, port);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  add_control_interface(id, static_cast<td::uint16>(port));

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_control_process(tos::PublicKeyHash id, td::int32 port, tos::PublicKeyHash pub,
                                              td::int32 permissions, td::Promise<> promise) {
  auto R = config_.config_add_control_process(id, port, pub, permissions);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  add_control_process(id, static_cast<td::uint16>(port), pub, permissions);

  write_config(std::move(promise));
}

void ValidatorEngine::try_del_adnl_node(tos::PublicKeyHash pub, td::Promise<> promise) {
  auto R = config_.config_del_adnl_addr(pub);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  td::actor::send_closure(adnl_, &tos::adnl::Adnl::del_id, tos::adnl::AdnlNodeIdShort{pub}, [](td::Result<>) {});

  write_config(std::move(promise));
}

void ValidatorEngine::try_del_dht_node(tos::PublicKeyHash pub, td::Promise<> promise) {
  if (dht_nodes_.size() == 1 && pub == default_dht_node_) {
    promise.set_error(td::Status::Error(tos::ErrorCode::error, "cannot remove last dht node"));
    return;
  }
  auto R = config_.config_del_dht_node(pub);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  if (pub == default_dht_node_) {
    default_dht_node_ = *config_.dht_ids.begin();
    auto d = dht_nodes_[default_dht_node_].get();
    CHECK(!d.empty());
    td::actor::send_closure(adnl_, &tos::adnl::Adnl::register_dht_node, d);
    transport_parts_.set_default_dht_node(d);
    td::actor::send_closure(overlay_manager_, &tos::overlay::Overlays::update_dht_node, d);
    if (!full_node_.empty()) {
      td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::update_dht_node, d);
    }
  }
  if (auto it = dht_nodes_.find(pub); it != dht_nodes_.end()) {
    transport_parts_.del_dht_node(it->second.get());
    dht_nodes_.erase(it);
  }

  write_config(std::move(promise));
}

void ValidatorEngine::try_del_validator_permanent_key(tos::PublicKeyHash pub, td::Promise<> promise) {
  std::vector<tos::adnl::AdnlNodeIdShort> validator_adnl_ids;
  if (auto it = config_.validators.find(pub); it != config_.validators.end()) {
    for (const auto &[id, _] : it->second.adnl_ids) {
      validator_adnl_ids.emplace_back(id);
    }
  }
  auto R = config_.config_del_validator_permanent_key(pub);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  for (auto id : validator_adnl_ids) {
    del_local_validator_adnl_id(id);
  }

  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::del_permanent_key, pub,
                            [](td::Result<>) {});
  }
  write_config(std::move(promise));
}

void ValidatorEngine::try_del_validator_temp_key(tos::PublicKeyHash perm, tos::PublicKeyHash temp_key,
                                                 td::Promise<> promise) {
  auto R = config_.config_del_validator_temp_key(perm, temp_key);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::del_temp_key, temp_key,
                            [](td::Result<>) {});
  }

  write_config(std::move(promise));
}

void ValidatorEngine::try_del_validator_adnl_addr(tos::PublicKeyHash perm, tos::PublicKeyHash adnl_id,
                                                  td::Promise<> promise) {
  auto R = config_.config_del_validator_adnl_id(perm, adnl_id);
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  del_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort{adnl_id});

  write_config(std::move(promise));
}

void ValidatorEngine::reload_adnl_addrs() {
  addr_lists_.clear();
  prio_addr_lists_.clear();
  for (auto &addr : config_.addrs) {
    add_addr(addr.first, addr.second);
  }
  for (auto &addr : config_.quic_addrs) {
    add_quic_addr(addr.first, addr.second);
  }
  for (auto &adnl : config_.adnl_ids) {
    add_adnl(adnl.first, adnl.second);
  }
}

void ValidatorEngine::try_add_listening_port(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                                             std::vector<AdnlCategory> prio_cats, td::Promise<> promise) {
  td::IPAddress a;
  a.init_ipv4_port(td::IPAddress::ipv4_to_str(ip), static_cast<td::uint16>(port)).ensure();
  auto R = config_.config_add_network_addr(a, a, nullptr, std::move(cats), std::move(prio_cats));
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  reload_adnl_addrs();

  write_config(std::move(promise));
}

void ValidatorEngine::try_del_listening_port(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                                             std::vector<AdnlCategory> prio_cats, td::Promise<> promise) {
  td::IPAddress a;
  a.init_ipv4_port(td::IPAddress::ipv4_to_str(ip), static_cast<td::uint16>(port)).ensure();
  auto R = config_.config_del_network_addr(a, std::move(cats), std::move(prio_cats));
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  reload_adnl_addrs();

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_proxy(td::uint32 in_ip, td::int32 in_port, td::uint32 out_ip, td::int32 out_port,
                                    std::shared_ptr<tos::adnl::AdnlProxy> proxy, std::vector<AdnlCategory> cats,
                                    std::vector<AdnlCategory> prio_cats, td::Promise<> promise) {
  td::IPAddress in_addr;
  in_addr.init_ipv4_port(td::IPAddress::ipv4_to_str(in_ip), static_cast<td::uint16>(in_port)).ensure();
  td::IPAddress out_addr;
  out_addr.init_ipv4_port(td::IPAddress::ipv4_to_str(out_ip), static_cast<td::uint16>(out_port)).ensure();
  auto R = config_.config_add_network_addr(in_addr, out_addr, std::move(proxy), std::move(cats), std::move(prio_cats));
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  reload_adnl_addrs();

  write_config(std::move(promise));
}

void ValidatorEngine::try_del_proxy(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                                    std::vector<AdnlCategory> prio_cats, td::Promise<> promise) {
  td::IPAddress a;
  a.init_ipv4_port(td::IPAddress::ipv4_to_str(ip), static_cast<td::uint16>(port)).ensure();
  auto R = config_.config_del_network_addr(a, std::move(cats), std::move(prio_cats));
  if (R.is_error()) {
    promise.set_error(R.move_as_error());
    return;
  }

  if (!R.move_as_ok()) {
    promise.set_value({});
    return;
  }

  reload_adnl_addrs();

  write_config(std::move(promise));
}

void ValidatorEngine::try_add_quic_addr(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                                        std::vector<AdnlCategory> prio_cats, td::Promise<> promise) {
  td::IPAddress a;
  a.init_ipv4_port(td::IPAddress::ipv4_to_str(ip), static_cast<td::uint16>(port)).ensure();
  TRY_RESULT_PROMISE(promise, mod, config_.config_add_quic_addr(a, std::move(cats), std::move(prio_cats)));
  if (!mod) {
    promise.set_value({});
    return;
  }
  reload_adnl_addrs();
  write_config(std::move(promise));
}

void ValidatorEngine::try_del_quic_addr(td::uint32 ip, td::int32 port, std::vector<AdnlCategory> cats,
                                        std::vector<AdnlCategory> prio_cats, td::Promise<> promise) {
  td::IPAddress a;
  a.init_ipv4_port(td::IPAddress::ipv4_to_str(ip), static_cast<td::uint16>(port)).ensure();
  TRY_RESULT_PROMISE(promise, mod, config_.config_del_quic_addr(a, std::move(cats), std::move(prio_cats)));
  if (!mod) {
    promise.set_value({});
    return;
  }
  reload_adnl_addrs();
  write_config(std::move(promise));
}

void ValidatorEngine::register_fast_sync_certificate_callback(tos::adnl::AdnlNodeIdShort adnl_id) {
  if (adnl_id.is_zero()) {
    return;
  }
  if (registered_fast_sync_certificate_callback_[adnl_id]++ > 0) {
    return;
  }
  class Callback : public tos::adnl::Adnl::Callback {
   public:
    explicit Callback(td::actor::ActorId<ValidatorEngine> validator_engine)
        : validator_engine_(std::move(validator_engine)) {
    }
    void receive_message(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                         td::BufferSlice data) override {
      td::actor::send_closure(validator_engine_, &ValidatorEngine::received_fast_sync_certificate, src, dst,
                              std::move(data));
    }
    void receive_query(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst, td::BufferSlice data,
                       td::Promise<td::BufferSlice> promise) override {
    }

   private:
    td::actor::ActorId<ValidatorEngine> validator_engine_;
  };
  td::actor::send_closure(adnl_.get(), &tos::adnl::Adnl::subscribe, adnl_id,
                          tos::adnl::Adnl::int_to_bytestring(tos::tos_api::tosNode_newFastSyncMemberCertificate::ID),
                          std::make_unique<Callback>(actor_id(this)));
}

void ValidatorEngine::unregister_fast_sync_certificate_callback(tos::adnl::AdnlNodeIdShort adnl_id) {
  if (adnl_id.is_zero()) {
    return;
  }
  auto it = registered_fast_sync_certificate_callback_.find(adnl_id);
  if (it == registered_fast_sync_certificate_callback_.end()) {
    return;
  }
  if (--it->second > 0) {
    return;
  }
  registered_fast_sync_certificate_callback_.erase(it);
  td::actor::send_closure(adnl_.get(), &tos::adnl::Adnl::unsubscribe, adnl_id,
                          tos::adnl::Adnl::int_to_bytestring(tos::tos_api::tosNode_newFastSyncMemberCertificate::ID));
}

void ValidatorEngine::received_fast_sync_certificate(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                                                     td::BufferSlice data) {
  auto R = tos::validator::accept_pushed_fast_sync_certificate(src, std::move(data), all_validator_adnl_ids_);
  if (R.is_error()) {
    LOG(DEBUG) << "Dropping tosNode.newFastSyncMemberCertificate from " << src << " : " << R.move_as_error();
    return;
  }
  LOG(DEBUG) << "Received tosNode.newFastSyncMemberCertificate from " << src;
  try_import_fast_sync_member_certificate(dst, R.move_as_ok(), td::PromiseCreator::lambda([](td::Result<> R) {
                                            if (R.is_error()) {
                                              LOG(WARNING) << "failed to import overlay member certificate: "
                                                           << R.move_as_error();
                                            }
                                          }),
                                          true);
}

void ValidatorEngine::register_shard_overlay_certificate_callback() {
  if (full_node_id_.is_zero()) {
    return;
  }
  if (!accept_shard_overlay_certificates_from_any_validator_ && accept_shard_overlay_certificates_from_.empty()) {
    return;
  }
  class Callback : public tos::adnl::Adnl::Callback {
   public:
    explicit Callback(td::actor::ActorId<ValidatorEngine> validator_engine)
        : validator_engine_(std::move(validator_engine)) {
    }
    void receive_message(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                         td::BufferSlice data) override {
      td::actor::send_closure(validator_engine_, &ValidatorEngine::received_shard_overlay_certificate, src, dst,
                              std::move(data));
    }
    void receive_query(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst, td::BufferSlice data,
                       td::Promise<td::BufferSlice> promise) override {
    }

   private:
    td::actor::ActorId<ValidatorEngine> validator_engine_;
  };
  td::actor::send_closure(
      adnl_.get(), &tos::adnl::Adnl::subscribe, full_node_id_,
      tos::adnl::Adnl::int_to_bytestring(tos::tos_api::engine_validator_importShardOverlayCertificate::ID),
      std::make_unique<Callback>(actor_id(this)));
}

void ValidatorEngine::received_shard_overlay_certificate(tos::adnl::AdnlNodeIdShort src, tos::adnl::AdnlNodeIdShort dst,
                                                         td::BufferSlice data) {
  if (!tos::validator::shard_overlay_certificate_sender_allowed(
          src, accept_shard_overlay_certificates_from_any_validator_, accept_shard_overlay_certificates_from_,
          all_validator_adnl_ids_)) {
    LOG(DEBUG) << "shard overlay cert ignored from source=" << src << " dst=" << dst
               << (accept_shard_overlay_certificates_from_any_validator_ ? " : not a validator" : " : not configured");
    return;
  }
  auto R = tos::fetch_tl_object<tos::tos_api::engine_validator_importShardOverlayCertificate>(std::move(data), true);
  if (R.is_error()) {
    LOG(WARNING) << "shard overlay cert receive failed from=" << src << " dst=" << dst
                 << " error=" << R.move_as_error();
    return;
  }
  auto res = R.move_as_ok();
  auto cert_r = tos::overlay::Certificate::create(res->cert_);
  if (cert_r.is_error()) {
    LOG(WARNING) << "shard overlay cert receive failed from=" << src << " dst=" << dst << " shard=" << res->workchain_
                 << ":" << res->shard_ << " error=" << cert_r.move_as_error_prefix("invalid certificate: ");
    return;
  }
  auto cert = cert_r.move_as_ok();
  if (!cert) {
    LOG(WARNING) << "shard overlay cert receive ignored empty certificate from=" << src << " dst=" << dst
                 << " shard=" << res->workchain_ << ":" << res->shard_;
    return;
  }
  td::int32 expire_at = 0;
  td::uint32 max_size = 0;
  td::uint32 flags = 0;
  tos::tos_api::downcast_call(*res->cert_, td::overloaded([&](tos::tos_api::overlay_emptyCertificate &obj) {},
                                                          [&](tos::tos_api::overlay_certificate &obj) {
                                                            expire_at = obj.expire_at_;
                                                            max_size = static_cast<td::uint32>(obj.max_size_);
                                                            flags = tos::overlay::CertificateFlags::Trusted |
                                                                    tos::overlay::CertificateFlags::AllowFec;
                                                          },
                                                          [&](tos::tos_api::overlay_certificateV2 &obj) {
                                                            expire_at = obj.expire_at_;
                                                            max_size = static_cast<td::uint32>(obj.max_size_);
                                                            flags = static_cast<td::uint32>(obj.flags_);
                                                          }));
  tos::ShardIdFull shard{tos::WorkchainId{res->workchain_}, static_cast<tos::ShardId>(res->shard_)};
  tos::PublicKeyHash signed_key{res->signed_key_->key_hash_};
  LOG(INFO) << "shard overlay cert received from=" << src << " dst=" << dst << " shard=" << shard.to_str()
            << " signed_key=" << signed_key << " issuer=" << cert->issuer_hash() << " expire_at=" << expire_at
            << " max_size=" << max_size << " flags=" << flags;
  try_import_shard_overlay_certificate(src, shard, signed_key, expire_at, std::move(cert),
                                       td::PromiseCreator::lambda([src, dst, shard, signed_key](td::Result<> R) {
                                         if (R.is_error()) {
                                           LOG(WARNING)
                                               << "shard overlay cert import failed from=" << src << " dst=" << dst
                                               << " shard=" << shard.to_str() << " signed_key=" << signed_key
                                               << " error=" << R.move_as_error();
                                         } else {
                                           LOG(INFO) << "shard overlay cert imported from=" << src << " dst=" << dst
                                                     << " shard=" << shard.to_str() << " signed_key=" << signed_key;
                                         }
                                       }));
}

void ValidatorEngine::try_import_fast_sync_member_certificate(tos::adnl::AdnlNodeIdShort id,
                                                              tos::overlay::OverlayMemberCertificate certificate,
                                                              td::Promise<> promise, bool defer_write) {
  if (!started_ || state_.is_null()) {
    return promise.set_error(td::Status::Error("not started"));
  }
  if (certificate.slot() < 0 ||
      certificate.slot() >= tos::validator::fullnode::FullNode::MAX_FAST_SYNC_OVERLAY_CLIENTS) {
    return promise.set_error(td::Status::Error(
        PSTRING() << "invalid slot (max " << tos::validator::fullnode::FullNode::MAX_FAST_SYNC_OVERLAY_CLIENTS
                  << " clients)"));
  }
  if (certificate.expire_at() < td::Clocks::system() + 60) {
    return promise.set_error(td::Status::Error("certificate expires too soon"));
  }
  TRY_STATUS_PROMISE_PREFIX(promise, certificate.check_signature(id), "invalid certificate: ");

  auto cert_score = [this](tos::overlay::OverlayMemberCertificate &cert) -> td::int64 {
    auto issued_by = cert.issued_by().compute_short_id();
    if (is_validator_transport_root(issued_by, validator_set_next_)) {
      return cert.expire_at() + (1ll << 32);
    }
    if (is_validator_transport_root(issued_by, validator_set_)) {
      return cert.expire_at() + (1ll << 32);
    }
    if (is_validator_transport_root(issued_by, validator_set_prev_)) {
      return cert.expire_at() + (0ll << 32);
    }
    return -1;
  };
  for (auto &x : config_.fast_sync_member_certificates) {
    if (x.first == id) {
      // fast check
      if (x.second.issued_by() == certificate.issued_by()) {
        if (x.second.expire_at() < certificate.expire_at()) {
          x.second = std::move(certificate);
          td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::import_fast_sync_member_certificate,
                                  x.first, x.second);
          finish_fast_sync_member_certificate_import(std::move(promise), defer_write);
          return;
        }
        LOG(DEBUG) << "Not importing certificate: certificate from the same issuer exists with bigger ttl";
        promise.set_value({});
        return;
      }
      auto new_score = cert_score(certificate);
      auto old_score = cert_score(x.second);
      if (new_score > old_score) {
        x.second = std::move(certificate);
        td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::import_fast_sync_member_certificate,
                                x.first, x.second);
        finish_fast_sync_member_certificate_import(std::move(promise), defer_write);
        return;
      }
      LOG(DEBUG) << "Not importing certificate: certificate with better score exists";
      promise.set_value({});
      return;
    }
  }

  auto new_score = cert_score(certificate);
  if (new_score < 0) {
    LOG(DEBUG) << "Not importing certificate: issuer is not a validator";
    promise.set_value({});
    return;
  }

  auto &x = config_.fast_sync_member_certificates.emplace_back(std::move(id), std::move(certificate));
  td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::import_fast_sync_member_certificate, x.first,
                          x.second);
  finish_fast_sync_member_certificate_import(std::move(promise), defer_write);
}

void ValidatorEngine::try_import_shard_overlay_certificate(tos::adnl::AdnlNodeIdShort src, tos::ShardIdFull shard,
                                                           tos::PublicKeyHash signed_key, td::int32 expire_at,
                                                           std::shared_ptr<tos::overlay::Certificate> certificate,
                                                           td::Promise<> promise) {
  if (!started_ || full_node_.empty()) {
    return promise.set_error(td::Status::Error("full node is not started"));
  }
  if (!accept_shard_overlay_certificates_from_any_validator_ &&
      !accept_shard_overlay_certificates_from_.contains(src)) {
    return promise.set_error(td::Status::Error(PSTRING() << "certificate source is not configured: " << src));
  }
  if (full_node_id_.is_zero()) {
    return promise.set_error(td::Status::Error("full node ADNL is not configured"));
  }
  auto expected_key = full_node_id_.pubkey_hash();
  if (signed_key != expected_key) {
    return promise.set_error(td::Status::Error(PSTRING() << "certificate is for unexpected key " << signed_key
                                                         << ", expected " << expected_key));
  }
  if (!certificate) {
    return promise.set_error(td::Status::Error("empty certificate"));
  }
  if (certificate->signature().size() != k_ed25519_signature_size) {
    return promise.set_error(
        td::Status::Error(PSTRING() << "bad certificate signature size: " << certificate->signature().size()));
  }
  if (expire_at < td::Clocks::system() + 60) {
    return promise.set_error(td::Status::Error("certificate expires too soon"));
  }
  auto issuer = certificate->issuer_hash();
  bool issuer_is_validator = false;
  for (const auto &val_set : {validator_set_, validator_set_prev_, validator_set_next_}) {
    if (is_validator_transport_root(issuer, val_set)) {
      issuer_is_validator = true;
      break;
    }
  }
  if (!issuer_is_validator) {
    return promise.set_error(td::Status::Error(PSTRING() << "certificate issuer is not a validator: " << issuer));
  }
  LOG(INFO) << "shard overlay cert import scheduled from=" << src << " shard=" << shard.to_str()
            << " signed_key=" << signed_key << " issuer=" << issuer << " expire_at=" << expire_at;
  td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::import_shard_overlay_certificate, shard,
                          signed_key, std::move(certificate), std::move(promise));
}

void ValidatorEngine::issue_fast_sync_overlay_certificates() {
  if (state_.is_null() || config_.fast_sync_overlay_clients.empty()) {
    return;
  }
  auto issue_by = find_local_validator_for_cert_issuing();
  if (issue_by.is_zero()) {
    return;
  }
  // Receivers accept pushed certificates only from validator transport identities, and the issuer
  // key is this validator's transport identity, so the certificate is sent from it.
  auto src = tos::adnl::AdnlNodeIdShort{issue_by};
  td::int32 expire_at = static_cast<td::int32>(td::Clocks::system()) + 3600;
  for (auto &client : config_.fast_sync_overlay_clients) {
    issue_fast_sync_overlay_certificate(
        issue_by, client.id, 0, client.slot, expire_at,
        [src, dst = client.id, quic = quic_.get()](td::Result<tos::overlay::OverlayMemberCertificate> R) {
          if (R.is_error()) {
            LOG(WARNING) << "cannot issue fast sync overlay certificate for " << dst << ": " << R.move_as_error();
            return;
          }
          auto cert = R.move_as_ok();
          LOG(INFO) << "Sending fast sync overlay certificate issued by " << cert.issued_by().compute_short_id()
                    << " to " << dst << " slot " << cert.slot();
          td::actor::send_closure(quic, &tos::quic::QuicSender::send_message, src, dst,
                                  tos::create_serialize_tl_object<tos::tos_api::tosNode_newFastSyncMemberCertificate>(
                                      dst.bits256_value(), cert.tl()));
        });
  }
}

void ValidatorEngine::issue_fast_sync_overlay_certificate(tos::PublicKeyHash issue_by,
                                                          tos::adnl::AdnlNodeIdShort issue_to, td::uint32 flags,
                                                          td::int32 slot, td::int32 expire_at,
                                                          td::Promise<tos::overlay::OverlayMemberCertificate> promise) {
  if (issue_by.is_zero()) {
    issue_by = find_local_validator_for_cert_issuing();
    if (issue_by.is_zero()) {
      return promise.set_error(td::Status::Error(tos::ErrorCode::notready, "cannot find a local validator"));
    }
  }
  if (expire_at < td::Clocks::system() + 10) {
    return promise.set_error(td::Status::Error(tos::ErrorCode::error, "expire at is in too near future"));
  }
  tos::overlay::OverlayMemberCertificate cert(tos::PublicKey(), flags, slot, expire_at, td::BufferSlice());
  auto to_sign = cert.to_sign_data(issue_to);
  td::actor::send_closure(keyring_, &tos::keyring::Keyring::sign_add_get_public_key, issue_by, std::move(to_sign),
                          [slot, flags, expire_at, promise = std::move(promise)](
                              td::Result<std::pair<td::BufferSlice, tos::PublicKey>> R) mutable {
                            TRY_RESULT_PROMISE_PREFIX(promise, res, std::move(R), "failed to sign certificate: ");
                            tos::overlay::OverlayMemberCertificate cert(std::move(res.second), flags, slot, expire_at,
                                                                        std::move(res.first));
                            promise.set_value(std::move(cert));
                          });
}

std::vector<tos::ShardIdFull> ValidatorEngine::get_shards_for_overlay_certificates() {
  std::vector<tos::ShardIdFull> res;
  if (state_.is_null()) {
    return res;
  }
  std::set<tos::ShardIdFull> all_shards;
  all_shards.insert(tos::ShardIdFull{tos::masterchainId});
  std::set<tos::WorkchainId> workchains;
  int wc_monitor_min_split = state_->monitor_min_split_depth(tos::basechainId);
  auto cut_shard = [&](tos::ShardIdFull shard) -> tos::ShardIdFull {
    return wc_monitor_min_split < shard.pfx_len() ? shard_prefix(shard, wc_monitor_min_split) : shard;
  };
  for (auto &info : state_->get_shards()) {
    workchains.insert(info->shard().workchain);
    auto shard = cut_shard(info->shard());
    while (true) {
      all_shards.insert(shard);
      if (shard.pfx_len() == 0) {
        break;
      }
      shard = shard_parent(shard);
    }
  }
  for (const auto &[wc, winfo] : state_->get_workchain_list()) {
    if (!workchains.contains(wc) && winfo->active && winfo->enabled_since <= state_->get_unix_time()) {
      all_shards.insert(tos::ShardIdFull(wc));
    }
  }
  res.assign(all_shards.begin(), all_shards.end());
  return res;
}

void ValidatorEngine::issue_shard_overlay_certificates() {
  if (validator_manager_.empty()) {
    return;
  }
  // For the relays of the registry, and for those that are configured whatever the registry says.
  td::actor::send_closure(
      validator_manager_, &tos::validator::ValidatorManagerInterface::get_registry_report,
      [SelfId = actor_id(this), targets = auto_sign_adnls_](td::Result<tos::validator::RegistryReport> R) mutable {
        if (R.is_ok()) {
          for (const auto &relay : R.ok().snapshot->relays) {
            targets.insert(relay.adnl_id);
          }
        }
        td::actor::send_closure(SelfId, &ValidatorEngine::issue_shard_overlay_certificates_to, std::move(targets));
      });
}

void ValidatorEngine::issue_shard_overlay_certificates_to(std::set<tos::adnl::AdnlNodeIdShort> targets) {
  if (state_.is_null() || targets.empty() || full_node_.empty() || full_node_id_.is_zero()) {
    return;
  }
  auto issue_by = find_local_validator_for_cert_issuing();
  if (issue_by.is_zero()) {
    LOG(INFO) << "shard overlay cert issue skipped reason=no-local-validator targets=" << targets.size();
    return;
  }
  auto shards = get_shards_for_overlay_certificates();
  if (shards.empty()) {
    LOG(INFO) << "shard overlay cert issue skipped reason=no-shards targets=" << targets.size();
    return;
  }
  // Sent from this validator's transport identity, which receivers in accept-from-any-validator
  // mode require.
  auto src = tos::adnl::AdnlNodeIdShort{issue_by};
  auto expire_at = static_cast<td::uint32>(td::Clocks::system() + 3600);
  auto max_size = tos::overlay::Overlays::max_fec_broadcast_size();
  LOG(INFO) << "shard overlay cert issue scan issuer=" << issue_by << " targets=" << targets.size()
            << " shards=" << shards.size() << " expire_at=" << expire_at << " max_size=" << max_size;
  for (auto target : targets) {
    auto signed_key = target.pubkey_hash();
    for (auto shard : shards) {
      td::actor::send_closure(
          full_node_, &tos::validator::fullnode::FullNode::sign_shard_overlay_certificate, shard, signed_key, expire_at,
          max_size,
          [src, target, shard, signed_key, issue_by, expire_at, max_size,
           quic = quic_.get()](td::Result<td::BufferSlice> R) mutable {
            if (R.is_error()) {
              LOG(WARNING) << "shard overlay cert issue failed target=" << target << " signed_key=" << signed_key
                           << " shard=" << shard.to_str() << " issuer=" << issue_by << " error=" << R.move_as_error();
              return;
            }
            auto data = R.move_as_ok();
            auto cert_r = tos::fetch_tl_object<tos::tos_api::overlay_Certificate>(std::move(data), true);
            if (cert_r.is_error()) {
              LOG(WARNING) << "shard overlay cert issue failed target=" << target << " signed_key=" << signed_key
                           << " shard=" << shard.to_str() << " issuer=" << issue_by
                           << " error=" << cert_r.move_as_error_prefix("failed to parse signed certificate: ");
              return;
            }
            LOG(INFO) << "shard overlay cert issued target=" << target << " signed_key=" << signed_key
                      << " shard=" << shard.to_str() << " issuer=" << issue_by << " expire_at=" << expire_at
                      << " max_size=" << max_size;
            td::actor::send_closure(
                quic, &tos::quic::QuicSender::send_message, src, target,
                tos::create_serialize_tl_object<tos::tos_api::engine_validator_importShardOverlayCertificate>(
                    shard.workchain, static_cast<td::int64>(shard.shard),
                    tos::create_tl_object<tos::tos_api::engine_validator_keyHash>(signed_key.bits256_value()),
                    cert_r.move_as_ok()));
          });
    }
  }
}

tos::PublicKeyHash ValidatorEngine::find_local_validator_for_cert_issuing() {
  if (state_.is_null()) {
    return tos::PublicKeyHash{};
  }
  std::vector<tos::PublicKeyHash> roots;
  for (auto &val_set : {validator_set_, validator_set_next_, validator_set_prev_}) {
    if (val_set.is_null()) {
      continue;
    }
    for (const auto &descr : val_set->export_vector()) {
      roots.push_back(tos::validator::validator_transport_root(descr));
    }
  }
  return tos::validator::select_validator_transport_signer(
      tos::validator::canonical_validator_transport_roots(std::move(roots)), local_validator_adnl_ids_);
}

void ValidatorEngine::update_local_pq_validator_adnl_ids() {
  std::set<tos::adnl::AdnlNodeIdShort> next;
  // The seats this node reports its build for: the same check as below, for
  // the current and the next set only, with each pair kept as its descriptor
  // gives it instead of being folded into a set of transport keys.
  std::vector<tos::nodeinfo::MemberPair> build_record_seats;
  if (config_.pq_consensus) {
    std::set<tos::PublicKeyHash> configured;
    for (const auto &[id, category] : config_.adnl_ids) {
      configured.insert(id);
    }
    // Every key this node may still use: during a rotation the previous, current and next
    // sets can list this validator under different keys, and each is ours while held.
    const auto held_keys = pq_custody_.usable_key_ids(config_.pq_consensus->validator_id, pq_custody_now());
    for (const auto &set : {validator_set_, validator_set_next_, validator_set_prev_}) {
      if (set.not_null()) {
        for (const auto &held : held_keys) {
          auto ids = tos::validator::local_pq_validator_adnl_ids(set->export_vector(),
                                                                 config_.pq_consensus->validator_id, held, configured);
          next.insert(ids.begin(), ids.end());
        }
      }
    }
    const tos::nodeinfo::LocalIdentity identity{config_.pq_consensus->validator_id, held_keys};
    build_record_seats = tos::nodeinfo::local_seats(validator_set_, validator_set_next_, {&identity, 1}, configured);
  }
  for (const auto &id : local_pq_validator_adnl_ids_) {
    if (!next.contains(id)) {
      del_local_validator_adnl_id(id);
    }
  }
  for (const auto &id : next) {
    if (!local_pq_validator_adnl_ids_.contains(id)) {
      add_local_validator_adnl_id(id);
    }
  }
  local_pq_validator_adnl_ids_ = std::move(next);
  // After the transport keys above, so that the full node has a seat's key
  // registered by the time it hears of the seat.
  if (build_record_seats != local_build_record_seats_) {
    local_build_record_seats_ = std::move(build_record_seats);
    if (!full_node_.empty()) {
      td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::set_local_build_record_seats,
                              local_build_record_seats_);
    }
  }
}

void ValidatorEngine::add_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort id) {
  tos::validator::add_validator_adnl_reference(local_validator_adnl_ids_, id);
  if (!full_node_.empty()) {
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::add_validator_adnl_id, id);
  }
}

void ValidatorEngine::del_local_validator_adnl_id(tos::adnl::AdnlNodeIdShort id) {
  if (!local_validator_adnl_ids_.contains(id)) {
    return;
  }
  tos::validator::del_validator_adnl_reference(local_validator_adnl_ids_, id);
  if (!full_node_.empty()) {
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::del_validator_adnl_id, id);
  }
}

bool ValidatorEngine::is_validator_transport_root(tos::PublicKeyHash id,
                                                  const td::Ref<block::ValidatorSet> &set) const {
  if (set.is_null()) {
    return false;
  }
  for (const auto &descr : set->export_vector()) {
    if (tos::validator::validator_transport_root(descr) == id) {
      return true;
    }
  }
  return false;
}

static constexpr char kUnreadableCustomOverlaysConfig[] =
    "the custom overlays config could not be read at the start; correct the file and restart the node";

// The whole file or nothing: a file read in part would lose the rest when it is written back.
static td::Result<tos::tl_object_ptr<tos::tos_api::engine_validator_customOverlaysConfig>> read_custom_overlays_config(
    const std::string &path) {
  auto config = tos::create_tl_object<tos::tos_api::engine_validator_customOverlaysConfig>();
  if (td::stat(path).is_error()) {
    return std::move(config);  // there is none yet
  }
  TRY_RESULT(data, td::read_file(path));
  TRY_RESULT(json, td::json_decode(data.as_slice()));
  if (json.type() != td::JsonValue::Type::Object) {
    return td::Status::Error("not a JSON object");
  }
  TRY_STATUS(tos::tos_api::from_json(*config, json.get_object()));
  // The parser takes a JSON null for any object.
  auto is_null = [](const auto &object) { return object == nullptr; };
  for (const auto &overlay : config->overlays_) {
    if (is_null(overlay) || std::ranges::any_of(overlay->nodes_, is_null) ||
        std::ranges::any_of(overlay->sender_shards_, is_null)) {
      return td::Status::Error("null in place of an object");
    }
  }
  return std::move(config);
}

void ValidatorEngine::load_custom_overlays_config() {
  auto config = read_custom_overlays_config(custom_overlays_config_file());
  if (config.is_error()) {
    LOG(ERROR) << "Failed to read custom overlays config, no custom overlay is used: " << config.error();
    return;
  }
  custom_overlays_config_ = config.move_as_ok();

  for (auto &overlay : custom_overlays_config_->overlays_) {
    // One wrong entry must not keep the node from starting.
    auto promise = td::PromiseCreator::lambda([name = overlay->name_](td::Result<> R) {
      LOG_IF(ERROR, R.is_error()) << "Custom overlay \"" << name << "\" of the config is skipped: " << R.error();
    });
    auto params = tos::validator::fullnode::CustomOverlayParams::fetch(*overlay);
    if (params.is_error()) {
      promise.set_error(params.move_as_error());
      continue;
    }
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::add_custom_overlay, params.move_as_ok(),
                            std::move(promise));
  }
}

td::Status ValidatorEngine::write_custom_overlays_config() {
  auto s = td::json_encode<std::string>(td::ToJson(*custom_overlays_config_), true);
  TRY_STATUS_PREFIX(td::write_file(custom_overlays_config_file(), s), "failed to write config: ");
  return td::Status::OK();
}

void ValidatorEngine::add_custom_overlay_to_config(
    tos::tl_object_ptr<tos::tos_api::engine_validator_customOverlay> overlay, td::Promise<> promise) {
  // The full node has no overlay of this name, so one in the config was skipped at the start.
  auto &overlays = custom_overlays_config_->overlays_;
  std::erase_if(overlays, [&](const auto &other) { return other->name_ == overlay->name_; });
  overlays.push_back(std::move(overlay));
  TRY_STATUS_PROMISE(promise, write_custom_overlays_config());
  promise.set_value(td::Unit());
}

void ValidatorEngine::del_custom_overlay_from_config(std::string name, td::Promise<> promise) {
  // All of the name: one that was skipped as a duplicate would come to life at the next start.
  if (std::erase_if(custom_overlays_config_->overlays_, [&](const auto &other) { return other->name_ == name; }) == 0) {
    promise.set_error(td::Status::Error(PSTRING() << "no overlay \"" << name << "\" in config"));
    return;
  }
  TRY_STATUS_PROMISE(promise, write_custom_overlays_config());
  promise.set_value(td::Unit());
}

static td::Result<td::Ref<tos::validator::CollatorOptions>> parse_collator_options(td::MutableSlice json_str) {
  td::Ref<tos::validator::CollatorOptions> ref{true};
  tos::validator::CollatorOptions &opts = ref.write();

  // Set default values (from_json leaves missing fields as is)
  tos::tos_api::engine_validator_collatorOptions f;
  f.deferring_enabled_ = opts.deferring_enabled;
  f.defer_out_queue_size_limit_ = opts.defer_out_queue_size_limit;
  f.defer_messages_after_ = opts.defer_messages_after;
  f.dispatch_phase_2_max_total_ = opts.dispatch_phase_2_max_total;
  f.dispatch_phase_3_max_total_ = opts.dispatch_phase_3_max_total;
  f.dispatch_phase_2_max_per_initiator_ = opts.dispatch_phase_2_max_per_initiator;
  f.dispatch_phase_3_max_per_initiator_ =
      opts.dispatch_phase_3_max_per_initiator ? opts.dispatch_phase_3_max_per_initiator.value() : -1;
  f.force_full_collated_data_ = false;
  f.ignore_collated_data_limits_ = false;

  TRY_RESULT_PREFIX(json, td::json_decode(json_str), "failed to parse json: ");
  TRY_STATUS_PREFIX(tos::tos_api::from_json(f, json.get_object()), "json does not fit TL scheme: ");

  if (f.defer_messages_after_ <= 0) {
    return td::Status::Error("defer_messages_after should be positive");
  }
  if (f.defer_out_queue_size_limit_ < 0) {
    return td::Status::Error("defer_out_queue_size_limit should be non-negative");
  }
  if (f.dispatch_phase_2_max_total_ < 0) {
    return td::Status::Error("dispatch_phase_2_max_total should be non-negative");
  }
  if (f.dispatch_phase_3_max_total_ < 0) {
    return td::Status::Error("dispatch_phase_3_max_total should be non-negative");
  }
  if (f.dispatch_phase_2_max_per_initiator_ < 0) {
    return td::Status::Error("dispatch_phase_2_max_per_initiator should be non-negative");
  }

  opts.deferring_enabled = f.deferring_enabled_;
  opts.defer_messages_after = f.defer_messages_after_;
  opts.defer_out_queue_size_limit = f.defer_out_queue_size_limit_;
  opts.dispatch_phase_2_max_total = f.dispatch_phase_2_max_total_;
  opts.dispatch_phase_3_max_total = f.dispatch_phase_3_max_total_;
  opts.dispatch_phase_2_max_per_initiator = f.dispatch_phase_2_max_per_initiator_;
  if (f.dispatch_phase_3_max_per_initiator_ >= 0) {
    opts.dispatch_phase_3_max_per_initiator = f.dispatch_phase_3_max_per_initiator_;
  } else {
    opts.dispatch_phase_3_max_per_initiator = {};
  }
  for (const std::string &s : f.whitelist_) {
    TRY_RESULT(addr, block::StdAddress::parse(s));
    opts.whitelist.emplace(addr.workchain, addr.addr);
  }
  for (const std::string &s : f.prioritylist_) {
    TRY_RESULT(addr, block::StdAddress::parse(s));
    opts.prioritylist.emplace(addr.workchain, addr.addr);
  }
  opts.force_full_collated_data = f.force_full_collated_data_;
  opts.ignore_collated_data_limits = f.ignore_collated_data_limits_;

  return ref;
}

void ValidatorEngine::load_collator_options() {
  auto r_data = td::read_file(collator_options_file());
  if (r_data.is_error()) {
    return;
  }
  td::BufferSlice data = r_data.move_as_ok();
  auto r_collator_options = parse_collator_options(data.as_slice());
  if (r_collator_options.is_error()) {
    LOG(ERROR) << "Failed to read collator options from file: " << r_collator_options.move_as_error();
    return;
  }
  validator_options_.write().set_collator_options(r_collator_options.move_as_ok());
}

void ValidatorEngine::check_key(tos::PublicKeyHash id, td::Promise<> promise) {
  if (keys_.count(id) == 1) {
    promise.set_value({});
    return;
  }
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), promise = std::move(promise)](td::Result<tos::PublicKey> R) mutable {
        if (R.is_error()) {
          promise.set_error(R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &ValidatorEngine::got_key, R.move_as_ok());
          promise.set_value({});
        }
      });
  td::actor::send_closure(keyring_, &tos::keyring::Keyring::get_public_key, id, std::move(P));
}

td::BufferSlice ValidatorEngine::create_control_query_error(td::Status error) {
  return tos::serialize_tl_object(
      tos::create_tl_object<tos::tos_api::engine_validator_controlQueryError>(error.code(), error.message().str()),
      true);
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getTime &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  auto obj = tos::create_tl_object<tos::tos_api::engine_validator_time>(static_cast<td::int32>(td::Clocks::system()));
  promise.set_value(tos::serialize_tl_object(obj, true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_importPrivateKey &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started keyring")));
    return;
  }

  auto pk = tos::PrivateKey{query.key_};
  auto P =
      td::PromiseCreator::lambda([promise = std::move(promise), hash = pk.compute_short_id()](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
        } else {
          promise.set_value(
              tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_keyHash>(hash.tl()), true));
        }
      });

  td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(pk), false, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_exportPrivateKey &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_unsafe)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started keyring")));
    return;
  }

  promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not implemented")));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_exportPublicKey &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started keyring")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<tos::PublicKey> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      auto pub = R.move_as_ok();
      promise.set_value(tos::serialize_tl_object(pub.tl(), true));
    }
  });

  td::actor::send_closure(keyring_, &tos::keyring::Keyring::get_public_key, tos::PublicKeyHash{query.key_hash_},
                          std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_generateKeyPair &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started keyring")));
    return;
  }

  auto pk = tos::PrivateKey{tos::privkeys::Ed25519::random()};

  auto P =
      td::PromiseCreator::lambda([promise = std::move(promise), hash = pk.compute_short_id()](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
        } else {
          promise.set_value(
              tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_keyHash>(hash.tl()), true));
        }
      });

  td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(pk), false, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addAdnlId &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};
  TRY_RESULT_PROMISE(promise, cat, td::narrow_cast_safe<td::uint8>(query.category_));

  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this), id, cat, promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
          return;
        }
        auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
          if (R.is_error()) {
            promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add adnl node: ")));
          } else {
            promise.set_value(
                tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
          }
        });
        td::actor::send_closure(SelfId, &ValidatorEngine::try_add_adnl_node, id, cat, std::move(P));
      });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addDhtId &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P =
      td::PromiseCreator::lambda([SelfId = actor_id(this), id, promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
          return;
        }
        auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
          if (R.is_error()) {
            promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add dht node: ")));
          } else {
            promise.set_value(
                tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
          }
        });
        td::actor::send_closure(SelfId, &ValidatorEngine::try_add_dht_node, id, std::move(P));
      });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addValidatorPermanentKey &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), id, election_date = query.election_date_,
                                       ttl = query.ttl_, promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
      return;
    }
    auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
      if (R.is_error()) {
        promise.set_value(
            create_control_query_error(R.move_as_error_prefix("failed to add validator permanent key: ")));
      } else {
        promise.set_value(
            tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
      }
    });
    td::actor::send_closure(SelfId, &ValidatorEngine::try_add_validator_permanent_key, id, election_date, ttl,
                            std::move(P));
  });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addValidatorTempKey &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P =
      td::PromiseCreator::lambda([SelfId = actor_id(this), perm_key = tos::PublicKeyHash{query.permanent_key_hash_}, id,
                                  ttl = query.ttl_, promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
          return;
        }
        auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
          if (R.is_error()) {
            promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add validator temp key: ")));
          } else {
            promise.set_value(
                tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
          }
        });
        td::actor::send_closure(SelfId, &ValidatorEngine::try_add_validator_temp_key, perm_key, id, ttl, std::move(P));
      });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addValidatorAdnlAddress &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this),
                                       perm_key = tos::PublicKeyHash{query.permanent_key_hash_}, id, ttl = query.ttl_,
                                       promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
      return;
    }
    auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
      if (R.is_error()) {
        promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add validator adnl address: ")));
      } else {
        promise.set_value(
            tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
      }
    });
    td::actor::send_closure(SelfId, &ValidatorEngine::try_add_validator_adnl_addr, perm_key, id, ttl, std::move(P));
  });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_changeFullNodeAdnlAddress &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.adnl_id_};

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), id,
                                       promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
      return;
    }
    auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
      if (R.is_error()) {
        promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to change full node address: ")));
      } else {
        promise.set_value(
            tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
      }
    });
    td::actor::send_closure(SelfId, &ValidatorEngine::try_add_full_node_adnl_addr, id, std::move(P));
  });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addLiteserver &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), id, port = static_cast<td::uint16>(query.port_),
                                       promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
      return;
    }
    auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
      if (R.is_error()) {
        promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add liteserver: ")));
      } else {
        promise.set_value(
            tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
      }
    });
    td::actor::send_closure(SelfId, &ValidatorEngine::try_add_liteserver, id, port, std::move(P));
  });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addControlInterface &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), id, port = static_cast<td::uint16>(query.port_),
                                       promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get public key: ")));
      return;
    }
    auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
      if (R.is_error()) {
        promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add control interface: ")));
      } else {
        promise.set_value(
            tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
      }
    });
    td::actor::send_closure(SelfId, &ValidatorEngine::try_add_control_interface, id, port, std::move(P));
  });

  check_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delAdnlId &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del adnl node: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });

  try_del_adnl_node(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delDhtId &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del adnl node: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
  try_del_dht_node(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delValidatorPermanentKey &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del validator permanent key: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
  try_del_validator_permanent_key(id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delValidatorTempKey &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del validator temp key: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
  try_del_validator_temp_key(tos::PublicKeyHash{query.permanent_key_hash_}, id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delValidatorAdnlAddress &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::PublicKeyHash{query.key_hash_};

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del validator adnl addr: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
  try_del_validator_adnl_addr(tos::PublicKeyHash{query.permanent_key_hash_}, id, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addListeningPort &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add listening port: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });

  std::vector<td::uint8> cats;
  for (auto cat : query.categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    cats.push_back(c);
  }
  std::vector<td::uint8> prio_cats;
  for (auto cat : query.priority_categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    prio_cats.push_back(c);
  }
  try_add_listening_port(query.ip_, query.port_, std::move(cats), std::move(prio_cats), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delListeningPort &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del listening port: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });

  std::vector<td::uint8> cats;
  for (auto cat : query.categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    cats.push_back(c);
  }
  std::vector<td::uint8> prio_cats;
  for (auto cat : query.priority_categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    prio_cats.push_back(c);
  }
  try_del_listening_port(query.ip_, query.port_, std::move(cats), std::move(prio_cats), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addProxy &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto R = tos::adnl::AdnlProxy::create(*query.proxy_.get());
  if (R.is_error()) {
    promise.set_value(create_control_query_error(R.move_as_error_prefix("bad proxy type: ")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add listening proxy: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });

  std::vector<td::uint8> cats;
  for (auto cat : query.categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    cats.push_back(c);
  }
  std::vector<td::uint8> prio_cats;
  for (auto cat : query.priority_categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    prio_cats.push_back(c);
  }
  try_add_proxy(query.in_ip_, query.in_port_, query.out_ip_, query.out_port_, R.move_as_ok(), std::move(cats),
                std::move(prio_cats), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delProxy &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del listening proxy: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });

  std::vector<td::uint8> cats;
  for (auto cat : query.categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    cats.push_back(c);
  }
  std::vector<td::uint8> prio_cats;
  for (auto cat : query.priority_categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    prio_cats.push_back(c);
  }

  try_del_proxy(query.out_ip_, query.out_port_, std::move(cats), std::move(prio_cats), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addQuicAddr &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to add quic address: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });

  std::vector<td::uint8> cats;
  for (auto cat : query.categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    cats.push_back(c);
  }
  std::vector<td::uint8> prio_cats;
  for (auto cat : query.priority_categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    prio_cats.push_back(c);
  }
  try_add_quic_addr(query.ip_, query.port_, std::move(cats), std::move(prio_cats), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delQuicAddr &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to del quic address: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });

  std::vector<td::uint8> cats;
  for (auto cat : query.categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    cats.push_back(c);
  }
  std::vector<td::uint8> prio_cats;
  for (auto cat : query.priority_categories_) {
    TRY_RESULT_PROMISE(P, c, td::narrow_cast_safe<td::uint8>(cat));
    prio_cats.push_back(c);
  }
  try_del_quic_addr(query.ip_, query.port_, std::move(cats), std::move(prio_cats), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getConfig &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }

  auto s = td::json_encode<std::string>(td::ToJson(*config_.tl().get()), true);
  promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_jsonConfig>(s));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_sign &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_unsafe)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  LOG(WARNING) << "received sign request: src=" << src.bits256_value().to_hex() << " key=" << query.key_hash_.to_hex()
               << " string=\n"
               << td::base64_encode(query.data_.as_slice());
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(tos::serialize_tl_object(
          tos::create_tl_object<tos::tos_api::engine_validator_signature>(R.move_as_ok()), true));
    }
  });
  td::actor::send_closure(keyring_, &tos::keyring::Keyring::sign_message, tos::PublicKeyHash{query.key_hash_},
                          std::move(query.data_), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_exportAllPrivateKeys &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_unsafe)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started keyring")));
    return;
  }

  tos::PublicKey client_pubkey = tos::PublicKey{query.encryption_key_};
  if (!client_pubkey.is_ed25519()) {
    promise.set_value(
        create_control_query_error(td::Status::Error(tos::ErrorCode::protoviolation, "encryption key is not Ed25519")));
    return;
  }

  td::actor::send_closure(
      keyring_, &tos::keyring::Keyring::export_all_private_keys,
      [promise = std::move(promise),
       client_pubkey = std::move(client_pubkey)](td::Result<std::vector<tos::PrivateKey>> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
          return;
        }
        // Private keys are encrypted using client-provided public key to avoid storing them in
        // non-secure buffers (not td::SecureString)
        std::vector<td::SecureString> serialized_keys;
        size_t data_size = 32;
        for (const tos::PrivateKey &key : R.ok()) {
          serialized_keys.push_back(key.export_as_slice());
          data_size += serialized_keys.back().size() + 4;
        }
        td::SecureString data{data_size};
        td::MutableSlice slice = data.as_mutable_slice();
        for (const td::SecureString &s : serialized_keys) {
          td::uint32 size = td::narrow_cast_safe<td::uint32>(s.size()).move_as_ok();
          CHECK(slice.size() >= size + 4);
          slice.copy_from(td::Slice{reinterpret_cast<const td::uint8 *>(&size), 4});
          slice.remove_prefix(4);
          slice.copy_from(s.as_slice());
          slice.remove_prefix(s.size());
        }
        CHECK(slice.size() == 32);
        td::Random::secure_bytes(slice);

        auto r_encryptor = client_pubkey.create_encryptor();
        if (r_encryptor.is_error()) {
          promise.set_value(create_control_query_error(r_encryptor.move_as_error_prefix("cannot create encryptor: ")));
          return;
        }
        auto encryptor = r_encryptor.move_as_ok();
        auto r_encrypted = encryptor->encrypt(data.as_slice());
        if (r_encrypted.is_error()) {
          promise.set_value(create_control_query_error(r_encrypted.move_as_error_prefix("cannot encrypt data: ")));
          return;
        }
        promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_exportedPrivateKeys>(
            r_encrypted.move_as_ok()));
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setVerbosity &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }

  if (query.verbosity_ < 0 || query.verbosity_ > 10) {
    promise.set_value(
        create_control_query_error(td::Status::Error(tos::ErrorCode::error, "verbosity should be in range [0..10]")));
    return;
  }

  SET_VERBOSITY_LEVEL(VERBOSITY_NAME(ERROR) + query.verbosity_);

  promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getStats &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }

  if (validator_manager_.empty()) {
    promise.set_value(
        create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "validator manager not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda(
      [promise = std::move(promise)](td::Result<std::vector<std::pair<std::string, std::string>>> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
        } else {
          auto r = R.move_as_ok();
          std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_oneStat>> vec;
          for (auto &s : r) {
            vec.push_back(tos::create_tl_object<tos::tos_api::engine_validator_oneStat>(s.first, s.second));
          }
          promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_stats>(std::move(vec)));
        }
      });
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::prepare_stats, std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_createPqStakeAuthorization &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  // This signs with the consensus key: it produces authority, the way the two vote
  // creators do, and is gated the way they are. A client that may only read the node
  // must not be able to have it commit somebody's stake to an election.
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  // No key is named: the key schedule picks the one for this election.
  td::actor::create_actor<PqStakeAuthorizationCreator>(
      "stakeauth", static_cast<td::uint32>(query.election_date_), static_cast<td::uint32>(query.max_factor_),
      query.adnl_addr_, query.src_addr_, std::nullopt, actor_id(this), std::move(promise))
      .release();
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_createPqStakeAuthorizationWithKey &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  // Signs with the consensus key, exactly as the request above; only the key is named.
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (query.key_id_.is_zero()) {
    promise.set_value(create_control_query_error(
        td::Status::Error(tos::ErrorCode::protoviolation, "a consensus key is named by its non-zero key id")));
    return;
  }

  td::actor::create_actor<PqStakeAuthorizationCreator>(
      "stakeauth", static_cast<td::uint32>(query.election_date_), static_cast<td::uint32>(query.max_factor_),
      query.adnl_addr_, query.src_addr_, tos::ConsensusKeyId{query.key_id_}, actor_id(this), std::move(promise))
      .release();
}

tos::tl_object_ptr<tos::tos_api::engine_validator_pqConsensusKeyInfo> ValidatorEngine::pq_consensus_key_info(
    const Config::PqConsensusKey &key, td::uint32 now) const {
  td::Bits256 key_id = td::Bits256::zero();
  auto it = pq_key_ids_by_file_.find(key.consensus_key_file);
  if (it != pq_key_ids_by_file_.end()) {
    key_id = it->second.value;
  }
  return tos::create_tl_object<tos::tos_api::engine_validator_pqConsensusKeyInfo>(
      key_id, key.consensus_key_file, static_cast<td::int32>(key.valid_from), static_cast<td::int32>(key.expire_at),
      // A held key is judged by custody first, which retires it if it has expired; the
      // timestamp alone is used only for a key this node does not hold.
      config_.pq_consensus
          ? pq_custody_.report_expired(
                config_.pq_consensus->validator_id,
                key_id.is_zero() ? std::nullopt : std::optional<tos::ConsensusKeyId>(tos::ConsensusKeyId{key_id}),
                key.expire_at, now)
          : tos::pq::consensus_key_expired(key.expire_at, now));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getPqConsensusKeys &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  // Identities, windows and file names; never a seed.
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!config_.pq_consensus) {
    promise.set_value(create_control_query_error(
        td::Status::Error(tos::ErrorCode::notready, "this node holds no post-quantum consensus key")));
    return;
  }
  const auto now = pq_custody_now();
  std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_pqConsensusKeyInfo>> keys;
  for (const auto &key : config_.pq_consensus->keys) {
    keys.push_back(pq_consensus_key_info(key, now));
  }
  promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_pqConsensusKeys>(
      config_.pq_consensus->validator_id.value, std::move(keys)));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addPqConsensusKey &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  // A new key is new signing authority for this validator, gated as signing is.
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto refuse = [&](std::string why) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, why)));
  };
  if (!config_.pq_consensus) {
    refuse("this node is not bound to a validator; bind it first (tos-pq-consensus-key bind-node)");
    return;
  }
  // One key change at a time, from its checks to its durable configuration: two changes
  // checked against the same starting state could each pass and together break a limit.
  if (pq_key_mutation_in_flight_) {
    refuse("another consensus key change is in progress; retry once it has completed");
    return;
  }
  const std::string file = query.consensus_key_file_;
  // The node runs with / as its working directory under a service manager, so a relative
  // path would name a different file at the next start than it does now.
  if (file.empty() || file.front() != '/') {
    refuse("the key file must be given as an absolute path");
    return;
  }
  const auto now = pq_custody_now();
  if (query.valid_from_ < 0 || query.expire_at_ < 0) {
    refuse("a window bound is a unix time between 0 and 2147483647");
    return;
  }
  const Config::PqConsensusKey key{file, static_cast<td::uint32>(query.valid_from_),
                                   static_cast<td::uint32>(query.expire_at_)};
  if (tos::pq::consensus_key_expired(key.expire_at, now)) {
    refuse("the key would already have expired at " + std::to_string(key.expire_at));
    return;
  }
  // The whole configuration as it would be, checked as a start would check it.
  std::vector<tos::pq::ConfiguredConsensusKey> configured;
  for (const auto &held : config_.pq_consensus->keys) {
    configured.push_back(tos::pq::ConfiguredConsensusKey{held.consensus_key_file, held.valid_from, held.expire_at});
  }
  configured.push_back(tos::pq::ConfiguredConsensusKey{key.consensus_key_file, key.valid_from, key.expire_at});
  auto plan = tos::pq::plan_consensus_key_load(configured, now);
  if (std::holds_alternative<std::string>(plan)) {
    refuse(std::get<std::string>(plan));
    return;
  }
  // Under the same rules as at startup, as the user the node runs as, and under the key
  // file's exclusive lock. A refusal below drops the store, and with it the lock.
  auto loaded = tos::pq::load_locked_consensus_key(file, key.expire_at);
  if (std::holds_alternative<std::string>(loaded)) {
    refuse(file + ": " + std::get<std::string>(loaded));
    return;
  }
  auto store = std::get<std::shared_ptr<const tos::pq::ValidatorPQKeyStore>>(std::move(loaded));
  const auto key_id = tos::validator::PqConsensusCustody::key_id_of(*store);
  const auto validator_id = config_.pq_consensus->validator_id;
  if (pq_custody_.held_keys(validator_id).count(key_id) != 0) {
    refuse("consensus key " + key_id.value.to_hex() + " is already held");
    return;
  }
  // The engine's custody first: it refuses a key that would make the schedule ambiguous,
  // and nothing has changed anywhere if it does.
  auto installed = pq_custody_.install(validator_id, store, key.valid_from, key.expire_at);
  if (installed.is_error()) {
    refuse(installed.message().str());
    return;
  }
  pq_key_mutation_in_flight_ = true;
  td::actor::send_closure(
      validator_manager_, &tos::validator::ValidatorManagerInterface::add_pq_consensus_key, validator_id, store,
      key.valid_from, key.expire_at,
      [SelfId = actor_id(this), key, key_id, promise = std::move(promise)](td::Result<td::Unit> result) mutable {
        td::actor::send_closure(SelfId, &ValidatorEngine::finish_add_pq_consensus_key, key, key_id, std::move(result),
                                std::move(promise));
      });
}

void ValidatorEngine::finish_add_pq_consensus_key(Config::PqConsensusKey key, tos::ConsensusKeyId key_id,
                                                  td::Result<td::Unit> installed,
                                                  td::Promise<td::BufferSlice> promise) {
  pq_key_mutation_in_flight_ = false;
  if (!config_.pq_consensus) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "the node was unbound")));
    return;
  }
  const auto validator_id = config_.pq_consensus->validator_id;
  if (installed.is_error()) {
    // The manager refused what the engine accepted; undo the engine's half so the two
    // custodies keep agreeing.
    pq_custody_.remove_key(validator_id, key_id);
    promise.set_value(create_control_query_error(installed.move_as_error_prefix("the validator manager refused: ")));
    return;
  }
  LOG(WARNING) << "post-quantum consensus custody: validator_id " << pq_identity_hex(validator_id.value)
               << " added key_id " << pq_identity_hex(key_id.value) << " valid_from " << key.valid_from << " expire_at "
               << key.expire_at;
  pq_key_ids_by_file_[key.consensus_key_file] = key_id;
  config_.pq_consensus->keys.push_back(key);
  update_local_pq_validator_adnl_ids();
  auto info = pq_consensus_key_info(key, pq_custody_now());
  auto written = write_config_durably();
  if (written.is_error()) {
    promise.set_value(create_control_query_error(written.move_as_error_prefix("the key is held, but ")));
    return;
  }
  promise.set_value(tos::serialize_tl_object(info, true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delPqConsensusKey &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto refuse = [&](std::string why) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, why)));
  };
  if (!config_.pq_consensus) {
    refuse("this node holds no post-quantum consensus key");
    return;
  }
  if (pq_key_mutation_in_flight_) {
    refuse("another consensus key change is in progress; retry once it has completed");
    return;
  }
  const auto validator_id = config_.pq_consensus->validator_id;
  const tos::ConsensusKeyId key_id{query.key_id_};
  const auto held = pq_custody_.held_keys(validator_id);
  auto entry = held.find(key_id);
  if (entry == held.end()) {
    refuse("consensus key " + key_id.value.to_hex() +
           " is not held; a key that had expired before the node started was never loaded, and is removed offline "
           "with tos-pq-consensus-key remove-node-key");
    return;
  }
  if (config_.pq_consensus->keys.size() <= 1) {
    refuse("this is the node's last consensus key; a bound validator keeps at least one");
    return;
  }
  // What remains must be a configuration the node would start with: not only a key, but
  // an unexpired one, under a valid schedule.
  {
    std::vector<tos::pq::ConfiguredConsensusKey> remaining;
    for (const auto &configured : config_.pq_consensus->keys) {
      auto known = pq_key_ids_by_file_.find(configured.consensus_key_file);
      if (known != pq_key_ids_by_file_.end() && known->second == key_id) {
        continue;
      }
      remaining.push_back(
          tos::pq::ConfiguredConsensusKey{configured.consensus_key_file, configured.valid_from, configured.expire_at});
    }
    auto plan = tos::pq::plan_consensus_key_load(remaining, pq_custody_now());
    if (std::holds_alternative<std::string>(plan)) {
      refuse("removing consensus key " + key_id.value.to_hex() +
             " would leave a configuration the node refuses: " + std::get<std::string>(plan));
      return;
    }
  }
  // A key a running, previous or next set lists for this validator is still the key this
  // node signs that set with. Removing it now would take the validator out of that set's
  // consensus until the set ends. Once the key has expired (or been retired in this
  // process, whatever the clock now says) it signs nothing and may go.
  if (!pq_custody_.key_expired(validator_id, key_id, pq_custody_now())) {
    for (const auto &set : {validator_set_prev_, validator_set_, validator_set_next_}) {
      if (set.is_null()) {
        continue;
      }
      for (const auto &descr : set->export_vector()) {
        if (descr.is_pq() && descr.validator_id == validator_id && descr.key_id == key_id) {
          refuse("consensus key " + key_id.value.to_hex() +
                 " is listed for this validator by a current, previous or next validator set; keep it until that "
                 "set has ended");
          return;
        }
      }
    }
  }
  pq_key_mutation_in_flight_ = true;
  td::actor::send_closure(
      validator_manager_, &tos::validator::ValidatorManagerInterface::del_pq_consensus_key, validator_id, key_id,
      [SelfId = actor_id(this), key_id, promise = std::move(promise)](td::Result<td::Unit> result) mutable {
        td::actor::send_closure(SelfId, &ValidatorEngine::finish_del_pq_consensus_key, key_id, std::move(result),
                                std::move(promise));
      });
}

void ValidatorEngine::finish_del_pq_consensus_key(tos::ConsensusKeyId key_id, td::Result<td::Unit> removed,
                                                  td::Promise<td::BufferSlice> promise) {
  pq_key_mutation_in_flight_ = false;
  if (removed.is_error()) {
    promise.set_value(create_control_query_error(removed.move_as_error_prefix("the validator manager refused: ")));
    return;
  }
  if (!config_.pq_consensus) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "the node was unbound")));
    return;
  }
  const auto validator_id = config_.pq_consensus->validator_id;
  pq_custody_.remove_key(validator_id, key_id);
  auto &keys = config_.pq_consensus->keys;
  for (auto it = keys.begin(); it != keys.end();) {
    auto known = pq_key_ids_by_file_.find(it->consensus_key_file);
    if (known != pq_key_ids_by_file_.end() && known->second == key_id) {
      pq_key_ids_by_file_.erase(known);
      it = keys.erase(it);
    } else {
      ++it;
    }
  }
  LOG(WARNING) << "post-quantum consensus custody: validator_id " << pq_identity_hex(validator_id.value)
               << " removed key_id " << pq_identity_hex(key_id.value);
  update_local_pq_validator_adnl_ids();
  auto written = write_config_durably();
  if (written.is_error()) {
    promise.set_value(create_control_query_error(written.move_as_error_prefix("the key is no longer used, but ")));
    return;
  }
  promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
}

void ValidatorEngine::update_registry_local() {
  tos::validator::RegistryLocal local;
  if (config_.pq_consensus) {
    local.validator_id = config_.pq_consensus->validator_id;
  }
  for (const auto &[id, cat] : config_.adnl_ids) {
    auto &addresses = local.quic_addresses[tos::adnl::AdnlNodeIdShort{id}];
    // The list this identity announces, as add_adnl() hands it over.
    if (auto it = addr_lists_.find(cat); it != addr_lists_.end()) {
      addresses = tos::quic::QuicSender::dialed_addresses(it->second);
    }
  }
  if (!(local == registry_local_)) {
    registry_local_ = local;
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::set_registry_local,
                            std::move(local));
  }
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getAddressStatus &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (validator_manager_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  td::actor::send_closure(
      validator_manager_, &tos::validator::ValidatorManagerInterface::get_registry_report,
      [promise = std::move(promise)](td::Result<tos::validator::RegistryReport> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
          return;
        }
        promise.set_value(tos::serialize_tl_object(tos::validator::create_address_status(R.ok()), true));
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getIsolationStatus &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (full_node_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  get_transport_isolation([full_node = full_node_.get(),
                           promise = std::move(promise)](td::Result<tos::TransportIsolationStatus> transport) mutable {
    td::actor::send_closure(
        full_node, &tos::validator::fullnode::FullNode::get_isolation_status,
        [transport = std::move(transport),
         promise = std::move(promise)](td::Result<tos::validator::fullnode::IsolationStatus> R) mutable {
          if (R.is_error()) {
            promise.set_value(create_control_query_error(R.move_as_error()));
            return;
          }
          auto status = tos::create_tl_object<tos::tos_api::engine_validator_isolationStatus>();
          status->state_ = tos::validator::fullnode::isolation_state_name(R.ok().state);
          status->transport_ = transport.is_ok() ? tos::describe(transport.ok()) : transport.error().to_string();
          for (const auto &unmet : R.ok().unmet) {
            status->unmet_.push_back(tos::create_tl_object<tos::tos_api::engine_validator_isolationUnmet>(
                tos::validator::isolation_condition_name(unmet.condition), unmet.detail));
          }
          promise.set_value(tos::serialize_tl_object(status, true));
        });
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setIsolation &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (full_node_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  td::actor::send_closure(
      full_node_, &tos::validator::fullnode::FullNode::set_isolation, query.allowed_,
      [promise = std::move(promise)](td::Result<td::Unit> R) mutable {
        promise.set_value(R.is_ok() ? tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>()
                                    : create_control_query_error(R.move_as_error()));
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_checkDhtServers &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "keyring not started")));
    return;
  }
  if (!dht_config_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "no dht config")));
    return;
  }

  if (config_.adnl_ids.count(tos::PublicKeyHash{query.id_}) == 0) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "no dht config")));
    return;
  }

  td::actor::create_actor<CheckDhtServerStatusQuery>("pinger", dht_config_, tos::adnl::AdnlNodeIdShort{query.id_},
                                                     adnl_.get(), std::move(promise))
      .release();
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_createProposalVote &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "keyring not started")));
    return;
  }

  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  td::actor::create_actor<ValidatorProposalVoteCreator>("votecreate", std::move(query.vote_), actor_id(this),
                                                        std::move(promise))
      .release();
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_createComplaintVote &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "keyring not started")));
    return;
  }

  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  td::actor::create_actor<ValidatorPunishVoteCreator>("votecomplaintcreate", query.election_id_, std::move(query.vote_),
                                                      actor_id(this), std::move(promise))
      .release();
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_importCertificate &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "keyring not started")));
    return;
  }

  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto r = tos::overlay::Certificate::create(std::move(query.cert_));
  if (r.is_error()) {
    promise.set_value(create_control_query_error(r.move_as_error_prefix("Invalid certificate: ")));
    return;
  }
  // `Overlays::update_certificate` is a fire-and-forget closure send that does
  // not yield a result; respond synchronously with success once the message
  // has been dispatched.
  td::actor::send_closure(overlay_manager_, &tos::overlay::Overlays::update_certificate,
                          tos::adnl::AdnlNodeIdShort{query.local_id_->id_},
                          tos::overlay::OverlayIdShort{query.overlay_id_},
                          tos::PublicKeyHash{query.signed_key_->key_hash_}, r.move_as_ok());
  promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_importShardOverlayCertificate &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "keyring not started")));
    return;
  }

  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto r = tos::overlay::Certificate::create(std::move(query.cert_));
  if (r.is_error()) {
    promise.set_value(create_control_query_error(r.move_as_error_prefix("Invalid certificate: ")));
    return;
  }
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to import cert: ")));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
  tos::ShardIdFull shard_id{tos::WorkchainId{query.workchain_}, static_cast<tos::ShardId>(query.shard_)};
  td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::import_shard_overlay_certificate, shard_id,
                          tos::PublicKeyHash{query.signed_key_->key_hash_}, r.move_as_ok(), std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_signShardOverlayCertificate &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "keyring not started")));
    return;
  }

  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  tos::ShardIdFull shard_id{tos::WorkchainId{query.workchain_}, static_cast<tos::ShardId>(query.shard_)};
  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<td::BufferSlice> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to import cert: ")));
    } else {
      promise.set_value(R.move_as_ok());
    }
  });
  td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::sign_shard_overlay_certificate, shard_id,
                          tos::PublicKeyHash{query.signed_key_->key_hash_}, query.expire_at_, query.max_size_,
                          std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getOverlaysStats &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }

  if (keyring_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "keyring not started")));
    return;
  }

  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  td::actor::send_closure(overlay_manager_, &tos::overlay::Overlays::get_stats,
                          [promise = std::move(promise)](
                              td::Result<tos::tl_object_ptr<tos::tos_api::engine_validator_overlaysStats>> R) mutable {
                            if (R.is_ok()) {
                              promise.set_value(tos::serialize_tl_object(R.move_as_ok(), true));
                            } else {
                              promise.set_value(create_control_query_error(
                                  td::Status::Error(tos::ErrorCode::notready, "overlay manager not ready")));
                            }
                          });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getActorTextStats &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }

  if (validator_manager_.empty()) {
    promise.set_value(
        create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "validator manager not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise)](td::Result<std::string> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      auto r = R.move_as_ok();
      promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_textStats>(std::move(r)));
    }
  });
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::prepare_actor_stats,
                          std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getPerfTimerStats &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }

  if (validator_manager_.empty()) {
    promise.set_value(
        create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "validator manager not started")));
    return;
  }

  auto P = td::PromiseCreator::lambda([promise = std::move(promise), query = std::move(query)](
                                          td::Result<std::vector<tos::validator::PerfTimerStats>> R) mutable {
    const std::vector<int> times{60, 300, 3600};
    double now = td::Time::now();
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      auto r = R.move_as_ok();
      std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_perfTimerStatsByName>> by_name;
      for (const auto &stats : r) {
        if (stats.name == query.name_ || query.name_.empty()) {
          std::vector<tos::tl_object_ptr<tos::tos_api::engine_validator_onePerfTimerStat>> by_time;
          for (const auto &t : times) {
            double min = std::numeric_limits<double>::lowest();
            double max = std::numeric_limits<double>::max();
            double sum = 0;
            int cnt = 0;
            for (const auto &stat : stats.stats) {
              double time = stat.first;
              double duration = stat.second;
              if (now - time <= static_cast<double>(t)) {
                min = td::min<double>(min, duration);
                max = td::max<double>(max, duration);
                sum += duration;
                ++cnt;
              }
            }
            by_time.push_back(tos::create_tl_object<tos::tos_api::engine_validator_onePerfTimerStat>(
                t, min, sum / static_cast<double>(cnt), max));
          }
          by_name.push_back(tos::create_tl_object<tos::tos_api::engine_validator_perfTimerStatsByName>(
              stats.name, std::move(by_time)));
        }
      }
      promise.set_value(
          tos::create_serialize_tl_object<tos::tos_api::engine_validator_perfTimerStats>(std::move(by_name)));
    }
  });
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::prepare_perf_timer_stats,
                          std::move(P));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getShardOutQueueSize &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }

  if (validator_manager_.empty()) {
    promise.set_value(
        create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "validator manager not started")));
    return;
  }

  tos::BlockId block_id = tos::create_block_id_simple(query.block_id_);
  if (!block_id.is_valid_ext()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "invalid block id")));
    return;
  }
  td::optional<tos::ShardIdFull> dest;
  if (query.flags_ & 1) {
    dest = tos::ShardIdFull{query.dest_wc_, (tos::ShardId)query.dest_shard_};
    if (!dest.value().is_valid_ext()) {
      promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "invalid shard")));
      return;
    }
  }

  td::actor::send_closure(
      validator_manager_, &tos::validator::ValidatorManagerInterface::get_block_by_seqno_from_db,
      tos::AccountIdPrefixFull{block_id.workchain, block_id.shard}, block_id.seqno,
      [=, promise = std::move(promise),
       manager = validator_manager_.get()](td::Result<tos::validator::ConstBlockHandle> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
          return;
        }
        auto handle = R.move_as_ok();
        if (handle->id().id != block_id) {
          promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "no such block")));
          return;
        }
        if (!dest) {
          td::actor::send_closure(
              manager, &tos::validator::ValidatorManagerInterface::get_out_msg_queue_size, handle->id(),
              [promise = std::move(promise)](td::Result<td::uint64> R) mutable {
                if (R.is_error()) {
                  promise.set_value(create_control_query_error(R.move_as_error_prefix("failed to get queue size: ")));
                } else {
                  promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_shardOutQueueSize>(
                      R.move_as_ok()));
                }
              });
          return;
        }
        td::actor::send_closure(
            manager, &tos::validator::ValidatorManagerInterface::get_shard_state_from_db, handle,
            [=, promise = std::move(promise)](td::Result<td::Ref<tos::validator::ShardState>> R) mutable {
              auto res = [&]() -> td::Result<td::BufferSlice> {
                TRY_RESULT(state, std::move(R));
                TRY_RESULT(outq_descr, state->message_queue());
                block::gen::OutMsgQueueInfo::Record qinfo;
                if (!tlb::unpack_cell(outq_descr->root_cell(), qinfo)) {
                  return td::Status::Error(tos::ErrorCode::error, "invalid message queue");
                }
                auto queue = std::make_unique<vm::AugmentedDictionary>(qinfo.out_queue->prefetch_ref(0), 352,
                                                                       block::tlb::aug_OutMsgQueue);
                if (dest) {
                  td::BitArray<96> prefix;
                  td::BitPtr ptr = prefix.bits();
                  ptr.store_int(dest.value().workchain, 32);
                  ptr.advance(32);
                  ptr.store_uint(dest.value().shard, 64);
                  if (!queue->cut_prefix_subdict(prefix.bits(), 32 + dest.value().pfx_len())) {
                    return td::Status::Error(tos::ErrorCode::error, "invalid message queue");
                  }
                }
                int size = 0;
                queue->check_for_each([&](td::Ref<vm::CellSlice>, td::ConstBitPtr, int) -> bool {
                  ++size;
                  return true;
                });
                return tos::create_serialize_tl_object<tos::tos_api::engine_validator_shardOutQueueSize>(size);
              }();
              if (res.is_error()) {
                promise.set_value(create_control_query_error(res.move_as_error()));
              } else {
                promise.set_value(res.move_as_ok());
              }
            });
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setExtMessagesBroadcastDisabled &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  if (config_.full_node_config.ext_messages_broadcast_disabled_ == query.disabled_) {
    promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
    return;
  }
  config_.full_node_config.ext_messages_broadcast_disabled_ = query.disabled_;
  td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::set_config, config_.full_node_config);
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addCustomOverlay &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_ || full_node_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (!custom_overlays_config_) {
    promise.set_value(create_control_query_error(td::Status::Error(kUnreadableCustomOverlaysConfig)));
    return;
  }

  auto &overlay = query.overlay_;
  std::vector<tos::adnl::AdnlNodeIdShort> nodes;
  std::map<tos::adnl::AdnlNodeIdShort, int> senders;
  for (const auto &node : overlay->nodes_) {
    nodes.emplace_back(node->adnl_id_);
    if (node->msg_sender_) {
      senders[tos::adnl::AdnlNodeIdShort{node->adnl_id_}] = node->msg_sender_priority_;
    }
  }
  auto params = tos::validator::fullnode::CustomOverlayParams::fetch(*query.overlay_);
  if (params.is_error()) {
    promise.set_value(create_control_query_error(params.move_as_error()));
    return;
  }
  td::actor::send_closure(
      full_node_, &tos::validator::fullnode::FullNode::add_custom_overlay, params.move_as_ok(),
      [SelfId = actor_id(this), overlay = std::move(query.overlay_),
       promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
          return;
        }
        td::actor::send_closure(
            SelfId, &ValidatorEngine::add_custom_overlay_to_config, std::move(overlay),
            [promise = std::move(promise)](td::Result<> R) mutable {
              if (R.is_error()) {
                promise.set_value(create_control_query_error(R.move_as_error()));
                return;
              }
              promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
            });
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delCustomOverlay &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_ || full_node_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (!custom_overlays_config_) {
    promise.set_value(create_control_query_error(td::Status::Error(kUnreadableCustomOverlaysConfig)));
    return;
  }
  td::actor::send_closure(
      full_node_, &tos::validator::fullnode::FullNode::del_custom_overlay, query.name_,
      [SelfId = actor_id(this), name = query.name_, promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
          return;
        }
        td::actor::send_closure(
            SelfId, &ValidatorEngine::del_custom_overlay_from_config, std::move(name),
            [promise = std::move(promise)](td::Result<> R) mutable {
              if (R.is_error()) {
                promise.set_value(create_control_query_error(R.move_as_error()));
                return;
              }
              promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
            });
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_showCustomOverlays &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_ || full_node_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (!custom_overlays_config_) {
    promise.set_value(create_control_query_error(td::Status::Error(kUnreadableCustomOverlaysConfig)));
    return;
  }

  promise.set_value(
      tos::serialize_tl_object<tos::tos_api::engine_validator_customOverlaysConfig>(custom_overlays_config_, true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setStateSerializerEnabled &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (query.enabled_ == validator_options_->get_state_serializer_enabled()) {
    promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
    return;
  }
  validator_options_.write().set_state_serializer_enabled(query.enabled_ && !state_serializer_disabled_flag_);
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  config_.state_serializer_enabled = query.enabled_;
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setCollatorOptionsJson &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto r_collator_options = parse_collator_options(query.json_);
  if (r_collator_options.is_error()) {
    promise.set_value(create_control_query_error(r_collator_options.move_as_error_prefix("failed to parse json: ")));
    return;
  }
  auto S = td::write_file(collator_options_file(), query.json_);
  if (S.is_error()) {
    promise.set_value(create_control_query_error(S.move_as_error_prefix("failed to write file: ")));
    return;
  }
  validator_options_.write().set_collator_options(r_collator_options.move_as_ok());
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_collatorNodeSetWhitelistedValidator &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  tos::adnl::AdnlNodeIdShort adnl_id{query.adnl_id_};
  if (query.add_) {
    if (!config_.collator_node_whitelist.insert(adnl_id).second) {
      promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
      return;
    }
  } else {
    if (config_.collator_node_whitelist.erase(adnl_id) == 0) {
      promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
      return;
    }
  }

  validator_options_.write().set_collator_node_whitelisted_validator(adnl_id, query.add_);
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_collatorNodeSetWhitelistEnabled &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (config_.collator_node_whiltelist_enabled == query.enabled_) {
    promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_success>());
    return;
  }
  config_.collator_node_whiltelist_enabled = query.enabled_;
  validator_options_.write().set_collator_node_whitelist_enabled(query.enabled_);
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_showCollatorNodeWhitelist &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  tos::tl_object_ptr<tos::tos_api::engine_validator_collatorNodeWhitelist> result = {};
  result = tos::create_tl_object<tos::tos_api::engine_validator_collatorNodeWhitelist>();
  result->enabled_ = config_.collator_node_whiltelist_enabled;
  for (const auto &id : config_.collator_node_whitelist) {
    result->adnl_ids_.push_back(id.bits256_value());
  }
  promise.set_value(tos::serialize_tl_object(result, true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getCollatorOptionsJson &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto r_data = td::read_file(collator_options_file());
  if (r_data.is_error()) {
    promise.set_value(tos::create_serialize_tl_object<tos::tos_api::engine_validator_jsonConfig>("{}"));
  } else {
    promise.set_value(
        tos::create_serialize_tl_object<tos::tos_api::engine_validator_jsonConfig>(r_data.ok().as_slice().str()));
  }
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getAdnlStats &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (adnl_.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  td::actor::send_closure(
      adnl_, &tos::adnl::Adnl::get_stats, query.all_,
      [promise = std::move(promise)](td::Result<tos::tl_object_ptr<tos::tos_api::adnl_stats>> R) mutable {
        if (R.is_ok()) {
          promise.set_value(tos::serialize_tl_object(R.move_as_ok(), true));
        } else {
          promise.set_value(
              create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "failed to get adnl stats")));
        }
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addShard &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto shard = tos::create_shard_id(query.shard_);
  auto R = config_.config_add_shard(shard);
  if (R.is_error()) {
    promise.set_value(create_control_query_error(R.move_as_error()));
    return;
  }
  set_shard_check_function();
  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                            validator_options_);
  }
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delShard &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto shard = tos::create_shard_id(query.shard_);
  auto R = config_.config_del_shard(shard);
  if (R.is_error()) {
    promise.set_value(create_control_query_error(R.move_as_error()));
    return;
  }
  if (!R.move_as_ok()) {
    promise.set_value(create_control_query_error(td::Status::Error("No such shard")));
    return;
  }
  set_shard_check_function();
  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                            validator_options_);
  }
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setCollatorsList &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  td::Ref<tos::validator::CollatorsList> list{true};
  auto S = list.write().unpack(*query.list_);
  if (S.is_error()) {
    promise.set_value(create_control_query_error(S.move_as_error_prefix("Invalid collators list: ")));
    return;
  }
  auto s = td::json_encode<std::string>(td::ToJson(*query.list_), true);
  S = td::write_file(collators_list_file(), s);
  if (S.is_error()) {
    promise.set_value(create_control_query_error(std::move(S)));
    return;
  }
  collators_list_ = std::move(query.list_);
  validator_options_.write().set_collators_list(std::move(list));
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_clearCollatorsList &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto S = td::unlink(collators_list_file());
  if (S.is_error()) {
    promise.set_value(create_control_query_error(std::move(S)));
    return;
  }

  td::Ref<tos::validator::CollatorsList> list{true, tos::validator::CollatorsList::default_list()};
  collators_list_ = {};
  validator_options_.write().set_collators_list(std::move(list));
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_showCollatorsList &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (collators_list_) {
    promise.set_value(tos::serialize_tl_object(collators_list_, true));
  } else {
    promise.set_value(create_control_query_error(td::Status::Error("collators list is empty")));
  }
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getCollationManagerStats &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  td::actor::send_closure(
      validator_manager_, &tos::validator::ValidatorManagerInterface::get_collation_manager_stats,
      [promise = std::move(promise)](
          td::Result<tos::tl_object_ptr<tos::tos_api::engine_validator_collationManagerStats>> R) mutable {
        if (R.is_ok()) {
          promise.set_value(tos::serialize_tl_object(R.move_as_ok(), true));
        } else {
          promise.set_value(create_control_query_error(R.move_as_error()));
        }
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addCollator &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::adnl::AdnlNodeIdShort{query.adnl_id_};
  auto shard = tos::create_shard_id(query.shard_);
  auto R = config_.config_add_collator(id, shard);
  if (R.is_error()) {
    promise.set_value(create_control_query_error(R.move_as_error()));
    return;
  }
  if (!R.move_as_ok()) {
    promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    return;
  }
  set_shard_check_function();
  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                            validator_options_);
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::add_collator, id, shard);
  }
  if (!full_node_.empty()) {
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::add_collator_adnl_id, id);
    register_fast_sync_certificate_callback(id);
  }
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delCollator &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  auto id = tos::adnl::AdnlNodeIdShort{query.adnl_id_};
  auto shard = tos::create_shard_id(query.shard_);
  auto R = config_.config_del_collator(id, shard);
  if (R.is_error()) {
    promise.set_value(create_control_query_error(R.move_as_error()));
    return;
  }
  if (!R.move_as_ok()) {
    promise.set_value(create_control_query_error(td::Status::Error("No such collator")));
    return;
  }
  if (!R.move_as_ok()) {
    promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    return;
  }
  set_shard_check_function();
  if (!validator_manager_.empty()) {
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                            validator_options_);
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::del_collator, id, shard);
  }
  if (!full_node_.empty()) {
    td::actor::send_closure(full_node_, &tos::validator::fullnode::FullNode::del_collator_adnl_id, id);
    unregister_fast_sync_certificate_callback(id);
  }
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_signOverlayMemberCertificate &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  tos::PublicKeyHash public_key_hash{query.sign_by_};
  tos::adnl::AdnlNodeIdShort adnl_id{query.adnl_id_};
  int slot = query.slot_;
  int expire_at = query.expire_at_;

  issue_fast_sync_overlay_certificate(
      public_key_hash, adnl_id, 0, slot, expire_at,
      [promise = std::move(promise)](td::Result<tos::overlay::OverlayMemberCertificate> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
          return;
        }
        auto cert = R.move_as_ok();
        promise.set_value(tos::serialize_tl_object(cert.tl(), true));
      });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_importFastSyncMemberCertificate &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  tos::adnl::AdnlNodeIdShort adnl_id{query.adnl_id_};
  tos::overlay::OverlayMemberCertificate certificate{query.certificate_.get()};
  if (certificate.empty()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "certificate is empty")));
    return;
  }
  td::Status S = certificate.check_signature(adnl_id);
  if (S.is_error()) {
    promise.set_value(create_control_query_error(std::move(S)));
    return;
  }

  try_import_fast_sync_member_certificate(
      std::move(adnl_id), std::move(certificate), [promise = std::move(promise)](td::Result<> R) mutable {
        if (R.is_error()) {
          promise.set_value(create_control_query_error(R.move_as_error()));
        } else {
          promise.set_value(
              tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
        }
      }, false);
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_addFastSyncClient &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  tos::adnl::AdnlNodeIdShort adnl_id{query.adnl_id_};
  td::int32 slot = query.slot_;
  if (slot < 0 || slot >= tos::validator::fullnode::FullNode::MAX_FAST_SYNC_OVERLAY_CLIENTS) {
    promise.set_value(create_control_query_error(td::Status::Error(
        PSTRING() << "invalid slot (max " << tos::validator::fullnode::FullNode::MAX_FAST_SYNC_OVERLAY_CLIENTS
                  << " clients)")));
    return;
  }

  bool found = false;
  for (auto &c : config_.fast_sync_overlay_clients) {
    if (c.slot == slot) {
      if (c.id == adnl_id) {
        promise.set_value(
            tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
        issue_fast_sync_overlay_certificates();
      } else {
        promise.set_value(create_control_query_error(td::Status::Error("duplicate slot")));
      }
      return;
    }
  }
  for (auto &c : config_.fast_sync_overlay_clients) {
    if (c.id == adnl_id) {
      found = true;
      c.slot = slot;
    }
  }
  if (!found) {
    config_.fast_sync_overlay_clients.emplace_back(adnl_id, slot);
  }
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
  issue_fast_sync_overlay_certificates();
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_delFastSyncClient &query, td::BufferSlice data,
                                        tos::PublicKeyHash src, td::uint32 perm, td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  tos::adnl::AdnlNodeIdShort adnl_id{query.adnl_id_};
  for (auto &c : config_.fast_sync_overlay_clients) {
    if (c.id == adnl_id) {
      std::swap(c, config_.fast_sync_overlay_clients.back());
      config_.fast_sync_overlay_clients.pop_back();
      break;
    }
  }
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setShardBlockVerifierConfig &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }

  td::Ref<tos::validator::ShardBlockVerifierConfig> config{true};
  auto S = config.write().unpack(*query.config_);
  if (S.is_error()) {
    promise.set_value(create_control_query_error(S.move_as_error_prefix("Invalid config: ")));
    return;
  }
  auto s = td::json_encode<std::string>(td::ToJson(*query.config_), true);
  S = td::write_file(shard_block_verifier_config_file(), s);
  if (S.is_error()) {
    promise.set_value(create_control_query_error(std::move(S)));
    return;
  }
  shard_block_verifier_config_ = std::move(query.config_);
  validator_options_.write().set_shard_block_verifier_config(std::move(config));
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_showShardBlockVerifierConfig &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (shard_block_verifier_config_) {
    promise.set_value(tos::serialize_tl_object(shard_block_verifier_config_, true));
  } else {
    promise.set_value(create_control_query_error(td::Status::Error("shard block verifier config is empty")));
  }
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setConsensusNoncriticalParamsOverrides &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto s = td::json_encode<std::string>(td::ToJson(*query.overrides_), true);
  auto S = td::write_file(noncritical_params_overrides_file(), s);
  if (S.is_error()) {
    promise.set_value(create_control_query_error(std::move(S)));
    return;
  }
  noncritical_params_overrides_ = std::move(query.overrides_);
  validator_options_.write().set_noncritical_params_overrides(convert_overrides(*noncritical_params_overrides_));
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  promise.set_value(tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_getConsensusNoncriticalParamsOverrides &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_default)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  if (noncritical_params_overrides_) {
    promise.set_value(tos::serialize_tl_object(noncritical_params_overrides_, true));
  } else {
    promise.set_value(
        tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::consensus_noncriticalParamsOverrideList>(), true));
  }
}

void ValidatorEngine::run_control_query(tos::tos_api::engine_validator_setExtMessagePoolOptions &query,
                                        td::BufferSlice data, tos::PublicKeyHash src, td::uint32 perm,
                                        td::Promise<td::BufferSlice> promise) {
  if (!(perm & ValidatorEnginePermissions::vep_modify)) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "not authorized")));
    return;
  }
  if (!started_) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::notready, "not started")));
    return;
  }
  auto r_options = tos::validator::ExtMessagePoolOptions::unpack(*query.config_);
  if (r_options.is_error()) {
    promise.set_value(create_control_query_error(r_options.move_as_error_prefix("failed to unpack options: ")));
    return;
  }
  validator_options_.write().set_ext_message_pool_options(r_options.move_as_ok());
  td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::update_options,
                          validator_options_);
  config_.ext_message_pool_config = std::move(query.config_);
  write_config([promise = std::move(promise)](td::Result<> R) mutable {
    if (R.is_error()) {
      promise.set_value(create_control_query_error(R.move_as_error()));
    } else {
      promise.set_value(
          tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::engine_validator_success>(), true));
    }
  });
}

void ValidatorEngine::process_control_query(td::uint16 port, tos::adnl::AdnlNodeIdShort src,
                                            tos::adnl::AdnlNodeIdShort dst, td::BufferSlice data,
                                            td::Promise<td::BufferSlice> promise) {
  auto it = control_permissions_.find(CI_key{dst.pubkey_hash(), port, src.pubkey_hash()});
  if (it == control_permissions_.end()) {
    promise.set_value(create_control_query_error(td::Status::Error(tos::ErrorCode::error, "forbidden")));
    return;
  }

  auto E = tos::fetch_tl_object<tos::lite_api::liteServer_query>(data.clone(), true);
  if (E.is_ok()) {
    if (!started_) {
      return;
    }
    td::actor::send_closure(validator_manager_, &tos::validator::ValidatorManagerInterface::run_ext_query,
                            src, std::move(data), std::move(promise));
    return;
  }

  auto G = tos::fetch_tl_object<tos::tos_api::engine_validator_controlQuery>(std::move(data), true);
  if (G.is_error()) {
    promise.set_value(create_control_query_error(G.move_as_error_prefix("failed to parse validator query: ")));
    return;
  }

  data = std::move(G.move_as_ok()->data_);
  auto F = tos::fetch_tl_object<tos::tos_api::Function>(data.clone(), true);
  if (F.is_error()) {
    promise.set_value(create_control_query_error(F.move_as_error_prefix("failed to parse validator query: ")));
    return;
  }
  auto f = F.move_as_ok();

  tos::tos_api::downcast_call(*f, [&](auto &obj) {
    run_control_query(obj, std::move(data), src.pubkey_hash(), it->second, std::move(promise));
  });
}

void ValidatorEngine::run() {
  td::mkdir(db_root_).ensure();

  // The configuration lock. The engine rewrites config.json whenever its configuration
  // changes, so an operator tool that edits the file (tos-pq-consensus-key bind-node)
  // must never run beside it. Both take this lock: the engine before it reads anything
  // and for as long as it runs, the tool for its whole read-modify-write. A node started
  // during such an edit stops here instead of reading the old file and writing it back.
  {
    const std::string lock_path = db_root_ + "/" + tos::pq::node_config_lock_name;
    auto lock_R = td::FileFd::open(lock_path, td::FileFd::Read | td::FileFd::Write | td::FileFd::Create, 0600);
    if (lock_R.is_error()) {
      LOG(ERROR) << "cannot open the configuration lock " << lock_path << ": " << lock_R.move_as_error();
      exit_validator(2);
    }
    auto lock = lock_R.move_as_ok();
    auto S = lock.lock(td::FileFd::LockFlags::Write, lock_path, 1);
    if (S.is_error()) {
      LOG(ERROR) << "the configuration lock " << lock_path
                 << " is held by another process: a node already running on this database, or "
                    "tos-pq-consensus-key bind-node editing its configuration: "
                 << S;
      exit_validator(2);
    }
    config_lock_ = std::move(lock);
  }

  tos::errorlog::ErrorLog::create(db_root_);

  auto Sr = load_global_config();
  if (Sr.is_error()) {
    LOG(ERROR) << "failed to load global config'" << global_config_ << "': " << Sr;
    exit_validator(2);
  }

  keyring_ = tos::keyring::Keyring::create(db_root_ + "/keyring");
  started_keyring_ = true;

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<> R) {
    if (R.is_error()) {
      LOG(ERROR) << "failed to parse config: " << R.move_as_error();
      exit_validator(2);
    } else {
      td::actor::send_closure(SelfId, &ValidatorEngine::start);
    }
  });
  load_config(std::move(P));
}

void ValidatorEngine::set_health_native_v2() {
  td::actor::send_closure(exporter_, &tos::PrometheusExporter::set_health_native_v2);
}
void ValidatorEngine::set_health_native_v3() {
  td::actor::send_closure(exporter_, &tos::PrometheusExporter::set_health_native_v3);
}
void ValidatorEngine::set_health_diagnostic(std::string path, int peer_pid, std::uint32_t sampling) {
  td::actor::send_closure(exporter_, &tos::PrometheusExporter::set_health_diagnostic, std::move(path), peer_pid,
                          sampling);
}

void ValidatorEngine::set_health_node_id(std::string value) {
  td::actor::send_closure(exporter_, &tos::PrometheusExporter::set_health_node, std::move(value));
}

void ValidatorEngine::export_metrics(td::IPAddress address) {
  td::actor::send_closure(exporter_, &tos::PrometheusExporter::listen, address);
}

void ValidatorEngine::serve_json_rpc(td::IPAddress address) {
  json_rpc_addr_ = address;
  // Server will be created after validator_manager_ is initialized (in started())
}

void ValidatorEngine::set_json_rpc_readonly(bool readonly) {
  json_rpc_opts_.readonly = readonly;
}

void ValidatorEngine::set_json_rpc_expose_consensus_status(bool expose) {
  json_rpc_opts_.expose_consensus_status = expose;
}

void ValidatorEngine::set_json_rpc_cors_origin(std::string origin) {
  json_rpc_opts_.cors_origin = std::move(origin);
}

void ValidatorEngine::set_json_rpc_readyz_threshold(td::int32 threshold) {
  json_rpc_opts_.readyz_threshold = threshold;
}

void ValidatorEngine::set_json_rpc_request_timeout(double seconds) {
  json_rpc_opts_.request_timeout = seconds;
}

void ValidatorEngine::set_json_rpc_response_timeout(double seconds) {
  json_rpc_opts_.response_timeout = seconds;
}

void ValidatorEngine::set_json_rpc_api_key(std::string key) {
  json_rpc_opts_.api_key = std::move(key);
}

void ValidatorEngine::set_json_rpc_cache_ttl(td::int32 seconds) {
  json_rpc_opts_.cache_ttl = seconds;
}

void ValidatorEngine::set_json_rpc_trust_proxy_headers(bool trust) {
  // M-01 hardening: turn on per-IP attribution via X-Forwarded-For /
  // X-Real-IP. Honoured only when the real peer is loopback or in the
  // operator-supplied trusted-proxy list. Default off.
  json_rpc_opts_.trust_proxy_headers = trust;
}

void ValidatorEngine::add_json_rpc_trusted_proxy(std::string ip) {
  // Append a single proxy peer IP (numeric textual form). Loopback is
  // always implicit; this list extends trust to additional intermediate
  // proxies when the operator runs the JSON-RPC behind one.
  json_rpc_opts_.trusted_proxies.push_back(std::move(ip));
}

void ValidatorEngine::set_json_rpc_source_budgets(std::map<std::string, td::uint64> budgets) {
  json_rpc_opts_.per_ip_source_budgets = std::move(budgets);
}

void ValidatorEngine::get_local_pq_identity(td::uint32 election_date, std::optional<tos::ConsensusKeyId> requested,
                                            td::Promise<LocalIdentity> promise) {
  if (state_.is_null()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "not started"));
    return;
  }
  if (!config_.pq_consensus || pq_custody_.empty()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "no post-quantum consensus key is custodied"));
    return;
  }
  // The identity is the configured controller account; the key is the custodied key the
  // schedule assigns to this election (or the one requested), and its identity is what
  // its seed derives. Nothing is looked up in a validator set, and nothing here can be, or
  // a node could never place the stake that puts it into one.
  auto store =
      pq_custody_.select_stake_store(config_.pq_consensus->validator_id, election_date, pq_custody_now(), requested);
  if (store.is_error()) {
    promise.set_error(store.move_as_error());
    return;
  }
  auto signer = store.move_as_ok();
  promise.set_value(LocalIdentity{config_.pq_consensus->validator_id,
                                  tos::validator::PqConsensusCustody::key_id_of(*signer), std::move(signer),
                                  state_->get_global_id()});
}

void ValidatorEngine::get_current_validator(td::Promise<LocalValidator> promise) {
  if (state_.is_null()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "not started"));
    return;
  }
  if (!config_.pq_consensus || pq_custody_.empty()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "no post-quantum consensus key is custodied"));
    return;
  }

  CHECK(validator_set_.not_null());

  // The stored ConfigParam 34 cell, not the set decoded from it: the contract counting
  // the vote hashes the cell it holds, so anything else would sign for a set nobody has.
  auto holder = state_->get_config_holder();
  if (holder.is_error()) {
    promise.set_error(holder.move_as_error_prefix("masterchain configuration is unavailable: "));
    return;
  }
  auto *holder_q = dynamic_cast<const tos::validator::ConfigHolderQ *>(holder.ok().get());
  if (holder_q == nullptr || holder_q->get_config() == nullptr) {
    promise.set_error(td::Status::Error("masterchain config holder does not expose block::Config"));
    return;
  }
  auto stored_set = holder_q->get_config()->get_config_param(34);
  if (stored_set.is_null()) {
    promise.set_error(td::Status::Error(tos::ErrorCode::notready, "no validator set is stored in the configuration"));
    return;
  }
  td::Bits256 validator_set_id{stored_set->get_hash().bits()};

  // The key that signs is the one this set records for this validator, among those held:
  // during a rotation the node holds the key the running set lists and the key it rotates
  // to, and a vote counted by this set is signed with the former.
  auto member = tos::validator::pq_signer_for_set(validator_set_->export_vector(), config_.pq_consensus->validator_id,
                                                  pq_custody_, pq_custody_now());
  if (member.is_error()) {
    promise.set_error(member.move_as_error_prefix("current set: "));
    return;
  }
  auto self = member.move_as_ok();
  promise.set_value(LocalValidator{self.descr.validator_id, self.descr.key_id, self.index, std::move(self.signer),
                                   state_->get_global_id(), validator_set_id});
}

std::atomic<bool> need_stats_flag{false};
void need_stats(int sig) {
  need_stats_flag.store(true);
}
std::atomic<bool> rotate_logs_flags{false};
void force_rotate_logs(int sig) {
  rotate_logs_flags.store(true);
}
std::atomic<bool> need_scheduler_status_flag{false};
void need_scheduler_status(int sig) {
  need_scheduler_status_flag.store(true);
}

void dump_memprof_stats() {
  if (!is_memprof_on()) {
    return;
  }
  LOG(WARNING) << "memory_dump";
  std::vector<AllocInfo> v;
  dump_alloc([&](const AllocInfo &info) { v.push_back(info); });
  std::sort(v.begin(), v.end(), [](const AllocInfo &a, const AllocInfo &b) { return a.size > b.size; });
  size_t total_size = 0;
  size_t other_size = 0;
  int cnt = 0;
  for (auto &info : v) {
    if (cnt++ < 50) {
      LOG(WARNING) << td::format::as_size(info.size) << td::format::as_array(info.backtrace);
    } else {
      other_size += info.size;
    }
    total_size += info.size;
  }
  LOG(WARNING) << td::tag("other", td::format::as_size(other_size));
  LOG(WARNING) << td::tag("total", td::format::as_size(total_size));
  LOG(WARNING) << td::tag("total traces", get_ht_size());
  LOG(WARNING) << td::tag("fast_backtrace_success_rate", get_fast_backtrace_success_rate());
}

void dump_jemalloc_prof() {
#if TOS_USE_JEMALLOC
  const char *filename = "/tmp/validator-jemalloc.dump";
  if (mallctl("prof.dump", nullptr, nullptr, &filename, sizeof(const char *)) == 0) {
    LOG(ERROR) << "Written jemalloc dump to " << filename;
  } else {
    LOG(ERROR) << "Failed to write jemalloc dump to " << filename;
  }
#endif
}

void dump_stats() {
  dump_memprof_stats();
  dump_jemalloc_prof();
  LOG(WARNING) << td::NamedThreadSafeCounter::get_default();
}

int main(int argc, char *argv[]) {
  SET_VERBOSITY_LEVEL(verbosity_INFO);

  td::set_default_failure_signal_handler().ensure();

  td::unique_ptr<td::LogInterface> logger_;
  SCOPE_EXIT {
    td::log_interface = td::default_log_interface;
    validator_stderr.reset();
  };
  td::actor::ActorOwn<ValidatorEngine> x;

  LOG_STATUS(td::change_maximize_rlimit(td::RlimitType::nofile, 1572864));

  std::vector<std::function<void()>> acts;
  // Filled while options are parsed so each --json-rpc-source-budget is
  // validated against the ones before it, then handed over in one action.
  std::map<std::string, td::uint64> json_rpc_source_budgets;
  std::set<tos::adnl::AdnlNodeIdShort> full_node_master_trusted;
  // The full-node rate limits as the options set them, checked once parsing
  // is complete.
  tos::validator::fullnode::FullNodeOptions ratelimit_options;
  std::string measurement_jsonl;
  std::string measurement_node_id;
  std::optional<td::IPAddress> json_rpc_bind_address;
  bool json_rpc_readonly = false;
  struct {
    bool enable = false;
    bool disable = false;
  } validator_consensus_cleanup_flags;

  td::OptionParser p;
  p.set_description("validator or full node for TOS network");
  p.add_option('v', "verbosity", "set verbosity level", [&](td::Slice arg) {
    int v = VERBOSITY_NAME(FATAL) + (td::to_integer<int>(arg));
    SET_VERBOSITY_LEVEL(v);
  });
  p.add_option('V', "version", "shows validator-engine build information", [&]() {
    std::cout << "validator-engine build information: [ Commit: " << GitMetadata::CommitSHA1()
              << ", Date: " << GitMetadata::CommitDate() << "]\n";
    std::exit(0);
  });
  p.add_option('\0', "measurement-jsonl", "write bounded-vocabulary N6 trace events to this JSONL file",
               [&](td::Slice path) { measurement_jsonl = path.str(); });
  p.add_option('\0', "measurement-node-id", "stable node name written into N6 trace events",
               [&](td::Slice value) { measurement_node_id = value.str(); });
  p.add_option('h', "help", "prints_help", [&]() {
    // Sized for every registered option; a fixed stack buffer silently cut
    // the listing short once options were added past it.
    std::string b(1 << 17, '\0');
    td::StringBuilder sb(td::MutableSlice{b});
    sb << p;
    std::cout << sb.as_cslice().c_str();
    if (sb.is_error()) {
      std::cout << "\n(help text truncated)\n";
    }
    std::exit(2);
  });
  p.add_option('C', "global-config", "file to read global config", [&](td::Slice fname) {
    acts.push_back(
        [&x, fname = fname.str()]() { td::actor::send_closure(x, &ValidatorEngine::set_global_config, fname); });
  });
  p.add_option('c', "local-config", "file to read local config", [&](td::Slice fname) {
    acts.push_back(
        [&x, fname = fname.str()]() { td::actor::send_closure(x, &ValidatorEngine::set_local_config, fname); });
  });
  p.add_checked_option('I', "ip", "ip:port of instance", [&](td::Slice arg) {
    td::IPAddress addr;
    TRY_STATUS(addr.init_host_port(arg.str()));
    acts.push_back([&x, addr]() { td::actor::send_closure(x, &ValidatorEngine::add_ip, addr); });
    return td::Status::OK();
  });
  p.add_option('D', "db", "root for dbs", [&](td::Slice fname) {
    acts.push_back([&x, fname = fname.str()]() { td::actor::send_closure(x, &ValidatorEngine::set_db_root, fname); });
  });
  p.add_option('f', "fift-dir", "directory with fift scripts", [&](td::Slice fname) {
    acts.push_back([&x, fname = fname.str()]() { td::actor::send_closure(x, &ValidatorEngine::set_fift_dir, fname); });
  });
  p.add_option('d', "daemonize", "set SIGHUP", [&]() {
#if TD_DARWIN || TD_LINUX
    close(0);
    setsid();
#endif
    td::set_signal_handler(td::SignalType::HangUp, force_rotate_logs).ensure();
  });
  std::string session_logs_file;
  // The log file is opened after every option is parsed, so --log-rotate-mb
  // and --log-keep-files apply wherever they stand on the command line.
  std::string log_file;
  td::int64 log_rotate_mib = 10;
  td::int32 log_keep_files = 1;
  bool log_rotation_set = false;
  p.add_option('l', "logname", "log to file", [&](td::Slice fname) {
    if (session_logs_file.empty()) {
      session_logs_file = fname.str() + ".session-stats";
    }
    log_file = fname.str();
  });
  p.add_checked_option('\0', "log-rotate-mb",
                       "rotate each log file (one per thread) when it passes this many MiB, 1 to 4096 (default 10)",
                       [&](td::Slice arg) {
                         TRY_RESULT(v, td::to_integer_safe<td::int64>(arg));
                         if (v < 1 || v > 4096) {
                           return td::Status::Error("--log-rotate-mb must be between 1 and 4096");
                         }
                         log_rotate_mib = v;
                         log_rotation_set = true;
                         return td::Status::OK();
                       });
  p.add_checked_option('\0', "log-keep-files",
                       "rotated files kept per log file: <log>.old, then <log>.old.1 and so on, 1 to 1000 (default 1)",
                       [&](td::Slice arg) {
                         TRY_RESULT(v, td::to_integer_safe<td::int32>(arg));
                         if (v < 1 || v > 1000) {
                           return td::Status::Error("--log-keep-files must be between 1 and 1000");
                         }
                         log_keep_files = v;
                         log_rotation_set = true;
                         return td::Status::OK();
                       });
  p.add_checked_option('s', "state-ttl", "state will be gc'd after this time (in seconds) default=86400",
                       [&](td::Slice fname) {
                         auto v = td::to_double(fname);
                         if (v <= 0) {
                           return td::Status::Error("state-ttl should be positive");
                         }
                         acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_state_ttl, v); });
                         return td::Status::OK();
                       });
  bool work_profile_seen = false;
  p.add_checked_option('\0', "ext-message-work-profile",
                       "Explicit experimental work budget: "
                       "config-root-hex,capacity,refill-units,interval-ns,attempt-units,max-bytes,max-depth",
                       [&](td::Slice text) -> td::Status {
                         if (work_profile_seen) {
                           return td::Status::Error("ext-message-work-profile must be specified only once");
                         }
                         TRY_RESULT(profile, tos::validator::ExtMessageWorkProfile::parse(text));
                         work_profile_seen = true;
                         acts.push_back([&x, profile]() {
                           td::actor::send_closure(x, &ValidatorEngine::set_ext_message_work_profile, profile);
                         });
                         return td::Status::OK();
                       });
  p.add_checked_option('b', "block-ttl", "deprecated", [&](td::Slice fname) {
    auto v = td::to_double(fname);
    if (v <= 0) {
      return td::Status::Error("block-ttl should be positive");
    }
    acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_block_ttl, v); });
    return td::Status::OK();
  });
  p.add_checked_option(
      'A', "archive-ttl",
      "ttl for archived blocks (in seconds) default=7*86400. Note: archived blocks are gc'd after state-ttl + "
      "archive-ttl seconds",
      [&](td::Slice fname) {
        auto v = td::to_double(fname);
        if (v <= 0) {
          return td::Status::Error("archive-ttl should be positive");
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_archive_ttl, v); });
        return td::Status::OK();
      });
  p.add_checked_option('K', "key-proof-ttl", "deprecated", [&](td::Slice fname) {
    auto v = td::to_double(fname);
    if (v <= 0) {
      return td::Status::Error("key-proof-ttl should be positive");
    }
    acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_key_proof_ttl, v); });
    return td::Status::OK();
  });
  p.add_option(
      '\0', "enable-validator-consensus-cleanup",
      "delete the consensus database directory (<db>/consensus/) of each retired validator-set session once "
      "it is provably obsolete: its retirement block is an ancestor of the durable GC block, the session is "
      "obsolete on-chain, no current or next group can use it, and its database is closed. On by default; "
      "this flag states the default explicitly",
      [&]() {
        validator_consensus_cleanup_flags.enable = true;
        acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_validator_consensus_cleanup, true); });
      });
  p.add_option('\0', "disable-validator-consensus-cleanup",
               "keep retired validator consensus database directories on disk (e.g. for forensics). A validator grows "
               "without bound in this mode; retirements are still recorded and are reclaimed after a restart without "
               "this flag",
               [&]() {
                 validator_consensus_cleanup_flags.disable = true;
                 acts.push_back(
                     [&x]() { td::actor::send_closure(x, &ValidatorEngine::set_validator_consensus_cleanup, false); });
               });
  p.add_option('\0', "test-consensus-cleanup-crash-before-erase",
               "TEST-ONLY FAULT INJECTION: after a consensus directory is confirmed deleted but before its durable "
               "cleanup record is erased, exit abruptly to reproduce the mid-flight crash state. Default off; never "
               "set this on a real node.",
               [&]() {
                 acts.push_back([&x]() {
                   td::actor::send_closure(x, &ValidatorEngine::set_test_crash_cleanup_before_erase, true);
                 });
               });
  p.add_checked_option('S', "sync-before", "in initial sync download all blocks for last given seconds default=3600",
                       [&](td::Slice fname) {
                         auto v = td::to_double(fname);
                         if (v <= 0) {
                           return td::Status::Error("sync-before should be positive");
                         }
                         acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_sync_ttl, v); });
                         return td::Status::OK();
                       });
  p.add_option('T', "truncate-db", "truncate db (with specified seqno as new top masterchain block seqno)",
               [&](td::Slice fname) {
                 auto v = td::to_integer<tos::BlockSeqno>(fname);
                 acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_truncate_seqno, v); });
               });
  p.add_option('\0', "session-logs", "file for validator session stats (default: {logname}.session-stats)",
               [&](td::Slice fname) { session_logs_file = fname.str(); });
  acts.push_back([&]() { td::actor::send_closure(x, &ValidatorEngine::set_session_logs_file, session_logs_file); });
  p.add_checked_option(
      'U', "unsafe-catchain-restore", "use SLOW and DANGEROUS catchain recover method", [&](td::Slice id) {
        TRY_RESULT(seq, td::to_integer_safe<tos::CatchainSeqno>(id));
        acts.push_back([&x, seq]() { td::actor::send_closure(x, &ValidatorEngine::add_unsafe_catchain, seq); });
        return td::Status::OK();
      });
  p.add_checked_option('F', "unsafe-catchain-rotate",
                       "forceful DANGEROUS classical catchain rotation; PQ rejects a nonzero tag before group creation",
                       [&](td::Slice params) {
                         auto pos1 = params.find(':');
                         TRY_RESULT(b_seq, td::to_integer_safe<tos::BlockSeqno>(params.substr(0, pos1)));
                         params = params.substr(++pos1, params.size());
                         auto pos2 = params.find(':');
                         TRY_RESULT(cc_seq, td::to_integer_safe<tos::CatchainSeqno>(params.substr(0, pos2)));
                         params = params.substr(++pos2, params.size());
                         auto h = std::stoi(params.substr(0, params.size()).str());
                         acts.push_back([&x, b_seq, cc_seq, h]() {
                           td::actor::send_closure(x, &ValidatorEngine::add_unsafe_catchain_rotation, b_seq, cc_seq, h);
                         });
                         return td::Status::OK();
                       });
  p.add_option('M', "not-all-shards", "monitor only a necessary set of shards instead of all",
               [&]() { acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_not_all_shards); }); });
  p.add_checked_option(
      '\0', "add-shard", "add shard to monitor (same as addshard in validator console), format: 0:8000000000000000",
      [&](td::Slice arg) -> td::Status {
        std::string str = arg.str();
        int wc;
        unsigned long long shard;
        if (sscanf(str.c_str(), "%d:%016llx", &wc, &shard) != 2) {
          return td::Status::Error(PSTRING() << "invalid shard " << str);
        }
        acts.push_back([=, &x]() {
          td::actor::send_closure(x, &ValidatorEngine::add_shard_cmd, tos::ShardIdFull{wc, (tos::ShardId)shard});
        });
        return td::Status::OK();
      });
  td::uint32 threads = 7;
  p.add_checked_option('t', "threads", PSTRING() << "number of threads (default=" << threads << ")",
                       [&](td::Slice arg) {
                         td::int32 v;
                         try {
                           v = std::stoi(arg.str());
                         } catch (...) {
                           return td::Status::Error(tos::ErrorCode::error, "bad value for --threads: not a number");
                         }
                         if (v <= 0) {
                           return td::Status::Error(tos::ErrorCode::error, "bad value for --threads: should be > 0");
                         }
                         if (v > 127) {
                           LOG(WARNING) << "`--threads " << v << "` is too big, effective value will be 127";
                           v = 127;
                         }
                         threads = v;
                         return td::Status::OK();
                       });
  p.add_checked_option('u', "user", "change user", [&](td::Slice user) { return td::change_user(user.str()); });
  p.add_checked_option('\0', "shutdown-at", "stop validator at the given time (unix timestamp)", [&](td::Slice arg) {
    TRY_RESULT(at, td::to_integer_safe<td::uint32>(arg));
    acts.push_back([&x, at]() { td::actor::send_closure(x, &ValidatorEngine::schedule_shutdown, (double)at); });
    return td::Status::OK();
  });
  p.add_checked_option('\0', "celldb-compress-depth",
                       "optimize celldb by storing cells of depth X with whole subtrees (experimental, default: 0)",
                       [&](td::Slice arg) {
                         TRY_RESULT(value, td::to_integer_safe<td::uint32>(arg));
                         acts.push_back([&x, value]() {
                           td::actor::send_closure(x, &ValidatorEngine::set_celldb_compress_depth, value);
                         });
                         return td::Status::OK();
                       });
  p.add_checked_option(
      '\0', "max-archive-fd",
      PSTRING() << "limit for the number of open file descriptors in archive manager (default: "
                << tos::validator::ValidatorManagerOptions::default_max_open_archive_files()
                << "; 0 disables the limit)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<size_t>(s));
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_max_open_archive_files, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "archive-shard-retries",
      PSTRING() << "during network archive import, retry a failed shard archive download for that shard only, "
                   "up to this many times, before restarting the import from the coherent frontier (default: "
                << tos::validator::ValidatorManagerOptions::default_archive_shard_retries() << "; 0 disables; at most "
                << tos::validator::ValidatorManagerOptions::max_archive_shard_retries() << ")",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<td::uint32>(s));
        if (v > tos::validator::ValidatorManagerOptions::max_archive_shard_retries()) {
          return td::Status::Error(PSTRING() << "archive-shard-retries must be at most "
                                             << tos::validator::ValidatorManagerOptions::max_archive_shard_retries());
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_archive_shard_retries, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "archive-prefetch",
      "during network archive import, prefetch up to four archive files while applying blocks "
      "(0 off, 1 legacy, 2-4 parallel; default: 0)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<int>(s));
        if (v < 0 || v > 4) {
          return td::Status::Error("archive-prefetch must be between 0 and 4");
        }
        auto window = static_cast<td::uint32>(v);
        acts.push_back([&x, window]() { td::actor::send_closure(x, &ValidatorEngine::set_archive_prefetch, window); });
        return td::Status::OK();
      });
  p.add_option(
      '\0', "validator-isolation",
      "leave the public network while this node is a validator and every condition of `isolation-status` in the "
      "console is met; turned off at any time with `set-isolation off`",
      [&]() {
        acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_validator_isolation, true); });
      });
  p.add_option(
      '\0', "registry-allow-private",
      "count private and other reserved addresses in the validator registry as registered; "
      "for local networks only",
      [&]() {
        acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_registry_allow_private, true); });
      });
  p.add_checked_option(
      '\0', "archive-preload-period", "open archive slices for the past X second on startup (default: 0)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v < 0) {
          return td::Status::Error("sync-before should be non-negative");
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_archive_preload_period, v); });
        return td::Status::OK();
      });
  p.add_option('\0', "enable-precompiled-smc",
               "enable exectuion of precompiled contracts (experimental, disabled by default)",
               []() { block::precompiled::set_precompiled_execution_enabled(true); });
  p.add_option('\0', "disable-rocksdb-stats", "disable gathering rocksdb statistics (enabled by default)", [&]() {
    acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_disable_rocksdb_stats, true); });
  });
  p.add_option('\0', "nonfinal-ls", "enable special LS queries to non-finalized blocks", [&]() {
    acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_nonfinal_ls_queries_enabled); });
  });
  p.add_checked_option(
      '\0', "celldb-cache-size", "block cache size for RocksDb in CellDb, in bytes (default: 1G)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<td::uint64>(s));
        if (v == 0) {
          return td::Status::Error("celldb-cache-size should be positive");
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_celldb_cache_size, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "celldb-cache-min-size", "minimum CellDb RocksDb block cache size in bytes (default: 16G)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<td::uint64>(s));
        if (v == 0) {
          return td::Status::Error("celldb-cache-min-size should be positive");
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_celldb_cache_min_size, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "celldb-cell-cache-max-size", "maximum V2 Cell reader cache entries (default: 1000000)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<td::uint64>(s));
        if (v == 0) {
          return td::Status::Error("celldb-cell-cache-max-size should be positive");
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_celldb_cell_cache_max_size, v); });
        return td::Status::OK();
      });
  p.add_option('\0', "celldb-direct-io",
               "enable direct I/O mode for RocksDb in CellDb (doesn't apply when celldb cache is < 30G)", [&]() {
                 acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_celldb_direct_io, true); });
               });
  p.add_option('\0', "celldb-preload-all",
               "preload all cells from CellDb on startup (recommended to use with big enough celldb-cache-size and "
               "celldb-direct-io)",
               [&]() {
                 acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_celldb_preload_all, true); });
               });

  p.add_option(
      '\0', "celldb-in-memory",
      "store all cells in-memory, much faster but requires a lot of RAM. RocksDb is still used as persistent storage",
      [&]() { acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_celldb_in_memory, true); }); });
  p.add_option('\0', "celldb-v2", "deprecated option (enabled by default)", [&]() {});
  p.add_option(
      '\0', "celldb-disable-bloom-filter",
      "disable using bloom filter in CellDb. Enabled bloom filter reduces read latency, but increases memory usage",
      [&]() {
        acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_celldb_disable_bloom_filter, true); });
      });
  p.add_option('\0', "unsynced-liteserver", "allow liteserver queries before node is fully synced", [&]() {
    acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_unsynced_liteserver, true); });
  });
  p.add_checked_option(
      '\0', "catchain-max-block-delay", "delay before creating a new catchain block, in seconds (default: 0.4)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v < 0) {
          return td::Status::Error("catchain-max-block-delay should be non-negative");
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_catchain_max_block_delay, v); });
        return td::Status::OK();
      });
  p.add_checked_option('\0', "catchain-max-block-delay-slow",
                       "max extended catchain block delay (for too long rounds), (default: 1.0)",
                       [&](td::Slice s) -> td::Status {
                         auto v = td::to_double(s);
                         if (v < 0) {
                           return td::Status::Error("catchain-max-block-delay-slow should be non-negative");
                         }
                         acts.push_back([&x, v]() {
                           td::actor::send_closure(x, &ValidatorEngine::set_catchain_max_block_delay_slow, v);
                         });
                         return td::Status::OK();
                       });
  p.add_option('\0', "fast-state-serializer", "deprecated option (enabled by default)", [&]() {});
  p.add_option('\0', "collect-validator-telemetry",
               "store validator telemetry from fast sync overlay to a given file (json format)", [&](td::Slice s) {
                 acts.push_back([&x, s = s.str()]() {
                   td::actor::send_closure(x, &ValidatorEngine::set_validator_telemetry_filename, s);
                 });
               });
  p.add_option(
      '\0', "disable-state-serializer",
      "disable persistent state serializer (similar to set-state-serializer-enabled 0 in validator console)", [&]() {
        acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_state_serializer_disabled_flag); });
      });
  p.add_option(
      '\0', "test-state-serializer-no-delay",
      "TEST-ONLY, LOCAL NETWORKS ONLY: omit the randomized persistent-state serialization delay. "
      "Default off; refused unless the loaded chain has global id 3",
      [&]() {
        acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_test_state_serializer_no_delay); });
      });
  p.add_checked_option(
      '\0', "broadcast-speed-catchain",
      "multiplier for broadcast speed in catchain overlays (experimental, default is 3.33, which is ~1 MB/s)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v <= 0.0) {
          return td::Status::Error("broadcast-speed-catchain should be positive");
        }
        acts.push_back(
            [&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_broadcast_speed_multiplier_catchain, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "broadcast-speed-public",
      "multiplier for broadcast speed in public shard overlays (experimental, default is 3.33, which is ~1 MB/s)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v <= 0.0) {
          return td::Status::Error("broadcast-speed-public should be positive");
        }
        acts.push_back(
            [&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_broadcast_speed_multiplier_public, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "broadcast-speed-private",
      "multiplier for broadcast speed in private block overlays (experimental, default is 3.33, which is ~1 MB/s)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v <= 0.0) {
          return td::Status::Error("broadcast-speed-private should be positive");
        }
        acts.push_back(
            [&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_broadcast_speed_multiplier_private, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "broadcast-speed-fast-sync",
      "multiplier for broadcast speed in fast-sync overlays (experimental, default is 3.33, which is ~1 MB/s)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v <= 0.0) {
          return td::Status::Error("broadcast-speed-fast-sync should be positive");
        }
        acts.push_back(
            [&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_broadcast_speed_multiplier_fast_sync, v); });
        return td::Status::OK();
      });
  p.add_option(
      '\0', "permanent-celldb",
      "disable garbage collection in CellDb. This improves performance on archival nodes (once enabled, this option "
      "cannot be disabled)",
      [&]() { acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_permanent_celldb, true); }); });
  p.add_option('\0', "skip-key-sync",
               "don't select the best persistent state on initial sync, start on init_block from global config", [&]() {
                 acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_skip_key_sync, true); });
               });
  p.add_checked_option(
      '\0', "initial-sync-delay", "delay before initial sync completion (in seconds, default: 60.0)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v < 0) {
          return td::Status::Error("initial-sync-delay should be non-negative");
        }
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_initial_sync_delay, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      0, "fullnode-ratelimit-window-size", "ratelimit tracking window size (in seconds)",
      [&](td::Slice s) -> td::Status {
        auto v = td::to_double(s);
        if (v < 0) {
          return td::Status::Error("ratelimit-window-size should be non-negative");
        }
        ratelimit_options.ratelimit_window_size_ = v;
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_ratelimit_window_size, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      0, "fullnode-ratelimit-global", "ratelimit for all kind of requests (in request-cost units per window)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<size_t>(s));
        ratelimit_options.ratelimit_global_ = v;
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_ratelimit_global, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      0, "fullnode-ratelimit-heavy", "ratelimit for heavy requests (in 2 MiB request-cost units per window)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<size_t>(s));
        ratelimit_options.ratelimit_heavy_ = v;
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_ratelimit_heavy, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      0, "fullnode-ratelimit-medium", "ratelimit for medium requests (in counts per window)",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<size_t>(s));
        ratelimit_options.ratelimit_medium_ = v;
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_ratelimit_medium, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "full-node-master-trusted",
      "full-node slave ADNL id (hex) that a full-node master serves; repeatable, at most 8. The master service is "
      "allowlist-only: it serves these ids and refuses every other source, each id gets an equal share of the "
      "request budget, and a node configured as a master with none of these ids refuses to start. Read once at "
      "startup: changing the set needs a restart. A slave is recognised only while it signs in with the full-node "
      "ADNL key of that id; a slave that cannot load that key refuses to start, and a slave whose full-node ADNL id "
      "changes must be restarted to sign in with the new key",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(id, parse_adnl_id_hex(s));
        full_node_master_trusted.insert(id);
        if (full_node_master_trusted.size() > tos::validator::fullnode::FullNodeMasterLimiter::kMaxTrusted) {
          return td::Status::Error(PSLICE()
                                   << "at most " << tos::validator::fullnode::FullNodeMasterLimiter::kMaxTrusted
                                   << " --full-node-master-trusted ids are supported");
        }
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "auto-sign",
      "ADNL id (hex) to receive automatically issued shard overlay certificates, besides the relays of the "
      "validator registry",
      [&](td::Slice s) -> td::Status {
        TRY_RESULT(id, parse_adnl_id_hex(s));
        acts.push_back([&x, id]() { td::actor::send_closure(x, &ValidatorEngine::add_auto_sign_adnl, id); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "accept-certs-from",
      "accept shard overlay certificates from sender ADNL id (hex), or \"*\" for any validator issuer",
      [&](td::Slice s) -> td::Status {
        if (s == "*") {
          acts.push_back([&x]() {
            td::actor::send_closure(x, &ValidatorEngine::accept_shard_overlay_certificates_from_any_validator);
          });
          return td::Status::OK();
        }
        TRY_RESULT(id, parse_adnl_id_hex(s));
        acts.push_back(
            [&x, id]() { td::actor::send_closure(x, &ValidatorEngine::accept_shard_overlay_certificates_from, id); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "sync-shards-upto", "stop syncing shards on this masterchain seqno", [&](td::Slice s) -> td::Status {
        TRY_RESULT(v, td::to_integer_safe<tos::BlockSeqno>(s));
        acts.push_back([&x, v]() { td::actor::send_closure(x, &ValidatorEngine::set_sync_shards_upto, v); });
        return td::Status::OK();
      });
  p.add_checked_option('\0', "shard-block-retainer",
                       "adnl id for shard block retainer (hex), or \"fullnode\" for full node id",
                       [&](td::Slice arg) -> td::Status {
                         if (arg == "fullnode") {
                           acts.push_back([&x]() {
                             td::actor::send_closure(x, &ValidatorEngine::set_shard_block_retainer_adnl_id_fullnode);
                           });
                         } else {
                           td::Bits256 v;
                           if (v.from_hex(arg) != 256) {
                             return td::Status::Error("invalid adnl-id");
                           }
                           acts.push_back([&x, v]() {
                             td::actor::send_closure(x, &ValidatorEngine::set_shard_block_retainer_adnl_id,
                                                     tos::adnl::AdnlNodeIdShort{v});
                           });
                         }
                         return td::Status::OK();
                       });
  p.add_option('\0', "parallel-validation", "parallel validation over different accounts", [&]() {
    acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::set_parallel_validation, true); });
  });
  p.add_option('\0', "db-event-fifo", "path to FIFO pipe for publishing DB events", [&](td::Slice s) {
    acts.push_back([&x, s = s.str()]() { td::actor::send_closure(x, &ValidatorEngine::set_db_event_fifo_path, s); });
  });
  p.add_checked_option(
      '\0', "health-node-id", "approved node alias for loopback typed health snapshot", [&](td::Slice arg) {
        if (!tos::health::node_alias(arg.str()))
          return td::Status::Error("invalid health node alias");
        acts.push_back(
            [&x, value = arg.str()] { td::actor::send_closure(x, &ValidatorEngine::set_health_node_id, value); });
        return td::Status::OK();
      });
  p.add_option('\0', "health-native-core-v2",
               "select the bounded C04 typed native snapshot (requires health-core-metrics)", [&]() {
                 tos::health::consensus_enabled.store(true, std::memory_order_relaxed);
                 acts.push_back([&x] { td::actor::send_closure(x, &ValidatorEngine::set_health_native_v2); });
               });
  p.add_option('\0', "health-native-core-v3",
               "select bounded typed native snapshot with partial cached chain anchors (requires health-core-metrics)",
               [&]() {
                 tos::health::consensus_enabled.store(true, std::memory_order_relaxed);
                 acts.push_back([&x] { td::actor::send_closure(x, &ValidatorEngine::set_health_native_v3); });
               });
  p.add_option('\0', "health-core-metrics",
               "enable bounded consensus PQ operation metrics (requires performance acceptance)", []() {
                 tos::health::enabled.store(true, std::memory_order_relaxed);
                 td::storage_health.enabled.store(true, std::memory_order_relaxed);
               });
  p.add_checked_option(
      '\0', "health-diagnostic", "private socket path,approved edge PID,sample every N (core metrics and v2 required)",
      [&](td::Slice arg) {
        const auto value = arg.str();
        const auto first = value.find(',');
        const auto second = first == std::string::npos ? std::string::npos : value.find(',', first + 1);
        if (first == std::string::npos || second == std::string::npos ||
            value.find(',', second + 1) != std::string::npos)
          return td::Status::Error("invalid diagnostic startup mapping");
        const auto path = value.substr(0, first);
        auto pid = td::to_integer_safe<int>(value.substr(first + 1, second - first - 1));
        auto every = td::to_integer_safe<std::uint32_t>(value.substr(second + 1));
        if (path.empty() || path[0] != '/' || path.size() > 100 || pid.is_error() || every.is_error())
          return td::Status::Error("invalid diagnostic startup mapping");
        const auto peer = pid.move_as_ok();
        const auto sample = every.move_as_ok();
        if (peer <= 0 || sample == 0)
          return td::Status::Error("invalid diagnostic startup mapping");
        acts.push_back([&x, path, peer, sample] {
          td::actor::send_closure(x, &ValidatorEngine::set_health_diagnostic, path, peer, sample);
        });
        return td::Status::OK();
      });
  p.add_checked_option('\0', "exporter-address", "address to bind for HTTP metrics exporter", [&](td::Slice arg) {
    td::BufferSlice buff{arg};
    td::IPAddress addr;
    TRY_STATUS(addr.init_host_port(td::CSlice{buff.as_slice()}));
    acts.push_back([&x, addr] { td::actor::send_closure(x, &ValidatorEngine::export_metrics, addr); });
    return td::Status::OK();
  });
  p.add_checked_option(
      '\0', "json-rpc-address",
      "address to bind for the plaintext JSON-RPC HTTP server; loopback only unless --json-rpc-readonly",
      [&](td::Slice arg) {
        td::BufferSlice buff{arg};
        td::IPAddress addr;
        TRY_STATUS(addr.init_host_port(td::CSlice{buff.as_slice()}));
        json_rpc_bind_address = addr;
        acts.push_back([&x, addr] { td::actor::send_closure(x, &ValidatorEngine::serve_json_rpc, addr); });
        return td::Status::OK();
      });
  p.add_option('\0', "json-rpc-readonly", "disable write methods (sendBoc, sendQuery) on JSON-RPC server", [&]() {
    json_rpc_readonly = true;
    acts.push_back([&x] { td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_readonly, true); });
  });
  p.add_option('\0', "json-rpc-without-wallet-index",
               "deprecated no-op: wallet indexing is provided by tos-wallet-index", []() {});
  p.add_option('\0', "json-rpc-expose-consensus-status",
               "expose the read-only getNodeConsensusStatus admin method (applied/consensus block, key block, "
               "validator-set membership). Default off. The validator operator RPC listener is loopback-only.",
               [&]() {
                 acts.push_back([&x] {
                   td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_expose_consensus_status, true);
                 });
               });
  p.add_checked_option('\0', "json-rpc-cors-origin",
                       "CORS origin for the JSON-RPC server (default: unset, no CORS header is sent)",
                       [&](td::Slice arg) {
                         std::string origin{arg.data(), arg.size()};
                         acts.push_back([&x, origin] {
                           td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_cors_origin, origin);
                         });
                         return td::Status::OK();
                       });
  p.add_checked_option('\0', "json-rpc-readyz-threshold", "sync lag threshold in seconds for /readyz (default: 60)", [&](td::Slice arg) {
    TRY_RESULT(v, td::to_integer_safe<td::int32>(arg));
    acts.push_back([&x, v] { td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_readyz_threshold, v); });
    return td::Status::OK();
  });
  p.add_checked_option(
      '\0', "json-rpc-request-timeout",
      "per-request timeout in seconds for JSON-RPC liteserver queries (default: 30, 0 = no timeout)",
      [&](td::Slice arg) {
        TRY_RESULT(v, tos::json_rpc::parse_timeout_seconds(arg));
        acts.push_back([&x, v] { td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_request_timeout, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "json-rpc-response-timeout",
      "total seconds to write a JSON-RPC response to the client before the connection is closed "
      "(default: 60; must be greater than 0 and at most 86400)",
      [&](td::Slice arg) {
        TRY_RESULT(v, tos::json_rpc::parse_response_timeout_seconds(arg));
        acts.push_back([&x, v] { td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_response_timeout, v); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "json-rpc-api-key",
      "require API key for JSON-RPC access (it does not permit a non-loopback write listener)", [&](td::Slice arg) {
        std::string key{arg.data(), arg.size()};
        acts.push_back([&x, key] { td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_api_key, key); });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "json-rpc-cache-ttl", "cache TTL in seconds for read-only JSON-RPC methods (default: 0 = disabled)",
      [&](td::Slice arg) {
        TRY_RESULT(v, td::to_integer_safe<td::int32>(arg));
        if (v < 0) {
          return td::Status::Error("cache TTL must be >= 0");
        }
        acts.push_back([&x, v] { td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_cache_ttl, v); });
        return td::Status::OK();
      });
  // M-01 hardening: control whether the JSON-RPC server honours
  // X-Forwarded-For / X-Real-IP headers when attributing a request to
  // a per-IP rate-limit bucket. Default off — direct public listeners
  // bucket strictly off the real TCP peer IP, which a malicious
  // direct client cannot forge.
  p.add_option('\0', "json-rpc-trust-proxy-headers",
               "Honour X-Forwarded-For / X-Real-IP for per-IP rate-limit "
               "attribution. Only consulted when the real TCP peer is on "
               "loopback or appears in --json-rpc-trusted-proxy. Default off.",
               [&]() {
                 acts.push_back([&x] {
                   td::actor::send_closure(
                       x, &ValidatorEngine::set_json_rpc_trust_proxy_headers,
                       true);
                 });
               });
  p.add_checked_option('\0', "json-rpc-trusted-proxy",
      "Add an explicit IP (numeric textual form) to the trusted-proxy "
      "allow-list used by --json-rpc-trust-proxy-headers. Repeatable. "
      "Loopback peers are always implicit, so this flag is only needed "
      "when the reverse proxy lives on a non-loopback address.",
      [&](td::Slice arg) {
    std::string ip{arg.data(), arg.size()};
    if (ip.empty()) {
      return td::Status::Error("json-rpc-trusted-proxy must not be empty");
    }
    acts.push_back([&x, ip = std::move(ip)]() mutable {
      td::actor::send_closure(x,
                              &ValidatorEngine::add_json_rpc_trusted_proxy,
                              std::move(ip));
    });
    return td::Status::OK();
  });
  p.add_checked_option(
      '\0', "json-rpc-source-budget",
      "<ip>=<requests>: give one source its own JSON-RPC budget per 10 s window, in place of the default 600, "
      "for both the per-call and the per-HTTP-request gate. Intended for co-located consumers such as an "
      "indexer on loopback. Every other source keeps the default. The source is matched after proxy-header "
      "resolution, so with --json-rpc-trust-proxy-headers a visitor forwarded by a loopback proxy is not "
      "loopback. A proxy that forwards a request without naming its client is charged as itself, so a "
      "budget for the proxy's address covers such requests. Repeatable, at most 16 sources, 1 to 100000 "
      "requests each.",
      [&](td::Slice arg) {
        bool first = json_rpc_source_budgets.empty();
        TRY_STATUS_PREFIX(tos::add_source_budget(json_rpc_source_budgets, arg), "json-rpc-source-budget: ");
        if (first) {
          // One action, run after parsing, hands over the final map.
          acts.push_back([&x, &json_rpc_source_budgets] {
            td::actor::send_closure(x, &ValidatorEngine::set_json_rpc_source_budgets, json_rpc_source_budgets);
          });
        }
        return td::Status::OK();
      });
  p.add_option('\0', "public-rebroadcast",
               "relay fast-sync Plumtree blocks to public overlays and validated public externals to fast-sync", [&]() {
                 acts.push_back([&x]() { td::actor::send_closure(x, &ValidatorEngine::enable_public_rebroadcast); });
               });
  p.add_checked_option('\0', "public-rebroadcast-fanout", "Plumtree eager fanout for public rebroadcasts (default: 50)",
                       [&](td::Slice value) -> td::Status {
                         TRY_RESULT(fanout, td::to_integer_safe<td::uint32>(value));
                         if (fanout == 0 || fanout > 50) {
                           return td::Status::Error("public-rebroadcast-fanout must be in [1, 50]");
                         }
                         acts.push_back([&x, fanout]() {
                           td::actor::send_closure(x, &ValidatorEngine::set_public_rebroadcast_fanout, fanout);
                         });
                         return td::Status::OK();
                       });
  std::set<tos::PublicKeyHash> approved_relays;
  p.add_checked_option(
      '\0', "public-relay",
      "<adnl-id>: a relay this node's operator approves of, by its full-node ADNL id in hexadecimal. User messages "
      "from "
      "it have places of their own among those being checked, and the node notes when it was last seen in the internal "
      "overlay. Repeatable, at most 16.",
      [&](td::Slice arg) {
        TRY_STATUS_PREFIX(tos::validator::fullnode::FullNodeOptions::add_approved_relay(approved_relays, arg),
                          "public-relay: ");
        // Runs after parsing; the last one hands over the whole list.
        acts.push_back([&x, &approved_relays] {
          td::actor::send_closure(x, &ValidatorEngine::set_approved_relays, approved_relays);
        });
        return td::Status::OK();
      });
  p.add_checked_option(
      '\0', "quic-flood-control", "per-IP limit for QUIC connections (-1 to disable)", [&](td::Slice arg) {
        TRY_RESULT(l, td::to_integer_safe<int64_t>(arg));
        acts.push_back([&, l = l >= 0 ? std::optional<size_t>{l} : std::optional<size_t>{std::nullopt}] {
          td::actor::send_closure(x, &ValidatorEngine::set_quic_options,
                                  tos::quic::QuicServer::Options{.flood_control = l});
        });
        return td::Status::OK();
      });

  // H-03 / M-01 persistent-state budget overrides. These flags raise or
  // lower the four ceilings the streaming-tempfile downloader and the
  // streaming BoC importer consult on every reservation:
  //
  //   --persistent-state-download-cap=<bytes>
  //       Cumulative outstanding download budget across all in-flight
  //       persistent-state downloads. Default 16 GiB.
  //   --persistent-state-processing-cap=<bytes>
  //       Cumulative outstanding processing budget across all in-flight
  //       parses. Default 16 GiB; raised from the legacy 512 MiB so a
  //       multi-GiB catch-up state that downloads successfully also
  //       parses successfully.
  //   --persistent-state-single-file-cap=<bytes>
  //       Per-state download cap. A single peer-advertised state above
  //       this value is rejected before any reservation is taken. Default
  //       16 GiB; OnDisk catch-up streams cells directly into CellDb so
  //       file size no longer bounds parse-time RSS.
  //   --persistent-state-resident-cap=<bytes>
  //       Per-parse peak resident memory. The streaming BoC importer
  //       refuses to keep more than this many bytes resident at any
  //       point during a single parse. Default 256 MiB.
  //
  // The reservation is applied IMMEDIATELY (synchronously, before the
  // engine starts) so an engine startup with mismatched download/
  // processing caps cannot silently log a successful download that
  // will later fail to parse.
  auto parse_budget_bytes = [](td::Slice arg, td::uint64& out) -> td::Status {
    TRY_RESULT(v, td::to_integer_safe<td::uint64>(arg));
    if (v == 0) {
      return td::Status::Error("persistent-state budget must be > 0");
    }
    out = v;
    return td::Status::OK();
  };
  // Phase A: every persistent-state CLI handler propagates the Status
  // returned by configure_persistent_state_budgets. A rejected config
  // (for example, attempting to enable the not-yet-implemented Phase B
  // importer) now surfaces as a parse-options error and the node refuses
  // to start, instead of being silently swallowed by the previous
  // void-returning API.
  p.add_checked_option('\0', "persistent-state-download-cap",
                       "cumulative outstanding persistent-state download budget in bytes (default 16 GiB)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_download_bytes = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  p.add_checked_option('\0', "persistent-state-processing-cap",
                       "cumulative outstanding persistent-state processing budget in bytes (default 16 GiB)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_processing_bytes = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  // Tracks whether the operator has explicitly opted in to the configuration
  // where max_single_file_bytes > max_returned_dag_bytes_per_parse (states
  // that download successfully but fail closed at parse time). Without the
  // override flag, raising the single-file cap above the returned-DAG cap is
  // a configuration error and node startup fails fast — see the post-parse
  // sanity check below.
  bool persistent_state_oversize_ack = false;
  p.add_option('\0', "persistent-state-allow-oversize-single-file",
               "no longer required for OnDisk catch-up; Phase B handles oversize files natively. "
               "Retained as a no-op so existing operator scripts that pass it continue to start. "
               "Acknowledges that --persistent-state-single-file-cap may exceed "
               "--persistent-state-max-returned-dag-bytes-per-parse (still meaningful for the "
               "InMemory parse path)",
               [&]() { persistent_state_oversize_ack = true; });
  p.add_checked_option('\0', "persistent-state-single-file-cap",
                       "per-state download cap in bytes (default 16 GiB; OnDisk catch-up streams "
                       "cells directly into CellDb so file size no longer bounds parse-time RSS)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_single_file_bytes = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  p.add_checked_option('\0', "persistent-state-resident-cap",
                       "per-parse peak resident memory cap in bytes for the streaming BoC importer "
                       "(default 256 MiB)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_resident_bytes_per_parse = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  // H-02 short-term cap. Until the truly-streaming-into-CellDb importer
  // (returning an ExtCell hash-only root) ships, the OnDisk parse path
  // returns the full root cell DAG; resident bytes for the returned tree
  // can therefore exceed --persistent-state-resident-cap. The processing
  // reservation is charged at min(file.size, this value), and a state
  // whose file size exceeds this value is refused at parse time. Default
  // 512 MiB.
  p.add_checked_option('\0', "persistent-state-max-returned-dag-bytes-per-parse",
                       "fail-closed cap on returned root cell DAG bytes per parse (default 512 MiB)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_returned_dag_bytes_per_parse = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  // H-03 cell-count cap forwarded to vm::StreamingBocImportOptions.
  p.add_checked_option('\0', "persistent-state-max-cells-per-parse",
                       "max cell count accepted by the streaming BoC importer per parse "
                       "(default kDefaultStreamingBocMaxCells = 50,000,000)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_cells_per_parse = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  // H-03 scaffolding-bytes cap forwarded to vm::StreamingBocImportOptions.
  p.add_checked_option('\0', "persistent-state-max-scaffolding-bytes-per-parse",
                       "max O(cell_count) scaffolding bytes the streaming BoC importer is allowed "
                       "to allocate per parse (default 512 MiB)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_scaffolding_bytes_per_parse = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  // H-03 total-cell-bytes cap forwarded to vm::StreamingBocImportOptions.
  p.add_checked_option('\0', "persistent-state-max-total-cell-bytes-per-parse",
                       "max declared cell-data bytes accepted by the streaming BoC importer per parse "
                       "(default 16 GiB; bounds the streaming BoC importer's declared cells, "
                       "NOT the returned root DAG residency)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_total_cell_bytes_per_parse = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  p.add_checked_option('\0', "persistent-state-spool-per-import-cap",
                       "max temporary CellDb streaming-import spool bytes reserved per import "
                       "(default 96 GiB)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_spool_bytes_per_import = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  p.add_checked_option('\0', "persistent-state-spool-total-cap",
                       "process-wide temporary CellDb streaming-import spool budget in bytes "
                       "(default 192 GiB)",
                       [&](td::Slice arg) -> td::Status {
                         td::uint64 v = 0;
                         TRY_STATUS(parse_budget_bytes(arg, v));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.max_total_spool_bytes = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  p.add_checked_option('\0', "persistent-state-spool-reservation-ratio-percent",
                       "percentage of the source persistent-state file size reserved for import spool "
                       "plus rollback manifest (default 600)",
                       [&](td::Slice arg) -> td::Status {
                         TRY_RESULT(v, td::to_integer_safe<td::uint32>(arg));
                         auto cfg = tos::validator::fullnode::persistent_state_budget_config();
                         cfg.spool_reservation_ratio_percent = v;
                         return tos::validator::fullnode::configure_persistent_state_budgets(cfg);
                       });
  p.add_option('\0', "dht-server", "run DHT server (default: DHT in client mode)",
               [&]() { acts.push_back([&] { td::actor::send_closure(x, &ValidatorEngine::set_dht_server, true); }); });
  auto S = p.run(argc, argv);
  if (S.is_error()) {
    LOG(ERROR) << "failed to parse options: " << S.move_as_error();
    std::_Exit(2);
  }
  if (!log_file.empty()) {
    auto r_logger = td::TsFileLog::create(log_file, log_rotate_mib << 20, true, log_keep_files);
    if (r_logger.is_error()) {
      LOG(ERROR) << "cannot open log file " << log_file << ": " << r_logger.move_as_error();
      std::_Exit(2);
    }
    logger_ = r_logger.move_as_ok();
    td::log_interface = logger_.get();
    td::set_log_fatal_error_callback([](td::CSlice s) { td::set_failure_signal_message(s); });
  } else if (log_rotation_set) {
    LOG(ERROR) << "--log-rotate-mb and --log-keep-files need -l/--logname";
    std::_Exit(2);
  }
  if (validator_consensus_cleanup_flags.enable && validator_consensus_cleanup_flags.disable) {
    LOG(ERROR) << "--enable-validator-consensus-cleanup and --disable-validator-consensus-cleanup are mutually "
                  "exclusive";
    std::_Exit(2);
  }
  if (json_rpc_bind_address) {
    if (!tos::json_rpc::is_loopback_bind_address(json_rpc_bind_address.value())) {
      LOG(ERROR) << "validator JSON-RPC is private: bind loopback and use tos-rpc for public access";
      std::_Exit(2);
    }
    auto admission = tos::json_rpc::check_listen_admission(json_rpc_bind_address.value(), json_rpc_readonly);
    if (admission.is_error()) {
      LOG(ERROR) << admission.message();
      std::_Exit(2);
    }
  }
  auto ratelimits_ok = tos::validator::fullnode::FullNode::check_rate_limits(ratelimit_options);
  if (ratelimits_ok.is_error()) {
    LOG(ERROR) << "full-node rate limits would refuse a mandatory request from every peer: " << ratelimits_ok;
    std::_Exit(2);
  }
  if (!full_node_master_trusted.empty()) {
    acts.push_back([&x, ids = full_node_master_trusted]() mutable {
      td::actor::send_closure(x, &ValidatorEngine::set_full_node_master_trusted, std::move(ids));
    });
  }
  if (!measurement_jsonl.empty() || !measurement_node_id.empty()) {
    if (measurement_jsonl.empty() || measurement_node_id.empty()) {
      LOG(ERROR) << "--measurement-jsonl and --measurement-node-id must be supplied together";
      std::_Exit(2);
    }
    tos::validator::measurement::install_sink(
        tos::validator::measurement::create_jsonl_file_sink(measurement_jsonl, measurement_node_id).move_as_ok());
  }

  const char *sync_stderr = std::getenv("TOS_SYNCHRONOUS_STDERR");
  if (!logger_ && (sync_stderr == nullptr || td::Slice(sync_stderr) != "1")) {
    validator_stderr.emplace(STDERR_FILENO);
    td::log_interface = &*validator_stderr;
  }

  // H-03 startup invariant: log the effective persistent-state budget
  // configuration so an operator can verify the running ceilings (and
  // CI can grep the line). The streaming importer is on by default
  // post-H-03 and has no kill switch (the legacy slice-based path is
  // retained only for the corruption-rejection helper).
  {
    auto cfg = tos::validator::fullnode::persistent_state_budget_config();
    auto fmt_bytes = [](td::uint64 b) -> std::string {
      constexpr td::uint64 kKiB = 1024;
      constexpr td::uint64 kMiB = kKiB * 1024;
      constexpr td::uint64 kGiB = kMiB * 1024;
      char buf[64];
      if (b >= kGiB && b % kGiB == 0) {
        std::snprintf(buf, sizeof(buf), "%lluGiB", static_cast<unsigned long long>(b / kGiB));
      } else if (b >= kMiB && b % kMiB == 0) {
        std::snprintf(buf, sizeof(buf), "%lluMiB", static_cast<unsigned long long>(b / kMiB));
      } else if (b >= kKiB && b % kKiB == 0) {
        std::snprintf(buf, sizeof(buf), "%lluKiB", static_cast<unsigned long long>(b / kKiB));
      } else {
        std::snprintf(buf, sizeof(buf), "%lluB", static_cast<unsigned long long>(b));
      }
      return std::string{buf};
    };
    LOG(WARNING) << "persistent-state: download_cap=" << fmt_bytes(cfg.max_download_bytes)
                 << " processing_cap=" << fmt_bytes(cfg.max_processing_bytes)
                 << " single_file_cap=" << fmt_bytes(cfg.max_single_file_bytes)
                 << " resident_per_parse=" << fmt_bytes(cfg.max_resident_bytes_per_parse)
                 << " returned_dag_per_parse=" << fmt_bytes(cfg.max_returned_dag_bytes_per_parse)
                 << " max_cells_per_parse=" << cfg.max_cells_per_parse
                 << " scaffolding_per_parse=" << fmt_bytes(cfg.max_scaffolding_bytes_per_parse)
                 << " total_cell_bytes_per_parse=" << fmt_bytes(cfg.max_total_cell_bytes_per_parse)
                 << " spool_per_import=" << fmt_bytes(cfg.max_spool_bytes_per_import)
                 << " spool_total=" << fmt_bytes(cfg.max_total_spool_bytes)
                 << " spool_reservation_ratio_percent=" << cfg.spool_reservation_ratio_percent
                 << " true_cell_db_streaming_import="
                 << (cfg.enable_true_cell_db_streaming_import ? "on" : "off")
                 << " streaming_importer=on";
    if (cfg.max_processing_bytes < cfg.max_download_bytes) {
      LOG(WARNING) << "persistent-state: processing_cap < download_cap; states larger than processing_cap "
                      "will download but fail to import";
    }
    // Post-Phase-B: the OnDisk catch-up path streams cells directly into
    // CellDb and returns a hash-only ExtCell root, so a single state file
    // size larger than max_returned_dag_bytes_per_parse no longer implies a
    // parse-time OOM. The InMemory parse path remains bounded by
    // max_returned_dag_bytes_per_parse (it still returns a full DataCell DAG),
    // but max_single_file_bytes only constrains the OnDisk envelope. The
    // previous Phase A fail-fast rejection is therefore relaxed to an
    // informational log so operators with legacy --persistent-state-single-
    // file-cap settings continue to start cleanly.
    if (cfg.max_single_file_bytes > cfg.max_returned_dag_bytes_per_parse) {
      LOG(INFO) << "persistent-state: max_single_file_bytes "
                << fmt_bytes(cfg.max_single_file_bytes)
                << " > max_returned_dag_bytes_per_parse "
                << fmt_bytes(cfg.max_returned_dag_bytes_per_parse)
                << "; OnDisk catch-up streams cells into CellDb (hash-only root) so file size "
                   "no longer bounds parse-time RSS. InMemory catch-up is still bounded by "
                   "max_returned_dag_bytes_per_parse.";
      if (persistent_state_oversize_ack) {
        LOG(INFO) << "persistent-state: --persistent-state-allow-oversize-single-file "
                     "acknowledged (no longer required after Phase B).";
      }
    }
  }

  td::set_runtime_signal_handler(1, need_stats).ensure();
  td::set_runtime_signal_handler(2, need_scheduler_status).ensure();

  td::actor::set_debug(true);
  td::actor::Scheduler scheduler({threads});

  scheduler.run_in_context([&] {
    vm::init_vm().ensure();
    x = td::actor::create_actor<ValidatorEngine>("validator-engine");
    for (auto &act : acts) {
      act();
    }
    acts.clear();
    td::actor::send_closure(x, &ValidatorEngine::run);
  });
  while (scheduler.run(1)) {
    if (need_stats_flag.exchange(false)) {
      dump_stats();
    }
    if (need_scheduler_status_flag.exchange(false)) {
      LOG(ERROR) << "DUMPING SCHEDULER STATISTICS";
      td::StringBuilder sb;
      scheduler.get_debug().dump(sb);
      LOG(ERROR) << "GOT SCHEDULER STATISTICS\n" << sb.as_cslice();
    }
    if (rotate_logs_flags.exchange(false)) {
      if (td::log_interface) {
        td::log_interface->rotate();
      }
    }
  }

  return 0;
}
