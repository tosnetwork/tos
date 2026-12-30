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
#include "adnl/adnl-peer-table.h"
#include "block/validator-session-members.h"
#include "common/checksum.h"
#include "common/delay.h"
#include "common/global-version.h"
#include "crypto/pq/pq-launch-limits.h"
#include "impl/out-msg-queue-proof.hpp"
#include "td/actor/MultiPromise.h"
#include "td/actor/coro_utils.h"
#include "td/utils/Random.h"
#include "td/utils/port/FileFd.h"
#include "td/utils/port/Stat.h"
#include "td/utils/port/path.h"
#include "tos/tos-io.hpp"
#include "tos/tos-tl.hpp"

#include "full-node.h"
#include "full-node.hpp"
#include "git.h"

namespace tos {

namespace validator {

namespace fullnode {

static const double INACTIVE_SHARD_TTL = (double)overlay::Overlays::overlay_peer_ttl() + 60.0;

namespace {

// Runs a download with the route of an own overlay. If the overlay is gone, or
// nobody in it answers any more, the promise gets an error.
template <class T, class F>
void download_in(td::actor::ActorId<FullNodeFastSyncOverlay> overlay, td::Promise<T> promise, F run) {
  td::actor::send_closure(overlay, &FullNodeFastSyncOverlay::with_route,
                          td::PromiseCreator::lambda([promise = std::move(promise),
                                                      run = std::move(run)](td::Result<DownloadRoute *> R) mutable {
                            TRY_RESULT_PROMISE(promise, route, std::move(R));
                            run(*route, std::move(promise));
                          }));
}

// Of the time of a download in two networks, what the first one gets.
td::Timestamp first_part_of(td::Timestamp timeout) {
  const double left = timeout.in();
  return timeout && left > 0 ? td::Timestamp::in(left / 2) : timeout;
}

// An answer that is no error and still says that the peer has nothing. The empty answers for blocks and proofs are
// errors already when they arrive here.
template <class T>
bool brings_nothing(const T &) {
  return false;
}
bool brings_nothing(const std::vector<BlockIdExt> &next_key_blocks) {
  return next_key_blocks.empty();
}

// A small download. With both networks at hand the own overlay is asked first, and the public one in the same
// request if that brings nothing. With one of them it has all of the time. If a member has nothing and the public side
// fails, the answer of the member stands, so that a dead public side does not turn it into a failure.
template <class T, class F>
void download_small(td::actor::ActorId<FullNodeFastSyncOverlay> own, td::actor::ActorId<FullNodeShard> shard,
                    td::Timestamp timeout, td::Promise<T> promise, F in_own,
                    std::function<void(td::actor::ActorId<FullNodeShard>, td::Promise<T>)> in_public) {
  if (own.empty()) {
    if (shard.empty()) {
      VLOG(FULL_NODE_WARNING) << "dropping download query to unknown shard";
      promise.set_error(td::Status::Error(ErrorCode::notready, "shard not ready"));
    } else {
      in_public(shard, std::move(promise));
    }
    return;
  }
  if (!shard.empty()) {
    timeout = first_part_of(timeout);
    promise = [shard, in_public = std::move(in_public), promise = std::move(promise)](td::Result<T> R) mutable {
      if (R.is_error()) {
        in_public(shard, std::move(promise));
      } else if (brings_nothing(R.ok())) {
        in_public(shard, [nothing = R.move_as_ok(), promise = std::move(promise)](td::Result<T> R) mutable {
          promise.set_result(R.is_ok() ? std::move(R) : td::Result<T>{std::move(nothing)});
        });
      } else {
        promise.set_result(std::move(R));
      }
    };
  }
  download_in(own, std::move(promise), [in_own = std::move(in_own), timeout](DownloadRoute &route, auto promise) {
    in_own(route, timeout, std::move(promise));
  });
}

}  // namespace

void FullNodeImpl::update_validator_transport_authority() {
  sign_cert_by_ = select_validator_transport_signer(validator_transport_roots_, local_validator_adnl_ids_);
  for (auto &shard : shards_) {
    if (!shard.second.actor.empty()) {
      td::actor::send_closure(shard.second.actor, &FullNodeShard::update_validators, validator_transport_roots_,
                              sign_cert_by_);
    }
  }
}

void FullNodeImpl::add_validator_adnl_id(adnl::AdnlNodeIdShort id) {
  if (!add_validator_adnl_reference(local_validator_adnl_ids_, id)) {
    return;
  }
  fast_sync_overlays_.set_local_ids(local_adnl_ids());
  update_validator_transport_authority();
  update_private_overlays();
  update_build_record_eligibility();
}

void FullNodeImpl::del_validator_adnl_id(adnl::AdnlNodeIdShort id) {
  if (!del_validator_adnl_reference(local_validator_adnl_ids_, id)) {
    return;
  }
  fast_sync_overlays_.set_local_ids(local_adnl_ids());
  update_validator_transport_authority();
  update_private_overlays();
  update_validator_telemetry_collector();
  update_build_record_eligibility();
}

void FullNodeImpl::set_local_build_record_seats(std::vector<nodeinfo::MemberPair> seats) {
  local_build_record_seats_ = std::move(seats);
  update_build_record_eligibility();
}

// A record is sent for a local seat only while three things hold together:
// the engine verified the seat as this node's, the seat is one of the current
// or the next set as this node last read them, and the node has the seat's
// transport key registered. Each of the three may change on its own, so the
// pairs are listed again whenever one does, and again before every send.
void FullNodeImpl::list_build_record_pairs() {
  build_record_sender_.set_eligibility(
      nodeinfo::eligible_pairs(local_build_record_seats_, build_records_.cache(),
                               [this](const td::Bits256 &adnl_id) {
                                 return local_validator_adnl_ids_.contains(adnl::AdnlNodeIdShort{adnl_id});
                               }),
      build_record_clock_.monotonic());
}

void FullNodeImpl::update_build_record_eligibility() {
  list_build_record_pairs();
  build_record_send_tick();
}

void FullNodeImpl::sync_build_record_question() {
  if (build_record_sender_.question_in_flight() && build_record_question_.expired()) {
    build_record_sender_.question_done();
  }
}

void FullNodeImpl::build_record_send_tick() {
  sync_build_record_question();
  if (auto token = build_record_sender_.poll(build_record_clock_.monotonic()); token.has_value()) {
    // The promise owns this object and nothing else does. It travels with
    // the promise through the shard and the overlay manager to the overlay,
    // and is gone when the last of them has answered or dropped it.
    auto question = std::make_shared<td::Unit>();
    build_record_question_ = question;
    auto it = shards_.find(ShardIdFull{masterchainId});
    if (it == shards_.end() || it->second.actor.empty()) {
      got_build_record_neighbours(
          *token, td::Result<BuildRecordNeighbours>{td::Status::Error(ErrorCode::notready, "no masterchain shard")},
          std::move(question));
      return;
    }
    td::actor::send_closure(
        it->second.actor, &FullNodeShard::get_build_record_neighbours,
        td::PromiseCreator::lambda([SelfId = actor_id(this), token = *token,
                                    question = std::move(question)](td::Result<BuildRecordNeighbours> R) mutable {
          td::actor::send_closure(SelfId, &FullNodeImpl::got_build_record_neighbours, token, std::move(R),
                                  std::move(question));
        }));
  }
  arm_build_record_timer();
}

void FullNodeImpl::got_build_record_neighbours(td::uint64 token, td::Result<BuildRecordNeighbours> answer,
                                               std::shared_ptr<void> question) {
  // The promise has completed, in time or not: its question is done.
  question.reset();
  sync_build_record_question();
  // Listed again at the moment of sending.
  list_build_record_pairs();
  td::Result<td::uint32> neighbours = td::Status::Error(ErrorCode::notready, "no neighbour count");
  td::uint64 overlay_generation = 0;
  if (answer.is_error()) {
    neighbours = answer.move_as_error();
  } else {
    overlay_generation = answer.ok().overlay_generation;
    neighbours = answer.ok().count;
  }
  // Without the shard there is nobody to hand a record to, and none is made.
  auto it = shards_.find(ShardIdFull{masterchainId});
  const bool has_shard = it != shards_.end() && !it->second.actor.empty();
  if (!has_shard && neighbours.is_ok()) {
    neighbours = td::Status::Error(ErrorCode::notready, "no masterchain shard");
  }
  auto records = build_record_sender_.answer(token, std::move(neighbours), build_record_clock_.monotonic(),
                                             build_record_clock_.system());
  // The records go to the shard for its overlay and nowhere else, with the
  // generation of the overlay that was counted: the shard sends them through
  // that overlay or not at all. The node's cache gets its own record when
  // the overlay delivers it, as it gets any other.
  for (auto &record : records) {
    td::actor::send_closure(it->second.actor, &FullNodeShard::send_build_record, overlay_generation,
                            PublicKeyHash{record.pair.adnl_id}, td::BufferSlice(record.payload));
  }
  arm_build_record_timer();
}

void FullNodeImpl::arm_build_record_timer() {
  const double in = build_record_sender_.next_wakeup() - build_record_clock_.monotonic();
  build_record_wakeup_at_ = td::Timestamp::in(in > 0 ? in : 0);
  arm_alarm();
}

void FullNodeImpl::alarm() {
  if (sync_completed_at_ && sync_completed_at_.is_in_past()) {
    if (sync_promise_) {
      sync_promise_.set_value(td::Unit());
    }
    sync_completed_at_ = td::Timestamp::never();
  }
  if (build_record_wakeup_at_ && build_record_wakeup_at_.is_in_past()) {
    build_record_wakeup_at_ = td::Timestamp::never();
    build_record_send_tick();
  }
  if (isolation_tick_at_ && isolation_tick_at_.is_in_past()) {
    isolation_tick();
  }
  arm_alarm();
}

void FullNodeImpl::arm_alarm() {
  alarm_timestamp() = build_record_wakeup_at_;
  alarm_timestamp().relax(sync_completed_at_);
  alarm_timestamp().relax(isolation_tick_at_);
}

void FullNodeImpl::add_collator_adnl_id(adnl::AdnlNodeIdShort id) {
  ++local_collator_nodes_[id];
  fast_sync_overlays_.set_local_ids(local_adnl_ids());
}

void FullNodeImpl::del_collator_adnl_id(adnl::AdnlNodeIdShort id) {
  if (--local_collator_nodes_[id] == 0) {
    local_collator_nodes_.erase(id);
  }
  fast_sync_overlays_.set_local_ids(local_adnl_ids());
}

void FullNodeImpl::sign_shard_overlay_certificate(ShardIdFull shard_id, PublicKeyHash signed_key, td::uint32 expiry_at,
                                                  td::uint32 max_size, td::Promise<td::BufferSlice> promise) {
  if (!shards_.contains(shard_id)) {
    promise.set_error(td::Status::Error(ErrorCode::error, "shard not found"));
    return;
  }
  if (sign_cert_by_.is_zero()) {
    promise.set_error(td::Status::Error("Node has no key with signing authority"));
    return;
  }

  auto id = create_hash_tl_object<tos_api::tosNode_shardPublicOverlayId>(shard_id.workchain, shard_id.shard,
                                                                         zero_state_file_hash_);
  td::BufferSlice id_data{32};
  id_data.as_slice().copy_from(as_slice(id));
  auto overlay_id = overlay::OverlayIdFull{std::move(id_data)}.compute_short_id();
  tos::overlay::Certificate cert{sign_cert_by_, static_cast<td::int32>(expiry_at), max_size,
                                 overlay::CertificateFlags::Trusted | overlay::CertificateFlags::AllowFec,
                                 td::BufferSlice{}};
  auto to_sign = cert.to_sign(overlay_id, signed_key);
  td::actor::send_closure(
      keyring_, &tos::keyring::Keyring::sign_add_get_public_key, sign_cert_by_, std::move(to_sign),
      [expiry_at, max_size,
       promise = std::move(promise)](td::Result<std::pair<td::BufferSlice, PublicKey>> result) mutable {
        if (result.is_error()) {
          promise.set_error(result.move_as_error_prefix("failed to create certificate: failed to sign: "));
          return;
        }
        auto [signature, public_key] = result.move_as_ok();
        promise.set_value(create_serialize_tl_object<tos_api::overlay_certificate>(
            public_key.tl(), static_cast<td::int32>(expiry_at), max_size, std::move(signature)));
      });
}

void FullNodeImpl::import_shard_overlay_certificate(ShardIdFull shard_id, PublicKeyHash signed_key,
                                                    std::shared_ptr<tos::overlay::Certificate> cert,
                                                    td::Promise<td::Unit> promise) {
  auto it = shards_.find(shard_id);
  if (it == shards_.end() || it->second.actor.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::error, "shard not found"));
    return;
  }
  td::actor::send_closure(it->second.actor, &FullNodeShard::import_overlay_certificate, signed_key, cert,
                          std::move(promise));
}

void FullNodeImpl::update_adnl_id(adnl::AdnlNodeIdShort adnl_id, td::Promise<td::Unit> promise) {
  adnl_id_ = adnl_id;
  fast_sync_overlays_.set_local_ids(local_adnl_ids());

  td::MultiPromise mp;
  auto ig = mp.init_guard();
  ig.add_promise(std::move(promise));

  for (auto &s : shards_) {
    if (!s.second.actor.empty()) {
      td::actor::send_closure(s.second.actor, &FullNodeShard::update_adnl_id, adnl_id, ig.get_promise());
    }
  }

  for (auto &p : custom_overlays_) {
    update_custom_overlay(p.second);
  }
  update_quic_endpoints();
}

void FullNodeImpl::set_config(FullNodeConfig config) {
  opts_.config_ = config;
  for (auto &s : shards_) {
    if (!s.second.actor.empty()) {
      td::actor::send_closure(s.second.actor, &FullNodeShard::set_config, config);
    }
  }
  for (auto &overlay : custom_overlays_) {
    for (auto &actor : overlay.second.actors_) {
      td::actor::send_closure(actor.second, &FullNodeCustomOverlay::set_config, config);
    }
  }
}

void FullNodeImpl::add_custom_overlay(CustomOverlayParams params, td::Promise<td::Unit> promise) {
  if (params.nodes_.empty()) {
    promise.set_error(td::Status::Error("list of nodes is empty"));
    return;
  }
  std::string name = params.name_;
  if (custom_overlays_.count(name)) {
    promise.set_error(td::Status::Error(PSTRING() << "duplicate custom overlay name \"" << name << "\""));
    return;
  }
  // Connections are shared by all networks, so a peer has one address in all of them.
  auto endpoints = configured_quic_endpoints();
  for (const auto &[id, address] : params.quic_endpoints_) {
    if (auto [it, inserted] = endpoints.emplace(id, address); !inserted && it->second != address) {
      promise.set_error(td::Status::Error(PSTRING() << "another custom overlay states the QUIC address " << it->second
                                                    << " for " << id << ", not " << address));
      return;
    }
  }
  if (endpoints.size() > adnl::QuicEndpointTable::MAX_CUSTOM_ENTRIES) {
    promise.set_error(td::Status::Error(PSTRING()
                                        << "custom overlays state QUIC addresses for " << endpoints.size()
                                        << " nodes, more than " << adnl::QuicEndpointTable::MAX_CUSTOM_ENTRIES));
    return;
  }
  VLOG(FULL_NODE_WARNING) << "Adding custom overlay \"" << name << "\", " << params.nodes_.size() << " nodes";
  auto &p = custom_overlays_[name];
  p.params_ = std::move(params);
  update_custom_overlay(p);
  update_quic_endpoints();
  promise.set_result(td::Unit());
}

void FullNodeImpl::del_custom_overlay(std::string name, td::Promise<td::Unit> promise) {
  auto it = custom_overlays_.find(name);
  if (it == custom_overlays_.end()) {
    promise.set_error(td::Status::Error(PSTRING() << "no such overlay \"" << name << "\""));
    return;
  }
  custom_overlays_.erase(it);
  update_quic_endpoints();
  promise.set_result(td::Unit());
}

void FullNodeImpl::initial_read_complete(BlockHandle top_handle) {
  CHECK(!handle_);
  handle_ = std::move(top_handle);
  // Without a value the promise was dropped together with this actor.
  sync_promise_ = [SelfId = actor_id(this)](td::Result<td::Unit> R) {
    if (R.is_ok()) {
      td::actor::send_closure(SelfId, &FullNodeImpl::sync_completed);
    }
  };
  get_next_blocks_loop().start().detach_ensure("get_next_blocks_loop");

  sync_completed_at_ = td::Timestamp::in(opts_.initial_sync_delay_);
  alarm_timestamp().relax(sync_completed_at_);
}

td::actor::Task<> FullNodeImpl::get_next_blocks_loop() {
  CHECK(handle_);
  td::uint32 attempt = 0;
  while (true) {
    ++attempt;
    auto [task, promise] = td::actor::StartedTask<BlockHandle>::make_bridge();
    auto shard = get_public_shard(ShardIdFull{masterchainId});
    download_small<BlockHandle>(
        choose_own_overlay_for_small(ShardIdFull{masterchainId}, shard.empty()), shard, td::Timestamp::never(),
        std::move(promise),
        [handle = handle_](DownloadRoute &route, td::Timestamp, auto promise) {
          route.download_next_blocks(handle, std::move(promise));
        },
        [handle = handle_](auto shard, auto promise) {
          td::actor::send_closure(shard, &FullNodeShard::download_next_blocks, handle, std::move(promise));
        });
    auto R = co_await std::move(task).wrap();
    if (R.is_error()) {
      auto S = R.move_as_error();
      if (S.code() != ErrorCode::notready && S.code() != ErrorCode::timeout) {
        VLOG(FULL_NODE_WARNING) << "failed to download next block after " << handle_->id() << ": " << S;
      } else {
        if ((attempt % 128) == 0) {
          VLOG(FULL_NODE_INFO) << "failed to download next block after " << handle_->id() << ": " << S;
        } else {
          VLOG(FULL_NODE_DEBUG) << "failed to download next block after " << handle_->id() << ": " << S;
        }
      }
      co_await td::actor::coro_sleep(td::Timestamp::in(0.1));
      continue;
    }
    attempt = 0;
    handle_ = R.move_as_ok();
    if (sync_promise_) {
      if (handle_->unix_time() > td::Clocks::system() - 300) {
        sync_promise_.set_value(td::Unit());
      } else {
        sync_completed_at_ = td::Timestamp::in(opts_.initial_sync_delay_);
        alarm_timestamp().relax(sync_completed_at_);
      }
    }
  }
}

void FullNodeImpl::on_new_masterchain_block(td::Ref<MasterchainState> state, std::set<ShardIdFull> shards_to_monitor) {
  CHECK(shards_to_monitor.count(ShardIdFull(masterchainId)));
  auto registry = state->get_validator_registry_address();
  has_validator_registry_ = registry.is_ok() && registry.ok();
  shard_times_.clear();
  for (const auto &info : state->get_shards()) {
    shard_times_[info->shard()] = info->created_at();
  }
  auto config = state->get_config_holder();
  current_set_until_ = config.is_ok() ? config.ok()->get_validator_set_start_stop(0).second : 0;
  ask_registry();
  bool join_all_overlays = !sign_cert_by_.is_zero();
  std::set<ShardIdFull> all_shards;
  std::set<ShardIdFull> new_active;
  all_shards.insert(ShardIdFull(masterchainId));
  std::set<WorkchainId> workchains;
  wc_monitor_min_split_ = state->monitor_min_split_depth(basechainId);
  auto cut_shard = [&](ShardIdFull shard) -> ShardIdFull {
    return wc_monitor_min_split_ < shard.pfx_len() ? shard_prefix(shard, wc_monitor_min_split_) : shard;
  };
  for (auto &info : state->get_shards()) {
    workchains.insert(info->shard().workchain);
    ShardIdFull shard = cut_shard(info->shard());
    while (true) {
      all_shards.insert(shard);
      if (shard.pfx_len() == 0) {
        break;
      }
      shard = shard_parent(shard);
    }
  }
  for (const auto &[wc, winfo] : state->get_workchain_list()) {
    if (!workchains.contains(wc) && winfo->active && winfo->enabled_since <= state->get_unix_time()) {
      all_shards.insert(ShardIdFull(wc));
    }
  }
  for (ShardIdFull shard : shards_to_monitor) {
    shard = cut_shard(shard);
    while (true) {
      new_active.insert(shard);
      if (shard.pfx_len() == 0) {
        break;
      }
      shard = shard_parent(shard);
    }
  }

  for (auto it = shards_.begin(); it != shards_.end();) {
    if (all_shards.contains(it->first)) {
      ++it;
    } else {
      if (!it->second.local_id.is_zero()) {
        // The per-overlay broadcast identity is a temporary keyring entry;
        // drop it with the shard so topology churn cannot grow the keyring.
        td::actor::send_closure(keyring_, &tos::keyring::Keyring::del_key, it->second.local_id,
                                [](td::Result<td::Unit>) {});
      }
      it = shards_.erase(it);
    }
  }
  for (ShardIdFull shard : all_shards) {
    bool active = new_active.contains(shard);
    bool overlay_exists = !shards_[shard].actor.empty();
    // While the node has left, only the flags change: they tell it what to join.
    if (active || join_all_overlays || overlay_exists || public_overlays_left_) {
      const bool enable_plumtree_broadcast = true;
      update_shard_actor(shard, active, enable_plumtree_broadcast);
    }
  }

  for (auto &[_, shard_info] : shards_) {
    if (!shard_info.active && shard_info.delete_at && shard_info.delete_at.is_in_past() && !join_all_overlays) {
      shard_info.actor = {};
      shard_info.delete_at = td::Timestamp::never();
    }
  }

  std::set<ShardIdFull> monitoring_shards;
  for (ShardIdFull shard : shards_to_monitor) {
    monitoring_shards.insert(cut_shard(shard));
  }
  fast_sync_overlays_.update_overlays(state, local_adnl_ids(), std::move(monitoring_shards), zero_state_file_hash_,
                                      opts_.fast_sync_broadcast_speed_multiplier_, keyring_, adnl_, overlays_,
                                      validator_manager_, actor_id(this), internal_limiter_, refusal_answers_,
                                      opts_.archive_budget);
  std::erase_if(relays_seen_at_, [&](const auto &seen) {
    return !fast_sync_overlays_.relays().contains(adnl::AdnlNodeIdShort{seen.first});
  });
  update_validator_telemetry_collector();
}

std::set<adnl::AdnlNodeIdShort> FullNodeImpl::local_adnl_ids() const {
  std::set<adnl::AdnlNodeIdShort> ids{adnl_id_};
  for (const auto &[id, _] : local_collator_nodes_) {
    ids.insert(id);
  }
  for (const auto &[id, _] : local_validator_adnl_ids_) {
    ids.insert(id);
  }
  return ids;
}

void FullNodeImpl::update_shard_actor(ShardIdFull shard, bool active, bool enable_plumtree_broadcast) {
  ShardInfo &info = shards_[shard];
  if (public_overlays_left_) {
    // No actor and no overlay.
  } else if (info.actor.empty()) {
    if (info.local_id.is_zero()) {
      auto private_key = tos::PrivateKey{tos::privkeys::Ed25519::random()};
      info.local_id = private_key.compute_short_id();
      td::actor::send_closure(keyring_, &tos::keyring::Keyring::add_key, std::move(private_key), true,
                              [](td::Result<>) {});
    }
    info.actor =
        FullNodeShard::create(shard, info.local_id, adnl_id_, zero_state_file_hash_, opts_, public_limiter_,
                              refusal_answers_, keyring_, adnl_, overlays_, validator_manager_, client_, actor_id(this),
                              active, enable_plumtree_broadcast, build_record_budget_, ++last_shard_actor_number_);
    shard_actors_.insert(last_shard_actor_number_);
    if (!validator_transport_roots_.empty()) {
      td::actor::send_closure(info.actor, &FullNodeShard::update_validators, validator_transport_roots_, sign_cert_by_);
    }
  } else if (info.active != active || info.enable_plumtree_broadcast != enable_plumtree_broadcast) {
    td::actor::send_closure(info.actor, &FullNodeShard::set_params, active, enable_plumtree_broadcast);
  }
  info.active = active;
  info.enable_plumtree_broadcast = enable_plumtree_broadcast;
  info.delete_at = active ? td::Timestamp::never() : td::Timestamp::in(INACTIVE_SHARD_TTL);
}

void FullNodeImpl::sync_completed() {
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::sync_complete, [](td::Result<>) {});
}

void FullNodeImpl::send_ihr_message(AccountIdPrefixFull dst, td::BufferSlice data) {
  auto shard = get_shard(dst);
  if (shard.empty()) {
    VLOG(FULL_NODE_WARNING) << "dropping OUT ihr message to unknown shard";
    return;
  }
  td::actor::send_closure(shard, &FullNodeShard::send_ihr_message, std::move(data));
}

void FullNodeImpl::relay_external_message_to_fast_sync(ShardIdFull shard, td::BufferSlice data) {
  if ((!opts_.public_rebroadcast_enabled_ && !public_overlays_left_) ||
      opts_.config_.ext_messages_broadcast_disabled_) {
    return;
  }
  send_external_message_to_fast_sync(shard, std::move(data));
}

void FullNodeImpl::send_external_message_to_fast_sync(ShardIdFull shard, td::BufferSlice data) {
  // Every member may send user messages. Blocks and finality are sent by
  // validators only.
  auto target = fast_sync_overlays_.choose_overlay(shard, /*require_validator=*/false).first;
  if (target.empty()) {
    external_message_stats_.refuse(ExternalMessageStats::Refusal::NoInternalOverlay);
    return;
  }
  td::actor::send_closure(target, &FullNodeFastSyncOverlay::send_external_message, std::move(data));
}

void FullNodeImpl::internal_overlay_not_ready() {
  external_message_stats_.refuse(ExternalMessageStats::Refusal::NoInternalOverlay);
}

void FullNodeImpl::internal_message_not_admitted() {
  ++external_message_stats_.not_admitted;
}

void FullNodeImpl::internal_member_seen(PublicKeyHash member) {
  if (fast_sync_overlays_.relays().contains(adnl::AdnlNodeIdShort{member})) {
    relays_seen_at_[member] = td::Time::now();
  }
}

std::map<PublicKeyHash, std::optional<double>> FullNodeImpl::relay_status() const {
  std::map<PublicKeyHash, std::optional<double>> status;
  for (const auto &id : fast_sync_overlays_.relays()) {
    const auto relay = id.pubkey_hash();
    auto it = relays_seen_at_.find(relay);
    status[relay] = it == relays_seen_at_.end() ? std::nullopt : std::optional<double>{td::Time::now() - it->second};
  }
  return status;
}

ExternalMessageDedup::Sender FullNodeImpl::external_message_sender(PublicKeyHash src) const {
  if (fast_sync_overlays_.is_validator(src)) {
    return ExternalMessageDedup::Sender::Validator;
  }
  return fast_sync_overlays_.relays().contains(adnl::AdnlNodeIdShort{src}) ? ExternalMessageDedup::Sender::ApprovedRelay
                                                                           : ExternalMessageDedup::Sender::Other;
}

void FullNodeImpl::receive_fast_sync_external(PublicKeyHash src, td::BufferSlice data) {
  // The overlay delivers what has just passed the check below. That is not
  // another message.
  if (external_message_sender(src) != ExternalMessageDedup::Sender::Validator &&
      external_messages_.has_passed(td::sha256_bits256(data.as_slice()), td::Time::now())) {
    return;
  }
  admit_external_message(src, std::move(data), [](td::Result<td::Unit>) {});
}

void FullNodeImpl::check_fast_sync_broadcast(PublicKeyHash src, td::BufferSlice broadcast,
                                             td::Promise<td::Unit> promise) {
  auto message = fetch_tl_object<tos_api::tosNode_externalMessageBroadcast>(std::move(broadcast), true);
  if (message.is_error()) {
    external_message_stats_.refuse(ExternalMessageStats::Refusal::NotUserMessage);
    promise.set_error(td::Status::Error(ErrorCode::notready, "only validators send this kind of broadcast"));
    return;
  }
  admit_external_message(src, std::move(message.move_as_ok()->message_->data_), std::move(promise));
}

void FullNodeImpl::admit_external_message(PublicKeyHash src, td::BufferSlice data, td::Promise<td::Unit> promise) {
  const auto sender = external_message_sender(src);
  const auto hash = td::sha256_bits256(data.as_slice());
  VLOG(FULL_NODE_DEBUG) << "Received external message in internal overlay from " << src << ", hash=" << hash.to_hex()
                        << ", size=" << data.size();
  if (sender == ExternalMessageDedup::Sender::ApprovedRelay) {
    ++external_message_stats_.from_relays;
  }
  if (opts_.config_.ext_messages_broadcast_disabled_) {
    external_message_stats_.refuse(ExternalMessageStats::Refusal::Disabled);
    promise.set_error(td::Status::Error(ErrorCode::notready, "rebroadcasting external messages is disabled"));
    return;
  }
  auto [answer, token] = external_messages_.begin(hash, sender, src, td::Time::now(), promise);
  switch (answer) {
    case ExternalMessageDedup::Answer::Duplicate:
      external_message_stats_.refuse(ExternalMessageStats::Refusal::Duplicate);
      promise.set_error(td::Status::Error(ErrorCode::notready, "duplicate external message"));
      return;
    case ExternalMessageDedup::Answer::NoPlace:
      external_message_stats_.refuse(ExternalMessageStats::Refusal::NoPlace);
      promise.set_error(td::Status::Error(ErrorCode::notready, "too many external messages are being checked"));
      return;
    case ExternalMessageDedup::Answer::Check:
      break;
  }
  // The manager answers, or drops the promise, which answers with an error. So
  // the place is given back in every case.
  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::new_external_message_broadcast,
                          std::move(data), 0, td::optional<PublicKeyHash>{src},
                          td::PromiseCreator::lambda([SelfId = actor_id(this), token = token](td::Result<td::Unit> R) {
                            td::actor::send_closure(SelfId, &FullNodeImpl::external_message_checked, token,
                                                    std::move(R));
                          }));
}

void FullNodeImpl::external_message_checked(ExternalMessageDedup::Token token, td::Result<td::Unit> result) {
  // The message is recorded as passed before the overlay hears of it: the
  // overlay then delivers it here.
  auto promise = external_messages_.finish(token, result.is_ok(), td::Time::now());
  if (result.is_error()) {
    external_message_stats_.refuse(ExternalMessageStats::Refusal::CheckFailed);
  }
  promise.set_result(std::move(result));
}

void FullNodeImpl::send_ext_message(AccountIdPrefixFull dst, td::BufferSlice data) {
  bool skip_public = false;
  for (auto &[_, private_overlay] : custom_overlays_) {
    if (private_overlay.params_.send_shard(dst.as_leaf_shard())) {
      for (auto &[local_id, actor] : private_overlay.actors_) {
        if (private_overlay.params_.msg_senders_.contains(local_id)) {
          td::actor::send_closure(actor, &FullNodeCustomOverlay::send_external_message, data.clone());
          if (private_overlay.params_.skip_public_msg_send_) {
            skip_public = true;
          }
        }
      }
    }
  }

  // A relay hands what its own clients send to the validators directly too. A
  // node that has left the public overlays has no other way.
  relay_external_message_to_fast_sync(dst.as_leaf_shard(), data.clone());

  if (!skip_public && !public_overlays_left_) {
    auto shard = get_shard(dst);
    if (shard.empty()) {
      VLOG(FULL_NODE_WARNING) << "dropping OUT ext message to unknown shard";
      return;
    }
    td::actor::send_closure(shard, &FullNodeShard::send_external_message, std::move(data));
  }
}

void FullNodeImpl::send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                                        td::BufferSlice data, int mode) {
  if (mode & broadcast_mode_custom) {
    custom_overlays_relay_.offer_candidate(block_id, cc_seqno, validator_set_hash, data);
  }
  if (mode & broadcast_mode_fast_sync) {
    auto fast_sync_overlay = fast_sync_overlays_.choose_overlay(block_id.shard_full()).first;
    if (!fast_sync_overlay.empty()) {
      td::actor::send_closure(fast_sync_overlay, &FullNodeFastSyncOverlay::send_block_candidate, block_id, cc_seqno,
                              validator_set_hash, data.clone());
    }
  }
  if ((mode & broadcast_mode_public) && !public_overlays_left_) {
    auto shard = get_shard(block_id.shard_full());
    if (shard.empty()) {
      VLOG(FULL_NODE_WARNING) << "dropping OUT Plumtree block candidate message to unknown shard";
    } else {
      td::actor::send_closure(shard, &FullNodeShard::send_block_candidate, block_id, cc_seqno, validator_set_hash,
                              std::move(data));
    }
  }
}

void FullNodeImpl::send_out_msg_queue_proof_broadcast(td::Ref<OutMsgQueueProofBroadcast> broadcast) {
  auto fast_sync_overlay = fast_sync_overlays_.choose_overlay(broadcast->dst_shard).first;
  if (!fast_sync_overlay.empty()) {
    td::actor::send_closure(fast_sync_overlay, &FullNodeFastSyncOverlay::send_out_msg_queue_proof_broadcast,
                            std::move(broadcast));
  }
}

void FullNodeImpl::send_block_finality_broadcast(BlockFinalityBroadcast finality, int mode) {
  if (finality.sig_set.is_null()) {
    VLOG(FULL_NODE_WARNING) << "dropping OUT block finality broadcast without signatures";
    return;
  }
  if (mode & broadcast_mode_custom) {
    custom_overlays_relay_.offer_finality(finality);
  }
  if (mode & broadcast_mode_fast_sync) {
    auto fast_sync_overlay = fast_sync_overlays_.choose_overlay(finality.block_id.shard_full()).first;
    if (!fast_sync_overlay.empty()) {
      td::actor::send_closure(fast_sync_overlay, &FullNodeFastSyncOverlay::send_block_finality_broadcast,
                              finality.clone());
    }
  }
  if ((mode & broadcast_mode_public) && !public_overlays_left_) {
    auto shard = get_shard(finality.block_id.shard_full());
    if (shard.empty()) {
      VLOG(FULL_NODE_WARNING) << "dropping OUT block finality broadcast to unknown shard";
      return;
    }
    td::actor::send_closure(shard, &FullNodeShard::send_block_finality_broadcast, std::move(finality));
  }
}

td::actor::ActorId<FullNodeShard> FullNodeImpl::get_public_shard(ShardIdFull shard, bool historical) {
#ifdef TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION
  // Test builds only: while the named file exists, downloads find no public
  // overlay, as on a node that has left them.
  if (const char *file = std::getenv("TOS_TEST_NO_PUBLIC_DOWNLOADS");
      file != nullptr && td::stat(td::CSlice(file)).is_ok()) {
    return {};
  }
#endif
  return get_shard(shard, historical);
}

td::actor::ActorId<FullNodeFastSyncOverlay> FullNodeImpl::choose_own_overlay(ShardIdFull shard,
                                                                             bool no_public_overlay) {
  if (!no_public_overlay || !client_.empty()) {
    return {};
  }
  return fast_sync_overlays_.choose_download_overlay(shard);
}

td::actor::ActorId<FullNodeFastSyncOverlay> FullNodeImpl::choose_own_overlay_for_small(ShardIdFull shard,
                                                                                       bool no_public_overlay) {
  return choose_own_overlay(shard, no_public_overlay || fast_sync_overlays_.is_only_relay());
}

void FullNodeImpl::get_internal_sources(adnl::AdnlNodeIdShort local_id,
                                        td::Promise<std::map<ShardIdFull, std::vector<InternalSource>>> promise) {
  fast_sync_overlays_.get_sources(local_id, std::move(promise));
}

void FullNodeImpl::download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                  td::Promise<ReceivedBlock> promise) {
  auto shard = get_public_shard(id.shard_full());
  download_small<ReceivedBlock>(
      choose_own_overlay_for_small(id.shard_full(), shard.empty()), shard, timeout, std::move(promise),
      [=](DownloadRoute &route, td::Timestamp timeout, auto promise) {
        route.download_block(id, priority, timeout, std::move(promise));
      },
      [=](auto shard, auto promise) {
        td::actor::send_closure(shard, &FullNodeShard::download_block, id, priority, timeout, std::move(promise));
      });
}

void FullNodeImpl::download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                       td::Promise<DownloadedPersistentState> promise) {
  auto shard = get_public_shard(id.shard_full());
  if (auto overlay = choose_own_overlay(id.shard_full(), shard.empty()); !overlay.empty()) {
    download_in(overlay, std::move(promise), [=](DownloadRoute &route, auto promise) {
      route.download_zero_state(id, priority, timeout, std::move(promise));
    });
    return;
  }
  if (shard.empty()) {
    VLOG(FULL_NODE_WARNING) << "dropping download state query to unknown shard";
    promise.set_error(td::Status::Error(ErrorCode::notready, "shard not ready"));
    return;
  }
  td::actor::send_closure(shard, &FullNodeShard::download_zero_state, id, priority, timeout, std::move(promise));
}

void FullNodeImpl::download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                             td::uint32 priority, td::Timestamp timeout,
                                             td::Promise<DownloadedPersistentState> promise) {
  auto shard = get_public_shard(id.shard_full(), /* historical = */ true);
  if (auto overlay = choose_own_overlay(id.shard_full(), shard.empty()); !overlay.empty()) {
    download_in(overlay, std::move(promise), [=](DownloadRoute &route, auto promise) {
      route.download_persistent_state(id, masterchain_block_id, type, priority, timeout, std::move(promise));
    });
    return;
  }
  if (shard.empty()) {
    VLOG(FULL_NODE_WARNING) << "dropping download state diff query to unknown shard";
    promise.set_error(td::Status::Error(ErrorCode::notready, "shard not ready"));
    return;
  }
  td::actor::send_closure(shard, &FullNodeShard::download_persistent_state, id, masterchain_block_id, type, priority,
                          timeout, std::move(promise));
}

void FullNodeImpl::download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                        td::Promise<td::BufferSlice> promise) {
  auto shard = get_public_shard(block_id.shard_full());
  download_small<td::BufferSlice>(
      choose_own_overlay_for_small(block_id.shard_full(), shard.empty()), shard, timeout, std::move(promise),
      [=](DownloadRoute &route, td::Timestamp timeout, auto promise) {
        route.download_block_proof(block_id, priority, timeout, std::move(promise));
      },
      [=](auto shard, auto promise) {
        td::actor::send_closure(shard, &FullNodeShard::download_block_proof, block_id, priority, timeout,
                                std::move(promise));
      });
}

void FullNodeImpl::download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                             td::Promise<td::BufferSlice> promise) {
  auto shard = get_public_shard(block_id.shard_full(), /* historical = */ true);
  download_small<td::BufferSlice>(
      choose_own_overlay_for_small(block_id.shard_full(), shard.empty()), shard, timeout, std::move(promise),
      [=](DownloadRoute &route, td::Timestamp timeout, auto promise) {
        route.download_block_proof_link(block_id, priority, timeout, std::move(promise));
      },
      [=](auto shard, auto promise) {
        td::actor::send_closure(shard, &FullNodeShard::download_block_proof_link, block_id, priority, timeout,
                                std::move(promise));
      });
}

void FullNodeImpl::get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout,
                                       td::Promise<std::vector<BlockIdExt>> promise) {
  auto shard = get_public_shard(block_id.shard_full());
  download_small<std::vector<BlockIdExt>>(
      choose_own_overlay_for_small(block_id.shard_full(), shard.empty()), shard, timeout, std::move(promise),
      [=](DownloadRoute &route, td::Timestamp timeout, auto promise) {
        route.get_next_key_blocks(block_id, timeout, std::move(promise));
      },
      [=](auto shard, auto promise) {
        td::actor::send_closure(shard, &FullNodeShard::get_next_key_blocks, block_id, timeout, std::move(promise));
      });
}

void FullNodeImpl::download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                                    td::Timestamp timeout, td::uint32 window, bool speculative,
                                    td::Promise<std::string> promise) {
  auto shard = get_public_shard(shard_prefix, /* historical = */ true);
  if (auto overlay = choose_own_overlay(shard_prefix, shard.empty()); !overlay.empty()) {
    download_in(overlay, std::move(promise),
                [=, tmp_dir = std::move(tmp_dir)](DownloadRoute &route, auto promise) mutable {
                  route.download_archive(masterchain_seqno, shard_prefix, std::move(tmp_dir), timeout, window,
                                         speculative, std::move(promise));
                });
    return;
  }
  if (shard.empty()) {
    VLOG(FULL_NODE_WARNING) << "dropping download archive query to unknown shard";
    promise.set_error(td::Status::Error(ErrorCode::notready, "shard not ready"));
    return;
  }
  CHECK(!shard.empty());
  td::actor::send_closure(shard, &FullNodeShard::download_archive, masterchain_seqno, shard_prefix, std::move(tmp_dir),
                          timeout, window, speculative, std::move(promise));
}

void FullNodeImpl::probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                                td::Promise<startup_catchup::RoundResult> promise) {
  auto shard = get_shard(ShardIdFull{masterchainId});
  if (shard.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "masterchain shard not ready"));
    return;
  }
  td::actor::send_closure(shard, &FullNodeShard::probe_next_masterchain_block, prev, deadline, probe_budget,
                          std::move(promise));
}

void FullNodeImpl::download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                                block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                                td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) {
  if (blocks.empty()) {
    promise.set_value({});
    return;
  }
  // All blocks are expected to have the same minsplit shard prefix
  auto shard = get_shard(blocks[0].shard_full());
  if (shard.empty()) {
    VLOG(FULL_NODE_WARNING) << "dropping download msg queue query to unknown shard";
    promise.set_error(td::Status::Error(ErrorCode::notready, "shard not ready"));
    return;
  }
  td::actor::send_closure(shard, &FullNodeShard::download_out_msg_queue_proof, dst_shard, std::move(blocks), limits,
                          timeout, std::move(promise));
}

void FullNodeImpl::leave_public_overlays(td::Promise<td::Unit> done) {
  if (!has_validator_registry_) {
    done.set_error(td::Status::Error(ErrorCode::notready, "the network has no validator registry"));
    return;
  }
  public_overlays_left_ = true;
  for (auto &[_, info] : shards_) {
    info.actor = {};
  }
  // An earlier caller still waiting gets an error: its promise is dropped here,
  // at the end, because its callback may join or leave at once.
  auto replaced = std::exchange(leave_done_, std::move(done));
  finish_leaving();
}

void FullNodeImpl::join_public_overlays() {
  if (!public_overlays_left_) {
    return;
  }
  public_overlays_left_ = false;
  leave_done_ = {};
  // The masterchain is the first in the order of shards.
  for (auto &[shard, info] : shards_) {
    if (info.active || !sign_cert_by_.is_zero()) {
      update_shard_actor(shard, info.active, info.enable_plumtree_broadcast);
    }
  }
}

void FullNodeImpl::shard_actor_gone(td::uint64 number) {
  shard_actors_.erase(number);
  finish_leaving();
}

void FullNodeImpl::finish_leaving() {
  // An actor of an earlier stay may still be stopping, so it is not enough
  // that no shard has an actor now.
  if (leave_done_ && shard_actors_.empty()) {
    // The callback may leave again, and then leave_done_ is that caller's.
    leave_done_.set_value(td::Unit());
  }
}

td::actor::ActorId<FullNodeShard> FullNodeImpl::get_shard(ShardIdFull shard, bool historical) {
  if (shard.is_masterchain()) {
    return shards_[ShardIdFull{masterchainId}].actor.get();
  }
  if (shard.workchain != basechainId) {
    return {};
  }
  int pfx_len = shard.pfx_len();
  int min_split = wc_monitor_min_split_;
  if (historical) {
    min_split = td::Random::fast(0, min_split);
  }
  if (pfx_len > min_split) {
    shard = shard_prefix(shard, min_split);
  }
  while (true) {
    auto it = shards_.find(shard);
    if (it != shards_.end()) {
      update_shard_actor(shard, it->second.active, it->second.enable_plumtree_broadcast);
      return it->second.actor.get();
    }
    if (shard.pfx_len() == 0) {
      break;
    }
    shard = shard_parent(shard);
  }

  // Special case if shards_ was not yet initialized.
  // This can happen briefly on node startup.
  return shards_[ShardIdFull{masterchainId}].actor.get();
}

td::actor::ActorId<FullNodeShard> FullNodeImpl::get_shard(AccountIdPrefixFull dst) {
  return get_shard(shard_prefix(dst, max_shard_pfx_len));
}

void FullNodeImpl::got_key_block_config(td::Ref<ConfigHolder> config, BlockSeqno key_block_seqno) {
  // The configurations of two key blocks are read independently and may
  // arrive here in the other order. One of a key block older than the last
  // applied changes nothing: everything below, the keys the overlays
  // authorize and the seats of the build records alike, comes from one
  // configuration, that of the latest key block applied. The first to
  // arrive is always applied, and one of the same key block is applied
  // again, being the same configuration.
  if (applied_key_block_seqno_.has_value() && key_block_seqno < *applied_key_block_seqno_) {
    VLOG(FULL_NODE_WARNING) << "ignoring the configuration of key block " << key_block_seqno << ": that of key block "
                            << *applied_key_block_seqno_ << " is already applied";
    return;
  }
  applied_key_block_seqno_ = key_block_seqno;
  std::vector<PublicKeyHash> keys;
  for (td::int32 i = -1; i <= 1; i++) {
    auto r = config->get_total_validator_set(i < 0 ? i : 1 - i);
    if (r.not_null()) {
      auto vec = r->export_vector();
      for (auto &el : vec) {
        auto key = validator_transport_root(el);
        keys.push_back(key);
      }
    }
  }

  validator_transport_roots_ = canonical_validator_transport_roots(std::move(keys));
  CHECK(!validator_transport_roots_.empty());
  // The same three sets, as seats: a record is kept only for a member of one
  // of them, so they are read again at every key block.
  build_records_.set_validator_sets(key_block_seqno, config->get_total_validator_set(-1),
                                    config->get_total_validator_set(0), config->get_total_validator_set(1));
  observe_build_record_reception();
  if (const auto stats = build_records_.stats(); stats.incomplete) {
    LOG(WARNING) << "node build records: the seats are not all the members of the validator sets: left_out="
                 << stats.left_out << " unlisted=" << stats.unlisted;
  }
  update_validator_transport_authority();
  update_private_overlays();
  // After the overlays were given the transport keys of these sets: the
  // overlay checks the source of the node's own broadcast against them.
  update_build_record_eligibility();
}

void FullNodeImpl::new_key_block(BlockHandle handle) {
  if (handle->id().seqno() == 0) {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::Ref<ShardState>> R) {
      if (R.is_error()) {
        VLOG(FULL_NODE_WARNING) << "failed to get zero state: " << R.move_as_error();
      } else {
        auto s = td::Ref<MasterchainState>{R.move_as_ok()};
        CHECK(s.not_null());
        td::actor::send_closure(SelfId, &FullNodeImpl::got_key_block_config, s->get_config_holder().move_as_ok(),
                                BlockSeqno{0});
      }
    });
    td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_shard_state_from_db, handle,
                            std::move(P));
  } else {
    CHECK(handle->is_key_block());
    const auto seqno = handle->id().seqno();
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this), seqno](td::Result<td::Ref<ProofLink>> R) {
      if (R.is_error()) {
        VLOG(FULL_NODE_WARNING) << "failed to get key block proof: " << R.move_as_error();
      } else {
        td::actor::send_closure(SelfId, &FullNodeImpl::got_key_block_config,
                                R.ok()->get_key_block_config().move_as_ok(), seqno);
      }
    });
    td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_block_proof_link_from_db, handle,
                            std::move(P));
  }
}

void FullNodeImpl::process_block_finality_broadcast(BlockFinalityBroadcast finality, PublicKeyHash source_peer,
                                                    BroadcastSource source, bool send_to_custom) {
  if (finality.sig_set.is_null()) {
    VLOG(FULL_NODE_WARNING) << "dropping block finality broadcast without signatures";
    return;
  }
  if (send_to_custom) {
    custom_overlays_relay_.offer_finality(finality);
  }
  // Start the manager task explicitly so failures are surfaced instead of
  // being silently discarded by Task::detach().  Broadcast ingress is
  // best-effort, but an unavailable manager must remain observable.
  std::move(td::actor::ask(validator_manager_, &ValidatorManagerInterface::new_block_finality_broadcast,
                           std::move(finality), source, td::optional<PublicKeyHash>(source_peer)))
      .detach("full-node finality broadcast");
}

RebroadcasterMetrics::Source FullNodeImpl::rebroadcast_source(BroadcastSource source) {
  return source == BroadcastSource::custom_overlay ? RebroadcasterMetrics::Source::custom
                                                   : RebroadcasterMetrics::Source::fast_sync;
}

void FullNodeImpl::relay_verified_finality(BlockFinalityBroadcast finality, BroadcastSource source) {
  const auto type = RebroadcasterMetrics::Type::finality;
  const auto from = rebroadcast_source(source);
  rebroadcaster_metrics_.arrived(finality.block_id, type, from);
  if (public_relay_.offer_finality(finality)) {
    rebroadcaster_metrics_.broadcast(finality.block_id, type, from, td::Clocks::system());
  }
}

void FullNodeImpl::process_block_candidate_broadcast(BlockIdExt block_id, CatchainSeqno cc_seqno,
                                                     td::uint32 validator_set_hash, td::BufferSlice data,
                                                     BroadcastSource source, bool send_to_custom) {
  if (opts_.public_rebroadcast_enabled_ &&
      (source == BroadcastSource::fast_sync_overlay || source == BroadcastSource::custom_overlay)) {
    const auto type = RebroadcasterMetrics::Type::candidate;
    const auto from = rebroadcast_source(source);
    rebroadcaster_metrics_.arrived(block_id, type, from);
    if (public_relay_.offer_candidate(block_id, cc_seqno, validator_set_hash, data)) {
      rebroadcaster_metrics_.broadcast(block_id, type, from, td::Clocks::system());
    }
  }
  if (send_to_custom) {
    custom_overlays_relay_.offer_candidate(block_id, cc_seqno, validator_set_hash, data);
  }
  std::move(td::actor::ask(validator_manager_, &ValidatorManagerInterface::new_block_candidate_broadcast, block_id,
                           cc_seqno, std::move(data), source))
      .detach("full-node candidate broadcast");
}

void FullNodeImpl::get_out_msg_queue_query_token(td::Promise<std::unique_ptr<ActionToken>> promise) {
  td::actor::send_closure(out_msg_queue_query_token_manager_, &TokenManager::get_token, 1, 0, td::Timestamp::in(10.0),
                          std::move(promise));
}

void FullNodeImpl::set_validator_telemetry_filename(std::string value) {
  validator_telemetry_filename_ = std::move(value);
  update_validator_telemetry_collector();
}

void FullNodeImpl::receive_build_record(nodeinfo::Delivery delivery, nodeinfo::DeliveryBudget::Permit permit) {
  // A refusal is counted and nothing else: no log line, no state kept for
  // the sender. The permit returns when this function does.
  build_records_.receive(delivery, build_record_clock_.system());
}

void FullNodeImpl::build_record_overlay_changed(td::uint64 generation, bool confirmed) {
  // Word of an overlay older than the newest this node has heard of is
  // late: that overlay is gone, and its confirmation confirms nothing.
  if (generation < build_record_overlay_generation_) {
    return;
  }
  build_record_overlay_generation_ = generation;
  build_record_overlay_confirmed_ = confirmed;
  observe_build_record_reception();
}

void FullNodeImpl::observe_build_record_reception() {
  // Records arrive on the public overlay of the masterchain shard. The node
  // counts itself as receiving only while the newest overlay its shard has
  // created is confirmed: registered with the overlay manager, with the
  // receive rules of the validator keys applied. That a shard actor exists
  // says nothing of this, and a node whose shard takes no part in the public
  // overlay is never confirmed. A new key block calls this again and, the
  // confirmation standing, changes nothing.
  build_records_.observe_reception(build_record_overlay_confirmed_, build_record_clock_.monotonic());
}

void FullNodeImpl::get_node_build_records(td::Promise<nodeinfo::CacheReading> promise) {
  // One system clock value for the whole reading: every seat of both sets is
  // fresh or stale as of the same instant. Whether the reading is warm is
  // decided by the monotonic clock alone.
  promise.set_value(build_records_.reading(build_record_clock_.system(), build_record_clock_.monotonic()));
}

void FullNodeImpl::collect(metrics::MetricsPromise promise) {
  // The drops are read where they are counted, now: one that happened after
  // the last record got through is in this answer all the same.
  auto set = nodeinfo::build_record_metrics(build_records_.stats(), build_record_budget_->dropped_total());
  auto sent = nodeinfo::build_record_send_metrics(build_record_sender_.stats());
  for (auto &family : sent.families) {
    set.families.push_back(std::move(family));
  }
  auto relayed = rebroadcaster_metrics_.collect(opts_.public_rebroadcast_enabled_, opts_.public_rebroadcast_fanout_);
  for (auto &family : relayed.families) {
    set.families.push_back(std::move(family));
  }
  set.families.push_back(metrics::MetricFamily::make_scalar("externals_from_relays_total", "counter",
                                                            static_cast<double>(external_message_stats_.from_relays)));
  set.families.push_back(metrics::MetricFamily::make_scalar("internal_messages_not_admitted_total", "counter",
                                                            static_cast<double>(external_message_stats_.not_admitted)));
  metrics::MetricFamily refused{.name = "externals_refused", .type = "counter", .help = std::nullopt, .metrics = {}};
  for (std::size_t i = 0; i < ExternalMessageStats::kRefusals; i++) {
    const auto reason = static_cast<ExternalMessageStats::Refusal>(i);
    refused.metrics.push_back(metrics::Metric{
        .suffix = "total",
        .label_set = {{{"reason", ExternalMessageStats::name(reason).str()}}},
        .samples = {{.label_set = {}, .value = static_cast<double>(external_message_stats_.refused_for(reason))}}});
  }
  set.families.push_back(std::move(refused));
  promise.set_value(std::move(set));
}

void FullNodeImpl::update_validator_telemetry_collector() {
  if (validator_telemetry_filename_.empty()) {
    validator_telemetry_collector_key_ = PublicKeyHash::zero();
    return;
  }
  if (fast_sync_overlays_.get_masterchain_overlay_for(adnl::AdnlNodeIdShort{validator_telemetry_collector_key_})
          .empty()) {
    auto [actor, adnl_id] = fast_sync_overlays_.choose_overlay(ShardIdFull{masterchainId}, /*require_validator=*/false);
    validator_telemetry_collector_key_ = adnl_id.pubkey_hash();
    if (!actor.empty()) {
      td::actor::send_closure(actor, &FullNodeFastSyncOverlay::collect_validator_telemetry,
                              validator_telemetry_filename_);
    }
  }
}

void FullNodeImpl::start_up() {
  public_relay_.set_hooks(CustomOverlayRelay::Hooks{
      .send_candidate =
          [this](const BlockIdExt &id, CatchainSeqno cc, td::uint32 hash, const td::BufferSlice &data) {
            send_block_candidate(id, cc, hash, data.clone(), broadcast_mode_public);
          },
      .send_finality =
          [this](const BlockFinalityBroadcast &finality) {
            send_block_finality_broadcast(finality.clone(), broadcast_mode_public);
          },
      .has_targets = [this]() { return opts_.public_rebroadcast_enabled_; },
  });
  custom_overlays_relay_.set_hooks(CustomOverlayRelay::Hooks{
      .send_candidate =
          [this](const BlockIdExt &block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                 const td::BufferSlice &data) {
            send_block_candidate_broadcast_to_custom_overlays(block_id, cc_seqno, validator_set_hash, data);
          },
      .send_finality =
          [this](const BlockFinalityBroadcast &finality) {
            send_block_finality_broadcast_to_custom_overlays(finality);
          },
      .has_targets = [this]() { return !custom_overlays_.empty(); },
  });
  update_shard_actor(ShardIdFull{masterchainId}, true, false);
  class Callback : public ValidatorManagerInterface::Callback {
   public:
    void initial_read_complete(BlockHandle handle) override {
      td::actor::send_closure(id_, &FullNodeImpl::initial_read_complete, handle);
    }
    void on_new_masterchain_block(td::Ref<MasterchainState> state, std::set<ShardIdFull> shards_to_monitor) override {
      td::actor::send_closure(id_, &FullNodeImpl::on_new_masterchain_block, std::move(state),
                              std::move(shards_to_monitor));
    }
    void send_ihr_message(AccountIdPrefixFull dst, td::BufferSlice data) override {
      td::actor::send_closure(id_, &FullNodeImpl::send_ihr_message, dst, std::move(data));
    }
    void send_ext_message(AccountIdPrefixFull dst, td::BufferSlice data) override {
      td::actor::send_closure(id_, &FullNodeImpl::send_ext_message, dst, std::move(data));
    }
    void send_block_candidate(BlockIdExt block_id, CatchainSeqno cc_seqno, td::uint32 validator_set_hash,
                              td::BufferSlice data, int mode) override {
      td::actor::send_closure(id_, &FullNodeImpl::send_block_candidate, block_id, cc_seqno, validator_set_hash,
                              std::move(data), mode);
    }
    void send_out_msg_queue_proof_broadcast(td::Ref<OutMsgQueueProofBroadcast> broadcast) override {
      td::actor::send_closure(id_, &FullNodeImpl::send_out_msg_queue_proof_broadcast, std::move(broadcast));
    }
    void relay_verified_finality(const BlockFinalityBroadcast &finality, BroadcastSource source) override {
      if (relay_ && (source == BroadcastSource::fast_sync_overlay || source == BroadcastSource::custom_overlay)) {
        td::actor::send_closure(id_, &FullNodeImpl::relay_verified_finality, finality.clone(), source);
      }
    }
    void send_block_finality_broadcast(BlockFinalityBroadcast finality, int mode) override {
      td::actor::send_closure(id_, &FullNodeImpl::send_block_finality_broadcast, std::move(finality), mode);
    }
    void download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                        td::Promise<ReceivedBlock> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::download_block, id, priority, timeout, std::move(promise));
    }
    void download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                             td::Promise<DownloadedPersistentState> promise) override {
      // The promise carries DownloadedPersistentState end-to-end so the
      // global download-memory budget reservation stays alive through
      // manager and downstream consumers, regardless of whether the
      // state is in-memory (BudgetedBufferSlice) or on-disk
      // (BudgetedStateFile). It is released only when the last
      // shared_ptr reference is dropped (i.e., when downstream finishes
      // processing the buffer or the tempfile).
      td::actor::send_closure(id_, &FullNodeImpl::download_zero_state, id, priority, timeout, std::move(promise));
    }
    void download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                   td::uint32 priority, td::Timestamp timeout,
                                   td::Promise<DownloadedPersistentState> promise) override {
      // See download_zero_state above: the budget reservation is
      // forwarded along with the buffer so its lifetime tracks actual
      // resident memory rather than the adapter handoff boundary.
      td::actor::send_closure(id_, &FullNodeImpl::download_persistent_state, id, masterchain_block_id, type, priority,
                              timeout, std::move(promise));
    }
    void download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                              td::Promise<td::BufferSlice> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::download_block_proof, block_id, priority, timeout,
                              std::move(promise));
    }
    void download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                   td::Promise<td::BufferSlice> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::download_block_proof_link, block_id, priority, timeout,
                              std::move(promise));
    }
    void get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout,
                             td::Promise<std::vector<BlockIdExt>> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::get_next_key_blocks, block_id, timeout, std::move(promise));
    }
    void download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                          td::Timestamp timeout, td::uint32 window, bool speculative,
                          td::Promise<std::string> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::download_archive, masterchain_seqno, shard_prefix, std::move(tmp_dir),
                              timeout, window, speculative, std::move(promise));
    }
    void probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                      td::Promise<startup_catchup::RoundResult> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::probe_next_masterchain_block, prev, deadline, probe_budget,
                              std::move(promise));
    }
    void download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                      block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                      td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::download_out_msg_queue_proof, dst_shard, std::move(blocks), limits,
                              timeout, std::move(promise));
    }

    void new_key_block(BlockHandle handle) override {
      td::actor::send_closure(id_, &FullNodeImpl::new_key_block, std::move(handle));
    }
    void get_node_build_records(td::Promise<nodeinfo::CacheReading> promise) override {
      td::actor::send_closure(id_, &FullNodeImpl::get_node_build_records, std::move(promise));
    }

    Callback(td::actor::ActorId<FullNodeImpl> id, bool relay) : id_(id), relay_(relay) {
    }

   private:
    td::actor::ActorId<FullNodeImpl> id_;
    bool relay_;
  };

  td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::install_callback,
                          std::make_unique<Callback>(actor_id(this), opts_.public_rebroadcast_enabled_),
                          std::move(started_promise_));
  isolation_tick();
  arm_build_record_timer();
}

void FullNodeImpl::update_private_overlays() {
  for (auto &p : custom_overlays_) {
    update_custom_overlay(p.second);
  }
  update_quic_endpoints();

  update_validator_telemetry_collector();
  if (local_validator_adnl_ids_.empty()) {
    return;
  }
}

void FullNodeImpl::update_custom_overlay(CustomOverlayInfo &overlay) {
  auto old_actors = std::move(overlay.actors_);
  overlay.actors_.clear();
  CustomOverlayParams &params = overlay.params_;
  auto try_local_id = [&](const adnl::AdnlNodeIdShort &local_id) {
    if (std::find(params.nodes_.begin(), params.nodes_.end(), local_id) != params.nodes_.end()) {
      auto it = old_actors.find(local_id);
      if (it != old_actors.end()) {
        overlay.actors_[local_id] = std::move(it->second);
        old_actors.erase(it);
      } else {
        overlay.actors_[local_id] = td::actor::create_actor<FullNodeCustomOverlay>(
            "CustomOverlay", local_id, params, zero_state_file_hash_, opts_, keyring_, adnl_, overlays_,
            validator_manager_, actor_id(this));
      }
    }
  };
  try_local_id(adnl_id_);
  for (const auto &[local_id, _] : local_validator_adnl_ids_) {
    try_local_id(local_id);
  }
}

std::map<adnl::AdnlNodeIdShort, td::IPAddress> FullNodeImpl::configured_quic_endpoints() const {
  std::map<adnl::AdnlNodeIdShort, td::IPAddress> result;
  for (const auto &[_, overlay] : custom_overlays_) {
    const auto &stated = overlay.params_.quic_endpoints_;
    result.insert(stated.begin(), stated.end());
  }
  return result;
}

void FullNodeImpl::update_quic_endpoints() {
  auto endpoints = configured_quic_endpoints();
  erase_local_ids(endpoints);
  if (endpoints == quic_endpoints_) {
    return;
  }
  quic_endpoints_ = std::move(endpoints);
  td::actor::send_closure(
      td::actor::actor_dynamic_cast<adnl::AdnlPeerTable>(adnl_), &adnl::AdnlPeerTable::set_quic_endpoints,
      adnl::QuicEndpointSource::custom, ++quic_endpoints_generation_, quic_endpoints_, [](td::Result<td::Unit> R) {
        LOG_IF(ERROR, R.is_error()) << "Cannot use the QUIC addresses of custom overlays: " << R.error();
      });
}

void FullNodeImpl::erase_local_ids(std::map<adnl::AdnlNodeIdShort, td::IPAddress> &endpoints) const {
  endpoints.erase(adnl_id_);
  for (const auto &[local_id, _] : local_validator_adnl_ids_) {
    endpoints.erase(local_id);
  }
}

const char *isolation_state_name(IsolationPolicy::State state) {
  switch (state) {
    case IsolationPolicy::State::open:
      return "public";
    case IsolationPolicy::State::leaving:
      return "leaving";
    case IsolationPolicy::State::isolated:
      return "isolated";
  }
  return "unknown";
}

void FullNodeImpl::isolation_tick() {
  isolation_tick_at_ = td::Timestamp::in(1.0);
  ask_registry();
  ask_shard_client();
  ask_paths();
  ask_internal_sources();
  update_isolation();
}

void FullNodeImpl::ask_registry() {
  // One question at a time, however long the answer takes.
  if (!std::exchange(asking_registry_, true)) {
    td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_registry_report,
                            [SelfId = actor_id(this)](td::Result<RegistryReport> R) {
                              td::actor::send_closure(SelfId, &FullNodeImpl::got_registry_report, std::move(R));
                            });
  }
}

void FullNodeImpl::got_registry_report(td::Result<RegistryReport> result) {
  asking_registry_ = false;
  if (result.is_error() || !result.ok().snapshot) {
    return;  // no state was read yet
  }
  registry_report_ = result.move_as_ok();
  // First the addresses to dial, then the decision that may leave the node with nothing else.
  update_registry_endpoints();
  update_isolation();
}

void FullNodeImpl::update_registry_endpoints() {
  static_assert(kRegistrySets * pq::launch_limits::max_total_validators + kMaxRelays <=
                adnl::QuicEndpointTable::MAX_REGISTRY_ENTRIES);
  auto endpoints = registry_report_.snapshot->addresses();
  erase_local_ids(endpoints);
  if (endpoints == registry_endpoints_) {
    return;
  }
  registry_endpoints_ = std::move(endpoints);
  td::actor::send_closure(td::actor::actor_dynamic_cast<adnl::AdnlPeerTable>(adnl_),
                          &adnl::AdnlPeerTable::set_quic_endpoints, adnl::QuicEndpointSource::registry,
                          ++registry_endpoints_generation_, registry_endpoints_, [](td::Result<td::Unit> R) {
                            LOG_IF(ERROR, R.is_error())
                                << "Cannot use the addresses of the validator registry: " << R.error();
                          });
}

void FullNodeImpl::ask_shard_client() {
  if (!std::exchange(asking_shard_client_, true)) {
    td::actor::send_closure(validator_manager_, &ValidatorManagerInterface::get_shard_client_state_block,
                            [SelfId = actor_id(this)](td::Result<std::pair<td::Ref<MasterchainState>, BlockIdExt>> R) {
                              td::actor::send_closure(
                                  SelfId, &FullNodeImpl::got_shard_client_time,
                                  R.move_map([](auto state) { return state.first->get_unix_time(); }));
                            });
  }
}

void FullNodeImpl::got_shard_client_time(td::Result<UnixTime> result) {
  asking_shard_client_ = false;
  if (result.is_ok()) {
    shard_client_time_ = result.ok();
  }
}

void FullNodeImpl::ask_paths() {
  constexpr auto current = static_cast<std::size_t>(RegistrySet::current);
  const auto &own = registry_report_.row;
  if (!own || !own->seats[current] || !opts_.isolation_.get_path_records_) {
    return;
  }
  std::vector<adnl::AdnlNodeIdShort> peers;
  for (const auto &row : registry_report_.snapshot->rows) {
    if (row.seats[current] && row.validator_id != own->validator_id) {
      peers.push_back(row.seats[current]->adnl_id);
    }
  }
  if (!std::exchange(asking_paths_, true)) {
    opts_.isolation_.get_path_records_(
        own->seats[current]->adnl_id, std::move(peers),
        [SelfId = actor_id(this)](td::Result<std::vector<quic::QuicSender::PathRecord>> R) {
          td::actor::send_closure(SelfId, &FullNodeImpl::got_paths, std::move(R));
        });
  }
}

void FullNodeImpl::got_paths(td::Result<std::vector<quic::QuicSender::PathRecord>> result) {
  asking_paths_ = false;
  if (result.is_ok()) {
    paths_ = result.move_as_ok();
  }
}

void FullNodeImpl::ask_internal_sources() {
  constexpr auto current = static_cast<std::size_t>(RegistrySet::current);
  const auto &own = registry_report_.row;
  if (!own || !own->seats[current] || std::exchange(asking_internal_sources_, true)) {
    return;
  }
  fast_sync_overlays_.get_sources(
      own->seats[current]->adnl_id,
      [SelfId = actor_id(this)](td::Result<std::map<ShardIdFull, std::vector<InternalSource>>> R) {
        std::map<ShardIdFull, std::optional<td::Timestamp>> last_answers;
        if (R.is_ok()) {
          for (const auto &[shard, sources] : R.ok()) {
            auto &last = last_answers[shard];
            for (const auto &source : sources) {
              if (source.last_answer && (!last || *last < source.last_answer)) {
                last = source.last_answer;
              }
            }
          }
        }
        td::actor::send_closure(SelfId, &FullNodeImpl::got_internal_sources, std::move(last_answers));
      });
}

void FullNodeImpl::got_internal_sources(std::map<ShardIdFull, std::optional<td::Timestamp>> last_answers) {
  asking_internal_sources_ = false;
  isolation_.on_internal_sources(last_answers);
}

IsolationInputs FullNodeImpl::isolation_inputs() const {
  IsolationInputs in;
  in.now = td::Timestamp::now();
  in.unix_now = td::Clocks::system();
  in.option = opts_.isolation_.enabled_ && opts_.isolation_.set_transport_;
  in.public_forwarding = opts_.public_rebroadcast_enabled_;
  in.external_masterchain_nodes = !client_.empty();
  in.keeps_long_history = opts_.isolation_.keeps_long_history_;
  in.follows_every_shard = opts_.isolation_.follows_every_shard_;
  in.registry = registry_report_;
  in.current_set_until = current_set_until_;
  in.shard_client_time = shard_client_time_;
  in.shards = shard_times_;
  in.relays = relay_status();
  in.custom_addresses = configured_quic_endpoints();
  in.paths = paths_;
  return in;
}

void FullNodeImpl::update_isolation() {
  carry_out(isolation_.update(isolation_inputs()));
}

void FullNodeImpl::carry_out(IsolationPolicy::Action action, std::string reason) {
  auto number = isolation_.action_number();
  switch (action) {
    case IsolationPolicy::Action::none:
      return;
    case IsolationPolicy::Action::leave:
      LOG(WARNING) << "Isolation: every condition is met, leaving the public overlays";
      leave_public_overlays([SelfId = actor_id(this), number](td::Result<td::Unit> R) {
        td::actor::send_closure(SelfId, &FullNodeImpl::left_public_overlays, number, std::move(R));
      });
      return;
    case IsolationPolicy::Action::restrict:
      LOG(WARNING) << "Isolation: the transport is limited to " << isolation_.allowed().size() << " addresses";
      opts_.isolation_.set_transport_(
          number, isolation_.allowed(), [SelfId = actor_id(this), number](td::Result<td::Unit> R) {
            td::actor::send_closure(SelfId, &FullNodeImpl::transport_limited, number, std::move(R));
          });
      return;
    case IsolationPolicy::Action::open:
      if (reason.empty() && !isolation_.unmet().empty()) {
        const auto &unmet = isolation_.unmet().front();
        reason = PSTRING() << isolation_condition_name(unmet.condition) << ": " << unmet.detail;
      }
      LOG(WARNING) << "Isolation: back to the public network, " << reason;
      // First the transport: the overlays that are joined need it.
      if (opts_.isolation_.set_transport_) {
        opts_.isolation_.set_transport_(number, std::nullopt, [](td::Result<td::Unit> R) {
          if (R.is_error()) {
            LOG(WARNING) << "Isolation: the transport is not open yet: " << R.error();
          }
        });
      }
      join_public_overlays();
      return;
  }
}

void FullNodeImpl::left_public_overlays(td::uint64 number, td::Result<td::Unit> result) {
  auto action = isolation_.left(number, result.is_ok(), isolation_inputs());
  // A condition that has failed by now is the reason, whether the overlays are gone or not.
  std::string reason;
  if (result.is_error() && isolation_.unmet().empty()) {
    reason = "cannot leave it: " + result.error().to_string();
  }
  carry_out(action, std::move(reason));
}

void FullNodeImpl::transport_limited(td::uint64 number, td::Result<td::Unit> result) {
  if (result.is_error()) {
    carry_out(isolation_.restrict_failed(number), "the transport cannot be limited: " + result.error().to_string());
  }
}

namespace {

// Only a file that is certainly not there means that isolation is allowed.
bool is_there(const std::string &path) {
  auto stat = td::stat(path);
  return stat.is_ok() || stat.error().code() != ENOENT;
}

td::Status sync_directory(const std::string &path) {
  TRY_RESULT(directory, td::FileFd::open(path, td::FileFd::Read));
  return directory.sync();
}

// That the file is there is all it says.
td::Status store_isolation_off(const std::string &directory, const std::string &path) {
  TRY_RESULT(file, td::FileFd::open(path, td::FileFd::Write | td::FileFd::Create));
  TRY_STATUS(file.sync());
  return sync_directory(directory);
}

td::Status store_isolation_on(const std::string &directory, const std::string &path) {
  if (!is_there(path)) {
    return td::Status::OK();
  }
  TRY_STATUS(td::unlink(path));
  return sync_directory(directory);
}

}  // namespace

void FullNodeImpl::set_isolation(bool allowed, td::Promise<td::Unit> promise) {
  // Off works at once and even if it cannot be stored. On has to be stored first.
  if (allowed) {
    TRY_STATUS_PROMISE(promise, store_isolation_on(db_root_, isolation_off_file()));
    isolation_.turn_on();
    update_isolation();
  } else {
    carry_out(isolation_.turn_off(), "turned off by command");
    update_isolation();
    TRY_STATUS_PROMISE_PREFIX(promise, store_isolation_off(db_root_, isolation_off_file()),
                              "the node is open, but a restart may isolate it again: ");
  }
  promise.set_value(td::Unit());
}

void FullNodeImpl::get_isolation_status(td::Promise<IsolationStatus> promise) {
  // As of the last tick or command. Asking must not make the node leave or return.
  promise.set_value(IsolationStatus{isolation_.state(), isolation_.unmet()});
}

void FullNodeImpl::send_block_finality_broadcast_to_custom_overlays(const BlockFinalityBroadcast &finality) {
  for (auto &[_, private_overlay] : custom_overlays_) {
    if (private_overlay.params_.send_shard(finality.block_id.shard_full())) {
      for (auto &[local_id, actor] : private_overlay.actors_) {
        if (private_overlay.params_.block_senders_.contains(local_id)) {
          td::actor::send_closure(actor, &FullNodeCustomOverlay::send_block_finality_broadcast, finality.clone());
        }
      }
    }
  }
}

void FullNodeImpl::send_block_candidate_broadcast_to_custom_overlays(const BlockIdExt &block_id, CatchainSeqno cc_seqno,
                                                                     td::uint32 validator_set_hash,
                                                                     const td::BufferSlice &data) {
  for (auto &[_, private_overlay] : custom_overlays_) {
    if (private_overlay.params_.send_shard(block_id.shard_full())) {
      for (auto &[local_id, actor] : private_overlay.actors_) {
        if (private_overlay.params_.block_senders_.contains(local_id)) {
          td::actor::send_closure(actor, &FullNodeCustomOverlay::send_block_candidate, block_id, cc_seqno,
                                  validator_set_hash, data.clone());
        }
      }
    }
  }
}

FullNodeImpl::FullNodeImpl(adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash, FullNodeOptions opts,
                           td::actor::ActorId<keyring::Keyring> keyring, td::actor::ActorId<adnl::Adnl> adnl,
                           td::actor::ActorId<dht::Dht> dht, td::actor::ActorId<overlay::Overlays> overlays,
                           td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                           td::actor::ActorId<adnl::AdnlExtClient> client, std::string db_root,
                           td::Promise<td::Unit> started_promise)
    : adnl_id_(adnl_id)
    , zero_state_file_hash_(zero_state_file_hash)
    , build_records_(zero_state_file_hash)
    , keyring_(keyring)
    , adnl_(adnl)
    , dht_(dht)
    , overlays_(overlays)
    , validator_manager_(validator_manager)
    , client_(client)
    , db_root_(db_root)
    , build_record_clock_{[] { return td::Time::now(); }, [] { return static_cast<td::int64>(td::Clocks::system()); }}
    // The build is read where getVersion reads it, and the version is the one
    // this build validates blocks against.
    , build_record_sender_(zero_state_file_hash, nodeinfo::local_build(GitMetadata::CommitSHA1(), SUPPORTED_VERSION),
                           td::Time::now())
    , started_promise_(std::move(started_promise))
    , opts_(opts)
    , isolation_(is_there(isolation_off_file()))
    , public_limiter_(make_limiter(opts, true))
    , internal_limiter_(make_limiter(opts, false)) {
}

td::actor::ActorOwn<FullNode> FullNode::create(adnl::AdnlNodeIdShort adnl_id, FileHash zero_state_file_hash,
                                               FullNodeOptions opts, td::actor::ActorId<keyring::Keyring> keyring,
                                               td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<dht::Dht> dht,
                                               td::actor::ActorId<overlay::Overlays> overlays,
                                               td::actor::ActorId<ValidatorManagerInterface> validator_manager,
                                               td::actor::ActorId<adnl::AdnlExtClient> client, std::string db_root,
                                               td::Promise<td::Unit> started_promise) {
  return td::actor::create_actor<FullNodeImpl>("fullnode", adnl_id, zero_state_file_hash, opts, keyring, adnl, dht,
                                               overlays, validator_manager, client, db_root,
                                               std::move(started_promise));
}

FullNodeConfig::FullNodeConfig(const tl_object_ptr<tos_api::engine_validator_fullNodeConfig> &obj)
    : ext_messages_broadcast_disabled_(obj->ext_messages_broadcast_disabled_) {
}

tl_object_ptr<tos_api::engine_validator_fullNodeConfig> FullNodeConfig::tl() const {
  return create_tl_object<tos_api::engine_validator_fullNodeConfig>(ext_messages_broadcast_disabled_);
}

bool CustomOverlayParams::send_shard(const ShardIdFull &shard) const {
  return sender_shards_.empty() ||
         std::any_of(sender_shards_.begin(), sender_shards_.end(),
                     [&](const ShardIdFull &our_shard) { return shard_intersects(shard, our_shard); });
}

td::Result<CustomOverlayParams> CustomOverlayParams::fetch(const tos_api::engine_validator_customOverlay &f) {
  CustomOverlayParams c;
  c.name_ = f.name_;
  for (const auto &node : f.nodes_) {
    adnl::AdnlNodeIdShort id{node->adnl_id_};
    c.nodes_.push_back(id);
    if (!node->quic_ip_.empty() || node->quic_port_ != 0) {
      td::IPAddress address;
      if (node->quic_ip_.find('\0') != std::string::npos) {
        return td::Status::Error(PSTRING() << "invalid QUIC address of " << id << ": it contains a NUL");
      }
      TRY_STATUS_PREFIX(address.init_ipv4_port(node->quic_ip_, node->quic_port_),
                        PSTRING() << "invalid QUIC address of " << id << ": ");
      if (!adnl::is_single_host_ipv4(address.get_ipv4())) {
        return td::Status::Error(PSTRING() << "QUIC address of " << id << " is not one of a single host: " << address);
      }
      if (auto [it, inserted] = c.quic_endpoints_.emplace(id, address); !inserted && it->second != address) {
        return td::Status::Error(PSTRING()
                                 << "different QUIC addresses for " << id << ": " << it->second << " and " << address);
      }
    }
    if (node->msg_sender_) {
      c.msg_senders_[adnl::AdnlNodeIdShort{node->adnl_id_}] = node->msg_sender_priority_;
    }
    if (node->block_sender_) {
      c.block_senders_.emplace(node->adnl_id_);
    }
  }
  for (const auto &shard : f.sender_shards_) {
    c.sender_shards_.push_back(create_shard_id(shard));
  }
  c.skip_public_msg_send_ = f.skip_public_msg_send_;
  return c;
}

FullNodeRateLimits FullNode::rate_limits(const FullNodeOptions &opts) {
  return full_node_rate_limits(opts.ratelimit_window_size_, opts.ratelimit_global_, opts.ratelimit_heavy_,
                               opts.ratelimit_medium_);
}

td::Status FullNode::check_rate_limits(const FullNodeOptions &opts) {
  return check_full_node_rate_limits(rate_limits(opts));
}

std::shared_ptr<FullNodeRateLimiter> FullNodeImpl::make_limiter(const FullNodeOptions &opts, bool with_shares) {
  auto limits = rate_limits(opts);
  auto S = check_full_node_rate_limits(limits);
  if (S.is_error()) {
    LOG(ERROR) << "full-node rate limits refuse mandatory requests: " << S;
  }
  return make_full_node_rate_limiter(limits, with_shares);
}

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
