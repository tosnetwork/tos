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
#include <algorithm>
#include <set>
#include <tuple>

#include "auto/tl/tos_api.h"
#include "common/delay.h"
#include "crypto/pq/pq-launch-limits.h"
#include "impl/out-msg-queue-proof.hpp"
#include "net/download-archive-slice.hpp"
#include "net/download-block-new.hpp"
#include "net/download-next-blocks.hpp"
#include "net/download-proof.hpp"
#include "net/download-state.hpp"
#include "net/get-next-key-blocks.hpp"
#include "net/startup-probe.hpp"
#include "td/utils/Random.h"
#include "td/utils/overloaded.h"
#include "tos/tos-io.hpp"
#include "tos/tos-tl.hpp"

#include "download-route.h"
#include "full-node-query-handler.h"
#include "registry-snapshot.h"

namespace tos {

namespace validator {

namespace fullnode {

Neighbour Neighbour::zero = Neighbour{adnl::AdnlNodeIdShort::zero()};

void Neighbour::update_proto_version(tos_api::tosNode_capabilities &q) {
  version_major = q.version_major_;
  version_minor = q.version_minor_;
  flags = q.flags_;
  version_known = true;
}

void Neighbour::got_capabilities(tos_api::tosNode_capabilities &q, double t) {
  update_proto_version(q);
  if (t <= kPingLivenessSeconds) {
    query_success(t);
  } else {
    query_failed();
  }
}

bool Neighbour::request_many(td::Timestamp now) const {
  if (adnl_id.is_zero()) {
    // No neighbour was chosen: the download goes to a random overlay peer, and no
    // entry remembers how it answered, so a batch it ignores would be asked of it
    // again on every attempt. Ask for one block.
    return false;
  }
  if (version_known) {
    return version() >= std::make_pair<td::uint32, td::uint32>(3, 2);
  }
  if (next_blocks_batch == NextBlocksBatch::confirmed) {
    return !retry_batch_at || retry_batch_at.is_in_past(now);
  }
  return next_blocks_batch == NextBlocksBatch::assumed;
}

void Neighbour::note_next_blocks_reply(bool requested_many, NextBlocksReply reply, td::Timestamp now) {
  if (requested_many) {
    switch (reply) {
      case NextBlocksReply::answered:
        next_blocks_batch = NextBlocksBatch::confirmed;
        retry_batch_at = {};
        return;
      case NextBlocksReply::malformed:
        // A reply that is not a batch: the neighbour does not serve the batch query.
        next_blocks_batch = NextBlocksBatch::refused;
        return;
      case NextBlocksReply::none:
        if (next_blocks_batch == NextBlocksBatch::confirmed) {
          // Keep downloading single blocks while giving the batch path time to recover.
          retry_batch_at = td::Timestamp::in(kBatchRetrySeconds, now);
        } else if (next_blocks_batch == NextBlocksBatch::assumed) {
          next_blocks_batch = NextBlocksBatch::suspected;
        }
        return;
    }
    return;
  }
  if (next_blocks_batch != NextBlocksBatch::suspected) {
    return;
  }
  switch (reply) {
    case NextBlocksReply::answered:
    case NextBlocksReply::malformed:
      // The neighbour replies, but left the batch query unanswered.
      next_blocks_batch = NextBlocksBatch::refused;
      return;
    case NextBlocksReply::none:
      // Neither query was answered: the path failed, not the query.
      next_blocks_batch = NextBlocksBatch::assumed;
      return;
  }
}

void Neighbour::query_success(double t) {
  unreliability--;
  if (unreliability < 0) {
    unreliability = 0;
  }
  update_roundtrip(t);
}

void Neighbour::query_failed() {
  unreliability = std::min(unreliability + 1, DownloadRoute::max_unreliability());
}

void Neighbour::update_roundtrip(double t) {
  roundtrip = (t + roundtrip) * 0.5;
}

void DownloadRoute::start(overlay::OverlayIdShort overlay_id) {
  overlay_id_ = overlay_id;
  reload_neighbours_at_ = td::Timestamp::now();
  ping_neighbours_at_ = td::Timestamp::now();
}

td::Timestamp DownloadRoute::alarm() {
  if (reload_neighbours_at_ && reload_neighbours_at_.is_in_past()) {
    reload_neighbours();
    reload_neighbours_at_ = td::Timestamp::in(td::Random::fast(10.0, 30.0));
  }
  if (ping_neighbours_at_ && ping_neighbours_at_.is_in_past()) {
    ping_neighbours();
    ping_neighbours_at_ = td::Timestamp::in(td::Random::fast(0.5, 1.0));
  }
  auto next = td::Timestamp::never();
  next.relax(reload_neighbours_at_);
  next.relax(ping_neighbours_at_);
  return next;
}

void DownloadRoute::log_download(td::Slice what, const std::string &id, adnl::AdnlNodeIdShort from) const {
  VLOG(FULL_NODE_DEBUG) << "asking for " << what << " " << id << " in the " << (on_timeout_ ? "internal" : "public")
                        << " network from " << from;
}

void DownloadRoute::download_next_blocks(BlockHandle handle, td::Promise<BlockHandle> promise) {
  auto &b = choose_neighbour();
  log_download("the blocks after", handle->id().to_str(), b.adnl_id);
  // An external master has no neighbour entry for capability discovery or fallback.
  bool allow_many = client_.empty() && b.request_many();
  auto reply = [this, self = owner(), id = b.adnl_id, allow_many](td::Result<NextBlocksReply> R) {
    // Unset when no query was sent: the block was local or no peer was available.
    if (R.is_ok()) {
      td::actor::send_lambda_later(
          self, [this, id, allow_many, reply = R.move_as_ok()] { got_next_blocks_reply(id, allow_many, reply); });
    }
  };
  td::actor::create_actor<DownloadNextBlocks>(
      PSTRING() << "downloadnextblocks" << handle->id().id, local_id_, overlay_id_, handle, b.adnl_id,
      download_next_priority(), allow_many, validator_manager_, overlays_, client_,
      create_neighbour_promise<BlockHandle>(b, std::move(promise)), td::Promise<NextBlocksReply>(std::move(reply))
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
                                                                        ,
      static_cast<bool>(on_timeout_)
#endif
          )
      .release();
}

void DownloadRoute::download_block(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                   td::Promise<ReceivedBlock> promise) {
  auto &b = choose_neighbour();
  log_download("block", id.to_str(), b.adnl_id);
  td::actor::create_actor<DownloadBlockNew>("downloadreq", id, local_id_, overlay_id_, b.adnl_id, priority, timeout,
                                            validator_manager_, overlays_, adnl_, client_,
                                            create_neighbour_promise(b, std::move(promise))
#ifdef TOS_INTERNAL_ANSWER_FAULT_INJECTION
                                                ,
                                            static_cast<bool>(on_timeout_)
#endif
                                                )
      .release();
}

void DownloadRoute::download_zero_state(BlockIdExt id, td::uint32 priority, td::Timestamp timeout,
                                        td::Promise<DownloadedPersistentState> promise) {
  auto &b = on_timeout_ ? choose_neighbour() : Neighbour::zero;
  log_download("zero state", id.to_str(), b.adnl_id);
  if (on_timeout_) {
    promise = create_neighbour_promise(b, std::move(promise));
  }
  td::actor::create_actor<DownloadState>(PSTRING() << "downloadstatereq" << id.id.to_str(), id, BlockIdExt{},
                                         UnsplitStateType{}, local_id_, overlay_id_, b.adnl_id, priority, timeout,
                                         validator_manager_, overlays_, adnl_, client_, std::move(promise))
      .release();
}

void DownloadRoute::download_persistent_state(BlockIdExt id, BlockIdExt masterchain_block_id, PersistentStateType type,
                                              td::uint32 priority, td::Timestamp timeout,
                                              td::Promise<DownloadedPersistentState> promise) {
  auto &b = choose_neighbour();
  log_download("persistent state", id.to_str(), b.adnl_id);
  if (on_timeout_) {
    promise = create_neighbour_promise(b, std::move(promise));
  }
  td::actor::create_actor<DownloadState>(PSTRING() << "downloadstatereq" << id.id.to_str(), id, masterchain_block_id,
                                         type, local_id_, overlay_id_, b.adnl_id, priority, timeout, validator_manager_,
                                         overlays_, adnl_, client_, std::move(promise))
      .release();
}

void DownloadRoute::download_block_proof(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                         td::Promise<td::BufferSlice> promise) {
  auto &b = choose_neighbour();
  log_download("proof", block_id.to_str(), b.adnl_id);
  td::actor::create_actor<DownloadProof>("downloadproofreq", block_id, false, false, local_id_, overlay_id_, b.adnl_id,
                                         priority, timeout, validator_manager_, overlays_, adnl_, client_,
                                         create_neighbour_promise(b, std::move(promise)))
      .release();
}

void DownloadRoute::download_block_proof_link(BlockIdExt block_id, td::uint32 priority, td::Timestamp timeout,
                                              td::Promise<td::BufferSlice> promise) {
  auto &b = choose_neighbour();
  log_download("proof link", block_id.to_str(), b.adnl_id);
  td::actor::create_actor<DownloadProof>("downloadproofreq", block_id, true, false, local_id_, overlay_id_, b.adnl_id,
                                         priority, timeout, validator_manager_, overlays_, adnl_, client_,
                                         create_neighbour_promise(b, std::move(promise)))
      .release();
}

void DownloadRoute::get_next_key_blocks(BlockIdExt block_id, td::Timestamp timeout,
                                        td::Promise<std::vector<BlockIdExt>> promise) {
  auto &b = choose_neighbour();
  log_download("the key blocks after", block_id.to_str(), b.adnl_id);
  td::actor::create_actor<GetNextKeyBlocks>("next", block_id, 16, local_id_, overlay_id_, b.adnl_id, 1, timeout,
                                            validator_manager_, overlays_, adnl_, client_,
                                            create_neighbour_promise(b, std::move(promise)))
      .release();
}

void DownloadRoute::download_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, ArchiveDownloadDir tmp_dir,
                                     td::Timestamp timeout, td::uint32 window, bool speculative,
                                     td::Promise<std::string> promise) {
  ArchiveRequest request{shard_prefix, masterchain_seqno, td::Timestamp::now()};
  // Split prefixes fan out concurrently. Keep them on the original demand
  // path so sibling downloads cannot exhaust the speculative plan's leases.
  const bool whole = shard_prefix == ShardIdFull{masterchainId} || shard_prefix == ShardIdFull{basechainId, shardIdAll};
  if (window > 1 && client_.empty() && whole) {
    if (!neighbours_.empty()) {
      download_parallel_archive(masterchain_seqno, shard_prefix, std::move(tmp_dir), timeout, window, speculative,
                                std::move(promise), {});
      return;
    }
    auto on_peers = [this, self = owner(), masterchain_seqno, shard_prefix, tmp_dir = std::move(tmp_dir), timeout,
                     window, speculative,
                     promise = std::move(promise)](td::Result<std::vector<adnl::AdnlNodeIdShort>> result) mutable {
      if (result.is_error()) {
        promise.set_error(result.move_as_error());
        return;
      }
      td::actor::send_lambda_later(
          self, [this, masterchain_seqno, shard_prefix, tmp_dir = std::move(tmp_dir), timeout, window, speculative,
                 promise = std::move(promise), peers = result.move_as_ok()]() mutable {
            download_parallel_archive(masterchain_seqno, shard_prefix, std::move(tmp_dir), timeout, window, speculative,
                                      std::move(promise), std::move(peers));
          });
    };
    td::actor::send_closure(overlays_, &overlay::Overlays::get_overlay_random_peers, local_id_, overlay_id_, 4,
                            td::PromiseCreator::lambda(std::move(on_peers)));
    return;
  }
  const auto &b = select_neighbour(neighbours_, 0, 0, &request);
  log_download("archive", PSTRING() << masterchain_seqno << " " << shard_prefix.to_str(), b.adnl_id);
  auto missing = [this, self = owner(), id = b.adnl_id, shard_prefix, masterchain_seqno] {
    td::actor::send_lambda_later(self, [this, id, shard_prefix, masterchain_seqno] {
      note_missing_archive(id, shard_prefix, masterchain_seqno);
    });
  };
  td::actor::create_actor<DownloadArchiveSlice>(
      "archive", masterchain_seqno, shard_prefix, std::move(tmp_dir), local_id_, overlay_id_, b.adnl_id, timeout,
      validator_manager_, overlays_, adnl_, client_, create_neighbour_promise(b, std::move(promise)),
      std::move(missing), DownloadArchiveSlice::Plan{})
      .release();
}

void DownloadRoute::download_parallel_archive(BlockSeqno masterchain_seqno, ShardIdFull shard_prefix,
                                              ArchiveDownloadDir tmp_dir, td::Timestamp timeout, td::uint32 window,
                                              bool speculative, td::Promise<std::string> promise,
                                              std::vector<adnl::AdnlNodeIdShort> discovered) {
  ArchiveRequest request{shard_prefix, masterchain_seqno, td::Timestamp::now()};
  using Id = adnl::AdnlNodeIdShort;
  struct Candidate {
    Id id;
    bool miss, hit;
    unsigned load;
    double penalty;
    size_t tried = 0;
  };
  std::vector<Candidate> choices;
  auto add = [&](Id id, double penalty) {
    bool miss = false, hit = false;
    for (const auto &hint : archive_hints_) {
      if (hint.id == id && hint.range.covers(shard_prefix, masterchain_seqno, request.now)) {
        hit = hint.served;
        miss = !hit;
        break;
      }
    }
    choices.push_back({id, miss, hit, archive_budget_.load(id), penalty});
  };
  for (const auto &[id, peer] : neighbours_) {
    add(id, peer.unreliability + peer.roundtrip);
  }
  // Cold startup can have admitted overlay peers before the first
  // periodic full-node neighbour refresh. Do not change the live peer table.
  if (choices.empty()) {
    std::set<Id> seen;
    for (auto id : discovered) {
      if (!id.is_zero() && id != local_id_ && seen.insert(id).second) {
        add(id, 0.0);
      }
    }
  }
  // The importer can request the same height again after a failed read or
  // rejection of a delivered file. Prefer untried providers, then rotate
  // least recently tried first. Explicit missing-history hints still win.
  // The history holds every candidate there can be. They are either public
  // neighbours or members of an internal overlay: the validators of the
  // previous, the current and the next set. Relays are members too and are
  // counted here, although none of them is a source.
  static_assert(max_neighbours() + kRegistrySets * pq::launch_limits::max_total_validators + kMaxRelays <=
                ArchiveRetryOrder<Id>::capacity);
  auto &attempt = shard_prefix.is_masterchain() ? mc_attempt_ : base_attempt_;
  // Only whole-basechain predictions share a lane with demand. A failed
  // import can reissue that prediction at the same height. Masterchain
  // lookahead spans several heights and must not displace demand history.
  const bool track = !speculative || !shard_prefix.is_masterchain();
  const bool retry = track && attempt && attempt->height == masterchain_seqno;
  if (retry) {
    for (auto &choice : choices) {
      choice.tried = attempt->tried.rank(choice.id);
    }
  }
  std::sort(choices.begin(), choices.end(), [&](const auto &a, const auto &b) {
    if (retry) {
      auto order = [](const auto &c) { return std::make_tuple(c.miss, c.tried, c.id); };
      return order(a) < order(b);
    }
    auto rank = [](const auto &c) { return std::make_tuple(c.miss, c.load, !c.hit, c.penalty, c.id); };
    return rank(a) < rank(b);
  });
  if (choices.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no archive peers"));
    return;
  }
  DownloadArchiveSlice::Plan plan;
  plan.speculative = speculative;
  // A deep window can keep multiple providers busy with independent files.
  // Avoid making two transfers contend on every link in that case.
  const auto eligible = std::count_if(choices.begin(), choices.end(), [](const Candidate &c) { return !c.miss; });
  const bool distribute = speculative && shard_prefix.is_masterchain() && distribute_archive_files(window, eligible);
  for (const auto &candidate : choices) {
    if (!plan.sources.empty() && (candidate.miss || (!speculative && choices.front().hit))) {
      break;
    }
    if (auto lease = archive_budget_.acquire(candidate.id, speculative || !plan.sources.empty())) {
      plan.sources.push_back({candidate.id, std::move(lease)});
      if (retry || distribute || plan.sources.size() == 2) {
        break;
      }
    }
  }
  if (plan.sources.empty()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "archive peer budget busy"));
    return;
  }
  plan.feedback = [this, self = owner(), shard_prefix, masterchain_seqno](Id id, bool served) {
    td::actor::send_lambda_later(self, [this, id, shard_prefix, masterchain_seqno, served] {
      note_parallel_archive(id, shard_prefix, masterchain_seqno, served);
    });
  };
  auto primary = plan.sources.front().id;
  for (const auto &source : plan.sources) {
    log_download("archive", PSTRING() << masterchain_seqno << " " << shard_prefix.to_str(), source.id);
  }
  if (track) {
    const td::uint64 generation = attempt ? attempt->generation + 1 : 1;
    if (!retry) {
      attempt.emplace();
      attempt->height = masterchain_seqno;
    }
    attempt->generation = generation;
    attempt->tried.record(primary);
    if (plan.sources.size() > 1) {
      plan.record_probe = [this, self = owner(), master = shard_prefix.is_masterchain(), generation](Id id) {
        td::actor::send_lambda_later(self,
                                     [this, master, generation, id] { record_archive_probe(master, generation, id); });
      };
    }
  }
  td::actor::create_actor<DownloadArchiveSlice>("archive", masterchain_seqno, shard_prefix, std::move(tmp_dir),
                                                local_id_, overlay_id_, primary, timeout, validator_manager_, overlays_,
                                                adnl_, client_, std::move(promise), nullptr, std::move(plan))
      .release();
}

void DownloadRoute::probe_next_masterchain_block(BlockIdExt prev, td::Timestamp deadline, td::uint32 probe_budget,
                                                 td::Promise<startup_catchup::RoundResult> promise) {
  // Distinct peers of this overlay, one probe actor each.
  class Transport : public StartupDiscoveryRound::Transport {
   public:
    Transport(adnl::AdnlNodeIdShort local_id, overlay::OverlayIdShort overlay_id,
              td::actor::ActorId<ValidatorManagerInterface> manager, td::actor::ActorId<overlay::Overlays> overlays)
        : local_id_(local_id), overlay_id_(overlay_id), manager_(manager), overlays_(overlays) {
    }
    void get_peers(td::uint32 count, td::Promise<std::vector<adnl::AdnlNodeIdShort>> promise) override {
      td::actor::send_closure(overlays_, &overlay::Overlays::get_overlay_random_peers, local_id_, overlay_id_, count,
                              std::move(promise));
    }
    void probe(adnl::AdnlNodeIdShort peer, BlockIdExt prev, td::Timestamp deadline,
               td::Promise<startup_catchup::ProbeAnswer> promise) override {
      td::actor::create_actor<ProbeNextMasterchainBlock>("startupprobe", local_id_, overlay_id_, prev, peer, deadline,
                                                         manager_, overlays_, std::move(promise))
          .release();
    }

   private:
    adnl::AdnlNodeIdShort local_id_;
    overlay::OverlayIdShort overlay_id_;
    td::actor::ActorId<ValidatorManagerInterface> manager_;
    td::actor::ActorId<overlay::Overlays> overlays_;
  };
  td::actor::create_actor<StartupDiscoveryRound>(
      "startupdiscovery", prev, deadline, probe_budget,
      std::make_unique<Transport>(local_id_, overlay_id_, validator_manager_, overlays_), std::move(promise))
      .release();
}

void DownloadRoute::download_out_msg_queue_proof(ShardIdFull dst_shard, std::vector<BlockIdExt> blocks,
                                                 block::ImportedMsgQueueLimits limits, td::Timestamp timeout,
                                                 td::Promise<std::vector<td::Ref<OutMsgQueueProof>>> promise) {
  // TODO: maybe more complex download (like other requests here)
  auto &b = choose_neighbour(3, 0);  // Required version: 3.0
  if (b.adnl_id == adnl::AdnlNodeIdShort::zero()) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no nodes"));
    return;
  }
  std::vector<tl_object_ptr<tos_api::tosNode_blockIdExt>> blocks_tl;
  for (const BlockIdExt &id : blocks) {
    blocks_tl.push_back(create_tl_block_id(id));
  }
  td::BufferSlice query = create_serialize_tl_object<tos_api::tosNode_getOutMsgQueueProof>(
      create_tl_shard_id(dst_shard), std::move(blocks_tl),
      create_tl_object<tos_api::tosNode_importedMsgQueueLimits>(limits.max_bytes, limits.max_msgs));

  auto P = td::PromiseCreator::lambda(
      [=, promise = std::move(promise), blocks = std::move(blocks)](td::Result<td::BufferSlice> R) mutable {
        if (R.is_error()) {
          promise.set_result(R.move_as_error());
          return;
        }
        TRY_RESULT_PROMISE(promise, f, fetch_tl_object<tos_api::tosNode_OutMsgQueueProof>(R.move_as_ok(), true));
        tos_api::downcast_call(
            *f, td::overloaded(
                    [&](tos_api::tosNode_outMsgQueueProofEmpty &x) {
                      promise.set_error(td::Status::Error("node doesn't have this block"));
                    },
                    [&](tos_api::tosNode_outMsgQueueProof &x) {
                      delay_action(
                          [=, promise = std::move(promise), blocks = std::move(blocks), x = std::move(x)]() mutable {
                            promise.set_result(OutMsgQueueProof::fetch(dst_shard, blocks, limits, x));
                          },
                          td::Timestamp::now());
                    }));
      });
  td::actor::send_closure(overlays_, &overlay::Overlays::send_query, b.adnl_id, local_id_, overlay_id_, "get_msg_queue",
                          std::move(P), timeout, std::move(query), 1 << 22);
}

void DownloadRoute::remove_neighbour(adnl::AdnlNodeIdShort id) {
  neighbours_.erase(id);
}

void DownloadRoute::reload_neighbours() {
  auto P = td::PromiseCreator::lambda([this, self = owner()](td::Result<std::vector<adnl::AdnlNodeIdShort>> R) {
    if (R.is_error()) {
      return;
    }
    auto vec = R.move_as_ok();
    if (vec.size() == 0) {
      return;
    } else {
      td::actor::send_lambda_later(self, [this, vec = std::move(vec)]() mutable { got_neighbours(std::move(vec)); });
    }
  });
  td::actor::send_closure(overlays_, &overlay::Overlays::get_overlay_random_peers, local_id_, overlay_id_,
                          max_neighbours(), std::move(P));
}

void DownloadRoute::got_neighbours(std::vector<adnl::AdnlNodeIdShort> vec) {
  bool ex = false;

  for (auto &el : vec) {
    auto it = neighbours_.find(el);
    if (it != neighbours_.end()) {
      continue;
    }
    if (neighbours_.size() == max_neighbours()) {
      adnl::AdnlNodeIdShort a = adnl::AdnlNodeIdShort::zero();
      adnl::AdnlNodeIdShort b = adnl::AdnlNodeIdShort::zero();
      td::uint32 cnt = 0;
      double u = 0;
      for (auto &n : neighbours_) {
        if (n.second.unreliability > u) {
          u = n.second.unreliability;
          a = n.first;
        }
        if (td::Random::fast(0, cnt++) == 0) {
          b = n.first;
        }
      }

      if (u > stop_unreliability()) {
        neighbours_.erase(a);
      } else {
        neighbours_.erase(b);
        ex = true;
      }
    }
    neighbours_.emplace(el, Neighbour{el});
    if (ex) {
      break;
    }
  }
}

const Neighbour &DownloadRoute::choose_neighbour(td::uint32 required_version_major,
                                                 td::uint32 required_version_minor) const {
  return select_neighbour(neighbours_, required_version_major, required_version_minor, nullptr);
}

void DownloadRoute::record_archive_probe(bool master, td::uint64 generation, adnl::AdnlNodeIdShort id) {
  auto &attempt = master ? mc_attempt_ : base_attempt_;
  if (attempt && attempt->generation == generation) {
    attempt->tried.record(id);
  }
}

void DownloadRoute::note_parallel_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno, bool served) {
  // A peer may supply masterchain history but lack the requested shard, or vice versa.
  // Keep feedback through cold discovery without admitting or retaining a peer.
  const auto now = td::Timestamp::now();
  auto stale = [&](const ArchiveHint &hint) {
    return hint.range.until.at() <= now.at() || (hint.id == id && hint.range.shard == shard);
  };
  archive_hints_.erase(std::remove_if(archive_hints_.begin(), archive_hints_.end(), stale), archive_hints_.end());
  if (archive_hints_.size() >= 32) {
    archive_hints_.erase(archive_hints_.begin());
  }
  archive_hints_.push_back({id, {shard, seqno, td::Timestamp::in(30.0)}, served});
}

void DownloadRoute::note_missing_archive(adnl::AdnlNodeIdShort id, ShardIdFull shard, BlockSeqno seqno) {
  if (id.is_zero()) {
    return;
  }
  auto it = neighbours_.find(id);
  if (it != neighbours_.end()) {
    it->second.archive_miss = Neighbour::ArchiveMiss{shard, seqno, td::Timestamp::in(30.0)};
  }
}

const Neighbour &DownloadRoute::select_neighbour(const std::map<adnl::AdnlNodeIdShort, Neighbour> &peers,
                                                 td::uint32 required_version_major, td::uint32 required_version_minor,
                                                 const ArchiveRequest *archive) {
  if (peers.size() == 0) {
    return Neighbour::zero;
  }
  auto supports = [&](const Neighbour &n) {
    return n.version_major > required_version_major ||
           (n.version_major == required_version_major && n.version_minor >= required_version_minor);
  };
  auto missed = [&](const Neighbour &n) {
    return archive && n.archive_miss && n.archive_miss->covers(archive->shard, archive->seqno, archive->now);
  };
  // A miss can also mean a package has not yet been published. Never
  // exclude the last eligible peer or alter selection for other queries.
  const bool prefer_alternatives = archive && std::any_of(peers.begin(), peers.end(), [&](const auto &item) {
                                     return supports(item.second) && !missed(item.second);
                                   });
  auto is_eligible = [&](const Neighbour &n) { return supports(n) && !(prefer_alternatives && missed(n)); };

  double min_unreliability = 1e9;
  for (auto &[_, x] : peers) {
    if (!is_eligible(x)) {
      continue;
    }
    min_unreliability = std::min(min_unreliability, x.unreliability);
  }
  const Neighbour *best = nullptr;
  td::uint32 sum = 0;

  for (auto &[_, x] : peers) {
    if (!is_eligible(x)) {
      continue;
    }
    auto unr = static_cast<td::uint32>(x.unreliability - min_unreliability);

    if (x.version_major < FullNodeQueryHandler::proto_version_major()) {
      unr += 4;
    } else if (x.version_major == FullNodeQueryHandler::proto_version_major() &&
               x.version_minor < FullNodeQueryHandler::proto_version_minor()) {
      unr += 2;
    }

    auto f = static_cast<td::uint32>(fail_unreliability());

    if (unr <= f) {
      auto w = 1 << (f - unr);
      sum += w;
      if (td::Random::fast(0, sum - 1) <= w - 1) {
        best = &x;
      }
    }
  }
  if (best) {
    return *best;
  }
  return Neighbour::zero;
}

void DownloadRoute::update_neighbour_stats(adnl::AdnlNodeIdShort adnl_id, double t, bool success) {
  auto it = neighbours_.find(adnl_id);
  if (it != neighbours_.end()) {
    if (success) {
      it->second.query_success(t);
    } else {
      it->second.query_failed();
    }
  }
}

void DownloadRoute::got_neighbour_capabilities(adnl::AdnlNodeIdShort adnl_id, double t, td::BufferSlice data) {
  auto it = neighbours_.find(adnl_id);
  if (it == neighbours_.end()) {
    return;
  }
  auto F = fetch_tl_object<tos_api::tosNode_capabilities>(std::move(data), true);
  if (F.is_error()) {
    it->second.query_failed();
  } else {
    it->second.got_capabilities(*F.ok(), t);
  }
}

void DownloadRoute::got_next_blocks_reply(adnl::AdnlNodeIdShort adnl_id, bool requested_many, NextBlocksReply reply) {
  auto it = neighbours_.find(adnl_id);
  if (it == neighbours_.end()) {
    return;
  }
  it->second.note_next_blocks_reply(requested_many, reply);
}

void DownloadRoute::ping_neighbours() {
  if (neighbours_.size() == 0) {
    return;
  }
  td::uint32 max_cnt = 6;
  if (max_cnt > neighbours_.size()) {
    max_cnt = td::narrow_cast<td::uint32>(neighbours_.size());
  }
  auto it = neighbours_.lower_bound(last_pinged_neighbour_);
  while (max_cnt > 0) {
    if (it == neighbours_.end()) {
      it = neighbours_.begin();
    }

    auto P = td::PromiseCreator::lambda(
        [this, self = owner(), start_time = td::Time::now(), id = it->first](td::Result<td::BufferSlice> R) {
          const double t = td::Time::now() - start_time;
          if (R.is_error()) {
            td::actor::send_lambda_later(self, [this, id, t] { update_neighbour_stats(id, t, false); });
          } else {
            td::actor::send_lambda_later(self, [this, id, t, data = R.move_as_ok()]() mutable {
              got_neighbour_capabilities(id, t, std::move(data));
            });
          }
        });
    // The reply is awaited for its version longer than a ping may take to count as
    // live: got_neighbour_capabilities still counts a reply after
    // Neighbour::kPingLivenessSeconds as a failed ping.
    td::BufferSlice q = create_serialize_tl_object<tos_api::tosNode_getCapabilities>();
    td::actor::send_closure(overlays_, &overlay::Overlays::send_query, it->first, local_id_, overlay_id_,
                            "get_prepare_block", std::move(P), td::Timestamp::in(Neighbour::kPingVersionSeconds),
                            std::move(q), adnl::Adnl::huge_packet_max_size());

    last_pinged_neighbour_ = it->first;
    it++;
    max_cnt--;
  }
}

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
