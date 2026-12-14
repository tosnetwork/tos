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
*/

#include "block/validator-session-members.h"

#include "collator-node-limits.h"
#include "collator-node-session.hpp"
#include "collator-node.hpp"
#include "fabric.h"
#include "utils.hpp"

namespace tos::validator {

static BlockSeqno get_next_block_seqno(const std::vector<BlockIdExt>& prev) {
  if (prev.size() == 1) {
    return prev[0].seqno() + 1;
  }
  CHECK(prev.size() == 2);
  return std::max(prev[0].seqno(), prev[1].seqno()) + 1;
}

CollatorNodeSession::CollatorNodeSession(ShardIdFull shard, std::vector<BlockIdExt> prev,
                                         td::Ref<block::ValidatorSet> validator_set,
                                         BlockIdExt min_masterchain_block_id, bool can_generate,
                                         Ref<MasterchainState> state, adnl::AdnlNodeIdShort local_id,
                                         td::Ref<ValidatorManagerOptions> opts,
                                         td::actor::ActorId<ValidatorManager> manager,
                                         td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<quic::QuicSender> quic)
    : shard_(shard)
    , prev_(std::move(prev))
    , validator_set_(validator_set)
    , min_masterchain_block_id_(min_masterchain_block_id)
    , can_generate_(can_generate)
    , local_id_(local_id)
    , opts_(opts)
    , manager_(manager)
    , adnl_(adnl)
    , quic_(quic)
    , next_block_seqno_(get_next_block_seqno(prev_)) {
  // Every set member may legitimately coalesce onto one block, plus this
  // session's internal request and a margin for retries.
  size_t validator_count = validator_set_->export_vector().size();
  max_waiters_per_collation_ = validator_count + 16;
  // A generous ceiling on distinct cached prev sets: a few per live seqno
  // across the window, scaled by the set, never below a floor.
  max_cache_entries_ = std::max<size_t>(64, validator_count * 4);
  update_masterchain_config(state);
}

void CollatorNodeSession::start_up() {
  LOG(INFO) << "Starting collator node session, shard " << shard_.to_str() << ", cc_seqno "
            << validator_set_->get_catchain_seqno() << ", next block seqno " << next_block_seqno_;

  if (can_generate_) {
    generate_block(prev_, {}, td::Timestamp::in(10.0), [](td::Result<BlockCandidate>) {});
  }
}

void CollatorNodeSession::tear_down() {
  LOG(INFO) << "Finishing collator node session, shard " << shard_.to_str() << ", cc_seqno "
            << validator_set_->get_catchain_seqno();
  for (auto& [_, entry] : cache_) {
    entry->cancel(td::Status::Error("validator session finished"));
  }
}

void CollatorNodeSession::new_shard_block_accepted(BlockIdExt block_id, bool can_generate) {
  CHECK(block_id.shard_full() == shard_);
  can_generate_ = can_generate;
  if (next_block_seqno_ > block_id.seqno()) {
    return;
  }
  LOG(DEBUG) << "New shard block " << block_id.to_str();
  next_block_seqno_ = block_id.seqno() + 1;
  prev_ = {block_id};

  while (!cache_.empty()) {
    auto& [cache_prev, entry] = *cache_.begin();
    if (entry->block_seqno < next_block_seqno_) {
      entry->cancel(td::Status::Error(PSTRING() << "next block seqno " << entry->block_seqno << " is too old, expected "
                                                << next_block_seqno_));
    } else if (entry->block_seqno == next_block_seqno_ && prev_ != cache_prev) {
      entry->cancel(td::Status::Error(PSTRING() << "invalid prev blocks for seqno " << entry->block_seqno));
    } else {
      break;
    }
    if (!entry->has_external_query_at && entry->has_internal_query_at) {
      LOG(INFO) << "generate block query"
                << ": shard=" << shard_.to_str() << ", cc_seqno=" << validator_set_->get_catchain_seqno()
                << ", next_block_seqno=" << entry->block_seqno
                << ": nobody asked for block, but we tried to generate it";
    }
    if (entry->has_external_query_at && !entry->has_internal_query_at) {
      LOG(INFO) << "generate block query"
                << ": shard=" << shard_.to_str() << ", cc_seqno=" << validator_set_->get_catchain_seqno()
                << ", next_block_seqno=" << entry->block_seqno
                << ": somebody asked for block we didn't even try to generate";
    }
    cache_.erase(cache_.begin());
  }

  if (can_generate_) {
    generate_block(prev_, {}, td::Timestamp::in(10.0), [](td::Result<BlockCandidate>) {});
  }
}

void CollatorNodeSession::update_masterchain_config(td::Ref<MasterchainState> state) {
  ValidatorSessionConfig config = state->get_consensus_config();
  proto_version_ = config.proto_version;
  max_candidate_size_ = config.max_block_size + config.max_collated_data_size + 1024;
}

void CollatorNodeSession::generate_block(std::vector<BlockIdExt> prev_blocks,
                                         td::optional<BlockCandidatePriority> o_priority, td::Timestamp timeout,
                                         td::Promise<BlockCandidate> promise) {
  bool is_external = !o_priority;
  BlockSeqno block_seqno = get_next_block_seqno(prev_blocks);
  if (next_block_seqno_ > block_seqno) {
    promise.set_error(td::Status::Error(PSTRING() << "next block seqno " << block_seqno << " is too old, expected "
                                                  << next_block_seqno_));
    return;
  }
  if (next_block_seqno_ == block_seqno && prev_ != prev_blocks) {
    promise.set_error(td::Status::Error("invalid prev_blocks"));
    return;
  }
  if (next_block_seqno_ + 10 < block_seqno) {
    promise.set_error(td::Status::Error(PSTRING() << "next block seqno " << block_seqno << " is too new, current is "
                                                  << next_block_seqno_));
    return;
  }

  static auto prefix_inner = [](td::StringBuilder& sb, const ShardIdFull& shard, CatchainSeqno cc_seqno,
                                BlockSeqno block_seqno, const td::optional<BlockCandidatePriority>& o_priority) {
    sb << "generate block query"
       << ": shard=" << shard.to_str() << ", cc_seqno=" << cc_seqno << ", next_block_seqno=" << block_seqno;
    if (o_priority) {
      sb << " external{";
      sb << "round_offset=" << o_priority.value().round - o_priority.value().first_block_round
         << ",priority=" << o_priority.value().priority;
      sb << ",first_block_round=" << o_priority.value().first_block_round;
      sb << "}";
    } else {
      sb << " internal";
    }
  };
  auto prefix = [&](td::StringBuilder& sb) {
    prefix_inner(sb, shard_, validator_set_->get_catchain_seqno(), block_seqno, o_priority);
  };

  std::shared_ptr<CacheEntry> cache_entry;
  if (auto it = cache_.find(prev_blocks); it != cache_.end()) {
    cache_entry = it->second;
  } else {
    // Bound the total cache. Legitimate collation touches only the real chain
    // shape (a handful of prev sets per seqno); a new entry beyond the cap
    // means a requester is probing many distinct prev sets, so refuse rather
    // than let the map (and its stored candidates) grow. find() above avoids
    // operator[] inserting an empty entry just by looking up.
    if (cache_.size() >= max_cache_entries_) {
      FLOG(INFO) {
        prefix(sb);
        sb << ": refusing query, collation cache is full (" << cache_.size() << ")";
      };
      promise.set_error(td::Status::Error(ErrorCode::notready, "collator busy: collation cache is full"));
      return;
    }
    cache_entry = cache_[prev_blocks] = std::make_shared<CacheEntry>();
    cache_entry->key = prev_blocks;
  }
  if (is_external && !cache_entry->has_external_query_at) {
    cache_entry->has_external_query_at = td::Timestamp::now();
    if (cache_entry->has_internal_query_at && cache_entry->has_external_query_at) {
      FLOG(INFO) {
        prefix(sb);
        sb << ": got external query " << cache_entry->has_external_query_at - cache_entry->has_internal_query_at
           << "s  after internal query [WON]";
      };
    }
  }
  if (!is_external && !cache_entry->has_internal_query_at) {
    cache_entry->has_internal_query_at = td::Timestamp::now();
    if (cache_entry->has_internal_query_at && cache_entry->has_external_query_at) {
      FLOG(INFO) {
        prefix(sb);
        sb << ": got internal query " << cache_entry->has_internal_query_at - cache_entry->has_external_query_at
           << "s after external query [LOST]";
      };
    }
  }
  if (cache_entry->result) {
    auto has_result_ago = td::Timestamp::now() - cache_entry->has_result_at;
    FLOG(INFO) {
      prefix(sb);
      sb << ": using cached result " << " generated " << has_result_ago << "s ago";
      sb << (is_external ? " for external query [WON]" : " for internal query ");
    };
    promise.set_result(cache_entry->result.value().clone());
    return;
  }

  // Bound the number of callers coalesced onto one in-flight collation. This
  // check precedes the started/concurrency handling below because identical
  // requests share a single cache entry and so bypass the concurrency cap; an
  // uncapped waiter vector would grow with the request flood, and each waiter
  // drives its own creator-rewrite and candidate persist at completion.
  if (cache_entry->promises.size() >= max_waiters_per_collation_) {
    FLOG(INFO) {
      prefix(sb);
      sb << ": refusing query, " << cache_entry->promises.size() << " callers already waiting";
    };
    promise.set_error(td::Status::Error(ErrorCode::notready, "collator busy: too many callers for this block"));
    return;
  }
  cache_entry->promises.push_back(std::move(promise));

  if (cache_entry->started) {
    FLOG(INFO) {
      prefix(sb);
      sb << ": collation in progress, waiting";
    };
    return;
  }

  // Bound concurrent collations. Each distinct prev_blocks vector starts its
  // own Collator, and for block_seqno in next_block_seqno_+1..+10 the prev
  // hashes need not match any real block, so a single authorized requester
  // can mint unlimited distinct cache keys and spawn a Collator per key. Cap
  // the number of in-flight collations; requests beyond the cap are refused
  // (the requester retries) rather than allowed to exhaust CPU and memory.
  // Identical requests still coalesce onto the started entry above.
  size_t in_flight = 0;
  for (const auto& [_, entry] : cache_) {
    if (collation_slot_in_flight(CollationSlot{entry->started, static_cast<bool>(entry->result)})) {
      ++in_flight;
    }
  }
  if (at_capacity(in_flight, MAX_CONCURRENT_COLLATIONS)) {
    FLOG(INFO) {
      prefix(sb);
      sb << ": refusing collation, " << in_flight << " already in flight";
    };
    auto promises = std::move(cache_entry->promises);
    cache_.erase(prev_blocks);
    for (auto& p : promises) {
      p.set_error(td::Status::Error(ErrorCode::notready, "collator busy: too many concurrent collations"));
    }
    return;
  }

  FLOG(INFO) {
    prefix(sb);
    sb << ": starting collation";
  };
  cache_entry->started = true;
  cache_entry->block_seqno = block_seqno;
  run_collate_query(
      CollateParams{
          .shard = shard_,
          .min_masterchain_block_id = min_masterchain_block_id_,
          .prev = std::move(prev_blocks),
          .validator_set = validator_set_,
          .collator_opts = opts_->get_collator_options(),
          .collator_node_id = local_id_,
          .skip_store_candidate = true,
          .hard_timeout = timeout,
      },
      manager_, cache_entry->cancellation_token_source.get_cancellation_token(),
      [=, shard = shard_, cc_seqno = validator_set_->get_catchain_seqno(), SelfId = actor_id(this),
       timer = td::Timer{}](td::Result<BlockCandidate> R) mutable {
        FLOG(INFO) {
          prefix_inner(sb, shard, cc_seqno, block_seqno, o_priority);
          sb << ": " << (R.is_ok() ? "OK" : R.error().to_string()) << " time=" << timer.elapsed();
        };
        td::actor::send_closure(SelfId, &CollatorNodeSession::process_result, cache_entry, std::move(R));
      });
}

void CollatorNodeSession::process_result(std::shared_ptr<CacheEntry> cache_entry, td::Result<BlockCandidate> R) {
  if (R.is_error()) {
    cache_entry->started = false;
    for (auto& p : cache_entry->promises) {
      p.set_error(R.error().clone());
    }
    cache_entry->promises.clear();
    // A failed collation caches nothing worth keeping. Drop the entry so a
    // requester streaming distinct-but-invalid prev_blocks cannot accumulate
    // dead entries: once started clears they no longer count against the
    // concurrency cap, and the seqno-ordered cleanup may never reach them.
    cache_.erase(cache_entry->key);
    return;
  }
  {
    cache_entry->result = R.move_as_ok();
    cache_entry->has_result_at = td::Timestamp::now();
    for (auto& p : cache_entry->promises) {
      p.set_result(cache_entry->result.value().clone());
    }
  }
  cache_entry->promises.clear();
}

void CollatorNodeSession::process_request(adnl::AdnlNodeIdShort src, std::vector<BlockIdExt> prev_blocks,
                                          BlockCandidatePriority priority, ValidatorId creator, td::Timestamp timeout,
                                          td::Promise<BlockCandidate> promise) {
  // The requester chooses the block's created_by (creator); the response path
  // rewrites the candidate to it and persists a record keyed by the resulting
  // block id. An arbitrary creator would let one authorized validator mint
  // unbounded distinct records (and pay the rewrite cost) for a single block.
  // Require the creator to be a member of this group's validator set, which
  // bounds the distinct creators -- and thus the stored records -- to the set.
  // Membership and the transport identity the request arrived on have to agree; the
  // rule itself lives next to the set so a test can exercise this exact decision.
  if (auto status = block::authorise_collate_request(*validator_set_, creator, src.bits256_value());
      status.is_error()) {
    promise.set_error(td::Status::Error(ErrorCode::error, status.message()));
    return;
  }
  generate_block(std::move(prev_blocks), priority, timeout, std::move(promise));
}

void CollatorNodeSession::CacheEntry::cancel(td::Status reason) {
  for (auto& promise : promises) {
    promise.set_error(reason.clone());
  }
  promises.clear();
  cancellation_token_source.cancel();
}

}  // namespace tos::validator
