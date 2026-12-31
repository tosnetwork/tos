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
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <sstream>

#include "auto/tl/tos_api.h"
#include "net/download-archive-slice.hpp"
#include "td/utils/filesystem.h"
#include "td/utils/misc.h"
#include "td/utils/overloaded.h"
#include "td/utils/port/Clocks.h"
#include "td/utils/port/Stat.h"
#include "td/utils/port/path.h"
#include "tl-utils/common-utils.hpp"
#include "tos/tos-tl.hpp"

#include "test-archive-load.h"

namespace tos::validator::fullnode {

std::string ArchiveLoad::Counts::to_json() const {
  return PSTRING() << "{\"asked\":" << asked << ",\"answered\":" << answered << ",\"empty\":" << empty
                   << ",\"failed\":" << failed << ",\"bytes\":" << bytes << "}";
}

void ArchiveLoad::run(td::actor::ActorId<FullNodeFastSyncOverlay> overlay_actor, adnl::AdnlNodeIdShort local_id,
                      ShardIdFull shard, overlay::OverlayIdShort overlay_id,
                      td::actor::ActorId<overlay::Overlays> overlays, td::actor::ActorId<adnl::Adnl> adnl,
                      td::actor::ActorId<ValidatorManagerInterface> validator_manager) {
  if (std::getenv("TOS_TEST_ARCHIVE_LOAD") != nullptr) {
    // It ends when the overlay does.
    td::actor::create_actor<ArchiveLoad>("archiveload", overlay_actor, local_id, shard, overlay_id, overlays, adnl,
                                         validator_manager)
        .release();
  }
}

void ArchiveLoad::start_up() {
  if (const char *file = std::getenv("TOS_TEST_ARCHIVE_LOAD"); file != nullptr) {
    file_ = file;
  }
  last_tick_ = next_second_ = td::Timestamp::now();
  alarm_timestamp() = td::Timestamp::now();
}

td::Result<ArchiveLoad::Orders> ArchiveLoad::read_orders() const {
  TRY_RESULT(text, td::read_file_str(file_));
  Orders orders;
  std::istringstream lines{text};
  for (std::string word, value; lines >> word >> value;) {
    if (word == "target") {
      td::Bits256 id;
      if (id.from_hex(value) != 256) {
        return td::Status::Error("the target is no identity");
      }
      orders.target = adnl::AdnlNodeIdShort{id};
    } else if (word == "archive") {
      TRY_RESULT(seqno, td::to_integer_safe<BlockSeqno>(value));
      orders.archives.push_back(seqno);
    } else if (word == "block") {
      TRY_RESULT(id, BlockIdExt::from_str(value));
      if (shard_intersects(id.shard_full(), shard_)) {
        orders.blocks.push_back(id);
      }
    } else if (word == "store") {
      orders.store = value;
    } else if (word == "masterchain" || word == "shard" || word == "blocks") {
      TRY_RESULT(rate, td::to_integer_safe<td::uint32>(value));
      if (word == "blocks") {
        orders.block_rate = rate;
      } else if ((word == "masterchain") == shard_.is_masterchain()) {
        orders.archive_rate = rate;
      }
    } else {
      return td::Status::Error("unknown word " + word);
    }
  }
  if (orders.target.is_zero()) {
    return td::Status::Error("no target");
  }
  return orders;
}

void ArchiveLoad::alarm() {
  auto now = td::Timestamp::now();
  if (next_second_.is_in_past()) {
    once_a_second();
    next_second_ = td::Timestamp::in(1.0);
  }
  // A late tick asks for what is due, but for no more than a second of it.
  double passed = std::min(1.0, now.at() - last_tick_.at());
  last_tick_ = now;
  if (orders_ && orders_->store.empty()) {
    if (!orders_->archives.empty()) {
      archives_due_ += orders_->archive_rate * passed;
    }
    if (!orders_->blocks.empty()) {
      blocks_due_ += orders_->block_rate * passed;
    }
    for (; archives_due_ >= 1; archives_due_ -= 1) {
      ask_for_archive();
    }
    for (; blocks_due_ >= 1; blocks_due_ -= 1) {
      ask_for_block();
    }
  } else if (orders_ && !storing_ && store_at_.is_in_past()) {
    store_next();
  }
  alarm_timestamp() = td::Timestamp::in(kTick);
}

void ArchiveLoad::once_a_second() {
  // The overlay may have been replaced by a new one, which has a client of its own.
  td::actor::send_closure(
      overlay_actor_, &FullNodeFastSyncOverlay::get_sources,
      td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<std::vector<InternalSource>> R) {
        if (R.is_error()) {
          td::actor::send_closure(SelfId, &ArchiveLoad::overlay_gone);
        }
      }));
  if (td::stat(file_).is_error()) {
    orders_ = std::nullopt;
    // The archives may have other numbers by the time the next orders come.
    archive_ids_.clear();
  } else if (auto orders = read_orders(); orders.is_error()) {
    LOG(ERROR) << "Archive load: " << file_ << ": " << orders.error();
    orders_ = std::nullopt;
  } else {
    if (!orders_ || orders_->target != orders.ok().target) {
      archive_ids_.clear();
    }
    orders_ = orders.move_as_ok();
  }
  write_counts();
}

void ArchiveLoad::write_counts() {
  std::ofstream log(PSTRING() << file_ << "." << (shard_.is_masterchain() ? "masterchain" : "shard") << ".log",
                    std::ios::app);
  log << "{\"at\":" << std::to_string(td::Clocks::system()) << ",\"slices\":" << slices_.to_json()
      << ",\"blocks\":" << blocks_.to_json() << ",\"stored\":" << next_to_store_
      << ",\"failed_to_store\":" << failed_to_store_ << "}\n";
}

void ArchiveLoad::overlay_gone() {
  stop();
}

template <typename Done>
void ArchiveLoad::ask(td::BufferSlice query, Done done) {
  pending_++;
  td::actor::send_closure(overlays_, &overlay::Overlays::send_query, orders_->target, local_id_, overlay_id_,
                          "archive_load", td::PromiseCreator::lambda(std::move(done)), td::Timestamp::in(kTimeout),
                          std::move(query), static_cast<td::uint64>(FullNode::max_block_size()) + kSliceSize);
}

void ArchiveLoad::ask_for_archive() {
  auto seqno = orders_->archives[next_archive_++ % orders_->archives.size()];
  if (pending_ >= kMaxPending) {
    return;
  }
  auto known = archive_ids_.find(seqno);
  if (known == archive_ids_.end()) {
    archive_ids_[seqno] = std::nullopt;
    auto query = shard_.is_masterchain() ? create_serialize_tl_object<tos_api::tosNode_getArchiveInfo>(seqno)
                                         : create_serialize_tl_object<tos_api::tosNode_getShardArchiveInfo>(
                                               seqno, create_tl_shard_id(shard_));
    ask(std::move(query), [SelfId = actor_id(this), seqno](td::Result<td::BufferSlice> R) {
      td::actor::send_closure(SelfId, &ArchiveLoad::got_archive_id, seqno, std::move(R));
    });
    return;
  }
  if (!known->second) {
    return;
  }
  // Always the first slice: the last one of an archive is not full.
  slices_.asked++;
  ask(create_serialize_tl_object<tos_api::tosNode_getArchiveSlice>(*known->second, 0, kSliceSize),
      [SelfId = actor_id(this)](td::Result<td::BufferSlice> R) {
        td::actor::send_closure(SelfId, &ArchiveLoad::got_slice, std::move(R));
      });
}

void ArchiveLoad::got_archive_id(BlockSeqno seqno, td::Result<td::BufferSlice> answer) {
  pending_--;
  std::optional<td::uint64> id;
  if (answer.is_ok()) {
    if (auto info = fetch_tl_object<tos_api::tosNode_ArchiveInfo>(answer.move_as_ok(), true); info.is_ok()) {
      tos_api::downcast_call(*info.ok(),
                             td::overloaded([&](const tos_api::tosNode_archiveInfo &found) { id = found.id_; },
                                            [&](const tos_api::tosNode_archiveNotFound &) {
                                              LOG(ERROR) << "Archive load: the target has no archive " << seqno;
                                            }));
    }
  }
  if (id) {
    archive_ids_[seqno] = id;
  } else {
    // Asked again when it is its turn.
    archive_ids_.erase(seqno);
  }
}

void ArchiveLoad::got_slice(td::Result<td::BufferSlice> answer) {
  pending_--;
  if (answer.is_error()) {
    slices_.failed++;
    return;
  }
  slices_.answered++;
  slices_.bytes += answer.ok().size();
}

void ArchiveLoad::ask_for_block() {
  auto id = orders_->blocks[next_block_++ % orders_->blocks.size()];
  if (pending_ >= kMaxPending) {
    return;
  }
  blocks_.asked++;
  ask(create_serialize_tl_object<tos_api::tosNode_downloadBlockFull>(create_tl_block_id(id)),
      [SelfId = actor_id(this)](td::Result<td::BufferSlice> R) {
        td::actor::send_closure(SelfId, &ArchiveLoad::got_block, std::move(R));
      });
}

void ArchiveLoad::got_block(td::Result<td::BufferSlice> answer) {
  pending_--;
  if (answer.is_error()) {
    blocks_.failed++;
    return;
  }
  auto size = answer.ok().size();
  auto block = fetch_tl_object<tos_api::tosNode_DataFull>(answer.move_as_ok(), true);
  if (block.is_error()) {
    blocks_.failed++;
  } else if (block.ok()->get_id() == tos_api::tosNode_dataFullEmpty::ID) {
    // So is a request answered that there is no capacity for.
    blocks_.empty++;
  } else {
    blocks_.answered++;
    blocks_.bytes += size;
  }
}

void ArchiveLoad::store_next() {
  if (next_to_store_ >= orders_->archives.size()) {
    return;
  }
  storing_ = true;
  auto seqno = orders_->archives[next_to_store_];
  td::actor::create_actor<DownloadArchiveSlice>(
      "archive", seqno, shard_, ArchiveDownloadDir{orders_->store}, local_id_, overlay_id_, orders_->target,
      td::Timestamp::in(600.0), validator_manager_, overlays_, adnl_, td::actor::ActorId<adnl::AdnlExtClient>{},
      td::PromiseCreator::lambda([SelfId = actor_id(this), seqno](td::Result<std::string> R) {
        td::actor::send_closure(SelfId, &ArchiveLoad::stored, seqno, std::move(R));
      }),
      std::function<void()>{}, DownloadArchiveSlice::Plan{})
      .release();
}

void ArchiveLoad::stored(BlockSeqno seqno, td::Result<std::string> file) {
  auto status = [&]() -> td::Status {
    TRY_RESULT(from, std::move(file));
    if (!orders_ || orders_->store.empty()) {
      return td::Status::Error("the orders changed");
    }
    auto name = PSTRING() << orders_->store << "/" << (shard_.is_masterchain() ? "masterchain" : "shard") << "."
                          << seqno;
    return td::rename(from, name);
  }();
  if (status.is_error()) {
    // The next try begins from the start, as it does in the node.
    failed_to_store_++;
    store_at_ = td::Timestamp::in(1.0);
    LOG(WARNING) << "Archive load: archive " << seqno << " failed: " << status;
  } else {
    next_to_store_++;
  }
  storing_ = false;
}

}  // namespace tos::validator::fullnode
