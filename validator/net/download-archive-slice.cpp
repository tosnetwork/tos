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
#include <tos/tos-tl.hpp>

#include "td/utils/overloaded.h"
#include "td/utils/port/path.h"

#include "download-archive-slice.hpp"
#include "download-deadline.h"

namespace tos {

namespace validator {

namespace fullnode {

DownloadArchiveSlice::DownloadArchiveSlice(
    BlockSeqno masterchain_seqno, ShardIdFull shard_prefix, std::string tmp_dir, adnl::AdnlNodeIdShort local_id,
    overlay::OverlayIdShort overlay_id, adnl::AdnlNodeIdShort download_from, td::Timestamp timeout,
    td::actor::ActorId<ValidatorManagerInterface> validator_manager, td::actor::ActorId<overlay::Overlays> overlays,
    td::actor::ActorId<adnl::Adnl> adnl, td::actor::ActorId<adnl::AdnlExtClient> client,
    td::Promise<std::string> promise, std::function<void()> on_missing, Plan plan)
    : plan_(std::move(plan))
    , masterchain_seqno_(masterchain_seqno)
    , shard_prefix_(shard_prefix)
    , tmp_dir_(std::move(tmp_dir))
    , local_id_(local_id)
    , overlay_id_(overlay_id)
    , download_from_(download_from)
    , timeout_(timeout)
    , validator_manager_(validator_manager)
    , overlays_(overlays)
    , adnl_(adnl)
    , client_(client)
    , promise_(std::move(promise))
    , on_missing_(std::move(on_missing)) {
}

void DownloadArchiveSlice::abort_query(td::Status reason) {
  if (promise_) {
    promise_.set_error(std::move(reason));
    if (!fd_.empty()) {
      td::unlink(tmp_name_).ensure();
      fd_.close();
    }
  }
  stop();
}

void DownloadArchiveSlice::alarm() {
  abort_query(td::Status::Error(ErrorCode::timeout, "timeout"));
}

void DownloadArchiveSlice::finish_query() {
  if (promise_) {
    if (plan_.feedback) {
      plan_.feedback(download_from_, true);
    }
    promise_.set_value(std::move(tmp_name_));
    fd_.close();
  }
  stop();
}

void DownloadArchiveSlice::start_up() {
  alarm_timestamp() = timeout_;

  auto R = td::mkstemp(tmp_dir_);
  if (R.is_error()) {
    abort_query(R.move_as_error_prefix("failed to open temp file: "));
    return;
  }
  auto r = R.move_as_ok();
  fd_ = std::move(r.first);
  tmp_name_ = std::move(r.second);

  if (!plan_.sources.empty()) {
    probe_sources();
    return;
  }
  if (download_from_.is_zero() && client_.empty()) {
    auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<std::vector<adnl::AdnlNodeIdShort>> R) {
      if (R.is_error()) {
        td::actor::send_closure(SelfId, &DownloadArchiveSlice::abort_query, R.move_as_error());
      } else {
        auto vec = R.move_as_ok();
        if (vec.size() == 0) {
          td::actor::send_closure(SelfId, &DownloadArchiveSlice::abort_query,
                                  td::Status::Error(ErrorCode::notready, "no nodes"));
        } else {
          td::actor::send_closure(SelfId, &DownloadArchiveSlice::got_node_to_download, vec[0]);
        }
      }
    });

    td::actor::send_closure(overlays_, &overlay::Overlays::get_overlay_random_peers, local_id_, overlay_id_, 1,
                            std::move(P));
  } else {
    got_node_to_download(download_from_);
  }
}

void DownloadArchiveSlice::got_node_to_download(adnl::AdnlNodeIdShort download_from) {
  download_from_ = download_from;
  // The overlay and the external client have always used different bounds
  // for this lookup; each keeps its own.
  auto deadline = download_query_deadline(timeout_, client_.empty() ? 3.0 : 1.0);
  if (deadline.is_error()) {
    abort_query(deadline.move_as_error());
    return;
  }

  auto P = td::PromiseCreator::lambda([SelfId = actor_id(this)](td::Result<td::BufferSlice> R) {
    if (R.is_error()) {
      td::actor::send_closure(SelfId, &DownloadArchiveSlice::abort_query, R.move_as_error());
    } else {
      td::actor::send_closure(SelfId, &DownloadArchiveSlice::got_archive_info, R.move_as_ok());
    }
  });

  td::BufferSlice q;
  if (shard_prefix_.is_masterchain()) {
    q = create_serialize_tl_object<tos_api::tosNode_getArchiveInfo>(masterchain_seqno_);
  } else {
    q = create_serialize_tl_object<tos_api::tosNode_getShardArchiveInfo>(masterchain_seqno_,
                                                                         create_tl_shard_id(shard_prefix_));
  }
  if (client_.empty()) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_query, download_from_, local_id_, overlay_id_,
                            "get_archive_info", std::move(P), deadline.ok(), std::move(q),
                            adnl::Adnl::huge_packet_max_size());
  } else {
    td::actor::send_closure(client_, &adnl::AdnlExtClient::send_query, "get_archive_info",
                            create_serialize_tl_object_suffix<tos_api::tosNode_query>(std::move(q)), deadline.ok(),
                            std::move(P));
  }
}

void DownloadArchiveSlice::got_archive_info(td::BufferSlice data) {
  auto F = fetch_tl_object<tos_api::tosNode_ArchiveInfo>(std::move(data), true);
  if (F.is_error()) {
    abort_query(F.move_as_error_prefix("failed to parse ArchiveInfo answer"));
    return;
  }
  auto f = F.move_as_ok();

  bool fail = false;
  tos_api::downcast_call(*f.get(), td::overloaded(
                                       [&](const tos_api::tosNode_archiveNotFound &obj) {
                                         if (client_.empty() && on_missing_) {
                                           on_missing_();
                                         }
                                         abort_query(td::Status::Error(ErrorCode::notready, "remote db not found"));
                                         fail = true;
                                       },
                                       [&](const tos_api::tosNode_archiveInfo &obj) { archive_id_ = obj.id_; }));
  if (fail) {
    return;
  }

  prev_logged_timer_ = td::Timer();
  LOG(INFO) << "downloading archive slice #" << masterchain_seqno_ << " " << shard_prefix_.to_str() << " from "
            << download_from_;
  get_archive_slice();
}

void DownloadArchiveSlice::probe_sources() {
  auto deadline = download_query_deadline(timeout_, 3.0);
  if (deadline.is_error()) {
    abort_query(deadline.move_as_error());
    return;
  }
  pending_ = plan_.sources.size();
  for (size_t i = 0; i < plan_.sources.size(); ++i) {
    auto &src = plan_.sources[i];
    auto reply = [self = actor_id(this), i, lease = src.lease](td::Result<td::BufferSlice> data) {
      td::actor::send_closure(self, &DownloadArchiveSlice::source_info, i, std::move(data));
    };
    auto q = shard_prefix_.is_masterchain()
                 ? create_serialize_tl_object<tos_api::tosNode_getArchiveInfo>(masterchain_seqno_)
                 : create_serialize_tl_object<tos_api::tosNode_getShardArchiveInfo>(masterchain_seqno_,
                                                                                    create_tl_shard_id(shard_prefix_));
    td::actor::send_closure(overlays_, &overlay::Overlays::send_query, src.id, local_id_, overlay_id_,
                            "get_archive_info", td::PromiseCreator::lambda(std::move(reply)), deadline.ok(),
                            std::move(q), adnl::Adnl::huge_packet_max_size());
  }
}

void DownloadArchiveSlice::source_info(size_t i, td::Result<td::BufferSlice> data) {
  auto &src = plan_.sources[i];
  if (data.is_ok()) {
    auto info = fetch_tl_object<tos_api::tosNode_ArchiveInfo>(data.move_as_ok(), true);
    if (info.is_ok()) {
      tos_api::downcast_call(
          *info.ok(), td::overloaded([&](const tos_api::tosNode_archiveNotFound &) { plan_.feedback(src.id, false); },
                                     [&](const tos_api::tosNode_archiveInfo &result) { src.archive = result.id_; }));
    }
  }
  if (--pending_) {
    return;
  }
  auto &sources = plan_.sources;
  if (!sources.front().archive && sources.size() == 2) {
    std::swap(sources.front(), sources.back());
  }
  if (!sources.front().archive) {
    abort_query(td::Status::Error(ErrorCode::notready, "no selected peer supplied archive info"));
    return;
  }
  if (plan_.promoted && download_from_ != sources.front().id) {
    plan_.promoted(sources.front().id);
  }
  download_from_ = sources.front().id;
  archive_id_ = *sources.front().archive;
  prev_logged_timer_ = td::Timer();
  LOG(INFO) << "downloading archive slice #" << masterchain_seqno_ << " " << shard_prefix_.to_str() << " from "
            << download_from_;
  if (!plan_.speculative || !shard_prefix_.is_masterchain() || sources.size() != 2 ||
      sources.back().archive != archive_id_) {
    sources.resize(1);
    get_archive_slice();
    return;
  }

  auto deadline = download_query_deadline(timeout_, 15.0);
  if (deadline.is_error()) {
    abort_query(deadline.move_as_error());
    return;
  }
  pending_ = 2;
  for (size_t n = 0; n < 2; ++n) {
    auto &peer = sources[n];
    auto reply = [self = actor_id(this), n, lease = peer.lease](td::Result<td::BufferSlice> part) {
      td::actor::send_closure(self, &DownloadArchiveSlice::source_part, n, std::move(part));
    };
    auto offset = n ? ArchiveJoin::prefix - ArchiveJoin::overlap : 0;
    auto size = n ? slice_size() - offset : ArchiveJoin::prefix;
    auto q = create_serialize_tl_object<tos_api::tosNode_getArchiveSlice>(archive_id_, offset, size);
    td::actor::send_closure(overlays_, &overlay::Overlays::send_query, peer.id, local_id_, overlay_id_,
                            "get_archive_slice", td::PromiseCreator::lambda(std::move(reply)), deadline.ok(),
                            std::move(q), size + 1024);
  }
}

void DownloadArchiveSlice::source_part(size_t i, td::Result<td::BufferSlice> data) {
  if (data.is_ok()) {
    plan_.sources[i].part = data.move_as_ok();
  }
  if (--pending_) {
    return;
  }
  auto &first = plan_.sources.front();
  auto &second = plan_.sources.back();
  // A short first reply is already the entire archive on the primary.
  if (first.part && first.part->size() < ArchiveJoin::prefix) {
    plan_.sources.resize(1);
    got_archive_slice(std::move(*first.part));
    return;
  }
  // A failed part or incompatible seam discards both ranges before writing.
  // Retry the whole file on one peer. No repeat split or new time budget.
  if (!first.part || !second.part || !ArchiveJoin::compatible(first.part->as_slice(), second.part->as_slice()) ||
      second.part->size() > slice_size() - ArchiveJoin::prefix + ArchiveJoin::overlap) {
    if (!first.part && second.part) {
      std::swap(first, second);
      download_from_ = first.id;
    }
    first.part.reset();
    plan_.sources.resize(1);
    LOG(INFO) << "archive import: single-source fallback #" << masterchain_seqno_;
    get_archive_slice();
    return;
  }
  td::BufferSlice joined(ArchiveJoin::prefix + second.part->size() - ArchiveJoin::overlap);
  joined.as_slice().copy_from(first.part->as_slice());
  joined.as_slice().substr(ArchiveJoin::prefix).copy_from(second.part->as_slice().substr(ArchiveJoin::overlap));
  LOG(INFO) << "archive import: joined two sources #" << masterchain_seqno_ << " " << first.id << " " << second.id;
  first.part.reset();
  plan_.sources.resize(1);
  got_archive_slice(std::move(joined));
}

void DownloadArchiveSlice::get_archive_slice() {
  auto deadline = download_query_deadline(timeout_, 15.0);
  if (deadline.is_error()) {
    abort_query(deadline.move_as_error());
    return;
  }
  auto P = td::PromiseCreator::lambda(
      [SelfId = actor_id(this),
       lease = plan_.sources.empty() ? nullptr : plan_.sources.front().lease](td::Result<td::BufferSlice> R) {
        if (R.is_error()) {
          td::actor::send_closure(SelfId, &DownloadArchiveSlice::abort_query, R.move_as_error());
        } else {
          td::actor::send_closure(SelfId, &DownloadArchiveSlice::got_archive_slice, R.move_as_ok());
        }
      });

  auto q = create_serialize_tl_object<tos_api::tosNode_getArchiveSlice>(archive_id_, offset_, slice_size());
  if (client_.empty()) {
    td::actor::send_closure(overlays_, &overlay::Overlays::send_query, download_from_, local_id_, overlay_id_,
                            "get_archive_slice", std::move(P), deadline.ok(), std::move(q), slice_size() + 1024);
  } else {
    td::actor::send_closure(client_, &adnl::AdnlExtClient::send_query, "get_archive_slice",
                            create_serialize_tl_object_suffix<tos_api::tosNode_query>(std::move(q)), deadline.ok(),
                            std::move(P));
  }
}

void DownloadArchiveSlice::got_archive_slice(td::BufferSlice data) {
  if (plan_.speculative && (data.size() > slice_size() || offset_ + data.size() > (64u << 20))) {
    abort_query(td::Status::Error(ErrorCode::notready, "prefetch size limit"));
    return;
  }
  auto R = fd_.write(data.as_slice());
  if (R.is_error()) {
    abort_query(R.move_as_error_prefix("failed to write temp file: "));
    return;
  }
  if (R.move_as_ok() != data.size()) {
    abort_query(td::Status::Error(ErrorCode::error, "short write to temp file"));
    return;
  }

  offset_ += data.size();

  double elapsed = prev_logged_timer_.elapsed();
  if (elapsed > 10.0) {
    prev_logged_timer_ = td::Timer();
    LOG(INFO) << "downloading archive slice #" << masterchain_seqno_ << " " << shard_prefix_.to_str()
              << ": total=" << offset_ << " ("
              << td::format::as_size((td::uint64)(double(offset_ - prev_logged_sum_) / elapsed)) << "/s)";
    prev_logged_sum_ = offset_;
  }

  if (data.size() < slice_size()) {
    LOG(INFO) << "finished downloading arcrive slice #" << masterchain_seqno_ << " " << shard_prefix_.to_str()
              << ": total=" << offset_;
    finish_query();
  } else {
    get_archive_slice();
  }
}

}  // namespace fullnode

}  // namespace validator

}  // namespace tos
