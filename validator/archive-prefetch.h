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
#pragma once

#include <functional>
#include <optional>
#include <string>

#include "td/actor/PromiseFuture.h"
#include "td/utils/Status.h"
#include "td/utils/Time.h"
#include "td/utils/int_types.h"
#include "td/utils/logging.h"

namespace tos {

namespace validator {

// One prefetched masterchain archive for a network archive import.
//
// A finished import attempt hints the masterchain seqno where the next attempt is
// expected to start; the manager downloads that archive while the attempt still
// applies blocks. The next attempt takes the file only when it asks for exactly
// that seqno; otherwise it downloads as usual and the prefetched file is removed.
// The file is a plain download: the attempt that takes it checks and applies it
// like any archive it fetched itself, so prefetching changes timing, never the
// imported blocks.
//
// At most one prefetch exists at a time, which bounds the extra request load on
// serving peers to one archive download and the disk use to one temporary file.
// The class is single-threaded: the owner (the manager actor) calls every method.
class ArchivePrefetchSlot {
 public:
  using Download = std::function<void(td::Timestamp, td::Promise<std::string>)>;
  using Unlink = std::function<void(const std::string& path)>;

  explicit ArchivePrefetchSlot(Unlink unlink) : unlink_(std::move(unlink)) {
  }
  ~ArchivePrefetchSlot() {
    clear();
  }
  ArchivePrefetchSlot(const ArchivePrefetchSlot&) = delete;
  ArchivePrefetchSlot& operator=(const ArchivePrefetchSlot&) = delete;

  // Starts a prefetch for seqno. Returns the generation to pass to complete() if
  // the caller must start the download. Drop hints while a discarded transfer
  // still owns the budget. A completed file can be replaced immediately.
  std::optional<td::uint64> begin(td::uint32 seqno) {
    if (slot_ && slot_->seqno == seqno) {
      return std::nullopt;
    }
    clear();
    if (draining_generation_) {
      return std::nullopt;
    }
    ++generation_;
    slot_.emplace(seqno, generation_);
    return generation_;
  }

  // The download for generation finished. A result nobody can use any more (a
  // discarded or already consumed generation) is removed.
  void complete(td::uint64 generation, td::Result<std::string> result) {
    if (!slot_ || slot_->generation != generation) {
      if (result.is_ok()) {
        unlink_(result.ok());
      }
      if (draining_generation_ == generation) {
        draining_generation_.reset();
      }
      return;
    }
    if (slot_->waiter) {
      auto pending = std::move(*slot_);
      slot_.reset();
      if (result.is_ok()) {
        deliver(pending.seqno, std::move(pending.waiter), result.move_as_ok());
      } else if (pending.fallback && !pending.deadline.is_in_past()) {
        // Only an actual failed transfer may start an ordinary download.
        // The slot is already empty, so a failure cannot loop back here.
        pending.fallback(pending.deadline, std::move(pending.waiter));
      } else {
        pending.waiter.set_error(result.move_as_error());
      }
      return;
    }
    slot_->done = true;
    slot_->result = std::move(result);
  }

  // Only the first waiter can claim a pending file. On a miss the caller
  // retains its promise and can download independently.
  bool take(td::uint32 seqno, td::Promise<std::string>& promise, td::Timestamp deadline = {}, Download fallback = {}) {
    if (!slot_) {
      return false;
    }
    if (slot_->seqno != seqno) {
      clear();
      return false;
    }
    if (!slot_->done) {
      if (slot_->waiter) {
        return false;
      }
      slot_->waiter = std::move(promise);
      slot_->deadline = deadline;
      slot_->fallback = std::move(fallback);
      return true;
    }
    if (slot_->result.is_error()) {
      slot_.reset();
      return false;
    }
    auto path = slot_->result.move_as_ok();
    slot_.reset();
    deliver(seqno, std::move(promise), std::move(path));
    return true;
  }

  // A pending failure gets the same ordinary download and absolute deadline
  // as a prefetch that had already failed at the time of the request.
  void request(td::uint32 seqno, td::Timestamp deadline, td::Promise<std::string> promise, Download download) {
    if (!take(seqno, promise, deadline, download)) {
      download(deadline, std::move(promise));
    }
  }

  // Drops the slot. A finished file is removed now; a running download is
  // removed when it completes (its generation no longer matches).
  void clear() {
    if (!slot_) {
      return;
    }
    // Discarding interest does not cancel the download actor. Keep its charge
    // before notifying a waiter, which may synchronously submit another hint.
    if (!slot_->done) {
      draining_generation_ = slot_->generation;
    } else if (slot_->result.is_ok()) {
      unlink_(slot_->result.ok());
    }
    auto waiter = std::move(slot_->waiter);
    slot_.reset();
    if (waiter) {
      waiter.set_error(td::Status::Error("archive prefetch discarded"));
    }
  }

  // No usable prefetch. Ordinary requests proceed even while a transfer drains.
  bool empty() const {
    return !slot_.has_value();
  }
  td::uint64 hits() const {
    return hits_;
  }

 private:
  void deliver(td::uint32 seqno, td::Promise<std::string> promise, std::string path) {
    ++hits_;
    LOG(INFO) << "archive import: masterchain archive #" << seqno << " served by prefetch (hits " << hits_ << ")";
    promise.set_value(std::move(path));
  }

  struct Slot {
    Slot(td::uint32 start, td::uint64 id) : seqno(start), generation(id) {
    }

    td::uint32 seqno;
    td::uint64 generation;
    bool done = false;
    td::Result<std::string> result;
    td::Promise<std::string> waiter;
    td::Timestamp deadline;
    Download fallback;
  };

  Unlink unlink_;
  std::optional<Slot> slot_;
  std::optional<td::uint64> draining_generation_;
  td::uint64 generation_ = 0;
  td::uint64 hits_ = 0;
};

}  // namespace validator

}  // namespace tos
