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
#include "td/utils/int_types.h"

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
  using Unlink = std::function<void(const std::string& path)>;

  explicit ArchivePrefetchSlot(Unlink unlink) : unlink_(std::move(unlink)) {
  }
  ~ArchivePrefetchSlot() {
    clear();
  }
  ArchivePrefetchSlot(const ArchivePrefetchSlot&) = delete;
  ArchivePrefetchSlot& operator=(const ArchivePrefetchSlot&) = delete;

  // Starts a prefetch for seqno. Returns the generation to pass to complete() if
  // the caller must start the download, or nothing when a prefetch for the same
  // seqno already exists. A prefetch for another seqno is discarded first.
  std::optional<td::uint64> begin(td::uint32 seqno) {
    if (slot_ && slot_->seqno == seqno) {
      return std::nullopt;
    }
    clear();
    ++generation_;
    slot_ = Slot{seqno, generation_, false, {}, {}};
    return generation_;
  }

  // The download for generation finished. A result nobody can use any more (a
  // discarded or already consumed generation) is removed.
  void complete(td::uint64 generation, td::Result<std::string> result) {
    if (!slot_ || slot_->generation != generation) {
      if (result.is_ok()) {
        unlink_(result.ok());
      }
      return;
    }
    if (slot_->waiter) {
      auto waiter = std::move(slot_->waiter);
      slot_.reset();
      waiter.set_result(std::move(result));
      return;
    }
    slot_->done = true;
    slot_->result = std::move(result);
  }

  // An import attempt asks for the masterchain archive at seqno. Returns true when
  // the slot serves the request: promise receives the prefetched file now, or when
  // its download finishes. Returns false (promise untouched) when the caller must
  // download: there is no prefetch for this seqno, or the prefetch failed. The slot
  // is empty afterwards in every case except a pending download for another seqno.
  bool take(td::uint32 seqno, td::Promise<std::string>& promise) {
    if (!slot_) {
      return false;
    }
    if (slot_->seqno != seqno) {
      clear();
      return false;
    }
    if (!slot_->done) {
      slot_->waiter = std::move(promise);
      ++hits_;
      return true;
    }
    if (slot_->result.is_error()) {
      slot_.reset();
      return false;
    }
    auto path = slot_->result.move_as_ok();
    slot_.reset();
    ++hits_;
    promise.set_value(std::move(path));
    return true;
  }

  // Drops the slot. A finished file is removed now; a running download is
  // removed when it completes (its generation no longer matches).
  void clear() {
    if (!slot_) {
      return;
    }
    if (slot_->done && slot_->result.is_ok()) {
      unlink_(slot_->result.ok());
    }
    if (slot_->waiter) {
      slot_->waiter.set_error(td::Status::Error("archive prefetch discarded"));
    }
    slot_.reset();
  }

  bool empty() const {
    return !slot_.has_value();
  }
  td::uint64 hits() const {
    return hits_;
  }

 private:
  struct Slot {
    td::uint32 seqno = 0;
    td::uint64 generation = 0;
    bool done = false;
    td::Result<std::string> result;
    td::Promise<std::string> waiter;
  };

  Unlink unlink_;
  std::optional<Slot> slot_;
  td::uint64 generation_ = 0;
  td::uint64 hits_ = 0;
};

}  // namespace validator

}  // namespace tos
