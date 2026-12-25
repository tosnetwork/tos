/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <algorithm>
#include <cstring>

#include "auto/tl/lite_api.h"
#include "tl-utils/lite-utils.hpp"

#include "build-record-lite.h"

namespace tos::nodeinfo {
namespace {

// Mode bits of liteServer.nodeBuildRecords and of liteServer.nodeBuildSeat.
constexpr td::int32 kModeSetsLoaded = 1;
constexpr td::int32 kModeNext = 2;
constexpr td::int32 kSeatModeRecord = 1;

// A count as the wire's signed 32-bit integer. The counts are of members of
// validator sets and never come near the limit; one that did is written as
// the limit and not as a negative number.
td::int32 count_to_tl(std::size_t count) {
  return static_cast<td::int32>(std::min<std::size_t>(count, 0x7fffffff));
}

td::Status malformed(td::Slice what) {
  return td::Status::Error(PSLICE() << "node build records answer: " << what);
}

std::vector<tl_object_ptr<lite_api::liteServer_nodeBuildSeat>> seats_to_tl(const std::vector<Seat> &seats) {
  std::vector<tl_object_ptr<lite_api::liteServer_nodeBuildSeat>> result;
  result.reserve(seats.size());
  for (const auto &seat : seats) {
    tl_object_ptr<lite_api::liteServer_nodeBuildRecord> record;
    if (seat.record.has_value()) {
      td::Bits256 commit = td::Bits256::zero();
      std::memcpy(commit.data(), seat.record->record.commit.data(), kCommitSize);
      record = create_tl_object<lite_api::liteServer_nodeBuildRecord>(
          seat.record->record.client, commit, seat.record->record.supported_version, seat.record->record.issued_at,
          seat.record->received_at);
    }
    const td::int32 mode = record ? kSeatModeRecord : 0;
    // The weight is unsigned; the wire has one 64-bit integer type.
    result.push_back(create_tl_object<lite_api::liteServer_nodeBuildSeat>(
        mode, seat.member.pair.validator_id, static_cast<td::int64>(seat.member.weight), std::move(record)));
  }
  return result;
}

td::Result<std::vector<Seat>> seats_from_tl(const std::vector<tl_object_ptr<lite_api::liteServer_nodeBuildSeat>> &list,
                                            const td::Bits256 &network, td::int64 now) {
  if (list.size() > kCacheCapacity) {
    return malformed("a set lists more seats than the cache holds");
  }
  std::vector<Seat> seats;
  seats.reserve(list.size());
  for (const auto &entry : list) {
    if (!entry || (entry->mode_ & ~kSeatModeRecord) != 0) {
      return malformed("a seat has an unknown mode bit");
    }
    Seat seat;
    seat.member.pair.validator_id = entry->validator_id_;
    seat.member.weight = static_cast<td::uint64>(entry->weight_);
    if ((entry->mode_ & kSeatModeRecord) != 0) {
      if (!entry->record_) {
        return malformed("a seat states a record and carries none");
      }
      const auto &from = *entry->record_;
      const auto *commit = from.commit_.data();
      if (!std::all_of(commit + kCommitSize, commit + kCommitSize + kCommitPaddingSize,
                       [](unsigned char byte) { return byte == 0; })) {
        return malformed("a commit has nonzero padding");
      }
      if (from.issued_at_ < 1) {
        return malformed("a record's issued_at is out of range");
      }
      if (from.supported_version_ < 0) {
        return malformed("a record's supported_version is out of range");
      }
      StoredRecord stored;
      stored.record.network = network;
      stored.record.validator_id = entry->validator_id_;
      stored.record.issued_at = from.issued_at_;
      stored.record.client = from.client_;
      std::memcpy(stored.record.commit.data(), commit, kCommitSize);
      stored.record.supported_version = from.supported_version_;
      // A record is stored only when its issue time is within the allowed
      // difference of the receiver's clock, and the two values are kept as
      // they were then. The bounds are computed from the 32-bit issue time,
      // so nothing here can overflow.
      const td::int64 issued_at = from.issued_at_;
      if (from.received_at_ < issued_at - kMaxClockDifference || from.received_at_ > issued_at + kMaxClockDifference) {
        return malformed("a record's received_at is not within the allowed difference of its issued_at");
      }
      stored.received_at = from.received_at_;
      seat.state = record_state(stored.record, now);
      seat.record = stored;
    }
    seats.push_back(std::move(seat));
  }
  return seats;
}

}  // namespace

td::BufferSlice serialize_reading(const CacheReading &reading) {
  td::int32 mode = 0;
  if (reading.sets_loaded) {
    mode |= kModeSetsLoaded;
  }
  if (reading.next.has_value()) {
    mode |= kModeNext;
  }
  return create_serialize_tl_object<lite_api::liteServer_nodeBuildRecords>(
      mode, reading.zero_state_file_hash, reading.now, reading.warm,
      static_cast<td::int32>(reading.sets_seqno.value_or(0)), count_to_tl(reading.left_out),
      count_to_tl(reading.unlisted), seats_to_tl(reading.current),
      reading.next.has_value() ? seats_to_tl(*reading.next)
                               : std::vector<tl_object_ptr<lite_api::liteServer_nodeBuildSeat>>{});
}

td::Result<CacheReading> parse_reading(td::Slice answer) {
  if (answer.size() > kMaxReadingBytes) {
    return malformed("longer than any answer of this query");
  }
  auto r_object = fetch_tl_object<lite_api::liteServer_nodeBuildRecords>(td::BufferSlice(answer), true);
  if (r_object.is_error()) {
    return malformed("cannot be parsed");
  }
  const auto object = r_object.move_as_ok();
  if ((object->mode_ & ~(kModeSetsLoaded | kModeNext)) != 0) {
    return malformed("an unknown mode bit");
  }
  if (object->left_out_ < 0 || object->unlisted_ < 0) {
    return malformed("a negative count");
  }
  CacheReading reading;
  reading.zero_state_file_hash = object->zero_state_file_hash_;
  reading.now = object->now_;
  reading.sets_loaded = (object->mode_ & kModeSetsLoaded) != 0;
  reading.warm = object->cache_warm_;
  if (!reading.sets_loaded) {
    // No set has been loaded: there is no seat, no key block and nothing
    // left out, no next set can be decided, and the node cannot have
    // received for any time.
    if (object->mode_ != 0 || reading.warm || !object->current_.empty() || object->left_out_ != 0 ||
        object->unlisted_ != 0) {
      return malformed("sets are stated without being loaded");
    }
    return reading;
  }
  if (object->sets_seqno_ < 0) {
    return malformed("a negative key block seqno");
  }
  reading.sets_seqno = static_cast<td::uint32>(object->sets_seqno_);
  reading.left_out = static_cast<std::size_t>(object->left_out_);
  reading.unlisted = static_cast<std::size_t>(object->unlisted_);
  TRY_RESULT_ASSIGN(reading.current, seats_from_tl(object->current_, reading.zero_state_file_hash, reading.now));
  if ((object->mode_ & kModeNext) != 0) {
    TRY_RESULT(next, seats_from_tl(object->next_, reading.zero_state_file_hash, reading.now));
    reading.next = std::move(next);
  }
  return reading;
}

}  // namespace tos::nodeinfo
