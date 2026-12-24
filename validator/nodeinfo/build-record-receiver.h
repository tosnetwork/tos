/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

// The receiving side of the node build record: from one delivery of the
// overlay's simple-broadcast entry to the node's cache, with the counts an
// operator reads.
//
// Nothing here is an actor. The full node owns one receiver and is the only
// one to touch it; the shard that hears the broadcast sends it a message.

#include <array>

#include "block/validator-set.h"
#include "keys/keys.hpp"
#include "metrics/metrics-types.h"
#include "td/utils/Slice.h"
#include "td/utils/int_types.h"

#include "build-record-members.h"
#include "build-record.h"

namespace tos::nodeinfo {

// Deliveries a shard may have handed to the receiver's owner and not yet seen
// handled. One more is dropped and counted, so the records waiting between
// the overlay and the cache take a fixed amount of memory.
inline constexpr std::size_t kMaxPendingDeliveries = 256;

// Whether a payload is to be read as a build record at all: its length and
// its constructor, nothing else. A payload that is not goes wherever the
// overlay's other broadcasts go.
bool is_build_record_payload(td::Slice payload);

// Whether a simple broadcast of one shard's public overlay is handed to the
// receiver. Only the masterchain's overlay carries records: it is the one
// overlay every node of the network is in.
bool takes_build_record(bool masterchain_overlay, td::Slice payload);

struct ReceiverStats {
  // Deliveries the cache judged, by verdict.
  std::array<td::uint64, kVerdictCount> verdicts{};
  // Deliveries dropped before the cache: no validator sets known yet, and
  // the waiting line between the overlay and the cache was full.
  td::uint64 dropped_cold{0};
  td::uint64 dropped_queue_full{0};
  // Times the validator sets were read.
  td::uint64 refreshes{0};
  bool warm{false};
  std::size_t records{0};
  std::size_t seats{0};
  std::size_t left_out{0};
  std::size_t unlisted{0};
  bool incomplete{false};

  bool operator==(const ReceiverStats &other) const = default;
};

class BuildRecordReceiver {
 public:
  explicit BuildRecordReceiver(const td::Bits256 &zero_state_file_hash);

  // The sets of ConfigParam 32, 34 and 36 as the configuration returns them.
  // To be called whenever they may have changed. Until the first call the
  // receiver is cold and accepts nothing.
  void set_validator_sets(const td::Ref<block::ValidatorSet> &previous, const td::Ref<block::ValidatorSet> &current,
                          const td::Ref<block::ValidatorSet> &next);
  void set_members(const MemberSets &sets);

  // One delivery of the simple-broadcast entry: the key the overlay verified
  // the broadcast signature with, that signature's length and the broadcast's
  // flags. Absent while cold, the cache's verdict otherwise. The sender's
  // identity is computed here, from the key, and from nothing else.
  std::optional<Verdict> receive(const PublicKey &source, std::size_t signature_size, td::uint32 flags,
                                 td::Slice payload, td::int64 now);

  // Deliveries a shard dropped because too many were waiting.
  void add_dropped_queue_full(td::uint64 count);

  bool warm() const {
    return warm_;
  }
  const BuildRecordCache &cache() const {
    return cache_;
  }
  ReceiverStats stats() const;

 private:
  BuildRecordCache cache_;
  bool warm_{false};
  std::array<td::uint64, kVerdictCount> verdicts_{};
  td::uint64 dropped_cold_{0};
  td::uint64 dropped_queue_full_{0};
  td::uint64 refreshes_{0};
};

// The counts as metric families: `build_record_received_total` by result, and
// one gauge per property of the cache. Seven families, at most kVerdictCount + 2
// results.
metrics::MetricSet build_record_metrics(const ReceiverStats &stats);
inline constexpr std::size_t kMetricFamilies = 7;
inline constexpr std::size_t kMetricResults = kVerdictCount + 2;

}  // namespace tos::nodeinfo
