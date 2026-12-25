/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

// The receiving side of the node build record: from one delivery of the
// overlay's simple-broadcast entry to the node's cache, with the counts an
// operator reads.
//
// Nothing here is an actor. The full node owns one receiver and is the only
// one to touch it. The overlay's callback of the masterchain shard decides
// what is a record, takes a permit from a budget of fixed size and queues a
// delivery of fixed size; the permit travels with the delivery and returns
// when the delivery is judged, dropped or destroyed.

#include <array>
#include <atomic>
#include <memory>
#include <optional>

#include "block/validator-set.h"
#include "keys/keys.hpp"
#include "metrics/metrics-types.h"
#include "td/utils/Slice.h"
#include "td/utils/int_types.h"

#include "build-record-members.h"
#include "build-record.h"

namespace tos::nodeinfo {

// Deliveries that may exist at one time between the overlay's callback and
// the cache: queued for the shard, queued for the full node, or being judged.
// One more is dropped in the callback, before anything is queued, and
// counted. Each is a `Delivery`, of fixed size, so the records on their way
// take a fixed amount of memory however fast they arrive and however long an
// actor on the way is busy.
inline constexpr std::size_t kMaxPendingDeliveries = 256;

// Whether a payload is to be read as a build record at all: its length and
// its constructor, nothing else. A payload that is not goes wherever the
// overlay's other broadcasts go.
bool is_build_record_payload(td::Slice payload);

// Whether a simple broadcast of one shard's public overlay is handed to the
// receiver. Only the masterchain's overlay carries records: it is the one
// overlay every node of the network is in.
bool takes_build_record(bool masterchain_overlay, td::Slice payload);

// One simple broadcast with the shape of a record, as it is queued: the facts
// of the entry, the sender's transport identity and a copy of the payload.
// Its size does not depend on anything a peer chose; in particular it holds
// no public key, whose length the key's type decides.
struct Delivery {
  bool source_key_ed25519{false};
  std::size_t signature_size{0};
  td::uint32 flags{0};
  // The short id of the key the overlay verified the signature with. Left
  // zero for a key that is not Ed25519: such a delivery is refused for its
  // key type, by a rule that comes before any use of the sender, and no
  // key of a length the sender chose is hashed for it.
  td::Bits256 sender = td::Bits256::zero();
  std::array<char, kRecordSize> payload{};

  // Absent unless the payload has a record's length and constructor.
  static std::optional<Delivery> of_payload(td::Slice payload);
  void set_source(const PublicKey &source, std::size_t signature_size, td::uint32 flags);
  td::Slice payload_slice() const {
    return td::Slice(payload.data(), payload.size());
  }
};

// The permits of one overlay callback. The callback runs on the overlay's
// thread and the permits return on the threads of the shard and the full
// node, or wherever a queued delivery is destroyed, so the two counts are
// atomic. Relaxed order is enough: each count is a number on its own, no
// other memory is published through it, and the deliveries themselves cross
// threads through the actors' mailboxes, which order them. The bound holds
// under any interleaving because a permit is taken by compare-and-exchange
// from a value below the limit.
class DeliveryBudget {
 public:
  // Holds one permit, or none. Returns it when destroyed.
  class Permit {
   public:
    Permit() = default;
    Permit(Permit &&other) noexcept = default;
    Permit &operator=(Permit &&other) noexcept {
      if (this != &other) {
        reset();
        budget_ = std::move(other.budget_);
      }
      return *this;
    }
    Permit(const Permit &) = delete;
    Permit &operator=(const Permit &) = delete;
    ~Permit() {
      reset();
    }
    explicit operator bool() const {
      return budget_ != nullptr;
    }
    void reset();

   private:
    friend class DeliveryBudget;
    explicit Permit(std::shared_ptr<DeliveryBudget> budget) : budget_(std::move(budget)) {
    }
    std::shared_ptr<DeliveryBudget> budget_;
  };

  // A permit, or none when kMaxPendingDeliveries are out; then the drop is
  // counted here and nothing else happens.
  static Permit take(const std::shared_ptr<DeliveryBudget> &budget);
  std::size_t in_use() const {
    return in_use_.load(std::memory_order_relaxed);
  }
  // All the drops counted so far. It only grows, and stops at the largest
  // value it can hold. Whoever exports it reads it here when asked, so a
  // drop is visible at once and queues nothing to become so.
  td::uint64 dropped_total() const {
    return dropped_.load(std::memory_order_relaxed);
  }

 private:
  std::atomic<std::size_t> in_use_{0};
  std::atomic<td::uint64> dropped_{0};
};

struct ReceiverStats {
  // Deliveries the cache judged, by verdict.
  std::array<td::uint64, kVerdictCount> verdicts{};
  // Deliveries that reached the receiver before any validator sets were
  // known. (Those dropped for lack of a permit never reach it: their count
  // is the budget's.)
  td::uint64 dropped_cold{0};
  // Times the validator sets were read, and times a reading was ignored
  // because a later key block's had been applied already.
  td::uint64 refreshes{0};
  td::uint64 stale_refreshes{0};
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
  // To be called whenever they may have changed, with the masterchain seqno
  // of the key block the configuration is of. Until the first call the
  // receiver is cold and accepts nothing.
  //
  // Readings may arrive out of the order of their key blocks. One of a key
  // block older than the last applied is ignored, and false is returned:
  // it would bring back members that have left and drop the records of
  // members that have come. The first reading is always applied. One of the
  // same key block is applied again: it is the same configuration, so it
  // changes nothing, and no reading is ever refused for want of a newer one.
  bool set_validator_sets(td::uint32 key_block_seqno, const td::Ref<block::ValidatorSet> &previous,
                          const td::Ref<block::ValidatorSet> &current, const td::Ref<block::ValidatorSet> &next);
  // The same without the order of key blocks, for a caller that has one
  // reading at a time.
  void set_members(const MemberSets &sets);

  // One delivery of the simple-broadcast entry. Absent while cold, the
  // cache's verdict otherwise.
  std::optional<Verdict> receive(const Delivery &delivery, td::int64 now);

  bool warm() const {
    return warm_;
  }
  const BuildRecordCache &cache() const {
    return cache_;
  }
  ReceiverStats stats() const;
  // The owner says whether the overlay the records arrive on is confirmed
  // to be registered with its receive rules, and the monotonic clock's
  // value as it says so. To be called whenever that may have changed, and
  // after the sets were given. The receiver receives while its sets are
  // loaded and the overlay is confirmed; the time it began
  // is the later of the two, and a break begins the time anew. Only the
  // monotonic clock is used, so a step of the system clock changes nothing.
  void observe_reception(bool overlay_active, double monotonic_now);
  // Whether the receiver has received for kWarmAfterSeconds without a break.
  bool received_long_enough(double monotonic_now) const;

  // The cache as a read interface shows it, every state computed at the
  // system clock's `now`; `monotonic_now` decides only whether the reading
  // is warm. Until the sets are loaded it lists no seat.
  CacheReading reading(td::int64 now, double monotonic_now) const;

 private:
  BuildRecordCache cache_;
  bool warm_{false};
  std::array<td::uint64, kVerdictCount> verdicts_{};
  td::uint64 dropped_cold_{0};
  td::uint64 refreshes_{0};
  td::uint64 stale_refreshes_{0};
  std::optional<td::uint32> sets_seqno_;
  // The monotonic clock's value when the current stretch of receiving
  // began; absent while not receiving.
  std::optional<double> receiving_since_;
};

// The counts as metric families: `build_record_received_total` by result, and
// one gauge per property of the cache. Seven families, at most kVerdictCount + 2
// results. `dropped_queue_full` is the total of the budget whose permits the
// deliveries take, read when the metrics are asked for.
metrics::MetricSet build_record_metrics(const ReceiverStats &stats, td::uint64 dropped_queue_full);
inline constexpr std::size_t kMetricFamilies = 7;
inline constexpr std::size_t kMetricResults = kVerdictCount + 2;

}  // namespace tos::nodeinfo
