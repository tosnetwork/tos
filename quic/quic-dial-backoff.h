#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <limits>
#include <map>
#include <string>

#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "td/utils/logging.h"

namespace tos::quic {

// Defaults for the per-peer backoff of failed outbound dials.
inline constexpr double kDialBackoffInitialDelay = 1.0;
inline constexpr double kDialBackoffMaxDelay = 60.0;
// Peers tracked at once. Each entry is one path whose last dial failed within
// roughly the last 2 * max delay; a failure for a new path is not recorded
// while the table is full of live entries, so a dial is never blocked because
// of the cap, it only goes without a backoff.
inline constexpr size_t kDialBackoffMaxEntries = 1 << 16;
// A failure for a new path against a full table scans it for collectable
// entries at most this often.
inline constexpr double kDialBackoffFullTableScanInterval = 1.0;
// Stored error messages are cut to this length, so the table's bytes are
// bounded as well as its entry count.
inline constexpr size_t kDialBackoffMaxErrorLength = 256;
// Prefix of the error a dial attempted during its backoff window fails with.
inline constexpr const char *kDialBackoffErrorPrefix = "dial backed off";

// Per-key backoff of failed outbound dials. A dial that failed arms a window
// during which new dials to the same key fail fast with the last error; each
// consecutive failure doubles the window up to the maximum, and a successful
// handshake clears it. Times are passed in so the policy is deterministic.
// Not thread-safe: owned by one actor.
template <class Key>
class DialBackoff {
 public:
  DialBackoff(double initial_delay, double max_delay, size_t max_entries = kDialBackoffMaxEntries)
      : max_entries_(max_entries) {
    configure(initial_delay, max_delay);
  }

  // A non-positive or non-finite initial delay disables the backoff and drops
  // what is tracked. The maximum is never below the initial delay.
  void configure(double initial_delay, double max_delay) {
    if (!std::isfinite(initial_delay) || initial_delay <= 0.0) {
      initial_delay_ = 0.0;
      max_delay_ = 0.0;
      entries_.clear();
      return;
    }
    initial_delay_ = initial_delay;
    max_delay_ = std::isfinite(max_delay) ? std::max(max_delay, initial_delay) : initial_delay;
    // Every entry's collection time moved with the maximum.
    next_collectable_ = std::numeric_limits<double>::infinity();
    for (const auto &[_, entry] : entries_) {
      next_collectable_ = std::min(next_collectable_, entry.next_dial_after + max_delay_);
    }
  }

  bool enabled() const {
    return initial_delay_ > 0.0;
  }

  // OK when a dial to `key` may start now; otherwise the last dial's error,
  // with the remaining window in its message.
  td::Status check(const Key &key, double now) const {
    auto it = entries_.find(key);
    if (it == entries_.end() || now >= it->second.next_dial_after) {
      return td::Status::OK();
    }
    return td::Status::Error(it->second.error_code, PSLICE() << kDialBackoffErrorPrefix << " for "
                                                             << (it->second.next_dial_after - now)
                                                             << "s after: " << it->second.error_message);
  }

  // Records a failed dial and returns the window it armed, or 0 when nothing
  // was recorded (disabled, or the table is full of live entries).
  double on_failure(const Key &key, const td::Status &error, double now) {
    if (!enabled()) {
      return 0.0;
    }
    auto it = entries_.find(key);
    if (it == entries_.end()) {
      // A full table is scanned only once an entry may have become
      // collectable, and at most once per scan interval (the earliest time is
      // a lower bound that re-armed entries can leave stale), so failures
      // against a table full of live entries cost a comparison each, not a
      // scan of the table.
      if (entries_.size() >= max_entries_ && now >= next_collectable_ && now >= next_full_table_scan_) {
        next_full_table_scan_ = now + kDialBackoffFullTableScanInterval;
        gc(now);
      }
      if (entries_.size() >= max_entries_) {
        return 0.0;
      }
      it = entries_.emplace(key, Entry{}).first;
    }
    auto &entry = it->second;
    entry.delay = entry.delay <= 0.0 ? initial_delay_ : std::min(entry.delay * 2.0, max_delay_);
    entry.next_dial_after = now + entry.delay;
    // A lower bound: re-arming an entry only moves its collection time later.
    next_collectable_ = std::min(next_collectable_, entry.next_dial_after + max_delay_);
    entry.error_code = error.code();
    td::Slice message = error.message();
    entry.error_message = message.substr(0, std::min(message.size(), kDialBackoffMaxErrorLength)).str();
    return entry.delay;
  }

  // Forgets every failure, so each dial may start at once.
  void clear() {
    entries_.clear();
    next_collectable_ = std::numeric_limits<double>::infinity();
  }

  void on_success(const Key &key) {
    entries_.erase(key);
  }

  // Drops entries idle for the maximum delay past their window, so a peer that
  // keeps failing keeps its grown delay across collections.
  void gc(double now) {
    double next_collectable = std::numeric_limits<double>::infinity();
    for (auto it = entries_.begin(); it != entries_.end();) {
      scanned_entries_++;
      auto collectable = it->second.next_dial_after + max_delay_;
      if (now >= collectable) {
        it = entries_.erase(it);
      } else {
        next_collectable = std::min(next_collectable, collectable);
        ++it;
      }
    }
    next_collectable_ = next_collectable;
  }

  size_t size() const {
    return entries_.size();
  }

  // Entries visited by collections so far, to observe the cost of collection.
  size_t scanned_entries() const {
    return scanned_entries_;
  }

  // The window the last failure armed for `key`, or 0 when none is tracked.
  double delay(const Key &key) const {
    auto it = entries_.find(key);
    return it == entries_.end() ? 0.0 : it->second.delay;
  }

 private:
  struct Entry {
    double next_dial_after = 0.0;
    double delay = 0.0;
    int error_code = 0;
    std::string error_message;
  };

  double initial_delay_ = 0.0;
  double max_delay_ = 0.0;
  size_t max_entries_;
  // No entry is collectable before this time; it may be earlier than the
  // true earliest collection time, never later.
  double next_collectable_ = std::numeric_limits<double>::infinity();
  double next_full_table_scan_ = 0.0;
  size_t scanned_entries_ = 0;
  std::map<Key, Entry> entries_;
};

}  // namespace tos::quic
