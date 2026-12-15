// SPDX-License-Identifier: LGPL-2.0-or-later
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>

namespace tos::validator::fullnode {

// Shared across all shard actors of one full node. A lease lives through the
// last network callback, including replies arriving after an actor timeout.
template <class Peer>
class ArchiveBudget {
  struct State {
    std::mutex mutex;
    unsigned total = 0;
    std::map<Peer, unsigned> active;
  };
  std::shared_ptr<State> state = std::make_shared<State>();

 public:
  using Lease = std::shared_ptr<void>;
  unsigned load(const Peer& peer) const {
    std::lock_guard guard(state->mutex);
    auto it = state->active.find(peer);
    return it == state->active.end() ? 0 : it->second;
  }
  Lease acquire(const Peer& peer, bool speculative) const {
    std::lock_guard guard(state->mutex);
    if (state->total >= (speculative ? 6u : 8u) || state->active[peer] >= (speculative ? 2u : 3u)) {
      return {};
    }
    ++state->total;
    ++state->active[peer];
    return Lease(state.get(), [s = state, peer](void*) {
      std::lock_guard guard(s->mutex);
      --s->total;
      if (--s->active.at(peer) == 0) {
        s->active.erase(peer);
      }
    });
  }
};

// One height on one demand lane. Rank zero means untried, then oldest
// first. Churn can evict an old ID but cannot grow the history.
template <class Peer>
class ArchiveRetryOrder {
 public:
  static constexpr size_t capacity = 16;
  size_t rank(const Peer& peer) const {
    auto end = peers_.begin() + size_;
    auto it = std::find(peers_.begin(), end, peer);
    return it == end ? 0 : static_cast<size_t>(it - peers_.begin()) + 1;
  }
  void record(const Peer& peer) {
    auto old = rank(peer);
    if (old || size_ == capacity) {
      auto start = peers_.begin() + (old ? old - 1 : 0);
      std::move(start + 1, peers_.begin() + size_, start);
    } else {
      ++size_;
    }
    peers_[size_ - 1] = peer;
  }

 private:
  std::array<Peer, capacity> peers_{};
  size_t size_ = 0;
};

// Deep windows can keep multiple suppliers busy with independent files.
inline bool distribute_archive_files(unsigned window, size_t eligible) {
  return window >= 3 && eligible >= 3;
}
}  // namespace tos::validator::fullnode
