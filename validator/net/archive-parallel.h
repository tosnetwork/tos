// SPDX-License-Identifier: LGPL-2.0-or-later
#pragma once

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

// Deep windows can keep multiple suppliers busy with independent files.
inline bool distribute_archive_files(unsigned window, size_t eligible) {
  return window >= 3 && eligible >= 3;
}
}  // namespace tos::validator::fullnode
