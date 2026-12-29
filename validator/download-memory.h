// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
#pragma once

#include <list>
#include <map>
#include <utility>

#include "td/utils/Time.h"
#include "tos/tos-types.h"

namespace tos::validator::fullnode {

// Which small downloads last went through the validators' own overlays. Who
// got what was asked for does not ask again, so a download asked for again was
// not answered, was refused, or did not pass the check, and the next attempt
// goes through the public overlay.
class DownloadMemory {
 public:
  enum class Kind { block, proof, proof_link, next_key_blocks, next_blocks };
  // Longer than nearly every repeat takes to come.
  static constexpr double kLifetimeSeconds = 80.0;
  static constexpr size_t kMaxEntries = 16384;

  // Whether this attempt goes through the own overlays. The answer is
  // remembered: the next attempt within the lifetime gets the other one. When
  // there is no room, downloads that are not remembered go through the public
  // overlay, and nothing that is still valid is given up for them.
  bool use_own_overlay(Kind kind, BlockIdExt id, td::Timestamp now) {
    while (!entries_.empty() && entries_.front().until.is_in_past(now)) {
      index_.erase(entries_.front().key);
      entries_.pop_front();
    }
    Key key{kind, id};
    if (auto it = index_.find(key); it != index_.end()) {
      entries_.erase(it->second);
      index_.erase(it);
      return false;
    }
    if (entries_.size() >= kMaxEntries) {
      return false;
    }
    entries_.push_back({key, td::Timestamp::in(kLifetimeSeconds, now)});
    index_.emplace(key, std::prev(entries_.end()));
    return true;
  }

 private:
  using Key = std::pair<Kind, BlockIdExt>;
  struct Entry {
    Key key;
    td::Timestamp until;
  };
  // The oldest first: all of them live equally long.
  std::list<Entry> entries_;
  std::map<Key, std::list<Entry>::iterator> index_;
};

}  // namespace tos::validator::fullnode
