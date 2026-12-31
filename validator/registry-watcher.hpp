/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <memory>
#include <optional>

#include "td/actor/actor.h"
#include "td/utils/Time.h"
#include "validator/latest-only.h"
#include "validator/registry-snapshot.h"
#include "validator/registry-status.h"
#include "validator/startup-catchup.h"

namespace tos::validator {

// Whether the addresses of the registry may be old because this node is still catching up. That is so
// from the start until the node first is in sync, and again when it has known of a key block for
// kKeyBlockSeconds without applying one at that height. A healthy node also hears of a key block a
// moment before it applies it, so knowing of one says nothing by itself. A chain that stands still is
// not this case either: every node then works with the same state.
class RegistryCatchUp {
 public:
  static constexpr double kKeyBlockSeconds = 60;

  // `reason` does not tell of the key block in every case: a fresh block or a lag of the shard client
  // decides it first. So the two heights are given as well.
  bool dial_only(startup_catchup::SyncReason reason, bool catchup_active, BlockSeqno applied,
                 BlockSeqno known_key_block, td::Timestamp now) {
    if (known_key_block <= applied) {
      missing_since_ = {};
      caught_up_ = caught_up_ || !startup_catchup::out_of_sync_value(reason, catchup_active);
    } else if (!missing_since_) {
      missing_since_ = now;
    } else if (now.at() - missing_since_->at() >= kKeyBlockSeconds) {
      caught_up_ = false;
    }
    return !caught_up_;
  }

 private:
  bool caught_up_ = false;
  // Since when a key block above the applied state is known.
  std::optional<td::Timestamp> missing_since_;
};

// Reads the validator registry from every applied masterchain state and answers what it says. It only
// reads: it signs nothing, sends nothing and pays for nothing.
class RegistryWatcher : public td::actor::Actor {
 public:
  struct State {
    td::Ref<vm::Cell> root;
    BlockIdExt block;
    UnixTime time = 0;
    bool dial_only = true;
  };
  // Where the caller puts the newest state; it sends `state_changed` when put() asks for it.
  using States = LatestOnly<State>;

  RegistryWatcher(RegistryReadOptions options, std::shared_ptr<States> states)
      : allow_private_(options.allow_private), reader_(std::move(options)), states_(std::move(states)) {
  }

  void state_changed();

  // What the node knows about itself has changed.
  void set_local(RegistryLocal local);

  // The newest snapshot and what it says about this node; an error before the first state.
  void get_report(td::Promise<RegistryReport> promise);

 private:
  const bool allow_private_;
  RegistryReader reader_;
  const std::shared_ptr<States> states_;
  std::shared_ptr<const RegistrySnapshot> snapshot_;
  RegistryLocal local_;
};

}  // namespace tos::validator
