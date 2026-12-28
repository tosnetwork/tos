/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include "td/actor/actor.h"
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

// Reads the validator registry from every applied masterchain state and hands out the snapshots. It
// only reads: it signs nothing, sends nothing and pays for nothing.
class RegistryWatcher : public td::actor::Actor {
 public:
  using Snapshot = std::shared_ptr<const RegistrySnapshot>;

  struct State {
    td::Ref<vm::Cell> root;
    BlockIdExt block;
    UnixTime time = 0;
    bool dial_only = true;
  };
  // Where the caller puts the newest state; it sends `state_changed` when put() asks for it.
  using States = LatestOnly<State>;
  using Snapshots = LatestOnly<Snapshot>;

  // A snapshot is given out again at this interval while no block comes, so a reader can tell a chain
  // that stands from a watcher that does.
  static constexpr double kRepeatSeconds = 30.0;

  RegistryWatcher(RegistryReadOptions options, std::shared_ptr<States> states, double repeat = kRepeatSeconds)
      : allow_private_(options.allow_private)
      , reader_(std::move(options))
      , states_(std::move(states))
      , repeat_(repeat) {
  }

  void state_changed();

  // Every snapshot from now on, the newest first, goes to `snapshots`. `wake` is called when the
  // reader has to be told; it runs in this actor, so it must only send a message.
  void subscribe(std::shared_ptr<Snapshots> snapshots, std::function<void()> wake);

  // The newest snapshot; an error before the first state.
  void get_snapshot(td::Promise<Snapshot> promise);

  // What the node knows about itself has changed.
  void set_local(RegistryLocal local);

  // The newest snapshot and what it says about this node; an error before the first state.
  void get_report(td::Promise<RegistryReport> promise);

  void alarm() override;

 private:
  struct Subscriber {
    std::shared_ptr<Snapshots> snapshots;
    std::function<void()> wake;
  };

  void publish();

  const bool allow_private_;
  RegistryReader reader_;
  const std::shared_ptr<States> states_;
  const double repeat_;
  Snapshot snapshot_;
  RegistryLocal local_;
  RegistryAlarms alarms_;
  std::vector<Subscriber> subscribers_;
};

}  // namespace tos::validator
