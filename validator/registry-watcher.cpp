/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include "common/errorcode.h"
#include "validator/registry-watcher.hpp"

namespace tos::validator {

void RegistryWatcher::state_changed() {
  auto state = states_->take();
  if (!state) {
    return;
  }
  auto snapshot = std::make_shared<const RegistrySnapshot>(
      reader_.read(std::move(state->root), state->block, state->time, state->dial_only, td::Timestamp::now()));
  auto contract = [](const RegistrySnapshot &from) {
    return from.registry_address ? from.registry_address.value() : StdSmcAddress::zero();
  };
  if (!snapshot_ || snapshot_->status != snapshot->status || contract(*snapshot_) != contract(*snapshot)) {
    LOG(WARNING) << "validator registry: " << registry_status_name(snapshot->status) << ", contract "
                 << contract(*snapshot).to_hex() << ", at " << snapshot->mc_block.id.to_str();
  }
  snapshot_ = std::move(snapshot);
  publish();
}

void RegistryWatcher::publish() {
  alarm_timestamp() = td::Timestamp::in(repeat_);
  for (auto &subscriber : subscribers_) {
    if (subscriber.snapshots->put(snapshot_)) {
      subscriber.wake();
    }
  }
}

void RegistryWatcher::subscribe(std::shared_ptr<Snapshots> snapshots, std::function<void()> wake) {
  subscribers_.push_back(Subscriber{std::move(snapshots), std::move(wake)});
  auto &subscriber = subscribers_.back();
  if (snapshot_ && subscriber.snapshots->put(snapshot_)) {
    subscriber.wake();
  }
}

void RegistryWatcher::get_snapshot(td::Promise<Snapshot> promise) {
  if (!snapshot_) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no masterchain state was read yet"));
    return;
  }
  promise.set_value(Snapshot{snapshot_});
}

void RegistryWatcher::alarm() {
  if (snapshot_) {
    publish();
  }
}

}  // namespace tos::validator
