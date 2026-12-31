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
  snapshot_ = std::make_shared<const RegistrySnapshot>(
      reader_.read(std::move(state->root), state->block, state->time, state->dial_only));
}

void RegistryWatcher::set_local(RegistryLocal local) {
  local_ = std::move(local);
}

void RegistryWatcher::get_report(td::Promise<RegistryReport> promise) {
  if (!snapshot_) {
    promise.set_error(td::Status::Error(ErrorCode::notready, "no masterchain state was read yet"));
    return;
  }
  promise.set_value(make_registry_report(snapshot_, local_, allow_private_));
}

}  // namespace tos::validator
