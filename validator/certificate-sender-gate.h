/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

#include <set>
#include <vector>

#include "adnl/adnl-node-id.hpp"
#include "validator/validator-transport-authority.h"

namespace tos::validator {

// Shard-overlay certificates are pushed to a node as plain ADNL messages, and importing one costs a
// signature check. Only validators issue them, so a message whose sender is not a validator
// transport identity is dropped before any parsing or signature work.

// Adds the transport identity of every validator in `validators` to `senders`.
inline void add_validator_transport_senders(std::set<adnl::AdnlNodeIdShort> &senders,
                                            const std::vector<ValidatorDescr> &validators) {
  for (const auto &validator : validators) {
    auto root = validator_transport_root(validator);
    if (!root.is_zero()) {
      senders.emplace(root);
    }
  }
}

// Whether a pushed shard-overlay certificate may be imported from `src`: from any validator
// transport identity in accept-from-any-validator mode, otherwise only from configured senders.
inline bool shard_overlay_certificate_sender_allowed(adnl::AdnlNodeIdShort src, bool accept_from_any_validator,
                                                     const std::set<adnl::AdnlNodeIdShort> &configured_senders,
                                                     const std::set<adnl::AdnlNodeIdShort> &validator_senders) {
  return accept_from_any_validator ? validator_senders.contains(src) : configured_senders.contains(src);
}

}  // namespace tos::validator
