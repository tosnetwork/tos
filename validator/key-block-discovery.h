/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <vector>

#include "common/errorcode.h"
#include "td/utils/Status.h"
#include "tos/tos-types.h"

namespace tos::validator {

class KeyBlockDiscovery {
 public:
  enum class Step { Advance, Retry, CheckTip };

  Step on_reply(const td::Result<std::vector<BlockIdExt>> &reply) {
    if (reply.is_ok()) {
      if (reply.ok().empty()) {
        return Step::CheckTip;
      }
      // Only a verified prefix advances the cursor and restores the allowance.
      retried_ = false;
      return Step::Advance;
    }
    // A capacity refusal can arrive as a missing proof or a silent timeout.
    // Allow one fresh peer selection at this cursor before considering a
    // recent key block the tip. Never extend the initialization deadline.
    const auto code = reply.error().code();
    if (!retried_ && (code == ErrorCode::notready || code == ErrorCode::timeout)) {
      retried_ = true;
      return Step::Retry;
    }
    return Step::CheckTip;
  }

 private:
  bool retried_ = false;
};

}  // namespace tos::validator
