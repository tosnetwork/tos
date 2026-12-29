/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <mutex>
#include <optional>
#include <utility>

namespace tos::validator {

// Hands values from one actor to another and keeps the newest one only, so a reader that is slower
// than the writer never has a queue behind it. The writer wakes the reader only when put() says so:
// a reader that was woken and has not called take() yet will find the newer value anyway.
template <class T>
class LatestOnly {
 public:
  // True when the reader has to be woken.
  bool put(T value) {
    std::lock_guard<std::mutex> guard(mutex_);
    const bool wake = !value_.has_value();
    value_ = std::move(value);
    return wake;
  }

  std::optional<T> take() {
    std::lock_guard<std::mutex> guard(mutex_);
    return std::exchange(value_, std::nullopt);
  }

 private:
  std::mutex mutex_;
  std::optional<T> value_;
};

}  // namespace tos::validator
