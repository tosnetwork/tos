/*
    This file is part of TOS Blockchain Library.

    TOS Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TOS Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TOS Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <deque>
#include <utility>

#include "td/actor/PromiseFuture.h"
#include "td/utils/Status.h"
#include "td/utils/int_types.h"

#include "errorcode.h"

namespace tos {

// Messages of the errors a request for a numbered setting is answered with.
inline constexpr char kStaleGeneration[] = "stale generation";
inline constexpr char kGenerationConflict[] = "generation is already in use for other content";
inline constexpr char kSupersededGeneration[] = "superseded by a newer generation";
inline constexpr char kTooManyWaiters[] = "too many requests wait for the same generation";

// A setting whose owner numbers its requests. A late request can then never undo a newer one, and an
// owner that lost a confirmation can ask for it again by repeating the request. The initial value has
// generation 0. Generations live as long as the process and are never stored.
template <class T>
class NumberedSetting {
 public:
  NumberedSetting() = default;
  explicit NumberedSetting(T initial) : value_(std::move(initial)) {
  }

  // True: the request is newer and its value is in force now. False: it repeats the request in force.
  // Error: it is older, or carries other content under the number in force; nothing has changed.
  td::Result<bool> request(td::uint64 generation, T value) {
    if (generation < generation_) {
      return td::Status::Error(ErrorCode::error, kStaleGeneration);
    }
    if (generation == generation_) {
      if (!(value == value_)) {
        return td::Status::Error(ErrorCode::error, kGenerationConflict);
      }
      return false;
    }
    generation_ = generation;
    value_ = std::move(value);
    return true;
  }

  td::uint64 generation() const {
    return generation_;
  }
  const T &value() const {
    return value_;
  }

 private:
  td::uint64 generation_ = 0;
  T value_{};
};

// The callers that wait until the generation in force has taken effect.
class GenerationWaiters {
 public:
  // An owner that keeps repeating a request that cannot finish must not grow this list.
  static constexpr size_t MAX_WAITERS = 16;

  void add(td::Promise<td::Unit> promise) {
    td::Promise<td::Unit> dropped;
    if (waiters_.size() >= MAX_WAITERS) {
      dropped = std::move(waiters_.front());
      waiters_.pop_front();
    }
    waiters_.push_back(std::move(promise));
    if (dropped) {
      dropped.set_error(td::Status::Error(ErrorCode::cancelled, kTooManyWaiters));
    }
  }
  void finish() {
    // A promise may run its callback at once, and the callback may add a waiter.
    for (auto &promise : std::exchange(waiters_, {})) {
      promise.set_value(td::Unit());
    }
  }
  // A newer generation took over.
  void cancel() {
    for (auto &promise : std::exchange(waiters_, {})) {
      promise.set_error(td::Status::Error(ErrorCode::cancelled, kSupersededGeneration));
    }
  }
  size_t size() const {
    return waiters_.size();
  }

 private:
  std::deque<td::Promise<td::Unit>> waiters_;
};

}  // namespace tos
