/*
    This file is part of TOS Blockchain source code.

    TOS Blockchain is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    TOS Blockchain is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with TOS Blockchain.  If not, see <http://www.gnu.org/licenses/>.
*/
#pragma once

#include <atomic>
#include <optional>
#include <utility>

#include "td/utils/check.h"

// A value that one thread sets, once, and another waits for: typically the answer of an actor, which
// comes on a thread of the scheduler while the test looks for it from its own.
template <class T>
class PublishedValue {
 public:
  void set(T value) {
    CHECK(!is_set_.load(std::memory_order_relaxed));
    value_.emplace(std::move(value));
    // Whoever sees the flag also sees the value.
    is_set_.store(true, std::memory_order_release);
  }
  bool has_value() const {
    return is_set_.load(std::memory_order_acquire);
  }
  T &operator*() {
    CHECK(has_value());
    return *value_;
  }
  T *operator->() {
    return &**this;
  }

 private:
  std::optional<T> value_;
  std::atomic<bool> is_set_{false};
};
