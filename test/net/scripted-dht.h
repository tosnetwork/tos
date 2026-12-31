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

#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "adnl/adnl-node.h"
#include "auto/tl/tos_api.hpp"
#include "dht/dht.h"
#include "td/utils/port/Clocks.h"
#include "tl-utils/common-utils.hpp"

namespace tos::test {

// A DHT that answers address lookups from a list the test keeps, and remembers who was looked up.
class ScriptedDht final : public dht::Dht {
 public:
  struct State {
    std::mutex mutex;
    std::map<PublicKeyHash, adnl::AdnlNode> nodes;
    std::vector<PublicKeyHash> lookups;
    // Until when each value that was stored is kept, in the order they came.
    std::vector<td::uint32> kept_until;
    // While set, answers wait in `held`.
    bool hold = false;
    std::vector<td::Promise<td::Unit>> held;

    void put(adnl::AdnlNode node) {
      std::lock_guard lock(mutex);
      auto id = node.pub_id().pubkey().compute_short_id();
      nodes.erase(id);
      nodes.emplace(id, std::move(node));
    }
    size_t lookups_of(const adnl::AdnlNodeIdShort &id) {
      std::lock_guard lock(mutex);
      return static_cast<size_t>(std::count(lookups.begin(), lookups.end(), id.pubkey_hash()));
    }
    size_t total_lookups() {
      std::lock_guard lock(mutex);
      return lookups.size();
    }
    void set_hold(bool value) {
      std::vector<td::Promise<td::Unit>> released;
      {
        std::lock_guard lock(mutex);
        hold = value;
        if (!hold) {
          released.swap(held);
        }
      }
      for (auto &promise : released) {
        promise.set_value(td::Unit());
      }
    }
  };

  explicit ScriptedDht(std::shared_ptr<State> state) : state_(std::move(state)) {
  }

  void get_value(dht::DhtKey key, td::Promise<dht::DhtValue> result) override {
    std::unique_lock lock(state_->mutex);
    state_->lookups.push_back(key.public_key_hash());
    if (!state_->hold) {
      lock.unlock();
      answer(*state_, key, std::move(result));
      return;
    }
    state_->held.push_back([state = state_, key = key.clone(), result = std::move(result)](
                               td::Result<td::Unit>) mutable { answer(*state, key, std::move(result)); });
  }

  adnl::AdnlNodeIdShort get_id() const override {
    return adnl::AdnlNodeIdShort::zero();
  }
  void set_enabled(td::uint64, bool, td::Promise<td::Unit> done) override {
    done.set_value(td::Unit());
  }
  void set_value(dht::DhtValue value, td::Promise<td::Unit> result) override {
    {
      std::lock_guard lock(state_->mutex);
      state_->kept_until.push_back(value.ttl());
    }
    result.set_value(td::Unit());
  }
  void get_value_many(dht::DhtKey, std::function<void(dht::DhtValue)>, td::Promise<td::Unit> promise) override {
    promise.set_value(td::Unit());
  }
  void register_reverse_connection(adnl::AdnlNodeIdFull, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("not in this test"));
  }
  void request_reverse_ping(adnl::AdnlNode, adnl::AdnlNodeIdShort, td::Promise<td::Unit> promise) override {
    promise.set_error(td::Status::Error("not in this test"));
  }
  void dump(td::StringBuilder &) const override {
  }

 private:
  static void answer(State &state, const dht::DhtKey &key, td::Promise<dht::DhtValue> result) {
    std::unique_lock lock(state.mutex);
    auto it = state.nodes.find(key.public_key_hash());
    if (it == state.nodes.end()) {
      lock.unlock();
      result.set_error(td::Status::Error("value not found"));
      return;
    }
    auto node = it->second;
    lock.unlock();
    dht::DhtKeyDescription description{key.clone(), node.pub_id().pubkey(),
                                       dht::DhtUpdateRuleSignature::create().move_as_ok(), td::BufferSlice()};
    result.set_value(dht::DhtValue{std::move(description), serialize_tl_object(node.addr_list().tl(), true),
                                   static_cast<td::uint32>(td::Clocks::system() + 3600), td::BufferSlice()});
  }

  std::shared_ptr<State> state_;
};

}  // namespace tos::test
