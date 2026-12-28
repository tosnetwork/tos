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

#include <array>
#include <cstddef>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "keys/keys.hpp"
#include "td/actor/PromiseFuture.h"
#include "tos/tos-types.h"

namespace tos::validator::fullnode {

// The user messages that reach the node through its internal overlays, by the
// hash of their content. The same message sent by two relays is two different
// broadcasts, which the overlay cannot tell to be one; here it is checked once.
//
// A message is either being checked or has passed. A check that fails, or
// gives no answer in time, leaves no record: the reason may be the node's own,
// such as not being in sync yet, and the message must be able to come again.
//
// Checks in progress are limited for each kind of sender on its own, so that
// one who sends messages that take long to check takes no place from others.
// The clock is given by the caller, in seconds that do not go back.
class ExternalMessageDedup {
 public:
  enum class Sender { Validator, ApprovedRelay, Other };
  enum class Answer { Check, Duplicate, NoPlace };

  static constexpr std::size_t max_approved_relays() {
    return 16;
  }
  static constexpr std::size_t max_checks_of_validators() {
    return 1024;
  }
  // For each approved relay on its own.
  static constexpr std::size_t max_checks_of_relay() {
    return 512;
  }
  // For all other senders together.
  static constexpr std::size_t max_checks_of_others() {
    return 512;
  }
  static constexpr std::size_t max_passed() {
    return 65536;
  }
  static constexpr double check_timeout() {
    return 10.0;
  }
  // Longer than a broadcast can be on its way: the overlay takes one that is
  // dated up to 20 seconds before or after its own time.
  static constexpr double passed_ttl() {
    return 60.0;
  }

  using Token = td::uint64;

  // Answer::Check: the caller checks the message and calls `finish` with the
  // token. Otherwise `promise` is left as it was.
  std::pair<Answer, Token> begin(const td::Bits256 &hash, Sender sender, PublicKeyHash source, double now,
                                 td::Promise<td::Unit> &promise) {
    forget_passed(now);
    if (passed_.contains(hash) || by_hash_.contains(hash)) {
      return {Answer::Duplicate, 0};
    }
    if (sender != Sender::ApprovedRelay) {
      source = PublicKeyHash::zero();
    }
    auto &checks = checks_[{sender, source}];
    if (checks >= max_checks(sender)) {
      return {Answer::NoPlace, 0};
    }
    ++checks;
    const auto token = ++last_token_;
    checking_.emplace(token, Checking{hash, {sender, source}, now + check_timeout(), std::move(promise)});
    by_hash_.emplace(hash, token);
    return {Answer::Check, token};
  }

  // The promise of the check, or nothing if it has been given up in between:
  // the late result then changes nothing.
  std::optional<td::Promise<td::Unit>> finish(Token token, bool passed, double now) {
    auto it = checking_.find(token);
    if (it == checking_.end()) {
      return std::nullopt;
    }
    const auto hash = it->second.hash;
    auto promise = take(it);
    if (passed) {
      forget_passed(now);
      if (passed_.size() >= max_passed()) {
        forget_oldest_passed();
      }
      passed_.insert(hash);
      passed_order_.emplace_back(now + passed_ttl(), hash);
    }
    return promise;
  }

  // Gives up the checks that have had their time.
  std::vector<td::Promise<td::Unit>> take_expired(double now) {
    std::vector<td::Promise<td::Unit>> result;
    while (!checking_.empty() && checking_.begin()->second.deadline <= now) {
      result.push_back(take(checking_.begin()));
    }
    return result;
  }
  // When the next check has had its time, if there is one.
  std::optional<double> next_deadline() const {
    if (checking_.empty()) {
      return std::nullopt;
    }
    return checking_.begin()->second.deadline;
  }

  bool has_passed(const td::Bits256 &hash, double now) {
    forget_passed(now);
    return passed_.contains(hash);
  }
  std::size_t checking_count() const {
    return checking_.size();
  }
  std::size_t passed_count() const {
    return passed_.size();
  }

 private:
  using Account = std::pair<Sender, PublicKeyHash>;
  struct Checking {
    td::Bits256 hash;
    Account account;
    double deadline;
    td::Promise<td::Unit> promise;
  };

  static std::size_t max_checks(Sender sender) {
    switch (sender) {
      case Sender::Validator:
        return max_checks_of_validators();
      case Sender::ApprovedRelay:
        return max_checks_of_relay();
      case Sender::Other:
        return max_checks_of_others();
    }
    UNREACHABLE();
  }

  td::Promise<td::Unit> take(std::map<Token, Checking>::iterator it) {
    auto account = checks_.find(it->second.account);
    if (--account->second == 0) {
      checks_.erase(account);
    }
    by_hash_.erase(it->second.hash);
    auto promise = std::move(it->second.promise);
    checking_.erase(it);
    return promise;
  }
  void forget_oldest_passed() {
    passed_.erase(passed_order_.front().second);
    passed_order_.pop_front();
  }
  void forget_passed(double now) {
    while (!passed_order_.empty() && passed_order_.front().first <= now) {
      forget_oldest_passed();
    }
  }

  // By token, which is also the order of the deadlines.
  std::map<Token, Checking> checking_;
  std::map<td::Bits256, Token> by_hash_;
  // Only senders that have a check in progress.
  std::map<Account, std::size_t> checks_;
  Token last_token_ = 0;

  std::set<td::Bits256> passed_;
  // The same messages with the time each is forgotten, the earliest first.
  std::deque<std::pair<double, td::Bits256>> passed_order_;
};

// What became of the user messages for and from the internal overlays, as
// counted since the node started.
struct ExternalMessageStats {
  enum class Refusal { Duplicate, NoPlace, CheckFailed, Timeout, Disabled, NotUserMessage, NoInternalOverlay };
  static constexpr std::size_t kRefusals = 7;

  td::uint64 from_relays = 0;
  std::array<td::uint64, kRefusals> refused{};

  void refuse(Refusal reason) {
    ++refused[static_cast<std::size_t>(reason)];
  }
  td::uint64 refused_for(Refusal reason) const {
    return refused[static_cast<std::size_t>(reason)];
  }
  static td::Slice name(Refusal reason) {
    switch (reason) {
      case Refusal::Duplicate:
        return "duplicate";
      case Refusal::NoPlace:
        return "no_place";
      case Refusal::CheckFailed:
        return "check_failed";
      case Refusal::Timeout:
        return "timeout";
      case Refusal::Disabled:
        return "disabled";
      case Refusal::NotUserMessage:
        return "not_user_message";
      case Refusal::NoInternalOverlay:
        return "no_internal_overlay";
    }
    UNREACHABLE();
  }
};

}  // namespace tos::validator::fullnode
