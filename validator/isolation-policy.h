/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "adnl/quic-endpoints.h"
#include "quic/quic-sender.h"

#include "registry-status.h"

namespace tos::validator {

// Decides when a validator leaves the public network and when it returns to it. An isolated node talks
// to the registered validators and relays and to the custom overlays only, so it returns as soon as it cannot rely
// on them. Nothing here does anything: the caller hands in what it knows and carries out the answer.

// What has to hold, in the order it is examined. All but `reachable` and `waiting` have to go on holding
// while the node is isolated.
enum class IsolationCondition {
  option,            // --validator-isolation is set
  not_off,           // the operator has not turned it off
  no_public_duty,    // no public forwarding, no external masterchain nodes, no more history than usual
  every_shard,       // the node follows every shard, not only some
  registry,          // a usable snapshot of the validator registry
  member,            // a member of the current set, and of the next one when that is about to begin
  registered,        // the whole current set is registered, this node as it is configured
  in_step,           // neither the chain, nor a shard, nor this node lags
  relay,             // a relay that can be dialled has been seen
  internal_sources,  // somebody to download from for every shard
  reachable,         // two thirds of the members, this node included, have reached each other
  waiting,           // all of this for kSettleSeconds, and kHoldSeconds after a lag
};

const char *isolation_condition_name(IsolationCondition condition);

struct IsolationUnmet {
  IsolationCondition condition;
  // Which member, shard or relay; for the operator.
  std::string detail;
};

struct IsolationInputs {
  // One reading of the monotonic clock and one of the system clock.
  td::Timestamp now;
  double unix_now = 0;

  bool option = false;
  bool public_forwarding = false;
  bool external_masterchain_nodes = false;
  bool keeps_long_history = false;
  bool follows_every_shard = false;

  // The snapshot may be absent.
  RegistryReport registry;
  // When the current validator set ends. 0: not known.
  UnixTime current_set_until = 0;
  // The time of the masterchain block the shard client has finished. 0: not known.
  UnixTime shard_client_time = 0;
  // Every active shard outside the masterchain, with the time of its newest block in the newest
  // masterchain state. Empty: not known.
  std::map<ShardIdFull, UnixTime> shards;
  // Every approved relay, with the seconds since it was last seen in the internal masterchain overlay.
  std::map<PublicKeyHash, std::optional<double>> relays;
  // The addresses of the members of custom overlays.
  adnl::QuicEndpointTable::Addresses custom_addresses;
  // What is known about the way from this node's identities to the other members and the relays, and back.
  std::vector<quic::QuicSender::PathRecord> paths;
};

class IsolationPolicy {
 public:
  // The age at which a block, a relay, a source or a proof of reachability no longer counts.
  static constexpr double kFreshSeconds = 60;
  // The node returns this long before it leaves the validator set, to have found public peers by then.
  static constexpr double kReturnBeforeEndSeconds = 600;
  static constexpr double kSettleSeconds = 600;
  static constexpr double kHoldSeconds = 6 * 3600;

  enum class State {
    open,      // in the public overlays
    leaving,   // leaves them; the transport is not limited yet
    isolated,  // in none, and the transport is limited to `allowed()`
  };
  enum class Action {
    none,
    leave,     // leave the public overlays and report to `left`
    restrict,  // limit the transport to `allowed()` and report a refusal to `restrict_failed`
    open       // open the transport, then join the public overlays
  };

  // `off`: the operator turned isolation off before the restart.
  explicit IsolationPolicy(bool off) : off_(off) {
  }

  // To be called every second, and when an input has changed.
  Action update(const IsolationInputs &in);
  // The public overlays are left, or that failed. `number` is the one of the action it answers; an answer
  // to an action that is not the latest one is ignored.
  Action left(td::uint64 number, bool success, const IsolationInputs &in);
  // The transport refused.
  Action restrict_failed(td::uint64 number);
  // The operator turns isolation off. It needs no inputs, and may be repeated to open everything again.
  Action turn_off();
  // The operator allows it again. This also ends the hold after a lag.
  void turn_on();

  // The internal overlays of this node, by shard, and when it sent the latest ping that a member of each
  // has answered; empty for one in which nobody does. A ping without an answer is simply not reported.
  void on_internal_sources(const std::map<ShardIdFull, std::optional<td::Timestamp>> &overlays);

  // As of the last `update`. The first one is the reason of an `open`.
  const std::vector<IsolationUnmet> &unmet() const {
    return unmet_;
  }
  // Of the last action other than `none`. Rises with each.
  td::uint64 action_number() const {
    return action_number_;
  }
  State state() const {
    return state_;
  }
  bool is_off() const {
    return off_;
  }
  // As IPAddress::get_ipv4 returns them.
  const std::set<td::uint32> &allowed() const {
    return allowed_;
  }

 private:
  void examine(const IsolationInputs &in);
  void follow_blocks(const IsolationInputs &in);
  void follow_shards(const IsolationInputs &in);
  std::optional<std::string> lag(const IsolationInputs &in) const;
  bool may_stay() const;
  bool may_enter() const;
  Action act(Action action);
  Action open();

  bool off_;
  State state_ = State::open;
  td::uint64 action_number_ = 0;
  std::vector<IsolationUnmet> unmet_;
  std::set<td::uint32> allowed_;

  // Since when everything but `waiting` holds.
  std::optional<td::Timestamp> holds_since_;
  std::optional<td::Timestamp> hold_until_;
  // The oldest of the newest blocks, and since when it is that one. With a slow system clock a chain
  // that stands still shows only here.
  UnixTime oldest_time_ = 0;
  td::Timestamp oldest_since_;
  // For the masterchain and every active shard. While isolated, a shard that has just appeared is given
  // time to find a source.
  struct Sources {
    td::Timestamp appeared;
    std::optional<td::Timestamp> last_answer;
  };
  std::map<ShardIdFull, Sources> sources_;
};

// Whom an isolated node talks to: the registered members of the three sets, the registered relays and
// the members of the custom overlays.
std::set<td::uint32> isolation_allowlist(const RegistryTable &registry,
                                         const adnl::QuicEndpointTable::Addresses &custom_addresses);

}  // namespace tos::validator
