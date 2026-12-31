/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <algorithm>

#include "tos/tos-shard.h"

#include "isolation-policy.h"
#ifdef TOS_SHORT_WAITS
#include "test-waits.h"
#endif

namespace tos::validator {

namespace {

// The usual wait. In a test build the test can name a shorter one.
double wait([[maybe_unused]] const char *name, double usual) {
#ifdef TOS_SHORT_WAITS
  return test_wait(td::CSlice(name), usual);
#else
  return usual;
#endif
}

// The sender must not forget a proof that still counts here.
static_assert(quic::QuicSender::PathProof::kLifetime >= IsolationPolicy::kFreshSeconds);

bool is_fresh(td::Timestamp at, td::Timestamp now) {
  return now.at() - at.at() < IsolationPolicy::kFreshSeconds;
}

std::string list(const std::vector<std::string> &names) {
  std::string result;
  for (const auto &name : names) {
    result += (result.empty() ? "" : ", ") + name;
  }
  return result;
}

std::string name(const RegistryRow &row) {
  return row.validator_id.value.to_hex();
}

std::optional<std::string> public_duty(const IsolationInputs &in) {
  if (in.public_forwarding) {
    return "forwards to the public";
  }
  if (in.external_masterchain_nodes) {
    return "uses external masterchain nodes";
  }
  if (in.keeps_long_history) {
    return "keeps more history than usual";
  }
  return std::nullopt;
}

std::optional<std::string> unusable_registry(const RegistryReport &report) {
  if (!report.snapshot) {
    return "no snapshot";
  }
  const auto &snapshot = *report.snapshot;
  if (snapshot.usable_for(snapshot.mc_block)) {
    return std::nullopt;
  }
  if (snapshot.status != RegistryTable::Status::ok) {
    return registry_status_name(snapshot.status);
  }
  return snapshot.alternate_set ? "parameter 35 or 37 is present" : "still catching up";
}

const std::optional<RegistrySeat> &seat(const RegistryRow &row, RegistrySet set) {
  return row.seats[static_cast<std::size_t>(set)];
}

std::optional<std::string> no_member(const IsolationInputs &in) {
  const auto &row = in.registry.row;
  if (!row || !seat(*row, RegistrySet::current)) {
    return "not in the current validator set";
  }
  bool next_is_known = in.registry.snapshot->totals_of(RegistrySet::next).members != 0;
  if (next_is_known && !seat(*row, RegistrySet::next) &&
      in.unix_now + wait("before_end", IsolationPolicy::kReturnBeforeEndSeconds) >= in.current_set_until) {
    return "not in the next validator set, which begins soon";
  }
  return std::nullopt;
}

std::optional<std::string> not_registered(const RegistryReport &report) {
  std::vector<std::string> names;
  for (const auto &row : report.snapshot->rows) {
    if (seat(row, RegistrySet::current) && row.state != RegistryRow::State::ok) {
      names.push_back(name(row));
    }
  }
  if (!names.empty()) {
    return "without an address: " + list(names);
  }
  if (report.reason != RegistryReport::Reason::none) {
    return "this node: " + registry_reason_name(report);
  }
  return std::nullopt;
}

// The answer about the paths may be older than the snapshot. So a proof has to be of the address that is
// registered now, and not only of the one the transport went by.
bool proves(const std::optional<quic::QuicSender::PathProof> &proof, td::uint64 version,
            const std::optional<td::IPAddress> &registered, td::Timestamp now) {
  return version != 0 && proof && proof->version == version && is_fresh(proof->at, now) && registered &&
         proof->remote.get_ipv4() == registered->get_ipv4();
}

// Before this node limits its transport to the registered addresses, a relay has to have asked from its own.
// Nobody asks a relay, so there is no proof of the port. Afterwards whoever is seen came from such an address.
std::optional<std::string> no_relay(const IsolationInputs &in, bool isolated) {
  std::map<PublicKeyHash, std::optional<td::IPAddress>> registered;
  if (in.registry.snapshot) {
    for (const auto &relay : in.registry.snapshot->relays) {
      if (relay.state == RegistryRow::State::ok) {
        registered.emplace(relay.adnl_id.pubkey_hash(), relay.endpoint);
      }
    }
  }
  const auto &row = in.registry.row;
  auto is_there = [&](const PublicKeyHash &id, const std::optional<td::IPAddress> &address) {
    // Without a seat there is no identity to look for, and `member` keeps the node public.
    if (isolated || !row || !seat(*row, RegistrySet::current)) {
      return true;
    }
    auto self = seat(*row, RegistrySet::current)->adnl_id;
    return std::ranges::any_of(in.paths, [&](const auto &path) {
      return path.local == self && path.peer.pubkey_hash() == id &&
             proves(path.in, path.current_version, address, in.now);
    });
  };
  std::vector<std::string> names;
  for (const auto &[id, seen_ago] : in.relays) {
    auto relay = registered.find(id);
    std::string problem;
    if (relay == registered.end()) {
      problem = " without a registered address";
    } else if (!seen_ago || *seen_ago >= IsolationPolicy::kFreshSeconds) {
      problem = " not seen";
    } else if (!is_there(id, relay->second)) {
      problem = " seen, but not at its registered address";
      if (relay->second) {
        problem += PSTRING() << " " << relay->second->get_ip_str() << ":" << relay->second->get_port();
      }
    } else {
      return std::nullopt;
    }
    names.push_back(id.bits256_value().to_hex() + problem);
  }
  return names.empty() ? "none in the registry" : list(names);
}

// Whether this node's own network works, so members are counted and not their weight. One that is down
// keeps nobody else public.
std::optional<std::string> not_reachable(const IsolationInputs &in) {
  auto self = seat(*in.registry.row, RegistrySet::current)->adnl_id;
  std::vector<std::string> names;
  size_t members = 0;
  for (const auto &row : in.registry.snapshot->rows) {
    const auto &member = seat(row, RegistrySet::current);
    if (!member) {
      continue;
    }
    members++;
    if (row.validator_id == in.registry.row->validator_id) {
      continue;
    }
    auto record = std::ranges::find_if(
        in.paths, [&](const auto &path) { return path.local == self && path.peer == member->adnl_id; });
    bool out = record != in.paths.end() && proves(record->out, record->current_version, row.endpoint, in.now) &&
               record->out->remote.get_port() == row.endpoint->get_port();
    bool back = record != in.paths.end() && proves(record->in, record->current_version, row.endpoint, in.now);
    if (!out || !back) {
      names.push_back(name(row) + (out ? " (inbound)" : back ? " (outbound)" : ""));
    }
  }
  size_t proven = members - names.size();
  size_t needed = (2 * members + 2) / 3;
  if (members != 0 && proven >= needed) {
    return std::nullopt;
  }
  return PSTRING() << proven << " of " << members << " members are proven, this node included; " << needed
                   << " are needed; missing: " << list(names);
}

}  // namespace

const char *isolation_condition_name(IsolationCondition condition) {
  switch (condition) {
    case IsolationCondition::option:
      return "option";
    case IsolationCondition::not_off:
      return "not-off";
    case IsolationCondition::no_public_duty:
      return "no-public-duty";
    case IsolationCondition::every_shard:
      return "every-shard";
    case IsolationCondition::registry:
      return "registry";
    case IsolationCondition::member:
      return "member";
    case IsolationCondition::registered:
      return "registered";
    case IsolationCondition::in_step:
      return "in-step";
    case IsolationCondition::relay:
      return "relay";
    case IsolationCondition::internal_sources:
      return "internal-sources";
    case IsolationCondition::reachable:
      return "reachable";
    case IsolationCondition::waiting:
      return "waiting";
  }
  return "unknown";
}

std::set<td::uint32> isolation_allowlist(const RegistryTable &registry,
                                         const adnl::QuicEndpointTable::Addresses &custom_addresses) {
  std::set<td::uint32> result;
  for (const auto &row : registry.rows) {
    if (row.state == RegistryRow::State::ok && row.endpoint) {
      result.insert(row.endpoint->get_ipv4());
    }
  }
  for (const auto &relay : registry.relays) {
    if (relay.state == RegistryRow::State::ok && relay.endpoint) {
      result.insert(relay.endpoint->get_ipv4());
    }
  }
  for (const auto &[_, address] : custom_addresses) {
    result.insert(address.get_ipv4());
  }
  return result;
}

void IsolationPolicy::follow_blocks(const IsolationInputs &in) {
  UnixTime oldest = in.shard_client_time;
  if (in.registry.snapshot) {
    oldest = std::min(oldest, in.registry.snapshot->mc_time);
  }
  for (const auto &[_, time] : in.shards) {
    oldest = std::min(oldest, time);
  }
  if (!oldest_since_ || oldest != oldest_time_) {
    oldest_time_ = oldest;
    oldest_since_ = in.now;
  }
}

// Whatever stops, from the registry's reader to a single shard, leaves its block behind, so one limit on
// the oldest of them is enough. When a query is not answered the caller keeps the last answer, which ages
// as well.
std::optional<std::string> IsolationPolicy::lag(const IsolationInputs &in) const {
  auto old = [&](UnixTime time) { return time == 0 || in.unix_now - time >= kFreshSeconds; };
  if (!in.registry.snapshot || old(in.registry.snapshot->mc_time)) {
    return "the snapshot of the registry is old";
  }
  if (old(in.shard_client_time)) {
    return "the shard client is behind";
  }
  if (in.shards.empty()) {
    return "the shards are not known";
  }
  for (const auto &[shard, time] : in.shards) {
    if (old(time)) {
      return "no new block in " + shard.to_str();
    }
  }
  if (!is_fresh(oldest_since_, in.now)) {
    return "no new block";
  }
  return std::nullopt;
}

void IsolationPolicy::follow_shards(const IsolationInputs &in) {
  ShardIdFull masterchain{masterchainId};
  std::erase_if(sources_,
                [&](const auto &entry) { return entry.first != masterchain && !in.shards.contains(entry.first); });
  sources_.emplace(masterchain, Sources{in.now, {}});
  for (const auto &[shard, _] : in.shards) {
    sources_.emplace(shard, Sources{in.now, {}});
  }
}

void IsolationPolicy::on_internal_sources(const std::map<ShardIdFull, std::optional<td::Timestamp>> &overlays) {
  for (auto &[shard, sources] : sources_) {
    // An overlay serves its shard and all shards below it that have none of their own.
    auto overlay = overlays.find(shard);
    for (auto above = shard; overlay == overlays.end() && above.pfx_len() != 0;) {
      above = shard_parent(above);
      overlay = overlays.find(above);
    }
    if (overlay != overlays.end() && overlay->second &&
        (!sources.last_answer || *sources.last_answer < *overlay->second)) {
      sources.last_answer = overlay->second;
    }
  }
}

void IsolationPolicy::examine(const IsolationInputs &in) {
  follow_blocks(in);
  follow_shards(in);
  unmet_.clear();
  auto check = [&](IsolationCondition condition, std::optional<std::string> problem) {
    if (problem) {
      unmet_.push_back(IsolationUnmet{condition, std::move(*problem)});
    }
    return !problem;
  };
  auto unless = [](bool good, std::string problem) { return good ? std::nullopt : std::optional{std::move(problem)}; };

  check(IsolationCondition::option, unless(in.option, "not enabled at the start"));
  check(IsolationCondition::not_off, unless(!off_, "turned off by command"));
  check(IsolationCondition::no_public_duty, public_duty(in));
  // To make a block, a node that follows only some shards has to ask others for the outgoing messages of
  // the neighbouring ones, and no member answers that.
  check(IsolationCondition::every_shard,
        unless(in.follows_every_shard, "follows only some of the shards (--not-all-shards)"));
  bool registry = check(IsolationCondition::registry, unusable_registry(in.registry));
  bool member = registry && check(IsolationCondition::member, no_member(in));
  if (registry) {
    check(IsolationCondition::registered, not_registered(in.registry));
  }
  check(IsolationCondition::in_step, lag(in));
  check(IsolationCondition::relay, no_relay(in, state_ == State::isolated));
  std::vector<std::string> without_source;
  for (const auto &[shard, sources] : sources_) {
    bool answered = sources.last_answer && is_fresh(*sources.last_answer, in.now);
    if (!answered && (state_ != State::isolated || !is_fresh(sources.appeared, in.now))) {
      without_source.push_back(shard.to_str());
    }
  }
  check(IsolationCondition::internal_sources, unless(without_source.empty(), list(without_source)));
  if (member) {
    check(IsolationCondition::reachable, not_reachable(in));
  }

  if (!unmet_.empty()) {
    holds_since_ = {};
  } else if (!holds_since_) {
    holds_since_ = in.now;
  }
  if (state_ == State::open) {
    double settle = wait("settle", kSettleSeconds);
    double left = holds_since_ ? holds_since_->at() + settle - in.now.at() : settle;
    if (hold_until_) {
      left = std::max(left, hold_until_->at() - in.now.at());
    }
    check(IsolationCondition::waiting, unless(left <= 0, PSTRING() << static_cast<td::int64>(left + 1) << " s"));
  }
}

bool IsolationPolicy::may_stay() const {
  return std::ranges::all_of(unmet_,
                             [](const auto &unmet) { return unmet.condition >= IsolationCondition::reachable; });
}

bool IsolationPolicy::may_enter() const {
  return unmet_.empty();
}

IsolationPolicy::Action IsolationPolicy::act(Action action) {
  action_number_++;
  return action;
}

IsolationPolicy::Action IsolationPolicy::open() {
  state_ = State::open;
  allowed_.clear();
  holds_since_ = {};
  return act(Action::open);
}

IsolationPolicy::Action IsolationPolicy::update(const IsolationInputs &in) {
  examine(in);
  if (state_ == State::open) {
    if (!may_enter()) {
      return Action::none;
    }
    state_ = State::leaving;
    return act(Action::leave);
  }
  if (state_ == State::leaving ? !may_enter() : !may_stay()) {
    if (lag(in)) {
      hold_until_ = in.now + wait("hold", kHoldSeconds);
    }
    return open();
  }
  if (state_ == State::isolated) {
    auto allowed = isolation_allowlist(*in.registry.snapshot, in.custom_addresses);
    if (allowed != allowed_) {
      allowed_ = std::move(allowed);
      return act(Action::restrict);
    }
  }
  return Action::none;
}

IsolationPolicy::Action IsolationPolicy::left(td::uint64 number, bool success, const IsolationInputs &in) {
  if (state_ != State::leaving || number != action_number_) {
    return Action::none;
  }
  auto action = update(in);
  if (action != Action::none) {
    return action;
  }
  if (!success) {
    return open();
  }
  state_ = State::isolated;
  allowed_ = isolation_allowlist(*in.registry.snapshot, in.custom_addresses);
  return act(Action::restrict);
}

IsolationPolicy::Action IsolationPolicy::restrict_failed(td::uint64 number) {
  return state_ == State::isolated && number == action_number_ ? open() : Action::none;
}

IsolationPolicy::Action IsolationPolicy::turn_off() {
  off_ = true;
  return open();
}

void IsolationPolicy::turn_on() {
  off_ = false;
  hold_until_ = {};
}

}  // namespace tos::validator
