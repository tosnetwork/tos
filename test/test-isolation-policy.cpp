/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <cstdlib>
#include <functional>

#include "td/utils/Random.h"
#include "td/utils/ScopeGuard.h"
#include "td/utils/tests.h"
#include "validator/isolation-policy.h"
#ifdef TOS_SHORT_WAITS
#include "validator/test-waits.h"
#endif

using namespace tos;
using namespace tos::validator;

namespace {

using State = IsolationPolicy::State;
using Action = IsolationPolicy::Action;
using Condition = IsolationCondition;

constexpr UnixTime kChainStart = 1800000000;
constexpr size_t kMembers = 6;
constexpr auto kPrevious = static_cast<size_t>(RegistrySet::previous);
constexpr auto kCurrent = static_cast<size_t>(RegistrySet::current);
constexpr auto kNext = static_cast<size_t>(RegistrySet::next);

td::Bits256 number(td::uint32 n) {
  td::Bits256 result = td::Bits256::zero();
  result.as_slice().copy_from(td::Slice(reinterpret_cast<const char *>(&n), sizeof(n)));
  return result;
}

adnl::AdnlNodeIdShort adnl_id(td::uint32 n) {
  return adnl::AdnlNodeIdShort{number(1000 + n)};
}

td::IPAddress address(td::uint32 n) {
  td::IPAddress result;
  result.init_ipv4_port(PSTRING() << "192.0.2." << n, 1000).ensure();
  return result;
}

const ShardIdFull kMasterchain{masterchainId};
const ShardIdFull kBasechain{basechainId, shardIdAll};

// A network on which everything is as it should be, seen by its first member. Its clocks and blocks
// advance with `run`; what a test changes in `table` or through `change` stays changed.
struct Net {
  IsolationPolicy policy{false};
  RegistrySnapshot table;
  IsolationInputs in;
  std::function<void(Net &)> change = [](Net &) {};
  double now = 1000;
  double clock_error = 0;
  // When each kind of block stopped, as a value of `now`.
  std::optional<double> chain_stops, shard_client_stops, shard_stops;
  std::map<ShardIdFull, bool> sources{{kMasterchain, true}, {kBasechain, true}};
  bool sources_answer = true;
  std::set<ShardIdFull> shards{kBasechain};
  std::vector<Action> actions;

  Net() {
    table.status = RegistryTable::Status::ok;
    table.dial_only = false;
    for (td::uint32 i = 0; i < kMembers; i++) {
      add_member(i, {kCurrent});
    }
    in.option = true;
    in.follows_every_shard = true;
    in.current_set_until = kChainStart + 1000000;
    add_relay(500, 100);
    in.relays[PublicKeyHash{number(500)}] = 0;
    step();  // the first one makes the shards known, and only then do their sources count
  }

  void add_member(td::uint32 n, std::vector<size_t> sets) {
    RegistryRow row;
    row.validator_id = ValidatorId{number(n + 1)};
    row.state = RegistryRow::State::ok;
    row.endpoint = address(n + 1);
    for (auto set : sets) {
      row.seats[set] = RegistrySeat{adnl_id(n)};
      table.totals[set].members++;
    }
    table.rows.push_back(row);
  }
  void add_relay(td::uint32 n, td::uint32 ip) {
    table.relays.push_back({adnl::AdnlNodeIdShort{number(n)}, RegistryRow::State::ok, address(ip)});
  }
  void add_relay_path(adnl::AdnlNodeIdShort id, td::IPAddress from, td::uint64 version) {
    from.set_port(40000);
    in.paths.push_back({adnl_id(0), id, 7, {}, quic::QuicSender::PathProof{version, from, in.now}});
  }
  void set_next(std::set<size_t> members) {
    table.totals[kNext].members = static_cast<td::uint32>(members.size());
    for (size_t i = 0; i < table.rows.size(); i++) {
      table.rows[i].seats[kNext].reset();
      if (members.contains(i)) {
        table.rows[i].seats[kNext] = RegistrySeat{adnl_id(static_cast<td::uint32>(i))};
      }
    }
  }

  UnixTime chain_time(std::optional<double> stops) const {
    return kChainStart + static_cast<UnixTime>(std::min(stops.value_or(now), now) - 1000);
  }

  const IsolationInputs &inputs() {
    in.now = td::Timestamp::at(now);
    in.unix_now = kChainStart + now - 1000 + clock_error;
    table.mc_time = chain_time(chain_stops);
    in.shard_client_time = std::min(chain_time(shard_client_stops), table.mc_time);
    in.shards.clear();
    for (auto shard : shards) {
      in.shards[shard] = std::min(chain_time(shard_stops), table.mc_time);
    }
    in.paths.clear();
    for (const auto &row : table.rows) {
      if (row.seats[kCurrent] && row.seats[kCurrent]->adnl_id != adnl_id(0)) {
        // Others dial from any port.
        auto from = *row.endpoint;
        from.set_port(40000);
        in.paths.push_back({adnl_id(0), row.seats[kCurrent]->adnl_id, 7,
                            quic::QuicSender::PathProof{7, *row.endpoint, in.now},
                            quic::QuicSender::PathProof{7, from, in.now}});
      }
    }
    in.registry = {};
    change(*this);
    // The relays ask, and nobody asks them.
    for (const auto &relay : table.relays) {
      if (!std::ranges::any_of(in.paths, [&](const auto &path) { return path.peer == relay.adnl_id; })) {
        add_relay_path(relay.adnl_id, *relay.endpoint, 7);
      }
    }
    in.registry.snapshot = std::make_shared<RegistrySnapshot>(table);
    in.registry.validator_id = table.rows[0].validator_id;
    if (table.rows[0].seats[kCurrent] || table.rows[0].seats[kNext]) {
      in.registry.row = table.rows[0];
    }
    return in;
  }

  Action step() {
    auto action = policy.update(inputs());
    if (sources_answer) {
      std::map<ShardIdFull, std::optional<td::Timestamp>> answers;
      for (const auto &[shard, online] : sources) {
        answers[shard] = online ? std::optional{in.now} : std::nullopt;
      }
      policy.on_internal_sources(answers);
    }
    if (action != Action::none) {
      actions.push_back(action);
    }
    return action;
  }
  // The answer to the latest action.
  Action left(bool success) {
    return policy.left(policy.action_number(), success, inputs());
  }
  // Until an action or until the time is over; returns the seconds that passed.
  double run(double seconds) {
    actions.clear();
    for (double passed = 0; passed < seconds;) {
      now += 1;
      passed += 1;
      if (step() != Action::none) {
        return passed;
      }
    }
    return seconds;
  }
  Action last() const {
    return actions.empty() ? Action::none : actions.back();
  }
  void leave() {
    ASSERT_TRUE(run(1000) <= 602);
    ASSERT_TRUE(last() == Action::leave);
    ASSERT_TRUE(policy.state() == State::leaving);
  }
  void isolate() {
    leave();
    ASSERT_TRUE(left(true) == Action::restrict);
    ASSERT_TRUE(policy.state() == State::isolated);
  }
  bool lacks(Condition condition) const {
    return std::ranges::any_of(policy.unmet(), [&](const auto &unmet) { return unmet.condition == condition; });
  }
};

struct Case {
  const char *name;
  Condition condition;
  std::function<void(Net &)> change;
};

const std::vector<Case> kCases = {
    {"option", Condition::option, [](Net &net) { net.in.option = false; }},
    {"public forwarding", Condition::no_public_duty, [](Net &net) { net.in.public_forwarding = true; }},
    {"external nodes", Condition::no_public_duty, [](Net &net) { net.in.external_masterchain_nodes = true; }},
    {"archive", Condition::no_public_duty, [](Net &net) { net.in.keeps_long_history = true; }},
    {"some shards only", Condition::every_shard, [](Net &net) { net.in.follows_every_shard = false; }},
    {"no parameter 46", Condition::registry, [](Net &net) { net.table.status = RegistryTable::Status::unset; }},
    {"parameter 35", Condition::registry, [](Net &net) { net.table.alternate_set = true; }},
    {"catching up", Condition::registry, [](Net &net) { net.table.dial_only = true; }},
    {"no member", Condition::member, [](Net &net) { net.table.rows[0].seats[kCurrent].reset(); }},
    {"member without an address", Condition::registered,
     [](Net &net) { net.table.rows[3].state = RegistryRow::State::no_address; }},
    {"own row differs", Condition::registered,
     [](Net &net) { net.in.registry.reason = RegistryReport::Reason::mismatch; }},
    {"old snapshot", Condition::in_step, [](Net &net) { net.table.mc_time = kChainStart - 100; }},
    {"shard client unknown", Condition::in_step, [](Net &net) { net.in.shard_client_time = 0; }},
    {"shards unknown", Condition::in_step, [](Net &net) { net.in.shards.clear(); }},
    {"relay not seen", Condition::relay, [](Net &net) { net.in.relays.begin()->second = 60; }},
    {"relay never seen", Condition::relay, [](Net &net) { net.in.relays.begin()->second = std::nullopt; }},
    {"no relay", Condition::relay, [](Net &net) { net.in.relays.clear(); }},
    // It would be cut off by the isolation, and then seen again after the return.
    {"relay without an address", Condition::relay,
     [](Net &net) { net.table.relays[0].state = RegistryRow::State::no_address; }},
    {"relay not registered", Condition::relay, [](Net &net) { net.table.relays.clear(); }},
    {"relay of a custom overlay only", Condition::relay,
     [](Net &net) {
       net.table.relays.clear();
       net.in.custom_addresses[adnl::AdnlNodeIdShort{number(500)}] = address(100);
     }},
};

}  // namespace

TEST(IsolationPolicy, EntersAndStays) {
  Net net;
  ASSERT_EQ(599.0, net.run(599));
  ASSERT_TRUE(net.last() == Action::none);
  ASSERT_TRUE(net.lacks(Condition::waiting));
  ASSERT_TRUE(net.run(2) <= 2);
  ASSERT_TRUE(net.last() == Action::leave);
  ASSERT_EQ(5.0, net.run(5));
  ASSERT_TRUE(net.left(true) == Action::restrict);
  ASSERT_EQ(kMembers + 1, net.policy.allowed().size());
  ASSERT_TRUE(net.policy.allowed().contains(address(100).get_ipv4()));
  ASSERT_EQ(1800.0, net.run(1800));
  ASSERT_TRUE(net.policy.unmet().empty());
}

TEST(IsolationPolicy, EveryConditionIsNeeded) {
  for (const auto &c : kCases) {
    LOG(INFO) << c.name;
    Net open;
    open.change = c.change;
    ASSERT_EQ(1300.0, open.run(1300));
    ASSERT_TRUE(open.policy.state() == State::open);
    ASSERT_TRUE(open.policy.unmet().front().condition == c.condition);

    Net leaving;
    leaving.leave();
    leaving.change = c.change;
    ASSERT_EQ(1.0, leaving.run(5));
    ASSERT_TRUE(leaving.last() == Action::open);

    Net isolated;
    isolated.isolate();
    isolated.change = c.change;
    ASSERT_EQ(1.0, isolated.run(5));
    ASSERT_TRUE(isolated.last() == Action::open);
    ASSERT_TRUE(isolated.policy.state() == State::open);
    ASSERT_TRUE(isolated.policy.allowed().empty());
    ASSERT_TRUE(isolated.policy.unmet().front().condition == c.condition);
  }
}

// Two thirds of the current set by count, this node included.
void check_border(td::uint32 members, td::uint32 needed) {
  auto with_paths = [members](size_t paths) {
    auto net = std::make_unique<Net>();
    for (auto i = static_cast<td::uint32>(kMembers); i < members; i++) {
      net->add_member(i, {kCurrent});
    }
    net->change = [paths](Net &n) { n.in.paths.resize(paths); };
    return net;
  };
  with_paths(needed - 1)->isolate();

  auto open = with_paths(needed - 2);
  ASSERT_EQ(1300.0, open->run(1300));
  ASSERT_TRUE(open->lacks(Condition::reachable));
  std::string missing;
  for (auto i = needed - 1; i < members; i++) {
    missing += (missing.empty() ? "" : ", ") + ValidatorId{number(i + 1)}.value.to_hex();
  }
  ASSERT_EQ(PSTRING() << needed - 1 << " of " << members << " members are proven, this node included; " << needed
                      << " are needed; missing: " << missing,
            open->policy.unmet().front().detail);
}

TEST(IsolationPolicy, FourOfSixAreReached) {
  check_border(6, 4);
}

TEST(IsolationPolicy, FiveOfSevenAreReached) {
  check_border(7, 5);
}

TEST(IsolationPolicy, FourteenOfTwentyOneAreReached) {
  check_border(21, 14);
}

// The ones that are proven do not count when this node is in no set, or when no set is known.
TEST(IsolationPolicy, ReachesNobodyWithoutASet) {
  Net outside;
  outside.table.rows[0].seats[kCurrent].reset();
  ASSERT_EQ(1300.0, outside.run(1300));
  ASSERT_TRUE(outside.lacks(Condition::member));
  Net empty;
  for (auto &row : empty.table.rows) {
    row.seats[kCurrent].reset();
  }
  empty.table.totals[kCurrent].members = 0;
  ASSERT_EQ(1300.0, empty.run(1300));
  ASSERT_TRUE(empty.policy.state() == State::open);
}

TEST(IsolationPolicy, ReachabilityIsNeededToEnterOnly) {
  auto lost = [](Net &net) { net.in.paths.resize(2); };
  Net open;
  open.change = lost;
  ASSERT_EQ(1300.0, open.run(1300));
  ASSERT_TRUE(open.policy.unmet().front().condition == Condition::reachable);
  Net leaving;
  leaving.leave();
  leaving.change = lost;
  ASSERT_EQ(1.0, leaving.run(5));
  ASSERT_TRUE(leaving.last() == Action::open);
  // Other members restart.
  Net isolated;
  isolated.isolate();
  isolated.change = lost;
  ASSERT_EQ(1200.0, isolated.run(1200));
}

TEST(IsolationPolicy, WhatProvesReachability) {
  using Path = quic::QuicSender::PathRecord;
  std::vector<std::pair<const char *, std::function<void(Path &, td::Timestamp)>>> insufficient = {
      {"outbound only", [](Path &path, td::Timestamp) { path.in.reset(); }},
      {"inbound only", [](Path &path, td::Timestamp) { path.out.reset(); }},
      {"no stated address",
       [](Path &path, td::Timestamp) { path.current_version = path.in->version = path.out->version = 0; }},
      {"outbound to the address before", [](Path &path, td::Timestamp) { path.out->version = 6; }},
      {"inbound from the address before", [](Path &path, td::Timestamp) { path.in->version = 6; }},
      {"outbound to another address", [](Path &path, td::Timestamp) { path.out->remote = address(99); }},
      {"outbound to another port", [](Path &path, td::Timestamp) { path.out->remote.set_port(1001); }},
      {"inbound from another address", [](Path &path, td::Timestamp) { path.in->remote = address(99); }},
      {"old outbound", [](Path &path, td::Timestamp now) { path.out->at = now - 60.0; }},
      {"old inbound", [](Path &path, td::Timestamp now) { path.in->at = now - 60.0; }},
      {"identity of the set before", [](Path &path, td::Timestamp) { path.peer = adnl_id(77); }},
      {"another identity of this node", [](Path &path, td::Timestamp) { path.local = adnl_id(77); }},
  };
  for (const auto &[name, spoil] : insufficient) {
    LOG(INFO) << name;
    Net net;
    // Without this path there is one member too few.
    net.change = [&](Net &n) {
      n.in.paths.resize(3);
      spoil(n.in.paths[2], n.in.now);
    };
    ASSERT_EQ(1300.0, net.run(1300));
    ASSERT_TRUE(net.lacks(Condition::reachable));
  }
  Net net;
  net.change = [](Net &n) {
    n.in.paths.resize(3);
    n.in.paths[2].in->at = n.in.now - 59.0;
  };
  net.isolate();
}

TEST(IsolationPolicy, ReturnsWhenBlocksStop) {
  for (auto stops : {&Net::chain_stops, &Net::shard_client_stops, &Net::shard_stops}) {
    Net net;
    net.isolate();
    net.*stops = net.now;
    ASSERT_EQ(59.0, net.run(59));
    ASSERT_EQ(1.0, net.run(1));
    ASSERT_TRUE(net.last() == Action::open);
    ASSERT_TRUE(net.policy.unmet().front().condition == Condition::in_step);
  }
}

// One shard of two stands while everything else, the other shard included, goes on.
TEST(IsolationPolicy, ReturnsWhenOneShardStops) {
  Net net;
  ShardIdFull left{basechainId, 0x4000000000000000}, right{basechainId, 0xc000000000000000};
  net.shards = {left, right};
  net.isolate();
  auto stopped = net.chain_time({});
  net.change = [=](Net &n) { n.in.shards[right] = stopped; };
  ASSERT_EQ(60.0, net.run(100));
  ASSERT_TRUE(net.last() == Action::open);
  ASSERT_TRUE(net.policy.unmet().front().detail.find(right.to_str()) != std::string::npos);
}

// The system clock is ten minutes slow, so no block looks old.
TEST(IsolationPolicy, ReturnsWithASlowClock) {
  Net net;
  net.clock_error = -600;
  net.isolate();
  net.chain_stops = net.now;
  ASSERT_EQ(60.0, net.run(1000));
  ASSERT_TRUE(net.last() == Action::open);
}

TEST(IsolationPolicy, ReturnsWhenItFallsBehindSlowly) {
  Net net;
  net.isolate();
  double start = net.now;
  net.change = [=](Net &n) { n.in.shard_client_time = n.chain_time({}) - static_cast<UnixTime>((n.now - start) / 2); };
  ASSERT_EQ(120.0, net.run(1000));
  ASSERT_TRUE(net.last() == Action::open);
}

TEST(IsolationPolicy, StaysAFewBlocksBehind) {
  Net net;
  net.change = [](Net &n) { n.in.shard_client_time = n.chain_time({}) - 2; };
  net.isolate();
  ASSERT_EQ(1800.0, net.run(1800));
}

TEST(IsolationPolicy, HoldsAfterALag) {
  Net net;
  net.isolate();
  net.chain_stops = net.now;
  ASSERT_EQ(60.0, net.run(100));
  net.chain_stops = {};
  ASSERT_EQ(6 * 3600.0, net.run(7 * 3600));
  ASSERT_TRUE(net.last() == Action::leave);

  // The command ends the hold, but not the ten minutes.
  Net again;
  again.isolate();
  again.chain_stops = again.now;
  ASSERT_EQ(60.0, again.run(100));
  again.chain_stops = {};
  again.policy.turn_on();
  ASSERT_EQ(601.0, again.run(7 * 3600));

  // Any other return is not held.
  Net other;
  other.isolate();
  auto change = std::exchange(other.change, [](Net &n) { n.in.public_forwarding = true; });
  ASSERT_EQ(1.0, other.run(5));
  other.change = change;
  other.in.public_forwarding = false;
  ASSERT_EQ(601.0, other.run(7 * 3600));
}

// The registry may be the first thing to fail when the node lags; it is a lag all the same.
TEST(IsolationPolicy, HoldsAfterALagSeenLater) {
  Net net;
  net.isolate();
  net.change = [](Net &n) {
    n.table.dial_only = true;
    n.in.shard_client_time -= 100;
  };
  ASSERT_EQ(1.0, net.run(5));
  net.change = [](Net &) {};
  net.table.dial_only = false;
  ASSERT_EQ(6 * 3600.0, net.run(7 * 3600));
}

// The variable shortens the waits in a test build, and does nothing in any other.
TEST(IsolationPolicy, WaitsThatATestShortens) {
#ifdef TOS_SHORT_WAITS
  constexpr double kSettle = 60, kHold = 300, kReturn = 120;
#else
  constexpr double kSettle = 600, kHold = 6 * 3600, kReturn = 600;
#endif
  ::setenv("TOS_TEST_ISOLATION_WAITS", "settle=60,before_end=120,hold=300,record=3600", 1);
  SCOPE_EXIT {
    ::unsetenv("TOS_TEST_ISOLATION_WAITS");
  };
  Net net;
  ASSERT_EQ(kSettle - 1, net.run(kSettle - 1));
  ASSERT_TRUE(net.last() == Action::none);
  net.isolate();
  net.chain_stops = net.now;
  ASSERT_EQ(60.0, net.run(100));
  net.chain_stops = {};
  ASSERT_EQ(kHold, net.run(7 * 3600));

  Net ends;
  ends.set_next({1, 2, 3, 4, 5});
  ends.isolate();
  ends.in.current_set_until = ends.chain_time({}) + 1000;
  ASSERT_EQ(1000 - kReturn, ends.run(2000));
  ASSERT_TRUE(ends.last() == Action::open);
}

#ifdef TOS_SHORT_WAITS
TEST(IsolationPolicy, OnlyGoodWaitsAreTaken) {
  auto good = parse_test_waits("record=60,settle=600,hold=1,before_end=2").move_as_ok();
  ASSERT_EQ(4u, good.size());
  ASSERT_EQ(600.0, good.at("settle"));
  ASSERT_EQ(2.0, good.at("before_end"));
  ASSERT_EQ(1.0, good.at("hold"));
  ASSERT_EQ(60.0, good.at("record"));
  // Each is wrong in one thing only.
  const std::string rest = ",before_end=60,hold=180,record=300";
  parse_test_waits("settle=60" + rest).ensure();
  for (std::string bad : {"", "settle", "settle=", "settle=0", "settle=-1", "settle=601", "settle=6e1", "settle= 60",
                          "settle=60s", "settle=60,", ",settle=60", "settle=60,settle=60", "settle=60;", "Settle=60",
                          "settle=60,fresh=60", "settle=99999999999"}) {
    LOG_CHECK(parse_test_waits(bad + rest).is_error()) << bad;
  }
  for (std::string bad :
       {"", "settle=60", "settle=60,before_end=60,hold=180", "settle=60,before_end=601,hold=180,record=300",
        "settle=60,before_end=60,hold=21601,record=300", "settle=60,before_end=60,hold=180,record=59",
        "settle=60,before_end=60,hold=180,record=3601"}) {
    LOG_CHECK(parse_test_waits(bad).is_error()) << bad;
  }

  ::setenv("TOS_TEST_ISOLATION_WAITS", "settle=0", 1);
  SCOPE_EXIT {
    ::unsetenv("TOS_TEST_ISOLATION_WAITS");
  };
  ASSERT_TRUE(check_test_waits().is_error());
  ::setenv("TOS_TEST_ISOLATION_WAITS", "settle=1,before_end=1,hold=1,record=60", 1);
  ASSERT_TRUE(check_test_waits().is_ok());
  ::unsetenv("TOS_TEST_ISOLATION_WAITS");
  ASSERT_TRUE(check_test_waits().is_ok());
}
#endif

TEST(IsolationPolicy, AnInterruptionStartsTheWaitAgain) {
  Net net;
  ASSERT_EQ(500.0, net.run(500));
  net.in.relays.begin()->second = 60;
  ASSERT_EQ(1.0, net.run(1));
  net.in.relays.begin()->second = 0;
  ASSERT_EQ(601.0, net.run(1000));
}

TEST(IsolationPolicy, ReturnsWithoutInternalSources) {
  for (auto lost : {kMasterchain, kBasechain}) {
    Net net;
    net.isolate();
    // The last report counts from the second it was made in.
    net.sources[lost] = false;
    ASSERT_EQ(59.0, net.run(59));
    ASSERT_EQ(1.0, net.run(1));
    ASSERT_TRUE(net.last() == Action::open);
    ASSERT_TRUE(net.policy.unmet().front().condition == Condition::internal_sources);
    ASSERT_EQ(lost.to_str(), net.policy.unmet().front().detail);
  }
  Net unanswered;
  unanswered.isolate();
  unanswered.sources_answer = false;
  ASSERT_EQ(60.0, unanswered.run(100));

  // Before the node has isolated itself, no answer yet is none.
  Net never;
  never.policy = IsolationPolicy{false};
  never.sources_answer = false;
  ASSERT_EQ(1.0, never.run(1));
  ASSERT_TRUE(never.lacks(Condition::internal_sources));

  // A report that knows only of an older answer takes nothing back.
  Net older;
  older.isolate();
  older.run(1);
  auto before = td::Timestamp::at(older.now - 50);
  older.sources_answer = false;
  older.policy.on_internal_sources({{kMasterchain, before}, {kBasechain, before}});
  ASSERT_EQ(59.0, older.run(59));

  // One round without anybody online.
  Net net;
  net.isolate();
  net.sources[kBasechain] = false;
  ASSERT_EQ(30.0, net.run(30));
  net.sources[kBasechain] = true;
  ASSERT_EQ(1800.0, net.run(1800));
}

// The internal overlays are cut off at a depth, so a shard may only have the one above it.
TEST(IsolationPolicy, FollowsSplitsAndMerges) {
  Net net;
  net.isolate();
  ShardIdFull left{basechainId, 0x4000000000000000}, right{basechainId, 0xc000000000000000};
  net.shards = {left, right};
  ASSERT_EQ(300.0, net.run(300));
  // Its own overlay counts and not the one above.
  net.sources[left] = false;
  ASSERT_EQ(60.0, net.run(300));
  ASSERT_EQ(left.to_str(), net.policy.unmet().front().detail);

  Net merged;
  merged.shards = {left, right};
  merged.sources = {{kMasterchain, true}, {left, true}, {right, true}};
  merged.isolate();
  merged.shards = {kBasechain};
  merged.sources = {{kMasterchain, true}, {kBasechain, true}};
  ASSERT_EQ(300.0, merged.run(300));

  // A workchain that is gone needs no source.
  Net gone;
  ShardIdFull other{1, shardIdAll};
  gone.shards.insert(other);
  gone.sources[other] = true;
  gone.isolate();
  gone.shards.erase(other);
  gone.sources.erase(other);
  ASSERT_EQ(300.0, gone.run(300));
}

TEST(IsolationPolicy, ReturnsBeforeItsTermEnds) {
  Net net;
  net.set_next({1, 2, 3, 4, 5});
  net.isolate();
  net.in.current_set_until = net.chain_time({}) + 1000;
  ASSERT_EQ(399.0, net.run(399));
  ASSERT_EQ(1.0, net.run(1));
  ASSERT_TRUE(net.last() == Action::open);
  ASSERT_TRUE(net.policy.unmet().front().condition == Condition::member);

  // The next set is not elected, or this node is in it.
  for (auto next : {std::set<size_t>{}, std::set<size_t>{0, 1, 2}}) {
    Net stays;
    stays.set_next(next);
    stays.isolate();
    stays.in.current_set_until = stays.chain_time({}) + 1000;
    ASSERT_EQ(1200.0, stays.run(1200));
  }
}

// Elected for the first time: its term has not begun.
TEST(IsolationPolicy, AMemberOfTheNextSetOnlyStaysOpen) {
  Net net;
  net.set_next({0, 1, 2, 3, 4, 5});
  net.table.rows[0].seats[kCurrent].reset();
  ASSERT_EQ(1300.0, net.run(1300));
  ASSERT_TRUE(net.policy.unmet().front().condition == Condition::member);
}

TEST(IsolationPolicy, ANewMemberHasToBeRegistered) {
  Net net;
  net.add_member(kMembers, {kNext});
  net.set_next({0, 1, 2, 3, 4, 5, 6});
  net.table.rows.back().state = RegistryRow::State::missing;
  net.isolate();
  ASSERT_EQ(1200.0, net.run(1200));
  net.table.rows.back().seats[kCurrent] = net.table.rows.back().seats[kNext];
  ASSERT_EQ(1.0, net.run(5));
  ASSERT_TRUE(net.last() == Action::open);
  ASSERT_TRUE(net.policy.unmet().front().detail.find(net.table.rows.back().validator_id.value.to_hex()) !=
              std::string::npos);
}

TEST(IsolationPolicy, LeavingCanFailOrComeLate) {
  Net failed;
  failed.leave();
  ASSERT_TRUE(failed.left(false) == Action::open);
  // It waits before it tries again.
  ASSERT_EQ(601.0, failed.run(1000));

  // A condition fails first, and then the overlays are left.
  Net late;
  late.leave();
  late.in.relays.clear();
  ASSERT_EQ(1.0, late.run(5));
  ASSERT_TRUE(late.left(true) == Action::none);
  ASSERT_TRUE(late.policy.state() == State::open);

  // It fails without a second in between.
  Net same;
  same.leave();
  same.in.relays.clear();
  ASSERT_TRUE(same.left(true) == Action::open);
  ASSERT_TRUE(same.policy.state() == State::open);
}

// The answer to an attempt that was given up comes during the next one.
TEST(IsolationPolicy, AnAnswerToAnEarlierActionIsIgnored) {
  for (bool success : {true, false}) {
    Net net;
    net.leave();
    auto earlier = net.policy.action_number();
    ASSERT_TRUE(net.policy.turn_off() == Action::open);
    net.policy.turn_on();
    net.leave();
    ASSERT_TRUE(net.policy.left(earlier, success, net.inputs()) == Action::none);
    ASSERT_TRUE(net.policy.state() == State::leaving);
    ASSERT_TRUE(net.left(true) == Action::restrict);

    // A list that was replaced meanwhile was refused.
    earlier = net.policy.action_number();
    net.in.custom_addresses[adnl_id(60)] = address(60);
    ASSERT_EQ(1.0, net.run(5));
    ASSERT_TRUE(net.policy.restrict_failed(earlier) == Action::none);
    ASSERT_TRUE(net.policy.state() == State::isolated);
    ASSERT_TRUE(net.policy.restrict_failed(net.policy.action_number()) == Action::open);
  }
}

// A member registers another address. The snapshot says so before the paths are asked for again.
TEST(IsolationPolicy, AProofOfTheAddressBeforeDoesNotCount) {
  auto moves = [](Net &net) {
    auto before = net.in.paths;
    before.resize(3);
    net.table.rows[3].endpoint = address(50);
    net.change = [before](Net &n) {
      n.in.paths = before;
      for (auto &path : n.in.paths) {
        path.out->at = path.in->at = n.in.now;
      }
    };
  };
  Net open;
  ASSERT_EQ(595.0, open.run(595));
  moves(open);
  ASSERT_EQ(1300.0, open.run(1300));
  ASSERT_TRUE(open.policy.unmet().front().condition == Condition::reachable);
  // The paths to the new address are known.
  open.change = [](Net &) {};
  ASSERT_EQ(601.0, open.run(1300));

  // Between the decision and its completion, noticed by the answer or by the clock.
  Net completed;
  completed.leave();
  moves(completed);
  ASSERT_TRUE(completed.left(true) == Action::open);
  Net leaving;
  leaving.leave();
  moves(leaving);
  ASSERT_EQ(1.0, leaving.run(5));
  ASSERT_TRUE(leaving.last() == Action::open);
}

TEST(IsolationPolicy, ReturnsWhenTheTransportRefuses) {
  Net net;
  net.isolate();
  ASSERT_TRUE(net.policy.restrict_failed(net.policy.action_number()) == Action::open);
  ASSERT_TRUE(net.policy.restrict_failed(net.policy.action_number()) == Action::none);
  ASSERT_TRUE(net.policy.state() == State::open);
}

TEST(IsolationPolicy, OffWorksAlways) {
  // Without any input, and more than once.
  IsolationPolicy blind{false};
  ASSERT_TRUE(blind.turn_off() == Action::open);
  ASSERT_TRUE(blind.turn_off() == Action::open);

  Net leaving, isolated;
  leaving.leave();
  isolated.isolate();
  for (auto net : {&leaving, &isolated}) {
    ASSERT_TRUE(net->policy.turn_off() == Action::open);
    ASSERT_TRUE(net->policy.state() == State::open);
    ASSERT_TRUE(net->left(true) == Action::none);
    ASSERT_EQ(1300.0, net->run(1300));
    ASSERT_TRUE(net->policy.unmet().front().condition == Condition::not_off);
    net->policy.turn_on();
    ASSERT_EQ(601.0, net->run(1300));
  }

  // Off since before the restart.
  Net restarted;
  restarted.policy = IsolationPolicy{true};
  ASSERT_EQ(1300.0, restarted.run(1300));
}

TEST(IsolationPolicy, TheAllowlistFollows) {
  Net net;
  net.isolate();
  ASSERT_EQ(100.0, net.run(100));
  net.table.rows[2].endpoint = address(50);
  ASSERT_EQ(1.0, net.run(5));
  ASSERT_TRUE(net.last() == Action::restrict);
  ASSERT_TRUE(net.policy.allowed().contains(address(50).get_ipv4()));
  ASSERT_TRUE(!net.policy.allowed().contains(address(3).get_ipv4()));
  ASSERT_EQ(100.0, net.run(100));
  net.in.custom_addresses[adnl_id(60)] = address(60);
  ASSERT_EQ(1.0, net.run(5));
  ASSERT_TRUE(net.policy.allowed().contains(address(60).get_ipv4()));
  ASSERT_EQ(100.0, net.run(100));
}

// The snapshot of the registry and what the internal overlay says about a relay can be of different
// blocks. Another relay works all the time.
TEST(IsolationPolicy, ASnapshotThatIsLateOrEarly) {
  const PublicKeyHash relay{number(501)}, other{number(500)};
  auto lets_in = [](Net &net, td::uint32 n) { return net.policy.allowed().contains(address(n).get_ipv4()); };
  auto alone = [&](Net &net) {
    net.in.relays.erase(other);
    net.run(5);
    return net.policy.state() == State::isolated;
  };
  {  // New, and the snapshot is late: seen, but not let in yet.
    Net net;
    net.isolate();
    net.in.relays[relay] = 0;
    net.run(5);
    ASSERT_TRUE(net.policy.state() == State::isolated && !lets_in(net, 101));
    ASSERT_TRUE(!alone(net));
  }
  {  // New, and the snapshot is early: let in, but not seen yet.
    Net net;
    net.isolate();
    net.add_relay(501, 101);
    net.run(5);
    ASSERT_TRUE(net.policy.state() == State::isolated && lets_in(net, 101));
    ASSERT_TRUE(!alone(net));
  }
  for (bool late : {true, false}) {  // Removed.
    Net net;
    net.add_relay(501, 101);
    net.in.relays[relay] = 0;
    net.isolate();
    ASSERT_TRUE(lets_in(net, 101));
    if (late) {
      net.in.relays.erase(relay);
    } else {
      net.table.relays.pop_back();
    }
    net.run(5);
    ASSERT_TRUE(net.policy.state() == State::isolated);
    ASSERT_EQ(late, lets_in(net, 101));
    ASSERT_TRUE(!alone(net));
  }
  {  // Another address. Until the snapshot has it only the old one is let in, and nobody returns for it.
    Net net;
    net.isolate();
    ASSERT_TRUE(lets_in(net, 100) && !lets_in(net, 101));
    net.table.relays[0].endpoint = address(101);
    ASSERT_EQ(1.0, net.run(5));
    ASSERT_TRUE(net.last() == Action::restrict);
    ASSERT_TRUE(!lets_in(net, 100) && lets_in(net, 101));
  }
}

// The registry has a wrong address for the only relay. In the public network it reaches the node all the same,
// but an isolated node would not let it in. So the node must not go in and out for as long as that lasts.
TEST(IsolationPolicy, ARelayAtAnotherAddressIsNotEnough) {
  const adnl::AdnlNodeIdShort relay{number(500)};
  Net net;
  double seen = net.now;
  net.table.relays[0].endpoint = address(102);
  net.change = [&](Net &n) {
    if (n.policy.state() != State::isolated || n.policy.allowed().contains(address(100).get_ipv4())) {
      seen = n.now;
      n.add_relay_path(relay, address(100), 0);
    }
    n.in.relays[relay.pubkey_hash()] = n.now - seen;
  };
  int entered = 0, returned = 0;
  for (const double end = net.now + 2500; net.now < end;) {
    net.run(end - net.now);
    if (net.last() == Action::leave) {
      net.left(true);
      entered++;
    }
    returned += net.last() == Action::open;
  }
  LOG(INFO) << "entered " << entered << " times and returned " << returned << " times";
  ASSERT_EQ(0, entered);
  ASSERT_EQ(0, returned);
  ASSERT_TRUE(net.policy.unmet().front().condition == Condition::relay);
  ASSERT_EQ(relay.bits256_value().to_hex() + " seen, but not at its registered address 192.0.2.102:1000",
            net.policy.unmet().front().detail);

  // One that works is enough, and then the other one is needed neither to enter nor to stay.
  Net two;
  two.add_relay(501, 101);
  two.table.relays[0].endpoint = address(102);
  two.change = [&](Net &n) {
    n.add_relay_path(relay, address(100), 0);
    n.in.relays[PublicKeyHash{number(501)}] = 0;
  };
  two.isolate();
  ASSERT_EQ(1200.0, two.run(1200));

  // Its operator corrects the address.
  net.table.relays[0].endpoint = address(100);
  net.change = [](Net &) {};
  net.isolate();
  ASSERT_EQ(1200.0, net.run(1200));
}

TEST(IsolationPolicy, WhatProvesTheAddressOfARelay) {
  using Path = quic::QuicSender::PathRecord;
  const std::vector<std::pair<const char *, std::function<void(Path &, td::Timestamp)>>> insufficient = {
      {"it never asked", [](Path &path, td::Timestamp) { path.in.reset(); }},
      {"from the address before", [](Path &path, td::Timestamp) { path.in->version = 6; }},
      {"from another address", [](Path &path, td::Timestamp) { path.in->remote = address(99); }},
      {"long ago", [](Path &path, td::Timestamp now) { path.in->at = now - 60.0; }},
      {"another relay", [](Path &path, td::Timestamp) { path.peer = adnl_id(77); }},
      {"another identity of this node", [](Path &path, td::Timestamp) { path.local = adnl_id(77); }},
  };
  for (const auto &[name, spoil] : insufficient) {
    LOG(INFO) << name;
    auto spoiled = [&](Net &n) {
      n.add_relay_path(adnl::AdnlNodeIdShort{number(500)}, address(100), 7);
      spoil(n.in.paths.back(), n.in.now);
      if (n.in.paths.back().peer == adnl_id(77)) {
        n.add_relay_path(adnl::AdnlNodeIdShort{number(500)}, address(99), 0);
      }
    };
    Net open;
    open.change = spoiled;
    ASSERT_EQ(1300.0, open.run(1300));
    ASSERT_TRUE(open.policy.unmet().front().condition == Condition::relay);
    Net leaving;
    leaving.leave();
    leaving.change = spoiled;
    ASSERT_EQ(1.0, leaving.run(5));
    ASSERT_TRUE(leaving.last() == Action::open);
    // Inside, the transport takes the registered addresses only. Whoever is seen there is at one of them, and a
    // new set, with a new identity of this node, sends nobody back.
    Net isolated;
    isolated.isolate();
    isolated.change = spoiled;
    ASSERT_EQ(1200.0, isolated.run(1200));
  }
}

// A relay on the host of a member. Without it the member is let in as before.
TEST(IsolationPolicy, ARelayAndAMemberWithOneAddress) {
  Net net;
  net.add_relay(501, 3);
  net.isolate();
  auto allowed = net.policy.allowed();
  net.table.relays.pop_back();
  ASSERT_EQ(100.0, net.run(100));
  ASSERT_TRUE(net.policy.allowed() == allowed && allowed.contains(address(3).get_ipv4()));
}

// Members of all three sets, and no row that cannot be dialled.
TEST(IsolationPolicy, Allowlist) {
  Net net;
  net.add_member(20, {kPrevious});
  net.add_member(21, {kNext});
  net.add_member(22, {kPrevious});
  net.table.rows.back().state = RegistryRow::State::bad_address;
  net.add_relay(501, 101);
  net.table.relays.back().state = RegistryRow::State::bad_address;
  auto allowed = isolation_allowlist(net.table, {});
  ASSERT_EQ(kMembers + 3, allowed.size());
  ASSERT_TRUE(allowed.contains(address(100).get_ipv4()));
  ASSERT_TRUE(!allowed.contains(address(101).get_ipv4()));
  ASSERT_TRUE(allowed.contains(address(21).get_ipv4()));
  ASSERT_TRUE(allowed.contains(address(22).get_ipv4()));
  ASSERT_TRUE(!allowed.contains(address(23).get_ipv4()));
}

// Whatever happens in whatever order, an isolated node lets in everybody who is registered, so that two
// nodes that can reach each other are never cut off by the isolation of one of them or of both.
TEST(IsolationPolicy, NeverCutsOffARegisteredNode) {
  td::Random::Xorshift128plus random{123};
  size_t isolated = 0, moved = 0;
  for (int round = 0; round < 50; round++) {
    Net net;
    net.add_member(20, {kPrevious});
    net.add_member(21, {kNext});
    for (int i = 0; i < 200; i++) {
      auto &row = net.table.rows[random.fast(1, static_cast<int>(net.table.rows.size()) - 1)];
      switch (random.fast(0, 7)) {
        case 0:
          row.endpoint = address(static_cast<td::uint32>(random.fast(110, 250)));
          moved += net.policy.state() == State::isolated;
          break;
        case 1:
          row.state = random.fast(0, 3) ? RegistryRow::State::ok : RegistryRow::State::no_address;
          break;
        case 2:
          net.policy.turn_off();
          break;
        case 3:
          net.policy.turn_on();
          break;
        case 4:
          net.left(random.fast(0, 3) != 0);
          break;
        default:
          net.run(random.fast(1, 700));
          break;
      }
      net.step();
      if (net.policy.state() != State::isolated) {
        ASSERT_TRUE(net.policy.allowed().empty());
        continue;
      }
      isolated++;
      for (const auto &member : net.table.rows) {
        if (member.state == RegistryRow::State::ok) {
          ASSERT_TRUE(net.policy.allowed().contains(member.endpoint->get_ipv4()));
        } else {
          ASSERT_TRUE(!member.seats[kCurrent]);
        }
      }
    }
  }
  ASSERT_TRUE(isolated > 100 && moved > 20);
}
