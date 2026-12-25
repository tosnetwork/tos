/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */

// The sending side of the node build record without actors, clocks or a
// network: which seats a node reports for, when its records are due, which
// `issued_at` they carry and what they state about the build.
//
// Time is whatever the test says it is. No test reads a clock.

#include <algorithm>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "auto/tl/tos_api.hpp"
#include "block/validator-set.h"
#include "common/global-version.h"
#include "keys/keys.hpp"
#include "overlay/overlays.h"
#include "td/utils/tests.h"
#include "tl-utils/tl-utils.hpp"
#include "validator/nodeinfo/build-record-sender.h"

#include "git.h"
#include "json-rpc-contract.h"

namespace {

using namespace tos;
namespace ni = tos::nodeinfo;

td::Bits256 bits(td::uint8 fill, td::uint8 last) {
  td::Bits256 value;
  value.as_slice().fill(static_cast<char>(fill));
  value.as_slice()[31] = static_cast<char>(last);
  return value;
}

const td::Bits256 kNetwork = bits(0xa0, 1);

// Identities, consensus keys and transport keys are three kinds of value;
// the fixtures keep them apart by their first byte.
ValidatorId validator(td::uint8 n) {
  return ValidatorId{bits(0x10, n)};
}
ConsensusKeyId consensus_key(td::uint8 n) {
  return ConsensusKeyId{bits(0x20, n)};
}
td::Bits256 transport(td::uint8 n) {
  return bits(0x30, n);
}
PublicKeyHash transport_key(td::uint8 n) {
  return PublicKeyHash{transport(n)};
}
ni::MemberPair pair(td::uint8 validator_n, td::uint8 transport_n) {
  return ni::MemberPair{validator(validator_n).value, transport(transport_n)};
}

// A post-quantum descriptor: validator `v` with consensus key `k` on
// transport key `t`.
ValidatorDescr pq_seat(td::uint8 v, td::uint8 k, td::uint8 t) {
  return ValidatorDescr{validator(v), 1, consensus_key(k), std::string(1312, static_cast<char>(k)), 10, transport(t)};
}
// A classical descriptor on transport key `t`.
ValidatorDescr classical(td::uint8 n, td::uint8 t) {
  return ValidatorDescr{Ed25519_PublicKey{bits(0x40, n)}, 10, transport(t)};
}
td::Ref<block::ValidatorSet> set_of(std::vector<ValidatorDescr> descriptors) {
  return td::Ref<block::ValidatorSet>{true, 0, ShardIdFull{}, std::move(descriptors)};
}
ni::LocalIdentity identity(td::uint8 v, std::vector<td::uint8> keys) {
  ni::LocalIdentity result;
  result.validator_id = validator(v);
  for (auto k : keys) {
    result.held_keys.push_back(consensus_key(k));
  }
  return result;
}
std::set<PublicKeyHash> configured(std::vector<td::uint8> transports) {
  std::set<PublicKeyHash> result;
  for (auto t : transports) {
    result.insert(transport_key(t));
  }
  return result;
}
std::vector<ni::MemberPair> sorted(std::vector<ni::MemberPair> pairs) {
  std::sort(pairs.begin(), pairs.end());
  return pairs;
}

ni::Member member(const ni::MemberPair &pair) {
  return ni::Member{pair, 1};
}
// A cache holding these lists as its sets.
ni::BuildRecordCache cache_of(std::vector<ni::MemberPair> previous, std::vector<ni::MemberPair> current,
                              std::optional<std::vector<ni::MemberPair>> next) {
  ni::MemberSets sets;
  for (const auto &p : previous) {
    sets.previous.push_back(member(p));
  }
  for (const auto &p : current) {
    sets.current.push_back(member(p));
  }
  if (next.has_value()) {
    sets.next.emplace();
    for (const auto &p : *next) {
      sets.next->push_back(member(p));
    }
  }
  ni::BuildRecordCache cache{kNetwork};
  cache.set_members(sets);
  return cache;
}
bool any_key(const td::Bits256 &) {
  return true;
}

ni::LocalBuild build() {
  ni::LocalBuild result;
  result.commit.fill(0x5c);
  result.supported_version = 17;
  return result;
}

// A sender with the clocks of the test. `mono` is the schedule's clock and
// `wall` is Unix time; the two move on their own.
struct Driver {
  explicit Driver(double start = 1000.0, td::int64 wall_start = 1'800'000'000)
      : mono(start), wall(wall_start), sender(kNetwork, build(), start) {
  }

  void eligible(std::vector<ni::MemberPair> pairs, std::size_t key_not_registered = 0) {
    sender.set_eligibility(ni::Eligibility{std::move(pairs), key_not_registered}, mono);
  }
  // The pairs become eligible and their kNewPairDelay passes on the
  // schedule's clock: the next look finds their first record due.
  void first(std::vector<ni::MemberPair> pairs, std::size_t key_not_registered = 0) {
    eligible(std::move(pairs), key_not_registered);
    mono += ni::kNewPairDelay;
  }
  // One look at the schedule with an overlay that has `neighbours`. Returns
  // what was handed over, and whether the overlay was asked at all.
  std::vector<ni::Outgoing> step(td::uint32 neighbours = 3) {
    asked = false;
    auto token = sender.poll(mono);
    if (!token.has_value()) {
      return {};
    }
    asked = true;
    asks++;
    auto records = sender.answer(*token, neighbours, mono, wall);
    // The overlay answered: the work behind the question has ended.
    sender.question_done();
    for (const auto &record : records) {
      const auto decoded = ni::decode_build_record(record.payload);
      CHECK(decoded.verdict == ni::Verdict::accept);
      CHECK(decoded.record.validator_id == record.pair.validator_id);
      issued[record.pair].push_back(decoded.record.issued_at);
      sent_at.push_back(mono);
    }
    return records;
  }
  // Both clocks move on together.
  void advance(double seconds) {
    mono += seconds;
    wall += static_cast<td::int64>(seconds);
  }
  td::uint64 count(ni::SendResult result) const {
    return sender.stats().results[static_cast<std::size_t>(result)];
  }

  double mono;
  td::int64 wall;
  ni::BuildRecordSender sender;
  bool asked = false;
  std::size_t asks = 0;
  std::map<ni::MemberPair, std::vector<td::int32>> issued;
  std::vector<double> sent_at;
};

std::vector<ni::MemberPair> pairs_of(const std::vector<ni::Outgoing> &records) {
  std::vector<ni::MemberPair> result;
  for (const auto &record : records) {
    result.push_back(record.pair);
  }
  return result;
}

}  // namespace

// ─── Who is reported: the node's own seats ──────────────────────────────

// A is this node's identity with consensus key 1 on transport key 1.
TEST(BuildRecordSend, SeatInTheCurrentOrTheNextSet) {
  const std::vector<ni::LocalIdentity> a{identity(1, {1})};
  const auto keys = configured({1});
  // In the current set.
  ASSERT_TRUE(ni::local_seats(set_of({pq_seat(1, 1, 1), pq_seat(2, 2, 2)}), {}, a, keys) == std::vector{pair(1, 1)});
  // In the next set only.
  ASSERT_TRUE(ni::local_seats(set_of({pq_seat(2, 2, 2)}), set_of({pq_seat(1, 1, 1)}), a, keys) ==
              std::vector{pair(1, 1)});
  // In both: one seat, listed once.
  ASSERT_TRUE(ni::local_seats(set_of({pq_seat(1, 1, 1)}), set_of({pq_seat(1, 1, 1)}), a, keys) ==
              std::vector{pair(1, 1)});
  // The configuration holds neither set.
  ASSERT_TRUE(ni::local_seats({}, {}, a, keys).empty());
}

// One transport key K serves seat A in the current set and seat B in the next
// one, and this node is A only. It reports A and never B, although it holds
// the key B's descriptor names.
TEST(BuildRecordSend, SharedTransportKeyNamesOnlyTheOwnSeat) {
  const std::vector<ni::LocalIdentity> a{identity(1, {1})};
  const auto keys = configured({1});
  const auto seats = ni::local_seats(set_of({pq_seat(1, 1, 1)}), set_of({pq_seat(2, 2, 1)}), a, keys);
  ASSERT_TRUE(seats == std::vector{pair(1, 1)});

  // After the rotation the previous set is (A,K) and the current one (B,K):
  // the node has no seat left in the two sets that are read.
  ASSERT_TRUE(ni::local_seats(set_of({pq_seat(2, 2, 1)}), {}, a, keys).empty());
  // The same with a next set of somebody else's.
  ASSERT_TRUE(ni::local_seats(set_of({pq_seat(2, 2, 1)}), set_of({pq_seat(3, 3, 3)}), a, keys).empty());
}

TEST(BuildRecordSend, EveryHalfOfTheLocalCheckIsNeeded) {
  const auto current = set_of({pq_seat(1, 1, 1), pq_seat(2, 2, 2)});
  // No identity at all: a node that is no validator.
  ASSERT_TRUE(ni::local_seats(current, {}, {}, configured({1, 2})).empty());
  // An identity that is in neither set.
  ASSERT_TRUE(ni::local_seats(current, {}, std::vector{identity(9, {1, 2})}, configured({1, 2})).empty());
  // The identity, without the consensus key its descriptor carries.
  ASSERT_TRUE(ni::local_seats(current, {}, std::vector{identity(1, {7})}, configured({1, 2})).empty());
  ASSERT_TRUE(ni::local_seats(current, {}, std::vector{identity(1, {})}, configured({1, 2})).empty());
  // Identity and consensus key, without the transport key.
  ASSERT_TRUE(ni::local_seats(current, {}, std::vector{identity(1, {1})}, configured({2})).empty());
  ASSERT_TRUE(ni::local_seats(current, {}, std::vector{identity(1, {1})}, configured({})).empty());
  // All three.
  ASSERT_TRUE(ni::local_seats(current, {}, std::vector{identity(1, {1})}, configured({1})) == std::vector{pair(1, 1)});
  // The consensus key of another validator's descriptor does not make that
  // descriptor this node's.
  ASSERT_TRUE(ni::local_seats(current, {}, std::vector{identity(1, {2})}, configured({1, 2})).empty());
  // A classical descriptor has no check of this kind, so it is no seat here,
  // whatever keys the node holds.
  ASSERT_TRUE(ni::local_seats(set_of({classical(1, 1)}), {}, std::vector{identity(1, {1})}, configured({1})).empty());
}

TEST(BuildRecordSend, SeveralLocalIdentitiesAndSeveralSeats) {
  // Two identities on one node, among other validators.
  const std::vector<ni::LocalIdentity> two{identity(1, {1}), identity(3, {3})};
  auto seats = ni::local_seats(set_of({pq_seat(1, 1, 1), pq_seat(2, 2, 2), pq_seat(3, 3, 3), pq_seat(4, 4, 4)}), {},
                               two, configured({1, 3}));
  ASSERT_TRUE(seats == sorted({pair(1, 1), pair(3, 3)}));

  // One identity whose descriptor moves to another transport key in the next
  // set: two seats, both its own.
  const std::vector<ni::LocalIdentity> a{identity(1, {1})};
  seats = ni::local_seats(set_of({pq_seat(1, 1, 1)}), set_of({pq_seat(1, 1, 5)}), a, configured({1, 5}));
  ASSERT_TRUE(seats == sorted({pair(1, 1), pair(1, 5)}));
  // Only the configured one of the two.
  seats = ni::local_seats(set_of({pq_seat(1, 1, 1)}), set_of({pq_seat(1, 1, 5)}), a, configured({5}));
  ASSERT_TRUE(seats == std::vector{pair(1, 5)});

  // One identity whose consensus key rotates between the sets, on one
  // transport key: the same seat, and only with a key the node holds.
  const std::vector<ni::LocalIdentity> both_keys{identity(1, {1, 6})};
  seats = ni::local_seats(set_of({pq_seat(1, 1, 1)}), set_of({pq_seat(1, 6, 1)}), both_keys, configured({1}));
  ASSERT_TRUE(seats == std::vector{pair(1, 1)});
  const std::vector<ni::LocalIdentity> old_key{identity(1, {1})};
  seats = ni::local_seats(set_of({pq_seat(2, 2, 2)}), set_of({pq_seat(1, 6, 1)}), old_key, configured({1}));
  ASSERT_TRUE(seats.empty());
}

// ─── Who is reported: against the sets the node reads ───────────────────

TEST(BuildRecordSend, OnlySeatsOfTheCurrentAndNextSetAreEligible) {
  const std::vector<ni::MemberPair> local{pair(1, 1)};
  // Current.
  auto cache = cache_of({}, {pair(1, 1), pair(2, 2)}, std::nullopt);
  ASSERT_TRUE(ni::eligible_pairs(local, cache, any_key).pairs == local);
  // Next.
  cache = cache_of({}, {pair(2, 2)}, std::vector{pair(1, 1)});
  ASSERT_TRUE(ni::eligible_pairs(local, cache, any_key).pairs == local);
  // Previous only: not reported.
  cache = cache_of({pair(1, 1)}, {pair(2, 2)}, std::vector{pair(3, 3)});
  ASSERT_TRUE(ni::eligible_pairs(local, cache, any_key).pairs.empty());
  // The transport key sits on another validator's seat in the current set
  // and on the local one in the previous set: nothing is reported.
  cache = cache_of({pair(1, 1)}, {pair(2, 1)}, std::nullopt);
  ASSERT_TRUE(ni::eligible_pairs(local, cache, any_key).pairs.empty());
  // No sets read yet.
  ASSERT_TRUE(ni::eligible_pairs(local, ni::BuildRecordCache{kNetwork}, any_key).pairs.empty());
  // No local seat.
  cache = cache_of({}, {pair(1, 1)}, std::nullopt);
  ASSERT_TRUE(ni::eligible_pairs({}, cache, any_key).pairs.empty());
}

TEST(BuildRecordSend, TransportKeyMustBeRegistered) {
  const std::vector<ni::MemberPair> local{pair(1, 1), pair(3, 3), pair(5, 5)};
  const auto cache = cache_of({pair(5, 5)}, {pair(1, 1), pair(2, 2), pair(3, 3)}, std::nullopt);
  const auto only_three = [](const td::Bits256 &key) { return key == transport(3); };
  const auto eligibility = ni::eligible_pairs(local, cache, only_three);
  ASSERT_TRUE(eligibility.pairs == std::vector{pair(3, 3)});
  // The seat of the current set whose key is missing is counted; the one
  // that is in no eligible set is not a failure of the key.
  ASSERT_EQ(1u, eligibility.key_not_registered);
  // A seat given twice is one seat.
  const std::vector<ni::MemberPair> twice{pair(3, 3), pair(3, 3)};
  ASSERT_TRUE(ni::eligible_pairs(twice, cache, any_key).pairs == std::vector{pair(3, 3)});
}

// ─── When: the schedule ─────────────────────────────────────────────────

TEST(BuildRecordSend, NothingIsSentBeforeTheOverlayHasANeighbour) {
  Driver d;
  d.eligible({pair(1, 1)});
  // Not yet: the pair has just become eligible.
  ASSERT_TRUE(d.step(0).empty());
  ASSERT_TRUE(!d.asked);
  d.advance(ni::kNewPairDelay);
  // The overlay is asked, has nobody, and nothing is handed over.
  ASSERT_TRUE(d.step(0).empty());
  ASSERT_TRUE(d.asked);
  ASSERT_EQ(1u, d.count(ni::SendResult::no_neighbour));
  ASSERT_EQ(0u, d.count(ni::SendResult::handed_over));
  // Not asked again before the recheck.
  d.advance(9);
  ASSERT_TRUE(d.step(0).empty());
  ASSERT_TRUE(!d.asked);
  // Still nobody, for a minute.
  for (int i = 0; i < 6; i++) {
    d.advance(i == 0 ? 1 : 10);
    ASSERT_TRUE(d.step(0).empty());
    ASSERT_TRUE(d.asked);
  }
  ASSERT_EQ(7u, d.count(ni::SendResult::no_neighbour));
  ASSERT_EQ(0u, d.count(ni::SendResult::handed_over));
  // One neighbour is enough, and the first record carries the clock of the
  // moment it is sent, not of the moment it became due.
  d.advance(10);
  const auto records = d.step(1);
  ASSERT_EQ(1u, records.size());
  ASSERT_EQ(d.wall, d.issued[pair(1, 1)].back());
  ASSERT_EQ(1u, d.count(ni::SendResult::handed_over));
}

TEST(BuildRecordSend, ThreeRoundsAtStartThenThePeriod) {
  Driver d;
  const double start = d.mono;
  d.eligible({pair(1, 1)});
  // Every second for an hour and a half.
  for (int second = 0; second <= 5400; second++) {
    d.step();
    d.advance(1);
  }
  // The first record ten seconds after the pair became eligible, also on a
  // node that has never sent, and nothing before it.
  const std::vector<double> expected{start + 10,   start + 70,   start + 130,  start + 730,  start + 1330, start + 1930,
                                     start + 2530, start + 3130, start + 3730, start + 4330, start + 4930};
  ASSERT_TRUE(d.sent_at == expected);
  // The overlay was asked once per record and never in between.
  ASSERT_EQ(expected.size(), d.asks);
  ASSERT_EQ(expected.size(), d.count(ni::SendResult::handed_over));
}

// The spacing counts from the round that was sent, not from the moment it
// became due.
TEST(BuildRecordSend, ARoundHeldForNeighboursMovesTheNextOnes) {
  Driver d;
  const double start = d.mono;
  d.eligible({pair(1, 1)});
  for (int second = 0; second <= 300; second++) {
    d.step(second < 67 ? 0 : 2);
    d.advance(1);
  }
  // Asked at 10, 20, ..., 60 without a neighbour; at 70 there is one.
  ASSERT_EQ(6u, d.count(ni::SendResult::no_neighbour));
  const std::vector<double> expected{start + 70, start + 130, start + 190};
  ASSERT_TRUE(d.sent_at == expected);
}

TEST(BuildRecordSend, ANewPairIsSentOnceAndAContinuingOneIsNot) {
  Driver d;
  d.eligible({pair(1, 1)});
  for (int second = 0; second < 200; second++) {
    d.step();
    d.advance(1);
  }
  ASSERT_EQ(3u, d.issued[pair(1, 1)].size());
  const auto next_round = d.sender.next_wakeup();

  // The same pair again, as after a key block that changed nothing for it.
  d.eligible({pair(1, 1)});
  ASSERT_TRUE(d.step().empty());
  ASSERT_TRUE(!d.asked);

  // A second pair becomes eligible: it alone is sent, a moment later, and
  // the round stays where it was.
  d.eligible({pair(1, 1), pair(1, 5)});
  ASSERT_TRUE(d.step().empty());
  ASSERT_TRUE(!d.asked);
  ASSERT_TRUE(d.sender.next_wakeup() == d.mono + ni::kNewPairDelay);
  d.advance(ni::kNewPairDelay - 1);
  ASSERT_TRUE(d.step().empty());
  d.advance(1);
  auto records = d.step();
  ASSERT_TRUE(pairs_of(records) == std::vector{pair(1, 5)});
  ASSERT_TRUE(d.sender.next_wakeup() == next_round);
  ASSERT_TRUE(d.step().empty());

  // It stays eligible through later changes: nothing more is sent for it.
  d.advance(5);
  d.eligible({pair(1, 1), pair(1, 5)});
  d.eligible({pair(1, 5), pair(1, 1)});
  ASSERT_TRUE(d.step().empty());
  ASSERT_TRUE(!d.asked);

  // The next round sends both.
  while (d.mono < next_round) {
    ASSERT_TRUE(d.step().empty());
    d.advance(1);
  }
  records = d.step();
  ASSERT_TRUE(pairs_of(records) == sorted({pair(1, 1), pair(1, 5)}));

  // A pair that leaves and comes back is new again.
  d.advance(5);
  d.eligible({pair(1, 1)});
  ASSERT_TRUE(d.step().empty());
  d.advance(5);
  d.eligible({pair(1, 1), pair(1, 5)});
  ASSERT_TRUE(d.step().empty());
  d.advance(ni::kNewPairDelay);
  records = d.step();
  ASSERT_TRUE(pairs_of(records) == std::vector{pair(1, 5)});
  // A pair that became eligible and left before it could be sent is not.
  d.advance(5);
  d.eligible({pair(1, 1), pair(1, 5), pair(1, 6)});
  d.advance(5);
  d.eligible({pair(1, 1), pair(1, 5)});
  d.advance(ni::kNewPairDelay);
  ASSERT_TRUE(d.step().empty());
  ASSERT_TRUE(!d.asked);
}

// A pair that becomes eligible shortly before a round is sent by the round
// and not a second time on its own.
TEST(BuildRecordSend, ARoundTakesTheNewPairWithIt) {
  Driver d;
  d.first({pair(1, 1)});
  ASSERT_EQ(1u, d.step().size());
  d.advance(55);
  d.eligible({pair(1, 1), pair(3, 3)});
  ASSERT_TRUE(d.step().empty());
  d.advance(3);
  d.eligible({pair(1, 1), pair(3, 3), pair(4, 4)});
  ASSERT_TRUE(d.step().empty());
  // The round is due before either pair's own time and takes both.
  d.advance(2);
  ASSERT_TRUE(pairs_of(d.step()) == sorted({pair(1, 1), pair(3, 3), pair(4, 4)}));
  for (int second = 0; second < 59; second++) {
    d.advance(1);
    ASSERT_TRUE(d.step().empty());
  }
  ASSERT_EQ(4u, d.count(ni::SendResult::handed_over));
}

// The move of a seat from the next set to the current one, through the sets
// the node reads: the pair stays eligible and no record is sent for the move.
TEST(BuildRecordSend, MovingFromTheNextSetToTheCurrentOneSendsNothing) {
  Driver d;
  const std::vector<ni::MemberPair> local{pair(1, 1)};
  // Elected: the seat appears in the next set.
  auto cache = cache_of({}, {pair(2, 2)}, std::vector{pair(1, 1)});
  d.sender.set_eligibility(ni::eligible_pairs(local, cache, any_key), d.mono);
  for (int second = 0; second < 200; second++) {
    d.step();
    d.advance(1);
  }
  ASSERT_EQ(3u, d.issued[pair(1, 1)].size());
  // The key block of the rotation: the next set becomes the current one.
  cache = cache_of({pair(2, 2)}, {pair(1, 1)}, std::nullopt);
  d.sender.set_eligibility(ni::eligible_pairs(local, cache, any_key), d.mono);
  ASSERT_TRUE(d.step().empty());
  ASSERT_TRUE(!d.asked);
  d.advance(60);
  ASSERT_TRUE(d.step().empty());
  ASSERT_EQ(3u, d.issued[pair(1, 1)].size());
  // The rotation after: the seat is in the previous set only, and the
  // periodic rounds stop sending for it.
  cache = cache_of({pair(1, 1)}, {pair(3, 3)}, std::nullopt);
  d.sender.set_eligibility(ni::eligible_pairs(local, cache, any_key), d.mono);
  for (int second = 0; second < 1500; second++) {
    ASSERT_TRUE(d.step().empty());
    d.advance(1);
  }
  ASSERT_EQ(3u, d.count(ni::SendResult::handed_over));
  ASSERT_TRUE(d.count(ni::SendResult::no_eligible_pair) >= 2);
}

TEST(BuildRecordSend, ANodeWithNothingToReportNeverAsksAndNeverSends) {
  Driver d;
  // Never told of a pair at all.
  for (int second = 0; second <= 7200; second++) {
    ASSERT_TRUE(d.step().empty());
    ASSERT_TRUE(!d.asked);
    d.advance(1);
  }
  ASSERT_EQ(0u, d.count(ni::SendResult::handed_over));
  ASSERT_EQ(0u, d.asks);
  // One round per period found nothing to send.
  ASSERT_EQ(12u, d.count(ni::SendResult::no_eligible_pair));
  ASSERT_EQ(0u, d.sender.stats().eligible_pairs);

  // Told that nothing is eligible, with a seat whose key is missing.
  Driver e;
  e.eligible({}, 2);
  for (int second = 0; second <= 1800; second++) {
    ASSERT_TRUE(e.step().empty());
    ASSERT_TRUE(!e.asked);
    e.advance(1);
  }
  ASSERT_EQ(3u, e.count(ni::SendResult::no_eligible_pair));
  ASSERT_EQ(6u, e.count(ni::SendResult::key_not_registered));
  ASSERT_EQ(0u, e.count(ni::SendResult::handed_over));
}

// A node that becomes a validator long after it started sends its three
// rounds then, and not one period later.
TEST(BuildRecordSend, TheFirstRoundsFollowTheFirstEligiblePair) {
  Driver d;
  for (int second = 0; second < 2000; second++) {
    ASSERT_TRUE(d.step().empty());
    d.advance(1);
  }
  const double start = d.mono;
  d.eligible({pair(1, 1)});
  for (int second = 0; second < 800; second++) {
    d.step();
    d.advance(1);
  }
  // Ten seconds after the seat, not at once: the other nodes need the time
  // to apply the key block that brought it.
  const std::vector<double> expected{start + 10, start + 70, start + 130, start + 730};
  ASSERT_TRUE(d.sent_at == expected);
  ASSERT_EQ(expected.size(), d.asks);
}

// The round a node that has nothing to report counts every period does not
// bring a first record forward: a seat gained five seconds before that round
// is due is still sent ten seconds after it was gained.
TEST(BuildRecordSend, ADueRoundDoesNotBringTheFirstRecordForward) {
  Driver d;
  const double start = d.mono;
  for (int second = 0; second < 595; second++) {
    ASSERT_TRUE(d.step().empty());
    d.advance(1);
  }
  ASSERT_TRUE(d.sender.next_wakeup() == start + ni::kSendPeriod);
  d.eligible({pair(1, 1)});
  for (int second = 595; second < 800; second++) {
    d.step();
    d.advance(1);
  }
  const std::vector<double> expected{start + 605, start + 665, start + 725};
  ASSERT_TRUE(d.sent_at == expected);
  ASSERT_EQ(0u, d.count(ni::SendResult::no_eligible_pair));
}

// Two pairs that become eligible five seconds apart on a node that has never
// sent: each has its own ten seconds. The earlier is sent at its time and
// the first round, with both, when the later has had its own.
TEST(BuildRecordSend, TheFirstRoundWaitsForEveryNewPair) {
  Driver d;
  const double start = d.mono;
  d.eligible({pair(1, 1)});
  std::vector<std::pair<double, std::vector<ni::MemberPair>>> sent;
  for (int second = 0; second < 200; second++) {
    if (second == 5) {
      d.eligible({pair(1, 1), pair(3, 3)});
    }
    if (auto records = d.step(); !records.empty()) {
      sent.emplace_back(d.mono, pairs_of(records));
    }
    d.advance(1);
  }
  const auto both = sorted({pair(1, 1), pair(3, 3)});
  const std::vector<std::pair<double, std::vector<ni::MemberPair>>> expected{
      {start + 10, {pair(1, 1)}}, {start + 15, both}, {start + 75, both}, {start + 135, both}};
  ASSERT_TRUE(sent == expected);
}

TEST(BuildRecordSend, AnOverlayThatCannotBeAskedIsCountedAndTriedAgain) {
  Driver d;
  d.first({pair(1, 1)});
  // The overlay is absent or inactive.
  auto token = d.sender.poll(d.mono);
  ASSERT_TRUE(token.has_value());
  ASSERT_TRUE(d.sender.answer(*token, td::Status::Error("inactive"), d.mono, d.wall).empty());
  d.sender.question_done();
  ASSERT_EQ(1u, d.count(ni::SendResult::overlay_not_ready));
  ASSERT_TRUE(!d.sender.poll(d.mono + 9.9).has_value());
  // An answer to a question never asked.
  ASSERT_TRUE(d.sender.answer(*token + 100, 5u, d.mono, d.wall).empty());

  // Once the overlay answers, the record goes out.
  d.advance(10);
  ASSERT_EQ(1u, d.step().size());
  ASSERT_EQ(1u, d.count(ni::SendResult::handed_over));
  ASSERT_EQ(1u, d.count(ni::SendResult::overlay_not_ready));
}

// An overlay that stays silent. The question is given up after the recheck
// and counted, and it is counted again at every recheck after, but no second
// question is asked for as long as the work behind the first one exists:
// giving up frees nothing.
TEST(BuildRecordSend, ASilentOverlayIsAskedOnce) {
  Driver d;
  d.first({pair(1, 1)});
  const auto token = d.sender.poll(d.mono);
  ASSERT_TRUE(token.has_value());
  ASSERT_TRUE(d.sender.question_in_flight());
  ASSERT_TRUE(d.sender.next_wakeup() == d.mono + ni::kSendRecheck);
  ASSERT_TRUE(!d.sender.poll(d.mono + 5).has_value());
  ASSERT_EQ(0u, d.count(ni::SendResult::overlay_not_ready));

  std::size_t questions = 1;
  for (int second = 1; second <= 300; second++) {
    d.advance(1);
    if (d.sender.poll(d.mono).has_value()) {
      questions++;
    }
    // The node is always told when to look next, and it is never now.
    ASSERT_TRUE(d.sender.next_wakeup() > d.mono);
    ASSERT_TRUE(d.sender.next_wakeup() <= d.mono + ni::kSendRecheck);
  }
  ASSERT_EQ(1u, questions);
  ASSERT_TRUE(d.sender.question_in_flight());
  // Given up at 10 s, and found still owed at each recheck after.
  ASSERT_EQ(30u, d.count(ni::SendResult::overlay_not_ready));
  ASSERT_EQ(0u, d.count(ni::SendResult::handed_over));

  // The answer comes at last. It is refused, and it alone frees nothing.
  ASSERT_TRUE(d.sender.answer(*token, 5u, d.mono, d.wall).empty());
  ASSERT_EQ(0u, d.count(ni::SendResult::handed_over));
  d.advance(10);
  ASSERT_TRUE(!d.sender.poll(d.mono).has_value());
  ASSERT_TRUE(d.sender.question_in_flight());

  // The work behind the question ends: the next question is asked at the
  // next recheck, and its answer sends the record.
  d.sender.question_done();
  ASSERT_TRUE(!d.sender.question_in_flight());
  d.advance(10);
  ASSERT_EQ(1u, d.step().size());
  ASSERT_TRUE(d.asked);
  ASSERT_EQ(1u, d.count(ni::SendResult::handed_over));
}

// The work behind a question that was given up ends without an answer, as
// when its promise is destroyed: the next question follows.
TEST(BuildRecordSend, AQuestionDroppedWithoutAnAnswerMakesRoom) {
  Driver d;
  d.first({pair(1, 1)});
  ASSERT_TRUE(d.sender.poll(d.mono).has_value());
  // Dropped before the question was given up: it is still waited for until
  // its time, then given up, and the next one is asked.
  d.advance(3);
  d.sender.question_done();
  ASSERT_TRUE(!d.sender.poll(d.mono).has_value());
  d.advance(7);
  ASSERT_TRUE(!d.sender.poll(d.mono).has_value());
  ASSERT_EQ(1u, d.count(ni::SendResult::overlay_not_ready));
  d.advance(10);
  ASSERT_EQ(1u, d.step().size());
}

// A question is late from the same moment whichever is looked at first, the
// schedule or the answer.
TEST(BuildRecordSend, ALateAnswerIsRefusedInEitherOrder) {
  for (const bool poll_first : {true, false}) {
    for (const double late : {ni::kSendRecheck, ni::kSendRecheck + 1}) {
      Driver d;
      d.first({pair(1, 1)});
      const auto token = d.sender.poll(d.mono);
      ASSERT_TRUE(token.has_value());
      d.advance(late);
      if (poll_first) {
        ASSERT_TRUE(!d.sender.poll(d.mono).has_value());
      }
      ASSERT_TRUE(d.sender.answer(*token, 1u, d.mono, d.wall).empty());
      ASSERT_EQ(1u, d.count(ni::SendResult::overlay_not_ready));
      ASSERT_EQ(0u, d.count(ni::SendResult::handed_over));
      ASSERT_TRUE(d.sender.next_wakeup() == d.mono + ni::kSendRecheck);
      // Counted once, whatever follows.
      ASSERT_TRUE(d.sender.answer(*token, 1u, d.mono, d.wall).empty());
      ASSERT_EQ(1u, d.count(ni::SendResult::overlay_not_ready));
    }
  }
  // Just inside its time the answer is taken.
  Driver d;
  d.first({pair(1, 1)});
  const auto token = d.sender.poll(d.mono);
  ASSERT_TRUE(token.has_value());
  d.advance(ni::kSendRecheck - 0.5);
  ASSERT_EQ(1u, d.sender.answer(*token, 1u, d.mono, d.wall).size());
}

// Each new pair has its own time. One that becomes eligible later does not
// postpone an earlier one.
TEST(BuildRecordSend, EachNewPairIsSentAtItsOwnTime) {
  Driver d;
  d.first({pair(1, 1)});
  for (int second = 0; second < 130; second++) {
    d.step();
    d.advance(1);
  }
  ASSERT_EQ(3u, d.count(ni::SendResult::handed_over));
  const double start = d.mono - 130;
  // At 130 s a pair becomes eligible, at 139 s another.
  d.eligible({pair(1, 1), pair(2, 2)});
  d.advance(9);
  ASSERT_TRUE(d.step().empty());
  d.eligible({pair(1, 1), pair(2, 2), pair(3, 3)});
  ASSERT_TRUE(d.sender.next_wakeup() == start + 140);
  d.advance(1);
  ASSERT_TRUE(pairs_of(d.step()) == std::vector{pair(2, 2)});
  ASSERT_TRUE(d.sender.next_wakeup() == start + 149);
  d.advance(8);
  ASSERT_TRUE(d.step().empty());
  d.advance(1);
  ASSERT_TRUE(pairs_of(d.step()) == std::vector{pair(3, 3)});
  ASSERT_TRUE(d.sender.next_wakeup() == start + 720);
  // Two whose times have both passed go out together.
  d.eligible({pair(1, 1), pair(2, 2), pair(3, 3), pair(4, 4)});
  d.advance(4);
  d.eligible({pair(1, 1), pair(2, 2), pair(3, 3), pair(4, 4), pair(5, 5)});
  d.advance(20);
  ASSERT_TRUE(pairs_of(d.step()) == sorted({pair(4, 4), pair(5, 5)}));
  ASSERT_EQ(7u, d.count(ni::SendResult::handed_over));
}

// The pairs are listed at the moment of sending: one that stopped being
// eligible while the overlay was asked is not sent.
TEST(BuildRecordSend, PairsAreListedAgainWhenTheOverlayAnswers) {
  Driver d;
  d.first({pair(1, 1), pair(3, 3)});
  const auto token = d.sender.poll(d.mono);
  ASSERT_TRUE(token.has_value());
  d.eligible({pair(3, 3)});
  const auto records = d.sender.answer(*token, 2u, d.mono, d.wall);
  ASSERT_TRUE(pairs_of(records) == std::vector{pair(3, 3)});

  Driver e;
  e.first({pair(1, 1)});
  const auto asked = e.sender.poll(e.mono);
  ASSERT_TRUE(asked.has_value());
  e.eligible({});
  ASSERT_TRUE(e.sender.answer(*asked, 2u, e.mono, e.wall).empty());
  ASSERT_EQ(0u, e.count(ni::SendResult::handed_over));
}

// After every look at the schedule the next one is in the future: the timer
// that drives it cannot spin.
TEST(BuildRecordSend, TheNextLookIsAlwaysLater) {
  Driver d;
  for (int second = 0; second < 3000; second++) {
    if (second == 5) {
      d.eligible({pair(1, 1)});
    }
    if (second == 400) {
      d.eligible({pair(1, 1), pair(3, 3)}, 1);
    }
    if (second == 900) {
      d.eligible({});
    }
    if (second == 1700) {
      d.eligible({pair(3, 3)});
    }
    d.step(second % 97 < 30 ? 0 : 4);
    ASSERT_TRUE(d.sender.next_wakeup() > d.mono);
    d.advance(1);
  }
  ASSERT_TRUE(d.count(ni::SendResult::handed_over) > 0);
}

// ─── `issued_at` ────────────────────────────────────────────────────────

TEST(BuildRecordSend, IssuedAtIsStrictlyNewerWithinOneSecond) {
  Driver d;
  d.first({pair(1, 1)});
  ASSERT_EQ(1u, d.step().size());
  const td::int64 first = d.wall;
  ASSERT_EQ(first, d.issued[pair(1, 1)][0]);

  // The pair leaves and returns, twice, while the clock's second stands:
  // the schedule's clock moves on and Unix time does not.
  d.eligible({});
  d.eligible({pair(1, 1)});
  d.mono += ni::kNewPairDelay;
  ASSERT_EQ(1u, d.step().size());
  d.eligible({});
  d.eligible({pair(1, 1)});
  d.mono += ni::kNewPairDelay;
  ASSERT_EQ(1u, d.step().size());
  const std::vector<td::int32> expected{static_cast<td::int32>(first), static_cast<td::int32>(first + 1),
                                        static_cast<td::int32>(first + 2)};
  ASSERT_TRUE(d.issued[pair(1, 1)] == expected);

  // Once the clock has passed the last value it is the clock again.
  d.advance(40);
  ASSERT_EQ(1u, d.step().size());
  ASSERT_EQ(d.wall, d.issued[pair(1, 1)].back());

  // All records of one attempt carry one value.
  d.advance(60);
  d.eligible({pair(1, 1), pair(3, 3)});
  const auto records = d.step();
  ASSERT_EQ(2u, records.size());
  ASSERT_EQ(d.issued[pair(1, 1)].back(), d.issued[pair(3, 3)].back());
}

// Whatever the clock does, a pair's records are strictly newer one after the
// other, and never more than the allowed lead ahead of the clock.
TEST(BuildRecordSend, IssuedAtNeverRepeatsUnderAnyClock) {
  Driver d;
  td::uint64 state = 0x9e3779b97f4a7c15ULL;
  const auto next = [&state]() {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
  };
  std::set<ni::MemberPair> eligible;
  for (int i = 0; i < 20000; i++) {
    switch (next() % 8) {
      case 0:
        // The clock stands still.
        d.mono += 0.5;
        break;
      case 1:
        // The clock is set back a little.
        d.mono += 1;
        d.wall -= static_cast<td::int64>(next() % 4);
        break;
      case 2:
        d.advance(static_cast<double>(next() % 90));
        break;
      default:
        d.advance(1);
        break;
    }
    if (next() % 5 == 0) {
      const auto p = pair(static_cast<td::uint8>(1 + next() % 3), static_cast<td::uint8>(1 + next() % 2));
      if (!eligible.erase(p)) {
        eligible.insert(p);
      }
      d.eligible({eligible.begin(), eligible.end()});
    }
    const auto wall = d.wall;
    for (const auto &record : d.step()) {
      const auto issued_at = ni::decode_build_record(record.payload).record.issued_at;
      ASSERT_TRUE(issued_at >= wall);
      ASSERT_TRUE(issued_at - wall <= ni::kMaxIssuedAhead);
    }
  }
  std::size_t records = 0;
  for (const auto &[p, values] : d.issued) {
    records += values.size();
    for (std::size_t i = 1; i < values.size(); i++) {
      ASSERT_TRUE(values[i] > values[i - 1]);
    }
  }
  ASSERT_TRUE(records > 500);
  ASSERT_EQ(records, d.count(ni::SendResult::handed_over));
}

TEST(BuildRecordSend, AClockSetBackHoldsTheRecordsUntilItCatchesUp) {
  Driver d;
  d.first({pair(1, 1)});
  ASSERT_EQ(1u, d.step().size());
  const td::int64 last = d.wall;

  // Within the allowed lead the record goes out, one second above the last.
  d.advance(60);
  d.wall = last - ni::kMaxIssuedAhead + 1;
  ASSERT_EQ(1u, d.step().size());
  ASSERT_EQ(last + 1, d.issued[pair(1, 1)].back());

  // Further back than that, nothing is sent: a record would be either not
  // newer than the last one or too far ahead of the clock.
  d.advance(60);
  d.wall = last + 2 - ni::kMaxIssuedAhead - 1;
  ASSERT_TRUE(d.step().empty());
  ASSERT_TRUE(d.asked);
  ASSERT_EQ(1u, d.count(ni::SendResult::clock_behind));
  // Looked at again every recheck, and sent as soon as the lead is allowed.
  d.mono += 10;
  ASSERT_TRUE(d.step().empty());
  ASSERT_EQ(2u, d.count(ni::SendResult::clock_behind));
  d.mono += 10;
  d.wall += 1;
  ASSERT_EQ(1u, d.step().size());
  ASSERT_EQ(last + 2, d.issued[pair(1, 1)].back());
  ASSERT_EQ(3u, d.count(ni::SendResult::handed_over));
}

TEST(BuildRecordSend, AClockOutsideTheRangeOfARecordSendsNothing) {
  for (const td::int64 wall : {td::int64{0}, td::int64{-5}, td::int64{std::numeric_limits<td::int32>::max()} + 1,
                               std::numeric_limits<td::int64>::max(), std::numeric_limits<td::int64>::min()}) {
    Driver d(1000.0, wall);
    d.first({pair(1, 1)});
    ASSERT_TRUE(d.step().empty());
    ASSERT_EQ(1u, d.count(ni::SendResult::out_of_range));
    ASSERT_EQ(0u, d.count(ni::SendResult::handed_over));
  }
  // The two ends of the range are sent.
  for (const td::int64 wall : {td::int64{1}, td::int64{std::numeric_limits<td::int32>::max()}}) {
    Driver d(1000.0, wall);
    d.first({pair(1, 1)});
    ASSERT_EQ(1u, d.step().size());
    ASSERT_EQ(wall, d.issued[pair(1, 1)].back());
  }
  // At the top of the range the next value does not exist.
  Driver d(1000.0, std::numeric_limits<td::int32>::max());
  d.first({pair(1, 1)});
  ASSERT_EQ(1u, d.step().size());
  d.mono += 60;
  ASSERT_TRUE(d.step().empty());
  ASSERT_EQ(1u, d.count(ni::SendResult::out_of_range));

  // A build whose version a record cannot carry.
  ni::LocalBuild negative = build();
  negative.supported_version = -1;
  ni::BuildRecordSender sender{kNetwork, negative, 0};
  sender.set_eligibility(ni::Eligibility{{pair(1, 1)}, 0}, 0);
  const auto token = sender.poll(ni::kNewPairDelay);
  ASSERT_TRUE(token.has_value());
  ASSERT_TRUE(sender.answer(*token, 3u, ni::kNewPairDelay, 1'800'000'000).empty());
  ASSERT_EQ(1u, sender.stats().results[static_cast<std::size_t>(ni::SendResult::out_of_range)]);
}

// ─── What is sent ───────────────────────────────────────────────────────

TEST(BuildRecordSend, TheRecordStatesTheSeatTheNetworkAndTheBuild) {
  Driver d;
  d.first({pair(1, 1), pair(3, 7)});
  const auto records = d.step();
  ASSERT_EQ(2u, records.size());
  for (const auto &record : records) {
    ASSERT_EQ(ni::kRecordSize, record.payload.size());
    const auto decoded = ni::decode_build_record(record.payload);
    ASSERT_TRUE(decoded.verdict == ni::Verdict::accept);
    ni::BuildRecord expected;
    expected.network = kNetwork;
    expected.validator_id = record.pair.validator_id;
    expected.issued_at = static_cast<td::int32>(d.wall);
    expected.client = ni::kClientCpp;
    expected.commit = build().commit;
    expected.supported_version = 17;
    ASSERT_TRUE(decoded.record == expected);
  }
  ASSERT_TRUE(pairs_of(records) == sorted({pair(1, 1), pair(3, 7)}));

  // A receiver that lists the seat accepts the record from the seat's
  // transport key, and from no other.
  auto cache = cache_of({}, {pair(1, 1), pair(3, 7)}, std::nullopt);
  const ni::EntryFacts entry{true, true, ni::kSignatureSize, 0};
  ASSERT_TRUE(cache.offer(entry, records[0].pair.adnl_id, records[0].payload, d.wall) == ni::Verdict::accept);
  ASSERT_TRUE(cache.offer(entry, records[0].pair.adnl_id, records[1].payload, d.wall) ==
              ni::Verdict::unknown_member_pair);
}

// The build a record states and the build `getVersion` states come from the
// same two values: what the build recorded as its commit, and the version it
// validates against.
TEST(BuildRecordSend, TheBuildIsTheOneGetVersionReports) {
  const auto hex_of = [](const ni::CommitId &commit) {
    static const char digits[] = "0123456789abcdef";
    std::string hex;
    for (auto byte : commit) {
      hex.push_back(digits[byte >> 4]);
      hex.push_back(digits[byte & 15]);
    }
    return hex;
  };
  const auto reported = [](td::Slice commit) {
    return json_rpc::version_result(commit, "", json_rpc::ServerRole::node, std::nullopt);
  };
  const std::string known = "0123456789abcdef0123456789abcdef01234567";
  std::vector<std::string> values{
      known,
      std::string(40, '0'),
      std::string(40, 'f'),
      "",
      "unknown",
      std::string(39, 'a'),
      std::string(41, 'a'),
      "0123456789ABCDEF0123456789abcdef01234567",
      "0123456789abcdef0123456789abcdef0123456g",
      "0123456789abcdef0123456789abcdef0123456 ",
      std::string(40, '\0'),
      // What this very build recorded.
      GitMetadata::CommitSHA1(),
  };
  for (const auto &value : values) {
    const auto build = ni::local_build(value, SUPPORTED_VERSION);
    ASSERT_EQ(ni::kClientCpp, build.client);
    ASSERT_EQ(SUPPORTED_VERSION, build.supported_version);
    // The record knows the commit exactly when getVersion reports one, and
    // then it is the same commit.
    const bool reports = json_rpc::is_build_commit(value);
    ASSERT_EQ(reports, ni::parse_commit(value).has_value());
    if (reports) {
      ASSERT_EQ(value, hex_of(build.commit));
      ASSERT_TRUE(reported(value).find("\"commit\":\"" + hex_of(build.commit) + "\"") != std::string::npos);
    } else {
      ASSERT_TRUE(build.commit == ni::CommitId{});
      ASSERT_TRUE(reported(value).find("\"commit\":null") != std::string::npos);
    }
  }
  // The all-zero id is a commit id to both, and is what an unknown build
  // sends: the record's own specification reads it as unknown.
  ni::BuildRecord record;
  record.commit = ni::local_build(std::string(40, '0'), 1).commit;
  ASSERT_TRUE(!record.commit_known());

  // The bytes are in the order the id is written.
  const auto commit = ni::parse_commit(known);
  ASSERT_TRUE(commit.has_value());
  ASSERT_EQ(0x01, (*commit)[0]);
  ASSERT_EQ(0x23, (*commit)[1]);
  ASSERT_EQ(0x67, (*commit)[19]);
}

// What one record costs on the wire, as the overlay frames a simple
// broadcast of 112 bytes signed with an Ed25519 key.
TEST(BuildRecordSend, WireSize) {
  Driver d;
  d.first({pair(1, 1)});
  const auto records = d.step();
  ASSERT_EQ(1u, records.size());
  const auto key = PrivateKey{privkeys::Ed25519{bits(0x70, 1)}};
  auto broadcast = create_serialize_tl_object<tos_api::overlay_broadcast>(
      key.compute_public_key().tl(), create_tl_object<tos_api::overlay_emptyCertificate>(), 0,
      td::BufferSlice(records[0].payload), 1'800'000'000, td::BufferSlice(std::string(ni::kSignatureSize, 's')));
  ASSERT_EQ(236u, broadcast.size());
  const auto message = create_serialize_tl_object_suffix<tos_api::overlay_message>(broadcast.as_slice(), bits(0x50, 1));
  ASSERT_EQ(272u, message.size());
  ASSERT_TRUE(records[0].payload.size() <= overlay::Overlays::max_simple_broadcast_size());
}

// ─── Counters ───────────────────────────────────────────────────────────

TEST(BuildRecordSend, MetricsAreFixedInNumber) {
  Driver d;
  const auto check = [](const ni::SenderStats &stats) {
    const auto set = ni::build_record_send_metrics(stats);
    ASSERT_EQ(ni::kSendMetricFamilies, set.families.size());
    ASSERT_EQ("build_record_sent", set.families[0].name);
    ASSERT_EQ(ni::kSendResultCount, set.families[0].metrics.size());
    std::set<std::string> names;
    for (std::size_t i = 0; i < ni::kSendResultCount; i++) {
      const auto &metric = set.families[0].metrics[i];
      ASSERT_EQ("total", metric.suffix);
      ASSERT_EQ(1u, metric.label_set.labels.size());
      ASSERT_EQ("result", metric.label_set.labels[0].key);
      ASSERT_EQ(ni::send_result_name(static_cast<ni::SendResult>(i)).str(), metric.label_set.labels[0].val);
      ASSERT_TRUE(!metric.label_set.labels[0].val.empty());
      ASSERT_EQ(static_cast<double>(stats.results[i]), metric.samples.at(0).value);
      names.insert(metric.label_set.labels[0].val);
    }
    ASSERT_EQ(ni::kSendResultCount, names.size());
    ASSERT_EQ("build_record_send_eligible_pairs", set.families[1].name);
    ASSERT_EQ(static_cast<double>(stats.eligible_pairs), set.families[1].metrics.at(0).samples.at(0).value);
    // No family repeats a field of a record: a reader of the metrics cannot
    // match this node to the records it sent.
    for (const auto &family : set.families) {
      ASSERT_TRUE(family.name.find("issued") == std::string::npos);
    }
  };
  check(d.sender.stats());
  d.first({pair(1, 1), pair(3, 3)}, 1);
  d.step(0);
  d.advance(10);
  d.step();
  check(d.sender.stats());
  ASSERT_EQ(2u, d.count(ni::SendResult::handed_over));
  ASSERT_EQ(1u, d.count(ni::SendResult::no_neighbour));
  ASSERT_EQ(1u, d.count(ni::SendResult::key_not_registered));
  ASSERT_EQ(2u, d.sender.stats().eligible_pairs);
  // The names are the documented ones, in the documented order.
  const std::vector<std::string> names{"handed_over",  "no_eligible_pair", "key_not_registered", "overlay_not_ready",
                                       "no_neighbour", "clock_behind",     "out_of_range"};
  for (std::size_t i = 0; i < names.size(); i++) {
    ASSERT_EQ(names[i], ni::send_result_name(static_cast<ni::SendResult>(i)).str());
  }
}
