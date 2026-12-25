/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */

// The receiving side of the node build record, without a network: what one
// delivery of the simple-broadcast entry does to the node's cache, how the
// cache follows the validator sets, and what the counters say.
//
// The keys here are real Ed25519 keys and the sender's identity is computed
// from them by the receiver, as on a node. The acceptance rules themselves
// are covered rule by rule in test-node-build-record.

#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

#include "auto/tl/tos_api.h"
#include "block/validator-set.h"
#include "keys/keys.hpp"
#include "nodeinfo/build-record-receiver.h"
#include "td/utils/tests.h"
#include "tl-utils/tl-utils.hpp"

namespace {
namespace ni = tos::nodeinfo;

constexpr td::int64 kNow = 1'800'000'000;

td::Bits256 bits(td::uint8 fill, td::uint8 last) {
  td::Bits256 value;
  value.as_slice().fill(static_cast<char>(fill));
  value.as_slice()[31] = static_cast<char>(last);
  return value;
}

const td::Bits256 kNetwork = bits(0xa0, 1);

// A validator: its stable identity and the key its node signs broadcasts with.
struct Validator {
  td::Bits256 id;
  tos::PrivateKey key;

  tos::PublicKey public_key() const {
    return key.compute_public_key();
  }
  td::Bits256 transport_id() const {
    return public_key().compute_short_id().bits256_value();
  }
  ni::Member member(td::uint64 weight = 1) const {
    return ni::Member{ni::MemberPair{id, transport_id()}, weight};
  }
};

Validator validator(td::uint8 n) {
  return Validator{bits(0x10, n), tos::PrivateKey{tos::privkeys::Ed25519{bits(0x77, n)}}};
}

std::string record(const td::Bits256 &validator_id, td::int64 issued_at, const td::Bits256 &network = kNetwork) {
  ni::BuildRecord value;
  value.network = network;
  value.validator_id = validator_id;
  value.issued_at = static_cast<td::int32>(issued_at);
  value.client = ni::kClientCpp;
  value.commit.fill(0x5c);
  value.supported_version = 16;
  return ni::encode_build_record(value).move_as_ok();
}

ni::MemberSets sets(std::vector<ni::Member> current, std::optional<std::vector<ni::Member>> next = std::nullopt,
                    std::vector<ni::Member> previous = {}) {
  ni::MemberSets result;
  result.current = std::move(current);
  result.next = std::move(next);
  result.previous = std::move(previous);
  return result;
}

// One delivery as the overlay's callback queues it.
ni::Delivery delivery(const tos::PublicKey &source, std::size_t signature_size, td::uint32 flags, td::Slice payload) {
  auto result = ni::Delivery::of_payload(payload);
  CHECK(result.has_value());
  result->set_source(source, signature_size, flags);
  return *result;
}

std::optional<ni::Verdict> offer(ni::BuildRecordReceiver &receiver, const tos::PublicKey &source,
                                 std::size_t signature_size, td::uint32 flags, td::Slice payload, td::int64 now) {
  return receiver.receive(delivery(source, signature_size, flags, payload), now);
}

// One delivery as the entry reports it for an honest Ed25519 sender.
std::optional<ni::Verdict> deliver(ni::BuildRecordReceiver &receiver, const Validator &from, const std::string &payload,
                                   td::int64 now = kNow) {
  return offer(receiver, from.public_key(), ni::kSignatureSize, 0, payload, now);
}

td::uint64 count(const ni::ReceiverStats &stats, ni::Verdict verdict) {
  return stats.verdicts[static_cast<std::size_t>(verdict)];
}

td::uint64 judged(const ni::ReceiverStats &stats) {
  td::uint64 total = 0;
  for (auto value : stats.verdicts) {
    total += value;
  }
  return total;
}

}  // namespace

// Before the node has read its validator sets it accepts nothing: the
// delivery is dropped and counted apart from the verdicts, and the same
// record is accepted once the sets are known.
TEST(BuildRecordReceive, ColdReceiverAcceptsNothing) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  ASSERT_TRUE(!receiver.warm());
  ASSERT_TRUE(!deliver(receiver, a, record(a.id, kNow)).has_value());
  ASSERT_TRUE(!deliver(receiver, a, record(a.id, kNow - 100000)).has_value());
  // What has not a record's shape is no delivery at all.
  ASSERT_TRUE(!ni::Delivery::of_payload(std::string(5, 'x')).has_value());
  auto stats = receiver.stats();
  ASSERT_TRUE(!stats.warm);
  ASSERT_EQ(2u, stats.dropped_cold);
  ASSERT_EQ(0u, judged(stats));
  ASSERT_EQ(0u, stats.records);
  ASSERT_EQ(0u, stats.seats);
  ASSERT_EQ(0u, stats.refreshes);

  receiver.set_members(sets({a.member()}));
  ASSERT_TRUE(receiver.warm());
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow)) == ni::Verdict::accept);
  stats = receiver.stats();
  ASSERT_TRUE(stats.warm);
  ASSERT_EQ(2u, stats.dropped_cold);
  ASSERT_EQ(1u, count(stats, ni::Verdict::accept));
  ASSERT_EQ(1u, stats.refreshes);
}

// An injected record lands in the cache under its seat, and the facts of the
// entry are what the receiver judges by: the key's type, the signature's
// length and the flags, with the sender's identity taken from the key.
TEST(BuildRecordReceive, DeliveryLandsInTheCache) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  const auto b = validator(2);
  receiver.set_members(sets({a.member(3), b.member(5)}));

  const auto payload = record(a.id, kNow - 7);
  ASSERT_TRUE(deliver(receiver, a, payload) == ni::Verdict::accept);
  const auto *stored = receiver.cache().find(a.member().pair);
  ASSERT_TRUE(stored != nullptr);
  ASSERT_EQ(payload, ni::encode_build_record(stored->record).move_as_ok());
  ASSERT_EQ(kNow, stored->received_at);
  ASSERT_TRUE(receiver.cache().find(b.member().pair) == nullptr);
  const auto seats = receiver.cache().seats(ni::SetKind::current, kNow);
  ASSERT_TRUE(seats.has_value());
  ASSERT_EQ(2u, seats->size());
  ASSERT_TRUE((*seats)[0].state == ni::SeatState::fresh);
  ASSERT_TRUE((*seats)[1].state == ni::SeatState::none);
  // The next set is not decided, which is not an empty set.
  ASSERT_TRUE(!receiver.cache().seats(ni::SetKind::next, kNow).has_value());

  // The same record again is not newer.
  ASSERT_TRUE(deliver(receiver, a, payload) == ni::Verdict::not_newer);

  // The entry's facts, one at a time, on a record that is otherwise good.
  const auto newer = record(a.id, kNow - 3);
  ASSERT_TRUE(offer(receiver, a.public_key(), ni::kSignatureSize - 1, 0, newer, kNow) ==
              ni::Verdict::bad_signature_length);
  ASSERT_TRUE(offer(receiver, a.public_key(), ni::kSignatureSize, 1, newer, kNow) == ni::Verdict::nonzero_flags);
  // A key of a type whose verifier accepts any signature. Its identity is
  // even listed as b's transport identity: the type alone refuses it.
  const tos::PublicKey open{tos::pubkeys::Unenc{td::Slice("a key that verifies anything")}};
  ni::BuildRecordReceiver lenient(kNetwork);
  lenient.set_members(sets({ni::Member{ni::MemberPair{a.id, open.compute_short_id().bits256_value()}, 1}}));
  ASSERT_TRUE(offer(lenient, open, ni::kSignatureSize, 0, record(a.id, kNow), kNow) ==
              ni::Verdict::source_key_not_ed25519);
  ASSERT_EQ(0u, lenient.stats().records);
  // Such a key, whose length its sender chose, is not hashed for the
  // delivery: no identity is queued for it.
  ASSERT_TRUE(delivery(open, ni::kSignatureSize, 0, record(a.id, kNow)).sender.is_zero());
  ASSERT_TRUE(!delivery(open, ni::kSignatureSize, 0, record(a.id, kNow)).source_key_ed25519);
  ASSERT_TRUE(delivery(a.public_key(), ni::kSignatureSize, 0, record(a.id, kNow)).sender ==
              a.public_key().compute_short_id().bits256_value());
  // The record itself: another network, a clock too far off.
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow - 3, bits(0xa0, 2))) == ni::Verdict::wrong_network);
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow - 61)) == ni::Verdict::issued_at_too_old);

  // None of the refusals touched what is stored.
  ASSERT_EQ(payload, ni::encode_build_record(receiver.cache().find(a.member().pair)->record).move_as_ok());
  ASSERT_TRUE(deliver(receiver, a, newer) == ni::Verdict::accept);
  ASSERT_EQ(newer, ni::encode_build_record(receiver.cache().find(a.member().pair)->record).move_as_ok());

  const auto stats = receiver.stats();
  ASSERT_EQ(2u, count(stats, ni::Verdict::accept));
  ASSERT_EQ(1u, count(stats, ni::Verdict::not_newer));
  ASSERT_EQ(1u, count(stats, ni::Verdict::bad_signature_length));
  ASSERT_EQ(1u, count(stats, ni::Verdict::nonzero_flags));
  ASSERT_EQ(1u, count(stats, ni::Verdict::wrong_network));
  ASSERT_EQ(1u, count(stats, ni::Verdict::issued_at_too_old));
  ASSERT_EQ(7u, judged(stats));
  ASSERT_EQ(1u, stats.records);
  ASSERT_EQ(2u, stats.seats);
  ASSERT_TRUE(!stats.incomplete);
}

// A key that an overlay lets through without its being a validator's, such
// as one holding a certificate, is refused whatever seat it claims; so is a
// validator's key claiming another validator's seat.
TEST(BuildRecordReceive, NonValidatorKeyIsRefused) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  const auto b = validator(2);
  const auto certified = validator(9);
  receiver.set_members(sets({a.member(), b.member()}));

  ASSERT_TRUE(deliver(receiver, certified, record(a.id, kNow)) == ni::Verdict::unknown_member_pair);
  ASSERT_TRUE(deliver(receiver, certified, record(certified.id, kNow)) == ni::Verdict::unknown_member_pair);
  ASSERT_TRUE(deliver(receiver, b, record(a.id, kNow)) == ni::Verdict::unknown_member_pair);
  ASSERT_EQ(0u, receiver.stats().records);
  ASSERT_EQ(3u, count(receiver.stats(), ni::Verdict::unknown_member_pair));
}

// The cache follows the validator sets. A member that left all three loses
// its record at the next refresh and is refused from then on; one that only
// moved from the current set to the previous one keeps it.
TEST(BuildRecordReceive, RefreshDropsAMemberThatLeft) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  const auto b = validator(2);
  const auto c = validator(3);
  receiver.set_members(sets({a.member(), b.member()}));
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow)) == ni::Verdict::accept);
  ASSERT_TRUE(deliver(receiver, b, record(b.id, kNow)) == ni::Verdict::accept);
  ASSERT_EQ(2u, receiver.stats().records);

  // A new round: c replaces b, a stays, and b is still the previous set's.
  receiver.set_members(sets({a.member(), c.member()}, std::nullopt, {a.member(), b.member()}));
  ASSERT_EQ(2u, receiver.stats().records);
  ASSERT_TRUE(receiver.cache().find(b.member().pair) != nullptr);
  ASSERT_TRUE(deliver(receiver, b, record(b.id, kNow + 1), kNow + 1) == ni::Verdict::accept);

  // One round later b is in none of the three sets.
  receiver.set_members(sets({a.member(), c.member()}, std::nullopt, {a.member(), c.member()}));
  ASSERT_EQ(1u, receiver.stats().records);
  ASSERT_TRUE(receiver.cache().find(b.member().pair) == nullptr);
  ASSERT_TRUE(receiver.cache().find(a.member().pair) != nullptr);
  ASSERT_TRUE(deliver(receiver, b, record(b.id, kNow + 2), kNow + 2) == ni::Verdict::unknown_member_pair);
  ASSERT_EQ(1u, receiver.stats().records);
  ASSERT_EQ(2u, receiver.stats().seats);
  ASSERT_EQ(3u, receiver.stats().refreshes);
}

// A validator that registers a new transport key is another seat. The record
// heard under the old key goes at the refresh, the old key is refused, and
// the record under the new key is not held back by the old one's time.
TEST(BuildRecordReceive, ChangedBindingInvalidatesTheOldRecord) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  Validator rebound = a;
  rebound.key = tos::PrivateKey{tos::privkeys::Ed25519{bits(0x78, 1)}};
  ASSERT_TRUE(rebound.id == a.id);
  ASSERT_TRUE(rebound.transport_id() != a.transport_id());

  receiver.set_members(sets({a.member()}));
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow)) == ni::Verdict::accept);
  // The new key before the sets say so.
  ASSERT_TRUE(deliver(receiver, rebound, record(a.id, kNow)) == ni::Verdict::unknown_member_pair);

  receiver.set_members(sets({rebound.member()}));
  ASSERT_EQ(0u, receiver.stats().records);
  ASSERT_TRUE(receiver.cache().find(a.member().pair) == nullptr);
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow + 5), kNow + 5) == ni::Verdict::unknown_member_pair);
  // Older than the record that was dropped, and accepted: it is the first
  // one of this seat.
  ASSERT_TRUE(deliver(receiver, rebound, record(a.id, kNow - 10)) == ni::Verdict::accept);
  ASSERT_TRUE(receiver.cache().find(rebound.member().pair) != nullptr);
  ASSERT_EQ(1u, receiver.stats().records);
}

// Which broadcasts are read as records at all: a simple broadcast of the
// masterchain's overlay whose payload has a record's length and constructor.
// Everything else is left to the overlay's other broadcasts.
TEST(BuildRecordReceive, OnlyTheMasterchainOverlayTakesRecords) {
  const auto a = validator(1);
  const auto payload = record(a.id, kNow);
  ASSERT_EQ(ni::kRecordSize, payload.size());
  ASSERT_TRUE(ni::takes_build_record(true, payload));
  ASSERT_TRUE(!ni::takes_build_record(false, payload));

  ASSERT_TRUE(!ni::takes_build_record(true, payload.substr(0, ni::kRecordSize - 1)));
  ASSERT_TRUE(!ni::takes_build_record(true, payload + std::string(1, '\0')));
  ASSERT_TRUE(!ni::takes_build_record(true, td::Slice()));
  auto other_constructor = payload;
  other_constructor[0] = static_cast<char>(other_constructor[0] ^ 0x01);
  ASSERT_TRUE(!ni::takes_build_record(true, other_constructor));
  // A broadcast the node has always known, padded to a record's length.
  auto known = tos::create_serialize_tl_object<tos::tos_api::tosNode_externalMessageBroadcast>(
      tos::create_tl_object<tos::tos_api::tosNode_externalMessage>(td::BufferSlice(std::string(104, 'm'))));
  ASSERT_EQ(ni::kRecordSize, known.size());
  ASSERT_TRUE(!ni::takes_build_record(true, known.as_slice()));

  // A record with a field out of range is still a record: it is taken, and
  // refused under its own name instead of being passed on.
  auto bad_padding = payload;
  bad_padding[ni::kCommitPaddingOffset] = 1;
  ASSERT_TRUE(ni::takes_build_record(true, bad_padding));
  ni::BuildRecordReceiver receiver(kNetwork);
  receiver.set_members(sets({a.member()}));
  ASSERT_TRUE(deliver(receiver, a, bad_padding) == ni::Verdict::nonzero_commit_padding);
}

// The permits of one callback: never more than the limit out, a refusal
// counted and nothing else, and a permit back whenever its holder goes,
// whether it was used or not.
TEST(BuildRecordReceive, TheBudgetIsBoundedAndPermitsReturn) {
  auto budget = std::make_shared<ni::DeliveryBudget>();
  std::vector<ni::DeliveryBudget::Permit> out;
  for (std::size_t i = 0; i < ni::kMaxPendingDeliveries; i++) {
    out.push_back(ni::DeliveryBudget::take(budget));
    ASSERT_TRUE(static_cast<bool>(out.back()));
  }
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  for (int i = 0; i < 5; i++) {
    ASSERT_TRUE(!ni::DeliveryBudget::take(budget));
  }
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  // The count of drops only grows; reading it takes nothing from it.
  ASSERT_EQ(5u, budget->dropped_total());
  ASSERT_EQ(5u, budget->dropped_total());

  // Moving a permit moves the one permit; assigning over one returns it.
  auto moved = std::move(out[0]);
  ASSERT_TRUE(!out[0]);
  ASSERT_EQ(ni::kMaxPendingDeliveries, budget->in_use());
  out[1] = std::move(moved);
  ASSERT_EQ(ni::kMaxPendingDeliveries - 1, budget->in_use());
  ASSERT_TRUE(static_cast<bool>(ni::DeliveryBudget::take(budget)));  // taken and returned at once
  ASSERT_EQ(ni::kMaxPendingDeliveries - 1, budget->in_use());
  out.clear();
  ASSERT_EQ(0u, budget->in_use());
  ASSERT_EQ(5u, budget->dropped_total());

  // What is queued for one record has one size, whatever key signed it.
  ASSERT_TRUE(std::is_trivially_copyable_v<ni::Delivery>);
  ASSERT_TRUE(sizeof(ni::Delivery) <= 192);
  // A permit outlives the budget's other owners.
  auto last = ni::DeliveryBudget::take(budget);
  budget.reset();
  last.reset();
}

// A refused record costs nothing that lasts: whatever is sent and by however
// many senders, the receiver holds at most one record per seat and no state
// per sender.
TEST(BuildRecordReceive, RefusalsKeepNoState) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  receiver.set_members(sets({a.member()}));
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow)) == ni::Verdict::accept);
  const auto before = receiver.stats();
  for (int i = 0; i < 2000; i++) {
    Validator stranger{
        bits(0x20, static_cast<td::uint8>(i)),
        tos::PrivateKey{tos::privkeys::Ed25519{bits(static_cast<td::uint8>(i >> 8), static_cast<td::uint8>(i))}}};
    ASSERT_TRUE(deliver(receiver, stranger, record(stranger.id, kNow)) == ni::Verdict::unknown_member_pair);
    ASSERT_TRUE(deliver(receiver, stranger, record(a.id, kNow + 1)) == ni::Verdict::unknown_member_pair);
  }
  auto after = receiver.stats();
  ASSERT_EQ(4000u, count(after, ni::Verdict::unknown_member_pair));
  after.verdicts = before.verdicts;
  ASSERT_TRUE(after == before);
  ASSERT_EQ(1u, receiver.cache().record_count());
}

// The sets as the configuration holds them. A member whose seat cannot be
// named is not listed, and the reading says so: the cache is incomplete and
// counts it apart from the members left out for lack of room.
TEST(BuildRecordReceive, ReadsTheSetsAndReportsAnUnlistedMember) {
  const auto a = validator(1);
  const auto b = validator(2);
  const auto classical = [](const Validator &v, td::uint64 weight) {
    return tos::ValidatorDescr{tos::Ed25519_PublicKey{v.id}, weight, v.transport_id()};
  };
  const auto set_of = [](std::vector<tos::ValidatorDescr> descriptors) {
    return td::Ref<block::ValidatorSet>{true, 0, tos::ShardIdFull{}, std::move(descriptors)};
  };
  const auto seat = [](const Validator &v, td::uint64 weight) {
    return ni::Member{
        ni::MemberPair{block::classical_validator_id(tos::Ed25519_PublicKey{v.id}).value, v.transport_id()}, weight};
  };

  ni::BuildRecordReceiver receiver(kNetwork);
  receiver.set_validator_sets(7, {}, set_of({classical(a, 4), classical(b, 6)}), {});
  auto stats = receiver.stats();
  ASSERT_TRUE(stats.warm);
  ASSERT_EQ(2u, stats.seats);
  ASSERT_EQ(0u, stats.unlisted);
  ASSERT_EQ(0u, stats.left_out);
  ASSERT_TRUE(!stats.incomplete);
  const auto current = receiver.cache().seats(ni::SetKind::current, kNow);
  ASSERT_TRUE(current.has_value());
  ASSERT_EQ(2u, current->size());
  ASSERT_TRUE((*current)[0].member == seat(a, 4));
  ASSERT_TRUE((*current)[1].member == seat(b, 6));
  ASSERT_TRUE(!receiver.cache().seats(ni::SetKind::next, kNow).has_value());
  ASSERT_TRUE(offer(receiver, a.public_key(), ni::kSignatureSize, 0, record(seat(a, 4).pair.validator_id, kNow),
                    kNow) == ni::Verdict::accept);

  // The next set holds a post-quantum member that registers no transport
  // address: it names no sender, so it has no seat.
  const tos::ValidatorDescr silent{tos::ValidatorId{bits(0x40, 1)},
                                   1,
                                   tos::ConsensusKeyId{bits(0x41, 1)},
                                   std::string(32, 'k'),
                                   9,
                                   td::Bits256::zero()};
  ASSERT_TRUE(silent.is_pq());
  receiver.set_validator_sets(8, set_of({classical(a, 4)}), set_of({classical(a, 4), classical(b, 6)}),
                              set_of({classical(b, 6), silent}));
  stats = receiver.stats();
  ASSERT_EQ(2u, stats.seats);
  ASSERT_EQ(1u, stats.unlisted);
  ASSERT_EQ(0u, stats.left_out);
  ASSERT_TRUE(stats.incomplete);
  const auto next = receiver.cache().seats(ni::SetKind::next, kNow);
  ASSERT_TRUE(next.has_value());
  ASSERT_EQ(1u, next->size());
  // The record heard before the refresh is still a's.
  ASSERT_EQ(1u, stats.records);

  // A later reading in which every member has a seat is complete again.
  receiver.set_validator_sets(9, set_of({classical(a, 4)}), set_of({classical(a, 4), classical(b, 6)}), {});
  ASSERT_TRUE(!receiver.stats().incomplete);
  ASSERT_EQ(0u, receiver.stats().unlisted);
}

// The counters as the node's metrics endpoint shows them: one result per
// verdict name and per kind of drop, and the cache's state as gauges.
// The validator sets are taken in the order of their key blocks, whatever
// order the readings arrive in: one of an older key block than the last
// applied is ignored, so it cannot bring back a member that left or drop the
// record of a member that came.
TEST(BuildRecordReceive, AnOlderKeyBlockDoesNotReplaceANewerOne) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  const auto b = validator(2);
  const auto c = validator(3);
  const auto set_of = [](std::vector<Validator> validators) {
    std::vector<tos::ValidatorDescr> descriptors;
    for (const auto &v : validators) {
      descriptors.push_back(tos::ValidatorDescr{tos::Ed25519_PublicKey{v.id}, 1, v.transport_id()});
    }
    return td::Ref<block::ValidatorSet>{true, 0, tos::ShardIdFull{}, std::move(descriptors)};
  };
  const auto id = [](const Validator &v) { return block::classical_validator_id(tos::Ed25519_PublicKey{v.id}).value; };
  const auto older = set_of({a, b});
  const auto newer = set_of({a, c});

  // The first reading is applied whatever its key block.
  ASSERT_TRUE(receiver.set_validator_sets(20, {}, newer, {}));
  ASSERT_TRUE(deliver(receiver, c, record(id(c), kNow)) == ni::Verdict::accept);
  // The reading of an older key block arrives late.
  ASSERT_TRUE(!receiver.set_validator_sets(10, {}, older, {}));
  auto stats = receiver.stats();
  ASSERT_EQ(1u, stats.refreshes);
  ASSERT_EQ(1u, stats.stale_refreshes);
  ASSERT_EQ(1u, stats.records);
  ASSERT_TRUE(deliver(receiver, b, record(id(b), kNow)) == ni::Verdict::unknown_member_pair);
  ASSERT_TRUE(deliver(receiver, c, record(id(c), kNow + 1)) == ni::Verdict::accept);

  // The same key block again is applied and changes nothing.
  ASSERT_TRUE(receiver.set_validator_sets(20, {}, newer, {}));
  ASSERT_EQ(1u, receiver.stats().records);
  ASSERT_EQ(2u, receiver.stats().refreshes);
  // A newer one is applied.
  ASSERT_TRUE(receiver.set_validator_sets(21, {}, older, {}));
  ASSERT_EQ(0u, receiver.stats().records);
  ASSERT_TRUE(deliver(receiver, b, record(id(b), kNow)) == ni::Verdict::accept);
  ASSERT_TRUE(!receiver.set_validator_sets(20, {}, newer, {}));
  ASSERT_EQ(1u, receiver.stats().records);
}

TEST(BuildRecordReceive, CountersAreExposedByName) {
  ni::BuildRecordReceiver receiver(kNetwork);
  const auto a = validator(1);
  ASSERT_TRUE(!deliver(receiver, a, record(a.id, kNow)).has_value());
  receiver.set_members(sets({a.member()}));
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow)) == ni::Verdict::accept);
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow)) == ni::Verdict::not_newer);
  ASSERT_TRUE(deliver(receiver, a, record(a.id, kNow)) == ni::Verdict::not_newer);

  auto set = ni::build_record_metrics(receiver.stats(), 4);
  ASSERT_EQ(ni::kMetricFamilies, set.families.size());
  ASSERT_EQ("build_record_received", set.families[0].name);
  ASSERT_EQ(ni::kMetricResults, set.families[0].metrics.size());
  const auto text = std::move(set).render();
  for (std::size_t i = 0; i < ni::kVerdictCount; i++) {
    const auto name = ni::verdict_name(static_cast<ni::Verdict>(i)).str();
    ASSERT_TRUE(!name.empty());
    ASSERT_TRUE(text.find("build_record_received_total{result=\"" + name + "\"} ") != std::string::npos);
  }
  for (const std::string line : {
           "# TYPE build_record_received counter\n",
           "build_record_received_total{result=\"accept\"} 1.000000\n",
           "build_record_received_total{result=\"not_newer\"} 2.000000\n",
           "build_record_received_total{result=\"unknown_member_pair\"} 0.000000\n",
           "build_record_received_total{result=\"dropped_cold\"} 1.000000\n",
           "build_record_received_total{result=\"dropped_queue_full\"} 4.000000\n",
           "build_record_cache_warm 1.000000\n",
           "build_record_cache_records 1.000000\n",
           "build_record_cache_seats 1.000000\n",
           "build_record_cache_left_out 0.000000\n",
           "build_record_cache_unlisted 0.000000\n",
           "build_record_cache_incomplete 0.000000\n",
       }) {
    LOG_CHECK(text.find(line) != std::string::npos) << line << " is not in:\n" << text;
  }

  // More members than the cache has room for, and one that could not be
  // listed: both show, each under its own name.
  std::vector<ni::Member> many;
  for (std::size_t i = 0; i < ni::kCacheCapacity + 2; i++) {
    many.push_back(
        ni::Member{ni::MemberPair{bits(0x30, static_cast<td::uint8>(i)), bits(0x31, static_cast<td::uint8>(i))}, 1});
  }
  auto crowded = sets(std::move(many));
  crowded.unlisted = 1;
  receiver.set_members(crowded);
  const auto crowded_text = ni::build_record_metrics(receiver.stats(), 0).render();
  for (const std::string line : {
           "build_record_cache_records 0.000000\n",
           "build_record_cache_seats 63.000000\n",
           "build_record_cache_left_out 2.000000\n",
           "build_record_cache_unlisted 1.000000\n",
           "build_record_cache_incomplete 1.000000\n",
       }) {
    LOG_CHECK(crowded_text.find(line) != std::string::npos) << line << " is not in:\n" << crowded_text;
  }
}
