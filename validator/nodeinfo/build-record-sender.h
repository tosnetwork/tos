/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

// The sending side of the node build record: which seats this node reports
// its build for, when, and with which `issued_at`.
//
// Nothing here is an actor, reads a clock or touches the network. The full
// node owns one sender, tells it what changed and what time it is, and hands
// what it returns to the masterchain's public overlay as simple broadcasts.
// A sent record reaches this node's own cache the way everyone else's does,
// through the overlay's delivery; the sender never writes to a cache.
//
// Sending is for display only. Nothing waits for it, and a record that was
// not sent, or was sent and lost, is followed by the next scheduled one.

#include <array>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "block/validator-set.h"
#include "keys/keys.hpp"
#include "metrics/metrics-types.h"
#include "td/utils/Slice.h"
#include "td/utils/Status.h"
#include "td/utils/int_types.h"
#include "tos/tos-types.h"

#include "build-record.h"

namespace tos::nodeinfo {

// ─── Schedule constants ─────────────────────────────────────────────────
// The first rounds that send something follow each other at this spacing.
inline constexpr double kSendBurstSpacing = 60.0;
// How many rounds are sent at that spacing before the period applies.
inline constexpr td::uint32 kSendBurstRounds = 3;
// The spacing of every later round, and of the rounds of a node that has
// nothing to send.
inline constexpr double kSendPeriod = 600.0;
// How soon an attempt that could not send is looked at again, and how long
// the overlay is given to say how many neighbours it has.
inline constexpr double kSendRecheck = 10.0;
// How long after a pair became eligible its extra record is sent, each pair
// counted from its own moment. A pair becomes eligible at a key block, and a
// peer that has not applied that key block yet does not keep a record of a
// seat it does not know, and relays it only if its earlier rules still let
// the source through.
inline constexpr double kNewPairDelay = 10.0;
// `issued_at` is the clock's second, raised where needed to stay above the
// last one issued. It is never raised to more than this many seconds ahead of
// the clock. A raised value moves the record that far towards the edge of a
// receiver's window of kMaxClockDifference: a receiver whose clock is behind
// this node's by nearly that much may refuse a raised record it would have
// accepted at the clock's second.
inline constexpr td::int64 kMaxIssuedAhead = 5;

// ─── What is reported ───────────────────────────────────────────────────

// What a record states about this build.
struct LocalBuild {
  td::int32 client{kClientCpp};
  // All zero when the build does not know its commit.
  CommitId commit{};
  td::int32 supported_version{0};

  bool operator==(const LocalBuild &other) const = default;
};

// The 20 bytes of a commit id written as exactly 40 lowercase hexadecimal
// characters; absent for anything else.
std::optional<CommitId> parse_commit(td::Slice hex);

// The build as this node reports it. `commit_sha1` is what the build recorded
// about itself; anything that is not a full commit id is an unknown commit.
LocalBuild local_build(td::Slice commit_sha1, td::int32 supported_version);

// ─── Who is reported ────────────────────────────────────────────────────

// One validator identity this node acts as, with the consensus keys it holds
// for it.
struct LocalIdentity {
  ValidatorId validator_id;
  std::vector<ConsensusKeyId> held_keys;
};

// The seats of the current and the next validator set that this node holds:
// for each descriptor of either set, the node's own check that the
// descriptor carries one of its identities, a consensus key it holds for that
// identity, and a transport key configured here. The pair is taken from that
// one descriptor. A transport key alone names no seat: another descriptor
// with the same transport key is another validator's. The previous set is
// not read. Sorted and distinct; a null set is one the configuration does not
// hold.
std::vector<MemberPair> local_seats(const td::Ref<block::ValidatorSet> &current,
                                    const td::Ref<block::ValidatorSet> &next, std::span<const LocalIdentity> identities,
                                    const std::set<PublicKeyHash> &configured_adnl_ids);

struct Eligibility {
  // The pairs a record is sent for now. Sorted and distinct.
  std::vector<MemberPair> pairs;
  // Local seats of the current or next set, as the cache holds them, whose
  // transport key the node has not registered.
  std::size_t key_not_registered{0};

  bool operator==(const Eligibility &other) const = default;
};

// The local seats a record is sent for: those that are a seat of the current
// or the next set as the node's cache admitted them, and whose transport key
// the node has registered. A local seat that is only in the previous set, or
// in no set, is not reported.
Eligibility eligible_pairs(std::span<const MemberPair> local_seats, const BuildRecordCache &cache,
                           const std::function<bool(const td::Bits256 &)> &key_registered);

// ─── Sending ────────────────────────────────────────────────────────────

// What became of an attempt to send. The names label a counter. Add values
// only at the end.
enum class SendResult : td::uint8 {
  // A record handed to the masterchain shard for broadcasting. Not a
  // delivery and not an acknowledgement: neither the shard nor the overlay
  // gives a receipt, and a record either drops afterwards is not seen here.
  handed_over = 0,
  // A round was due and the node had no pair to report.
  no_eligible_pair,
  // A round was due and a local seat was left out because its transport key
  // is not registered with the node. Counted per such seat.
  key_not_registered,
  // The masterchain's overlay is absent or inactive, did not say how many
  // neighbours it has in time, or still owes the answer to an earlier
  // question.
  overlay_not_ready,
  // The overlay has no neighbour: a broadcast sent now would reach nobody.
  no_neighbour,
  // The clock is more than kMaxIssuedAhead behind the last `issued_at`.
  clock_behind,
  // The record cannot be encoded: `issued_at` or the supported version is
  // outside the range a record carries.
  out_of_range,
};
inline constexpr std::size_t kSendResultCount = 7;
td::Slice send_result_name(SendResult result);

// One record to hand over for a simple broadcast with flags 0, signed by the
// overlay with the pair's transport key.
struct Outgoing {
  MemberPair pair;
  std::string payload;
};

struct SenderStats {
  std::array<td::uint64, kSendResultCount> results{};
  std::size_t eligible_pairs{0};

  bool operator==(const SenderStats &other) const = default;
};

// The schedule of one node's records.
//
// Rounds. A round sends one record for every eligible pair. The first round
// is due kNewPairDelay after a pair became eligible, and when several did,
// after the last of them: until the node's first round has sent, no pair's
// record is sent sooner than kNewPairDelay after the pair became eligible.
// That holds before the first round only; see "Extra" for the rounds after
// it. After each of the first
// kSendBurstRounds - 1 rounds that sent something the next is due
// kSendBurstSpacing later, after every later one kSendPeriod later. A round
// that is due while no pair is eligible is counted and the next is due
// kSendPeriod later.
//
// Extra. A pair that becomes eligible is sent once kNewPairDelay after it
// did, each pair by its own time: a pair that becomes eligible later does not
// postpone an earlier one. A round after the first that is due before a
// pair's time sends every eligible pair and with them all that wait, so such
// a pair's record can go out sooner than kNewPairDelay after the pair became
// eligible. A pair that stays eligible, for example one that moves from the
// next set to the current one, is not sent again for that.
//
// Readiness. Nothing is sent before the overlay reports at least one
// neighbour. An attempt that cannot send stays due and is looked at again
// kSendRecheck later; nothing is sent in between.
//
// One question. At most one question to the overlay exists at a time. A
// question that is not answered within kSendRecheck is given up, and its
// answer is refused if it comes later, but giving up does not make room for
// another: the next question is asked only after the caller reported, with
// question_done(), that the work behind the earlier one has ended.
//
// `issued_at`. All records of one attempt carry the same value: the clock's
// second, or one more than the value of the attempt before, whichever is
// greater. So every record of a pair is strictly newer than the pair's
// record before, for the life of the process. Nothing is kept across a
// restart.
//
// Times are seconds on a clock that does not go back; `system_now` is Unix
// time. Not thread safe.
class BuildRecordSender {
 public:
  BuildRecordSender(const td::Bits256 &zero_state_file_hash, const LocalBuild &build, double now);

  // The pairs eligible now. To be called whenever they may have changed.
  void set_eligibility(Eligibility eligibility, double now);

  // Whether the overlay is to be asked now how many neighbours it has. A
  // value is the token of the question; the caller asks, passes the
  // overlay's answer, or the fact that it cannot be asked, to answer(), and
  // calls question_done() once whatever it started for the question has
  // completed or been destroyed. No value is returned while an earlier
  // question is not done.
  std::optional<td::uint64> poll(double now);

  // The answer to the question `token`. Returns the records to hand over
  // now, each for a pair eligible at this moment; the caller hands every one
  // of them over. An answer to a question that was given up or never asked
  // changes nothing, and an answer that comes kSendRecheck or more after its
  // question is given up here, exactly as poll() would have at that moment.
  std::vector<Outgoing> answer(td::uint64 token, td::Result<td::uint32> neighbours, double now, td::int64 system_now);

  // The work behind the one question in flight has ended: its promise
  // completed or was destroyed. Only this makes room for the next question.
  void question_done();
  bool question_in_flight() const {
    return in_flight_;
  }

  // When poll() is next worth calling. Not later than the next moment
  // anything is due; may be in the past, which means now.
  double next_wakeup() const;

  SenderStats stats() const;
  const LocalBuild &build() const {
    return build_;
  }

 private:
  struct Attempt {
    std::vector<MemberPair> pairs;
    bool round{false};
  };
  std::optional<Attempt> attempt(double now) const;
  void count(SendResult result, td::uint64 by = 1);
  void hold(double now);
  // A due round found nothing to send.
  void skip_round(double now);
  // Whether the question asked last is past its time. The one judgement for
  // both places a question can be found late.
  bool question_expired(double now) const;
  void give_up_question(double now);

  td::Bits256 zero_state_file_hash_;
  LocalBuild build_;
  std::set<MemberPair> eligible_;
  std::size_t key_not_registered_{0};
  // Pairs that became eligible and have not been sent since, each with the
  // time its extra record is due.
  std::map<MemberPair, double> pending_;
  double round_due_at_;
  double hold_until_{-std::numeric_limits<double>::infinity()};
  td::uint32 rounds_sent_{0};
  td::int64 last_issued_at_{0};
  td::uint64 last_token_{0};
  // The question that is still waited for, if any.
  std::optional<td::uint64> asked_;
  double asked_deadline_{0};
  // Whether the work behind a question, waited for or given up, still exists.
  bool in_flight_{false};
  std::array<td::uint64, kSendResultCount> results_{};
};

// The counts as metric families: `build_record_sent_total` by result and one
// gauge. Fixed in number: no label carries a seat or a key, and no value
// repeats a field of a record.
metrics::MetricSet build_record_send_metrics(const SenderStats &stats);
inline constexpr std::size_t kSendMetricFamilies = 2;

}  // namespace tos::nodeinfo
