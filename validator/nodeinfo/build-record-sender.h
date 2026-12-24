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

namespace tos::tos_api {
class engine_validator_overlaysStats;
}  // namespace tos::tos_api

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
// How long after a pair became eligible its extra record is sent. A pair
// becomes eligible at a key block, and a peer that has not applied that key
// block yet neither relays nor keeps a record of a seat it does not know.
inline constexpr double kNewPairDelay = 10.0;
// `issued_at` is the clock's second, raised where needed to stay above the
// last one issued. It is never raised to more than this many seconds ahead of
// the clock: a receiver accepts kMaxClockDifference either way, so a record
// this far ahead is well inside every honest receiver's window.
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
  // A record handed to the overlay. Not a delivery: the overlay gives no
  // receipt, and a record it drops afterwards is not seen here.
  sent = 0,
  // A round was due and the node had no pair to report.
  no_eligible_pair,
  // A round was due and a local seat was left out because its transport key
  // is not registered with the node. Counted per such seat.
  key_not_registered,
  // The masterchain's overlay is absent or inactive, or did not say how many
  // neighbours it has.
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

// One record to hand to the overlay as a simple broadcast with flags 0,
// signed by the overlay with the transport key `send_as`.
struct Outgoing {
  MemberPair pair;
  std::string payload;
};

struct SenderStats {
  std::array<td::uint64, kSendResultCount> results{};
  std::size_t eligible_pairs{0};
  // The `issued_at` of the records sent last; zero before the first.
  td::int64 last_issued_at{0};

  bool operator==(const SenderStats &other) const = default;
};

// The schedule of one node's records.
//
// Rounds. A round sends one record for every eligible pair. The first round
// is due as soon as a pair is eligible; after each of the first
// kSendBurstRounds - 1 rounds that sent something the next is due
// kSendBurstSpacing later, after every later one kSendPeriod later. A round
// that is due while no pair is eligible is counted and the next is due
// kSendPeriod later.
//
// Extra. A pair that becomes eligible is sent once on its own kNewPairDelay
// later, unless a round is due first and sends it. A pair that stays
// eligible, for example one that moves from the next set to the current one,
// is not sent again for that.
//
// Readiness. Nothing is sent before the overlay reports at least one
// neighbour. An attempt that cannot send stays due and is looked at again
// kSendRecheck later; nothing is sent in between.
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
  // value is the token of the question; the caller asks and passes the
  // overlay's answer, or the fact that it cannot be asked, to answer(). An
  // answer that has not come kSendRecheck later is given up.
  std::optional<td::uint64> poll(double now);

  // The answer to the question `token`. Returns the records to hand to the
  // overlay now, each for a pair eligible at this moment. An answer to a
  // question that was given up or never asked changes nothing.
  std::vector<Outgoing> answer(td::uint64 token, td::Result<td::uint32> neighbours, double now, td::int64 system_now);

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

  td::Bits256 zero_state_file_hash_;
  LocalBuild build_;
  std::set<MemberPair> eligible_;
  std::size_t key_not_registered_{0};
  // Pairs that became eligible and have not been sent since.
  std::set<MemberPair> pending_;
  double pending_due_at_{0};
  double round_due_at_;
  double hold_until_{-std::numeric_limits<double>::infinity()};
  td::uint32 rounds_sent_{0};
  td::int64 last_issued_at_{0};
  td::uint64 last_token_{0};
  std::optional<td::uint64> asked_;
  double asked_deadline_{0};
  std::array<td::uint64, kSendResultCount> results_{};
};

// The number of neighbours of one overlay as the overlay manager's statistics
// state it: the size of the list a simple broadcast is sent to. An error if
// the statistics do not hold the overlay or the figure.
td::Result<td::uint32> overlay_neighbour_count(const tos_api::engine_validator_overlaysStats &stats,
                                               const td::Bits256 &local_id, const td::Bits256 &overlay_id);

// The counts as metric families: `build_record_sent_total` by result and two
// gauges. Fixed in number: no label carries a seat or a key.
metrics::MetricSet build_record_send_metrics(const SenderStats &stats);
inline constexpr std::size_t kSendMetricFamilies = 3;

}  // namespace tos::nodeinfo
