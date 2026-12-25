/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <algorithm>

#include "td/utils/misc.h"
#include "validator/validator-transport-authority.h"

#include "build-record-sender.h"

namespace tos::nodeinfo {
namespace {

void add_saturating(td::uint64 &counter, td::uint64 count) {
  counter = count > std::numeric_limits<td::uint64>::max() - counter ? std::numeric_limits<td::uint64>::max()
                                                                     : counter + count;
}

std::optional<td::uint8> hex_digit(char c) {
  if (c >= '0' && c <= '9') {
    return static_cast<td::uint8>(c - '0');
  }
  if (c >= 'a' && c <= 'f') {
    return static_cast<td::uint8>(c - 'a' + 10);
  }
  return std::nullopt;
}

void sort_distinct(std::vector<MemberPair> &pairs) {
  std::sort(pairs.begin(), pairs.end());
  pairs.erase(std::unique(pairs.begin(), pairs.end()), pairs.end());
}

bool is_seat_of(const std::optional<std::vector<Seat>> &seats, const MemberPair &pair) {
  if (!seats.has_value()) {
    return false;
  }
  return std::any_of(seats->begin(), seats->end(), [&pair](const Seat &seat) { return seat.member.pair == pair; });
}

}  // namespace

std::optional<CommitId> parse_commit(td::Slice hex) {
  CommitId commit{};
  if (hex.size() != 2 * commit.size()) {
    return std::nullopt;
  }
  for (std::size_t i = 0; i < commit.size(); i++) {
    const auto high = hex_digit(hex[2 * i]);
    const auto low = hex_digit(hex[2 * i + 1]);
    if (!high.has_value() || !low.has_value()) {
      return std::nullopt;
    }
    commit[i] = static_cast<td::uint8>((*high << 4) | *low);
  }
  return commit;
}

LocalBuild local_build(td::Slice commit_sha1, td::int32 supported_version) {
  LocalBuild build;
  build.client = kClientCpp;
  if (auto commit = parse_commit(commit_sha1); commit.has_value()) {
    build.commit = *commit;
  }
  build.supported_version = supported_version;
  return build;
}

std::vector<MemberPair> local_seats(const td::Ref<block::ValidatorSet> &current,
                                    const td::Ref<block::ValidatorSet> &next, std::span<const LocalIdentity> identities,
                                    const std::set<PublicKeyHash> &configured_adnl_ids) {
  std::vector<MemberPair> seats;
  for (const auto &set : {current, next}) {
    if (set.is_null()) {
      continue;
    }
    const auto descriptors = set->export_vector();
    for (const auto &identity : identities) {
      for (const auto &held : identity.held_keys) {
        for (const auto &seat :
             validator::local_pq_validator_seats(descriptors, identity.validator_id, held, configured_adnl_ids)) {
          seats.push_back(MemberPair{seat.validator_id.value, seat.adnl_id.bits256_value()});
        }
      }
    }
  }
  sort_distinct(seats);
  return seats;
}

Eligibility eligible_pairs(std::span<const MemberPair> local_seats, const BuildRecordCache &cache,
                           const std::function<bool(const td::Bits256 &)> &key_registered) {
  Eligibility result;
  // The state of a seat is not looked at, so the clock value does not matter.
  const auto current = cache.seats(SetKind::current, 0);
  const auto next = cache.seats(SetKind::next, 0);
  std::vector<MemberPair> seats{local_seats.begin(), local_seats.end()};
  sort_distinct(seats);
  for (const auto &pair : seats) {
    if (!is_seat_of(current, pair) && !is_seat_of(next, pair)) {
      continue;
    }
    if (!key_registered(pair.adnl_id)) {
      result.key_not_registered++;
      continue;
    }
    result.pairs.push_back(pair);
  }
  return result;
}

td::Slice send_result_name(SendResult result) {
  switch (result) {
    case SendResult::handed_over:
      return "handed_over";
    case SendResult::no_eligible_pair:
      return "no_eligible_pair";
    case SendResult::key_not_registered:
      return "key_not_registered";
    case SendResult::overlay_not_ready:
      return "overlay_not_ready";
    case SendResult::no_neighbour:
      return "no_neighbour";
    case SendResult::clock_behind:
      return "clock_behind";
    case SendResult::out_of_range:
      return "out_of_range";
  }
  return {};
}

BuildRecordSender::BuildRecordSender(const td::Bits256 &zero_state_file_hash, const LocalBuild &build, double now)
    : zero_state_file_hash_(zero_state_file_hash), build_(build), round_due_at_(now + kSendPeriod) {
}

void BuildRecordSender::count(SendResult result, td::uint64 by) {
  add_saturating(results_[static_cast<std::size_t>(result)], by);
}

void BuildRecordSender::hold(double now) {
  hold_until_ = now + kSendRecheck;
}

void BuildRecordSender::skip_round(double now) {
  count(SendResult::no_eligible_pair);
  count(SendResult::key_not_registered, key_not_registered_);
  round_due_at_ = now + kSendPeriod;
}

void BuildRecordSender::set_eligibility(Eligibility eligibility, double now) {
  sort_distinct(eligibility.pairs);
  std::set<MemberPair> eligible{eligibility.pairs.begin(), eligibility.pairs.end()};
  // Only a pair that was not eligible a moment ago is new. One that stays,
  // in whichever of the two sets, is not.
  for (const auto &pair : eligible) {
    if (!eligible_.contains(pair)) {
      // Its own time: a pair that follows does not move it.
      pending_.emplace(pair, now + kNewPairDelay);
    }
  }
  std::erase_if(pending_, [&eligible](const auto &entry) { return !eligible.contains(entry.first); });
  eligible_ = std::move(eligible);
  key_not_registered_ = eligibility.key_not_registered;
  // Until a round has sent something the first round does not wait for the
  // period. It is due when every pair that waits has had its own time, and
  // not before: until the first round has sent, no record is sent sooner
  // than kNewPairDelay after its pair became eligible, because every
  // eligible pair either waits here or was sent at its own time. Once a
  // round has sent this no longer holds: a later round that is due takes
  // the pairs that wait with it, whatever their own time.
  if (rounds_sent_ == 0 && !pending_.empty()) {
    double latest = -std::numeric_limits<double>::infinity();
    for (const auto &entry : pending_) {
      latest = std::max(latest, entry.second);
    }
    round_due_at_ = latest;
  }
}

std::optional<BuildRecordSender::Attempt> BuildRecordSender::attempt(double now) const {
  if (now < hold_until_) {
    return std::nullopt;
  }
  if (now >= round_due_at_) {
    return Attempt{{eligible_.begin(), eligible_.end()}, true};
  }
  Attempt extra;
  for (const auto &[pair, due_at] : pending_) {
    if (now >= due_at) {
      extra.pairs.push_back(pair);
    }
  }
  if (!extra.pairs.empty()) {
    return extra;
  }
  return std::nullopt;
}

bool BuildRecordSender::question_expired(double now) const {
  return now >= asked_deadline_;
}

void BuildRecordSender::give_up_question(double now) {
  // The question is given up and a late answer to it changes nothing. The
  // work behind it may still exist: that is in_flight_, which stays.
  asked_.reset();
  count(SendResult::overlay_not_ready);
  hold(now);
}

void BuildRecordSender::question_done() {
  in_flight_ = false;
}

std::optional<td::uint64> BuildRecordSender::poll(double now) {
  if (asked_.has_value()) {
    if (question_expired(now)) {
      give_up_question(now);
    }
    return std::nullopt;
  }
  const auto wanted = attempt(now);
  if (!wanted.has_value()) {
    return std::nullopt;
  }
  if (wanted->pairs.empty()) {
    skip_round(now);
    return std::nullopt;
  }
  if (in_flight_) {
    // The earlier question was given up but its work has not ended. No
    // second one is started beside it, however long that lasts.
    count(SendResult::overlay_not_ready);
    hold(now);
    return std::nullopt;
  }
  asked_ = ++last_token_;
  asked_deadline_ = now + kSendRecheck;
  in_flight_ = true;
  return asked_;
}

std::vector<Outgoing> BuildRecordSender::answer(td::uint64 token, td::Result<td::uint32> neighbours, double now,
                                                td::int64 system_now) {
  if (!asked_.has_value() || *asked_ != token) {
    return {};
  }
  if (question_expired(now)) {
    give_up_question(now);
    return {};
  }
  asked_.reset();
  if (neighbours.is_error()) {
    count(SendResult::overlay_not_ready);
    hold(now);
    return {};
  }
  if (neighbours.ok() == 0) {
    count(SendResult::no_neighbour);
    hold(now);
    return {};
  }
  // The pairs are listed again now: what was eligible when the overlay was
  // asked may no longer be.
  const auto wanted = attempt(now);
  if (!wanted.has_value()) {
    return {};
  }
  if (wanted->pairs.empty()) {
    skip_round(now);
    return {};
  }

  // The clock's second, or one above the last value issued where the clock
  // has not passed it: strictly newer than every record before, whatever
  // the clock did in between. A last value is at most 2^31-1 and at least 1,
  // so neither the increment nor the subtraction can overflow, for any
  // 64-bit clock value.
  td::int64 issued_at = system_now;
  if (last_issued_at_ != 0 && last_issued_at_ >= system_now) {
    issued_at = last_issued_at_ + 1;
    if (issued_at - kMaxIssuedAhead > system_now) {
      count(SendResult::clock_behind);
      hold(now);
      return {};
    }
  }
  if (issued_at < 1 || issued_at > std::numeric_limits<td::int32>::max()) {
    count(SendResult::out_of_range);
    hold(now);
    return {};
  }
  std::vector<Outgoing> outgoing;
  outgoing.reserve(wanted->pairs.size());
  for (const auto &pair : wanted->pairs) {
    BuildRecord record;
    record.network = zero_state_file_hash_;
    record.validator_id = pair.validator_id;
    record.issued_at = static_cast<td::int32>(issued_at);
    record.client = build_.client;
    record.commit = build_.commit;
    record.supported_version = build_.supported_version;
    auto payload = encode_build_record(record);
    if (payload.is_error()) {
      // The same for every pair: it is the build's version the encoder refuses.
      count(SendResult::out_of_range);
      hold(now);
      return {};
    }
    outgoing.push_back(Outgoing{pair, payload.move_as_ok()});
  }

  last_issued_at_ = issued_at;
  count(SendResult::handed_over, outgoing.size());
  for (const auto &pair : wanted->pairs) {
    pending_.erase(pair);
  }
  if (wanted->round) {
    count(SendResult::key_not_registered, key_not_registered_);
    if (rounds_sent_ < kSendBurstRounds) {
      rounds_sent_++;
    }
    round_due_at_ = now + (rounds_sent_ < kSendBurstRounds ? kSendBurstSpacing : kSendPeriod);
  }
  return outgoing;
}

double BuildRecordSender::next_wakeup() const {
  if (asked_.has_value()) {
    return asked_deadline_;
  }
  // A round is due at its time and each pending pair at its own, and neither
  // before an attempt that could not send is looked at again.
  double due = round_due_at_;
  for (const auto &entry : pending_) {
    due = std::min(due, entry.second);
  }
  return std::max(due, hold_until_);
}

SenderStats BuildRecordSender::stats() const {
  SenderStats stats;
  stats.results = results_;
  stats.eligible_pairs = eligible_.size();
  return stats;
}

metrics::MetricSet build_record_send_metrics(const SenderStats &stats) {
  metrics::MetricSet result;
  metrics::MetricFamily sent{.name = "build_record_sent", .type = "counter", .help = std::nullopt, .metrics = {}};
  for (std::size_t i = 0; i < kSendResultCount; i++) {
    sent.metrics.push_back(
        metrics::Metric{.suffix = "total",
                        .label_set = {{{"result", send_result_name(static_cast<SendResult>(i)).str()}}},
                        .samples = {{.label_set = {}, .value = static_cast<double>(stats.results[i])}}});
  }
  result.families.push_back(std::move(sent));
  result.families.push_back(metrics::MetricFamily::make_scalar("build_record_send_eligible_pairs", "gauge",
                                                               static_cast<double>(stats.eligible_pairs)));
  return result;
}

}  // namespace tos::nodeinfo
