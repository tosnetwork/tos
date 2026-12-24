/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#include <limits>

#include "build-record-receiver.h"

namespace tos::nodeinfo {
namespace {

void add_saturating(td::uint64 &counter, td::uint64 count) {
  counter = count > std::numeric_limits<td::uint64>::max() - counter ? std::numeric_limits<td::uint64>::max()
                                                                     : counter + count;
}

metrics::MetricFamily gauge(std::string name, std::size_t value) {
  return metrics::MetricFamily::make_scalar(std::move(name), "gauge", static_cast<double>(value));
}

}  // namespace

bool is_build_record_payload(td::Slice payload) {
  const auto verdict = decode_build_record(payload).verdict;
  return verdict != Verdict::bad_length && verdict != Verdict::bad_constructor;
}

bool takes_build_record(bool masterchain_overlay, td::Slice payload) {
  return masterchain_overlay && is_build_record_payload(payload);
}

BuildRecordReceiver::BuildRecordReceiver(const td::Bits256 &zero_state_file_hash) : cache_(zero_state_file_hash) {
}

void BuildRecordReceiver::set_validator_sets(const td::Ref<block::ValidatorSet> &previous,
                                             const td::Ref<block::ValidatorSet> &current,
                                             const td::Ref<block::ValidatorSet> &next) {
  set_members(member_sets_from(previous, current, next));
}

void BuildRecordReceiver::set_members(const MemberSets &sets) {
  cache_.set_members(sets);
  warm_ = true;
  add_saturating(refreshes_, 1);
}

std::optional<Verdict> BuildRecordReceiver::receive(const PublicKey &source, std::size_t signature_size,
                                                    td::uint32 flags, td::Slice payload, td::int64 now) {
  if (!warm_) {
    add_saturating(dropped_cold_, 1);
    return std::nullopt;
  }
  EntryFacts entry;
  entry.simple_broadcast = true;
  entry.source_key_ed25519 = source.is_ed25519();
  entry.signature_length = signature_size;
  entry.flags = flags;
  const auto verdict = cache_.offer(entry, source.compute_short_id().bits256_value(), payload, now);
  add_saturating(verdicts_[static_cast<std::size_t>(verdict)], 1);
  return verdict;
}

void BuildRecordReceiver::add_dropped_queue_full(td::uint64 count) {
  add_saturating(dropped_queue_full_, count);
}

ReceiverStats BuildRecordReceiver::stats() const {
  ReceiverStats stats;
  stats.verdicts = verdicts_;
  stats.dropped_cold = dropped_cold_;
  stats.dropped_queue_full = dropped_queue_full_;
  stats.refreshes = refreshes_;
  stats.warm = warm_;
  stats.records = cache_.record_count();
  stats.seats = cache_.seat_count();
  stats.left_out = cache_.left_out();
  stats.unlisted = cache_.unlisted();
  stats.incomplete = cache_.incomplete();
  return stats;
}

metrics::MetricSet build_record_metrics(const ReceiverStats &stats) {
  metrics::MetricSet result;
  metrics::MetricFamily received{
      .name = "build_record_received", .type = "counter", .help = std::nullopt, .metrics = {}};
  const auto add_result = [&received](td::Slice name, td::uint64 value) {
    received.metrics.push_back(metrics::Metric{.suffix = "total",
                                               .label_set = {{{"result", name.str()}}},
                                               .samples = {{.label_set = {}, .value = static_cast<double>(value)}}});
  };
  for (std::size_t i = 0; i < kVerdictCount; i++) {
    add_result(verdict_name(static_cast<Verdict>(i)), stats.verdicts[i]);
  }
  add_result("dropped_cold", stats.dropped_cold);
  add_result("dropped_queue_full", stats.dropped_queue_full);
  result.families.push_back(std::move(received));
  result.families.push_back(gauge("build_record_cache_warm", stats.warm ? 1 : 0));
  result.families.push_back(gauge("build_record_cache_records", stats.records));
  result.families.push_back(gauge("build_record_cache_seats", stats.seats));
  result.families.push_back(gauge("build_record_cache_left_out", stats.left_out));
  result.families.push_back(gauge("build_record_cache_unlisted", stats.unlisted));
  result.families.push_back(gauge("build_record_cache_incomplete", stats.incomplete ? 1 : 0));
  return result;
}

}  // namespace tos::nodeinfo
