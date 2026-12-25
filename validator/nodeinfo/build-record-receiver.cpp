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
  return has_build_record_shape(payload);
}

bool takes_build_record(bool masterchain_overlay, td::Slice payload) {
  return masterchain_overlay && is_build_record_payload(payload);
}

std::optional<Delivery> Delivery::of_payload(td::Slice payload) {
  if (!is_build_record_payload(payload)) {
    return std::nullopt;
  }
  Delivery delivery;
  td::MutableSlice(delivery.payload.data(), delivery.payload.size()).copy_from(payload);
  return delivery;
}

void Delivery::set_source(const PublicKey &source, std::size_t source_signature_size, td::uint32 source_flags) {
  source_key_ed25519 = source.is_ed25519();
  signature_size = source_signature_size;
  flags = source_flags;
  // An Ed25519 key serializes to 36 bytes. A key of another type has the
  // length its sender chose and is not hashed.
  sender = source_key_ed25519 ? source.compute_short_id().bits256_value() : td::Bits256::zero();
}

DeliveryBudget::Permit DeliveryBudget::take(const std::shared_ptr<DeliveryBudget> &budget) {
  auto in_use = budget->in_use_.load(std::memory_order_relaxed);
  do {
    if (in_use >= kMaxPendingDeliveries) {
      auto dropped = budget->dropped_.load(std::memory_order_relaxed);
      while (dropped != std::numeric_limits<td::uint64>::max() &&
             !budget->dropped_.compare_exchange_weak(dropped, dropped + 1, std::memory_order_relaxed)) {
      }
      return Permit{};
    }
  } while (!budget->in_use_.compare_exchange_weak(in_use, in_use + 1, std::memory_order_relaxed));
  return Permit{budget};
}

void DeliveryBudget::Permit::reset() {
  if (budget_) {
    budget_->in_use_.fetch_sub(1, std::memory_order_relaxed);
    budget_.reset();
  }
}

BuildRecordReceiver::BuildRecordReceiver(const td::Bits256 &zero_state_file_hash) : cache_(zero_state_file_hash) {
}

bool BuildRecordReceiver::set_validator_sets(td::uint32 key_block_seqno, const td::Ref<block::ValidatorSet> &previous,
                                             const td::Ref<block::ValidatorSet> &current,
                                             const td::Ref<block::ValidatorSet> &next) {
  if (sets_seqno_.has_value() && key_block_seqno < *sets_seqno_) {
    add_saturating(stale_refreshes_, 1);
    return false;
  }
  sets_seqno_ = key_block_seqno;
  set_members(member_sets_from(previous, current, next));
  return true;
}

void BuildRecordReceiver::set_members(const MemberSets &sets) {
  cache_.set_members(sets);
  warm_ = true;
  add_saturating(refreshes_, 1);
}

std::optional<Verdict> BuildRecordReceiver::receive(const Delivery &delivery, td::int64 now) {
  if (!warm_) {
    add_saturating(dropped_cold_, 1);
    return std::nullopt;
  }
  EntryFacts entry;
  entry.simple_broadcast = true;
  entry.source_key_ed25519 = delivery.source_key_ed25519;
  entry.signature_length = delivery.signature_size;
  entry.flags = delivery.flags;
  const auto verdict = cache_.offer(entry, delivery.sender, delivery.payload_slice(), now);
  add_saturating(verdicts_[static_cast<std::size_t>(verdict)], 1);
  return verdict;
}

ReceiverStats BuildRecordReceiver::stats() const {
  ReceiverStats stats;
  stats.verdicts = verdicts_;
  stats.dropped_cold = dropped_cold_;
  stats.refreshes = refreshes_;
  stats.stale_refreshes = stale_refreshes_;
  stats.warm = warm_;
  stats.records = cache_.record_count();
  stats.seats = cache_.seat_count();
  stats.left_out = cache_.left_out();
  stats.unlisted = cache_.unlisted();
  stats.incomplete = cache_.incomplete();
  return stats;
}

void BuildRecordReceiver::observe_reception(bool overlay_active, double monotonic_now) {
  if (!warm_ || !overlay_active) {
    receiving_since_.reset();
  } else if (!receiving_since_.has_value()) {
    receiving_since_ = monotonic_now;
  }
}

bool BuildRecordReceiver::received_long_enough(double monotonic_now) const {
  return receiving_since_.has_value() && monotonic_now - *receiving_since_ >= kWarmAfterSeconds;
}

CacheReading BuildRecordReceiver::reading(td::int64 now, double monotonic_now) const {
  CacheReading reading;
  reading.zero_state_file_hash = cache_.zero_state_file_hash();
  reading.now = now;
  reading.sets_loaded = warm_;
  if (!warm_) {
    return reading;
  }
  reading.warm = received_long_enough(monotonic_now);
  reading.sets_seqno = sets_seqno_;
  reading.left_out = cache_.left_out();
  reading.unlisted = cache_.unlisted();
  // Both sets at the one clock value.
  if (auto current = cache_.seats(SetKind::current, now)) {
    reading.current = std::move(*current);
  }
  reading.next = cache_.seats(SetKind::next, now);
  return reading;
}

metrics::MetricSet build_record_metrics(const ReceiverStats &stats, td::uint64 dropped_queue_full) {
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
  add_result("dropped_queue_full", dropped_queue_full);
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
