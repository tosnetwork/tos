/* Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later */
#pragma once

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>

#include "metrics/metrics-types.h"
#include "td/utils/common.h"
#include "tos/tos-types.h"

namespace tos::validator::fullnode {

// What a node with --public-rebroadcast received to pass on and what it passed
// on: blocks into the public overlays, user messages into the internal ones.
// The operator of a relay reads these; nothing in the node acts on them.
class RebroadcasterMetrics {
 public:
  enum class Type { candidate, finality };
  enum class Source { fast_sync, custom };

  static constexpr std::size_t kFamilies = 6;
  static constexpr std::size_t kMetrics = 24;
  static constexpr std::size_t kMaxLabels = 3;

  void arrived(const BlockIdExt &id, Type type, Source source) {
    arrivals_[index(chain(id), type, source)]++;
  }
  // Passed to the send path of the public overlay.
  void broadcast(const BlockIdExt &id, Type type, Source source, double now) {
    broadcasts_[index(chain(id), type, source)]++;
    last_broadcast_[chain(id) * 2 + static_cast<std::size_t>(type)] = now;
  }
  void external_message(bool has_route) {
    (has_route ? external_relayed_ : external_no_route_)++;
  }

  metrics::MetricSet collect(bool enabled, td::uint32 fanout) const {
    metrics::MetricSet set;
    set.families.push_back(metrics::MetricFamily::make_scalar("rebroadcaster_enabled", "gauge", enabled));
    set.families.push_back(metrics::MetricFamily::make_scalar("rebroadcaster_configured_fanout", "gauge", fanout));
    auto &arrivals = add(set, "rebroadcaster_arrivals", "counter");
    auto &broadcasts = add(set, "rebroadcaster_broadcasts", "counter");
    auto &last = add(set, "rebroadcaster_last_broadcast_timestamp_seconds", "gauge");
    for (std::size_t chain = 0; chain < 2; chain++) {
      for (auto type : {Type::candidate, Type::finality}) {
        metrics::LabelSet labels{{{"chain", chain == 0 ? "master" : "shard"},
                                  {"type", type == Type::candidate ? "candidate" : "finality"}}};
        put(last, "", labels, last_broadcast_[chain * 2 + static_cast<std::size_t>(type)]);
        for (auto source : {Source::fast_sync, Source::custom}) {
          auto with_source = labels;
          with_source.labels.push_back({"source", source == Source::fast_sync ? "fast_sync" : "custom"});
          put(arrivals, "total", with_source, static_cast<double>(arrivals_[index(chain, type, source)]));
          put(broadcasts, "total", with_source, static_cast<double>(broadcasts_[index(chain, type, source)]));
        }
      }
    }
    auto &external = add(set, "rebroadcaster_external_messages", "counter");
    put(external, "total", {{{"result", "relayed"}}}, static_cast<double>(external_relayed_));
    put(external, "total", {{{"result", "no_fast_sync_route"}}}, static_cast<double>(external_no_route_));
    return set;
  }

 private:
  static std::size_t chain(const BlockIdExt &id) {
    return id.is_masterchain() ? 0 : 1;
  }
  static std::size_t index(std::size_t chain, Type type, Source source) {
    return chain * 4 + static_cast<std::size_t>(type) * 2 + static_cast<std::size_t>(source);
  }
  static metrics::MetricFamily &add(metrics::MetricSet &set, std::string name, std::string type) {
    // The references handed out stay valid: every family has its place.
    set.families.reserve(kFamilies);
    set.families.push_back({.name = std::move(name), .type = std::move(type), .help = std::nullopt, .metrics = {}});
    return set.families.back();
  }
  static void put(metrics::MetricFamily &family, std::string suffix, metrics::LabelSet labels, double value) {
    family.metrics.push_back({.suffix = std::move(suffix),
                              .label_set = std::move(labels),
                              .samples = {{.label_set = {}, .value = value}}});
  }

  std::array<td::uint64, 8> arrivals_{};
  std::array<td::uint64, 8> broadcasts_{};
  std::array<double, 4> last_broadcast_{};
  td::uint64 external_relayed_ = 0;
  td::uint64 external_no_route_ = 0;
};

}  // namespace tos::validator::fullnode
