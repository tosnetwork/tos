/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <functional>

#include "validator/registry-status.h"

namespace tos::validator {

namespace {

using Reason = RegistryReport::Reason;
using Status = RegistryTable::Status;

constexpr const char *kSetNames[kRegistrySets] = {"previous", "current", "next"};
constexpr Status kStatuses[] = {Status::unset,      Status::wrong_contract,   Status::not_active,
                                Status::unreadable, Status::too_many_members, Status::ok};

std::string endpoint_string(const td::IPAddress &address) {
  return PSTRING() << address.get_ip_str() << ":" << address.get_port();
}

// The transport identities of `row` in the sets whose members need an address now or soon.
std::vector<adnl::AdnlNodeIdShort> serving_ids(const RegistryRow &row) {
  std::vector<adnl::AdnlNodeIdShort> result;
  for (auto set : {RegistrySet::current, RegistrySet::next}) {
    const auto &seat = row.seats[static_cast<std::size_t>(set)];
    if (seat) {
      result.push_back(seat->adnl_id);
    }
  }
  return result;
}

// The address all of `ids` advertise, when that is one address and others can dial it.
std::optional<td::IPAddress> advertised_address(const std::vector<adnl::AdnlNodeIdShort> &ids,
                                                const RegistryLocal &local, bool allow_private) {
  std::optional<td::IPAddress> result;
  for (const auto &id : ids) {
    auto it = local.quic_addresses.find(id);
    if (it == local.quic_addresses.end() || it->second.size() != 1) {
      return std::nullopt;
    }
    const auto &address = it->second[0];
    // An address can be valid without a port: a UDP port plus the QUIC offset may wrap to zero.
    if (!address.is_valid() || !address.is_ipv4() || address.get_port() == 0 ||
        (address.is_reserved() && !allow_private) || (result && !(*result == address))) {
      return std::nullopt;
    }
    result = address;
  }
  return result;
}

Reason own_reason(const RegistryReport &report) {
  // An old state says little about the addresses of today.
  if (report.snapshot->dial_only) {
    return Reason::catching_up;
  }
  if (report.snapshot->status != Status::ok) {
    return Reason::table;
  }
  if (report.row->state == RegistryRow::State::missing) {
    return Reason::no_row;
  }
  if (!report.configured) {
    return Reason::ambiguous_config;
  }
  if (report.row->state == RegistryRow::State::no_address) {
    return Reason::no_address;
  }
  const bool same = report.row->state == RegistryRow::State::ok && report.row->endpoint &&
                    *report.row->endpoint == *report.configured;
  return same ? Reason::none : Reason::mismatch;
}

// What the operator can do about it.
std::string advice(const RegistryReport &report) {
  switch (report.reason) {
    case Reason::none:
    case Reason::catching_up:
      return "";
    case Reason::table:
      return PSTRING() << "the registry is " << registry_status_name(report.snapshot->status);
    case Reason::ambiguous_config:
      return "the transport identities of this validator do not advertise exactly one public QUIC address: correct "
             "the node's configuration";
    case Reason::no_row:
      return "the owner of the staking account has not named an operator yet";
    case Reason::no_address:
      return "no address is registered: run tosctl registry set-address";
    case Reason::mismatch:
      return PSTRING() << "the node advertises " << endpoint_string(*report.configured) << ", registered is "
                       << (report.row->endpoint ? endpoint_string(*report.row->endpoint) : "an invalid address")
                       << ": run tosctl registry set-address";
  }
  return "";
}

// The reason as far as it is a problem now: a network without a registry has none, and a node that is
// catching up does not know.
Reason own_problem(const RegistryReport &report) {
  const bool judged = report.reason != Reason::catching_up && report.snapshot->status != Status::unset;
  return judged ? report.reason : Reason::none;
}

metrics::MetricFamily per_set(std::string name, const std::function<double(const RegistryTotals &)> &value,
                              const RegistryTable &table) {
  metrics::MetricFamily family{.name = std::move(name), .type = "gauge", .help = std::nullopt, .metrics = {}};
  for (std::size_t i = 0; i < kRegistrySets; i++) {
    family.metrics.push_back(metrics::Metric{.suffix = "",
                                             .label_set = {{{"set", kSetNames[i]}}},
                                             .samples = {{.label_set = {}, .value = value(table.totals[i])}}});
  }
  return family;
}

}  // namespace

RegistryReport make_registry_report(std::shared_ptr<const RegistrySnapshot> snapshot, const RegistryLocal &local,
                                    bool allow_private) {
  RegistryReport report;
  report.snapshot = std::move(snapshot);
  report.validator_id = local.validator_id;
  const auto *row = local.validator_id ? report.snapshot->find(*local.validator_id) : nullptr;
  if (row == nullptr) {
    return report;
  }
  report.row = *row;
  auto ids = serving_ids(*row);
  if (ids.empty()) {
    return report;
  }
  report.configured = advertised_address(ids, local, allow_private);
  report.reason = own_reason(report);
  return report;
}

std::string registry_reason_name(const RegistryReport &report) {
  switch (report.reason) {
    case Reason::none:
      return "";
    case Reason::catching_up:
      return "catching_up";
    case Reason::table:
      return registry_status_name(report.snapshot->status);
    case Reason::ambiguous_config:
      return "ambiguous_config";
    case Reason::no_row:
      return "no_row";
    case Reason::no_address:
      return "no_address";
    case Reason::mismatch:
      return "mismatch";
  }
  return "unknown";
}

tl_object_ptr<tos_api::engine_validator_addressStatus> create_address_status(const RegistryReport &report) {
  const auto &snapshot = *report.snapshot;
  auto ip = [](const std::optional<td::IPAddress> &address) {
    return address ? static_cast<td::int32>(address->get_ipv4()) : 0;
  };
  auto port = [](const std::optional<td::IPAddress> &address) { return address ? address->get_port() : 0; };
  auto result = create_tl_object<tos_api::engine_validator_addressStatus>();
  result->status_ = registry_status_name(snapshot.status);
  result->usable_ = snapshot.usable_for(snapshot.mc_block);
  result->alternate_set_ = snapshot.alternate_set;
  result->dial_only_ = snapshot.dial_only;
  result->contract_ = snapshot.registry_address ? snapshot.registry_address.value() : td::Bits256::zero();
  // The reader saturates it.
  result->balance_ = static_cast<td::int64>(snapshot.balance);
  result->mc_seqno_ = static_cast<td::int32>(snapshot.mc_block.seqno());
  result->mc_time_ = static_cast<td::int32>(snapshot.mc_time);
  result->validator_id_ = report.validator_id ? report.validator_id->value : td::Bits256::zero();
  result->row_state_ = report.row ? registry_row_state_name(report.row->state) : "";
  result->operator_ = report.row ? report.row->operator_id : td::Bits256::zero();
  const auto registered = report.row ? report.row->endpoint : std::nullopt;
  result->registered_ip_ = ip(registered);
  result->registered_port_ = port(registered);
  result->configured_ip_ = ip(report.configured);
  result->configured_port_ = port(report.configured);
  result->reason_ = registry_reason_name(report);
  for (const auto &totals : snapshot.totals) {
    result->members_.push_back(static_cast<td::int32>(totals.members));
    result->registered_.push_back(static_cast<td::int32>(totals.registered_members));
  }
  for (const auto &row : snapshot.rows) {
    if (row.state != RegistryRow::State::ok) {
      result->not_registered_.push_back(row.validator_id.value);
    }
  }
  return result;
}

metrics::MetricSet registry_metrics(const RegistryReport &report, td::Timestamp now) {
  const auto &snapshot = *report.snapshot;
  metrics::MetricSet result;
  metrics::MetricFamily status{.name = "registry_status", .type = "gauge", .help = std::nullopt, .metrics = {}};
  for (auto value : kStatuses) {
    status.metrics.push_back(
        metrics::Metric{.suffix = "",
                        .label_set = {{{"status", registry_status_name(value)}}},
                        .samples = {{.label_set = {}, .value = value == snapshot.status ? 1.0 : 0.0}}});
  }
  result.families.push_back(std::move(status));
  auto scalar = [&](const char *name, double value) {
    result.families.push_back(metrics::MetricFamily::make_scalar(name, "gauge", value));
  };
  scalar("registry_usable", snapshot.usable_for(snapshot.mc_block) ? 1 : 0);
  result.families.push_back(
      per_set("registry_members", [](const RegistryTotals &totals) { return totals.members; }, snapshot));
  result.families.push_back(per_set(
      "registry_registered_members", [](const RegistryTotals &totals) { return totals.registered_members; }, snapshot));
  scalar("registry_contract_balance", static_cast<double>(snapshot.balance));
  scalar("registry_own_mismatch", own_problem(report) == Reason::none ? 0 : 1);
  scalar("registry_confirm_age_seconds", now.at() - snapshot.confirmed_at.at());
  return result;
}

std::vector<RegistryAlarms::Line> RegistryAlarms::update(const RegistryReport &report, td::Timestamp now) {
  std::vector<Line> lines;
  const auto &snapshot = *report.snapshot;
  if (status_ != snapshot.status) {
    const bool lost = status_ == Status::ok;
    if (lost || status_ || snapshot.status != Status::unset) {
      lines.push_back(
          {lost, PSTRING() << "the registry is " << registry_status_name(snapshot.status) << ", contract "
                           << (snapshot.registry_address ? snapshot.registry_address.value().to_hex() : "not set")
                           << ", at " << snapshot.mc_block.id.to_str()});
    }
    status_ = snapshot.status;
  }

  const auto reason = own_problem(report);
  if (reason != pending_) {
    pending_ = reason;
    pending_since_ = now;
  }
  if (reason == Reason::none) {
    // Not knowing is not the end of a problem.
    if (reported_ != Reason::none && report.reason != Reason::catching_up) {
      lines.push_back({false, "the address of this validator is registered correctly again, or is not needed"});
      reported_ = Reason::none;
    }
  } else if (reason != reported_ && now.at() - pending_since_.at() >= kOwnRowSeconds) {
    lines.push_back({true, "the address of this validator is not registered: " + advice(report)});
    reported_ = reason;
  }

  if (snapshot.status == Status::ok) {
    const bool low = snapshot.balance < kLowBalance;
    if (low != low_balance_) {
      lines.push_back({low, PSTRING() << "the balance of the registry is " << (low ? "low: " : "sufficient again: ")
                                      << snapshot.balance << " base units. Anyone can top it up with a deposit"});
      low_balance_ = low;
    }
  }
  return lines;
}

}  // namespace tos::validator
