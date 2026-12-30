/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include "validator/registry-status.h"

namespace tos::validator {

namespace {

using Reason = RegistryReport::Reason;
using Status = RegistryTable::Status;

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
    if (!address.is_valid() || !address.is_ipv4() || address.get_port() == 0 || !is_dialable(address, allow_private) ||
        (result && !(*result == address))) {
      return std::nullopt;
    }
    result = address;
  }
  return result;
}

// What is wrong before a row is looked at: without a readable table there may be no rows at all.
Reason table_reason(const RegistrySnapshot &snapshot) {
  // An old state says little about the addresses of today.
  if (snapshot.dial_only) {
    return Reason::catching_up;
  }
  if (snapshot.status != Status::ok) {
    return Reason::table;
  }
  return snapshot.alternate_set ? Reason::alternate_set : Reason::none;
}

Reason own_reason(const RegistryReport &report) {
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

}  // namespace

RegistryReport make_registry_report(std::shared_ptr<const RegistrySnapshot> snapshot, const RegistryLocal &local,
                                    bool allow_private) {
  RegistryReport report;
  report.snapshot = std::move(snapshot);
  report.validator_id = local.validator_id;
  if (!local.validator_id) {
    return report;
  }
  report.reason = table_reason(*report.snapshot);
  const auto *row = report.snapshot->find(*local.validator_id);
  if (row == nullptr) {
    return report;
  }
  report.row = *row;
  auto ids = serving_ids(*row);
  if (ids.empty()) {
    return report;
  }
  report.configured = advertised_address(ids, local, allow_private);
  if (report.reason == Reason::none) {
    report.reason = own_reason(report);
  }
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
    case Reason::alternate_set:
      return "alternate_set";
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
  result->dial_only_ = snapshot.dial_only;
  result->contract_ = snapshot.registry_address ? snapshot.registry_address.value() : td::Bits256::zero();
  // The reader saturates it.
  result->balance_ = static_cast<td::int64>(snapshot.balance);
  result->mc_seqno_ = static_cast<td::int32>(snapshot.mc_block.seqno());
  result->validator_id_ = report.validator_id ? report.validator_id->value : td::Bits256::zero();
  result->operator_ = report.row ? report.row->operator_id : td::Bits256::zero();
  const auto registered = report.row ? report.row->endpoint : std::nullopt;
  result->registered_ip_ = ip(registered);
  result->registered_port_ = port(registered);
  result->configured_ip_ = ip(report.configured);
  result->configured_port_ = port(report.configured);
  result->reason_ = registry_reason_name(report);
  for (const auto &row : snapshot.rows) {
    if (row.state != RegistryRow::State::ok) {
      result->not_registered_.push_back(row.validator_id.value);
    }
  }
  for (const auto &relay : snapshot.relays) {
    result->relays_.push_back(create_tl_object<tos_api::engine_validator_registryRelay>(
        relay.adnl_id.bits256_value(), ip(relay.endpoint), port(relay.endpoint),
        relay.state == RegistryRow::State::ok));
  }
  return result;
}

metrics::MetricSet registry_metrics(const RegistryReport &report) {
  metrics::MetricSet result;
  // A network without a registry has no problem, and a node that is catching up does not know.
  const bool wrong =
      report.reason != Reason::none && report.reason != Reason::catching_up && report.snapshot->status != Status::unset;
  result.families.push_back(metrics::MetricFamily::make_scalar("registry_own_mismatch", "gauge", wrong ? 1 : 0));
  if (report.snapshot->status == Status::ok) {
    result.families.push_back(metrics::MetricFamily::make_scalar("registry_contract_balance", "gauge",
                                                                 static_cast<double>(report.snapshot->balance)));
  }
  return result;
}

}  // namespace tos::validator
