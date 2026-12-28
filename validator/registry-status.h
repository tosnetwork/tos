/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "auto/tl/tos_api.h"
#include "metrics/metrics-types.h"
#include "validator/registry-snapshot.h"

namespace tos::validator {

// What this node knows about itself, from its configuration.
struct RegistryLocal {
  // The staking account the node is bound to; empty on a node that does not validate.
  std::optional<ValidatorId> validator_id;
  // For each configured transport identity, the addresses other nodes dial it at over QUIC.
  std::map<adnl::AdnlNodeIdShort, std::vector<td::IPAddress>> quic_addresses;

  bool operator==(const RegistryLocal &other) const {
    return validator_id == other.validator_id && quic_addresses == other.quic_addresses;
  }
};

// The registry as this node sees it, together with what is wrong with its own row.
struct RegistryReport {
  enum class Reason {
    none,              // registered as configured, or not a member of the current or the next set
    catching_up,       // the state is an old one, so the row is shown and not judged
    table,             // the registry itself is not usable; the status says why
    ambiguous_config,  // the node does not advertise exactly one public QUIC address
    no_row,            // the owner has not named an operator
    no_address,        // the operator has not set an address
    mismatch           // another address is registered
  };
  std::shared_ptr<const RegistrySnapshot> snapshot;
  // Of the node's own staking account; empty while it is not in any set.
  std::optional<RegistryRow> row;
  // The one address the node advertises, when there is exactly one.
  std::optional<td::IPAddress> configured;
  std::optional<ValidatorId> validator_id;
  Reason reason = Reason::none;
};

RegistryReport make_registry_report(std::shared_ptr<const RegistrySnapshot> snapshot, const RegistryLocal &local,
                                    bool allow_private);

// Empty for Reason::none, the table's status for Reason::table.
std::string registry_reason_name(const RegistryReport &report);

tl_object_ptr<tos_api::engine_validator_addressStatus> create_address_status(const RegistryReport &report);

metrics::MetricSet registry_metrics(const RegistryReport &report, td::Timestamp now);

// Decides what to log: a line when a problem starts and one when it ends, never one per block.
// Nothing is a problem while the network has no registry.
class RegistryAlarms {
 public:
  struct Line {
    bool alarm;
    std::string text;
  };
  // A registration takes a while after an election or a move, so the own row may be wrong this long.
  static constexpr double kOwnRowSeconds = 600.0;
  static constexpr td::uint64 kLowBalance = 25000000000;

  std::vector<Line> update(const RegistryReport &report, td::Timestamp now);

 private:
  std::optional<RegistryTable::Status> status_;
  RegistryReport::Reason pending_ = RegistryReport::Reason::none;
  td::Timestamp pending_since_;
  RegistryReport::Reason reported_ = RegistryReport::Reason::none;
  bool low_balance_ = false;
};

}  // namespace tos::validator
