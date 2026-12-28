#pragma once

#include <optional>
#include <vector>

#include "adnl/quic-endpoints.h"
#include "td/utils/Status.h"
#include "td/utils/Time.h"
#include "td/utils/port/IPAddress.h"

namespace tos::quic {

// Message of the error a dial is refused with when nobody states an address of the peer and searching
// for one is not allowed.
inline constexpr char kNoConfiguredEndpoint[] = "no configured endpoint";

// The stated addresses of a peer, in the order to dial them.
struct DialPlan {
  // Addresses a source has changed since the last dial. Each is tried once before anything else.
  std::vector<td::IPAddress> changed;
  // Registry, custom, and the address one of them replaced not long ago.
  std::vector<td::IPAddress> listed;

  bool lists(const td::IPAddress &address) const {
    for (const auto &known : listed) {
      if (known == address) {
        return true;
      }
    }
    return false;
  }
};

// What a path remembers from one dial to the next, so that an address that works is not dialled after
// one that does not, whoever states it.
struct DialMemory {
  std::optional<td::IPAddress> last_success;
  // Whether the search gave that address. No source states it then, but it is still a known one.
  bool last_success_was_searched = false;
  // An address only a new DHT query gave, once it has worked, and the address the search gave without
  // that query. The old one is dead, but it is what static nodes or the node cache keep answering.
  std::optional<td::IPAddress> found;
  std::optional<td::IPAddress> found_instead_of;
  td::uint64 seen_registry_version = 0;
  td::uint64 seen_custom_version = 0;
  td::Timestamp used_at;

  DialPlan plan(const adnl::QuicEndpoints &known) {
    DialPlan result;
    auto add = [&](const std::optional<adnl::QuicEndpointEntry> &entry, td::uint64 &seen_version) {
      if (!entry) {
        return;
      }
      if (entry->current.version != seen_version) {
        seen_version = entry->current.version;
        result.changed.push_back(entry->current.address);
      }
      result.listed.push_back(entry->current.address);
    };
    add(known.registry, seen_registry_version);
    add(known.custom, seen_custom_version);
    if (auto previous = known.previous()) {
      result.listed.push_back(previous->address);
    }
    return result;
  }

  // What the search gives: the address that worked instead of `known`, else `known`.
  td::Result<td::IPAddress> searched_address(td::Result<td::IPAddress> known) {
    if (!found) {
      return known;
    }
    if (known.is_error() || known.ok() == *found_instead_of) {
      return *found;
    }
    // The search knows something newer.
    forget_found();
    return known;
  }

  void on_failure(const td::IPAddress &address) {
    if (found == address) {
      forget_found();
    }
  }

 private:
  void forget_found() {
    found.reset();
    found_instead_of.reset();
  }
};

}  // namespace tos::quic
