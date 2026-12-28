#pragma once

#include <vector>

#include "adnl/quic-endpoints.h"
#include "td/utils/port/IPAddress.h"

namespace tos::quic {

// Message of the error a dial is refused with when nobody states an address of the peer and searching
// for one is not allowed.
inline constexpr char kNoConfiguredEndpoint[] = "no configured endpoint";

// The stated addresses of a peer, in the order to dial them: one that replaced another in the last ten
// minutes, the registry's, the custom one, and the one replaced last.
inline std::vector<td::IPAddress> stated_addresses(const adnl::QuicEndpoints &known) {
  std::vector<td::IPAddress> result;
  for (bool changed : {true, false}) {
    for (const auto *entry : {&known.registry, &known.custom}) {
      if (entry->has_value() && (*entry)->live_previous().has_value() == changed) {
        result.push_back((*entry)->current.address);
      }
    }
  }
  if (auto previous = known.previous()) {
    result.push_back(previous->address);
  }
  return result;
}

}  // namespace tos::quic
