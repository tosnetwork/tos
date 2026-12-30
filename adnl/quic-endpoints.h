/*
    This file is part of TOS Blockchain Library.

    TOS Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TOS Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TOS Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include <map>
#include <optional>

#include "common/numbered-setting.h"
#include "td/utils/Time.h"
#include "td/utils/port/IPAddress.h"

#include "adnl-node-id.hpp"

namespace tos {

namespace adnl {

// Whether an address, as IPAddress::get_ipv4 returns it, can be the one of a single host: not
// unspecified, multicast or broadcast.
bool is_single_host_ipv4(td::uint32 ipv4);

// Who states where a peer listens for QUIC.
enum class QuicEndpointSource {
  registry,  // the on-chain registry of the validators and their relays
  custom,    // the configuration of a custom network
};

struct QuicEndpoint {
  td::IPAddress address;
  // Rises whenever the address or the port of an entry changes. No two addresses ever share a version.
  td::uint64 version = 0;
};

// What one source says about one peer.
struct QuicEndpointEntry {
  QuicEndpoint current;
  // The address `current` replaced, for as long as the peer may not have moved yet.
  std::optional<QuicEndpoint> previous;
  td::Timestamp previous_until;

  // `previous`, unless its time is over.
  std::optional<QuicEndpoint> live_previous() const {
    return previous_until.is_in_past() ? std::nullopt : previous;
  }
};

// Everything known about where one peer listens, apart from what a search finds.
struct QuicEndpoints {
  std::optional<QuicEndpointEntry> registry;
  std::optional<QuicEndpointEntry> custom;
  // Whether static nodes, addresses learnt from the peer and the DHT may be used too.
  bool search_allowed = true;

  // The replaced address that is still worth a dial. Of two, the one replaced last.
  std::optional<QuicEndpoint> previous() const;

  // The entry that says where the peer is: the registry's, or the custom one if the registry has none.
  const QuicEndpointEntry *authoritative() const;
  // The version of that entry if `address` is the one it states now. 0 for any other address, which
  // proves nothing about the entry.
  td::uint64 version_of(const td::IPAddress &address) const;
  // The same for where a peer dials from. Its port says nothing, so only the IP address counts. The
  // address before stands for its own version while it lives.
  td::uint64 version_of_source(const td::IPAddress &address) const;
};

using QuicEndpointMap = std::map<AdnlNodeIdShort, QuicEndpoints>;

// The stated QUIC addresses of peers. Each source replaces its whole table at once, and each has its
// own generations, see NumberedSetting. An address here tells where to dial, never who belongs to a
// network.
class QuicEndpointTable {
 public:
  // Three validator sets of 21 with 16 relays, and a generous number of custom peers. A larger table is
  // refused.
  static constexpr size_t MAX_REGISTRY_ENTRIES = 79;
  static constexpr size_t MAX_CUSTOM_ENTRIES = 1024;
  // A peer registers a new address before it moves there.
  static constexpr double PREVIOUS_ADDRESS_LIFETIME = 600.0;

  using Addresses = std::map<AdnlNodeIdShort, td::IPAddress>;

  // An error leaves the table as it was.
  td::Status set(QuicEndpointSource source, td::uint64 generation, Addresses all);

  QuicEndpoints get(AdnlNodeIdShort peer) const;
  QuicEndpointMap get_all() const;
  // Rises whenever an entry is added, changed or removed.
  td::uint64 revision() const {
    return revision_;
  }

 private:
  struct Source {
    NumberedSetting<Addresses> stated;
    std::map<AdnlNodeIdShort, QuicEndpointEntry> entries;

    std::optional<QuicEndpointEntry> get(AdnlNodeIdShort peer) const;
  };
  Source registry_;
  Source custom_;
  // One counter for both sources and all peers, so an entry that comes back later, or one that takes
  // over from the other source, never reuses a version.
  td::uint64 last_version_ = 0;
  td::uint64 revision_ = 0;
};

}  // namespace adnl

}  // namespace tos
