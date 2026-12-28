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
#include "quic-endpoints.h"

namespace tos {

namespace adnl {

std::optional<QuicEndpoint> QuicEndpoints::previous() const {
  const QuicEndpointEntry *latest = nullptr;
  for (const auto *entry : {&registry, &custom}) {
    if (entry->has_value() && (*entry)->live_previous() &&
        (latest == nullptr || latest->previous_until < (*entry)->previous_until)) {
      latest = &**entry;
    }
  }
  return latest == nullptr ? std::nullopt : latest->previous;
}

const QuicEndpointEntry *QuicEndpoints::authoritative() const {
  if (registry) {
    return &*registry;
  }
  return custom ? &*custom : nullptr;
}

namespace {

template <class Same>
td::uint64 version_where(const QuicEndpointEntry *entry, Same &&same) {
  if (entry == nullptr) {
    return 0;
  }
  if (same(entry->current.address)) {
    return entry->current.version;
  }
  auto previous = entry->live_previous();
  return previous && same(previous->address) ? previous->version : 0;
}

}  // namespace

td::uint64 QuicEndpoints::version_of(const td::IPAddress &address) const {
  return version_where(authoritative(), [&](const td::IPAddress &known) { return known == address; });
}

td::uint64 QuicEndpoints::version_of_source(const td::IPAddress &address) const {
  if (!address.is_ipv4()) {
    return 0;
  }
  return version_where(authoritative(),
                       [&](const td::IPAddress &known) { return known.get_ipv4() == address.get_ipv4(); });
}

td::Status QuicEndpointTable::set(QuicEndpointSource source_id, td::uint64 generation, Addresses all) {
  bool is_registry = source_id == QuicEndpointSource::registry;
  if (all.size() > (is_registry ? MAX_REGISTRY_ENTRIES : MAX_CUSTOM_ENTRIES)) {
    return td::Status::Error(ErrorCode::error, PSLICE() << "too many QUIC endpoints: " << all.size());
  }
  for (const auto &[peer, address] : all) {
    if (!address.is_ipv4() || address.get_port() == 0) {
      return td::Status::Error(ErrorCode::error, PSLICE() << "no usable QUIC endpoint for " << peer);
    }
  }
  auto &source = is_registry ? registry_ : custom_;
  TRY_RESULT(is_new, source.stated.request(generation, std::move(all)));
  if (!is_new) {
    return td::Status::OK();
  }
  const auto &stated = source.stated.value();
  if (std::erase_if(source.entries, [&](const auto &entry) { return !stated.contains(entry.first); }) > 0) {
    revision_++;
  }
  for (const auto &[peer, address] : stated) {
    auto [it, inserted] = source.entries.try_emplace(peer);
    auto &entry = it->second;
    if (!inserted) {
      if (entry.current.address == address) {
        continue;
      }
      entry.previous = entry.current;
      entry.previous_until = td::Timestamp::in(PREVIOUS_ADDRESS_LIFETIME);
    }
    entry.current = QuicEndpoint{.address = address, .version = ++last_version_};
    revision_++;
  }
  return td::Status::OK();
}

std::optional<QuicEndpointEntry> QuicEndpointTable::Source::get(AdnlNodeIdShort peer) const {
  auto it = entries.find(peer);
  return it == entries.end() ? std::nullopt : std::optional(it->second);
}

QuicEndpoints QuicEndpointTable::get(AdnlNodeIdShort peer) const {
  return QuicEndpoints{.registry = registry_.get(peer), .custom = custom_.get(peer)};
}

QuicEndpointMap QuicEndpointTable::get_all() const {
  QuicEndpointMap result;
  for (const auto *source : {&registry_, &custom_}) {
    for (const auto &[peer, _] : source->entries) {
      if (!result.contains(peer)) {
        result.emplace(peer, get(peer));
      }
    }
  }
  return result;
}

}  // namespace adnl

}  // namespace tos
