/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <array>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

#include "adnl/adnl-node-id.hpp"
#include "block/mc-config.h"
#include "td/utils/Slice.h"
#include "td/utils/optional.h"
#include "td/utils/port/IPAddress.h"
#include "tos/tos-types.h"

namespace tos::validator {

// The validator registry (doc/validator-registry.md) as one masterchain state shows it: which members
// of the validator sets have registered an address, which relays the validators have approved, and
// where all of them say they can be reached. A registered address is only a claim: nothing here says
// that anybody answers there.

// Where a registry may be. The address follows from the code and from an empty table with this salt,
// so a contract that was deployed with rows already in it is at another address.
struct RegistryDeployment {
  td::Bits256 code_hash;
  td::uint16 code_depth;
  td::uint32 salt;

  StdSmcAddress address() const;
};

// The registries this version accepts. A later deployment of the contract adds an entry with a new
// salt; a salt is never used again, because the old rows still name operators that were revoked.
const std::vector<RegistryDeployment> &known_registries();

// The three validator sets a registered address matters for, in the order of the parameters 32, 34, 36.
enum class RegistrySet : std::size_t { previous = 0, current = 1, next = 2 };
inline constexpr std::size_t kRegistrySets = 3;

struct RegistrySeat {
  adnl::AdnlNodeIdShort adnl_id;
};

struct RegistryRow {
  enum class State {
    missing,      // no row
    no_address,   // a row that names an operator only
    bad_address,  // an address nobody can dial
    ok
  };
  ValidatorId validator_id;
  State state = State::missing;
  // Zero without a row.
  td::Bits256 operator_id = td::Bits256::zero();
  // What the row says, also when it is a bad address.
  std::optional<td::IPAddress> endpoint;
  std::array<std::optional<RegistrySeat>, kRegistrySets> seats;
};

// The contract accepts no more. Removed relays stay as rows for a while.
inline constexpr std::size_t kMaxRelays = 16;
inline constexpr std::size_t kMaxRelayRows = 32;

struct RegistryRelay {
  adnl::AdnlNodeIdShort adnl_id;
  // Never `missing`.
  RegistryRow::State state = RegistryRow::State::no_address;
  std::optional<td::IPAddress> endpoint;
};

struct RegistryTotals {
  td::uint32 members = 0;
};

// What the chain says. It stays the same while the parameters it is read from and the account of the
// contract do.
struct RegistryTable {
  enum class Status {
    unset,             // parameter 46 is absent or zero
    wrong_contract,    // parameter 46 names a contract this version does not know; it is not read
    not_active,        // the contract does not exist or is frozen
    unreadable,        // the state cannot be decoded
    too_many_members,  // a set is larger than the registry supports
    ok
  };
  Status status = Status::unreadable;
  // Parameter 35 or 37 is present: the validator set in use may not be one of the three above.
  bool alternate_set = false;
  // What parameter 46 names, whatever the status; empty when it is absent, zero or invalid. A caller
  // compares it with the newest state: once the parameter has changed, this table is no longer valid.
  td::optional<StdSmcAddress> registry_address;
  // In base units; saturated.
  td::uint64 balance = 0;
  // Every member of the three sets, by validator_id, registered or not.
  std::vector<RegistryRow> rows;
  // By identity, without the removed ones.
  std::vector<RegistryRelay> relays;
  std::array<RegistryTotals, kRegistrySets> totals;

  const RegistryTotals &totals_of(RegistrySet set) const {
    return totals[static_cast<std::size_t>(set)];
  }
  const RegistryRow *find(ValidatorId validator_id) const;
};

struct RegistrySnapshot : RegistryTable {
  BlockIdExt mc_block;
  UnixTime mc_time = 0;
  // The node has not caught up with the chain, so the addresses may be old.
  bool dial_only = true;

  // The one condition for relying on the registry instead of the public network. `block` is the
  // masterchain state the caller works with. In every other case the rows are good for dialing only.
  bool usable_for(const BlockIdExt &block) const {
    return status == Status::ok && !alternate_set && !dial_only && mc_block == block;
  }

  // Where to dial each transport identity. An identity that different validators use in different sets
  // goes to the holder in the current set, then the next, then the previous, and last to a relay.
  std::map<adnl::AdnlNodeIdShort, td::IPAddress> addresses() const;
};

// For whom a validator signs certificates to publish in the public overlays: for `configured`, and for the relays
// of the registry. A certificate is good for an hour with every other node, and an old state may still list a
// relay that was removed since, so a node that is catching up signs for none of them. Parameters 35 and 37
// make no difference: they replace validators, while the list is that of the newest state all the same.
std::set<adnl::AdnlNodeIdShort> certificate_targets(std::set<adnl::AdnlNodeIdShort> configured,
                                                    const RegistrySnapshot &snapshot);

const char *registry_status_name(RegistryTable::Status status);

// Whether others can dial an IPv4 address. With `allow_private` that is every address of a single
// host, which is also what the transport takes when it is limited to the registered addresses.
bool is_dialable(const td::IPAddress &address, bool allow_private);

struct RegistryReadOptions {
  std::vector<RegistryDeployment> deployments = known_registries();
  // Accept private and other reserved addresses of a single host: a local network has no others.
  bool allow_private = false;
};

// Reads the snapshots of consecutive masterchain states. Decoding is skipped while nothing it reads
// has changed. Nothing in a state can make it throw or abort: what cannot be read is `unreadable`.
class RegistryReader {
 public:
  explicit RegistryReader(RegistryReadOptions options) : options_(std::move(options)) {
  }

  // `state_root` is the root cell of the masterchain state of `block`.
  RegistrySnapshot read(td::Ref<vm::Cell> state_root, const BlockIdExt &block, UnixTime time, bool dial_only);
  // The same from the parts of the state.
  RegistrySnapshot read(const block::Config &config, vm::AugmentedDictionary &accounts, const BlockIdExt &block,
                        UnixTime time, bool dial_only);

  // How many times a state was decoded in full.
  td::uint64 decoded() const {
    return decoded_;
  }

 private:
  // The hashes of the parameters 32, 34, 35, 36, 37 and 46, and of the whole account, which also
  // covers its balance and whether it is frozen. Zero for what is absent.
  using Inputs = std::array<td::Bits256, 7>;

  struct Source;

  void refresh(const block::Config &config, vm::AugmentedDictionary &accounts);
  RegistryTable decode(const Source &source) const;
  RegistrySnapshot publish(const BlockIdExt &block, UnixTime time, bool dial_only) const;

  const RegistryReadOptions options_;
  std::optional<Inputs> inputs_;
  // The value of parameter 46 in the state being read, kept when the rest of it cannot be read.
  td::optional<StdSmcAddress> named_;
  RegistryTable table_;
  td::uint64 decoded_ = 0;
};

}  // namespace tos::validator
