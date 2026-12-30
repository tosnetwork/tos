/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#include <algorithm>
#include <limits>

#include "adnl/quic-endpoints.h"
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "crypto/pq/pq-launch-limits.h"
#include "td/utils/crypto.h"
#include "validator/registry-snapshot.h"
#include "vm/dict.h"
#include "vm/excno.hpp"

namespace tos::validator {

namespace {

constexpr int kSetParams[kRegistrySets] = {32, 34, 36};
constexpr int kDataTag = 2;
constexpr int kValidatorsTag = 0x11;
constexpr int kValidatorsExtTag = 0x12;

// registry_data#02 salt:uint32 count:uint16 rows:(HashmapE 256 RegistryRow)
//   relays:(HashmapE 256 RelayRow), before any registration.
td::Ref<vm::Cell> empty_registry_data(td::uint32 salt) {
  vm::CellBuilder cb;
  cb.store_long(kDataTag, 8).store_long(salt, 32).store_long(0, 16).store_long(0, 2);
  return cb.finalize();
}

void store_depth(td::MutableSlice to, td::uint32 depth) {
  to[0] = static_cast<char>(depth >> 8);
  to[1] = static_cast<char>(depth & 0xff);
}

// The size of a validator set, from its header alone.
td::Result<td::uint32> member_count(const td::Ref<vm::Cell> &set) {
  auto cs = vm::load_cell_slice(set);
  unsigned long long tag = 0, total = 0;
  if (!(cs.fetch_ulong_bool(8, tag) && (tag == kValidatorsTag || tag == kValidatorsExtTag) && cs.advance(32 + 32) &&
        cs.fetch_ulong_bool(16, total))) {
    return td::Status::Error("validator set has no valid header");
  }
  return static_cast<td::uint32>(total);
}

// The ^Account of a contract, null when the state has none.
td::Ref<vm::Cell> account_cell(vm::AugmentedDictionary &accounts, const StdSmcAddress &address) {
  auto value = accounts.lookup(address);
  return value.is_null() ? td::Ref<vm::Cell>{} : value->prefetch_ref();
}

struct Contract {
  RegistryTable::Status status = RegistryTable::Status::not_active;
  td::uint64 balance = 0;
  std::unique_ptr<vm::Dictionary> rows, relays;
};

// `account` is what account_cell() returned.
td::Result<Contract> read_contract(const td::Ref<vm::Cell> &account, const RegistryDeployment &deployment) {
  Contract result;
  if (account.is_null() ||
      block::gen::t_Account.get_tag(vm::load_cell_slice(account)) == block::gen::Account::account_none) {
    return std::move(result);
  }
  block::gen::Account::Record_account acc;
  block::gen::AccountStorage::Record storage;
  block::CurrencyCollection balance;
  if (!(tlb::unpack_cell(account, acc) && tlb::csr_unpack(acc.storage, storage) &&
        balance.unpack(std::move(storage.balance)))) {
    return td::Status::Error("the account of the registry is invalid");
  }
  result.balance = balance.tomis->unsigned_fits_bits(63) ? static_cast<td::uint64>(balance.tomis->to_long())
                                                         : std::numeric_limits<td::int64>::max();
  if (block::gen::t_AccountState.get_tag(*storage.state) != block::gen::AccountState::account_active) {
    return std::move(result);
  }
  block::gen::AccountState::Record_account_active active;
  block::gen::StateInit::Record init;
  if (!(tlb::csr_unpack(std::move(storage.state), active) && tlb::csr_unpack(std::move(active.x), init))) {
    return td::Status::Error("the state of the registry is invalid");
  }
  auto code = init.code->prefetch_ref(), data = init.data->prefetch_ref();
  if (code.is_null() || data.is_null()) {
    return td::Status::Error("the registry has no code or no data");
  }
  if (td::Bits256{code->get_hash().bits()} != deployment.code_hash) {
    return td::Status::Error("the registry has another code");
  }
  auto cs = vm::load_cell_slice(std::move(data));
  unsigned long long tag = 0, salt = 0, count = 0;
  td::Ref<vm::Cell> rows, relays;
  if (!(cs.fetch_ulong_bool(8, tag) && tag == kDataTag && cs.fetch_ulong_bool(32, salt) && salt == deployment.salt &&
        cs.fetch_ulong_bool(16, count) && cs.fetch_maybe_ref(rows) && cs.fetch_maybe_ref(relays) && cs.empty_ext())) {
    return td::Status::Error("the data of the registry is invalid");
  }
  result.rows = std::make_unique<vm::Dictionary>(std::move(rows), 256);
  result.relays = std::make_unique<vm::Dictionary>(std::move(relays), 256);
  result.status = RegistryTable::Status::ok;
  return std::move(result);
}

// What a row says about its address; `endpoint` is set for a bad address too, if there is one at all.
RegistryRow::State read_address(unsigned long long ipv4, unsigned long long port, bool allow_private,
                                std::optional<td::IPAddress> &endpoint) {
  if (ipv4 == 0 && port == 0) {
    return RegistryRow::State::no_address;
  }
  td::IPAddress address;
  // Refuses port 0.
  if (address.init_ipv4_port(td::IPAddress::ipv4_to_str(static_cast<td::uint32>(ipv4)), static_cast<int>(port))
          .is_error()) {
    return RegistryRow::State::bad_address;
  }
  endpoint = address;
  return is_dialable(address, allow_private) ? RegistryRow::State::ok : RegistryRow::State::bad_address;
}

// registry_row$_ ipv4:uint32 port:uint16 operator:bits256
td::Status read_row(vm::Dictionary &rows, bool allow_private, RegistryRow &row) {
  auto value = rows.lookup(row.validator_id.value);
  if (value.is_null()) {
    return td::Status::OK();
  }
  unsigned long long ipv4 = 0, port = 0;
  auto &cs = value.write();
  if (!(cs.fetch_ulong_bool(32, ipv4) && cs.fetch_ulong_bool(16, port) && cs.fetch_bits_to(row.operator_id) &&
        cs.empty_ext())) {
    return td::Status::Error("a row of the registry is invalid");
  }
  row.state = read_address(ipv4, port, allow_private, row.endpoint);
  return td::Status::OK();
}

// relay_row$_ ipv4:uint32 port:uint16 operator:bits256 changed_at:uint32, by ADNL id. Operator zero
// means that the relay was removed.
td::Status read_relays(vm::Dictionary &rows, bool allow_private, std::vector<RegistryRelay> &relays) {
  std::size_t count = 0;
  bool valid = rows.check_for_each([&](td::Ref<vm::CellSlice> value, td::ConstBitPtr key, int) {
    unsigned long long ipv4 = 0, port = 0;
    td::Bits256 operator_id;
    auto &cs = value.write();
    if (!(++count <= kMaxRelayRows && cs.fetch_ulong_bool(32, ipv4) && cs.fetch_ulong_bool(16, port) &&
          cs.fetch_bits_to(operator_id) && cs.advance(32) && cs.empty_ext())) {
      return false;
    }
    if (!operator_id.is_zero()) {
      auto &relay = relays.emplace_back();
      relay.adnl_id = adnl::AdnlNodeIdShort{td::Bits256{key}};
      relay.state = read_address(ipv4, port, allow_private, relay.endpoint);
    }
    return relays.size() <= kMaxRelays;
  });
  return valid ? td::Status::OK() : td::Status::Error("the relays of the registry are invalid");
}

td::Bits256 hash_of(const td::Ref<vm::Cell> &cell) {
  return cell.is_null() ? td::Bits256::zero() : td::Bits256{cell->get_hash().bits()};
}

}  // namespace

bool is_dialable(const td::IPAddress &address, bool allow_private) {
  return allow_private ? adnl::is_single_host_ipv4(address.get_ipv4()) : !address.is_reserved();
}

StdSmcAddress RegistryDeployment::address() const {
  auto data = empty_registry_data(salt);
  // The representation of state_init$_ with code and data only: two references, 5 bits 00110.
  unsigned char buffer[3 + 2 * 2 + 2 * 32] = {2, 1, 0x34};
  td::MutableSlice to(buffer, sizeof(buffer));
  store_depth(to.substr(3, 2), code_depth);
  store_depth(to.substr(5, 2), data->get_depth());
  to.substr(7, 32).copy_from(code_hash.as_slice());
  to.substr(39, 32).copy_from(data->get_hash().as_slice());
  StdSmcAddress result;
  td::sha256(to, result.as_slice());
  return result;
}

const std::vector<RegistryDeployment> &known_registries() {
  // crypto/smartcont/validator-registry-vectors.json holds the same hash and depth, taken from the
  // compiled contract.
  static const std::vector<RegistryDeployment> result = [] {
    RegistryDeployment first;
    CHECK(first.code_hash.from_hex("333968807e12ed8cd79cb03d4b900133aa6d45c254e6e040805d5da4d00fd9f7") == 256);
    first.code_depth = 11;
    first.salt = 0;
    return std::vector<RegistryDeployment>{first};
  }();
  return result;
}

const RegistryRow *RegistryTable::find(ValidatorId validator_id) const {
  auto it = std::lower_bound(rows.begin(), rows.end(), validator_id,
                             [](const RegistryRow &row, const ValidatorId &id) { return row.validator_id < id; });
  return it != rows.end() && it->validator_id == validator_id ? &*it : nullptr;
}

std::map<adnl::AdnlNodeIdShort, td::IPAddress> RegistrySnapshot::addresses() const {
  std::map<adnl::AdnlNodeIdShort, td::IPAddress> result;
  for (auto set : {RegistrySet::current, RegistrySet::next, RegistrySet::previous}) {
    for (const auto &row : rows) {
      const auto &seat = row.seats[static_cast<std::size_t>(set)];
      if (row.state == RegistryRow::State::ok && row.endpoint && seat) {
        result.emplace(seat->adnl_id, *row.endpoint);
      }
    }
  }
  for (const auto &relay : relays) {
    if (relay.state == RegistryRow::State::ok && relay.endpoint) {
      result.emplace(relay.adnl_id, *relay.endpoint);
    }
  }
  return result;
}

std::set<adnl::AdnlNodeIdShort> certificate_targets(std::set<adnl::AdnlNodeIdShort> configured,
                                                    const RegistrySnapshot &snapshot) {
  if (!snapshot.dial_only) {
    for (const auto &relay : snapshot.relays) {
      configured.insert(relay.adnl_id);
    }
  }
  return configured;
}

const char *registry_status_name(RegistryTable::Status status) {
  switch (status) {
    case RegistryTable::Status::unset:
      return "unset";
    case RegistryTable::Status::wrong_contract:
      return "wrong_contract";
    case RegistryTable::Status::not_active:
      return "not_active";
    case RegistryTable::Status::unreadable:
      return "unreadable";
    case RegistryTable::Status::too_many_members:
      return "too_many_members";
    case RegistryTable::Status::ok:
      return "ok";
  }
  return "unknown";
}

// What one state gives to decode().
struct RegistryReader::Source {
  std::array<td::Ref<vm::Cell>, kRegistrySets> sets;
  bool alternate_set = false;
  // An error when parameter 46 cannot be decoded; empty when it is absent or zero.
  td::Result<td::optional<StdSmcAddress>> contract;
  // The deployment that parameter 46 names, null when this version knows none.
  const RegistryDeployment *deployment = nullptr;
  td::Ref<vm::Cell> account;
};

RegistryTable RegistryReader::decode(const Source &source) const {
  RegistryTable table;
  table.alternate_set = source.alternate_set;
  if (source.contract.is_ok()) {
    table.registry_address = source.contract.ok();
  }
  // Before anything is allocated for the members.
  for (const auto &set : source.sets) {
    if (set.is_null()) {
      continue;
    }
    auto count = member_count(set);
    if (count.is_error()) {
      return table;
    }
    if (count.ok() > pq::launch_limits::max_total_validators) {
      table.status = RegistryTable::Status::too_many_members;
      return table;
    }
  }
  std::map<ValidatorId, RegistryRow> members;
  for (std::size_t i = 0; i < kRegistrySets; i++) {
    if (source.sets[i].is_null()) {
      continue;
    }
    auto unpacked = block::Config::unpack_validator_set(source.sets[i], true);
    if (unpacked.is_error()) {
      return table;
    }
    auto set = unpacked.move_as_ok();
    table.totals[i].members = static_cast<td::uint32>(set->list.size());
    for (const auto &member : set->list) {
      auto &row = members[member.validator_id];
      row.validator_id = member.validator_id;
      // A descriptor without a transport identity is reached by the identity of its key.
      row.seats[i] = RegistrySeat{
          adnl::AdnlNodeIdShort{member.adnl_addr.is_zero() ? member.validator_id.value : member.adnl_addr}};
    }
  }

  std::unique_ptr<vm::Dictionary> rows;
  if (source.contract.is_error()) {
    table.status = RegistryTable::Status::unreadable;
  } else if (!source.contract.ok()) {
    table.status = RegistryTable::Status::unset;
  } else if (source.deployment == nullptr) {
    table.status = RegistryTable::Status::wrong_contract;
  } else {
    auto contract = read_contract(source.account, *source.deployment);
    if (contract.is_error()) {
      table.status = RegistryTable::Status::unreadable;
    } else {
      table.status = contract.ok().status;
      table.balance = contract.ok().balance;
      rows = std::move(contract.ok_ref().rows);
      if (contract.ok().relays && read_relays(*contract.ok().relays, options_.allow_private, table.relays).is_error()) {
        table.status = RegistryTable::Status::unreadable;
      }
    }
  }

  table.rows.reserve(members.size());
  for (auto &[_, row] : members) {
    auto read = row;
    if (rows && table.status == RegistryTable::Status::ok) {
      if (read_row(*rows, options_.allow_private, read).is_error()) {
        table.status = RegistryTable::Status::unreadable;
      }
    }
    table.rows.push_back(std::move(read));
  }
  if (table.status != RegistryTable::Status::ok) {
    // One unreadable row makes the others doubtful too.
    for (auto &row : table.rows) {
      row.state = RegistryRow::State::missing;
      row.operator_id.set_zero();
      row.endpoint.reset();
    }
    table.relays.clear();
  }
  return table;
}

void RegistryReader::refresh(const block::Config &config, vm::AugmentedDictionary &accounts) {
  Source source;
  for (std::size_t i = 0; i < kRegistrySets; i++) {
    source.sets[i] = config.get_config_param(kSetParams[i]);
  }
  auto alternate_current = config.get_config_param(35), alternate_next = config.get_config_param(37);
  source.alternate_set = alternate_current.not_null() || alternate_next.not_null();
  auto param = config.get_config_param(46);
  source.contract = config.get_validator_registry_address();
  if (source.contract.is_ok()) {
    named_ = source.contract.ok();
  }
  if (source.contract.is_ok() && source.contract.ok()) {
    for (const auto &deployment : options_.deployments) {
      if (deployment.address() == source.contract.ok().value()) {
        source.deployment = &deployment;
        source.account = account_cell(accounts, source.contract.ok().value());
        break;
      }
    }
  }
  Inputs inputs{hash_of(source.sets[0]), hash_of(source.sets[1]), hash_of(alternate_current), hash_of(source.sets[2]),
                hash_of(alternate_next), hash_of(param),          hash_of(source.account)};
  if (inputs_ && *inputs_ == inputs) {
    return;
  }
  decoded_++;
  table_ = decode(source);
  // Not reached when a cell is missing: that is an exception, and read() forgets the inputs. Data
  // that is complete but malformed stays so.
  inputs_ = inputs;
}

RegistrySnapshot RegistryReader::publish(const BlockIdExt &block, UnixTime time, bool dial_only) const {
  RegistrySnapshot snapshot;
  static_cast<RegistryTable &>(snapshot) = table_;
  snapshot.mc_block = block;
  snapshot.mc_time = time;
  snapshot.dial_only = dial_only;
  return snapshot;
}

RegistrySnapshot RegistryReader::read(const block::Config &config, vm::AugmentedDictionary &accounts,
                                      const BlockIdExt &block, UnixTime time, bool dial_only) {
  auto unreadable = [&] {
    inputs_.reset();
    table_ = RegistryTable{};
    table_.registry_address = named_;
  };
  named_ = {};
  try {
    refresh(config, accounts);
  } catch (vm::VmError &) {
    unreadable();
  } catch (vm::VmVirtError &) {
    unreadable();
  }
  return publish(block, time, dial_only);
}

RegistrySnapshot RegistryReader::read(td::Ref<vm::Cell> state_root, const BlockIdExt &block, UnixTime time,
                                      bool dial_only) {
  try {
    block::gen::ShardStateUnsplit::Record state;
    td::Result<std::unique_ptr<block::Config>> config;
    if (state_root.not_null() && tlb::unpack_cell(state_root, state)) {
      config = block::Config::extract_from_state(std::move(state_root));
    }
    if (config.is_ok()) {
      vm::AugmentedDictionary accounts{vm::load_cell_slice_ref(std::move(state.accounts)), 256,
                                       block::tlb::aug_ShardAccounts};
      return read(*config.ok(), accounts, block, time, dial_only);
    }
  } catch (vm::VmError &) {
    LOG(DEBUG) << "registry: the masterchain state " << block.to_str() << " cannot be decoded";
  } catch (vm::VmVirtError &) {
    LOG(DEBUG) << "registry: the masterchain state " << block.to_str() << " is incomplete";
  }
  inputs_.reset();
  table_ = RegistryTable{};
  return publish(block, time, dial_only);
}

}  // namespace tos::validator
