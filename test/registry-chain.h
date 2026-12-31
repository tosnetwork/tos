/*
 * Copyright (c) 2026, TOS Blockchain Teams
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
#pragma once

#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "block/mc-config.h"
#include "crypto/pq/pq-bytes.h"
#include "crypto/pq/pq-consensus.h"
#include "td/utils/base64.h"
#include "td/utils/filesystem.h"
#include "validator/registry-snapshot.h"
#include "vm/boc.h"

// Masterchain states with a validator registry, as far as its reader looks at them. A test that uses this needs the
// generated code of the contract.
namespace tos::validator::registry_test {

inline constexpr td::uint32 kPublicIp = 0x08080808, kPrivateIp = 0x0a000001;
inline constexpr td::uint64 kCoin = 1000000000;

inline td::Bits256 id(unsigned n) {
  td::Bits256 result = td::Bits256::zero();
  result.data()[0] = static_cast<unsigned char>(n >> 8);
  result.data()[1] = static_cast<unsigned char>(n);
  result.data()[2] = 0x55;
  return result;
}

inline adnl::AdnlNodeIdShort adnl_id(unsigned n) {
  return adnl::AdnlNodeIdShort{id(n)};
}

inline std::string source_file(const std::string &path) {
  return (std::filesystem::path(__FILE__).parent_path().parent_path() / path).string();
}

struct Member {
  unsigned validator;
  unsigned adnl;
  td::uint64 weight = 1;
};

inline td::Ref<vm::Cell> set_header_and_list(td::uint64 total, td::uint64 weight, td::Ref<vm::Cell> list) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(0x12, 8) && cb.store_long_bool(1, 32) && cb.store_long_bool(1 << 30, 32) &&
        cb.store_long_bool(total, 16) && cb.store_long_bool(total, 16) && cb.store_long_bool(weight, 64) &&
        cb.store_maybe_ref(std::move(list)));
  return cb.finalize();
}

inline td::Ref<vm::Cell> validator_set(const std::vector<Member> &members) {
  constexpr auto suite = pq::PQAlgorithmId::mldsa65;
  vm::Dictionary list{16};
  td::uint64 weight = 0;
  for (unsigned i = 0; i < members.size(); i++) {
    std::string key(pq::mldsa65_public_key_bytes, 'v');
    key[0] = static_cast<char>(members[i].validator >> 8);
    key[1] = static_cast<char>(members[i].validator);
    auto key_id = pq::derive_key_id(suite, key);
    CHECK(key_id);
    vm::CellBuilder cb;
    CHECK(cb.store_long_bool(0xb3, 8) && cb.store_bits_bool(id(members[i].validator).cbits(), 256) &&
          cb.store_long_bool(static_cast<td::uint16>(suite), 16) &&
          cb.store_bytes_bool(reinterpret_cast<const char *>(key_id->data()), key_id->size()) &&
          cb.store_ref_bool(pq::pack_pq_bytes(td::Slice(key), key.size()).move_as_ok()) &&
          cb.store_long_bool(members[i].weight, 64) && cb.store_bits_bool(id(members[i].adnl).cbits(), 256));
    CHECK(list.set_builder(td::BitArray<16>{i}, cb));
    weight += members[i].weight;
  }
  return set_header_and_list(members.size(), weight, list.get_root_cell());
}

inline td::Ref<vm::Cell> registry_param(const StdSmcAddress &address) {
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(1, 8) && cb.store_bits_bool(address.cbits(), 256));
  return cb.finalize();
}

struct TableRow {
  td::uint32 ip = 0;
  int port = 0;
  unsigned operator_id = 0;
};

inline td::Ref<vm::Cell> registry_data(const std::map<unsigned, TableRow> &rows, td::uint32 salt = 0,
                                       td::Ref<vm::Cell> relays = {}) {
  vm::Dictionary dict{256};
  for (const auto &[validator, row] : rows) {
    vm::CellBuilder cb;
    CHECK(cb.store_long_bool(row.ip, 32) && cb.store_long_bool(row.port, 16) &&
          cb.store_bits_bool(id(row.operator_id).cbits(), 256));
    CHECK(dict.set_builder(id(validator), cb));
  }
  vm::CellBuilder cb;
  CHECK(cb.store_long_bool(2, 8) && cb.store_long_bool(salt, 32) && cb.store_long_bool(rows.size(), 16) &&
        cb.store_maybe_ref(dict.get_root_cell()) && cb.store_maybe_ref(relays));
  return cb.finalize();
}

// By identity, 501 and on. An operator zero stands for a removed relay.
inline td::Ref<vm::Cell> relay_list(const std::map<unsigned, TableRow> &rows) {
  vm::Dictionary dict{256};
  for (const auto &[relay, row] : rows) {
    vm::CellBuilder cb;
    CHECK(cb.store_long_bool(row.ip, 32) && cb.store_long_bool(row.port, 16) &&
          cb.store_bits_bool((row.operator_id == 0 ? td::Bits256::zero() : id(row.operator_id)).cbits(), 256) &&
          cb.store_long_bool(1800000000, 32));
    CHECK(dict.set_builder(id(relay), cb));
  }
  return dict.get_root_cell();
}

inline td::Ref<vm::Cell> contract_code() {
  static const auto code = [] {
    std::map<std::string, std::string> codes;
    auto with_tvm_code = [&](std::string name, std::string base64) { codes[name] = std::move(base64); };
#include "smartcont/auto/validator-registry-code.cpp"
    return vm::std_boc_deserialize(td::base64_decode(codes.at("validator-registry")).move_as_ok()).move_as_ok();
  }();
  return code;
}

inline StdSmcAddress registry_address(td::uint32 salt = 0) {
  auto deployment = known_registries().at(0);
  deployment.salt = salt;
  return deployment.address();
}

// A masterchain state as far as the reader looks at it.
struct Chain {
  std::map<int, td::Ref<vm::Cell>> params;
  struct Account {
    enum class Kind { active, uninit, frozen } kind = Kind::active;
    td::Ref<vm::Cell> code, data;
    td::uint64 balance = 100 * kCoin;
  };
  std::map<td::Bits256, Account> contracts;
  unsigned seqno = 1;

  static Chain with(const std::vector<Member> &members, const std::map<unsigned, TableRow> &rows) {
    Chain chain;
    chain.params[34] = validator_set(members);
    chain.params[46] = registry_param(registry_address());
    chain.contracts[registry_address()] = Account{Account::Kind::active, contract_code(), registry_data(rows)};
    return chain;
  }

  Account &registry() {
    return contracts.at(registry_address());
  }

  BlockIdExt block() const {
    return BlockIdExt{BlockId{masterchainId, shardIdAll, seqno}, id(seqno), id(seqno)};
  }

  td::Ref<vm::Cell> config_root() const {
    static const auto base = [] {
      auto file = td::read_file(source_file("tosctl/src/executor/real_boc/default_config.boc")).move_as_ok();
      auto cs = vm::load_cell_slice(vm::std_boc_deserialize(std::move(file)).move_as_ok());
      return cs.prefetch_ref();
    }();
    vm::Dictionary dict{base, 32};
    for (int param : {32, 34, 35, 36, 37, 46}) {
      dict.lookup_delete(td::BitArray<32>{param});
    }
    for (const auto &[param, value] : params) {
      CHECK(dict.set_ref(td::BitArray<32>{param}, value));
    }
    return dict.get_root_cell();
  }

  std::unique_ptr<block::Config> config(int mode = 0) const {
    return block::Config::unpack_config(config_root(), td::Bits256::ones(), mode).move_as_ok();
  }

  vm::AugmentedDictionary accounts() const {
    vm::AugmentedDictionary result{256, block::tlb::aug_ShardAccounts};
    for (const auto &[address, contract] : contracts) {
      vm::CellBuilder account;
      CHECK(account.store_bool_bool(true));
      CHECK(block::tlb::t_MsgAddressInt.store_std_address(account, block::StdAddress{masterchainId, address}));
      // Zero storage statistics, last payment and transaction LT.
      account.store_zeroes(3 + 3 + 3 + 32 + 1 + 64);
      CHECK(block::CurrencyCollection{td::make_refint(contract.balance)}.store(account));
      switch (contract.kind) {
        case Account::Kind::active:
          CHECK(account.store_long_bool(1, 1) && account.store_long_bool(0, 2) &&
                account.store_maybe_ref(contract.code) && account.store_maybe_ref(contract.data) &&
                account.store_bool_bool(false));
          break;
        case Account::Kind::uninit:
          CHECK(account.store_long_bool(0, 2));
          break;
        case Account::Kind::frozen:
          CHECK(account.store_long_bool(1, 2) && account.store_bits_bool(id(0xdead).cbits(), 256));
          break;
      }
      vm::CellBuilder entry;
      CHECK(entry.store_ref_bool(account.finalize()));
      entry.store_zeroes(320);
      CHECK(result.set_builder(address, entry));
    }
    return result;
  }

  // The root cell of the state, as the node stores it.
  td::Ref<vm::Cell> root() const {
    auto bits = [](unsigned count) {
      vm::CellBuilder cb;
      cb.store_zeroes(count);
      return cb.as_cellslice_ref();
    };
    vm::CellBuilder config;
    CHECK(config.store_bits_bool(td::Bits256::ones().cbits(), 256) && config.store_ref_bool(config_root()));
    block::gen::McStateExtra::Record extra;
    extra.shard_hashes = bits(1);
    extra.config = config.as_cellslice_ref();
    extra.r1.flags = 0;
    extra.r1.validator_info = bits(65);
    extra.r1.prev_blocks = bits(1 + 65);
    extra.r1.after_key_block = false;
    extra.r1.last_key_block = bits(1);
    extra.r1.block_create_stats = bits(0);
    extra.global_balance = bits(5);
    td::Ref<vm::Cell> extra_cell, result;
    CHECK(block::gen::t_McStateExtra.cell_pack(extra_cell, extra));

    block::gen::ShardStateUnsplit::Record state;
    state.global_id = 3;
    vm::CellBuilder shard;
    CHECK(shard.store_zeroes_bool(2 + 6) && shard.store_long_bool(masterchainId, 32) && shard.store_zeroes_bool(64));
    state.shard_id = shard.as_cellslice_ref();
    state.seq_no = seqno;
    state.vert_seq_no = 0;
    state.gen_utime = 1000 + seqno;
    state.gen_lt = 1;
    state.min_ref_mc_seqno = 0;
    state.out_msg_queue_info = vm::CellBuilder{}.finalize();
    state.before_split = false;
    auto accounts_dict = accounts();
    vm::CellBuilder accounts_cell;
    CHECK(accounts_cell.append_cellslice_bool(accounts_dict.get_root()));
    state.accounts = accounts_cell.finalize();
    state.r1.overload_history = state.r1.underload_history = 0;
    state.r1.total_balance = bits(5);
    state.r1.total_validator_fees = bits(5);
    state.r1.libraries = bits(1);
    state.r1.master_ref = bits(1);
    vm::CellBuilder custom;
    CHECK(custom.store_maybe_ref(extra_cell));
    state.custom = custom.as_cellslice_ref();
    CHECK(block::gen::t_ShardStateUnsplit.cell_pack(result, state));
    return result;
  }

  RegistrySnapshot read(RegistryReader &reader, bool dial_only = false) const {
    auto accounts_dict = accounts();
    return reader.read(*config(), accounts_dict, block(), 1000 + seqno, dial_only);
  }
  RegistrySnapshot read(RegistryReadOptions options = {}) const {
    RegistryReader reader{std::move(options)};
    return read(reader);
  }
};

// Any relays, by identity, all with an address.
inline td::Ref<vm::Cell> relays_named(const std::set<adnl::AdnlNodeIdShort> &relays) {
  vm::Dictionary dict{256};
  for (const auto &relay : relays) {
    vm::CellBuilder cb;
    CHECK(cb.store_long_bool(kPublicIp, 32) && cb.store_long_bool(1000, 16) &&
          cb.store_bits_bool(id(21).cbits(), 256) && cb.store_long_bool(1800000000, 32));
    CHECK(dict.set_builder(relay.bits256_value(), cb));
  }
  return dict.get_root_cell();
}

}  // namespace tos::validator::registry_test
